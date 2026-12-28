#!/usr/bin/env bash
# Run the vortex default test suite directly, WITHOUT `nimble test`.
#
# nimble does not propagate a task's exit code (nim-lang/nimble#1802): a failing
# test still makes `nimble test` exit 0, so CI reports green on red. Running
# `nim c -r` per suite here, under `set -e`, propagates the first failure so CI
# actually fails.
#
# Build knobs are read by tests/config.nims from the environment:
#   NIM_MM=orc|arc     memory manager (default orc)
#   NIM_SANITIZE=1     build under AddressSanitizer + UBSan
#   NIM_COMPRESS=1     enable gzip/brotli/zstd (so those tests run, not skip)
#
# SHARD=2/4 runs the second of four shares: every fourth suite, so there is no list
# to keep. CI runs the shares in parallel jobs. Without it, every suite runs.
set -euo pipefail

cd "$(dirname "$0")/.."   # repo root, so tests/config.nims resolves the src path

# Discover suites so the list never drifts as tests are added. nullglob makes a
# no-match expand to nothing (not the literal pattern); we then fail if empty so
# a broken glob can't pass CI with zero suites run. The glob is sorted, so the
# order is deterministic (suites are independent).
shopt -s nullglob
# In C order, or shares made under different locales would not add up.
# shellcheck disable=SC2207  # no spaces in the names
suites=($(LC_ALL=C; echo tests/test_*.nim))
shopt -u nullglob
if [ ${#suites[@]} -eq 0 ]; then
  echo "error: no test suites found (tests/test_*.nim)" >&2
  exit 1
fi

if [ -n "${SHARD:-}" ]; then
  # A share that does not exist must not pass with nothing run.
  if ! [[ $SHARD =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] ||
     (( BASH_REMATCH[1] > BASH_REMATCH[2] || BASH_REMATCH[2] > ${#suites[@]} )); then
    echo "error: bad SHARD '$SHARD', expected something like 2/4" >&2
    exit 1
  fi
  share=()
  for ((i = BASH_REMATCH[1] - 1; i < ${#suites[@]}; i += BASH_REMATCH[2])); do
    share+=("${suites[i]}")
  done
  echo "share $SHARD: ${#share[@]} of ${#suites[@]} suites"
  suites=("${share[@]}")
fi

for f in "${suites[@]}"; do
  echo "== $(basename "$f" .nim) =="
  nim c -r --hints:off "$f"
done
