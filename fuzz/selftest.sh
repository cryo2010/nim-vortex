#!/usr/bin/env bash
# Passes only if run.sh reports the bugs planted in fuzz_selftest.nim, and only those.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT

target=selftest

# expect <exit code> <pattern> <environment...>
expect() {
  local want="$1" pattern="$2" rc=0; shift 2
  env "$@" bash fuzz/run.sh "$target" > "$tmp/out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ] || ! grep -qE "$pattern" "$tmp/out"; then
    cat "$tmp/out"
    echo "== fuzz selftest: FAILED ($*: exit code $rc, no '$pattern') =="
    exit 1
  fi
  echo "ok: $*"
}

printf 'BUG' > "$tmp/defect"
printf 'BUG!' > "$tmp/exception"
ok='^== fuzz: all targets ok ==$'
finding='^== fuzz selftest: FINDING '
expect 0 "$ok" VORTEX_FUZZ_MODE=replay
expect 1 "$finding$tmp/defect" VORTEX_FUZZ_MODE=replay VORTEX_FUZZ_INPUT="$tmp/defect"
expect 1 "$finding$tmp/exception" VORTEX_FUZZ_MODE=replay VORTEX_FUZZ_INPUT="$tmp/exception"
if [ "${1:-}" != replay ]; then           # these need libFuzzer
  corpus=fuzz/corpus/selftest
  mkdir -p "$corpus"
  trap 'rm -rf "${tmp:?}"; rm -f "$corpus/planted"' EXIT
  found="${finding}fuzz/findings/selftest"
  expect 1 "$found/crash-" VORTEX_FUZZ_SECONDS=060
  expect 1 "$found/crash-" VORTEX_FUZZ_SECONDS=60 VORTEX_FUZZ_JOBS=4
  # Those that the fuzzer would not come up with itself are in its corpus.
  plant() {
    printf '%s' "$1" > "$corpus/planted"
    export PLANTED="$1"
  }
  plant HANG;   expect 1 "$found/timeout-" VORTEX_FUZZ_SECONDS=30
  plant MEMORY; expect 1 "$found/oom-" VORTEX_FUZZ_SECONDS=30
  plant MEMSAFE; expect 1 "$found/crash-" VORTEX_FUZZ_SECONDS=30
  plant FAST;   expect 1 "$found/crash-" VORTEX_FUZZ_SECONDS=09 VORTEX_FUZZ_INTENSITY=deep \
                       VORTEX_FUZZ_SEED=1
  PLANTED="" expect 0 '^minimized: .*\(3 bytes\)' VORTEX_FUZZ_MODE=minimize VORTEX_FUZZ_SECONDS=20 \
    VORTEX_FUZZ_INPUT="$tmp/defect"
  error='^== fuzz selftest: ERROR ==$'
  plant FAST;   expect 1 "$error" VORTEX_FUZZ_MODE=minimize VORTEX_FUZZ_INPUT="$corpus/planted"
  expect 0 "$ok" VORTEX_FUZZ_MODE=merge
  # An input that fails is kept, and so is the rest.
  printf 'BUG' > "$corpus/2f5f9a"
  PLANTED="" expect 0 '^merge: kept [1-9]' VORTEX_FUZZ_MODE=merge
  grep -lx 'BUG' "$corpus"/* > /dev/null || { echo "== fuzz selftest: FAILED (an input is gone) =="; exit 1; }
  # What was found is there although the run was stopped.
  rm -f fuzz/findings/selftest/*
  # (Put there by hand: a worker that finds a bug ends, and the run may before it is stopped.)
  PLANTED=none VORTEX_FUZZ_SECONDS=600 VORTEX_FUZZ_JOBS=2 bash fuzz/run.sh selftest > "$tmp/out" 2>&1 &
  run=$!
  for _ in $(seq 120); do
    sleep 1
    ! ls /tmp/tmp.*/selftest/log.1 > /dev/null 2>&1 || break       # the workers run
  done
  for dir in /tmp/tmp.*/selftest/found; do echo BUG > "$dir/crash-stopped"; done
  kill -TERM $run
  wait $run || true
  ls fuzz/findings/selftest/crash-stopped > /dev/null 2>&1 ||
    { cat "$tmp/out"; echo "== fuzz selftest: FAILED (a finding is gone) =="; exit 1; }
  echo "ok: stopped"
  # Coverage is that of src/, which the selftest has nothing of.
  target=json expect 0 "$ok" VORTEX_FUZZ_MODE=coverage
  # A tool that fails is no success, and takes no corpus with it.
  mkdir "$tmp/bin"
  printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/cp"
  chmod +x "$tmp/bin/cp"
  plant FAST
  expect 1 "$error" PATH="$tmp/bin:$PATH" VORTEX_FUZZ_MODE=merge
  [ -f "$corpus/planted" ] || { echo "== fuzz selftest: FAILED (the corpus is gone) =="; exit 1; }
  mv "$tmp/bin/cp" "$tmp/bin/genhtml"
  target=json expect 1 '^== fuzz json: ERROR ==$' PATH="$tmp/bin:$PATH" VORTEX_FUZZ_MODE=coverage
fi
echo "== fuzz selftest: the planted bugs were reported =="
