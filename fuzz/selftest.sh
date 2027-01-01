#!/usr/bin/env bash
# Passes only if run.sh reports the bugs planted in fuzz_selftest.nim, and only those.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT

# expect <exit code> <pattern> <environment...>
expect() {
  local want="$1" pattern="$2" rc=0; shift 2
  env "$@" bash fuzz/run.sh selftest > "$tmp/out" 2>&1 || rc=$?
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
  expect 1 "${finding}fuzz/findings/selftest/crash-" VORTEX_FUZZ_SECONDS=60
  expect 1 "${finding}fuzz/findings/selftest/crash-" VORTEX_FUZZ_SECONDS=60 VORTEX_FUZZ_JOBS=4
  expect 1 "${finding}fuzz/findings/selftest/crash-" VORTEX_FUZZ_SECONDS=60 VORTEX_FUZZ_INTENSITY=deep
fi
echo "== fuzz selftest: the planted bugs were reported =="
