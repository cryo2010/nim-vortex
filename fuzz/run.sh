#!/usr/bin/env bash
# Build and run vortex's fuzz targets. nim-navi's tests/fuzz/run.sh has the same interface,
# with NAVI_ for VORTEX_: keep the two alike.
#
#   run.sh [targets]          targets: names, groups, a comma-separated list, or `all`
#                             (default: $VORTEX_FUZZ_TARGET, else all)
#   run.sh --list [targets]   print the names; --json as a JSON array (for CI matrices)
#
#   VORTEX_FUZZ_MODE       run       coverage-guided libFuzzer run (default)
#                          replay    run the seeds and the corpus once, any C compiler
#                          merge     shrink the corpus to the inputs that matter
#                          coverage  line coverage of src/ by seeds and corpus (lcov)
#                          minimize  shrink the one input in VORTEX_FUZZ_INPUT
#   VORTEX_FUZZ_SECONDS    per target (default 60)
#   VORTEX_FUZZ_JOBS       worker processes per target (default 1)
#   VORTEX_FUZZ_INTENSITY  light | normal | deep (default normal), see README.md
#   VORTEX_FUZZ_SEED       repeat a run: libFuzzer's random seed (exact with one worker only)
#   VORTEX_FUZZ_INPUT      replay/minimize this file or directory instead
#
# Each target ends with one line, `== fuzz <target>: ok ==`, `== fuzz <target>: FINDING
# <file> ==`, `== fuzz <target>: NO RUNS ==` or `== fuzz <target>: ERROR ==`, and the whole
# run with `== fuzz: all targets ok ==` or `== fuzz: FAILURES ... ==`. The exit code is 0
# only if all are ok.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
here="$root/fuzz"

die() { echo "run.sh: $*" >&2; exit 2; }

# The names that `$1` selects, in the order of targets.txt, each once.
select_targets() {
  local want name group image picked=" "
  local -a wanted
  IFS=', ' read -ra wanted <<< "${1:-all}"
  for want in "${wanted[@]}"; do
    local found=0
    while read -r name group image; do
      case "$name" in ''|'#'*) continue ;; esac
      if [ "$want" = all ] || [ "$want" = "$name" ] || [ "$want" = "$group" ]; then
        found=1
        case "$picked" in *" $name "*) ;; *) picked="$picked$name " ;; esac
      fi
    done < "$here/targets.txt"
    [ "$want" = selftest ] && { found=1; picked="${picked}selftest "; }
    [ $found = 1 ] || die "no such target or group: '$want' (see fuzz/targets.txt)"
  done
  [ "$picked" != " " ] || die "no target named"
  # shellcheck disable=SC2086  # the names, separated by one space
  echo $picked
}

if [ "${1:-}" = --list ] || [ "${1:-}" = --json ]; then
  names="$(select_targets "${*:2}")"
  if [ "$1" = --list ]; then printf '%s\n' "${names// /$'\n'}"
  else printf '["%s"]\n' "$(echo "$names" | sed 's/ /","/g')"; fi
  exit 0
fi

targets="$(select_targets "${*:-${VORTEX_FUZZ_TARGET:-all}}")"
mode="${VORTEX_FUZZ_MODE:-run}"
seconds="${VORTEX_FUZZ_SECONDS:-60}"
jobs="${VORTEX_FUZZ_JOBS:-1}"
intensity="${VORTEX_FUZZ_INTENSITY:-normal}"
seed="${VORTEX_FUZZ_SEED:-0}"                    # 0: libFuzzer picks one
only="${VORTEX_FUZZ_INPUT:-}"

for n in "$seconds" "$jobs" "$seed"; do
  case "$n" in ''|*[!0-9]*) die "not a number: '$n'" ;; esac
done
seconds=$((10#$seconds)) jobs=$((10#$jobs)) seed=$((10#$seed))     # 08 is not octal
{ [ "$seconds" -gt 0 ] && [ "$jobs" -gt 0 ]; } || die "seconds and jobs must be at least 1"
case "$mode" in run|replay|merge|coverage|minimize) ;; *) die "no such mode: '$mode'" ;; esac
case "$intensity" in light|normal|deep) ;; *) die "no such intensity: '$intensity'" ;; esac
[ "$mode" != minimize ] || [ -f "$only" ] || die "minimize needs VORTEX_FUZZ_INPUT, a file"
[ -z "$only" ] || [ -e "$only" ] || die "no such input: '$only'"
if [ -n "$only" ]; then
  case "$targets" in *" "*) die "VORTEX_FUZZ_INPUT needs a single target" ;; esac
fi

top="$(mktemp -d)"            # builds and logs, one directory per target
pids=()                       # the workers that run
trap 'save_corpus; save_found; rm -rf "${top:?}"' EXIT
trap 'kill "${pids[@]}" 2> /dev/null; exit 130' INT TERM    # the above runs then

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
sanitize="-O1 -fsanitize=address,undefined -g -fno-omit-frame-pointer"

# compile <target> <binary> <nim options...>. What one target needs besides (libraries,
# defines) is in its fuzz_<target>.nims.
compile() {
  local target="$1" bin="$2"; shift 2
  nim c --mm:orc --threads:on -d:useMalloc -d:vortexFuzz --panics:on --hints:off \
    --path:"$root/src" --nimcache:"$bin.cache" "$@" -o:"$bin" "$here/fuzz_$target.nim"
}

build_replay() { compile "$1" "$work/replay" --passC:"$sanitize" --passL:"-fsanitize=address,undefined"; }

build_fuzzer() {
  compile "$1" "$work/fuzzer" --cc:clang --noMain:on -d:libfuzzer \
    --passC:"-fsanitize=fuzzer $sanitize -fno-sanitize=function" \
    --passL:"-fsanitize=fuzzer,address,undefined"
}

# Nim's own checks only: many more inputs per second.
build_fast() {
  compile "$1" "$work/fast" --cc:clang --noMain:on -d:libfuzzer -d:release \
    --passC:"-fsanitize=fuzzer -g" --passL:"-fsanitize=fuzzer"
}

# round <target> <binary> <seconds> <libFuzzer options...>: one libFuzzer run. Adds to `runs`.
# The workers share the corpus: each reads what the others add to it. libFuzzer's own -fork
# does not do, its parent process crashes in clang 23 (GlobalEnv::RunOneMergeJob).
round() {
  local target="$1" bin="$2" secs="$3" rc=0 i n show; shift 3
  local -a opts=("-max_total_time=$secs" -timeout=10 -rss_limit_mb=2048 -reload=1 -detect_leaks=0
                 -print_final_stats=1 "-artifact_prefix=$work/found/")
  [ -f "$here/dict/$target.dict" ] && opts+=("-dict=$here/dict/$target.dict")
  pids=()
  for ((i = 0; i < jobs; i++)); do
    : > "$work/log.$i"                            # there for `tail` at once
    "$bin" "${opts[@]}" "-seed=$((seed == 0 ? 0 : seed + i))" "$@" "$work/corpus" "$seeds" \
      > "$work/log.$i" 2>&1 &
    pids+=($!)
  done
  # In the background, so that a signal is not put off until they end.
  tail -n +1 -f "$work/log.0" &
  show=$!
  for ((i = 0; i < jobs; i++)); do
    wait "${pids[i]}" && continue
    rc=1
    if [ $i -gt 0 ]; then
      echo "-- worker $i:"
      tail -n 60 "$work/log.$i"
    fi
  done
  pids=()
  sleep 0.3                                       # for the last lines
  kill "$show" && wait "$show" 2> /dev/null || true
  for ((i = 0; i < jobs; i++)); do
    n="$(sed -nE 's/^stat::number_of_executed_units: *([0-9]+).*/\1/p' "$work/log.$i" | tail -1)"
    runs=$((runs + ${n:-0}))
  done
  echo "$target: $runs runs so far, $(find "$work/corpus" -type f | wc -l) inputs in the corpus"
  return $rc
}

# copy_new <from> <to>: the files that are not there yet. Without `cp -t`, which macOS lacks.
copy_new() {
  local file rc=0
  for file in "$1"/*; do
    [ -f "$file" ] || continue
    [ -e "$2/${file##*/}" ] || cp "$file" "$2/" || rc=1
  done
  return $rc
}

# The workers reread the corpus all the time, which is slow on a directory mounted from the
# host: they have a copy. This puts back what is new in it.
save_corpus() {
  [ -n "${work:-}" ] && [ -d "$work/corpus" ] || return 0
  copy_new "$work/corpus" "$corpus" || echo "warning: not all of the corpus was saved" >&2
}

# What was found until a run is stopped.
save_found() {
  [ -n "${work:-}" ] && [ -d "$work/found" ] || return 0
  copy_new "$work/found" "$found"
}

fuzz() {
  local target="$1"
  mkdir "$work/corpus"
  copy_new "$corpus" "$work/corpus" || return 3
  build_fuzzer "$target" || return 3
  case "$intensity" in
    light) round "$target" "$work/fuzzer" "$seconds" -max_len=1024 ;;
    normal) round "$target" "$work/fuzzer" "$seconds" -max_len=4096 -use_value_profile=1 ;;
    deep)
      build_fast "$target" || return 3
      local third=$(( (seconds + 2) / 3 ))
      round "$target" "$work/fuzzer" "$third" -max_len=4096 -use_value_profile=1 &&
        round "$target" "$work/fuzzer" "$third" -max_len=65536 -len_control=0 &&
        round "$target" "$work/fast" "$third" -max_len=4096 ;;
  esac
}

replay() {
  build_replay "$1" || return 3
  local -a inputs=("$seeds")
  if [ -n "$only" ]; then inputs=("$only")
  elif [ -n "$(ls -A "$corpus")" ]; then inputs+=("$corpus"); fi
  local rc=0
  VORTEX_FUZZ_AT="$work/at" "$work/replay" "${inputs[@]}" 2>&1 | tee "$work/log" || rc=$?
  runs="$(sed -nE 's/^replayed ([0-9]+) inputs/\1/p' "$work/log")"
  return $rc
}

merge() {
  local rc=0 name
  build_fuzzer "$1" || return 3
  mkdir "$work/merged"
  # -use_value_profile as in the runs, or it would drop what only that kept.
  "$work/fuzzer" -merge=1 -use_value_profile=1 -timeout=10 -rss_limit_mb=2048 \
    -detect_leaks=0 -artifact_prefix="$work/found/" \
    "$work/merged" "$corpus" "$seeds" || rc=$?
  [ $rc = 0 ] && [ -n "$(ls -A "$work/merged")" ] || return 3
  # It leaves out what fails. That stays: one bug must not cost the corpus.
  local file failing=0
  for file in "$work/found"/*; do
    [ -f "$file" ] || continue
    name="${file##*/}"
    cp "$file" "$work/merged/${name#*-}" || return 3      # crash-<hash>, as in the corpus
    failing=$((failing + 1))
  done
  [ $failing = 0 ] || echo "merge: kept $failing inputs that fail"
  echo "merge: $(find "$corpus" -type f | wc -l) inputs, now $(find "$work/merged" -type f | wc -l)"
  # First add, then delete what is not needed any more: nothing is lost if this fails halfway.
  # (`set -e` is off in here, as the caller looks at the exit code.)
  copy_new "$work/merged" "$corpus" || return 3
  find "$corpus" -type f -print0 | while IFS= read -r -d '' file; do
    [ -e "$work/merged/${file##*/}" ] || rm "$file" || exit 3
  done || return 3
  runs=1
}

coverage() {
  local target="$1" out="$here/coverage/$1" rc=0
  command -v lcov > /dev/null || die "coverage needs lcov"
  # gcov follows Nim's #line directives, clang's own coverage does not.
  compile "$target" "$work/cov" --cc:gcc --gcc.exe:"$here/covcc.sh" --debugger:native \
    --passC:"--coverage" --passL:"--coverage" || return 3
  VORTEX_FUZZ_AT="$work/at" "$work/cov" "$seeds" "$corpus" 2>&1 | tee "$work/log" || rc=$?
  [ $rc = 0 ] || return $rc
  runs="$(sed -nE 's/^replayed ([0-9]+) inputs/\1/p' "$work/log")"
  mkdir -p "$out" || return 3
  lcov --quiet --capture --directory "$work/cov.cache" --output-file "$work/all.info" \
    --ignore-errors source,gcov,negative,unused,range,range,mismatch,inconsistent,inconsistent || return 3
  lcov --quiet --extract "$work/all.info" "$root/src/*" --output-file "$out/coverage.info" \
    --ignore-errors unused,inconsistent,inconsistent,negative || return 3
  genhtml --quiet "$out/coverage.info" --output-directory "$out" \
    --ignore-errors source,inconsistent,inconsistent,negative,range,range,category || return 3
  lcov --list "$out/coverage.info" --ignore-errors inconsistent,inconsistent,negative,range,range || true
}

minimize() {
  build_fuzzer "$1" || return 3
  if "$work/fuzzer" -timeout=10 -rss_limit_mb=2048 -detect_leaks=0 "$only" > "$work/log" 2>&1; then
    echo "minimize: this input does not fail"
    return 3
  fi
  # The exit code says nothing: the input is there because it fails.
  "$work/fuzzer" -minimize_crash=1 -max_total_time="$seconds" -timeout=10 -detect_leaks=0 \
    -exact_artifact_path="$work/minimized" "$only" || true
  [ -f "$work/minimized" ] || cp "$only" "$work/minimized"      # already as small as it gets
  cp "$work/minimized" "$found/minimized" || return 3
  runs=1
  echo "minimized: fuzz/findings/$1/minimized ($(wc -c < "$found/minimized") bytes)"
}

failed=""
for target in $targets; do
  work="$top/$target"
  seeds="$here/seeds/$target"
  corpus="$here/corpus/$target"
  found="$here/findings/$target"
  # libFuzzer writes what it finds to $work first. $found may have earlier findings, and may
  # be a mount with another clock, so that times would not tell them apart.
  mkdir -p "$corpus" "$found" "$seeds" "$work/found"
  runs=0
  rc=0
  echo "== fuzz $target: $mode =="
  case "$mode" in
    run)
      fuzz "$target" || rc=$?
      save_corpus ;;
    *) "$mode" "$target" || rc=$? ;;
  esac
  verdict=ok
  if [ "$mode" = run ]; then
    for file in "$work/found"/*; do
      [ -f "$file" ] || continue
      name="$(basename "$file")"
      cp "$file" "$found/"
      # Once more by itself, for a trace: a worker that was stopped may not have left one.
      # Deep's last round finds what only the fast build does.
      for bin in "$work/fuzzer" "$work/fast"; do
        [ -x "$bin" ] || continue
        "$bin" -timeout=10 -rss_limit_mb=2048 -detect_leaks=0 "$file" \
          > "$found/$name.log" 2>&1 || break
      done
      grep -m 3 -E 'Error: unhandled|ERROR: |runtime error' "$found/$name.log" || true
      verdict="FINDING fuzz/findings/$target/$name"
      echo "replay it: VORTEX_FUZZ_MODE=replay VORTEX_FUZZ_TARGET=$target" \
           "VORTEX_FUZZ_INPUT=fuzz/findings/$target/$name nimble fuzz"
    done
  elif [ "$mode" = replay ] && [ $rc -ne 0 ] && [ -f "$work/at" ]; then
    verdict="FINDING $(cat "$work/at")"
  fi
  if [ "$verdict" = ok ]; then
    if [ $rc -ne 0 ]; then verdict="ERROR"
    elif [ "${runs:-0}" -eq 0 ]; then verdict="NO RUNS"; fi
  fi
  echo "== fuzz $target: $verdict =="
  [ "$verdict" = ok ] || failed="$failed $target"
done

if [ -n "$failed" ]; then
  echo "== fuzz: FAILURES in$failed =="
  exit 1
fi
echo "== fuzz: all targets ok =="
