#!/usr/bin/env bash
# For .github/workflows/fuzz.yml: an issue for each target that found something, or a
# comment on the one that is still open.
#   report.sh <directory>   with fuzz-finding-<target>/<target>/<input> and <input>.log
set -euo pipefail

found="$1"
body="$(mktemp)"
trap 'rm -f "$body"' EXIT
gh label create fuzz --color B60205 --description "Found by the nightly fuzzing" 2> /dev/null || true

# issue <title>: with the text in $body.
issue() {
  local open
  open="$(gh issue list --label fuzz --state open --limit 200 --json number,title \
    --jq "map(select(.title == \"$1\")) | .[0].number // empty")"
  if [ -n "$open" ]; then gh issue comment "$open" --body-file "$body"
  else gh issue create --title "$1" --label fuzz --body-file "$body"; fi
}

reported=" "
for dir in "$found"/*/; do
  [ -d "$dir" ] || continue
  dir="${dir%/}"
  target="${dir##*/}"
  count=0
  {
    echo "The nightly fuzzing of \`$target\` at $GITHUB_SHA found inputs that fail: $RUN_URL"
    while IFS= read -r -d '' file; do
      count=$((count + 1))
      [ $count -le 3 ] || continue
      name="${file##*/}"
      size="$(wc -c < "$file")"
      echo
      echo "### \`$name\` ($size bytes)"
      if [ "$size" -le 1500 ]; then
        echo
        echo "\`\`\`sh"
        echo "mkdir -p fuzz/findings/$target"
        echo "echo $(base64 -w0 < "$file") | base64 -d > fuzz/findings/$target/$name"
        echo "VORTEX_FUZZ_MODE=replay VORTEX_FUZZ_TARGET=$target \\"
        echo "  VORTEX_FUZZ_INPUT=fuzz/findings/$target/$name nimble fuzz"
        echo "\`\`\`"
      fi
      if [ -f "$file.log" ]; then
        echo
        echo "\`\`\`"
        # No control characters or backticks: parts of it may come from the input.
        tail -n 200 "$file.log" | LC_ALL=C tr -cd '\11\12\40-\137\141-\176' |
          sed -E '/^(INFO|#[0-9])/d' | cut -c1-300 | sed -n 1,60p
        echo "\`\`\`"
      fi
    done < <(find "$dir" -type f ! -name '*.log' ! -name minimized -print0 | sort -z)
    echo
    echo "All of them are in the artifact \`fuzz-finding-$target\` of that run ($count in all)."
    echo "To fix it: \`/vortex-fuzz\`, or \`fuzz/README.md\`."
  } > "$body"
  [ "$count" -gt 0 ] || continue
  issue "fuzz: $target finds an input that fails"
  reported="$reported$target "
done

# A job that failed without an input: a target that does not build finds nothing for weeks.
broken=""
while IFS= read -r job; do
  target="$(sed -nE 's/^fuzz \((.*)\)$/\1/p' <<< "$job")"
  case "$reported" in *" ${target:-none} "*) ;; *) broken="$broken- \`$job\`"$'\n' ;; esac
done < <(gh run view "$GITHUB_RUN_ID" --json jobs \
  --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | .name')
if [ -n "$broken" ]; then
  printf 'These jobs failed without an input that fails, so the fuzzing itself is broken: %s\n\n%s' \
    "$RUN_URL" "$broken" > "$body"
  issue "fuzz: the nightly run is broken"
fi
[ "$reported" != " " ] || [ -n "$broken" ] || { echo "a job failed, but none to report"; exit 1; }
