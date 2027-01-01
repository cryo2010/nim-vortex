#!/usr/bin/env bash
# For .github/workflows/fuzz.yml: an issue for each target that found something, or a
# comment on the one that is still open.
#   report.sh <directory>   with fuzz-finding-<target>/<target>/<input> and <input>.log
set -euo pipefail

found="$1"
[ -d "$found" ] || { echo "nothing was found: a job failed for another reason"; exit 0; }
body="$(mktemp)"
trap 'rm -f "$body"' EXIT
gh label create fuzz --color B60205 --description "Found by the nightly fuzzing" 2> /dev/null || true

for dir in "$found"/fuzz-finding-*; do
  [ -d "$dir" ] || continue
  target="${dir##*/fuzz-finding-}"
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
  [ "$count" -gt 0 ] || count="$(find "$dir" -type f ! -name '*.log' | wc -l)"
  [ "$count" -gt 0 ] || continue
  title="fuzz: $target finds an input that fails"
  open="$(gh issue list --label fuzz --state open --limit 200 --json number,title \
    --jq "map(select(.title == \"$title\")) | .[0].number // empty")"
  if [ -n "$open" ]; then gh issue comment "$open" --body-file "$body"
  else gh issue create --title "$title" --label fuzz --body-file "$body"; fi
done
