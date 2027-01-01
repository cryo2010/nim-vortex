#!/usr/bin/env bash
# Checks report.sh with a `gh` that only notes what it is asked to do.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
echo "$1 $2 ${3:-} ${4:-}" >> "$CALLS"
case "$1 $2" in
  "issue list") echo "${OPEN:-}" ;;
  "run view") printf '%b' "${FAILED:-}" ;;
esac
GH
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" GITHUB_SHA=abc GITHUB_RUN_ID=1 RUN_URL=http://run

# check <calls that change something> <directory>, with FAILED and OPEN
check() {
  : > "$CALLS"
  bash report.sh "$2" > /dev/null
  local got
  got="$(grep -E '^issue (create|comment)' "$CALLS" || true)"
  [ "$got" = "$1" ] || { echo "report.sh: FAILED, got: $got, not: $1"; exit 1; }
}
mkdir -p "$tmp/one/h1" "$tmp/two/h1" "$tmp/two/quic"
for dir in one/h1 two/h1 two/quic; do
  printf 'BUG' > "$tmp/$dir/crash-1"
  echo "Error: unhandled" > "$tmp/$dir/crash-1.log"
done
h1='issue create --title fuzz: h1 finds an input that fails'
broken='issue create --title fuzz: the nightly run is broken'
FAILED='fuzz (h1)\n' check "$h1" "$tmp/one"
FAILED='fuzz (h1)\nfuzz (quic)\n' check "$h1
issue create --title fuzz: quic finds an input that fails" "$tmp/two"
OPEN=7 FAILED='fuzz (h1)\n' check 'issue comment 7 --body-file' "$tmp/one"
FAILED='fuzz (h1)\nfuzz (json)\n' check "$h1
$broken" "$tmp/one"
FAILED='selftest\n' check "$broken" "$tmp/none"
echo "report.sh: ok"
