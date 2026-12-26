#!/usr/bin/env bash
# Packaging check: build and run consumers against the INSTALLED vortex package,
# the way someone who `nimble add`s vortex builds, with nothing in their config.
#
# Every build in this repo compiles --path:src with the repo's own config.nims
# and tests/config.nims in play, and a developer machine tends to carry CPATH,
# LIBRARY_PATH or a force-linked Homebrew OpenSSL. None of that reaches a user.
# So this installs the WORKING TREE as a nimble package into a throwaway nimble
# dir, asserts every non-.nim build input under srcDir arrived (the ngtcp2 shim's
# .cpp and .h), then compiles each entry module from a directory outside the
# checkout and runs it with LD_LIBRARY_PATH / DYLD_* unset:
#
#   - the program must link and start (ngtcp2, nghttp3 and OpenSSL found through
#     pkg-config at build time and through what the binary records at run time,
#     src/vortex/transport/ossl_link.nim)
#   - the OpenSSL vortex linked must be >= 3.5 and must be the one ngtcp2's
#     crypto library links: exactly one libssl image in the process
#   - it serves one HTTPS request (curl, run by the program against itself)
#
#   bash tests/packaging/installed_build.sh             # sync + asyncdispatch
#   bash tests/packaging/installed_build.sh --chronos   # + the chronos entry
#
# --chronos installs chronos into the throwaway nimble dir (a network fetch) and
# requires that leg; without it the chronos consumer is skipped.
set -euo pipefail

chronos=0
for arg in "$@"; do
  case "$arg" in
    --chronos) chronos=1 ;;
    *) echo "usage: $(basename "$0") [--chronos]" >&2; exit 2 ;;
  esac
done
os="$(uname -s)"
for tool in nim nimble openssl curl; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool is needed on PATH" >&2; exit 1; }
done
if [ "$os" != Darwin ]; then
  command -v pkg-config >/dev/null || { echo "FAIL: pkg-config is needed on PATH" >&2; exit 1; }
fi

# pwd -P, not pwd: the "never read the checkout" grep below compares $root
# against paths nim prints with --listFullPaths, and those are physical (nim
# resolves them), so a checkout reached through a symlink -- /tmp -> /private/tmp
# on macOS, a symlinked CI workspace -- would give a logical $root that never
# matches and silently turn that assertion off.
root="$(cd "$(dirname "$0")/../.." && pwd -P)"

# nimble ships exactly srcDir, so read it from vortex.nimble rather than assuming
# "src": the manifest check below then asks the same question nimble answers.
srcdir="$(sed -nE 's@^srcDir[[:space:]]*=[[:space:]]*"([^"]+)".*@\1@p' "$root/vortex.nimble" | head -1)"
[ -n "$srcdir" ] || { echo "FAIL: could not read srcDir from $root/vortex.nimble" >&2; exit 1; }

work="$(mktemp -d)"
cleanup() { cd /; rm -rf "$work"; }
trap cleanup EXIT

stage="$work/pkg"
nb="$work/nimble"
consumer="$work/consumer"
mkdir -p "$stage" "$nb" "$consumer"

# Install from a copy rather than from $root: nimble 0.22 drops its own scratch
# (tagged_versions.json, a githubcom_* clone of each dependency) into the CWD,
# and a check must not dirty the working tree it is checking. Dropping .git also
# makes "the working tree" literal -- no chance of nimble packaging HEAD instead
# of the edit under test.
#
# What a clone holds plus untracked files that are not ignored (a new file under
# test), so local build output, nimcache and agent worktrees stay behind.
( cd "$root" &&
  git ls-files -z --cached --others --exclude-standard -- . ':!nimble.paths' |
    while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done |
    tar -c --null -T - ) | tar -x -C "$stage"

echo "== installing the working tree as a nimble package into $nb =="
# No path argument. `nimble install .` (and the file:// form) puts a package
# literally named "." into the dependency graph on nimble 0.22 and then cannot
# solve it ("Dependency . not found in the graph"); with no argument nimble
# installs the package in the CWD, which is what we want and also the form that
# copies installExt files.
#
# --useSystemNim keeps nimble 0.22 from reading vortex's `requires "nim >= ..."`
# as one more package to solve and downloading a whole Nim toolchain into this
# empty scratch nimbleDir. It needs --nim pointed at the real toolchain binary:
# on a choosenim host the `nim` on PATH is a thin shim with no lib/ beside it and
# nimble rejects it ("No system nim found"). The compiler can name its own
# toolchain, so derive it from that and fall back to a plain install if either
# the probe or the install does not take. Downloading a toolchain is slow, not
# wrong, so the fallback must not fail the check.
nimbin=""
if libpath="$(nim --hints:off --eval:'import std/compilesettings
echo querySetting(SingleValueSetting.libPath)' 2>/dev/null | tail -1)"; then
  case "$libpath" in
    /*/lib) [ -x "${libpath%/lib}/bin/nim" ] && nimbin="${libpath%/lib}/bin/nim" ;;
  esac
fi

# nimble 0.22 exits 0 even when it gave up ("No system nim found" is printed as
# an Error and still returns 0), so whether an install worked is decided by
# looking for the package it should have produced, never by the exit status.
installed_vortex() {
  local found
  shopt -s nullglob
  found=( "$nb"/pkgs2/vortex-* )
  shopt -u nullglob
  [ "${#found[@]}" -eq 1 ]
}

if [ -n "$nimbin" ]; then
  ( cd "$stage" && nimble install -y --useSystemNim --nim:"$nimbin" --nimbleDir:"$nb" ) || true
fi
if installed_vortex; then
  echo "   installed with the system Nim at $nimbin (no toolchain download)"
else
  [ -z "$nimbin" ] || echo "   --useSystemNim did not take; retrying without it"
  rm -rf "$nb"
  mkdir -p "$nb"
  ( cd "$stage" && nimble install -y --nimbleDir:"$nb" )
fi

shopt -s nullglob
installed=( "$nb"/pkgs2/vortex-* )
shopt -u nullglob
if [ "${#installed[@]}" -ne 1 ]; then
  echo "FAIL: expected exactly one installed vortex in $nb/pkgs2, found ${#installed[@]}" >&2
  exit 1
fi
pkg="${installed[0]}"
echo "   installed package: $pkg"

# --- 1. every non-.nim build input under srcDir must have arrived ------------
#
# Derived from the tree instead of a hand-written list, so a future .cpp/.h
# split, a second header or a staticRead'd data file cannot quietly go missing
# the way navi's h3client.h once did:
#   (a) what a .nim pragma names. Every spelling Nim accepts for the file
#       argument counts: {.compile: "x.c".}, {.compile("x.c").},
#       {.compile: ("x.cpp", "-flags").}, staticRead("x"), staticRead "x",
#       slurp("x"), slurp "x", a compile pragma that follows another pragma in
#       the same {. .}, and any of those wrapped across lines.
#   (b) what those C/C++ sources #include with quotes, transitively
#   (c) every file under srcDir carrying a build-input extension, referenced yet
#       or not (a header a later commit starts including is already shipped)
#
# (a) is a text scan, so it errs in one direction on purpose: whole-line `#`
# comments are dropped, but a pragma or staticRead written out in a trailing
# comment is still collected and then has to name a real shipped file. It cannot
# miss a build input, which is the failure mode that matters here.
need="$work/need"
: > "$need"

# Collapse `.` and `..` components. This has to happen before a path is
# recorded: a `..` left inside a reference rides along into $rel below, still
# matches the srcDir case and gets reported as a missing install file instead of
# the build input outside srcDir that it is. The paths here are always absolute
# (a pragma or #include reference is resolved against the directory of the file
# naming it), so looping over "/<name>/../" is enough.
norm() {
  printf '%s\n' "$1" | sed -e 's@//*@/@g' -e 's@/\./@/@g' \
    -e ':a' -e 's@/[^/][^/]*/\.\./@/@' -e 'ta'
}

while IFS= read -r nimfile; do
  dir="$(dirname "$nimfile")"
  # Drop whole-line comments, flatten the file so a pragma or call split across
  # lines still matches, then keep the first quoted argument of each hit (the
  # tuple form's second element is compiler flags, not a file). grep exits 1 on
  # a file with no pragma at all, which pipefail would turn into a failure.
  sed -e 's@^[[:space:]]*#.*@@' "$nimfile" | tr '\n' ' ' |
    { grep -oE '\{\.[^".{}]*compile[[:space:]]*[:(][[:space:]]*\(?[[:space:]]*"[^"]+"|(staticRead|slurp)[[:space:]]*\(?[[:space:]]*"[^"]+"' || true; } |
    sed -E 's@.*"([^"]+)"$@\1@' |
    while IFS= read -r ref; do
      case "$ref" in /*) norm "$ref" ;; *) norm "$dir/$ref" ;; esac
    done
done < <(find "$root/$srcdir" -type f -name '*.nim') >> "$need"

sort -u "$need" -o "$need"
scan="$work/scan"
cp "$need" "$scan"
while [ -s "$scan" ]; do
  found="$work/found"
  : > "$found"
  while IFS= read -r f; do
    case "$f" in *.h|*.hh|*.hpp|*.hxx|*.c|*.cc|*.cpp|*.cxx) ;; *) continue ;; esac
    [ -f "$f" ] || continue
    d="$(dirname "$f")"
    sed -nE 's@^[[:space:]]*#[[:space:]]*include[[:space:]]*"([^"]+)".*@\1@p' "$f" |
      while IFS= read -r inc; do
        case "$inc" in /*) norm "$inc" ;; *) norm "$d/$inc" ;; esac
      done >> "$found"
  done < "$scan"
  sort -u "$found" -o "$found"
  # Only follow what is new, or a header pair that includes each other spins.
  comm -13 "$need" "$found" > "$scan"
  sort -u "$need" "$scan" -o "$need"
done

find "$root/$srcdir" -type f \( -name '*.h' -o -name '*.hh' -o -name '*.hpp' \
  -o -name '*.hxx' -o -name '*.c' -o -name '*.cc' -o -name '*.cpp' \
  -o -name '*.cxx' -o -name '*.inc' -o -name '*.S' -o -name '*.s' \) >> "$need"
sort -u "$need" -o "$need"

echo "== checking every non-.nim build input under $srcdir/ is in the install =="
bad=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  rel="${f#"$root"/}"
  case "$rel" in
    "$srcdir"/*) ;;
    *) echo "   FAIL  $rel  (a build input outside $srcdir/; nimble only ships srcDir)"
       bad=1; continue ;;
  esac
  if [ -f "$pkg/${rel#"$srcdir"/}" ]; then
    echo "   ok    $rel"
  else
    echo "   FAIL  $rel  (not in the installed package: add its extension to installExt)"
    bad=1
  fi
done < "$need"
if [ "$bad" -ne 0 ]; then
  echo "FAIL: the installed package is missing a file the build needs (see above); fix the install* fields in vortex.nimble" >&2
  exit 1
fi

# --- 2. compile and run a consumer of each entry against the install --------
#
# The consumer lives outside the checkout on purpose: config.nims at the repo
# root and tests/config.nims are read for any module under them, so a consumer
# built inside the tree would not be built the way a user's is.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" >/dev/null 2>&1

build() {   # build <label> <entry module> <handler pragma>
  local label="$1" entry="$2" pragma="$3"
  local src="$consumer/$label.nim" log="$work/$label.log"
  cat > "$src" <<NIM
import $entry
import std/[nativesockets, os, osproc, strutils]
proc OpenSSL_version_num(): culong {.importc, cdecl.}  # the libssl vortex links

proc hello(req: Request, res: Response) $pragma =
  res.send(Http200, "hello from vortex")

let app = newVortex(hello, initVortexConfig(certFile = paramStr(1),
                                            keyFile = paramStr(2), numThreads = 1))
app.start(0, "127.0.0.1")
echo "linked=", toHex(OpenSSL_version_num().int64, 8)
let (body, code) = execCmdEx("curl -sk -m 10 -w '\\nstatus=%{http_code}' " &
                             "https://127.0.0.1:" & \$app.port & "/")
echo "body=", body.strip()
echo "curl=", code
app.close()
NIM
  echo "-- $label: import $entry"
  # --listFullPaths + --processing:filenames make the
  # compile name every module file it reads, which is what the two greps below
  # turn into proof that it read the install and not the checkout.
  # --noNimblePath and one --path per installed package, not --nimblePath:
  # that would add to ~/.nimble/pkgs2 rather than replace it, and a newer vortex
  # installed there would win over the one under test. (--noNimblePath also
  # drops any --nimblePath that follows it.)
  local paths=() d
  for d in "$nb"/pkgs2/*/; do paths+=( --path:"${d%/}" ); done
  if ! ( cd "$consumer" && nim c --mm:orc --threads:on \
           --noNimblePath "${paths[@]}" --nimcache:"$work/cache/$label" \
           --listFullPaths --processing:filenames \
           --out:"$consumer/$label.bin" "$src" ) > "$log" 2>&1; then
    tail -40 "$log" | sed -e 's/^/   | /'
    echo "FAIL: $label did not build against the installed package (full log: $log)" >&2
    return 1
  fi
  grep -Fq "$pkg/vortex" "$log" || {
    echo "FAIL: $label never read $pkg (nothing resolved from the installed package)" >&2
    return 1
  }
  if grep -Fq "$root/$srcdir/vortex" "$log"; then
    echo "FAIL: $label read $root/$srcdir -- the checkout, not the install" >&2
    return 1
  fi
  if grep -q 'vortex: Warning' "$log"; then
    grep 'vortex: Warning' "$log" | sed -e 's/^/   | /'
    echo "FAIL: $label fell back from pkg-config (see the warning above)" >&2
    return 1
  fi
  local out linked
  out="$(run_clean "$consumer/$label.bin" "$work/cert.pem" "$work/key.pem" 2>&1)" || {
    printf '%s\n' "$out" | sed -e 's/^/   | /'
    echo "FAIL: $label did not run without a library path set" >&2; return 1; }
  printf '%s\n' "$out" | sed -e 's/^/   | /'
  linked="$(printf '%s\n' "$out" | sed -n 's/^linked=//p')"
  [ -n "$linked" ] && [ $((16#$linked)) -ge $((16#30500000)) ] || {
    echo "FAIL: $label linked OpenSSL 0x${linked:-?}, want >= 3.5" >&2; return 1; }
  grep -qx 'status=200' <<<"$out" &&
    grep -qx 'body=hello from vortex' <<<"$out" || {
    echo "FAIL: $label did not serve its HTTPS request" >&2; return 1; }
  one_openssl "$consumer/$label.bin" "$label"
}

# Run with the loader's search-path variables unset: a consumer has to find its
# libraries from what its own binary records.
run_clean() {
  env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u DYLD_FALLBACK_LIBRARY_PATH "$@"
}

# vortex links OpenSSL and so does ngtcp2's crypto library, which vortex hands
# its SSL objects to: both must be the same libssl, or the process carries two
# OpenSSLs and QUIC TLS state crosses between them.
one_openssl() {   # one_openssl <binary> <label>
  local bin="$1" label="$2"
  if [ "$os" = Darwin ]; then
    local trace libs n
    # dyld prints "dyld[pid]: <uuid> /path" per image it maps. The variable is
    # an argument to env, not a prefix of it: SIP strips DYLD_* from the
    # environment of a protected binary such as /usr/bin/env.
    trace="$(run_clean DYLD_PRINT_LIBRARIES=1 "$bin" "$work/cert.pem" "$work/key.pem" 2>&1 >/dev/null || true)"
    # Recent dyld lists every library of a prebuilt shared-cache closure, Apple's
    # LibreSSL (/usr/lib/libssl.48.dylib) among them even for an empty C
    # program, then reports the unused ones as "move loaded to delayed: <leaf>".
    # Those were never initialized or bound, so they do not count. No pipe into
    # `grep -q`: it stops at the match, and with pipefail a printf that is still
    # writing then fails the pipeline, as if there had been none.
    libs="$(printf '%s\n' "$trace" | grep -oE '/[^ ]*/libssl\.[0-9.]*dylib$' | sort -u |
            while IFS= read -r lib; do
              grep -Fq "move loaded to delayed: ${lib##*/}" <<<"$trace" ||
                printf '%s\n' "$lib"
            done)"
    n="$(printf '%s\n' "$libs" | grep -c . || true)"
    if [ "$n" -ne 1 ]; then
      echo "FAIL: $label mapped $n libssl images, want exactly 1:" >&2
      printf '%s\n' "$libs" | sed -e 's/^/   | /' >&2
      return 1
    fi
    echo "   ok: one libssl image ($libs)"
  else
    local got want n
    n="$(run_clean ldd "$bin" | grep -c '^[[:space:]]*libssl\.so' || true)"
    [ "$n" -eq 1 ] || {
      run_clean ldd "$bin" | grep 'libssl' | sed -e 's/^/   | /' >&2
      echo "FAIL: $label resolves $n libssl sonames, want exactly 1" >&2; return 1; }
    want="$(cd "$(pkg-config --variable=libdir libssl)" && pwd -P)"
    got="$(run_clean ldd "$bin" | sed -n 's@^[[:space:]]*libssl\.so[^ ]* => \(/[^ ]*\) .*@\1@p' | head -1)"
    [ -n "$got" ] || { echo "FAIL: $label: ldd resolves no libssl" >&2; return 1; }
    got="$(cd "$(dirname "$got")" && pwd -P)"
    if [ "$got" != "$want" ]; then
      echo "FAIL: $label resolves libssl from $got, want pkg-config's $want" >&2
      return 1
    fi
    echo "   ok: libssl resolves from $got without LD_LIBRARY_PATH"
  fi
}

echo "== compiling consumers against the installed package =="
build sync vortex ""
build async vortex/asyncdispatch "{.async.}"
if [ "$chronos" -eq 1 ]; then
  ( cd "$work" && nimble install -y chronos --nimbleDir:"$nb" ${nimbin:+--useSystemNim --nim:"$nimbin"} ) >/dev/null 2>&1 || true
  ls -d "$nb"/pkgs2/chronos-* >/dev/null 2>&1 || {
    echo "FAIL: --chronos: could not install chronos into $nb" >&2; exit 1; }
  build chronos vortex/chronos "{.async.}"
else
  echo "-- chronos: skipped (pass --chronos to install chronos and build it)"
fi

echo "== packaging check: every consumer built, linked one OpenSSL >= 3.5 and served HTTPS =="
