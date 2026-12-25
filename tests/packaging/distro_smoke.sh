#!/bin/sh
# Distro smoke test: does a fresh Linux machine build and run a vortex TLS
# server with nothing but its distro's packages? Run as root inside a stock
# image, with the checkout mounted read-only:
#
#   docker run --rm -v "$PWD:/vortex:ro" fedora:43 sh /vortex/tests/packaging/distro_smoke.sh
#   docker run --rm -v "$PWD:/vortex:ro" debian:13 sh /vortex/tests/packaging/distro_smoke.sh --h3-from-source
#
# It installs a C/C++ toolchain, pkg-config, OpenSSL >= 3.5 and the HTTP/3 stack
# (ngtcp2 with its OpenSSL crypto library, nghttp3), builds Nim from the release
# tarball (distro Nim packages lag vortex's floor), then compiles a consumer of
# each native entry from a directory outside the checkout, so no config of this
# repo is read: only what vortex's own sources configure applies, as for anyone
# who `nimble add`s it. Each consumer runs with LD_LIBRARY_PATH unset, must link
# OpenSSL >= 3.5, must resolve exactly one libssl (vortex and ngtcp2's crypto
# library on the same OpenSSL), and must serve one HTTPS request (curl, run by
# the program against itself).
#
#   --h3-from-source  for a distro whose ngtcp2 package has no OpenSSL crypto
#                     library (Debian, Alpine): build nghttp3 and ngtcp2 into
#                     /opt/h3, a prefix the loader does not search, and hand it
#                     to the build only through PKG_CONFIG_PATH. The run then
#                     proves the binary finds it through its recorded rpath.
set -eu

from_source=0
for arg in "$@"; do
  case "$arg" in
    --h3-from-source) from_source=1 ;;
    *) echo "usage: distro_smoke.sh [--h3-from-source]" >&2; exit 2 ;;
  esac
done

nim_version="2.2.10"
# The nim-lang/nightlies build of the commit tagged v2.2.10. On GitHub like all
# else here, so an outage of nim-lang.org does not fail the run.
nim_url="https://github.com/nim-lang/nightlies/releases/download/2026-04-24-version-2-2-bfeb3146d1638b39f69007a4ae5a23e23ae4e5ef/nim-$nim_version.tar.xz"
nim_sha256="7957b7ed004206bcf10bcc4f3b4744153878e62f2431552a9a8e9d3f40e8d5d5"
nimcrypto_version="v0.7.3"
nghttp3_version="v1.20.0"   # conformance/h3load/deps.Dockerfile's pins
ngtcp2_version="v1.27.0"
root="${VORTEX_ROOT:-/vortex}"
work="$(mktemp -d)"
. /etc/os-release
echo "== $PRETTY_NAME ($(uname -m)) =="

case "$ID" in
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    pkgs="gcc g++ libc6-dev make curl xz-utils git ca-certificates pkg-config openssl libssl-dev"
    if [ "$from_source" -eq 1 ]; then
      pkgs="$pkgs autoconf automake libtool"
    else
      pkgs="$pkgs libngtcp2-dev libngtcp2-crypto-ossl-dev libnghttp3-dev"
    fi
    # shellcheck disable=SC2086
    apt-get install -y -qq --no-install-recommends $pkgs >/dev/null ;;
  fedora)
    pkgs="gcc gcc-c++ make curl xz git ca-certificates pkgconf-pkg-config openssl openssl-devel"
    if [ "$from_source" -eq 1 ]; then
      pkgs="$pkgs autoconf automake libtool"
    else
      pkgs="$pkgs ngtcp2-crypto-ossl-devel libnghttp3-devel"
    fi
    # shellcheck disable=SC2086
    dnf install -y -q $pkgs >/dev/null 2>&1 ;;
  arch)
    pacman -Syu --noconfirm --needed --disable-sandbox gcc make curl xz git \
      pkgconf openssl libngtcp2 libnghttp3 >/dev/null ;;
  alpine)
    apk add -q gcc g++ musl-dev make curl xz git ca-certificates pkgconf openssl \
      openssl-dev autoconf automake libtool linux-headers ;;
  *) echo "FAIL: no package recipe for $ID" >&2; exit 1 ;;
esac
echo "-- OpenSSL $(pkg-config --modversion libssl)"

if [ "$from_source" -eq 1 ]; then
  prefix=/opt/h3
  echo "-- building nghttp3 $nghttp3_version and ngtcp2 $ngtcp2_version into $prefix"
  for repo in nghttp3:$nghttp3_version ngtcp2:$ngtcp2_version; do
    name="${repo%%:*}"; tag="${repo#*:}"
    git -c advice.detachedHead=false clone -q --depth 1 -b "$tag" \
      "https://github.com/ngtcp2/$name" "$work/$name"
    ( cd "$work/$name" && git submodule update -q --init --depth 1 &&
      autoreconf -i >/dev/null 2>&1 &&
      PKG_CONFIG_PATH="$prefix/lib/pkgconfig" ./configure -q --prefix="$prefix" \
        --enable-lib-only $( [ "$name" = ngtcp2 ] && echo --with-openssl ) &&
      make -s -j"$(nproc)" >/dev/null 2>&1 && make -s install >/dev/null 2>&1 ) \
      > "$work/$name.log" 2>&1 || {
        tail -30 "$work/$name.log"; echo "FAIL: $name did not build" >&2; exit 1; }
  done
  # Debian's multiarch layout can put the libraries under lib/<triplet>.
  for d in "$prefix"/lib/pkgconfig "$prefix"/lib/*/pkgconfig "$prefix"/lib64/pkgconfig; do
    [ -d "$d" ] && PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+$PKG_CONFIG_PATH:}$d"
  done
  export PKG_CONFIG_PATH
fi
pkg-config --exists libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl || {
  echo "FAIL: pkg-config cannot see ngtcp2 + its OpenSSL crypto library + nghttp3" >&2
  exit 1; }
echo "-- ngtcp2 $(pkg-config --modversion libngtcp2), nghttp3 $(pkg-config --modversion libnghttp3)"

echo "-- building Nim $nim_version from the release tarball"
curl -fsSL --retry 3 -o "$work/nim.tar.xz" "$nim_url"
echo "$nim_sha256  $work/nim.tar.xz" | sha256sum -c - >/dev/null
tar -xJf "$work/nim.tar.xz" -C "$work"
( cd "$work/nim-$nim_version" && sh build.sh >"$work/nim-build.log" 2>&1 ) || {
  tail -30 "$work/nim-build.log"; echo "FAIL: Nim did not build" >&2; exit 1; }
PATH="$work/nim-$nim_version/bin:$PATH"
nim --version | head -1
git -c advice.detachedHead=false clone -q --depth 1 -b "$nimcrypto_version" \
  https://github.com/cheatfate/nimcrypto "$work/nimcrypto"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" >/dev/null 2>&1

consumer="$work/consumer"
mkdir -p "$consumer"
cat > "$consumer/app.nim" <<'NIM'
when defined(vortexEntryAsync):
  import vortex/asyncdispatch
else:
  import vortex
import std/[nativesockets, os, osproc, strutils]
proc OpenSSL_version_num(): culong {.importc, cdecl.}  # the libssl vortex links

when defined(vortexEntryAsync):
  proc hello(req: Request, res: Response) {.async.} =
    res.send(Http200, "hello from vortex")
else:
  proc hello(req: Request, res: Response) =
    res.send(Http200, "hello from vortex")

let app = newVortex(hello, initVortexConfig(certFile = paramStr(1),
                                            keyFile = paramStr(2), numThreads = 1))
app.start(0, "127.0.0.1")
echo "linked=", toHex(OpenSSL_version_num().int64, 8)
let (body, code) = execCmdEx("curl -sk -m 10 -w '\\nstatus=%{http_code}' " &
                             "https://127.0.0.1:" & $app.port & "/")
echo "body=", body.strip()
echo "curl=", code
app.close()
NIM

build() {   # build <label> [nim flags...]
  label="$1"; shift
  echo "-- $label"
  ( cd "$consumer" && nim c --hints:off --mm:orc --threads:on \
      --path:"$root/src" --path:"$work/nimcrypto" \
      --nimcache:"$work/cache/$label" "$@" -o:"$consumer/$label" app.nim ) \
      >"$work/$label.log" 2>&1 || {
    tail -30 "$work/$label.log"; echo "FAIL: $label did not build" >&2; exit 1; }
  if grep -q 'vortex: Warning' "$work/$label.log"; then
    grep 'vortex: Warning' "$work/$label.log"
    echo "FAIL: $label fell back from pkg-config" >&2; exit 1
  fi
  out="$(env -u LD_LIBRARY_PATH "$consumer/$label" "$work/cert.pem" "$work/key.pem" 2>&1)" || {
    code=$?
    printf '%s\n' "$out" | sed -e 's/^/   | /'
    echo "FAIL: $label exited $code" >&2
    exit 1
  }
  printf '%s\n' "$out" | sed -e 's/^/   | /'
  linked="$(printf '%s\n' "$out" | sed -n 's/^linked=//p')"
  [ -n "$linked" ] && [ "$((0x$linked))" -ge "$((0x30500000))" ] || {
    echo "FAIL: $label linked OpenSSL 0x${linked:-?}, want >= 3.5" >&2; exit 1; }
  n="$(env -u LD_LIBRARY_PATH ldd "$consumer/$label" | grep -c '^[[:space:]]*libssl\.so' || true)"
  [ "$n" -eq 1 ] || {
    env -u LD_LIBRARY_PATH ldd "$consumer/$label" | grep libssl
    echo "FAIL: $label resolves $n libssl sonames, want exactly 1" >&2; exit 1; }
  printf '%s\n' "$out" | grep -qx 'status=200' &&
    printf '%s\n' "$out" | grep -qx 'body=hello from vortex' || {
    echo "FAIL: $label did not serve its HTTPS request" >&2; exit 1; }
  if [ "$from_source" -eq 1 ]; then
    # The h3 stack must come from the prefix, found through the binary's own
    # RUNPATH: nothing else (no ldconfig entry, no LD_LIBRARY_PATH) points there.
    env -u LD_LIBRARY_PATH ldd "$consumer/$label" | grep -q "libngtcp2_crypto_ossl.* => $prefix/" || {
      env -u LD_LIBRARY_PATH ldd "$consumer/$label" | sed -e 's/^/   | /'
      echo "FAIL: $label does not resolve ngtcp2 from $prefix" >&2; exit 1; }
  fi
  echo "   ok"
}

build sync
build async -d:vortexEntryAsync

echo "== $PRETTY_NAME: ok =="
