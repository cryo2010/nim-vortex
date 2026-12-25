---
description: "Requirements, installing vortex, and installing the OpenSSL, ngtcp2 and nghttp3 TLS stack."
---

# Installation

## Requirements

- **Linux or macOS** host environment. Windows requires running via Docker.
- **Nim >= 2.2.10**.
- **OpenSSL >= 3.5**, **ngtcp2** (with its OpenSSL crypto library,
  `libngtcp2_crypto_ossl`) and **nghttp3** for a TLS build: TLS, HTTP/2 over
  TLS and HTTP/3. A `-d:plainHttp` build needs none of them (see
  [Build flags](/guide/build-flags)). vortex finds them through pkg-config, so
  nothing goes in your own config or environment, and the program runs without
  `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` (see [Installing the TLS
  stack](/guide/installation#installing-the-tls-stack)).
- The chronos adapter additionally needs `chronos >= 4.0.0` in your own project
  (it is never a dependency of a bare `import vortex`).

> [!TIP]
> You can run a `vortex` server on Windows via [Docker](https://www.docker.com/).

## Install vortex

```sh
nimble add https://github.com/cryo2010/nim-vortex
```

`nimble add` needs a `.nimble` file in the current directory (run `nimble init`
first). For a single-file program, use
`nimble install https://github.com/cryo2010/nim-vortex` instead.

To use the `vortex/chronos` server, add `chronos` to your project too:

```sh
nimble add chronos
```

## Installing the TLS stack

| Platform | Command |
|----------|---------|
| macOS (Homebrew) | `brew install libngtcp2 libnghttp3` (pulls in the OpenSSL ngtcp2 is built with) |
| Arch | `pacman -S openssl libngtcp2 libnghttp3 pkgconf` |
| Fedora 43 and later | `dnf install gcc-c++ pkgconf-pkg-config openssl-devel ngtcp2-crypto-ossl-devel libnghttp3-devel` |
| Ubuntu 26.04 | `apt install g++ pkg-config libssl-dev libngtcp2-dev libngtcp2-crypto-ossl-dev libnghttp3-dev` |
| Debian 13, Ubuntu 25.10, Alpine 3.22+ | OpenSSL 3.5 from the distro (`libssl-dev` / `openssl-dev`), then nghttp3 and ngtcp2 from source (below): their ngtcp2 packages ship only the GnuTLS crypto library |
| Older releases (Debian 12, Ubuntu 24.04 and earlier) | OpenSSL 3.5, nghttp3 and ngtcp2 from source (below), or a `-d:plainHttp` build |

vortex compiles and links against the OpenSSL that ngtcp2's crypto library was
built with, so the two always share one libssl. That is OpenSSL 4 on Fedora 45
and on current Homebrew (`libngtcp2` depends on `openssl@4`), and OpenSSL 3.5 or
3.6 elsewhere; the packaging checks in CI serve HTTPS on both, while the full
test suite runs on OpenSSL 3. On macOS vortex reads which OpenSSL that is from
the ngtcp2 library itself, so a Mac with several (a keg-only `openssl@3`
alongside Homebrew's `openssl@4`, or MacPorts) still gets one. No `brew link`
and no pkg-config are required: without pkg-config vortex uses the Homebrew or
MacPorts directories directly.

On Apple Silicon Homebrew installs prebuilt packages. Intel Macs have limited
support: Homebrew compiles these formulae there, OpenSSL included, and CI does
not test them (see [TESTING.md](https://github.com/cryo2010/nim-vortex/blob/main/TESTING.md#packaging-a-users-build)).

### Building from source

Build nghttp3 and ngtcp2 into any prefix, with OpenSSL >= 3.5 visible to pkg-config
(the versions `conformance/h3load/deps.Dockerfile` pins):

```sh
git clone --depth 1 -b v1.20.0 https://github.com/ngtcp2/nghttp3
git clone --depth 1 -b v1.27.0 https://github.com/ngtcp2/ngtcp2
export PKG_CONFIG_PATH=/opt/h3/lib/pkgconfig
(cd nghttp3 && git submodule update --init --depth 1 && autoreconf -i &&
 ./configure --prefix=/opt/h3 --enable-lib-only && make -j && make install)
(cd ngtcp2 && git submodule update --init --depth 1 && autoreconf -i &&
 ./configure --prefix=/opt/h3 --enable-lib-only --with-openssl && make -j && make install)
```

Keep `PKG_CONFIG_PATH` set when you build your program (add OpenSSL's
`lib/pkgconfig` too if it is in its own prefix). A library directory outside the
system's own is recorded in the binary as an rpath, so the program finds
`/opt/h3` at run time with no `LD_LIBRARY_PATH` and no `ldconfig` entry. Build
with `-d:vortexNoOpenSSLRpath` to leave the rpaths out, for instance when you
bundle the libraries yourself.

> [!NOTE]
> A notarized macOS app runs with the hardened runtime, whose library
> validation refuses a Homebrew dylib, so the app would not start. Bundle and
> sign OpenSSL, ngtcp2 and nghttp3 with the app, or add the
> `com.apple.security.cs.disable-library-validation` entitlement.

### Mixing with std/openssl

Nim's own std/openssl (std/net TLS in a `-d:ssl` program) looks for OpenSSL 3,
1.1 or LibreSSL by versioned name, so it finds OpenSSL 4 only through an
unversioned development symlink (`libssl.so` from a `-devel` package on Linux). vortex records the OpenSSL 3 kegs
as rpaths on macOS so that std/openssl prefers Homebrew's `openssl@3` over
Apple's LibreSSL when it is installed. When vortex is on OpenSSL 4 the two are
separate libraries in one process, which is safe: they never share objects.
