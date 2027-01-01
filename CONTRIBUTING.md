# Contributing to vortex

Thanks for your interest in vortex. This guide covers the prerequisites
and, in detail, how to run the tests and benchmarks.

## Prerequisites

- **Nim >= 2.2.10** and a C compiler (gcc or clang).
- **OpenSSL >= 3.5** at build and run time for TLS and HTTP/2 over TLS (and as
  ngtcp2's crypto backend for HTTP/3), plus **ngtcp2 + nghttp3** to build HTTP/3.
  Build with `-d:plainHttp`
  for a zero-dependency cleartext build (HTTP/1.1 + h2c) that does not
  link OpenSSL at all.
- The suite builds with `--mm:orc --threads:on -d:ssl`. `tests/config.nims`
  sets those, so `nimble test` needs no extra flags; keep them in mind
  when compiling a single test file by hand.
- **Docker** for the manual conformance and fuzz checks (`nimble redbot`,
  `nimble fuzz`), which package their toolchains in an image. Both also
  have host-only paths (`sh conformance/run.sh`, `bash fuzz/run.sh`) if you
  would rather not use Docker.

vortex is developed and tested on Linux and macOS. Windows is not yet
supported.

## Testing

### Unit and integration tests

```sh
nimble test
```

runs the full default suite with no dependencies beyond `curl` and
OpenSSL:

- RFC-vector unit tests for the HTTP/1.1 parser and the HPACK / QPACK
  codecs.
- Integration suites driven against a live server for HTTP/1.1, HTTP/2
  (via `curl --http2-prior-knowledge`), HTTP/3 (via an HTTP/3-capable
  `curl`, self-skipping when none is present), TLS, the `blocking:`
  worker pool, the router, and the response framing codec.
- Security suites: request-smuggling and integer-overflow parsing checks,
  plus live DoS-defense checks (Rapid Reset, framing floods, decompression
  bombs, slowloris, oversized requests, connection caps).

To run one file, compile it with the same flags the suite uses:

```sh
nim c -r --mm:orc --threads:on -d:ssl -p:src tests/test_http1_parser.nim
```

CI also compiles the zero-dependency variant to keep the OpenSSL-free
path healthy; run it locally with:

```sh
nim c --mm:orc --threads:on -d:plainHttp -o:/tmp/vortex_plain src/vortex.nim
```

### chronos adapter test

The async-adapter suite (`tests/test_adapter.nim`) runs against asyncdispatch
in `nimble test`; the same file rebuilt with `-d:vortexChronos` tests the
chronos backend, kept out of `nimble test` because chronos is an opt-in
dependency rather than a vortex requirement:

```sh
nimble testchronos      # installs chronos, then runs tests/test_adapter.nim -d:vortexChronos
```

### Manual tests

These use external tools and are not part of `nimble test`.

**HTTP/1.1 conformance (REDbot).** The simplest path needs only Docker:

```sh
nimble redbot           # builds an image bundling Nim + REDbot, runs the check
```

It runs [REDbot](https://redbot.org) against a live server and exits
non-zero on any BAD-level finding. On a host with REDbot installed
(`pipx install redbot`) you can skip Docker with `sh conformance/run.sh`.
See [conformance/README.md](conformance/README.md).

**HTTP/2 conformance (h2spec).** Start a TLS server, then point
[h2spec](https://github.com/summerwind/h2spec) at it:

```sh
h2spec -t -k -p <port>
```

vortex passes 145/146 (1 skipped, 0 failed).

**Fuzzing.** If you change code that reads what a client sends, fuzz it. This needs only
Docker:

```sh
nimble fuzz                                                  # every target, a minute each
VORTEX_FUZZ_TARGET=hpack,h2conn VORTEX_FUZZ_SECONDS=600 nimble fuzz
```

The last line of the output is the verdict. `fuzz/README.md` has the targets, the settings, and
what to do with a finding.

### Benchmarks

Benchmark numbers are only meaningful on **Linux**. Linux `SO_REUSEPORT`
balances incoming connections across the per-thread listeners; macOS
delivers them all to a single listener, so multi-thread scaling does not
show up there. `bench/Dockerfile` provides a ready Arch environment.

Build and drive the benchmark server directly:

```sh
nimble benchServer      # builds bench/handlers (TechEmpower-style /plaintext, /json)
./bench/handlers 8080   # serve on a port
sh bench/run.sh         # drive load: wrk / oha / ab, plus h2load for HTTP/2
```

`bench/run.sh` honors `PORT`, `DUR`, and `CONNS` environment variables.

Comparison benchmarks pit vortex against httpbeast, powpow, mummy,
std/asynchttpserver, and chronos. The task requirements install
automatically:

```sh
nimble perf             # HTTP/1.1 throughput comparison table
nimble perf2            # HTTP/2 throughput
nimble h3load           # HTTP/3 throughput (real QUIC client, Docker)
```

`nimble h3load` drives the HTTP/3 server with a real QUIC client (h2load built
with ngtcp2 + nghttp3); see [conformance/h3load](conformance/h3load). There is
no in-process HTTP/3 benchmark -- a hand-rolled QUIC client is client-bound and
under-reports the server.

For representative Linux HTTP/1.1 and HTTP/2 numbers, run them in Docker:

```sh
docker build -f bench/Dockerfile -t vortex-bench .
# x86_64 hosts add: --build-arg BASE=archlinux:latest
docker run --rm vortex-bench                     # HTTP/1.1 comparison table
docker run --rm vortex-bench ./bench/perf_http2  # HTTP/2
```

Emulated or shared environments are noisy: run a benchmark a few times
and compare, rather than trusting a single figure.

## Documentation site

`docs/` holds the [VitePress](https://vitepress.dev) site published at
<https://cryo2010.github.io/nim-vortex/>. It needs Node.js 20 or later:

```sh
cd docs
npm ci
npm run dev                          # live preview while writing
npm run build && npm run preview     # the production build, as deployed
```

The `Docs` workflow builds the site on every PR that touches it (a dead internal
link or `#anchor` fails the build) and deploys it when the change reaches `main`. The guide
pages cover the same ground as the README, so update both when behavior changes.

## Before you open a PR

- `nimble test` passes.
- If you touched TLS, HTTP/2, HTTP/3, or OpenSSL usage, confirm the
  `-d:plainHttp` build still compiles.
- If you changed a defense or a security-relevant setting, update
  [THREAT_MODEL.md](THREAT_MODEL.md) (the analysis) and [HARDENING.md](HARDENING.md)
  (the config guide) to match. To report a vulnerability, see
  [SECURITY.md](SECURITY.md).
- If you touched the HTTP/1.1 response path, `nimble redbot` still comes
  back clean.
- Use semantic branch names and commit messages (for example
  `fix/...`, `feat/...`, `docs/...`).
