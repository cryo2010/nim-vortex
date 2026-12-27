---
description: "What vortex is and what it supports."
---

# Introduction

vortex is a fast HTTP/1.1-3 server for Nim, with TLS, streaming, SSE and WebSockets.

```nim
import vortex/asyncdispatch

proc report(req: Request, res: Response) {.async.} =
  let user = await loadUser(req.param("id"))   # async work on the loop
  let data = req.blocking(user):   # move `user` to the worker pool, suspend here
    buildReport(user)              # blocking / CPU work is safe here; result moves back
  res.send(Http200, data)          # object/JSON body -> application/json automatically

var app = newVortex()
app.get("/report/:id", report)
app.serve(8080)
```

Ready to try it? [Install vortex](/guide/installation), then follow the [quick start](/guide/quick-start).

## Features

- **HTTP/1.1**: keep-alive, request pipelining, chunked bodies, and
  `100-continue`.
- **HTTP/2**: over TLS (ALPN) and h2c prior knowledge; h2spec-clean, with
  rapid-reset and framing-flood defenses.
- **HTTP/3 over QUIC**: on ngtcp2 + nghttp3 (with OpenSSL >= 3.5 as ngtcp2's
  crypto backend), with automatic `Alt-Svc` advertisement so clients upgrade.
- **WebSockets** (RFC 6455) over `ws://`/`wss://`, and over HTTP/2 (RFC 8441)
  and HTTP/3 (RFC 9220) via Extended CONNECT, with the same handler API.
- **TLS**: certs from files, memory, or PKCS#12; SNI, mTLS client certs, OCSP
  stapling, configurable version range and ciphers, and hot `reloadTls`.
- **Streaming** requests and responses with end-to-end flow control and
  backpressure, on all three protocols.
- **Server-Sent Events** over the same streaming primitives.
- **Compression**: gzip / brotli / zstd responses and gzip / brotli / zstd request
  decompression, negotiated per request (opt-in build flags).
- **Routing** with `:name` params, `*name` and `*` wildcards, plus composable
  middleware.
- **Static file serving** with conditional requests, byte ranges, streamed
  large files, and traversal safety.
- **Worker pool** (`req.blocking:`) backed by a worker pool for sync
  DB drivers, file IO, and CPU work.
- **Dual-stack**: binds IPv4 and IPv6 by default, with graceful fallback.
- **PROXY protocol** (v1/v2) and `X-Forwarded-For` support for the real client
  address behind a load balancer.
- **Security-minded**: threat-model-driven defenses plus `securityHeaders` and
  hardened `setCookie` helpers (see [Security](/guide/security)).

## Thanks

- [httpbeast](https://github.com/dom96/httpbeast) proved the
  architecture this server is built on: one event loop per thread over
  `SO_REUSEPORT` listeners with handlers running inline. This package is
  in many ways a from-scratch continuation of that design with the
  protocol gaps (chunked bodies, HTTP/2, HTTP/3) filled in.
- [mummy](https://github.com/guzba/mummy) made the case that blocking
  handler code deserves first-class support instead of async coloring;
  its worker-pool design directly shaped `blocking:`.
