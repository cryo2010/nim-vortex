---
description: "Default bounds on headers, bodies, streams and frames, and what happens when they are exceeded."
---

# Request size limits

Inbound requests are bounded so a malformed or hostile client can't exhaust
memory. Each limit is a `VortexConfig` field with a default and a specific
rejection when exceeded, and the handler never runs for a rejected request:

| Field | Default | Enforcement |
|-------|---------|-------------|
| `maxHeaderSize` | 16 KiB | request line + headers combined. HTTP/1.1 answers `431`, or `414` when the request line alone is too long; HTTP/2 and HTTP/3 reset the request at once, without a status, and keep the connection (HTTP/2 closes it over headers several times the limit). It bounds a trailer section too, by itself, on every protocol. All open requests of one such connection may hold 12 KiB for each of `maxConcurrentStreams` together; one past that is refused, and may be sent again |
| `maxHeaderCount` | 100 | number of header fields; `431` when exceeded (HTTP/1; HTTP/2 and HTTP/3 bound the decoded header list by size) |
| `maxBodySize` | 8 MiB | request body, before and after decompression. Over it, the request is answered `413`, on every protocol. A route can have [its own](#a-body-limit-per-route). The handlers of one HTTP/2 or HTTP/3 connection may hold as much together, 8 MiB by default, before its next request with a body of over 32 KiB, or with one to be decompressed, waits; a larger `h2ConnWindow` / `h3ConnWindow` raises that |
| `maxWsMessageSize` | 1 MiB | largest inbound WebSocket message; close `1009` over it |
| `maxWsSendBacklog` | 64 MiB | unsent bytes one WebSocket may have; a client further behind is dropped (`onClose` 1006); 0 = no limit |
| `maxWsReceiveQueue` | 1 MiB | bytes of messages `ws.messages` holds for a slow handler before the server stops reading that WebSocket; 0 = no limit |
| `initialBufferSize` | 8 KiB | per-connection read/write buffer starting size (grows as needed) |
| `maxConcurrentStreams` | 256 | open HTTP/2 or HTTP/3 streams per connection, and async handlers it may have running (HTTP/1.1 too); past that its next request waits for one to end |
| `maxResetStreams` | 512 | requests an HTTP/2 or HTTP/3 peer may end early over a connection's life before it is closed (rapid-reset defense): by a reset, or by an error or an upload over its limit once the handler has started. Over HTTP/3 a malformed request always counts |
| `maxControlFrames` | 1000 | HTTP/2 PING/SETTINGS/etc. between stream progress (flood defense); a tenth comes back each second |
| `h2StreamWindow` | 1 MiB | HTTP/2 per-stream receive window (`SETTINGS_INITIAL_WINDOW_SIZE`); upload flow control; larger raises upload throughput on higher-latency links |
| `h2ConnWindow` | 1 MiB | HTTP/2 per-connection receive window; caps total un-consumed upload buffer across all streams (≥ `h2StreamWindow`). If larger than `maxBodySize`, also how much of request bodies its handlers may hold |
| `h3StreamWindow` | 1 MiB | HTTP/3 (QUIC) per-stream receive window for request bodies (the h3 analog of `h2StreamWindow`) |
| `h3ConnWindow` | 4 MiB | HTTP/3 (QUIC) per-connection receive window; aggregate flow-control limit across streams (≥ `h3StreamWindow`). If larger than `maxBodySize`, also how much of request bodies its handlers may hold |

```nim
app.serve(8080, config = initVortexConfig(
  maxBodySize = 64 * 1024 * 1024,     # allow 64 MiB uploads
  maxHeaderSize = 32 * 1024))
```

To accept a large upload without buffering it whole, stream it; see
[Upload](/guide/streaming#upload). Streaming bounds memory, but over HTTP/1.1 and HTTP/2 a request
that declares a `Content-Length` above `maxBodySize` is still refused before the
handler runs, while a body of undeclared length has no total limit. Give the
route a limit of its own to admit the one and bound the other.

## A body limit per route

`maxBodySize` on a route replaces the server's setting for it, larger or smaller
(0 takes no body at all):

```nim
app.post("/login", login, maxBodySize = 4 * 1024)
app.put("/files/*path", upload, streaming = true, maxBodySize = 1 shl 31)
```

A request over it gets a `413` over HTTP/1.1, HTTP/2 and HTTP/3 alike, whether its
length was declared or not, and on a streaming route the limit covers the whole
body. A declared length is refused before the handler runs; otherwise the refusal
comes once the limit is passed, and a streaming handler that is already reading
sees the body end with `req.bodyComplete` false. `serve` and `start` on a router
apply it; a server built with `newVortex` needs `router.streamPredicate`, as for
streaming routes.

## Refused connections

Connections refused *before* a request exists (the `maxConnections` cap, a
failed TLS session setup, a selector refusal) cannot be reported in a response,
so they are counted instead:

```nim
let d = srv.acceptDrops()   # total = cap + tls + register
```

`d.acceptSuspend` sits beside that total without being part of it: it counts the
times `accept()` itself failed on fd exhaustion and the listener backed off, so
nothing was accepted and the kernel's backlog waited rather than being dropped.

Each also writes one rate-limited `vortex:` line to stderr saying why. Sample
the counters to tell "the server refused the connection on purpose" from "the
network broke": at the client both look like a bare connect failure. See
[HARDENING.md](https://github.com/cryo2010/nim-vortex/blob/main/HARDENING.md#seeing-the-limits-fire).
