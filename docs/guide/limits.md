---
description: "Default bounds on headers, bodies, streams and frames, and what happens when they are exceeded."
---

# Request size limits

Inbound requests are bounded so a malformed or hostile client can't exhaust
memory. Each limit is a `VortexConfig` field with a default and a specific
rejection when exceeded, and the handler never runs for a rejected request:

| Field | Default | Enforcement |
|-------|---------|-------------|
| `maxHeaderSize` | 16 KiB | request line + headers combined; `431` when exceeded (also bounds the URI/path) |
| `maxHeaderCount` | 100 | number of header fields; `431` when exceeded (HTTP/1; HTTP/2 and HTTP/3 bound the decoded header list by size) |
| `maxBodySize` | 8 MiB | request body (post-decompression); `413` when exceeded |
| `maxWsMessageSize` | 1 MiB | largest inbound WebSocket message; close `1009` over it |
| `initialBufferSize` | 8 KiB | per-connection read/write buffer starting size (grows as needed) |
| `maxConcurrentStreams` | 256 | open HTTP/2 or HTTP/3 streams per connection |
| `maxResetStreams` | 512 | HTTP/2 peer resets before `GOAWAY` (rapid-reset defense) |
| `maxControlFrames` | 1000 | HTTP/2 PING/SETTINGS/etc. between stream progress (flood defense) |
| `h2StreamWindow` | 1 MiB | HTTP/2 per-stream receive window (`SETTINGS_INITIAL_WINDOW_SIZE`); upload flow control; larger raises upload throughput on higher-latency links |
| `h2ConnWindow` | 1 MiB | HTTP/2 per-connection receive window; caps total un-consumed upload buffer across all streams (≥ `h2StreamWindow`) |
| `h3StreamWindow` | 1 MiB | HTTP/3 (QUIC) per-stream receive window for request bodies (the h3 analog of `h2StreamWindow`) |
| `h3ConnWindow` | 4 MiB | HTTP/3 (QUIC) per-connection receive window; aggregate flow-control limit across streams (≥ `h3StreamWindow`) |

```nim
app.serve(8080, config = initVortexConfig(
  maxBodySize = 64 * 1024 * 1024,     # allow 64 MiB uploads
  maxHeaderSize = 32 * 1024))
```

To accept a large upload without buffering it whole (so `maxBodySize` isn't the
constraint), stream it instead; see [Upload](/guide/streaming#upload).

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
