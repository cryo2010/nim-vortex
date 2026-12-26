# Observability

Without a hook these cost nothing: no per-request record is kept.

## Every request: `onComplete`

`onComplete` is called once for every request, when it is over:

```nim
let config = initVortexConfig(
  onComplete = proc (info: RequestInfo) {.gcsafe.} =
    log.write info.remoteAddress, " ", info.httpMethod, " ", info.path, " ",
      info.route, " ", info.status, " ", info.bytesSent, " ",
      info.duration.inMilliseconds, "ms ", info.protocol, " ", info.outcome, " ",
      info.header("traceparent")
)
```

It covers the requests vortex answers itself: a parser 4xx, a 404 or 405, a shed
503, a timeout. The access log and the metrics therefore agree with what clients
saw. A request that ends without a response has `status` 0.

| `RequestInfo` | |
| --- | --- |
| `httpMethod`, `path`, `query` | as sent; empty when the request line was unreadable |
| `route` | the router pattern that matched, mount prefix included (`/users/:id`). Label metrics with this, not with `path`. A 405 has it; a 404, and a request vortex rejected before routing, has "" |
| `status` | the status sent, or 0 |
| `bytesSent` | response body bytes sent, after compression, without headers or framing |
| `duration` | from the first byte (HTTP/1.1) or the headers (HTTP/2, HTTP/3) to the end |
| `protocol` | `HTTP/1.0`, `HTTP/1.1`, `HTTP/2` or `HTTP/3` as text |
| `outcome` | `Completed`: the whole response was handed to the kernel. `Aborted`: the server ended the request early. `ClientGone`: the client left first |
| `remoteAddress` | as `req.remoteAddress` |
| `headers`, `info.header(name)` | the request headers |

- The hook runs on the request's loop thread, so do not block in it. Several
  loop threads call it at once: guard what they share.
- `info` is a plain value. It may be kept or given to another thread.
- An exception from the hook is logged and dropped.
- An accepted WebSocket is complete with its handshake (status 101, or 200 on
  HTTP/2 and HTTP/3); use `ws.onClose` for the end of the socket.
- A connection that closes before a whole request head arrived is not a request,
  unless vortex answered it. Nor is an HTTP/2 stream refused with
  `REFUSED_STREAM`, which the client may retry.
- Requests still open when the shutdown grace ends are reported before `close`
  returns.
