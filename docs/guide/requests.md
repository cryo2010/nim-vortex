---
description: "The Request object: every accessor, grouped by purpose."
---

# Requests

The `Request` object passed into the handler contains the content and metadata related to each request.

```nim
import std/[strutils, tables]

proc handler(req: Request, res: Response) =
  if req.method == HttpGet and req.path.startsWith("/search"):
    let term = req.query.getOrDefault("q")
    let agent = req.header("user-agent")
    echo req.remoteAddress, " ", req.httpVersion, " ", term, " ", agent
    res.send(Http200, "results for " & term)
  else:
    res.send(Http404)
```

## Reference

### Method, URL and parameters

| Member | Type | Description |
|--------|------|-------------|
| `req.method` | `HttpMethod` | request method (`HttpGet`, `HttpPost`, …) |
| `req.path` | `string` | raw request target, query string included; of an absolute-form one (`GET http://a/x?y`) from the path on |
| `req.url` | `Uri` | parsed target; `req.url.path` excludes the query (lazy, cached) |
| `req.routePath` | `string` | the path as the router reads it: no query or empty segments, percent-escapes decoded (`//%61dmin/x/` is `/admin/x`). For a middleware that decides by path (see [Middleware](/guide/middleware)) |
| `req.query` | `Table[string, string]` | decoded query params, last value wins (lazy, cached); `decodeQuery(req.url.query)` of `std/uri` has all, and an empty pair for nothing between two `&` |
| `req.params` | `PathParams` | all router path parameters |
| `req.param(name)` | `string` | one router path parameter; "" if absent |
| `req.httpVersion` | `int` | `1`, `2`, or `3` |

### Headers and cookies

| Member | Type | Description |
|--------|------|-------------|
| `req.headers[name]` | `string` | one header, case-insensitive; "" if absent. `name in req.headers` tests presence; `for (n, v) in req.headers` iterates (pseudo-headers skipped). Read-only view (no allocation) mirroring `res.headers[name]` |
| `req.header(name)` | `string` | alias of `req.headers[name]` |
| `req.trailers[name]` | `string` | one request *trailer* (a field sent after a chunked/streamed body), case-insensitive; "" if absent. `name in req.trailers` and iteration too. Same view shape as `req.headers`; empty until the body has fully arrived. h1/h2/h3 |
| `req.cookies[name]` | `string` | one request cookie, first match; "" if absent. `for v in req.cookies.all(name)` yields every value. Case-sensitive; see [Cookies](/guide/cookies) |
| `req.mediaType` | `string` | Content-Type media type without parameters (`"application/json"`); "" if absent |
| `req.contentLength` | `int` | body length in bytes |
| `req.accepts(offered…)` | `string` | best of `offered` per `Accept` (q-values, `type/*`, `*/*`); "" if none, first offer if no header. Also `req.acceptsLanguage` / `req.acceptsCharset` |
| `req.lastEventId` | `string` | `Last-Event-ID` (SSE reconnect) |

### Body

| Member | Type | Description |
|--------|------|-------------|
| `req.body` | `string` | request body (decompressed if `decompressRequest`) |
| `req.bodyComplete` | `bool` | did the whole body really arrive? Check it before storing or acknowledging a streamed upload: false when the client left or the body was otherwise cut short, and whenever the answer is not known (see [Upload](/guide/streaming#upload)) |
| `req.json` | `JsonNode` | body parsed as JSON, cached per request; empty body is `{}`; raises `JsonParsingError` on malformed input, and on an object whose keys were picked to collide in a hash table |
| `req.form` | `FormFields` | form fields from an `application/x-www-form-urlencoded` body *or* the text parts of `multipart/form-data` (decoded, `+` is a space); indexed like `req.headers`; `[]` is the first value ("" if absent), `in` tests presence, iterate for all (first wins on a repeat). Raises `FormLimitError` for an urlencoded body with over 10,000 fields and one more for every 16 bytes. Empty for other content types; uploaded files are on `req.files` |
| `req.files` | `UploadedFiles` | uploaded files of a `multipart/form-data` body, keyed by form field name; `req.files["avatar"]` is the first `UploadedFile` (`.filename` / `.contentType` / `.content`) and raises `KeyError` if absent (check `"avatar" in req.files` first), with `in` and iteration |

### Client, origin and proxies

| Member | Type | Description |
|--------|------|-------------|
| `req.remoteAddress` | `string` | direct peer IP (real client IP under PROXY protocol) |
| `req.clientIp` | `string` | origin client IP behind a trusted proxy chain; peels only trusted hops (spoof-resistant); the bare address, without a port or brackets; falls back to `req.remoteAddress`. Requires `trustedProxies` |
| `req.forwardedFor` | `seq[string]` | parsed `X-Forwarded-For` chain, client → nearest proxy, over all lines of the header; a client can forge it, `req.clientIp` is what to trust |
| `req.forwardedProto` / `req.forwardedHost` | `string` | client-facing proto / host from `X-Forwarded-Proto` / `-Host`, or from `Forwarded` with `forwardedHeaders = ForwardedHeaders.Forwarded`, only from a trusted proxy; "" otherwise (folded into `req.scheme` / `req.host`) |
| `req.fromTrustedProxy` | `bool` | is the direct peer in `trustedProxies`? (forwarded headers are believed only then) |
| `req.host` | `string` | forwarded host behind a trusted proxy (see `req.forwardedHost`), else `:authority` (h2/h3), or `Host` (h1), which the authority of an absolute-form target replaces |
| `req.scheme` | `string` | `"https"` / `"http"` for the original request; the trusted proxy's forwarded proto if any, else the connection's own scheme (for absolute URLs / redirects behind a TLS terminator) |
| `req.isSecure` | `bool` | arrived over TLS/HTTPS or QUIC; behind a trusted proxy, reflects the forwarded proto (so Secure cookies / HSTS gate correctly after termination) |
| `req.origin` | `string` | `Origin` header |
| `req.originAllowed(allowed, allowMissing = false)` | `bool` | Origin allowlist check (CSWSH defense) |
| `req.clientCertSubject` | `string` | mTLS client-cert subject DN in one-line form, for logs; "" if none |
| `req.clientCert` | `ClientCert` | verified mTLS client certificate: `present`, `subject`, `issuer`, `serial`, `fingerprint` (SHA-256), `san`; parsed at each call |

### Streaming the body

| Member | Type | Description |
|--------|------|-------------|
| `req.onBody(cb, manualAck = false)` | `void` | register an inbound body sink (see [Upload](/guide/streaming#upload)); on HTTP/1.1 it also answers `Expect: 100-continue`, which `req.read()` does when it first has to wait |
| `req.ackBody(n)` | `void` | grant flow-control credit for consumed body bytes (see [Upload](/guide/streaming#upload)) |
| `req.stream(chunk, last): body` | `template` | consume the request body chunk by chunk (see [Upload](/guide/streaming#upload)) |
| `req.read()` | `Future[string]` | pull the next request-body chunk (async adapter; see [Upload](/guide/streaming#upload)) |

### Lifecycle and worker pool

| Member | Type | Description |
|--------|------|-------------|
| `req.isAlive` | `bool` | connection/stream still open; loop-thread only (see [Reading a request off the loop thread](#reading-a-request-off-the-loop-thread)) |
| `req.response` | `Response` | the paired write half |
| `req.blocking(vals…): body` | `macro` | run `body` on the worker pool; named `vals` are moved in and usable by name (see [Blocking work](/guide/handlers#blocking-work)) |
| `req.doAsync: body` | `template` | run an `{.async.}` body on the loop thread (async adapter) |

### WebSocket handshake

| Member | Type | Description |
|--------|------|-------------|
| `req.isWebSocketUpgrade` | `bool` | is this request a WebSocket handshake (see [WebSockets](/guide/websockets)) |
| `req.isWebSocketIntent` | `bool` | did it ask for a WebSocket at all, handshake complete or not (426 vs 400) |
| `req.acceptWebSocket(protocols = [])` | `WebSocket` | complete the WebSocket handshake (see [WebSockets](/guide/websockets)) |

## Reading a request off the loop thread

`req.isAlive` is loop-thread only: it is false from another thread, except
inside `blocking:`, where the connection is pinned.

The other accessors follow the same rule. Off the loop thread and outside the
`blocking:` body that owns the request (a kept handle answered later, or a
thread your application owns) there is no request snapshot to read, so they
return their defaults rather than race the loop:

| Member | Off-loop value |
|--------|----------------|
| `req.header`, `req.path`, `req.body`, `req.param`, `req.clientCertSubject` | `""` |
| `req.clientCert` | empty (`present` is false) |
| `req.contentLength` | `0` |
| `req.method` | `HttpGet` (so the method reads as GET there) |
| `req.isSecure`, `req.isWebSocketUpgrade`, `req.bodyComplete` | `false` |
| `req.url`, `req.query`, `req.params` | empty |
| `req.json` | `{}` |
| `res.responded` | `true` (inside the `blocking:` body, its own `res.responded` reads whether the body has answered yet) |

The calls that write loop-owned state do nothing on any thread but the loop's,
the `blocking:` body included:

- `req.setParams`, `req.onBody`, `req.acceptWebSocket` and
  `req.decodeRequestBody` are no-ops.
- `res.headers` and `res.trailers` hand back a scratch table whose writes are
  discarded. From the `blocking:` body's own `res`, a write asserts when
  assertions are on (the default, `-d:release` included), which fails the body:
  a 500 in the `blocking:` form, a `BlockingDefectError` at the await in the
  awaitable one. With assertions off (`-d:danger` or `--assertions:off`) the
  write is dropped. Pass headers to `send` there instead.

## When the client leaves

`req.onDisconnect` runs a callback once if the request is over before you
answered it, so work can stop that nobody waits for any more:

```nim
proc report(req: Request, res: Response) {.gcsafe.} =
  let job = jobs.start(req.param("id"), res)
  req.onDisconnect(proc (req: Request) {.gcsafe.} =
    jobs.cancel(job)
    res.send(Http503))
```

- It runs when the client disconnects or resets the stream, and when the server
  gives up on the request (a timeout, a body over the limit, the end of the
  shutdown grace).
- It does not run once you ended the request yourself with `send`, `finish`,
  `abort` or an exception, or accepted a WebSocket (use `ws.onClose`).
- It runs on the loop thread, from the event loop and never inside another call
  of yours, and before `config.onComplete` reports the request.
- Register it on the loop thread, before a `blocking:` block rather than in it (it
  asserts). Registered after the client has left, it still runs.
- Over HTTP/1.1 a client that only closed its sending side looks like one that
  left, so the callback runs for it too. It can still be answered, and its
  connection stays open until it is: end the request, in the callback or soon after.
