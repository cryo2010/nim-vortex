---
description: "The Response object: buffered, streamed, JSON and file responses."
---

# Responses

The `Response` object paired with each request is the write half: use it to send
the reply. Copying it into workers or async callbacks is free, and sending
through a dead connection is a safe no-op.

```nim
proc handler(req: Request, res: Response) =
  case req.path
  of "/":       res.send(Http200, "hi")
  of "/old":    res.redirect("/new", permanent = true)
  of "/login":
    res.send(Http200, %*{},   # {} body -> application/json automatically
             @[setCookie("sid", newSession(), maxAge = 3600)])
  else:         res.send(Http404, "not found")
```

## JSON

For JSON, `req.json` parses the body (cached per request; `{}` on an empty body,
raises `JsonParsingError` on malformed input) and `res.send(code, json)` replies
with `application/json`. Convert a Table/object with `%`/`%*`. vortex re-exports
`std/json`, so `JsonNode`, `%`, `%*`, and `parseJson` come with `import vortex`
(no separate import needed):

```nim
proc create(req: Request, res: Response) =
  let name = req.json{"name"}.getStr
  res.send(Http201, %*{"id": 1, "name": name})
```

## Header helpers

Two helpers build header pairs to pass in `res.send`'s `headers`:
`securityHeaders(...)` (OWASP baseline, see [Security](/guide/security)) and
`setCookie(...)` (see [Cookies](/guide/cookies)).

Header fields can be built from user input or relayed from an upstream: wherever
you pass one (`send`, `sendHead`, `res.headers`, trailers, early hints, a
content type), it cannot end its line or stand for another, on any protocol. A
control character in a value, line breaks included, becomes a space, and spaces at
the ends are dropped. A field is left out if its name is not a valid one (empty, or
with a space, a colon or a control character) or belongs to the server:
`Content-Length` (pass `contentLength` to `sendHead`), `Transfer-Encoding`,
`Connection`, `Keep-Alive`, `Proxy-Connection`, `Upgrade` and `TE`.

## Reference

### Buffered responses

| Member | Type | Description |
|--------|------|-------------|
| `res.send(code, body = "", headers = [])` | `void` | queue a buffered response (compressed when eligible). While a streamed response is open (`sendHead` without `finish`) that one is cut instead, and `onError` told. `Content-Type` defaults to `text/plain` unless present in `headers` (which wins). `headers` may be a JSON object (`%*{...}`); also `res.send(code)` and `int`-code overloads |
| `res.send(code, json: JsonNode, headers = [])` | `void` | send `json` stringified; `Content-Type` defaults to `application/json` |
| `res.send(code, body: T, headers = [])` | `void` | send any `%`-able value as JSON (object, `ref object`, string-keyed `Table`, `seq`, `enum`, `Option`, or a named tuple): `res.send(Http200, user)`, `res.send(Http200, (ok: true, n: 3))`. `Content-Type` defaults to `application/json` |
| `res.redirect(location, permanent = false, preserveMethod = false, extraHeaders = [])` | `void` | 302 (default) / 301 (`permanent`), or 307 / 308 (`preserveMethod`, keeping the method + body; use for a redirected POST/PUT/PATCH) |
| `req.serveContent(res, body, contentType = "application/octet-stream", etag = "", lastModified = none(Time), cacheControl = "")` | `void` | serve an in-memory body with conditional requests (If-Match / If-Unmodified-Since → 412, If-None-Match / If-Modified-Since → 304, If-Range) and byte ranges (206, `multipart/byteranges`, 416); the `http.ServeContent` analog |
| `res.sendFile(path, opts = staticOptions())` | `void` | send one file (see [Static files](/guide/static-files)). It has the response from the call on: later calls on `res` do nothing, but for `res.abort()` |

### Headers and interim responses

| Member | Type | Description |
|--------|------|-------------|
| `res.headers` | `var ResponseHeaders` | response headers to send with the eventual `send`: `res.headers["X-Request-Id"] = id`, `res.headers.add("Set-Cookie", c)`. `[]=` overwrites by name, `add` keeps duplicates. The `send` call's own `headers` win per name. Set it from middleware or a handler; loop-thread only (see [Middleware](/guide/middleware#response-headers)) |
| `res.informational(code, headers = [])` | `void` | send a 1xx response ahead of the final one (repeatable; loop-thread only). HTTP/1.1 + h2; a no-op over h3 and for an HTTP/1.0 client |
| `res.earlyHints(links, headers = [])` | `void` | 103 Early Hints with `Link` headers (RFC 8297) so the client can preload/preconnect while the handler works |
| `res.setPriority(urgency, incremental = false)` | `void` | RFC 9218 scheduling override for this response over HTTP/2: lower `urgency` (0..7, default 3) is served first; `incremental = true` interleaves with same-urgency streams, `false` delivers it sequentially. Beats the client's `Priority` header / `PRIORITY_UPDATE`. No-op over h1 and h3; loop-thread only |

### Streamed responses

| Member | Type | Description |
|--------|------|-------------|
| `res.stream(code = Http200, contentType, headers = []): body` | `template` | block form of a streamed response |
| `res.sendHead(code, contentType = "", headers = [], contentLength = -1)` | `void` | begin a streamed response (see [Download](/guide/streaming#download)) |
| `res.write(data)` | `bool` | append a streamed chunk (sync); `false` signals backpressure, a dead connection, or an (unsupported) call from off the loop thread |
| `await res.write(chunk)` | `Future[void]` | append a chunk and await the drain (async adapter); fails with `RequestGoneError` once the client has left |
| `res.finish()` | `void` | end a streamed response cleanly (emits `res.trailers`, if any) |
| `res.abort()` | `void` | truncate a streamed response (error mid-body, or a client too slow to wait for), or a `res.sendFile` from the call on |
| `res.trailers[name] = v` | `void` | set a response *trailer* emitted after the streamed body: the chunked trailer section on h1, a trailing `HEADERS` frame on h2 and h3. Same shape as `res.headers`; set before `res.finish` |
| `res.onDrain(cb)` | `void` | fire `cb` once (one-shot) when the streamed-response write backlog has drained (rule per protocol under [Download](/guide/streaming#download)). Register after a `false` write or at any other time, before or after `sendHead`; it never fires inside the registration call, but can fire inside a later `res.write` on the same response. Re-registering from `cb` without writing fires it again on every loop pass while drained (a setImmediate). On an HTTP/2 `HEAD` response a registration after `sendHead` is dropped |
| `res.drained()` | `Future[void]` | awaitable drain (async adapter); safe after any write, not only one that returned `false`. Completes at once when nothing is queued, or on the next loop pass if the response has had its share of this one; on HTTP/2 it can complete with `bufferedAmount > 0` (under the mark) |
| `res.bufferedAmount` | `int` | bytes queued but not yet written to the socket; loop-thread only (0 from another thread) |

### Server-Sent Events

| Member | Type | Description |
|--------|------|-------------|
| `res.sse(headers = [], retry = 0)` | `SseStream` | begin a Server-Sent Events stream (see [SSE](/guide/server-sent-events)) |
| `res.withSse(s, headers = [], retry = 0): body` | `macro` | block form of an SSE stream; `headers`/`retry` forward to `res.sse` (pass them by name) |
