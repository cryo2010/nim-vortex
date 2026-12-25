---
description: "Streaming uploads and downloads with backpressure on HTTP/1.1, HTTP/2 and HTTP/3."
---

# Streaming

Stream when a body is too large to buffer whole (large downloads, live feeds,
proxying) or when it should be consumed as it arrives (large uploads). Streaming
is **loop-thread only**: call it from the handler or an async/onDrain callback,
not from inside `req.blocking:` (a worker), where it does nothing.

## Upload

To consume a large upload without buffering it whole, register the route with
`streaming = true`. Its handler is dispatched at headers-complete and reads the
body incrementally via `req.onBody`:

```nim
proc upload(req: Request, res: Response) =
  req.onBody proc(chunk: openArray[char], last: bool) =
    sink(chunk)                     # write to disk, hash, proxy, ...
    if last: res.send(Http200, "ok")

var app = newVortex()
app.post("/upload", upload, streaming = true)
app.serve(8080)                     # serve wires the streaming predicate for you
```

(If you build the server by hand instead of `app.serve`, pass
`router.streamPredicate` to `newVortex` so the loop dispatches streaming routes
early.)

The `req.stream` template is the inbound mirror of `res.stream`: its block runs
per chunk. If the block raises, a streamed response already in progress is
aborted, but a request that has not been answered stays unanswered, so catch
errors in the block and send a status yourself:

```nim
req.stream(chunk, last):        # sync: `last` marks the final chunk
  sink(chunk)
  if last: res.send(Http200, "ok")
```

With an async adapter the pull-loop form drops `last` and **auto-acks with an
empty `200`** on a clean exit, unless the handler responded from inside the
block (a `res.send(Http201, id)`/4xx *inside* wins), or the block raises (then
`500`, never `200`):

```nim
proc upload(req: Request, res: Response) {.async.} =
  req.stream(chunk):
    await save(chunk)            # -> empty 200 on success

app.post("/upload", upload, streaming = true)
```

A plain sync handler does not need the router: `vortex/streaming` builds the same
`streamRoute` predicate directly (`streamPaths(...)`, `streamAll()`,
`streamWhen(pred)`), passed as
`newVortex(handler, streamRoute = streamPaths("/upload"))`. The async
`req.read()` / `req.stream(chunk)` forms do need a router route registered with
`streaming = true`: anywhere else they see an empty body, and `req.stream(chunk)`
then acknowledges the upload with an empty `200`.

Streaming works on HTTP/1.1 (Content-Length and chunked), HTTP/2, and HTTP/3 (`last` is true on
the final chunk). Ordinary routes are unchanged and still get `req.body`; the
`streamRoute` predicate is only consulted when set, so a server with no streaming
routes keeps the buffered fast path at zero cost.

### Flow control

Consumption drives **flow control**: with the async adapters, `await req.read()`
pulls the body chunk by chunk, deferring the HTTP/2 `WINDOW_UPDATE` / HTTP/3
stream reads until a chunk is read, so a slow consumer throttles the sender end
to end. In a plain synchronous `onBody` handler this is automatic;
`req.onBody(cb, manualAck = true)` + `req.ackBody(n)` expose the same control
directly.

## Download

The recommended way to stream a response is the `res.stream` template: it opens
the body with `sendHead` on entry and ends it with `finish` on a clean exit (or
`abort`, a visible truncation, if the block raises). With an async adapter,
`await res.write` writes each chunk and awaits the drain, so backpressure is
handled for you:

```nim
proc download(req: Request, res: Response) {.async.} =
  res.stream(Http200, "text/csv"):
    for chunk in source: await res.write(chunk)   # backpressure handled per chunk
```

The same block works synchronously (`discard res.write(...)` inside it).
`res.stream` also takes lighter forms: `res.stream(contentType): ...` and
`res.stream(): ...`, which defaults to `application/octet-stream` (pass a
`text/*` type to keep compression on).

### Backpressure

`res.write` returns `false` once the unsent backlog reaches
`respHighWater` (64 KiB). `await res.write` awaits the drain for you; a sync
producer that outruns a slow client should instead pause and resume from
`res.onDrain` (`res.bufferedAmount` reports the current backlog).

A single chunk larger than the high-water mark is accepted whole: `write` never
takes part of a chunk and never refuses one, so the backlog can overshoot the
mark by up to one chunk. The verdict is then taken on what is left when the
call returns, not on what the chunk added: `write` returns `false` only if the
stream's backlog or the connection's write buffer is *still* at or above the
mark at that point. A fast peer can absorb a whole 1 MiB chunk inside the call
and get `true` back, which is the common case on HTTP/2 with a wide peer
window. When it does return `false`, `onDrain` fires once both the stream
backlog and the connection write buffer are under the mark again. A drain wait
registered without a preceding `false` (`await res.drained()` after every
write, or a `res.onDrain` from a timer) is fine too. On HTTP/2 it fires when
a socket drain or `WINDOW_UPDATE` leaves both caps under the mark, as after a
`false`, or on the next loop pass if nothing is queued at all; on HTTP/1.1 once
the write buffer is empty, and on HTTP/3 once the stream's unsent backlog is
empty. `drained()` completes at once when nothing is queued. So a
flush-before-finish loop (`while res.bufferedAmount > 0: await res.drained()`)
can take several turns on HTTP/2, one per drain event, and simply parks while
the peer reads nothing. Chunk size is
purely a memory / callback trade-off (a 1 MiB chunk retains more per stream
and earns fewer drain callbacks than a 64 KiB one), and no chunk size can
stall the stream.

`false` is not exclusively backpressure: a dead connection and a call from off
the loop thread also return it. Streaming is loop-thread only (the handler, an
async continuation, an `onDrain` callback, a loop timer), so check `req.isAlive`
to tell a gone client from a full backlog, and never write from a `blocking:`
worker or a thread of your own.

### Producing chunks over time

When chunks are produced over time rather than
in one straight-line block (from a timer, a worker-pool completion, an upstream
you are proxying, or an `onDrain` resume), drive the stream directly: `sendHead`
to open it, `write` per chunk, and `finish` when done. The response outlives the
handler, which is why file serving and SSE are built on these primitives:

```nim
proc handler(req: Request, res: Response) =
  res.sendHead(Http200)   # status + headers, no Content-Length
  discard res.write("first chunk\n")
  discard res.write("second chunk\n")
  res.finish()                          # terminate the body
```

`sendHead` uses `Transfer-Encoding: chunked` on HTTP/1.1 and open DATA frames on
HTTP/2 and HTTP/3 (identical framing across all three); pass `contentLength` for
a length-delimited body instead (as file serving does), and `finish` emits
any `res.trailers` on all three. On a mid-stream error call `res.abort()` rather than `finish`:
HTTP/1.1 closes the connection before the terminating chunk, HTTP/2 and HTTP/3
reset the stream, so the client sees the transfer was cut short.

A body that declared a `contentLength` and then ends at a different length is
treated as that same truncation, whichever way `finish` was reached: the server
closes the connection (HTTP/1.1) or resets the stream (HTTP/2, HTTP/3) instead of
terminating the body cleanly at a length the head already contradicted.
