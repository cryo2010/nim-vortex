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
    if last:
      if req.bodyComplete:
        commit()
        res.send(Http200, "ok")
      else: discardPartial()        # the client went away partway through

var app = newVortex()
app.post("/upload", upload, streaming = true)
app.serve(8080)                     # serve wires the streaming predicate for you
```

(If you build the server by hand instead of `app.serve`, pass
`router.streamPredicate` to `newVortex` so the loop dispatches streaming routes
early. Without it the handler still works, but runs once the whole body has been
buffered, and its sink gets the body in one call.) A streaming `get` route also
serves `HEAD` as a streaming route.

Register one sink per request. It may be registered late, after an `await` or
from a timer: it is given what has already arrived at once. A second sink
registered partway gets only the rest of the body, and one registered when the
body has already been read, or after the request is gone or answered, gets a
single empty `last` call; `req.bodyComplete` is false in both. Taking over from a
sink that had not acknowledged everything (`req.read`, or `manualAck`) forgives
that debt, so `req.onBody` with an empty body is how to discard the rest.

A handler may answer before the whole body is in (a 403, a 413). The response is
sent at once, the reader ends with `req.bodyComplete` false, and the rest of the
upload is discarded: over HTTP/1.1 the connection then closes, over HTTP/2 and
HTTP/3 only that stream is stopped. To keep an HTTP/1.1 connection alive, read
the body to its end before answering.

**Check `req.bodyComplete` before you store or acknowledge an upload.** The end
of the body is always signalled (`last = true`, or `""` from `req.read()`), so
that a waiting handler is released, and that includes a body that was cut short:
the client disconnected or reset the stream, `bodyTimeout` expired, the framing
was malformed or the declared length did not match, or the server shut down.
`req.bodyComplete` is true only when the body really ended. The answer holds:

- in a sync `onBody` / `req.stream` callback: in every call, the `last` one
  included. Read it there; once the request is gone it reads false.
- in an async handler: until the handler returns, also after the client has gone.
  A body that arrived whole before the disconnect stays true, even while you are
  still draining queued chunks.
- inside `req.blocking:`: the value when the block was dispatched.
- on a buffered route: true, except in a sink that was not given the body (above).

When it cannot know (later than that, or on another thread) it reports false.

The `req.stream` template is the inbound mirror of `res.stream`: its block runs
per chunk. If the block raises, the request is answered `500`, or a streamed
response already in progress is aborted. The block then does not run again for
that request, not even with `last = true`, so release what it holds before the
exception leaves it:

```nim
req.stream(chunk, last):        # sync: `last` marks the final chunk
  sink(chunk)
  if last:
    if req.bodyComplete: res.send(Http200, "ok")
    else: discardPartial()
```

With an async adapter the pull-loop form drops `last` and **auto-acks with an
empty `200`** on a clean exit, by `break` or `return` too, unless the handler
responded from inside the block (a `res.send(Http201, id)`/4xx *inside* wins), or the block raises (then
`500`, never `200`). A truncated body ends the loop without the `200` and without
raising, since a client going away is not a server fault:

```nim
proc upload(req: Request, res: Response) {.async.} =
  req.stream(chunk):
    await save(chunk)            # -> empty 200 on success
  if not req.bodyComplete:       # cut short: no 200 was sent
    await discardPartial()

app.post("/upload", upload, streaming = true)
```

A handler does not need the router: `vortex/streaming` builds the same
`streamRoute` predicate directly (`streamPaths(...)`, `streamAll()`,
`streamWhen(pred)`), passed as
`newVortex(handler, streamRoute = streamPaths("/upload"))`, for a sync or an async
handler. The predicate decides per request: one it does not pick is buffered as
usual, with the body in `req.body`.

A streaming handler runs as soon as the headers are in, so it can refuse an upload
before asking for it: check the token or the declared length, and answer without
reading. Over HTTP/1.1 a client that sent `Expect: 100-continue` gets the
`100 Continue` only from `req.onBody` (or the sync `req.stream`) or from the first
`req.read()` that has to wait, and `bodyTimeout` does not run until then. A
response that streams while it reads (`res.sendHead`, `res.sse`) asks for the body
too: a 2xx status is preceded by the `100 Continue`. Any other status tells the
client not to send it, so a read after that ends at once, with `req.bodyComplete`
false, unless the client had started sending. After a
refusal an HTTP/1.1 connection closes, as the unread body is still in the way;
over HTTP/2 and HTTP/3 only the stream ends.

`req.read()` and `req.stream(chunk)` need a request whose body streams. On a
buffered one, or in a `req.doAsync:` block of a sync handler, `req.read()` fails
with a `ValueError` (a `500` if uncaught) rather than pass for an empty body.

Streaming works on HTTP/1.1 (Content-Length and chunked), HTTP/2, and HTTP/3 (`last` is true on
the final call, which comes once). Ordinary routes are unchanged and still get `req.body`; the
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
the body with `sendHead` on entry and ends it with `finish` on a clean exit, by
`return` too (or
`abort`, a visible truncation, if the block raises). With an async adapter,
`await res.write` writes each chunk and awaits the drain, so backpressure is
handled for you:

```nim
proc download(req: Request, res: Response) {.async.} =
  res.stream(Http200, "text/csv"):
    for chunk in source: await res.write(chunk)   # backpressure handled per chunk
```

Once the client has left, or vortex has ended the response over the handler's head (a
timeout, a shutdown), `await res.write` and `await res.drained()` fail with
`RequestGoneError`. Leave it alone: it unwinds the producer, so each `finally` runs and
nothing goes on reading the source for nobody, and vortex takes it for the ordinary event
it is. Nothing is answered or logged, [`onError`](/guide/observability#exceptions-onerror) does not hear of it,
and `onComplete` reports that the client left. So

- in a `try` around the writes, let it through or stop on it (`except RequestGoneError:
  raise`, before `except CatchableError`), and do not blame the source for it;
- in a producer that you start with chronos's `asyncSpawn`, catch it if you build with
  `--panics:on`, which makes any error that escapes such a task end the process.

The synchronous `res.write` and `s.send` of an event stream raise nothing: they return
`false`, so ask `req.isAlive` or `s.alive`, or await `s.drained()` after a `false`. A
response that you ended yourself (`res.finish`, `res.abort`) is no error either: a later
write does nothing, and `res.ended` is true.

The same block works synchronously (`discard res.write(...)` inside it).
`res.stream` also takes lighter forms: `res.stream(contentType): ...` and
`res.stream(): ...`, which defaults to `application/octet-stream` (pass a
`text/*` type to keep compression on).

### Backpressure

`res.write` returns `false` once the unsent backlog reaches
`respHighWater` (64 KiB), or once the response has kept the event loop busy for its
share of the time, about 2 ms: a client that reads fast never lets a backlog build up,
and other connections of the thread have to get their turn. `await res.write` awaits the drain for you; a sync
producer that outruns a slow client should instead pause and resume from
`res.onDrain` (`res.bufferedAmount` reports the current backlog).

A single chunk larger than the high-water mark is accepted whole: `write` never
takes part of a chunk and never refuses one, so the backlog can overshoot the
mark by up to one chunk. The backlog is then judged by what is left when the
call returns, not by what the chunk added: by whether the stream's backlog or the
connection's write buffer is *still* at or above the mark at that point. A fast peer can absorb a whole 1 MiB chunk inside the call
and get `true` back, which is the common case on HTTP/2 with a wide peer
window. When it does return `false`, `onDrain` fires once both the stream
backlog and the connection write buffer are under the mark again, which may be on
the next pass of the loop. A drain wait
registered without a preceding `false` (`await res.drained()` after every
write, or a `res.onDrain` from a timer) is fine too. On HTTP/2 it fires when
a socket drain or `WINDOW_UPDATE` leaves both caps under the mark, as after a
`false`, or on the next loop pass if nothing is queued at all; on HTTP/3 the same
for the stream's unsent backlog, as the client acknowledges data; on HTTP/1.1 once
the write buffer is empty. `drained()` completes at once when nothing is queued, except that after such a
share of the loop's time it completes on the next pass. So a
flush-before-finish loop (`while res.bufferedAmount > 0: await res.drained()`)
can take several turns on HTTP/2 and HTTP/3, one per drain event, and simply parks while
the peer reads nothing. Chunk size is
purely a memory / callback trade-off (a 1 MiB chunk retains more per stream
and earns fewer drain callbacks than a 64 KiB one), and no chunk size can
stall the stream.

An `onDrain` callback that raises, `s.onDrain` of an SSE stream too, cuts its
response as `res.abort()` does (`500` if it had no head yet), and [`onError`](/guide/observability#exceptions-onerror) hears of the
exception. Other requests of an HTTP/2 or HTTP/3 connection go on.

An `onBody` or `onDrain` callback, or an `onClose` of a WebSocket, may end or write to
another request, whose `onBody` or `onDrain` then runs inside it. Past a fixed depth that one runs after it
instead, so do not poll the async dispatcher (`waitFor`) in a callback until another
was made.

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
reset the stream, so the client sees the transfer was cut short. What a slow client
has not taken by then is dropped, while `finish` waits for it.

Nothing ends the response for you while the client is there, so every path of the
producer has to reach `finish` or `abort`. Over HTTP/1.1 a client that leaves shows only
as one that has closed its sending side, and such a client may still be reading. Its
response goes on while the async handler or a `blocking:` body runs, or `onBody` waits for
the rest of the body. Without these, with a detached task, a timer or an `onDrain` that
writes nothing for example, it is ended once nothing has been written for `writeTimeout`
(30 s by default; 0 = never); a request with no response yet is answered `503`, after
`responseTimeout` if that is longer. Event streams are not ended: a heartbeat finds out
that their client has gone. Over HTTP/2 and HTTP/3 the response ends as soon as the client
closes the connection or resets the stream.

A body that declared a `contentLength` and then ends at a different length is
treated as that same truncation, whichever way `finish` was reached: the server
closes the connection (HTTP/1.1) or resets the stream (HTTP/2, HTTP/3) instead of
terminating the body cleanly at a length the head already contradicted.
