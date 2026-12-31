---
description: "Sending event streams with res.sse and res.withSse."
---

# Server-Sent Events

`res.sse` opens a `text/event-stream` response over the streaming primitives, so
it inherits chunked/streamed framing and backpressure. It needs no router and no
`streamRoute` predicate (SSE is outbound-only), so it works from any handler:

```nim
proc events(req: Request, res: Response) =
  let s = res.sse(retry = 3000)               # sends the SSE headers
  discard s.send("hi", event = "greet", id = req.lastEventId())
  discard s.comment("keepalive")              # heartbeat; clients ignore it
  s.close()
```

`s.send` emits one event (multi-line `data` splits into multiple `data:` fields;
`event`/`id`/`retry` are optional) and returns `false` under write backpressure;
`s.comment` sends a heartbeat; `s.bufferedAmount` / `s.onDrain` (and
`await s.response.drained()` with an adapter) expose backpressure; `s.alive`
reports client disconnect; `s.close` ends it (`s.abort` truncates). Like the
rest of the streaming surface these are loop-thread only: read from another
thread, `s.alive` is false and `s.bufferedAmount` is 0, and `s.send` /
`s.comment` assert rather than return the `false` a producer would read as
backpressure (with assertions off, `-d:danger` or `--assertions:off`, they do
nothing and return `false`). To send from another thread, a broadcaster's say, hand
the payload to the stream's loop: `s.loop.post(data, task)`, see
[Work on an event loop](/guide/lifecycle#work-on-an-event-loop).
`req.lastEventId` gives the `Last-Event-ID` a client echoes on reconnect.

`s.onDisconnect` tells you when the client goes away, without a write to find it
out. Use it to unsubscribe, and close the stream:

```nim
let s = res.sse()
subscribers.add s
s.onDisconnect(proc (s: SseStream) {.gcsafe.} =
  subscribers.remove s
  s.close())
```

Without the `s.close()` an HTTP/1.1 connection stays open, as nothing writes to the
stream any more (see [Heartbeats](#heartbeats)). The callback runs once, on the loop
thread, and not after your own `s.close` or `s.abort`.
See `req.onDisconnect` in [Requests](/guide/requests#when-the-client-leaves) for the rules.

Over HTTP/2 and HTTP/3 the events take turns with the other responses of the connection,
a download for example. Over HTTP/3 they wait for its end if the client asked for both at
urgency 0, the highest.

## Heartbeats

Send a heartbeat on a stream that can go quiet, every 15 to 30 seconds say. Over
HTTP/1.1 a client that closes its connection normally looks the same as one that
has only finished sending and still reads, so an idle stream stays open, with
`s.alive` true, until the next write finds the client gone. No timeout ends it
either: `writeTimeout` runs only while output is waiting.

## Shutdown

A graceful shutdown cuts a stream that is still open when `shutdownGrace` is up. How
to end the streams cleanly when it begins is in
[Server lifecycle](/guide/lifecycle#open-event-streams-at-shutdown).

## Payload encoding

An empty `data` is emitted as two empty `data:` fields, so a payload-free event
still dispatches: a client appends an LF per `data:` field and strips one
trailing LF before dispatch, so a single empty field would leave the data buffer
empty and EventSource discards such an event without firing a listener. The
listener sees `event.data == "\n"`.

Line breaks in `data` belong to the wire format: a CRLF, an LF or a bare CR ends
a `data:` field and the client rebuilds each one as a single LF. There is no
escape for a literal CR, so `s.send("a\r\nb")` is delivered as `"a\nb"`. Encode
the payload (base64, or JSON, which escapes a CR) when it has to survive byte
for byte.

`id`, `event` and a comment's text are single-line field values, so CR, LF and
NUL are stripped from each before it goes on the wire: none of the three can be
escaped there, and a client that finds a NUL in an `id` ignores that field
outright instead of resuming from it. That means an `id` does not round-trip
byte for byte (`"abc\0def"` comes back as `req.lastEventId == "abcdef"`), so
encode it the same way as `data` when it must. `data` itself is not stripped
of NUL: a client appends it to the payload. Nor is it checked to be UTF-8, which the
format requires: a client reads U+FFFD in place of each invalid byte. An `id` left empty by that stripping (`"\r\n"`,
`"\0"`) emits no `id:` field at all, because an empty `id:` means "reset
`Last-Event-ID`" to a client and the caller asked for no such thing. Since the
default `id = ""` already means "no `id` field", an explicit reset is not
expressible through this API.

## Block form

`res.withSse(s): body` is a block form that closes, after a `return` too (or aborts on
exception), for you:

```nim
res.withSse(s):
  for row in report: discard s.send(row.toJson, event = "row", id = $row.id)
```

`res.sse`'s arguments pass through it, by name, so the block form is no less
capable than the handle constructor:

```nim
res.withSse(s, headers = [("X-Stream", "report")], retry = 3000):
  for row in report: discard s.send(row.toJson, event = "row", id = $row.id)
```

## Proxies

The response sets `Cache-Control: no-cache, no-transform` and
`X-Accel-Buffering: no` so intermediary proxies don't buffer or transform the
stream.
