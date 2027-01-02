---
description: "WebSockets over HTTP/1.1, HTTP/2 and HTTP/3 with one handler API."
---

# WebSockets

A handler detects the upgrade and calls `req.acceptWebSocket()`; set `onMessage`
/ `onClose` callbacks that run on the loop thread (they may capture locals).
`ws.send` / `ws.close` are non-blocking and safe to call from any thread, so you
can push to a socket from a worker or a timer (once the connection, or the whole
server, is gone they do nothing):

```nim
proc handler(req: Request, res: Response) =
  if req.isWebSocketUpgrade:
    let ws = req.acceptWebSocket()
    ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) =
      ws.send(data, kind)                 # echo
    ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) =
      discard
  else:
    res.send(Http200, "…", %*{"Content-Type": "text/html"})

var app = newVortex()
app.get("/", handler)
app.serve(8080)
```

The event loop calls `onClose`, once, and never inside a `ws.send`, a `ws.close` or
another call of yours. So a loop over your clients may send to each, though `onClose`
takes the client that has gone off that list, or takes a lock that you hold meanwhile.
`ws.isAlive` is false as soon as the WebSocket is closing or gone, by either side.

## Subprotocols

To negotiate a subprotocol, pass your supported list (preference order) to
`req.acceptWebSocket(["chat", "json"])`; the first the client also offered is
echoed and readable via `ws.subprotocol` ("" if none).

`ws.send` sends text by default, which must be valid UTF-8. That is not checked: a
browser ends the connection with 1007 on text that is not, and gets the same message
again if it reconnects and resumes. JSON does not help, as `std/json` passes invalid
bytes on. Check data from elsewhere where it comes in, or send it as `WsKind.Binary`.

Read JSON that a client sent with `parseClientJson(msg)`. Unlike `parseJson`,
it refuses all that is not JSON as RFC 8259 has it (comments, `01`, a comma behind the
last element, text that is not UTF-8), and an object whose keys were picked to collide
in a hash table, which take seconds to read.

## Blocking and async work

For blocking work in response to a message (a sync DB query, file IO), use
`ws.blocking:` to run it on the same worker pool that backs the HTTP `blocking:`.
The message is passed in as `msg` (the body cannot capture locals); reply with
`ws.send`:

```nim
ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) =
  ws.blocking(data):
    let rows = db.getAllRows(sql"…")    # blocking is safe here
    ws.send($rows)
```

Like the HTTP `blocking:`, the WebSocket is pinned while the body runs, so
messages from one socket are handled one at a time and in order; different
sockets still run in parallel. For genuinely async drivers, import an async
adapter and use `ws.doAsync:` to `await` on the loop thread (an uncaught
exception closes the socket with 1011):

```nim
import vortex/asyncdispatch   # (or vortex/chronos)

ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) =
  ws.doAsync:
    let user = await db.getUser(data)   # loop keeps serving during the await
    ws.send(user.toJson)
```

## Message loop

For an `await`-per-message flow instead of the two callbacks, the async adapter
gives `ws.messages(msg): body`, a loop over incoming messages (sugar over
`await ws.receive()`). Write a plain `{.async.}` handler and register it with
`router.ws` (a raised exception closes the socket with `1011`, whereas
`router.get` would answer with an HTTP 500):

```nim
import vortex/asyncdispatch   # (or vortex/chronos)

proc chat(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg):                    # runs per message until the peer closes
    let user = await db.getUser(msg)   # await mid-stream; loop keeps serving
    ws.send(user.toJson)

router.ws("/chat", chat)
```

An async handler may await something between `acceptWebSocket` and its first
`ws.messages`, `ws.receive` or `ws.onMessage = ...`, say to look up a token. Messages
that arrive meanwhile are kept for it, up to `maxWsReceiveQueue` bytes, past which the
client is held up, and for 30 seconds. After that, or once the handler has returned
without asking for any, they are dropped, so a handler that only sends needs to do
nothing about them. They are dropped as well while no async handler of the WebSocket
runs, so a sync handler sets `onMessage` before it returns; and behind a `ws.messages`
loop that was left with `break`.

## Routing the handshake

`router.ws` registers both spellings of the handshake for the path: the HTTP/1.1
`GET` with `Upgrade: websocket`, and the Extended CONNECT (`:protocol
websocket`) that an h2 or h3 client sends instead, so one call serves every
transport. The path therefore lists `CONNECT` in the `Allow` header of a 405 or
an automatic `OPTIONS`. Both legs are screened before the handler, so a request
that is not a handshake never reaches it: one that asked for a WebSocket but
offered no supported `Sec-WebSocket-Version` gets a `426 Upgrade Required` with
`Sec-WebSocket-Version: 13` (RFC 6455 4.2.2(4), which RFC 8441 keeps for h2 and
h3), and one that never asked at all (an HTTP/1.1 proxy-style `CONNECT`, a
plain `GET` or `HEAD`) gets a 400. Over h2 and h3 a client normally leaves a
CONNECT stream open, so when the request side is still open the refusal is
followed by `RST_STREAM(NO_ERROR)` (h2) or `STOP_SENDING(H3_NO_ERROR)` (h3)
telling it to stop sending, as for any response that completes before its
request does; a client that already ended the stream gets the refusal alone.

### Registering by hand

Because `ws` registers the `CONNECT` leg itself, an app that used to add it by
hand beside `ws` (the pre-`ws` workaround) must drop that `addRoute`: the
duplicate raises `RouteConflictError` at startup, like any other duplicate
route. If you register a WebSocket route by hand instead of using `ws`, wrap the
handler with `wsToHandler` and not `toHandler`, and do the screening yourself:
`acceptWebSocket` refuses a non-handshake (the handle comes back dead) but sends
no response, because the response is yours to send:

```nim
proc chatLeg(req: Request, res: Response) {.async.} =
  if req.isWebSocketUpgrade:
    await chat(req, res)
  elif req.isWebSocketIntent:
    # It asked for a WebSocket, but the version is missing or unsupported.
    res.send(Http426, "426 Upgrade Required",
             %*{"Sec-WebSocket-Version": "13"})
  else:
    res.send(Http400, "400 Bad Request")      # not a handshake at all

router.addRoute(HttpConnect, "/chat", wsToHandler(chatLeg))
```

## Backpressure

When you push faster than a peer can read, `ws.send` parks the overflow in the
write buffer: `ws.bufferedAmount` reports that backlog (bytes) and `ws.onDrain`
fires when it empties, so you can throttle a producer and resume from the drain.
Any thread may read `ws.bufferedAmount`, and it counts what other threads have
sent from the moment `ws.send` returns, so a publisher on its own thread can skip
or disconnect the slow ones itself.

```nim
proc pump(ws: WebSocket) {.gcsafe.} =
  while ws.isAlive and hasMore():
    ws.send(next())
    if ws.bufferedAmount > 1024 * 1024:   # behind: go on once it is sent
      ws.onDrain = pump
      return
  ws.onDrain = nil
```

This also lets the other connections of the event loop have their turn when the client
reads so fast that nothing is ever left to send. A WebSocket that has kept the loop
busy for its share of the time, about 2 ms, sees `ws.bufferedAmount` count what it
sends from then on, and `ws.onDrain` fires on the next pass. The messages go out all
the same, and they do not count towards `maxWsSendBacklog`. The turn lasts until the
mark is reached, so choose a low one if each message takes long to make. `ws.onDrain`
is never called inside a `ws.send`, but by the loop afterwards. An application that
drops slow clients should measure them once per pass of the loop, say in a timer, and
not in the middle of a long burst to one of them.

A client that falls more than `maxWsSendBacklog` bytes behind (64 MiB by default,
0 for no limit) is dropped: `onClose` gets code 1006 with a reason that names the
setting, and what was queued is freed. There is no close frame, as it would have to
wait behind bytes the client does not take; on HTTP/2 and HTTP/3 only that stream
is reset. If the client's close frame came first, `onClose` gets the client's code
instead, and messages from before it that were not handled yet are dropped. Set the limit to what one slow client may cost you, but above the largest
message or burst you send at once. On HTTP/3 it also bounds what the client has not
acknowledged, which has to be kept: at twice the setting, or 16 MiB over it if that is
more, the client is dropped too. The pings of a client that is behind get one
answer, to the latest of them.

`ws.close` waits for the client to read what is queued, however slowly it does. To end
a WebSocket without waiting, call `ws.abort()`, on its own or some time after
`ws.close`: the rest is dropped, and `onClose` gets code 1006. Any thread may. If the
client's close frame came first, `onClose` gets the client's code instead.

In the other direction, `ws.messages` and `ws.receive` hold at most
`maxWsReceiveQueue` bytes of messages (1 MiB, 0 for no limit) for a handler that is
behind. Then the server stops reading that WebSocket, which holds the client up,
and goes on once half of them are taken. With callbacks, or a queue of your own, do
the same with `ws.pauseReading()` and `ws.resumeReading()` on the loop thread. While
reading is paused:

- `ws.send` and `ws.close` work, and other WebSockets on the connection go on;
- the client's pings and its close wait their turn behind its messages, and there is
  no keepalive, so a client that leaves may go unnoticed until reading resumes: do
  not leave a WebSocket paused for good.

## Protocol details

Works over `ws://` and, with a cert, `wss://`. Fragmented messages are
reassembled (bounded by `maxWsMessageSize`), ping/pong and the close handshake
are handled for you, and received text is validated as UTF-8. After `wsPingInterval`
seconds without a byte from the client the server pings, and closes the WebSocket with
1011 if no reply arrives within `wsPongTimeout` (set `wsPingInterval = 0` to disable). A client that
is slow to read what was sent before the ping has that time from when it got there. Over
HTTP/2 and HTTP/3 a close frame the peer will not take is also given up on after
`wsPongTimeout`, and `onClose` reports 1006. A large response on the same
connection does not hold up a WebSocket of the same urgency. No other idle
timeout applies to an accepted WebSocket, on any protocol. A graceful
shutdown closes every WebSocket with 1001 (going away), after a running
`ws.blocking:` body has replied (messages buffered behind it are not started);
like any close the server starts, it does not
wait for the peer's close frame, so `onClose` reports 1006. When a client closes a
WebSocket, or ends its side, what it sent before is handled first and answered, and our
close frame goes out behind the answers: those of a `ws.messages` loop, of a
`ws.blocking:` body, and of a `ws.doAsync:` body begun for a message. `onClose` comes
after the last message, but does not wait for such `ws.doAsync:` bodies: they go on
sending after it, and `ws.onDrain` goes on being called for them. It is called once
more when the WebSocket is gone and an async body of it still runs, so that none waits
for it for ever.
`ws.isAlive` is false as soon as the client has closed, so do
not ask it before you answer; it is for a body that goes on for as long as the client
is there. An async handler that gets no further for `wsPongTimeout` seconds (at least
1) is not waited for, and nor is a task you start in another way, as with `asyncCheck`:
what they send later is dropped. A handler that calls `ws.receive` itself is done with a
message once it asks for the next one, or returns. A close without a
code is reported as 1005, and `ws.close(1005)` sends one. Building
with `-d:wsDeflate` (links zlib) adds permessage-deflate (RFC 7692) message
compression, negotiated automatically.

## Over HTTP/2 and HTTP/3

The same handler API also serves WebSockets over **HTTP/2 (RFC 8441)** and
**HTTP/3 (RFC 9220)** via Extended CONNECT (`:protocol websocket`), multiplexed
with ordinary requests on the connection. `isWebSocketUpgrade` /
`acceptWebSocket` transparently handle all three transports, so the same
`onMessage` / `ws.send` / `ws.blocking:` / permessage-deflate code works over h1,
h2, and h3. With a single handler (no router) there is nothing to register and
all three arrive at it; on a router, `router.ws` registers both legs, while a
plain sync handler needs the CONNECT leg added by hand beside its `get`
(`app.addRoute(HttpConnect, "/chat", handler)`) and must then screen the request
itself, since nothing else does: a handler reached on either leg answers a
request that is not a handshake rather than calling `acceptWebSocket`, exactly
as the hand-registered example above does. WebSocket behavior is validated
against the
[Autobahn|Testsuite](https://github.com/crossbario/autobahn-testsuite)
(`nimble autobahn`); h2 and h3 WebSockets are covered by `nimble h2spec`-adjacent
suites and `nimble h3websocket` (aioquic).
