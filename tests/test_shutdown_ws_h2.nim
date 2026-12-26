## Graceful shutdown of HTTP/2 WebSockets (#437): each open one is sent a single
## 1001 (going away) close frame, as over HTTP/1.1 (test_shutdown_ws), ordinary
## requests on the connection still finish, and the server exits when all that is
## done rather than after shutdownGrace. HTTP/3 has the same cases, driven by
## aioquic, in conformance/h3websocket.

import std/[unittest, atomics, httpcore, monotimes, net, os, times]
import vortex/[settings, server]   # not `request`: its (sync) blocking macro
import vortex/asyncdispatch        # would clash with the adapter's
import vortex/http2/frames
import ./h2client
import ./helper
import ./wsclient

const
  opText = 0x1
  opClose = 0x8
  opPing = 0x9
  goingAway = "\x03\xe9going away"          # 1001
  longGrace = 60                            # never the reason a test ends
  prompt = 30                               # generous: slow CI, sanitizers

var
  closes: Atomic[int]                       # onClose deliveries
  lastCode: Atomic[int]
  pushing: Atomic[bool]
  peerWs {.threadvar.}: seq[WebSocket]      # the loop thread's open WebSockets

proc pusher(ws: WebSocket) {.thread.} =
  while pushing.load: ws.send("push")       # off-loop sends through the outbox

var pushThread: Thread[WebSocket]

proc handler(req: Request, res: Response) {.async.} =
  case req.path
  of "/slow":
    await sleepAsync(1200)
    res.send(Http200, "slow done")
    return
  of "/worker":
    let done = req.blocking():
      sleep(1200)
      "worker done"
    res.send(Http200, done)
    return
  of "/longworker":
    let done = req.blocking():
      sleep(4000)
      "worker done"
    res.send(Http200, done)
    return
  of "/late": await sleepAsync(1200)
  else: discard
  let path = req.path
  let ws = req.acceptWebSocket()
  if path == "/meddle": {.gcsafe.}: peerWs.add ws
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    case data
    of "work":
      ws.blocking(data):
        sleep(1200)
        ws.send("worked")
    of "overrun":
      ws.blocking(data):
        sleep(4000)
        ws.send("too late")
    of "push":
      pushing.store true
      {.gcsafe.}: createThread(pushThread, pusher, ws)
    else: ws.send(data)
  ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    discard closes.fetchAdd(1)
    lastCode.store int(code)
    if path == "/raise": raise newException(ValueError, "onClose raised")
    if path == "/meddle":
      # Everything a callback might reasonably do to the others, and to itself.
      {.gcsafe.}:
        for other in peerWs:
          other.send("a peer left")
          other.close(1000)
        ws.send("after close")
        ws.close(1000)

proc startServer(grace: int): Vortex =
  closes.store 0
  lastCode.store 0
  newVortex(handler, initVortexConfig(numThreads = 1, workerThreads = 1,
                                      shutdownGrace = grace,
                                      shutdownHardTimeout = 60)).start(0)

proc collect(c: var H2TestConn, into: var seq[Frame],
             done: proc(fr: seq[Frame]): bool = nil) =
  ## Read until `done`, or the server closes the connection.
  while done == nil or not done(into):
    let before = into.len
    into.add c.readFrames(10_000, until = proc(fr: seq[Frame]): bool = fr.len > 0)
    if into.len == before: break

proc ws(frames: seq[Frame], sid: uint32): seq[WsFrame] =
  var bytes = ""
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: bytes.add f.payload
  parseFrames(bytes)[0]

proc ended(frames: seq[Frame], sid: uint32): bool =
  for f in frames:
    if f.streamId == sid and (f.flags and flagEndStream) != 0 and
        f.typ in {uint8(ftData), uint8(ftHeaders)}: return true

proc body(frames: seq[Frame], sid: uint32): string =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

proc get(c: var H2TestConn, sid: uint32, path: string) =
  var f = ""
  f.addRequest(sid, [(":method", "GET"), (":path", path), (":scheme", "http"),
                     (":authority", "x")])
  c.sendRaw(f)

proc connectWs(c: var H2TestConn, sid: uint32, path: string) =
  ## An Extended CONNECT whose answer is not waited for.
  var f = ""
  f.addExtendedConnect(sid, [(":method", "CONNECT"), (":protocol", "websocket"),
    (":scheme", "http"), (":path", path), (":authority", "x"),
    ("sec-websocket-version", "13")])
  c.sendRaw(f)

template checkGoingAway(frames: seq[Frame], sid: uint32) =
  ## Exactly one close frame, 1001, the last thing on the stream, then its end.
  let got = frames.ws(sid)
  check got.len > 0
  if got.len > 0:
    check got[^1].op == opClose
    check got[^1].payload == goingAway
    for m in got[0 ..< got.high]: check m.op != opClose
  check frames.ended(sid)

proc ends(frames: seq[Frame], sid: uint32): int =
  for f in frames:
    if f.streamId == sid and f.typ == uint8(ftData) and
        (f.flags and flagEndStream) != 0: inc result

template checkPromptExit(srv: Vortex, c: var H2TestConn, started: MonoTime) =
  check c.sock.waitForClose()               # EOF, not only silence
  c.close()
  srv.waitFor()
  check getMonoTime() - started < initDuration(seconds = prompt)

suite "graceful shutdown: HTTP/2 WebSockets (#437)":
  test "every open WebSocket gets one 1001, and the server exits promptly":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    for sid in [1'u32, 3, 5]: check c.extendedConnect(sid, "/ws") == "200"
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    for sid in [1'u32, 3, 5]:
      checkGoingAway(frames, sid)
      check frames.ws(sid).len == 1
    check frames[^1].typ == uint8(ftGoaway)
    checkPromptExit(srv, c, t0)
    check closes.load == 3
    # As over HTTP/1.1: the server does not wait for the peer's close frame, so
    # the application is told that none came.
    check lastCode.load == 1006

  test "an async request on the connection completes after the 1001":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.get(3, "/slow")
    c.sendData(1, buildFrame(opText, "sync"))     # its echo: 3 is dispatched too
    check c.streamData(1, firstWsFrame).len > 0
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    check frames.body(3) == "slow done"
    check frames.ended(3)
    checkPromptExit(srv, c, t0)

  test "a connection pinned by a blocking request gets its 1001 and GOAWAY after":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.get(3, "/worker")
    sleep(400)                                    # let it reach the worker
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    check frames.body(3) == "worker done"
    check frames.count(ftGoaway) == 2             # the notice was still owed
    checkPromptExit(srv, c, t0)

  test "nor does it lose the 1001 when the request outlasts the grace period":
    let srv = startServer(1)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.get(3, "/longworker")
    sleep(400)
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    c.close()
    srv.waitFor()

  test "what the peer still sends after the close costs its other requests nothing":
    # Each such frame used to draw a RST_STREAM and a charge to
    # maxControlFrames, ending in GOAWAY(ENHANCE_YOUR_CALM).
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.get(3, "/slow")
    sleep(300)
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames, proc(fr: seq[Frame]): bool = fr.ended(1))
    var late = ""
    for _ in 0 ..< 3000: late.addData(1, buildFrame(opText, "m"))
    late.addData(1, buildFrame(opClose, "\x03\xe9"), endStream = true)
    check c.rawSend(late)
    c.collect(frames)
    checkGoingAway(frames, 1)
    check frames.body(3) == "slow done"
    check frames.count(ftRstStream) == 0
    for g in frames.goaways: check g.err == 0
    checkPromptExit(srv, c, t0)

  test "an onClose that raises ends its stream once, and holds nothing up":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/raise") == "200"
    check c.extendedConnect(3, "/ws") == "200"
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    for sid in [1'u32, 3]:
      checkGoingAway(frames, sid)
      check frames.ends(sid) == 1
    checkPromptExit(srv, c, t0)
    check closes.load == 2

  test "an ordinary request alone does not hold the drain to its grace either":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    c.get(1, "/slow")
    sleep(300)
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    check frames.body(1) == "slow done"
    checkPromptExit(srv, c, t0)

  test "a handshake accepted after the drain began is closed with 1001 too":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    c.connectWs(1, "/late")
    sleep(300)
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    check frames.hasResponse(1)
    checkGoingAway(frames, 1)
    checkPromptExit(srv, c, t0)

  test "a running ws.blocking body replies before the close, and none starts after":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    check c.extendedConnect(3, "/ws") == "200"
    # The second message is behind the first when the drain begins: not started.
    c.sendData(1, buildFrame(opText, "work") & buildFrame(opText, "work"))
    sleep(400)
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    checkGoingAway(frames, 3)
    let got = frames.ws(1)
    check got.len == 2 and got[0].payload == "worked"
    checkPromptExit(srv, c, t0)

  test "a ws.blocking body outlasting the grace period does not cost the 1001":
    let srv = startServer(1)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.sendData(1, buildFrame(opText, "overrun"))
    sleep(400)
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    check frames.ws(1).len == 1
    c.close()
    # The connection is gone but the body still runs and sends through its handle:
    # the loop has to outlive it (a use-after-free under ASan otherwise).
    srv.waitFor()

  test "a close behind a shut flow-control window goes out once credit arrives":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    c.sendRaw(block: (var w = ""; w.addSettingFrame(setInitialWindowSize, 0); w))
    check c.extendedConnect(1, "/ws") == "200"
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames, proc(fr: seq[Frame]): bool = fr.count(ftGoaway) > 0)
    frames.add c.readFrames(700)                  # several drain sweeps, no close
    check frames.count(ftData) == 0
    c.sendRaw(block: (var w = ""; w.addWindowUpdate(1, 1 shl 16); w))
    c.collect(frames)
    checkGoingAway(frames, 1)
    check frames.ws(1).len == 1
    checkPromptExit(srv, c, t0)

  test "a peer that never takes the close is bounded by the grace period":
    let srv = startServer(1)
    var c = newH2TestConn(srv.port)
    c.sendRaw(block: (var w = ""; w.addSettingFrame(setInitialWindowSize, 0); w))
    check c.extendedConnect(1, "/ws") == "200"
    let t0 = getMonoTime()
    srv.requestShutdown()
    var frames: seq[Frame]
    c.collect(frames)
    check frames.count(ftData) == 0
    check frames.count(ftGoaway) == 2
    checkPromptExit(srv, c, t0)
    check closes.load == 1

  test "an onClose that sends on, and closes, other WebSockets":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    var d = newH2TestConn(srv.port)
    for sid in [1'u32, 3, 5]:
      check c.extendedConnect(sid, "/meddle") == "200"
      check d.extendedConnect(sid, "/meddle") == "200"
    let t0 = getMonoTime()
    srv.requestShutdown()
    for conn in [addr c, addr d]:
      var frames: seq[Frame]
      conn[].collect(frames)
      for sid in [1'u32, 3, 5]:
        # Which code a stream gets depends on whether a peer's onClose reached it
        # first; that it gets one close, last, does not.
        let got = frames.ws(sid)
        check got.len > 0 and got[^1].op == opClose
        var n = 0
        for m in got:
          if m.op == opClose: inc n
        check n == 1
        check frames.ended(sid)
      check conn[].sock.waitForClose()
      conn[].close()
    srv.waitFor()
    check getMonoTime() - t0 < initDuration(seconds = prompt)
    check closes.load == 6

  test "off-loop sends racing the close never follow it":
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    var w = ""
    w.addSettingFrame(setInitialWindowSize, 0x7fffffff)
    w.addWindowUpdate(0, 0x7fffffff - 65535)
    c.sendRaw(w)
    check c.extendedConnect(1, "/ws") == "200"
    c.sendData(1, buildFrame(opText, "push"))
    check c.streamData(1, firstWsFrame).len > 0
    srv.requestShutdown()
    var frames: seq[Frame]
    var tail = c.readFrames(20_000, until = proc(fr: seq[Frame]): bool =
      fr.ended(1))
    pushing.store false
    joinThread(pushThread)                        # before the server's memory goes
    frames.add tail
    check frames.ended(1)
    # streamData kept what came before; the stream's last bytes are the close.
    check frames.body(1).len >= goingAway.len
    check frames.body(1)[^goingAway.len .. ^1] == goingAway
    c.close()
    srv.waitFor()

  test "a peer still sending when the drain begins gets its 1001":
    # Its bytes are unread when the connection closes. A plain close() answers
    # that with a RST, which drops whatever of our output is still unsent.
    let srv = startServer(longGrace)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    srv.requestShutdown()
    var sent = true
    let ping = block: (var f = ""; f.addData(1, buildFrame(opPing, "x")); f)
    for _ in 0 ..< 200:
      if sent: sent = c.rawSend(ping)
      sleep(1)
    check sent                                    # half-closed, never reset
    var frames: seq[Frame]
    c.collect(frames)
    checkGoingAway(frames, 1)
    c.close()
    srv.waitFor()

echo "server shut down cleanly"
