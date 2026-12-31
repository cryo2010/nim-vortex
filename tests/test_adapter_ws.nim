## `ws.messages` with a handler slower than its client (#431): once
## `maxWsReceiveQueue` bytes wait in it the server stops reading, the client is held
## up, and nothing is lost or locked up, whichever side ends the WebSocket. Built for
## asyncdispatch, and with -d:vortexChronos for chronos. HTTP/3 is in
## conformance/h3websocket.

import std/[unittest, net, os, strutils, atomics, monotimes, times]
from std/posix import SHUT_WR, setsockopt
import vortex/[settings, server, routing]
when defined(vortexChronos):
  import vortex/chronos
  proc nap(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))
  const backend = "chronos"
else:
  import vortex/asyncdispatch
  proc nap(ms: int): Future[void] = sleepAsync(ms)
  const backend = "asyncdispatch"
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
import ./wsclient

const
  total = 30_000                  ## 1 KB each: past any socket buffer
  queue = 64 * 1024

var
  gate: Atomic[bool]              ## the handlers may go on
  got, disorder, ended, held: Atomic[int]

proc handler(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  let path = req.path
  var next = 0
  ws.messages(msg):
    if msg.startsWith("#"):
      if parseInt(msg[1 ..< msg.find(' ')]) != next: discard disorder.fetchAdd(1)
      inc next
      discard got.fetchAdd(1)
    if next == 1:
      discard held.fetchAdd(1)
      while not gate.load: await nap(10)
      if path == "/leave": break
      if path == "/close": ws.close(4000)
    if msg == "echo": ws.send("echo")
  if path == "/leave":
    ws.send("left")
    # Still open: what comes in now is read and dropped, a close answered.
    while ws.isAlive: await nap(20)
  discard ended.fetchAdd(1)

proc unnamed(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  var n = 0
  ws.messages(_):
    inc n
    if n == 1: break
  ws.messages(_, _):
    inc n
    if n == 2: break
  ws.messages(_, kind):
    ws.send($kind)
    if n == 2: break
  ws.messages(text, _): ws.send(text)

proc named(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(text, how):                   # any names will do (#587)
    ws.send($how & " " & text, how)

proc late(req: Request, res: Response) {.async.} =
  ## Accepts after an await, as a proxy does that dials its origin first.
  await nap(50)
  let ws = req.acceptWebSocket()
  ws.messages(msg): ws.send(msg)
  discard ended.fetchAdd(1)

var phase: Atomic[int]             ## 1: a handler of gap waits, 2: it may go on

proc gap(req: Request, res: Response) {.async.} =
  ## Waits for something before it accepts, or between that and its first message.
  let early = req.path == "/early"
  var ws: WebSocket
  if early: ws = req.acceptWebSocket()
  phase.store(1)
  while phase.load != 2: await nap(5)
  if not early: ws = req.acceptWebSocket()
  for _ in 0 .. 1:                          # asked again it says the same
    ws.messages(msg): discard got.fetchAdd(1)
  ws.installWsReader()
  let m = await ws.receive()
  if m.closed: discard ended.fetchAdd(1)

proc tally(req: Request, res: Response) {.async.} =
  ## Counts the messages, and the closes that arrived with their code.
  let ws = req.acceptWebSocket()
  ws.installWsReader()
  while true:
    let m = await ws.receive()
    if m.closed:
      if m.code == 4001 and m.reason == "bye": discard held.fetchAdd(1)
      break
    discard got.fetchAdd(1)
  ws.clearWsReader()
  discard ended.fetchAdd(1)

var lateHandle: Atomic[int]       ## what `tardy` got: 1 a dead handle, 2 a live one

proc audited(req: Request, res: Response) {.async.} =
  ## Answers, goes on, and raises.
  res.send(Http200, "ok")
  while not gate.load: await nap(10)
  discard ended.fetchAdd(1)
  raise newException(ValueError, "the audit log is down")

proc refused(req: Request, res: Response) {.async.} =
  ## The same with a handshake that it does not accept.
  res.send(Http403, "no")
  while not gate.load: await nap(10)
  discard ended.fetchAdd(1)
  raise newException(ValueError, "the audit log is down")

proc tardy(req: Request, res: Response) {.async.} =
  ## Accepts a handshake that it has refused.
  res.send(Http403, "no")
  while not gate.load: await nap(10)
  let ws = req.acceptWebSocket()
  lateHandle.store(if ws.isAlive: 2 else: 1)
  ws.send("not yours")
  ws.close(4002)
  discard ended.fetchAdd(1)

var app = newRouter()
app.get("/audited", audited)
app.ws("/refused", refused)
app.ws("/tardy", tardy)
app.ws("/late", late)
app.ws("/named", named)
app.ws("/unnamed", unnamed)
app.ws("/gap", gap)
app.ws("/early", gap)
app.ws("/tally", tally)
app.ws("/", handler)
app.ws("/leave", handler)
app.ws("/close", handler)

proc start(limit = queue, tls = ("", "")): Vortex =
  for a in [addr got, addr disorder, addr ended, addr held]: a[].store(0)
  gate.store(false)
  newVortex(app.toHandler, initVortexConfig(numThreads = 1,
    maxWsReceiveQueue = limit, maxWsMessageSize = 8192,
    certFile = tls[0], keyFile = tls[1])).start(0)

proc numbered(i: int): string = "#" & $i & " " & repeat('n', 1000)

var accepted: Atomic[int]

proc pushAll(s: Socket) {.thread.} =
  {.gcsafe.}:
    for i in 0 ..< total:
      try: s.send(buildFrame(0x1, numbered(i)))
      except CatchableError: return
      accepted.store(i + 1)

proc settles(): bool =
  let deadline = getMonoTime() + initDuration(seconds = 10)
  var last = -1
  while getMonoTime() < deadline:
    if accepted.load == last: return true
    last = accepted.load
    sleep(500)

proc openStream(c: var H2TestConn, sid: uint32, path = "/") =
  var f = ""
  f.addExtendedConnect(sid, {":method": "CONNECT", ":protocol": "websocket",
    ":scheme": "http", ":path": path, ":authority": "x",
    "sec-websocket-version": "13"})
  c.sendRaw(f)

proc text(sid: uint32, payload: string, last = false): string =
  result.addData(sid, buildFrame(0x1, payload), endStream = last)

proc wsData(frames: seq[Frame], sid: uint32): seq[WsFrame] =
  var bytes = ""
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: bytes.add f.payload
  parseFrames(bytes)[0]

suite backend & ": the ws.messages queue (#431)":
  test "h1: a full queue holds the client up, and all of it arrives":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 20_000).sock
    accepted.store(0)
    var th: Thread[Socket]
    createThread(th, pushAll, s)
    check until(proc(): bool = held.load == 1)
    check settles()
    check accepted.load in 1 ..< total
    gate.store(true)
    check until(proc(): bool = got.load == total, 30_000)
    check disorder.load == 0
    joinThread th
    s.sendText("echo")
    check s.recvFrame().payload == "echo"
    s.sendClose("\x03\xe8")
    check s.recvFrame().op == 0x8
    check until(proc(): bool = ended.load == 1)
    s.close()
    srv.close()

  test "h1: no limit, and one that every message passes (#469)":
    for limit in [0, 1]:
      checkpoint $limit
      const some = 3000
      let srv = start(limit = limit)
      let s = openWs(srv.port, timeoutMs = 20_000).sock
      var all = ""
      for i in 0 ..< some: all.add buildFrame(0x1, numbered(i))
      var th: Thread[(Socket, string)]
      createThread(th, proc (a: (Socket, string)) {.thread.} =
        (try: a[0].send(a[1]) except CatchableError: discard), (s, all))
      check until(proc(): bool = held.load == 1)
      gate.store(true)
      check until(proc(): bool = got.load == some, 30_000)
      check disorder.load == 0
      joinThread th
      s.sendText("echo")
      check s.recvFrame().payload == "echo"
      s.close()
      srv.close()

  test "h1: messages without a payload count as well":
    let srv = start(limit = 10_000)
    let s = openWs(srv.port, timeoutMs = 20_000).sock
    s.sendText(numbered(0))
    check until(proc(): bool = held.load == 1)
    s.sendPing("a")
    check s.recvFrame().op == 0xA         # still read
    for i in 0 ..< 1000: s.sendText("")
    s.sendPing("b")
    s.setRecvTimeout(700)
    expect CatchableError: discard s.recvFrame()     # not any more
    s.setRecvTimeout(5000)
    gate.store(true)
    check s.recvFrame().op == 0xA
    s.close()
    srv.close()

  test "h2: the same per stream, its siblings go on":
    let srv = start()
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.openStream(3)
    var n = 0
    for i in 0 ..< 700:
      c.sendAll(text(1, numbered(i)))
      inc n
    check until(proc(): bool = held.load == 1)
    c.sendRaw(text(3, "echo"))
    var fr = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
      fr.wsData(3).len > 0)
    check fr.wsData(3).len == 1
    for x in fr:                          # 64 KB queued, 700 KB used: no credit
      check not (x.typ == uint8(ftWindowUpdate) and x.streamId == 1)
    c.sendAll(text(1, numbered(n), last = true))      # and the end of the stream
    gate.store(true)
    check until(proc(): bool = ended.load == 1)
    check got.load == n + 1
    check disorder.load == 0
    c.sendRaw(text(3, "echo"))
    fr = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
      fr.wsData(3).len > 0)
    check fr.wsData(3).len == 1
    c.close()
    srv.close()

  test "a handler that leaves the loop, or closes, with the queue full":
    let srv = start()
    for path in ["/leave", "/close"]:
      gate.store(false)
      held.store(0)
      ended.store(0)
      let s = openWs(srv.port, path, timeoutMs = 20_000).sock
      for i in 0 ..< 200: s.sendText(numbered(i))
      check until(proc(): bool = held.load == 1)
      sleep(200)
      gate.store(true)
      if path == "/leave":
        check s.recvFrame().payload == "left"
        s.sendPing("p")
        check s.recvFrame().op == 0xA
        s.sendClose("\x03\xe8")
      let fr = s.recvFrame()
      check fr.op == 0x8
      check fr.payload == (if path == "/leave": "\x03\xe8" else: "\x0f\xa0")
      s.close()
      check until(proc(): bool = ended.load == 1)
    srv.close()

  test "the kind of a message, by any name (#587)":
    let srv = start()
    let s = openWs(srv.port, "/named", timeoutMs = 5000).sock
    s.sendText("a")
    s.sendBin("b")
    check s.recvFrame() == (true, false, 0x1, "Text a")
    check s.recvFrame() == (true, false, 0x2, "Binary b")
    s.close()
    srv.close()

  test "or by none":
    let srv = start()
    let s = openWs(srv.port, "/unnamed", timeoutMs = 5000).sock
    s.sendText("a")
    sleep 50
    s.sendText("b")
    sleep 50
    s.sendBin("c")
    check s.recvFrame() == (true, false, 0x1, "Binary")
    s.sendText("d")
    check s.recvFrame() == (true, false, 0x1, "d")
    s.close()
    srv.close()

  test "an accept after an await: the handshake is answered at once (#432)":
    let srv = start()
    let began = getMonoTime()
    let s = openWs(srv.port, "/late", timeoutMs = 5000).sock
    check (getMonoTime() - began).inMilliseconds < 3000
    s.sendText("hello")
    check s.recvFrame().payload == "hello"
    # As with an accept inside the handler, a client that half-closes ends it.
    discard posix.shutdown(s.getFd, SHUT_WR)
    check until(proc(): bool = ended.load == 1)
    s.close()
    var c = newH2TestConn(srv.port)
    c.openStream(1, "/late")
    var fr = c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.hasResponse(1))
    check fr.hasResponse(1)
    c.sendRaw(text(1, "hello"))
    fr = c.readFrames(3000, until = proc(fr: seq[Frame]): bool = fr.wsData(1).len > 0)
    check fr.wsData(1).len == 1
    c.close()
    srv.close()

  test "a client that leaves before the first ws.messages ends the handler (#520)":
    let srv = start()
    var n = 0
    proc left(what: string) =
      sleep(200)                            # the server has seen it go
      phase.store(2)
      inc n
      checkpoint what
      check until(proc(): bool = ended.load == n, 5000)
    for path in ["/gap", "/early"]:
      for reset in [false, true]:
        phase.store(0)
        let s = connectTimeout(srv.port)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
          "Connection: Upgrade\r\nSec-WebSocket-Key: " & wsTestKey & "\r\n" &
          "Sec-WebSocket-Version: 13\r\n\r\n")
        check until(proc(): bool = phase.load == 1)
        if reset:
          var hard = posix.TLinger(l_onoff: 1, l_linger: 0)
          discard posix.setsockopt(s.getFd, posix.SOL_SOCKET, posix.SO_LINGER,
                                   addr hard, posix.SockLen(sizeof(hard)))
        s.close()
        left("h1 " & path & (if reset: " reset" else: " closed"))
      for how in ["stream reset", "connection closed", "close frame"]:
        phase.store(0)
        var c = newH2TestConn(srv.port)
        c.openStream(1, path)
        check until(proc(): bool = phase.load == 1)
        case how
        of "stream reset":
          var f = ""
          f.addRstStream(1, 8)
          c.sendRaw(f)
        of "connection closed": c.close()
        else:
          if path == "/early":              # before the accept it would be lost
            var f = ""
            f.addData(1, buildFrame(0x8, "\x03\xe8"))
            c.sendRaw(f)
          else: c.close()
        left("h2 " & path & " " & how)
        if how == "stream reset" or (how == "close frame" and path == "/early"): c.close()
    srv.close()

  test "h1: a handler of an earlier request leaves the WebSocket alone (#518)":
    proc handshake(path: string): string =
      "GET " & path & " HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
        "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
        "Sec-WebSocket-Key: " & wsTestKey & "\r\n\r\n"
    for (path, code) in {"/audited": 200, "/refused": 403, "/tardy": 403}:
      checkpoint path
      let srv = start()
      lateHandle.store(0)
      let s = connectTimeout(srv.port, 5000)
      s.send(handshake(path))
      check (" " & $code & " ") in s.readHttpResponse(5000).head
      s.send(handshake("/late"))
      check " 101 " in s.readHttpResponse(5000).head
      s.sendText("one")
      check s.recvFrame().payload == "one"
      gate.store(true)
      check until(proc(): bool = ended.load >= 1)
      sleep(300)                         # what its raise does to the connection
      s.sendText("two")
      let answer = s.recvFrame()
      check answer.op == 0x1
      check answer.payload == "two"
      if path == "/tardy": check lateHandle.load == 1
      s.close()
      srv.close()

  test "what a client sends right before it closes the connection arrives (#432)":
    const rounds = 20
    let last = buildFrame(0x1, "last") & buildFrame(0x8, "\x0f\xa1bye")
    var srv = start()
    for i in 0 ..< rounds:
      let s = openWs(srv.port, "/tally").sock
      s.send(last)
      s.close()
    check until(proc(): bool = ended.load == rounds)
    check got.load == rounds
    check held.load == rounds
    for i in 0 ..< rounds:
      var c = newH2TestConn(srv.port)
      c.openStream(1, "/tally")
      check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
        fr.hasResponse(1)).hasResponse(1)
      var f = ""
      f.addData(1, last)
      c.sendRaw(f)
      c.close()
    check until(proc(): bool = ended.load == 2 * rounds)
    check got.load == 2 * rounds
    check held.load == 2 * rounds
    srv.close()
    when defined(ssl) and not defined(plainHttp):
      let (cert, key) = makeCertPair("vortex_adapter_ws_")
      srv = start(tls = (cert, key))
      let ctx = newContext(verifyMode = CVerifyNone)
      for i in 0 ..< rounds:
        let s = newSocket()
        ctx.wrapSocket(s)
        s.connect("127.0.0.1", srv.port)
        s.send("GET /tally HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
          "Connection: Upgrade\r\nSec-WebSocket-Key: " & wsTestKey & "\r\n" &
          "Sec-WebSocket-Version: 13\r\n\r\n")
        while s.recvLine(3000) notin ["\r\n", ""]: discard
        s.send(last)
        s.close()
      check until(proc(): bool = ended.load == rounds)
      check got.load == rounds
      check held.load == rounds
      srv.close()

  test "a client that goes away while the queue is full":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 20_000).sock
    for i in 0 ..< 200: s.sendText(numbered(i))
    check until(proc(): bool = held.load == 1)
    s.close()
    sleep(200)
    gate.store(true)
    check until(proc(): bool = ended.load == 1)
    check got.load == 200
    var c = newH2TestConn(srv.port)
    gate.store(false)
    held.store(0)
    c.openStream(1)
    for i in 0 ..< 200: c.sendAll(text(1, numbered(i)))
    check until(proc(): bool = held.load == 1)
    # A FIN and not close(): with bytes of the server's unread that is a reset,
    # which macOS sometimes loses on loopback.
    discard posix.shutdown(c.sock.getFd, SHUT_WR)
    sleep(200)
    gate.store(true)
    check until(proc(): bool = ended.load == 2)
    check disorder.load == 0
    c.close()
    srv.close()

  test "0 is no limit":
    let srv = start(limit = 0)
    let s = openWs(srv.port, timeoutMs = 20_000).sock
    accepted.store(0)
    var th: Thread[Socket]
    createThread(th, pushAll, s)
    check until(proc(): bool = accepted.load == total, 20_000)
    gate.store(true)
    check until(proc(): bool = got.load == total, 30_000)
    joinThread th
    s.close()
    srv.close()
