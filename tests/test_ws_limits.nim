## What one WebSocket may cost the server (#431): `maxWsSendBacklog` drops a client
## that does not read, `bufferedAmount` counts what other threads sent before the
## loop has seen it, and `pauseReading` holds a client up without losing, reordering
## or forgetting anything, its close included. Over HTTP/1.1, wss and HTTP/2; HTTP/3
## is in conformance/h3websocket, and the queue of `ws.messages` in
## test_adapter_ws.nim.

import std/[unittest, net, os, strutils, atomics, httpcore, posix, monotimes, times]
import vortex/[settings, request, server]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
import ./wsclient

const
  cap = 1024 * 1024
  chunk = 64 * 1024
  behind = 32 * 1024 * 1024      ## more than any socket buffer takes

var
  current: WebSocket             ## the one that last said "me"
  known: Atomic[bool]
  got: Atomic[int]               ## numbered messages delivered
  disorder: Atomic[int]
  peak: Atomic[int]              ## largest bufferedAmount the loop saw
  closes: Atomic[int]
  closeCode: Atomic[int]
  named: Atomic[bool]            ## the last onClose reason named the setting
  aborted: Atomic[bool]          ## ... or said that the server aborted it
  held: Atomic[bool]             ## see hold
  poured: Atomic[bool]           ## "drip" or "pour" has sent it all
  paced: Atomic[int]             ## ms `pace` waited, -1 until it is through

proc flood(ws: WebSocket) {.gcsafe.} =
  ## A producer that pays no attention to its backlog, a message per loop pass.
  if not ws.isAlive: return
  ws.send(repeat('x', chunk))
  peak.store(max(peak.load, ws.bufferedAmount))
  ws.loop.post(ws, flood)

proc handler(req: Request, res: Response) {.gcsafe.} =
  if not req.isWebSocketUpgrade:
    res.send(Http200, "http")
    return
  let ws = req.acceptWebSocket()
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    if data == "me":
      {.gcsafe.}: current = ws
      known.store(true)
    elif data == "flood": flood(ws)
    elif data == "burst":
      for i in 0 ..< 200: ws.send(repeat('b', 1000))
    elif data == "drip" or data == "pour":
      ws.onDrain = proc(ws: WebSocket) {.gcsafe.} =
        raise newException(ValueError, "onDrain raised")
      for i in 0 ..< (if data == "drip": 10 else: behind div chunk):
        ws.send(repeat('x', chunk))
      poured.store(true)
    elif data == "pause": ws.pauseReading()
    elif data.startsWith("#"):
      if parseInt(data[1 ..< data.find(' ')]) != got.load: discard disorder.fetchAdd(1)
      discard got.fetchAdd(1)
    else: ws.send(data, kind)
  ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    closeCode.store(int(code))
    named.store("maxWsSendBacklog" in reason)
    aborted.store("aborted" in reason)
    discard closes.fetchAdd(1)

proc resume(ws: WebSocket) {.gcsafe.} = ws.resumeReading()
proc dropNow(ws: WebSocket) {.gcsafe.} =
  ws.abort()
  ws.abort()                             # a second one changes nothing
  ws.send("after the end")
  peak.store(closes.load)                # onClose must not run inside `abort`
proc bye(ws: WebSocket) {.gcsafe.} = ws.close(4001, "bye")
proc pace(ws: WebSocket) {.gcsafe.} =
  ## A worker that waits for the client to catch up.
  let none = ""
  ws.blocking(none):
    for i in 0 ..< behind div chunk: ws.send(repeat('x', chunk))
    peak.store(ws.bufferedAmount)
    let t0 = getMonoTime()
    while ws.bufferedAmount > 0 and (getMonoTime() - t0).inSeconds < 15: sleep(5)
    paced.store(int((getMonoTime() - t0).inMilliseconds))
proc hold(ms: int) {.gcsafe.} =
  ## Keep the loop busy until the test lets go, `ms` at most.
  held.store(true)
  for i in 0 ..< ms:
    if not held.load: break
    sleep(1)
proc trickle(ws: WebSocket) {.gcsafe.} =
  if ws.bufferedAmount == 0: ws.send(repeat('c', 30_000))
proc holdOnDrain(ws: WebSocket) {.gcsafe.} =
  ws.onDrain = proc (ws: WebSocket) {.gcsafe.} = hold(20_000)
proc fill(ws: WebSocket) {.gcsafe.} =
  while ws.isAlive and ws.bufferedAmount < cap * 6 div 10: ws.send(repeat('f', chunk))
proc look(ws: WebSocket) {.gcsafe.} = peak.store(ws.bufferedAmount)

proc start(cert = "", key = "", limit = cap, ping = 0, message = 1024 * 1024): Vortex =
  for a in [addr got, addr disorder, addr peak, addr closes, addr closeCode]:
    a[].store(0)
  known.store(false)
  named.store(false)
  newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1,
    maxWsSendBacklog = limit, writeTimeout = 60, wsPingInterval = ping,
    wsPongTimeout = 1, maxWsMessageSize = message, certFile = cert,
    keyFile = key)).start(0)

proc numbered(i: int, size = 1000): string = "#" & $i & " " & repeat('n', size)

proc identify(s: Socket): WebSocket =
  s.sendText("me")
  check until(proc(): bool = known.load)
  current

when defined(ssl) and not defined(plainHttp):
  proc openWss(port: Port): Socket =
    let ctx = newContext(verifyMode = CVerifyNone)
    result = newSocket(buffered = false)
    ctx.wrapSocket(result)
    result.connect("localhost", port)
    result.send("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
           "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    var head = ""
    while not head.endsWith("\r\n\r\n"): head.add result.recv(1, 5000)
    check head.startsWith("HTTP/1.1 101")

proc openStream(c: var H2TestConn, sid: uint32) =
  var f = ""
  f.addExtendedConnect(sid, {":method": "CONNECT", ":protocol": "websocket",
    ":scheme": "http", ":path": "/", ":authority": "x",
    "sec-websocket-version": "13"})
  c.sendRaw(f)

proc text(sid: uint32, payload: string, last = false): string =
  result.addData(sid, buildFrame(0x1, payload), endStream = last)

proc wsData(frames: seq[Frame], sid: uint32): seq[WsFrame] =
  var bytes = ""
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: bytes.add f.payload
  parseFrames(bytes)[0]

proc echoes(c: var H2TestConn, sid: uint32, payload: string): bool =
  ## The stream answers, whatever else the connection carries.
  c.sendRaw(text(sid, payload))
  let fr = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
    for w in fr.wsData(sid):
      if w.payload == payload: return true)
  for w in fr.wsData(sid):
    if w.payload == payload: return true

suite "maxWsSendBacklog (#431)":
  test "h1: a client that does not read is dropped":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    s.sendText("flood")
    check until(proc(): bool = closes.load == 1, 10_000)
    check closeCode.load == 1006
    check named.load
    check peak.load in 1 .. cap
    s.close()
    srv.close()

  test "h2: only the stream that is behind goes, its siblings stay":
    let srv = start()
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.openStream(3)
    check c.echoes(3, "hi")
    c.sendRaw(text(1, "flood"))                   # its 64 KiB window stays shut
    var f = ""
    f.addWindowUpdate(0, 1_000_000)               # and the connection's does not
    c.sendRaw(f)
    let fr = c.readFrames(10_000, until = proc(fr: seq[Frame]): bool =
      fr.rstError(1) >= 0)
    check fr.rstError(1) == int(errCancel)
    check until(proc(): bool = closes.load == 1)  # the client may see the reset first
    check closeCode.load == 1006
    check named.load
    check peak.load in 1 .. cap
    check c.echoes(3, "still here")
    c.close()
    srv.close()

  test "a task counts the bytes that other threads sent ahead of it once":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    check ws.loop.post(20_000, hold)              # so that all share one pass
    check until(proc(): bool = held.load)
    for i in 0 ..< 10: ws.send(repeat('x', 1000))
    peak.store(-1)
    check ws.loop.post(ws, look)
    held.store(false)
    check until(proc(): bool = peak.load >= 0)
    check peak.load <= 10 * 1004
    s.close()
    srv.close()

  test "a sender on another thread is held to it, and can see the bytes":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    check ws.bufferedAmount == 0
    var most, sent = 0
    let blob = repeat('y', chunk)
    while closes.load == 0 and sent < 4000:
      ws.send(blob)
      most = max(most, ws.bufferedAmount)
      inc sent
      sleep(1)
    check closes.load == 1
    check named.load
    check most > cap div 2
    check most <= cap
    ws.send(blob)                         # to a WebSocket that is gone
    check until(proc(): bool = ws.bufferedAmount == 0)
    s.close()
    srv.close()
    check ws.bufferedAmount == 0          # and to a server that is

  test "what the loop is taking over counts for a sender on another thread":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    ws.loop.post(20_000, hold)
    check until(proc(): bool = held.load)
    ws.loop.post(20_000, hold)            # the first of the next batch,
    for i in 0 ..< 10: ws.send(repeat('t', 60_000))    # with these behind it
    held.store(false)
    sleep(50)
    check until(proc(): bool = held.load)
    check ws.bufferedAmount == 10 * 60_004
    for i in 0 ..< 10: ws.send(repeat('u', 60_000))
    check ws.bufferedAmount in cap - 60_004 .. cap
    held.store(false)
    check until(proc(): bool = closes.load == 1)
    check named.load
    s.close()
    srv.close()

  test "what the client has not taken counts for a sender on another thread":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    # Until the kernel takes no more of it.
    var same = 0
    while same < 20:
      ws.loop.post(ws, fill)
      sleep(20)
      if ws.bufferedAmount > cap div 2: inc same
      else: same = 0
    check closes.load == 0
    ws.loop.post(20_000, hold)
    check until(proc(): bool = held.load)
    for i in 0 ..< 200: ws.send(repeat('v', 10_000))
    check ws.bufferedAmount in cap - 10_004 .. cap
    held.store(false)
    check until(proc(): bool = closes.load == 1)
    check named.load
    s.close()
    srv.close()

  test "what has gone out counts no more, though the batch is not over":
    let srv = start(limit = 70_000)
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    known.store(false)
    let other = openWs(srv.port, timeoutMs = 10_000).sock
    let behind = other.identify()
    # `behind` is, by one message, and stops the loop when that has gone out.
    ws.loop.post(behind, holdOnDrain)
    var same = 0
    while same < 20:
      ws.loop.post(behind, trickle)
      sleep(5)
      if behind.bufferedAmount > 0: inc same
      else: same = 0
    ws.loop.post(20_000, hold)
    check until(proc(): bool = held.load)
    ws.send(repeat('1', 40_000))          # one batch: written in this order at
    behind.send("x")                      # its end,
    ws.loop.post(20_000, hold)            # once this lets go
    held.store(false)
    sleep(50)
    check until(proc(): bool = held.load)
    check ws.bufferedAmount == 40_004
    while other.recvAvailable(300).len > 0: discard
    held.store(false)
    sleep(50)
    check until(proc(): bool = held.load)            # in onDrain
    check ws.bufferedAmount == 0
    ws.send(repeat('2', 40_000))
    held.store(false)
    for c in "12": check s.recvFrame().payload == repeat(c, 40_000)
    check closes.load == 0
    s.close()
    other.close()
    srv.close()

  test "a client that keeps up stays, however much another thread sends it":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    const total = 1500
    var reader: Thread[SocketHandle]
    createThread(reader, proc (fd: SocketHandle) {.thread.} =
      var buf = newString(256 * 1024)
      var left = total * (chunk + 10)
      while left > 0:
        let n = posix.recv(fd, addr buf[0], buf.len, 0)
        if n <= 0: break
        left -= n
      got.store(left), s.getFd)
    for i in 0 ..< total:
      while ws.bufferedAmount > cap - 2 * chunk and closes.load == 0: sleep(0)
      ws.send(repeat('w', chunk))
    joinThread reader
    check got.load == 0
    check closes.load == 0
    s.close()
    srv.close()

  test "off-loop bytes count from the moment they are sent":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    ws.loop.post(20_000, hold)
    check until(proc(): bool = held.load)
    for i in 0 ..< 100: ws.send(repeat('z', 1000))
    check ws.bufferedAmount == 100 * 1004
    held.store(false)
    for i in 0 ..< 100: check s.recvFrame().payload.len == 1000
    check until(proc(): bool = ws.bufferedAmount == 0)
    # Past the cap while the loop sleeps: what was queued arrives, without a gap.
    ws.loop.post(20_000, hold)
    check until(proc(): bool = held.load)
    for i in 0 ..< 1000: ws.send(numbered(i, 10_000))
    check ws.bufferedAmount in cap - 20_000 .. cap
    held.store(false)
    var n = 0
    try:
      while true:
        check s.recvFrame().payload.startsWith("#" & $n & " ")
        inc n
    except CatchableError: discard        # the end of the connection
    check n <= cap div 10_000
    check until(proc(): bool = closes.load == 1)
    check named.load
    s.close()
    srv.close()

  test "a client that keeps up is not affected by a small limit":
    let srv = start(limit = 70_000)
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    var sendAll = ""
    for i in 0 ..< 60: sendAll.add buildFrame(0x1, repeat('e', 1000))
    for round in 0 ..< 30:                # answers of a whole read batch: 60 KB
      s.send(sendAll)
      for i in 0 ..< 60: check s.recvFrame().payload.len == 1000
    check closes.load == 0
    s.close()
    srv.close()

  test "0 is no limit":
    let srv = start(limit = 0)
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    for i in 0 ..< 320: ws.send(repeat('0', chunk))      # 20 MiB
    check until(proc(): bool = ws.bufferedAmount > 8 * cap)
    for i in 0 ..< 320: check s.recvFrame().payload.len == chunk
    check until(proc(): bool = ws.bufferedAmount == 0)
    check closes.load == 0
    s.close()
    srv.close()

# --- abort ------------------------------------------------------------------

proc rest(s: Socket): int =
  ## Bytes up to the end of the connection, however it ends; -1 if it stays open.
  let t0 = getMonoTime()
  var buf = newString(256 * 1024)
  while (getMonoTime() - t0).inMilliseconds < 20_000:
    let n = try: s.recv(addr buf[0], buf.len, 1000)
            except TimeoutError: continue
            except CatchableError: 0
    if n <= 0: return
    result += n
  -1

suite "ws.abort (#431)":
  for offLoop in [false, true]:
    for closing in [false, true]:
      test "h1: a client that is behind is cut" &
          (if closing: ", its close frame still queued" else: "") &
          (if offLoop: " (from another thread)" else: ""):
        let srv = start(limit = 0)
        let s = openWs(srv.port, timeoutMs = 10_000).sock
        let ws = s.identify()
        for i in 0 ..< behind div chunk: ws.send(repeat('x', chunk))
        if closing: ws.close(4001, "bye")
        check until(proc(): bool = ws.bufferedAmount in 1 .. behind)
        sleep(200)
        check closes.load == 0
        if offLoop: ws.abort()
        else: check ws.loop.post(ws, dropNow)
        check until(proc(): bool = closes.load == 1, 5000)
        check closeCode.load == 1006
        check aborted.load
        check not named.load
        check peak.load == 0
        check ws.bufferedAmount == 0
        check s.rest in 0 ..< behind
        sleep(100)
        check closes.load == 1
        ws.abort()                        # of one that is gone
        s.close()
        srv.close()

  for how in ["abort", "client gone"]:
    test "h1: a worker that waits for the backlog to go down hears of the end: " & how:
      let srv = start(limit = 0)
      let s = openWs(srv.port, timeoutMs = 10_000).sock
      let ws = s.identify()
      paced.store(-1)
      check ws.loop.post(ws, pace)
      check until(proc(): bool = peak.load > 0)
      sleep(300)
      check paced.load == -1
      if how == "abort": ws.abort() else: s.close()
      check until(proc(): bool = paced.load >= 0, 5000)
      check until(proc(): bool = closes.load == 1, 5000)
      check closeCode.load == 1006
      check ws.bufferedAmount == 0
      if how == "abort": s.close()
      srv.close()

  test "h1: a client that is not behind sees the end without a close frame":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    ws.send("last words")
    check s.recvFrame().payload == "last words"
    ws.abort()
    check s.rest == 0
    check until(proc(): bool = closes.load == 1)
    check aborted.load
    s.close()
    srv.close()

  for closing in [false, true]:
    test "h2: only its stream is reset" & (if closing: ", its close frame still queued" else: ""):
      let srv = start()
      var c = newH2TestConn(srv.port)
      c.openStream(1)
      c.openStream(3)
      check c.echoes(3, "hi")
      c.sendRaw(text(1, "me"))
      check until(proc(): bool = known.load)
      let ws = current
      for i in 0 ..< 10: ws.send(repeat('x', chunk))   # its window takes 64 KiB
      if closing: ws.close(4001, "bye")
      check until(proc(): bool = ws.bufferedAmount in 1 .. 10 * chunk)
      ws.abort()
      let fr = c.readFrames(10_000, until = proc(fr: seq[Frame]): bool =
        fr.rstError(1) >= 0)
      check fr.rstError(1) == int(errCancel)
      check until(proc(): bool = closes.load == 1)
      check closeCode.load == 1006
      check aborted.load
      var f = ""
      f.addWindowUpdate(0, 1_000_000)     # the connection's: stream 1 used it up
      c.sendRaw(f)
      check c.echoes(3, "still here")
      c.close()
      srv.close()

  when defined(ssl) and not defined(plainHttp):
    for closing in [false, true]:
      test "wss: a client that is behind is cut" &
          (if closing: ", its close frame still queued" else: ""):
        let (cert, key) = makeCertPair("vortex_ws_abort_")
        defer: removeDir(cert.parentDir)
        let srv = start(cert, key, limit = 0)
        let s = openWss(srv.port)
        let ws = s.identify()
        for i in 0 ..< behind div chunk: ws.send(repeat('x', chunk))
        if closing: ws.close(4001, "bye")
        check until(proc(): bool = ws.bufferedAmount in 1 .. behind)
        sleep(200)
        check closes.load == 0
        ws.abort()
        check until(proc(): bool = closes.load == 1, 5000)
        check closeCode.load == 1006
        check aborted.load
        check ws.bufferedAmount == 0
        check s.rest in 0 ..< behind
        s.close()
        srv.close()

suite "an onDrain that raises has its WebSocket closed (#430, #455)":
  test "h1: the connection, once the client has what was sent":
    let srv = start(limit = 0)
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    poured.store(false)
    s.sendText("pour")
    # Read nothing before: a send that emptied the backlog would call onDrain.
    check until(proc(): bool = poured.load)
    var total = 0
    var buf = newString(chunk)
    while true:                          # straight from the socket: `recv` is slow
      let n = posix.recv(s.getFd, addr buf[0], buf.len, cint(0))
      if n <= 0: break
      total += n
    check total == behind + behind div chunk * 10 + 4   # and the close frame
    check until(proc(): bool = closes.load == 1)
    check closeCode.load == 1011
    s.close()
    srv.close()

  test "h2: the stream, not its siblings":
    let srv = start()
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.openStream(3)
    check c.echoes(3, "hi")
    var f = text(1, "drip")
    f.addWindowUpdate(0, 10_000_000)
    f.addWindowUpdate(1, 10_000_000)
    c.sendRaw(f)
    let fr = c.readFrames(10_000, until = proc(fr: seq[Frame]): bool =
      fr.rstError(1) >= 0 or fr.wsData(1).len > 10)
    let got = fr.wsData(1)
    check got.len == 11 and got[^1].op == 8 and got[^1].payload == "\x03\xF3"   # 1011
    check fr.rstError(1) == -1
    check until(proc(): bool = closes.load == 1)
    check closeCode.load == 1011
    check c.echoes(3, "still here")
    c.close()
    srv.close()

# --- pauseReading -----------------------------------------------------------

const many = 40_000                       ## 1 KB each: past any socket buffer

var accepted: Atomic[int]                 ## messages the client could write

proc pushAll(s: Socket) {.thread.} =
  {.gcsafe.}:
    for i in 0 ..< many:
      try: s.send(buildFrame(0x1, numbered(i)))
      except CatchableError: return
      accepted.store(i + 1)

proc settles(a: var Atomic[int]): bool =
  ## Stops moving for half a second.
  let deadline = getMonoTime() + initDuration(seconds = 10)
  var last = -1
  while getMonoTime() < deadline:
    if a.load == last: return true
    last = a.load
    sleep(500)

proc heldUp(srv: Vortex, s: Socket) =
  ## A paused WebSocket holds its client up, then everything arrives in order. The
  ## small message limit shows that the bytes held back do not count against it.
  let ws = s.identify()
  s.sendText("pause")
  accepted.store(0)
  var th: Thread[Socket]
  createThread(th, pushAll, s)
  check settles(accepted)
  check accepted.load in 1 ..< many
  check got.load == 0
  ws.send("sending still works")
  check s.recvFrame().payload == "sending still works"
  ws.loop.post(ws, resume)
  check until(proc(): bool = got.load == many, 20_000)
  check disorder.load == 0
  joinThread th
  s.sendText("echo me")
  check s.recvFrame().payload == "echo me"

suite "pauseReading holds the client up (#431)":
  test "h1":
    let srv = start(message = 4096)
    let s = openWs(srv.port, timeoutMs = 15_000).sock
    heldUp(srv, s)
    s.close()
    srv.close()

  when defined(ssl) and not defined(plainHttp):
    test "h1 over TLS: what OpenSSL has decrypted is not forgotten":
      let (cert, key) = makeCertPair("vortex_ws_pause_")
      defer: removeDir(cert.parentDir)
      let srv = start(cert, key, message = 4096)
      let s = openWss(srv.port)
      discard s.identify()
      # Everything in as few records as possible, the pause at their start.
      var burst = buildFrame(0x1, "pause")
      for i in 0 ..< 300: burst.add buildFrame(0x1, numbered(i))
      s.send(burst)
      sleep(500)
      check got.load == 0
      current.loop.post(current, resume)
      check until(proc(): bool = got.load == 300)
      check disorder.load == 0
      s.close()
      srv.close()

  test "h2: the stream's window shuts, its siblings go on":
    let srv = start(message = 4096)
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.openStream(3)
    c.sendRaw(text(1, "me"))
    check until(proc(): bool = known.load)
    c.sendRaw(text(1, "pause"))
    # Most of the stream's window, then a sibling's worth of the same: more than
    # the connection's window, whose credit must therefore go on.
    var n = 0
    for i in 0 ..< 900:
      c.sendAll(text(1, numbered(i)))
      inc n
    var credit = 0
    for i in 0 ..< 5:
      check c.echoes(3, "sibling " & $i)
      for round in 0 ..< 200: c.sendAll(text(3, "#0 " & repeat('s', 1000)))
    let siblings = 1000
    check until(proc(): bool = got.load == siblings)     # those of stream 3 only
    ({.gcsafe.}: got.store(0); disorder.store(0))
    var f = ""
    f.addPing()
    c.sendRaw(f)
    var fr = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
      for x in fr:
        if x.typ == uint8(ftPing): return true)
    for x in fr:
      if x.typ == uint8(ftWindowUpdate) and x.streamId == 1: inc credit
    check credit == 0
    current.loop.post(current, resume)
    check until(proc(): bool = got.load == n)
    check disorder.load == 0
    fr = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
      for x in fr:
        if x.typ == uint8(ftWindowUpdate) and x.streamId == 1: return true)
    credit = 0
    for x in fr:
      if x.typ == uint8(ftWindowUpdate) and x.streamId == 1:
        credit += int(get32(x.payload, 0))
    check credit >= n * 1000
    check c.echoes(1, "open for business")
    c.close()
    srv.close()

suite "a paused WebSocket and its end (#431)":
  test "h1: the client's close waits for the messages before it":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    s.sendText("pause")
    for i in 0 ..< 10: s.sendText(numbered(i))
    s.sendClose("\x03\xe9")
    sleep(300)
    check got.load == 0
    check closes.load == 0
    ws.loop.post(ws, resume)
    check until(proc(): bool = closes.load == 1)
    check got.load == 10
    check closeCode.load == 1001
    check s.recvFrame().op == 0x8
    s.close()
    srv.close()

  test "h1: a client that vanishes is noticed":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let ws = s.identify()
    s.sendText("pause")
    s.sendText(numbered(0))
    sleep(300)
    var l = TLinger(l_onoff: 1, l_linger: 0)              # close() resets
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l, SockLen(sizeof(l)))
    s.close()
    check until(proc(): bool = closes.load == 1)
    check closeCode.load == 1006
    ws.loop.post(ws, resume)                              # to nobody
    srv.close()

  test "h2: END_STREAM waits for the messages before it":
    let srv = start()
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.sendRaw(text(1, "me"))
    check until(proc(): bool = known.load)
    var f = text(1, "pause")
    for i in 0 ..< 10: f.add text(1, numbered(i), last = i == 9)
    c.sendRaw(f)
    sleep(300)
    check got.load == 0
    check closes.load == 0
    current.loop.post(current, resume)
    check until(proc(): bool = closes.load == 1)
    check got.load == 10
    let fr = c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.wsData(1).len > 0)
    check fr.wsData(1)[^1].op == 0x8
    c.close()
    srv.close()

  test "the server's close reaches a client whose bytes lie unread":
    let srv = start()
    for offLoop in [false, true]:
      known.store(false)
      let s = openWs(srv.port, timeoutMs = 10_000).sock
      let ws = s.identify()
      s.sendText("pause")
      sleep(100)
      for i in 0 ..< 500: s.sendText(numbered(i))
      sleep(300)
      if offLoop: ws.close(4001, "bye")
      else: ws.loop.post(ws, bye)
      sleep(300)                          # a reset would have come by now
      let fr = s.recvFrame()
      check fr.op == 0x8
      check fr.payload == "\x0f\xa1bye"
      var more: char
      check posix.recv(s.getFd, addr more, 1, 0) == 0     # a FIN, not a reset
      s.close()
      check until(proc(): bool = closes.load == 1 + int(offLoop))
    check got.load == 0
    srv.close()

  test "h1 and h2: no keepalive verdict while it is our silence":
    let srv = start(ping = 1)
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    let one = s.identify()
    s.sendText("pause")
    s.sendText(numbered(0))
    known.store(false)
    var c = newH2TestConn(srv.port)
    c.openStream(1)
    c.sendRaw(text(1, "me") & text(1, "pause"))
    check until(proc(): bool = known.load)
    let two = current
    c.sendRaw(text(1, numbered(1)))
    sleep(5500)                           # neither client answers a ping
    check closes.load == 0
    one.loop.post(one, resume)
    check until(proc(): bool = got.load == 1)
    two.loop.post(two, resume)
    check until(proc(): bool = got.load == 2)
    check disorder.load == 0
    check until(proc(): bool = closes.load == 2, 10_000)  # and now it counts
    s.close()
    c.close()
    srv.close()

  test "a graceful shutdown closes it with 1001":
    let srv = start()
    let s = openWs(srv.port, timeoutMs = 10_000).sock
    discard s.identify()
    s.sendText("pause")
    for i in 0 ..< 500: s.sendText(numbered(i))
    sleep(300)
    var k: Closer
    k.beginClose(srv)
    sleep(300)
    let fr = s.recvFrame()
    check fr.op == 0x8
    check fr.payload.startsWith("\x03\xe9")
    s.close()
    check k.finishClose() < 5000
    check closes.load == 1
