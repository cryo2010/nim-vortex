## One connection has at most `maxConcurrentStreams` async handlers running, also
## those whose stream has ended before them: a HEAD on a streamed route, or a
## WebSocket the client has closed. The next request waits for one to end, and the
## rest of the connection goes on. Built for asyncdispatch, and with -d:vortexChronos
## for chronos.

import std/[unittest, net, os, strutils, tables, times, atomics, httpcore]
from std/posix import SHUT_WR, TLinger, SO_LINGER, SOL_SOCKET, setsockopt, SockLen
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
import ./helper, ./h2client, ./wsclient
when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_handler_cap_")

const cap = 4

var
  open: array[4, Atomic[bool]]     ## the handlers that wait at this gate may go on
  passes: Atomic[int]              ## so many of those at gate 0 may
  started, running, quick, echoes: Atomic[int]

proc pass(): bool =
  var n = passes.load
  while n > 0:
    if passes.compareExchange(n, n - 1): return true

proc work(gate: int) {.async.} =
  discard started.fetchAdd(1)
  discard running.fetchAdd(1)
  while not open[gate].load and not (gate == 0 and pass()): await nap(10)
  discard running.fetchAdd(-1)

proc gateOf(req: Request): int =
  parseInt(req.query.getOrDefault("gate", "0"))

proc streamed(req: Request, res: Response) {.async.} =
  let gate = req.gateOf
  res.sendHead(Http200, "text/plain")
  await work(gate)
  if req.path == "/raise": raise newException(ValueError, "as a test")
  when defined(vortexChronos):
    if req.path == "/cancel": raise newException(CancelledError, "as a test")
  res.finish()

proc after(req: Request, res: Response) {.async.} =
  res.send(Http200, "sent")
  await work(0)

proc now(req: Request, res: Response) {.async.} =
  discard quick.fetchAdd(1)
  res.send(Http200, "ok")

proc busyWs(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg): await work(0)

proc echo(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  discard echoes.fetchAdd(1)
  ws.messages(msg): ws.send(msg)

proc tasks(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync: await work(0)

proc both(req: Request, res: Response) {.async.} =
  ## Its handler and its messages' tasks run at once.
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync: await work(0)
  await work(0)

proc upload(req: Request, res: Response) {.async.} =
  var n = 0
  discard started.fetchAdd(1)
  while true:
    let part = await req.read()
    if part.len == 0: break
    n += part.len
  res.send(Http200, $n)

proc block200(req: Request, res: Response) {.gcsafe.} =
  discard started.fetchAdd(1)
  sleep(300)
  res.send(Http200, "ok")

let app = newVortex()
app.get("/streamed", streamed)
app.get("/raise", streamed)
app.get("/cancel", streamed)
app.get("/after", after)
app.post("/after", after)
app.get("/now", now)
app.get("/block", block200)
app.ws("/busy", busyWs)
app.ws("/echo", echo)
app.addRoute(HttpConnect, "/both", toHandler(both))
app.addRoute(HttpGet, "/tasks", RequestHandler(tasks))
app.addRoute(HttpConnect, "/tasks", RequestHandler(tasks))
app.post("/upload", upload, streaming = true)

proc config(tls: bool): VortexConfig =
  result = initVortexConfig(numThreads = 1, maxConcurrentStreams = cap,
                            maxResetStreams = 1000)
  when not defined(plainHttp):
    if tls:
      result.certFile = certs.cert
      result.keyFile = certs.key

# --- a client for both ------------------------------------------------------

type Peer = ref object
  h3: bool
  two: H2TestConn
  when not defined(plainHttp):
    three: H3Raw
  sid: uint32
  answers: Table[int64, tuple[status: int, body: string, ended: bool]]
  goaway, closed: bool
  pongs: int

proc newPeer(port: Port, h3: bool): Peer =
  result = Peer(h3: h3, sid: 1)
  when not defined(plainHttp):
    if h3:
      result.three = h3Connect(int(port))
      return
  result.two = newH2TestConn(port)

proc raw(p: Peer, id: int64, bytes: string, fin = false) =
  ## Body or WebSocket bytes.
  when not defined(plainHttp):
    if p.h3:
      p.three.send(id, (if bytes.len > 0: data(bytes) else: ""), fin)
      p.three.poll(0)
      return
  var f = ""
  f.addData(uint32(id), bytes, endStream = fin)
  p.two.sendRaw(f)

proc request(p: Peer, verb, path: string, fin = true): int64 =
  when not defined(plainHttp):
    if p.h3:
      result = p.three.start(headers(h3client.request(verb, path)), fin)
      p.three.poll(0)
      return
  result = int64(p.sid)
  p.sid += 2
  var f = ""
  f.addRequest(uint32(result), [(":method", verb), (":scheme", "http"),
    (":path", path), (":authority", "localhost")], endStream = fin)
  p.two.sendRaw(f)

proc connect(p: Peer, path: string): int64 =
  when not defined(plainHttp):
    if p.h3:
      result = p.three.start(headers(connectWs(path)), false)
      p.three.poll(0)
      return
  result = int64(p.sid)
  p.sid += 2
  var f = ""
  f.addExtendedConnect(uint32(result), [(":method", "CONNECT"),
    (":protocol", "websocket"), (":scheme", "http"), (":path", path),
    (":authority", "x"), ("sec-websocket-version", "13")])
  p.two.sendRaw(f)

proc reset(p: Peer, id: int64) =
  when not defined(plainHttp):
    if p.h3:
      p.three.abandon(id)
      p.three.poll(0)
      return
  p.two.sendRst(uint32(id))

proc pump(p: Peer, ms = 5) =
  when not defined(plainHttp):
    if p.h3:
      if p.three.closed == -1: p.three.poll(ms)
      else:
        p.closed = true
        sleep(ms)
      return
  for f in p.two.readFrames(ms):
    let id = int64(f.streamId)
    if f.typ == uint8(ftHeaders):
      p.answers.mgetOrPut(id).status = parseInt(decodeHeaders(f.payload)[0][1])
    elif f.typ == uint8(ftData): p.answers.mgetOrPut(id).body.add f.payload
    elif f.typ == uint8(ftGoaway): p.goaway = true
    elif f.typ == uint8(ftPing) and (f.flags and flagAck) != 0: inc p.pongs
    if f.typ in {uint8(ftHeaders), uint8(ftData)} and (f.flags and flagEndStream) != 0:
      p.answers.mgetOrPut(id).ended = true

proc answer(p: Peer, id: int64): tuple[status: int, body: string, ended: bool] =
  when not defined(plainHttp):
    if p.h3:
      let a = p.three.answer(id)
      return (a.status, a.body, a.ended)
  p.answers.getOrDefault(id)

proc close(p: Peer) =
  when not defined(plainHttp):
    if p.h3:
      p.three.leave()
      p.three.poll(0)
      p.three.close()
      return
  p.two.close()

template gets(p: Peer, cond: untyped, ms = 10_000): bool =
  ## Drive the connection until `cond` holds.
  let t0 = epochTime()
  while not (cond) and (epochTime() - t0) * 1000 < float(ms): p.pump()
  cond

proc settle(p: Peer, ms = 150) =
  let t0 = epochTime()
  while (epochTime() - t0) * 1000 < float(ms): p.pump()

proc begin() =
  for gate in open.mitems: gate.store(true)
  doAssert waitUntil(running.load == 0)
  for gate in open.mitems: gate.store(false)
  for n in [addr started, addr passes, addr quick, addr echoes]: n[].store(0)

proc fill(p: Peer, path = "/streamed", n = cap) =
  ## `n` handlers that run on after their stream.
  let before = started.load
  var ids: seq[int64]
  for _ in 1 .. n: ids.add p.request("HEAD", path)
  doAssert p.gets(started.load == before + n), "not started: " & $started.load
  for id in ids: doAssert p.gets(p.answer(id).ended), "still open"

var closing: Thread[ptr Vortex]

proc close(srv: ptr Vortex) {.thread.} =
  {.cast(gcsafe).}: srv[].close()

template withPeer(h3: bool, body: untyped) =
  begin()
  var srv {.inject.} = app.start(0, config = config(h3))
  try:
    let p {.inject.} = newPeer(srv.port, h3)
    body
    p.close()
  finally:
    for gate in open.mitems: gate.store(true)
    srv.close()

proc waits(p: Peer, id: int64): bool =
  p.settle()
  p.answer(id).status == 0 and quick.load == 0

for h3 in [false, true]:
  if h3 and defined(plainHttp): continue
  suite "running handlers, HTTP/" & (if h3: "3" else: "2") & " (" & backend & ")":
    test "a HEAD on a streamed route":
      withPeer(h3):
        p.fill()
        var more: seq[int64]
        for _ in 1 .. cap: more.add p.request("HEAD", "/streamed")
        p.settle()
        check started.load == cap
        let other = newPeer(srv.port, h3)          # another one is not affected
        let id = other.request("GET", "/now")
        check other.gets(other.answer(id).body == "ok")
        other.fill("/streamed?gate=3")
        other.close()
        passes.store(1)
        check p.gets(started.load == 2 * cap + 1)
        p.settle()
        check started.load == 2 * cap + 1
        for gate in [0, 3]: open[gate].store(true)
        for id in more: check p.gets(p.answer(id).ended)
        check started.load == 3 * cap
        check waitUntil(running.load == 0)
        let last = p.request("GET", "/now")
        check p.gets(p.answer(last).body == "ok")

    for way in ["a close frame", "the end of the stream", "a malformed frame"]:
      test "a WebSocket that the client ends with " & way:
        withPeer(h3):
          for n in 1 .. cap:
            let ws = p.connect("/busy")
            check p.gets(p.answer(ws).status == 200)
            p.raw(ws, buildFrame(1, "hi"))
            check p.gets(started.load == n)
            case way
            of "a close frame": p.raw(ws, buildFrame(8, "\x03\xe8"), fin = true)
            of "the end of the stream": p.raw(ws, "", fin = true)
            else: p.raw(ws, "\xff\x00", fin = true)
            check p.gets(p.answer(ws).ended)
          let id = p.request("GET", "/now")
          check p.waits(id)
          passes.store(1)
          check p.gets(p.answer(id).body == "ok")

    test "a WebSocket has one place, for its handler and all its messages":
      withPeer(h3):
        for path in ["/tasks", "/both"]:
          let ws = p.connect(path)
          check p.gets(p.answer(ws).status == 200)
          for _ in 1 .. 2 * cap: p.raw(ws, buildFrame(1, "hi"))
        check p.gets(started.load == 4 * cap + 1)
        p.fill(n = cap - 3)
        let id = p.request("GET", "/now")
        check p.gets(p.answer(id).body == "ok")
        p.fill(n = 1)
        quick.store(0)
        let late = p.request("GET", "/now")
        check p.waits(late)
        open[0].store(true)
        check p.gets(p.answer(late).body == "ok")

    test "what is open goes on":
      withPeer(h3):
        let ws = p.connect("/echo")
        check p.gets(p.answer(ws).status == 200)
        let up = p.request("POST", "/upload", fin = false)
        check p.gets(started.load == 1)
        p.fill(n = cap - 2)
        let id = p.request("GET", "/now")
        check p.waits(id)
        p.raw(ws, buildFrame(1, "still here"))
        check p.gets("still here" in p.answer(ws).body)
        if not h3:
          var ping = ""
          ping.addPing()
          p.two.sendRaw(ping)
          check p.gets(p.pongs == 1)
        p.raw(up, "x".repeat(1000))
        check p.waits(id)
        p.raw(up, "x".repeat(1000), fin = true)
        check p.gets(p.answer(up).body == "2000")
        check p.gets(p.answer(id).body == "ok")    # in its place

    test "a request that is reset while it waits":
      withPeer(h3):
        p.fill()
        for _ in 1 .. 10 * cap:
          p.reset(p.request("GET", "/now"))
          p.pump(1)
        let id = p.request("GET", "/now")
        check p.waits(id)
        passes.store(1)
        check p.gets(p.answer(id).body == "ok")
        p.settle()
        check quick.load == 1

    test "a connection that goes, and the next one in its place":
      withPeer(h3):
        for round in 1 .. 3:
          let gone = newPeer(srv.port, h3)
          gone.fill("/streamed?gate=1")
          discard gone.request("GET", "/now")
          gone.settle(50)
          gone.close()
          sleep(100)
          let next = newPeer(srv.port, h3)
          next.fill("/streamed?gate=2")
          let id = next.request("GET", "/now")
          open[1].store(true)                      # those of the first one end
          check waitUntil(running.load == cap)
          check next.waits(id)
          open[2].store(true)
          check next.gets(next.answer(id).body == "ok")
          check waitUntil(running.load == 0)
          next.close()
          open[1].store(false)
          open[2].store(false)
          quick.store(0)
        check quick.load == 0

    for path in ["/raise", "/cancel"]:
      if path == "/cancel" and not defined(vortexChronos): continue
      test "handlers that end by " & path:
        withPeer(h3):
          p.fill(path)
          let id = p.request("GET", "/now")
          check p.waits(id)
          open[0].store(true)
          check p.gets(p.answer(id).body == "ok")
          check waitUntil(running.load == 0)
          open[0].store(false)
          quick.store(0)
          p.fill()                                 # no more than before, either
          check p.waits(p.request("GET", "/now"))

    test "a shutdown answers what waits":
      withPeer(h3):
        p.fill()
        let id = p.request("GET", "/now")
        check p.waits(id)
        createThread(closing, close, addr srv)
        p.settle(300)
        check p.answer(id).status == 0
        open[0].store(true)
        check p.gets(p.answer(id).body == "ok")
        joinThread(closing)

    if not h3:
      test "a client that closes its write side while its request waits":
        withPeer(h3):
          p.fill()
          let id = p.request("GET", "/now")
          discard posix.shutdown(p.two.sock.getFd, SHUT_WR)
          check p.waits(id)
          open[0].store(true)
          check p.gets(p.answer(id).body == "ok")

    test "nothing spins meanwhile":
      withPeer(h3):
        p.fill()
        check p.waits(p.request("GET", "/now"))
        let before = cpuTime()
        sleep(1000)
        check cpuTime() - before < 0.5

    test "responseTimeout answers what waits":
      begin()
      var cfg = config(h3)
      cfg.responseTimeout = 1
      var srv = app.start(0, config = cfg)
      let p = newPeer(srv.port, h3)
      p.fill()
      let id = p.request("GET", "/now")
      check p.gets(p.answer(id).status == 503)
      open[0].store(true)
      let next = p.request("GET", "/now")
      check p.gets(p.answer(next).body == "ok")
      check quick.load == 1                        # the first never ran
      p.close()
      srv.close()

    if not h3:
      test "a 503 that the client's window holds back":
        begin()
        var cfg = config(h3)
        cfg.responseTimeout = 1
        var srv = app.start(0, config = cfg)
        let p = newPeer(srv.port, h3)
        var shut = ""
        shut.addSettingFrame(setInitialWindowSize, 0)
        p.two.sendRaw(shut)
        p.fill()
        let id = p.request("GET", "/now")
        check p.gets(p.answer(id).status == 503)
        open[0].store(true)
        check waitUntil(running.load == 0)
        p.settle()
        check quick.load == 0                      # its stream is open still
        check not p.answer(id).ended
        p.close()
        srv.close()

    test "the next one starts at once":
      begin()
      var cfg = config(h3)
      cfg.maxConcurrentStreams = 1
      var srv = app.start(0, config = cfg)
      let p = newPeer(srv.port, h3)
      for _ in 1 .. 3:
        quick.store(0)
        p.fill(n = 1)
        discard p.request("GET", "/now")
        p.settle(50)
        check quick.load == 0
        passes.store(1)
        check waitUntil(running.load == 0)
        check waitUntil(quick.load == 1, 400)      # nothing else wakes the loop
        p.settle(50)
      p.close()
      srv.close()

    test "bodyTimeout does not run for a WebSocket that waits":
      begin()
      var cfg = config(h3)
      cfg.bodyTimeout = 1
      var srv = app.start(0, config = cfg)
      let p = newPeer(srv.port, h3)
      p.fill()
      let ws = p.connect("/echo")
      p.settle(3500)
      check echoes.load == 0
      check not (p.closed or p.goaway)
      open[0].store(true)
      check p.gets(p.answer(ws).status == 200)
      p.raw(ws, buildFrame(1, "hello"))
      check p.gets("hello" in p.answer(ws).body)
      p.close()
      srv.close()

suite "running handlers, HTTP/1.1 (" & backend & ")":
  proc ask(s: Socket, verb, path: string): string =
    s.send(verb & " " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")

  proc head(s: Socket): string =
    s.setRecvTimeout(5000)
    while not result.endsWith("\r\n\r\n"):
      let part = s.recv(1)
      if part.len == 0: return
      result.add part

  proc fillH1(s: Socket) =
    ## Half of them with HEAD, half with a whole response.
    for n in 1 .. cap:
      if n mod 2 == 0:
        discard s.ask("HEAD", "/streamed")
        doAssert "200 OK" in s.head()
      else:
        discard s.ask("GET", "/after")
        doAssert s.readHttpResponse().body == "sent"
      doAssert waitUntil(started.load == n)

  test "the next request waits":
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    s.fillH1()
    discard s.ask("GET", "/now")
    check s.recvAvailable(300) == ""
    let before = cpuTime()
    sleep(500)
    check cpuTime() - before < 0.25
    check quick.load == 0
    var other = connectTimeout(srv.port)
    discard other.ask("GET", "/now")
    check other.readHttpResponse().body == "ok"
    passes.store(1)
    check s.readHttpResponse().body == "ok"
    discard s.ask("GET", "/after")                 # takes the free place
    check s.readHttpResponse().body == "sent"
    check waitUntil(started.load == cap + 1)
    s.send("GET /now HTTP/1.1\r\nHost: x\r\n\r\n".repeat(3))
    discard posix.shutdown(s.getFd, SHUT_WR)
    check s.recvAvailable(300) == ""
    open[0].store(true)
    check s.recvUntilClose().count("200 OK") == 3
    s.close()
    other.close()
    srv.close()

  test "requests too large for all of them to be kept":
    # `keep` has no room for the later ones. Their handlers count all the same.
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    let body = "x".repeat(6 * 1024 * 1024)
    for round in 1 .. 3:
      for n in 1 .. cap:
        s.send("POST /after HTTP/1.1\r\nHost: x\r\nContent-Length: " & $body.len &
               "\r\n\r\n" & body)
        doAssert s.readHttpResponse().body == "sent"
        doAssert waitUntil(running.load == n)
      discard s.ask("GET", "/now")
      check s.recvAvailable(200) == ""
      open[0].store(true)
      check s.readHttpResponse().body == "ok"
      check waitUntil(running.load == 0)
      open[0].store(false)
    s.close()
    srv.close()

  test "a client that leaves, and the next one in its place":
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    s.fillH1()
    discard s.ask("GET", "/now")
    sleep(50)
    var hard = TLinger(l_onoff: 1, l_linger: 0)     # with a reset
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                       SockLen(sizeof hard))
    s.close()
    sleep(100)
    var next = connectTimeout(srv.port)
    for _ in 1 .. cap:
      discard next.ask("HEAD", "/streamed?gate=1")
      check "200 OK" in next.head()
    check waitUntil(running.load == 2 * cap)
    discard next.ask("GET", "/now")
    open[0].store(true)
    check waitUntil(running.load == cap)
    check next.recvAvailable(300) == ""
    open[1].store(true)
    check next.readHttpResponse().body == "ok"
    check quick.load == 1
    next.close()
    srv.close()

  test "responseTimeout, and a shutdown":
    begin()
    var cfg = config(false)
    cfg.responseTimeout = 1
    var srv = app.start(0, config = cfg)
    var s = connectTimeout(srv.port)
    s.fillH1()
    discard s.ask("GET", "/now")
    check "503" in s.recvUntilClose(5000)
    check quick.load == 0
    s.close()
    open[0].store(true)
    check waitUntil(running.load == 0)
    srv.close()
    begin()
    srv = app.start(0, config = config(false))
    s = connectTimeout(srv.port)
    s.fillH1()
    discard s.ask("GET", "/now")
    sleep(100)
    createThread(closing, close, addr srv)
    check s.recvAvailable(300) == ""
    open[0].store(true)
    check "200 OK" in s.recvUntilClose(5000)
    joinThread(closing)
    s.close()

suite "running handlers, limits (" & backend & ")":
  test "none with maxConcurrentStreams = 0":
    begin()
    var cfg = config(false)
    cfg.maxConcurrentStreams = 0
    var srv = app.start(0, config = cfg)
    let p = newPeer(srv.port, false)
    p.fill(n = 300)
    let id = p.request("GET", "/now")
    check p.gets(p.answer(id).body == "ok")
    p.close()
    open[0].store(true)
    srv.close()

  when not defined(plainHttp):
    test "an HTTP/3 connection about to be closed starts none":
      begin()
      var cfg = config(true)
      var srv = app.start(0, config = cfg)
      let other = newPeer(srv.port, true)
      let p = newPeer(srv.port, true)
      discard other.request("GET", "/block")
      check other.gets(started.load == 1)
      # All of this is there when the loop looks again.
      for _ in 1 .. cap: discard p.request("GET", "/now")
      p.three.send(p.three.control, data("not allowed here"))
      p.three.poll(0)
      check p.gets(p.three.closed != -1)
      check quick.load == 0
      p.close()
      other.close()
      srv.close()

when not defined(plainHttp): removeDir(certs.cert.parentDir)
