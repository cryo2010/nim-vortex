## One connection has at most `maxConcurrentStreams` async handlers running, also
## those whose stream has ended before them: a HEAD on a streamed route, or a
## WebSocket the client has closed. The next request waits for one to end, and the
## rest of the connection goes on. The same for as much as one connection's handlers
## may hold of request bodies (#546). Built for asyncdispatch, and with -d:vortexChronos
## for chronos.

import std/[unittest, net, os, strutils, tables, times, atomics, httpcore, deques,
            sequtils,
            importutils]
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
when defined(httpGzip): import vortex/gzip
from vortex/connection import conn
from vortex/http2/codec import h2Conn, H2Conn
import ./helper, ./h2client, ./wsclient
when not defined(plainHttp):
  import ./h3client
  from vortex/http3/ngtcp2/backend as h3backend import h3ConnOf, H3Conn
  let certs = makeCertPair("vortex_handler_cap_")

const cap = 4

var
  open: array[4, Atomic[bool]]     ## the handlers that wait at this gate may go on
  passes: Atomic[int]              ## so many of those at gate 0 may
  started, running, quick, echoes: Atomic[int]
  faults: Atomic[int]              ## what the server reported and no test meant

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

proc defective() {.async.} =
  await nap(1)
  raise newException(IndexDefect, "as a test")

proc streamed(req: Request, res: Response) {.async.} =
  let gate = req.gateOf
  res.sendHead(Http200, "text/plain")
  await work(gate)
  if req.path == "/raise": raise newException(ValueError, "as a test")
  when defined(vortexChronos):
    if req.path == "/cancel": raise newException(CancelledError, "as a test")
  if req.path == "/defect": raise newException(IndexDefect, "as a test")
  if req.path == "/nested": await defective()
  res.finish()

proc after(req: Request, res: Response) {.async.} =
  await nap(1)                       # an answer outside the call of the handler
  res.send(Http200, "sent")
  await work(0)

proc now(req: Request, res: Response) {.async.} =
  discard quick.fetchAdd(1)
  res.send(Http200, "ok")

proc busyWs(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg): await work(0)

proc queued(req: Request): int =
  ## How many streams the connection of `req` has in line for a handler.
  when not defined(plainHttp):
    if req.fd < 0:
      privateAccess(H3Conn)
      return h3ConnOf(req.core, req.fd, req.gen).ready.len
  h2Conn(req.core.conn(req.fd, req.gen)).ready.len

proc echo(req: Request, res: Response) {.async.} =
  discard echoes.fetchAdd(1)
  if req.path == "/late": await nap(1200)
  let ws = req.acceptWebSocket()
  ws.messages(msg):
    if msg == "queue": ws.send("<" & $req.queued & ">")
    else: ws.send(msg)

proc refuse(req: Request, res: Response) {.async.} =
  res.send(Http403, "no")
  await work(0)

proc tasks(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync: await work(0)

proc both(req: Request, res: Response) {.async.} =
  ## Its handler and its messages' tasks run at once.
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync: await work(0)
  await work(1)

proc body(req: Request, res: Response) {.async.} =
  let mine = req.body
  let gate = req.gateOf
  let first = req.path == "/bodyafter"
  if first: res.send(Http200, $mine.len)
  await work(gate)
  if not first: res.send(Http200, $mine.len)

proc upload(req: Request, res: Response) {.async.} =
  var n = 0
  discard started.fetchAdd(1)
  while true:
    let part = await req.read()
    if part.len == 0: break
    n += part.len
  res.send(Http200, $n)

var seen: Atomic[int]            ## what the handlers of /slow had of their bodies

proc slow(req: Request, res: Response) {.async.} =
  ## Answers with more than the client takes, and reads its body after that.
  let answer = repeat('a', 20_000)
  if req.path == "/slow/stream":
    res.sendHead(Http200, "text/plain")
    discard res.write(answer)
    res.finish()
  else: res.send(Http200, answer)
  if req.path != "/slow/now": await nap(20)
  discard seen.fetchAdd(req.body.len)

proc sendLater(res: Response, path: string) {.async.} =
  if path == "/late/gated":
    await work(0)
    res.send(Http200, "a")
    return
  await nap(20)
  if path == "/late/stream":
    res.sendHead(Http200, "text/plain")
    discard res.write(repeat('a', 20_000))
    res.finish()
  else: res.send(Http200, repeat('a', 20_000))

proc slowLate(req: Request, res: Response) {.gcsafe.} =
  ## The response comes after the handler, from nothing that the server knows of.
  let answer = sendLater(res, req.path)
  when defined(vortexChronos): asyncSpawn answer
  else: asyncCheck answer

template withConn(req: Request, conn, body: untyped) =
  ## `body` with the H2Conn or H3Conn of the request, unless that has gone.
  privateAccess(H2Conn)
  when not defined(plainHttp):
    privateAccess(H3Conn)
    if req.fd < 0:
      let conn {.inject.} = h3ConnOf(req.core, req.fd, req.gen)
      if conn != nil: body
  if req.fd >= 0:
    let c = req.core.conn(req.fd, req.gen)
    if c != nil:
      let conn {.inject.} = h2Conn(c)
      body

var holds, waiting: Atomic[int]   ## bytes, of all streams and of those not started

proc measure(req: Request, res: Response) {.gcsafe.} =
  var n = 0
  req.withConn(conn):
    for st in conn.streams.values: n += st.body.len
    waiting.store(conn.bufferedBytes)
  holds.store(n)
  res.send(Http200, "ok")

var inputs: Atomic[int]           ## uploads that hold the connection's credit open

proc uploads(req: Request, res: Response) {.gcsafe.} =
  req.withConn(conn): inputs.store(conn.inputStreams)
  res.send(Http200, "ok")

proc age(req: Request, res: Response) {.async.} =
  ## The time that the connection's credit may be withheld is over each time.
  discard running.fetchAdd(1)
  while not open[3].load:
    await nap(300)
    req.withConn(conn):
      if conn.holdUntil > 0: conn.holdUntil = req.core.nowSec
  discard running.fetchAdd(-1)
  res.send(Http200, "ok")

proc uploadBegun(req: Request, res: Response) {.async.} =
  ## Its response has begun when the body goes over the limit.
  res.sendHead(Http200, "text/plain")
  await res.write("begun")
  while (await req.read()).len > 0: discard
  res.finish()

let app = newVortex()
app.get("/measure", measure)
app.get("/age", age)
app.get("/uploads", uploads)
app.post("/late/stream", slowLate)
app.post("/slow/now", slow)
app.post("/slow/later", slow)
app.post("/slow/stream", slow)
app.post("/late", slowLate)
app.post("/late/gated", slowLate)
app.get("/held", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $req.core.bodiesHeld))
app.get("/streamed", streamed)
app.get("/raise", streamed)
app.get("/cancel", streamed)
app.get("/defect", streamed)
app.get("/nested", streamed)
app.get("/after", after)
app.post("/after", after)
app.get("/now", now)
app.ws("/busy", busyWs)
app.ws("/echo", echo)
app.ws("/late", echo)
app.ws("/refuse", refuse)
app.addRoute(HttpConnect, "/both", toHandler(both))
app.addRoute(HttpGet, "/tasks", RequestHandler(tasks))
app.addRoute(HttpConnect, "/tasks", RequestHandler(tasks))
app.post("/upload", upload, streaming = true)
app.post("/small", upload, streaming = true, maxBodySize = 10)
app.post("/small/begun", uploadBegun, streaming = true, maxBodySize = 10)
app.post("/body", body)
app.post("/bodyafter", body)

proc config(tls: bool, streams = cap, responseTimeout = 0, bodyTimeout = 30,
            keepAliveTimeout = 60): VortexConfig =
  result = initVortexConfig(numThreads = 1, maxConcurrentStreams = streams,
                            maxResetStreams = 1000, bodyTimeout = bodyTimeout,
                            responseTimeout = responseTimeout,
                            keepAliveTimeout = keepAliveTimeout,
                            wsPongTimeout = 1,       # a busy handler is waited for
                            onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
    if "as a test" notin e.msg:
      echo "    reported: ", e.name, ": ", e.msg
      discard faults.fetchAdd(1))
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
  unsent: OrderedTable[int64, string]   ## HTTP/2 uploads that wait for credit
  partial: seq[int64]                   ## those that are not to end
  whole: bool                           ## no DATA frame smaller than it need be
  windows: Table[int64, int]            ## what the server allows, 0: in all
  resets: Table[int64, int]

proc newPeer(port: Port, h3: bool, shut = false): Peer =
  ## `shut`: its window lets no response through.
  result = Peer(h3: h3, sid: 1, windows: {0'i64: 65535}.toTable)
  when not defined(plainHttp):
    if h3:
      result.three = h3Connect(int(port), window = int(shut))
      return
  result.two = newH2TestConn(port)
  if shut:
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 0)
    result.two.sendRaw(f)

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

proc sendUploads(p: Peer) =
  ## As much of `unsent` as the server's windows allow, one after the other.
  var f = ""
  for id, rest in p.unsent.mpairs:
    while rest.len > 0:
      let n = min(min(p.windows[0], p.windows[id]), min(rest.len, 16_384))
      if n <= 0 or p.whole and n < min(rest.len, 16_384): break
      f.addData(uint32(id), rest[0 ..< n],
                endStream = n == rest.len and id notin p.partial)
      p.windows[0] -= n
      p.windows[id] -= n
      rest = rest[n .. ^1]
  if f.len > 0: p.two.sendRaw(f)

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

proc post(p: Peer, path, body: string, encoding = "", fin = true): int64 =
  ## A POST that is sent as the server gives credit for it, by `pump`.
  let more = if encoding.len > 0: @[("content-encoding", encoding)] else: @[]
  when not defined(plainHttp):
    if p.h3:
      result = p.three.start(headers(h3client.request("POST", path, more)) &
                             data(body), fin)
      p.three.poll(0)
      return
  result = int64(p.sid)
  p.sid += 2
  var f = ""
  f.addRequest(uint32(result), @[(":method", "POST"), (":scheme", "http"),
    (":path", path), (":authority", "localhost")] & more, endStream = false)
  p.two.sendRaw(f)
  p.unsent[result] = body
  if not fin: p.partial.add result
  p.windows[result] = 65535
  p.sendUploads()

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
    elif f.typ == uint8(ftWindowUpdate):
      p.windows.mgetOrPut(id, 0).inc int(get32(f.payload, 0))
    elif f.typ == uint8(ftRstStream):
      discard p.resets.hasKeyOrPut(id, int(get32(f.payload, 0)))
      p.unsent.del id
    elif f.typ == uint8(ftPing) and (f.flags and flagAck) != 0: inc p.pongs
    if f.typ in {uint8(ftHeaders), uint8(ftData)} and (f.flags and flagEndStream) != 0:
      p.answers.mgetOrPut(id).ended = true
  p.sendUploads()

proc resetCode(p: Peer, id: int64): int =
  when not defined(plainHttp):
    if p.h3: return int(p.three.answer(id).reset)
  p.resets.getOrDefault(id, -1)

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
  for n in [addr started, addr passes, addr quick, addr echoes, addr faults]: n[].store(0)

proc fill(p: Peer, path = "/streamed", n = cap) =
  ## `n` handlers that run on after their stream.
  let before = started.load
  var ids: seq[int64]
  for _ in 1 .. n: ids.add p.request("HEAD", path)
  doAssert p.gets(started.load == before + n), "not started: " & $started.load
  for id in ids: doAssert p.gets(p.answer(id).ended), "still open"

type End = enum
  CloseFrame = "a close frame", StreamEnd = "the end of the stream",
  BadFrame = "a malformed frame"

proc fillWs(p: Peer, way = CloseFrame) =
  ## The same with WebSockets that the client ends.
  var ids: seq[int64]
  for n in 1 .. cap:
    let ws = p.connect("/busy")
    doAssert p.gets(p.answer(ws).status == 200), "not accepted"
    p.raw(ws, buildFrame(1, "hi"))
    doAssert p.gets(started.load == n), "not started: " & $started.load
    p.raw(ws, (case way
               of CloseFrame: buildFrame(8, "\x03\xe8")
               of StreamEnd: ""
               of BadFrame: "\xff\x00"), fin = true)
    ids.add ws
  for ws in ids: doAssert p.gets(p.answer(ws).ended), "still open"

var closing: Thread[ptr Vortex]

proc close(srv: ptr Vortex) {.thread.} =
  {.cast(gcsafe).}: srv[].close()

template withPeer(h3: bool, cfg: VortexConfig, body: untyped) =
  begin()
  var srv {.inject.} = app.start(0, config = cfg)
  try:
    let p {.inject.} = newPeer(srv.port, h3)
    body
    p.close()
    check faults.load == 0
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
      withPeer(h3, config(h3)):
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

    for way in End:
      test "a WebSocket that the client ends with " & $way:
        withPeer(h3, config(h3)):
          p.fillWs(way)
          let id = p.request("GET", "/now")
          check p.waits(id)
          passes.store(1)
          check p.gets(p.answer(id).body == "ok")

    test "a WebSocket has one place, for its handler and all its messages":
      withPeer(h3, config(h3)):
        for path in ["/tasks", "/both"]:
          let ws = p.connect(path)
          check p.gets(p.answer(ws).status == 200)
          for _ in 1 .. 2 * cap: p.raw(ws, buildFrame(1, "hi"))
        check p.gets(started.load == 4 * cap + 1)
        p.fill(n = cap - 3)
        let id = p.request("GET", "/now")
        check p.gets(p.answer(id).body == "ok")
        open[1].store(true)                        # the handler of /both ends
        check waitUntil(running.load == 5 * cap - 3)
        p.fill(n = 1)
        quick.store(0)
        let late = p.request("GET", "/now")
        check p.waits(late)
        open[0].store(true)
        check p.gets(p.answer(late).body == "ok")

    test "what is open goes on":
      withPeer(h3, config(h3)):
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
      withPeer(h3, config(h3)):
        let ws = p.connect("/echo")
        check p.gets(p.answer(ws).status == 200)
        p.fill(n = cap - 1)
        let first = p.request("GET", "/now")
        for _ in 1 .. 10 * cap:
          p.reset(p.request("GET", "/now"))
          p.pump(1)
        let last = p.request("GET", "/now")
        check p.waits(last)
        # Most of those that are gone are out of the line, and none that is not.
        p.raw(ws, buildFrame(1, "queue"))
        check p.gets('>' in p.answer(ws).body)
        let line = parseInt(p.answer(ws).body.split('<')[1].split('>')[0])
        check line in 2 .. 2 * cap
        passes.store(1)
        for id in [first, last]: check p.gets(p.answer(id).body == "ok")
        p.settle()
        check quick.load == 2

    test "a connection that goes, and the next one in its place":
      withPeer(h3, config(h3)):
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

    for path in ["/raise", "/cancel", "/defect", "/nested"]:
      if path == "/cancel" and not defined(vortexChronos): continue
      test "handlers that end by " & path:
        withPeer(h3, config(h3)):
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
      withPeer(h3, config(h3)):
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
        withPeer(h3, config(h3)):
          p.fillWs()                               # whose end wakes nothing else
          let id = p.request("GET", "/now")
          discard posix.shutdown(p.two.sock.getFd, SHUT_WR)
          check p.waits(id)
          open[0].store(true)
          check p.gets(p.answer(id).body == "ok")

    test "nothing spins meanwhile":
      withPeer(h3, config(h3)):
        p.fill()
        check p.waits(p.request("GET", "/now"))
        let before = cpuTime()
        sleep(1000)
        check cpuTime() - before < 0.5

    test "responseTimeout answers what waits":
      withPeer(h3, config(h3, responseTimeout = 1)):
        p.fill()
        let id = p.request("GET", "/now")
        check p.gets(p.answer(id).status == 503)
        open[0].store(true)
        let next = p.request("GET", "/now")
        check p.gets(p.answer(next).body == "ok")
        check quick.load == 1                      # the first never ran

    test "a 503 that the client's window holds back":
      withPeer(h3, config(h3, responseTimeout = 1)):
        let slow = newPeer(srv.port, h3, shut = true)
        for n in 1 .. cap:
          let id = slow.request("GET", "/streamed")
          check slow.gets(started.load == n)
          slow.reset(id)
        let id = slow.request("GET", "/now")
        slow.settle(4000)
        open[0].store(true)
        check waitUntil(running.load == 0)
        slow.settle()
        check quick.load == 0                      # its stream is open still
        check not slow.answer(id).ended
        slow.close()

    test "the next one starts at once":
      withPeer(h3, config(h3, streams = 1)):
        var soonest = Inf                          # one slow round proves nothing
        for _ in 1 .. 3:
          quick.store(0)
          p.fill(n = 1)
          discard p.request("GET", "/now")
          p.settle(50)
          check quick.load == 0
          passes.store(1)
          check waitUntil(running.load == 0)
          let t0 = epochTime()
          check waitUntil(quick.load == 1)
          soonest = min(soonest, epochTime() - t0)
          p.settle(50)
        check soonest < 0.4                        # nothing else wakes the loop

    test "bodyTimeout does not run for a WebSocket that waits":
      withPeer(h3, config(h3, bodyTimeout = 2)):
        # Several, as the time each has left when its handler is called differs.
        # From then on it is all of bodyTimeout, and the handler takes 1.2 s of it.
        var peers = @[p]
        for _ in 1 .. 3: peers.add newPeer(srv.port, h3)
        var ids: seq[int64]
        for peer in peers:
          # HTTP/2 times uploads otherwise beside an open WebSocket.
          let ws = peer.connect("/echo")
          check peer.gets(peer.answer(ws).status == 200)
          peer.fill(n = cap - 1)
          ids.add peer.connect("/late")
          for each in peers: each.settle(150)
        for _ in 1 .. 20:
          for peer in peers: peer.settle(50)
        check echoes.load == peers.len
        open[0].store(true)
        for n, peer in peers:
          check peer.gets(peer.answer(ids[n]).status == 200)
          check not (peer.closed or peer.goaway)
          peer.raw(ids[n], buildFrame(1, "hello"))
          check peer.gets("hello" in peer.answer(ids[n]).body)
          if n > 0: peer.close()

suite "running handlers, HTTP/1.1 (" & backend & ")":
  proc ask(s: Socket, verb, path: string, more = "") =
    s.send(verb & " " & path & " HTTP/1.1\r\nHost: x\r\n" & more & "\r\n")

  proc head(s: Socket): string =
    s.setRecvTimeout(5000)
    while not result.endsWith("\r\n\r\n"):
      let part = s.recv(1)
      if part.len == 0: return
      result.add part

  proc fillH1(s: Socket, n = cap) =
    ## Half of them with HEAD, half with a whole response.
    for n in 1 .. n:
      if n mod 2 == 1:
        s.ask("HEAD", "/streamed")
        doAssert "200 OK" in s.head()
      else:
        s.ask("GET", "/after")
        doAssert s.readHttpResponse().body == "sent"
      doAssert waitUntil(started.load == n)

  test "the next request waits":
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    s.fillH1()
    s.ask("GET", "/now")
    check s.recvAvailable(300) == ""
    let before = cpuTime()
    sleep(500)
    check cpuTime() - before < 0.25
    check quick.load == 0
    var other = connectTimeout(srv.port)
    other.ask("GET", "/now")
    check other.readHttpResponse().body == "ok"
    passes.store(1)
    check s.readHttpResponse().body == "ok"
    s.ask("GET", "/after")                 # takes the free place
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

  test "handlers that have refused a WebSocket":
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    for n in 1 .. cap:
      s.ask("GET", "/refuse", "Connection: Upgrade\r\nUpgrade: websocket\r\n" &
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
      check s.readHttpResponse().body == "no"
      check waitUntil(started.load == n)
    s.ask("GET", "/now")
    check s.recvAvailable(300) == ""
    open[0].store(true)
    check s.readHttpResponse().body == "ok"
    s.close()
    srv.close()

  test "an upload that takes the last place goes on":
    begin()
    var srv = app.start(0, config = config(false))
    var s = connectTimeout(srv.port)
    s.fillH1(cap - 1)
    s.send("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\n\r\n")
    check waitUntil(started.load == cap)
    for _ in 1 .. 2:
      s.send("x".repeat(1000))
      sleep(50)
    check s.readHttpResponse().body == "2000"
    open[0].store(true)
    s.close()
    srv.close()

  test "keepAliveTimeout does not run for a request that waits":
    begin()
    var srv = app.start(0, config = config(false, keepAliveTimeout = 2))
    var s = connectTimeout(srv.port)
    s.fillH1()
    s.ask("GET", "/now")
    check s.recvAvailable(4500) == ""
    open[0].store(true)
    check s.readHttpResponse().body == "ok"
    s.close()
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
      s.ask("GET", "/now")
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
    s.ask("GET", "/now")
    sleep(50)
    var hard = TLinger(l_onoff: 1, l_linger: 0)     # with a reset
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                       SockLen(sizeof hard))
    s.close()
    sleep(100)
    var next = connectTimeout(srv.port)
    for _ in 1 .. cap:
      next.ask("HEAD", "/streamed?gate=1")
      check "200 OK" in next.head()
    check waitUntil(running.load == 2 * cap)
    next.ask("GET", "/now")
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
    var srv = app.start(0, config = config(false, responseTimeout = 1))
    var s = connectTimeout(srv.port)
    s.fillH1()
    check s.recvAvailable(2500) == ""              # there is no request to answer
    s.ask("GET", "/now")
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
    s.ask("GET", "/now")
    sleep(100)
    createThread(closing, close, addr srv)
    check s.recvAvailable(300) == ""
    open[0].store(true)
    check "200 OK" in s.recvUntilClose(5000)
    joinThread(closing)
    s.close()

  when not defined(plainHttp):
    test "what OpenSSL holds of the pipelined requests is read":
      begin()
      var cfg = config(true)
      cfg.maxConcurrentStreams = 1
      var srv = app.start(0, config = cfg)
      var s = connectTimeout(srv.port)
      newContext(verifyMode = CVerifyNone).wrapConnectedSocket(s, handshakeAsClient)
      s.send("GET /streamed HTTP/1.1\r\nHost: x\r\n\r\n")
      check waitUntil(started.load == 1)
      # One record that is more than the receive buffer takes meanwhile. Its first
      # request reads its body, which has the connection read on, and holds the next.
      const more = 300
      s.send("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n" &
             "x".repeat(1000) & "GET /now HTTP/1.1\r\nHost: x\r\n\r\n".repeat(more))
      sleep(200)
      open[0].store(true)
      check waitUntil(quick.load == more, 5000)
      s.close()
      srv.close()

const
  most = 100_000               # what the handlers of one connection may hold
  large = repeat('x', 60_000)  # so two of these: at the first there is room yet

proc bodies(h3: bool, streams = 64): VortexConfig =
  result = config(h3, streams = streams)
  result.maxBodySize = most
  when defined(httpGzip): result.decompressRequest = true
  result.h2StreamWindow = 65535
  result.h2ConnWindow = 65535
  result.h3StreamWindow = most
  result.h3ConnWindow = most

for h3 in [false, true]:
  if h3 and defined(plainHttp): continue
  suite "held bodies, HTTP/" & (if h3: "3" else: "2") & " (" & backend & "):":
    test "the next waits until one is done, the rest goes on (#546)":
      withPeer(h3, bodies(h3)):
        var ids: seq[int64]
        for _ in 1 .. 3: ids.add p.post("/body", large)
        check p.gets(started.load == 2)
        p.settle(300)
        check started.load == 2
        let get = p.request("GET", "/now")
        check p.gets(p.answer(get).body == "ok")
        # More than may wait as well: the rest is not refused but gets no credit.
        for _ in 4 .. 12: ids.add p.post("/body", large)
        p.settle(300)
        for n in 3 .. 6:                            # one by one
          discard passes.fetchAdd(1)
          check p.gets(started.load == n)
          p.settle(50)
          check started.load == n
        open[0].store(true)
        for id in ids:
          check p.gets(p.answer(id).body == $large.len)
          check p.resetCode(id) == -1
        check not p.goaway

    test "each that waits has its turn, though the client sends no more":
      for (path, streams) in {"/body": 64, "/body": 4, "/late/gated": 64}:
        checkpoint path & " " & $streams
        withPeer(h3, bodies(h3, streams)):
          for n in [60_000, 60_000, 60_000, 40_000]: discard p.post(path, repeat('x', n))
          p.settle(300)
          check started.load == 2
          for n in 3 .. 4:
            discard passes.fetchAdd(1)
            check waitUntil(started.load == n, 3000)
          open[0].store(true)
          check waitUntil(running.load == 0)

    test "a response that the client does not take holds up nobody":
      withPeer(h3, bodies(h3)):
        let shut = newPeer(srv.port, h3, shut = true)
        for path in ["/slow/now", "/slow/later", "/slow/stream", "/late",
                     "/late/stream"]:
          checkpoint path
          seen.store(0)
          for n in 1 .. 4:
            discard shut.post(path, large)
            if "/late" notin path: check shut.gets(seen.load == n * large.len, 3000)
          started.store(0)
          discard shut.post("/body", large)
          check shut.gets(started.load == 1, 3000)
          passes.store(1)
          check waitUntil(running.load == 0)
          holds.store(-1)
          for _ in 1 .. 20:                      # nor is their memory in use
            if holds.load == 0: break
            discard shut.request("GET", "/measure")
            shut.settle(50)
          check holds.load == 0
        shut.close()
        let id = p.request("GET", "/held")
        check p.gets(p.answer(id).body == "0")

    test "a small one does not wait":
      withPeer(h3, bodies(h3)):
        for _ in 1 .. 3: discard p.post("/body", large)
        check p.gets(started.load == 2)
        let id = p.post("/body?gate=1", "small")
        open[1].store(true)
        check p.gets(p.answer(id).body == "5")
        check started.load == 3

    test "a handler that goes on without its stream has its body still":
      withPeer(h3, bodies(h3)):
        for path in ["/bodyafter", "/body"]:
          let first = p.post(path, large)
          check p.gets(started.load == 1)
          if path == "/bodyafter": check p.gets(p.answer(first).ended)
          else: p.reset(first)
          discard p.post("/body", large)
          check p.gets(started.load == 2)
          let third = p.post("/body", large)
          p.settle()
          check started.load == 2
          open[0].store(true)
          check p.gets(p.answer(third).ended)
          check waitUntil(running.load == 0)
          open[0].store(false)
          started.store(0)

    test "one whose client leaves while it waits makes room for the next":
      withPeer(h3, bodies(h3)):
        for _ in 1 .. 2: discard p.post("/body", large)
        check p.gets(started.load == 2)
        let gone = p.post("/body", large)
        p.settle()
        p.reset(gone)
        let next = p.post("/body", large)
        p.settle()
        open[0].store(true)
        check p.gets(p.answer(next).body == $large.len)
        check started.load == 3

    test "a handler that reads its upload is not starved":
      withPeer(h3, bodies(h3)):
        let up = p.request("POST", "/upload", fin = false)
        check p.gets(started.load == 1)
        var ids: seq[int64]
        for _ in 1 .. 8: ids.add p.post("/body", large)
        # With an upload that needs the window, what does not fit is refused, and may
        # be sent again. That is not what an ordinary client meets, but it goes on.
        check p.gets(started.load == 3)
        p.settle(300)
        when not defined(plainHttp):
          if h3: p.three.send(up, data(repeat('u', 90_000)), true)
        if not h3:
          p.unsent[up] = repeat('u', 90_000)
          p.windows[up] = 65535
        check p.gets(p.answer(up).body == "90000")
        check started.load == 3
        open[0].store(true)
        for id in ids:
          check p.gets(p.answer(id).ended or p.resetCode(id) != -1)
          if p.resetCode(id) != -1:
            check p.resetCode(id) == (if h3: 0x010b else: int(errRefusedStream))
        check not p.goaway

    test "an upload that was refused on its way needs no credit any more":
      # Its 413 waits for the client's window, so the stream is still open.
      withPeer(h3, bodies(h3)):
        let shut = newPeer(srv.port, h3, shut = true)
        defer: shut.close()
        proc counted(): int =
          inputs.store(-1)
          discard shut.request("GET", "/uploads")
          check shut.gets(inputs.load != -1)
          inputs.load
        let up = shut.post("/small", "12345", fin = false)
        check shut.gets(counted() == 1)
        shut.raw(up, "678901")
        check shut.gets(counted() == 0)

    test "nor does one that is reset":
      withPeer(h3, bodies(h3)):
        let up = p.post("/small/begun", "12345", fin = false)
        check p.gets(p.answer(up).body == "begun")
        inputs.store(-1)
        # Both at once: the client ends its side as soon as it hears of the reset.
        when not defined(plainHttp):
          if h3:
            p.three.send(up, data("678901"), false)
            discard p.three.start(headers(h3client.request("GET", "/uploads")))
        if not h3:
          p.raw(up, "678901")
          discard p.request("GET", "/uploads")
        check p.gets(inputs.load != -1)
        check inputs.load == 0
        check p.gets(p.resetCode(up) != -1)

    test "handlers that wait for what the client cannot send":
      # The bodies that wait use up the connection's credit, which over HTTP/3 a new
      # request needs too. So that ends, and what does not fit is refused.
      for (timeout, whole) in {2: false, 2: true, 0: false}:
        if h3 and whole: continue
        checkpoint $timeout & " " & $whole
        var cfg = bodies(h3)
        cfg.bodyTimeout = timeout
        withPeer(h3, cfg):
          p.whole = whole                          # leaves some of the window
          var ids: seq[int64]
          if timeout == 0: discard p.request("GET", "/age")
          for _ in 1 .. 12: ids.add p.post("/body", large)
          # `whole`: bodyTimeout ends at the same time that credit is given.
          p.settle(if whole: 100 else: 500)
          check started.load == 2
          let get = p.request("GET", "/now")
          check p.gets(p.answer(get).body == "ok", 8000)
          check p.gets(ids.countIt(p.resetCode(it) != -1) > 0, 8000)
          check started.load == 2
          check not p.goaway
          open[0].store(true)
          for id in ids:
            check p.gets(p.answer(id).body == $large.len or p.resetCode(id) != -1)
            if p.resetCode(id) != -1:
              check p.resetCode(id) == (if h3: 0x010b else: int(errRefusedStream))
          for id in ids[0 .. 1]: check p.resetCode(id) == -1
          # It was for that time only: what is too much is not refused any more.
          open[3].store(true)
          check waitUntil(running.load == 0)
          open[0].store(false)
          ids.setLen(0)
          for _ in 1 .. 8: ids.add p.post("/body", large)
          p.settle(500)
          open[0].store(true)
          for id in ids: check p.gets(p.answer(id).body == $large.len)

    for way in ["a small upload that ends", "an upload that is read",
                "a reset of all that wait"]:
      test "no more than a window comes on top, after " & way:
        withPeer(h3, bodies(h3)):
          let over = way == "a small upload that ends"
          var spare: seq[int64]
          for _ in 1 .. 5:
            spare.add p.post("/body", repeat('x', if over: 1 else: 2000),
                             fin = false)
          for _ in 1 .. 2: discard p.post("/body", large)
          check p.gets(started.load == 2)
          if over: discard p.request("GET", "/age")
          for n, id in spare:
            case way
            of "a small upload that ends":
              for _ in 1 .. 3: discard p.post("/body", large)
              p.settle(1700)                       # so there is credit again
              p.raw(id, "", fin = true)
              check p.gets(started.load == 3 + n)
            of "an upload that is read":
              discard p.post("/body", large)
              p.settle(200)
              let up = p.request("POST", "/upload", fin = false)
              p.settle(200)
              p.raw(up, "", fin = true)
              check p.gets(p.answer(up).body == "0")
            else:
              p.raw(id, "", fin = true)
              for _ in 1 .. 2: discard p.post("/body", large, fin = false)
              p.settle(200)
              p.reset(id)
              p.settle(200)
          waiting.store(-1)
          discard p.request("GET", "/measure")
          check p.gets(waiting.load != -1)
          check waiting.load <= most + (if h3: most else: 65535)

    test "responseTimeout and a shutdown while some wait":
      begin()
      var cfg = bodies(h3)
      cfg.responseTimeout = 1
      var srv = app.start(0, config = cfg)
      var p = newPeer(srv.port, h3)
      var ids: seq[int64]
      for _ in 1 .. 3: ids.add p.post("/body?gate=1", large)
      for id in ids: check p.gets(p.answer(id).status == 503)
      check started.load == 2                       # those run on
      ids.add p.post("/body", large)
      p.settle(200)
      check started.load == 2
      open[1].store(true)
      check p.gets(started.load == 3)
      open[0].store(true)
      check p.gets(p.answer(ids[3]).status == 200)
      check waitUntil(running.load == 0)
      p.close()
      srv.close()
      begin()
      srv = app.start(0, config = bodies(h3))
      p = newPeer(srv.port, h3)
      ids.setLen(0)
      for _ in 1 .. 3: ids.add p.post("/body", large)
      p.settle(300)
      check started.load == 2
      createThread(closing, close, addr srv)
      p.settle(300)
      open[0].store(true)
      for id in ids: check p.gets(p.answer(id).body == $large.len)
      joinThread(closing)
      p.close()
      check faults.load == 0

    test "a connection for each of several loops":
      begin()
      var cfg = bodies(h3)
      cfg.numThreads = 3
      var srv = app.start(0, config = cfg)
      var peers: seq[Peer]
      for _ in 1 .. 8: peers.add newPeer(srv.port, h3)
      var ids: seq[seq[int64]]
      for p in peers:
        var mine: seq[int64]
        for _ in 1 .. 5: mine.add p.post("/body", large)
        ids.add mine
      for p in peers: p.settle(100)
      check started.load == 2 * peers.len
      open[0].store(true)
      for i, p in peers:
        for id in ids[i]: check p.gets(p.answer(id).body == $large.len)
        p.close()
      srv.close()

    when defined(httpGzip):
      test "it is the decoded size that counts":
        # 90000 times 'x', by gzip.
        let packed = gzip(repeat('x', 90_000))
        check packed.len < most div 64
        withPeer(h3, bodies(h3)):
          var ids: seq[int64]
          for _ in 1 .. 20: ids.add p.post("/body", packed, "gzip")
          check p.gets(started.load == 2)
          p.settle(300)
          check started.load == 2
          open[0].store(true)
          for id in ids: check p.gets(p.answer(id).body == "90000")

suite "running handlers, limits (" & backend & ")":
  test "none with maxConcurrentStreams = 0":
    withPeer(false, config(false, streams = 0)):
      p.fill(n = 300)
      let id = p.request("GET", "/now")
      check p.gets(p.answer(id).body == "ok")

  when not defined(plainHttp):
    test "an HTTP/3 connection about to be closed starts none":
      withPeer(true, config(true)):
        # In one datagram, so the server has read all of it before it calls any.
        for _ in 1 .. cap:
          discard p.three.start(headers(h3client.request("GET", "/now")))
        p.three.send(p.three.control, data("not allowed here"))
        p.three.poll()
        check p.gets(p.three.closed != -1)
        check quick.load == 0

when not defined(plainHttp): removeDir(certs.cert.parentDir)
