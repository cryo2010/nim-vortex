## One client must not keep a loop thread to itself (#478). Whatever a client
## sends without a pause, frames, chunks, messages or requests, and however much
## the server makes of it, the other connections of the loop get their turn in
## between, and a shutdown ends on time. What waits for its next turn is not lost,
## also when the client has left behind it.

import std/[unittest, net, nativesockets, posix, httpcore, strutils, os, atomics,
            monotimes]
from std/times import inMilliseconds
import vortex
import vortex/http2/frames
import ./helper
import ./h2client
import ./wsclient
when not defined(plainHttp):
  import ./tlsclient
  import ./h3client

const floodSecs = 15           ## far longer than any of the answers below may take

var
  calls: Atomic[int]           ## slow requests and messages so far
  shuts: Atomic[int]           ## requests for /shut that got to their handler
  bodyBytes: Atomic[int]
  lastBody: Atomic[bool]
  stop: Atomic[bool]           ## ends the flood
  flooding: Atomic[bool]
  stopped: Atomic[bool]        ## the loop has ended, rather than been left behind

let app = newVortex()
app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $calls.load))
app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
  sleep(5)
  calls.atomicInc
  res.send(Http200, "slow"))
proc upload(req: Request, res: Response) {.gcsafe.} =
  req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    discard bodyBytes.fetchAdd(chunk.len)
    if last:
      lastBody.store(req.bodyComplete)
      res.send(Http200, "done")
app.post("/up", upload, streaming = true)
proc slowUpload(req: Request, res: Response) {.gcsafe.} =
  req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    sleep(5)
    calls.atomicInc
    if last: res.send(Http200, "done")
app.post("/slowup", slowUpload, streaming = true)
app.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("b".repeat(16_000_000))
  res.finish())
const parked = 100             # streams that wait behind it
type Drain = tuple[stream, pass: uint32]
var drains: array[4 * parked, Drain]     # onDrain calls, in order; see `calls`
app.get("/parked", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("x")
  res.onDrain proc (res: Response) {.gcsafe.} =
    sleep(5)
    {.gcsafe.}: drains[calls.load] = (res.stream, res.core.pass)
    calls.atomicInc
    discard res.write("y".repeat(3000))
    res.finish())
app.get("/shut", proc (req: Request, res: Response) {.gcsafe.} =
  ## The same for a client whose window takes a part of what it is sent.
  shuts.atomicInc
  res.sendHead(Http200, "text/plain")
  discard res.write("x".repeat(3000))
  res.onDrain proc (res: Response) {.gcsafe.} =
    sleep(5)
    {.gcsafe.}: drains[calls.load] = (res.stream, res.core.pass)
    calls.atomicInc
    res.finish())
proc produce(res: Response) {.gcsafe.} =
  while res.write("x".repeat(65536)): discard
  res.onDrain produce
app.get("/endless", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  produce(res))
const ticks = 400              # of 1 ms each and 100 bytes
proc tick(res: Response, sent = 0) {.gcsafe.} =
  ## The pattern of the README, with a source that takes its time, so that the
  ## client keeps up however slow the machine is.
  for i in sent + 1 .. ticks:
    sleep(1)
    calls.atomicInc
    if not res.write("t".repeat(100)) and i < ticks:
      res.onDrain proc (res: Response) {.gcsafe.} = tick(res, i)
      return
  res.finish()
app.get("/ticks", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  tick(res))
app.get("/one", proc (req: Request, res: Response) {.gcsafe.} =
  ## The first write of a response that comes late in a turn.
  sleep(20)
  res.sendHead(Http200, "text/plain")
  if not res.write("event"): res.write(" refused")
  res.finish())
var burstMs: Atomic[int]
app.get("/burst", proc (req: Request, res: Response) {.gcsafe.} =
  let s = res.sse()
  let t0 = getMonoTime()
  for i in 1 .. 20_000: s.send("x")
  burstMs.store(int((getMonoTime() - t0).inMilliseconds))
  s.close())

type Feed = object             ## messages a WebSocket producer has yet to send
  mark, size, ms, left: int
proc feed(ws: WebSocket, todo: Feed) {.gcsafe.} =
  ## The pattern of the guide: send until the backlog is over the mark, and go on
  ## from onDrain. Closes with 4000 after the last message.
  var f = todo
  while f.left > 0:
    sleep(f.ms)
    calls.atomicInc
    dec f.left
    ws.send(($f.left & " ").alignLeft(f.size))        # numbered, down to 0
    if ws.bufferedAmount >= f.mark:
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} = feed(ws, f)
      return
  ws.onDrain = nil
  ws.close(4000)
var drained: Atomic[bool]
proc accept(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    let n = data.split(' ')
    if n.len == 5:
      let f = Feed(mark: parseInt(n[1]), size: parseInt(n[2]), ms: parseInt(n[3]),
                   left: parseInt(n[4]))
      case n[0]
      of "feed": feed(ws, f)
      of "task":
        ws.loop.post((ws, f), proc (arg: (WebSocket, Feed)) {.nimcall, gcsafe.} =
          feed(arg[0], arg[1]))
      of "work":
        ws.onDrain = proc (ws: WebSocket) {.gcsafe.} = drained.store(true)
        ws.blocking(data):
          let n = msg.split(' ')
          var left = parseInt(n[4])
          while left > 0:
            dec left
            drained.store(false)
            ws.send(($left & " ").alignLeft(parseInt(n[2])))
            if ws.bufferedAmount < parseInt(n[1]): continue
            for _ in 0 ..< 5000:
              if drained.load: break
              sleep(1)
            if not drained.load:
              ws.close(4001)   # nobody told it
              break
          ws.close(4000)
      else:                    # "burst": a source that never looks at the backlog
        for left in countdown(f.left - 1, 0):
          sleep(f.ms)
          ws.send(($left & " ").alignLeft(f.size))
        ws.close(4000)
      return
    if data.startsWith("slow"):
      sleep(5)
      calls.atomicInc
    ws.send(data)
app.get("/ws", accept)
app.addRoute(HttpConnect, "/ws", accept)

let (cert, key) = makeCertPair("vortex_fair_")

proc serve(tls = false): Vortex =
  var cfg = initVortexConfig(numThreads = 1, shutdownGrace = 1,
                             maxWsSendBacklog = 8 shl 20)
  cfg.onLoopStop = proc (loop: LoopHandle) {.gcsafe.} = stopped.store(true)
  if tls:
    cfg.certFile = cert
    cfg.keyFile = key
    cfg.http3 = true
  calls.store(0)
  shuts.store(0)
  bodyBytes.store(0)
  lastBody.store(false)
  stop.store(false)
  flooding.store(false)
  stopped.store(false)
  app.start(0, config = cfg)

proc get(path: string): string = "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"

proc ask(port: Port): int =
  ## GET / on a connection of its own: how many slow calls there were until then.
  let s = connectTimeout(port, 10_000)
  defer: s.close()
  s.send(get("/"))
  let body = s.readHttpResponse(10_000).body
  if body.len == 0: -1 else: parseInt(body)

# --- floods -----------------------------------------------------------------

type Flood = object
  port: Port
  opening, piece: string

proc flood(f: Flood) {.thread.} =
  ## Send `opening`, then `piece` again and again, and throw away what comes back.
  let s = connectTimeout(f.port, 10_000)
  s.send(f.opening)
  sleep(300)
  s.getFd.setBlocking(false)
  let t0 = getMonoTime()
  var sink = newString(1 shl 18)
  var at = 0
  while not stop.load and (getMonoTime() - t0).inMilliseconds < floodSecs * 1000:
    let n = posix.send(s.getFd, unsafeAddr f.piece[at], f.piece.len - at, cint(0))
    if n > 0:
      at = (at + n) mod f.piece.len
      flooding.store(true)
    elif errno notin [EAGAIN, EWOULDBLOCK]: break
    while recv(s.getFd, addr sink[0], sink.len, cint(0)) > 0: discard
  s.close()

template underFlood(open, repeated: string, body: untyped) =
  var srv {.inject.} = serve()
  var t: Thread[Flood]
  createThread(t, flood, Flood(port: srv.port, opening: open, piece: repeated))
  check waitUntil(flooding.load)
  sleep(200)
  body
  stop.store(true)
  joinThread(t)
  srv.close()

proc h2Hello(): string =
  result = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  result.addFrameHeader(0, ftSettings, 0, 0)

proc h2Request(verb, path: string): seq[(string, string)] =
  @[(":method", verb), (":scheme", "http"), (":path", path), (":authority", "x")]

proc emptyData(): (string, string) =
  result[0] = h2Hello()
  result[0].addRequest(1, h2Request("POST", "/up"), endStream = false)
  var one = ""
  one.addData(1, "")
  result[1] = one.repeat(10_000)

proc windowUpdates(): (string, string) =
  ## Over many downloads whose windows are shut.
  result[0] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  result[0].addSettingFrame(4, 0)
  result[0].addWindowUpdate(0, 1 shl 30)
  for i in 0 ..< 100: result[0].addRequest(uint32(2 * i + 1), h2Request("GET", "/endless"))
  for i in 0 ..< 100: result[1].addWindowUpdate(uint32(2 * i + 1), 256)
  result[1] = result[1].repeat(20)

const upgrade = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
  "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"

suite "the other connections get their turn under a flood (#478)":
  let floods = {
    "empty DATA frames": emptyData(),
    "WINDOW_UPDATEs for many streams": windowUpdates(),
    "chunks of 1 byte": ("POST /up HTTP/1.1\r\nHost: x\r\n" &
      "Transfer-Encoding: chunked\r\n\r\n", "1\r\nx\r\n".repeat(10_000)),
    "WebSocket messages of 1 byte": (upgrade, buildFrame(1, "a").repeat(10_000)),
    "WebSocket pings": (upgrade, buildFrame(9, "").repeat(10_000)),
    "empty WebSocket fragments": (upgrade & buildFrame(1, "a", fin = false),
                                  buildFrame(0, "", fin = false).repeat(10_000))}
  for (name, sent) in floods:
    let (open, piece) = sent
    test name:
      underFlood(open, piece):
        for _ in 0 ..< 5:
          let t0 = getMonoTime()
          check ask(srv.port) == 0
          check (getMonoTime() - t0).inMilliseconds < 3000

  test "a shutdown ends on time":
    let (open, piece) = emptyData()
    underFlood(open, piece):
      let t0 = getMonoTime()
      srv.close()
      check (getMonoTime() - t0).inMilliseconds < 8000
      check stopped.load

suite "what a write costs":
  test "is no more with many stalled streams on the connection (#503)":
    ## Every write looked at each of them.
    proc burst(stalled: int): int =
      result = high(int)
      for _ in 0 ..< 3:                    # the best of three, for a busy machine
        var srv = serve()
        var c = newH2TestConn(srv.port)
        var batch = ""
        batch.addSettingFrame(4, 0)
        batch.addWindowUpdate(0, 1 shl 30)
        for i in 0 ..< stalled:
          batch.addRequest(uint32(2 * i + 1), h2Request("GET", "/endless"))
        burstMs.store(-1)
        batch.addRequest(uint32(2 * stalled + 1), h2Request("GET", "/burst"))
        c.sendAll(batch)
        for _ in 0 ..< 20_000:
          if burstMs.load >= 0: break
          sleep(1)
        check burstMs.load >= 0
        result = min(result, burstMs.load)
        c.close()
        srv.close()
    let (alone, among) = (burst(0), burst(200))
    checkpoint "alone " & $alone & " ms, among 200 stalled streams " & $among & " ms"
    check among < 3 * alone + 20

suite "one client's work is spread over turns, and none of it is lost (#478)":
  const n = 200                # of 5 ms each: a second in one go

  proc messages(count = n): string =
    for i in 0 ..< count: result.add buildFrame(1, "slow" & $i)
  template checkEchoes(got: string) =
    let frames = parseFrames(got)[0]
    check frames.len >= n
    for i in 0 ..< min(n, frames.len): check frames[i].payload == "slow" & $i

  test "requests of one HTTP/2 batch":
    var srv = serve()
    var c = newH2TestConn(srv.port)
    var batch = ""
    for i in 0 ..< 100: batch.addRequest(uint32(2 * i + 1), h2Request("GET", "/slow"))
    c.sendAll(batch)
    check waitUntil(calls.load > 0)
    check ask(srv.port) in 1 .. 50
    let frames = c.readFrames(10_000, until = proc (f: seq[Frame]): bool =
      f.count(ftHeaders) == 100)
    check frames.count(ftHeaders) == 100
    c.close()
    srv.close()

  proc parkAll(srv: Vortex): H2TestConn =
    ## `parked` responses with an onDrain each, all of them due once the client has
    ## read what is ahead of them.
    result = newH2TestConn(srv.port)
    var batch = ""
    batch.addSettingFrame(4, 1 shl 30)
    batch.addWindowUpdate(0, 1 shl 30)
    batch.addRequest(1, h2Request("GET", "/big"))
    for i in 1 .. parked:
      batch.addRequest(uint32(2 * i + 1), h2Request("GET", "/parked"))
    result.sendAll(batch)
    check ask(srv.port) == 0
    sleep(300)
    check calls.load == 0

  test "onDrain of many HTTP/2 streams, once each and in order (#478)":
    var srv = serve()
    var c = parkAll(srv)
    var ended, got = 0
    var other = -1
    while ended <= parked:
      let frames = c.readFrames(10_000, until = proc (f: seq[Frame]): bool = f.len > 0)
      if frames.len == 0: break
      for f in frames:
        if f.typ != uint8(ftData): continue
        if f.streamId > 1: got += f.payload.len
        if (f.flags and flagEndStream) != 0: inc ended
      if other < 0 and calls.load > 0: other = ask(srv.port)
    check ended == parked + 1
    check other in 1 .. parked div 2
    check calls.load == parked
    var inPass, most = 0
    for i in 0 ..< parked:
      check drains[i].stream == uint32(2 * i + 3)
      inPass = if i > 0 and drains[i].pass == drains[i - 1].pass: inPass + 1 else: 1
      most = max(most, inPass)
    check most <= 9            # a turn looks at the clock every eighth time at least
    check got == parked * 3001
    c.close()
    srv.close()

  test "onDrain of many HTTP/2 streams, the client gone after a few (#478)":
    var srv = serve()
    var c = parkAll(srv)
    while calls.load < 3: discard c.readFrames(5, until = proc (f: seq[Frame]): bool =
      f.len > 0)
    var hard = TLinger(l_onoff: 1, l_linger: 0)
    discard setsockopt(c.sock.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                       SockLen(sizeof(hard)))
    c.close()
    for _ in 0 ..< 2000:
      if calls.load >= parked: break
      sleep(5)
    check ask(srv.port) == parked          # and not one twice
    var seen: set[uint16]
    for i in 0 ..< parked: seen.incl uint16(drains[i].stream)
    check seen.len == parked
    srv.close()

  test "a body sink that takes its time over each DATA frame":
    var srv = serve()
    var c = newH2TestConn(srv.port)
    var batch = ""
    batch.addRequest(1, h2Request("POST", "/slowup"), endStream = false)
    c.sendAll(batch)
    sleep(200)                 # the sink is there, so each frame is a call
    batch = ""
    for i in 1 .. n: batch.addData(1, "x", endStream = i == n)
    c.sendAll(batch)
    while calls.load == 0: sleep(1)
    check ask(srv.port) in 1 .. n div 2
    check c.readFrames(10_000, until = proc (f: seq[Frame]): bool =
      f.hasResponse(1)).hasResponse(1)
    check calls.load == n
    c.close()
    srv.close()

  test "messages of an HTTP/1.1 WebSocket, and the client gone behind them":
    var srv = serve()
    let s = openWs(srv.port, "/ws").sock
    s.send(messages())
    discard shutdown(s.getFd, SHUT_WR)
    check waitUntil(calls.load > 0)
    check ask(srv.port) in 1 .. n div 2
    checkEchoes(s.recvUntilClose(20_000))
    s.close()
    srv.close()

  test "messages of an HTTP/2 WebSocket, and its END_STREAM behind them":
    var srv = serve()
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    var batch = ""
    batch.addData(1, messages(), endStream = true)
    c.sendAll(batch)
    check waitUntil(calls.load > 0)
    check ask(srv.port) in 1 .. n div 2
    checkEchoes(c.streamData(1, (proc (acc: string): bool =
      parseFrames(acc)[0].len >= n), tries = 2 * n))
    c.close()
    srv.close()

  test "the DATA frames of an upload, and the client gone behind them":
    var srv = serve()
    var c = newH2TestConn(srv.port)
    var batch = ""
    batch.addRequest(1, h2Request("POST", "/up"), endStream = false)
    for _ in 0 ..< 50_000: batch.addData(1, "x")
    batch.addData(1, "x", endStream = true)
    c.sendAll(batch)
    discard shutdown(c.sock.getFd, SHUT_WR)
    for _ in 0 ..< 2000:
      if lastBody.load: break
      sleep(5)
    check lastBody.load
    check bodyBytes.load == 50_001
    c.close()
    srv.close()

  when not defined(plainHttp):
    test "requests of one HTTP/3 connection":
      var srv = serve(tls = true)
      let c = h3Connect(int(srv.port))
      let other = h3Connect(int(srv.port))
      var ids: seq[int64]
      for _ in 0 ..< 60: ids.add c.start(headers(request("GET", "/slow")))
      check c.waitFor(10, calls.load > 0)
      let first = other.get("/")
      check first.status == 200
      check parseInt(first.body) < 45
      for id in ids: check c.finish(id, 20).status == 200
      c.close()
      other.close()
      srv.close()

    proc shutAll(c: H3Raw): seq[int64] =
      ## `parked` responses with an onDrain each, freed by a few acknowledgements: the
      ## client has nothing else to do and takes all there is before it answers.
      for _ in 1 .. parked: result.add c.start(headers(request("GET", "/shut")))
      check c.waitFor(10, calls.load > 0)

    test "onDrain of many HTTP/3 streams, once each (#478)":
      var srv = serve(tls = true)
      let c = h3Connect(int(srv.port), window = 200)
      let other = h3Connect(int(srv.port))
      discard c.shutAll()
      let first = other.get("/")
      check first.status == 200
      check parseInt(first.body) in 1 .. parked div 2
      check c.waitFor(10, calls.load >= parked)
      check parseInt(other.get("/").body) == parked       # and not one twice
      var seen: set[uint16]
      var inPass, most = 0
      for i in 0 ..< parked:
        seen.incl uint16(drains[i].stream)
        inPass = if i > 0 and drains[i].pass == drains[i - 1].pass: inPass + 1 else: 1
        most = max(most, inPass)
      check seen.len == parked
      check most <= 9          # a turn looks at the clock every eighth time at least
      check c.closed == -1
      c.close()
      other.close()
      srv.close()

    test "onDrain of many HTTP/3 streams that end after a few (#478)":
      var srv = serve(tls = true)
      let c = h3Connect(int(srv.port), window = 200)
      let other = h3Connect(int(srv.port))
      let ids = c.shutAll()
      check c.waitFor(10, shuts.load > parked div 2)
      for i in countup(0, parked - 1, 3): c.abandon(ids[i])
      c.settle 50
      c.leave()
      check other.waitFor(10, calls.load >= shuts.load)
      # Some may have been given up before they got to their handler.
      let n = parseInt(other.get("/").body)
      check n == shuts.load                              # and not one twice
      var seen: set[uint16]
      for i in 0 ..< n: seen.incl uint16(drains[i].stream)
      check seen.len == n
      c.close()
      other.close()
      srv.close()

    test "messages of an HTTP/3 WebSocket":
      var srv = serve(tls = true)
      let c = h3Connect(int(srv.port))
      let id = c.start(headers(@[(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "https"), (":authority", "localhost"), (":path", "/ws"),
        ("sec-websocket-version", "13")]), fin = false)
      check c.waitFor(10, c.answer(id).status == 200)
      c.send(id, data(messages()), fin = true)
      check c.waitFor(10, calls.load > 0)
      let probe = connectTls(srv.port)
      probe.send(get("/"))
      let got = probe.recvSome()
      check parseInt(got[got.find("\r\n\r\n") + 4 .. ^1]) in 1 .. n div 2
      probe.close()
      check c.waitFor(20, parseFrames(c.answer(id).body)[0].len >= n)
      checkEchoes(c.answer(id).body)
      c.close()
      srv.close()

suite "a producer whose client keeps up lets the others have a turn (#502)":
  test "HTTP/1.1":
    var srv = serve()
    let s = connectTimeout(srv.port, 10_000)
    s.send("GET /ticks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check waitUntil(calls.load > 0)
    check ask(srv.port) in 1 .. ticks div 2
    check s.recvUntilClose(20_000).count('t') >= 100 * ticks
    check calls.load == ticks
    s.close()
    srv.close()

  test "HTTP/2":
    var srv = serve()
    var c = newH2TestConn(srv.port)
    var batch = ""
    batch.addWindowUpdate(0, 1 shl 20)
    for i in 0 ..< 3: batch.addRequest(uint32(2 * i + 1), h2Request("GET", "/ticks"))
    c.sendAll(batch)
    check waitUntil(calls.load > 0)
    check ask(srv.port) in 1 .. ticks div 2
    var got = 0
    for f in c.readFrames(20_000, until = (proc (f: seq[Frame]): bool =
        var ended = 0
        for x in f:
          if x.typ == uint8(ftData) and (x.flags and flagEndStream) != 0: inc ended
        ended == 3)):
      if f.typ == uint8(ftData): got += f.payload.len
    check got == 3 * 100 * ticks
    c.close()
    srv.close()

  when not defined(plainHttp):
    test "HTTP/3":
      var srv = serve(tls = true)
      let c = h3Connect(int(srv.port))
      let other = h3Connect(int(srv.port))
      let id = c.start(headers(request("GET", "/ticks")))
      check c.waitFor(10, calls.load > 0)
      let probe = other.get("/")
      check probe.status == 200
      check parseInt(probe.body) in 1 .. ticks div 2
      check c.finish(id, 20).body.len == 100 * ticks
      c.close()
      other.close()
      srv.close()

  test "one write is not refused because the turn is over":
    var srv = serve()
    let s = connectTimeout(srv.port, 10_000)
    s.send(get("/one"))
    check "refused" notin s.readHttpResponse(10_000).body
    s.close()
    srv.close()

# --- a client of a WebSocket producer -----------------------------------------

type
  Proto = enum h1, h2, h3
  Reader = object
    port: Port
    proto: Proto
    command: string
var
  bytes: Atomic[int]         # of the messages it got
  code: Atomic[int]          # of the close frame
  disorder: Atomic[int]      # messages that did not carry the next number
  last: Atomic[int]

proc note(frames: seq[WsFrame]) =
  for f in frames:
    if f.op == 8: code.store(int(uint8(f.payload[0])) shl 8 or int(uint8(f.payload[1])))
    else:
      discard bytes.fetchAdd(f.payload.len)
      let n = parseInt(f.payload[0 ..< f.payload.find(' ')])
      if n != last.fetchSub(1) - 1: disorder.atomicInc

proc readAll(r: Reader) =
  ## A client that sends the command and then reads as fast as it can.
  case r.proto
  of h1:
    let s = openWs(r.port, "/ws", timeoutMs = 10_000).sock
    s.sendText(r.command)
    try:
      while code.load == 0: note(@[s.recvFrame()])
    except IOError: discard
    s.close()
  of h2:
    var c = newH2TestConn(r.port)
    var batch = ""
    batch.addWindowUpdate(0, 1 shl 29)
    c.sendAll(batch)
    if c.extendedConnect(1, "/ws") == "200":
      batch = ""
      batch.addWindowUpdate(1, 1 shl 29)
      batch.addData(1, buildFrame(1, r.command))
      c.sendAll(batch)
      var got = ""
      for f in c.readFrames(20_000, until = (proc (f: seq[Frame]): bool =
          for x in f:
            if x.typ == uint8(ftRstStream) or (x.typ == uint8(ftData) and
                (x.flags and flagEndStream) != 0): return true)):
        if f.typ == uint8(ftData): got.add f.payload
      note(parseFrames(got)[0])
    c.close()
  of h3:
    when not defined(plainHttp):
      let c = h3Connect(int(r.port))
      let id = c.start(headers(@[(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "https"), (":authority", "localhost"), (":path", "/ws"),
        ("sec-websocket-version", "13")]), fin = false)
      discard c.waitFor(10, c.answer(id).status == 200)
      c.send(id, data(buildFrame(1, r.command)))
      discard c.waitFor(60, c.answer(id).body.endsWith("\x88\x02\x0f\xa0") or
                            c.answer(id).body.endsWith("\x88\x02\x0f\xa1"))
      note(parseFrames(c.answer(id).body)[0])
      c.close()

proc read(r: Reader) {.thread.} =
  {.cast(gcsafe).}: readAll(r)

template during(what: Proto, cmd: string, body: untyped) =
  bytes.store(0)
  code.store(0)
  disorder.store(0)
  last.store(parseInt(cmd.split(' ')[^1]))
  var srv {.inject.} = serve(tls = what == h3)
  var t: Thread[Reader]
  createThread(t, read, Reader(port: srv.port, proto: what, command: cmd))
  body
  joinThread(t)
  srv.close()
  checkpoint $what

suite "a WebSocket producer whose client keeps up lets the others have a turn (#505)":
  for what in h1 .. (when defined(plainHttp): h2 else: h3):
    test "a slow source: " & $what:
      during what, "feed 100000 2000 1 600":
        while calls.load == 0: sleep(1)
        when not defined(plainHttp):
          if what == h3:
            let probe = connectTls(srv.port)
            probe.send(get("/"))
            let got = probe.recvSome()
            check parseInt(got[got.find("\r\n\r\n") + 4 .. ^1]) in 1 .. 300
            probe.close()
        if what != h3: check ask(srv.port) in 1 .. 300
      check code.load == 4000
      check bytes.load == 600 * 2000

    if what != h3:             # where nothing leaves before the end of the turn
      test "a burst over maxWsSendBacklog reaches a client that keeps up: " & $what:
        during what, "burst 0 65536 1 384": discard       # 24 MB, the limit is 8
        check code.load == 4000
        check bytes.load == 24 shl 20

suite "a WebSocket producer that stops for a backlog goes on (#506)":
  # However small its mark is, from wherever it sends, and in order: the loop calls
  # onDrain, never a send of the producer's own.
  for what in h1 .. (when defined(plainHttp): h2 else: h3):
    for mark in [1, 32_000, 200_000]:
      for source in ["feed", "task", "work"]:
        test $what & ", at " & $mark & " bytes, from " &
            (case source
             of "feed": "onMessage"
             of "task": "a posted task"
             else: "a worker"):
          let n = if mark == 1: 100 else: 1000      # one round trip each on h3
          during what, source & " " & $mark & " 1000 0 " & $n: discard
          check code.load == 4000
          check bytes.load == 1000 * n
          check disorder.load == 0
