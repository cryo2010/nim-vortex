## A client that half-closes its write side (shutdown(SHUT_WR)) right after
## sending a request -- a legitimate "request done, awaiting response" pattern
## used by some HTTP clients (e.g. the h1spec conformance tool) -- must still
## get its response. Previously the peer FIN surfaced as a kqueue EV_EOF and
## the loop reset the connection before reading the buffered request, so the
## response was lost roughly half the time. The loop is exercised repeatedly
## to catch that race.
##
## The response must also be whole whatever produces it, the FIN must not cost
## CPU while it is produced or stalls (it stays readable, so a level-triggered
## selector reports it on every pass), and a client that then goes away, or
## never reads, must still be let go. The async handlers' side of the same is in
## test_adapter.nim.

import std/[unittest, net, posix, strutils, httpcore, os, atomics, monotimes]
from std/times import inMilliseconds
import vortex/[settings, request, server, routing, staticfiles]
import vortex/http2/frames
from vortex/connection import slots, ConnState
import ./helper
import ./h2client

proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok")

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1)).start(0)
let port = srv.port

proc halfCloseGet(): string =
  ## Send a request, half-close the write side, and read the whole response.
  let s = newSocket(buffered = false)
  defer: s.close()
  s.connect("127.0.0.1", port)
  s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
  discard shutdown(s.getFd, SHUT_WR)          # FIN our write side; keep reading
  s.setRecvTimeout(2000)
  var buf = newString(4096)
  while true:
    let k = recv(s.getFd, addr buf[0], buf.len, cint(0))
    if k <= 0: break
    result.add buf[0 ..< k]

suite "HTTP/1 half-close":
  test "the response is delivered after a client half-close, repeatedly":
    for i in 0 ..< 30:
      check "HTTP/1.1 200" in halfCloseGet()

srv.close()

const
  bigLen = 24 * 1024 * 1024    ## more than the loopback socket buffers take
  medLen = 6 * 1024 * 1024
  stallTimeout = 2             ## writeTimeout of the stall suite, seconds
let filePath = getTempDir() / ("vortex_half_" & $getCurrentProcessId() & ".bin")
let medBody = block:
  var s = newString(medLen)
  for i in 0 ..< medLen: s[i] = char(ord('a') + i mod 23)
  s
let bigBody = "B".repeat(bigLen)
writeFile(filePath, medBody)

var
  held: Atomic[int]            ## worker bodies waiting on `gate`
  gate: Atomic[bool]
  begun: Atomic[int]           ## long-lived requests that reached a handler

proc waitGate() {.gcsafe.} =
  discard held.fetchAdd(1)
  while not gate.load: sleep(2)

proc hOk(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "ok")
proc hDefer(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    waitGate()
    {.gcsafe.}: res.send(Http200, medBody)
proc hDeferServe(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    waitGate()
    {.gcsafe.}: req.serveContent(res, medBody, "text/plain", etag = "\"v1\"")
proc hDeferRaise(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    waitGate()
    raise newException(ValueError, "boom")
proc hFile(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(filePath)
proc hSse(req: Request, res: Response) {.gcsafe.} =
  ## An event stream that says nothing more: only the loop can notice its end.
  res.sendHead(Http200, "text/event-stream")
  discard res.write("data: hi\n\n")
  discard begun.fetchAdd(1)
proc hBig(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.send(Http200, bigBody)
  discard begun.fetchAdd(1)      # after: copying takes a while under ASan
proc hSlow(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.send(Http200, medBody)
proc hEarly(req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last): discard
  hBig(req, res)
proc hConns(req: Request, res: Response) {.gcsafe.} =
  ## Connections the server holds, apart from the one asking.
  var n = -1
  for c in req.core.conns.slots:
    if c.state != csFree: inc n
  res.send(Http200, $n)
proc hWs(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.send("hello")

let r = newRouter()
r.get("/", hOk)
r.get("/defer", hDefer)
r.get("/defer-serve", hDeferServe)
r.get("/defer-raise", hDeferRaise)
r.get("/file", hFile)
r.get("/sse", hSse)
r.get("/big", hBig)
r.get("/slow", hSlow)
r.get("/conns", hConns)
r.get("/ws", hWs)
r.post("/early", hEarly, streaming = true)

proc start(writeTimeout: int): Vortex =
  held.store(0)
  gate.store(false)
  begun.store(0)
  newVortex(r.toHandler,
            initVortexConfig(numThreads = 1, workerThreads = 2,
                             writeTimeout = writeTimeout, shutdownGrace = 1,
                             maxBodySize = 64 * 1024 * 1024),
            r.streamPredicate).start(0)

proc fin(s: Socket) = discard shutdown(s.getFd, SHUT_WR)

proc request(port: Port, path: string, meth = "GET", extra = ""): Socket =
  result = connectTimeout(port, 20_000)
  result.send(meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n")

proc heldConns(port: Port): int =
  let s = request(port, "/conns")
  defer: s.close()
  parseInt(s.readHttpResponse(20_000).body)

proc until(cond: proc(): bool, ms = 20_000): bool =
  let t0 = getMonoTime()
  while not cond():
    if (getMonoTime() - t0).inMilliseconds > ms: return false
    sleep(5)
  true

proc cpuMs(): int =
  ## CPU time of this process, the server's loop thread included.
  var ru: Rusage
  discard getrusage(RUSAGE_SELF, addr ru)
  int(ru.ru_utime.tv_sec) * 1000 + int(ru.ru_utime.tv_usec) div 1000 +
    int(ru.ru_stime.tv_sec) * 1000 + int(ru.ru_stime.tv_usec) div 1000

proc idleCpu(): int =
  ## CPU used over one second in which nothing should happen. A spinning loop
  ## uses all of it (less on a loaded machine, so this can miss a spin there
  ## but never report one).
  sleep(300)                   # let the exchange that led here settle
  let c0 = cpuMs()
  sleep(1000)
  cpuMs() - c0

template checkIdle() =
  let used = idleCpu()
  checkpoint("CPU ms in one idle second: " & $used)
  check used < 300

template checkWhole(got: string) =
  # Not `check a == b`: a failure would print megabytes.
  let resp = got
  let at = resp.find("\r\n\r\n") + 4
  checkpoint("body bytes: " & $(resp.len - at))
  check resp.startsWith("HTTP/1.1 200")
  let whole = resp.len - at == medLen and resp.endsWith(medBody)
  check whole

suite "HTTP/1 half-close: every response is whole":
  var srv2 = start(30)
  let port2 = srv2.port

  for path in ["/defer", "/defer-serve"]:
    test path & " answered by a worker after the FIN":
      gate.store(false)
      let before = held.load
      let s = request(port2, path)
      check until(proc(): bool = held.load > before)
      s.fin()
      sleep(100)               # the FIN is read while the response is owed
      gate.store(true)
      let got = s.recvUntilClose(20_000)
      s.close()
      checkWhole(got)

  test "/file, the FIN arriving with the request":
    let s = request(port2, "/file")
    s.fin()
    let got = s.recvUntilClose(20_000)
    s.close()
    checkWhole(got)

  test "a HEAD and a failed body answered by a worker after the FIN":
    for (meth, path, want) in [("HEAD", "/defer", "200"),
                               ("HEAD", "/defer-serve", "200"),
                               ("GET", "/defer-raise", "500")]:
      gate.store(false)
      let before = held.load
      let s = request(port2, path, meth)
      check until(proc(): bool = held.load > before)
      s.fin()
      sleep(100)
      gate.store(true)
      let got = s.recvUntilClose(20_000)
      s.close()
      check got.startsWith("HTTP/1.1 " & want)
      check "connection: close" in got.toLowerAscii

  test "requests pipelined ahead of the FIN are all answered":
    let s = connectTimeout(port2, 20_000)
    s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(3))
    s.fin()
    check s.recvUntilClose(20_000).count("HTTP/1.1 200") == 3
    s.close()

  test "also behind one that is answered later (#462)":
    proc head(path: string): string = "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"
    for path in ["/file", "/defer"]:
      for finLater in [false, true]:
        gate.store(not finLater)
        let before = held.load
        let s = connectTimeout(port2, 20_000)
        s.send(head("/") & head(path) & head("/") & head("/defer-raise") & head("/") &
               "GET /cut")                 # the last one is never whole
        if finLater and path == "/defer":
          check until(proc(): bool = held.load > before)
          sleep(50)
        s.fin()
        sleep(50)
        gate.store(true)
        let got = s.recvUntilClose(20_000)
        s.close()
        check got.count("HTTP/1.1 200") == 4
        check got.count("HTTP/1.1 500") == 1
        check got.endsWith("\r\n\r\nok")
        check got.len > medLen

  test "the last of them says that the connection ends":
    gate.store(false)
    let before = held.load
    let s = connectTimeout(port2, 20_000)
    s.send("GET /defer HTTP/1.1\r\nHost: x\r\n\r\n" &
           "GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(2))
    check until(proc(): bool = held.load > before)
    s.fin()
    sleep(100)
    gate.store(true)
    let got = s.recvUntilClose(20_000).toLowerAscii
    s.close()
    check got.count("http/1.1 200") == 3
    check got.count("connection: close") == 1
    check got.find("connection: close") > got.rfind("http/1.1 200")

  test "a WebSocket accepted for a half-closed client is closed, not kept":
    let s = request(port2, "/ws", extra = "Upgrade: websocket\r\n" &
      "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
    s.fin()
    let got = s.recvUntilClose(20_000)
    s.close()
    check "101 Switching" in got
    check got.endsWith("hello\x88\x02\x03\xe8")    # and a close frame, 1000

  srv2.close()

suite "a reset between two turns (#519)":
  # The FIN has been read, so kqueue reports what follows once and not again. The
  # reset must not be lost because the connection still had requests to handle.
  test "a client that resets while its last request is in line is noticed":
    var asked, sent, reset, waiting: Atomic[int]
    const quick = 4
    let app = newRouter()
    app.get("/a", proc (req: Request, res: Response) {.gcsafe.} =
      sleep(12)                      # more than a turn, and than a round of them
      res.send(Http200, "a")
      asked.atomicInc)
    app.get("/first", proc (req: Request, res: Response) {.gcsafe.} =
      req.blocking:                  # the FIN is read while this is owed
        while sent.load == 0: sleep(1)
        res.send(Http200, "f"))
    app.get("/last", proc (req: Request, res: Response) {.gcsafe.} =
      waiting.atomicInc)             # and never answered
    app.get("/conns", hConns)
    app.get("/b", proc (req: Request, res: Response) {.gcsafe.} =
      if asked.load == quick and reset.load < 2:
        reset.store(1)
        while reset.load == 1: sleep(1)
      else: sleep(12)
      res.send(Http200, "b"))
    let srv = newVortex(app.toHandler, initVortexConfig(numThreads = 1)).start(0)
    let s = connectTimeout(srv.port, 20_000)
    s.send("GET /first HTTP/1.1\r\nHost: x\r\n\r\n" & "GET /a HTTP/1.1\r\nHost: x\r\n\r\n".repeat(quick) &
           "GET /last HTTP/1.1\r\nHost: x\r\n\r\n")
    sleep(100)
    s.fin()
    sleep(100)
    let other = connectTimeout(srv.port, 20_000)
    other.send("GET /b HTTP/1.1\r\nHost: x\r\n\r\n".repeat(60))
    sleep(30)
    sent.store(1)
    let between = until(proc(): bool = reset.load == 1, 5000)
    checkpoint "answered before the last: " & $asked.load
    check between
    var hard = TLinger(l_onoff: 1, l_linger: 0)
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                       SockLen(sizeof(hard)))
    s.close()
    sleep(100)
    reset.store(2)
    other.close()
    checkpoint "last requests that ran: " & $waiting.load
    check until(proc(): bool = heldConns(srv.port) == 0, 5000)
    srv.close()

suite "HTTP/2 half-close (#481)":
  var srvH2 = start(60)
  let portH2 = srvH2.port

  proc open(paths: openArray[string]): H2TestConn =
    ## One request for each path, on streams 1, 3, ..., and windows for them all.
    result = newH2TestConn(portH2)
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 0x7fffffff'u32)
    f.addWindowUpdate(0, 0x7fffffff - 65535)
    for i, path in paths:
      f.addRequest(uint32(2 * i + 1), {":method": "GET", ":scheme": "http",
                                       ":authority": "x", ":path": path})
    result.sendRaw(f)

  proc rest(c: var H2TestConn): seq[Frame] =
    ## What comes until the server closes.
    while true:
      let fs = c.readFrames(20_000)
      if fs.len == 0: break
      result.add fs

  proc bodyLen(frames: seq[Frame], sid: uint32): int =
    for f in frames:
      if f.typ == uint8(ftData) and f.streamId == sid: result += f.payload.len

  test "requests still running are answered, then the connection is closed":
    gate.store(false)
    held.store(0)
    var c = open(["/defer", "/file", "/slow", "/"])
    c.sock.fin()
    check until(proc(): bool = held.load == 1)
    checkIdle()                        # nothing is read in the meantime either
    gate.store(true)
    let got = c.rest()
    for sid in [1'u32, 3, 5]: check got.bodyLen(sid) == medLen
    check got.bodyLen(7) == 2
    check got.goawayError() == int(errNoError)
    c.close()
    check until(proc(): bool = heldConns(portH2) == 0, 3000)

  test "a request cut short is reset before the connection closes (#481)":
    var c = open(["/"])
    check c.readFrames(20_000, until = proc (f: seq[Frame]): bool =
      f.bodyLen(1) == 2).bodyLen(1) == 2
    var f = ""
    f.addRequest(3, {":method": "POST", ":scheme": "http", ":authority": "x",
                     ":path": "/", "content-length": "10"}, endStream = false)
    f.addData(3, "half")
    c.sendRaw(f)
    c.sock.fin()
    check c.rest().rstError(3) == int(errCancel)
    c.close()

  test "a connection without requests is closed at once":
    for paths in [@[], @["/"]]:
      var c = open(paths)
      discard c.readFrames(500)
      let t0 = getMonoTime()
      c.sock.fin()
      discard c.rest()
      check (getMonoTime() - t0).inMilliseconds < 2000
      check heldConns(portH2) == 0
      c.close()

  test "a client that has gone altogether is noticed":
    let n = begun.load
    var c = open(["/sse"])
    check until(proc(): bool = begun.load > n)
    c.close()
    check until(proc(): bool = heldConns(portH2) == 0, 3000)

  srvH2.close()

suite "HTTP/1 half-close: no spinning, and a client that left is noticed":
  var srv3 = start(60)
  let port3 = srv3.port

  template whileHalfClosed(s: Socket) =
    ## Idle, then a reset the server must act on with nothing to write.
    checkIdle()
    check heldConns(port3) == 1
    var lin = TLinger(l_onoff: 1, l_linger: 0)
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr lin,
                       SockLen(sizeof(lin)))
    s.close()                  # RST
    check until(proc(): bool = heldConns(port3) == 0)

  test "an open event stream, the FIN arriving later":
    let n = begun.load
    let s = request(port3, "/sse")
    check until(proc(): bool = begun.load > n)
    check "data: hi" in s.recvAvailable(20_000) & s.recvAvailable(200)
    s.fin()
    whileHalfClosed(s)

  test "an open event stream, the FIN arriving with the request":
    let n = begun.load
    let s = request(port3, "/sse")
    s.fin()
    check until(proc(): bool = begun.load > n)
    whileHalfClosed(s)

  test "a large response nobody reads":
    let n = begun.load
    let s = request(port3, "/big")
    s.fin()
    check until(proc(): bool = begun.load > n)
    whileHalfClosed(s)

  test "a large early response nobody reads":
    let n = begun.load
    let s = request(port3, "/early", "POST", "Content-Length: 1000000\r\n")
    check until(proc(): bool = begun.load > n)
    s.send("d")
    s.fin()
    whileHalfClosed(s)

  test "more input than the server takes while a worker holds the request":
    for half in [false, true]:
      gate.store(false)
      let before = held.load
      let s = request(port3, "/defer")
      check until(proc(): bool = held.load > before)
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(8000))
      if half: s.fin()
      checkIdle()
      gate.store(true)
      # All of it is read and answered once the worker is done.
      var n, tail = 0
      var last = ""
      var buf = newString(65536)
      while n < 8001:
        let k = recv(s.getFd, addr buf[0], buf.len, cint(0))
        if k <= 0: break
        last.add buf[0 ..< k]
        n += last.count("HTTP/1.1 200")
        tail = min(last.len, 11)            # a status line cut between two reads
        last = last[^tail .. ^1]
      check n == 8001
      s.close()

  test "a response still owed by a worker":
    gate.store(false)
    let before = held.load
    let s = request(port3, "/defer")
    check until(proc(): bool = held.load > before)
    s.fin()
    checkIdle()
    gate.store(true)
    checkWhole(s.recvUntilClose(20_000))
    s.close()

  srv3.close()

suite "writeTimeout bounds a client that never reads (HTTP/1 and HTTP/2)":
  var srv4 = start(stallTimeout)
  let port4 = srv4.port

  template reaped(poke: untyped) =
    ## The connection goes away although the client keeps doing `poke`.
    check until(proc(): bool = begun.load > n)
    check heldConns(port4) == 1
    let gone = until(proc(): bool =
      poke
      sleep(100)
      heldConns(port4) == 0)
    check gone

  test "a half-closed one":
    let n = begun.load
    let s = request(port4, "/big")
    s.fin()
    reaped: discard
    s.close()

  test "one that keeps sending the body of an early-answered request":
    let n = begun.load
    let s = request(port4, "/early", "POST", "Content-Length: 1000000\r\n")
    s.send("d")
    reaped:
      try: s.send("d")
      except OSError: discard
    s.close()

  test "one that keeps sending pipelined bytes":
    let n = begun.load
    let s = request(port4, "/big")
    reaped:
      try: s.send("G")
      except OSError: discard
    s.close()

  test "an HTTP/2 one that keeps sending frames":
    let n = begun.load
    var c = newH2TestConn(port4)
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 0x7fffffff'u32)
    f.addWindowUpdate(0, 0x7fffffff - 65535)
    f.addRequest(1, {":method": "GET", ":scheme": "http", ":authority": "x",
                     ":path": "/big"})
    c.sendRaw(f)
    reaped:
      var w = ""
      w.addPing()
      try: c.sendRaw(w)
      except OSError: discard
    c.close()

  proc slowReader(port: Port): Socket =
    ## With a small receive buffer. In a large one the client's reading stays
    ## invisible to the server, for seconds: no window update leaves until a good
    ## part of it is free, and writeTimeout is only a few seconds here.
    result = newSocket(buffered = false)
    var size = cint(64 * 1024)
    discard setsockopt(result.getFd, SOL_SOCKET, SO_RCVBUF, addr size,
                       SockLen(sizeof(size)))
    result.connect("127.0.0.1", port)
    result.setRecvTimeout(20_000)
    result.send("GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

  test "but not a slow one that keeps reading":
    let s = slowReader(port4)
    let t0 = getMonoTime()
    var got = ""
    var buf = newString(medLen div 40)     # at least 40 reads, 6 s: 3 timeouts
    while true:
      let k = recv(s.getFd, addr buf[0], buf.len, cint(0))
      if k <= 0: break
      got.add buf[0 ..< k]
      sleep(150)
    s.close()
    check (getMonoTime() - t0).inMilliseconds > stallTimeout * 1000
    checkWhole(got)

  test "nor one so slow that the socket takes nothing for longer than that":
    # The kernel asks for more only once much of its send buffer is gone, which
    # at this pace takes over four seconds on Linux (megabytes of it). The rest
    # is then read at full speed.
    var srv5 = start(4)
    let s = slowReader(srv5.port)
    let t0 = getMonoTime()
    var got = ""
    var buf = newString(32 * 1024)
    while true:
      let k = recv(s.getFd, addr buf[0], buf.len, cint(0))
      if k <= 0: break
      got.add buf[0 ..< k]
      if (getMonoTime() - t0).inMilliseconds < 12_000: sleep(200)
    s.close()
    srv5.close()
    checkWhole(got)

  srv4.close()

removeFile(filePath)
echo "half-close ok"
