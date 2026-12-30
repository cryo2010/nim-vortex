## Blocking work during a graceful drain (#435). A request in flight when the
## server is asked to stop may still dispatch to the worker pool: a sync
## `req.blocking:` that was queued behind another, the next chunk of a
## `sendFile`, a queued `ws.blocking` body. The pool used to stop with the
## stop request, so those failed (503, a truncated download, a WebSocket that
## never got its reply) inside `shutdownGrace`. The awaitable form is covered on
## both backends in test_adapter.nim.
##
## The bodies wait on gates rather than sleep, so each test knows the drain has
## begun before the dispatch under test happens, however slow the machine is.

import std/[unittest, net, nativesockets, posix, os, osproc, strutils, atomics,
            httpcore]
import vortex/[settings, lifecycle, request, server, routing, staticfiles]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
import ./wsclient

var
  entered: Atomic[int]        ## gated bodies that started
  gate: Atomic[bool]          ## lets them finish
  finished: Atomic[int]       ## bodies that ran to their end
  lateStop: Atomic[bool]      ## ends the /outlive body
  unstall: Atomic[bool]       ## ends the /stall handler
let bigPath = getTempDir() / ("vortex_drain_" & $getCurrentProcessId() & ".bin")
const bigLen = 12 * 1024 * 1024
let bigBody = block:
  var s = newString(bigLen)
  for i in 0 ..< bigLen: s[i] = char(ord('a') + i mod 23)
  s
writeFile(bigPath, bigBody)

proc reset() =
  entered.store(0)
  gate.store(false)
  finished.store(0)
  lateStop.store(false)
  unstall.store(false)

proc waitGate() {.gcsafe.} =
  discard entered.fetchAdd(1)
  while not gate.load: sleep(2)

proc gated(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    waitGate()
    discard finished.fetchAdd(1)
    res.send(Http200, "gated")

proc quick(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    res.send(Http200, "quick")

proc download(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(bigPath)

proc outlive(req: Request, res: Response) {.gcsafe.} =
  # Answers, which releases the connection, then keeps using its handles.
  req.blocking:
    res.send(Http200, "answered")
    discard entered.fetchAdd(1)
    while not lateStop.load: sleep(2)
    res.send(Http200, "too late")          # dropped, but routed via the loop
    discard finished.fetchAdd(1)

proc stall(req: Request, res: Response) {.gcsafe.} =
  # Holds the event loop itself, so what happens meanwhile piles up for it.
  discard entered.fetchAdd(1)
  while not unstall.load: sleep(2)
  res.send(Http200, "stalled")

proc sized(req: Request, res: Response) {.gcsafe.} =
  ## /sized/BYTES, answered by a worker once the gate opens.
  let n = req.param("n")
  req.blocking(n):
    waitGate()
    res.send(Http200, repeat('z', parseInt(n)))

const filledLen = 3_000_000
proc filled(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, repeat('f', filledLen))
  discard entered.fetchAdd(1)

proc upload(req: Request, res: Response) {.gcsafe.} =
  let total = new(int)
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    total[] += chunk.len
    discard entered.fetchAdd(1)
    if last:
      let n = total[]
      req.blocking(n):
        res.send(Http200, "got " & $n)

proc wsHandler(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.blocking(data):
      if msg == "gated": waitGate()
      ws.send("echo " & msg)
      discard finished.fetchAdd(1)

let router = newRouter()
router.get("/gated", gated)
router.get("/quick", quick)
router.get("/file", download)
router.get("/stall", stall)
router.get("/filled", filled)
router.get("/sized/{n}", sized)
router.get("/outlive", outlive)
router.post("/up", upload, streaming = true)

proc handler(): RequestHandler =
  # /ws outside the router: the sync router has no route for an h2 WebSocket's
  # CONNECT method.
  let routed = router.toHandler
  result = proc(req: Request, res: Response) {.closure, gcsafe.} =
    if req.path == "/ws": wsHandler(req, res) else: routed(req, res)

proc server(workers = 2, grace = 20, hard = 60): Vortex =
  reset()
  newVortex(handler(), initVortexConfig(
    numThreads = 1, workerThreads = workers, shutdownGrace = grace,
    shutdownHardTimeout = hard), router.streamPredicate).start(0)

const prompt = 15_000
  ## A drain that ended because its work did, not because the grace (20 s) or
  ## the hard timeout (60 s) ran out.

proc get(path: string): string = "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"

proc h2get(c: var H2TestConn, sid: uint32, path: string) =
  var f = ""
  f.addRequest(sid, {":method": "GET", ":scheme": "http",
                     ":authority": "x", ":path": path})
  c.sendRaw(f)

proc body(fr: seq[Frame], sid: uint32): string =
  for f in fr:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

suite "graceful drain: sync blocking (#435)":
  test "h2: a stream dispatched during the drain still reaches the pool":
    let srv = server()
    var c = newH2TestConn(srv.port)
    c.h2get(1, "/gated")
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    c.h2get(3, "/quick")            # behind the pinned stream 1
    c.waitArrived()
    gate.store(true)
    let fr = c.readFrames(10_000, until = proc(fr: seq[Frame]): bool =
      fr.body(1) == "gated" and fr.body(3) == "quick")
    check fr.body(1) == "gated"
    check fr.body(3) == "quick"
    # The connection was pinned when the drain began: it must still get its
    # two-step GOAWAY and be closed once idle, not held until the grace ends.
    let rest = c.readFrames(10_000)
    check (fr & rest).goaways.len == 2
    check k.finishClose() < prompt
    c.close()

  test "h1: a response pinned at the drain announces the close":
    let srv = server()
    let s = connectTimeout(srv.port, 10_000)
    s.send(get("/gated"))
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    gate.store(true)
    let r = s.recvUntilClose(10_000)
    s.close()
    check r.endsWith("gated")
    check "connection: close" in r.toLowerAscii
    check k.finishClose() < prompt

  test "h1: a streaming upload in flight completes and may block":
    let srv = server()
    let s = connectTimeout(srv.port, 10_000)
    s.send("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello")
    check until(proc(): bool = entered.load >= 1)
    var k: Closer
    k.beginClose(srv)
    s.send("world")
    let r = s.recvUntilClose(10_000)
    s.close()
    check r.endsWith("got 10")
    check k.finishClose() < prompt

  test "queued tasks at the forced close all run and shutdown ends cleanly":
    # One worker, four connections: one task runs and three queue. The grace
    # runs out with all of them held; they run against a live loop once the gate
    # opens, and the loop then exits on its own, far from the hard timeout.
    let srv = server(workers = 1, grace = 1)
    var socks: seq[Socket]
    for i in 0 ..< 4:
      let s = connectTimeout(srv.port, 10_000)
      s.send(get("/gated"))
      socks.add s
    # All four, not just the one that runs: the drain would close a connection
    # whose request has not reached the pool yet, and rightly so.
    check until(proc(): bool = entered.load == 1 and srv.workerStats.queued == 3)
    var k: Closer
    k.beginClose(srv)
    sleep(2500)                     # past the grace: every connection is closed
    gate.store(true)
    check k.finishClose() < prompt
    check finished.load == 4
    for s in socks: s.close()

  test "a body that outlives its response keeps its loop until it returns":
    # Its first send released the pin, so the connection count alone let the
    # loop exit and free the LoopCore the body's next send reads (a
    # use-after-free, reported under ASan).
    let srv = server()
    let s = connectTimeout(srv.port, 10_000)
    s.send(get("/outlive"))
    check s.readHttpResponse(10_000).body == "answered"
    s.close()
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    sleep(300)                      # time for a loop with no connection to exit
    lateStop.store(true)
    check k.finishClose() < prompt
    check finished.load == 1

suite "graceful drain: sendFile (#435)":
  test "h1: a download in progress completes":
    let srv = server()
    let s = newSocket(buffered = false)
    setSockOptInt(s.getFd, SOL_SOCKET.int, SO_RCVBUF.int, 16 * 1024)
    s.connect("127.0.0.1", srv.port)
    s.send(get("/file"))
    let first = s.recvAvailable(10_000)
    check first.startsWith("HTTP/1.1 200")
    var k: Closer
    k.beginClose(srv)               # not reading: far from done
    let got = first & s.recvUntilClose(10_000)
    s.close()
    let head = got.find("\r\n\r\n") + 4
    check got.len - head == bigLen
    let intact = got[head .. ^1] == bigBody
    check intact
    check k.finishClose() < prompt

  template curlDownload(srv: Vortex, bin: string, curlArgs: seq[string]) =
    ## A rate-limited curl, so the download is still running at the drain.
    let dest = bigPath & ".out"
    let p = startProcess(bin, args = curlArgs & @["-s", "-m", "60", "--limit-rate",
      "3M", "-o", dest], options = {poStdErrToStdOut})
    check until(proc(): bool = fileExists(dest) and getFileSize(dest) > 0)
    var k: Closer
    k.beginClose(srv)
    check p.running                 # the drain began mid-download
    check p.waitForExit(60_000) == 0
    p.close()
    let intact = readFile(dest) == bigBody
    check intact
    check k.finishClose() < prompt
    removeFile(dest)

  test "h2: a download in progress completes":
    let curl = findExe("curl")
    if curl.len == 0: skip()
    else:
      let srv = server()
      curlDownload(srv, curl, @["--http2-prior-knowledge",
        "http://127.0.0.1:" & $srv.port & "/file"])

  when not defined(plainHttp):
    test "h3: a download in progress completes":
      let curl = findH3Curl()
      if curl.len == 0:
        echo "SKIP: no HTTP/3-capable curl found"
        skip()
      else:
        let (cert, key) = makeCertPair("vortex_drain_h3_")
        defer: removeDir(cert.parentDir)
        reset()
        let srv = newVortex(handler(), initVortexConfig(
          numThreads = 1, workerThreads = 2, shutdownGrace = 20,
          shutdownHardTimeout = 60, certFile = cert, keyFile = key)).start(0)
        curlDownload(srv, curl, @["-k", "--http3-only",
          "https://localhost:" & $srv.port & "/file"])

    test "h3: downloads on several loops complete, each at its own pace (#432)":
      # On Linux a loop that closed its UDP socket before the others were done
      # had the kernel hand their connections' packets to the wrong loops.
      let curl = findH3Curl()
      if curl.len == 0:
        echo "SKIP: no HTTP/3-capable curl found"
        skip()
      else:
        let (cert, key) = makeCertPair("vortex_drain_h3_loops_")
        defer: removeDir(cert.parentDir)
        reset()
        let srv = newVortex(handler(), initVortexConfig(
          numThreads = 4, workerThreads = 4, shutdownGrace = 40,
          shutdownHardTimeout = 80, certFile = cert, keyFile = key)).start(0)
        var clients: seq[Process]
        var dests: seq[string]
        for i in 1 .. 12:
          let dest = bigPath & "." & $i
          dests.add dest
          clients.add startProcess(curl, args = @["-k", "--http3-only", "-s", "-m", "60",
            "--limit-rate", $i & "M", "-o", dest,
            "https://localhost:" & $srv.port & "/file"], options = {poStdErrToStdOut})
        for dest in dests:
          check until(proc(): bool = fileExists(dest) and getFileSize(dest) > 0)
        var k: Closer
        k.beginClose(srv)
        for i, p in clients:
          checkpoint "client " & $(i + 1)
          check p.waitForExit(70_000) == 0
          p.close()
          let intact = readFile(dests[i]) == bigBody
          check intact
          removeFile(dests[i])
        check k.finishClose() < 30_000     # the grace is 40 s

suite "graceful drain: an HTTP/2 connection ends with a FIN (#435)":
  # The end of the response is in the server's send queue when the connection
  # closes, and frames of the client's arrive after that. A plain close()
  # answers those with a RST, which throws the queue away.
  proc slowClient(c: var H2TestConn, srv: Vortex) =
    ## A small receive buffer, set before the connect that announces it, keeps
    ## the bytes on the server's side.
    c.sock = newSocket(buffered = false)
    setSockOptInt(c.sock.getFd, SOL_SOCKET.int, SO_RCVBUF.int, 8 * 1024)
    c.sock.connect("127.0.0.1", srv.port)
    var hello = connectionPreface
    hello.addSettingFrame(setInitialWindowSize, 0x7fffffff'u32)
    hello.addWindowUpdate(0, 0x7fffffff - 65535)
    c.sendRaw(hello)

  proc readAll(c: var H2TestConn): int =
    ## Every DATA byte of stream 1, pinging all along; -1 if it did not end.
    template ping() =
      var p = ""
      p.addPing()
      c.sendAll(p)
    for _ in 0 ..< 40:                # the server closes in the meantime
      ping()
      sleep(10)
    var got = 0
    var ended = false
    while not ended:
      ping()
      let fr = c.readFrames(10_000, maxFrames = 1)
      if fr.len == 0: break
      for x in fr:
        if x.typ == uint8(ftData): got += x.payload.len
        if x.streamId == 1 and (x.flags and flagEndStream) != 0: ended = true
    if ended: got else: -1

  test "one whose response ends after the drain began":
    # The response outgrows the socket, so the stream is open at the stop.
    let srv = server()
    var c: H2TestConn
    slowClient(c, srv)
    c.h2get(1, "/filled")
    check until(proc(): bool = entered.load == 1)
    sleep(100)
    var k: Closer
    k.beginClose(srv)
    check readAll(c) == filledLen
    c.close()
    check k.finishClose() < prompt

  test "one a worker held as the drain began":
    # Small enough for the socket to take whole (on macOS, at least), so the
    # stream has ended by the time the drain first gets to the connection.
    let srv = server()
    var c: H2TestConn
    slowClient(c, srv)
    c.h2get(1, "/sized/500000")
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    gate.store(true)
    check readAll(c) == 500_000
    c.close()
    check k.finishClose() < prompt

suite "graceful drain: ws.blocking (#435)":
  # The rule on every protocol: the running body finishes and its reply goes
  # out, no message buffered behind it is started, and one 1001 follows.
  # HTTP/3: conformance/h3websocket.
  test "h1: the running body replies, those behind it do not start, one 1001":
    let srv = server(workers = 1)
    let (s, _) = openWs(srv.port, "/ws", timeoutMs = 10_000)
    s.sendText("gated")
    check until(proc(): bool = entered.load == 1)
    for _ in 0 ..< 5: s.sendText("gated")
    var k: Closer
    k.beginClose(srv)
    gate.store(true)
    let (frames, _) = parseFrames(s.recvUntilClose(10_000))
    s.close()
    check frames.len == 2
    if frames.len == 2:
      check frames[0].payload == "echo gated"
      check frames[1].op == 0x8
      check frames[1].payload == "\x03\xE9going away"    # 1001
    check k.finishClose() < prompt
    check finished.load == 1

  test "h2: the same, with a peer that keeps sending":
    let srv = server(workers = 1)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    for _ in 0 ..< 5: c.sendData(1, buildFrame(0x1, "gated"))
    check until(proc(): bool = entered.load == 1)
    # Hold the loop from another connection, so that when it comes back the stop,
    # the end of the body and one more message wait for it in that order: the
    # message must not set off the ones buffered ahead of it.
    var other = newH2TestConn(srv.port)
    other.h2get(1, "/stall")
    check until(proc(): bool = entered.load == 2)
    srv.requestShutdown()
    gate.store(true)
    check until(proc(): bool = finished.load == 1)
    sleep(50)                       # the worker reports back
    c.sendData(1, buildFrame(0x1, "more"))
    sleep(50)
    unstall.store(true)
    var k: Closer
    k.beginClose(srv)
    let (frames, _) = parseFrames(c.readFrames(10_000).body(1))
    c.close()
    other.close()
    check frames.len == 2
    if frames.len == 2:
      check frames[0].payload == "echo gated"
      check frames[1].payload == "\x03\xE9going away"
    check k.finishClose() < prompt
    check finished.load == 1

  test "h1: a body still running at the forced close does not cost the 1001":
    # Its connection is pinned, so it is only closed once the body returns: the
    # close frame and the end of the stream must not wait for that.
    let srv = server(workers = 1, grace = 1)
    let (s, _) = openWs(srv.port, "/ws", timeoutMs = 10_000)
    s.sendText("gated")
    check until(proc(): bool = entered.load == 1)
    s.sendText("gated")
    var k: Closer
    k.beginClose(srv)
    let (frames, _) = parseFrames(s.recvUntilClose(10_000))
    check frames.len == 1 and frames[0].payload == "\x03\xE9going away"
    check finished.load == 0        # the body was running all along
    gate.store(true)
    check k.finishClose() < prompt
    check finished.load == 1
    s.close()

  test "h2: a body still running at the forced close is waited for":
    # An h2 ws.blocking holds only its stream, never the connection, so the
    # forced close freed the connection and the loop exited under the worker.
    let srv = server(workers = 1, grace = 1)
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.sendData(1, buildFrame(0x1, "gated"))
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    sleep(2500)                     # past the grace
    gate.store(true)
    check k.finishClose() < prompt
    check finished.load == 1
    c.close()

when not defined(plainHttp):
  import ./h3client
  suite "requests beside a blocking: body, at the forced close (#491)":
    test "h3: reported, with the client told, while the body still runs":
      var completed, gone: Atomic[int]
      reset()
      let (cert, key) = makeCertPair("vortex_forced_h3_")
      defer: removeDir(cert.parentDir)
      let r = newRouter()
      r.get("/gated", gated)
      r.get("/park", proc (req: Request, res: Response) {.gcsafe.} =
        discard entered.fetchAdd(1)
        req.onDisconnect(proc (req: Request) {.gcsafe.} = gone.atomicInc))
      let srv = newVortex(r.toHandler, initVortexConfig(
        numThreads = 1, workerThreads = 1, shutdownGrace = 3,
        shutdownHardTimeout = 60, certFile = cert, keyFile = key,
        onComplete = proc (info: RequestInfo) {.gcsafe.} =
          if info.outcome == RequestOutcome.Aborted: completed.atomicInc)).start(0)
      let c = h3Connect(int(srv.port))
      let held = c.start(headers(request("GET", "/gated")))
      var parked: seq[int64]
      for _ in 0 ..< 3: parked.add c.start(headers(request("GET", "/park")))
      check c.waitFor(10, entered.load == 4)
      let controls = c.serverControl
      var k: Closer
      k.beginClose(srv)
      check c.waitFor(2, c.serverControl > controls)    # a GOAWAY, at once
      check c.closed == -1
      check c.waitFor(15, c.closed != -1)
      check until(proc (): bool = completed.load == 4)
      check gone.load == 3
      check finished.load == 0                 # the body has not returned
      for id in parked & held: check c.answer(id).status == 0
      gate.store(true)
      check k.finishClose() < prompt
      check finished.load == 1
      check completed.load == 4
      c.close()

removeFile(bigPath)
echo "drain blocking ok"
