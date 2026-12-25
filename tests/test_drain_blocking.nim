## Blocking work during a graceful drain (#435). A request in flight when the
## server is asked to stop may still dispatch to the worker pool: a sync
## `req.blocking:` that was queued behind another, the next chunk of a
## `sendFile`, the next `ws.blocking` message. The pool used to stop with the
## stop request, so those failed (503, a truncated download, a WebSocket that
## never got its reply) inside `shutdownGrace`. The awaitable form is covered on
## both backends in test_adapter.nim.
##
## The bodies wait on gates rather than sleep, so each test knows the drain has
## begun before the dispatch under test happens, however slow the machine is.

import std/[unittest, net, nativesockets, posix, os, osproc, strutils, atomics,
            httpcore]
import vortex/[settings, request, server, routing, staticfiles]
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
    check until(proc(): bool = entered.load == 1)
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
      "6M", "-o", dest], options = {poStdErrToStdOut})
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

suite "graceful drain: ws.blocking (#435)":
  test "h1: a message buffered behind a running one is still handled":
    let srv = server(workers = 1)
    let (s, _) = openWs(srv.port, "/ws", timeoutMs = 10_000)
    s.sendText("gated")
    check until(proc(): bool = entered.load == 1)
    s.sendText("second")
    var k: Closer
    k.beginClose(srv)
    gate.store(true)
    # Both replies, then the 1001 close the pinned connection was owed.
    check s.recvFrame().payload == "echo gated"
    check s.recvFrame().payload == "echo second"
    let bye = s.recvFrame()
    check bye.op == 0x8
    check bye.payload.startsWith("\x03\xE9")     # 1001
    s.sendClose(bye.payload)
    s.close()
    check k.finishClose() < prompt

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

removeFile(bigPath)
echo "drain blocking ok"
