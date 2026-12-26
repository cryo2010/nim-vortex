## An application ends its open SSE streams cleanly at a graceful shutdown (#431):
## every client gets the last event and a proper end of stream, the terminating
## chunk over HTTP/1.1, END_STREAM over HTTP/2 and a FIN over HTTP/3, and the
## server is gone long before the grace period runs out. Once from `onLoopDrain`,
## and once from a thread of the application's that watches `isDraining` and posts
## to the loops. Left alone, such a stream is cut when the grace period is over.

import std/[unittest, net, os, osproc, streams, strutils, atomics, httpcore]
import vortex/[settings, request, server]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client

var
  open {.threadvar.}: seq[SseStream]
  opened, ended: Atomic[int]

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path != "/events":
    res.send(Http200, "ok")
    return
  let s = res.sse()
  s.send("hello")
  open.add s
  discard opened.fetchAdd(1)

proc endAll() {.gcsafe.} =
  for s in open:
    if s.alive: discard ended.fetchAdd(1)
    s.send("bye", event = "end")
    s.close()
  open.setLen(0)

proc onDrain(loop: LoopHandle) {.gcsafe.} = endAll()

proc forget(loop: LoopHandle) {.gcsafe.} = open.setLen(0)

proc server(hook: LoopHook, grace = 20, loops = 1, cert = "", key = ""): Vortex =
  opened.store(0)
  ended.store(0)
  newVortex(RequestHandler(handler), initVortexConfig(numThreads = loops,
    shutdownGrace = grace, onLoopDrain = hook, onLoopStop = forget,
    certFile = cert, keyFile = key)).start(0)

const
  prompt = 10_000                       ## half the grace period
  sseGet = "GET /events HTTP/1.1\r\nHost: x\r\n\r\n"

suite "SSE streams end cleanly at shutdown (#431)":
  test "h1: the last event, then the terminating chunk":
    let srv = server(onDrain, loops = 2)
    var socks: seq[Socket]
    for i in 1 .. 6:
      let s = connectTimeout(srv.port, 10_000)
      s.send(sseGet)
      socks.add s
    check until(proc(): bool = opened.load == 6)
    var k: Closer
    k.beginClose(srv)
    for s in socks:
      let r = s.recvUntilClose(10_000)
      check "data: hello\n\n" in r
      check "event: end\ndata: bye\n\n" in r
      check r.endsWith("\r\n0\r\n\r\n")
      s.close()
    check k.finishClose() < prompt
    check ended.load == 6

  test "h1: a stream nobody ends is cut when the grace is over":
    let srv = server(nil, grace = 3)
    let s = connectTimeout(srv.port, 10_000)
    s.send(sseGet)
    check until(proc(): bool = opened.load == 1)
    var k: Closer
    k.beginClose(srv)
    let r = s.recvUntilClose(10_000)
    s.close()
    check "data: hello\n\n" in r
    check not r.endsWith("0\r\n\r\n")
    check k.finishClose() >= 1500

  test "h2: END_STREAM on every stream, then the final GOAWAY":
    let srv = server(onDrain)
    var c = newH2TestConn(srv.port)
    var f = ""
    for sid in [1'u32, 3, 5]:
      f.addRequest(sid, {":method": "GET", ":scheme": "http", ":authority": "x",
                         ":path": "/events"})
    c.sendRaw(f)
    check until(proc(): bool = opened.load == 3)
    var k: Closer
    k.beginClose(srv)
    let fr = c.readFrames(10_000)
    for sid in [1'u32, 3, 5]:
      var body = ""
      var ends = 0
      for x in fr:
        if x.typ == uint8(ftData) and x.streamId == sid:
          check ends == 0
          body.add x.payload
          if (x.flags and flagEndStream) != 0: inc ends
      check body == "data: hello\n\nevent: end\ndata: bye\n\n"
      check ends == 1
      check fr.rstError(sid) == -1
    check fr.goaways.len == 2
    check fr.goawayError == 0
    c.close()
    check k.finishClose() < prompt

  when not defined(plainHttp):
    test "h3: a FIN on the stream":
      let curl = findH3Curl()
      if curl.len == 0:
        echo "SKIP: no HTTP/3-capable curl found"
        skip()
      else:
        let (cert, key) = makeCertPair("vortex_sse_stop_")
        defer: removeDir(cert.parentDir)
        let srv = server(onDrain, cert = cert, key = key)
        let p = startProcess(curl, args = ["-skN", "--http3-only", "-m", "30",
          "https://localhost:" & $srv.port & "/events"])
        check until(proc(): bool = opened.load == 1)
        sleep(200)
        var k: Closer
        k.beginClose(srv)
        check p.outputStream.readAll == "data: hello\n\nevent: end\ndata: bye\n\n"
        check p.waitForExit(20_000) == 0        # a cut stream is curl's 95 or 56
        p.close()
        check k.finishClose() < prompt

  proc watcher(srv: pointer) {.thread.} =
    ## No hook: a publisher thread notices the drain and posts to each loop.
    {.gcsafe.}:
      let srv = cast[Vortex](srv)
      while not srv.isDraining: sleep(5)
      for loop in srv.loops: loop.post(endAll)

  test "from a thread that watches isDraining, on h1 and h2":
    let srv = server(nil, loops = 2)
    let s = connectTimeout(srv.port, 10_000)
    s.send(sseGet)
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, {":method": "GET", ":scheme": "http", ":authority": "x",
                     ":path": "/events"})
    c.sendRaw(f)
    check until(proc(): bool = opened.load == 2)
    var th: Thread[pointer]
    createThread(th, watcher, cast[pointer](srv))
    var k: Closer
    k.beginClose(srv)
    check s.recvUntilClose(10_000).endsWith("\r\n0\r\n\r\n")
    s.close()
    var body = ""
    var ends = false
    for x in c.readFrames(10_000):
      if x.typ == uint8(ftData) and x.streamId == 1:
        body.add x.payload
        ends = (x.flags and flagEndStream) != 0
    check body.endsWith("data: bye\n\n")
    check ends
    c.close()
    joinThread th
    check k.finishClose() < prompt
