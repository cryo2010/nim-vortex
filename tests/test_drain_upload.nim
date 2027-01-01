## A request still arriving when a graceful shutdown begins finishes within
## `shutdownGrace` (#430): its body, on a buffered and on a streaming route, over
## HTTP/1.1, HTTP/2 and HTTP/3, and over HTTP/1.1 its head too. The HTTP/1.1
## buffered ones used to be closed at once. One that never finishes ends with the
## grace period, and the connection carries no further request.

import std/[unittest, net, os, osproc, streams, strutils, atomics, httpcore]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
when not defined(plainHttp):
  import std/[monotimes, times]
  import ./h3client as h3

var got: Atomic[int]                  # bytes the streaming route was given

proc buffered(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "buffered " & $req.body.len)

proc streamed(req: Request, res: Response) {.gcsafe.} =
  let total = new(int)
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    total[] += chunk.len
    discard got.fetchAdd(chunk.len)
    if last: res.send(Http200, "streamed " & $total[] & " " & $req.bodyComplete)

proc early(req: Request, res: Response) {.gcsafe.} =
  ## A streaming route that opens its response before the body has arrived.
  res.sendHead(Http200, "text/plain")
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    if last: res.finish()

proc ping(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "pong")

let router = newRouter()
router.put("/buffered", buffered)
router.put("/streamed", streamed, streaming = true)
router.put("/early", early, streaming = true)
router.get("/", ping)

proc server(grace = 20): Vortex =
  got.store(0)
  newVortex(router.toHandler, initVortexConfig(numThreads = 1,
    shutdownGrace = grace), router.streamPredicate).start(0)

const prompt = 12_000                 ## well under the grace period

proc head(path: string, len: int): string =
  "PUT " & path & " HTTP/1.1\r\nHost: x\r\nContent-Length: " & $len & "\r\n\r\n"

template h1Case(name, first, rest, answer: string) =
  test name:
    let srv = server()
    let s = connectTimeout(srv.port, 10_000)
    s.send(first)
    sleep(200)                        # arrived, and incomplete
    var k: Closer
    k.beginClose(srv)
    sleep(300)                        # a few sweeps of the drain
    s.send(rest)
    # Another request behind it is not served: the connection closes.
    s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    let r = s.recvUntilClose(5000)
    s.close()
    check answer in r
    check "connection: close" in r.toLowerAscii
    check r.count("HTTP/1.1") == 1
    check k.finishClose() < prompt

suite "a request still arriving at the drain finishes (#430)":
  h1Case("h1: a buffered body",
         head("/buffered", 10) & "hello", "world", "buffered 10")
  h1Case("h1: a buffered chunked body",
         "PUT /buffered HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
           "5\r\nhel", "lo\r\n3\r\nabc\r\n0\r\n\r\n", "buffered 8")
  h1Case("h1: a head", "GET / HTTP/1.1\r\nHo", "st: y\r\n\r\n", "HTTP/1.1 200")
  h1Case("h1: a head, on a streaming route that answers first",
         "PUT /early HTTP/1.1\r\nHost: x\r\nConte",
         "nt-Length: 4\r\n\r\nabcd", "HTTP/1.1 200")
  h1Case("h1: a streamed body",
         head("/streamed", 10) & "hello", "world", "streamed 10 true")

  test "h1: one that never finishes ends with the grace period":
    let srv = server(grace = 3)
    let s = connectTimeout(srv.port, 10_000)
    s.send(head("/buffered", 10) & "hello")
    sleep(200)
    var k: Closer
    k.beginClose(srv)
    check s.recvUntilClose(8000) == ""
    s.close()
    check k.finishClose() in 1500 .. 6000

  test "h1: an idle connection still closes at once":
    let srv = server()
    let s = connectTimeout(srv.port, 10_000)
    s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check s.readHttpResponse.body == "pong"
    var k: Closer
    k.beginClose(srv)
    check s.waitForClose(tries = 4)
    s.close()
    check k.finishClose() < 3000

  for path in ["/buffered", "/streamed"]:
    test "h2: a body on " & path:
      let srv = server()
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, {":method": "PUT", ":scheme": "http", ":authority": "x",
                       ":path": path}, endStream = false)
      f.addData(1, "hello")
      c.sendRaw(f)
      sleep(200)
      var k: Closer
      k.beginClose(srv)
      sleep(300)
      f = ""
      f.addData(1, "world", endStream = true)
      c.sendRaw(f)
      let fr = c.readFrames(8000)
      var body = ""
      for x in fr:
        if x.typ == uint8(ftData) and x.streamId == 1: body.add x.payload
      check body.startsWith(path[1 .. ^1] & " 10")
      check fr.goaways.len == 2             # notice, then the cutoff
      c.close()
      check k.finishClose() < prompt

  when not defined(plainHttp):
    test "h3: the connection closes a moment after the last request has ended":
      # With both in one read, curl reports the transfer as failed.
      let (cert, key) = makeCertPair("vortex_drain_up_")
      defer: removeDir(cert.parentDir)
      let srv = newVortex(router.toHandler, initVortexConfig(numThreads = 1,
        shutdownGrace = 20, certFile = cert, keyFile = key),
        router.streamPredicate).start(0)
      let c = h3Connect(int(srv.port))
      let id = c.start(h3.headers(h3.request("PUT", "/buffered")) & h3.data("hello"), fin = false)
      c.settle(200)
      var k: Closer
      k.beginClose(srv)
      c.settle(300)
      c.send(id, h3.data("world"), fin = true)
      let sent = getMonoTime()
      check c.waitFor(10, c.closed != -1)
      check (getMonoTime() - sent).inMilliseconds >= 20
      let a = c.answer(id)
      check a.ended
      check a.body == "buffered 10"
      c.close()
      check k.finishClose() < prompt

    let curl = findH3Curl()
    for path in ["/buffered", "/streamed"]:
      test "h3: a body on " & path:
        if curl.len == 0:
          echo "SKIP: no HTTP/3-capable curl found"
          skip()
        else:
          let (cert, key) = makeCertPair("vortex_drain_up_")
          defer: removeDir(cert.parentDir)
          got.store(0)
          let srv = newVortex(router.toHandler, initVortexConfig(numThreads = 1,
            shutdownGrace = 20, certFile = cert, keyFile = key),
            router.streamPredicate).start(0)
          # Rate-limited, so the body is still on its way at the drain.
          let data = cert.parentDir / "data"
          writeFile(data, repeat('u', 4_000_000))
          let p = startProcess(curl, args = ["-sk", "--http3-only", "-m", "30",
            "--limit-rate", "1M", "-T", data,
            "https://localhost:" & $srv.port & path])
          if path == "/streamed": check until(proc(): bool = got.load > 0)
          else: sleep(1200)
          var k: Closer
          k.beginClose(srv)
          check p.running
          check p.outputStream.readAll.startsWith(path[1 .. ^1] & " 4000000")
          check p.waitForExit(20_000) == 0
          p.close()
          check k.finishClose() < prompt
