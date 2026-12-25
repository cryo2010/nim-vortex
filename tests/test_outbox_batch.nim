## Worker results that reach the loop in one batch, where applying one of them
## raises: releasing its pin resumes the connection's buffered input, and the
## handler that runs there fails. Only that connection may suffer.
## The other results in the batch still answer their clients, over HTTP/1.1,
## HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped), and still release their
## pins, or a shutdown waits for them until its hard timeout. The awaitable
## `req.blocking` side, where a body sink fails, is in test_adapter.nim, on both
## backends.

import std/[unittest, net, httpcore, strutils, atomics, os, osproc, streams,
            posix, monotimes]
from std/times import inMilliseconds
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client

var opened, go, culpritDone: Atomic[int]

proc waitGo() {.gcsafe.} =
  while go.load == 0: sleep(2)

proc hCulprit(req: Request, res: Response) {.gcsafe.} =
  ## Holds its connection's input; the request buffered behind it fails.
  opened.atomicInc
  req.blocking:
    waitGo()
    res.send(Http200, "culprit")
    culpritDone.store(1)

proc hDefect(req: Request, res: Response) {.gcsafe.} =
  raise newException(IndexDefect, "the handler failed")

proc hVictim(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  req.blocking:
    while culpritDone.load == 0: sleep(2)
    sleep(20)                       # behind the culprit's message
    res.send(Http200, "fine")

proc hHold(req: Request, res: Response) {.gcsafe.} =
  ## Keep the loop busy until every worker is done: one batch.
  go.store(1)
  sleep(600)
  res.send(Http200, "held")

var rt = newRouter()
rt.get("/culprit", hCulprit)
rt.get("/defect", hDefect)
rt.get("/victim", hVictim)
rt.get("/hold", hHold)

proc waitFor(v: var Atomic[int], n: int): bool =
  for _ in 0 ..< 1000:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

proc open(port: Port, data: string, tls = false): Socket =
  result = connectTimeout(port, 10_000)
  when not defined(plainHttp):
    if tls: newContext(verifyMode = CVerifyNone).wrapConnectedSocket(
      result, handshakeAsClient, "localhost")
  result.send(data)

proc text(s: Socket): string =
  ## One read: every answer here is a few bytes in one record.
  result = newString(4096)
  var n = 0
  try: n = s.recv(addr result[0], result.len)
  except CatchableError: discard
  result.setLen(max(0, n))

proc recvByte(s: Socket): int =
  ## What a raw read returns: 0 at the end, negative when nothing comes.
  var buf: array[4096, char]
  recv(s.getFd, addr buf[0], buf.len, cint(0))

proc get(path: string): string = "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"

proc h2get(sid: uint32, path: string): string =
  result.addRequest(sid, @[(":method", "GET"), (":scheme", "http"),
                           (":path", path), (":authority", "x")])

template batch(cert, key: string, body: untyped) =
  ## A server of its own, whose shutdown is then timed: a pin that was not
  ## released holds it until shutdownHardTimeout.
  for v in [addr opened, addr go, addr culpritDone]: v[].store(0)
  var srv {.inject.} = newVortex(rt.toHandler,
    initVortexConfig(numThreads = 1, workerThreads = 6, shutdownGrace = 1,
                     shutdownHardTimeout = 20, certFile = cert,
                     keyFile = key), rt.streamPredicate).start(0)
  try: body
  finally:
    let t0 = getMonoTime()
    srv.close()
    check (getMonoTime() - t0).inMilliseconds < 8000

suite "a batch of worker results, one of which raises when applied":
  for culprit in ["HTTP/1.1", "HTTP/2"]:
    test "a failing " & culprit & " handler costs no other client its answer":
      batch("", ""):
        var bad: Socket
        var bad2: H2TestConn
        if culprit == "HTTP/1.1":
          bad = open(srv.port, get("/culprit") & get("/defect"))
          check waitFor(opened, 1)
        else:
          bad2 = newH2TestConn(srv.port)
          bad2.sendAll(h2get(1, "/culprit"))
          check waitFor(opened, 1)
          bad2.sendAll(h2get(3, "/defect"))
        var victims: seq[Socket]
        for _ in 0 .. 1: victims.add open(srv.port, get("/victim"))
        var c = newH2TestConn(srv.port)
        c.sendAll(h2get(1, "/victim"))
        check waitFor(opened, 4)
        sleep(100)                             # /defect is buffered
        let hold = open(srv.port, get("/hold"))
        check hold.text.endsWith("held")
        for v in victims:
          check v.text.endsWith("fine")
          v.close()
        let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
          fs.count(ftData) > 0)
        check fs.hasResponse(1)
        c.close()
        hold.close()
        if bad != nil:
          bad.setRecvTimeout(5000)             # the one that failed is closed
          var last = 1
          for _ in 0 ..< 4:
            if last > 0: last = bad.recvByte
          check last == 0
          bad.close()
        else: bad2.close()

  when not defined(plainHttp):
    test "nor an HTTP/3 one":
      let bin = findH3Curl()
      if bin.len == 0: skip()
      else:
        let (certFile, keyFile) = makeCertPair("vortex_batch_tls_")
        batch(certFile, keyFile):
          let bad = open(srv.port, get("/culprit") & get("/defect"), tls = true)
          check waitFor(opened, 1)
          let p = startProcess(bin, args = ["-sk", "--http3-only", "-m", "10",
            "https://localhost:" & $srv.port & "/victim"], options = {})
          check waitFor(opened, 2)
          sleep(100)
          let hold = open(srv.port, get("/hold"), tls = true)
          check hold.text.endsWith("held")
          check p.waitForExit == 0
          check p.outputStream.readStr(16) == "fine"
          p.close()
          hold.close()
          bad.close()
        removeDir(certFile.parentDir)

echo "server shut down cleanly"
