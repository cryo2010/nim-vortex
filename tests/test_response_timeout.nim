## `responseTimeout` (#457) over HTTP/1.1, HTTP/2 and (with an h3 curl) HTTP/3: an
## unanswered request gets a 503, never early, and costs the other requests of its
## connection nothing. Its time does not run while a `blocking:` body does, and it is
## over once a response has begun. (Awaited blocking work is in test_adapter.nim.)

import std/[unittest, sequtils, net, os, osproc, strutils, httpcore, monotimes, streams]
from std/times import inMilliseconds
import vortex
import vortex/http2/frames
import ./helper, ./h2client, ./hooklog

const limit = 3                     # seconds

var open {.threadvar.}: seq[Response]        # /begin, on the one loop thread

proc app(): Router =
  result = newVortex()
  let r = result
  r.get("/never", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      record(RequestInfo(path: "gone"))))
  r.get("/busy", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      sleep (limit + 3) * 1000
      res.send(Http200, "busy"))
  r.get("/begin", proc (req: Request, res: Response) {.gcsafe.} =
    # Not in the handler: a deferred response is what the timeout is armed for.
    req.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} =
      res.sendHead(Http200, "text/plain")
      res.write("begun")
      open.add res))
  r.get("/end", proc (req: Request, res: Response) {.gcsafe.} =
    for r in open:
      r.write(", ended")
      r.finish()
    open.setLen(0)
    res.send(Http200, "ok"))
  r.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))

proc config(cert = "", key = ""): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 4, responseTimeout = limit,
                   certFile = cert, keyFile = key, onComplete = record)

proc get(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"

template since(t0: MonoTime): int64 = (getMonoTime() - t0).inMilliseconds

proc completions(n: int): seq[string] =
  for i in take(n): result.add i.path & " " & $i.status & " " & $i.outcome

suite "responseTimeout (#457)":
  test "HTTP/1.1":
    let srv = app().start(0, config = config())
    defer: srv.close()
    let never = connectTimeout(srv.port, 15_000)
    let busy = connectTimeout(srv.port, 15_000)
    let begun = connectTimeout(srv.port, 15_000)
    never.send(get("/never"))
    busy.send(get("/busy"))
    begun.send(get("/begin"))
    let r = never.readHttpResponse(15_000)
    check r.head.startsWith("HTTP/1.1 503")
    check busy.readHttpResponse(15_000).body == "busy"       # twice the time later
    check rawExchange(srv.port, get("/end")).endsWith("ok")
    check begun.recvAvailable(3000).endsWith("7\r\n, ended\r\n0\r\n\r\n")
    let done = completions(5)
    check "/never 503 completed" in done and "gone 0 completed" in done
    check "/busy 200 completed" in done and "/begin 200 completed" in done
    for s in [never, busy, begun]: s.close()

  test "HTTP/2: one stream at a time":
    let srv = app().start(0, config = config())
    defer: srv.close()
    var c = newH2TestConn(srv.port)
    proc ask(sid: uint32, path: string): string =
      result.addRequest(sid, [(":method", "GET"), (":scheme", "http"),
                              (":path", path), (":authority", "x")])
    proc status(fs: seq[Frame], sid: uint32): string =
      for (n, v) in decodeHeaders(fs.headerPayload(sid)):
        if n == ":status": return v
    let t0 = getMonoTime()
    c.sendAll(ask(1, "/never") & ask(3, "/busy") & ask(5, "/begin"))
    sleep(1500)
    c.sendAll(ask(7, "/never"))
    var fs = c.readFrames(12_000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(1) or fs.goawayError >= 0)
    check fs.status(1) == "503"
    check since(t0) in limit * 1000 .. (limit + 3) * 1000
    check not fs.hasResponse(7)                    # it has its own time
    fs.add c.readFrames(12_000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(7) or fs.goawayError >= 0)
    check fs.status(7) == "503"
    check since(t0) >= limit * 1000 + 1500
    c.sendAll(ask(9, "/ok"))
    fs.add c.readFrames(12_000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(3) or fs.goawayError >= 0)
    c.sendAll(ask(11, "/end"))
    fs.add c.readFrames(12_000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(11))
    check fs.goawayError == -1
    check fs.status(3) == "200" and fs.status(9) == "200"
    check fs.rstError(5) == -1
    var body = ""
    for f in fs:
      if f.typ == uint8(ftData) and f.streamId == 5: body.add f.payload
    check body == "begun, ended"
    c.close()
    let done = completions(8)
    check done.count("/never 503 completed") == 2
    check done.count("gone 0 completed") == 2
    check done.len == 8

  test "HTTP/3":
    let bin = findH3Curl()
    if bin.len == 0 or defined(plainHttp): skip()
    else:
      let (cert, key) = makeCertPair("vortex_resptimeout_h3_")
      defer: removeDir(cert.parentDir)
      let srv = app().start(0, config = config(cert, key))
      defer: srv.close()
      let u = "https://127.0.0.1:" & $srv.port
      let busy = startProcess(bin, args = ["-sk", "--http3-only", "-m", "15",
                                           u & "/busy"], options = {})
      let t0 = getMonoTime()
      let (o, _) = h3curl(bin, "-o /dev/null -w '%{http_code}' " & u & "/never")
      check o == "503"
      check since(t0) >= limit * 1000
      check busy.waitForExit == 0
      check busy.outputStream.readAll == "busy"
      busy.close()
      check completions(3).len == 3
