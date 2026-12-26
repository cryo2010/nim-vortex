## bodyTimeout over HTTP/2 while it is the server that holds an upload up: the
## clock is for a client that could send and does not, on any of its streams.

import std/[unittest, httpcore, net, os, strutils, tables, monotimes]
from std/times import inMilliseconds
import vortex
import vortex/http2/frames
import ./helper, ./h2client

const window = 65_535                   # HTTP/2's own smallest default

var held {.threadvar.}: Table[string, Request]

proc sink(req: Request) =
  let n = new int
  req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    n[] += chunk.len
    if last and req.bodyComplete: response(req).send(Http200, "got " & $n[]))

let app = newVortex()
app.post("/hold/:id", proc (req: Request, res: Response) {.gcsafe.} =
  held[req.param("id")] = req, streaming = true)
app.get("/go/:id", proc (req: Request, res: Response) {.gcsafe.} =
  held[req.param("id")].sink()
  res.send(Http200, "went"))
app.post("/buf", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "got " & $req.body.len))
app.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))

proc cfg(connWindow = 1024 * 1024): VortexConfig =
  initVortexConfig(numThreads = 1, bodyTimeout = 3, h2StreamWindow = window,
                   h2ConnWindow = connWindow)

proc open(f: var string, sid: uint32, path: string, meth = "POST") =
  f.addRequest(sid, @{":method": meth, ":scheme": "http", ":path": path,
                      ":authority": "x"}, endStream = meth == "GET")

proc fill(f: var string, sid: uint32, n: int, last = false) =
  var left = n
  while left > 0:
    let k = min(left, 16_384)
    dec left, k
    f.addData(sid, "x".repeat(k), endStream = last and left == 0)

proc go(port: Port, id: string) =
  ## From another connection, so that nothing re-arms the clock of the first.
  check "went" in rawExchange(port, "GET /go/" & id &
    " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

proc gone(fs: seq[Frame]): bool = fs.goawayError >= 0

proc answered(sid: uint32): proc (fs: seq[Frame]): bool =
  result = proc (fs: seq[Frame]): bool = fs.gone or fs.hasResponse(sid)

template withServerOn(r: Router, config, srv, body: untyped) =
  withServer(r.toHandler, config, r.streamPredicate, srv, body)

suite "HTTP/2 bodyTimeout and an upload the server holds up":
  test "a handler that has not read yet: the connection stays, and the upload ends":
    app.withServerOn(cfg(), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.open(1, "/hold/a")
      f.fill(1, window)
      c.sendRaw f
      check not c.readFrames(8000, until = gone).gone    # over twice the timeout
      srv.port.go("a")
      # The window is back: the client has the timeout again to go on.
      check not c.readFrames(2000, until = gone).gone
      f = ""
      f.fill(1, 1000, last = true)
      c.sendRaw f
      let r = c.readFrames(5000, until = answered(1))
      check not r.gone
      check decodeHeaders(r.headerPayload(1))[0] == (":status", "200")

  test "a client that stops once it may send again is cut":
    app.withServerOn(cfg(), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.open(1, "/hold/b")
      f.fill(1, window)
      c.sendRaw f
      check not c.readFrames(5000, until = gone).gone
      srv.port.go("b")
      let t0 = getMonoTime()
      check c.readFrames(12_000, until = gone).gone
      check (getMonoTime() - t0).inMilliseconds < 9_000

  test "a stalled upload is cut beside one that the server holds up":
    app.withServerOn(cfg(), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.open(1, "/hold/c")
      f.fill(1, window)
      f.open(3, "/buf")
      f.fill(3, 10)
      c.sendRaw f
      check c.readFrames(9000, until = gone).gone

  test "an upload that waits for the connection's window is not a stall":
    app.withServerOn(cfg(connWindow = window), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.open(1, "/hold/d")
      f.fill(1, window)
      f.open(3, "/buf")
      f.open(5, "/ok", "GET")
      c.sendRaw f
      let first = c.readFrames(8000, until = gone)
      check not first.gone
      check first.hasResponse(5)                # the others are served
      srv.port.go("d")
      discard c.readFrames(1500, until = gone)
      f = ""
      f.fill(3, 1000, last = true)
      c.sendRaw f
      let r = c.readFrames(5000, until = answered(3))
      check not r.gone
      check r.hasResponse(3)
