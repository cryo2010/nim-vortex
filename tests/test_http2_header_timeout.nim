## headerTimeout over HTTP/2 (#439): a header block has that long to arrive whole,
## whatever comes in meanwhile, as a request head has over HTTP/1.1. The HTTP/3
## half is in conformance/h3websocket.

import std/[unittest, httpcore, net, os, posix, strutils, monotimes]
from std/times import inMilliseconds
import vortex
import vortex/http2/frames
import ./helper, ./h2client

const
  timeout = 3
  stallTimeout = 5      ## of the test that stalls the loop, which leaves less of it

let app = newVortex()
app.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))
app.get("/hog", proc (req: Request, res: Response) {.gcsafe.} =
  sleep((stallTimeout + 2) * 1000)          # on the loop's own thread
  res.send(Http200, "hog"))
app.post("/busy", proc (req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    sleep((timeout + 3) * 1000)
    res.send(Http200, "busy " & $req.body.len))

app.post("/late", proc (req: Request, res: Response) {.gcsafe.} =
  req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    if chunk.len == 0: return
    sleep 500                                 # the client resets meanwhile
    res.sendHead(Http200)
    for i in 1 .. 4: res.write(repeat('l', 40_000))),    # not held back
  streaming = true)

proc config(headerTimeout = timeout): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 1, headerTimeout = headerTimeout,
    bodyTimeout = 30, keepAliveTimeout = 30,
    maxBodySize = 60_000, h2ConnWindow = 65_535)

proc gone(fs: seq[Frame]): bool = fs.goawayError >= 0

proc request(sid: uint32, meth, path: string, endHeaders = true,
             endStream = true): string =
  var whole = ""
  whole.addRequest(sid, {":method": meth, ":scheme": "http", ":path": path,
                         ":authority": "x"}, endStream)
  if not endHeaders: whole[4] = char(ord(whole[4]) and not 4)
  whole

proc dripUntilClosed(c: var H2TestConn, drip: string): int =
  ## Sends it every 200 ms; the time until the server gave up, in ms.
  let t0 = getMonoTime()
  while result < 12_000:
    if c.readFrames(200, until = gone).gone: return
    try: c.sendRaw drip
    except OSError: return
    result = int((getMonoTime() - t0).inMilliseconds)

suite "headerTimeout over HTTP/2 (#439)":
  test "a block that does not end is cut, however it stalls":
    withServer(app.toHandler, config(), srv):
      let part = request(1, "GET", "/ok")
      let unended = request(1, "GET", "/ok", endHeaders = false)
      var empty = ""
      empty.addFrameHeader(0, ftContinuation, 0, 1)
      for (first, drip) in [(part[0 ..< 12], ""), (part[0 ..< 10], "\x82"),
                            (unended, ""), (unended, empty)]:
        var c = newH2TestConn(srv.port)
        c.sendRaw first
        let took = c.dripUntilClosed(drip)
        check took in (timeout - 2) * 1000 .. (timeout + 4) * 1000
        c.close()

  test "blocks that each arrive in time are served, on a connection that outlives it":
    withServer(app.toHandler, config(), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      for i in 0 ..< timeout + 2:
        let sid = uint32(1 + 2 * i)
        let whole = request(sid, "GET", "/ok")
        c.sendRaw whole[0 ..< 12]
        sleep 1000
        c.sendRaw whole[12 .. ^1]
        let fs = c.readFrames(5000, until = proc (fs: seq[Frame]): bool =
          fs.gone or fs.hasResponse(sid))
        check fs.hasResponse(sid)

  test "nor is one that the server does not read because of its workers":
    withServer(app.toHandler, config(), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      let next = request(5, "GET", "/ok")
      for sid in [1'u32, 3]:         # their bodies are as much as may be held
        var f = request(sid, "POST", "/busy", endStream = false)
        for i in 1 .. 4: f.addData(sid, "x".repeat(10_000), endStream = i == 4)
        # In one piece with the body that is the last one to be taken.
        if sid == 3: f.add next[0 ..< 12]
        c.sendRaw f
        sleep 300
      c.sendRaw next[12 .. ^1]
      let fs = c.readFrames((timeout + 5) * 2000, until = proc (fs: seq[Frame]): bool =
        fs.gone or (fs.hasResponse(3) and fs.hasResponse(5)))
      check not fs.gone
      check fs.hasResponse(1)
      check fs.hasResponse(3)
      check fs.hasResponse(5)

  test "nor does time count in which the loop did not run":
    # Up to 3 s do: 1.2 before the stall, its last one, and part of the next.
    withServer(app.toHandler, config(stallTimeout), srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      let whole = request(1, "GET", "/ok")
      c.sendRaw whole[0 ..< 12]
      sleep 1200
      var other = newH2TestConn(srv.port)
      defer: other.close()
      other.sendRaw request(1, "GET", "/hog")
      let fs = other.readFrames((stallTimeout + 8) * 1000, until = proc (fs: seq[Frame]): bool =
        fs.hasResponse(1))
      check fs.hasResponse(1)
      sleep 300                                 # it had its chance to sweep
      c.sendRaw whole[12 .. ^1]
      check c.readFrames(5000, until = proc (fs: seq[Frame]): bool =
        fs.gone or fs.hasResponse(1)).hasResponse(1)

  test "a client that is gone when a body sink writes to it takes nothing down":
    withServer(app.toHandler, config(), app.streamPredicate, srv):
      for i in 1 .. 3:
        var c = newH2TestConn(srv.port)
        var hello = ""
        hello.addSettingFrame(4, 1_000_000)   # INITIAL_WINDOW_SIZE
        c.sendRaw hello & request(1, "POST", "/late", endStream = false)
        sleep 100                             # the sink is there
        var data = ""
        data.addData(1, "x", false)
        c.sendRaw data
        sleep 100
        var linger = TLinger(l_onoff: 1, l_linger: 0)
        discard setsockopt(c.sock.getFd, SOL_SOCKET, SO_LINGER, addr linger,
                           SockLen(sizeof linger))
        c.close()
      sleep 1800
      var c = newH2TestConn(srv.port)
      defer: c.close()
      c.sendRaw request(1, "GET", "/ok")
      check c.readFrames(5000, until = proc (fs: seq[Frame]): bool =
        fs.hasResponse(1)).hasResponse(1)

echo "http2 header timeout ok"
