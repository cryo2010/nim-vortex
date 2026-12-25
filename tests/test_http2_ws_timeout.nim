## Which timeout governs an HTTP/2 WebSocket (#436). An accepted Extended CONNECT
## never sends END_STREAM, so it used to count as a request whose body was still
## arriving: bodyTimeout closed the whole connection under an idle but healthy
## WebSocket, before any ping. The keepalive (wsPingInterval / wsPongTimeout)
## governs it now, as on HTTP/1.1, while everything bodyTimeout exists for is
## still caught: a CONNECT nobody accepted, and a stalled upload next to a
## WebSocket whose peer keeps answering pings.
##
## The suites are debug builds, so every pass also runs h2CheckCounters, which
## re-derives the deadline counters these paths maintain.

import std/[unittest, httpcore, monotimes, os, strutils, times]
import vortex/[settings, server]   # not `request`: its (sync) blocking macro
import vortex/asyncdispatch        # would clash with the adapter's
from vortex/connection import LoopCore
import vortex/http2/frames
import ./h2client
import ./helper
import ./wsclient

const
  opText = 0x1
  opClose = 0x8
  opPing = 0x9
  opPong = 0xA

proc handler(req: Request, res: Response) {.async.} =
  case req.path
  of "/never":
    await sleepAsync(60_000)              # a CONNECT that is never accepted
  of "/late", "/ws":
    if req.path == "/late": await sleepAsync(500)
    let ws = req.acceptWebSocket()
    ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if data == "bye":
        ws.doAsync:                       # closed outside the input path
          await sleepAsync(50)
          ws.close(1000)
      else:
        ws.send(data)
  of "/block":
    let slept = req.blocking():
      sleep(4000)
      "slept"
    res.send(Http200, slept)
  of "/early":
    await sleepAsync(300)                 # answers a body that never finished
    res.send(Http200, "early")
  else:
    res.send(Http200, "ok")

proc cfg(body, keepAlive, ping, pong: int): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 1, headerTimeout = 5,
                   bodyTimeout = body, keepAliveTimeout = keepAlive,
                   wsPingInterval = ping, wsPongTimeout = pong)

proc wsFrames(c: var H2TestConn, sid: uint32, count: int): seq[WsFrame] =
  ## Read until `count` WebSocket frames have arrived on `sid`, waiting through
  ## the seconds of silence a keepalive leaves between them (streamData gives up
  ## after one).
  var acc = ""
  while result.len < count:
    let frames = c.readFrames(8000, until = proc(fr: seq[Frame]): bool =
      fr.count(ftData) > 0 or fr.count(ftGoaway) > 0)
    for f in frames:
      if f.typ == uint8(ftData) and f.streamId == sid: acc.add f.payload
    result = parseFrames(acc)[0]
    if frames.count(ftData) == 0: break

proc postWithoutBody(c: var H2TestConn, sid: uint32, path = "/") =
  var f = ""
  f.addRequest(sid, [(":method", "POST"), (":path", path), (":scheme", "http"),
                     (":authority", "x")], endStream = false)
  c.sendRaw(f)

proc wsBytes(fr: seq[Frame]): string =
  ## What arrived on stream 1, the WebSocket in every test here.
  for f in fr:
    if f.typ == uint8(ftData) and f.streamId == 1: result.add f.payload

proc sawGoaway(fr: seq[Frame]): bool = fr.count(ftGoaway) > 0

proc closedWhilePonging(c: var H2TestConn, sid: uint32, seconds: int): bool =
  ## Answer every ping on `sid` until the server sends a GOAWAY; false if it
  ## has not after `seconds`.
  let limit = getMonoTime() + initDuration(seconds = seconds)
  while getMonoTime() < limit:
    let frames = c.readFrames(1500, until = proc(fr: seq[Frame]): bool =
      fr.sawGoaway or fr.count(ftData) > 0)
    if frames.sawGoaway: return true
    for f in frames:
      if f.typ == uint8(ftData) and f.streamId == sid:
        try: c.sendData(sid, buildFrame(opPong, ""))
        except OSError: discard

suite "HTTP/2 WebSocket timeouts (#436)":
  test "an idle WebSocket is pinged, not closed by bodyTimeout or keepAliveTimeout":
    withServer(handler, cfg(body = 1, keepAlive = 1, ping = 3, pong = 5), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      # Silent well past both timeouts: the first thing to arrive is the ping.
      let frames = c.readFrames(8000, until = proc(fr: seq[Frame]): bool =
        fr.sawGoaway or fr.count(ftData) > 0)
      check not frames.sawGoaway
      check frames.count(ftData) == 1
      c.sendData(1, buildFrame(opPong, "") & buildFrame(opText, "alive"))
      let msgs = c.wsFrames(1, 1)
      check msgs.len == 1 and msgs[0].payload == "alive"
      c.close()

  test "a WebSocket accepted late, after an await, is not on the body clock":
    withServer(handler, cfg(body = 1, keepAlive = 1, ping = 3, pong = 5), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/late") == "200"
      let frames = c.readFrames(8000, until = proc(fr: seq[Frame]): bool =
        fr.sawGoaway or fr.count(ftData) > 0)
      check not frames.sawGoaway
      check frames.count(ftData) == 1
      c.close()

  test "wsPingInterval = 0 leaves an idle WebSocket alone, as on HTTP/1.1":
    withServer(handler, cfg(body = 1, keepAlive = 1, ping = 0, pong = 1), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      check c.readFrames(3500).len == 0         # neither a ping nor a GOAWAY
      c.sendData(1, buildFrame(opText, "alive"))
      let msgs = c.wsFrames(1, 1)
      check msgs.len == 1 and msgs[0].payload == "alive"
      c.close()

  test "a CONNECT nobody accepted is still closed by bodyTimeout":
    withServer(handler, cfg(body = 1, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addExtendedConnect(1, [(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "http"), (":path", "/never"), (":authority", "x"),
        ("sec-websocket-version", "13")])
      c.sendRaw(f)
      check c.readFrames(8000, until = sawGoaway).sawGoaway
      c.close()

  test "a stalled request body is timed out beside an idle WebSocket":
    withServer(handler, cfg(body = 1, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3)
      check c.readFrames(8000, until = sawGoaway).sawGoaway
      c.close()

  test "a WebSocket answering its pings does not keep a stalled body alive":
    withServer(handler, cfg(body = 3, keepAlive = 30, ping = 1, pong = 10), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3)
      check c.closedWhilePonging(1, seconds = 20)
      c.close()

  test "a body that keeps arriving beside a WebSocket is not timed out":
    withServer(handler, cfg(body = 4, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3)
      for _ in 0 ..< 6:                         # 6 s in all, never 4 s quiet
        sleep(1000)
        c.sendData(3, "x")
      var f = ""
      f.addData(3, "", endStream = true)
      c.sendRaw(f)
      let frames = c.readFrames(8000, until = proc(fr: seq[Frame]): bool =
        fr.sawGoaway or fr.hasResponse(3))
      check not frames.sawGoaway
      check frames.hasResponse(3)
      c.close()

  test "a body answered early does not leave its deadline to the WebSocket":
    # A streaming route runs at the headers, so it can answer while the body is
    # still owed.
    let streaming = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                          stream: uint32): bool {.gcsafe.} = true
    withServer(handler, cfg(body = 2, keepAlive = 1, ping = 5, pong = 5),
               streaming, srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3, "/early")
      let frames = c.readFrames(9000, until = proc(fr: seq[Frame]): bool =
        fr.sawGoaway or parseFrames(wsBytes(fr))[0].len > 0)
      check frames.hasResponse(3)
      check not frames.sawGoaway                # then a ping, still no GOAWAY
      c.close()

  test "a partial frame then silence is caught by the pong timeout, then the idle one":
    withServer(handler, cfg(body = 30, keepAlive = 1, ping = 1, pong = 1), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.sendData(1, buildFrame(opText, "never finished")[0 ..< 6])
      let msgs = c.wsFrames(1, 2)
      check msgs.len == 2
      if msgs.len == 2:
        check msgs[0].op == opPing
        check msgs[1].op == opClose
        check msgs[1].payload[0 .. 1] == "\x03\xf3"        # 1011
      # The reap ended the last stream from the sweep, with no inbound frame to
      # re-arm anything: the connection still has to go idle and be closed.
      check c.readFrames(8000, until = sawGoaway).sawGoaway
      c.close()

  test "a WebSocket the application closes leaves the connection idle-timed":
    withServer(handler, cfg(body = 30, keepAlive = 1, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.sendData(1, buildFrame(opText, "bye"))
      let msgs = c.wsFrames(1, 1)
      check msgs.len == 1 and msgs[0].op == opClose
      check c.readFrames(8000, until = sawGoaway).sawGoaway
      c.close()

  test "ordinary requests are served and timed as usual after a WebSocket ends":
    withServer(handler, cfg(body = 1, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      for (sid, how) in [(1'u32, "close"), (3'u32, "reset"), (5'u32, "end")]:
        check c.extendedConnect(sid, "/ws") == "200"
        case how
        of "close": c.sendData(sid, buildFrame(opClose, "\x03\xe8"))
        of "reset": c.sendRst(sid)
        else:
          var f = ""
          f.addData(sid, "", endStream = true)
          c.sendRaw(f)
      c.sendHeaders(7)
      check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
        fr.hasResponse(7)).hasResponse(7)
      c.postWithoutBody(9)
      check c.readFrames(8000, until = sawGoaway).sawGoaway
      c.close()

  test "a blocking request on the connection does not cost the WebSocket its pong":
    # Input is paused while the worker holds the connection, so the pong cannot
    # be read: the keepalive must not count that against the peer.
    withServer(handler, cfg(body = 30, keepAlive = 30, ping = 1, pong = 1), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      var f = ""
      f.addRequest(3, [(":method", "GET"), (":path", "/block"),
                       (":scheme", "http"), (":authority", "x")])
      c.sendRaw(f)
      var answered = false
      for _ in 0 ..< 40:
        let frames = c.readFrames(500, until = proc(fr: seq[Frame]): bool =
          fr.sawGoaway or fr.count(ftData) > 0 or fr.hasResponse(3))
        for x in frames:
          if x.typ == uint8(ftData) and x.streamId == 1:
            check parseFrames(x.payload)[0][0].op == opPing
            c.sendData(1, buildFrame(opPong, ""))
        if frames.hasResponse(3): answered = true; break
        if frames.sawGoaway: break
      check answered
      c.close()

echo "server shut down cleanly"
