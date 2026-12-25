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

import std/[unittest, atomics, httpcore, monotimes, os, strutils, times]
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

var
  closes: Atomic[int]                     # onClose deliveries
  parked {.threadvar.}: seq[Request]      # handshakes /park left unanswered

proc onAccepted(ws: WebSocket) {.gcsafe.} =
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    if data == "close": ws.close(1000)
    else: ws.send(data)
  ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    discard closes.fetchAdd(1)
    {.gcsafe.}:
      while parked.len > 0: onAccepted(parked.pop().acceptWebSocket())

proc handler(req: Request, res: Response) {.async.} =
  case req.path
  of "/noted":
    onAccepted(req.acceptWebSocket())
  of "/park":
    {.gcsafe.}: parked.add req
    await sleepAsync(60_000)
  of "/ticks":                            # a response under an open request
    res.sendHead(Http200, "text/plain")
    for _ in 0 ..< 60:
      await res.write(repeat('t', 300))
      await sleepAsync(100)
    res.finish()
  of "/slowread":                         # an upload the server holds back
    var got = 0
    var done = false
    req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      got += chunk.len
      if last: done = true, manualAck = true)
    await sleepAsync(7000)
    req.ackBody(got)
    while not done: await sleepAsync(20)
    res.send(Http200, "got " & $got)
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

const streaming = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                        stream: uint32): bool {.nimcall, gcsafe.} = true
  ## Every route runs at its headers.

proc bodyOf(fr: seq[Frame], sid: uint32): string =
  for f in fr:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

proc endedOn(fr: seq[Frame], sid: uint32): bool =
  for f in fr:
    if f.streamId == sid and f.typ == uint8(ftData) and
        (f.flags and flagEndStream) != 0: return true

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

  test "a handshake accepted while a blocking request holds the connection":
    # The accept disarms the body deadline itself: nothing re-derives it while
    # the connection's input is paused.
    withServer(handler, cfg(body = 3, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addExtendedConnect(1, [(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "http"), (":path", "/late"), (":authority", "x"),
        ("sec-websocket-version", "13")])
      f.addRequest(3, [(":method", "GET"), (":path", "/block"),
                       (":scheme", "http"), (":authority", "x")])
      c.sendRaw(f)
      let frames = c.readFrames(12_000, until = proc(fr: seq[Frame]): bool =
        fr.sawGoaway or fr.hasResponse(3))
      check frames.hasResponse(1)
      check frames.hasResponse(3)
      check not frames.sawGoaway
      c.close()

  test "a response still moving under an open request is not cut":
    # The client has nothing to send but WINDOW_UPDATEs.
    withServer(handler, cfg(body = 2, keepAlive = 30, ping = 30, pong = 30),
               streaming, srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3, "/ticks")
      var all: seq[Frame]
      while not all.endedOn(3) and not all.sawGoaway:
        let got = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
          fr.len > 0)
        if got.len == 0: break
        all.add got
        var credit = ""
        for x in got:
          if x.typ == uint8(ftData) and x.payload.len > 0:
            credit.addWindowUpdate(x.streamId, x.payload.len)
            credit.addWindowUpdate(0, x.payload.len)
        if credit.len > 0 and not all.endedOn(3): c.sendRaw(credit)
      check all.bodyOf(3).len == 60 * 300
      check not all.sawGoaway
      c.close()

  test "an upload the server holds back beside a busy WebSocket is not cut":
    # The client has used up its window and may not send: the silence is ours.
    var config = cfg(body = 2, keepAlive = 30, ping = 30, pong = 30)
    config.h2StreamWindow = 65535
    withServer(handler, config, streaming, srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3, "/slowread")
      var f = ""
      for _ in 0 ..< 4: f.addData(3, repeat('u', 16383))
      f.addData(3, "uuu")
      c.sendAll(f)                              # 65535 bytes: the whole window
      var all: seq[Frame]
      let limit = getMonoTime() + initDuration(seconds = 20)
      proc granted(fr: seq[Frame]): bool =
        for x in fr:
          if x.typ == uint8(ftWindowUpdate) and x.streamId == 3: return true
      while not all.granted and not all.sawGoaway and getMonoTime() < limit:
        c.sendData(1, buildFrame(opText, "chatter"))
        all.add c.readFrames(300)
      check all.granted
      check not all.sawGoaway
      if not all.sawGoaway:
        f = ""
        f.addData(3, "last", endStream = true)
        c.sendRaw(f)
        all.add c.readFrames(8000, until = proc(fr: seq[Frame]): bool =
          fr.sawGoaway or fr.endedOn(3))
      check all.bodyOf(3) == "got 65539"
      c.close()

  test "frames that cost nothing do not keep a stalled body alive":
    # Pings and window credit, on the connection and on the stalled stream.
    withServer(handler, cfg(body = 3, keepAlive = 30, ping = 30, pong = 30), srv):
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.postWithoutBody(3)
      var closed = false
      let limit = getMonoTime() + initDuration(seconds = 20)
      while not closed and getMonoTime() < limit:
        var f = ""
        f.addPing()
        f.addWindowUpdate(0, 1000)
        f.addWindowUpdate(3, 1000)
        f.addData(1, buildFrame(opText, "chatter"))
        if not c.rawSend(f): closed = true
        elif c.readFrames(300).sawGoaway: closed = true
      check closed
      c.close()

  test "a close the peer will not take is given up on after wsPongTimeout":
    # Its window is shut, and it stays chatty: nothing else would end this.
    for ping in [1, 0]:
      closes.store 0
      withServer(handler, cfg(body = 30, keepAlive = 30, ping = ping, pong = 3), srv):
        var c = newH2TestConn(srv.port)
        c.sendRaw(block: (var w = ""; w.addSettingFrame(setInitialWindowSize, 3); w))
        check c.extendedConnect(1, "/noted") == "200"
        c.sendData(1, buildFrame(opText, "x"))      # its echo takes the window
        if ping == 0: sleep(4500)     # what left before the close does not count
        c.sendData(1, buildFrame(opText, "close"))
        let t0 = getMonoTime()
        var all: seq[Frame]
        let limit = getMonoTime() + initDuration(seconds = 15)
        while all.count(ftRstStream) == 0 and getMonoTime() < limit:
          var p = ""
          p.addPing()
          c.sendRaw(p)
          all.add c.readFrames(300)
        check all.rstError(1) == int(errCancel)
        check (getMonoTime() - t0).inMilliseconds > 2000   # 3 s, not at once
        check closes.load == 1
        c.sendHeaders(3)                        # the connection is unharmed
        check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
          fr.hasResponse(3)).hasResponse(3)
        c.close()

  test "an onClose run by the keepalive may accept another WebSocket":
    closes.store 0
    withServer(handler, cfg(body = 30, keepAlive = 30, ping = 1, pong = 1), srv):
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addExtendedConnect(1, [(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "http"), (":path", "/park"), (":authority", "x"),
        ("sec-websocket-version", "13")])
      c.sendRaw(f)
      check c.extendedConnect(3, "/noted") == "200"
      # Never answers stream 3's ping: its onClose accepts stream 1, which is
      # then pinged and reaped in its turn, so it did not fall off the list.
      var all: seq[Frame]
      let limit = getMonoTime() + initDuration(seconds = 20)
      while closes.load < 2 and getMonoTime() < limit:
        all.add c.readFrames(300)
      check all.hasResponse(1)
      check closes.load == 2
      let ops = parseFrames(all.bodyOf(1))[0]
      check ops.len > 0 and ops[0].op == opPing
      c.close()
      var d = newH2TestConn(srv.port)           # the loop thread is alive
      d.sendHeaders(1)
      check d.readFrames(3000, until = proc(fr: seq[Frame]): bool =
        fr.hasResponse(1)).hasResponse(1)
      d.close()

echo "server shut down cleanly"
