## HTTP/2 Extended CONNECT WebSockets (RFC 8441), frame level. Drives the
## server with the raw h2 test client: an Extended CONNECT opens a WebSocket
## on a stream, then DATA frames carry WebSocket framing both ways.

import std/[unittest, net, httpcore, os, atomics, tables, strutils]
import vortex/[settings, request, server]
import vortex/http2/frames
import ./h2client
import ./helper
import ./wsclient
when defined(wsDeflate):
  import vortex/websocket/deflate

var concurrent: Atomic[int]
var maxConcurrent: Atomic[int]
var holding: Atomic[int]                  # requests in `held`
var closes: Atomic[int]                   # onClose deliveries on /answers and /late
var drains: Atomic[int]                   # onDrain calls on /drains responses
var held {.threadvar.}: seq[Response]     # /hold requests, on the loop thread
var late {.threadvar.}: seq[Request]      # /late requests, not yet accepted

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path == "/late":
    late.add req
    discard holding.fetchAdd(1)
  elif req.isWebSocketUpgrade:
    let ws = req.acceptWebSocket(["chat", "json"])
    if req.path == "/answers":
      ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
        if held.len > 0: held.pop.send(Http200, "peer left")
        discard closes.fetchAdd(1)
    elif req.path == "/accepts":
      ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
        if late.len > 0:
          late.pop.acceptWebSocket().onClose =
            proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
              discard closes.fetchAdd(1)
    elif req.path == "/drains":
      ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
        if held.len > 0:
          let r = held.pop
          r.sendHead(Http200, "text/plain")
          discard r.write("peer left")
          r.onDrain proc(r: Response) {.gcsafe.} = discard drains.fetchAdd(1)
    ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if data == "big":
        ws.onDrain = proc(ws: WebSocket) {.gcsafe.} = ws.send("drained")
        ws.send(newString(1024 * 1024))
      elif data == "proto?":
        ws.send(ws.subprotocol)
      elif data == "blockme":
        ws.blocking(data):
          let now = concurrent.fetchAdd(1) + 1
          var m = maxConcurrent.load
          while now > m and not maxConcurrent.compareExchange(m, now): discard
          sleep(40)
          ws.send("b:" & msg)
          discard concurrent.fetchSub(1)
      else:
        ws.send(data, kind)                    # echo, same kind
  elif req.path == "/parks":
    res.sendHead(Http200, "text/plain")
    discard res.write(newString(1024 * 1024))     # more than the client's window
    res.onDrain proc(r: Response) {.gcsafe.} =
      if late.len > 0:
        late.pop.acceptWebSocket().onClose =
          proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
            discard closes.fetchAdd(1)
  elif req.path == "/hold":
    held.add res
    discard holding.fetchAdd(1)
  else:
    res.send(Http200, "not ws")

proc reaches(a: var Atomic[int], n: int): bool =
  for _ in 1 .. 500:
    if a.load == n: return true
    sleep(10)

# --- WebSocket framing over DATA --------------------------------------------

proc wsClient(op: int, payload: string, fin = true): string =
  ## A masked client WebSocket frame (RFC 6455) to place in a DATA payload.
  buildFrame(op, payload, fin)

type WsMsg = tuple[op: int, fin: bool, payload: string]

proc parseWs(buf: string): (seq[WsMsg], int) =
  ## Parse complete server (unmasked) WebSocket frames from `buf`; return the
  ## frames and the number of bytes consumed.
  let (frames, used) = parseFrames(buf)
  for f in frames: result[0].add (f.op, f.fin, f.payload)
  result[1] = used

proc dataOn(frames: seq[Frame], sid: uint32): string =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

proc endStreamOn(frames: seq[Frame], sid: uint32): bool =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid and
        (f.flags and flagEndStream) != 0: return true

var streamAcc: Table[uint32, string]     # per-stream DATA payloads, one conn

proc recvWs(c: var H2TestConn, sid: uint32, count: int): seq[WsMsg] =
  ## Read until at least `count` WebSocket frames are parsed on `sid`. DATA
  ## for every stream is retained (a batch may interleave streams), so a
  ## later read on another stream still sees its bytes.
  var tries = 0
  while parseWs(streamAcc.getOrDefault(sid))[0].len < count and tries < 30:
    inc tries
    let frames = c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
      for f in fr:
        if f.typ == uint8(ftData) and f.streamId == sid: return true
      false)
    for f in frames:
      if f.typ == uint8(ftData):
        streamAcc.mgetOrPut(f.streamId, "").add f.payload
    if frames.len == 0: break
  parseWs(streamAcc.getOrDefault(sid))[0]

proc openWs(c: var H2TestConn, sid: uint32,
            extra: openArray[(string, string)] = []): string =
  ## Send an Extended CONNECT and return the negotiated :status.
  if sid == 1: streamAcc.clear()          # every test opens stream 1 first
  var hdrs = @[(":method", "CONNECT"), (":protocol", "websocket"),
               (":scheme", "http"), (":path", "/"), (":authority", "x"),
               ("sec-websocket-version", "13")]
  for e in extra: hdrs.add e
  var f = ""
  f.addExtendedConnect(sid, hdrs)
  c.sendRaw(f)
  let frames = c.readFrames(1500, until = proc(fr: seq[Frame]): bool =
    for x in fr:
      if x.typ == uint8(ftHeaders) and x.streamId == sid: return true
    false)
  for x in frames:
    if x.typ == uint8(ftHeaders) and x.streamId == sid:
      for (n, v) in decodeHeaders(x.payload):
        if n == ":status": result = v

const opText = 0x1
const opBinary = 0x2
const opClose = 0x8
const opPing = 0x9
const opPong = 0xA

withServer(RequestHandler(handler),
           initVortexConfig(numThreads = 1, workerThreads = 4), srv):
  let port = srv.port

  suite "HTTP/2 Extended CONNECT WebSockets (RFC 8441)":
    test "server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL":
      var c = newH2TestConn(port)
      let frames = c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
        fr.count(ftSettings) >= 1)
      var enabled = false
      for f in frames:
        if f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0:
          var i = 0
          while i + 6 <= f.payload.len:
            if get16(f.payload, i) == setEnableConnectProtocol and
                get32(f.payload, i + 2) == 1: enabled = true
            i += 6
      check enabled
      c.close()

    test "handshake, text echo, binary echo":
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      var f = ""
      f.addData(1, wsClient(opText, "hello"))
      f.addData(1, wsClient(opBinary, "raw"))
      c.sendRaw(f)
      let msgs = c.recvWs(1, 2)
      check msgs.len >= 2
      check msgs[0] == (opText, true, "hello")
      check msgs[1] == (opBinary, true, "raw")
      c.close()

    test "subprotocol negotiated on the stream":
      var c = newH2TestConn(port)
      check c.openWs(1, [("sec-websocket-protocol", "json, chat")]) == "200"
      c.sendRaw(block: (var f = ""; f.addData(1, wsClient(opText, "proto?")); f))
      let msgs = c.recvWs(1, 1)
      check msgs[0].payload == "chat"
      c.close()

    test "subprotocols offered in several fields count as one list (#432)":
      var c = newH2TestConn(port)
      check c.openWs(1, [("sec-websocket-protocol", "mqtt"),
                         ("sec-websocket-protocol", "json")]) == "200"
      c.sendRaw(block: (var f = ""; f.addData(1, wsClient(opText, "proto?")); f))
      check c.recvWs(1, 1)[0].payload == "json"
      c.close()

    test "ping is answered with a pong":
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      c.sendRaw(block: (var f = ""; f.addData(1, wsClient(opPing, "hi")); f))
      let msgs = c.recvWs(1, 1)
      check msgs[0].op == opPong
      check msgs[0].payload == "hi"
      c.close()

    test "fragmented message is reassembled":
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      var f = ""
      f.addData(1, wsClient(opText, "Hel", fin = false))
      f.addData(1, wsClient(0x0, "lo!"))          # continuation, FIN
      c.sendRaw(f)
      let msgs = c.recvWs(1, 1)
      check msgs[0] == (opText, true, "Hello!")
      c.close()

    test "close handshake ends the stream":
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      # close frame: 2-byte code 1000
      c.sendRaw(block: (var f = "";
        f.addData(1, wsClient(opClose, "\x03\xe8")); f))
      var acc = ""
      var sawClose = false
      var ended = false
      for _ in 0 ..< 20:
        let frames = c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
          for x in fr:
            if x.typ == uint8(ftData) and x.streamId == 1: return true
          false)
        acc.add dataOn(frames, 1)
        if endStreamOn(frames, 1): ended = true
        for m in parseWs(acc)[0]:
          if m.op == opClose: sawClose = true
        if (sawClose and ended) or frames.len == 0: break
      check sawClose
      check ended
      c.close()

    test "a close behind an exhausted send window drains, not RST (#240.9)":
      streamAcc.clear()
      var c = newH2TestConn(port)
      # A tiny per-stream send window: the echo cannot leave, so the close the
      # server queues behind it has to wait for a WINDOW_UPDATE. That is a
      # merely-slow peer, not a stuck one, and cancelling here dropped both the
      # queued frames and the close frame.
      c.sendRaw(block: (var w = "";
        w.addSettingFrame(setInitialWindowSize, 16); w))
      check c.openWs(1) == "200"
      let big = newString(400)                  # NULs: payload bytes, any value
      var f = ""
      f.addData(1, wsClient(opText, big))       # echo is 400+ bytes, window is 16
      f.addData(1, wsClient(opClose, "\x03\xe8"))
      c.sendRaw(f)
      var acc = ""
      let stalled = c.readFrames(400)           # window shut: nothing may cancel
      acc.add dataOn(stalled, 1)
      check stalled.rstError(1) == -1
      check not endStreamOn(stalled, 1)
      # A partial credit resumes the drain and exhausts the window again with
      # the close still queued behind the backlog: that is the emit that used
      # to answer RST_STREAM(CANCEL) instead of waiting for more credit.
      c.sendRaw(block: (var w = ""; w.addWindowUpdate(1, 32); w))
      let partial = c.readFrames(400)
      acc.add dataOn(partial, 1)
      check partial.rstError(1) == -1
      check not endStreamOn(partial, 1)
      c.sendRaw(block: (var w = ""; w.addWindowUpdate(1, 1 shl 20); w))
      var ended = false
      var sawClose = false
      for _ in 0 ..< 20:
        let frames = c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
          for x in fr:
            if x.typ == uint8(ftData) and x.streamId == 1: return true
          false)
        check frames.rstError(1) == -1
        acc.add dataOn(frames, 1)
        if endStreamOn(frames, 1): ended = true
        for m in parseWs(acc)[0]:
          if m.op == opClose: sawClose = true
        if (sawClose and ended) or frames.len == 0: break
      let msgs = parseWs(acc)[0]
      check msgs.len >= 2
      check msgs[0] == (opText, true, big)      # the queued echo survived
      check sawClose                            # and so did the close frame
      check ended
      c.close()

    test "a client that takes huge frames gets ordinary ones, and onDrain fires (#480)":
      const size = 1024 * 1024
      var c = newH2TestConn(port)
      var hello = ""
      hello.addSettingFrame(setInitialWindowSize, 16 * size)
      hello.addSettingFrame(setMaxFrameSize, 16 * size - 1)
      hello.addWindowUpdate(0, 16 * size)
      c.sendRaw(hello)
      check c.openWs(1) == "200"
      c.sendData(1, wsClient(opText, "big"))
      var got, largest = 0
      var last = ""
      let frames = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
        fr.len > 0 and "drained" in fr[^1].payload)
      for f in frames:
        if f.typ == uint8(ftData):
          got += f.payload.len
          largest = max(largest, f.payload.len)
          last = f.payload
      check got > size
      check largest == defaultMaxFrameSize
      check "drained" in last
      c.close()

    test "a client that leaves while onDrain sends costs no other client anything":
      # The send finds it gone and closes the connection inside the flush that
      # called onDrain, which then went on with the closed socket.
      for _ in 0 ..< 40:
        var c = newH2TestConn(port)
        var hello = ""
        hello.addSettingFrame(setInitialWindowSize, 16 * 1024 * 1024)
        hello.addWindowUpdate(0, 16 * 1024 * 1024)
        c.sendRaw(hello)
        check c.openWs(1) == "200"
        c.sendData(1, wsClient(opText, "big"))
        discard c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
          fr.len > 0 and "drained" in fr[^1].payload)
        c.close()
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      c.close()

    test "two streams multiplex independent WebSockets":
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      check c.openWs(3) == "200"
      var f = ""
      f.addData(1, wsClient(opText, "one"))
      f.addData(3, wsClient(opText, "three"))
      c.sendRaw(f)
      check c.recvWs(1, 1)[0].payload == "one"
      check c.recvWs(3, 1)[0].payload == "three"
      c.close()

    test "ws.blocking serializes one stream, in order":
      maxConcurrent.store(0)
      var c = newH2TestConn(port)
      check c.openWs(1) == "200"
      var f = ""
      for i in 0 ..< 4: f.addData(1, wsClient(opText, "blockme"))
      c.sendRaw(f)
      let msgs = c.recvWs(1, 4)
      check msgs.len >= 4
      for i in 0 ..< 4: check msgs[i].payload == "b:blockme"
      check maxConcurrent.load == 1               # per-stream pin held
      c.close()

    proc dropWith(first, second: string) =
      ## Open four pairs of streams, the second of each being left waiting, then
      ## drop the connection. Four: the loop survived one.
      const n = 4
      holding.store 0
      closes.store 0
      drains.store 0
      var c = newH2TestConn(port)
      var f = ""
      proc open(sid: uint32, path: string) =
        if path in ["/hold", "/parks"]:
          f.addRequest(sid, {":method": "GET", ":path": path,
                             ":scheme": "http", ":authority": "x"})
        else:
          f.addExtendedConnect(sid,
            {":method": "CONNECT", ":protocol": "websocket", ":scheme": "http",
             ":path": path, ":authority": "x", "sec-websocket-version": "13"})
      for i in 0'u32 ..< n:
        open(4 * i + 1, first)
        open(4 * i + 3, second)
      c.sendRaw(f)
      check holding.reaches n
      c.close()

    proc stillServes(): bool =
      var c = newH2TestConn(port)
      c.sendHeaders(1)
      result = c.readFrames(2000, until = proc(fr: seq[Frame]): bool =
        fr.hasResponse(1)).hasResponse(1)
      c.close()

    test "an onClose may answer another stream when the connection dies":
      dropWith("/answers", "/hold")
      check closes.reaches 4
      check stillServes()

    test "a WebSocket accepted by an onClose as the connection dies is closed too":
      dropWith("/accepts", "/late")
      check closes.reaches 4
      check stillServes()

    test "a WebSocket accepted by an onDrain as the connection dies is closed too":
      dropWith("/parks", "/late")
      check closes.reaches 4
      check stillServes()

    test "an onDrain registered by an onClose as the connection dies is called":
      dropWith("/drains", "/hold")
      check drains.reaches 4
      check stillServes()

    when defined(wsDeflate):
      test "permessage-deflate negotiated and round-trips over HTTP/2":
        streamAcc.clear()
        var c = newH2TestConn(port)
        var hdrs = @[(":method", "CONNECT"), (":protocol", "websocket"),
                     (":scheme", "http"), (":path", "/"), (":authority", "x"),
                     ("sec-websocket-version", "13"),
                     ("sec-websocket-extensions", "permessage-deflate")]
        var f = ""
        f.addExtendedConnect(1, hdrs)
        c.sendRaw(f)
        let hs = c.readFrames(1500, until = proc(fr: seq[Frame]): bool =
          for x in fr:
            if x.typ == uint8(ftHeaders) and x.streamId == 1: return true
          false)
        var ext = ""
        for x in hs:
          if x.typ == uint8(ftHeaders) and x.streamId == 1:
            for (n, v) in decodeHeaders(x.payload):
              if n == "sec-websocket-extensions": ext = v
        check "permessage-deflate" in ext
        # Client sends an uncompressed frame; the server compresses the echo.
        c.sendRaw(block: (var d = ""; d.addData(1, wsClient(opText, "hello")); d))
        var acc = ""
        for _ in 0 ..< 20:
          let fr = c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
            for x in fr:
              if x.typ == uint8(ftData) and x.streamId == 1: return true
            false)
          acc.add dataOn(fr, 1)
          if acc.len >= 2 or fr.len == 0: break
        let b0 = uint8(acc[0])
        let ln = int(uint8(acc[1]) and 0x7f)
        check (b0 and 0x40) != 0                  # RSV1: the echo was compressed
        var inf = initInflator(false)
        let r = inf.decompress(acc[2 ..< 2 + ln], 1 shl 20)
        inf.close()
        check r.status == dsOk
        check r.data == "hello"
        c.close()

echo "server shut down cleanly"
