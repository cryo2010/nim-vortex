## Frame-level regression suite for the HTTP/2 control-frame budget (#234).
##
## `maxControlFrames` is the cap on overhead frames a peer may push through a
## connection per unit of real work. The audit of #234 found ten ways to
## generate unbounded server work around it: PING ACKs and SETTINGS ACKs that
## returned before the charge, a received GOAWAY, unknown frame types, stream
## and connection WINDOW_UPDATEs, a self-dependent PRIORITY whose RST_STREAM
## reply ran before the charge, DATA on a closed stream, the counter being
## zeroed by every accepted request (which made the cap a per-request ratio),
## and a single SETTINGS frame packed with thousands of INITIAL_WINDOW_SIZE
## entries charged once. Each test below drives one of those floods with a
## deliberately low budget and asserts the connection ends in
## GOAWAY(ENHANCE_YOUR_CALM), or (where the frame is a protocol violation in its
## own right) that the work is bounded immediately and no illegal RST_STREAM is
## emitted for an idle stream id.
##
## The "data dribble" suite covers the other half of the WINDOW_UPDATE story,
## found by an adversarial review of the first round: an update that unblocks a
## single byte is not an idle update, so the credit model never saw the issue's
## headline vector (SETTINGS_INITIAL_WINDOW_SIZE=0 then WINDOW_UPDATE(sid, 1),
## one forced 1-byte DATA frame and one scheduler pass per 13-byte frame). It is
## charged to the budget directly now, and the two converse tests pin the
## clients that must survive: a small-frame producer acked per frame on both
## levels, and a 200 KiB download acked every 4096 bytes.
##
## The remaining tests are the other half of the contract: a client that sends a
## few control frames per request, or returns flow-control credit for response
## bytes it consumed, must never be torn down (regressing that is what #335
## had to repair).

import std/[atomics, os, unittest, net, httpcore, strutils, monotimes, times]
import vortex/[settings, request, server, routing, staticfiles]
import vortex/http2/frames
import ./h2client
import ./wsclient

const
  budget = 20
    ## maxControlFrames for this server. Low so a flood of a few dozen frames
    ## settles the question without sending (and reading back) thousands.
  flood = budget * 4
    ## Frames per flood: comfortably past the budget even after the decay an
    ## accepted request grants (max(1, budget div 10) per request).
  parkedResp = 4096
    ## /parked response size: a few KiB held on a zero send window, the shape
    ## the #234 dribble vector needs (bytes waiting, window closed).
  bigResp = 200 * 1024
    ## /big response size: past the 65535-byte initial connection window, so the
    ## connection-level dribble and the end-of-window refresh both have bytes
    ## genuinely waiting behind the window.
  largeResp = 4 * 1024 * 1024
  sseChunk = 16        ## bytes per /sse event: far below windowCreditBytes (256)
  sseEvents = 1500     ## /sse events: past the default maxControlFrames (1000)

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/parked":
    res.send(Http200, 'z'.repeat(parkedResp))
  of "/64k":
    res.send(Http200, 'z'.repeat(64 * 1024))
  of "/big":
    res.send(Http200, 'z'.repeat(bigResp))
  of "/large":
    res.send(Http200, 'z'.repeat(largeResp))
  of "/ws":
    req.acceptWebSocket().onMessage =
      proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} = ws.send(data)
  of "/open":
    res.sendHead(Http200, "text/plain")        # and never finished
    discard res.write("x")
  of "/sse":
    # A small-frame streaming producer: every write flushes its own DATA frame
    # (h2WriteDirect), so the client sees sseEvents frames of sseChunk bytes and
    # acks each one. The whole body fits under respHighWater, so the loop never
    # needs to park on onDrain.
    res.sendHead(Http200, "text/event-stream")
    let chunk = 'e'.repeat(sseChunk)
    for _ in 0 ..< sseEvents:
      discard res.write(chunk)
    res.finish()
  else:
    res.send(Http200, "ok")

var srv = newVortex(RequestHandler(handler),
                    initVortexConfig(numThreads = 1,
                                     maxControlFrames = budget)).start(0)

var srvDefault = newVortex(RequestHandler(handler),
                           initVortexConfig(numThreads = 1)).start(0)
  ## Default maxControlFrames (1000), for the two clients that must NOT trip it.

var srvUncapped = newVortex(RequestHandler(handler),
                            initVortexConfig(numThreads = 1, maxControlFrames = 0)).start(0)

const resetCap = 4
  ## maxResetStreams for srvReset: a cancelled download answered with one
  ## RST_STREAM per late DATA frame passes it many times over.

var srvReset = newVortex(RequestHandler(handler),
                         initVortexConfig(numThreads = 1,
                                          maxResetStreams = resetCap,
                                          maxControlFrames = budget)).start(0)

const uploadCap = 10

var calls: Atomic[int]        # of hold, by the server under test

proc hold(req: Request, res: Response) {.gcsafe.} =       # never answers
  discard calls.fetchAdd(1)

let served = newRouter()
served.get("/hold", hold)
served.post("/hold", hold, streaming = true)
served.post("/streamed", hold, streaming = true, maxBodySize = uploadCap)
served.post("/buffered", hold, maxBodySize = uploadCap)
served.post("/answered", proc(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "early"), streaming = true, maxBodySize = uploadCap)
let bigFile = getTempDir() / "vortex_h2_budget_file"
writeFile(bigFile, 'f'.repeat(4 shl 20))
served.post("/file", proc(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(bigFile), streaming = true, maxBodySize = uploadCap)
served.post("/open", proc(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("x"), streaming = true, maxBodySize = uploadCap)
served.get("/abort", proc(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("x")
  res.abort())
served.get("/parked", proc(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, 'z'.repeat(parkedResp)))
served.addRoute(HttpConnect, "/ws", proc(req: Request, res: Response) {.gcsafe.} =
  req.acceptWebSocket().onMessage =
    proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} = ws.abort())

const
  streamWindow = 65535        # the least there is, one byte less than four DATA frames
  connWindow = 2 * 65536
  headerCap = 4096

proc serve(responseTimeout = 0, bodyTimeout = 30, maxResets = resetCap): Vortex =
  newVortex(served.toHandler,
            initVortexConfig(numThreads = 1, maxResetStreams = maxResets,
                             responseTimeout = responseTimeout,
                             bodyTimeout = bodyTimeout,
                             maxHeaderSize = headerCap,
                             h2StreamWindow = streamWindow,
                             h2ConnWindow = connWindow),
            served.streamPredicate).start(0)

var srvServed = serve()

var sibling {.threadvar.}: Response
var sinkReady: Atomic[int]

proc feed(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/event-stream")
  discard res.write("x")
  sibling = res
  discard sinkReady.fetchAdd(1)

proc sink(req: Request, res: Response) {.gcsafe.} =
  discard sinkReady.fetchAdd(1)
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    if not last: return
    for _ in 0 ..< 4:
      discard sibling.write('y'.repeat(60_000))
      sleep(60)
    discard sinkReady.fetchAdd(1)

let dead = newRouter()
dead.get("/feed", feed)
dead.get("/", proc(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "ok"))
dead.post("/sink", sink, streaming = true)
var srvDead = newVortex(dead.toHandler,
                        initVortexConfig(numThreads = 1, maxConnections = 1,
                                         maxResetStreams = 1),
                        dead.streamPredicate).start(0)

proc get(path: string): seq[(string, string)] =
  @[(":method", "GET"), (":scheme", "http"), (":path", path),
    (":authority", "localhost")]

proc post(path: string, len: int): seq[(string, string)] =
  ## Request head for a body that is announced but never completed, so the
  ## stream stays open (and un-dispatched) while a flood runs against it.
  @[(":method", "POST"), (":scheme", "http"), (":path", path),
    (":authority", "localhost"), ("content-length", $len)]

# --- frame builders the shared client does not have --------------------------

proc addPingAckFrame(buf: var string) =
  buf.addPingAck("\0\0\0\0\0\0\0\0")

proc addSettingsAck(buf: var string) =
  buf.addFrameHeader(0, ftSettings, flagAck, 0)

proc addUnknownFrame(buf: var string) =
  ## Frame type 0x3f: outside the RFC 9113 range, so the codec must ignore its
  ## payload (RFC 9113 4.1) while still charging the frame.
  buf.add24 0
  buf.add char(0x3f'u8)
  buf.add char(0'u8)
  buf.add32 0'u32

proc addPriorityFrame(buf: var string, sid, dep: uint32, weight = 15'u8) =
  buf.addFrameHeader(5, ftPriority, 0, sid)
  buf.add32 dep
  buf.add char(weight)

proc addPackedSettings(buf: var string, entries: int,
                       value = uint32(defaultInitialWindow)) =
  ## One SETTINGS frame carrying `entries` INITIAL_WINDOW_SIZE settings. Each
  ## entry rewrites every open stream's send window, so the cost is
  ## O(entries x streams) for what used to be a single budget unit.
  var payload = ""
  for _ in 0 ..< entries: payload.addSetting(setInitialWindowSize, value)
  buf.addFrameHeader(payload.len, ftSettings, 0, 0)
  buf.add payload

# --- connection helpers ------------------------------------------------------

proc readUntilGoaway(c: var H2TestConn): seq[Frame] =
  c.readFrames(2000, until = proc(fs: seq[Frame]): bool = fs.goawayError() >= 0)

proc readUntilResponse(c: var H2TestConn, sid: uint32): seq[Frame] =
  ## Read until the response on `sid` arrived. The server tears the stream down
  ## in the same pass that emits the response, so this is the point from which a
  ## following frame on `sid` really is a frame on a closed stream.
  c.readFrames(2000, until = proc(fs: seq[Frame]): bool = fs.hasResponse(sid))

proc dataFrames(frames: seq[Frame], sid: uint32): int =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: inc result

proc dataBytes(frames: seq[Frame], sid: uint32): int =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result += f.payload.len

proc endStreamSeen(frames: seq[Frame], sid: uint32): bool =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid and
        (f.flags and flagEndStream) != 0: return true

proc floodOf(data: string): seq[Frame] =
  ## Fresh connection, one write, read back until the GOAWAY (or a quiet 2 s).
  var c = newH2TestConn(srv.port)
  c.sendAll(data)
  result = c.readUntilGoaway()
  c.close()

proc floodAfterGet(data: string): seq[Frame] =
  ## As floodOf, but answer a GET on stream 1 first, so stream 1 is a *closed*
  ## (seen, torn down) id by the time the flood runs.
  var c = newH2TestConn(srv.port)
  var head = ""
  head.addHeaders(1)
  c.sendAll(head)
  result = c.readUntilResponse(1)
  doAssert result.hasResponse(1), "the priming GET was not answered"
  c.sendAll(data)
  result.add c.readUntilGoaway()
  c.close()

suite "HTTP/2 control-frame budget (#234)":

  test "PING ACK flood trips ENHANCE_YOUR_CALM":
    # noteControlFrame used to run only when the ACK flag was absent, so an
    # unsolicited PING ACK flood was free.
    var f = ""
    for _ in 0 ..< flood: f.addPingAckFrame()
    let frames = floodOf(f)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames.count(ftPing) == 0        # an ACK is never answered

  test "SETTINGS ACK flood trips ENHANCE_YOUR_CALM":
    # Same shape as the PING ACK: we send our SETTINGS once, so every ACK past
    # the first is pure overhead, and the ACK branch returned before the charge.
    var f = ""
    for _ in 0 ..< flood: f.addSettingsAck()
    check floodOf(f).goawayError() == int(errEnhanceYourCalm)

  test "received GOAWAY flood trips ENHANCE_YOUR_CALM":
    # A peer GOAWAY is informational for a server that never pushes; it only set
    # peerGoneAway and was never budgeted.
    var f = ""
    for _ in 0 ..< flood: f.addGoaway(0, errNoError)
    check floodOf(f).goawayError() == int(errEnhanceYourCalm)

  test "unknown frame type flood trips ENHANCE_YOUR_CALM":
    # Ignored per RFC 9113 4.1, but the parse is not free: the early return used
    # to skip the budget entirely.
    var f = ""
    for _ in 0 ..< flood: f.addUnknownFrame()
    check floodOf(f).goawayError() == int(errEnhanceYourCalm)

  test "stream WINDOW_UPDATE flood on an open stream trips ENHANCE_YOUR_CALM":
    # increment=1 against a stream the server owes nothing on: the update
    # unblocks nothing, so it is the cheapest flood there is (13 bytes a frame)
    # and the stream-level branch never charged it. The stream stays open and
    # un-dispatched (announced body never sent), so nothing decays the budget.
    var f = ""
    f.addRequest(1, post("/", 100), endStream = false)
    for _ in 0 ..< flood: f.addWindowUpdate(1, 1)
    let frames = floodOf(f)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check not frames.hasResponse(1)

  test "zero-increment WINDOW_UPDATE flood on a closed stream is bounded":
    # Each one costs a 13-byte RST_STREAM reply, and on an already-closed id the
    # stream error tears nothing down, so the peer could repeat it forever.
    var f = ""
    for _ in 0 ..< flood: f.addWindowUpdate(1, 0)
    let frames = floodAfterGet(f)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames.count(ftRstStream) <= budget

  test "self-dependent PRIORITY on an idle stream never RSTs it":
    # RFC 9113 5.1: RST_STREAM on an idle stream id is itself a connection
    # error, so a self-dependency on an id we never opened must answer with
    # GOAWAY(PROTOCOL_ERROR) and nothing else. One frame ends the connection, so
    # the flood behind it is bounded before it starts.
    var f = ""
    for _ in 0 ..< flood: f.addPriorityFrame(99, 99)
    let frames = floodOf(f)
    check frames.goawayError() == int(errProtocol)
    check frames.rstError(99) == -1
    check frames.count(ftRstStream) == 0

  test "self-dependent PRIORITY flood on a used stream trips ENHANCE_YOUR_CALM":
    # On an id we have seen the self-dependency is a stream error (one RST per
    # frame), and streamError ran *before* the charge.
    var f = ""
    for _ in 0 ..< flood: f.addPriorityFrame(1, 1)
    let frames = floodAfterGet(f)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames.count(ftRstStream) <= budget

  test "closed-stream DATA flood trips ENHANCE_YOUR_CALM":
    # 9 bytes in, a 13-byte RST_STREAM out, repeatable forever against a peer
    # that never reads: budget it as the overhead it is.
    var f = ""
    for _ in 0 ..< flood: f.addData(1, "x")
    let frames = floodAfterGet(f)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames.count(ftRstStream) <= budget

  test "SETTINGS entries are charged individually":
    # One frame, budget*2 INITIAL_WINDOW_SIZE entries: charged per frame this
    # amplified for free (a 16 KiB SETTINGS carries ~2730 of them, each
    # rewriting every open stream's window).
    var f = ""
    f.addPackedSettings(budget * 2)
    check floodOf(f).goawayError() == int(errEnhanceYourCalm)

  test "a new window size is charged for the streams it touches (#579)":
    # Each change moves the window of every open stream, so that 250 of them make it
    # dear: 1 for the entry and 1 for every 32 streams.
    const streams = 250
    for (sizes, tripped) in {[100'u32, 101]: true, [100'u32, 100]: false}:
      var c = newH2TestConn(srvDefault.port)
      var f = ""
      f.addSettingFrame(uint16(setInitialWindowSize), 0)
      for i in 0 ..< streams:
        f.addRequest(uint32(2 * i + 1), get("/parked"), endStream = true)
      c.sendAll(f)
      var frames = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftHeaders) == streams)
      check frames.count(ftHeaders) == streams
      f = ""
      for i in 0 ..< 200: f.addSettingFrame(uint16(setInitialWindowSize), sizes[i and 1])
      f.addPing()
      c.sendAll(f)
      frames = c.readFrames(3000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftPing) > 0 or fs.goawayError() >= 0)
      check frames.goawayError() == (if tripped: int(errEnhanceYourCalm) else: -1)
      c.close()

  test "a new window size that lets nothing go costs no work on the bodies (#579)":
    # Each change used to copy what every stream had waiting.
    const streams = 200
    var spent = [Inf, Inf]                 # the best of some, on a machine that is busy
    for round in 0 ..< 10:
      let i = round and 1
      let body = ["/open", "/64k"][i]
      var c = newH2TestConn(srvUncapped.port)
      var f = ""
      f.addSettingFrame(uint16(setInitialWindowSize), 0)
      for i in 0 ..< streams:
        f.addRequest(uint32(2 * i + 1), get(body), endStream = true)
      c.sendAll(f)
      var frames = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftHeaders) == streams)
      check frames.count(ftHeaders) == streams
      f = ""
      for i in 0 ..< 1000:
        f.addSettingFrame(uint16(setInitialWindowSize), uint32(100 + (i and 1)))
      f.addPing()
      let start = cpuTime()
      c.sendAll(f)
      frames = c.readFrames(20_000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftPing) > 0)
      spent[i] = min(spent[i], cpuTime() - start)
      check frames.count(ftPing) > 0
      c.close()
    checkpoint $spent
    check spent[1] < 3 * spent[0]

  test "a new window size sends what waited for it":
    var c = newH2TestConn(srvDefault.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 0)
    for sid in [1'u32, 3, 5]: f.addRequest(sid, get("/parked"), endStream = true)
    c.sendAll(f)
    discard c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftHeaders) == 3)
    f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 2000)
    f.addSettingFrame(uint16(setInitialWindowSize), parkedResp)
    c.sendAll(f)
    let frames = c.readFrames(1000, until = proc(fs: seq[Frame]): bool =
      fs.endStreamSeen(1) and fs.endStreamSeen(3) and fs.endStreamSeen(5))
    for sid in [1'u32, 3, 5]: check frames.dataBytes(sid) == parkedResp
    c.close()

  test "one request per control-frame burst still trips ENHANCE_YOUR_CALM":
    # The counter used to be zeroed by every accepted HEADERS, which made
    # maxControlFrames a per-request ratio: one minimal GET per N control frames
    # sustained any of the floods above indefinitely. A bounded decay caps the
    # sustained ratio instead, so the interleave must still end in GOAWAY.
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 8:
      f.addHeaders(sid)
      sid += 2
      for _ in 0 ..< budget div 2: f.addPingAckFrame()
    check floodOf(f).goawayError() == int(errEnhanceYourCalm)

  test "the budget comes back with time (#575)":
    # A keep-alive PING now and then on a connection with a long poll is no flood.
    # A tenth of the budget comes back each second after the first.
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, post("/", 100), endStream = false)
    for _ in 0 ..< budget - 5: f.addPing()
    c.sendAll(f)
    sleep(3200)
    f = ""
    for _ in 0 ..< 7: f.addPing()
    c.sendAll(f)
    var frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftPing) == budget + 2 or fs.goawayError() >= 0)
    check frames.goawayError() == -1
    check frames.count(ftPing) == budget + 2
    # And no more than that: a flood still ends it.
    f = ""
    for _ in 0 ..< flood: f.addPing()
    c.sendAll(f)
    check c.readUntilGoaway().goawayError() == int(errEnhanceYourCalm)
    c.close()

  test "a PING with each WebSocket message or piece of an upload is none (#575)":
    # As a client sends that measures the bandwidth, with its window updates.
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    var frames: seq[Frame]
    for i in 1 .. flood:
      var f = ""
      f.addData(1, buildFrame(1, "message"))
      c.sendAll(f)
      frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
        fs.dataBytes(1) > 0 or fs.goawayError() >= 0)
      f = ""
      f.addWindowUpdate(1, 9)
      f.addWindowUpdate(0, 9)
      f.addPing()
      c.sendAll(f)
      frames.add c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftPing) > 0 or fs.goawayError() >= 0)
      if frames.goawayError() >= 0 or frames.count(ftPing) == 0:
        checkpoint "message " & $i
        break
    check frames.goawayError() == -1
    check frames.count(ftPing) == 1
    var f = ""
    f.addRequest(3, post("/", flood), endStream = false)
    for i in 1 .. flood:
      f.addData(3, "x", endStream = i == flood)
      f.addPing()
    c.sendAll(f)
    frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(3) and fs.count(ftPing) == flood or fs.goawayError() >= 0)
    check frames.hasResponse(3)
    check frames.goawayError() == -1
    c.close()

  test "a request with a few control frames is answered":
    # The budget must not fire on the benign ratio it exists to bound.
    var c = newH2TestConn(srv.port)
    var f = ""
    for _ in 0 ..< 3:
      f.addPing()
      f.addSettingsFrame()
    f.addHeaders(1)
    c.sendAll(f)
    let frames = c.readUntilResponse(1)
    check frames.hasResponse(1)
    check frames.goawayError() == -1
    c.close()

  test "a few window updates on an open stream are tolerated":
    # Same point for the stream-level update: a handful while a request body is
    # still arriving is normal client behaviour, not a flood, and the request
    # must still complete.
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, post("/", 2), endStream = false)
    for _ in 0 ..< budget div 4: f.addWindowUpdate(1, 65535)
    f.addData(1, "ok", endStream = true)
    c.sendAll(f)
    let frames = c.readUntilResponse(1)
    check frames.hasResponse(1)
    check frames.goawayError() == -1
    c.close()

suite "HTTP/2 WINDOW_UPDATE data dribbles (#234)":

  test "increment=1 against a parked response trips ENHANCE_YOUR_CALM":
    # The issue's headline vector: SETTINGS_INITIAL_WINDOW_SIZE=0 parks the whole
    # response on a zero send window, then each 13-byte WINDOW_UPDATE(sid, 1)
    # forces a 1-byte DATA frame plus a full scheduler pass. Such an update
    # unblocks a send, so it is not an idle update, and the 1-byte frames it
    # forces would bank the credit for it: it is charged to the budget directly.
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 0)
    f.addRequest(1, get("/parked"), endStream = true)
    c.sendAll(f)
    var frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(1))
    check frames.hasResponse(1)        # the head is not flow-controlled
    var u = ""
    for _ in 0 ..< flood: u.addWindowUpdate(1, 1)
    c.sendAll(u)
    frames.add c.readUntilGoaway()
    check frames.goawayError() == int(errEnhanceYourCalm)
    # One forced DATA frame per charged update, so the write amplification the
    # vector buys is bounded by the budget, not by the flood length.
    check frames.dataFrames(1) <= budget + 2
    check frames.dataBytes(1) < parkedResp
    c.close()

  test "connection-level increment=1 behind a drained window trips too":
    # The same dribble one level up: a wide stream window, the 65535-byte initial
    # connection window consumed by a 200 KiB response, then WINDOW_UPDATE(0, 1)
    # per forced byte with streams waiting on the connection window. The stream
    # waits for more than that (#471), so the updates are idle ones: more of them
    # are allowed, for the DATA that went out, and they force nothing at all.
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 1'u32 shl 20)
    f.addRequest(1, get("/big"), endStream = true)
    c.sendAll(f)
    # Drain the whole initial connection window first: the scheduler stops at
    # respHighWater, so the window is only really spent once we have read it.
    var frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.dataBytes(1) >= 65535)
    check frames.dataBytes(1) == 65535
    var u = ""
    for _ in 0 ..< 2 * flood: u.addWindowUpdate(0, 1)
    c.sendAll(u)
    frames.add c.readUntilGoaway()
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames.dataBytes(1) == 65535
    c.close()

  test "a small-frame producer acked per frame on both levels survives":
    # The converse, and the review's second finding: credit was earned per 256
    # bytes of DATA but spent per WINDOW_UPDATE, and the server picks the frame
    # size. This client is exactly correct -- one stream-level and one
    # connection-level update per DATA frame it consumed -- and 1500 16-byte
    # events used to tear it down with ENHANCE_YOUR_CALM after ~1070 of them at
    # the default budget of 1000. Every DATA frame now earns two credits, which
    # is the pair of updates the finest legitimate ack granularity sends.
    var c = newH2TestConn(srvDefault.port)
    var f = ""
    f.addRequest(1, get("/sse"), endStream = true)
    c.sendAll(f)
    var frames: seq[Frame]
    var acked = 0
    for _ in 0 ..< 200:
      let fs = c.readFrames(300)
      frames.add fs
      var u = ""
      for x in fs:
        if x.typ == uint8(ftData) and x.streamId == 1 and x.payload.len > 0:
          u.addWindowUpdate(1, x.payload.len)      # stream level
          u.addWindowUpdate(0, x.payload.len)      # and connection level
          inc acked
      if u.len > 0: c.sendAll(u)
      if frames.goawayError() >= 0 or frames.endStreamSeen(1): break
    # The acks for the last batch leave after END_STREAM, so keep reading: the
    # GOAWAY this test is about would arrive only in answer to them.
    frames.add c.readFrames(500)
    check frames.goawayError() == -1
    check frames.dataBytes(1) == sseEvents * sseChunk
    check frames.endStreamSeen(1)
    check acked >= sseEvents div 2        # it really did ack frame by frame
    c.close()

  test "a 200 KiB download acked every 4096 bytes survives":
    # The Go net/http2 inflowMinRefresh shape: the client returns credit in
    # 4096-byte increments on both levels as it consumes the body. Increments at
    # or above windowCreditBytes are never dribbles however small the window
    # they top up, so the end of the window (where the server is genuinely
    # blocked and every update unblocks a send) must stay free. Run against the
    # LOW budget: 100 updates would trip a budget of 20 many times over if the
    # dribble rule were any looser about the increment size.
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, get("/big"), endStream = true)
    c.sendAll(f)
    var frames: seq[Frame]
    var pending = 0
    var updates = 0
    for _ in 0 ..< 400:
      let fs = c.readFrames(300)
      frames.add fs
      var u = ""
      for x in fs:
        if x.typ == uint8(ftData) and x.streamId == 1:
          pending += x.payload.len
      while pending >= 4096:
        pending -= 4096
        u.addWindowUpdate(1, 4096)
        u.addWindowUpdate(0, 4096)
        inc updates
      if u.len > 0: c.sendAll(u)
      if frames.goawayError() >= 0 or frames.endStreamSeen(1): break
    frames.add c.readFrames(500)          # see the answer to the trailing acks
    check frames.goawayError() == -1
    check frames.dataBytes(1) == bigResp
    check frames.endStreamSeen(1)
    check updates == bigResp div 4096
    c.close()

suite "HTTP/2 DATA waits for a window worth filling (#471)":

  test "a download beside a WebSocket with small messages keeps its frame size":
    # The client returns credit for each frame, on both levels. The few bytes for
    # an echo went to the download as a frame of its own, whose credit made the
    # next, until all of its frames were tiny and the updates looked like a flood.
    const echoes = 300
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/ws") == "200"
    var f = ""
    f.addRequest(3, get("/large"), endStream = true)
    f.addData(1, buildFrame(1, "hi"))
    c.sendAll(f)
    var frames: seq[Frame]
    var echoed, small = 0
    while frames.goawayError() == -1 and
        not (frames.endStreamSeen(3) and echoed == echoes):
      let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool = fs.len > 0)
      if fs.len == 0: break
      frames.add fs
      var u = ""
      for x in fs:
        if x.typ != uint8(ftData) or x.payload.len == 0: continue
        u.addWindowUpdate(x.streamId, x.payload.len)
        u.addWindowUpdate(0, x.payload.len)
        if x.streamId == 1:
          inc echoed
          if echoed < echoes: u.addData(1, buildFrame(1, "hi"))
        elif x.payload.len < 1024: inc small
      if u.len > 0: c.sendAll(u)
    check frames.goawayError() == -1
    check frames.dataBytes(3) == largeResp
    check echoed == echoes
    check small <= 3
    c.close()

  test "a client with a small window is not kept waiting":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 300)
    f.addRequest(1, get("/parked"), endStream = true)
    c.sendAll(f)
    let t0 = getMonoTime()
    var frames: seq[Frame]
    while not frames.endStreamSeen(1):
      let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.dataFrames(1) > 0)
      if fs.len == 0: break
      frames.add fs
      if fs.dataBytes(1) > 0:
        var u = ""
        u.addWindowUpdate(1, fs.dataBytes(1))
        c.sendAll(u)
    check frames.dataBytes(1) == parkedResp
    check (getMonoTime() - t0).inMilliseconds < 1000
    c.close()

  test "a client that waits for the last few bytes of its window gets them":
    # It returns no credit before it has everything that it granted.
    for level in [0'u32, 1]:
      var c = newH2TestConn(srv.port)
      var f = ""
      if level == 0: f.addSettingFrame(uint16(setInitialWindowSize), 1'u32 shl 20)
      else: f.addWindowUpdate(0, 1 shl 20)
      f.addRequest(1, get("/big"), endStream = true)
      c.sendAll(f)
      var frames = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.dataBytes(1) >= 65535)
      check frames.dataBytes(1) == 65535
      var u = ""
      u.addWindowUpdate(level, 10)
      c.sendAll(u)
      frames = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.dataBytes(1) > 0)
      check frames.dataBytes(1) == 10
      c.close()

suite "HTTP/2 repeated RST_STREAM on a closed stream":

  test "a cancelled download reset once per late DATA frame survives":
    # A client that cancels a download still receives the DATA in flight, and
    # Python's h2 answers each such frame with another RST_STREAM. Every one used
    # to count towards maxResetStreams, so one cancel closed the connection under
    # all its other requests. The small frames matter: there are far more of them
    # than the control-frame budget and the window credit cover.
    var c = newH2TestConn(srvReset.port)
    var f = ""
    f.addRequest(1, get("/sse"), endStream = true)
    c.sendAll(f)
    var frames = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.dataBytes(1) >= sseEvents * sseChunk)
    let sent = frames.dataFrames(1)
    check sent > 10 * budget
    var u = ""
    for _ in 0 ..< sent: u.addRstStream(1, errCancel)
    u.addHeaders(3)
    c.sendAll(u)
    frames.add c.readUntilResponse(3)
    check frames.goawayError() == -1
    check frames.hasResponse(3)
    c.close()

  test "a RST_STREAM flood on a closed stream trips ENHANCE_YOUR_CALM":
    # Past the one per DATA frame, a repeated reset is overhead like any other.
    var f = ""
    for _ in 0 ..< flood: f.addRstStream(1, errCancel)
    check floodAfterGet(f).goawayError() == int(errEnhanceYourCalm)

  test "resets that end a live stream still count towards maxResetStreams":
    # The Rapid Reset defence itself: each one here cancels a request in progress.
    var c = newH2TestConn(srvReset.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 .. resetCap:
      f.addRequest(sid, post("/", 100), endStream = false)
      f.addRstStream(sid, errCancel)
      sid += 2
    c.sendAll(f)
    check c.readUntilGoaway().goawayError() == int(errEnhanceYourCalm)
    c.close()

  test "resets of responses under way count, one read batch at a time":
    # Rapid Reset spread out so that each request is already being served when
    # its reset arrives, not merely queued.
    var c = newH2TestConn(srvReset.port)
    var frames: seq[Frame]
    var sid = 1'u32
    for _ in 0 .. resetCap:
      var f = ""
      f.addRequest(sid, get("/open"), endStream = true)
      c.sendAll(f)
      frames.add c.readUntilResponse(sid)
      check frames.hasResponse(sid)
      c.sendRst(sid)
      sid += 2
    frames.add c.readUntilGoaway()
    check frames.goawayError() == int(errEnhanceYourCalm)
    c.close()

suite "HTTP/2 requests the peer makes the server end":
  # The server's own RST_STREAM or 413 frees the slot while the handler runs on, so
  # a peer that provokes it is resetting the stream itself (CVE-2025-8671).

  proc provoke(name: string, frame: proc(b: var string, sid: uint32)) =
    test name & " counts towards maxResetStreams, once":
      var c = newH2TestConn(srvReset.port)
      var frames: seq[Frame]
      var sid = 1'u32
      for i in 0 .. resetCap:
        var f = ""
        f.addRequest(sid, get("/open"), endStream = true)
        c.sendAll(f)
        frames.add c.readUntilResponse(sid)
        check frames.hasResponse(sid)
        check frames.goawayError() == -1        # not before the cap
        f = ""
        frame(f, sid)
        f.addRstStream(sid, errCancel)          # the client's end of the same one
        c.sendAll(f)
        sid += 2
      frames.add c.readUntilGoaway()
      check frames.goawayError() == int(errEnhanceYourCalm)
      c.close()

  provoke("a zero WINDOW_UPDATE", proc(b: var string, sid: uint32) =
    b.addWindowUpdate(sid, 0))
  provoke("a WINDOW_UPDATE past the maximum window", proc(b: var string, sid: uint32) =
    b.addWindowUpdate(sid, 0x7fffffff))
  provoke("a self-dependent PRIORITY", proc(b: var string, sid: uint32) =
    b.addPriorityFrame(sid, sid))
  provoke("DATA after END_STREAM", proc(b: var string, sid: uint32) =
    b.addData(sid, "x"))
  provoke("HEADERS after END_STREAM", proc(b: var string, sid: uint32) =
    b.addHeaders(sid))

  proc addPost(b: var string, sid: uint32, path: string,
               more: seq[(string, string)] = @[]) =
    b.addRequest(sid, @[(":method", "POST"), (":scheme", "http"),
                        (":path", path), (":authority", "localhost")] & more,
                 endStream = false)

  proc awaitCalls(n: int) =
    for _ in 0 ..< 2000:
      if calls.load == n: break
      sleep(5)
    doAssert calls.load == n, "the handler was not called"

  template survives(c: var H2TestConn, frames: var seq[Frame], sid: uint32) =
    ## The connection takes another request, so nothing has ended it. A template,
    ## as a `check` in a proc does not fail the test.
    var last = ""
    last.addRequest(sid, get("/none"), endStream = true)
    c.sendAll(last)
    frames.add c.readUntilResponse(sid)
    check frames.hasResponse(sid)
    check frames.goawayError() == -1

  const fiveBytes = @[("content-length", "5")]
  type Provocation = tuple[name: string, more: seq[(string, string)],
                           frame: proc(b: var string, sid: uint32)]
  let provocations: seq[Provocation] = @[
    ("trailers over maxHeaderSize", @[],
        proc(b: var string, sid: uint32) =
          b.addRequest(sid, [("a", 'a'.repeat(headerCap + 100))])),
    ("trailers without END_STREAM", @[],
        proc(b: var string, sid: uint32) =
          b.addRequest(sid, [("a", "b")], endStream = false)),
      ("a trailer field that is not allowed", @[],
        proc(b: var string, sid: uint32) = b.addRequest(sid, [("te", "gzip")])),
    ("trailers after too short a body", fiveBytes,
        proc(b: var string, sid: uint32) =
          b.addData(sid, "1234")
          b.addRequest(sid, [("a", "b")])),
      ("a body past its content-length", fiveBytes,
        proc(b: var string, sid: uint32) = b.addData(sid, "123456")),
      ("a body short of its content-length", fiveBytes,
        proc(b: var string, sid: uint32) =
          b.addData(sid, "1234", endStream = true)),
      ("a body past the stream's window", @[],
        proc(b: var string, sid: uint32) =
          for _ in 1 .. 4: b.addData(sid, 'x'.repeat(16384)))]
  for (name, more, frame) in provocations:
    test name & " counts while the handler runs, once":
      calls.store(0)
      var c = newH2TestConn(srvServed.port)
      var frames: seq[Frame]
      var sid = 1'u32
      for i in 1 .. resetCap + 1:
        if i > resetCap:                        # not before the cap
          c.survives(frames, sid)
          sid += 2
        var f = ""
        f.addPost(sid, "/hold", more)
        c.sendAll(f)
        awaitCalls(i)
        f = ""
        frame(f, sid)
        f.addRstStream(sid, errCancel)          # the client's end of the same one
        c.sendAll(f)
        sid += 2
      frames.add c.readFrames(2000)
      check frames.goawayError() == int(errEnhanceYourCalm)
      check frames.rstError(sid - 2) >= 0       # the stream error itself
      check frames[^1].typ == uint8(ftGoaway)
      c.close()

  proc oversized(c: var H2TestConn, path: string, n: int, size = uploadCap + 1,
                 viaRst = true): seq[Frame] =
    ## `n` uploads, one after another, each over its limit without having said so.
    calls.store(0)
    var sid = 1'u32
    for i in 1 .. n:
      var f = ""
      f.addPost(sid, path)
      c.sendAll(f)
      if path == "/streamed": awaitCalls(i)
      elif path == "/open": result.add c.readUntilResponse(sid)
      f = ""
      f.addData(sid, 'x'.repeat(size))
      if viaRst: f.addRstStream(sid, errCancel) # must not count once more
      else: f.addWindowUpdate(sid, 0)           # nor a stream error
      c.sendAll(f)
      result.add c.readUntilResponse(sid)
      doAssert result.hasResponse(sid) or result.goawayError() >= 0
      sid += 2

  for path in ["/streamed", "/open"]:
    test "a body over its limit while the handler runs counts, once: " & path:
      var c = newH2TestConn(srvServed.port)
      var frames = c.oversized(path, resetCap)
      c.survives(frames, 101)                   # not before the cap
      c.close()
      c = newH2TestConn(srvServed.port)
      frames = c.oversized(path, resetCap + 1)
      frames.add c.readUntilGoaway()
      check frames.goawayError() == int(errEnhanceYourCalm)
      c.close()

  test "a body over its limit while a file, the whole answer, goes out does not":
    var c = newH2TestConn(srvServed.port)
    var frames: seq[Frame]
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      var f = ""
      f.addPost(sid, "/file")
      c.sendAll(f)
      frames.add c.readUntilResponse(sid)
      check frames.hasResponse(sid)
      f = ""
      f.addData(sid, 'x'.repeat(uploadCap + 1))
      c.sendAll(f)
      sid += 2
    c.survives(frames, sid)
    c.close()

  test "nothing follows the GOAWAY that a refused upload brings about":
    # Together the bodies are half the connection's window, at which credit is due,
    # only with the last one.
    const size = 14_000
    doAssert resetCap * size * 2 < connWindow and
             (resetCap + 1) * size * 2 >= connWindow
    var c = newH2TestConn(srvServed.port)
    var frames = c.oversized("/streamed", resetCap + 1, size)
    frames.add c.readFrames(2000)
    check frames.goawayError() == int(errEnhanceYourCalm)
    check frames[^1].typ == uint8(ftGoaway)
    c.close()

  for viaRst in [true, false]:
    test "a 413 that waits for the client's window counts once, then " &
        (if viaRst: "RST_STREAM" else: "a stream error"):
      # The stream is still there then, and what ends it ends no request.
      var c = newH2TestConn(srvServed.port)
      var f = ""
      f.addSettingFrame(uint16(setInitialWindowSize), 0)
      c.sendAll(f)
      var frames = c.oversized("/streamed", resetCap, viaRst = viaRst)
      check frames.dataBytes(1) == 0
      c.survives(frames, 101)
      c.close()

  test "the client's reset of a 413 that did not count does":
    # As any reset of an open stream: the handler was never called.
    var c = newH2TestConn(srvServed.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 0)
    c.sendAll(f)
    var frames = c.oversized("/buffered", resetCap + 1)
    frames.add c.readUntilGoaway()
    check frames.goawayError() == int(errEnhanceYourCalm)
    c.close()

  test "maxResetStreams = 0 sets no limit":
    var srvNoCap = serve(maxResets = 0)
    var c = newH2TestConn(srvNoCap.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addRequest(sid, get("/hold"), endStream = true)
      f.addRstStream(sid, errCancel)
      sid += 2
    c.sendAll(f)
    var frames: seq[Frame]
    c.survives(frames, sid)
    c.close()
    srvNoCap.close()

  test "a 413 on a buffered route, whose handler never starts, does not count":
    var c = newH2TestConn(srvServed.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addPost(sid, "/buffered")
      f.addData(sid, 'x'.repeat(uploadCap + 1))
      sid += 2
    c.sendAll(f)
    var frames = c.readUntilResponse(sid - 2)
    c.survives(frames, sid)
    c.close()

  test "a request that ends while its handler is only queued does not count":
    calls.store(0)
    var c = newH2TestConn(srvServed.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addPost(sid, "/streamed")
      f.addData(sid, 'x'.repeat(uploadCap + 1))
      f.addRequest(sid + 2, get("/hold"), endStream = true)
      f.addWindowUpdate(sid + 2, 0)
      sid += 4
    c.sendAll(f)
    var frames: seq[Frame]
    c.survives(frames, sid)
    check calls.load <= resetCap            # a turn may have ended in between
    c.close()

  test "a 501 does not count":
    var c = newH2TestConn(srvServed.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addExtendedConnect(sid, [(":method", "CONNECT"), (":protocol", "other"),
                                 (":scheme", "http"), (":path", "/ws"),
                                 (":authority", "x")])
      sid += 2
    c.sendAll(f)
    var frames = c.readUntilResponse(sid - 2)
    check decodeHeaders(frames.headerPayload(1))[0] == (":status", "501")
    c.survives(frames, sid)
    c.close()

  for window in [0'u32, 65535]:
    test "an upload that goes on after its answer does not count, window " & $window:
      # With no window the answer is still queued, and its stream there.
      var c = newH2TestConn(srvServed.port)
      var f = ""
      f.addSettingFrame(uint16(setInitialWindowSize), window)
      c.sendAll(f)
      var frames: seq[Frame]
      var sid = 1'u32
      for _ in 0 ..< 3 * resetCap:
        f = ""
        f.addPost(sid, "/answered")
        c.sendAll(f)
        frames.add c.readUntilResponse(sid)
        f = ""
        for _ in 0 ..< 3: f.addData(sid, 'x'.repeat(uploadCap))
        c.sendAll(f)
        sid += 2
      c.survives(frames, sid)
      c.close()

  test "a handler's own abort does not count":
    var c = newH2TestConn(srvServed.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addRequest(sid, get("/abort"), endStream = true)
      sid += 2
    c.sendAll(f)
    var frames: seq[Frame]
    c.survives(frames, sid)
    check frames.count(ftRstStream) == 3 * resetCap
    check frames.rstError(1) == int(errInternal)
    c.close()

  test "a WebSocket the server aborts does not count":
    var c = newH2TestConn(srvServed.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      check c.extendedConnect(sid, "/ws") == "200"
      f.addData(sid, buildFrame(1, "hi"))
      sid += 2
    c.sendAll(f)
    var frames = c.readFrames(2000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftRstStream) == 3 * resetCap or fs.goawayError() >= 0)
    check frames.count(ftRstStream) == 3 * resetCap
    check frames.rstError(1) == int(errCancel)
    c.survives(frames, sid)
    c.close()

  test "a 503 of responseTimeout does not count":
    var srvTimeout = serve(responseTimeout = 1)
    var c = newH2TestConn(srvTimeout.port)
    var f = ""
    var sid = 1'u32
    for _ in 0 ..< 3 * resetCap:
      f.addRequest(sid, get("/hold"), endStream = true)
      sid += 2
    c.sendAll(f)
    var frames = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftHeaders) == 3 * resetCap or fs.goawayError() >= 0)
    check frames.count(ftHeaders) == 3 * resetCap
    check decodeHeaders(frames.headerPayload(1))[0] == (":status", "503")
    c.survives(frames, sid)
    c.close()
    srvTimeout.close()

  test "a response the server cuts because the client's window stays shut does not count":
    var srvStall = serve(bodyTimeout = 1)
    var c = newH2TestConn(srvStall.port)
    var f = ""
    f.addSettingFrame(uint16(setInitialWindowSize), 0)
    f.addRequest(1, get("/hold"), endStream = true)    # or the connection would go
    var sid = 3'u32
    for _ in 0 ..< 3 * resetCap:
      f.addRequest(sid, get("/parked"), endStream = true)
      sid += 2
    c.sendAll(f)
    var frames = c.readFrames(15_000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftRstStream) == 3 * resetCap or fs.goawayError() >= 0)
    check frames.count(ftRstStream) == 3 * resetCap
    c.survives(frames, sid)
    c.close()
    srvStall.close()

  for viaRst in [true, false]:
    test "a reset whose callback finds the socket dead closes it once, " &
        (if viaRst: "RST_STREAM" else: "stream error"):
      # The sink of the stream being reset writes to a sibling, which closes the
      # connection; the reset is then the one over the cap. Closed twice, the
      # connection would be counted down twice, and maxConnections = 1 admit two.
      sinkReady.store(0)
      var c = newH2TestConn(srvDead.port)
      proc post(path: string): seq[(string, string)] =
        @[(":method", "POST"), (":scheme", "http"), (":path", path),
          (":authority", "localhost"), ("content-length", "3")]
      var f = ""
      f.addSettingFrame(uint16(setInitialWindowSize), 16'u32 shl 20)
      f.addWindowUpdate(0, 16 shl 20)
      f.addRequest(1, get("/feed"), endStream = true)
      f.addRequest(3, post("/sink"), endStream = false)
      c.sendAll(f)
      for _ in 0 ..< 1000:
        if sinkReady.load == 2: break
        sleep(5)
      check sinkReady.load == 2
      sleep(100)
      f = ""
      f.addRequest(5, post("/none"), endStream = false)
      f.addRstStream(5, errCancel)              # the one the cap allows
      if viaRst: f.addRstStream(3, errCancel)
      else: f.addData(3, "12345")               # past its content-length
      c.sendAll(f)
      c.close()
      for _ in 0 ..< 1000:
        if sinkReady.load == 3: break
        sleep(5)
      check sinkReady.load == 3
      sleep(300)
      var a = newH2TestConn(srvDead.port)
      a.sendHeaders(1)
      check a.readUntilResponse(1).hasResponse(1)
      var b = newH2TestConn(srvDead.port)
      var second: seq[Frame]
      try:
        b.sendHeaders(1)
        second = b.readFrames(400)
      except CatchableError: discard            # refused, as it should be
      check not second.hasResponse(1)
      b.close()
      a.close()
      sleep(200)

srvServed.close()
srvDead.close()
srv.close()
srvDefault.close()
srvUncapped.close()
srvReset.close()
echo "http2 control-frame budget ok"
