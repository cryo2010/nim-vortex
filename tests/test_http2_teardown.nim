## Regression coverage for the unified HTTP/2 stream teardown (#231 and #232,
## both fixed in #242). Every teardown path -- peer RST_STREAM, stream error,
## connection close -- must
##
##   * return the stream's un-credited connection-window bytes, so an abnormal
##     end cannot drain the connection window and deadlock later uploads (#231);
##   * deliver onBody(last=true) to a streaming request sink and fire a parked
##     onRespDrain, so a handler suspended in await req.read() / res.drained()
##     resumes instead of leaking a zombie coroutine (#232).
##
## A streaming-upload route debits `connRecvRemaining` on receipt and defers the
## connection WINDOW_UPDATE to consumption, so a `manualAck` sink that never acks
## leaves every byte owed: exactly the state a browser-initiated cancel used to
## leak.

import std/[unittest, net, httpcore, strutils, atomics, os]
from std/posix import TLinger, setsockopt, SockLen, SOL_SOCKET, SO_LINGER
import vortex/[settings, request, server, connection, streaming]
import vortex/http2/frames
import ./h2client

var sinkOpen: Atomic[int]     ## streaming handlers dispatched on /sink
var sinkBytes: Atomic[int]    ## body bytes delivered to the never-acking sink
var sinkEof: Atomic[int]      ## onBody(last=true) deliveries on /sink
var parkArmed: Atomic[int]    ## /park producers parked with an onDrain armed
var drainFired: Atomic[int]   ## parked onRespDrain callbacks invoked
var waiting {.threadvar.}: seq[Request]   ## /later uploads, without a sink yet
var chain {.threadvar.}: seq[proc () {.gcsafe.}]   ## each ends a /next stream
var depth {.threadvar.}: int
var chained: Atomic[int]      ## /next streams that wait
var chainEnds: Atomic[int]    ## last callbacks of /next streams
var nested: Atomic[int]       ## how deep these calls were inside each other

const
  ways = ["body", "empty", "204", "head", "finish", "trailers", "abort", "drain",
          "drain-abort", "ws", "reset"]    ## how a /next stream ends
  keepers = 38                ## /keep streams of a connection
  connWindow = 128 * 1024     ## server connection receive window
  streamWindow = 64 * 1024    ## server per-stream receive window
  frameSize = 16 * 1024       ## <= the server's SETTINGS_MAX_FRAME_SIZE
  uploadFrames = 3            ## DATA frames per upload
  uploadBytes = uploadFrames * frameSize   ## 48 KiB, under streamWindow
  parkBytes = 96 * 1024       ## one write past respHighWater: the producer parks

proc endNext() {.gcsafe.} =
  ## The last callback of one /next stream ends the one after it.
  chainEnds.atomicInc
  inc depth
  nested.store max(nested.load, depth)
  if chain.len > 0:
    let next = chain[0]
    chain.delete 0
    next()
  dec depth

proc hold(req: Request, res: Response, how: string) =
  ## Leave the stream to `endNext`, which ends it `how`.
  if how.startsWith("ws"):
    let ws = req.acceptWebSocket()
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      endNext()
    chain.add proc () {.gcsafe.} = ws.close()
    return
  if how in ["finish", "trailers", "abort"]: res.sendHead(Http200, "text/plain")
  if how in ["drain", "drain-abort"]:
    res.sendHead(Http200, "text/plain")
    discard res.write('p'.repeat(parkBytes))
    res.onDrain proc (r: Response) {.gcsafe.} = endNext()
  else:
    req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      if last: endNext()
  chain.add proc () {.gcsafe.} =
    case how
    of "body": res.send(Http200, "x")
    of "204": res.send(Http204, "")
    of "head": res.sendHead(Http200, "text/plain")
    of "trailers":
      res.trailers["x-sum"] = "1"
      res.finish()
    of "finish", "drain": res.finish()
    of "abort", "drain-abort": res.abort()
    else: res.send(Http200, "")

type
  AnswersObj = object          ## answers a request when it is destroyed
    res: Response
    armed: bool
  Answers = ref AnswersObj

proc `=destroy`(a: AnswersObj) =
  if a.armed:
    try: {.gcsafe.}: a.res.send(Http200, "")
    except Exception: discard

var kept {.threadvar.}: seq[(Request, Response)]

proc keep(req: Request, res: Response, how: string, victim: int) =
  ## Hold the request, with a closure that owns an Answers for another one.
  if victim >= 0:
    let a = Answers(res: kept[victim][1], armed: true)
    case how
    of "sink":
      req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        discard a.armed
    of "drain":
      res.sendHead(Http200, "text/plain")
      discard res.write('p'.repeat(parkBytes))
      res.onDrain proc (r: Response) {.gcsafe.} = discard a.armed
    else: req.onDisconnect proc (r: Request) {.gcsafe.} = discard a.armed
  kept.add (req, res)

proc dropClosure(how: string) =
  ## End or go on with the last one kept, which frees its closure.
  let (req, res) = kept[^1]
  case how
  of "sink":
    req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      if last: res.send(Http200, "")
  of "drain":
    res.onDrain proc (r: Response) {.gcsafe.} = r.finish()
  of "head": res.sendHead(Http200, "text/plain")
  of "ws": discard req.acceptWebSocket()
  else: res.send(Http200, "")
  kept.setLen 0

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path.startsWith("/keep/"):
    let part = req.path.split('/')
    keep(req, res, part[2], parseInt(part[3]))
    chained.atomicInc
    return
  if req.path.startsWith("/drop/"):
    dropClosure(req.path[6 .. ^1])
    res.send(Http200, "")
    return
  if req.path.startsWith("/next/"):
    hold(req, res, req.path[6 .. ^1])
    chained.atomicInc
    return
  case req.path
  of "/sink":
    # manualAck and no ack at all: the bytes are delivered but their
    # connection-window credit stays deferred until teardown reclaims it.
    discard sinkOpen.fetchAdd(1)
    req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      discard sinkBytes.fetchAdd(chunk.len)
      if last: discard sinkEof.fetchAdd(1), manualAck = true)
  of "/raise":
    discard sinkOpen.fetchAdd(1)
    req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      if last:
        discard sinkEof.fetchAdd(1)
        raise newException(AssertionDefect, "the sink failed"))
  of "/later":
    waiting.add req
    discard sinkOpen.fetchAdd(1)
  of "/passes":
    discard sinkOpen.fetchAdd(1)
    req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      if last:
        waiting.pop.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
          if last: discard sinkEof.fetchAdd(1)))
  of "/park":
    # A streamed response the client refuses to read (it advertised a zero
    # initial window): the first write backs up and the producer parks on its
    # onDrain, the callback a teardown must fire.
    res.sendHead(Http200, "application/octet-stream")
    let body = 'p'.repeat(parkBytes)
    if not res.write(body.toOpenArray(0, body.high)):
      res.onDrain proc(r: Response) {.gcsafe.} =
        discard drainFired.fetchAdd(1)
      discard parkArmed.fetchAdd(1)
  of "/echo":
    res.send(Http200, $req.body.len)
  of "/skip-first":
    chain.delete 0
    res.send(Http200, "ok")
  of "/end-next":
    endNext()
    res.send(Http200, "ok")
  else:
    res.send(Http200, "ok")

let routes = newStreamRoutes()
routes.streamPath("/sink")
routes.streamPath("/raise")
routes.streamPath("/later")
routes.streamPath("/passes")
for victim in 0 ..< keepers: routes.streamPath("/keep/sink/" & $victim)
for how in ways: routes.streamPath("/next/" & how)

var srv = newVortex(RequestHandler(handler),
                    initVortexConfig(numThreads = 1,
                                     maxBodySize = 1024 * 1024,
                                     h2StreamWindow = streamWindow,
                                     h2ConnWindow = connWindow),
                    routes.predicate()).start(0)

proc head(path: string): seq[(string, string)] =
  @[(":method", "POST"), (":scheme", "http"), (":path", path),
    (":authority", "localhost")]

proc addUpload(buf: var string, sid: uint32, frames = uploadFrames,
               endStream = false) =
  ## `frames` DATA frames of exactly frameSize bytes. One frame per
  ## SETTINGS_MAX_FRAME_SIZE: a single 48 KiB DATA frame is a connection
  ## FRAME_SIZE_ERROR, not an upload.
  let chunk = 'u'.repeat(frameSize)
  for i in 0 ..< frames:
    buf.addData(sid, chunk, endStream = endStream and i == frames - 1)

proc connCredit(frames: seq[Frame]): int =
  ## Total connection-level (stream 0) WINDOW_UPDATE credit in `frames`.
  for f in frames:
    if f.typ == uint8(ftWindowUpdate) and f.streamId == 0 and f.payload.len >= 4:
      result += int(get32(f.payload, 0))

proc bodyOf(frames: seq[Frame], sid: uint32): string =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

proc waitFor(cond: proc(): bool {.gcsafe.}, ms = 2000): bool =
  ## Poll a loop-thread side effect for up to `ms` milliseconds.
  for _ in 0 ..< ms div 10:
    if cond(): return true
    sleep(10)
  cond()

proc openSink(c: var H2TestConn, sid: uint32) =
  ## Open a /sink stream and wait for its handler to register the body sink.
  ## Sent on its own so the handler really runs before the DATA and the reset:
  ## a stream reset in the same read batch is never dispatched at all.
  let opened = sinkOpen.load()
  var f = ""
  f.addRequest(sid, head("/sink"), endStream = false)
  c.sendAll(f)
  check waitFor(proc(): bool = sinkOpen.load() > opened)

suite "HTTP/2 stream teardown":
  test "RST_STREAM returns an aborted upload's connection credit (#231)":
    var c = newH2TestConn(srv.port)
    discard c.readFrames(300)        # drain the server hello (its initial
                                     # connection WINDOW_UPDATE included)
    var aborted = 0
    for sid in [1'u32, 3'u32]:
      c.openSink(sid)
      let fed = sinkBytes.load()
      var d = ""
      d.addUpload(sid)
      c.sendAll(d)
      check waitFor(proc(): bool = sinkBytes.load() - fed >= uploadBytes)
      var r = ""
      r.addRstStream(sid, errCancel)
      c.sendAll(r)
      aborted += uploadBytes
    # The reset streams owed `aborted` bytes of connection window. Credit is
    # batched at half the window, so the second reset must push a WINDOW_UPDATE.
    let credited = c.readFrames(2000,
      until = proc(fs: seq[Frame]): bool = fs.connCredit >= aborted)
    check credited.connCredit >= aborted
    check credited.goawayError() == -1

    # And the consequence that matters: a further upload still fits. Together
    # with the aborted bytes it exceeds the connection window, so it can only be
    # accepted because the reset streams gave their grant back.
    var g = ""
    g.addRequest(5, head("/echo"), endStream = false)
    g.addUpload(5, endStream = true)
    c.sendAll(g)
    let fr = c.readFrames(2000,
      until = proc(fs: seq[Frame]): bool = fs.hasResponse(5))
    check fr.hasResponse(5)
    check fr.bodyOf(5) == $uploadBytes
    check fr.goawayError() == -1
    c.close()

  test "RST_STREAM delivers onBody(last=true) to a streaming sink (#232)":
    var c = newH2TestConn(srv.port)
    discard c.readFrames(300)
    c.openSink(1)
    let eofs = sinkEof.load()
    var d = ""
    d.addUpload(1, frames = 1)
    c.sendAll(d)
    check waitFor(proc(): bool = sinkBytes.load() > 0)
    check sinkEof.load() == eofs         # no EOF while the upload is open
    var r = ""
    r.addRstStream(1, errCancel)
    c.sendAll(r)
    # Without the terminating callback a handler suspended in await req.read()
    # never resumes and its reader-table entry leaks.
    check waitFor(proc(): bool = sinkEof.load() > eofs)
    c.close()

  test "RST_STREAM fires a producer parked on its drain callback (#232)":
    var c = newH2TestConn(srv.port)
    let armed = parkArmed.load()
    let drained = drainFired.load()
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 0)   # never read the response body
    f.addRequest(1, head("/park"), endStream = true)
    c.sendAll(f)
    check waitFor(proc(): bool = parkArmed.load() > armed)
    check drainFired.load() == drained   # still parked: nothing drained it
    var r = ""
    r.addRstStream(1, errCancel)
    c.sendAll(r)
    # Otherwise a producer suspended in await res.drained() hangs forever and its
    # finally/defer cleanup never runs.
    check waitFor(proc(): bool = drainFired.load() > drained)
    c.close()

  test "a client disconnect fires both parked callbacks (#232)":
    var c = newH2TestConn(srv.port)
    discard c.readFrames(300)
    let eofs = sinkEof.load()
    let armed = parkArmed.load()
    let drained = drainFired.load()
    var z = ""
    z.addSettingFrame(setInitialWindowSize, 0)
    c.sendAll(z)
    c.openSink(1)
    var d = ""
    d.addUpload(1, frames = 1)
    c.sendAll(d)
    check waitFor(proc(): bool = sinkBytes.load() > 0)
    var f = ""
    f.addRequest(3, head("/park"), endStream = true)
    c.sendAll(f)
    check waitFor(proc(): bool = parkArmed.load() > armed)
    check sinkEof.load() == eofs
    check drainFired.load() == drained
    c.close()                            # disconnect with both streams open
    check waitFor(proc(): bool = sinkEof.load() > eofs)
    check waitFor(proc(): bool = drainFired.load() > drained)

  test "a body sink that raises a Defect does not cost the others their last call":
    var c = newH2TestConn(srv.port)
    let opens = sinkOpen.load()
    let eofs = sinkEof.load()
    var f = ""
    for sid in [1'u32, 3, 5]: f.addRequest(sid, head("/raise"), endStream = false)
    c.sendAll(f)
    check waitFor(proc(): bool = sinkOpen.load() == opens + 3)
    c.close()
    check waitFor(proc(): bool = sinkEof.load() == eofs + 3)

  test "a body sink registered while the connection dies gets its last call":
    var c = newH2TestConn(srv.port)
    let opens = sinkOpen.load()
    let eofs = sinkEof.load()
    var f = ""
    f.addRequest(1, head("/later"), endStream = false)
    f.addRequest(3, head("/passes"), endStream = false)
    c.sendAll(f)
    check waitFor(proc(): bool = sinkOpen.load() == opens + 2)
    c.close()
    check waitFor(proc(): bool = sinkEof.load() == eofs + 1)

  test "streams that end each other nest only so deep":
    const n = 2 * maxCallDepth
    for how in ways:
      checkpoint how
      chained.store 0
      chainEnds.store 0
      nested.store 0
      var c = newH2TestConn(srv.port)
      var f = ""
      if how.startsWith("drain"): f.addSettingFrame(setInitialWindowSize, 0)
      for i in 0 ..< n:
        let sid = uint32(2 * i + 1)
        var fields = head("/next/" & how)
        if how == "ws":
          fields[0][1] = "CONNECT"
          fields.insert((":protocol", "websocket"), 1)
          fields.add ("sec-websocket-version", "13")
        elif how == "head": fields[0][1] = "HEAD"
        f.addRequest(sid, fields, endStream = how.startsWith("drain"))
      c.sendAll(f)
      check waitFor(proc (): bool = chained.load == n)
      if how == "reset":
        # The first in the chain ends on its own account: the client's reset.
        f = ""
        f.addRequest(2 * n + 1, head("/skip-first"), endStream = true)
        c.sendAll(f)
        discard c.readFrames(until = proc (fr: seq[Frame]): bool =
          fr.hasResponse(2 * n + 1))
        c.sendRst(1)
      else:
        f = ""
        f.addRequest(2 * n + 1, head("/end-next"), endStream = true)
        c.sendAll(f)
      let want = if how == "reset": n else: n + 1       # /end-next is a call too
      check waitFor(proc (): bool = chainEnds.load >= want)
      check chainEnds.load == want
      # One more in /end-next, whose handler is no last callback.
      check nested.load <= maxCallDepth + (if how == "reset": 0 else: 1)
      c.close()

  test "a closure freed with its request may answer another one":
    # The answer removes a stream from the table while the first is being ended.
    # Which of them that moves depends on the victim, so take each in turn.
    const n = keepers
    for how in ["send", "head", "ws", "sink", "drain"]:
      for victim in 0 ..< n:
        checkpoint how & " " & $victim
        chained.store 0
        var c = newH2TestConn(srv.port)
        const last = 2'u32 * n + 1
        var f = ""
        if how == "drain": f.addSettingFrame(setInitialWindowSize, 1000)
        for i in 0 ..< n:
          f.addRequest(uint32(2 * i + 1), head("/keep/hold/-1"), endStream = true)
        var fields = head("/keep/" & how & "/" & $victim)
        if how == "head": fields[0][1] = "HEAD"
        elif how == "ws":
          fields[0][1] = "CONNECT"
          fields.insert((":protocol", "websocket"), 1)
          fields.add ("sec-websocket-version", "13")
        f.addRequest(last, fields, endStream = how notin ["ws", "sink"])
        c.sendAll(f)
        check waitFor(proc (): bool = chained.load == n + 1)
        f = ""
        f.addRequest(last + 2, head("/drop/" & how), endStream = true)
        if how == "drain":
          f.addWindowUpdate(0, 2 * parkBytes)
          f.addWindowUpdate(last, 2 * parkBytes)
        elif how == "sink": f.addData(last, "x", endStream = true)
        c.sendAll(f)
        # The victim, the request that did this, and the one kept last (whose
        # stream, as a WebSocket, only our own close frame would end).
        var want = @[uint32(2 * victim + 1), last + 2]
        if how != "ws": want.add last
        proc done(fr: seq[Frame]): bool =
          var got: set[uint8]
          for x in fr:
            if x.typ in [uint8(ftData), uint8(ftHeaders)] and
                (x.flags and flagEndStream) != 0: got.incl uint8(x.streamId)
          for sid in want:
            if uint8(sid) notin got: return false
          true
        check done(c.readFrames(timeoutMs = 5000, until = done))
        c.close()

srv.close()

# A client that leaves, and callbacks that write to its other streams: the first
# such write finds the connection dead and closes it, inside the walk over the
# streams that the callback was called from.
var members {.threadvar.}: seq[WebSocket]
var feeds {.threadvar.}: seq[Response]
var told, joined: Atomic[int]

proc roomHandler(req: Request, res: Response) {.gcsafe.} =
  if req.isWebSocketUpgrade:
    let ws = req.acceptWebSocket()
    members.add ws
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      told.atomicInc
      for i in countdown(members.high, 0):
        if members[i].stream == ws.stream: members.delete i
      let others = members
      for o in others: o.send("somebody left")
  elif req.path == "/feed":
    res.sendHead(Http200, "text/plain")
    feeds.add res
  elif req.path == "/up":
    req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      if last:
        told.atomicInc
        for f in feeds: discard f.write("an upload ended\n")
  else:
    feeds.setLen 0
    res.send(Http200, "ok")
    return
  joined.atomicInc

suite "HTTP/2: callbacks that write to the streams of a client that left (#481)":
  let uploads = newStreamRoutes()
  uploads.streamPath("/up")
  var room = newVortex(RequestHandler(roomHandler), initVortexConfig(numThreads = 1),
                       uploads.predicate()).start(0)
  for what in ["WebSockets", "uploads"]:
    for reset in [false, true]:
      test what & (if reset: ", the client resets the connection"
                   else: ", the client closes it"):
        const streams = 9
        for round in 1 .. 5:
          joined.store(0)
          told.store(0)
          var c = newH2TestConn(room.port)
          var f = ""
          for i in 0 ..< streams:
            let sid = uint32(2 * i + 1)
            if what == "WebSockets":
              f.addExtendedConnect(sid, {":method": "CONNECT", ":protocol": "websocket",
                ":scheme": "http", ":path": "/ws", ":authority": "x",
                "sec-websocket-version": "13"})
            elif i < 3:
              f.addRequest(sid, {":method": "GET", ":scheme": "http",
                                 ":authority": "x", ":path": "/feed"})
            else:
              f.addRequest(sid, {":method": "POST", ":scheme": "http",
                ":authority": "x", ":path": "/up"}, endStream = false)
          c.sendRaw(f)
          check waitFor(proc (): bool = joined.load == streams, 10_000)
          # All there is, or the close would be a reset.
          if not reset: discard c.readFrames(timeoutMs = 100)
          else:
            var lin = TLinger(l_onoff: 1, l_linger: 0)
            check setsockopt(c.sock.getFd, SOL_SOCKET, SO_LINGER, addr lin,
                             SockLen(sizeof(lin))) == 0
          c.close()
          # Each is told once, and the server goes on.
          let want = if what == "WebSockets": streams else: streams - 3
          check waitFor(proc (): bool = told.load >= want, 10_000)
          var again = newH2TestConn(room.port)
          again.sendHeaders(1)
          check again.readFrames(timeoutMs = 5000, until = proc (fr: seq[Frame]): bool =
            fr.hasResponse(1)).hasResponse(1)
          again.close()
          check told.load == want
  room.close()

echo "http2 stream teardown ok"
