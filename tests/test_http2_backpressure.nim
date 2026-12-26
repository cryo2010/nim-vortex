## Regression coverage for the two HTTP/2 backpressure caps that bound what one
## connection can pin, both fixed in #242 but never covered by a test:
##
##   * #235: a buffered (non-streaming) request body is retained until END_STREAM
##     dispatch and its flow-control bytes are credited eagerly (a body larger
##     than the receive window must be, or it could never arrive), so the window
##     does NOT bound buffered memory. An independent per-connection aggregate of
##     un-dispatched buffered bytes does, and the stream that crosses it is
##     refused (RST_STREAM(REFUSED_STREAM), retryable) instead of letting 256
##     trickled POSTs pin maxBodySize each.
##
##   * #236: a connection whose every stream has END_STREAM seen, while the
##     server still owes response bytes parked on an exhausted peer send window,
##     has nothing left to time: the read-idle deadline does not apply (the
##     client owes nothing) and writeTimeout does not either (the owed bytes are
##     in pendingBody, not in the write buffer, so the socket is not stalled).
##     The timeout sweep times "response bytes owed but blocked on the peer's
##     window" (bodyTimeout), so a client that absorbs the initial window and
##     takes no more is cut off instead of pinning the fd, the connection slot
##     and the parked buffers forever, whatever else it sends meanwhile.
##
## The client here is frame level and flow-control aware: it tracks the credit
## the server grants (connection-level and per-stream WINDOW_UPDATEs) and never
## overruns it, so a refusal in these tests is always the memory cap talking and
## never a FLOW_CONTROL_ERROR.

import std/[atomics, unittest, net, posix, os, times, tables, httpcore, strutils]
import vortex/[settings, request, server, staticfiles]
import vortex/http2/frames
from vortex/connection import StallClock, noteTaken, noteDelivered
import ./helper
import ./h2client
import ./wsclient

const
  maxBody = 512 * 1024        ## maxBodySize, and so the buffered aggregate cap:
                              ## max(connRecvWindow, maxBody). Any single upload
                              ## must fit, so the cap can never be smaller.
  connWindow = 256 * 1024     ## h2ConnWindow: half the cap, so the uploads below
                              ## only complete because credit stays eager
  streamWindow = 128 * 1024   ## h2StreamWindow (SETTINGS_INITIAL_WINDOW_SIZE)
  frameSize = 16 * 1024       ## <= the server's SETTINGS_MAX_FRAME_SIZE
  tricklers = 32              ## concurrent trickled POST streams
  trickleTotal = 6 * maxBody  ## bytes the trickle test pushes across them (several
                              ## times the cap, so the refusals are not one burst)

proc echoLen(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $req.body.len)   # buffered route: the body is retained

var srv = newVortex(RequestHandler(echoLen),
                    initVortexConfig(numThreads = 1,
                                     maxBodySize = maxBody,
                                     h2StreamWindow = streamWindow,
                                     h2ConnWindow = connWindow)).start(0)

proc post(path = "/upload"): seq[(string, string)] =
  @[(":method", "POST"), (":scheme", "http"), (":path", path),
    (":authority", "localhost")]

type
  Uploader = object
    ## A frame-level uploader that respects the server's receive windows.
    c: H2TestConn
    connCredit: int                 ## connection-level bytes we may still send
    stream: Table[uint32, int]      ## per-stream bytes we may still send
    sent: Table[uint32, int]        ## bytes accepted onto each stream so far
    seen: seq[Frame]                ## every frame read from the server

proc sendAll(u: var Uploader, data: string) =
  ## posix send with correct partial-write handling: std/net's `send` re-sends
  ## from offset 0 after a partial write (duplicating bytes on the wire) and then
  ## spins forever if the peer has gone.
  var off = 0
  while off < data.len:
    let n = posix.send(u.c.sock.getFd, unsafeAddr data[off], data.len - off, 0)
    if n <= 0: return
    off += n

proc note(u: var Uploader, frames: seq[Frame]) =
  ## Fold the server's flow-control grants into the local credit.
  for f in frames:
    u.seen.add f
    if f.typ == uint8(ftWindowUpdate) and f.payload.len >= 4:
      let grant = int(get32(f.payload, 0))
      if f.streamId == 0: u.connCredit += grant
      elif f.streamId in u.stream: u.stream[f.streamId] += grant

proc drain(u: var Uploader) =
  ## Fold in whatever is already on the socket, without waiting for more. A
  ## 1 ms receive timeout, never 0: SO_RCVTIMEO of zero means "no timeout", so a
  ## drain with nothing to read would block until the server next spoke.
  u.note(u.c.readFrames(1))

proc wait(u: var Uploader, ms: int) =
  ## Block up to `ms` for the next frame (a flow-control grant, or a reset).
  u.note(u.c.readFrames(ms, until = proc(f: seq[Frame]): bool = f.len >= 1))

proc refused(u: Uploader, sid: uint32): bool =
  u.seen.rstError(sid) >= 0

proc newUploader(port: Port): Uploader =
  result.c = newH2TestConn(port)
  result.connCredit = 65535          # the protocol default until the server
                                     # grows it (it does, in its hello)
  result.wait(500)                   # SETTINGS + the connection WINDOW_UPDATE
  result.drain()

proc open(u: var Uploader, sid: uint32, path = "/upload") =
  ## Open a POST stream without END_STREAM: the body is still owed.
  u.stream[sid] = streamWindow
  u.sent[sid] = 0
  var f = ""
  f.addRequest(sid, post(path), endStream = false)
  u.sendAll(f)

proc feed(u: var Uploader, sid: uint32, n = frameSize, last = false): bool =
  ## Send one DATA frame of `n` bytes on `sid`, waiting for flow-control credit.
  ## False once the server refused the stream or the credit never arrived.
  u.drain()                                    # notice a reset promptly
  var waited = 0
  while not u.refused(sid) and
        (u.connCredit < n or u.stream.getOrDefault(sid) < n):
    if waited >= 3000: break
    u.wait(100)
    waited += 100
  if u.refused(sid): return false
  if u.connCredit < n or u.stream.getOrDefault(sid) < n: return false
  var f = ""
  f.addData(sid, 'u'.repeat(n), endStream = last)
  u.sendAll(f)
  u.connCredit -= n
  u.stream[sid] = u.stream[sid] - n
  u.sent[sid] = u.sent[sid] + n
  true

proc settle(u: var Uploader, ms = 600) =
  ## Collect the server's remaining replies so the assertions below see every
  ## RST_STREAM it decided to send.
  u.note(u.c.readFrames(ms))

proc bodyOf(frames: seq[Frame], sid: uint32): string =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

suite "HTTP/2 buffered-body memory cap (#235)":
  test "concurrent trickled bodies cannot pin more than the cap":
    # 32 POST streams on one connection, each trickled round-robin and none ever
    # ending its body: the classic shape of the ~2 GiB-per-connection vector.
    # The per-stream maxBody check never fires here (no stream gets anywhere near
    # maxBody), so the only thing that can refuse a stream is the aggregate.
    var u = newUploader(srv.port)
    var nextSid = 1'u32
    var live: seq[uint32]
    for i in 0 ..< tricklers:
      live.add nextSid
      u.open(nextSid)
      nextSid += 2
    var pushed = 0
    var refusals = 0
    var opened = tricklers
    while pushed < trickleTotal:
      var progressed = false
      for i in 0 ..< live.len:
        if u.refused(live[i]):
          # A refused stream is retryable, so a real attacker would re-open it
          # at once. Do the same: the connection keeps `tricklers` bodies in
          # flight for the whole run, which is what the cap has to bound.
          inc refusals
          check u.seen.rstError(live[i]) == int(errRefusedStream)
          live[i] = nextSid
          nextSid += 2
          inc opened
          u.open(live[i])
          progressed = true
        elif u.feed(live[i]):
          pushed += frameSize
          progressed = true
        if pushed >= trickleTotal: break
      u.wait(50)                  # let this round's resets reach us before the
      u.drain()                   # next one decides what is still open
      if not progressed: break
    u.settle()

    var held = 0
    for sid in live:
      if not u.refused(sid): held += u.sent.getOrDefault(sid)
    check pushed >= trickleTotal                 # the push really ran its course
    check refusals >= 1                          # the cap spoke
    check held <= maxBody + frameSize            # and memory stayed bounded
    check opened > tricklers                     # streams really were recycled
    check u.seen.goawayError() == -1             # stream level, not connection
    u.c.close()

  test "a cancelled stream releases its reservation for a later upload":
    # The reservation must come back on teardown, or an aborted upload would
    # permanently shrink what the connection can still accept.
    var u = newUploader(srv.port)
    u.open(1)
    var parked = 0
    while parked + frameSize <= maxBody - frameSize:
      check u.feed(1)
      parked += frameSize
    check parked > maxBody div 2                 # most of the cap is held
    var r = ""
    r.addRstStream(1, errCancel)
    u.sendAll(r)

    # A full-size upload now only fits if the cancelled stream gave its
    # reservation back: parked + maxBody is well past the cap.
    u.open(3)
    var sent = 0
    while sent < maxBody:
      check u.feed(3, last = sent + frameSize >= maxBody)
      sent += frameSize
    let fr = u.c.readFrames(3000,
      until = proc(f: seq[Frame]): bool = f.hasResponse(3))
    u.note(fr)
    check fr.hasResponse(3)
    check fr.bodyOf(3) == $maxBody
    check u.seen.rstError(3) == -1
    check u.seen.goawayError() == -1
    u.c.close()

  test "a single upload up to maxBodySize still succeeds (credit stays eager)":
    # maxBodySize is twice h2ConnWindow and four times h2StreamWindow here, so
    # this body can only arrive because a buffered route credits both windows on
    # receipt rather than on dispatch. Deferring that credit (the other candidate
    # fix for #235) would deadlock exactly this upload.
    var u = newUploader(srv.port)
    u.open(1)
    var sent = 0
    while sent < maxBody:
      check u.feed(1, last = sent + frameSize >= maxBody)
      sent += frameSize
    let fr = u.c.readFrames(3000,
      until = proc(f: seq[Frame]): bool = f.hasResponse(1))
    check fr.hasResponse(1)
    check fr.bodyOf(1) == $maxBody
    check fr.goawayError() == -1
    u.c.close()


# --- #236: a response stalled on the peer's flow-control window --------------

const
  peerWindow = 16 * 1024      ## SETTINGS_INITIAL_WINDOW_SIZE the client offers
                              ## (also the max frame size, so one DATA frame
                              ## fills it exactly)
  stallBody = 128 * 1024      ## eight windows of response body
  stallStreams = 3            ## 3 * peerWindow stays inside the default 64 KiB
                              ## connection window, so each stream blocks on its
                              ## OWN send window
  stallFileBytes = 2 * 1024 * 1024
                              ## large enough that sendFile streams it in chunks
                              ## (its first chunk lands through the outbox, after
                              ## the input pass that would have armed a deadline)
  stallTimeout = 2            ## bodyTimeout on the stall server
  grantPauseMs = 400          ## gap between the honest client's WINDOW_UPDATEs

let stallFile = getTempDir() / ("vortex_h2_stall_" & $getCurrentProcessId())
block:
  writeFile(stallFile, 'f'.repeat(stallFileBytes))

var released: Atomic[int]                   # producers whose onDrain has run

proc stallRoutes(path: string): RequestHandler =
  ## Closure over the file path (as tests/test_http2_download.nim does): a gcsafe
  ## handler may not reach a GC'd global.
  proc (req: Request, res: Response) {.gcsafe.} =
    if req.path == "/file": res.sendFile(path)
    elif req.path == "/small": res.send(Http200, "ok")
    elif req.path == "/later": res.sendHead(Http200)   # and says nothing yet
    elif req.path == "/parked":           # a producer waiting for its client
      res.sendHead(Http200)
      discard res.write('p'.repeat(stallBody))
      res.onDrain(proc(r: Response) {.gcsafe.} = atomicInc released)
    elif req.path == "/ws":
      let ws = req.acceptWebSocket()
      ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
        ws.send(if data == "big": 'w'.repeat(stallBody) else: data)
    else: res.send(Http200, 'b'.repeat(stallBody))

# writeTimeout is off on purpose: the owed bytes never reach the write buffer, so
# only the #236 deadline can end these connections. bodyTimeout is the deadline
# under test.
var stallSrv = newVortex(stallRoutes(stallFile),
                         initVortexConfig(numThreads = 1,
                                          bodyTimeout = stallTimeout,
                                          wsPingInterval = 0,
                                          writeTimeout = 0)).start(0)

proc get(path: string): seq[(string, string)] =
  @[(":method", "GET"), (":scheme", "http"), (":path", path),
    (":authority", "localhost")]

proc dataBytes(frames: seq[Frame]): int =
  for f in frames:
    if f.typ == uint8(ftData): result += f.payload.len

proc goSilent(path: string, streams = 1):
    tuple[served: int, goaway: int, closed: bool] =
  ## Request `streams` large responses, absorb the first window of each, then
  ## never send another byte. A server that does not time the stall holds the
  ## connection (and the parked response buffers) until process exit.
  var c = newH2TestConn(stallSrv.port)
  var f = ""
  f.addSettingFrame(setInitialWindowSize, uint32(peerWindow))
  var sid = 1'u32
  for i in 0 ..< streams:
    f.addRequest(sid, get(path), endStream = true)
    sid += 2
  c.sendAll(f)
  let first = c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
    fr.count(ftData) >= streams)
  result.served = first.dataBytes
  # Silent from here: no WINDOW_UPDATE, no PING, nothing.
  let late = c.readFrames((stallTimeout + 4) * 1000,
    until = proc(fr: seq[Frame]): bool = fr.goawayError() != -1)
  result.goaway = late.goawayError()
  result.closed = c.sock.waitForClose(tries = 8, stepMs = 500)
  c.close()

suite "HTTP/2 zero-window response stall (#236)":
  test "a silent zero-window reader is cut off, with a GOAWAY":
    # Every stream has END_STREAM seen, so no read-side deadline applies, and the
    # owed bytes sit in pendingBody rather than the write buffer, so no write-side
    # one does either. Only the #236 arm ends this.
    let r = goSilent("/big", stallStreams)
    check r.served >= stallStreams * peerWindow - 1   # the windows were absorbed
    check r.served < stallStreams * stallBody         # and the rest is still owed
    check r.goaway == int(errNoError)   # a timeout, not a fault: retryable (#342)
    check r.closed                      # fd and connection slot released

  test "a sendFile download stalls the same way":
    # The chunk that fills pendingBody arrives through the outbox, not through an
    # input event, so the deadline tail in h2Input never runs for it. The sweep
    # has to notice the stall on its own.
    let r = goSilent("/file")
    check r.served >= peerWindow - 1
    check r.served < stallFileBytes
    check r.goaway == int(errNoError)
    check r.closed

  test "a client that keeps granting window is not closed":
    # The same stall shape, except the client returns credit every grantPauseMs:
    # the whole download takes several times bodyTimeout, so a deadline that did
    # not re-arm on progress (or one armed as a total-duration cap) would kill it.
    var c = newH2TestConn(stallSrv.port)
    var f = ""
    f.addSettingFrame(setInitialWindowSize, uint32(peerWindow))
    f.addRequest(1, get("/big"), endStream = true)
    c.sendAll(f)
    var seen: seq[Frame]
    var got = 0
    var rounds = 0
    let started = epochTime()
    while got < stallBody and rounds < 40:
      for x in c.readFrames(1000,
          until = proc(fr: seq[Frame]): bool = fr.count(ftData) >= 1):
        seen.add x
        if x.typ == uint8(ftData) and x.streamId == 1: got += x.payload.len
      if seen.goawayError() != -1: break
      var w = ""
      w.addWindowUpdate(1, peerWindow)
      w.addWindowUpdate(0, peerWindow)
      c.sendAll(w)
      sleep(grantPauseMs)
      inc rounds
    check got == stallBody                               # the download completed
    check epochTime() - started > float(stallTimeout)    # past the deadline
    check seen.goawayError() == -1                       # no false positive
    c.close()

  proc stalled(path = "/big", ws = false): H2TestConn =
    ## A connection with one response parked on a shut window: stream 3, or the
    ## echo on WebSocket stream 3 for "/ws". With `ws`, stream 1 is a WebSocket.
    result = newH2TestConn(stallSrv.port)
    result.sendRaw(block:
      var f = ""
      f.addSettingFrame(setInitialWindowSize, uint32(peerWindow))
      f)
    if ws: check result.extendedConnect(1, "/ws") == "200"
    if path == "/ws":
      check result.extendedConnect(3, "/ws") == "200"
      result.sendData(3, buildFrame(0x1, "big"))
    else:
      var f = ""
      f.addRequest(3, get(path), endStream = true)
      result.sendRaw(f)
    # It has begun: what follows is a stall, not a refused request.
    check result.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.dataBytes >= peerWindow).dataBytes >= peerWindow

  proc cutWhileSending(c: var H2TestConn, noise: proc(i: int): string): bool =
    ## Sends `noise` every 100 ms: does the server still end the connection?
    let limit = epochTime() + 15
    var i = 0
    while epochTime() < limit:
      if not c.rawSend(noise(i)) or c.readFrames(100).goawayError() != -1:
        return true
      inc i

  test "nothing a stalled client sends keeps it alive":
    # Each of these used to re-arm the deadline, for ever.
    let noises: seq[(string, proc(i: int): string)] = @[
      ("PING", proc(i: int): string = result.addPing()),
      ("SETTINGS", proc(i: int): string =
        result.addSettingFrame(setInitialWindowSize, uint32(peerWindow))),
      ("PRIORITY", proc(i: int): string =
        result.addFrameHeader(5, ftPriority, 0, uint32(101 + 2 * i))
        result.add "\0\0\0\0\x10"),
      ("connection WINDOW_UPDATE", proc(i: int): string =
        result.addWindowUpdate(0, 1)),
      ("handshakes that wait for a body", proc(i: int): string =
        if i mod 5 == 0:
          result.addRequest(uint32(101 + 2 * i), get("/small"),
                            endStream = false))]
    for (name, noise) in noises:
      checkpoint name
      var c = stalled()
      check c.cutWhileSending(noise)
      c.close()

  proc resetWhileSending(c: var H2TestConn, sid: uint32,
                         noise: proc(i: int): string): seq[Frame] =
    ## Sends `noise` until `sid` is reset. The connection must stay open.
    let limit = epochTime() + 15
    var i = 0
    while epochTime() < limit and result.rstError(sid) == -1:
      if not c.rawSend(noise(i)): break
      result.add c.readFrames(100)
      if result.goawayError() != -1: break
      inc i
    check result.rstError(sid) == int(errCancel)
    check result.goawayError() == -1

  test "beside a live WebSocket only the stalled response is reset":
    # Again and again: what one leaves behind does not protect the next.
    for busy in [false, true]:
      checkpoint $busy
      let noise = proc(i: int): string =
        if busy: result.addData(1, buildFrame(0x1, "x"))
        else: result.addPing()
      var c = stalled(ws = true)
      discard c.resetWhileSending(3, noise)
      for (sid, path) in {5'u32: "/file", 7'u32: "/parked"}:
        let before = released.load
        c.sendAll(block:
          var f = ""
          f.addRequest(sid, get(path), endStream = true)
          f.addWindowUpdate(0, peerWindow)
          f)
        discard c.resetWhileSending(sid, noise)
        if path == "/parked":
          for _ in 1 .. 100:
            if released.load > before: break
            sleep(20)
          check released.load > before              # its producer was let go
      c.sendAll(block:
        var f = ""
        f.addData(1, buildFrame(0x1, "still here"))
        f)
      check "still here" in c.readFrames(3000,
        until = proc(fr: seq[Frame]): bool = "still here" in fr.bodyOf(1)).bodyOf(1)
      c.close()

  test "a WebSocket that is closing does not count as live":
    # Its close frame cannot leave: the connection's window is shut as well.
    var c = newH2TestConn(stallSrv.port)
    check c.extendedConnect(1, "/ws") == "200"
    c.sendAll(block:
      var f = ""
      f.addRequest(3, get("/big"), endStream = true)
      f)
    check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.dataBytes >= 65535).dataBytes == 65535
    c.sendData(1, buildFrame(0x8, "\x03\xe8"))
    var seen: seq[Frame]
    let limit = epochTime() + 15
    while epochTime() < limit and seen.goawayError() == -1:
      if not c.rawSend(block: (var f = ""; f.addPing(); f)): break
      seen.add c.readFrames(100)
    check seen.goawayError() == int(errNoError)
    check seen.rstError(3) == -1              # not kept for its sake first
    c.close()

  test "beside an answer the server has yet to finish only the response is reset":
    var c = stalled()
    c.sendAll(block:
      var f = ""
      f.addRequest(5, get("/later"), endStream = true)
      f)
    discard c.resetWhileSending(3, proc(i: int): string = result.addPing())
    c.sendAll(block:
      var f = ""
      f.addRequest(7, get("/small"), endStream = true)
      f)
    check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.hasResponse(7)).hasResponse(7)
    c.close()

  test "a response is not charged for a stall that began before it":
    # Its window is shut from the start, so it never moves. Stream 3, whose stall
    # started the clock, is cancelled shortly before that runs out.
    var c = stalled()
    sleep(2300)
    c.sendAll(block:
      var f = ""
      f.addSettingFrame(setInitialWindowSize, 0)
      f.addRequest(5, get("/big"), endStream = true)
      f)
    check c.readFrames(1000, until = proc(fr: seq[Frame]): bool =
      fr.hasResponse(5)).hasResponse(5)
    c.sendRst(3)
    var seen = c.readFrames(2700)
    c.sendAll(block:
      var f = ""
      f.addWindowUpdate(0, stallBody)
      f.addWindowUpdate(5, stallBody)
      f)
    seen.add c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.dataBytes >= stallBody)
    check seen.goawayError() == -1
    check seen.bodyOf(5).len == stallBody
    c.close()

  test "a response that waits for busy WebSockets is not its client's fault":
    # They use up the connection's window as fast as the client opens it, and are
    # more urgent. The response sends nothing for several timeouts.
    var c = newH2TestConn(stallSrv.port)
    c.sendAll(block:
      var f = ""
      f.addSettingFrame(setInitialWindowSize, 1 shl 30)
      f)
    check c.extendedConnect(1, "/ws") == "200"
    c.sendData(1, buildFrame(0x1, "big"))
    var headers = get("/big")
    headers.add ("priority", "u=5")
    var f = ""
    f.addRequest(3, headers, endStream = true)
    c.sendRaw(f)
    var seen: seq[Frame]
    let until = epochTime() + float(3 * stallTimeout + 3)
    while epochTime() < until and seen.goawayError() == -1 and
        seen.rstError(3) == -1:
      let fr = c.readFrames(100)
      seen.add fr
      f = ""
      f.addData(1, buildFrame(0x1, "big"))      # always more than the window
      f.addWindowUpdate(0, 16 * 1024)
      if not c.rawSend(f): break
    check seen.goawayError() == -1
    check seen.rstError(3) == -1
    check seen.count(ftData) > 0
    check seen.bodyOf(3).len < stallBody
    c.close()

  test "what counts as movement: DATA leaving the socket's send queue":
    # The part of "drains what the kernel buffered" below that any platform can
    # check. 100 bytes of a response, then 50 of a WebSocket, then 10 of neither.
    var s = StallClock(respEnd: 100, wsEnd: 150)
    check s.noteTaken(160)
    check s.moved and s.wsMoved
    check not s.noteTaken(5)                    # no DATA in those
    proc after(s: var StallClock, queued: int): (bool, bool) =
      s.moved = false
      s.wsMoved = false
      s.noteDelivered(queued)
      (s.moved, s.wsMoved)
    check s.after(165) == (false, false)        # all of it still queued
    check s.after(155) == (true, true)
    check s.after(155) == (false, false)        # a queue that stands still
    check s.after(170) == (false, false)        # or grows
    check s.after(40) == (true, true)           # the response has left entirely
    check s.after(20) == (false, true)
    check s.after(15) == (false, true)
    check s.after(0) == (false, false)          # what is left was not DATA

  test "a stalled sendFile and a stalled WebSocket are cut beside PINGs too":
    for path in ["/file", "/ws"]:
      checkpoint path
      var c = stalled(path)
      check c.cutWhileSending(proc(i: int): string = result.addPing())
      c.close()

  test "a stalled stream does not end a connection whose other streams move":
    # Short requests keep being answered, or an upload keeps arriving.
    for upload in [false, true]:
      checkpoint $upload
      var c = stalled()
      if upload:
        c.sendRaw(block:
          var f = ""
          f.addRequest(5, @[(":method", "POST"), (":scheme", "http"),
            (":path", "/small"), (":authority", "localhost")], endStream = false)
          f)
      var cut = false
      for i in 0 ..< (stallTimeout + 4) * 4:
        var f = ""
        if upload: f.addData(5, "chunk")
        else: f.addRequest(uint32(5 + 2 * i), get("/small"), endStream = true)
        if not c.rawSend(f) or c.readFrames(250).goawayError() != -1:
          cut = true
          break
      check not cut
      c.close()

  test "a slow reader with a trickle of window is not cut":
    # 256 bytes at a time, beside the PINGs a client may send for its own ends,
    # or beside a busy WebSocket.
    for ws in [false, true]:
      checkpoint $ws
      var c = stalled(ws = ws)
      var seen: seq[Frame]
      let until = epochTime() + float(stallTimeout + 4)
      while epochTime() < until and seen.goawayError() == -1:
        var f = ""
        f.addPing()
        if ws: f.addData(1, buildFrame(0x1, "x"))
        f.addWindowUpdate(3, 256)
        if not c.rawSend(f): break
        seen.add c.readFrames(500)
      check epochTime() >= until
      check seen.goawayError() == -1
      check seen.rstError(3) == -1
      check seen.bodyOf(3).len >= 8 * 256
      c.close()

  test "a slow reader is not cut while it drains what the kernel buffered":
    # The whole window leaves at once and then sits in the server's send queue:
    # the client returns no credit until it has read it, for several timeouts.
    # Linux only: macOS overrides a small SO_RCVBUF, so there the bytes leave
    # the server's queue for the client's at once.
    when defined(linux):
      let s = newSocket()
      var small: cint = 8 * 1024
      check setsockopt(s.getFd, SOL_SOCKET, SO_RCVBUF, addr small,
                       SockLen(sizeof(small))) == 0
      s.connect("127.0.0.1", stallSrv.port)
      var f = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
      f.addSettingFrame(setInitialWindowSize, uint32(stallBody - 1024))
      f.addWindowUpdate(0, 1024 * 1024)
      f.addRequest(1, get("/big"), endStream = true)
      s.send(f)
      s.setRecvTimeout(3000)
      var buf = newString(4096)
      var got = 0
      let started = epochTime()
      while got < stallBody - 1024:
        let n = posix.recv(s.getFd, addr buf[0], buf.len, 0)
        if n <= 0: break
        got += n
        sleep(200)
      check epochTime() - started > float(2 * stallTimeout)
      # The connection is still there: the last of the body follows its credit.
      f = ""
      f.addWindowUpdate(1, 1024)
      check posix.send(s.getFd, cstring(f), f.len, 0) == f.len
      while got < stallBody:
        let n = posix.recv(s.getFd, addr buf[0], buf.len, 0)
        if n <= 0: break
        got += n
      check got >= stallBody
      s.close()
    else: skip()

stallSrv.close()
removeFile(stallFile)
srv.close()
echo "http2 backpressure ok"
