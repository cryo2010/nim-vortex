## The protocol-independent request handle. A `Request` is five words:
## a pointer to the owning loop's core state, the connection's fd, a
## generation counter, (for HTTP/2 and HTTP/3) a stream id, and (for HTTP/1)
## a per-request serial. Responding through a stale handle (connection
## closed/recycled meanwhile, or, on HTTP/1, the request already finished and
## the keep-alive connection moved on to the next one) is a safe no-op.
##
## Handlers may respond inside the handler call (fast path) or later;
## HTTP/1 pauses request parsing until a response is produced; HTTP/2
## streams are independent.

import std/[httpcore, strutils, sequtils, uri, tables, json, options, typetraits, macros, times,
            sets]
import ./connection
from ./fieldrules import wireValue, fieldParams, splitFromEnd, splitOutsideQuotes, isEventStream
import ./lifecycle
import ./proxyprotocol   # isTrustedProxy for forwarded-header resolution
from ./oplog import opLog
import ./multipart
import ./clientjson
import ./clientcert
export clientcert
export multipart except urlEncodedPairs, parseUrlEncoded
                          # MultipartForm/MultipartFile + field/file accessors
import ./blockingguard
import ./conditional
export blockingguard
import ./signing
export signing        # CookieMac + sign/verify for signed cookies (and app use)   # prepArg/assertBlockingType for the blocking macros, and
                       # the re-exported std/isolation (isolate/extract/Isolated)

export PathParams, ResponseHeaders, WorkerStats
import ./workerpool
import ./filesource
import ./loops
export loops except loopOfThread, installAsync, asyncAdapters, dispatcherDescriptors
import ./http1/parser as h1parser
import ./http1/codec as h1codec
import ./http2/codec as h2codec
import ./websocket/codec as wscodec
export wscodec
when not defined(plainHttp):
  import ./http3/ngtcp2/backend as h3codec   # HTTP/3 over ngtcp2 + nghttp3
  import ./transport/tls as tlscodec
when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
  import ./compresscodec   # CompressStream Strategy + DecodeResult (used only here)
when defined(httpGzip):
  import ./gzip
when defined(httpBrotli):
  import ./brotli
when defined(httpZstd):
  import ./zstd

type
  Request* = object
    core*: ptr LoopCore
    fd*: int32
    gen*: uint32
    stream*: uint32           ## HTTP/2 stream id, 0 for HTTP/1
    serial*: uint32           ## HTTP/1 request serial (Connection.reqSerial
                              ## when the handle was minted); 0 and ignored
                              ## for h2/h3, whose stream ids are never reused
                              ## inside a connection. fd + gen name the
                              ## connection, the serial names the request on
                              ## it: a handle kept past its request resolves
                              ## to nil once the next keep-alive request
                              ## starts, so it cannot read or write that
                              ## request's state (#407).
    snap*: ptr ReqSnapshot    ## non-nil on a blocking: worker: read this
                              ## value snapshot instead of live loop memory
                              ## (IMP2 / C3). nil on the loop thread.
    bodyWhole*: bool          ## a buffered request, dispatched with its whole
                              ## body in hand. A fact about the request, not a
                              ## lookup, so it stays true after the connection
                              ## is gone. Internal: read `req.bodyComplete`,
                              ## which also covers streaming routes (#434)

  Response* = object
    ## The write half of a request/response pair: the same handle words
    ## as Request, carrying only the capability to send. Copying it
    ## anywhere (workers, async callbacks, threads the app owns) is free, and
    ## one thread may answer many kept handles in turn (#409). Sending through
    ## a dead connection, a dead stream, or (HTTP/1) a request that already
    ## finished is a safe no-op (#407: `serial` as on Request), and a second
    ## response for a request already answered is dropped by the loop. Inside
    ## a `blocking:` body the body's own `res` is answered at most once (a
    ## repeat send, or the 500 for a body that raises after answering, is
    ## dropped before it leaves the worker), because its first answer carries
    ## the release of the task's pin. For the same reason that `res` must not
    ## be kept past the body: once the body returns the trampoline has
    ## answered it (with a 500 if the body did not), and a later send of it
    ## would release the pin a second time.
    core*: ptr LoopCore
    fd*: int32
    gen*: uint32
    stream*: uint32
    serial*: uint32           ## HTTP/1 request serial; see Request.serial

  RequestHandler* = proc (req: Request, res: Response) {.gcsafe.}

  RequestHeaders* = object
    ## A read-only, case-insensitive view of a request's headers, mirroring the
    ## `res.headers[name]` shape. Just a handle: `[]` looks up on demand over the
    ## zero-copy parser slices, so it allocates nothing.
    req: Request

  RequestTrailers* = object
    ## A read-only, case-insensitive view of a request's *trailers* (the header
    ## fields a chunked/streamed request may send after its body), mirroring the
    ## `req.headers[name]` shape. Empty until the request body has fully arrived;
    ## read it from a buffered handler or the last `req.onBody(last=true)` call.
    req: Request

  Cookies* = object
    ## A read-only view of a request's cookies, mirroring the `req.headers[name]`
    ## shape: `req.cookies["sid"]`. Just a handle; parses the Cookie header(s) on
    ## demand.
    req: Request

proc response*(req: Request): Response =
  ## The Response paired with a Request. Dispatch hands handlers both;
  ## this exists for code that stored only the read half.
  Response(core: req.core, fd: req.fd, gen: req.gen, stream: req.stream,
           serial: req.serial)

proc requestFor*(core: ptr LoopCore, fd: int32, gen: uint32,
                 stream: uint32): Request =
  ## A Request for the request currently in flight on (fd, gen, stream), for
  ## loop callbacks that are handed only the connection words and run for the
  ## current request by construction (a `StreamRouteCb` streaming predicate,
  ## called at headers-complete). An HTTP/1 handle takes the connection's live
  ## request serial; never use this to revive a handle kept from earlier.
  ## Loop-thread only.
  result = Request(core: core, fd: fd, gen: gen, stream: stream)
  if fd >= 0 and stream == 0:
    let c = conn(core, fd, gen)
    if c != nil: result.serial = c.reqSerial

var cachedThreadId {.threadvar.}: int

proc currentThreadId(): int {.inline.} =
  ## getThreadId() is a syscall on Linux; caching it matters on the
  ## per-request fast path.
  if cachedThreadId == 0:
    cachedThreadId = getThreadId()
  cachedThreadId

proc liveConn(core: ptr LoopCore, fd: int32, gen: uint32, stream: uint32,
              serial: uint32): ptr Connection {.inline.} =
  ## Resolve a handle's Connection: `conn` (fd + generation) plus, for an
  ## HTTP/1 handle (stream 0), the request serial -- one extra integer compare.
  ## nil when the connection is gone, or when the request the handle was minted
  ## for has finished and the keep-alive connection reset for the next one
  ## (#407), so every h1 path resolving through it reads a stale handle exactly
  ## as a dead h2 stream reads. h2 handles (stream != 0) skip the serial: their
  ## per-stream lookups already return nil for a dead stream. Loop-thread only.
  result = conn(core, fd, gen)
  if result != nil and stream == 0 and result.reqSerial != serial:
    result = nil

template liveConn(h: Request | Response): ptr Connection =
  liveConn(h.core, h.fd, h.gen, h.stream, h.serial)

proc isDraining*(req: Request): bool {.inline.} =
  ## The server handling this request has been asked to stop. For a readiness
  ## endpoint, so a load balancer stops sending while the server still accepts
  ## connections (`drainDelay`), and for a handler that streams or waits, which
  ## should wind up. Any thread, any time.
  ##
  ##   app.get("/readyz", proc (req: Request, res: Response) =
  ##     if req.isDraining: res.send(Http503, "draining")
  ##     else: res.send(Http200, "ok"))
  req.core.shared.isDraining

proc workerStats*(req: Request): WorkerStats =
  ## The gauges of the worker pool that runs `blocking:` bodies: workers, how many
  ## are busy, how many bodies wait for one, and how many were refused
  ## (`maxBlockingQueue`). For a metrics endpoint. Any thread, any time.
  ##
  ##   let w = req.workerStats
  ##   res.send(Http200, "vortex_workers_busy " & $w.busy & "\n" &
  ##                     "vortex_blocking_shed_total " & $w.shed & "\n")
  req.core.shared.workerStats

proc loop*(h: Request | Response | WebSocket): LoopHandle {.inline.} =
  ## The event loop that owns this connection, to `post` work to it from another
  ## thread. Any thread, any time.
  LoopHandle(core: h.core)

proc isAlive*(req: Request): bool =
  ## True while the client is still connected (this request's stream is open).
  ## Loop-thread only: false from any other thread, since the connection table
  ## and the h2/h3 stream maps are loop-owned. A `blocking:` worker is the one
  ## exception and returns true below: its connection is pinned for the body.
  if req.snap != nil: return true    # pinned for the blocking body's duration
  # Same guard every mutating call takes (write, finish, sendHead, ...): reading
  # loop-owned state from a foreign thread races the loop, so report the handle
  # as dead rather than answer from a torn read.
  if currentThreadId() != req.core.threadId: return false
  if req.fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      return h3c != nil and h3StreamAlive(h3c, uint64(req.stream))
    else:
      return false
  let c = liveConn(req)
  if c == nil: return false
  if req.stream == 0: true
  else: h2StreamAlive(c, req.stream)

proc reqStateOf*(core: ptr LoopCore, fd: int32, gen: uint32,
                stream: uint32, serial: uint32): ptr RequestState =
  ## Resolve a handle's shared per-request state (connection.RequestState) by
  ## discriminating the carrier once: the H3Stream (fd < 0 is an h3 slot), the
  ## H2Stream (stream != 0), or the Connection itself (HTTP/1). nil for a stale
  ## handle: a gone connection, a dead h2/h3 stream, or an HTTP/1 handle whose
  ## `serial` is not the connection's current request serial (the request it
  ## was minted for finished and the connection moved on, #407; without the
  ## check `addr c.rs` would be the NEXT request's state). Loop-thread only;
  ## callers on the worker path must consult req.snap first (a snapshot
  ## request never reads live loop memory).
  if fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(core, fd, gen)
      if h3c != nil:
        let st = h3StreamPtr(h3c, uint64(stream))
        if st != nil: return addr st.rs
    return nil
  let c = liveConn(core, fd, gen, stream, serial)
  if c == nil: return nil
  if stream != 0:
    let st = h2Stream(c, stream)
    if st == nil: return nil
    return addr st.rs
  addr c.rs

template reqState(req: Request): ptr RequestState =
  reqStateOf(req.core, req.fd, req.gen, req.stream, req.serial)

template reqState(res: Response): ptr RequestState =
  reqStateOf(res.core, res.fd, res.gen, res.stream, res.serial)

proc leftToFile(res: Response): bool =
  ## `sendFile` has this response: nothing else may touch it. Loop thread only.
  let rs = reqState(res)
  rs != nil and rs.fileAnswer

type KeptRequest {.acyclic.} = ref object of KeptEntry
  ## See `keep`.
  snap: ReqSnapshot
  headDue: bool             ## snap.httpMethod and .target are yet to be taken from
                            ## its headers. Most handlers answer and return, and
                            ## nobody ever asks (#478).

proc parseMethodStr(s: string): HttpMethod {.gcsafe, raises: [].}

proc takeHead(kept: KeptRequest) {.raises: [].} =
  kept.headDue = false
  kept.snap.httpMethod = HttpGet
  for (n, v) in kept.snap.headers:
    if n == ":method": kept.snap.httpMethod = parseMethodStr(v)
    elif n == ":path": kept.snap.target = v
    elif n.len == 0 or n[0] != ':': break        # the pseudo-headers come first

proc snapOf(req: Request): ptr ReqSnapshot {.inline.} =
  ## The copy to read the request from, nil if it is live: a `blocking:` body's, or
  ## what was kept of a request that ended before its handler did (#492).
  if req.snap != nil: return req.snap
  if currentThreadId() == req.core.threadId and req.core.anyKept:
    let kept = req.core.keptOf(reqKey(req.fd, req.gen, req.stream, req.serial))
    if kept != nil:
      if KeptRequest(kept).headDue: KeptRequest(kept).takeHead()
      return addr KeptRequest(kept).snap

proc noteRoute*(req: Request, pattern: string) =
  ## Internal, for the router: the route `req` matched, for the request hooks
  ## (#430). The pattern is copied, and only when a hook will read it.
  if not req.core.config.tracksRequests: return
  let rs = reqState(req)
  if rs != nil: rs.route = pattern

proc knownRoute(req: Request): string =
  let rs = reqState(req)
  if rs != nil: result = rs.route

var endingSink {.threadvar.}: bool          ## endSink is running, for the request
var endingSinkKey {.threadvar.}: ReqKey     ## this names
var sinksToEnd {.threadvar.}: seq[BodyCb]   ## registered for it meanwhile

proc bodyComplete*(req: Request): bool {.raises: [].} =
  ## True once the whole request body has really arrived: the chunked
  ## terminator, the full `Content-Length`, or the end of the HTTP/2 or HTTP/3
  ## stream. False while it is still arriving, and false for good when it was
  ## cut short: a disconnect, a stream reset, a body timeout, malformed framing
  ## or a declared length that does not match, or the server closing the
  ## connection at shutdown (#434).
  ##
  ## A streaming handler must check it before it stores or acknowledges an
  ## upload: `req.read()` returns "" and `req.onBody` gets `last = true` at a
  ## truncated end too, so that a waiting handler is always released.
  ##
  ##   req.stream(chunk, last):
  ##     sink.write(chunk)
  ##     if last:
  ##       if req.bodyComplete: sink.commit(); res.send(Http200, "stored\n")
  ##       else: sink.discard()
  ##
  ## It says the body has *arrived*, not that you have consumed it: a handler
  ## still draining queued chunks can already read true.
  ##
  ## How long the answer holds, on the loop thread:
  ##
  ## * A buffered route's handler: always true, body or no body.
  ## * A sync `req.onBody` / `req.stream` callback: exact in every call, the
  ##   `last = true` one included, whatever ended the body. Read it there. In
  ##   code that runs later it holds only while the request is open; after that
  ##   nothing remembers a sync upload and it reads false.
  ## * An async handler on a `streaming = true` route: exact until the handler's
  ##   future completes, also after the client has gone. A body that arrived
  ##   whole before a disconnect stays true.
  ## * Inside `blocking:`: the value when the block was dispatched.
  ##
  ## Whenever it cannot know it reports false, never true: later than the above,
  ## or from any other thread.
  if req.snap != nil: return req.snap.bodyComplete
  if currentThreadId() != req.core.threadId: return false
  if endingSink and endingSinkKey ==
      reqKey(req.fd, req.gen, req.stream, req.serial):
    return false                 # asked by a sink that came after the body
  try:
    # The live state first: it also knows when no one sink got the whole body.
    let rs = reqState(req)
    if rs != nil: return rs.bodyEnded and not rs.bodySplit
    if req.bodyWhole: return true
    let hook = req.core.hooks.bodyCompleteHook
    if hook != nil and hook(reqKey(req.fd, req.gen, req.stream, req.serial)):
      return true
    let snap = snapOf(req)
    snap != nil and snap.bodyComplete
  except Exception:
    false

proc ended*(res: Response): bool {.gcsafe, raises: [].}

proc endSink(req: Request, cb: BodyCb, made = 0) {.gcsafe.} =
  ## End a sink that can no longer get the body (it was delivered to another one,
  ## or the request is gone): one empty `last` call, in which `req.bodyComplete`
  ## is false. Never nested for one request: one registered in that call gets its
  ## own when that has returned.
  ##
  ## A sink that registers another in every such call would keep the thread for
  ## ever. So after `maxCallDepth` of them the next has to wait for the next pass of
  ## the loop, which makes one, and the one after it for the pass after that. Of
  ## several only the last is kept, or they could multiply, and none once the
  ## request is over, or it would go on for nobody. An HTTP/1.1 client that has closed
  ## its side may be gone, or may be reading: then they are made slowly (`runSlow`).
  let key = reqKey(req.fd, req.gen, req.stream, req.serial)
  if endingSink and endingSinkKey == key:
    sinksToEnd.add cb
    return
  let (was, wasKey) = (endingSink, endingSinkKey)
  var wasToEnd = move sinksToEnd
  endingSink = true
  endingSinkKey = key
  try:
    var next = cb
    var made = made
    while true:
      next(toOpenArray("", 0, -1), true)
      req.core.letGo next
      if sinksToEnd.len == 0: break
      inc made
      if made >= maxCallDepth:
        if not Response(core: req.core, fd: req.fd, gen: req.gen, stream: req.stream,
                        serial: req.serial).ended:
          let last = sinksToEnd.pop
          let call = LaterCall(call: proc () {.gcsafe, raises: [].} =
            req.core.nested:
              noteDrainFire(req.core)
              try: req.endSink(last, maxCallDepth - 1)
              except Exception: discard)      # attachSink's do not raise
          let c = if req.fd >= 0 and req.stream == 0: liveConn(req) else: nil
          if c != nil and c.peerHalfClosed:
            req.core.noteSlow()
            req.core.slowPass.add call
          else: req.core.nextPass.add call
        for dropped in sinksToEnd.mitems: req.core.letGo dropped
        break
      next = sinksToEnd[0]
      sinksToEnd.delete 0
  finally:
    endingSink = was
    endingSinkKey = wasKey
    sinksToEnd = move wasToEnd

template offLoopNoSnap(req: Request): bool =
  ## The fail-closed rule of `withCarrier` (#413), for the accessors that read
  ## live loop state outside it (#420): off the loop thread with no request
  ## snapshot (a kept handle read from a worker task it does not belong to, or
  ## any handle on a thread the application owns) there is nothing safe to
  ## read. `reqState` / `liveConn` / `conn()` would trip the loop-thread
  ## assertion (#343), or under -d:danger read the loop's tables
  ## unsynchronised, so the accessor returns its empty/default value instead.
  req.snap == nil and currentThreadId() != req.core.threadId

var workerTaskKey {.threadvar.}: ReqKey
var workerTaskSet {.threadvar.}: bool
var workerTaskRelease {.threadvar.}: PinRelease
var workerTaskAnswered {.threadvar.}: bool
  ## The off-loop first-send latch, scoped to the worker task's OWN handle
  ## (#409): the ReqKey of the request the task running on this thread
  ## answers, whether a task is running at all, and whether that handle has
  ## been answered yet. A worker trampoline opens it at task start
  ## (`beginWorkerTask`), reads it at the end to tell whether the `blocking:`
  ## body produced a response, and closes it (`endWorkerTask`). A body that
  ## finishes without one (a bug, or a misuse of the loop-thread-only
  ## streaming API from a worker) must still get a default response emitted,
  ## otherwise the outbox push that releases the connection's pin never
  ## happens and it hangs forever; a body that answered must not get a second
  ## push, which would release that pin twice.
  ##
  ## Only the task's own handle is latched. Its answer carries the task's pin
  ## release (workerTaskRelease: prBlocking for a sync task, whose first answer
  ## ends it, prNone for an awaitable one, whose omBlockingDone does), so it must
  ## reach the outbox at most once: that is the pin-release invariant. Any OTHER
  ## handle (a kept Response a worker body answers, or any send from a thread the
  ## application owns, where no task is running) always pushes: such handles
  ## carry prNone, so a duplicate never touches a pin, and the loop drops a
  ## duplicate response (the responded guard, the HTTP/1 request serial, h2/h3
  ## closed-stream handling). Before #409 this was one thread-wide bool, so an
  ## app-owned thread (which no trampoline resets) answered only its first
  ## kept handle and every later send from it was dropped. Latching only the
  ## task's own handle (rather than whichever handle was answered last) is
  ## also what keeps a body that answers its own request and then a kept one
  ## from looking unanswered and getting a second, pin-releasing 500.

proc beginWorkerTask(res: Response, release: PinRelease) {.inline.} =
  ## Worker task start: latch `res` (the task's own handle) as unanswered.
  workerTaskKey = reqKey(res.fd, res.gen, res.stream, res.serial)
  workerTaskRelease = release
  workerTaskSet = true
  workerTaskAnswered = false

var servesFile {.threadvar.}: bool
  ## This thread runs the task that a `sendFile` on the loop thread dispatched.

proc endWorkerTask() {.inline.} =
  ## Worker task end: later sends from this thread latch nothing.
  workerTaskSet = false

proc isWorkerTaskHandle(res: Response): bool {.inline.} =
  ## Whether `res` is the own handle of the worker task running on this thread.
  workerTaskSet and
    workerTaskKey == reqKey(res.fd, res.gen, res.stream, res.serial)

proc responded*(res: Response): bool =
  ## True once a response has been sent (or a streamed response started) for this
  ## request, on any protocol. Used by the async `req.stream` sugar to auto-ack
  ## with 200 only when the handler hasn't answered itself. A dead connection
  ## reads as `true` (nothing left to answer). Off the loop thread it reads the
  ## running worker task's own first-send latch when `res` is that task's
  ## handle (a `blocking:` body asking whether it has answered yet: exact, and
  ## thread-local), and is `true` for any other handle there, like `res.ended`
  ## (#420).
  if currentThreadId() != res.core.threadId:
    return (if res.isWorkerTaskHandle: workerTaskAnswered else: true)
  let rs = reqState(res)
  rs == nil or rs.responded

when not defined(plainHttp):
  template withH3(req: Request, st, body: untyped) =
    let h3c = h3ConnOf(req.core, req.fd, req.gen)
    if h3c != nil:
      let st = h3StreamPtr(h3c, uint64(req.stream))
      if st != nil:
        body

  proc h3FieldIn(h3c: H3Conn, stream: uint32, name: string): string =
    ## A single request field from an already-resolved H3Conn + stream ("" if the
    ## stream is gone or the field is absent), for use inside withCarrier's
    ## onH3 (which has already resolved h3c).
    let st = h3StreamPtr(h3c, uint64(stream))
    if st != nil:
      for (n, v) in st.headers:
        if n == name: return v

template withConn(req: Request, c, body: untyped) =
  let c = liveConn(req)
  if c != nil:
    body

template withCarrier(req: Request; c, h3c, onSnap, onH3, onH2, onH1: untyped) =
  ## Discriminate the request carrier exactly once, the way ~20 read-accessors
  ## each did inline: a copy (snapOf), else an HTTP/3 slot
  ## (fd < 0), else an HTTP/2 stream (stream != 0), else the HTTP/1 connection.
  ## Compile-time Template Method: every branch inlines (no per-call indirection
  ## on this hot path; NOT a runtime dispatch object). `c` / `h3c` are
  ## caller-supplied identifiers (like withConn's `c`): onH2/onH1 see the resolved
  ## non-nil Connection `c`, onH3 the resolved non-nil H3Conn `h3c`, onSnap the
  ## copy as `snap`. The h3 branch is compiled out under -d:plainHttp.
  ##
  ## Off the loop thread with no snapshot (a kept handle answered from a worker
  ## task it does not belong to, or any handle on a thread the application
  ## owns) it fails closed: no branch runs, so the accessor returns its
  ## empty/default value (#413): "" for `header`/`path`/`body`/
  ## `remoteAddress`, 0 for `contentLength`, and `HttpGet` for `method`, which
  ## reads as a plausible GET there rather than an obviously empty value. The
  ## h2/h1 branches resolve through `liveConn`/`conn()`, whose loop-thread
  ## assertion (#343) would otherwise fire there, and under -d:danger, where the
  ## assertion is compiled out, read the loop's connection table unsynchronised;
  ## the h3 branch has no assertion at all. On the loop thread nothing changes: the same branches run and
  ## `conn()` keeps its assertion as the backstop for every other caller. The
  ## accessors that read loop state outside this template apply the same rule
  ## through `offLoopNoSnap` (#420).
  let snap {.inject.} = snapOf(req)
  if snap != nil:
    onSnap
  elif currentThreadId() != req.core.threadId:
    discard
  elif req.fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      if h3c != nil:
        onH3
    else:
      discard
  else:
    let c = liveConn(req)
    if c != nil:
      if req.stream != 0:
        onH2
      elif c.upgraded != nil:
        let snap {.inject.} = addr KeptRequest(c.upgraded).snap
        onSnap
      else:
        onH1

proc lowerA(c: char): char {.inline.} =
  if c in 'A'..'Z': char(uint8(c) or 0x20'u8) else: c

var staleHeaders {.threadvar.}: ResponseHeaders
  ## Write-only sink `res.headers` / `res.trailers` hand a stale HTTP/1 handle.

proc staleScratch(): var ResponseHeaders =
  ## The sink for a stale HTTP/1 handle's `res.headers` / `res.trailers`: what
  ## the caller writes is discarded instead of keyed into the tables, where
  ## nothing would ever emit or drop it before the connection closes (#407).
  ## Cleared on every hand-out so nothing one stale call writes is read back.
  staleHeaders.s.setLen(0)
  staleHeaders

proc headers*(res: Response): var ResponseHeaders =
  ## Response headers to send with the eventual `res.send`. Set them from
  ## middleware or a handler, e.g. `res.headers["X-Request-Id"] = id` or
  ## `res.headers.add("Set-Cookie", c)`; the `send` call's own `headers`
  ## argument overrides these per name, and `sendHead` takes them too. After
  ## `res.sendFile` it is too late: what is set then is discarded.
  ## Loop-thread only: do not touch from inside `req.blocking`
  ## (pass headers to `send` there instead). Off the loop thread it fails
  ## closed (#420): it hands back a thread-local scratch table, cleared on
  ## every call, so what is written there is discarded and never reaches the
  ## response, and the loop's pending-header table is never touched from a
  ## foreign thread. The one case that is always a bug, a `blocking:` body
  ## touching its own `res.headers`, asserts with assertions on (the default,
  ## `-d:release` included), and the Defect fails the body (a 500 in the
  ## `blocking:` form, a `BlockingDefectError` at the await in the awaitable
  ## one); with assertions off (`-d:danger` or `--assertions:off`) the write
  ## is silently discarded there too.
  if currentThreadId() != res.core.threadId:
    assert not res.isWorkerTaskHandle,
      "res.headers is loop-thread only; pass headers to send() from a " &
      "blocking: body"
    return staleScratch()             # off the loop: a sink (#420)
  if res.fd >= 0 and res.stream == 0 and liveConn(res) == nil:
    return staleScratch()             # finished h1 request: a sink (#407)
  if res.leftToFile: return staleScratch()     # sendFile took what was there
  res.core.respHeaders.mgetOrPut(reqKey(res.fd, res.gen, res.stream, res.serial),
                                 ResponseHeaders())

proc trailers*(res: Response): var ResponseHeaders =
  ## Response trailers to emit after a streamed body: the chunked trailer
  ## section on HTTP/1.1, a trailing HEADERS frame on HTTP/2 and HTTP/3. Same
  ## shape as `res.headers`, e.g. `res.trailers["X-Checksum"] = digest` or
  ## `res.trailers.add("Server-Timing", t)`. Set them any time before
  ## `res.finish`, which emits them. Streamed responses only
  ## (`res.sendHead`/`write`/`finish`); loop-thread only, like `res.headers`
  ## (off the loop thread it is the same discarding sink, #420, and from a
  ## `blocking:` body's own handle it asserts with assertions on, the default
  ## and `-d:release` included, and is discarded with them off).
  if currentThreadId() != res.core.threadId:
    assert not res.isWorkerTaskHandle,
      "res.trailers is loop-thread only; set it before res.finish on the loop"
    return staleScratch()             # off the loop: a sink (#420)
  if res.fd >= 0 and res.stream == 0 and liveConn(res) == nil:
    return staleScratch()             # finished h1 request: a sink (#407)
  if res.leftToFile: return staleScratch()     # as above
  res.core.respTrailers.mgetOrPut(reqKey(res.fd, res.gen, res.stream, res.serial),
                                  ResponseHeaders())

# --- accessors --------------------------------------------------------------

proc parseMethodStr(s: string): HttpMethod =
  case s
  of "GET": HttpGet
  of "POST": HttpPost
  of "PUT": HttpPut
  of "HEAD": HttpHead
  of "DELETE": HttpDelete
  of "PATCH": HttpPatch
  of "OPTIONS": HttpOptions
  of "TRACE": HttpTrace
  of "CONNECT": HttpConnect
  else: HttpGet

proc h2Field(c: ptr Connection, sid: uint32, name: string): string =
  let st = h2Stream(c, sid)
  if st == nil: return ""
  for (n, v) in st.headers:
    if n == name: return v

proc `method`*(req: Request): HttpMethod =
  ## The request method. `method` is a Nim keyword, but keywords are
  ## valid after a dot, so plain `req.method` works at call sites; only
  ## this declaration (and UFCS/standalone uses) needs backticks.
  result = HttpGet
  withCarrier(req, c, h3c):
    result = snap.httpMethod
  do:
    result = parseMethodStr(h3FieldIn(h3c, req.stream, ":method"))
  do:
    result = parseMethodStr(h2Field(c, req.stream, ":method"))
  do:
    result = c.parser.httpMethod

proc path*(req: Request): string =
  withCarrier(req, c, h3c):
    result = snap.target
  do:
    result = h3FieldIn(h3c, req.stream, ":path")
  do:
    result = h2Field(c, req.stream, ":path")
  do:
    result = c.rbuf.substr(int(c.parser.pathStart),
                           int(c.parser.pathStart + c.parser.pathLen) - 1)
    if result.startsWith('?'): result.insert "/"      # http://host?query

proc h1AddedHost(c: ptr Connection): string =
  ## See RequestParser.addedHost.
  let (start, len) = c.parser.addedHost
  if len > 0: result = c.rbuf.substr(int(start), int(start + len) - 1)

proc nextField(req: Request, trailers: bool, at: var int,
               field: var (string, string)): bool =
  ## The next header field, or trailer, from index `at` on. Resolved each time: in
  ## between a loop over them the caller may answer the request, or `await` until its
  ## stream has moved in the table, or is gone and another's in its place (#524).
  ## What is kept of the request (`keep`) has the same fields in the same order.
  template next(fields: untyped) =
    while at < fields.len:
      let i = at
      inc at
      if trailers or (fields[i][0].len > 0 and fields[i][0][0] != ':'):
        field = fields[i]
        return true
  withCarrier(req, c, h3c):
    if trailers: next(snap.trailers) else: next(snap.headers)
  do:
    let st = h3StreamPtr(h3c, uint64(req.stream))
    if st != nil:
      if trailers: next(st.trailers) else: next(st.headers)
  do:
    let st = h2Stream(c, req.stream)
    if st != nil:
      if trailers: next(st.trailers) else: next(st.headers)
  do:
    let fields = if trailers: addr c.parser.trailers else: addr c.parser.headers
    if at < fields[].len:
      let hs = fields[at]
      inc at
      field = (c.rbuf.substr(int(hs.nameStart), int(hs.nameStart + hs.nameLen) - 1),
               c.rbuf.substr(int(hs.valStart), int(hs.valStart + hs.valLen) - 1))
      return true
    if not trailers and at == fields[].len:
      inc at
      field = ("host", h1AddedHost(c))
      return field[1].len > 0

iterator items*(h: RequestHeaders): (string, string) =
  ## Yields (name, value) pairs (`for (n, v) in req.headers`). HTTP/2 and /3
  ## names are lowercase on the wire; pseudo-headers are skipped. The loop may
  ## answer the request, or `await`.
  var at = 0
  var field: (string, string)
  while h.req.nextField(false, at, field): yield field

proc h1NameMatches(c: ptr Connection, hs: HeaderSlice,
                   name: string): bool {.inline.} =
  ## Case-insensitive compare of an HTTP/1 header name (a slice of the read
  ## buffer) against `name`, without allocating. Shared by header/contains.
  if int(hs.nameLen) != name.len: return false
  for i in 0 ..< name.len:
    if lowerA(c.rbuf[int(hs.nameStart) + i]) != lowerA(name[i]):
      return false
  true

proc header*(req: Request, name: string): string =
  ## Case-insensitive single-header lookup; "" when absent.
  withCarrier(req, c, h3c):
    let want = name.toLowerAscii
    for (n, v) in snap.headers:
      if n.toLowerAscii == want: return v
  do:
    result = h3FieldIn(h3c, req.stream, name.toLowerAscii)
  do:
    return h2Field(c, req.stream, name.toLowerAscii)
  do:
    for h in c.parser.headers:
      if h1NameMatches(c, h, name):
        return c.rbuf.substr(int(h.valStart),
                             int(h.valStart + h.valLen) - 1)
    if cmpIgnoreCase(name, "host") == 0: return h1AddedHost(c)

proc headers*(req: Request): RequestHeaders {.inline.} =
  ## A read-only, case-insensitive view of the request headers, matching the
  ## `res.headers[name]` shape: `req.headers["Content-Type"]`,
  ## `"authorization" in req.headers`, `for (n, v) in req.headers`.
  RequestHeaders(req: req)

proc `[]`*(h: RequestHeaders, name: string): string =
  ## Case-insensitive lookup; "" when absent (same zero-copy path as `header`).
  h.req.header(name)

proc contains*(h: RequestHeaders, name: string): bool =
  ## True if the header is present (case-insensitive), even with an empty value.
  ## Scans in place (byte-compare on HTTP/1, name compare on h2/h3): no
  ## per-header allocation, unlike iterating the pairs.
  let req = h.req
  template scanSeq(hs: untyped): bool =
    var found = false
    for pair in hs:
      if pair[0].len > 0 and pair[0][0] != ':' and cmpIgnoreCase(pair[0], name) == 0:
        found = true; break
    found
  withCarrier(req, c, h3c):
    return scanSeq(snap.headers)
  do:
    let st = h3StreamPtr(h3c, uint64(req.stream))
    if st != nil: return scanSeq(st.headers)
  do:
    let st = h2Stream(c, req.stream)
    return st != nil and scanSeq(st.headers)
  do:
    for hs in c.parser.headers:               # HTTP/1: compare against the read buffer
      if h1NameMatches(c, hs, name): return true
    return cmpIgnoreCase(name, "host") == 0 and c.parser.addedHost.len > 0

# --- request trailers -------------------------------------------------------

iterator items*(h: RequestTrailers): (string, string) =
  ## Yields (name, value) trailer pairs (`for (n, v) in req.trailers`). Names are
  ## lowercase on h2/h3; empty until the request body has fully arrived.
  var at = 0
  var field: (string, string)
  while h.req.nextField(true, at, field): yield field

proc trailers*(req: Request): RequestTrailers {.inline.} =
  ## A read-only, case-insensitive view of the request *trailers* (the header
  ## fields a chunked/streamed request may send after its body), matching the
  ## `req.headers[name]` shape: `req.trailers["checksum"]`,
  ## `"x" in req.trailers`, `for (n, v) in req.trailers`. Empty until the body
  ## is fully received (read it from a buffered handler or the last
  ## `req.onBody(last=true)` call).
  RequestTrailers(req: req)

proc `[]`*(h: RequestTrailers, name: string): string =
  ## First value for `name` (case-insensitive); "" when absent.
  for (n, v) in h:
    if cmpIgnoreCase(n, name) == 0: return v

proc contains*(h: RequestTrailers, name: string): bool =
  ## True if the trailer is present (case-insensitive), even with an empty value.
  for (n, _) in h:
    if cmpIgnoreCase(n, name) == 0: return true

proc len*(h: RequestTrailers): int =
  ## Number of trailer fields received.
  for _ in h: inc result

proc h1RawBody(c: ptr Connection): string =
  if c.parser.chunked:
    result = c.chunkBody
  elif c.parser.bodyLen > 0:
    result = c.rbuf.substr(c.parser.bodyStart,
                           c.parser.bodyStart + c.parser.bodyLen - 1)

proc body*(req: Request): string =
  withCarrier(req, c, h3c):
    result = snap.body
  do:
    let st = h3StreamPtr(h3c, uint64(req.stream))
    if st != nil: result = st.body
  do:
    let st = h2Stream(c, req.stream)
    if st != nil: result = st.body
  do:
    if c.bodyDecodedSet:
      result = c.bodyDecoded          # decompressed request body (see decodeRequestBody)
    else:
      result = h1RawBody(c)

proc remoteAddress*(req: Request): string =
  ## The peer IP of the connection, captured at accept (access logging, rate
  ## limiting, audit). This is the *direct* peer: behind a reverse proxy it is
  ## the proxy's IP, so recover the origin client from a trusted X-Forwarded-For
  ## policy (see forwardedFor), never from an untrusted header alone. When the
  ## listener has `settings.proxyProtocol` enabled and the connection came from a
  ## trusted proxy, this is already the real client IP from the PROXY header.
  ## Empty for a stale handle.
  withCarrier(req, c, h3c):
    result = snap.remoteAddr
  do:
    result = h3c.remoteAddr
  do:
    result = c.remoteAddr
  do:
    result = c.remoteAddr

when not defined(plainHttp):
  proc clientSsl(req: Request): tlscodec.SslPtr =
    ## The SSL of the request's connection, nil when it is plaintext or gone, and
    ## off the loop thread. Loop-owned: do not keep it.
    if req.offLoopNoSnap: return nil     # fail closed off the loop (#420)
    if req.fd < 0:
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      if h3c != nil: return h3c.ssl
    else:
      let c = liveConn(req)
      if c != nil: return c.ssl

proc clientCertSubject*(req: Request): string =
  ## The client certificate's subject DN for an mTLS connection
  ## ("/O=Example/CN=service-a"), or "" if none was presented. Needs
  ## `settings.verifyClient = ClientVerify.Optional`/`ClientVerify.Require`; in
  ## those modes OpenSSL has already validated a presented cert during the
  ## handshake, so a non-empty result is a trusted client cert. Works over
  ## HTTP/1.1, HTTP/2 and HTTP/3 (#351). Always "" over plaintext (or a
  ## -d:plainHttp build).
  ##
  ## For display and logs. This form does not escape a backslash inside a value, so
  ## two different subjects can read the same, and a valid certificate may have no
  ## subject at all. To decide who the client is, use `clientCert`.
  when not defined(plainHttp):
    let snap = snapOf(req)
    if snap != nil: tlscodec.certSubject(snap.clientCertDer)
    else: tlscodec.peerCertSubject(req.clientSsl)

proc clientCert*(req: Request): ClientCert =
  ## The verified client certificate of an mTLS connection: subject, issuer,
  ## serial, SHA-256 fingerprint and subject alternative names (see `ClientCert`).
  ## Available where `clientCertSubject` is, on every protocol and inside a
  ## `req.blocking:` body; `present` is false when there is none.
  ##
  ##   let cert = req.clientCert
  ##   if SanEntry(kind: SanKind.Uri, value: "spiffe://example/billing") notin cert.san:
  ##     res.send(Http403, "forbidden"); return
  ##
  ## Parsed at each call: keep the result rather than calling it per field.
  when not defined(plainHttp):
    let snap = snapOf(req)
    if snap != nil: tlscodec.certIdentity(snap.clientCertDer)
    else: tlscodec.peerCertIdentity(req.clientSsl)

proc fieldValue(req: Request, name: string): string =
  ## Every line of the header `name`, as the one list that they are (RFC 9110 5.3).
  ## A proxy may add its element to a list as a line of its own (HAProxy does), so
  ## `header`, the first line, can be all the client's. `name` is lowercase.
  var lines = 0
  template line(value: untyped) =
    if lines > 0: result.add ", "
    result.add value
    inc lines
  withCarrier(req, c, h3c):
    for (n, v) in snap.headers:
      if cmpIgnoreCase(n, name) == 0: line(v)
  do:
    let st = h3StreamPtr(h3c, uint64(req.stream))
    if st != nil:
      for (n, v) in st.headers:
        if n == name: line(v)
  do:
    let st = h2Stream(c, req.stream)
    if st != nil:
      for (n, v) in st.headers:
        if n == name: line(v)
  do:
    for h in c.parser.headers:
      if h1NameMatches(c, h, name):
        line(c.rbuf.substr(int(h.valStart), int(h.valStart + h.valLen) - 1))

proc forwardedFor*(req: Request): seq[string] =
  ## The X-Forwarded-For chain parsed left (origin client) to right (nearest
  ## proxy), trimmed, over all lines of the header; empty if it is absent. A
  ## client can forge this header, so trust an entry only for the hops you
  ## actually control: `clientIp` does that for the proxies in
  ## `settings.trustedProxies`.
  for part in req.fieldValue("x-forwarded-for").split(','):
    let p = part.strip
    if p.len > 0: result.add p

proc fromTrustedProxy*(req: Request): bool =
  ## True when the direct peer is in `settings.trustedProxies` (which must be
  ## non-empty). Forwarding headers (`X-Forwarded-*` or RFC 7239 Forwarded, see
  ## `settings.forwardedHeaders`) are believed only from such a peer -- a request
  ## straight from a client can forge them, so with no trustedProxies configured
  ## this is always false (fail safe).
  req.core != nil and req.core.config.trustedProxies.len > 0 and
    isTrustedProxy(req.remoteAddress, req.core.config.trustedProxies)

type ForwardedElem = tuple[forr, proto, host: string]

proc parseForwarded(hdr: string): seq[ForwardedElem] =
  ## RFC 7239 Forwarded -> its elements (client-most first), each with the for /
  ## proto / host params (surrounding quotes stripped, keys lowercased). One without
  ## any of them counts as well: it is still what some proxy said. `hdr` may be of
  ## several lines: a quote left open on the client's hides no later one, as the
  ## quotes are paired from the end.
  for elem in splitFromEnd(hdr, ','):
    if elem.strip.len == 0: continue
    var e: ForwardedElem
    for (k, v) in fieldParams(elem):
      case k
      of "for": e.forr = v
      of "proto": e.proto = v
      of "host": e.host = v
      else: discard
    result.add e

proc forwardedElems(req: Request): seq[ForwardedElem] =
  ## The parsed Forwarded header, cached once per request so a
  ## handler reading several of forwardedProto / forwardedHost / clientIp /
  ## scheme / isSecure parses the header only once. On the worker path there is
  ## no live cache to reuse (the same rule as url/query), so parse directly.
  ## Off the loop with no snapshot `fieldValue` reads "" (#413), so this is empty
  ## without touching the loop's request state (#420).
  template parsed(): seq[ForwardedElem] =
    parseForwarded(req.fieldValue("forwarded"))
  if req.snap != nil or req.offLoopNoSnap: return parsed()
  let rs = reqState(req)
  if rs == nil: return parsed()
  if not rs.fwdCached:
    rs.cachedForwarded = parsed()
    rs.fwdCached = true
  rs.cachedForwarded

proc fwdIp(s: string): string =
  ## Extract the bare IP from an RFC 7239 for= node (`ip`, `ip:port`,
  ## `"[v6]:port"`, `_obfuscated`); returns the token unchanged if it isn't one.
  ## Some proxies write a port or brackets in X-Forwarded-For too.
  var v = s.strip(chars = {'"'})
  if v.startsWith("["):
    let rb = v.find(']')
    return (if rb > 1: v[1 ..< rb] else: v)
  if v.count(':') == 1: return v[0 ..< v.find(':')]   # ipv4:port
  v

type ClientView = object
  ## What the trusted proxies say about the client's request; "" = nothing.
  ip, proto, host: string

proc fromForwarded(req: Request): ClientView =
  ## Each element was written by the hop that the one to its right names, and the
  ## last one by the direct peer. So go left for as long as those are trusted: the
  ## last element read is by the outermost trusted proxy, about the client. Of the
  ## proto and host, the outermost that a trusted proxy gave counts.
  result.ip = req.remoteAddress
  let elems = req.forwardedElems
  for i in countdown(elems.high, 0):
    let e = elems[i]
    if e.proto.len > 0: result.proto = e.proto
    if e.host.len > 0: result.host = e.host
    if e.forr.len == 0: break        # by whom the next one is, nobody says
    result.ip = fwdIp(e.forr)
    if not isTrustedProxy(result.ip, req.core.config.trustedProxies): break

proc lastElement(list: string): string =
  ## Even when it is empty: what is before it was there when the proxy came to it.
  list[list.rfind(',') + 1 .. ^1].strip

proc usesForwarded(req: Request): bool =
  req.core.config.usesForwarded

proc forwardedProto*(req: Request): string =
  ## The client-facing scheme ("https"/"http") that a trusted proxy saw, from
  ## X-Forwarded-Proto, or from RFC 7239 Forwarded (proto=) if
  ## `settings.forwardedHeaders` says so; "" when not behind a trusted proxy or
  ## unset. Prefer `req.scheme` / `req.isSecure`, which fold it in.
  ##
  ## Of several X-Forwarded-Proto values the last counts, the only one that is sure
  ## to be from a proxy: nothing in the header tells whose the others are.
  if not req.fromTrustedProxy: return ""
  if req.usesForwarded: req.fromForwarded.proto.toLowerAscii
  else: req.fieldValue("x-forwarded-proto").lastElement.toLowerAscii

proc forwardedHost*(req: Request): string =
  ## The Host the client sent to a trusted proxy, from X-Forwarded-Host, or from
  ## RFC 7239 Forwarded (host=) if `settings.forwardedHeaders` says so; "" when not
  ## behind a trusted proxy or unset. Of several X-Forwarded-Host values the last
  ## counts, as for `forwardedProto`. Folded into `req.host`.
  if not req.fromTrustedProxy: return ""
  if req.usesForwarded: req.fromForwarded.host
  else: req.fieldValue("x-forwarded-host").lastElement

proc clientIp*(req: Request): string =
  ## The origin client's IP behind a trusted proxy chain. Walks the forwarded
  ## chain (X-Forwarded-For, or RFC 7239 for= elements if
  ## `settings.forwardedHeaders` says so) from the nearest proxy
  ## outward and returns the first address that is NOT itself a trusted proxy --
  ## what the outermost trusted proxy actually saw. Only trusted hops are peeled,
  ## so a client-forged prefix can't move the result. Falls back to
  ## `remoteAddress` when not behind a trusted proxy.
  result = req.remoteAddress
  if not req.fromTrustedProxy: return
  if req.usesForwarded: return req.fromForwarded.ip
  let chain = req.forwardedFor
  for i in countdown(chain.high, 0):
    result = fwdIp(chain[i])
    if not isTrustedProxy(result, req.core.config.trustedProxies): return

proc isSecure*(req: Request): bool =
  ## True if the request arrived over TLS (HTTPS, or HTTP/2 over TLS) or QUIC
  ## (HTTP/3 is always encrypted). Use it to gate Secure cookies, HSTS, and a
  ## plaintext->HTTPS redirect. Behind a trusted proxy it reflects the forwarded
  ## proto (see `forwardedProto`), so termination at the proxy is seen
  ## as secure. Off the loop thread with no request snapshot it is false
  ## (#420), like the other accessors.
  let fp = req.forwardedProto
  if fp.len > 0: return fp == "https"
  let snap = snapOf(req)
  if snap != nil: return snap.secure
  if req.offLoopNoSnap: return false
  if req.fd < 0: return true            # HTTP/3 over QUIC is always TLS
  let c = liveConn(req)
  c != nil and c.ssl != nil

proc scheme*(req: Request): string =
  ## "https" or "http" for the original client request -- the trusted proxy's
  ## forwarded proto if present, else the connection's own scheme. Use it to
  ## build absolute URLs / redirects correctly behind a TLS terminator.
  if req.isSecure: "https" else: "http"

proc securityHeaders*(hsts = false, hstsMaxAge = 63072000,
                      hstsIncludeSubdomains = true, hstsPreload = false,
                      frameOptions = "DENY",
                      contentSecurityPolicy =
                        "default-src 'none'; frame-ancestors 'none'",
                      referrerPolicy = "no-referrer",
                      permissionsPolicy = "",
                      noSniff = true): seq[(string, string)] =
  ## OWASP Secure Headers baseline as a header list to pass to `res.send`
  ## (e.g. `res.send(Http200, body, securityHeaders(hsts = req.isSecure))`).
  ## Defaults suit an API/JSON endpoint (a locked-down CSP);
  ## for an HTML page pass an appropriate `contentSecurityPolicy` and
  ## `frameOptions`. Enable `hsts` only over TLS -- Strict-Transport-Security on
  ## plain HTTP is ignored and misleading, so gate it on `req.isSecure`.
  if noSniff: result.add ("X-Content-Type-Options", "nosniff")
  if frameOptions.len > 0: result.add ("X-Frame-Options", frameOptions)
  if contentSecurityPolicy.len > 0:
    result.add ("Content-Security-Policy", contentSecurityPolicy)
  if referrerPolicy.len > 0: result.add ("Referrer-Policy", referrerPolicy)
  if permissionsPolicy.len > 0:
    result.add ("Permissions-Policy", permissionsPolicy)
  if hsts:
    var v = "max-age=" & $hstsMaxAge
    if hstsIncludeSubdomains: v.add "; includeSubDomains"
    if hstsPreload: v.add "; preload"
    result.add ("Strict-Transport-Security", v)

proc origin*(req: Request): string =
  ## The request's Origin header ("" if absent). For a WebSocket upgrade this is
  ## the site that initiated the connection; check it to defend cross-site
  ## WebSocket hijacking (see originAllowed).
  req.header("origin")

proc originAllowed*(req: Request, allowed: openArray[string],
                    allowMissing = false): bool =
  ## True if the request's Origin exactly matches an entry in `allowed`. Gate a
  ## WebSocket upgrade on this (OWASP WebSocket Security): a cross-site page
  ## sends the attacker's Origin, which won't be in your allowlist. `allowMissing`
  ## (default false = strict) decides requests with no Origin -- browsers always
  ## send it for WebSockets, so a missing Origin is a non-browser client; set it
  ## true to permit native/non-browser clients.
  ##
  ##   if req.isWebSocketUpgrade:
  ##     if not req.originAllowed(@["https://app.example.com"]):
  ##       res.send(Http403, "forbidden origin"); return
  ##     let ws = req.acceptWebSocket()
  let o = req.header("origin")
  if o.len == 0: return allowMissing
  for a in allowed:
    if a == o: return true
  false

proc host*(req: Request): string =
  ## The request's host: behind a trusted proxy the forwarded host
  ## (see `forwardedHost`); otherwise the :authority
  ## pseudo-header for HTTP/2 and HTTP/3, or the Host header for HTTP/1.1 ("" if
  ## absent). Use it to build an absolute URL, e.g. a plaintext -> HTTPS redirect.
  let fwd = req.forwardedHost
  if fwd.len > 0: return fwd
  result = req.header(":authority")
  if result.len == 0: result = req.header("host")

proc contentLength*(req: Request): int =
  withCarrier(req, c, h3c):
    result = snap.body.len
  do:
    let st = h3StreamPtr(h3c, uint64(req.stream))
    if st != nil: result = st.body.len
  do:
    let st = h2Stream(c, req.stream)
    if st != nil: result = st.body.len
  do:
    result = if c.parser.chunked: c.chunkBody.len else: c.parser.bodyLen

proc targetUri(target: string): Uri =
  ## The request target as a Uri. parseUri is for references: it takes the first
  ## segment of `//admin/x` for a host, and what follows a `#`, which no target has,
  ## for a fragment. A check of the path would then see another than the router does.
  let q = target.find('?')
  result = initUri()
  result.path = if q < 0: target else: target[0 ..< q]
  if q >= 0: result.query = target[q + 1 .. ^1]

template lazyUrl(store: untyped, target: string): Uri =
  if not store.urlCached:
    store.cachedUrl = targetUri(target)
    store.urlCached = true
  store.cachedUrl

template lazyQuery(store: untyped, rawQuery: string):
    Table[string, string] =
  if not store.queryCached:
    store.cachedQuery.clear()          # storage is reused across requests
    for (key, value) in urlEncodedPairs(rawQuery):
      store.cachedQuery[key] = value   # duplicate keys: last one wins
    store.queryCached = true
  store.cachedQuery

proc url*(req: Request): Uri =
  ## The request target parsed as a Uri (so `req.url.path` excludes the
  ## query string). Only `path` and `query` are ever set, both as they were sent.
  ## Parsed lazily on first access, cached per request. To guard a part of the site
  ## by its path, see `routePath`.
  let snap = snapOf(req)
  if snap != nil: return targetUri(snap.target)  # no live cache to reuse
  if req.offLoopNoSnap: return        # fail closed off the loop (#420)
  let rs = reqState(req)
  if rs == nil: return
  lazyUrl(rs[], req.path)

proc query*(req: Request): Table[string, string] =
  ## Decoded query parameters, built lazily on first access and cached
  ## per request. Duplicate keys keep the last value; use
  ## `decodeQuery(req.url.query)` of std/uri directly if you need every occurrence.
  ## Other than this it also yields a pair of two empty strings for nothing between
  ## two `&`, as in `a=1&&b=2`; skip those.
  let snap = snapOf(req)
  if snap != nil:
    for (k, v) in urlEncodedPairs(targetUri(snap.target).query): result[k] = v
    return
  if req.offLoopNoSnap: return        # fail closed off the loop (#420)
  let rs = reqState(req)
  if rs == nil: return
  lazyQuery(rs[], lazyUrl(rs[], req.path).query)

template lazyJson(store: untyped, raw: string): JsonNode =
  if not store.jsonCached:
    store.cachedJson = if raw.len == 0: newJObject() else: parseClientJson(raw)
    store.jsonCached = true
  store.cachedJson

proc json*(req: Request): JsonNode =
  ## The request body parsed as JSON, cached per request so repeated field
  ## access (`req.json["a"]`, `req.json["b"]`) parses once. An empty body is
  ## treated as `{}`. Raises `JsonParsingError` on a malformed body (catch it
  ## to answer 400; a future middleware can do this globally), and on one whose
  ## keys were picked to collide (see `parseClientJson`). Call it on the
  ## loop thread, not inside `blocking:`. Off the loop thread with no request
  ## snapshot the body reads "" (#413), so this is `{}` (#420).
  let snap = snapOf(req)
  if snap != nil:
    return (if snap.body.len == 0: newJObject() else: parseClientJson(snap.body))
  if req.offLoopNoSnap: return newJObject()
  let raw = req.body
  let rs = reqState(req)
  if rs == nil: return
  lazyJson(rs[], raw)

proc mediaType*(req: Request): string =
  ## The request's Content-Type media type, lowercased and without parameters
  ## (`"application/json"` from `"application/json; charset=utf-8"`); "" when the
  ## header is absent.
  let ct = req.header("content-type")
  let semi = ct.find(';')
  result = (if semi >= 0: ct[0 ..< semi] else: ct).strip.toLowerAscii

proc form*(req: Request): FormFields =
  ## The submitted form fields, from an `application/x-www-form-urlencoded` body
  ## OR the text parts of a `multipart/form-data` body (percent-decoded, `+` is a
  ## space for urlencoded). Indexed like `req.headers`: `req.form["email"]` is
  ## the first value ("" if absent), `"email" in req.form` tests presence,
  ## `for (k, v) in req.form` iterates all (a repeated field keeps every value;
  ## `[]` returns the first). Empty for any other content type. Uploaded files
  ## are on `req.files`. Reads `req.body` (bounded by `maxBodySize`) and parses on
  ## each call, so bind it once (`let f = req.form`) rather than indexing
  ## repeatedly; loop thread only (not inside `blocking:`).
  ##
  ## Raises `FormLimitError` for an urlencoded body with over 10,000 fields and one
  ## more for every 16 bytes: so many tiny ones would take many times its size in
  ## memory. Catch it to answer 413.
  case req.mediaType
  of "application/x-www-form-urlencoded":
    result.s = parseUrlEncoded(req.body)
  of "multipart/form-data":
    let boundary = multipartBoundary(req.header("content-type"))
    if boundary.len > 0: result.s = parseMultipart(req.body, boundary).fields
  else: discard

proc files*(req: Request): UploadedFiles =
  ## The uploaded files of a `multipart/form-data` body, keyed by the form field
  ## name (the `<input name>`). Indexed like `req.headers`, except a missing key
  ## raises (there is no empty file): `req.files["avatar"]` is the first file for
  ## that field, `"avatar" in req.files` tests presence, `for f in req.files`
  ## iterates all. Each is an `UploadedFile` (`.filename`, `.contentType`,
  ## `.content`). Empty for any other content type. Buffered -- reads `req.body`
  ## (bounded by `maxBodySize`); for large uploads stream via `req.onBody` /
  ## `req.read` and parse incrementally instead. Loop thread only.
  if req.mediaType == "multipart/form-data":
    let boundary = multipartBoundary(req.header("content-type"))
    if boundary.len > 0: result.s = parseMultipart(req.body, boundary).files

# --- content negotiation (Accept / Accept-Language / Accept-Charset) ---------

proc parseAcceptHeader(h: string): seq[tuple[tok: string, q: float]] =
  ## Split an Accept-style header into (token, q) pairs, lowercased. A missing
  ## q defaults to 1.0; an unparseable q means 0.0 (the entry is not acceptable).
  for part in splitOutsideQuotes(h, ','):
    let s = part.strip
    if s.len == 0: continue
    var tok = s
    var q = 1.0
    let semi = s.find(';')
    if semi >= 0:
      tok = s[0 ..< semi].strip
      for p in splitOutsideQuotes(s[semi + 1 .. ^1], ';'):     # parameters after the token
        let eq = p.find('=')
        if eq > 0 and p[0 ..< eq].strip.toLowerAscii == "q":
          try: q = parseFloat(p[eq + 1 .. ^1].strip)
          except ValueError: q = 0.0
    result.add (tok.toLowerAscii, q)

proc negotiate(header: string, offered: openArray[string],
               match: proc(entry, offered: string): int
                       {.nimcall, gcsafe, raises: [].}): string =
  ## Pick the value from `offered` (in server-preference order) that the client
  ## most prefers. The most specific matching range determines an offer's q; the
  ## highest q wins, ties broken by offer order. No header -> the first offer.
  if header.strip.len == 0:
    return (if offered.len > 0: offered[0] else: "")
  let entries = parseAcceptHeader(header)
  var bestQ = 0.0
  for off in offered:
    let o = off.toLowerAscii
    var q = 0.0
    var spec = -1
    for e in entries:
      let s = match(e.tok, o)
      if s > spec:                               # most specific match sets q
        spec = s
        q = e.q
    if spec >= 0 and q > bestQ:
      bestQ = q
      result = off

proc matchMedia(entry, offered: string): int {.nimcall, gcsafe.} =
  ## exact "type/subtype" = 2, "type/*" = 1, "*/*" = 0, no match = -1.
  if entry == offered: return 2
  if entry == "*/*": return 0
  let slash = entry.find('/')
  if slash > 0 and entry[slash + 1 .. ^1] == "*":
    let oslash = offered.find('/')
    if oslash > 0 and offered[0 ..< oslash] == entry[0 ..< slash]: return 1
  -1

proc matchLang(entry, offered: string): int {.nimcall, gcsafe.} =
  ## exact = 2, prefix range ("en" matches "en-US") = 1, "*" = 0, none = -1.
  if entry == "*": return 0
  if entry == offered: return 2
  if offered.startsWith(entry & "-"): return 1
  -1

proc matchCharset(entry, offered: string): int {.nimcall, gcsafe.} =
  ## exact = 1, "*" = 0, none = -1.
  if entry == "*": return 0
  if entry == offered: return 1
  -1

proc matchEncoding(entry, offered: string): int {.nimcall, gcsafe.} =
  ## Accept-Encoding tokens have no wildcard sub-structure, so this mirrors
  ## matchCharset: exact = 1, "*" = 0, none = -1.
  if entry == "*": return 0
  if entry == offered: return 1
  -1

proc accepts*(req: Request, offered: varargs[string]): string =
  ## The media type from `offered` (server-preference order) the client accepts
  ## best per the Accept header, honoring q-values and `type/*` / `*/*` wildcards
  ## (`req.accepts("application/json", "text/html")`). "" if none is acceptable;
  ## the first offer if there is no Accept header.
  negotiate(req.header("accept"), offered, matchMedia)

proc acceptsLanguage*(req: Request, offered: varargs[string]): string =
  ## The language tag from `offered` the client prefers per Accept-Language; a
  ## range like `en` matches an offered `en-US`. "" if none; first offer if no
  ## header.
  negotiate(req.header("accept-language"), offered, matchLang)

proc acceptsCharset*(req: Request, offered: varargs[string]): string =
  ## The charset from `offered` the client prefers per Accept-Charset. "" if
  ## none; first offer if no header.
  negotiate(req.header("accept-charset"), offered, matchCharset)

proc param*(params: PathParams, name: string): string =
  ## Value of a path parameter; "" when absent.
  for (n, v) in params:
    if n == name: return v

proc setParams*(req: Request, params: sink PathParams) =
  ## Store route parameters for req.params. Called by the router on the
  ## loop thread at match time; params are computed by matching anyway,
  ## so they are stored eagerly (a move) rather than lazily. A no-op off the
  ## loop thread (#420).
  if currentThreadId() != req.core.threadId: return
  let rs = reqState(req)
  if rs != nil: rs.pathParams = params

proc setBodyLimit*(req: Request, size: int) =
  ## Internal: give the request its route's `maxBodySize` (#429). For a streaming
  ## predicate, which runs when the head is in and before the protocol codecs
  ## check any body byte against the limit; without effect later.
  if currentThreadId() != req.core.threadId: return
  let rs = reqState(req)
  if rs != nil: rs.bodyLimit = some(size)

proc params*(req: Request): PathParams =
  ## Route parameters captured by the router ("/users/:id" etc.); empty
  ## when no router matched. Valid from any thread holding the handle,
  ## same as req.body (so empty off the loop thread without a snapshot, #420).
  let snap = snapOf(req)
  if snap != nil: return snap.params
  if req.offLoopNoSnap: return
  let rs = reqState(req)
  if rs != nil: result = rs.pathParams

proc param*(req: Request, name: string): string =
  ## Single path-parameter lookup; "" when absent.
  let snap = snapOf(req)
  if snap != nil: return snap.params.param(name)
  if req.offLoopNoSnap: return
  let rs = reqState(req)
  if rs != nil: result = rs.pathParams.param(name)

proc httpVersion*(req: Request): int =
  ## 1 for HTTP/1.x, 2 for HTTP/2, 3 for HTTP/3.
  if req.fd < 0: 3
  elif req.stream != 0: 2
  else: 1

proc protocol(req: Request): HttpProtocol =
  case req.httpVersion
  of 3: HttpProtocol.Http3
  of 2: HttpProtocol.Http2
  else:
    let c = liveConn(req)
    if c != nil and c.parser.headDone and c.parser.minor == 0: HttpProtocol.Http10
    else: HttpProtocol.Http11

proc allHeaders(req: Request): seq[(string, string)] =
  ## Every request header, pseudo-headers kept (so `header(":authority")` works
  ## on the copy). Loop thread.
  if req.fd < 0:
    when not defined(plainHttp):
      withH3(req, st):
        for (n, v) in st.headers: result.add (n, v)
  else:
    withConn(req, c):
      if req.stream != 0:
        let st = h2Stream(c, req.stream)
        if st != nil:
          for (n, v) in st.headers: result.add (n, v)
      else:
        for (n, v) in req.headers: result.add (n, v)  # h1: no pseudo

proc reportError*(req: Request, e: ref Exception) {.raises: [].} =
  ## Internal: application code let `e` escape while serving `req` (#430). On
  ## the loop thread, or the worker running the body.
  var info: RequestInfo
  try:
    let target = req.path
    if target.len > 0:                 # "": the request is over
      info.httpMethod = $req.method
      info.setTarget(target)
      info.remoteAddress = req.remoteAddress
    let snap = snapOf(req)
    if snap != nil:
      info.route = snap.route
      info.protocol = snap.protocol
      info.headers = snap.headers
    elif currentThreadId() == req.core.threadId:
      info.route = req.knownRoute
      info.protocol = req.protocol
      if req.core.config.onError.prc != nil: info.headers = req.allHeaders
  except Exception: discard            # the error matters more than its request
  req.core.reportError(info, e)

proc ownsConnection*(req: Request): bool {.raises: [].} =
  ## Internal: may what `req` names, a WebSocket say, be acted on for it? Not over
  ## HTTP/1.1 once the connection has gone on to another request: a WebSocket handle
  ## has no serial, so there it would be that one's (#518). Loop thread only.
  try: req.fd < 0 or req.stream != 0 or req.isAlive
  except Exception: false

proc handlerRaised*(req: Request, e: ref Exception) {.raises: [].} =
  ## Internal: a handler let `e` escape, and so ended its request itself: no
  ## onDisconnect after it (#431). `failRequest` is to follow.
  req.reportError(e)
  try:
    let rs = reqState(req)
    if rs != nil: dropGone(req.core, rs[])
  except CatchableError: discard

# --- responding -------------------------------------------------------------

proc withSecHeaders*(core: ptr LoopCore,
                     headers: openArray[(string, string)]): seq[(string, string)] =
  ## Merge the loop's configured OWASP security-headers baseline into `headers`,
  ## skipping any name the handler already set (case-insensitive, so the app
  ## always wins). Only called when core.secHeaders is non-empty, so the default
  ## (toggle-off) response path allocates nothing extra.
  result = @headers
  for (bn, bv) in core.secHeaders:
    var present = false
    for (an, _) in headers:
      if cmpIgnoreCase(an, bn) == 0:
        present = true
        break
    if not present: result.add (bn, bv)

proc varyBeyond(have, more: string): string =
  ## The names in the `Vary` value `more` that `have` does not list.
  for part in more.split(','):
    let name = part.strip
    var listed = name.len == 0
    for known in have.split(','):
      if cmpIgnoreCase(known.strip, name) == 0: listed = true
    if not listed: result.add (if result.len > 0: ", " else: "") & name

proc `[]=`*(h: var ResponseHeaders, name, value: string) =
  ## Set `name` to `value`, replacing any existing value(s) for that name. `Vary` is
  ## added to: each layer knows only what its own part of the response depends on, and
  ## with one of them missing a cache answers wrongly. `del` it to start anew.
  var value = value
  if cmpIgnoreCase(name, "vary") == 0:
    var all = ""
    for (n, v) in h.s:
      if cmpIgnoreCase(n, name) == 0: all.add (if all.len > 0: ", " else: "") & v
    let new = varyBeyond(all, value)
    if all.len > 0: value = all & (if new.len > 0: ", " else: "") & new
  for i in 0 ..< h.s.len:
    if cmpIgnoreCase(h.s[i][0], name) == 0:
      h.s[i] = (name, value)
      var j = i + 1                       # drop any further duplicates
      while j < h.s.len:
        if cmpIgnoreCase(h.s[j][0], name) == 0: h.s.delete(j)
        else: inc j
      return
  h.s.add (name, value)

proc `[]`*(h: ResponseHeaders, name: string): string =
  ## The first value for `name`, or "" if unset.
  for (n, v) in h.s:
    if cmpIgnoreCase(n, name) == 0: return v

proc contains*(h: ResponseHeaders, name: string): bool =
  for (n, _) in h.s:
    if cmpIgnoreCase(n, name) == 0: return true

proc add*(h: var ResponseHeaders, name, value: string) =
  ## Append `name: value` without replacing an existing one (allows duplicates,
  ## e.g. multiple Set-Cookie).
  h.s.add (name, value)

proc del*(h: var ResponseHeaders, name: string) =
  ## Remove every header named `name`.
  var i = 0
  while i < h.s.len:
    if cmpIgnoreCase(h.s[i][0], name) == 0: h.s.delete(i)
    else: inc i

proc len*(h: ResponseHeaders): int = h.s.len
proc clear*(h: var ResponseHeaders) = h.s.setLen(0)

iterator pairs*(h: ResponseHeaders): (string, string) =
  for x in h.s: yield x

proc mergedWith*(h: ResponseHeaders,
                 sendArg: openArray[(string, string)]): seq[(string, string)] =
  ## Combine pending `res.headers` with a `send` call's `headers`: the send
  ## argument wins per name (its own duplicates preserved), while pending
  ## headers whose name the send argument does not set are kept, and so is what a
  ## pending `Vary` lists beyond the argument's (see `[]=`).
  for (pn, pv) in h.s:
    var overridden = false
    var rest = ""
    for (sn, sv) in sendArg:
      if cmpIgnoreCase(pn, sn) == 0:
        if cmpIgnoreCase(pn, "vary") != 0: (overridden = true; break)
        rest = varyBeyond(sv, if overridden: rest else: pv)
        overridden = true
    if not overridden: result.add (pn, pv)
    elif rest.len > 0: result.add (pn, rest)
  for pair in sendArg: result.add pair

proc dropRanges*(core: ptr LoopCore, key: ReqKey) {.raises: [].} =
  ## Internal: the pending `res.headers` of `key` meet a body that vortex has
  ## compressed. `codedHeaders` leaves Accept-Ranges out, and merging these would
  ## put it back (#490). Loop thread only.
  if core.respHeaders.len > 0:
    core.respHeaders.withValue(key, pending): pending[].del "accept-ranges"

proc headersHaveCt(h: openArray[(string, string)]): bool =
  for (n, _) in h:
    if cmpIgnoreCase(n, "content-type") == 0: return true

proc takeEndedDrain(c: ptr Connection): RespDrain {.inline.} =
  ## Detach the HTTP/1.1 drain callback `finish` / `abort` / a buffered `send`
  ## is about to end the response under, for fireEndedDrain /
  ## fireAnsweredDrain (#408). While closeConn is delivering the connection's
  ## teardown callbacks (closeInProgress) it is left where it is instead:
  ## closeConn fires one parked before the close itself, and drops one a
  ## producer re-registered from inside its close notification, so the
  ## producer is called back once, never re-entered from its own finish.
  if c.closeInProgress: return nil
  result = c.rs.onRespDrain
  c.rs.onRespDrain = nil

proc fireAnsweredDrain(core: ptr LoopCore, c: ptr Connection) {.raises: [].} =
  ## A buffered response just answered this HTTP/1.1 request (applyResponse set
  ## `responded`): deliver a drain callback still parked on it, once, now that
  ## the response is over (#408). On HTTP/1.1 `bufferedAmount` is the whole
  ## connection's pending output, so `await res.drained()` (or `res.onDrain`)
  ## can register before any head while an earlier pipelined response is still
  ## queued, and a buffered `send`
  ## used to go straight on to the keep-alive reset, which dropped the callback
  ## with the rest of the request state, so the coroutine stayed parked for
  ## good. Fired after `responded` is set, so the callback observes
  ## `res.ended` true, `write` returning false and `drained()` completing; it
  ## runs before the reset, so its handle still names this request, and
  ## detaching first leaves nothing for closeConn to fire again.
  var cb = takeEndedDrain(c)
  if cb == nil: return
  c.respBackedUp = false
  core.endDrain(cb, c.fd, c.gen, 0)

proc applyResponse*(core: ptr LoopCore, c: ptr Connection, stream: uint32,
                    code: int, contentType: string,
                    headers: openArray[(string, string)],
                    body: openArray[char]): bool {.discardable.} =
  ## Serialize a response into the connection's write buffer using the
  ## connection's protocol. False if the request had one already, so that this did
  ## nothing. Loop thread only. On HTTP/1.1 a drain callback
  ## registered before any head and still parked fires once afterwards
  ## (fireAnsweredDrain, #408); h2 tears the stream down, which fires it.
  # The OWASP baseline (empty unless securityHeaders is on) is injected during
  # serialization, so no merged header seq is allocated per response; the
  # emitter skips any baseline name the handler already set (app wins).
  template emit(ct: string, h: openArray[(string, string)]) =
    if stream != 0:
      result = h2Respond(c, code, stream, core.dateStr, core.serverHeader,
                         ct, h, body, core.altSvc, core.secHeaders)
    else:
      if c.rs.responded or c.rs.fileAnswer: return false
      result = true
      c.rs.responded = true
      # Answered before the body arrived: the connection closes after this
      # response (Connection.endedEarly), and says so.
      if not c.rs.bodyEnded: c.parser.keepAlive = false
      appendResponse(c.wbuf, HttpCode(code), core.dateStr, core.serverHeader,
                     ct, body, h,
                     keepAlive = c.parser.keepAlive,
                     skipBody = c.parser.httpMethod == HttpHead,
                     announceKeepAlive = c.parser.keepAlive and
                                         c.parser.minor == 0,
                     altSvc = core.altSvc, secHeaders = core.secHeaders)
      if not c.parser.keepAlive:
        c.closeAfterFlush = true
      c.rs.noteStatus(code)
      if c.parser.httpMethod != HttpHead and not bodilessStatus(code):
        c.rs.noteSent(body.len)
      endH1(core, c)
  let key = reqKey(c.fd, c.gen, stream, c.reqSerial)
  # Skip the tuple hash + table probe unless some response actually set headers
  # (the table is empty and drained otherwise); the common no-custom-header case
  # then pays only an O(1) len check. When there are pending headers, `pop`
  # fetches and removes them in a single probe (was hasKey + [] + del).
  var pending: ResponseHeaders
  if core.respHeaders.len > 0 and core.respHeaders.pop(key, pending):
    let merged = pending.mergedWith(headers)
    # a Content-Type among the merged headers wins over the (auto) contentType
    let ct = if contentType.len > 0 and headersHaveCt(merged): "" else: contentType
    emit(ct, merged)
  else: emit(contentType, headers)
  # emit returned already when an h1 request had its response, so this runs
  # only for the send that just answered it.
  if stream == 0: fireAnsweredDrain(core, c)

proc h3Apply*(core: ptr LoopCore, fd: int32, gen: uint32, stream: uint32,
              code: int, contentType: string,
              headers: openArray[(string, string)],
              body: openArray[char]) =
  ## HTTP/3 counterpart of applyResponse. Loop thread only.
  when not defined(plainHttp):
    let h3c = h3ConnOf(core, fd, gen)
    if h3c != nil:
      let key = reqKey(fd, gen, stream, 0)
      var pending: ResponseHeaders
      if core.respHeaders.len > 0 and core.respHeaders.pop(key, pending):
        let merged = pending.mergedWith(headers)
        let ct = if contentType.len > 0 and headersHaveCt(merged): "" else: contentType
        h3Respond(core, h3c, uint64(stream), code, ct, merged, body,
                  core.secHeaders)
      else:
        h3Respond(core, h3c, uint64(stream), code, contentType, headers, body,
                  core.secHeaders)

proc request(res: Response): Request =
  ## The Request half of a Response handle, same words (serial included), for
  ## the read-side helpers the response paths call (encoding negotiation, file
  ## serving, SSE liveness).
  ##
  ## Off the loop thread it carries the running worker task's request snapshot
  ## when `res` is that task's OWN handle (#413), so a buffered `send` from a
  ## `blocking:` body (or the worker half of static-file serving) negotiates
  ## compression from the request's real Accept-Encoding. The snapshot lives in
  ## the WorkerTask and is valid only while that task runs, so it is attached
  ## only to the handle the task was dispatched for: a kept handle a worker
  ## body answers, or any handle on a thread the application owns, gets no
  ## snapshot and its read-side helpers return their empty/default values (see
  ## withCarrier). Invariant: nothing reachable from a worker or app-owned
  ## thread through this Request touches `liveConn`/`conn()`, which are
  ## loop-thread only.
  result = Request(core: res.core, fd: res.fd, gen: res.gen,
                   stream: res.stream, serial: res.serial)
  if currentThreadId() != res.core.threadId and res.isWorkerTaskHandle and
      workerSnapshot != nil and workerSnapshot.present:
    result.snap = workerSnapshot

proc pinRelease(res: Response): PinRelease {.inline.} =
  ## What an answer sent from here releases: the running task's pin if `res` names
  ## its request, whichever copy of the handle it is.
  if res.isWorkerTaskHandle: workerTaskRelease else: prNone

proc markWorkerAnswered(res: Response) {.inline.} =
  ## Record an outbox answer for `res`; only the task's own handle latches.
  if res.isWorkerTaskHandle: workerTaskAnswered = true

proc flushConn(res: Response) {.raises: [].} =
  ## Call the loop's flush hook: write an h1/h2 connection's buffered output
  ## (held to the end of an outbox batch, a read batch or the async pump, so a
  ## pass costs one send() per connection), or flag the loop to drive QUIC
  ## egress for an h3 handle before it sleeps. Backs the streaming API
  ## (sendHead, write, finish, abort) and a loop-thread buffered send on h2 and
  ## h3 (applyOnLoop), so output made outside the dispatch call (an async
  ## continuation, a detached task, a timer) does not wait for an unrelated
  ## event. Contains the hook's untyped effect so these stay callable from a
  ## strict-effect async body (chronos infers the hook as raising Exception,
  ## which `{.async.}` forbids). The hooks are nil once the loop is gone, which a
  ## later thread given its id gets as far as here to find out.
  if res.core.hooks.flushHook == nil: return
  try: res.core.hooks.flushHook(res.core.loopPtr, res.fd, res.gen)
  except Exception: discard

proc kickConn(res: Response) {.raises: [].} =
  if res.core.hooks.kick == nil: return      # as above
  try: res.core.hooks.kick(res.core.loopPtr, res.fd, res.gen, 0, res.serial)
  except Exception: discard

proc abort*(res: Response) {.raises: [], gcsafe.}
proc answered(req: Request, rs: ptr RequestState): bool {.gcsafe.}

proc cutStreamed*(res: Response, tell = true): bool {.raises: [], gcsafe.} =
  ## Internal: a whole response has come for a request whose streamed one is open.
  ## The head is out, so it cannot be sent, and dropped without a word it left the
  ## client waiting for an end. Cut the open one, so that the client knows, and
  ## `tell` the developer (#498). A file under way finishes by itself. Loop thread
  ## only; false if there was nothing to cut.
  let req = res.request
  try:
    let rs = reqState(res)
    if rs == nil or not rs.responded or rs.fileAnswer or req.answered(rs):
      return false
  except Exception: return false
  if tell:
    req.reportError(newException(ValueError, "a response was sent after " &
      "res.sendHead (or res.stream, res.sse): the open one was cut. End it with " &
      "res.finish, or give it up with res.abort"))
  res.abort()
  true

proc applyOnLoop(res: Response, code: int, contentType: string,
                 headers: openArray[(string, string)],
                 body: openArray[char]): bool {.discardable.} =
  ## Apply a buffered response on the loop thread and put it on its way: the
  ## shared tail of sendRaw's loop-thread path and of any other loop-thread
  ## answer made outside the outbox (emitPoolSaturated's 503). The worker outbox
  ## and an h2 read batch's 500 apply through applyResponse directly, each with
  ## its own resume or flush. Not on HTTP/3: false if the request had a response.
  if res.fd < 0:
    h3Apply(res.core, res.fd, res.gen, res.stream, code, contentType,
            headers, body)
    # The response sits in the QUIC stream's send buffer. A send from the
    # dispatch is driven out by the h3Drive it runs under, but one from the
    # async pump, a timer or a detached task runs after this iteration's
    # h3Drive, and the adapter's kick is a no-op for h3, so it waited for the
    # next datagram or the selector's idle wait (up to 1 s, #412). The flush
    # hook only flags the loop to drive egress again before it sleeps, which
    # is safe inside an nghttp3 callback and free when nothing is pending.
    flushConn(res)
    return true
  let c = liveConn(res)
  if c == nil: return true
  # Whether this call is what answers a deferred HTTP/1.1 request: the dispatch
  # returned without a response (awaitingResponse) and none has landed since.
  let answersDeferred = res.stream == 0 and c.awaitingResponse and
                        not c.rs.responded
  let answersEarly = res.stream == 0 and not c.rs.responded and
                     not c.rs.bodyEnded
  result = applyResponse(res.core, c, res.stream, code, contentType,
                         headers, body)
  if not result: return
  if res.stream != 0:
    # h2: the frames are in the connection's write buffer, and a send from a
    # task detached from the handler lands after the adapter's completion kick
    # has already run, so nothing else would write them until the next socket
    # event (#412). Inside an h2 read batch the flush hold defers this to the
    # batch's single send (#334), so an inline response costs nothing extra;
    # inside the async pump the loop holds it to the pump's end the same way,
    # so N streams answered in one pass share one send().
    flushConn(res)
  elif answersDeferred or answersEarly:
    # (answersEarly: answered from outside the dispatch while the body is still
    # arriving. The client may be waiting for this before it sends more, so it
    # goes out now, and the connection closes behind it. From inside the
    # dispatch the kick is a no-op and the loop winds it up on return.)
    #
    # A buffered send that answers a deferred HTTP/1.1 request resumes the
    # connection now (#412), as finish() does for a streamed body and the
    # no-length HEAD path in sendHead does (#410). The adapter's completion
    # kick only acts once a response exists, so a send from a task the handler
    # detached (an asyncCheck'ed producer, a timer, an upstream callback) that
    # lands after the handler's future completed used to only fill the write
    # buffer: the response left when the client's next request arrived, and
    # that request was never answered. The kick runs resumeAfterRespond, which
    # flushes, then closes on closeAfterFlush or resets for the next request
    # and serves a pipelined one. A send made before the handler's future
    # completes is answered the same way, at send time rather than at
    # completion, so the handler's later calls hold a stale serial and are
    # no-ops (#407), its own completion kick included. An inline send leaves
    # awaitingResponse false, and the dispatch return resets or closes as
    # before; a duplicate send finds `responded` already set and kicks
    # nothing. The worker outbox applies responses through applyResponse
    # directly, with its own resume, so it never reaches this.
    kickConn(res)

proc finalCode(code: HttpCode): HttpCode =
  ## `code`, or 500 if it does not end a request: after a 1xx the client goes on
  ## waiting for the response, and what is below is no HTTP status (#495).
  if int(code) >= 200: return code
  opLog("a handler answered with status " & $int(code) &
        ", which is not a final one: sent 500 instead")
  Http500

proc sendRaw(res: Response, code: HttpCode, body: openArray[char],
             contentType: string, headers: openArray[(string, string)],
             answer = akPlain) =
  let code = finalCode(code)
  if currentThreadId() != res.core.threadId:
    # Off-loop (a worker or an app-owned thread): pack protocol-neutrally; the
    # loop serializes. Each push is one OutMsg carrying res.pinRelease. A worker
    # task's OWN handle carries the task's pin release, so it is answered at most
    # once from that task (R3): a blocking: body that calls send twice, or
    # raises after answering, must not push a second response, which would release the pin twice (an AssertionDefect that
    # aborts the rest of the outbox batch, or on h3 a theft of another
    # stream's pin). First send of the own handle wins, later ones are dropped
    # -- which is what makes "exactly one non-prNone release per sync task"
    # hold on this path. Any OTHER handle (a kept Response a body answers, or
    # every send from a thread the application owns) always pushes: it carries
    # prNone, so a duplicate touches no pin and the loop drops it as a second
    # response for an answered request (#409).
    if res.isWorkerTaskHandle and workerTaskAnswered: return
    push(res.core.outbox, OutMsg(
      fd: res.fd, gen: res.gen, stream: res.stream, serial: res.serial,
      code: int32(code), data: packResponse(contentType, headers, body),
      answer: answer, forFile: servesFile, release: res.pinRelease))
    res.markWorkerAnswered()
    return
  # On HTTP/1.1 and HTTP/2 the request is looked up once: whether there is a response
  # to cut need only be asked if this one was not taken (#478).
  if res.fd < 0 and res.cutStreamed(): return
  # Below, a send after sendFile is dropped where the state is at hand. It must not
  # use up the headers, though: those are the file's.
  if res.core.respHeaders.len > 0 and res.leftToFile: return
  if answer == akCompressed:
    res.core.dropRanges(reqKey(res.fd, res.gen, res.stream, res.serial))
  if not applyOnLoop(res, int(code), contentType, headers, body):
    discard res.cutStreamed()

proc failTask(res: Response) =
  ## The 500 of a worker task whose body raised or did not answer. The error has
  ## been reported, so unlike a `send` it cuts an open streamed response silently.
  const msg = "500 Internal Server Error"
  if currentThreadId() == res.core.threadId:
    if not res.cutStreamed(tell = false): res.sendRaw(Http500, msg, "text/plain", [])
  elif not workerTaskAnswered:
    push(res.core.outbox, OutMsg(
      fd: res.fd, gen: res.gen, stream: res.stream, serial: res.serial,
      code: 500, data: packResponse("text/plain", [], msg), answer: akFailed,
      forFile: servesFile, release: res.pinRelease))
    res.markWorkerAnswered()

when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
  const compressMinSize = 1400   # not worth compressing below ~one MTU

  proc compressibleType(ct: string): bool =
    if ct.len == 0: return false
    let t = ct.toLowerAscii
    t.startsWith("text/") or t.startsWith("application/json") or
      t.startsWith("application/javascript") or t.startsWith("application/xml") or
      t.startsWith("image/svg+xml") or t.startsWith("application/wasm") or
      ("+json" in t) or ("+xml" in t)

  proc encodingSettled(headers: openArray[(string, string)]): bool =
    ## The body must go out as it is: it is encoded already, or it is a range of
    ## the unencoded content, which a client puts together with other ranges
    ## (RFC 9110 14.4, #476).
    for (n, _) in headers:
      if cmpIgnoreCase(n, "content-encoding") == 0 or
          cmpIgnoreCase(n, "content-range") == 0: return true
    false

  proc chooseEncoding(req: Request): string =
    ## Pick the best Content-Encoding we can produce from the client's
    ## Accept-Encoding, honoring q-values (q=0 disables an encoding) and `*`. On
    ## a q tie the server prefers br, then zstd, then gzip (widest support / best
    ## text ratio first). Returns "br", "zstd", "gzip", or "" (send identity).
    ## Reuses the shared negotiate() q-value machinery (accepts/acceptsLanguage/
    ## acceptsCharset), with the offer list limited to encoders this build can
    ## produce. No Accept-Encoding header -> identity (unlike accepts(), which
    ## falls back to the first offer, an encoding is only added on explicit ask).
    ## Off the loop thread `req` is `res.request`: the worker task's snapshot
    ## for its own handle, otherwise no snapshot, where `header` fails closed
    ## to "" and the body goes out as identity rather than reading the loop's
    ## connection table (#413).
    let ae = req.header("accept-encoding")
    if ae.strip.len == 0: return ""
    var offered: seq[string]                       # server-preference order,
    when defined(httpBrotli): offered.add "br"     # restricted to encoders this
    when defined(httpZstd): offered.add "zstd"     # build can actually produce
    when defined(httpGzip): offered.add "gzip"
    negotiate(ae, offered, matchEncoding)

  # --- streaming compression (res.sendHead/write/finish, SSE, file streaming) --
  proc makeStreamComp(enc: string): RootRef =
    ## A streaming compressor for `enc` (a CompressStream, stored type-erased as
    ## RootRef), or nil. The one place the algorithm name selects a backend.
    when defined(httpBrotli):
      if enc == "br": return newBrotliStream()
    when defined(httpZstd):
      if enc == "zstd": return newZstdStream()
    when defined(httpGzip):
      if enc == "gzip": return newGzipStream()
    nil

  proc compChunk(comp: RootRef, data: openArray[char], last: bool): string =
    ## Feed a chunk to `comp` and return the bytes to emit (may be ""). Dispatches
    ## polymorphically on the concrete encoder (CompressStream.compress) -- no
    ## per-call `case` over the algorithm.
    if comp == nil: return ""
    CompressStream(comp).compress(data, last)

proc contentTypeOf(headers: openArray[(string, string)]): string =
  ## The Content-Type already present in `headers` ("" if none, case-insensitive).
  for (n, v) in headers:
    if cmpIgnoreCase(n, "content-type") == 0: return v

proc withPending*(res: Response,
                 headers: openArray[(string, string)]): seq[(string, string)] =
  ## Internal: `headers` as they go out, merged with the pending `res.headers`: from the
  ## loop's table, or on a worker from the task's snapshot.
  if currentThreadId() == res.core.threadId:
    if res.core.respHeaders.len > 0:
      let key = reqKey(res.fd, res.gen, res.stream, res.serial)
      if res.core.respHeaders.hasKey(key):
        return res.core.respHeaders[key].mergedWith(headers)
  else:
    let snap = res.request.snap
    if snap != nil and snap.respHeaders.len > 0:
      return ResponseHeaders(s: snap.respHeaders).mergedWith(headers)
  @headers

proc codingFor*(res: Response, code: int, contentType: string, length: int64,
                headers: openArray[(string, string)]):
               tuple[varies: bool, coding: string] =
  ## Internal: the content coding the server applies to this response, or "" if it
  ## goes out as it is. `varies` if the client's Accept-Encoding decided that, which
  ## the response then has to say (varyByCoding). `length` is -1 for a body of unknown
  ## length. `headers` are all of the response (see withPending).
  when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
    # A 206 of several ranges has its Content-Range fields in the body (#490).
    if not res.core.config.compress or code == 206 or
        length in 0'i64 ..< compressMinSize or
        not compressibleType(contentType) or encodingSettled(headers):
      return
    result = (true, chooseEncoding(res.request))

proc varyByCoding*(headers: openArray[(string, string)]): seq[(string, string)] =
  ## Internal: `headers` for a response whose coding goes by the client's
  ## Accept-Encoding, compressed or not: without the `Vary`, a cache may give the copy
  ## of one client to another.
  var all = ResponseHeaders(s: @headers)
  all["vary"] = "accept-encoding"             # joins one that is there
  all.s

proc codedHeaders*(headers: openArray[(string, string)],
                   coding: string): seq[(string, string)] =
  ## Internal: `headers` for a response the server compresses, and with an empty
  ## `coding` for the 304 that stands for one. The bytes are not those the
  ## application's entity tag names, so the tag becomes a weak one (RFC 9110
  ## 8.8.3): it still answers If-None-Match with a 304, and no longer lets
  ## If-Range join parts of two codings. Ranges are not offered (#490).
  for (n, v) in headers:
    case n.toLowerAscii
    of "accept-ranges": discard
    of "etag": result.add (n, if v.startsWith("W/"): v else: "W/" & v)
    else: result.add (n, v)
  if coding.len > 0: result.add ("content-encoding", coding)
  result = varyByCoding(result)

proc toHeaderPairs(j: JsonNode): seq[(string, string)] =
  ## Header pairs from a JSON object: string values pass through, others are
  ## stringified (`{"X-Count": 5}` -> `("X-Count", "5")`).
  if j == nil or j.kind != JObject: return
  for k, v in j.pairs:
    result.add (k, (if v.kind == JString: v.getStr else: $v))

proc sendBody(res: Response, code: HttpCode, body: openArray[char],
              defaultCt: string, headers: openArray[(string, string)]) =
  ## Shared send path. Content-Type is `defaultCt` unless `headers` already
  ## carries one, which then wins (never a duplicate). Compresses when eligible.
  let ctHdr = contentTypeOf(headers)
  let writeCt = if ctHdr.len > 0: "" else: defaultCt    # skip if headers have it
  when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
    if res.core.config.compress and body.len >= compressMinSize:
      let all = res.withPending(headers)
      let allCt = contentTypeOf(all)
      let (varies, enc) = res.codingFor(
        int(code), if allCt.len > 0: allCt else: defaultCt, body.len, all)
      var packed = ""
      when defined(httpBrotli):
        if enc == "br": packed = brotli(body)
      when defined(httpZstd):
        if enc == "zstd": packed = zstd(body)
      when defined(httpGzip):
        if enc == "gzip": packed = gzip(body)
      if packed.len > 0 and packed.len < body.len:
        # A Content-Type set in res.headers wins over `writeCt`, as ever.
        sendRaw(res, code, packed, if allCt.len > 0: "" else: writeCt,
                codedHeaders(all, enc), akCompressed)
        return
      if varies:
        sendRaw(res, code, body, writeCt, varyByCoding(headers))
        return
  sendRaw(res, code, body, writeCt, headers)

proc send*(res: Response, code: HttpCode | int, body: openArray[char],
           headers: openArray[(string, string)] = []) =
  ## Queue the response. `Content-Type` defaults to `text/plain` unless a
  ## `Content-Type` is present in `headers` (which then wins). Safe to call once
  ## per request -- from the handler, later (deferred), or from a worker inside
  ## `blocking:` -- and a no-op if the connection is gone. While a streamed response
  ## is open (`sendHead` without `finish`) it cannot answer: that response is cut
  ## like by `abort`, and `config.onError` is told. With
  ## `settings.compress` and a compression build, an eligible body is compressed.
  ## Every `send` accepts the status as an `HttpCode` or a plain integer.
  sendBody(res, HttpCode(code), body, "text/plain", headers)

proc send*(res: Response, code: HttpCode | int, json: JsonNode,
           headers: openArray[(string, string)] = []) =
  ## Send `json` stringified; `Content-Type` defaults to `application/json`
  ## (a `Content-Type` in `headers` overrides it). Convert a Table/object with
  ## `%`/`%*`: `res.send(Http200, %*{"ok": true})`, `res.send(Http200, %myTable)`.
  sendBody(res, HttpCode(code), $json, "application/json", headers)

proc send*(res: Response, code: HttpCode | int, body: openArray[char],
           headers: JsonNode) =
  ## As `send` above, with headers as a JSON object:
  ## `res.send(Http200, "hi", %*{"X-Trace": "abc"})`.
  send(res, HttpCode(code), body, toHeaderPairs(headers))

proc send*(res: Response, code: HttpCode | int, json: JsonNode,
           headers: JsonNode) =
  send(res, HttpCode(code), json, toHeaderPairs(headers))

proc send*(res: Response, code: HttpCode | int) =
  ## An empty-body response (no Content-Type).
  sendRaw(res, HttpCode(code), "", "", [])

# --- Structured bodies: send any `%`-able value or a named tuple as JSON ------
# These forward to the JsonNode overload, so `Content-Type` defaults to
# application/json (a `Content-Type` in `headers` still wins) and compression
# applies. `string` keeps its own text/plain overload and `JsonNode` its own;
# their body parameter is a concrete match, so they win over these generics.

type JsonBody* = (object | ref object | Table | OrderedTable | seq | enum | Option)
  ## Value families std/json's `%` serializes, minus `string` (which has its own
  ## text/plain overload). Anything you can `%` this way, `res.send` accepts.

proc tupleToJson[T: tuple](t: T): JsonNode   # forward decl (recursion)

proc toJsonField[V](v: V): JsonNode =
  ## Serialize a tuple field: recurse for nested tuples (std/json's `%` has no
  ## tuple case), otherwise defer to `%`.
  when V is tuple: tupleToJson(v) else: %v

proc tupleToJson[T: tuple](t: T): JsonNode =
  ## Named tuple -> JSON object. A nested anonymous tuple becomes a JSON array; a
  ## top-level anonymous tuple is rejected at the `send` overload below.
  when isNamedTuple(T):
    result = newJObject()
    for k, v in t.fieldPairs: result[k] = toJsonField(v)
  else:
    result = newJArray()
    for v in t.fields: result.add toJsonField(v)

proc send*[T: JsonBody](res: Response, code: HttpCode | int, body: T,
                        headers: openArray[(string, string)] = []) =
  ## Send any `%`-able value as JSON (`Content-Type` defaults to
  ## `application/json`): `res.send(Http200, user)`, `res.send(Http200, myTable)`,
  ## `res.send(Http200, @[1, 2, 3])`. Tables must be string-keyed.
  send(res, HttpCode(code), %body, headers)

proc send*[T: JsonBody](res: Response, code: HttpCode | int, body: T,
                        headers: JsonNode) =
  send(res, HttpCode(code), %body, toHeaderPairs(headers))

proc send*[T: tuple](res: Response, code: HttpCode | int, body: T,
                     headers: openArray[(string, string)] = []) =
  ## Send a named tuple as a JSON object: `res.send(Http200, (ok: true, n: 3))`.
  ## Anonymous tuples are rejected (their array mapping is a footgun) -- use a
  ## named tuple, an object, or `%*{...}`. Note: a tuple nested inside an object
  ## or seq you send won't compile (std/json's `%` has no tuple case); wrap it in
  ## an object or convert with `%*{...}`.
  when not isNamedTuple(T):
    {.error: "res.send accepts named tuples only (got an anonymous tuple); " &
             "use a named tuple, an object, or %*{...}.".}
  send(res, HttpCode(code), tupleToJson(body), headers)

proc send*[T: tuple](res: Response, code: HttpCode | int, body: T,
                     headers: JsonNode) =
  when not isNamedTuple(T):
    {.error: "res.send accepts named tuples only (got an anonymous tuple); " &
             "use a named tuple, an object, or %*{...}.".}
  send(res, HttpCode(code), tupleToJson(body), toHeaderPairs(headers))

when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
  proc decodeRequestBody*(req: Request, res: Response): bool =
    ## Transparently decode a gzip/br/zstd request body into `req.body` when
    ## settings.decompressRequest is set. Bounded by maxBodySize (the
    ## route's, if it has one) so a
    ## decompression bomb can't exhaust memory. Returns false (having sent 413
    ## for an over-cap body or 400 for a corrupt one) to skip the handler; true
    ## otherwise (including the no-op cases: feature off, no/other encoding,
    ## empty body). A streaming route is never decoded, on any protocol: it is
    ## dispatched before its body, whose bytes go to the sink as sent. Called
    ## once at dispatch (loop thread) before the handler; a no-op (true) from any
    ## other thread (#420).
    if not req.core.config.decompressRequest: return true
    if currentThreadId() != req.core.threadId: return true
    let rs = reqState(req)
    if rs != nil and rs.reqStreaming: return true
    let enc = req.header("content-encoding").strip.toLowerAscii
    var isGzip, isBr, isZstd = false
    when defined(httpGzip):
      if enc == "gzip": isGzip = true
    when defined(httpBrotli):
      if enc == "br": isBr = true
    when defined(httpZstd):
      if enc == "zstd": isZstd = true
    if not (isGzip or isBr or isZstd): return true
    let raw = req.body
    if raw.len == 0: return true
    let limit = if rs != nil: rs[].bodyCap(req.core.config.maxDecompressedBody)
                else: req.core.config.maxDecompressedBody
    let cap = if limit > 0: limit
              else: 512 * 1024 * 1024      # hard ceiling when maxBodySize=0
    var r: DecodeResult
    when defined(httpGzip):
      if isGzip: r = gunzip(raw, cap)
    when defined(httpBrotli):
      if isBr: r = brotliDecode(raw, cap)
    when defined(httpZstd):
      if isZstd: r = zstdDecode(raw, cap)
    if not r.ok:
      if r.tooLarge:
        res.send(HttpCode(413), "413 Payload Too Large")
      else:
        res.send(HttpCode(400), "400 Bad Request")
      return false
    if req.fd < 0 or req.stream != 0:
      req.core.holdBody(reqKey(req.fd, req.gen, req.stream, req.serial), r.data.len)
    # Store the decoded body so req.body returns it (h2/h3 overwrite st.body;
    # h1 uses a dedicated field since its body is a slice of the read buffer).
    if req.fd < 0:
      when not defined(plainHttp):
        withH3(req, st): st.body = r.data
    else:
      withConn(req, c):
        if req.stream != 0:
          let st = h2Stream(c, req.stream)
          if st != nil: st.body = r.data
        else:
          c.bodyDecoded = r.data
          c.bodyDecodedSet = true
    true

proc informational*(res: Response, code: HttpCode,
                    headers: openArray[(string, string)] = []) =
  ## Send a 1xx informational response (e.g. 103 Early Hints) NOW, ahead of the
  ## final response; the handler then continues and later calls `send`. May be
  ## called several times. Loop-thread only (a sync or async handler, before any
  ## `blocking:`); a no-op once the final response is sent, or left to `sendFile`.
  ## Implemented for
  ## HTTP/1.1 and HTTP/2; over HTTP/3 it is currently a no-op (pending an nghttp3
  ## submit_info binding), so treat early hints as best-effort. Also a no-op for
  ## an HTTP/1.0 client, which would take the first head for the response, and for
  ## 101, which would end HTTP on the connection (that is `acceptWebSocket`'s).
  let ci = int(code)
  if ci < 100 or ci > 199 or ci == 101: return
  if currentThreadId() != res.core.threadId: return   # loop-thread only
  if res.fd < 0 or res.leftToFile: return              # h3: not yet supported
  let c = liveConn(res)
  if c == nil: return
  if res.stream != 0:
    h2SendInformational(c, ci, res.stream, headers)
  else:
    if c.rs.responded or c.parser.minor == 0: return    # RFC 9110 15.2 (#494)
    var s = "HTTP/1.1 " & $code & "\r\n"
    for (n, v) in headers: s.addField(n, v)
    s.add "\r\n"
    c.wbuf.add s
  # Flush now so the hint is on the wire before the handler does its work.
  try: res.core.hooks.flushHook(res.core.loopPtr, res.fd, res.gen)
  except Exception: discard

proc earlyHints*(res: Response, links: openArray[string],
                 headers: openArray[(string, string)] = []) =
  ## Send a 103 Early Hints response carrying `Link` headers, so the client can
  ## preload / preconnect the listed resources while your handler prepares the
  ## final response (RFC 8297). Best-effort (see `informational`):
  ##   res.earlyHints(["</app.css>; rel=preload; as=style",
  ##                   "<https://cdn.example>; rel=preconnect"])
  ##   ... build the page ...
  ##   res.send(Http200, html)
  var h: seq[(string, string)]
  for l in links: h.add ("Link", l)
  for kv in headers: h.add kv
  res.informational(Http103, h)

proc redirect*(res: Response, location: string, permanent = false,
               preserveMethod = false,
               extraHeaders: openArray[(string, string)] = []) =
  ## Send a redirect to `location`. By default 302 (temporary) or 301 (with
  ## `permanent`), which let the client fall back to GET. Set `preserveMethod`
  ## for 307 (temporary) / 308 (permanent), which keep the original method and
  ## body (RFC 9110 15.4) -- use these to redirect a POST/PUT/PATCH so it is not
  ## silently downgraded to GET. For a plaintext-listener -> HTTPS redirect:
  ## `res.redirect("https://" & req.host & req.url.path, permanent = true)`.
  ## Not to a path from the request alone: `//evil.example` there is another site.
  ## Serve HTTPS with HSTS (securityHeaders) so subsequent requests skip the
  ## plaintext hop entirely.
  let code =
    if preserveMethod: (if permanent: Http308 else: Http307)
    else:              (if permanent: Http301 else: Http302)
  var hdrs = @[("Location", location)]
  for h in extraHeaders: hdrs.add h
  send(res, code, "", hdrs)

type CookiePrefix* = enum
  ## RFC 6265bis cookie name prefixes. The browser rejects a cookie carrying the
  ## prefix unless it also carries the attributes the prefix demands, so vortex
  ## forces them (rather than letting a misconfigured cookie be silently dropped).
  cpNone       ## no prefix
  cpSecure     ## `__Secure-`: forces Secure
  cpHost       ## `__Host-`: forces Secure, Path=/ and no Domain (host-locked)

var mpBoundaryCtr {.threadvar.}: uint64

proc serveContent*(req: Request, res: Response, body: openArray[char],
                   contentType = "application/octet-stream", etag = "",
                   lastModified = none(Time), cacheControl = "") =
  ## Serve an in-memory `body` with full conditional-request and byte-range
  ## handling -- the analog of Go's http.ServeContent for a buffered body. Pass
  ## an `etag` and/or `lastModified` to enable validators; it then honors
  ## If-Match / If-Unmodified-Since (-> 412 Precondition Failed), If-None-Match /
  ## If-Modified-Since (-> 304 Not Modified), If-Range, and Range (-> 206 for a
  ## single range, `multipart/byteranges` for several, 416 if none are
  ## satisfiable). Emits `Accept-Ranges: bytes` plus the validators and
  ## Cache-Control you pass, the latter not on a 412 or 416. For a large or generated body prefer `res.sendFile`
  ## / `res.stream` (this holds the whole body, and any multipart parts, in
  ## memory).
  let size = body.len.int64
  let isGetHead = req.method in {HttpGet, HttpHead}
  var hdrs: seq[(string, string)] = @[("Accept-Ranges", "bytes")]
  if etag.len > 0: hdrs.add ("ETag", etag)
  if lastModified.isSome: hdrs.add ("Last-Modified", httpDate(lastModified.get))
  # Cache-Control is about the content: not on a 412 or 416, which a cache would
  # then keep and answer later requests with.
  let caching = if cacheControl.len > 0: @[("Cache-Control", cacheControl)]
                else: @[]

  # Whether the whole body would go out compressed (#490): then its 304 has the
  # headers of that response, and a date in If-Range is no proof that the client's
  # part is of the uncompressed one, as both have the same Last-Modified.
  let (varies, coding) = res.codingFor(200, contentType, size, res.withPending(hdrs))
  let coded = coding.len > 0
  if varies: hdrs = varyByCoding(hdrs)          # a 304 and a 206 too
  case evalPreconditions(req.header("if-match"), req.header("if-none-match"),
      req.header("if-modified-since"), req.header("if-unmodified-since"),
      etag, lastModified, isGetHead)
  of pcNotModified:
    send(res, Http304, "", (if coded: codedHeaders(hdrs, "") else: hdrs) & caching)
    return
  of pcFailed:      send(res, HttpCode(412), "", hdrs); return
  of pcProceed:     discard

  var ranges: seq[ByteRange]
  if isGetHead and req.header("range").len > 0 and
      ifRangeApplies(req.header("if-range"), etag,
                     if coded: none(Time) else: lastModified):
    let (ok, rs) = parseRanges(req.header("range"), size)
    if not ok:
      hdrs.add ("Content-Range", "bytes */" & $size)
      send(res, HttpCode(416), "", hdrs); return
    ranges = rs
  hdrs.add caching

  if ranges.len == 0:                        # whole body -> 200
    hdrs.add ("Content-Type", contentType)
    send(res, Http200, body, hdrs); return

  if ranges.len == 1:                        # one range -> 206
    let (s, e) = ranges[0]
    hdrs.add ("Content-Type", contentType)
    hdrs.add ("Content-Range", "bytes " & $s & "-" & $e & "/" & $size)
    send(res, HttpCode(206), body.toOpenArray(int(s), int(e)), hdrs); return

  # Several ranges -> multipart/byteranges (RFC 9110 14.6). The body is
  # server-supplied (not attacker-controlled), so a counter-based boundary
  # token that won't occur in it is sufficient.
  inc mpBoundaryCtr
  let boundary = "vortex" & toHex(mpBoundaryCtr) & toHex(size)
  var mp = ""
  for (s, e) in ranges:
    mp.add "\r\n--" & boundary & "\r\n"
    mp.add "Content-Type: " & wireValue(contentType) & "\r\n"
    mp.add "Content-Range: bytes " & $s & "-" & $e & "/" & $size & "\r\n\r\n"
    let rlen = int(e - s + 1)
    let old = mp.len
    mp.setLen(old + rlen)
    if rlen > 0: copyMem(addr mp[old], unsafeAddr body[int(s)], rlen)
  mp.add "\r\n--" & boundary & "--\r\n"
  hdrs.add ("Content-Type", "multipart/byteranges; boundary=" & boundary)
  send(res, HttpCode(206), mp, hdrs)

proc checkCookie(what, val: string, deny = {';'}) =
  ## Raise ValueError if `val` would not stay the part of a Set-Cookie it is meant
  ## to be (#496).
  for ch in val:
    if ch in deny or (ch < ' ' and ch != '\t') or ch == '\x7f':
      raise newException(ValueError, "setCookie: " & what & " has a character (" &
        escape($ch) & ") that a cookie cannot carry; encode it first, for " &
        "example with encodeUrl")

proc setCookie*(name, value: string, maxAge = -1, path = "/", domain = "",
                secure = true, httpOnly = true, sameSite = "Lax",
                expires = none(Time), partitioned = false,
                prefix = cpNone): (string, string) =
  ## Build a Set-Cookie header (as a (name, value) pair for res.send's headers)
  ## with secure defaults: Secure, HttpOnly, SameSite=Lax (OWASP Session
  ## Management). maxAge < 0 omits Max-Age (a session cookie); maxAge = 0 (or an
  ## `expires` in the past) deletes the cookie. `expires` sets an absolute expiry
  ## (Max-Age takes precedence in modern browsers; send both for old ones).
  ## `partitioned` adds Partitioned (CHIPS: a separate cookie jar per top-level
  ## site; requires Secure). `prefix` prepends `__Secure-`/`__Host-` and forces
  ## the attributes those prefixes require. Set secure=false only for local
  ## plaintext development. Emit several by passing several pairs.
  ##
  ## Raises ValueError for a `;` or a control character in any of the parts, for a
  ## `name` that is empty or has a `=` or whitespace: what follows would be read as
  ## attributes of the cookie, so a value that a client chose could set its Domain.
  ## Encode a value that may have them (`encodeUrl` in std/uri), and decode it when
  ## you read it back.
  if name.len == 0: raise newException(ValueError, "setCookie: the name is empty")
  checkCookie("the name", name, {';', '=', ' ', '\t'})
  checkCookie("the value", value)
  checkCookie("the path", path)
  checkCookie("the domain", domain)
  checkCookie("sameSite", sameSite)
  var (nm, p, dom, sec) = (name, path, domain, secure)
  case prefix
  of cpSecure: nm = "__Secure-" & name; sec = true
  of cpHost:   nm = "__Host-" & name; sec = true; p = "/"; dom = ""
  of cpNone:   discard
  var v = nm & "=" & value
  if p.len > 0: v.add "; Path=" & p
  if dom.len > 0: v.add "; Domain=" & dom
  if maxAge >= 0: v.add "; Max-Age=" & $maxAge
  if expires.isSome: v.add "; Expires=" & expires.get.utc.format(httpDateFmt)
  if sec: v.add "; Secure"
  if httpOnly: v.add "; HttpOnly"
  if sameSite.len > 0: v.add "; SameSite=" & sameSite
  if partitioned: v.add "; Partitioned"
  ("Set-Cookie", v)

proc setSignedCookie*(name, value, secret: string, algo = macSha256,
                      maxAge = -1, path = "/", domain = "", secure = true,
                      httpOnly = true, sameSite = "Lax",
                      expires = none(Time),
                      partitioned = false): (string, string) =
  ## Like `setCookie`, but the value is HMAC signed with `secret` (HMAC-SHA256 by
  ## default; see `CookieMac`) so the client cannot forge or alter it. The stored
  ## value is `value.signature`; read it back and verify with
  ## `req.cookies.signed(name, secret)` using the same `algo`. This is
  ## tamper-proofing, not encryption: the value stays readable, only unforgeable.
  ## Keep `secret` private and stable (rotating it invalidates live cookies), and
  ## pass a cookie-safe `value`: like `setCookie` it raises ValueError for one with a
  ## `;` or a control character. A name `prefix` is
  ## intentionally not offered here: it changes the cookie name the client sends
  ## back, which must match the name signed -- use `setCookie` for prefixed
  ## signed cookies if you sign the prefixed name yourself.
  let stored = value & "." & sign(secret, name & "=" & value, algo)
  setCookie(name, stored, maxAge, path, domain, secure, httpOnly, sameSite,
            expires = expires, partitioned = partitioned)

proc cookies*(req: Request): Cookies {.inline.} =
  ## A view of the request's cookies, matching the `req.headers` shape:
  ## `req.cookies["sid"]`. Reads the incoming Cookie header(s) sent by the
  ## client (the request side of `setCookie`).
  Cookies(req: req)

proc dequoteCookie(v: string): string =
  ## RFC 6265 4.1.1 allows a cookie value to be wrapped in double quotes; strip a
  ## single matched surrounding pair (only). Interior quotes and unbalanced ones
  ## are left as-is, and no unescaping/percent-decoding is done.
  if v.len >= 2 and v[0] == '"' and v[^1] == '"': v[1 ..< v.high] else: v

iterator all*(c: Cookies, name: string): string =
  ## Yields the value of every cookie named `name`, in the order the client sent
  ## them (RFC 6265 5.4: most-specific path first). Use this to detect a
  ## duplicate/shadowed cookie (e.g. a cookie-tossing attack sets a second,
  ## broader-scoped cookie of the same name); `[]` returns only the first.
  ## Cookie names are case-sensitive; all `cookie` header fields are scanned
  ## (HTTP/2 and /3 may split them). A single matched pair of surrounding double
  ## quotes is stripped (RFC 6265 4.1.1); no other decoding is done.
  for (n, v) in c.req.headers:
    if cmpIgnoreCase(n, "cookie") == 0:
      for part in v.split(';'):
        let kv = part.strip()
        if kv.len == 0: continue
        let eq = kv.find('=')
        let key = if eq < 0: kv else: kv[0 ..< eq].strip()
        if key == name:
          yield (if eq < 0: "" else: dequoteCookie(kv[eq+1 .. ^1].strip()))

proc `[]`*(c: Cookies, name: string): string =
  ## Value of the named cookie ("" when absent). If the same name appears more
  ## than once (distinct cookies sharing a name, e.g. different paths), the FIRST
  ## occurrence wins: per RFC 6265 5.4 the client sends the most-specific-path
  ## cookie first, so it is the safer pick against shadowing. Use `all` to see
  ## every value. Case-sensitive names; a matched pair of surrounding double
  ## quotes is stripped (RFC 6265 4.1.1), no other decoding.
  for v in c.all(name):
    return v

proc signed*(c: Cookies, name, secret: string,
             algo = macSha256): Option[string] =
  ## The verified value of a cookie written with `setSignedCookie`, or `none`
  ## when the cookie is absent, unsigned/malformed, or its HMAC signature does
  ## not match `secret`/`algo` (i.e. tampered). Use the same `algo` the cookie
  ## was signed with. The comparison is constant time. All `cookie` fields with
  ## this name are checked and the first that verifies is returned, so a valid
  ## cookie is not masked by an injected forgery.
  for raw in c.all(name):
    let dot = raw.rfind('.')                    # signature is base64url (no '.')
    if dot < 0: continue                        # at 0 the value is empty
    let value = raw[0 ..< dot]
    if verify(secret, name & "=" & value, raw[dot + 1 .. ^1], algo):
      return some(value)
  none(string)

# --- streaming request bodies (inbound) -------------------------------------

proc ackBody*(req: Request, n: int) {.gcsafe.}

type BodySink = proc(chunk: openArray[char], last: bool) {.gcsafe.}

proc isStreamed*(req: Request): bool =
  ## Whether the server's `streamRoute` predicate picked this request, so its
  ## body streams to the handler instead of being buffered. Loop thread only.
  ## Internal: the async adapters choose how to serve `req.read()` by it.
  if not hasStreamRoute(req.core): return false
  let rs = reqState(req)
  rs != nil and rs.reqStreaming

proc bodyUnclaimed*(req: Request): bool =
  ## Internal: the request is open, and its body has gone neither to a sink nor to
  ## a reader (one that was dropped since included, see noteBodyDropped).
  let rs = reqState(req)
  rs != nil and not rs.bodySplit and not (rs.bodyTaken and rs.bodyEnded)

proc noteBodyDropped*(req: Request) =
  ## Internal: an adapter's reader is going away with part of the body unread, so
  ## nobody gets the whole of it, and `req.bodyComplete` stays false.
  let rs = reqState(req)
  if rs != nil: rs.bodySplit = true

proc promptBody*(req: Request) {.raises: [].} =
  ## Internal: the handler wants body bytes now, so tell a client that sent
  ## `Expect: 100-continue` over HTTP/1.1 and is holding them back. Once per
  ## request, and never once a response has started or the body is in. (HTTP/2 and
  ## HTTP/3 requests are not prompted.) Loop thread only.
  if req.fd < 0 or req.stream != 0: return
  let c = try: liveConn(req) except Exception: nil
  if c == nil or not c.owesPrompt or c.closeRequested or c.state != csActive:
    return
  c.sent100 = true
  c.wbuf.add continue100
  try: req.core.hooks.flushHook(req.core.loopPtr, req.fd, req.gen)
  except Exception: discard

proc endDeclinedBody*(req: Request) {.raises: [].} =
  ## Internal: the handler wants body bytes, but its streamed response has told a
  ## client that was waiting for a `100 Continue` not to send any. End the body
  ## now, as cut short, rather than wait for what may never come. Loop thread only.
  if req.fd < 0 or req.stream != 0: return
  let c = try: liveConn(req) except Exception: nil
  if c == nil or not c.declinedBody or c.rs.onBodyCb == nil: return
  c.rs.bodySplit = true            # whatever comes after all, nobody has it whole
  req.core.endSink(c.rs.onBodyCb)

proc attachSink*(req: Request, cb: BodySink, manualAck, prompt: bool) {.gcsafe.}
proc failRequest*(req: Request) {.gcsafe.}

proc onBody*(req: Request, cb: proc(chunk: openArray[char], last: bool)
             {.gcsafe.}, manualAck = false) =
  ## Register a sink for the request body, called on the loop thread as bytes
  ## arrive (`last` true on the final chunk). Only meaningful in a handler
  ## dispatched for a streaming route (router.stream / a start streamRoute
  ## predicate), which runs at headers-complete before the body; for an
  ## ordinary buffered handler the body is already in `req.body`.
  ##
  ## `last` is delivered once, and also when the body is cut short (the client
  ## went away, the stream was reset, a timeout): check `req.bodyComplete`
  ## there before storing or acknowledging the upload.
  ##
  ## Bytes that arrived before the registration are delivered, so it may follow
  ## an `await`. If the whole body is already here (always so in a buffered
  ## handler), `cb` runs once, inside this call, with all of it and `last` true;
  ## `req.body` of a buffered handler keeps it.
  ##
  ## One sink per request. A second call takes over the rest of the body; once
  ## the first sink was given any of it, no sink sees all of it and
  ## `req.bodyComplete` is false. One made after the body was delivered, or after
  ## the request is gone, gets a single empty `last` call with
  ## `req.bodyComplete` false (one made in such a call, once that has returned, or
  ## on a later pass of the loop if there is no end to them, and then not at all once
  ## the request is over).
  ## What a replaced `manualAck` sink had not
  ## acknowledged is credited to the peer then; its later acks count for nothing
  ## over HTTP/2 and HTTP/3.
  ##
  ## With `manualAck` the consumer must call `req.ackBody(n)` for each chunk it
  ## has processed; the HTTP/2 stream flow-control window (and HTTP/3 stream
  ## reads) are only replenished on ack, so a slow consumer throttles the peer.
  ## The default auto-acks each chunk once the callback returns (a synchronous
  ## consumer is already throttled by holding the loop thread). The async
  ## adapters use `manualAck` and ack on `read()`. Loop-thread only: a no-op
  ## from any other thread (#420).
  ##
  ## Over HTTP/1.1 registering also answers `Expect: 100-continue`, so decide
  ## whether to refuse the upload first. (`req.read()` answers it when it first
  ## has to wait for a chunk, and `res.sendHead` before a 2xx status.) After a
  ## `sendHead` with any other status the client has been told not to send the
  ## body: unless some of it is here, `cb` gets the end at once, with
  ## `req.bodyComplete` false.
  ##
  ## If `cb` raises, a Defect too, the request is answered `500`, like that of a
  ## handler that raises, or a streamed response already in progress is aborted.
  ## `cb` is not called again: the rest of the body is discarded, and there is no
  ## `last` call. Other requests of the connection go on.
  ##
  ## Callbacks may end or write to other requests, whose callbacks then run inside
  ## this one, up to a fixed depth; past that they run once it has returned. So do not
  ## poll the async dispatcher (`waitFor`) in a callback until another was made.
  req.attachSink(cb, manualAck, prompt = true)

proc attachSink*(req: Request, cb: BodySink, manualAck, prompt: bool) {.gcsafe.} =
  ## Internal: `onBody`, but `prompt = false` leaves `Expect: 100-continue`
  ## unanswered until `promptBody`. The adapters attach their reader ahead of the
  ## handler, which may refuse the upload without reading it (#428).
  if currentThreadId() != req.core.threadId: return
  let sink = cb
  var failed = false
  let cb: BodyCb = proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    if failed: return
    forgetReported()
    req.core.handling(reqKey(req.fd, req.gen, req.stream, req.serial)):
      try: sink(chunk, last)
      except Exception as e:         # contained here: the callers are codecs, which
        failed = true                # could only give up the connection (#455)
        req.reportError(e)
        req.failRequest()
  var replaced: BodyCb              # freed last: a destructor of what it captured
                                    # may answer a request, this one included
  var rs = reqState(req)
  let hook = req.core.hooks.takeUnreadHook
  var unread = ""
  if rs != nil and not rs.bodySplit and hook != nil and
      hook(reqKey(req.fd, req.gen, req.stream, req.serial), unread):
    # An async handler that uses a sink of its own instead of req.read: the
    # adapter's reader holds all there is so far, and the sink starts with that.
    let whole = rs.bodyTaken and rs.bodyEnded
    replaced = move rs.onBodyCb
    if whole or unread.len > 0: cb(unread, whole)
    req.ackBody(unread.len)
    if whole: return
    rs = reqState(req)
    if rs != nil and rs.onBodyCb != nil: return   # cb registered another
  elif rs != nil and rs.bodyTaken and not rs.bodyEnded: rs.bodySplit = true
  if rs == nil or (rs.bodyTaken and rs.bodyEnded):
    req.endSink(cb)
    return
  if (req.fd < 0 or req.stream != 0) and rs.bodyEnded and not rs.reqStreaming and
      req.method != HttpConnect:
    # Dispatched as buffered: the sink of a middleware, say, gets a copy, and the
    # handler still finds the body in req.body, as over HTTP/1.1 below (#500).
    # (What comes behind the CONNECT of a WebSocket is not a body.)
    rs.bodyTaken = true
    let data = req.body
    cb(data, true)
    return
  if req.fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      if h3c != nil:
        h3SetOnBody(h3c, uint64(req.stream), cb, manualAck)
    return
  let c = liveConn(req)
  if c == nil: return
  if req.stream != 0:
    h2SetOnBody(c, req.stream, cb, manualAck)
    # Credit returned for what the replaced sink still owed must leave now: a
    # client out of window sends nothing that would flush it later.
    try: req.core.hooks.flushHook(req.core.loopPtr, req.fd, req.gen)
    except Exception: discard
    if c.closeRequested:         # closing: no more body, as for HTTP/1 below
      rs = reqState(req)
      if rs != nil and rs.onBodyCb != nil:
        rs.onBodyCb = nil
        req.endSink(cb)
    return
  if c.rs.bodyEnded and not (c.rs.reqStreaming and c.inStreamCall):
    # The whole body is in and nothing further will deliver it: a request
    # dispatched as buffered, or a streaming handler registering after an await.
    # A copy, so what the sink sends cannot move the buffer under it. (In the
    # dispatch of a streaming route the loop delivers when the handler returns.)
    c.rs.bodyTaken = true
    let data = if c.rs.reqStreaming: h1RawBody(c) else: req.body
    cb(data, true)
    return
  if c.closeRequested or c.state != csActive:
    req.endSink(cb)              # answered early, or closing: no more body
    return
  if c.rs.onBodyCb != nil: replaced = move c.rs.onBodyCb
  c.rs.onBodyCb = cb
  c.rs.bodyManualAck = manualAck
  # HTTP/1 Expect: 100-continue -> send it now that the handler is reading the
  # body (Go's send-on-read model). A handler that responds before reading never
  # gets here, so it never prompts the client for the body.
  if prompt: req.promptBody()
  if req.core.hooks.feedBodyHook != nil:
    req.core.hooks.feedBodyHook(req.core.loopPtr, req.fd, req.gen)
  if prompt: req.endDeclinedBody()

proc ackBody*(req: Request, n: int) =
  ## Grant flow-control credit for `n` consumed request-body bytes on a
  ## `manualAck` streaming handler: HTTP/2 sends a stream WINDOW_UPDATE, HTTP/3
  ## resumes reading the QUIC stream, and HTTP/1 repays the bounded read-ahead
  ## debt so the socket recv loop resumes if it had paused. No-op for the
  ## auto-ack default. Loop-thread only.
  if n <= 0 or currentThreadId() != req.core.threadId: return
  if req.fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      if h3c != nil:
        h3AckBody(h3c, uint64(req.stream), n)
        # No flush needed here (unlike the h2 path below): flushHook resolves an
        # fd-backed Connection, which an h3 handle (fd < 0) never is, and the
        # MAX_(STREAM_)DATA frames vqStreamConsume produces go out on the QUIC
        # engine pump this same loop iteration.
    return
  let c = liveConn(req)
  if c == nil: return
  if req.stream != 0:
    h2AckBody(c, req.stream, n)
    try: req.core.hooks.flushHook(req.core.loopPtr, req.fd, req.gen)
    except Exception: discard
    return
  # HTTP/1: repay the read-ahead debt and resume the recv loop if it paused.
  # Backpressure here is the socket (no in-band credit frame): the loop stopped
  # reading while bodyUnacked was high, leaving unread bytes in the kernel, and
  # resumes now that the handler has consumed some.
  if req.core.hooks.resumeBodyHook != nil:
    try: req.core.hooks.resumeBodyHook(req.core.loopPtr, req.fd, req.gen, n)
    except Exception: discard

# --- streaming responses ----------------------------------------------------

proc over(res: Response): bool {.raises: [].} =
  ## `ended`, but for a file that is still on its way.
  if currentThreadId() != res.core.threadId: return true
  try:
    let rs = reqState(res)
    if rs == nil: return true
    if res.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(res.core, res.fd, res.gen)
        let st = h3StreamPtr(h3c, uint64(res.stream))
        return st.ws == nil and rs.responded and not rs.respStreaming
      else:
        return true
    let c = conn(res.core, res.fd, res.gen)
    if res.stream != 0:
      let st = h2Stream(c, res.stream)
      # h2 tracks the streamed body in respPhase (rs.respStreaming is h1/h3's).
      return st.ws == nil and rs.responded and st.respPhase != rpStreaming
    c.ws == nil and rs.responded and not rs.respStreaming
  except Exception:
    true   # the lookups only raise on a table they just checked

proc ended*(res: Response): bool {.raises: [].} =
  ## True once this response can carry no more body: `finish` or `abort` ran
  ## (including the internal abort of a body that missed its declared
  ## Content-Length), a buffered `send` answered it, `sendFile` has it, or its
  ## stream or connection is gone. False before any response and while a streamed body
  ## is open. On an ended response `write` returns false and is a no-op,
  ## `drained()` completes on the next turn of the event loop and `onDrain` is
  ## a no-op (#408); a drain callback or `drained()` wait still parked when
  ## any of those events ends the response is fired once. This is the check a
  ## producer loop must make (or stop on a false `write`): one that ignores
  ## both never finishes its source. A WebSocket carrier is not "ended" here
  ## (its drain is its own). Loop-thread only: true from any other thread,
  ## like `req.isAlive` reporting false there.
  if res.over: return true
  try: res.leftToFile
  except Exception: true

proc fireEndedDrain(res: Response, cb: var RespDrain) {.raises: [].} =
  ## HTTP/1.1 half of #408 (the h2/h3 codecs carry their own): deliver the drain
  ## callback `finish` / `abort` detached, once, after the response is torn
  ## down, so a coroutine parked in `await res.drained()` while another task
  ## ended the response resumes now instead of when the connection closes
  ## (closeConn finds the callback already detached). Runs before the kick that
  ## resumes the pipeline, so the callback's handle still names this request.
  res.core.endDrain(cb, res.fd, res.gen, res.stream)

proc dropFields(res: Response) {.raises: [].} =
  let key = reqKey(res.fd, res.gen, res.stream, res.serial)
  if res.core.respHeaders.len > 0: res.core.respHeaders.del key
  if res.core.respTrailers.len > 0: res.core.respTrailers.del key

proc dropFieldsLater(res: Response) =
  res.core.later(proc () {.gcsafe, raises: [].} = dropFields(res))

proc dropEndedFields(res: Response) {.raises: [].} =
  ## Forget `res.headers` / `res.trailers` set on a response that has ended
  ## (from a fired drain callback, say): nothing will emit them, and on an
  ## HTTP/1.1 keep-alive connection the handle's words would otherwise outlive
  ## it (#408); the serial keeps the key this request's own (#407).
  dropFields(res)
  if res.core.deep: dropFieldsLater(res)     # that callback waits its turn

proc h2Writable(res: Response): bool =
  ## Backpressure verdict for an HTTP/2 streamed write: writable only when both
  ## the stream's unsent backlog and the connection write buffer (`pendingOut`)
  ## have room. Unlike HTTP/1 (which is capped by the socket), a large peer
  ## window lets sendData move a whole response into c.wbuf, so without the
  ## pendingOut cap one stream could buffer it all in RAM. When backed up, mark
  ## the stream so flushOut's drain (h2DrainResume) resumes it.
  ##
  ## Both limits are read AFTER the flush, which is the whole point (#399). The
  ## backlog used to be the value h2StreamWrite returned BEFORE flushConn ran,
  ## and a single write larger than respHighWater parks most of itself in
  ## pendingBody: the flush that follows drains up to h2MaxRefillRounds x
  ## respHighWater (1 MiB) of it straight to the socket, so a 1 MiB chunk was
  ## routinely gone by the time the verdict was taken. Parking the producer on
  ## that stale number marked a stream backed up with an empty backlog and an
  ## empty write buffer, i.e. with no drain, no WINDOW_UPDATE and no scheduler
  ## pass left to come -- the producer's onDrain could never fire again and the
  ## response stopped mid-body. A verdict taken on the live numbers reports
  ## backpressure only while one of the two caps is genuinely exceeded, and then
  ## the socket or the peer's window still owes an event that resumes it.
  let c = liveConn(res)     # flush may have closed the conn
  if c == nil: return false
  let st = h2Stream(c, res.stream)
  # A stream with no open body is not writable at all (#408): gone (a HEAD
  # closed at its head, an abort, a peer reset), or past rpStreaming (a finish()
  # whose final DATA is still queued). These used to fall through to the
  # connection cap and report writable, so a producer resumed on an ended
  # response kept "writing" into nothing; returning before the mark below also
  # keeps a finished stream from being re-marked backed up with a producer that
  # will never be resumed. `write` already refused such a stream before the
  # call; this catches one the write itself ended.
  if st == nil or st.respPhase != rpStreaming: return false
  var backlog = 0
  if not st.isHead and st.ws == nil:
    backlog = st.pendingBody.len - st.pendingPos
  # The verdict is taken on the backlog the write could actually have added to,
  # and only on that: an Extended CONNECT stream's pendingBody is a WebSocket
  # frame queue, not a response backlog, and contributes 0.
  if backlog >= respHighWater or pendingOut(c) >= respHighWater:
    h2MarkRespBackedUp(c, res.stream)
    return false
  true

proc queueDrainKick(core: ptr LoopCore, rs: ptr RequestState,
                    key: ReqKey) {.inline.} =
  ## Owe a carrier's pending drain registration one loop pass (runDrainKicks,
  ## #403), at most once per pass: a burst of registrations, or a producer that
  ## re-registers in a tight loop, queues one entry and costs one pass.
  if rs.drainKickQueued: return
  rs.drainKickQueued = true
  core.drainKicks.add key

proc h1ArmHeadDrain(res: Response) {.raises: [].} =
  ## HTTP/1.1 half of onDrain's arming for a registration made BEFORE the head
  ## (#403) and not fired yet. Mark it AFTER the head's own flush, before which
  ## openHead cleared the mark, so that it is not fired inside sendHead, and owe
  ## it a loop pass in case the buffer is already empty and no drain event will
  ## come.
  let c = liveConn(res)
  if c == nil or c.rs.onRespDrain == nil or not c.rs.respStreaming: return
  c.respBackedUp = true
  queueDrainKick(res.core, addr c.rs, reqKey(res.fd, res.gen, 0, res.serial))

proc openHead(res: Response, code: HttpCode, contentType: string,
              headers: openArray[(string, string)],
              contentLength: int, forFile: bool) {.raises: [], gcsafe.}

proc sendHead*(res: Response, code: HttpCode, contentType = "",
               headers: openArray[(string, string)] = [],
               contentLength = -1) {.raises: [].} =
  ## Begin a streaming response: send the status line and headers, then emit
  ## the body incrementally with `write` and terminate with `finish`. With the
  ## default `contentLength = -1` no length is sent (HTTP/1.1 uses chunked
  ## framing); pass a known length to send `Content-Length` and a length-
  ## delimited (keep-alive) body instead -- used by file serving. Loop-thread
  ## only (call from the handler or an async/onDrain callback, not a worker).
  ## `{.raises: [].}` (contained) so it composes in strict-effect async bodies.
  ##
  ## A 204 or 304 has no body, so its head is the whole response: it carries no
  ## framing, `contentLength` is ignored, and `write` and `finish` do nothing.
  openHead(res, code, contentType, headers, contentLength, forFile = false)

proc openHead(res: Response, code: HttpCode, contentType: string,
              headers: openArray[(string, string)],
              contentLength: int, forFile: bool) =
  ## `sendHead`, also for sendFile, whose response no one else may open.
  try:
    if currentThreadId() != res.core.threadId: return
    if not forFile and res.leftToFile: return
    let code = finalCode(code)
    if bodilessStatus(int(code)):
      sendRaw(res, code, "", "", headers)
      return
    # Merge any pending res.headers (set via res.headers[...] before this call)
    # with the send-arg headers, exactly as the buffered path does in
    # applyResponse/h3Apply -- the streaming/file head used to drop them (R14).
    # The send argument wins per name. The entry is used up.
    var userHeaders = res.withPending(headers)
    if res.core.respHeaders.len > 0:
      res.core.respHeaders.del reqKey(res.fd, res.gen, res.stream, res.serial)
    # A Content-Type among the merged headers (a pending res.headers entry or
    # the send argument) wins over the sendHead argument, exactly as in
    # applyResponse's buffered path: every emitter below gets `ct`, so the head
    # never carries two Content-Type fields. Compression negotiates on the type
    # that actually goes on the wire, as sendBody does for a buffered send.
    let ct = if contentType.len > 0 and headersHaveCt(userHeaders): ""
             else: contentType
    # Negotiate streaming compression up front: it drops Content-Length (the
    # compressed size is unknown -> chunked) and adds Content-Encoding + Vary.
    let wireCt = if ct.len > 0: ct else: contentTypeOf(userHeaders)
    let (varies, enc) = res.codingFor(int(code), wireCt, contentLength, userHeaders)
    if enc.len > 0: userHeaders = codedHeaders(userHeaders, enc)
    elif varies: userHeaders = varyByCoding(userHeaders)
    # Inject the security-headers baseline here too (a streaming response's head;
    # merged once, not per chunk).
    let hdrs = withSecHeaders(res.core, userHeaders)
    let effLen = if enc.len > 0: -1 else: contentLength
    # h2/h3 get effLen as well, so the codec can reconcile what it declared against
    # the body the producer actually writes and reset the stream on a mismatch --
    # what finish() does for HTTP/1 below (#248), generalized to all three (#345).
    if res.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(res.core, res.fd, res.gen)
        if h3c != nil:
          h3SendHead(res.core, h3c, uint64(res.stream), int(code),
                     ct, hdrs, int64(effLen))
          when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
            if enc.len > 0:
              h3SetRespComp(h3c, uint64(res.stream), makeStreamComp(enc), enc)
          # The head sits in the QUIC send buffer. From the async pump (any
          # handler streaming after an await, a detached task) this runs after
          # the iteration's h3Drive, so without the flag the loop slept its
          # idle wait (about 1 s) before driving egress. The hook only sets
          # the flag, so it is safe inside an nghttp3 callback, as in
          # applyOnLoop; write, finish and abort below do the same.
          flushConn(res)
      return
    let c = liveConn(res)
    if c == nil: return
    if res.stream != 0:
      h2SendHead(c, int(code), res.stream, res.core.dateStr,
                 res.core.serverHeader, ct, hdrs, res.core.altSvc,
                 int64(effLen))
      when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
        if enc.len > 0:
          let st = h2Stream(c, res.stream)
          if st != nil and not st.isHead:
            st.rs.respComp = makeStreamComp(enc)
            st.rs.respEnc = enc
      flushConn(res)
      return
    if c.rs.responded: return
    if int(code) in 200 .. 299 and c.rs.reqStreaming and c.owesPrompt and
        not c.rs.fileAnswer:
      # A client that waits for a `100 Continue` takes a final status for "do not
      # send the body" (RFC 9110 10.1.1). A streamed success may well go on to
      # read it, so ask first. An error refuses the upload: see endDeclinedBody.
      c.sent100 = true
      c.wbuf.add continue100
    c.rs.responded = true
    if c.parser.httpMethod == HttpHead and effLen < 0:
      # HEAD with no declared length (#410): send exactly the head a GET to the
      # same route would get, with no body: chunked on HTTP/1.1, close-delimited
      # on HTTP/1.0, the security baseline, and Content-Encoding + Vary when a
      # compressor was negotiated, but never a Content-Length, which RFC 9110
      # 8.6 forbids unless it equals the GET's (RFC 9112 6.3: a HEAD response
      # ends at its header block whatever its framing fields say). No
      # compressor is installed (nothing is written). respStreaming stays
      # false, so a following write() is a no-op and finish()/abort() return
      # early; nothing streams, so no drain is armed (h1ArmHeadDrain).
      # The head is the whole response, so this ends it: as in applyResponse.
      if not c.rs.bodyEnded: c.parser.keepAlive = false
      let ka = c.parser.keepAlive
      let chunked = c.parser.minor >= 1
      appendStreamHead(c.wbuf, code, res.core.dateStr, res.core.serverHeader,
                       ct, hdrs, chunked, keepAlive = ka,
                       announceKeepAlive = ka and c.parser.minor == 0,
                       altSvc = res.core.altSvc, contentLength = -1)
      if not ka or not chunked:
        c.closeAfterFlush = true      # the head said Connection: close
      c.rs.noteStatus(int(code))
      endH1(res.core, c)
      # The response is over: as applyResponse does, deliver a drain parked
      # before any head (#408) once `responded` and the head are in place.
      fireAnsweredDrain(res.core, c)
      dropEndedFields(res)
      # Answer now rather than when the handler returns: a sendHead after the
      # handler's first await would otherwise sit in the write buffer until the
      # handler's future completes (never, for an SSE-style loop). Deferred,
      # the kick runs resumeAfterRespond, which flushes, then closes on
      # closeAfterFlush or resets for the next request and serves a pipelined
      # one, exactly as the adapter's completion kick does for a deferred
      # buffered send; the handler's later calls then hold a stale serial and
      # are no-ops (#407), its own completion kick included. Inline the kick is
      # a no-op (awaitingResponse is false) and the dispatch return resets or
      # closes, as for a buffered send. The flush is skipped on a closing
      # connection: inline it would start the linger close under the dispatch
      # return, and deferred the kick flushes it anyway.
      let lc = liveConn(res)       # re-resolved: the drain callback ran user code
      if lc != nil and not lc.closeAfterFlush: flushConn(res)
      kickConn(res)
      return
    c.rs.noteStatus(int(code))
    c.eventStream = isEventStream(ct, hdrs)
    c.respBackedUp = false              # see h1ArmHeadDrain
    if c.parser.httpMethod == HttpHead:
      # HEAD carries no body. The caller declared a length (file serving):
      # report it as the Content-Length a GET would return -- length-delimited
      # and keep-alive, but with no body -- rather than forcing Content-Length:
      # 0. finish() completes it (write() is a no-op on HEAD).
      c.rs.respStreaming = true
      c.respFraming = rfContentLength
      let ka = c.parser.keepAlive
      appendStreamHead(c.wbuf, code, res.core.dateStr, res.core.serverHeader,
                       ct, hdrs, chunked = false, keepAlive = ka,
                       announceKeepAlive = ka and c.parser.minor == 0,
                       altSvc = res.core.altSvc, contentLength = effLen)
      flushConn(res)
      h1ArmHeadDrain(res)
      return
    c.rs.respStreaming = true
    let ka = c.parser.keepAlive
    # Known length -> Content-Length + length-delimited keep-alive. Unknown ->
    # chunked (HTTP/1.1) or close-delimited (HTTP/1.0).
    let chunked = effLen < 0 and c.parser.minor >= 1
    c.respFraming = if effLen >= 0: rfContentLength
                    elif chunked: rfChunked
                    else: rfCloseDelimited
    c.respContentLength = effLen        # >= 0 only for the length-delimited path
    c.respBodyWritten = 0               # reconciled at finish() (#248)
    when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
      if enc.len > 0:
        c.rs.respComp = makeStreamComp(enc)
        c.rs.respEnc = enc
    appendStreamHead(c.wbuf, code, res.core.dateStr, res.core.serverHeader,
                     ct, hdrs, chunked, keepAlive = ka,
                     announceKeepAlive = ka and c.parser.minor == 0,
                     altSvc = res.core.altSvc, contentLength = effLen)
    flushConn(res)
    h1ArmHeadDrain(res)
  except Exception:
    discard

proc turnSpent*(res: Response): bool {.raises: [].} =
  ## Internal, also for the adapters: has this response written its share of this
  ## pass of the loop (shareSpent)?
  try:
    let rs = reqState(res)
    rs != nil and res.core.shareSpent(rs.writes)
  except Exception: false

proc noteWrite(res: Response, n: int) {.raises: [].} =
  try:
    let rs = reqState(res)
    if rs != nil: res.core.noteWrite(rs.writes, n)
  except Exception: discard

proc h1AppendBody(c: ptr Connection, framing: RespFraming,
                  data: openArray[char]) =
  ## Queue body bytes of a streamed HTTP/1 response as its framing has them.
  if data.len == 0: return
  c.rs.noteSent(data.len)
  if framing == rfChunked: appendChunk(c.wbuf, data)
  else:
    let oldLen = c.wbuf.len
    c.wbuf.setLen(oldLen + data.len)
    copyMem(addr c.wbuf[oldLen], unsafeAddr data[0], data.len)

proc writeChunk(res: Response, data: openArray[char],
                forFile: bool): bool {.raises: [].} =
  ## `write` without a share of the loop's time, also for sendFile, which writes one
  ## chunk for each that a worker has read, and into whose body nobody else may.
  try:
    if currentThreadId() != res.core.threadId: return false
    if res.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(res.core, res.fd, res.gen)
        if h3c != nil:
          # No open body (finished, aborted, reset by the peer, a HEAD, or no
          # head yet): false, not the "writable" a zero backlog would read as,
          # so a producer resumed on an ended response stops (#408).
          let st = h3StreamPtr(h3c, uint64(res.stream))
          if st == nil or not st.rs.respStreaming or
              st.rs.fileAnswer != forFile or
              not h3c.live(uint64(res.stream)): return false
          when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
            let comp = h3RespComp(h3c, uint64(res.stream))
            if comp != nil:
              let z = compChunk(comp, data, false)
              if z.len == 0: return true      # buffered; still writable
              let left = h3StreamWrite(h3c, uint64(res.stream), z)
              flushConn(res)                  # drive egress before sleeping
              return left < respHighWater
          let left = h3StreamWrite(h3c, uint64(res.stream), data)
          flushConn(res)                      # as in sendHead
          return left < respHighWater
      return false
    var c = liveConn(res)
    if c == nil: return false
    if res.stream != 0:
      # Same rule on h2 (#408): a stream that is gone (aborted, reset by the
      # peer, a HEAD closed at its head) or past rpStreaming used to report
      # writable whenever the connection buffer had room.
      let st = h2Stream(c, res.stream)
      if st == nil or st.respPhase != rpStreaming or
          st.rs.fileAnswer != forFile: return false
      when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
        if st.rs.respComp != nil:
          let z = compChunk(st.rs.respComp, data, false)
          if z.len == 0: return true
          discard h2StreamWrite(c, res.stream, z)
          flushConn(res)
          return h2Writable(res)
      discard h2StreamWrite(c, res.stream, data)
      flushConn(res)
      return h2Writable(res)
    if not c.rs.respStreaming or c.rs.fileAnswer != forFile: return false
    if c.parser.httpMethod == HttpHead: return true   # no body on HEAD
    c.respBodyWritten += data.len   # reconciled vs respContentLength at finish() (#248)
    when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
      if c.rs.respComp != nil:
        h1AppendBody(c, c.respFraming, compChunk(c.rs.respComp, data, false))
      else: h1AppendBody(c, c.respFraming, data)
    else: h1AppendBody(c, c.respFraming, data)
    flushConn(res)
    c = liveConn(res)   # flush may have closed on error
    if c == nil: return false
    if pendingOut(c) >= respHighWater:
      c.respBackedUp = true
      return false
    return true
  except Exception:
    return false

proc write*(res: Response, data: openArray[char]): bool {.discardable,
            raises: [].} =
  ## Append a body chunk to a streaming response and flush. Returns false once
  ## the unsent backlog reaches `respHighWater`, or once this response has kept the
  ## event loop busy for its share of the time (2 ms or so), however fast the client
  ## reads: the producer should then stop and wait for `onDrain`, and other
  ## connections get their turn meanwhile (#502). Safe no-op (returns false) on a
  ## dead connection.
  ## Loop-thread only (the handler, an async continuation, an `onDrain`
  ## callback): a call from a worker or a thread of your own is also a no-op
  ## returning false, so false is not exclusively backpressure. Use
  ## `req.isAlive` to tell a dead connection from a full backlog, and don't
  ## stream from off the loop thread at all. On an ended response (`res.ended`:
  ## finished, aborted, a peer-reset stream, an HTTP/2 or HTTP/3 HEAD) it is a
  ## no-op returning false on every protocol (#408; HTTP/2 and HTTP/3 used to
  ## report such a stream writable).
  ##
  ## A single chunk LARGER than `respHighWater` is accepted whole: `write` never
  ## writes a partial chunk and never refuses one, so the backlog can exceed the
  ## mark by up to one chunk. The backlog is judged by what is LEFT when the call
  ## returns, not by what the chunk added: by whether the stream's backlog or the
  ## connection write buffer is still at or above the mark at that point (#399). A
  ## fast peer can absorb a whole 1 MiB chunk inside the call -- on HTTP/2 with a
  ## wide peer window that is the usual outcome -- and the call returns true. When
  ## it does return false, `onDrain` fires once BOTH the stream backlog and the
  ## connection write buffer are back under the mark, on a later pass of the loop
  ## if they are already.
  ## Chunk size is therefore purely a memory / callback trade-off: bigger chunks
  ## retain more per stream and yield fewer drain callbacks, smaller chunks the
  ## reverse, and neither can stall the stream.
  ## `{.raises: [].}` (the body is contained) so it composes in strict-effect
  ## async bodies -- a producer's `if not res.write(chunk): await res.drained()`.
  if currentThreadId() != res.core.threadId: return false
  result = writeChunk(res, data, forFile = false)
  noteWrite(res, data.len)
  if result and res.turnSpent: result = false

proc answerDue*(res: Response): bool {.raises: [].} =
  ## Internal, for the adapters: the response has ended, or will without the
  ## handler, as it is a file that workers read. Loop thread only.
  res.ended

proc endedByApp(res: Response) =
  ## `finish` or `abort` of a response under way: no onDisconnect after it.
  let rs = reqState(res)
  if rs != nil and rs.responded: dropGone(res.core, rs[])

proc finishBody(res: Response, forFile: bool) {.raises: [], gcsafe.}

proc finish*(res: Response) {.raises: [].} =
  ## Terminate a streaming response: the chunked 0-chunk plus any `res.trailers`
  ## on HTTP/1.1, a final DATA then a trailing HEADERS section on HTTP/2 and
  ## HTTP/3, or a connection close for HTTP/1.0; then flush and resume the
  ## connection for the next request. Set trailers with `res.trailers` first.
  ## `{.raises: [].}` (contained) for async.
  ##
  ## A drain callback still pending (`onDrain`, or a coroutine parked in
  ## `await res.drained()` / `await res.write`) fires once, after the response
  ## is finished, on every protocol (#408), and sees it ended: `write` returns
  ## false, `drained()` completes on the next loop turn, `onDrain` is a no-op.
  ## So does the abort `finish` turns into when a declared Content-Length was
  ## missed.
  finishBody(res, forFile = false)

proc finishBody(res: Response, forFile: bool) =
  ## `finish`, also for sendFile, whose body only its last chunk ends.
  try:
    if currentThreadId() != res.core.threadId: return
    if not forFile and res.leftToFile: return
    res.endedByApp()
    # Pull any pending res.trailers (loop-thread only, so no lock needed).
    var trailers: seq[(string, string)]
    let tkey = reqKey(res.fd, res.gen, res.stream, res.serial)
    var pendingTrailers: ResponseHeaders     # fetch + remove in one probe
    if res.core.respTrailers.len > 0 and res.core.respTrailers.pop(tkey, pendingTrailers):
      for pair in pendingTrailers.pairs: trailers.add pair
    if res.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(res.core, res.fd, res.gen)
        if h3c != nil:
          when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
            let comp = h3RespComp(h3c, uint64(res.stream))
            if comp != nil:
              let z = compChunk(comp, "", true)
              if z.len > 0: discard h3StreamWrite(h3c, uint64(res.stream), z)
              h3SetRespComp(h3c, uint64(res.stream), nil, "")
          h3StreamFinish(h3c, uint64(res.stream), trailers)
          if over(res): dropEndedFields(res)
          flushConn(res)                      # as in sendHead
      return
    let c = liveConn(res)
    if c == nil: return
    if res.stream != 0:
      when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
        var st = h2Stream(c, res.stream)
        if st != nil and st.rs.respComp != nil:
          let z = compChunk(st.rs.respComp, "", true)
          if z.len > 0: discard h2StreamWrite(c, res.stream, z)
          # h2StreamWrite runs the scheduler, which may del OTHER streams on
          # completion and backshift the table, invalidating the captured `st`
          # (codec.nim: "valid until the streams table is next mutated"). Re-fetch
          # by sid before clearing the compressor, or skip it if the stream is
          # gone -- never write through the stale pointer (use-after-move).
          st = h2Stream(c, res.stream)
          if st != nil:
            st.rs.respComp = nil
            st.rs.respEnc = ""
      h2StreamFinish(c, res.stream, trailers)   # fires a parked drain (#408)
      if over(res): dropEndedFields(res)
      flushConn(res)
      return
    if not c.rs.respStreaming: return
    c.rs.respStreaming = false
    c.respBackedUp = false
    var drainCb = takeEndedDrain(c)   # fired once, below (#408)
    let framing = c.respFraming
    c.respFraming = rfNone
    when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
      if c.rs.respComp != nil:
        let z = compChunk(c.rs.respComp, "", true)   # trailer/finish
        if c.parser.httpMethod != HttpHead: h1AppendBody(c, framing, z)
        c.rs.respComp = nil
        c.rs.respEnc = ""
    if framing == rfChunked and c.parser.httpMethod != HttpHead:
      appendLastChunk(c.wbuf, trailers)
    # A length-delimited (Content-Length) stream that wrote fewer/more body bytes
    # than declared would desync the next keep-alive response (the peer reads the
    # missing bytes from the following response's head). Force close on a mismatch
    # rather than keep the connection alive with a wrong framing (#248). HEAD is
    # exempt (respContentLength stays -1; it writes no body by design).
    let short = c.respContentLength >= 0 and
                c.respBodyWritten != c.respContentLength
    if short: c.closeAfterFlush = true
    c.respContentLength = -1
    endH1(res.core, c, if short: RequestOutcome.Aborted   # as h2 and h3 reset it
                       else: RequestOutcome.Completed)
    # Close-delimited (HTTP/1.0, neither chunked nor Content-Length) must close;
    # chunked and Content-Length bodies keep the connection alive.
    # (After a half-close keepAlive is false only for the last request.)
    if not c.parser.keepAlive or framing == rfCloseDelimited:
      c.closeAfterFlush = true
    fireEndedDrain(res, drainCb)
    dropEndedFields(res)
    # kick resumes the paused pipeline when finish runs after the handler
    # returned (deferred); inline finish is a no-op here and the dispatch
    # return path resets and flushes.
    kickConn(res)
  except Exception:
    discard

proc armDrain(res: Response, rs: ptr RequestState) =
  ## Have what was registered on `rs` called (#403). The drain paths deliver a
  ## callback only to a response they know is waiting: h2ResumeProducers visits
  ## marked streams and h1's flushOut fires only with c.respBackedUp set. `write`
  ## sets either only with a false verdict, and there need not have been one. So
  ## mark the response the same way, so whichever drain event is still owed
  ## delivers it, and queue one loop pass (runDrainKicks) that fires it if the
  ## response is already fully drained, for when no event is owed at all.
  ## h3 needs no mark (its writable callback checks the backlog, not a flag), only
  ## the loop pass.
  if res.fd >= 0:
    let c = liveConn(res)
    if c != nil:
      if res.stream != 0: h2ArmDrain(c, res.stream)
      elif c.rs.respStreaming: c.respBackedUp = true
      # else runDrainKicks marks it, so that sendHead does not call it.
  queueDrainKick(res.core, rs, reqKey(res.fd, res.gen, res.stream, res.serial))

proc setDrain(res: Response, cb: proc(res: Response) {.gcsafe.}) =
  let captured = cb
  # The h3 reflush path cannot pass the handle words, so the callback closes
  # over the Response itself; the h1/h2 invocations pass words equal to
  # `held`'s, so one closure shape serves all three carriers.
  let held = res
  let rs = reqState(res)
  if rs == nil: return
  if rs.onRespDrain == nil: rs.onRespDrain = RespDrain()
  let replaced = move rs.onRespDrain.app     # freed last (as in dropGone)
  rs.onRespDrain.app = proc(core: ptr LoopCore, fd: int32, gen: uint32,
                            stream: uint32) {.gcsafe.} =
    forgetReported()
    try: captured(held)
    except Exception as e:
      let req = Request(core: held.core, fd: held.fd, gen: held.gen,
                        stream: held.stream, serial: held.serial)
      req.reportError(e)
      if not held.responded: req.failRequest()   # there is nothing to cut
      raise
  armDrain(res, rs)

proc onDrain*(res: Response, cb: proc(res: Response) {.gcsafe.}) =
  ## Register a one-shot callback fired (loop thread) once the streaming
  ## response's write backlog has drained, so the producer can resume writing.
  ## The rule per protocol: on HTTP/2, once both the stream backlog and the
  ## connection write buffer are under the mark (a socket drain or WINDOW_UPDATE
  ## moved bytes), or, with nothing queued at all, on the next loop pass; on
  ## HTTP/3 the same for the stream's unsent backlog, as the client acknowledges
  ## data; on HTTP/1.1 once the write buffer is empty. Register after a `write` that returned false (the usual
  ## pattern), or at any other time, before or after `sendHead` (#403).
  ##
  ## It never fires from inside this call, so a producer may re-register from
  ## its own callback without recursing; but it can fire synchronously inside a
  ## LATER `res.write` on the same response, whose flush runs the drain path. A
  ## producer that re-registers from its callback without writing is fired
  ## again on every loop pass while drained (effectively a setImmediate). Over
  ## HTTP/1.1, once the client has closed its side, one that writes nothing is called
  ## every 10 ms only, and after `writeTimeout` without output the request is ended. A
  ## later registration replaces an unfired one, but no `await res.drained()`.
  ##
  ## Ending the response fires one still pending, on every protocol (#408):
  ## `finish`, `abort`, the abort `finish` becomes on a body that missed its
  ## declared Content-Length, and a buffered `res.send` that answers a request
  ## whose callback was registered before any head (from another task, or the
  ## same handler; on HTTP/1.1 `bufferedAmount` counts an earlier pipelined
  ## response still queued, so a wait can park there) each detach the
  ## callback, end the response, then invoke it once, so the callback always
  ## runs AFTER the response is over. It sees `res.ended` true, `write`
  ## returning false (a no-op), `drained()` completing on the next loop turn,
  ## and a registration from inside it (or any later one) dropped as a no-op;
  ## the connection-close path later finds nothing to fire again. This is
  ## what resumes a coroutine parked in `await res.drained()` (or `await
  ## res.write`) when ANOTHER task ends the response; before, the callback
  ## was dropped and the coroutine stayed parked until the connection died.
  ## The rule is uniform, so a sync producer that registers and then ends the
  ## response itself is called back once more: a producer that stops on a
  ## false `write` (the documented pattern) or checks `res.ended` does nothing
  ## there. The same holds when the client
  ## goes away (connection close, or a peer reset of the stream).
  ##
  ## Loop-thread only to register, too: an off-thread registration is dropped
  ## silently, and a producer that then waits for the callback waits for good.
  ##
  ## Callbacks may end or write to other requests, whose callbacks then run inside
  ## this one, up to a fixed depth; past that they run once it has returned. So do not
  ## poll the async dispatcher (`waitFor`) in a callback until another was made.
  if currentThreadId() != res.core.threadId: return
  # An ended response has no drain left to report, and its state may already
  # be the next request's (h1 keep-alive): never store a callback on it (#408).
  if not ended(res): setDrain(res, cb)

proc addDrainWaiter*(res: Response, waiter: DrainWaiter) =
  ## Internal, for the adapters: resume `waiter` when an onDrain registered now would
  ## be called. It replaces neither that nor another waiter (#460).
  let rs = reqState(res)
  if rs == nil or ended(res): return
  if rs.onRespDrain == nil: rs.onRespDrain = RespDrain()
  # One that gave up, by a timeout, may come back for as long as nothing drains.
  rs.onRespDrain.waiters.keepItIf(it(resume = false))
  rs.onRespDrain.waiters.add waiter
  armDrain(res, rs)

proc runDrainKicks*(core: ptr LoopCore): int {.discardable, raises: [].} =
  ## The loop pass each `res.onDrain` registration is owed (LoopCore.drainKicks,
  ## #403): fire the callback if the response is ALREADY fully drained, and
  ## otherwise leave it to the drain event that is still coming (the
  ## registration marked the response for it). Called once per loop iteration
  ## by the event loop, outside any codec callback, so a fired producer may
  ## write freely. Exactly once: every firing site (this one, the h2 resume
  ## scan, h1's flushOut, h3's writable callback, finish/abort (#408), every
  ## teardown) clears the callback before invoking it, and a kick that finds it
  ## already gone -- fired, replaced, fired by finish/abort, or its stream or
  ## connection closed and recycled -- does nothing.
  ##
  ## A resumed producer gets a turn (beginTurn), and those the phase has no time for
  ## keep their place. Returns how many were resumed.
  if core.drainKicks.len == 0: return 0
  var kicks: seq[ReqKey]
  swap(kicks, core.drainKicks)        # a re-registration lands on the next pass
  let fires = core.drainFires
  core.beginPhase()
  for i, (fd, gen, stream, serial) in kicks:
    if i > 0 and core.phaseOver:
      core.drainKicks = kicks[i .. ^1] & core.drainKicks
      break
    core.beginTurn()
    template cut() =
      # A producer that raised must not stop the rest, and will not go on with its
      # response: cut that, or the client waits for the end of it.
      Response(core: core, fd: fd, gen: gen, stream: stream, serial: serial).abort()
    try:
      # The serial makes a kick queued by a finished h1 request resolve to nil
      # here rather than to the next request's state (#407).
      let rs = reqStateOf(core, fd, gen, stream, serial)
      if rs == nil: continue
      rs.drainKickQueued = false      # consumed: the next registration re-queues
      if rs.onRespDrain == nil: continue
      if fd < 0:
        when not defined(plainHttp):
          let h3c = h3ConnOf(core, fd, gen)
          if h3c == nil: continue
          let st = h3StreamPtr(h3c, uint64(stream))
          if st == nil or st.rs.onRespDrain == nil: continue
          # Bytes in no packet yet will be sent and acked, and that ack fires the
          # callback (backend.cbStreamWritable); none means drained.
          if h3StreamBacklog(h3c, uint64(stream)) > 0: continue
          if not core.callDrain(st.rs.onRespDrain, fd, gen, stream): cut()
        continue
      let c = conn(core, fd, gen)
      if c == nil: continue
      if stream != 0:
        # h2: fire only when fully drained (h2DrainKick); a backlog that still
        # holds bytes is the marked stream's next WINDOW_UPDATE or socket drain
        # to deliver, under the scan's own rule. Firing here on "under the mark"
        # busy-looped a flush-before-finish producer against a stalled peer.
        # The kick's scheduler pass runs under a flush hold, and its bytes are
        # flushed once; the flush is skipped when the pass emitted nothing, so
        # a stalled socket's EAGAIN drain path (which runs the scan) is not
        # re-entered by every kick.
        if c.h2 == nil: continue
        let before = pendingOut(c)
        holdFlush(c)
        var cb = h2DrainKick(c, stream)
        if releaseFlushHold(c) and pendingOut(c) > before:
          core.hooks.flushHook(core.loopPtr, fd, gen)
        if not core.callDrain(cb, fd, gen, stream): cut()
        continue
      # h1: drained means the write buffer is empty. With bytes still queued, of
      # an earlier response if this one has no head yet, mark the response so
      # that the write interest flushOut armed delivers it. A WebSocket's is left
      # to the teardown, as over HTTP/2.
      if c.ws != nil: continue
      if pendingOut(c) > 0:
        c.respBackedUp = true
        continue
      c.respBackedUp = false
      if c.peerHalfClosed and not core.inSlow:
        # One that registers itself again each time and writes nothing would keep the
        # thread busy for a client that may be gone. It may also be reading, so it is
        # called on, but slowly, until eventloop.leftOver ends the request.
        if c.stall.taken != c.rs.idleAt: c.rs.idleKicks = 0
        c.rs.idleAt = c.stall.taken
        inc c.rs.idleKicks
        if c.rs.idleKicks > maxCallDepth:
          core.noteSlow()
          core.slowKicks.add (fd, gen, stream, serial)
          c.rs.drainKickQueued = true
          continue
      if not core.callDrain(c.rs.onRespDrain, fd, gen, 0): cut()
    except Exception: cut()
  int(core.drainFires - fires)

proc bufferedAmount*(res: Response): int =
  ## Bytes queued for the streaming response but not yet written to the
  ## socket. Zero when idle or on a dead connection. Loop-thread only: zero
  ## from any other thread, since the write buffers are loop-owned (read them
  ## from the handler, an async continuation or an `onDrain` callback).
  if currentThreadId() != res.core.threadId: return 0
  if res.fd < 0:
    when not defined(plainHttp):
      let h3c = h3ConnOf(res.core, res.fd, res.gen)
      if h3c != nil:
        return h3StreamBacklog(h3c, uint64(res.stream))
    return 0
  let c = liveConn(res)
  if c == nil: return 0
  if res.stream != 0:
    let st = h2Stream(c, res.stream)
    if st == nil: return 0
    # Both limits `write` backpressures on: this stream's send-window backlog
    # and the shared connection write buffer. Without pendingOut, a stream
    # parked on the connection cap (backlog 0) would report 0 and `drained()`
    # would resume the producer at once, defeating the connection-level cap.
    return max(st.pendingBody.len - st.pendingPos, pendingOut(c))
  pendingOut(c)

proc setPriority*(res: Response, urgency: range[0..7], incremental = false)
    {.raises: [].} =
  ## RFC 9218: override this response's scheduling priority (HTTP/2), taking
  ## precedence over the client's Priority signal. Lower `urgency` is served
  ## first; `incremental = true` interleaves this stream round-robin with peers
  ## at the same urgency, false (default) delivers it sequentially. No-op over
  ## HTTP/1.1 (single stream) and HTTP/3 (nghttp3 owns its own scheduling).
  ## Loop-thread only; call before or while streaming the response.
  if currentThreadId() != res.core.threadId: return
  if res.fd < 0: return                       # h3: handled by the ngtcp2 backend
  let c = liveConn(res)
  if c != nil and res.stream != 0:
    h2SetPriority(c, res.stream, uint8(urgency), incremental)

proc abort*(res: Response) {.raises: [].} =
  ## Abort a streamed response mid-body *without* a clean terminator, so the
  ## client can tell the transfer was cut short rather than completed: HTTP/1.1
  ## closes the connection before the final chunk; HTTP/2 and HTTP/3 reset the
  ## stream with an internal error. Use this instead of `finish` when the body
  ## cannot be completed (an error partway through). A `sendFile` counts from the
  ## call on: aborted before its head was sent, it leaves the client without an
  ## answer. No-op before a response was started, and after a complete one.
  ##
  ## It does not wait for a client that is behind: output it has not made room for
  ## is dropped, on HTTP/1.1 too, so this also frees what a slow client holds.
  ##
  ## `{.raises: [].}` (contained) so it composes in strict-effect async bodies.
  ##
  ## As with `finish`, a drain callback still pending fires once after the
  ## response is torn down (#408), so a coroutine another task left parked in
  ## `await res.drained()` resumes and finds `write` returning false.
  try:
    if currentThreadId() != res.core.threadId: return
    res.endedByApp()
    let rs = reqState(res)
    if rs != nil and rs[].fileDue: dropGone(res.core, rs[])
    if res.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(res.core, res.fd, res.gen)
        if h3c != nil:
          h3StreamAbort(h3c, uint64(res.stream))   # fires a parked drain
          if over(res): dropEndedFields(res)
          flushConn(res)                      # the reset, as in sendHead
      return
    let c = liveConn(res)
    if c == nil: return
    if res.stream != 0:
      h2StreamAbort(c, res.stream)                 # fires a parked drain
      if over(res): dropEndedFields(res)
      flushConn(res)
      return
    if not (c.rs.respStreaming or c.rs.fileDue): return
    c.rs.responded = true
    c.rs.respStreaming = false
    c.respBackedUp = false
    var drainCb = takeEndedDrain(c)   # fired once, below (#408)
    # No terminating chunk: closing mid-stream is the truncation signal. (For a
    # close-delimited HTTP/1.0 body there is no in-band signal; close is all we
    # have.)
    c.closeAfterFlush = true
    c.cutShort = true
    endH1(res.core, c, RequestOutcome.Aborted)
    fireEndedDrain(res, drainCb)
    dropEndedFields(res)
    kickConn(res)
  except Exception:
    discard

macro notesJumps*(left, handled, body: untyped): untyped =
  ## Internal, for `runBlock`: `body`, with `left` set right before each `return`,
  ## `break` and `continue` that leaves it, and `handled` to the exception that is
  ## being handled there. Not before one that only may leave it: an unlabelled `break`
  ## in the block of some other template, which can be a loop.
  let flag = left                      # `walk` cannot capture a parameter
  let note = newStmtList(newAssignment(left, ident"true"),
                         newAssignment(handled, newCall(bindSym"getCurrentException")))
  proc walk(n: NimNode, inLoop, inBlock, inCall: bool, labels: seq[string]): NimNode =
    var (inLoop, inBlock, inCall, labels) = (inLoop, inBlock, inCall, labels)
    case n.kind
    of RoutineNodes: return n          # what returns there is another proc
    of nnkReturnStmt:
      result = newStmtList()
      if n[0].kind in {nnkEmpty, nnkIdent, nnkSym} + nnkLiterals:
        result.add copyNimTree(note), n
      else:                            # the value may raise, and is no part of the jump
        let value = if n[0].kind == nnkAsgn: n[0]        # the compiler was here
                    else: newAssignment(ident"result", n[0])
        result.add value, copyNimTree(note), newTree(nnkReturnStmt, newEmptyNode())
      return
    of nnkBreakStmt, nnkContinueStmt:
      let stays =
        if n[0].kind != nnkEmpty: $n[0] in labels
        else: inLoop or inCall or (inBlock and n.kind == nnkBreakStmt)
      return if stays: n else: newStmtList(copyNimTree(note), n)
    of nnkForStmt, nnkWhileStmt: inLoop = true
    of nnkBlockStmt, nnkBlockExpr:
      inBlock = true
      if n[0].kind != nnkEmpty: labels.add $n[0]
    of nnkCallKinds: inCall = true
    else: discard
    result = n
    for i in 0 ..< n.len: result[i] = walk(n[i], inLoop, inBlock, inCall, labels)
    if n.kind in {nnkFinally, nnkDefer}:
      # It runs after the jump, and may raise yet.
      let was = genSym(nskLet, "was")
      result[0] = newStmtList(newLetStmt(was, flag), newAssignment(flag, ident"false"),
                              result[0], newAssignment(flag, was))
  walk(body, false, false, false, @[])

template runBlock*(body, finished, raised: untyped) =
  ## Internal: `body`, then `finished`, also if it is left by a `return`, `break` or
  ## `continue`, or `raised` if an exception leaves it. Not an `except`, whose raise
  ## would tell the compiler that any exception can come out of the caller, which
  ## chronos refuses. `finally` knows only the current exception, and that can be one
  ## that code around the block, or in it, is handling: with that, only a jump that is
  ## noted is one. Another, hidden in a template, counts as raised, so that a failure
  ## never looks like a success.
  let outer = getCurrentException()
  var left, atEnd = false
  var handled = outer
  # `atEnd = true` is unreachable when `body` ends in a `return`: silence that.
  {.push warning[UnreachableCode]: off.}
  try:
    notesJumps(left, handled, body)
    atEnd = true
  finally:
    let current = getCurrentException()
    if atEnd or current == nil or (left and current in [outer, handled]): finished
    else: raised
  {.pop.}

template stream*(res: Response, code: HttpCode, contentType: string,
                 headers: openArray[(string, string)], body: untyped) =
  ## Block form of a streamed response: send the head, run `body`, then
  ## `finish()` on clean exit, a `return` too -- or `abort()` if `body` raises, so
  ## the client sees an incomplete transfer rather than a well-formed truncation (the
  ## exception propagates). The body emits chunks with `res.write(chunk)`
  ## (sync, returns false under backpressure) or, in an `{.async.}` handler with
  ## an async adapter, `await res.write(chunk)` (write + await the drain):
  ##
  ##     res.stream(Http200, "text/csv", @[("X-K", "v")]):
  ##       for row in rows: await res.write(row)
  ##
  ## Shorthands drop trailing args: `res.stream(code, ct): ...`,
  ## `res.stream(ct): ...`, and `res.stream(): ...` (defaults to 200 +
  ## application/octet-stream -- pass a text/* content-type to enable
  ## compression).
  sendHead(res, code, contentType, headers)
  runBlock(body, finish(res), abort(res))

template stream*(res: Response, code: HttpCode, contentType: string,
                 body: untyped) =
  res.stream(code, contentType, [], body)

template stream*(res: Response, contentType: string, body: untyped) =
  res.stream(Http200, contentType, [], body)

template stream*(res: Response, body: untyped) =
  res.stream(Http200, "application/octet-stream", [], body)

proc failRequest*(req: Request) =
  ## Internal: application code raised while it served `req`. Answer 500, or cut
  ## the streamed response already in progress, which nobody will finish (#456); a
  ## response already complete stands. One raised after `acceptWebSocket` leaves a
  ## WebSocket that nobody will close, so it ends as after a raise in one of its
  ## callbacks (#455). Loop thread only.
  if req.ownsConnection:
    let ws = WebSocket(core: req.core, fd: req.fd, gen: req.gen, stream: req.stream)
    if ws.isAlive: ws.close(1011)
  let res = response(req)
  if res.leftToFile: return
  if res.responded: res.abort()
  else: res.send(Http500, "500 Internal Server Error")

template stream*(req: Request, chunk, last, body: untyped) =
  ## Consume a streaming request body: `body` runs on the loop thread for each
  ## chunk as it arrives, with `chunk: openArray[char]` and `last: bool` in
  ## scope. The inbound mirror of `res.stream` (which produces a body; this
  ## consumes one). Sugar over `req.onBody`; use in a handler dispatched for a
  ## streaming route.
  ##
  ## If `body` raises, a Defect too, the request is answered `500`, like any handler
  ## that raises, or a streamed response already in progress is aborted (mirroring
  ## `res.stream`). Either way `body` does not run again: the rest of the upload
  ## is discarded, and there is no `last` call, so release what the block holds
  ## before letting an exception out of it.
  ##
  ## `last` also comes, once, when the client disconnects or resets partway, so
  ## check `req.bodyComplete` before treating the upload as done:
  ##
  ##   req.stream(chunk, last):
  ##     sink.write(chunk)
  ##     if last:
  ##       if req.bodyComplete: res.send(Http200, "stored\n")
  ##       else: sink.discard()
  req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} = body)

# --- the client going away (#431) ---------------------------------------------

proc answered(req: Request, rs: ptr RequestState): bool =
  ## The application has ended its response, or made it a WebSocket.
  if not rs.responded: return false
  if req.stream != 0 and req.fd >= 0:
    let c = liveConn(req)
    c == nil or h2Stream(c, req.stream).respPhase != rpStreaming
  else: not rs.respStreaming

proc onDisconnect*(req: Request, cb: proc(req: Request) {.gcsafe.}) {.raises: [].} =
  ## Run `cb` on the loop thread, once, if this request is over before the
  ## application answered it in full: the client disconnected or reset the
  ## stream, or the server gave up on it (a timeout, the end of the shutdown
  ## grace). For work that would otherwise go on for nobody: cancel a query,
  ## leave a subscriber list.
  ##
  ##   req.onDisconnect(proc(req: Request) {.gcsafe.} =
  ##     jobs.cancel(id)
  ##     res.send(Http503))
  ##
  ## It does not run once the application has ended the request itself, by a
  ## `send`, `finish`, `abort` or an exception, even if the client leaves with
  ## bytes of the response unsent; `config.onComplete` tells that. A `sendFile`
  ## under way still counts as unanswered. An accepted WebSocket ends it too: use
  ## `ws.onClose`.
  ##
  ## Any number of callbacks may be registered; they run in order, before
  ## `config.onComplete` hears of the request. None runs inside this call or
  ## inside another of the application's: each is called from the event loop, at
  ## the end of its current pass. If the client had already left, `cb` runs then
  ## too. On a request already answered it never runs. Its exceptions go to
  ## `config.onError`.
  ##
  ## On HTTP/1.1 a client that closes only its sending side looks the same as one
  ## that left, so `cb` runs for it as well. The response can still be sent, and
  ## such a client receives it. Until it is, the connection stays open, also for a
  ## client that did leave: end the request, in `cb` or soon after. If nothing of the
  ## request is at work any more, `writeTimeout` ends it.
  ##
  ## Loop thread only, asserted: in a `blocking:` body it fails. Register before
  ## the block; `cb` can run while the body does.
  assert currentThreadId() == req.core.threadId,
    "onDisconnect is loop-thread only; register it before the blocking: body"
  if currentThreadId() != req.core.threadId: return
  let user = cb
  let call = proc () {.gcsafe.} =
    forgetReported()
    try: user(req)
    except Exception as e: req.reportError(e)
  try:
    let rs = reqState(req)
    # An h3 stream the server has reset is still there until the client is done
    # with it; its life is over.
    var left = (rs == nil or rs.life == nil) and
               reqKey(req.fd, req.gen, req.stream, req.serial) in req.core.clientLefts
    if rs != nil and not left:
      if req.answered(rs): return
      if req.fd < 0: left = req.core.h3slots[h3SlotOf(req.fd)].closeReq
      else:
        let c = liveConn(req)
        left = c.closeRequested or (req.stream == 0 and c.peerHalfClosed)
    if left: req.core.events.add RequestLife(onGone: @[call])
    elif rs != nil:
      if rs.life == nil: rs.life = RequestLife()
      rs.life.onGone.add call
  except CatchableError: discard     # the lookups only raise on what was just checked

# --- Server-Sent Events (text/event-stream) ---------------------------------

type
  SseStream* = object
    ## A live Server-Sent Events response. Created by `res.sse(...)`, which
    ## sends the SSE headers; push events with `send`, keep idle connections
    ## warm with `comment`, end with `close`. Wraps a streaming `Response`, so
    ## HTTP/1.1 uses chunked framing and HTTP/2/3 a streamed body, with the
    ## same backpressure surface (`bufferedAmount` / `onDrain`).
    res: Response

proc response*(s: SseStream): Response = s.res
  ## The underlying streaming response (e.g. for `await s.response.drained()`).

proc sseSanitize(s: string): string =
  ## SSE field values are single-line; drop CR/LF so a value can't inject a
  ## second field or terminate the event early. NUL goes with them for the
  ## field values this is applied to (`id`, `event`, a comment), not for
  ## `data`, where a client just appends it. The WHATWG EventSource rules make a client
  ## that sees U+0000 anywhere in an `id` value *ignore the whole field* rather
  ## than reject the byte, so emitting it verbatim left `Last-Event-ID` stuck at
  ## whatever the previous event set, and the resume after a reconnect replayed
  ## or skipped events with nothing on either side to show why (#265).
  s.multiReplace(("\r", ""), ("\n", ""), ("\0", ""))

proc sse*(res: Response, headers: openArray[(string, string)] = [],
          retry = 0): SseStream {.raises: [].} =
  ## Begin a Server-Sent Events stream: sends `200 text/event-stream` with
  ## `Cache-Control: no-cache, no-transform` and `X-Accel-Buffering: no` (so
  ## intermediary proxies don't buffer the stream), then returns a handle to
  ## push events. Loop-thread only. Send heartbeats (`comment`): over HTTP/1.1 a
  ## client that closed normally is only noticed at the next write. `retry > 0`
  ## emits an initial `retry:` field setting the client's reconnection delay (ms).
  var h = @[("Cache-Control", "no-cache, no-transform"),
            ("X-Accel-Buffering", "no")]
  for kv in headers: h.add kv
  res.sendHead(Http200, "text/event-stream", h)
  result = SseStream(res: res)
  if retry > 0:
    discard res.write("retry: " & $retry & "\n\n")

proc send*(s: SseStream, data: string, event = "", id = "",
           retry = 0): bool {.discardable, raises: [].} =
  ## Push one SSE event and flush. `data` may span multiple lines; each is
  ## emitted as its own `data:` field per the spec. `event` sets the type
  ## (client default "message"), `id` sets the client's `Last-Event-ID` (echoed
  ## as the request header on reconnect), `retry` (ms) overrides the delay.
  ## Returns false when the write backlog is full (see `bufferedAmount` /
  ## `onDrain`); the producer should pause. A dead connection returns false.
  ##
  ## `id` and `event` are single-line field values, so CR, LF and NUL are
  ## removed from both before they go on the wire (a comment's text too): the
  ## format has no escape for any of them, and a client that finds a NUL in an
  ## `id` ignores the field outright instead of resuming from it. So an `id`
  ## does not round-trip byte for byte (`"abc\0def"` comes back as
  ## `req.lastEventId == "abcdef"`); encode it (base64, or JSON) when it must.
  ## `data` is not stripped: a NUL there is payload to a client. It should be valid
  ## UTF-8, which is not checked: a client reads U+FFFD in place of invalid bytes.
  ## An `id` that
  ## sanitizes to empty is not sent at all, because an empty `id:` field means
  ## "reset Last-Event-ID" to a client, which is not what a caller passing
  ## `"\r\n"` or `"\0"` asked for. The default `id = ""` is "no id field", so
  ## that reset is deliberately not expressible through this API: nothing here
  ## sends a bare `id:`.
  ##
  ## An empty `data` still dispatches on the client. It goes on the wire as two
  ## empty `data:` fields rather than one: a client appends an LF to its data
  ## buffer per `data:` field and strips a single trailing LF before dispatch,
  ## so one empty field leaves the buffer empty and the WHATWG EventSource
  ## dispatch step then discards the event without firing any listener. Two
  ## fields leave `"\n"`, so `s.send("", event = "ping")` reaches the client's
  ## `ping` listener with `event.data == "\n"`.
  ##
  ## Line breaks in `data` belong to the wire format, not to the payload: a
  ## CRLF, an LF or a bare CR ends a `data:` field, and the client rebuilds
  ## every one of them as a single LF. The format has no escape for a literal
  ## CR, so `send("a\r\nb")` is delivered as `"a\nb"`. Encode the payload
  ## (base64, or JSON, which escapes a CR) when it has to survive byte for byte.
  ##
  ## Loop-thread only, like the rest of the streaming surface: push events from
  ## the handler, an async continuation, an `onDrain` callback or a loop timer,
  ## never from a `blocking:` worker or a thread of your own. An off-thread call
  ## is a no-op that returns false, which a producer reads as backpressure and
  ## waits out for good, so it asserts instead (compiled out under
  ## `--assertions:off` / `-d:danger`, where it is the silent no-op `res.write`
  ## is). Hand the payload to the loop thread and send it there: `s.loop.post`.
  assert currentThreadId() == s.res.core.threadId,
    "SseStream.send is loop-thread only; a worker cannot push events " &
    "(send it from its own loop: s.loop.post(data, task))"
  var f = ""
  if id.len > 0:
    # A sanitized id can come back empty ("\r\n", "\0", any mix of the three
    # characters the wire format drops). `id: ` with an empty value is not "no
    # id" to a client, it is the field that *resets* Last-Event-ID, so emitting
    # it would clear a resume point purely because of characters that never
    # reached the wire. Skip the field instead and leave the client's buffer
    # alone (#265).
    let sid = sseSanitize(id)
    if sid.len > 0: f.add "id: " & sid & "\n"
  if event.len > 0:
    # Same for the type: an empty `event:` leaves the client's event-type buffer
    # empty, which dispatches as the default "message" anyway, so a name that
    # sanitizes away is a field not worth putting on the wire.
    let sev = sseSanitize(event)
    if sev.len > 0: f.add "event: " & sev & "\n"
  if retry > 0:     f.add "retry: " & $retry & "\n"
  if data.len == 0:
    # Two empty fields, deliberately: see the docstring. One field ("data:\n")
    # is a dispatch-less event, which makes a payload-free notification
    # ("ping", "reload", a typed poke) silently do nothing.
    f.add "data:\ndata:\n"
  else:
    # Split on the three terminators the SSE grammar defines (CRLF, LF, CR)
    # explicitly rather than inheriting splitLines' idea of a line break: the
    # set is part of the wire format here, so it is spelled out. A CR is a
    # terminator, never payload, which is the limitation the docstring names.
    var i = 0
    while true:
      var j = i
      while j < data.len and data[j] != '\n' and data[j] != '\r': inc j
      f.add "data: "
      f.add data[i ..< j]
      f.add '\n'
      if j >= data.len: break
      i = if data[j] == '\r' and j + 1 < data.len and data[j + 1] == '\n': j + 2
          else: j + 1
  f.add "\n"                               # blank line terminates the event
  s.res.write(f)

proc comment*(s: SseStream, text = ""): bool {.discardable, raises: [].} =
  ## Emit a comment line (`: text`). Clients ignore it; use it as a heartbeat
  ## to keep idle connections and proxies from timing out. `s.comment()` is a
  ## bare `:` ping. `text` is sanitized like a field value (CR, LF and NUL are
  ## removed), so a comment cannot inject a field or end the event early.
  ## Loop-thread only and asserts off-thread, exactly like `send`: a heartbeat
  ## that silently returns false stops keeping anything warm, and the connection
  ## then dies on the idle timeout.
  assert currentThreadId() == s.res.core.threadId,
    "SseStream.comment is loop-thread only; a worker cannot send a heartbeat " &
    "(schedule it on the loop thread instead)"
  s.res.write(": " & sseSanitize(text) & "\n\n")

proc loop*(s: SseStream): LoopHandle {.inline.} = s.res.loop
  ## The event loop that owns this stream. Any other thread sends on it with
  ## `post`.

proc bufferedAmount*(s: SseStream): int = s.res.bufferedAmount
  ## Bytes queued for the SSE stream but not yet written to the socket.
  ## Loop-thread only: zero from any other thread.

proc onDisconnect*(s: SseStream, cb: proc(s: SseStream) {.gcsafe.}) {.raises: [].} =
  ## `req.onDisconnect` for an SSE stream: run `cb` once if the client goes away
  ## before the stream is closed, to stop producing and unsubscribe. No write is
  ## needed to find out, unlike with `s.alive` on HTTP/1.1.
  ##
  ##   let s = res.sse()
  ##   hub.subscribe(id, s)
  ##   s.onDisconnect(proc(s: SseStream) {.gcsafe.} =
  ##     hub.unsubscribe(id)
  ##     s.close())                    # or an HTTP/1.1 connection stays open
  let captured = cb
  Request(core: s.res.core, fd: s.res.fd, gen: s.res.gen, stream: s.res.stream,
          serial: s.res.serial).onDisconnect(proc(req: Request) {.gcsafe.} =
    captured(s))

proc onDrain*(s: SseStream, cb: proc(s: SseStream) {.gcsafe.}) =
  ## Fire `cb` (loop thread) when a backed-up SSE stream's write backlog
  ## empties, so the producer can resume. Loop-thread only to register, too:
  ## an off-thread registration is dropped silently.
  let captured = cb
  s.res.onDrain(proc(r: Response) {.gcsafe.} = captured(SseStream(res: r)))

proc alive*(s: SseStream): bool =
  ## False once the client disconnects; the producer loop should stop. Use this
  ## rather than `send` returning false, which is ambiguous (backpressure *or*
  ## a dead connection). Loop-thread only: false from any other thread,
  ## including a `blocking:` body, where `request(res)` carries the worker
  ## task's snapshot and `isAlive` would report the pinned connection as live
  ## even after the client went away (#413).
  if currentThreadId() != s.res.core.threadId: return false
  s.res.request.isAlive

proc close*(s: SseStream) {.raises: [].} = s.res.finish()
  ## End the SSE stream cleanly and resume the connection.

proc abort*(s: SseStream) {.raises: [].} = s.res.abort()
  ## Cut the SSE stream short (truncation signal), for an error mid-stream or a
  ## client too far behind: what it has not taken is dropped.

proc lastEventId*(req: Request): string = req.header("last-event-id")
  ## The `Last-Event-ID` the client echoes when reconnecting an SSE stream (the
  ## `id:` of the last event it saw). Empty on first connect; use it to resume.

template withSseScope(res: Response, s, sseHeaders, sseRetry, body: untyped) =
  ## Internal: the scoped-resource expansion `withSse` produces, with the
  ## `res.sse` arguments already resolved. Kept a template rather than inlined
  ## into the macro's result so `sse`, `close` and `abort` bind here, at
  ## definition scope, instead of wherever the block is written.
  block:
    var s = res.sse(sseHeaders, sseRetry)
    runBlock(body, s.close(), s.abort())

macro withSse*(res: Response, args: varargs[untyped]): untyped =
  ## Block form for a finite stream: opens an SSE stream bound to `s`, runs
  ## `body`, then closes it, after a `return` too (aborting on exception, like
  ## `res.stream`). Named
  ## `withSse` (not `sse`) to avoid clashing with the `res.sse(...)` handle
  ## constructor, following the `withLock`/`withFile` scoped-resource idiom.
  ##
  ##   res.withSse(s):
  ##     for row in report: s.send(row.toJson, event = "row", id = $row.id)
  ##
  ## `res.sse`'s arguments pass through, by name, so the block form is not a
  ## worse-equipped `res.sse`:
  ##
  ##   res.withSse(s, retry = 3000):                       # reconnect delay
  ##     ...
  ##   res.withSse(s, headers = [("X-Stream", "report")], retry = 3000):
  ##     ...
  ##
  ## A macro rather than a template because Nim binds a trailing block to the
  ## last parameter positionally: with `headers`/`retry` as defaulted template
  ## parameters, `res.withSse(s): body` would hand the block to `headers`.
  if args.len < 2:
    error("withSse needs a stream name and a body: `res.withSse(s): ...`", res)
  let sName = args[0]
  let body = args[^1]
  var hdrs = newNimNode(nnkBracket)      # matches res.sse's `headers = []`
  var retry = newLit(0)
  for i in 1 ..< args.len - 1:
    let a = args[i]
    if a.kind != nnkExprEqExpr:
      error("withSse: pass res.sse's arguments by name, e.g. " &
            "`res.withSse(s, retry = 3000): ...`", a)
    case $a[0]
    of "headers": hdrs = a[1]
    of "retry":   retry = a[1]
    else:
      error("withSse: unknown argument `" & $a[0] &
            "`; res.sse takes `headers` and `retry`", a)
  # bindSym so the expansion reaches withSseScope, which stays off the public
  # API (the same shape as the `blocking` macro's dispatch helpers).
  newCall(bindSym"withSseScope", res, sName, hdrs, retry, body)

# --- blocking dispatch ------------------------------------------------------

type
  BlockingProc* = proc (req: Request, res: Response) {.nimcall, gcsafe.}
    ## A `blocking:` body. Must be capture-free (nimcall): closures cannot
    ## cross threads under ORC. Request data is read through `req`, which
    ## stays valid (the connection is pinned) until the body sends.

proc snapshotRequest(req: Request, body = true): ReqSnapshot =
  ## Capture everything a handler reads, on the loop thread, so a blocking:
  ## worker reads this value copy instead of live loop memory (IMP2 / C3). Uses
  ## the live accessors (safe here -- called on the loop thread, req.snap == nil).
  ## Without `body` it leaves that out.
  result.present = true
  result.httpMethod = req.method
  result.target = req.path
  result.remoteAddr = req.remoteAddress
  result.secure = req.isSecure
  when not defined(plainHttp):
    result.clientCertDer = tlscodec.peerCertDer(req.clientSsl)
  result.bodyComplete = req.bodyComplete
  if req.core.config.tracksRequests:
    result.route = req.knownRoute
    result.protocol = req.protocol
  if body: result.body = req.body
  result.params = req.params
  result.headers = req.allHeaders
  if req.core.respHeaders.len > 0:
    result.respHeaders = req.core.respHeaders.getOrDefault(
      reqKey(req.fd, req.gen, req.stream, req.serial)).s
  # Trailers, if any arrived before dispatch (buffered requests have them all).
  for (n, v) in req.trailers: result.trailers.add (n, v)

template takeStream(kept: KeptRequest, req: Request, carrier, st: untyped) =
  ## snapshotRequest of an HTTP/2 or HTTP/3 stream that ends, for `keepRequest`: what
  ## it holds is moved rather than copied. Every request answered from inside its
  ## handler comes through here, so its stream is looked up once and not for each
  ## field (#478). The body only if the response is whole.
  kept.snap.present = true
  kept.snap.remoteAddr = carrier.remoteAddr
  # As req.bodyComplete, which would look the stream up again.
  kept.snap.bodyComplete = st.rs.bodyEnded and not st.rs.bodySplit and
    not (endingSink and
         endingSinkKey == reqKey(req.fd, req.gen, req.stream, req.serial))
  # Before the header fields go, which the proxy's are among.
  kept.snap.secure = if req.core.config.trustedProxies.len > 0: req.isSecure
                     else: req.fd < 0 or carrier.ssl != nil
  when not defined(plainHttp):
    if carrier.ssl != nil:
      kept.snap.clientCertDer = tlscodec.peerCertDer(carrier.ssl)
  if req.core.config.tracksRequests:
    kept.snap.route = st.rs.route
    kept.snap.protocol = req.protocol
  kept.headDue = true
  kept.snap.headers = move st.headers
  kept.snap.trailers = move st.trailers
  kept.snap.params = move st.rs.pathParams
  if not kept.left: kept.snap.body = move st.body

proc bytesHeld(s: string): int {.inline.} =
  if s.capacity > 0: s.capacity + 32 else: 0      # and the allocator's part

proc bytesHeld(fields: seq[(string, string)]): int =
  result = fields.capacity * sizeof((string, string))
  for (n, v) in fields: result += n.bytesHeld + v.bytesHeld

proc bytesHeld(snap: ReqSnapshot): int =
  ## What it really takes. Many short fields come to a multiple of their characters.
  sizeof(ReqSnapshot) + 128 + snap.headers.bytesHeld + snap.trailers.bytesHeld +
    snap.respHeaders.bytesHeld + snap.params.bytesHeld + snap.body.bytesHeld +
    snap.target.bytesHeld + snap.remoteAddr.bytesHeld +
    snap.clientCertDer.bytesHeld + snap.route.bytesHeld

keptCost = proc (entry: KeptEntry): int {.nimcall, gcsafe, raises: [].} =
  # With the target, if that is yet to be copied out of the header fields.
  if KeptRequest(entry).headDue: KeptRequest(entry).takeHead()
  KeptRequest(entry).snap.bytesHeld

keepRequest = proc (core: ptr LoopCore, key: ReqKey) {.nimcall, gcsafe,
                                                       raises: [].} =
  ## The body goes along if the response is complete. One that a client gives up on,
  ## before the response or in the middle of it, is not kept for it, or a peer could
  ## pile up bodies by leaving again and again. How much is kept at all: `putKept`.
  let req = Request(core: core, fd: key[0], gen: key[1], stream: key[2],
                    serial: key[3])
  template left(answered: bool): bool =
    not answered or (core.clientLefts.len > 0 and key in core.clientLefts)
  let kept = KeptRequest()
  try:
    if req.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(core, req.fd, req.gen)
        let st = if h3c != nil: h3StreamPtr(h3c, uint64(req.stream)) else: nil
        if st == nil: return
        kept.left = left(st.rs.responded and not st.rs.respStreaming)
        kept.takeStream(req, h3c, st)
    else:
      let c = liveConn(req)
      if c == nil: return
      if req.stream != 0:
        let st = h2Stream(c, req.stream)
        if st == nil: return
        kept.left = left(st.rs.responded and st.respPhase != rpStreaming)
        kept.takeStream(req, c, st)
      else:
        kept.left = left(c.rs.responded and not c.rs.respStreaming)
        kept.snap = snapshotRequest(req, body = not kept.left)
    core.putKept(key, kept)
  except Exception: discard

dropBody = proc (core: ptr LoopCore, key: ReqKey): bool {.nimcall, gcsafe,
                                                           raises: [].} =
  ## A file that a worker sends is a whole response too: its handler can add nothing.
  let req = Request(core: core, fd: key[0], gen: key[1], stream: key[2],
                    serial: key[3])
  template drop(st, streaming: untyped) =
    result = st.rs.fileAnswer or (st.rs.responded and not streaming)
    if result:
      st.body = ""
      st.rs.jsonCached = false
      st.rs.cachedJson = nil
  try:
    if req.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(core, req.fd, req.gen)
        let st = if h3c != nil: h3StreamPtr(h3c, uint64(req.stream)) else: nil
        if st != nil: drop(st, st.rs.respStreaming)
    else:
      let c = liveConn(req)
      let st = if c != nil: h2Stream(c, req.stream) else: nil
      if st != nil: drop(st, st.respPhase == rpStreaming)
  except Exception: discard

type PoolSaturatedError* = object of CatchableError
  ## Raised by an awaitable `req.blocking(...)` when the worker pool is saturated
  ## (its queue is at `maxBlockingQueue`), so the caller can fail fast instead of
  ## queuing without bound. The synchronous `blocking:` template answers 503
  ## directly rather than raising.

type RequestGoneError* = object of CatchableError
  ## Fails an awaitable `req.blocking(...)` whose body did not run because the
  ## request is over (#433). `answered` says which way: false when the client
  ## went away first (it disconnected, or reset its HTTP/2 or HTTP/3 stream),
  ## true when the response was already complete (or left to `res.sendFile`),
  ## whatever its size, however much of it is still being written, and even if the
  ## client leaves before the rest is out. Uncaught it unwinds the handler
  ## (running each `finally`) and sends nothing; with `answered` it is also
  ## logged, since work the handler meant to do was dropped.
  ##
  ## An awaited `res.write(...)` or `res.drained()` (`s.drained()`) fails with it
  ## too, always with `answered` false, once the client has left a response that
  ## was still open: that ends a producer, which would otherwise go through its
  ## whole source for nobody (#479).
  ##
  ## Do not retry on it: a request that is over stays over, so every further
  ## call raises it again.
  answered*: bool

const
  clientLeftMsg* = "the client left before this req.blocking, so its body " &
    "was not run"
  answeredMsg* = "the response was already complete at this req.blocking, so " &
    "its body was not run: do worker work before answering, or run it on a " &
    "thread of your own"
  cutOffMsg* = "the client left before the response was complete"
    ## RequestGoneError's messages. Internal: the adapters' failure log
    ## recognises a detached task's error by them.

type BlockingDefectError* = object of CatchableError
  ## Fails an awaitable `req.blocking(...)` whose body raised a `Defect` (an
  ## assertion, an `IndexDefect`; catchable under the default `--panics:off`).
  ## The awaiting future can only fail with a `CatchableError`, so the Defect
  ## is carried by name and message (`"AssertionDefect: ..."`), then a
  ## `Stack trace:` line and the trace (a full trace on a debug build, the
  ## raise site only with stack traces off), so it can be located. Left
  ## uncaught in the handler, it surfaces as a 500 like any other handler
  ## exception (#416).

proc emitPoolSaturated(req: Request) =
  ## Load shedding: answer 503 on the loop thread for a `blocking:` dispatch the
  ## saturated pool refused, without pinning or running any body.
  const body = "503 Service Unavailable"
  const hdrs = [("Retry-After", "1")]
  # Through applyOnLoop, as a buffered send would: a `sendFile` from a task the
  # handler detached reaches this after the handler's completion kick, and a
  # bare applyResponse only filled the write buffer, so the 503 left with the
  # client's next request, which was never answered (#412).
  let res = response(req)
  if not res.cutStreamed(tell = false):
    applyOnLoop(res, 503, "text/plain", hdrs, body)

proc undoPin(req: Request, k: PinKind) =
  ## Release a pin taken on this loop thread for a dispatch the pool then refused
  ## (no worker touched it, so this is race-free). `k` must be the kind the
  ## refused dispatch acquired -- releasePin doAsserts the match.
  if req.fd < 0:
    let idx = h3SlotOf(req.fd)
    if idx >= 0 and idx < req.core.h3slots.len and
        req.core.h3slots[idx].gen == req.gen:
      releasePin(addr req.core.h3slots[idx], k)
      if k != pkFileChunk:
        req.core.h3slots[idx].held.drop req.stream
        when not defined(plainHttp): h3SyncHold(req.core, idx)
  else:
    # Raw fd + gen, not liveConn: pins are per connection, and the one taken
    # moments ago must be released whatever the request serial says.
    let c = conn(req.core, req.fd, req.gen)
    if c != nil:
      releasePin(c, k)
      if k != pkFileChunk: c.h2Held.drop req.stream

proc undoPinAnd503(req: Request, k: PinKind) =
  ## The pool refused a `blocking:` dispatch after we pinned: release the pin and
  ## answer 503 (load shedding for the synchronous paths).
  undoPin(req, k)
  emitPoolSaturated(req)

proc workerReq(lc: ptr LoopCore, fd: int32, gen: uint32, stream: uint32,
               serial: uint32): Request =
  ## Build the worker's Request, pointing it at the task snapshot when present
  ## (pool path); nil snapshot on the inline loop-thread path (live reads).
  ## `serial` is the dispatching handle's (WorkerTask.serial), so the worker's
  ## outbox messages name the request they answer (#407).
  var snap: ptr ReqSnapshot = nil
  if workerSnapshot != nil and workerSnapshot.present: snap = workerSnapshot
  Request(core: lc, fd: fd, gen: gen, stream: stream, serial: serial,
          snap: snap)

template runWorkerBody(lc: ptr LoopCore, req: Request, res: Response,
                       body: untyped) =
  ## The shared invariant of the synchronous worker trampolines: on the pool path
  ## (a worker thread holding the connection pin) latch the task's own handle,
  ## run `body`, turn any exception into a 500 rather than let the worker abort,
  ## and -- if the body answered nothing -- emit a default 500 so the task's
  ## outbox message always fires and releases the pin (otherwise the connection
  ## stays pinned forever). The inline no-pool path runs on the loop thread with
  ## no pin, so it skips the latch and the fallback. The "always respond / release
  ## the pin" contract thus lives in one place. Does NOT cover the awaitable
  ## (err-box) or WebSocket (no-500) trampolines, whose completion differs.
  ## The 500 of a body that raises after answering its own handle is dropped by
  ## the latch, and answering OTHER handles (kept ones) does not count as
  ## answering this one (#409).
  let onWorker = currentThreadId() != lc.threadId
  if onWorker: beginWorkerTask(res, prBlocking)     # the first answer releases
  try:
    try:
      body
    except Exception as e:
      req.reportError(e)
      res.failTask()
    if onWorker and not workerTaskAnswered: res.failTask()
  finally:
    # Close the latch even if a fallback send raised (#416): a stale latch
    # would make this thread's next off-task send look like this task's.
    if onWorker: endWorkerTask()

proc blockingTrampoline(user, core: pointer, fd: int32, gen: uint32,
                        stream: uint32, serial: uint32,
                        data: string) {.nimcall, gcsafe.} =
  discard data                 # HTTP bodies read the request via `req`
  let fn = cast[BlockingProc](user)
  let lc = cast[ptr LoopCore](core)
  let req = workerReq(lc, fd, gen, stream, serial)
  let res = response(req)
  runWorkerBody(lc, req, res):
    fn(req, res)

proc acquireDispatchPin(req: Request, kind: PinKind): bool =
  ## Resolve the request's carrier and take a `kind` pin on it: an H3 slot when
  ## `fd < 0` (verifying the slot's generation still matches), else the Connection
  ## for `fd`/`gen`. Returns false WITHOUT pinning if the carrier is gone (a
  ## stale / closed connection), so each dispatcher can bail and run its own
  ## cleanup. Centralizes the `fd < 0 == h3 slot` encoding the four
  ## dispatchBlocking* variants otherwise each repeat verbatim.
  ##
  ## The dispatchers refuse a call from off the loop before they get here, or
  ## read `core.pool`: neither the carrier tables nor the pool is any other
  ## thread's to read, and both are gone with the loop (see LoopCore).
  if req.fd < 0:
    let idx = h3SlotOf(req.fd)
    if idx >= req.core.h3slots.len or req.core.h3slots[idx].gen != req.gen:
      return false
    if req.core.h3slots[idx].closeReq: return false   # as closeRequested below
    acquirePin(req.core, addr req.core.h3slots[idx], kind)
    when not defined(plainHttp):
      if kind != pkFileChunk:
        let h3c = h3ConnOf(req.core, req.fd, req.gen)
        let st = if h3c != nil: h3StreamPtr(h3c, uint64(req.stream)) else: nil
        if st != nil: req.core.h3slots[idx].held.hold(req.stream, st.body.len + st.headHeld)
        h3SyncHold(req.core, idx)
  else:
    let c = liveConn(req)
    if c == nil: return false
    if c.closeRequested:
      # The connection is being torn down (closeConn set this before firing its
      # teardown callbacks, or a close was deferred while pinned). A new pin here
      # would either be freed with live pins in closeConn (tripping the totalPins
      # invariant) or re-pin a slot whose fd is about to close. Refuse: the caller
      # runs its dead-connection cleanup (reclaim buffer / no-op the send).
      return false
    acquirePin(req.core, c, kind)
    if req.stream != 0 and kind != pkFileChunk:
      let st = h2Stream(c, req.stream)
      if st != nil: c.h2Held.hold(req.stream, st.body.len + st.headHeld)
  true

proc dispatchBlocking*(req: Request, fn: BlockingProc) {.raises: [].} =
  ## Pin the connection and hand `fn` to the worker pool. Must be called
  ## from the owning loop thread (i.e. inside a handler). Prefer the
  ## `blocking:` template.
  ##
  ## Declared `{.raises: [].}` so it composes inside strict-effect async
  ## bodies (chronos `{.async.}` tracks raises and only permits
  ## CatchableError). Handler exceptions are already contained: in the
  ## pool this is a pure enqueue, and the no-pool inline path runs the
  ## trampoline, which turns a failing body into a 500.
  try:
    if currentThreadId() != req.core.threadId: return   # as acquireDispatchPin
    if req.core.pool == nil:
      blockingTrampoline(cast[pointer](fn), cast[pointer](req.core),
                         req.fd, req.gen, req.stream, req.serial,
                         "")  # no pool: inline
      return
    if not acquireDispatchPin(req, pkBlocking): return
    if not tryEnqueue(cast[ptr WorkerPool](req.core.pool),
            WorkerTask(fn: blockingTrampoline, user: cast[pointer](fn),
                       core: cast[pointer](req.core), fd: req.fd,
                       gen: req.gen, stream: req.stream, serial: req.serial,
                       snap: snapshotRequest(req))):
      undoPinAnd503(req, pkBlocking) # pool saturated: shed load with 503
  except Exception:
    discard

type
  BlockingDataProc* = proc (req: Request, res: Response, data: string)
                           {.nimcall, gcsafe.}
    ## Like BlockingProc, but also receives a payload moved into the worker
    ## task (config the capture-free body cannot close over). Used by static
    ## file serving to carry the resolved path + options to the worker.

proc blockingDataTrampoline(user, core: pointer, fd: int32, gen: uint32,
                            stream: uint32, serial: uint32,
                            data: string) {.nimcall, gcsafe.} =
  ## Sync data body (incl. the sendFile initial read): holds pkBlocking, so
  ## the one message it emits releases prBlocking.
  let fn = cast[BlockingDataProc](user)
  let lc = cast[ptr LoopCore](core)
  let req = workerReq(lc, fd, gen, stream, serial)
  let res = response(req)
  servesFile = true
  defer: servesFile = false
  runWorkerBody(lc, req, res):
    fn(req, res, data)

proc dispatchBlockingData*(req: Request, fn: BlockingDataProc,
                           data: sink string) {.raises: [].} =
  ## Like dispatchBlocking, but moves `data` into the worker task so the
  ## capture-free `fn` can read per-request config from it. Call from the
  ## owning loop thread. The pin/enqueue bookkeeping mirrors dispatchBlocking.
  ## Its callers all answer with a file, so a task taken on ends the request for
  ## `req.blocking` (RequestState.fileAnswer). One refused by a saturated pool
  ## was answered 503 instead, which ends it too; one refused because the
  ## connection is closing answered nothing: the client left first.
  ##
  ## Off the loop thread (#424) a worker task answering its own request runs `fn`
  ## where it is: it has the request's snapshot, and `fn` emits the one message
  ## that releases the task's pin. For any other handle neither exists, so the
  ## loop is asked to dispatch.
  ##
  ## From the call on the response is the file's: a second `sendFile` does nothing,
  ## and whoever waits for the response to drain is told that it has ended.
  try:
    if currentThreadId() != req.core.threadId:
      let res = response(req)
      if res.isWorkerTaskHandle:
        if workerTaskAnswered: return              # as sendRaw
        try:
          fn(workerReq(req.core, req.fd, req.gen, req.stream, req.serial),
             res, data)
        except Exception:
          res.failTask()
      else:
        push(req.core.outbox, OutMsg(
          kind: omSendFile, fd: req.fd, gen: req.gen, stream: req.stream,
          serial: req.serial, user: cast[pointer](fn), data: data))
      return
    if response(req).leftToFile: return
    if req.core.pool == nil:
      blockingDataTrampoline(cast[pointer](fn), cast[pointer](req.core),
                             req.fd, req.gen, req.stream, req.serial,
                             data)                      # no pool: inline
    else:
      if not acquireDispatchPin(req, pkBlocking): return
      if not tryEnqueue(cast[ptr WorkerPool](req.core.pool),
              WorkerTask(fn: blockingDataTrampoline, user: cast[pointer](fn),
                         core: cast[pointer](req.core), fd: req.fd,
                         gen: req.gen, stream: req.stream, serial: req.serial,
                         data: data,
                         snap: snapshotRequest(req))):
        undoPinAnd503(req, pkBlocking) # pool saturated: shed load with 503
        return
    # The worker's answer comes back through the outbox, so it is not in yet.
    let rs = reqState(req)
    if rs != nil and not rs.responded:
      rs.fileAnswer = true
      var drain = move rs.onRespDrain
      req.core.endDrain(drain, req.fd, req.gen, req.stream)
  except Exception:
    discard

type
  BlockingArgsBox[T] = ref object
    ## Carries a capture-free body plus the values moved into the worker. Boxed
    ## so an arbitrary `T` (the `req.blocking(a, b, ...)` argument tuple) can
    ## cross to the worker without a per-type WorkerTask field.
    body: proc (req: Request, res: Response, data: T) {.nimcall, gcsafe.}
    data: T

proc blockingArgsTrampoline[T](user, core: pointer, fd: int32, gen: uint32,
                               stream: uint32, serial: uint32,
                               ignored: string) {.nimcall, gcsafe.} =
  let box = cast[BlockingArgsBox[T]](user)
  let lc = cast[ptr LoopCore](core)
  let req = workerReq(lc, fd, gen, stream, serial)
  let res = response(req)
  runWorkerBody(lc, req, res):
    box.body(req, res, box.data)
  GC_unref(box)

proc dispatchBlockingArgs[T](req: Request,
    body: proc (req: Request, res: Response, data: T) {.nimcall, gcsafe.},
    data: sink T) {.raises: [].} =
  ## Internal: move `data` (the blocking args as a tuple) into the worker and run
  ## the capture-free `body` there. Backs the `req.blocking(a, b, ...)` macro;
  ## not a public API. Pin/enqueue bookkeeping mirrors dispatchBlocking.
  try:
    if currentThreadId() != req.core.threadId: return   # as acquireDispatchPin
    var box = BlockingArgsBox[T](body: body, data: data)
    if req.core.pool == nil:
      # Inline (no pool): the trampoline runs on THIS thread and unrefs the box;
      # GC_ref so it survives that unref until this scope's own decref. Both are
      # on the loop thread, so there is no cross-thread refcount access.
      GC_ref(box)
      blockingArgsTrampoline[T](cast[pointer](box), cast[pointer](req.core),
                                req.fd, req.gen, req.stream, req.serial,
                                "")   # inline; unrefs
      return
    # Pool path: hand the box's sole reference to the worker. ORC refcounts are
    # non-atomic, so the box's header must be touched on exactly one thread. The
    # worker's trampoline inc/decs it (bind + GC_unref); `wasMoved` drops this
    # thread's local WITHOUT a decref, so the loop never races the worker on the
    # count (previously the loop's scope-exit decref raced the worker's bind
    # incref -- a genuine data race and the ASan use-after-free in the
    # blocking(args) path). An early return below (dead conn) still decs the
    # local here, but only on the loop thread, which is safe.
    if not acquireDispatchPin(req, pkBlocking): return
    let raw = cast[pointer](box)
    wasMoved(box)                                 # transfer ownership; no loop dec
    settleRefs(T)
    if not tryEnqueue(cast[ptr WorkerPool](req.core.pool),
            WorkerTask(fn: blockingArgsTrampoline[T], user: raw,
                       core: cast[pointer](req.core), fd: req.fd,
                       gen: req.gen, stream: req.stream, serial: req.serial,
                       snap: snapshotRequest(req))):
      # Pool saturated: no worker took the box, so reclaim its sole reference and
      # free it here (loop thread), release the pin, and shed load with 503.
      GC_unref(cast[BlockingArgsBox[T]](raw))
      undoPinAnd503(req, pkBlocking)
  except Exception:
    discard

type
  BlockingResultBase* {.acyclic.} = ref object of RootObj
    ## Type-erased handle for an awaitable `req.blocking` result. The worker
    ## fills the typed subtype and posts it back; the loop calls `onDone` to
    ## complete it. `onDone` takes the box as a parameter (not a capture) so the
    ## box does not form a reference cycle with its own completion closure.
    ## Internal.
    ##
    ## `acyclic` keeps the loop thread's cycle collector out of the box: it would
    ## otherwise follow `args`, `value` and `err` and count their references while
    ## the worker does the same.
    onDone*: proc (self: BlockingResultBase) {.gcsafe.}
  BlockingResultBox*[A, R] {.acyclic.} = ref object of BlockingResultBase
    ## `body` runs on the worker with the moved-in `args`; its result lands in
    ## `value` (or `err`), read back on the loop. Internal. A `void` body (the
    ## block responds itself) has no `value`.
    body*: proc (req: Request, res: Response, args: A): R {.nimcall, gcsafe.}
    args*: A
    when R isnot void:
      value*: R
    err*: ref CatchableError

proc blockingResultTrampoline[A, R](user, core: pointer, fd: int32, gen: uint32,
                                    stream: uint32, serial: uint32,
                                    ignored: string) {.nimcall, gcsafe.} =
  # Access the box through a raw `ptr` to its object payload, never a counted
  # ref-bind. `box` outlives the hop via the single GC_ref in
  # dispatchBlockingResult (released by the drain's GC_unref on the loop). ORC
  # refcounts are non-atomic, so touching the box's header here -- on a worker
  # thread, concurrently with the loop thread's own inc/dec -- is a genuine data
  # race that can corrupt the count (caught by helgrind). A `ptr` view reads
  # `body`/`args` and writes `value`/`err` (payload, ordered by the outbox
  # channel) without ever touching the refcount. `ptr <objectType>` (not
  # `ptr <refType>`, which would be a ptr-to-ref double indirection) keeps the
  # RootObj m_type offset correct.
  let box = cast[ptr typeof(BlockingResultBox[A, R]()[])](user)
  let lc = cast[ptr LoopCore](core)
  let req = workerReq(lc, fd, gen, stream, serial)
  # This task owns a pkAwait pin and releases it via the omBlockingDone pushed
  # below (release: prAwait). Any response the body emits itself must carry
  # prNone (res.pinRelease) so its apply path leaves the pin alone -- releasing
  # there too would dec the pin twice and could free/reuse the slot under this
  # still-running worker (use-after-free).
  let res = response(req)
  # Latch the task's own handle like the sync trampolines do, so a body that
  # answers it twice pushes one response (sendRaw's duplicate guard).
  #
  # Catch Exception, not just CatchableError (#416): a Defect from the body (an
  # assertion, an IndexDefect) used to propagate past this point, skipping both
  # endWorkerTask (leaving a stale latch on the worker thread) and the
  # omBlockingDone push, so the awaiting future never completed, the pkAwait
  # pin and pendingBlockingResults were never released, and a graceful
  # shutdown waited out its drain deadline. The future can only fail with a
  # CatchableError, so a Defect travels as a BlockingDefectError; the
  # `finally` keeps the latch close and the push unconditional.
  let onWorker = currentThreadId() != lc.threadId
  if onWorker: beginWorkerTask(res, prNone)
  try:
    try:
      when R is void:
        box.body(req, res, box.args)
      else:
        box.value = box.body(req, res, box.args)
    except CatchableError as e:
      box.err = e
    except Exception as e:
      # The stack trace is a plain string (a full trace on a debug build, the
      # raise site only with stack traces off), safe to carry across threads,
      # so an IndexDefect can still be located. The "Stack trace:" header is
      # the chronos convention a one-line log summary stops at (#423).
      let trace = e.getStackTrace()
      box.err = newException(BlockingDefectError, $e.name & ": " & e.msg &
                             (if trace.len > 0: "\nStack trace:\n" & trace
                              else: ""))
  finally:
    if onWorker:
      endWorkerTask()
      # The loop frees all of it: the arguments, the result and the exception,
      # which the handlers above just let go of.
      when mayHoldRef((A, R)): settleRefs()
      else:
        if box.err != nil: settleRefs()
    push(lc.outbox, OutMsg(kind: omBlockingDone, fd: fd, gen: gen,
                           stream: stream, user: user, release: prAwait))

type GoneWhy = enum
  gwOpen, gwLeft, gwAnswered

proc requestGone(req: Request): GoneWhy =
  ## Whether this request is over for `req.blocking` (loop thread), and why. A
  ## complete response ends it at once, not when its last byte has left or the
  ## carrier is freed, so whether the body runs never depends on the response's
  ## size, on flow control or on timing. A connection that is closing under a
  ## request still open is acquireDispatchPin's to refuse.
  if currentThreadId() != req.core.threadId:
    raise newException(ValueError,
      "an awaited req.blocking belongs on the request's own loop thread")
  let rs = reqState(req)
  if rs != nil and not response(req).ended: return gwOpen
  # Asked while the state exists as well: an h3 stream whose WebSocket the client
  # closed stays until the client has ended its side.
  let key = reqKey(req.fd, req.gen, req.stream, req.serial)
  if key in req.core.clientLefts: gwLeft else: gwAnswered

proc cutOff*(res: Response): bool {.raises: [].} =
  ## Internal, for the adapters: is this response over without having been completed
  ## or aborted by the application? The client left, or vortex ended it (a timeout,
  ## a shutdown). Loop thread only: false from any other.
  if currentThreadId() != res.core.threadId: return false
  if reqKey(res.fd, res.gen, res.stream, res.serial) in res.core.clientLefts:
    return true
  # Closing, but a worker's pin holds its state.
  if res.ended: return false
  if res.fd < 0: return res.core.h3slots[h3SlotOf(res.fd)].closeReq
  let c = conn(res.core, res.fd, res.gen)
  c != nil and c.closeRequested

proc dispatchBlockingResult*[A, R](req: Request,
                                   box: BlockingResultBox[A, R]) {.raises: [].} =
  ## Internal: run an awaitable blocking `box` on the worker; the result is moved
  ## back and `box.onDone` runs on the loop (see the drain). Backs the async
  ## `req.blocking(...)` overload; not a public API. `box` must outlive the hop,
  ## so it is GC-pinned here and released in the drain.
  ##
  ## `onDone` runs exactly once on every path (#433): from the drain once a
  ## task was dispatched, else before this returns, with `box.err` saying why
  ## the body will not run. A dispatched task always gets there: its pin defers
  ## the connection's teardown (a forced shutdown's included), and the drain
  ## completes the box whatever became of the connection or the stream.
  var refused: ref CatchableError
  var pinned = false
  try:
    var why = requestGone(req)
    if why == gwOpen and req.core.pool != nil and
        not acquireDispatchPin(req, pkAwait): why = gwLeft
    if why != gwOpen:
      refused = (ref RequestGoneError)(answered: why == gwAnswered,
        msg: (if why == gwAnswered: answeredMsg else: clientLeftMsg))
    else:
      pinned = req.core.pool != nil
      # Before the box is shared, so a raise here has only the pin to undo.
      var task = WorkerTask(fn: blockingResultTrampoline[A, R],
                            user: cast[pointer](box),
                            core: cast[pointer](req.core),
                            fd: req.fd, gen: req.gen, stream: req.stream,
                            serial: req.serial)
      if pinned: task.snap = snapshotRequest(req)
      GC_ref(box)
      # Count this task as outstanding until the loop processes its
      # omBlockingDone (which runs onDone and decrements this). The drain waits
      # for it to reach 0 so the future is always completed before shutdown --
      # see LoopCore.
      inc req.core.pendingBlockingResults
      if not pinned:
        blockingResultTrampoline[A, R](task.user, task.core, req.fd, req.gen,
                                       req.stream, req.serial, "")   # inline
        return
      settleRefs(A)
      if tryEnqueue(cast[ptr WorkerPool](req.core.pool), move task): return
      # Pool saturated: fail the awaited future with PoolSaturatedError (the
      # caller can catch it and answer 503, or let it surface as a 500).
      GC_unref(box)
      dec req.core.pendingBlockingResults
      refused = newException(PoolSaturatedError, "worker pool saturated")
  except CatchableError as e:
    refused = e
  except Exception as e:
    refused = newException(BlockingDefectError, $e.name & ": " & e.msg)
  try:
    if pinned: undoPin(req, pkAwait)
  except Exception: discard
  box.err = refused
  try: box.onDone(box)
  except Exception: discard

# --- file streaming (loop-pull; large static files, see staticfiles.nim) ----
# The worker reads one chunk and hands it back via the outbox (emitFile*); the
# loop writes it and pulls the next read (applyFile*), throttled by write
# backpressure. Memory stays bounded to two chunks; the open file travels in the
# messages (FileSource), so the loop keeps no per-stream table.

proc emitFileStart*(res: Response, status: int, contentType: string,
                    headers: openArray[(string, string)], totalLen: int64,
                    firstChunk: openArray[char], file: sink FileSource) =
  ## Worker-side: send the head (with Content-Length) plus the first chunk back
  ## to the loop. `file` supplies the rest; nil if there is none. Marks the task
  ## as having responded (no fallback 500). Releases res.pinRelease -- prBlocking
  ## for the initial-read task (serveResolved), whose pin this message ends. The
  ## task's own handle is answered at most once, as in sendRaw.
  if res.isWorkerTaskHandle and workerTaskAnswered: return
  push(res.core.outbox, OutMsg(
    kind: omFileStart, fd: res.fd, gen: res.gen, stream: res.stream,
    serial: res.serial,
    code: int32(status), data: packResponse(contentType, headers, firstChunk),
    file: file, n64: totalLen, forFile: servesFile,
    release: res.pinRelease))
  res.markWorkerAnswered()

const fileChunkFailed* = -1
  ## byte count of an omFileChunk whose hop could not read the bytes the
  ## response still owes its declared Content-Length, so the loop must ABORT the
  ## body (applyFileChunk) instead of terminating it. A short read reported as
  ## end-of-body would close a length-delimited response at a length that
  ## contradicts the head already on the wire: over HTTP/2 that is END_STREAM
  ## before content-length bytes (the peer's h2 stack raises), over HTTP/1 it
  ## desyncs keep-alive framing.

proc fileChunkTrampoline(user, core: pointer, fd: int32, gen: uint32,
                         stream: uint32, serial: uint32,
                         data: string) {.nimcall, gcsafe.} =
  ## Worker: read the next chunk of the task's file into the pool buffer `user`
  ## and hand it back (no allocation, no data copy); the loop copies it into the
  ## response and recycles the buffer. Always pushes exactly one omFileChunk,
  ## which releases the task's pkFileChunk pin. `code` is the byte count, or
  ## `fileChunkFailed`: a read that came up short must never be reported as the
  ## end of the body.
  let want = int(min(int64(fileChunkLen(fd, stream)), workerFile[].remaining))
  let ok = workerFile[].readNext(user, want)
  push(cast[ptr LoopCore](core).outbox, OutMsg(
    kind: omFileChunk, fd: fd, gen: gen, stream: stream, serial: serial,
    buf: user, code: (if ok: int32(want) else: fileChunkFailed),
    file: (if ok and workerFile[].remaining > 0: move workerFile[]
           else: FileSource()),
    release: prFileChunk))

proc dispatchNextRead(res: Response, file: sink FileSource) =
  ## Loop-side: borrow a pool buffer and enqueue the next chunk read into it. The
  ## chunk-read worker only reads a file (never the h2 stream table), so it
  ## acquires a pkFileChunk pin: h2Input may keep processing flow-control frames
  ## while the read is in flight, so a streamed sendFile response never starves
  ## its own WINDOW_UPDATEs. The INITIAL read (sendFile -> serveResolved) is
  ## dispatched separately and reads req headers, so it is pkBlocking and
  ## correctly pauses input. One acquisition, one kind: a refusal by a pool that
  ## is stopping (undoPin) releases the same pkFileChunk, so the counters stay
  ## balanced. A saturated pool does not refuse it (#461): the head is out, and
  ## one read per response at a time bounds these by themselves.
  ##
  ## Nothing is dispatched for a response that has ended (#408): an HTTP/2
  ## stream the peer reset (RST_STREAM) while the connection stays up, an
  ## HTTP/3 stream reset the same way, or a response aborted under the chain.
  ## The connection is alive, so the pin would be granted, and a gone stream's
  ## `bufferedAmount` is 0, so the read-ahead gate always passed: the rest of
  ## the file used to be read, hop by hop, into a stream that drops it. This
  ## also covers the drain callback teardownStream fires for a parked read
  ## (parkNextRead). Dropping `file` closes it.
  if res.over or res.core.pool == nil: return
  let req = res.request
  try:
    if acquireDispatchPin(req, pkFileChunk):
      let buf = res.core.chunkPool.chunkTake()
      if tryEnqueue(cast[ptr WorkerPool](res.core.pool),
          WorkerTask(fn: fileChunkTrampoline, user: buf,
                     core: cast[pointer](res.core), fd: res.fd, gen: res.gen,
                     stream: res.stream, serial: res.serial, file: file),
          newWork = false):
        return
      # The pool is stopping: no worker will hand the buffer back, so reclaim it.
      # A 503 is out of the question, the head being out already.
      res.core.chunkPool.chunkReturn(buf)
      undoPin(req, pkFileChunk)
  except Exception: discard
  # Truncate the response, so that the client sees a cut-short transfer rather
  # than a silent stall until timeout (#272). abort() no-ops on a dead connection.
  res.abort()

proc parkNextRead(res: Response, file: FileSource) =
  ## Hang the next disk read off the response's drain callback.
  let held = file
  if not res.over:
    res.setDrain(proc(res2: Response) {.gcsafe.} =
      dispatchNextRead(res2, held))

proc pullNext(res: Response, file: FileSource): bool =
  ## Prefetch the next chunk to overlap its disk read with the current chunk's
  ## socket write, and report whether it did. Called BEFORE the freshly-arrived
  ## chunk is written (see applyFileChunk), so the worker's read runs while the
  ## loop thread pushes that chunk to the socket (#340).
  ##
  ## Only while the client has taken everything so far. That makes two chunks the
  ## most a response holds when its client stops reading (#477): the one about to
  ## be written and the one being read, which is written when it lands.
  ##
  ## False means that a slow reader must throttle us (#273); how to wait for it is
  ## decided after the write, in pullAfterWrite.
  result = res.bufferedAmount == 0
  if result: dispatchNextRead(res, file)

proc pullAfterWrite(res: Response, file: FileSource, writable: bool) =
  ## Read on after a write that pullNext did not overlap; `writable` is what the
  ## write returned. Only a false verdict says that a drain is still owed (#399): one
  ## flush can take the whole chunk, and to park the read then would cost a pass of
  ## the loop to learn what the verdict already said.
  if writable: dispatchNextRead(res, file)
  else: parkNextRead(res, file)

proc applyFileChunk*(res: Response, buf: pointer, n: int, file: FileSource) =
  ## Loop-side: copy a filled pool buffer into the response; finish on the last
  ## (`file` is nil), else pull the next read. `buf` is returned to the pool by
  ## processOutbox after the batch (whether or not the connection is still alive).
  ##
  ## The next read is dispatched BEFORE this chunk is written (#340). res.write
  ## is synchronous down to the socket -- on a fast peer flushOut drains the whole
  ## chunk (and refills from the scheduler) before it returns -- so pulling
  ## afterwards left the socket idle for the whole disk read every time. Pulling
  ## first hands the read to a worker while the loop thread is still pushing
  ## bytes, which is what the read-ahead was for.
  ##
  ## `n == fileChunkFailed` means the read failed or came up short of what the
  ## declared Content-Length still owes: abort (HTTP/1 closes the connection,
  ## HTTP/2 and /3 reset the stream) so the peer sees a cut-short transfer,
  ## rather than finish() claiming a complete body that is short of its length.
  if n == fileChunkFailed:
    res.abort()
    return
  # The stream was reset by the peer (or the response aborted) while this read
  # was in flight: drop the chunk and end the chain here, dispatching nothing
  # (#408; dispatchNextRead refuses too, this also skips the dead write). `buf`
  # still goes back to the pool with the batch, as for any other chunk, and on
  # HTTP/1.1 the outbox's final-chunk resume runs as before (a reset h1
  # response is closing anyway).
  if res.over: return
  let last = file.isNil
  let deferred = not last and not pullNext(res, file)
  let writable =
    res.writeChunk(toOpenArray(cast[ptr UncheckedArray[char]](buf), 0, n - 1),
                   forFile = true)
  if deferred: pullAfterWrite(res, file, writable)
  if last: res.finishBody(forFile = true)

proc applyFileStart*(res: Response, status: int, contentType: string,
                     headers: openArray[(string, string)], totalLen: int64,
                     firstChunk: openArray[char], file: FileSource) =
  ## Loop-side: send the head (Content-Length = totalLen), write the first chunk (a
  ## plain string from the worker's initial read), and pull the rest through the
  ## buffer pool. Unlike applyFileChunk it writes first: a client that reads
  ## nothing at all then costs one chunk (#477).
  let rs = reqState(res)
  if rs == nil or rs.responded:             # answered since: the file is dropped
    discard res.cutStreamed()
    return
  rs.fileAnswer = true                      # not set yet if a worker sent this
  res.openHead(HttpCode(status), contentType, headers, int(totalLen),
               forFile = true)
  let writable = res.writeChunk(firstChunk, forFile = true)
  if file.isNil: res.finishBody(forFile = true)
  else: pullAfterWrite(res, file, writable)

macro blocking*(request: Request, args: varargs[untyped]): untyped =
  ## Run a block on the worker pool, where blocking calls (sync DB drivers, file
  ## IO, CPU work) are safe. Values named in the call are **moved** into the
  ## worker and are available inside the block by name; `req` and `res` are
  ## injected. The block must call `res.send` (an uncaught exception sends 500).
  ## Only the named values cross the thread boundary -- capturing other
  ## surrounding locals is rejected, which keeps loop-thread state unshared.
  ##
  ## ```nim
  ## proc handler(req: Request, res: Response) =
  ##   let user = req.param("id")
  ##   req.blocking(user):                    # user moved into the worker
  ##     res.send(Http200, render(loadFrom(db, user)))
  ## ```
  ##
  ## Pass several values (they ride in as a tuple, each usable by name):
  ## `req.blocking(user, cfg): ...`. With no values, `req.blocking: ...` just
  ## runs the block on a worker.
  ##
  ## Only **value** data may cross to the worker. A `ref`/`ptr`/`closure`
  ## argument (or a value that has one nested in a field) is rejected at compile
  ## time: it would be shared, not copied, and mutating it on the worker races
  ## the loop thread. To move a uniquely-owned reference in, wrap it with
  ## `isolate(...)` (from the re-exported `std/isolation`), as a `var`; inside
  ## the block it is the plain type: `var u = isolate(load()); req.blocking(u):
  ## use(u)`.
  let body = args[^1]
  var names: seq[NimNode]
  for i in 0 ..< args.len - 1: names.add args[i]
  # bindSym so the expansion reaches these even though `dispatchBlockingArgs`
  # is not exported (kept off the public API).
  let dispatchArgs = bindSym"dispatchBlockingArgs"
  if names.len == 0:
    result = quote do:
      dispatchBlocking(`request`,
        proc (req {.inject.}: Request, res {.inject.}: Response)
            {.nimcall, gcsafe.} =
          `body`)
  else:
    let payload = genSym(nskParam, "payload")
    # Prepare each named value into a local first (prepArg statically rejects
    # ref/ptr/closure types and extracts an isolate(...)), then build the tuple
    # from the locals -- moving a move-only Isolated straight into a tuple
    # constructor defeats the optimizer.
    var prelude = newStmtList()
    var tup = nnkTupleConstr.newTree()
    for n in names:
      let a = genSym(nskLet, "barg")
      prelude.add newLetStmt(a, newCall(bindSym"prepArg", n))
      tup.add a
    var inner = newStmtList()
    for i, n in names:
      inner.add newLetStmt(n, nnkBracketExpr.newTree(payload, newLit(i)))
    inner.add body
    result = quote do:
      block:
        `prelude`
        let moved = `tup`
        `dispatchArgs`(`request`, proc (req {.inject.}: Request,
            res {.inject.}: Response, `payload`: typeof(moved))
            {.nimcall, gcsafe.} =
          `inner`, moved)

# --- WebSockets -------------------------------------------------------------

proc listField(req: Request, name: string): string =
  ## All lines of a list field as one (RFC 9110 5.3): a handshake may repeat its
  ## extensions and its subprotocols (RFC 6455 11.3.2, 11.3.4), and a proxy
  ## `Connection`.
  for (n, v) in req.headers:
    if cmpIgnoreCase(n, name) == 0:
      if result.len > 0: result.add ", "
      result.add v

proc fieldHasToken(req: Request, name, token: string): bool =
  ## Case-insensitive search for `token` in a list field.
  for part in req.listField(name).split(','):
    if part.strip.toLowerAscii == token: return true
  false

proc validWsKey(key: string): bool =
  ## RFC 6455 4.2.1: base64 that decodes to 16 bytes. Two lines of it (11.3.1 allows
  ## one) come joined, and are too long.
  if key.len != 24 or not key.endsWith("=="): return false
  for i in 0 ..< 22:
    if key[i] notin {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '+', '/'}: return false
  true

proc asksUpgrade(req: Request): bool =
  ## An HTTP/1.1 `Upgrade: websocket`. In an HTTP/1.0 request the field means nothing
  ## (RFC 9110 7.8): a proxy of that version would pass on what it does not know.
  req.httpVersion == 1 and req.header("upgrade").len > 0 and   # mostly not there
    req.protocol != HttpProtocol.Http10 and
    req.fieldHasToken("upgrade", "websocket")

proc isWebSocketUpgrade*(req: Request): bool =
  ## True when this request is a WebSocket handshake: an RFC 6455 upgrade over
  ## HTTP/1.1, or an Extended CONNECT over HTTP/2 (RFC 8441) or HTTP/3
  ## (RFC 9220). Call inside a handler, then `acceptWebSocket`.
  if req.fd < 0:
    # HTTP/3: :method CONNECT + :protocol websocket (the h3 codec already
    # validated scheme/path/authority for a ws-connect stream).
    when not defined(plainHttp):
      return req.method == HttpConnect and
        req.header(":protocol") == "websocket" and
        req.header("sec-websocket-version") == "13"
    else:
      return false
  if req.httpVersion == 2:
    # HTTP/2: :method CONNECT + :protocol websocket (validated by the codec).
    # `header` reads the pseudo-header from the stream, or the snapshot, and
    # fails closed off the loop (#420).
    return req.method == HttpConnect and
      req.header(":protocol") == "websocket" and
      req.header("sec-websocket-version") == "13"
  req.method == HttpGet and req.asksUpgrade and
  req.fieldHasToken("connection", "upgrade") and
  req.header("sec-websocket-version") == "13" and
  validWsKey(req.listField("sec-websocket-key")) and
  req.bodyComplete        # on a streaming route a body may still be arriving:
                          # its bytes must not be read as WebSocket frames

proc isWebSocketIntent*(req: Request): bool =
  ## True when the request *asks* for a WebSocket, whether or not the handshake
  ## is one this server can complete: an HTTP/1.1 `Upgrade: websocket`, or an
  ## Extended CONNECT with `:protocol = websocket` over HTTP/2 / HTTP/3. Every
  ## `isWebSocketUpgrade` request is also an intent; the gap between the two is
  ## a handshake that is missing or misstating a field, most usefully
  ## `Sec-WebSocket-Version`.
  ##
  ## Use it to pick the refusal when `isWebSocketUpgrade` is false. RFC 6455
  ## 4.2.2(4) -- which RFC 8441 5 keeps for h2/h3 -- answers a missing or
  ## unsupported version with an error such as `426 Upgrade Required` carrying
  ## a `Sec-WebSocket-Version` header naming the versions the server speaks, so
  ## an intent gets a 426 and no intent at all (an HTTP/1.1 proxy-style CONNECT,
  ## a plain GET) a 400. `Router.ws` applies exactly that rule on both legs.
  if req.fd < 0:
    when not defined(plainHttp):
      return req.method == HttpConnect and
        req.header(":protocol") == "websocket"
    else:
      return false
  if req.httpVersion == 2:
    return req.method == HttpConnect and
      req.header(":protocol") == "websocket"
  req.asksUpgrade

proc flushHandshake(ws: WebSocket) {.raises: [].} =
  ## An accept that comes after an `await` runs outside the dispatch, whose return
  ## would write the handshake out. The client waits for it before it sends
  ## anything, so without this it left with the first keepalive ping (#432). Not in
  ## here, though: if the client has gone, the write ends the WebSocket before the
  ## caller could set its `onClose` (#526).
  let (c, w) = wsConnOf(ws)
  if w == nil or (c != nil and c.flushHold > 0): return
  wsFlushLater(ws.core, w)

proc acceptWebSocket*(req: Request,
                      protocols: openArray[string] = []): WebSocket =
  ## Complete the handshake and switch to WebSocket mode. Loop thread only;
  ## call from the handler after `isWebSocketUpgrade`. Set `onMessage` /
  ## `onClose` on the returned handle. If the request is not a WebSocket
  ## handshake (`isWebSocketUpgrade` is false) or has already been answered,
  ## nothing is written and nothing is upgraded: the handle is dead
  ## (`ws.isAlive == false`) and the caller still owns the response, which it
  ## should send itself (a 426 or a 400, as `isWebSocketIntent` describes).
  ##
  ## `protocols` is the server's supported subprotocols in preference
  ## order; the first that the client also offered is negotiated and echoed
  ## in the handshake. Read it back with `ws.subprotocol` ("" if none), on
  ## the loop thread (it reports "" off-loop, like the other accessors).
  let ws = WebSocket(core: req.core, fd: req.fd, gen: req.gen,
                     stream: req.stream)
  result = ws
  if req.fd >= 0 and req.stream == 0:
    # Dead unless accepted, and for good: the connection may yet become the
    # WebSocket of a later request, whose handle would be the same (#518).
    result.fd = high(int32)
  # The documented contract, enforced for every transport rather than trusted
  # to the handler. h1 would otherwise answer `101 Switching Protocols` with a
  # `Sec-WebSocket-Accept` computed over an empty key off a plain GET, and the
  # h2/h3 codecs classify an Extended CONNECT on `:protocol` alone, so a
  # handshake with no `Sec-WebSocket-Version` reached their 200 as well (#400).
  # Off the loop thread (a `blocking:` body included, whose snapshot would let
  # isWebSocketUpgrade answer true) nothing is upgraded either (#420).
  if currentThreadId() != req.core.threadId: return
  if not req.isWebSocketUpgrade: return
  if response(req).leftToFile: return
  if req.fd < 0:
    # HTTP/3 (RFC 9220): reply 200 on the QUIC stream and attach a WsConn.
    when not defined(plainHttp):
      let h3c = h3ConnOf(req.core, req.fd, req.gen)
      if h3c != nil and
          h3WsAccept(req.core, h3c, uint64(req.stream), req.fd, req.gen,
                     req.core.config.maxWsMessage,
                     req.listField("sec-websocket-extensions"),
                     req.listField("sec-websocket-protocol"), protocols):
        flushHandshake(ws)
    return
  let c = liveConn(req)
  if c == nil: return
  if req.stream != 0:
    # HTTP/2 (RFC 8441): reply 200 on the stream and attach a WsConn.
    if h2WsAccept(c, req.stream, req.core.config.maxWsMessage,
                  req.listField("sec-websocket-extensions"),
                  req.listField("sec-websocket-protocol"), protocols,
                  req.core.dateStr, req.core.serverHeader):
      flushHandshake(ws)
    return
  if c.ws != nil: return ws            # accepted before, by this request
  if c.rs.responded: return
  # From here on the receive buffer holds frames, and the handler or `onMessage`
  # would read those as this request: as its path, its cookies (#525).
  c.upgraded = KeptRequest(snap: snapshotRequest(req))
  discard wsAccept(req.core, c, req.header("sec-websocket-key"),
                   req.core.config.maxWsMessage,
                   req.listField("sec-websocket-extensions"),
                   req.listField("sec-websocket-protocol"), protocols)
  result = ws
  # Outside the dispatch what came behind the request, or its FIN, is still to be
  # looked at: no event is to come for either.
  if c.awaitingResponse or c.peerHalfClosed: wsPumpLater(req.core, c)
  if c.awaitingResponse:
    # The dispatch returned without an answer, and here it is.
    c.awaitingResponse = false
    flushHandshake(ws)

type
  WsBlockingProc* = proc (ws: WebSocket, msg: string) {.nimcall, gcsafe.}
    ## A `ws.blocking:` body. Capture-free (nimcall) like the HTTP one;
    ## the message is passed in by value rather than read from a handle.

proc wsRunBody(lc: ptr LoopCore, fn: WsBlockingProc, fd: int32, gen: uint32,
               stream: uint32, data: string) {.gcsafe.} =
  let ws = WebSocket(core: lc, fd: fd, gen: gen, stream: stream)
  try:
    fn(ws, data)
  except Exception as e:       # a WebSocket has no "500"; contain a Defect too
    reportWsError(lc, fd, stream, e)     # so the worker still unpins below

proc wsBlockingTrampoline(user, core: pointer, fd: int32, gen: uint32,
                          stream: uint32, serial: uint32,
                          data: string) {.nimcall, gcsafe.} =
  ## Worker-pool entry point: run the body, then signal completion so the
  ## loop unpins the connection and dispatches the next buffered message.
  let lc = cast[ptr LoopCore](core)
  wsRunBody(lc, cast[WsBlockingProc](user), fd, gen, stream, data)
  try:
    # h1 (fd >= 0, stream 0) holds a pkWsBlocking connection pin: this message
    # releases it. h2/h3 hold a per-stream WsConn pin instead (pinnedByWorker),
    # cleared by the omWsDone dispatch via wsResume -- no slot/connection pin,
    # prNone. The fd check matters: QUIC stream ids start at 0, so an h3
    # WebSocket on stream 0 must NOT claim the h1 connection-pin release.
    push(lc.outbox, OutMsg(kind: omWsDone, fd: fd, gen: gen, stream: stream,
      release: (if fd >= 0 and stream == 0: prWsBlocking else: prNone)))
  except Exception:
    discard

proc dispatchWsBlocking*(ws: WebSocket, msg: sink string,
                         fn: WsBlockingProc) {.raises: [].} =
  ## Pin the connection and hand `fn` (plus the message) to the worker pool.
  ## Loop thread only. Pinning gives per-connection backpressure: the loop
  ## stops dispatching further frames until the worker finishes, so one
  ## message is processed at a time and in order (like the HTTP `blocking:`).
  ## `ws.send` from the worker is safe (a stale send after the socket closes
  ## is a no-op via the generation check).
  try:
    if currentThreadId() != ws.core.threadId: return   # as acquireDispatchPin
    if ws.core.pool == nil:
      # No pool: run inline on the loop thread. It is already serialized, so
      # there is nothing to pin and no completion to signal.
      wsRunBody(ws.core, fn, ws.fd, ws.gen, ws.stream, msg)
      return
    if ws.fd < 0:
      # HTTP/3: pin only this QUIC stream (per-stream), like HTTP/2.
      let w = wsConnForH3(ws.core, ws.fd, ws.gen, ws.stream)
      if w == nil: return
      wsAcquireStreamPin(ws.core, w)
    else:
      let c = conn(ws.core, ws.fd, ws.gen)
      if c == nil: return
      # A ws.blocking dispatched from an onClose fired during closeConn would pin
      # a connection that is being freed. Refuse while it is closing (same guard
      # acquireDispatchPin uses) so the connection-pin invariant holds.
      if ws.stream == 0 and c.closeRequested: return
      if ws.stream == 0:
        # HTTP/1: pin the whole connection (released by omWsDone stream==0).
        acquirePin(ws.core, c, pkWsBlocking)
      else:
        # HTTP/2: pin only this stream so the other multiplexed streams stay
        # responsive while the worker runs.
        let w = wsConnForStream(ws.core, c, ws.stream)
        if w == nil: return
        wsAcquireStreamPin(ws.core, w)
    enqueue(cast[ptr WorkerPool](ws.core.pool),
            WorkerTask(fn: wsBlockingTrampoline, user: cast[pointer](fn),
                       core: cast[pointer](ws.core), fd: ws.fd, gen: ws.gen,
                       stream: ws.stream, data: msg))
  except Exception:
    discard

template blocking*(socket: WebSocket, message: string, body: untyped) =
  ## Run `body` on the worker pool in response to a WebSocket message,
  ## where blocking calls (sync DB drivers, file IO, CPU work) are safe.
  ## `ws` and `msg` are injected; `body` cannot capture surrounding locals
  ## (it runs on another thread). Reply with `ws.send`.
  ##
  ## Like the HTTP `blocking:`, the connection is pinned while the body runs:
  ## the loop stops dispatching further frames until it returns, so messages
  ## from one connection are handled one at a time and in order, and a slow
  ## body applies backpressure to that client (frames buffer, bounded by the
  ## receive cap). Different connections still run in parallel.
  ##
  ## ```nim
  ## ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
  ##   ws.blocking(data):
  ##     let rows = db.getAllRows(sql"...")   # blocking is fine here
  ##     ws.send($rows & ": " & msg)          # `msg` is the message here
  ## ```
  dispatchWsBlocking(socket, message,
    proc (ws {.inject.}: WebSocket, msg {.inject.}: string)
        {.nimcall, gcsafe.} =
      body)
