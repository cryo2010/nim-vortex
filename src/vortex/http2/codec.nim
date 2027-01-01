## HTTP/2 connection state machine (RFC 9113): frame handling, stream
## lifecycle, both directions of flow control, and response serialization.
## One H2Conn per connection, touched only by the owning loop thread
## (workers respond through the protocol-neutral outbox).

import std/[tables, strutils, json, deques, options, sets]
from std/httpcore import HttpCode, Http413, Http501, Http503, `$`
import ./frames, ./hpack
import ../connection
import ../lifecycle
import ../fieldrules   # token delimiters + pseudo-header machine shared with
                       # the h1 parser and the h3 backend (no drift)
import ../websocket/codec as wscodec

type
  RespPhase* = enum
    ## Explicit state machine for the streamed-response send path
    ## (h2SendHead -> h2StreamWrite* -> h2StreamFinish / h2StreamAbort). Makes
    ## the legal transition order a single guarded field instead of being spread
    ## across booleans; mirrors http1/parser.nim's ParsePhase. A buffered
    ## (non-streamed) response never leaves rpNone -- it does not use this path.
    rpNone       ## no streamed response opened (initial; also buffered responses)
    rpHeadSent   ## HEADERS emitted for a HEAD request -- headers only, stream closed
    rpStreaming  ## HEADERS sent, body open: h2StreamWrite / h2StreamFinish allowed
    rpFinished   ## h2StreamFinish ran: END_STREAM (or trailers) emitted
    rpAborted    ## h2StreamAbort ran: RST_STREAM(INTERNAL_ERROR) sent

  H2Stream* = object
    headers*: seq[(string, string)]  ## request fields incl. pseudo-headers
    trailers*: seq[(string, string)] ## request trailer fields (after the body)
    headHeld*: int                   ## their part of Connection.headBytes
    respTrailers*: seq[(string, string)] ## response trailers to emit at END_STREAM
    body*: string
    sendWindow*: int32
    sendWindowTop: int32        ## the most it has been: how large the client's window is
    recvRemaining*: int              ## bytes the peer may still send into this
                                     ## stream's receive window (we enforce it)
    endStreamSeen*: bool             ## client half-closed
    dispatched*: bool
    started: bool                    ## its handler was called (h2Start),
                                     ## not just queued
    resetCounted: bool               ## its end is in rstStreamCount already
    isHead*: bool
    headersDone*: bool
    contentLength*: int64            ## -1 unknown; validated vs body
    bodyReceived*: int64             ## cumulative DATA payload bytes received;
                                     ## reconciled against contentLength at
                                     ## END_STREAM even for streaming routes,
                                     ## which do not retain the body (#237)
    bodyRefused: bool                ## answered 413: the rest of the body is
                                     ## dropped and the handler, if not
                                     ## started, never is
    rs*: RequestState                ## per-request state shared with h1/h3
                                     ## (responded, lazy caches, pathParams,
                                     ## streaming flags/callbacks)
    respPhase*: RespPhase            ## streamed-response send state machine
                                     ## (h2-local; replaces the old rs.respStreaming
                                     ## flag for this path)
    respDeclaredLen*: int64          ## Content-Length this streamed response
                                     ## declared (-1 = none); set by h2SendHead
    respBodyWritten*: int64          ## response body bytes accepted by
                                     ## h2StreamWrite so far; reconciled against
                                     ## respDeclaredLen at h2StreamFinish (#345)
    pendingBody*: string             ## response bytes awaiting send window
    pendingPos*: int
    pendingIsLast*: bool
    respBackedUp*: bool              ## write() hit the window; onDrain pending
    inResumeQ: bool                  ## in H2Conn.resumeQ
    drainTold: bool                  ## had its onDrain called by the connection's end
    bodyManualAck*: bool             ## defer stream WINDOW_UPDATE to req.ackBody
    isWsConnect*: bool               ## RFC 8441 Extended CONNECT websocket
    ws*: RootRef                     ## WsConn when this stream is a WebSocket
    pendingWindow*: int              ## consumed bytes not yet returned as a
                                     ## stream WINDOW_UPDATE (batched at half-window)
    bufferedCounted*: int            ## bytes this un-dispatched buffered body
                                     ## currently contributes to H2Conn.bufferedBytes
                                     ## (the per-connection memory cap, #235)
    takesInput: bool                 ## counted in H2Conn.inputStreams
    connDeferred*: int               ## connection-window bytes debited from
                                     ## connRecvRemaining on receipt but not yet
                                     ## returned via creditConn (a streaming
                                     ## body defers its connection credit to
                                     ## consumption). Reclaimed to the connection
                                     ## window on every teardown path so an
                                     ## abnormal end cannot leak the grant and
                                     ## deadlock later uploads (#231).
    inSendQ*: bool                   ## currently queued in H2Conn.sendQ (dedupe)
    # Cached contribution to the connection's deadline counters (#339). The loop
    # asks "is anything awaiting the client / blocked on a peer window?" on every
    # input event; these let it read three ints instead of walking the whole
    # stream table twice. Maintained ONLY through syncSendState /
    # dropStreamCounters, which compare the cached value against the live one, so
    # a call from a site that changed nothing is free and idempotent.
    hadBacklog*: bool                ## counted in H2Conn.backlogStreams
    wasWindowBlocked*: bool          ## counted in H2Conn.windowBlockedStreams
    owedAt*: int64                   ## nowSec at which either last became true
    awaitsClient*: bool              ## counted in H2Conn.awaitingClientStreams
    urgency*: uint8                  ## RFC 9218 priority: 0 (highest) .. 7, default 3
    incremental*: bool               ## RFC 9218: true = interleave (round-robin),
                                     ## false (default) = deliver sequentially
    eventStream: bool                ## see isEventStream

  H2Conn* = ref object of RootObj
    core*: ptr LoopCore              ## owning loop core (for WS callbacks)
    streams*: Table[uint32, H2Stream]
    waiting: Deque[uint32]           ## those of `ready` that have to wait until less
                                     ## is held of other bodies (HeldBodies)
    ready*: Deque[uint32]            ## streams whose handler is to be called
    decoder*: HpackDecoder
    parsePos*: int                   ## consumed offset in conn.rbuf
    connSendWindow*: int32
    connWindowTop: int32             ## as H2Stream.sendWindowTop
    heldSince: int64                 ## loop second since which DATA is held back for
                                     ## a larger window (tinyWindow); 0 if none is
    sendHeld: bool                   ## h2SendHeld is running: hold nothing back
    peerInitialWindow*: int32
    prefaceDone*: bool
    sawFirstFrame*: bool      ## the first frame after the preface was seen
                              ## (RFC 9113 3.4: it MUST be a SETTINGS frame)
    contStream*: uint32              ## awaiting CONTINUATION for this stream
    contEndStream*: bool
    peerDone: bool                   ## see h2PeerDone
    idleStream: uint32               ## lastStreamId and
    idleMoves: uint64                ## Connection.outMoves when the keep-alive time
                                     ## began, see h2StillIdle
    headAt*: int64                   ## nowSec since which a header block (or the
                                     ## preface) has been arriving; 0 = none is.
                                     ## See h2NoteHead
    contRefuse*: uint32              ## if non-zero, the stream now buffering its
                                     ## header block is being REFUSED with this
                                     ## error code: decode the block (keep HPACK
                                     ## in sync) but RST instead of dispatch (#233)
    headerBlock*: string
    lastStreamId*: uint32
    # Streams the SERVER closed while the client was still open (no END_STREAM
    # seen): a client's legally in-flight DATA/trailer HEADERS may race the
    # deletion, so we answer those with RST_STREAM instead of a connection error
    # (#239). A stream the client itself finished (END_STREAM) is NOT recorded --
    # a HEADERS on it is a genuine violation and stays a connection error
    # (RFC 9113 5.1, h2spec 5.1). Bounded FIFO so it cannot grow without limit.
    earlyClosed*: HashSet[uint32]
    earlyClosedQ*: Deque[uint32]
    # Streams the SERVER reset while the client was still sending: after a
    # complete response (completeStream, #404), for an error, or refused. Each is
    # mapped to the stream receive window the client still held at that moment.
    # RFC 9113 5.1 has an endpoint that sent RST_STREAM ignore the frames it
    # then receives on the stream for a while, so late DATA on these ids is
    # dropped silently (connection credit returned, no reply, no budget charge)
    # until it overruns that window. Kept apart from earlyClosed, which also
    # holds ids the CLIENT reset: DATA on those still
    # draws RST_STREAM(STREAM_CLOSED) (h2spec 5.1). Bounded FIFO, like
    # earlyClosed: that bound is the RFC's "limited period".
    serverReset*: Table[uint32, int]
    serverResetQ*: Deque[uint32]
    goingAway*: bool          ## our own drain: final GOAWAY sent, refuse new streams
    goawayLastId*: uint32     ## last-stream-id the final GOAWAY announced. RFC 9113
                              ## 6.8 forbids RAISING that id in a later GOAWAY (the
                              ## peer may already have retried everything above it
                              ## elsewhere), and lastStreamId keeps advancing after
                              ## the cutoff because a REFUSED id must advance it
                              ## (#233), so every GOAWAY after the first repeats it.
    drainNoticeSent*: bool    ## initial GOAWAY(2^31-1) sent (graceful drain notice);
                              ## new/racing streams are still processed until the
                              ## final GOAWAY(lastStreamId) sets goingAway
    peerGoneAway*: bool       ## peer sent GOAWAY (informational; no push)
    maxBody*: int
    maxHeaderList*: int
    headsMax: int                    ## for Connection.headBytes, see there
    activeStreams*: int
    # DoS budgets (0 disables), per connection. rstStreamCount only grows;
    # controlFrameCount decays, in part, on real progress and with time
    # (noteControlFrame), so it is not a per-request ratio (#234).
    maxConcurrentStreams*: int
    maxResetStreams*: int
    maxControlFrames*: int
    rstStreamCount*: int
    controlFrameCount*: int
    controlSince: int64       ## nowSec up to which time has been credited to it
    dataSinceDecay*: int      ## response DATA bytes emitted since the last
                              ## control-budget decay. Outbound progress decays
                              ## the budget just as an accepted request does: a
                              ## long download is exactly the traffic pattern
                              ## that makes a client emit thousands of benign
                              ## WINDOW_UPDATEs, and it must not be mistaken for
                              ## a flood (#335).
    resetCredit*: int         ## RST_STREAMs on closed streams the peer may
                              ## still send uncharged: one per DATA frame we
                              ## sent (see handleRstStream). Needs no cap: one
                              ## buys a 13-byte frame that costs a table lookup
    frameCredit*: int         ## no-progress WINDOW_UPDATEs and PINGs the peer has
                              ## earned by consuming response DATA (three per frame
                              ## and one per windowCreditBytes sent, capped) and by
                              ## sending DATA (one per frame); a benign
                              ## update spends one, and only an update with no
                              ## credit behind it is charged to the budget, so
                              ## a peer's flood capacity is proportional to the
                              ## useful bytes we sent it (#335).
    windowCreditBytes*: int   ## DATA bytes accumulated toward the next credit
    streamRecvWindow*: int    ## per-stream receive window we advertise
    connRecvWindow*: int      ## per-connection receive window (streaming cap)
    connRecvRemaining*: int   ## bytes the peer may still send at the connection
                              ## level before overrunning the advertised window
    pendingConnWindow*: int   ## consumed bytes not yet returned as a connection
                              ## WINDOW_UPDATE (batched at half-window)
    encTableMax*: int         ## the dynamic-table max our (static-only) encoder
                              ## currently signals to the peer's decoder (starts
                              ## at the HPACK default 4096)
    pendingTableSizeUpdate*: int  ## >=0: emit an HPACK dynamic-table-size-update
                              ## instruction of this value at the start of the
                              ## next response header block (-1 = none), owed when
                              ## the peer lowers SETTINGS_HEADER_TABLE_SIZE (#240.8)
    routeCap: int             ## the largest route maxBodySize a buffered request
                              ## on this connection had: the aggregate below must
                              ## leave room for one such body (#429)
    bufferedBytes*: int       ## total un-dispatched buffered (non-streaming)
                              ## request-body bytes held across all streams. The
                              ## connection receive window credits buffered bodies
                              ## eagerly (a body larger than the window must, or it
                              ## could never arrive), so this independent aggregate
                              ## is what caps per-connection buffered memory (#235).
    queuedBodies: int         ## complete requests that have part of it, as their
                              ## handler is yet to be called
    withheld: int             ## of the connection's window, not credited as
                              ## bufferedBytes is at its bound (settleCredit)
    holdUntil: int64          ## the deadline for that, 0: bufferedBytes is not at its
                              ## bound. -1: no longer, until one of those has its turn
                              ## and leaves room; what comes on top is refused
    inputStreams: int         ## WebSockets and streaming uploads the client has not
                              ## ended
    # Per-connection write scheduler (RFC 9218): one round-robin ready-queue per
    # urgency level (0 highest .. 7). The scheduler serves the lowest non-empty
    # urgency, popping a stream and emitting one frame; incremental streams
    # re-enqueue at the back (interleave), non-incremental at the front (deliver
    # sequentially, one stream at a time within its level).
    sendQ*: array[8, Deque[uint32]]
    wsQ: array[8, Deque[uint32]]   ## ready WebSocket streams, which take every
                                   ## other turn within their level: behind a
                                   ## non-incremental download, a frame (a ping, a
                                   ## close) would wait for the end of it
    wsTurn: bool                   ## the next turn is theirs
    scheduling*: bool         ## reentrancy guard for h2Schedule
    resuming*: bool           ## reentrancy guard for h2ResumeProducers
    resumeQueued: bool        ## one waits its turn (resumeLater)
    resumeCut*: bool          ## one waits for the next pass (LoopCore.resumes)
    # Deadline counters (#339): h2Input recomputes the connection's timeout
    # policy on EVERY input event, and h2AwaitingClient / h2BlockedOnPeerWindow
    # used to walk the whole stream table to answer it -- O(open streams) per
    # inbound frame batch, i.e. 256 entries scanned twice for every per-stream
    # WINDOW_UPDATE on a 256-stream download. These are maintained at the state
    # transitions instead; a debug build asserts them against a full scan
    # (h2CheckCounters) so drift is caught by the test suite.
    awaitingClientStreams*: int    ## streams whose request has not ended (no
                                   ## END_STREAM) and that are not an accepted
                                   ## WebSocket, which never ends (#436)
    wsStreams*: int                ## accepted WebSocket streams
    requestInput*: bool            ## the last h2Feed pass carried request frames,
                                   ## so the body deadline may be re-armed. Always
                                   ## true while wsStreams == 0; see h2Feed (#436)
    bodyProgress*: bool            ## since the body deadline was armed, an
                                   ## ordinary stream moved for real: response
                                   ## DATA went out, or upload bytes were consumed
                                   ## and their window returned
    creditGiven*: bool             ## since then, an upload that had used up its
                                   ## window got some back
    peerHeard*: bool               ## since then, input came that did not re-arm it
    backlogStreams*: int           ## streams with unsent pendingBody bytes
    windowBlockedStreams*: int     ## of those, the ones with sendWindow <= 0
                                   ## (the connection window is a single value,
                                   ## so it is checked directly, not counted)
    resumeQ: Deque[uint32]    ## streams whose parked producer may go on, for
                              ## h2ResumeProducers: see offerResume. A search of
                              ## the stream table for them, on each WINDOW_UPDATE,
                              ## cost a client with 100 parked downloads 13 bytes
                              ## a time (#478)
    # RFC 9218 PRIORITY_UPDATE that arrived before a stream's HEADERS: the raw
    # Priority field value, applied when the stream opens. Capped to bound a flood.
    pendingPriority*: Table[uint32, string]

const
  ourMaxFrameSize = defaultMaxFrameSize
  sentMaxFrame = defaultMaxFrameSize
    # Largest frame we send, also to a peer that would take more (up to 16 MiB).
    # Streams take turns by the frame, and the write buffer is checked after
    # each: one of 8 MiB held the other streams back for as long, and left no
    # backlog that ws.onDrain could report the end of (#480).
  defaultUrgency* = 3'u8          ## RFC 9218 default urgency when none is signalled
  maxPendingPriority = 128        ## cap on buffered pre-HEADERS PRIORITY_UPDATEs

proc parsePriorityField(v: string, urgency: var uint8, incremental: var bool) =
  ## Parse an RFC 9218 Priority field value (an RFC 8941 Structured Field
  ## dictionary), updating `urgency`/`incremental` in place. Recognises `u`
  ## (integer 0..7) and `i` (boolean: bare or `?1` = true, `?0` = false);
  ## unknown members and malformed values are ignored (leave the current value).
  # Index-scan the RFC 8941 dictionary in place: no split/strip/substr/parseInt
  # allocations (this runs per request carrying a `priority` header).
  const ows = {' ', '\t'}
  const sep = {' ', '\t', ','}
  var i = 0
  let n = v.len
  while i < n:
    while i < n and v[i] in sep: inc i             # skip OWS and commas
    if i >= n: break
    let ks = i                                    # member key [ks ..< ke)
    while i < n and v[i] notin ows and v[i] != '=' and v[i] != ',': inc i
    let ke = i
    let isU = ke - ks == 1 and v[ks] == 'u'
    let isI = ke - ks == 1 and v[ks] == 'i'
    while i < n and v[i] in ows: inc i
    if i < n and v[i] == '=':
      inc i
      while i < n and v[i] in ows: inc i
      let vs = i                                  # value [vs ..< ve)
      while i < n and v[i] notin ows and v[i] != ',': inc i
      let ve = i
      if isU:                                     # sf-integer 0..7 (else ignore)
        var num = 0
        var ok = ve > vs
        for k in vs ..< ve:
          if v[k] in '0'..'9' and num <= 7: num = num * 10 + (ord(v[k]) - ord('0'))
          else: ok = false; break
        if ok and num in 0 .. 7: urgency = uint8(num)
      elif isI:                                   # ?1 / anything but ?0 = true
        incremental = not (ve - vs == 2 and v[vs] == '?' and v[vs + 1] == '0')
    elif isI:
      incremental = true                          # bare boolean member = true

proc h2Conn*(c: ptr Connection): H2Conn {.inline.} =
  H2Conn(c.h2)

template closing(c: ptr Connection): bool =
  ## Nothing more of its input is to be taken, or it is closed already.
  c.state in {csClosing, csFree}

proc gone(h2: H2Conn, c: ptr Connection): bool {.inline, raises: [].} =
  ## Has the connection been closed since `h2` was taken from it? Any call into the
  ## application can do that: what it writes to another stream may find that the
  ## client has left. The slot is then free, and nothing may be queued on it, nor
  ## another stream ended under a generation that belongs to the next client. So
  ## whoever walks the streams, or goes on with one, asks after each such call
  ## (#481). Also true if only a worker's pin still holds the close up, but not
  ## while the close itself runs the last callbacks.
  cast[pointer](c.h2) != cast[pointer](h2) or
    (c.closeRequested and not c.closeInProgress)

proc findStream(h2: H2Conn, sid: uint32): ptr H2Stream {.inline, raises: [].} =
  ## nil if gone. One lookup for a proc that reads many fields: `h2.streams[sid]`
  ## hashes and probes each time it is written, and those lookups were most of the
  ## cost of a small response. Valid until the table is next changed, so look
  ## again after anything that can open or end a stream, user callbacks included.
  h2.streams.withValue(sid, st): return st
  nil

proc newH2Conn*(core: ptr LoopCore, maxBody, maxHeaderList,
                maxConcurrentStreams, maxResetStreams,
                maxControlFrames: int,
                streamRecvWindow = 1024 * 1024,
                connRecvWindow = 1024 * 1024): H2Conn =
  H2Conn(
    core: core,
    decoder: initHpackDecoder(4096, maxDecoded = maxHeaderList),
    connSendWindow: defaultInitialWindow,
    connWindowTop: defaultInitialWindow,
    peerInitialWindow: defaultInitialWindow,
    maxBody: maxBody,
    maxHeaderList: maxHeaderList,
    headsMax: headsMax(maxHeaderList, maxConcurrentStreams),
    maxConcurrentStreams: maxConcurrentStreams,
    maxResetStreams: maxResetStreams,
    maxControlFrames: maxControlFrames,
    streamRecvWindow: max(streamRecvWindow, int(defaultInitialWindow)),
    connRecvWindow: max(connRecvWindow, int(defaultInitialWindow)),
    connRecvRemaining: max(connRecvWindow, int(defaultInitialWindow)),
    encTableMax: 4096, pendingTableSizeUpdate: -1)

proc sendOurSettings(c: ptr Connection) =
  var payload = ""
  payload.addSetting(setHeaderTableSize, 4096)
  payload.addSetting(setEnablePush, 0)
  payload.addSetting(setMaxConcurrentStreams,
                     uint32(h2Conn(c).maxConcurrentStreams))
  payload.addSetting(setMaxFrameSize, uint32(ourMaxFrameSize))
  # Advertise our per-stream receive window. The HTTP/2 default is only 64 KiB,
  # which throttles uploads to (window / round-trip): a large streaming upload,
  # especially on an async/manualAck handler that replenishes the window on
  # consumption, drains it and stalls each cycle. A larger window keeps the pipe
  # full (bandwidth-delay product). Bounded per stream by this value and per
  # connection by connRecvWindow (see the DATA flow-control handling).
  payload.addSetting(setInitialWindowSize, uint32(h2Conn(c).streamRecvWindow))
  payload.addSetting(setEnableConnectProtocol, 1)   # RFC 8441 WebSockets
  payload.addSetting(setNoRfc7540Priorities, 1)     # RFC 9218 prioritization
  c.wbuf.addFrameHeader(payload.len, ftSettings, 0, 0)
  c.wbuf.add payload
  # Grow the connection-level receive window from the fixed 64 KiB default to
  # connRecvWindow, so the whole connection (not just one stream) can keep a
  # large upload in flight. Streaming-body bytes are credited back on
  # consumption, so this doubles as the cap on total un-consumed upload buffer.
  let connGrow = h2Conn(c).connRecvWindow - int(defaultInitialWindow)
  if connGrow > 0:
    c.wbuf.addWindowUpdate(0, connGrow)

proc goawayLast(h2: H2Conn): uint32 {.inline.} =
  ## The last-stream-id to put in a GOAWAY. Normally the high-water mark, but once
  ## the final GOAWAY has announced a cutoff it is frozen: RFC 9113 6.8 says an
  ## endpoint MUST NOT increase the value it sends, because the peer may already
  ## have retried every stream above it on another connection. lastStreamId does
  ## keep moving after the cutoff -- a refused id must advance it so the frames
  ## pipelined behind it are not read as frames on an idle stream (#233) -- so the
  ## two have to be tracked separately.
  if h2.goingAway: h2.goawayLastId else: h2.lastStreamId

proc connError(h2: H2Conn, c: ptr Connection, err: uint32) =
  if h2.gone(c): return
  # Freeze the cutoff here too, rather than relying on this being the last GOAWAY
  # the connection ever sends. It is, today, only because h2Feed's loop condition
  # (`while not c.closing`) stops parsing the moment this runs -- a
  # non-local invariant for a MUST NOT in RFC 9113 6.8. Setting goingAway makes
  # goawayLast return the value announced below for every later caller, so the
  # guarantee holds even if a future path manages to queue a second GOAWAY (or
  # refuse a stream, raising lastStreamId) after this one. Safe for the other
  # goingAway readers: h2GoawayNotice and h2Goaway early-return (the connection
  # is already closing, and this GOAWAY is the cutoff they would have sent), and
  # the drain sweep skips a connection that is not csActive.
  if not h2.goingAway:
    h2.goawayLastId = h2.lastStreamId
    h2.goingAway = true
  c.wbuf.addGoaway(h2.goawayLast, err)
  c.closeAfterFlush = true
  c.state = csClosing

const goawayMaxStreamId = 0x7fffffff'u32
  ## RFC 9113 6.8: the initial graceful-shutdown GOAWAY uses the maximum stream
  ## id so the peer keeps processing in-flight/racing streams until the final
  ## GOAWAY carries the real last-accepted id.

proc h2GoawayNotice*(c: ptr Connection) =
  ## Step 1 of the RFC 9113 6.8 two-step graceful drain (as Go/Node do): send
  ## GOAWAY(2^31-1, NO_ERROR) as a shutdown *notice*. It does NOT set goingAway,
  ## so streams already on the wire (and new ones during the grace window) are
  ## still accepted and completed; h2Goaway later sends the real cutoff.
  let h2 = h2Conn(c)
  if h2 == nil or h2.goingAway or h2.drainNoticeSent: return
  h2.drainNoticeSent = true
  c.wbuf.addGoaway(goawayMaxStreamId, 0'u32)

proc h2Goaway*(c: ptr Connection, err = errNoError) =
  ## Step 2 (or the immediate cutoff): refuse new streams (RFC 9113 6.8) and send
  ## GOAWAY up to the last accepted stream. Existing streams finish. `err` is
  ## NO_ERROR for a graceful drain or an expired timeout, and ENHANCE_YOUR_CALM
  ## when the peer's own volume forced the close (see closeWithGoaway).
  let h2 = h2Conn(c)
  if h2 == nil or h2.goingAway: return
  h2.goingAway = true
  h2.goawayLastId = h2.lastStreamId   # the cutoff; no later GOAWAY may exceed it
  c.wbuf.addGoaway(h2.goawayLastId, err)

proc creditConn(h2: H2Conn, c: ptr Connection, n: int) {.gcsafe, raises: [].}

const refuseSilent = high(uint32)
  ## handleHeaders refusal sentinel: decode the block, dispatch nothing, and
  ## send no RST_STREAM (a trailer section on a stream we have reset, #404). Not a
  ## valid error code on the wire.

const maxEarlyClosed = 256
  ## Cap on remembered server-early-closed stream ids (bounds the racing-frame
  ## tolerance window; a flood of new streams evicts old entries FIFO).

proc recordEarlyClosed(h2: H2Conn, sid: uint32) {.raises: [].} =
  ## Remember `sid` as closed by the server while the client was still open, so a
  ## racing frame gets RST_STREAM (tolerated) rather than a connection error (#239).
  ##
  ## The set is the truth; earlyClosedQ only fixes the eviction order. An id the
  ## tolerance branch in handleHeaders has consumed (`earlyClosed.excl sid`) stays
  ## in the queue, so the ring can hold fewer than maxEarlyClosed *live* ids --
  ## never more, and evicting a consumed slot is a no-op `excl`, so no live entry
  ## is ever dropped early by one. That is the cheap half of the deal; the
  ## duplicate guard below is the other, and it is what keeps one id from
  ## occupying several slots and evicting the rest of the window.
  ##
  ## So memory is never at stake: the queue keeps this FIFO-bounded at
  ## maxEarlyClosed entries whatever the peer does. The only thing churn can cost
  ## is WHICH live ids survive, which is why handleHeaders does not record a
  ## refusal that earned no tolerance in the first place (END_STREAM, or a
  ## self-dependency).
  if sid in h2.earlyClosed: return
  h2.earlyClosed.incl sid
  h2.earlyClosedQ.addLast sid
  if h2.earlyClosedQ.len > maxEarlyClosed:
    h2.earlyClosed.excl h2.earlyClosedQ.popFirst()

proc recordServerReset(h2: H2Conn, sid: uint32, window: int) {.raises: [].} =
  ## Remember that we reset `sid` while the client was still sending, with `window`
  ## bytes of stream receive window still granted to it (#404). A stream whose last
  ## frame is the one in error may be in here too, and needs it not: that costs this
  ## connection a slot, no more. FIFO-bounded at maxEarlyClosed like
  ## recordEarlyClosed; an id consumed early (absorbAfterReset, END_STREAM or an
  ## overrun) leaves a stale queue slot whose eviction is a no-op `del`. Ids are
  ## never reused, so an id is recorded at most once.
  if sid in h2.serverReset: return
  h2.serverReset[sid] = max(window, 0)
  h2.serverResetQ.addLast sid
  if h2.serverResetQ.len > maxEarlyClosed:
    h2.serverReset.del h2.serverResetQ.popFirst()

proc absorbAfterReset(h2: H2Conn, sid: uint32, length: int,
                      endStream: bool): bool {.raises: [].} =
  ## Late DATA on a stream we reset (#404): true
  ## means drop the frame silently (RFC 9113 5.1). The frame is charged against
  ## the stream window the client held at reset, so the drop is bounded by
  ## exactly what it was allowed to send; one that overruns it is a flow-control
  ## violation, the entry is forgotten and the frame (with any later one) takes
  ## the ordinary closed-stream path. END_STREAM ends the tolerance: the client
  ## has nothing more to send. The caller still returns the frame's connection
  ## credit, which equals what it consumed from connRecvRemaining.
  var left = -1
  h2.serverReset.withValue(sid, w):
    w[] -= length
    left = w[]
  do:
    return false
  if left < 0 or endStream: h2.serverReset.del(sid)
  left >= 0

proc offerResume(h2: H2Conn, sid: uint32, st: var H2Stream) {.inline.} =
  ## Queue a parked producer for h2ResumeProducers if its backlog has room again.
  ## To be called wherever that may have become true: a drain callback was
  ## registered (h2ArmDrain), or some of the backlog went out (emitOneFrame).
  if st.respBackedUp and not st.inResumeQ and
      st.pendingBody.len - st.pendingPos < respHighWater:
    st.inResumeQ = true
    h2.resumeQ.addLast sid

proc syncSendState(h2: H2Conn, st: var H2Stream) {.inline.} =
  ## Reconcile a stream's contribution to backlogStreams / windowBlockedStreams
  ## after anything that can change its backlog or send window (#339). Compares
  ## against the cached flags, so it is idempotent and costs two branches when
  ## nothing moved. Call it after EVERY mutation of pendingBody / pendingPos /
  ## sendWindow; the debug-only h2CheckCounters catches a missed call.
  let backlog = st.pendingBody.len > st.pendingPos
  if backlog != st.hadBacklog:
    st.hadBacklog = backlog
    if backlog:
      inc h2.backlogStreams
      st.owedAt = h2.core.nowSec
    else: dec h2.backlogStreams
  let blocked = backlog and st.sendWindow <= 0
  if blocked != st.wasWindowBlocked:
    st.wasWindowBlocked = blocked
    if blocked:
      inc h2.windowBlockedStreams
      st.owedAt = h2.core.nowSec
    else: dec h2.windowBlockedStreams

proc stopAwaiting(h2: H2Conn, st: var H2Stream) {.inline.} =
  ## Drop this stream from awaitingClientStreams. Idempotent.
  if st.awaitsClient:
    st.awaitsClient = false
    dec h2.awaitingClientStreams

proc noteEndStream(h2: H2Conn, st: var H2Stream) {.inline.} =
  ## The client half-closed this stream: it no longer awaits client bytes, so it
  ## drops out of awaitingClientStreams (#339). Idempotent.
  st.endStreamSeen = true
  stopAwaiting(h2, st)
  if st.takesInput:
    st.takesInput = false
    dec h2.inputStreams

proc attachWs(h2: H2Conn, st: var H2Stream, w: WsConn) =
  ## The stream is an accepted WebSocket from here on. It has no request body
  ## left to wait for (its END_STREAM is the end of the WebSocket), so it leaves
  ## awaitingClientStreams: the ping/pong keepalive governs it instead (#436).
  st.ws = w
  inc h2.wsStreams
  stopAwaiting(h2, st)

proc detachWs(h2: H2Conn, st: var H2Stream): WsConn =
  ## Take the WsConn off a stream that is ending; nil if it has none. The only
  ## way `ws` is cleared, so wsStreams stays exact.
  if st.ws != nil:
    result = WsConn(st.ws)
    st.ws = nil
    dec h2.wsStreams

proc dropStreamCounters(h2: H2Conn, st: var H2Stream) {.inline.} =
  ## Remove a stream from every deadline counter just before it leaves the
  ## table (#339). Idempotent, so every removal path can call it blindly; it
  ## must run AFTER teardownStream's recordEarlyClosed, which still needs to see
  ## the real endStreamSeen.
  h2.noteEndStream(st)
  if st.hadBacklog:
    st.hadBacklog = false
    dec h2.backlogStreams
  if st.wasWindowBlocked:
    st.wasWindowBlocked = false
    dec h2.windowBlockedStreams

proc bufferedMax(h2: H2Conn): int =
  ## Of bodies whose handler is not called yet, those still arriving included.
  max(h2.connRecvWindow, max(h2.maxBody, h2.routeCap))

func mayWithhold(h2: H2Conn): bool =
  ## Over the bound: only while there is a request whose turn makes room, no open upload
  ## that needs the window, and not for ever, as the handlers may be waiting for what the
  ## client cannot send.
  h2.queuedBodies > 0 and h2.inputStreams == 0 and
    (h2.holdUntil == 0 or h2.core.nowSec < h2.holdUntil)

proc settleCredit(h2: H2Conn, c: ptr Connection) =
  ## Give back what handleData has withheld of the connection's window, unless that is
  ## still what is to be done. It can be withheld once only for what is over the bound
  ## then, or a client could add a window each time.
  if h2.withheld == 0: return
  let over = h2.bufferedBytes > h2.bufferedMax
  if over and h2.mayWithhold: return
  h2.holdUntil = if over: -1 else: 0
  h2.creditGiven = true              # even if the client had a little left
  let n = h2.withheld
  h2.withheld = 0
  h2.creditConn(c, n)

proc unreserve(h2: H2Conn, c: ptr Connection, st: var H2Stream) {.inline.} =
  ## The stream's body leaves bufferedBytes: its handler is called, or never will be.
  if st.bufferedCounted == 0: return
  h2.bufferedBytes -= st.bufferedCounted
  st.bufferedCounted = 0
  if st.dispatched: dec h2.queuedBodies
  h2.settleCredit(c)

proc queueBody(h2: H2Conn, sid: uint32, st: var H2Stream) {.inline.} =
  ## A buffered request is complete. What it has of bufferedBytes it keeps until its
  ## handler is called, which may take a while (asyncRunning, HeldBodies).
  st.rs.bodyEnded = true
  st.dispatched = true
  if st.bufferedCounted > 0: inc h2.queuedBodies
  h2.ready.addLast sid

proc noteIfClientLeft(h2: H2Conn, c: ptr Connection, sid: uint32,
                      st: H2Stream) =
  ## Record a dispatched stream that ends before its response (or its WebSocket)
  ## was complete, so a handler's later `req.blocking` knows why (#433).
  if st.dispatched and
      (if st.ws != nil: not WsConn(st.ws).appClosed
       else: not st.rs.fileAnswer and
         (not st.rs.responded or st.respPhase == rpStreaming)):
    noteClientLeft(h2.core, reqKey(c.fd, c.gen, sid, 0))

proc teardownStream(h2: H2Conn, c: ptr Connection, sid: uint32,
                    outcome = RequestOutcome.Aborted) {.gcsafe, raises: [].} =
  ## The single stream-removal primitive for every teardown path (normal
  ## completion, RST_STREAM in either direction, stream error, connection
  ## close). It reconciles outstanding flow-control credit and fires any parked
  ## handler callbacks so no path leaks a connection-window grant (#231) or
  ## strands an async handler (#232):
  ##   * return the stream's un-credited connection-window bytes (connDeferred)
  ##     so an abnormal end cannot drain connRecvRemaining and deadlock later
  ##     uploads on the connection;
  ##   * end a live WebSocket, whose onClose (1006) is then due;
  ##   * deliver onBodyCb(last=true) to a streaming request sink, so a handler
  ##     suspended in await req.read() resumes at EOF and its reader-table entry
  ##     is released instead of leaking;
  ##   * fire a parked onRespDrain so a producer suspended in await res.drained()
  ##     wakes and runs its finally/defer cleanup.
  ## The stream is removed BEFORE the callbacks run, so a callback that responds
  ## (res.send/res.write) sees the stream already gone and cannot double-delete
  ## or double-decrement activeStreams.
  ##
  ## `outcome` is how the request ends unless its response went out in full
  ## (completeStream, which has reported it by now) (#430).
  # withValue (not h2.streams[sid]) so this stays raises:[] -- the Table `[]`
  # accessor raises KeyError, which would flag the whole res.send path in the
  # strict-effect async build even behind the membership guard.
  if h2.gone(c): return                   # its close ends them all
  let (fd, gen) = (c.fd, c.gen)           # the callbacks may free the slot
  var bodyCb: BodyCb = nil
  var drainCb: RespDrain = nil
  h2.streams.withValue(sid, st):
    if not st.endStreamSeen:
      # Closed with the client still sending: its in-flight frames may race this
      # deletion, so remember the id to answer them with RST rather than GOAWAY.
      h2.recordEarlyClosed(sid)
    if st.connDeferred > 0:
      h2.creditConn(c, st.connDeferred)
      st.connDeferred = 0
    if st.bufferedCounted > 0: h2.unreserve(c, st[])   # its buffered-memory reservation
    if h2.core.bodiesHeld > 0 and st.started and not st.rs.reqStreaming:   # see h2Start
      h2.core.endBody reqKey(c.fd, c.gen, sid, 0)
    noteIfClientLeft(h2, c, sid, st[])
    let w = detachWs(h2, st[])
    if w != nil: wsStreamClosed(h2.core, c, w)    # ahead of `keep`, for its onClose
    fillHead(h2.core, st.rs, st.headers)
    h2.core.keep reqKey(c.fd, c.gen, sid, 0)      # knows by that what to keep
    c.headBytes -= st.headHeld
    endLife(h2.core, st.rs, outcome)
    bodyCb = st.rs.onBodyCb
    st.rs.onBodyCb = nil
    drainCb = st.rs.onRespDrain
    st.rs.onRespDrain = nil
    st.respBackedUp = false
    dropStreamCounters(h2, st[])          # and from the deadline counters (#339)
  do:
    return                                # not present (already gone)
  h2.streams.del(sid)
  dec h2.activeStreams
  h2.core.endSink(bodyCb)
  h2.core.endDrain(drainCb, fd, gen, sid)

proc resetStream(h2: H2Conn, c: ptr Connection, sid: uint32, err: uint32) =
  ## Reset a stream for a reason of our own (a handler's abort, a deadline). For
  ## a frame of the peer that is in error, see streamError.
  # RFC 9113 5.1 forbids RST_STREAM on an idle stream id (one never opened): a
  # peer must treat RST-on-idle as a connection PROTOCOL_ERROR. Only emit the
  # reset for an id we have actually seen (<= lastStreamId); an idle-id caller
  # (e.g. a self-dependency PRIORITY on stream 2^n never opened) just tears down
  # whatever is present (nothing) without an illegal reset.
  if h2.gone(c): return
  if sid != 0 and sid <= h2.lastStreamId:
    c.wbuf.addRstStream(sid, err)
  h2.streams.withValue(sid, st):
    if not st.endStreamSeen: h2.recordServerReset(sid, st.recvRemaining)
  h2.teardownStream(c, sid)

proc noteReset(h2: H2Conn, c: ptr Connection) =
  ## Rapid Reset (CVE-2023-44487): a peer that opens streams and has them reset
  ## at once costs handler work while never holding concurrency. Cap the
  ## cumulative resets of a connection.
  inc h2.rstStreamCount
  if h2.maxResetStreams > 0 and h2.rstStreamCount > h2.maxResetStreams:
    h2.connError(c, errEnhanceYourCalm)

proc streamError(h2: H2Conn, c: ptr Connection, sid: uint32, err: uint32) =
  ## Answer a stream error of the peer with RST_STREAM. Once the handler was
  ## called, this ends the request early exactly as a RST_STREAM of the peer would
  ## (CVE-2025-8671), so it counts as one: the slot is free again while the
  ## handler may still run. May close the connection.
  let st = h2.findStream(sid)
  let counts = st != nil and st.started and not st.resetCounted
  h2.resetStream(c, sid, err)
  if counts: h2.noteReset(c)

proc completeStream(h2: H2Conn, c: ptr Connection, sid: uint32) {.gcsafe, raises: [].} =
  ## The response's final frame (END_STREAM on HEADERS, DATA or the trailer
  ## section) has just been appended to c.wbuf: drop the stream. Every
  ## "response complete" site goes through here rather than straight to
  ## teardownStream, because a response can complete while the request is still
  ## open -- a refused Extended CONNECT (router.ws's 426/400), or an early
  ## answer such as a 413 to a streaming route whose body is still arriving.
  ## The stream would then be half-closed (local) from the client's point of
  ## view, so it keeps sending into an id we have already forgotten. RFC 9113
  ## 8.1 lets the server ask it to stop without error: RST_STREAM(NO_ERROR)
  ## after the complete response (#404). Appended here, i.e. after the
  ## END_STREAM frame in wbuf order on every path, the scheduler's included.
  ##
  ## teardownStream does the rest exactly as for any early close: the id lands
  ## in earlyClosed (endStreamSeen is still false) so the client's in-flight
  ## frames are tolerated, connDeferred is returned to the connection window,
  ## and a pending onBody sink gets last=true so a handler parked in
  ## `await req.read()` resumes. A request the client already finished gets no
  ## RST (the common case is unchanged on the wire), and neither does an
  ## accepted WebSocket, whose stream never ends through this path.
  ##
  ## The reset id is also recorded in serverReset with the stream window the
  ## client still holds, so the DATA it already had in flight is ignored as
  ## RFC 9113 5.1 requires once we have sent RST_STREAM, rather than answered
  ## frame by frame with RST_STREAM(STREAM_CLOSED) and charged to the
  ## control-frame budget.
  var rst = false
  var window = 0
  h2.streams.withValue(sid, st):
    rst = not st.endStreamSeen and st.ws == nil
    window = st.recvRemaining
    fillHead(h2.core, st.rs, st.headers)
    endLifeAt(h2.core, c, st.rs, st.headHeld)
  if rst:
    c.wbuf.addRstStream(sid, errNoError)
    h2.recordServerReset(sid, window)
  h2.teardownStream(c, sid)

const
  windowCreditBytes = 256
    ## Response DATA bytes that earn one uncharged no-progress WINDOW_UPDATE,
    ## on top of the per-frame floor noteDataProgress grants. Real clients
    ## return credit per tens of KiB; 256 leaves a 100x margin for odd ones
    ## while an attacker still gets only a few frames per KiB we sent. It is
    ## also the threshold below which an increment counts as a dribble (see
    ## isWindowDribble): the server picks the DATA frame size, so bytes alone
    ## cannot decide what a correct client owes us, but no correct client asks
    ## for more data in sub-256-byte pieces while holding the window it is
    ## crediting under 256 bytes.
  minWindow = 1024'i32
    ## A window smaller than this may be worth waiting on (tinyWindow).
  frameCreditCap = 4
    ## frameCredit is capped at this many times maxControlFrames, so a long
    ## quiet download cannot bank an unbounded flood allowance.

proc noteControlProgress(h2: H2Conn, times = 1) =
  ## An accepted request partially forgives the control-frame budget instead of
  ## zeroing it. Zeroing made maxControlFrames a per-request ratio (interleaving
  ## one minimal request per ~maxControlFrames control frames sustained a flood
  ## forever); a bounded decay caps the sustained ratio instead (#234).
  if h2.maxControlFrames <= 0: return
  let forgive = max(1, h2.maxControlFrames div 10)
  h2.controlFrameCount = max(0, h2.controlFrameCount - forgive * times)

proc noteControlFrame(h2: H2Conn, c: ptr Connection, n = 1) =
  ## Budget control/overhead frames (PING incl. ACK, SETTINGS per entry,
  ## WINDOW_UPDATE / PRIORITY / GOAWAY / unknown types). The charge lands
  ## before the reply a frame forces, so an RST_STREAM we emit in answer is
  ## paid for by the frame that caused it, not charged a second time (the one
  ## exception is the CONTINUATION refusal, which charges its own reply). `n`
  ## charges an amplifying frame per unit of work
  ## it forces (e.g. SETTINGS charges per entry). A real request only *decays*
  ## the counter (noteControlProgress), so a genuine few-frames-per-request ratio
  ## never trips while a flood with negligible real progress does.
  ##
  ## Time forgives as well, a tenth of the budget each second: keep-alive PINGs on a
  ## connection that opens no request for hours are no flood (#575). Not in
  ## the first second, so a burst never gets more than the budget.
  let now = h2.core.nowSec
  if h2.controlFrameCount == 0: h2.controlSince = now
  elif now - h2.controlSince >= 2:
    h2.noteControlProgress(int(min(now - h2.controlSince - 1, 10)))
    h2.controlSince = now - 1
  h2.controlFrameCount += n
  if h2.maxControlFrames > 0 and h2.controlFrameCount > h2.maxControlFrames:
    h2.connError(c, errEnhanceYourCalm)

proc earnCredit(h2: H2Conn, n: int) {.inline.} =
  h2.frameCredit = min(h2.frameCredit + n, frameCreditCap * h2.maxControlFrames)

proc noteDataProgress(h2: H2Conn, n: int, frames = 1) {.inline.} =
  ## Outbound DATA is real progress too, so decay the control-frame budget on
  ## it as well as on accepted requests (#335). A 1 GiB download makes a
  ## legitimate client emit tens of thousands of WINDOW_UPDATEs while few or no
  ## new requests arrive to decay the counter; budgeting those without a
  ## matching decay tripped GOAWAY(ENHANCE_YOUR_CALM) mid-transfer. Decaying per
  ## respHighWater of body sent keeps the ratio the budget is really about --
  ## overhead frames per unit of useful work -- while a flood that produces no
  ## response bytes still decays nothing and trips as before.
  ##
  ## `n` is the body bytes just emitted and `frames` the number of DATA frames
  ## they went out in, so the caller must pass both honestly: h2WriteDirect
  ## emits a whole run of frames in one call.
  if h2.maxControlFrames <= 0 or n <= 0: return
  # Earn credit for the no-progress WINDOW_UPDATEs this DATA will provoke (see
  # noteIdleFrame). Credit survives a zero counter, unlike the decay
  # below: the updates for these bytes arrive AFTER we send them, typically in
  # a burst while the counter is still zero, and they must not be charged then.
  #
  # Every frame earns a floor of three credits on top of the per-windowCreditBytes
  # rate: one stream-level and one connection-level WINDOW_UPDATE per DATA frame
  # is the finest acknowledgement granularity a correct client can have, some send a
  # PING with them to measure the bandwidth (#575), and WE
  # choose the frame size. An SSE producer flushing 16-byte events used to earn
  # credit per 256 bytes while spending it per frame acked, so a perfectly
  # behaved client was torn down after ~1000 events; the floor makes the credit
  # track frames, which is what the peer's reply rate actually follows.
  h2.windowCreditBytes += n
  var earned = h2.windowCreditBytes div windowCreditBytes
  h2.windowCreditBytes -= earned * windowCreditBytes
  earned += 3 * max(frames, 1)
  h2.earnCredit(earned)
  h2.resetCredit += max(frames, 1)
  if h2.controlFrameCount == 0:
    h2.dataSinceDecay = 0          # nothing owed: don't carry decay forward
    return
  h2.dataSinceDecay += n
  while h2.dataSinceDecay >= respHighWater and h2.controlFrameCount > 0:
    h2.dataSinceDecay -= respHighWater
    h2.noteControlProgress()

proc noteIdleFrame(h2: H2Conn, c: ptr Connection) =
  ## A WINDOW_UPDATE that unblocked nothing (connection-level credit while no
  ## stream was waiting on the connection window, or credit for a stream that
  ## is already closed). Legitimate clients send these all the time on a long
  ## download: the connection window is usually wide open, so every conn update
  ## is "idle", and the credit for a stream's final bytes lands after the
  ## stream closed (RFC 9113 5.1 requires tolerating those). But a client can
  ## only return credit for DATA it received, so the benign rate is bounded by
  ## the bytes we sent: spend a credit earned in noteDataProgress when there is
  ## one, and charge the control-frame budget only when there is none. A peer
  ## that holds a stream open and floods 13-byte updates while we send it
  ## nothing therefore still trips ENHANCE_YOUR_CALM after maxControlFrames,
  ## exactly as before #335, while a client returning credit in pieces as small
  ## as windowCreditBytes never does, nor does one acking every DATA frame we
  ## emit on both the stream and the connection (noteDataProgress earns the
  ## credits for exactly that shape). A PING is paid for in the same way.
  ##
  ## This is the charge for an update that unblocked nothing. An update that
  ## unblocks a *sliver* is charged by isWindowDribble instead, straight to the
  ## budget.
  if h2.frameCredit > 0:
    dec h2.frameCredit
  else:
    h2.noteControlFrame(c)

func isWindowDribble(inc, window: int, waiting: bool): bool {.inline.} =
  ## Is this WINDOW_UPDATE a data dribble: a sub-windowCreditBytes increment
  ## that leaves the window it credits still under windowCreditBytes while bytes
  ## are waiting on that window? `inc` is the increment, `window` the resulting
  ## window, `waiting` whether anything is actually blocked on it (a stream
  ## backlog at stream level, a stream blocked on the connection window at
  ## connection level).
  ##
  ## That is the CVE-2019-9511 data-dribble shape, and the headline vector of
  ## #234: after SETTINGS_INITIAL_WINDOW_SIZE=0, WINDOW_UPDATE(sid, 1) forces a
  ## 1-byte DATA frame plus a full scheduler pass per 13-byte frame. It unblocks
  ## a send, so neither the idle-update charge nor the credit pool sees it. A
  ## real client never asks for more data in pieces this small while holding the
  ## window under 256 bytes: it either has a real window to offer or none at
  ## all. The caller therefore charges a dribble to the control-frame budget
  ## DIRECTLY, not to the credit pool -- the 1-byte frames it forces would
  ## otherwise bank (two credits each, see noteDataProgress) exactly the credit
  ## that pays for it.
  waiting and inc < windowCreditBytes and window < windowCreditBytes

func tinyWindow(window, top: int32): bool {.inline.} =
  ## Should DATA that does not fit `window` wait for more of it, as most of the
  ## window the client gave (`top`) is still to come back? A client that returns
  ## credit for each frame returns a tiny piece for a tiny frame, and a tiny frame
  ## sent into that brings the next: the pieces never merge again. A download next
  ## to a WebSocket with small messages came down to frames of 4 bytes, and as
  ## window updates of that size are what a flood looks like (isWindowDribble), to
  ## a GOAWAY (#471). RFC 1122 4.2.3.4 has the same rule for TCP.
  ##
  ## Half of a small window is enough, so a client that only ever has a few bytes
  ## to offer gets them at once. For one that sends nothing before it has all of
  ## its window back, or means to take a few bytes at a time, h2SendHeld ends the
  ## wait after a second.
  window < min(minWindow, top div 2)

# --- response serialization ------------------------------------------------

proc encodeValue(hb: var string, name, val: string) =
  if validFieldValue(val): encodeHeader(hb, name, val)
  else: encodeHeader(hb, name, wireValue(val))

proc encodeField(hb: var string, name, val: string) =
  ## Encode one header or trailer field the application supplied, by the rule that
  ## all protocols share (fieldrules.sendableField). HPACK would carry anything,
  ## and a relay that writes the section out as HTTP/1.1 would then see a split
  ## response. Names go out lowercase; the copy for that is only made for a name
  ## that is not.
  if not sendableField(name): return
  if isLowerAscii(name): hb.encodeValue(name, val)
  else: hb.encodeValue(name.toLowerAscii, val)

proc emitTableSizeUpdate(h2: H2Conn, hb: var string) =
  ## Prepend a pending HPACK dynamic-table-size-update instruction (RFC 7541
  ## 4.2) to a response header block. Our encoder is static-only, but when the
  ## peer lowers SETTINGS_HEADER_TABLE_SIZE the decoder still requires us to
  ## signal the reduced maximum before the next block, or it raises
  ## COMPRESSION_ERROR (nghttp2 does when the peer sets it to 0). Emitted once,
  ## by whichever header block is serialized first after the change (#240.8).
  if h2.pendingTableSizeUpdate >= 0:
    encodeInt(hb, h2.pendingTableSizeUpdate, 5, 0x20)
    h2.pendingTableSizeUpdate = -1

proc emitHeaderBlock(h2: H2Conn, c: ptr Connection, sid: uint32,
                     hb: string, firstFrameFlags: uint8 = 0) =
  ## Chunk an encoded header block into a HEADERS frame followed by CONTINUATION
  ## frames, each <= sentMaxFrame, with END_HEADERS on the last fragment (RFC
  ## 9113 6.2 / 6.10). `firstFrameFlags` (e.g. flagEndStream) rides the first
  ## frame only. One home for the easy-to-get-wrong CONTINUATION-splitting rule.
  var off = 0
  var first = true
  while first or off < hb.len:
    let chunk = min(hb.len - off, sentMaxFrame)
    var flags = if off + chunk >= hb.len: flagEndHeaders else: 0'u8
    if first: flags = flags or firstFrameFlags
    c.wbuf.addFrameHeader(chunk,
      (if first: ftHeaders else: ftContinuation), flags, sid)
    if chunk > 0:
      let at = c.wbuf.len
      c.wbuf.setLen(at + chunk)
      copyMem(addr c.wbuf[at], unsafeAddr hb[off], chunk)
    off += chunk
    first = false

proc emitTrailers(h2: H2Conn, c: ptr Connection, sid: uint32) =
  ## Emit a streamed response's trailer section as a trailing HEADERS frame
  ## carrying END_STREAM, then drop the stream. Called once the response body
  ## has fully drained; HEADERS are not flow-controlled, so this always fits.
  if sid notin h2.streams: return
  template st: H2Stream = h2.streams[sid]
  var hb = ""
  h2.emitTableSizeUpdate(hb)
  for (name, val) in st.respTrailers:
    encodeField(hb, name, val)
  emitHeaderBlock(h2, c, sid, hb, flagEndStream)
  h2.completeStream(c, sid)

proc compactPendingBody*(st: var H2Stream) {.inline.} =
  ## Reclaim the already-sent prefix [0, pendingPos) of a stream's response
  ## backlog. Compacting only on a full drain (pendingPos == len) was the bug in
  ## #331: a producer that keeps the backlog non-zero (the normal shape of a
  ## download -- the scheduler drains all but a few bytes, the producer is
  ## resumed and appends another chunk behind the dead prefix) never hit that
  ## case, so pendingBody grew by the whole response. Backpressure could not see
  ## it either, because bufferedAmount / h2Writable measure `len - pendingPos`.
  ##
  ## Threshold: compact once the dead prefix is at least respHighWater AND at
  ## least as large as the live remainder. Both halves matter:
  ##   * the absolute floor keeps small responses from memmoving on every frame;
  ##   * "prefix >= remainder" makes the copying O(1) amortised per byte sent
  ##     (each compaction moves no more bytes than it reclaims), so a handler
  ##     that ignores backpressure and queues one huge chunk cannot turn this
  ##     into an O(n^2) memmove storm.
  ## Together they bound a well-behaved producer's buffer at roughly
  ## 2 x respHighWater plus one write chunk instead of the whole response.
  if st.pendingPos == 0: return
  let rest = st.pendingBody.len - st.pendingPos
  if rest == 0:
    st.pendingBody.setLen 0
    st.pendingPos = 0
    return
  if st.pendingPos < respHighWater or st.pendingPos < rest: return
  moveMem(addr st.pendingBody[0], addr st.pendingBody[st.pendingPos], rest)
  st.pendingBody.setLen rest
  st.pendingPos = 0

proc h2Sendable(h2: H2Conn, st: H2Stream): bool =
  ## Can this stream emit a frame right now, ignoring the connection window
  ## (which gates the whole pass, not queue membership)? A backlog needs its
  ## own send window; an empty backlog is sendable only when it still owes a
  ## terminal frame -- END_STREAM for a response, the close for a WebSocket.
  let backlog = st.pendingBody.len - st.pendingPos
  if backlog > 0: return st.sendWindow > 0
  if st.ws != nil: return WsConn(st.ws).wantClose
  st.pendingIsLast

template takesTurns(st: ptr H2Stream): bool =
  ## Is this one for wsQ?
  st.ws != nil or st.eventStream

proc h2Enqueue(h2: H2Conn, sid: uint32) =
  ## Add a stream to the round-robin ready-queue if it can send now and is not
  ## already queued (O(1) dedupe via inSendQ).
  let st = h2.findStream(sid)
  if st == nil: return
  if not st.inSendQ and h2.h2Sendable(st[]):
    st.inSendQ = true
    if st.takesTurns: h2.wsQ[st.urgency].addLast(sid)
    else: h2.sendQ[st.urgency].addLast(sid)

proc noteDataSent(h2: H2Conn, c: ptr Connection, isWs: bool) {.inline.} =
  ## A DATA frame just went into wbuf: the peer's window let it through.
  inc c.outMoves
  if isWs:
    c.stall.wsMoved = true
    c.stall.wsEnd = c.stall.taken + pendingOut(c)
  else:
    h2.bodyProgress = true
    c.stall.moved = true
    c.stall.respEnd = c.stall.taken + pendingOut(c)

proc holdBack(h2: H2Conn, st: H2Stream, want: int): bool =
  ## Is a frame of `want` bytes, the most this stream could send now, to wait for a
  ## larger window? See tinyWindow. A piece that ends the backlog never waits.
  if want == 0 or h2.sendHeld or min(st.sendWindow, h2.connSendWindow) >= want:
    return false
  result = tinyWindow(h2.connSendWindow, h2.connWindowTop) or
           tinyWindow(st.sendWindow, st.sendWindowTop)
  if result and h2.heldSince == 0: h2.heldSince = h2.core.nowSec

proc emitOneFrame(h2: H2Conn, c: ptr Connection, sid: uint32): bool =
  ## Emit exactly one DATA frame for a stream, bounded by sentMaxFrame
  ## and both flow-control windows. Returns true if a body frame went out.
  ## Terminal handling for an empty backlog that owes END_STREAM: emit trailers
  ## (trailing HEADERS) or a bare END_STREAM DATA, then drop the stream.
  let st = h2.findStream(sid)
  if st == nil: return false
  let remaining = st.pendingBody.len - st.pendingPos
  if remaining == 0:
    if st.ws == nil and st.pendingIsLast:
      if st.respTrailers.len > 0:
        h2.emitTrailers(c, sid)              # trailing HEADERS(END_STREAM) + drop
      else:
        c.wbuf.addFrameHeader(0, ftData, flagEndStream, sid)
        h2.completeStream(c, sid)
    return false
  let chunk = min(min(remaining, sentMaxFrame),
                  int(min(st.sendWindow, h2.connSendWindow)))
  if chunk <= 0: return false                # blocked on a window; re-enter on UPDATE
  # With trailers pending the last DATA must NOT carry END_STREAM; the trailing
  # HEADERS frame closes the stream instead. WebSocket DATA never ends the stream.
  let last = st.ws == nil and st.pendingIsLast and st.respTrailers.len == 0 and
             (st.pendingPos + chunk == st.pendingBody.len)
  c.wbuf.addFrameHeader(chunk, ftData,
                        (if last: flagEndStream else: 0'u8), sid)
  let oldLen = c.wbuf.len
  c.wbuf.setLen(oldLen + chunk)
  copyMem(addr c.wbuf[oldLen], addr st.pendingBody[st.pendingPos], chunk)
  h2.noteDataSent(c, st.ws != nil)
  st.rs.noteSentH2(c, chunk)
  st.pendingPos += chunk
  st.sendWindow -= int32(chunk)
  h2.connSendWindow -= int32(chunk)
  h2.noteDataProgress(chunk)   # outbound progress decays the flood budget (#335)
  compactPendingBody(st[]) # reclaim the sent prefix, not only on a full drain (#331)
  h2.syncSendState(st[])   # backlog / send window both moved (#339)
  h2.offerResume(sid, st[])
  if last:
    h2.completeStream(c, sid)
  true

# --- RFC 8441 WebSockets over HTTP/2 ----------------------------------------

proc expectWsTail(h2: H2Conn, sid: uint32) {.raises: [].} =
  ## The server is ending WebSocket stream `sid`: ignore what the peer still
  ## sends on it, unless the peer had ended it already.
  h2.streams.withValue(sid, st):
    if not st.endStreamSeen: h2.recordServerReset(sid, st.recvRemaining)

proc h2WsHeld*(c: ptr Connection, w: WsConn, reads: bool): bool =
  ## Asked by the keepalive sweep: is output of this WebSocket queued behind other
  ## streams of the connection, rather than held back by its peer? Then its clocks
  ## must not run. The peer has left this stream's window open, and DATA has gone
  ## out on the connection since the last sweep, or left the socket's buffer for the
  ## peer (`reads`, wsReads), so the turn will come.
  let h2 = h2Conn(c)
  if h2 == nil: return false
  let moved = reads or c.outMoves != w.outSeen
  w.outSeen = c.outMoves
  h2.streams.withValue(w.stream, st):
    result = moved and st.pendingBody.len > st.pendingPos and st.sendWindow > 0

proc h2WsAbort*(c: ptr Connection, sid: uint32) =
  ## Reset a WebSocket stream whose peer does not take our close frame, and
  ## deliver onClose (1006) if it is still owed.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or h2.streams[sid].ws == nil: return
  h2.expectWsTail(sid)
  h2.resetStream(c, sid, errCancel)

proc h2WsFinalize(h2: H2Conn, c: ptr Connection, sid: uint32) =
  ## The WebSocket close frame has fully flushed: send END_STREAM and drop the
  ## stream, which delivers onClose.
  ##
  ## The peer's side is still open unless it ended it first: it may be sending
  ## at this moment, and it owes a close frame. Those frames are ignored, up to
  ## the window it holds (recordServerReset), where they used to be charged to
  ## the control-frame budget and could end the whole connection with a GOAWAY.
  ## No RST_STREAM(NO_ERROR) here, unlike completeStream: it would reach the peer
  ## with the close frame, and a client that fails to write its answer to that
  ## frame reports an abnormal closure in place of our code.
  c.wbuf.addFrameHeader(0, ftData, flagEndStream, sid)
  h2.expectWsTail(sid)
  h2.teardownStream(c, sid)

proc takeWsOutput(h2: H2Conn, st: var H2Stream, w: WsConn) =
  ## Move what the WebSocket produced to its stream's pending outbound, as far as it
  ## goes there (wscodec.put).
  if w.outBuf.len > 0:
    compactPendingBody(st)               # reclaim the sent prefix first (#331)
    st.pendingBody.add w.outBuf
    w.outBuf.setLen 0
  var chunk: string
  if st.pendingBody.len == st.pendingPos and w.takeWaiting(chunk):
    st.pendingBody = move chunk
    st.pendingPos = 0
  st.pendingIsLast = false
  h2.syncSendState(st)                   # backlog grew (#339)
  w.h2Pending = st.pendingBody.len - st.pendingPos

proc h2WsAfterEmit(h2: H2Conn, c: ptr Connection, sid: uint32) =
  ## WebSocket post-emit bookkeeping after the scheduler pushed a frame for this
  ## stream: finalize on close, clear/fire onDrain backpressure, or RST a close
  ## that can never drain (window exhausted).
  if sid notin h2.streams or h2.streams[sid].ws == nil: return
  let w = WsConn(h2.streams[sid].ws)
  template st: H2Stream = h2.streams[sid]
  let before = w.h2Pending
  w.h2Pending = st.pendingBody.len - st.pendingPos
  wsOutputMoved(c, w, before - w.h2Pending)
  h2.takeWsOutput(st, w)
  wsNoteBacklog(h2.core, c, w)
  if w.h2Pending == 0:
    if w.wantClose:
      h2WsFinalize(h2, c, sid)
    else: wsEmptied(h2.core, w)
  else:
    w.backedUp = true
    # Do NOT RST_STREAM(CANCEL) a close just because a send window is exhausted.
    # A later WINDOW_UPDATE resumes the drain via h2Enqueue, and connSendWindow
    # can be drained by an entirely unrelated stream -- cancelling here dropped
    # the queued frames and the close frame for a merely-slow peer. Leave them to
    # drain gracefully; a genuinely stuck stream is reaped by the clock
    # that bounds a window the peer keeps shut (h2SweepStall, #236) or by
    # sweepWsIdle, which bounds a ping's answer and a queued close alike (#240.9).

proc h2StreamAbort*(c: ptr Connection, sid: uint32) {.gcsafe.}

proc resumeLater(h2: H2Conn, fd: int32, gen: uint32) {.gcsafe, raises: [].}

proc h2ResumeProducers(h2: H2Conn, c: ptr Connection) =
  ## Resume streamed-response producers parked on the connection write-buffer
  ## cap (respHighWater), now that a scheduler pass, a socket drain or a
  ## WINDOW_UPDATE left room. A parked producer may have no backlog at all, so
  ## it is NOT in the ready-queue -- only resumeQ has it, which is why every
  ## registration marks (h2ArmDrain, #403). Those queued meanwhile wait for the
  ## next call, and so do the rest once a resumed producer refills the buffer. Those
  ## left when the connection's turn is over get the next pass of the loop: nothing
  ## else may come for them, as their bytes are gone (#478).
  if h2.resuming: return
  if h2.resumeQ.len == 0: return         # nothing to resume
  if pendingOut(c) >= respHighWater: return
  if h2.core.deep:
    h2.resumeLater(c.fd, c.gen)
    return
  h2.resuming = true
  for _ in 0 ..< h2.resumeQ.len:
    if h2.resumeQ.len == 0 or pendingOut(c) >= respHighWater: break
    let sid = h2.resumeQ.popFirst()
    let st = h2.findStream(sid)
    if st == nil: continue
    st.inResumeQ = false
    # Not one that has gone on or filled up since. It is offered again when that
    # changes.
    if not st.respBackedUp or st.rs.onRespDrain == nil or
        st.pendingBody.len - st.pendingPos >= respHighWater: continue
    st.respBackedUp = false
    # Fires once; the producer re-registers if it backs up again (res.write ->
    # enqueue+schedule).
    let going = h2.core.callDrain(st.rs.onRespDrain, c.fd, c.gen, sid)
    if h2.gone(c): break
    if not going:
      # It will not go on with the response: cut that, or the client waits for
      # the end of it. As in runDrainKicks.
      try: h2StreamAbort(c, sid)
      except Exception: discard
      if h2.gone(c): break
    if h2.resumeQ.len > 0 and h2.core.turnOver:
      if not h2.resumeCut:
        h2.resumeCut = true
        h2.core.resumes.add (c.fd, c.gen)
      break
  h2.resuming = false

proc resumeLater(h2: H2Conn, fd: int32, gen: uint32) =
  if h2.resumeQueued: return
  h2.resumeQueued = true
  h2.core.later(proc () {.gcsafe, raises: [].} =
    h2.resumeQueued = false
    let c = conn(h2.core, fd, gen)
    if c != nil:
      try: h2.h2ResumeProducers(c)
      except Exception: discard)

proc h2NextUrgency(h2: H2Conn): int =
  ## Lowest non-empty urgency level (the highest-priority ready streams), or -1
  ## when nothing is queued. RFC 9218: urgency is the primary ordering key.
  for u in 0 .. 7:
    if h2.sendQ[u].len > 0 or h2.wsQ[u].len > 0: return u
  -1

proc h2Schedule(h2: H2Conn, c: ptr Connection) =
  ## RFC 9218 write pass: serve the lowest non-empty urgency level, pop a stream,
  ## emit ONE frame, and requeue it. Incremental streams go to the BACK of their
  ## level (interleave/round-robin); non-incremental go to the FRONT so a single
  ## stream is delivered sequentially within its level before the next. The
  ## WebSockets and event streams of a level alternate with its other streams, whose
  ## order among themselves they leave alone. Bounded
  ## by the connection send window and the write-buffer cap (respHighWater) so no
  ## level monopolises the wire or buffers a whole response in RAM. When the pass
  ## ends with room, resume any producer parked on the buffer cap.
  if h2.scheduling or h2.gone(c): return
  h2.scheduling = true
  # Streams passed over for a stream whose bytes fit what is left of the
  # connection's window. A few, so that a pass costs the same with many waiting.
  var passed: array[8, uint32]
  var nPassed = 0
  while h2.connSendWindow > 0 and pendingOut(c) < respHighWater:
    let u = h2.h2NextUrgency()
    if u < 0: break
    let ws = h2.wsQ[u].len > 0 and (h2.wsTurn or h2.sendQ[u].len == 0)
    h2.wsTurn = not ws
    let sid = if ws: h2.wsQ[u].popFirst() else: h2.sendQ[u].popFirst()
    var st = h2.findStream(sid)
    if st == nil: continue
    st.inSendQ = false
    let isWs = st.ws != nil
    if h2.holdBack(st[], min(st.pendingBody.len - st.pendingPos, sentMaxFrame)):
      if isWs: WsConn(st.ws).backedUp = true
      if tinyWindow(h2.connSendWindow, h2.connWindowTop):
        st.inSendQ = true
        passed[nPassed] = sid
        inc nPassed
        if nPassed == passed.len: break
      # Else it is its own window: the WINDOW_UPDATE for that queues it again.
      continue
    discard emitOneFrame(h2, c, sid)
    if h2.gone(c): break
    st = h2.findStream(sid)
    if st == nil: continue                   # emitted a terminal frame and dropped
    if isWs:
      h2.h2WsAfterEmit(c, sid)               # WebSockets interleave (incremental)
      if h2.gone(c): break
      if sid in h2.streams and h2.h2Sendable(h2.streams[sid]): h2.h2Enqueue(sid)
    elif h2.h2Sendable(st[]):
      st.inSendQ = true
      if st.takesTurns: h2.wsQ[st.urgency].addLast(sid)
      elif st.incremental: h2.sendQ[st.urgency].addLast(sid)   # round-robin
      else: h2.sendQ[st.urgency].addFirst(sid)               # keep this stream's turn
  for i in countdown(nPassed - 1, 0):          # back where they were
    let st = h2.findStream(passed[i])
    if st == nil: continue
    if st.takesTurns: h2.wsQ[st.urgency].addFirst(passed[i])
    else: h2.sendQ[st.urgency].addFirst(passed[i])
  h2.scheduling = false
  if not h2.gone(c): h2.h2ResumeProducers(c)

proc h2WriteDirect(h2: H2Conn, c: ptr Connection, sid: uint32,
                   data: openArray[char], last = false): int =
  ## Emit as many DATA frames as flow control allows STRAIGHT from the producer's
  ## buffer into c.wbuf, and return how many bytes went out (#334). The caller
  ## parks whatever is left in pendingBody, exactly as the whole chunk used to be:
  ## a streamed write then costs one copy (into the write buffer) instead of two
  ## (into pendingBody, then out of it again in emitOneFrame).
  ##
  ## Only taken when the result is indistinguishable from what the scheduler
  ## would have emitted next, so h2Schedule's fairness contract is untouched:
  ##   * the stream's own backlog is empty, so nothing already queued for it can
  ##     be overtaken. A stream WITH a backlog appends behind it as before and
  ##     the new bytes leave in order;
  ##   * no stream at all is in the ready-queue (h2NextUrgency < 0), so the
  ##     round-robin has no other claimant this turn. That guard costs almost
  ##     nothing in practice: a queued stream can only survive a scheduler pass
  ##     when the pass stopped early, i.e. the connection window is closed or the
  ##     buffer is at respHighWater -- and both of those also stop the loop
  ##     below. It matters only for a re-entrant write (a producer writing from
  ##     inside its own onRespDrain, where h2Schedule's reentrancy guard left the
  ##     queue loaded), and there we correctly fall back to the queue;
  ##   * the write buffer is under respHighWater, the same cap the scheduler
  ##     stops at, re-checked per frame so one write cannot buffer a whole
  ##     response in RAM.
  ## Frame shape is emitOneFrame's: bounded by sentMaxFrame and both
  ## flow-control windows, never padded. `last` says that `data` ends the response
  ## (a buffered one, h2Respond): the frame with its last byte then carries
  ## END_STREAM, and the caller completes the stream. A mid-body write leaves it
  ## false; finish(), trailers and the WebSocket close stay with emitOneFrame.
  let st = h2.findStream(sid)
  if st == nil or st.ws != nil: return 0
  if st.pendingBody.len > st.pendingPos: return 0    # queued bytes go first
  if h2.h2NextUrgency() >= 0: return 0               # another stream's turn
  var off = 0
  var frames = 0
  while off < data.len and h2.connSendWindow > 0 and st.sendWindow > 0 and
        pendingOut(c) < respHighWater:
    let want = min(data.len - off, sentMaxFrame)
    if h2.holdBack(st[], want): break
    let chunk = min(want, int(min(st.sendWindow, h2.connSendWindow)))
    let ends = last and off + chunk == data.len
    c.wbuf.addFrameHeader(chunk, ftData, (if ends: flagEndStream else: 0'u8), sid)
    let oldLen = c.wbuf.len
    c.wbuf.setLen(oldLen + chunk)
    copyMem(addr c.wbuf[oldLen], unsafeAddr data[off], chunk)
    st.rs.noteSentH2(c, chunk)
    st.sendWindow -= int32(chunk)
    h2.connSendWindow -= int32(chunk)
    off += chunk
    inc frames
  if off > 0:
    # frames, not just bytes: the per-frame credit floor is only honest if the
    # count is (#234, #335). A small-chunk producer flushing through this path
    # provokes one client WINDOW_UPDATE pair per frame, like any other.
    h2.noteDataSent(c, isWs = false)
    h2.noteDataProgress(off, frames)
    h2.syncSendState(st[])     # the send window moved (#339)
  off

proc h2SendHeld*(c: ptr Connection): bool =
  ## Asked by the timeout sweep: send what holdBack has kept for a second or more,
  ## in whatever window there is. True if it kept something.
  let h2 = h2Conn(c)
  if h2.heldSince == 0 or h2.core.nowSec - h2.heldSince < 2: return false
  h2.heldSince = 0
  h2.sendHeld = true
  for sid, st in h2.streams.mpairs:           # no per-stream value copy
    if st.hadBacklog: h2.h2Enqueue(sid)
  h2.h2Schedule(c)
  h2.sendHeld = false
  true

proc h2Reprioritize(h2: H2Conn, sid: uint32, fieldVal: string) =
  ## Apply an RFC 9218 Priority field value to an open stream (Priority request
  ## header or PRIORITY_UPDATE frame). If the stream is already queued it stays
  ## in its old level until the next pop, then migrates to the new urgency via
  ## h2Enqueue -- no need to hunt it out of the deque.
  if sid notin h2.streams: return
  template st: H2Stream = h2.streams[sid]
  parsePriorityField(fieldVal, st.urgency, st.incremental)

proc handlePriorityUpdate(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                          payloadPos: int) =
  ## RFC 9218 7.1 PRIORITY_UPDATE (frame type 0x10): a connection-level frame
  ## carrying a Prioritized Stream ID plus a Priority field value. Apply it to
  ## the open stream, or buffer it (capped) when it arrives ahead of HEADERS.
  if fh.streamId != 0: h2.connError(c, errProtocol); return
  if fh.length < 4: h2.connError(c, errFrameSize); return
  h2.noteControlFrame(c)
  if c.closing: return
  let psid = get32(c.rbuf, payloadPos) and 0x7fffffff'u32
  if psid == 0 or (psid and 1'u32) == 0:
    h2.connError(c, errProtocol); return       # must name a client-initiated stream
  var field = newString(fh.length - 4)
  for i in 0 ..< field.len: field[i] = c.rbuf[payloadPos + 4 + i]
  if psid in h2.streams:
    h2.h2Reprioritize(psid, field)
  elif psid > h2.lastStreamId and h2.pendingPriority.len < maxPendingPriority:
    h2.pendingPriority[psid] = field            # ahead of HEADERS: apply on open

proc creditStream(h2: H2Conn, c: ptr Connection, sid: uint32, n: int) {.gcsafe.}
  ## Forward declaration; with the receive windows below.

proc wsFlushH2(core: ptr LoopCore, c: ptr Connection,
               w: WsConn) {.nimcall, gcsafe.} =
  ## `WsConn.flush` for HTTP/2: append produced frames to the stream's
  ## pending outbound and schedule them as DATA.
  let h2 = h2Conn(c)
  let sid = w.stream
  if h2 == nil or sid notin h2.streams:
    w.outBuf.setLen 0
    return
  h2.takeWsOutput(h2.streams[sid], w)
  h2.creditStream(c, sid, wsTakeCredit(w))
  h2.h2Enqueue(sid)
  h2.h2Schedule(c)
  # Not only behind a shut window: also behind the connection's own output, which a
  # client that does not read the socket never takes.
  if w.h2Pending > 0: w.backedUp = true
  wsNoteBacklog(core, c, w)              # nothing went out: a shut window

proc h2SetPriority*(c: ptr Connection, sid: uint32, urgency: uint8,
                    incremental: bool) {.raises: [].} =
  ## RFC 9218 server-side override of a stream's scheduling priority (res.setPriority).
  ## Effect-clean (`withValue`, no KeyError) so it composes in strict-effect async.
  let h2 = h2Conn(c)
  if h2 == nil: return
  h2.streams.withValue(sid, st):
    st.urgency = min(urgency, 7'u8)
    st.incremental = incremental

proc h2MarkRespBackedUp*(c: ptr Connection, sid: uint32) =
  ## Mark a streamed response as backed up (write() returned false), so a drain
  ## path resumes its producer. Used when the connection write buffer is full
  ## even though this stream's send window still has room.
  let h2 = h2Conn(c)
  if h2 != nil and sid in h2.streams:
    h2.streams[sid].respBackedUp = true

proc h2ArmDrain*(c: ptr Connection, sid: uint32) =
  ## A drain callback was just registered on `sid` (`res.onDrain`, which
  ## `res.drained()` goes through): mark the stream backed up, so the callback
  ## is fired by h2ResumeProducers, the one place an open h2 response's drain is
  ## delivered from (#403). Before, only a false verdict from `res.write` marked
  ## a stream, and a registration made without one -- `await res.drained()`
  ## after a write that returned true with a small backlog left, or an
  ## unconditional `res.onDrain` -- sat on a stream the scan never visits, and
  ## parked forever. The caller also queues a loop pass for the registration
  ## (LoopCore.drainKicks, h2DrainKick), which fires it when the response is
  ## already fully drained and so no socket drain or WINDOW_UPDATE is left to
  ## come; between the two the callback fires exactly once, and never inside
  ## the registration (it can fire inside a later `res.write` on the stream,
  ## whose flush runs the scan).
  ##
  ## Only an open response is marked (no response yet, or a streamed body still
  ## open). A registration after finish() never gets here (request.onDrain
  ## rejects one on an ended response, #408); one on a WebSocket stream is left
  ## to teardownStream / h2NotifyClosed, which fire whatever is parked when the
  ## stream goes, and must not be resumed by the scan.
  let h2 = h2Conn(c)
  if h2 == nil: return
  h2.streams.withValue(sid, st):
    if st.ws == nil and st.respPhase in {rpNone, rpStreaming}:
      st.respBackedUp = true
      h2.offerResume(sid, st[])

proc h2DrainKick*(c: ptr Connection, sid: uint32): RespDrain =
  ## The loop pass a registration on `sid` is owed (request.runDrainKicks,
  ## #403). Runs one scheduler pass, so whatever the ready-queue can emit goes
  ## into the write buffer, but with the resume scan suppressed; then, only if
  ## the response is FULLY drained (stream backlog 0 and write buffer empty),
  ## clears the mark and returns the callback for the caller to fire, else nil.
  ##
  ## Why not the scan's own rule (both caps under the mark). The kick is not a
  ## drain event, nothing moved, and firing on "under the mark" here turned a
  ## producer that flushes before finishing (`while res.bufferedAmount > 0:
  ## await res.drained()`) against a peer that stops sending WINDOW_UPDATE into
  ## a busy loop: register, kick fires with bytes still buffered, re-register,
  ## and so on every zero-timeout pass (~30k wakeups/s). A registration on a
  ## backlog that still holds bytes needs no kick: h2ArmDrain marked the stream,
  ## and the WINDOW_UPDATE or socket drain that moves those bytes runs the scan
  ## and fires it there. Only "nothing queued at all" is owed no event, and
  ## that is exactly what fires here. The scan is suppressed for the other
  ## parked streams too, for the same reason: a kick must not resume a stream
  ## whose bytes have not moved.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams: return nil
  if h2.streams[sid].rs.onRespDrain == nil: return nil
  if not h2.resuming:                  # never nested in the scan; be safe
    h2.resuming = true
    h2.h2Schedule(c)
    h2.resuming = false
  if sid notin h2.streams: return nil
  template st: H2Stream = h2.streams[sid]
  if not st.respBackedUp or st.rs.onRespDrain == nil or
      st.pendingBody.len > st.pendingPos or pendingOut(c) > 0:
    return nil
  st.respBackedUp = false
  result = st.rs.onRespDrain
  st.rs.onRespDrain = nil

proc h2DrainResume*(c: ptr Connection, core: ptr LoopCore) =
  ## The connection write buffer drained to the socket: run a scheduler pass to
  ## refill it from the ready-queue and resume any producer parked on the cap.
  let h2 = h2Conn(c)
  if h2 == nil: return
  h2.h2Schedule(c)

# --- streaming responses (res.sendHead / write / finish over HTTP/2) --------

proc h2SendHead*(c: ptr Connection, code: int, sid: uint32,
                 dateStr, serverHeader, contentType: string,
                 extraHeaders: openArray[(string, string)], altSvc = "",
                 contentLength: int64 = -1) =
  ## Send a streamed response's HEADERS (no END_STREAM) and open the body.
  ## Subsequent bytes flow via h2StreamWrite/h2StreamFinish. `contentLength`, if it
  ## is not -1, is declared, and h2StreamFinish reconciles it against what the body
  ## actually wrote (#345).
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or h2.streams[sid].rs.responded: return
  template st: H2Stream = h2.streams[sid]
  st.rs.responded = true
  st.rs.noteStatus(code)
  st.respPhase = if st.isHead: rpHeadSent else: rpStreaming
  st.respDeclaredLen = contentLength
  st.respBodyWritten = 0
  st.eventStream = isEventStream(contentType, extraHeaders)
  if st.isHead:
    st.pendingIsLast = true            # HEAD: headers only, close the stream
  var hb = ""
  h2.emitTableSizeUpdate(hb)
  encodeStatus(hb, code)
  # The handler's own Server and Date win: a proxy passes the origin's on.
  if serverHeader.len > 0 and not hasField(extraHeaders, "server"):
    encodeHeader(hb, "server", serverHeader)
  if not hasField(extraHeaders, "date"):
    encodeHeader(hb, "date", dateStr)
  if contentType.len > 0:
    hb.encodeValue("content-type", contentType)
  if contentLength >= 0:
    encodeHeader(hb, "content-length", $contentLength)
  if altSvc.len > 0:
    encodeHeader(hb, "alt-svc", altSvc)
  for (name, val) in extraHeaders:
    encodeField(hb, name, val)
  emitHeaderBlock(h2, c, sid, hb, if st.isHead: flagEndStream else: 0'u8)
  if st.isHead:
    h2.completeStream(c, sid)

proc h2StreamWrite*(c: ptr Connection, sid: uint32,
                    data: openArray[char]): int =
  ## Append a body chunk to a streamed response and push it bounded by flow
  ## control. Returns the unsent backlog (pending body bytes) for backpressure.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or
      h2.streams[sid].respPhase != rpStreaming:
    return 0
  template st: H2Stream = h2.streams[sid]
  if st.isHead: return 0
  if data.len > 0:
    st.respBodyWritten += data.len       # reconciled at finish (#345)
    compactPendingBody(st)               # reclaim the sent prefix first (#331)
    # Emit what flow control allows straight from the caller's buffer, and park
    # only the remainder (#334). h2WriteDirect returns 0 whenever the fast path
    # does not apply, which degrades to the original copy-then-schedule path.
    let sent = h2.h2WriteDirect(c, sid, data)
    if sent < data.len:
      let oldLen = st.pendingBody.len
      st.pendingBody.setLen(oldLen + data.len - sent)
      copyMem(addr st.pendingBody[oldLen], unsafeAddr data[sent], data.len - sent)
      h2.syncSendState(st)               # backlog grew (#339)
  h2.h2Enqueue(sid)
  h2.h2Schedule(c)
  if sid notin h2.streams: return 0
  h2.streams[sid].pendingBody.len - h2.streams[sid].pendingPos

proc takeEndedDrain(h2: H2Conn, c: ptr Connection,
                    st: var H2Stream): RespDrain {.raises: [].} =
  ## Detach the drain callback of a response that h2StreamAbort / h2StreamFinish
  ## is about to end (#408). It is called once, AFTER that, so it observes a dead
  ## response: `res.write` returns false and is a no-op, `res.drained()` completes
  ## (next loop turn) and a re-registration is rejected. An async producer
  ## suspended in `await res.drained()` while another task ended the response
  ## resumes now instead of on connection close (h2NotifyClosed, which finds the
  ## callback already detached and cannot call it a second time).
  ##
  ## While closeConn is delivering the connection's teardown (closeInProgress) a
  ## stream gets only its first: h2NotifyClosed calls every one parked before the
  ## close, so another was registered by a producer that has been told, and calling
  ## it would re-enter that from its own finish/abort.
  result = move st.rs.onRespDrain
  if result != nil and c.closeInProgress:
    if st.drainTold: h2.core.letGo result
    st.drainTold = true

proc h2StreamAbort*(c: ptr Connection, sid: uint32) =
  ## Abort a streamed response mid-body: RST_STREAM(INTERNAL_ERROR) so the peer
  ## sees the transfer was cut short, not cleanly completed. No-op unless the
  ## stream is an open streamed response, or a file that is on its way (fileDue).
  ##
  ## A parked drain callback is detached first and fired once after the stream
  ## is torn down (fireEndedDrain, #408), so a coroutine parked in
  ## `await res.drained()` resumes on a response whose `write` returns false.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or
      (h2.streams[sid].respPhase != rpStreaming and
       not h2.streams[sid].rs.fileDue):
    return
  h2.streams[sid].rs.responded = true
  h2.streams[sid].respPhase = rpAborted
  let (fd, gen) = (c.fd, c.gen)
  var drainCb = h2.takeEndedDrain(c, h2.streams[sid])
  h2.resetStream(c, sid, errInternal)
  h2.core.endDrain(drainCb, fd, gen, sid)

proc h2StreamFinish*(c: ptr Connection, sid: uint32,
                     trailers: openArray[(string, string)] = []) =
  ## Terminate a streamed response: mark the pending body final so the last
  ## DATA frame carries END_STREAM (or, when `trailers` are given, a trailing
  ## HEADERS frame does), then push.
  ##
  ## A body that came up short of (or ran past) a Content-Length the head already
  ## declared is aborted instead: END_STREAM at the wrong length is a well-formed
  ## lie the peer can only report as a protocol error, so RST_STREAM makes the
  ## truncation visible on our side too, as HTTP/1 forces the connection closed
  ## on the same mismatch (#248, #345).
  ##
  ## A parked drain callback is detached before the stream is finished (or, on
  ## the mismatch, by h2StreamAbort) and fired once afterwards (fireEndedDrain,
  ## #408): the final DATA may still be queued behind a closed peer window, but
  ## the response is over, so the callback sees `write` return false and a
  ## `drained()` that completes on the next loop turn, and the scheduler's
  ## resume scan and teardownStream / h2NotifyClosed find nothing left to fire.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or
      h2.streams[sid].respPhase != rpStreaming:
    return
  template st: H2Stream = h2.streams[sid]
  if not st.isHead and st.respDeclaredLen >= 0 and
      st.respBodyWritten != st.respDeclaredLen:
    h2StreamAbort(c, sid)      # tears the stream down, fires a parked drain
    return
  st.respPhase = rpFinished
  let (fd, gen) = (c.fd, c.gen)
  var drainCb = h2.takeEndedDrain(c, st)
  st.respBackedUp = false          # finished: never let a drain path resume it
  if not st.isHead:                # HEAD: the stream already closed at its head
    st.pendingIsLast = true
    if trailers.len > 0: st.respTrailers = @trailers
    if st.pendingBody.len - st.pendingPos > 0:
      # A final real DATA chunk remains; the scheduler tags it END_STREAM (or,
      # with trailers pending, emits the trailing HEADERS once the body drains;
      # a closed window re-enters via the stream WINDOW_UPDATE path).
      h2.h2Enqueue(sid)
      h2.h2Schedule(c)
    elif st.respTrailers.len > 0:
      # The body already drained; close with the trailer section.
      h2.emitTrailers(c, sid)
    else:
      # The body already fully drained before finish: the prior DATA frames
      # went out without END_STREAM, so emit a bare END_STREAM DATA frame.
      c.wbuf.addFrameHeader(0, ftData, flagEndStream, sid)
      h2.completeStream(c, sid)
  # `st` may be gone by now (completeStream, or the scheduler finishing it).
  h2.core.letBodyGo reqKey(fd, gen, sid, 0)
  h2.core.endDrain(drainCb, fd, gen, sid)

proc h2WsLookup(cp: pointer, stream: uint32): RootRef {.nimcall, gcsafe.} =
  ## LoopCore.hooks.wsStreamLookup: resolve a stream's WsConn for the public API.
  let c = cast[ptr Connection](cp)
  if c.h2 != nil:
    let h2 = H2Conn(c.h2)
    if stream in h2.streams: return h2.streams[stream].ws
  nil

proc installWsHooks*(core: ptr LoopCore) =
  ## Register the WebSocket-over-HTTP/2 lookup so the WebSocket layer can
  ## reach per-stream state without importing the h2 codec.
  core.hooks.wsStreamLookup = h2WsLookup

proc wsTeardownAll(h2: H2Conn, c: ptr Connection) =
  ## End every WebSocket stream as the connection dies, which makes its onClose
  ## (1006) due. Loop thread; called from h2NotifyClosed.
  if h2.wsStreams == 0: return
  for st in h2.streams.mvalues:
    let w = detachWs(h2, st)
    if w != nil: wsStreamClosed(h2.core, c, w)

proc h2WsNoteBacklogs*(c: ptr Connection) =
  ## The connection is going away once a worker lets go of it: publish that nothing
  ## is left of what its WebSockets had to send.
  let h2 = H2Conn(c.h2)
  for st in h2.streams.mvalues:
    if st.ws != nil: wsNoteBacklog(h2.core, c, WsConn(st.ws))

proc h2EndAll*(c: ptr Connection, outcome: RequestOutcome) =
  ## The connection is going away under its open streams (#430). One closed
  ## after a connection error is the server's doing, whoever caused it.
  let how = if c.state == csClosing or c.closeAfterFlush: RequestOutcome.Aborted
            else: outcome
  let h2 = H2Conn(c.h2)
  for st in h2.streams.mvalues:
    if st.rs.life != nil: st.rs.life.dropUnsent(c.stall.taken)
    fillHead(h2.core, st.rs, st.headers)
    endLife(h2.core, st.rs, how)

proc h2NotifyClosed*(c: ptr Connection) =
  ## Deliver a final onBody(last=true), onClose for every RFC 8441 WebSocket, AND
  ## fire any parked onRespDrain for every stream still open when the connection
  ## died, so a handler suspended in
  ## await req.read() (consumer) or await res.drained() (producer) resumes and
  ## its Future / reader-table entry / finally-cleanup runs instead of leaking a
  ## zombie coroutine. Loop thread; called from closeConn. No flow-control credit
  ## is reconciled here -- the connection (and its windows) are being torn down.
  if c.h2 == nil: return
  let h2 = H2Conn(c.h2)
  # Snapshot and detach the callbacks BEFORE firing any, so a callback that
  # responds (res.write/res.send mutating the streams table) cannot invalidate
  # the iterator we are walking.
  var bodyCbs: seq[BodyCb]
  var drainCbs: seq[(uint32, RespDrain)]
  template takeDrain(sid: uint32, st: var H2Stream) =
    # Once per stream: one that always registers another would never let go.
    if st.rs.onRespDrain != nil and not st.drainTold:
      drainCbs.add (sid, move st.rs.onRespDrain)
      st.drainTold = true
  for sid, st in h2.streams.mpairs: noteIfClientLeft(h2, c, sid, st)
  h2.wsTeardownAll(c)                    # ahead of `keep`, for their onClose
  for sid, st in h2.streams.mpairs:
    h2.core.keep reqKey(c.fd, c.gen, sid, 0)
    if st.rs.onBodyCb != nil:
      bodyCbs.add move st.rs.onBodyCb
    takeDrain(sid, st)
  for cb in bodyCbs.mitems: h2.core.endSink(cb)
  while true:
    h2.wsTeardownAll(c)                  # again: a callback may have accepted one
    # Also what the callbacks registered: nothing else will ever fire it.
    for sid, st in h2.streams.mpairs: takeDrain(sid, st)
    if drainCbs.len == 0: break
    var due = move drainCbs
    for (sid, cb) in due.mitems: h2.core.endDrain(cb, c.fd, c.gen, sid)

proc h2IdleArmed*(c: ptr Connection) =
  ## The keep-alive time begins now.
  let h2 = h2Conn(c)
  h2.idleStream = h2.lastStreamId
  h2.idleMoves = c.outMoves

proc h2StillIdle*(c: ptr Connection): bool =
  ## Has nothing happened since then that starts it over? That takes a request, or
  ## response DATA on its way out. What concerns the connection alone, a PING above
  ## all, does not: a client could keep a connection for ever with one now and then
  ## (#482).
  let h2 = h2Conn(c)
  h2.idleStream == h2.lastStreamId and h2.idleMoves == c.outMoves

proc h2BlockedOnPeerWindow*(c: ptr Connection): bool =
  ## True if any open stream owes response bytes (queued in pendingBody) it
  ## cannot send because a flow-control send window is exhausted. Such a stream
  ## is waiting on the client to grant window (WINDOW_UPDATE); a client that
  ## absorbs the initial window then stays silent would otherwise pin the fd, the
  ## connection slot, and the multi-MB pendingBody buffers forever -- zero
  ## traffic, no timeout (the slow-read / zero-window attack, #236).
  ## h2SweepStall times it while this holds.
  ## O(1) (#339): windowBlockedStreams counts the streams blocked on their OWN
  ## send window; the connection window is one value, so "backlog exists and the
  ## connection window is shut" covers the rest without a scan.
  if c.h2 == nil: return false
  let h2 = h2Conn(c)
  h2.windowBlockedStreams > 0 or
    (h2.connSendWindow <= 0 and h2.backlogStreams > 0)

proc h2SweepStall*(c: ptr Connection, now, limit: int64): StallSweep =
  ## Asked by the timeout sweep: has this client kept a send window shut on bytes
  ## we owe it for `limit` seconds, and taken none in that time? What it sends
  ## meanwhile does not matter. PINGs, SETTINGS, window updates that free nothing
  ## and a busy WebSocket used to re-arm the deadline, for ever.
  ##
  ## If something else on the connection is alive, a WebSocket or a request we
  ## have yet to answer, only the stalled responses are reset: a page may pause a
  ## download and still use its WebSocket. Otherwise the connection has to go.
  let blocked = h2BlockedOnPeerWindow(c)
  if not blocked:
    discard stallExpired(c.stall, now, limit, false, false)
    return ssNone
  # Once a second at most, and only while blocked.
  let h2 = h2Conn(c)
  # A response behind its own shut window is the client's doing whatever the
  # WebSockets do. With only the connection's window shut, a busy WebSocket is
  # what uses that up: the response waits for its turn, not for the client.
  var ownWindow = false
  if h2.wsStreams > 0:
    for st in h2.streams.mvalues:
      if st.ws == nil and st.wasWindowBlocked:
        ownWindow = true
        break
  if not stallExpired(c.stall, now, limit,
                      ownWindow or h2.wsStreams == 0, true): return ssNone
  var stalled: seq[uint32]
  var alive, fresh = false
  for sid, st in h2.streams.mpairs:
    if st.ws != nil:
      if not WsConn(st.ws).isClosing: alive = true
    elif st.hadBacklog and
        (st.wasWindowBlocked or (h2.connSendWindow <= 0 and not ownWindow)):
      # One that began while the clock was running for another has not had its
      # time: a new response can meet a shut window at once and never move.
      if st.owedAt <= c.stall.since: stalled.add sid
      else: fresh = true
    elif not st.awaitsClient:            # one that does has bodyTimeout itself
      alive = true
  if stalled.len == 0 and fresh:
    c.stall.since = now
    return ssNone
  if stalled.len == 0 or not (alive or fresh): return ssClose
  c.stall.since = 0
  for sid in stalled:
    if h2.gone(c): break
    if sid in h2.streams: h2.resetStream(c, sid, errCancel)
  ssReset

proc h2CreditStall*(c: ptr Connection, gap: int64) =
  ## The loop thread did not run for `gap` seconds (see the loop's creditStall).
  if c.h2 == nil: return
  if h2Conn(c).holdUntil > 0: h2Conn(c).holdUntil += gap
  for st in h2Conn(c).streams.mvalues:
    if st.rs.waitSince != 0: st.rs.waitSince += gap
  if c.stall.since == 0 or c.inputPausePins > 0: return
  for st in h2Conn(c).streams.mvalues:
    if st.hadBacklog: st.owedAt += gap

proc h2WsAccept*(c: ptr Connection, sid: uint32, maxMessage: int,
                 extensionsOffer, protocolsOffer: string,
                 serverProtocols: openArray[string],
                 dateStr, serverHeader: string): bool =
  ## Accept an RFC 8441 Extended CONNECT WebSocket on stream `sid`: reply 200
  ## (no END_STREAM, so the stream stays open for framing) and attach a
  ## WsConn. Returns false if the stream is not an unanswered ws-connect.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams: return false
  template st: H2Stream = h2.streams[sid]
  if not st.isWsConnect or st.rs.responded or st.ws != nil: return false
  st.rs.responded = true
  let (w, proto, ext) = wsSetup(h2.core, c.fd, c.gen, maxMessage, sid,
                                extensionsOffer, protocolsOffer,
                                serverProtocols)
  w.flush = wsFlushH2
  attachWs(h2, st, w)
  if c.dlKind == dkBody and h2.awaitingClientStreams == 0:
    # The body deadline was armed for this handshake. Disarm it here and not on
    # the next inbound event: an accept that comes late, after an `await`, may be
    # followed by a long legitimate silence (#436). The h2 twin of the armWsPing
    # call that ends the HTTP/1.1 accept.
    c.dlKind = dkNone
    c.deadline = 0
  # Hand over any frames the client pipelined with the CONNECT handshake
  # (buffered in st.body before acceptance), with the stream credit they have yet
  # to get, and its END_STREAM.
  wsHandOver(h2.core, w, move st.body, st.endStreamSeen,
             h2.streamRecvWindow - st.recvRemaining - st.pendingWindow)
  var hb = ""
  h2.emitTableSizeUpdate(hb)
  encodeStatus(hb, 200)
  if serverHeader.len > 0: encodeHeader(hb, "server", serverHeader)
  encodeHeader(hb, "date", dateStr)
  if proto.len > 0: encodeHeader(hb, "sec-websocket-protocol", proto)
  if ext.len > 0: encodeHeader(hb, "sec-websocket-extensions", ext)
  emitHeaderBlock(h2, c, sid, hb)                        # never END_STREAM
  st.rs.noteStatus(200)
  fillHead(h2.core, st.rs, st.headers)
  endLifeAt(h2.core, c, st.rs, st.headHeld)
  true

proc h2Respond*(c: ptr Connection, code: int, sid: uint32,
                dateStr, serverHeader, contentType: string,
                extraHeaders: openArray[(string, string)],
                body: openArray[char], altSvc = "",
                secHeaders: openArray[(string, string)] = []): bool {.discardable.} =
  ## False if the stream is gone or has its response, so that this did nothing.
  let h2 = h2Conn(c)
  if h2 == nil: return
  let st = h2.findStream(sid)
  if st == nil or st.rs.responded or st.rs.fileAnswer: return
  result = true
  st.rs.responded = true
  st.rs.noteStatus(code)
  let skipBody = st.isHead
  dropGone(h2.core, st.rs)
  if h2.gone(c): return
  let bodiless = bodilessStatus(code)
  var hb = newStringOfCap(256)
  h2.emitTableSizeUpdate(hb)
  encodeStatus(hb, code)
  # The handler's own Server and Date win: a proxy passes the origin's on.
  if serverHeader.len > 0 and not hasField(extraHeaders, "server"):
    encodeHeader(hb, "server", serverHeader)
  if not hasField(extraHeaders, "date"):
    encodeHeader(hb, "date", dateStr)
  if contentType.len > 0 and not bodiless:
    hb.encodeValue("content-type", contentType)
  if not bodiless:
    encodeHeader(hb, "content-length", $body.len)
  if altSvc.len > 0:
    encodeHeader(hb, "alt-svc", altSvc)
  for (name, val) in extraHeaders:
    encodeField(hb, name, val)
  for (name, val) in secHeaders:               # OWASP baseline; app header wins
    var shadowed = false
    for (hn, _) in extraHeaders:
      if cmpIgnoreCase(hn, name) == 0: shadowed = true; break
    if not shadowed: encodeField(hb, name, val)
  let noBody = body.len == 0 or skipBody or bodiless
  emitHeaderBlock(h2, c, sid, hb, if noBody: flagEndStream else: 0'u8)
  if noBody:
    h2.completeStream(c, sid)
  else:
    # Straight into the write buffer as far as flow control allows, when no other
    # stream is waiting (h2WriteDirect); only the rest is queued. A send from
    # inside a scheduler pass is queued whole: the pass hands out the turns.
    let sent = if h2.scheduling: 0 else: h2.h2WriteDirect(c, sid, body, last = true)
    if sent > 0: h2.wsTurn = true        # as after a response's turn in a pass
    if sent == body.len:
      # Ended as in a pass: what the stream's callbacks send is queued and goes
      # out by priority, and does not nest however many streams follow.
      h2.scheduling = true
      h2.completeStream(c, sid)
      h2.scheduling = false
    else:
      let st = h2.findStream(sid)
      if st == nil: return
      st.pendingBody = newString(body.len - sent)
      copyMem(addr st.pendingBody[0], unsafeAddr body[sent], body.len - sent)
      st.pendingPos = 0
      st.pendingIsLast = true
      h2.core.letBodyGo reqKey(c.fd, c.gen, sid, 0)
      h2.syncSendState(st[])             # backlog grew (#339)
      h2.h2Enqueue(sid)
    h2.h2Schedule(c)

proc h2SendInformational*(c: ptr Connection, code: int, sid: uint32,
                          headers: openArray[(string, string)]) =
  ## Send a 1xx informational HEADERS block (e.g. 103 Early Hints) on `sid`
  ## WITHOUT ending the stream or marking it responded -- the final response
  ## still follows via h2Respond, and this may be sent several times. No-op if
  ## `code` is not 1xx, or the stream is gone / already finally answered.
  if code < 100 or code > 199: return
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or h2.streams[sid].rs.responded: return
  var hb = ""
  h2.emitTableSizeUpdate(hb)
  encodeStatus(hb, code)
  for (name, val) in headers:
    encodeField(hb, name, val)
  emitHeaderBlock(h2, c, sid, hb)                        # no END_STREAM (1xx)

# --- receive-window replenishment (batched WINDOW_UPDATE) -------------------

proc creditStream(h2: H2Conn, c: ptr Connection, sid: uint32, n: int) =
  ## Return `n` consumed bytes to a stream's receive window, batched: accumulate
  ## and emit a WINDOW_UPDATE only once the un-returned credit reaches half the
  ## window. The peer keeps >= half the window to send into, so it never stalls,
  ## while a large upload emits far fewer control frames (as nghttp2 / Go do).
  if n <= 0 or h2.gone(c) or sid notin h2.streams: return
  template st: H2Stream = h2.streams[sid]
  st.pendingWindow += n
  if st.pendingWindow * 2 >= h2.streamRecvWindow:
    c.wbuf.addWindowUpdate(sid, st.pendingWindow)
    if st.ws == nil:
      h2.bodyProgress = true
      if st.recvRemaining <= 0: h2.creditGiven = true
    st.recvRemaining += st.pendingWindow   # window grows by what we just granted
    st.pendingWindow = 0

proc creditConn(h2: H2Conn, c: ptr Connection, n: int) {.gcsafe, raises: [].} =
  ## Connection-level counterpart, batched at half the connection window;
  ## accumulates across all streams on the connection.
  if n <= 0 or h2.gone(c): return
  h2.pendingConnWindow += n
  if h2.pendingConnWindow * 2 >= h2.connRecvWindow:
    c.wbuf.addWindowUpdate(0, h2.pendingConnWindow)
    if h2.connRecvRemaining <= 0: h2.creditGiven = true
    h2.connRecvRemaining += h2.pendingConnWindow  # window grows by the grant
    h2.pendingConnWindow = 0

proc creditConnFor(h2: H2Conn, c: ptr Connection, sid: uint32, n: int) =
  ## Credit `n` connection-window bytes attributed to stream `sid`'s deferred
  ## body (streaming consume / manual ack) and drop them from the stream's
  ## outstanding tally, so a later teardownStream does not credit them a second
  ## time. Only for connection credit that was deferred (tracked in
  ## connDeferred); eager framing-overhead credit uses creditConn directly.
  if n <= 0: return
  if sid in h2.streams:
    template st: H2Stream = h2.streams[sid]
    st.connDeferred -= min(n, st.connDeferred)
  h2.creditConn(c, n)

# --- inbound streaming (req.onBody) -----------------------------------------

proc h2DeliverBody(h2: H2Conn, c: ptr Connection, sid: uint32, last: bool) =
  ## Hand buffered request-body bytes to a streaming stream's onBody and clear
  ## the buffer (bounded memory). No-op until the handler registers onBody.
  ## For the auto-ack default, replenish the stream flow-control window by the
  ## delivered bytes once the callback returns; manualAck leaves it to
  ## req.ackBody so a slow consumer throttles the peer.
  if sid notin h2.streams: return
  template st: H2Stream = h2.streams[sid]
  if st.rs.onBodyCb == nil: return
  if st.body.len > 0 or last:
    # The callback may res.send (deleting this stream from the table), so move
    # the buffer out and clear it *before* the call, and touch nothing on `st`
    # afterwards.
    var cb = st.rs.onBodyCb
    defer: h2.core.letGo cb        # a destructor's Defect is not the client's
    # Only a streaming body's windows are credited on delivery; a buffered one's
    # were as it arrived.
    let manualAck = st.bodyManualAck or not st.rs.reqStreaming
    st.rs.bodyTaken = true
    if last: st.rs.onBodyCb = nil   # one end of body: teardownStream must not
                                    # fire a second, truncated one (#434)
    var buf: string
    swap(buf, st.body)
    if not manualAck and buf.len > 0:
      # Auto-ack consumes on delivery: drop these bytes from the deferred
      # connection-window tally NOW, before cb (which may res.send and delete
      # the stream), so a teardown triggered inside cb won't also credit them.
      st.connDeferred -= min(buf.len, st.connDeferred)
    cb(buf.toOpenArray(0, buf.len - 1), last)
    if not manualAck and buf.len > 0:
      # Replenish both the stream and the connection window (the connection
      # window is credited on consume for streaming bodies, so it bounds total
      # un-consumed upload buffer). creditStream is a no-op if cb deleted the
      # stream; the connection credit is global and still owed regardless.
      h2.creditStream(c, sid, buf.len)
      h2.creditConn(c, buf.len)

proc unackedBody(h2: H2Conn, sid: uint32): int =
  ## Body bytes `sid`'s manualAck sink was given and has not acked.
  template st: H2Stream = h2.streams[sid]
  if st.rs.reqStreaming: max(0, st.connDeferred - st.body.len) else: 0

proc h2AckBody*(c: ptr Connection, sid: uint32, n: int) =
  ## Replenish `n` consumed body bytes of a streaming stream's flow-control
  ## window (req.ackBody). Credits both the stream and the connection window:
  ## for a streaming body the connection window is credited on consumption (not
  ## receipt), so it caps total un-consumed upload buffer across all streams.
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams or not h2.streams[sid].rs.reqStreaming:
    return
  # Never more than is owed: a sink that was taken over may still ack.
  let owed = min(n, h2.unackedBody(sid))
  h2.creditStream(c, sid, owed)
  h2.creditConnFor(c, sid, owed)   # drops it from connDeferred, credits conn

proc h2SetOnBody*(c: ptr Connection, sid: uint32, cb: BodyCb,
                  manualAck = false) =
  ## request.onBody for HTTP/2: store the sink on the stream and flush whatever
  ## body already arrived before the handler ran (with last=true if the peer
  ## already half-closed).
  let h2 = h2Conn(c)
  if h2 == nil or sid notin h2.streams: return
  # Taking over from a manualAck sink: nobody will ack what that one was given,
  # and an exhausted window would leave the rest of the body unsent.
  let owed = h2.unackedBody(sid)
  h2.creditStream(c, sid, owed)
  h2.creditConnFor(c, sid, owed)
  let replaced = move h2.streams[sid].rs.onBodyCb  # freed last (as in dropGone)
  h2.streams[sid].rs.onBodyCb = cb
  h2.streams[sid].bodyManualAck = manualAck
  if h2.streams[sid].isWsConnect:
    # A handshake has no request body: the DATA buffered here is WebSocket
    # frames, which are not the sink's.
    h2.streams[sid].rs.onBodyCb = nil
    h2.streams[sid].rs.bodyTaken = true
    cb(toOpenArray("", 0, -1), true)
    return
  h2DeliverBody(h2, c, sid, h2.streams[sid].endStreamSeen or
                            h2.streams[sid].bodyRefused)

# --- body limit -------------------------------------------------------------

proc overLimit(h2: H2Conn, st: H2Stream, more: int): bool =
  ## Whether `more` body bytes would take this request past its limit. A route's
  ## own maxBodySize counts the whole body. The server's applies to a body held in
  ## memory, so not to a streaming route's: there the receive window bounds that.
  if st.rs.reqStreaming and st.rs.bodyLimit.isNone: return false
  let have = if st.rs.reqStreaming: st.bodyReceived else: int64(st.body.len)
  int64(more) > int64(st.rs.bodyCap(h2.maxBody)) - have

proc answerOver(h2: H2Conn, c: ptr Connection, sid: uint32, code: HttpCode) =
  ## Answer a request over its handler's head.
  template st: H2Stream = h2.streams[sid]
  if h2.core.respHeaders.len > 0:
    h2.core.respHeaders.del reqKey(c.fd, c.gen, sid, 0)
  # Its handler, if it runs, did not end the request itself (#431, #433).
  noteIfClientLeft(h2, c, sid, st)
  fireGone(h2.core, st.rs)
  st.rs.fileAnswer = false                   # one that is still due comes too late
  h2Respond(c, int(code), sid, h2.core.dateStr, h2.core.serverHeader, "text/plain",
            [], $code, h2.core.altSvc, h2.core.secHeaders)
  # Usually the response is out and the stream with it, sink included. Not if
  # the client's window is shut: the handler must not wait for that.
  if sid in h2.streams: h2.core.endSink(st.rs.onBodyCb)

proc refuseBody(h2: H2Conn, c: ptr Connection, sid: uint32) =
  ## The request body is over its limit: answer 413, unless the handler has
  ## answered already, and take no more of it. A response that is still being
  ## streamed is reset, as HTTP/1.1 cuts it.
  template st: H2Stream = h2.streams[sid]
  if st.respPhase == rpStreaming:
    # A file is a whole answer, and does not count, as any other complete one.
    if st.rs.fileAnswer: h2.resetStream(c, sid, errCancel)
    else: h2.streamError(c, sid, errCancel)
    return
  # Counts as in streamError. The stream stays until the client's window lets the
  # 413 out, and may be reset yet: resetCounted.
  let counts = st.started and not st.rs.responded
  st.resetCounted = counts
  st.bodyRefused = true
  h2.unreserve(c, st)
  st.body.setLen(0)
  h2.answerOver(c, sid, Http413)
  if counts: h2.noteReset(c)

proc h2SweepUnanswered*(c: ptr Connection, now, limit: int64): bool =
  ## responseTimeout: answer 503 on each stream whose handler has not answered in
  ## time. The time starts over while a worker has a task of the request (h2Held), as
  ## that cannot be stopped. True if there was one.
  let h2 = h2Conn(c)
  for (sid, _) in c.h2Held.bodies:
    h2.streams.withValue(sid, st): st.rs.waitSince = now
  var late: seq[uint32]
  for sid, st in h2.streams.mpairs:
    if st.dispatched and st.ws == nil and st.rs.unanswered(now, limit): late.add sid
  for sid in late:
    if h2.gone(c): break
    if sid in h2.streams and not h2.streams[sid].rs.responded:  # by a callback of
      h2.answerOver(c, sid, Http503)                            # the one before
  late.len > 0

proc h2SweepWithheld*(c: ptr Connection): bool =
  ## Is the time over for which credit may be withheld (holdUntil)? True if there is
  ## some to be sent.
  let h2 = h2Conn(c)
  if h2.withheld == 0: return false
  h2.settleCredit(c)
  h2.withheld == 0

proc h2Start*(h2: H2Conn, c: ptr Connection, sid: uint32, whole: var bool): bool =
  ## The turn of `sid` has come: is its handler to be called? It counts as started
  ## then. Not if the client has reset the stream meanwhile, or the server has
  ## answered it 413 or 503. `whole`: nothing more of its body is to come, as it is a
  ## buffered request or a WebSocket handshake (Request.bodyWhole, #434).
  let st = h2.findStream(sid)
  if st == nil or st.bodyRefused or st.rs.responded: return false
  whole = st.rs.bodyEnded and not st.rs.reqStreaming
  st.started = true
  if st.bufferedCounted > 0:
    h2.unreserve(c, st[])
    if h2.holdUntil != 0 and h2.bufferedBytes <= h2.bufferedMax: h2.holdUntil = 0
  if c.bodies.counts(st.body) and not st.rs.reqStreaming and not st.isWsConnect:
    h2.core.holdBody(reqKey(c.fd, c.gen, sid, 0), st.body.len)
  if st.isWsConnect: h2.creditGiven = true     # to be accepted: see h2BodyStillMoving
  true

proc h2HasReady*(h2: H2Conn, c: ptr Connection): bool {.inline.} =
  ## Is there a stream that h2NextReady would name, but for maxHandlers?
  h2.ready.len > 0 or (h2.waiting.len > 0 and not c.bodies.full)

proc nextOf(h2: H2Conn, c: ptr Connection, sid: var uint32): bool =
  ## h2NextReady, once bodies wait or have to.
  while true:
    if not c.bodies.full:
      if h2.waiting.len > 0: sid = h2.waiting.popFirst()
      elif h2.ready.len > 0: sid = h2.ready.popFirst()
      else: return false
      return true
    if h2.ready.len == 0: return false
    sid = h2.ready.popFirst()
    let st = h2.findStream(sid)
    if st == nil: continue
    if st.rs.reqStreaming or st.isWsConnect or
        not h2.core.bodyWaits(c.bodies, st.body, st.headers): return true
    h2.waiting.addLast sid
    if h2.waiting.len div 2 > max(h2.maxConcurrentStreams, 256):  # as in h2HoldReady
      for _ in 0 ..< h2.waiting.len:
        let id = h2.waiting.popFirst()
        if id in h2.streams: h2.waiting.addLast id

proc h2NextReady*(h2: H2Conn, c: ptr Connection, sid: var uint32): bool {.inline.} =
  ## The next stream whose handler is to be called. Those that waited for bodies to go
  ## come first.
  if h2.waiting.len > 0 or c.bodies.full: return h2.nextOf(c, sid)
  result = h2.ready.len > 0
  if result: sid = h2.ready.popFirst()

proc h2HoldReady*(c: ptr Connection) =
  ## No handler can be called now (asyncRunning), and `ready` keeps the ids of
  ## streams that have ended: drop those now and then, as a client may open and end
  ## streams all the while.
  let h2 = h2Conn(c)
  if h2.ready.len <= 2 * h2.maxConcurrentStreams: return
  for _ in 0 ..< h2.ready.len:
    let sid = h2.ready.popFirst()
    if sid in h2.streams: h2.ready.addLast sid

# --- request validation / dispatch -----------------------------------------

proc finishHeaders(h2: H2Conn, c: ptr Connection, sid: uint32,
                   endStream: bool) =
  ## Decode the accumulated header block and validate the request head.
  h2.headAt = 0                     # a block that follows has its own time
  var fields: seq[(string, string)]
  var fits: bool
  try:
    fits = h2.decoder.decodeHeaderBlock(h2.headerBlock, 0, h2.headerBlock.len, fields)
  except HpackError:
    h2.connError(c, errCompression)
    return
  h2.headerBlock.setLen(0)
  var st = h2.findStream(sid)
  if st == nil: return               # e.g. trailers for a reset stream
  if st.headersDone and st.bodyRefused and endStream:
    h2.noteEndStream(st[])           # trailers of a body already answered 413
    return
  if not fits:                       # larger than maxHeaderList (#466)
    h2.streamError(c, sid, errEnhanceYourCalm)
    return
  var meth, path, scheme, authority, protocol: string
  var klass = rhInvalid
  var cookies = 0
  if st.headersDone: cookies = countCookies(fields)
  else:
    # Shared machine (fieldrules.classifyRequestHead, also the h3 backend's):
    # pseudo-header dedup/ordering, unknown pseudo names, field name/value
    # byte validation (RFC 9113 8.2.1), the authority-or-Host rule
    # (RFC 9113 8.3.1), and RFC 8441 Extended CONNECT classification (the
    # stream stays open for WebSocket framing after dispatch).
    klass = classifyRequestHead(fields, meth, path, scheme, authority, protocol,
                                cookies)
    if klass == rhInvalid:
      st.headers = move(fields)                 # for onComplete
      h2.streamError(c, sid, errProtocol)
      return
  let cost = headCost(fields.len, h2.decoder.listSize, cookies)
  if c.headBytes > h2.headsMax - cost:
    # Not processed, so the client may send it again (RFC 9113 8.7). As for other
    # streams that are refused there is a charge. It ends no client, as opening the
    # stream has just taken more off that count (noteControlProgress): one that goes on
    # has its fields decoded and dropped, which is less work than a request is.
    h2.noteControlFrame(c)
    if not c.closing:
      if endStream: h2.noteEndStream(st[])
      h2.streamError(c, sid, if st.started: errEnhanceYourCalm else: errRefusedStream)
    return
  st.headHeld += cost
  c.headBytes += cost
  if st.headersDone:
    # Trailers: allowed only with END_STREAM. Capture the fields for
    # req.trailers; a pseudo-header in the trailer section is malformed
    # (RFC 9113 8.1), so reject it rather than expose it.
    if not endStream or st.isWsConnect:
      # RFC 9113 8.5: a CONNECT stream carries DATA and nothing else; left alone, a
      # WebSocket whose peer had ended it so stayed until the keepalive (#470).
      # Otherwise a malformed request is a STREAM error (RFC 9113 8.1, as Go's http2
      # does), not a connection teardown that would abort every concurrent
      # request on the connection (#239).
      h2.streamError(c, sid, errProtocol)
      return
    for (name, val) in fields:
      # RFC 9113 8.2.1 applies the field-validity rules to the trailer section
      # too, but the HPACK decoder does no byte validation. Without this a
      # trailer value could carry CR/LF/NUL (header injection / response
      # splitting if logged, reflected, or relayed to an h1 upstream) or a
      # non-token / uppercase name, or a connection-specific field (#238).
      # Shared rule (fieldrules.validTrailerField, also the h3 backend's).
      if not validTrailerField(name, val):
        h2.streamError(c, sid, errProtocol)
        return
      st.trailers.add (name, val)
    if cookies > 1: joinCookies(st.trailers)
    h2.noteEndStream(st[])
    if st.rs.reqStreaming and st.dispatched:
      # A streaming route consumed the DATA via onBody as it arrived; the
      # trailers carry no body, but the sink still needs its terminating
      # last=true callback (otherwise the handler hangs and the stream leaks).
      # Reconcile content-length first (END_STREAM arriving via a trailer
      # section, #237); h2DeliverBody may res.send and delete the stream.
      if st.contentLength >= 0 and st.bodyReceived != st.contentLength:
        h2.streamError(c, sid, errProtocol)
        return
      st.rs.bodyEnded = true
      h2.h2DeliverBody(c, sid, true)
      return
    # A buffered route falls through: the dispatch tail runs the handler now
    # that endStreamSeen is set.
  else:
    if cookies > 1: joinCookies(fields)
    st.headers = move(fields)
    if klass in {rhProtocol, rhMethod}:
      st.headersDone = true
      st.bodyRefused = true          # and what follows is not read
      if endStream: h2.noteEndStream(st[])
      h2.answerOver(c, sid, Http501)
      return
    st.isWsConnect = klass == rhWebSocket
    # h2-local concerns: the priority and content-length capture.
    for (name, val) in st.headers:
      if name[0] == ':': continue        # pseudo-headers validated above
      case name
      of "priority":
        parsePriorityField(val, st.urgency, st.incremental)  # RFC 9218 request signal
      of "content-length":
        # RFC 9110 8.6 (1*DIGIT, digits-only so a '+'/'-' or Nim underscore a
        # re-serializing proxy reads differently can't smuggle) + RFC 9113 8.1.1
        # (non-negative, no duplicate-with-different value). st.contentLength
        # starts at -1 (unset). Shared grammar (fieldrules, also h1/h3) (#240.6).
        var n: int64
        case parseContentLength(val, st.contentLength, n)
        of clOk: st.contentLength = n
        else:
          h2.streamError(c, sid, errProtocol)
          return
      else: discard
    st.headersDone = true
    st.isHead = meth == "HEAD"
    if endStream:
      h2.noteEndStream(st[])
    if not st.isWsConnect and hasStreamRoute(h2.core):
      let streaming = callStreamRoute(h2.core, c.fd, c.gen, sid)
      st = h2.findStream(sid)            # the predicate may be user code
      if st == nil or h2.gone(c): return
      if streaming: st.rs.reqStreaming = true    # dispatch on headers; DATA -> onBody
    if st.contentLength > int64(st.rs.bodyCap(h2.maxBody)):
      if st.isWsConnect: h2.streamError(c, sid, errRefusedStream)
      else: h2.refuseBody(c, sid)
      return
    if st.rs.bodyLimit.isSome and not st.rs.reqStreaming:
      h2.routeCap = max(h2.routeCap, st.rs.bodyLimit.get)
    if not st.endStreamSeen and (st.isWsConnect or st.rs.reqStreaming):
      st.takesInput = true
      inc h2.inputStreams
      h2.settleCredit(c)
  if st.isWsConnect and not st.dispatched:
    # Dispatch as soon as the headers are in; DATA becomes WebSocket framing.
    st.rs.bodyEnded = true         # a handshake has no request body to wait for
    st.dispatched = true
    h2.ready.addLast sid
  elif st.rs.reqStreaming and not st.dispatched:
    # Streaming route: run the handler now so it can register req.onBody; the
    # body is delivered as DATA frames arrive.
    if st.endStreamSeen and st.contentLength >= 0 and
        st.bodyReceived != st.contentLength:
      # END_STREAM on the request HEADERS themselves: no DATA frame and no
      # trailer section will ever arrive, so neither of the other two
      # reconciliation sites runs and a declared non-zero content-length with
      # an empty body would reach the handler as a clean, complete body
      # (RFC 9113 8.1.1 malformed, #237). h2SetOnBody flushes last=true
      # immediately for an already-half-closed stream, so this must be caught
      # before the handler is dispatched, not after.
      h2.streamError(c, sid, errProtocol)
      return
    st.rs.bodyEnded = st.endStreamSeen
    st.dispatched = true
    h2.ready.addLast sid
  elif st.endStreamSeen and not st.dispatched:
    # END_STREAM reached here, e.g. on the initial HEADERS or via a trailer section.
    if st.contentLength >= 0 and int64(st.body.len) != st.contentLength:
      h2.streamError(c, sid, errProtocol)
      return
    h2.queueBody(sid, st[])

# --- frame ingestion --------------------------------------------------------

proc handleData(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                payloadPos: int) =
  template payload(i: int): char = c.rbuf[payloadPos + i]
  let sid = fh.streamId
  if sid == 0: h2.connError(c, errProtocol); return
  # An even stream id is server-initiated (push) space the client may never
  # use, so it is permanently idle. A frame on it (like any frame on an idle
  # stream) is a connection PROTOCOL_ERROR (RFC 9113 5.1) -- the `> lastStreamId`
  # check alone misses even ids below the high-water mark (#240.1).
  if (sid and 1'u32) == 0: h2.connError(c, errProtocol); return
  if sid > h2.lastStreamId:
    h2.connError(c, errProtocol)   # DATA on an idle stream
    return
  # Enforce the RECEIVE flow-control window we advertised (RFC 9113 6.9): the
  # entire DATA payload counts against both windows, even on a stream in error.
  # A peer that overruns the window is a FLOW_CONTROL_ERROR -- connection-level
  # for the connection window, stream-level for the stream (matching Go's
  # inflow.take / nghttp2). Credit is returned by creditStream/creditConn.
  if fh.length > 0:
    h2.connRecvRemaining -= fh.length
    if h2.connRecvRemaining < 0: h2.connError(c, errFlowControl); return
    if sid in h2.streams:
      h2.streams[sid].recvRemaining -= fh.length
      if h2.streams[sid].recvRemaining < 0:
        # Stream-window overrun: RST this stream but return its connection-window
        # bytes (this branch returns before the eager credit below, so record
        # them as deferred and let teardownStream reclaim them -- #231).
        h2.streams[sid].connDeferred += fh.length
        h2.streamError(c, sid, errFlowControl); return
  # Flow control applies to the whole payload regardless of validity.
  # A streaming body's DATA payload has its connection-window credit deferred
  # to consumption (set below); 0 means credit the whole frame eagerly.
  var streamingConnDefer = 0
  var wsHeld = false             # a paused WebSocket: see wsHoldsCredit
  var withheld = 0               # of the connection's credit, see below
  if sid notin h2.streams and
      h2.absorbAfterReset(sid, fh.length, (fh.flags and flagEndStream) != 0):
    # We reset this stream while the client was sending, and the client is still
    # within the window it held: ignore the frame (RFC 9113
    # 5.1, #404). Its connection credit is returned eagerly below. An empty one
    # takes nothing from that window, so the control-frame budget bounds those.
    if fh.length == 0: h2.noteControlFrame(c)
  elif sid notin h2.streams or h2.streams[sid].endStreamSeen or
      not h2.streams[sid].headersDone:
    # DATA on a closed / half-closed(remote) / never-headered stream: each
    # small frame elicits a RST_STREAM reply, so budget it as overhead (a
    # non-reading peer would otherwise grow wbuf without bound) -- #234. The
    # frame that trips the budget must not also emit its RST after the GOAWAY.
    h2.noteControlFrame(c)
    if not c.closing:
      h2.streamError(c, sid, errStreamClosed)
  else:
    var dataStart = payloadPos
    var dataLen = fh.length
    if (fh.flags and flagPadded) != 0:
      if dataLen < 1: h2.connError(c, errFrameSize); return
      let padLen = int(uint8(payload(0)))
      if padLen >= dataLen: h2.connError(c, errProtocol); return
      dataStart += 1
      dataLen -= 1 + padLen
    template st: H2Stream = h2.streams[sid]
    if dataLen > 0 and not st.bodyRefused:
      h2.earnCredit(1)                    # an upload or a WebSocket: likewise progress
    if dataLen > 0 and st.ws == nil and not st.isWsConnect:
      c.stall.moved = true                # an upload in progress (h2SweepStall)
    if st.ws != nil:
      # RFC 8441 WebSocket stream: DATA payload is WebSocket framing.
      let w = WsConn(st.ws)
      wsFeed(h2.core, c, w,
               c.rbuf.toOpenArray(dataStart, dataStart + dataLen - 1))
      if sid in h2.streams and h2.streams[sid].ws == w:
        if wsHoldsCredit(w):
          w.uncredited += fh.length      # wsFlushH2 returns them
          wsHeld = true
        if (fh.flags and flagEndStream) != 0:
          h2.noteEndStream(h2.streams[sid])
          wsPeerClosed(h2.core, c, w)
    elif st.bodyRefused or
        (not st.isWsConnect and h2.overLimit(st, dataLen)):
      # Over the limit now, or the rest of a body that was: dropped, with only
      # the connection window credited below.
      if (fh.flags and flagEndStream) != 0: h2.noteEndStream(st)
      if not st.bodyRefused: h2.refuseBody(c, sid)
    elif st.isWsConnect:
      # WebSocket frames can arrive before the handler runs acceptWebSocket, in the
      # same read batch as the Extended CONNECT HEADERS or while it awaits. Buffer
      # them in st.body, which h2WsAccept hands to the WsConn. The stream gets no
      # credit for them until then, so its window bounds them (#493).
      wsHeld = true
      if dataLen > 0:
        let old = st.body.len
        st.body.setLen(old + dataLen)
        copyMem(addr st.body[old], addr c.rbuf[dataStart], dataLen)
      if (fh.flags and flagEndStream) != 0:
        h2.noteEndStream(st)
    elif st.rs.reqStreaming:
      # Inbound streaming: hand DATA to onBody and clear (bounded memory). The
      # body is not retained, so content-length is reconciled against the
      # running bodyReceived tally instead of st.body.len. The stream AND
      # connection flow-control windows are replenished on consume
      # (h2DeliverBody / ackBody), not here, so a slow consumer throttles the
      # peer and the connection window caps total un-consumed buffer; padding
      # is discarded now, so credit its flow-control bytes now.
      if fh.length > dataLen:
        h2.creditStream(c, sid, fh.length - dataLen)
      streamingConnDefer = dataLen    # connection credit deferred to consume
      st.connDeferred += dataLen      # owed back on consume / at teardown (#231)
      st.bodyReceived += dataLen      # for content-length reconciliation (#237)
      if st.contentLength >= 0 and st.bodyReceived > st.contentLength:
        # Already past the declared length: malformed now, not only at
        # END_STREAM (RFC 9113 8.1.1 constrains the whole message, and 8.1
        # lets us reset as soon as we know). Checking only at the end is not
        # enough for a streaming route: it relays each chunk as it arrives, so
        # by the time the terminating frame reveals the mismatch the excess
        # bytes have already gone to an h1 upstream under the declared length
        # and desynchronized that connection (smuggling, #237). Reject before
        # the bytes reach the sink. teardownStream returns connDeferred, which
        # includes this frame, so the connection window is not leaked (#231).
        h2.streamError(c, sid, errProtocol)
      else:
        if dataLen > 0:
          let old = st.body.len
          st.body.setLen(old + dataLen)
          copyMem(addr st.body[old], addr c.rbuf[dataStart], dataLen)
        let endS = (fh.flags and flagEndStream) != 0
        if endS:
          h2.noteEndStream(st)
          # A short body (fewer DATA bytes than declared) can only be known at
          # the end. Fail the stream instead of delivering a clean last=true.
          if st.contentLength >= 0 and st.bodyReceived != st.contentLength:
            h2.streamError(c, sid, errProtocol)
          else:
            st.rs.bodyEnded = true
            h2.h2DeliverBody(c, sid, true)
        else:
          h2.h2DeliverBody(c, sid, false)
    else:
      let old = st.body.len
      st.body.setLen(old + dataLen)
      if dataLen > 0:
        copyMem(addr st.body[old], addr c.rbuf[dataStart], dataLen)
      # A buffered body is retained (not consumed on receipt) until END_STREAM
      # dispatch, and its connection-window bytes are credited eagerly (a body
      # larger than the window must be, or it could never arrive). So the
      # window does NOT bound buffered memory; an independent per-connection
      # aggregate does. cap >= the largest limit, so any single upload fits;
      # concurrent trickled bodies that together exceed it get the offender
      # REFUSED_STREAM (retryable) instead of pinning ~2 GiB (#235).
      #
      # Not so while complete requests wait for their handler's turn: then the client
      # gets no more credit for the connection, as from a server that is slow, and is
      # refused nothing (#546), while mayWithhold. A window's worth comes on
      # top. If a WebSocket or a streaming upload shares that window, its handler may
      # wait for input, and may be what the others wait for: that one must get it.
      st.bufferedCounted += dataLen
      h2.bufferedBytes += dataLen
      let over = dataLen > 0 and h2.bufferedBytes > h2.bufferedMax
      let wait = over and h2.mayWithhold
      if wait:
        withheld = fh.length
        if h2.holdUntil == 0: h2.holdUntil = deadlineIn(h2.core.config.creditHold)
        h2.withheld += withheld
      if over and not wait:
        h2.streamError(c, sid, errRefusedStream)
      elif (fh.flags and flagEndStream) != 0:
        h2.noteEndStream(st)
        if st.contentLength >= 0 and
            int64(st.body.len) != st.contentLength:
          h2.streamError(c, sid, errProtocol)
        elif not st.dispatched: h2.queueBody(sid, st)
  # Replenish the connection window eagerly (so a slow stream can't starve
  # the others), EXCEPT a streaming body's DATA payload, which is credited on
  # consumption (h2DeliverBody / ackBody) so the connection window bounds the
  # total un-consumed upload buffer across all streams. The stream window is
  # eager too, except a streaming request defers it to consumption likewise.
  # Not after a GOAWAY of ours: nothing more is read.
  if fh.length > 0 and not c.closing:
    let connNow = fh.length - streamingConnDefer - withheld
    if connNow > 0:
      h2.creditConn(c, connNow)
    if fh.streamId in h2.streams and
        not h2.streams[fh.streamId].endStreamSeen and
        not h2.streams[fh.streamId].rs.reqStreaming and
        not h2.streams[fh.streamId].bodyRefused and not wsHeld:
      h2.creditStream(c, fh.streamId, fh.length)

proc handleHeaders(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                   payloadPos: int) =
  template payload(i: int): char = c.rbuf[payloadPos + i]
  let sid = fh.streamId
  if sid == 0 or (sid mod 2) == 0: h2.connError(c, errProtocol); return
  var fragStart = payloadPos
  var fragLen = fh.length
  if (fh.flags and flagPadded) != 0:
    if fragLen < 1: h2.connError(c, errFrameSize); return
    let padLen = int(uint8(payload(0)))
    fragStart += 1
    fragLen -= 1
    if padLen > fragLen: h2.connError(c, errProtocol); return
    fragLen -= padLen
  var selfDep = false
  if (fh.flags and flagPriority) != 0:
    if fragLen < 5: h2.connError(c, errFrameSize); return
    selfDep = (get32(c.rbuf, fragStart) and 0x7fffffff'u32) == sid
    fragStart += 5
    fragLen -= 5
  # Capture the field-block fragment NOW, before any refusal below can run a user
  # callback. fragStart/fragLen index c.rbuf, and the half-closed refusal resets
  # the stream, which tears it down and fires wsStreamClosed / onBodyCb(last) /
  # onRespDrain; a callback is free to re-enter the read path, and h2Feed compacts
  # c.rbuf as it consumes frames. Copying after that would read a stale offset
  # into a moved buffer: the wrong bytes into the shared HPACK table, or an
  # out-of-bounds read. Nothing between here and the decode reads or writes
  # h2.headerBlock, so capturing it first costs nothing.
  h2.headerBlock.setLen(fragLen)
  if fragLen > 0:
    copyMem(addr h2.headerBlock[0], addr c.rbuf[fragStart], fragLen)
  # A stream can be REFUSED (self-dependency, graceful drain, or the
  # concurrency cap) without tearing the connection down. RFC 9113 4.3 still
  # requires the field block to be HPACK-decoded even when discarded, or the
  # server's dynamic table desyncs from the client's encoder; and the refused
  # id must advance lastStreamId and track CONTINUATION so legally-pipelined
  # frames behind it are not mistaken for idle-stream connection errors (#233).
  # So: buffer + decode the block as usual, then RST with this code instead of
  # dispatching -- never create the stream or reset the flood budget for it.
  var refuseErr = 0'u32
  if sid in h2.streams:
    if not h2.streams[sid].headersDone:
      h2.connError(c, errProtocol); return   # HEADERS while mid-request
    if h2.streams[sid].endStreamSeen:
      # HEADERS on a half-closed(remote) stream: RFC 9113 5.1 mandates a
      # STREAM error STREAM_CLOSED, not a connection teardown (#239). Reset it
      # now -- that removes the stream, so the decode below cannot mistake this
      # block for a trailer section -- but do NOT return: this is a refusal like
      # the three in the `else` branch, so the field block still has to be
      # buffered, tracked across CONTINUATION and HPACK-decoded (RFC 9113 4.3
      # and 5.1 both require a block we discard to update the compression
      # state), or the dynamic table desyncs and the client's mandatory
      # CONTINUATION arrives with contStream == 0 and takes the whole
      # connection down with GOAWAY(PROTOCOL_ERROR) (#233).
      #
      # Charge the refusal to the control-frame budget, exactly like every other
      # RST-emitting refusal here (the refuseErr ones below, the earlyClosed one,
      # DATA on a closed stream, a 0-increment WINDOW_UPDATE, PRIORITY, the
      # CONTINUATION refusal): a peer can repeat this frame for free otherwise,
      # and each one costs an HPACK decode plus an RST_STREAM on the wire.
      h2.noteControlFrame(c)
      if not c.closing: h2.streamError(c, sid, errStreamClosed)
      if c.closing: return     # the budget or a teardown callback
                                          # closed us out
      # refuseErr stays 0: the RST is already queued in wbuf, and the stream is
      # now gone from the table, so finishHeaders decodes and dispatches nothing.
    # else: trailers (allowed); the deprecated priority flag is ignored
  elif sid <= h2.lastStreamId:
    if sid in h2.serverReset:
      # We reset this stream while the client was sending (#404), and this is
      # its racing trailer section: RFC 9113 5.1 has it
      # ignored. Decode the block (HPACK sync) but neither reply nor charge
      # the budget, and end the tolerance: a trailer section is the client's
      # last frame on the stream.
      h2.serverReset.del sid
      h2.earlyClosed.excl sid
      refuseErr = refuseSilent
    elif sid in h2.earlyClosed:
      # The server closed this stream early (final response before the client
      # finished) and the client's legally in-flight HEADERS raced the
      # deletion. Decode the block (keep HPACK in sync for the client's other
      # streams) and answer RST_STREAM(STREAM_CLOSED) rather than GOAWAY-ing
      # every concurrent request for correct client behavior (#239). Do NOT
      # advance lastStreamId.
      h2.earlyClosed.excl sid
      refuseErr = errStreamClosed
    else:
      # A stream the client itself finished (END_STREAM), or an id below the
      # high-water mark that was never opened: a HEADERS here is a genuine
      # violation -> connection error STREAM_CLOSED (RFC 9113 5.1, h2spec 5.1).
      h2.connError(c, errStreamClosed); return
  else:
    if selfDep:
      # RFC 7540 5.3.1: self-dependency is a stream error PROTOCOL_ERROR.
      refuseErr = errProtocol
    elif h2.goingAway:
      refuseErr = errRefusedStream
    elif h2.maxConcurrentStreams > 0 and
        h2.activeStreams >= h2.maxConcurrentStreams:
      refuseErr = errRefusedStream
    h2.lastStreamId = sid
    if refuseErr != 0 and refuseErr != errProtocol and
        (fh.flags and flagEndStream) == 0:
      # We are about to reset a stream the client still believes it may write
      # to, so the DATA and trailer section it already pipelined behind this
      # HEADERS race our RST_STREAM. RFC 9113 5.1 requires an endpoint that sent
      # RST_STREAM to minimally process and discard those frames (updating the
      # header-compression state for a HEADERS among them) for a period, not to
      # treat them as a violation. Record the id so the racing trailer section
      # takes the serverReset branch above (decode, then silence) instead of
      # a GOAWAY that aborts every other request on the connection -- the
      # HEADERS flavour of the pipelined-frame teardown in #233. An END_STREAM
      # refusal needs no tolerance: the client has nothing left to send, so a
      # later HEADERS on that id stays a connection error (#239). Nor does a
      # self-dependency (errProtocol): the client is in violation of RFC 7540
      # 5.3.1 either way, so it has earned no tolerance, and that refusal is the
      # one path here that needs no concurrency slot and no handler -- letting it
      # record would hand a peer a free way to churn the 256-slot ring and evict
      # the genuinely server-early-closed ids whose tolerance #239 is about.
      h2.recordEarlyClosed(sid)
      h2.recordServerReset(sid, h2.streamRecvWindow)
    if refuseErr == 0:
      h2.streams[sid] = H2Stream(
        sendWindow: h2.peerInitialWindow,
        sendWindowTop: h2.peerInitialWindow, contentLength: -1,
        recvRemaining: h2.streamRecvWindow, urgency: defaultUrgency,
        awaitsClient: true)
      beginLife(h2.core, h2.streams[sid].rs, HttpProtocol.Http2, c.remoteAddr)
      inc h2.activeStreams
      inc h2.awaitingClientStreams   # no END_STREAM yet (#339); finishHeaders
                                     # clears it if this HEADERS carried one
      if h2.pendingPriority.len > 0 and sid in h2.pendingPriority:
        h2.h2Reprioritize(sid, h2.pendingPriority[sid])   # buffered PRIORITY_UPDATE
        h2.pendingPriority.del(sid)
      h2.noteControlProgress()     # a real request: decay the flood budget
  if (fh.flags and flagEndHeaders) != 0:
    h2.finishHeaders(c, sid, (fh.flags and flagEndStream) != 0)
    # finishHeaders decoded the block; a refused stream is not in the table so
    # it returned without dispatching. Budget the refusal (overhead) then RST
    # it. Skip if decoding or the budget already tore the connection down.
    if refuseErr != 0 and refuseErr != refuseSilent and not c.closing:
      h2.noteControlFrame(c)
      if not c.closing: h2.streamError(c, sid, refuseErr)
  else:
    h2.contStream = sid
    h2.contEndStream = (fh.flags and flagEndStream) != 0
    h2.contRefuse = refuseErr

proc handleContinuation(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                        payloadPos: int) =
  if h2.contStream == 0 or fh.streamId != h2.contStream:
    h2.connError(c, errProtocol)
    return
  # Budget CONTINUATION fragments (CVE-2024-27316 class): a flood of
  # zero-length CONTINUATION frames never grows headerBlock past the byte cap
  # below, so count them against the control-frame budget, which resets only on
  # real stream progress.
  h2.noteControlFrame(c)
  if c.closing: return
  if h2.headerBlock.len + fh.length > satAdd(h2.maxHeaderList, h2.maxHeaderList):
    h2.connError(c, errEnhanceYourCalm)
    return
  let hbOld = h2.headerBlock.len
  h2.headerBlock.setLen(hbOld + fh.length)
  if fh.length > 0:
    copyMem(addr h2.headerBlock[hbOld], addr c.rbuf[payloadPos], fh.length)
  if (fh.flags and flagEndHeaders) != 0:
    let sid = h2.contStream
    h2.contStream = 0
    let refuse = h2.contRefuse
    h2.contRefuse = 0
    h2.finishHeaders(c, sid, h2.contEndStream)
    if refuse != 0 and refuse != refuseSilent and not c.closing:
      # decoded above; now refuse (#233/#239)
      h2.noteControlFrame(c)
      if not c.closing: h2.streamError(c, sid, refuse)

const streamsPerCharge = 32
  ## A new SETTINGS_INITIAL_WINDOW_SIZE costs one unit of maxControlFrames more for
  ## as many open streams.

proc unblocks(h2: H2Conn, st: H2Stream): bool =
  ## The window of this stream, which has a backlog, has grown: can some of that go out
  ## now? Not into a window so small that it waits for more of it (holdBack), and then
  ## it need not take a turn to find that out.
  if st.sendWindow <= 0: return false
  let want = min(st.pendingBody.len - st.pendingPos, sentMaxFrame)
  result = st.sendWindow >= want or not tinyWindow(st.sendWindow, st.sendWindowTop)
  if not result and h2.heldSince == 0: h2.heldSince = h2.core.nowSec

proc handleSettings(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                    payloadPos: int) =
  if fh.streamId != 0: h2.connError(c, errProtocol); return
  if (fh.flags and flagAck) != 0:
    if fh.length != 0:
      h2.connError(c, errFrameSize)
    else:
      # We send our SETTINGS once, so at most one ACK is ever solicited: the
      # rest are pure overhead, exactly like the PING ACKs the ACK-only guard
      # used to let through unbudgeted (#234).
      h2.noteControlFrame(c)
    return
  if fh.length mod 6 != 0: h2.connError(c, errFrameSize); return
  # Charge per setting entry, not per frame: a single 16 KiB SETTINGS carries
  # ~2730 INITIAL_WINDOW_SIZE entries, each rewriting every open stream's send
  # window (O(entries x streams)). One budget unit per frame let that amplify
  # for free (#234).
  h2.noteControlFrame(c, max(1, fh.length div 6))
  if c.closing: return
  var i = 0
  var unblocked = false
  while i < fh.length:
    let id = get16(c.rbuf, payloadPos + i)
    let value = get32(c.rbuf, payloadPos + i + 2)
    case id
    of setInitialWindowSize:
      if value > 0x7fffffff'u32:
        h2.connError(c, errFlowControl); return
      let delta = int32(value) - h2.peerInitialWindow
      if delta == 0:
        i += 6
        continue
      # Each open stream's window moves with it, and that has its price (#579).
      h2.noteControlFrame(c, h2.streams.len div streamsPerCharge)
      if c.closing: return
      h2.peerInitialWindow = int32(value)
      for sid, st in h2.streams.mpairs:
        # A stream's send window may already be near 2^31-1 (raised by
        # WINDOW_UPDATE); a positive delta must not push it past the signed
        # 31-bit ceiling, and the accounting must not wrap int32 either.
        # RFC 9113 6.9.2 makes an out-of-range result a FLOW_CONTROL_ERROR.
        let nw = int64(st.sendWindow) + int64(delta)
        if nw > 0x7fffffff'i64 or nw < -0x80000000'i64:
          h2.connError(c, errFlowControl); return
        st.sendWindow = int32(nw)
        st.sendWindowTop = int32(clamp(int64(st.sendWindowTop) + int64(delta),
                                       0'i64, 0x7fffffff'i64))
        h2.syncSendState(st)             # the send window moved (#339)
        if delta > 0 and st.hadBacklog and h2.unblocks(st):
          h2.h2Enqueue(sid)
          unblocked = true
    of setMaxFrameSize:
      if value < 16384'u32 or value > 16777215'u32:
        h2.connError(c, errProtocol); return
      # Nothing to keep: what we send fits the smallest one allowed (sentMaxFrame).
    of setEnablePush:
      if value > 1'u32: h2.connError(c, errProtocol); return
    of setHeaderTableSize:
      # Our encoder is static-only (no dynamic entries), but RFC 7541 4.2 still
      # requires signaling a reduced maximum to the peer's decoder. Cap our
      # signalled max at the peer's value; when it drops, owe a size-update
      # instruction on the next header block (#240.8).
      let newMax = min(int(value), 4096)
      if newMax != h2.encTableMax:
        h2.encTableMax = newMax
        h2.pendingTableSizeUpdate = newMax
    else: discard
    i += 6
  c.wbuf.addFrameHeader(0, ftSettings, flagAck, 0)
  if unblocked: h2.h2Schedule(c)

proc handlePing(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                payloadPos: int) =
  if fh.streamId != 0: h2.connError(c, errProtocol); return
  if fh.length != 8: h2.connError(c, errFrameSize); return
  # Budget PING AND its ACK: a PING-ACK flood (we never solicit one) is pure
  # overhead that the ACK-only guard used to let through unbudgeted (#234).
  # A PING that a client sends with its data, or in answer to ours, has its credit.
  if (fh.flags and flagAck) == 0: h2.noteIdleFrame(c)
  else: h2.noteControlFrame(c)
  if c.closing: return
  if (fh.flags and flagAck) == 0:
    c.wbuf.addPingAck(c.rbuf.toOpenArray(payloadPos, payloadPos + 7))

proc handleWindowUpdate(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                        payloadPos: int) =
  if fh.length != 4: h2.connError(c, errFrameSize); return
  if fh.streamId != 0 and (fh.streamId and 1'u32) == 0:
    h2.connError(c, errProtocol); return   # even id = idle push stream (#240.1)
  let inc32 = get32(c.rbuf, payloadPos) and 0x7fffffff'u32
  if inc32 == 0:
    # A WINDOW_UPDATE referencing an idle stream (never opened) is a
    # connection-level PROTOCOL_ERROR (RFC 9113 5.1), like any frame on an
    # idle stream -- check that before the stream-scoped 0-increment error, so
    # id > lastStreamId GOAWAYs instead of RST-ing a stream that never existed.
    if fh.streamId == 0 or fh.streamId > h2.lastStreamId:
      h2.connError(c, errProtocol)
    else:
      # A 0-increment on a stream we have seen costs a 13-byte RST_STREAM reply,
      # and on an already-closed id the stream error tears nothing down, so the
      # peer can repeat it forever: budget it before answering (#234).
      h2.noteControlFrame(c)
      if not c.closing:
        h2.streamError(c, fh.streamId, errProtocol)
    return
  if fh.streamId == 0:
    if int64(h2.connSendWindow) + int64(inc32) > 0x7fffffff'i64:
      h2.connError(c, errFlowControl); return
    let wasBlocked = h2.connSendWindow <= 0
    h2.connSendWindow += int32(inc32)
    h2.connWindowTop = max(h2.connWindowTop, h2.connSendWindow)
    # A sliver of connection window handed to a stream that is waiting on it is
    # a data dribble: charge it to the budget before the scheduler pass it
    # forces, so the 1-byte DATA frames cannot pay for themselves (#234).
    # Unless it is so little that the stream goes on waiting (tinyWindow): then
    # it is one more update that unblocked nothing, and a client that returns
    # credit for each small frame owes us that one.
    let tiny = h2.backlogStreams > 0 and
               tinyWindow(h2.connSendWindow, h2.connWindowTop)
    let dribble = not tiny and isWindowDribble(int(inc32), int(h2.connSendWindow),
                                               h2.backlogStreams > 0)
    if tiny: h2.noteIdleFrame(c)
    elif dribble: h2.noteControlFrame(c)
    if c.closing: return
    if h2.h2NextUrgency() >= 0 or (wasBlocked and h2.connSendWindow > 0):
      # The connection window moved: run a scheduler pass. The ready-queue
      # already holds the stream-sendable streams, so no scan is needed.
      h2.h2Schedule(c)
    elif not dribble and not tiny:
      # Unblocked nothing: the normal shape of a legitimate client's flow
      # control on a long download (the connection window is wide open, so the
      # credit it returns never unblocks anything), but also the shape of a
      # flood. Spend the credit the DATA we sent earned, charge the budget past
      # that (#335): charging every one of these tore working downloads down
      # with GOAWAY after ~1000 frames.
      #
      # No h2ResumeProducers here: a producer parked on the connection write buffer
      # is resumed by the socket drain (h2DrainResume) or by the scheduler pass
      # the branch above runs. Connection credit that unblocks nothing frees
      # neither.
      h2.noteIdleFrame(c)
      if c.closing: return
  elif fh.streamId in h2.streams:
    template st: H2Stream = h2.streams[fh.streamId]
    if int64(st.sendWindow) + int64(inc32) > 0x7fffffff'i64:
      h2.streamError(c, fh.streamId, errFlowControl); return
    st.sendWindow += int32(inc32)
    st.sendWindowTop = max(st.sendWindowTop, st.sendWindow)
    h2.syncSendState(st)                 # the send window moved (#339)
    # A sliver of stream window against a stream that has a backlog is a data
    # dribble: the #234 headline vector (one forced 1-byte DATA frame and one
    # scheduler pass per 13-byte update). Charged to the budget before the pass
    # it forces, never to the credit pool (isWindowDribble).
    # Again unless the stream goes on waiting for more.
    let backlog = st.pendingBody.len > st.pendingPos
    let tiny = backlog and tinyWindow(st.sendWindow, st.sendWindowTop)
    let dribble = not tiny and
                  isWindowDribble(int(inc32), int(st.sendWindow), backlog)
    h2.h2Enqueue(fh.streamId)            # a no-op unless the new credit made the
                                         # stream sendable; h2Sendable ignores
                                         # the connection window, so a stream
                                         # queued here is what a later
                                         # connection WINDOW_UPDATE finds ready
    if tiny: h2.noteIdleFrame(c)
    elif dribble: h2.noteControlFrame(c)
    if c.closing: return
    if h2.h2Sendable(st):
      h2.h2Schedule(c)
    else:
      if not dribble:
        # The credit unblocked nothing: this stream owes no bytes at all (its
        # producer has not written yet, or the request body is still arriving),
        # so the scheduler pass would emit nothing. A client that consumed
        # response DATA legitimately sends these, so they ride the credit those
        # bytes earned; past that they are the cheapest unbudgeted flood there
        # was, 13 bytes per frame against an open stream, so charge them exactly
        # like the connection-level and closed-stream updates (#234, #335).
        h2.noteIdleFrame(c)
        if c.closing: return
      h2.h2ResumeProducers(c)            # the skipped pass would have run this
  elif fh.streamId > h2.lastStreamId:
    h2.connError(c, errProtocol)   # WINDOW_UPDATE on idle stream
  else:
    # Closed stream (<= lastStreamId, no longer in the table): the update is
    # ignored. The peer legally sends a few of these per stream, for the final
    # bytes of a stream it has not yet seen closed (RFC 9113 5.1 requires
    # tolerating them for a period after close), so they ride the credit the
    # stream's DATA earned; a flood of them beyond that is pure overhead and is
    # budgeted (#234, #335).
    h2.noteIdleFrame(c)

proc handleRstStream(h2: H2Conn, c: ptr Connection, fh: FrameHeader) =
  if fh.streamId == 0: h2.connError(c, errProtocol); return
  if fh.length != 4: h2.connError(c, errFrameSize); return
  if (fh.streamId and 1'u32) == 0:
    h2.connError(c, errProtocol); return   # even id = idle push stream (#240.1)
  if fh.streamId > h2.lastStreamId:
    h2.connError(c, errProtocol); return   # RST on idle stream
  if fh.streamId notin h2.streams:
    # The stream is closed already, so this cancels nothing and is not a Rapid
    # Reset. Three correct clients send it: one whose reset raced (or answers)
    # our RST_STREAM(NO_ERROR) after a complete response (#404), one per stream;
    # one that cancelled a response we had just finished; and one that cancelled
    # a download and resets the stream again for every DATA frame that was still
    # in flight, thousands for a large response in small frames. RFC 9113 5.4.2
    # discourages the last, but Python's h2 does it. So each DATA frame we sent
    # pays for one, and the rest is overhead.
    if fh.streamId in h2.serverReset: h2.serverReset.del fh.streamId
    elif h2.resetCredit > 0: dec h2.resetCredit
    else: h2.noteControlFrame(c)
    return
  let counted = h2.streams[fh.streamId].resetCounted    # a 413 still on its way
  # Unified teardown: reclaim deferred connection-window credit (#231),
  # deliver onClose to a WebSocket, and fire onBodyCb(last=true) /
  # onRespDrain so a handler suspended in await req.read()/res.drained()
  # resumes instead of leaking a zombie coroutine (#232).
  h2.teardownStream(c, fh.streamId, RequestOutcome.ClientGone)
  if h2.gone(c): return
  if not counted: h2.noteReset(c)

proc handlePriority(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                    payloadPos: int) =
  if fh.streamId == 0: h2.connError(c, errProtocol); return
  if fh.length != 5: h2.connError(c, errFrameSize); return
  # Budget PRIORITY before any branch: a self-dependency flood used to run
  # streamError (one RST per frame) and return *before* noteControlFrame, so it
  # was entirely unbudgeted (#234). PRIORITY has no productive use here anyway.
  h2.noteControlFrame(c)
  if c.closing: return
  if (get32(c.rbuf, payloadPos) and 0x7fffffff'u32) == fh.streamId:
    # Self-dependency is a PROTOCOL_ERROR (RFC 7540 5.3.1). On an opened stream
    # it is a STREAM error (RST_STREAM, connection survives -- Go/nghttp2). On
    # an idle stream RST_STREAM is forbidden (RFC 9113 5.1), so the only legal
    # signal is a connection error (h2spec expects GOAWAY here).
    if fh.streamId > h2.lastStreamId:
      h2.connError(c, errProtocol)
    else:
      h2.streamError(c, fh.streamId, errProtocol)
  # Otherwise ignored (RFC 9113 deprecates the priority tree).

proc handleGoaway(h2: H2Conn, c: ptr Connection, fh: FrameHeader) =
  if fh.streamId != 0: h2.connError(c, errProtocol); return
  # GOAWAY carries a 4-byte last-stream-id + 4-byte error code (8 octets min);
  # a short frame is a connection FRAME_SIZE_ERROR (RFC 9113 4.2/6.8), like the
  # ftPing/ftWindowUpdate length checks -- GOAWAY silently accepted it (#240.10).
  if fh.length < 8: h2.connError(c, errFrameSize); return
  # A peer (client) GOAWAY is informational for a server that never pushes;
  # record it separately from our own drain flag so we do not start refusing
  # the client's own subsequent streams (which `goingAway` would do). Budget
  # it: a GOAWAY flood was previously unbudgeted overhead (#234).
  h2.noteControlFrame(c)
  h2.peerGoneAway = true

proc handleFrame(h2: H2Conn, c: ptr Connection, fh: FrameHeader,
                 payloadPos: int) =
  if h2.contStream != 0 and
      (fh.typ != uint8(ftContinuation) or fh.streamId != h2.contStream):
    h2.connError(c, errProtocol)
    return

  if fh.typ == ftPriorityUpdate:
    h2.handlePriorityUpdate(c, fh, payloadPos)
    return

  if fh.typ > uint8(high(FrameType)):
    # Unknown frame types are ignored (RFC 9113 4.1) but still cost a parse and
    # are pure overhead: budget them so a flood trips ENHANCE_YOUR_CALM (#234).
    h2.noteControlFrame(c)
    return

  case FrameType(fh.typ)
  of ftData: h2.handleData(c, fh, payloadPos)
  of ftHeaders: h2.handleHeaders(c, fh, payloadPos)
  of ftContinuation: h2.handleContinuation(c, fh, payloadPos)
  of ftSettings: h2.handleSettings(c, fh, payloadPos)
  of ftPing: h2.handlePing(c, fh, payloadPos)
  of ftWindowUpdate: h2.handleWindowUpdate(c, fh, payloadPos)
  of ftRstStream: h2.handleRstStream(c, fh)
  of ftPriority: h2.handlePriority(c, fh, payloadPos)
  of ftGoaway: h2.handleGoaway(c, fh)
  of ftPushPromise: h2.connError(c, errProtocol)     # clients cannot push

proc bringsRequest(h2: H2Conn, fh: FrameHeader): bool =
  ## Does this frame carry some of a request we wait for: a new one's headers, or
  ## body bytes or trailers of one that is open? Not a frame on a WebSocket, or on
  ## a stream that is over.
  template awaited: bool =
    var a = false
    h2.streams.withValue(fh.streamId, st): a = st.awaitsClient
    a
  if fh.typ == uint8(ftData): fh.length > 0 and awaited
  elif fh.typ == uint8(ftHeaders): fh.streamId > h2.lastStreamId or awaited
  else: fh.typ == uint8(ftContinuation)

proc h2Feed*(c: ptr Connection): bool =
  ## Consume the connection preface and the complete frames in the receive
  ## buffer; append stream ids ready for handler dispatch to `ready`. True if the
  ## turn was over first (turnOver) and input is left, to be fed next time.
  let h2 = h2Conn(c)
  if not h2.prefaceDone:
    if c.rlen - h2.parsePos < connectionPreface.len:
      return
    for i in 0 ..< connectionPreface.len:
      if c.rbuf[h2.parsePos + i] != connectionPreface[i]:
        h2.connError(c, errProtocol)
        return
    h2.parsePos += connectionPreface.len
    h2.prefaceDone = true
    sendOurSettings(c)
  # Did this pass carry anything of an ordinary request? With no WebSocket on the
  # connection every pass counts, as it always has. With one, its frames (a pong
  # is enough) and connection-level ones must not: they would keep re-arming the
  # body deadline of a stalled upload sharing the connection (#436).
  h2.requestInput = h2.wsStreams == 0
  while not c.closing:
    let avail = c.rlen - h2.parsePos
    if avail < frameHeaderLen: break
    let fh = parseFrameHeader(c.rbuf, h2.parsePos)
    if not h2.requestInput:
      # Ahead of the completeness check: a large DATA frame arriving slowly is
      # an upload in progress.
      h2.requestInput = h2.bringsRequest(fh)
    if fh.length > ourMaxFrameSize:
      h2.connError(c, errFrameSize)
      break
    if avail < frameHeaderLen + fh.length: break
    # RFC 9113 3.4: the client preface MUST be followed by a SETTINGS frame.
    # Reject any other first frame as a connection error (as Go/nghttp2 do)
    # before it is dispatched.
    if not h2.sawFirstFrame:
      h2.sawFirstFrame = true
      if fh.typ != uint8(ftSettings):
        h2.connError(c, errProtocol)
        break
    let payloadPos = h2.parsePos + frameHeaderLen
    h2.parsePos += frameHeaderLen + fh.length
    h2.handleFrame(c, fh, payloadPos)
    if h2.core.turnOver:
      result = h2.parsePos < c.rlen and not c.closing
      break
  # Compact consumed bytes.
  if h2.parsePos > 0:
    if h2.parsePos >= c.rlen:
      c.rlen = 0
    else:
      moveMem(addr c.rbuf[0], addr c.rbuf[h2.parsePos], c.rlen - h2.parsePos)
      c.rlen -= h2.parsePos
    h2.parsePos = 0

proc h2NoteHead*(c: ptr Connection, now: int64) =
  ## Called when the input there is has been taken: does it end inside a header
  ## block, or the preface? headerTimeout counts from there to the end of it,
  ## whatever arrives in between, as on HTTP/1.1. Nothing else can come before
  ## that end, so it is the whole connection that waits.
  ##
  ## A body sink or WebSocket callback that h2Feed ran may have found the client
  ## gone by writing to it, and with that closed the connection.
  let h2 = h2Conn(c)
  if h2 == nil: return
  if h2.prefaceDone and h2.contStream == 0 and
      (c.rlen < 4 or c.rbuf[3] != char(ftHeaders)): h2.headAt = 0
  elif h2.headAt == 0: h2.headAt = now

proc h2ActiveStreams*(c: ptr Connection): int =
  if c.h2 == nil: 0 else: h2Conn(c).activeStreams

proc h2PeerDone*(c: ptr Connection) =
  ## The client sends nothing more, and what it had sent has been handled. End the
  ## streams that wait for it, and let those that only owe a response finish
  ## (#481). The GOAWAY is for a client that has left altogether: its host answers
  ## with a reset, which a plain silence would not bring out.
  let h2 = h2Conn(c)
  if h2.peerDone: return
  h2.peerDone = true
  var cut: seq[uint32]
  for sid, st in h2.streams.mpairs:
    if not st.endStreamSeen: cut.add sid
  for sid in cut:
    if h2.gone(c): return                # by a callback of the one before
    let st = h2.findStream(sid)          # one of them may have ended it as well
    if st == nil: continue
    if st.ws != nil:
      h2.noteEndStream(st[])
      wsPeerClosed(h2.core, c, WsConn(st.ws))
    else:
      c.wbuf.addRstStream(sid, errCancel)
      h2.teardownStream(c, sid, RequestOutcome.ClientGone)
  if h2.activeStreams > 0 and not h2.gone(c): h2Goaway(c)

proc h2AllDone*(c: ptr Connection): bool =
  ## After h2PeerDone: is there nothing left to answer, and the connection to be
  ## closed? Not one that a callback has closed meanwhile.
  let h2 = h2Conn(c)
  h2 != nil and h2.peerDone and h2.activeStreams == 0

proc h2AwaitingClient*(c: ptr Connection): bool =
  ## True if any open stream is still expecting bytes from the client (its
  ## request head/body is not finished: no END_STREAM seen). Such a stream is a
  ## slowloris vector, so the loop arms a read-idle deadline while it is true.
  ## A stream the client has finished (endStreamSeen) while the server streams a
  ## long response back is NOT counted -- read-timing it would kill a legitimate
  ## SSE/download where the client is silent by design. Nor is an accepted
  ## WebSocket, whose stream only ends with the WebSocket itself: the keepalive
  ## (wsPingInterval / wsPongTimeout) reaps a dead one, as on HTTP/1.1, while a
  ## CONNECT nobody accepted still counts (#436).
  ## O(1): a maintained counter, not a table scan (#339).
  if c.h2 == nil: return false
  h2Conn(c).awaitingClientStreams > 0

proc h2BodyDeadlineArmed*(c: ptr Connection) =
  ## The body deadline was (re)armed: measure from here.
  let h2 = h2Conn(c)
  h2.bodyProgress = false
  h2.creditGiven = false
  h2.peerHeard = false

proc h2BodyStillMoving*(c: ptr Connection): bool =
  ## Asked when the body deadline of a connection expires: is it the server that
  ## holds the uploads up? It is while every upload still open has used up its
  ## window, or the connection's is used up: the client may send nothing until the
  ## handlers read. When they do, the client gets a full bodyTimeout to go on.
  ## HTTP/1.1 stops reading the socket; for HTTP/3 see h3SweepUploads. One client
  ## that could send and does not is a stall, whatever its other streams wait for.
  ##
  ## Beside a WebSocket the passes that carry no request frame do not re-arm the
  ## deadline (see h2Feed), and that covers another silence: the client reads a
  ## response whose request side is still open, so it sends only WINDOW_UPDATEs.
  ## Judged by what the ordinary streams did, never by the frames themselves,
  ## which cost a slowloris nothing, and the client must have been heard from, so
  ## this is no more lenient than a connection without a WebSocket.
  let h2 = h2Conn(c)
  if h2 == nil: return false
  if h2.creditGiven or h2.withheld > 0 or
      (h2.peerHeard and h2.bodyProgress): return true
  # Scanned once per bodyTimeout at most.
  var uploads = 0
  for st in h2.streams.mvalues:
    if not st.awaitsClient: continue
    if st.isWsConnect and not st.started:      # it waits for its handler's turn
      inc uploads
      continue
    # An answered or refused one is not waiting for its handler to read.
    if st.bodyRefused or (st.rs.responded and st.respPhase != rpStreaming):
      return false
    if st.recvRemaining > 0 and h2.connRecvRemaining > 0: return false
    inc uploads
  uploads > 0

proc h2CheckCounters*(c: ptr Connection) =
  ## Debug-only audit of the per-connection aggregates against a full scan: the
  ## #339 deadline counters, plus the un-dispatched buffered-body total that caps
  ## per-connection memory (#235). Compiled out of release builds; the loop calls
  ## it wherever it used to scan, so any mutation site that forgets
  ## syncSendState / noteEndStream / dropStreamCounters, or a teardown path that
  ## forgets to release a buffered-body reservation, trips an assertion in the
  ## test suite rather than silently mis-arming a timeout (or permanently
  ## shrinking what the connection will still accept) in production.
  when not defined(release):
    if c.h2 == nil: return
    let h2 = h2Conn(c)
    var awaiting, backlogged, blocked, websockets = 0
    var buffered, heads, queued, inputs = 0
    var orphaned, unoffered = -1
    for sid, st in h2.streams.mpairs:   # mpairs: no per-stream value copy
      if not st.endStreamSeen and st.ws == nil: inc awaiting
      if st.ws != nil: inc websockets
      if st.pendingBody.len > st.pendingPos:
        inc backlogged
        if st.sendWindow <= 0: inc blocked
      # A drain callback on an open response that is not marked backed up is
      # one h2ResumeProducers will never fire, whatever is or is not queued:
      # the scan only visits marked streams. This used to be asserted only with
      # nothing queued anywhere (the park sendFile's read-ahead gate must not
      # make without a false verdict, #399), because `res.drained()` registered
      # on an unmarked small backlog by design and parked there (#403). Every
      # registration now marks (h2ArmDrain), and
      # the scan, teardownStream and finish/abort clear the mark and the
      # callback together, so on an open response a callback without the mark
      # is always a bug in this file. A finished response and a WebSocket
      # stream are exempt: a callback there is fired by teardownStream /
      # h2NotifyClosed when the stream goes (a WebSocket's own drain is
      # wsDrained's), never by the scan.
      if orphaned < 0 and st.rs.onRespDrain != nil and not st.respBackedUp and
          st.ws == nil and st.respPhase in {rpNone, rpStreaming}:
        orphaned = int(sid)
      if unoffered < 0 and st.rs.onRespDrain != nil and st.respBackedUp and
          not st.inResumeQ and st.pendingBody.len - st.pendingPos < respHighWater and
          st.ws == nil and st.respPhase in {rpNone, rpStreaming}:
        unoffered = int(sid)
      buffered += st.bufferedCounted
      heads += st.headHeld
      if st.dispatched and st.bufferedCounted > 0: inc queued
      if (st.isWsConnect or st.rs.reqStreaming) and st.headersDone and
          not st.endStreamSeen: inc inputs
    for life in c.ending: heads += life.headHeld
    assert heads == c.headBytes,
      "h2 headBytes drift: " & $c.headBytes & " vs " & $heads
    assert queued == h2.queuedBodies,
      "h2 queuedBodies drift: " & $h2.queuedBodies & " vs " & $queued
    assert inputs == h2.inputStreams,
      "h2 inputStreams drift: " & $h2.inputStreams & " vs " & $inputs
    assert awaiting == h2.awaitingClientStreams,
      "h2 awaitingClientStreams drift: " & $h2.awaitingClientStreams & " vs " & $awaiting
    assert websockets == h2.wsStreams,
      "h2 wsStreams drift: " & $h2.wsStreams & " vs " & $websockets
    assert backlogged == h2.backlogStreams,
      "h2 backlogStreams drift: " & $h2.backlogStreams & " vs " & $backlogged
    assert blocked == h2.windowBlockedStreams,
      "h2 windowBlockedStreams drift: " & $h2.windowBlockedStreams & " vs " & $blocked
    assert buffered == h2.bufferedBytes,
      "h2 bufferedBytes drift: " & $h2.bufferedBytes & " vs " & $buffered
    assert orphaned < 0,
      "h2 stream " & $orphaned & " parked an onDrain nothing will fire"
    assert unoffered < 0,
      "h2 stream " & $unoffered & " may go on but is not in resumeQ"

proc h2StreamAlive*(c: ptr Connection, sid: uint32): bool =
  c.h2 != nil and sid in h2Conn(c).streams

proc h2Stream*(c: ptr Connection, sid: uint32): ptr H2Stream =
  ## nil if gone. Pointer valid until the streams table is next mutated.
  ## Guards c.h2 as well as the stream id: a deferred apply (worker outbox,
  ## sendFile chunk) resolves its connection by (fd, gen) and can race the h2
  ## teardown under a client abort, so the resolved connection may hold no
  ## codec state at all -- dereferencing it here SIGSEGVed the h2+sync chaos
  ## soak. Mirrors the guard every sibling accessor already has.
  let h2 = h2Conn(c)
  if h2 == nil: nil else: h2.findStream(sid)
