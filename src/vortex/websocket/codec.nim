## WebSocket protocol layer (RFC 6455): the handshake, the per-connection
## state that hangs off `Connection.ws`, the inbound frame pump, and the
## public `WebSocket` handle with its send/close/callback API.
##
## Everything here runs on the connection's owning loop thread, except
## `send`/`close`, which detect an off-loop caller and route the frame
## through the loop's outbox (as `res.send` does for HTTP responses), so a
## worker or timer holding a `WebSocket` handle can push safely.

import std/[base64, deques, strutils]
import ../connection
import ./frames
# Sec-WebSocket-Accept SHA-1: OpenSSL EVP (hardware SHA where available) in the
# TLS build; the bundled pure-Nim SHA-1 only when OpenSSL is absent (plainHttp).
when defined(plainHttp):
  import ./sha1
else:
  import ../hwcrypto
when defined(wsDeflate):
  import ./deflate
  from ../fieldrules import splitOutsideQuotes

type
  WsKind* {.pure.} = enum
    Text, Binary

  WebSocket* = object
    ## Handle to an upgraded connection: Request's connection words (no h1
    ## request serial: an upgraded HTTP/1.1 connection serves no further
    ## requests, so fd + generation already name it), copyable and safe to
    ## move across threads. `stream` is 0 for an
    ## HTTP/1.1 WebSocket and the HTTP/2 stream id for an RFC 8441 one.
    core*: ptr LoopCore
    fd*: int32
    gen*: uint32
    stream*: uint32

  WsMessageCb* = proc (ws: WebSocket, data: string,
                       kind: WsKind) {.closure, gcsafe.}
  WsCloseCb* = proc (ws: WebSocket, code: uint16,
                     reason: string) {.closure, gcsafe.}
  WsDrainCb* = proc (ws: WebSocket) {.closure, gcsafe.}

  WsFlush* = proc (core: ptr LoopCore, c: ptr Connection,
                   w: WsConn) {.nimcall, gcsafe.}
    ## Move `w.outBuf` to the wire and apply `w.wantClose`. Set at accept
    ## time per transport (`wsFlushH1`, or the HTTP/2 one in http2/codec),
    ## which keeps the WebSocket codec free of any HTTP/2 import. Doubles as the
    ## transport tag: `wsOut` writes h1 frames straight into `c.wbuf` and only
    ## h2/h3 stage them in `outBuf` (#337).

  WsReading* = ref object
    ## Shared with the async adapters, which touch it for each message, without a
    ## lookup of the WebSocket.
    busy*: bool              ## the loop has a message to handle, or more queued
    held*: bool              ## the peer has closed and waits for that: noteReading
    left*: bool              ## who read has ended: `busy` stays false until somebody
                             ## calls `receive` again

  WsConn* = ref object of RootObj
    ## The per-WebSocket state: on `Connection.ws` for HTTP/1.1, or on an
    ## `H2Stream.ws` for an HTTP/2 (RFC 8441) stream. Loop-thread only, so
    ## the callbacks may be capturing closures (unlike `blocking:`).
    onMessage*: WsMessageCb
    onClose*: WsCloseCb
    onDrain*: WsDrainCb       ## fired when the write backlog empties
    backedUp*: bool          ## the socket refused bytes; onDrain owes a call
    told: bool               ## `bufferedAmount` reported some, the same
    writes: WriteShare       ## by `send` and `ping`
    late: int                ## bytes sent once the share was spent, see noteSend
    frag: string             ## reassembly buffer for a fragmented message
    fragOp: WsOpcode         ## opcode of the message being assembled
    fragging: bool
    maxMessage: int
    closeSent: bool          ## a close frame has been queued
    closeNotified*: bool     ## onClose is due, or was called (the ws is finished)
    closeTold: bool          ## it was called
    serial: uint32           ## of the HTTP/1.1 request it was made from
    appClosed*: bool         ## the application closed it (`ws.close`), not the
                             ## peer: the client did not leave (#433)
    ended*: bool             ## its transport is done with it (wsStreamClosed)
    subprotocol: string      ## negotiated Sec-WebSocket-Protocol ("" = none)
    # Transport abstraction: the core appends serialized frames to the buffer
    # `wsOut` picks (HTTP/1: straight into c.wbuf; h2/h3: `outBuf`) and sets
    # `wantClose`; `flush` concludes them (HTTP/1: apply the close, HTTP/2:
    # stream DATA). `stream`/`inBuf`/`pinnedByWorker` back the HTTP/2 side.
    stream*: uint32          ## 0 for HTTP/1.1, else the h2/h3 stream id
    fd*: int32               ## handle identity for callbacks (h3 has no Connection)
    gen*: uint32
    outBuf*: string          ## serialized frames awaiting flush (h2/h3 only)
    waiting: Deque[string]   ## and those behind what the transport holds (put)
    waitingLen: int          ## their bytes
    pongAhead: int           ## output to leave until the last pong has; 0 = it did
    pongHeld: bool           ## a ping came since: `pong` answers the latest one
    pong: string             ## its payload
    wantClose*: bool         ## close the transport once the frames are flushed
    flush*: WsFlush
    inBuf*: string           ## h2/h3 inbound bytes accumulated from DATA frames
    inPos: int               ## how far of them the pump got
    pinnedByWorker*: bool    ## a per-stream ws.blocking worker holds this h2/h3
                             ## stream (the per-stream twin of pkWsBlocking; at
                             ## most one ws.blocking runs per stream, so a bool
                             ## is the honest type). Loop-thread only; set and
                             ## cleared exclusively via wsAcquireStreamPin /
                             ## wsReleaseStreamPin.
    readPaused*: bool        ## ws.pauseReading: dispatch no frame
    resumeDue*: bool         ## the loop pumps what is buffered: the pause was
                             ## lifted, or `cut`
    cut*: bool               ## frames are left as the turn was over (turnOver)
    flushDue*: bool          ## the loop writes the handshake out
    failDue*: bool           ## onDrain raised: the loop closes it (wsFail)
    peerFin: bool            ## the peer ended its side while frames were held
    # Messages that came before an async handler, which awaits something else first,
    # had set onMessage or begun its `ws.messages` (#586):
    early: Deque[(string, WsKind)]
    earlySize: int           ## what they count for against maxWsReceiveQueue
    earlyAt: int64           ## nowSec when the first came
    earlyPaused: bool        ## `readPaused` is for them, not the application's
    heard: bool              ## no more are kept: onMessage was set, or it is too late
    waits: bool              ## in LoopCore.wsWaits
    # The peer has closed, or ended its side, and what it sent before is still being
    # handled: the answers go out ahead of our close frame (#585).
    peerEnd: bool            ## it has; nothing of what comes behind that counts
    peerCode: uint16         ## for onClose
    peerReason: string
    replyCode: uint16        ## for our close frame
    settleAt: int64          ## nowSec when the handling last got on
    settleDue: bool          ## the loop looks whether it is done (wsSettle)
    settleNow: bool          ## and does not wait any longer
    reading: WsReading       ## of its `ws.messages` loop, nil without one
    inMessage: bool          ## onMessage runs
    answering: int           ## `ws.doAsync` bodies begun for a message, not done yet
    uncredited*: int         ## h2/h3: bytes received while frames were held or
                             ## the application was behind, not yet returned to
                             ## the stream's window (wsTakeCredit)
    overflow*: bool          ## past maxWsSendBacklog: drops what is sent, and goes
    aborted*: bool           ## `ws.abort`: goes, closing or not
    due: bool                ## in LoopCore.wsDue
    published: int           ## the backlog other threads see (noteWsBacklog)
    abortReason: string      ## why the server dropped it, for onClose
    h2Pending*: int          ## h2/h3 outbound bytes queued but not yet on the wire
    h3conn*: RootRef         ## the H3Conn for an h3 stream (reach it + stream)
    # Idle keepalive for h2/h3 streams (h1 uses the connection deadline wheel).
    lastRx*: int64           ## nowSec of the last inbound frame (activity)
    pingSent*: bool          ## a keepalive ping is outstanding, awaiting any frame
    pingQueued: bool         ## and has not left the stream's own backlog yet
    pingAt*: int64           ## nowSec of the sweep the wait for its answer counts
                             ## from; 0 = the next one
    closeAt*: int64          ## the same for a queued close the peer has to take
    # Over TCP, as positions in the bytes written to the socket (StallClock.taken):
    pingEnd: int64           ## where the last ping ends, once it has one
    outGone: int64           ## how far the peer's host had acknowledged when last
                             ## looked, see wsReads
    outSeen*: uint64         ## the connection's output count at the last sweep,
                             ## see h2WsHeld / h3WsHeld
    when defined(wsDeflate):
      pmd: bool              ## permessage-deflate negotiated on this connection
      pmdClosed: bool        ## the zlib contexts have been freed. Teardown can
                             ## run twice on one WsConn (an h2/h3 stream reset
                             ## then the connection dying), and `pmd` stays
                             ## true, so this is what makes the free idempotent
      msgCompressed: bool    ## the in-progress message's first frame had RSV1
      pmdWindow: int         ## what was negotiated for `deflate`,
      serverNoCtx: bool
      clientNoCtx: bool      ## and for `inflate`
      deflate: Deflator      ## compresses outbound messages. Both are made for the
      inflate: Inflator      ## first message that needs them, `inflate` decompresses
                             ## inbound ones: together they take some 300 KB, and
                             ## most sockets of a push server never receive any

const
  wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    ## RFC 6455 4.2.2: appended to the client key before hashing.

var cachedThreadId {.threadvar.}: int

proc currentThreadId(): int {.inline.} =
  if cachedThreadId == 0:
    cachedThreadId = getThreadId()
  cachedThreadId

proc acceptKey(clientKey: string): string =
  encode(sha1(clientKey & wsMagic))

proc negotiateProtocol(offer: string, serverProtocols: openArray[string]): string =
  ## Choose a subprotocol: the first one in the server's list (server
  ## preference) that the client also offered. "" if none match.
  if serverProtocols.len == 0 or offer.len == 0: return ""
  var offered: seq[string]
  for p in offer.split(','):
    offered.add p.strip
  for sp in serverProtocols:
    if sp in offered: return sp
  ""

proc isClosing*(w: WsConn): bool {.inline.} =
  ## A close frame is queued or sent, or the transport is gone.
  w.closeSent or w.ended

proc isMute*(w: WsConn): bool {.inline.} =
  ## Nothing the application sends is queued any more.
  w.closeSent or w.overflow or w.ended

proc isOver*(w: WsConn): bool {.inline.} =
  ## The WebSocket has ended, or is on its way out: from here nothing the peer sends
  ## is looked at or kept. The one question every path of input asks. One that asked
  ## for some of the states only went on buffering for a WebSocket whose onClose had
  ## run (#483).
  w.peerEnd or w.isMute

proc isHeld*(w: WsConn): bool {.inline.} =
  ## The peer has closed, and our close frame waits for the answers (wsSettle).
  w.peerEnd and not w.isMute

proc armWsPing*(core: ptr LoopCore, c: ptr Connection) =
  ## (Re)start the WebSocket idle timer: after wsPingInterval seconds with
  ## no inbound frame the loop sends a keepalive ping (see the event loop's
  ## sweep). 0 disables it, leaving the connection without a read deadline.
  ##
  ## While the connection's reads are parked no pong could be seen, so the timer
  ## rests until they are not (the loop's unparkReads comes back here). Nor does it
  ## run for a peer that has ended its side, or behind our close frame, which no
  ## ping may follow.
  if core.config.wsPingInterval > 0 and not c.readParked and
      not c.peerHalfClosed and not c.closeAfterFlush and
      not (c.ws != nil and WsConn(c.ws).peerEnd):
    c.dlKind = dkWsPing
    c.deadline = deadlineIn(core.config.wsPingInterval)
  else:
    c.dlKind = dkNone
    c.deadline = 0

when defined(wsDeflate):
  type PmdNegotiation = object
    accept: bool
    respHeader: string        ## the negotiated Sec-WebSocket-Extensions value
    serverNoCtx: bool         ## reset our deflate window per message
    clientNoCtx: bool         ## client resets its window per message
    serverWindow: int         ## our deflate window (from server_max_window_bits)

  proc windowBits(val: string): int =
    ## "8" to "15" as the grammar has them, without a leading zero; else -1.
    for n in 8 .. 15:
      if val == $n: return n
    -1

  const pmdOffers = 16
    ## Extensions of a handshake that are looked at. A browser sends one offer, a
    ## careful client two or three.

  proc negotiatePmd(offer: string): PmdNegotiation =
    ## Parse the client's Sec-WebSocket-Extensions offer (RFC 7692 7.1) and,
    ## if it includes an acceptable permessage-deflate offer, produce the
    ## agreed parameters and the response header value. Our inflate always
    ## uses the max window, so client_max_window_bits is accepted but not
    ## echoed (omitting it is a valid response and simplest to reason about).
    ##
    ## An offer is left at its first bad parameter, so `seen` holds four names at the
    ## most. It held every one of thousands, each compared with all before it (#521).
    result.serverWindow = 15
    var offers = 0
    for ext in splitOutsideQuotes(offer, ','):
      inc offers
      if offers > pmdOffers: return
      var srvNoCtx, cliNoCtx = false
      var srvWin = 15
      var ok = true
      var named = false                  # the extension's name comes first
      var seen: seq[string]
      for part in splitOutsideQuotes(ext, ';'):
        if not ok: break
        let p = part.strip
        if not named:
          named = true
          ok = p.toLowerAscii == "permessage-deflate"
          continue
        if p.len == 0: continue
        let eq = p.find('=')
        let name = (if eq >= 0: p[0 ..< eq] else: p).strip.toLowerAscii
        let val = (if eq >= 0: p[eq+1 .. ^1].strip.strip(chars = {'"'}) else: "")
        # RFC 7692 7.1: an offer with a parameter given twice, an unknown one or a
        # value that is not valid is declined.
        if name in seen: ok = false
        seen.add name
        case name
        of "server_no_context_takeover":
          srvNoCtx = true
          if eq >= 0: ok = false
        of "client_no_context_takeover":
          cliNoCtx = true
          if eq >= 0: ok = false
        of "server_max_window_bits":
          let n = windowBits(val)
          # zlib raw deflate has no window below 9, so we cannot honor a
          # request for 8 (advertising 8 while emitting a 9-bit window would
          # violate RFC 7692 7.1.2.2): decline this offer rather than
          # mis-advertise. 9..15 are honored.
          if n in 9 .. 15: srvWin = n else: ok = false
        of "client_max_window_bits":
          if eq >= 0 and windowBits(val) notin 8 .. 15: ok = false
        else: ok = false
      if not ok: continue
      result.accept = true
      result.serverNoCtx = srvNoCtx
      result.clientNoCtx = cliNoCtx
      result.serverWindow = srvWin
      var h = "permessage-deflate"
      if srvNoCtx: h.add "; server_no_context_takeover"
      if cliNoCtx: h.add "; client_no_context_takeover"
      if srvWin < 15: h.add "; server_max_window_bits=" & $srvWin
      result.respHeader = h
      return

# --- transport flush --------------------------------------------------------

proc wsFlushH1*(core: ptr LoopCore, c: ptr Connection,
                w: WsConn) {.nimcall, gcsafe.} =
  ## HTTP/1 transport: apply a requested close once the produced frames flush.
  ## The frames are in `c.wbuf` already (see put), so there is nothing to move.
  if w.wantClose and not w.ended:
    c.closeAfterFlush = true
    c.deadline = 0             # no ping may follow the close frame, and
    c.dlKind = dkNone          # writeTimeout bounds a peer that does not take it

const
  wsTransportMax* = 256 * 1024
    ## Most output handed to the transport at a time, one frame aside.
  wsChunk = 64 * 1024

proc onH1(c: ptr Connection, w: WsConn): bool {.inline.} =
  c != nil and w.flush == wsFlushH1

proc inTransport(c: ptr Connection, w: WsConn): int {.inline.} =
  if onH1(c, w): c.pendingOut else: w.h2Pending + w.outBuf.len

proc wsOwnBacklog*(c: ptr Connection, w: WsConn): int {.inline.} =
  ## Bytes the loop has queued for this WebSocket that did not leave yet.
  inTransport(c, w) + w.waitingLen

template put(c: ptr Connection, w: WsConn, dst, body: untyped) =
  ## Queue output: `body` appends frames to `dst`, a string. The one way in.
  ##
  ## On HTTP/1 the connection's write buffer IS the transport's, so frames are
  ## serialized straight into it (#337): staging them first cost a second full copy
  ## of every message before the syscall. HTTP/2 and HTTP/3 stage them in `outBuf`,
  ## as their flush re-frames them as per-stream DATA.
  ##
  ## Once enough waits there, further frames queue up in `waiting`, a chunk of
  ## memory for every wsChunk or so, which takeWaiting hands on. A backlog in one
  ## buffer took several times its size, as each time that grew the old one was left
  ## behind: 64 MiB for one slow client came to over 400 (#484).
  block:
    let queue = w.waitingLen > 0 or inTransport(c, w) >= wsTransportMax
    if queue and (w.waiting.len == 0 or w.waiting.peekLast.len >= wsChunk):
      w.waiting.addLast ""
    let into = if queue: addr w.waiting[^1]
               elif onH1(c, w): addr c.wbuf
               else: addr w.outBuf
    template dst: var string = into[]
    let before = into[].len
    body
    if queue: w.waitingLen += into[].len - before

proc takeWaiting*(w: WsConn, chunk: var string): bool =
  ## The transport has room: the next of what waits behind it.
  if w.waiting.len == 0: return false
  chunk = w.waiting.popFirst()
  w.waitingLen -= chunk.len
  true

proc dropOutput(w: WsConn) =
  ## Nothing of what is queued will be sent.
  w.waiting = default(Deque[string])
  w.waitingLen = 0
  w.outBuf = ""
  w.pongHeld = false

proc wsAppendPing*(c: ptr Connection) =
  ## Queue a keepalive ping frame (empty payload) on HTTP/1. Loop thread only.
  let w = WsConn(c.ws)
  put(c, w, dst): dst.appendFrame(opPing, "")
  w.pingEnd = c.stall.taken + wsOwnBacklog(c, w)

proc wsPingArriving*(w: WsConn): bool {.inline.} =
  ## The ping had not reached the peer's host when wsReads last looked: it waits in
  ## our buffers or the socket's, behind output the peer is to read first.
  w.outGone < w.pingEnd

proc wsReads*(c: ptr Connection, w: WsConn, unsent: int): bool =
  ## Has the peer's host taken any output of the connection since this was last
  ## asked? `unsent` bytes of what the socket accepted are in its send queue yet, -1
  ## if the platform does not say: then what the socket took has to do. A slow client
  ## may read from there for long after the last frame left us (#509).
  let gone = c.stall.taken - max(0, unsent)
  result = gone > w.outGone
  if result: w.outGone = gone

proc queuePong(c: ptr Connection, w: WsConn, payload: string) =
  put(c, w, dst): dst.appendFrame(opPong, payload)
  w.pongAhead = wsOwnBacklog(c, w)

proc answerPing(c: ptr Connection, w: WsConn, payload: string) =
  ## A pong goes in line with the messages. A client that does not take our output
  ## has one there at most, and the latest ping since waits for that to leave: RFC
  ## 6455 5.5.3 lets one pong answer all before it. Queued one by one, the pongs of
  ## a client that sent pings and read nothing filled the memory, as no limit
  ## applied to what the server answers by itself (#484).
  if w.backedUp and w.pongAhead > 0:
    w.pong = payload
    w.pongHeld = true
  else: queuePong(c, w, payload)

proc wsOutputMoved*(c: ptr Connection, w: WsConn, n: int) =
  ## `n` bytes of output left for the connection (h2/h3) or the socket (h1). The
  ## clocks of an h2/h3 close and of a ping that was among it start over.
  w.closeAt = 0
  if w.pingQueued:
    w.pingAt = 0
    w.pingQueued = wsOwnBacklog(c, w) > 0
    if not w.pingQueued and c != nil: w.pingEnd = c.stall.taken + c.pendingOut
  if w.pongAhead > 0:
    w.pongAhead = max(0, w.pongAhead - n)
    if w.pongAhead == 0 and w.pongHeld:
      w.pongHeld = false
      if not w.isOver: queuePong(c, w, w.pong)

proc wsQueueDue*(core: ptr LoopCore, w: WsConn) =
  ## Have the loop look at this WebSocket (driveWsDue) once no code of the
  ## application's is on the stack: closing it or dispatching its messages from
  ## inside a `send` or a `resumeReading` would call back into that code.
  if w.due: return
  w.due = true
  core.wsDue.add w

proc wsFlushLater*(core: ptr LoopCore, w: WsConn) =
  ## A WebSocket was accepted outside the dispatch: have the loop write its handshake.
  w.flushDue = true
  wsQueueDue(core, w)

proc wsQueuePump(core: ptr LoopCore, w: WsConn) =
  ## Have the loop go on with what is buffered.
  w.resumeDue = true
  wsQueueDue(core, w)

proc wsPumpLater*(core: ptr LoopCore, c: ptr Connection) =
  ## An HTTP/1 WebSocket was accepted outside the dispatch: what the client sent
  ## behind its request is here already, or held back in the kernel until the request
  ## was answered. No event is to come for either.
  if c.rlen > 0 or c.readParked or c.peerHalfClosed:
    let w = WsConn(c.ws)
    wsQueuePump(core, w)

proc wsHandOver*(core: ptr LoopCore, w: WsConn, early: sink string, fin: bool,
                 uncredited: int) =
  ## An h2/h3 WebSocket was accepted: what the client sent before that, and whether
  ## it has ended its side. The loop goes on with it (driveWsDue) once the callbacks
  ## are installed, whether the accept was made in the dispatch or after an `await`:
  ## no event is to come for it (#493).
  w.inBuf = early
  w.uncredited = uncredited
  w.peerFin = fin
  if fin or w.inBuf.len > 0:
    wsQueuePump(core, w)

proc wsOverLimit*(core: ptr LoopCore, c: ptr Connection, w: WsConn): bool =
  ## Is the client too far behind to keep (maxWsSendBacklog)?
  let limit = core.config.maxWsSendBacklog
  w.overflow or (limit > 0 and wsOwnBacklog(c, w) > limit)

proc wsNoteBacklog*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## The transport took what it would: publish the rest for other threads, and
  ## hold it against the limit.
  ## Nothing is left of it once the connection goes, though a worker's pin may defer
  ## that: the worker may be the one waiting for the backlog to go down.
  let backlog = if w.ended or (c != nil and c.closeRequested): 0
                else: wsOwnBacklog(c, w)
  let key: WsKey = (w.fd, w.gen, w.stream)
  if backlog != w.published or core.outbox.wsUnsettled(key):
    w.published = backlog
    if core.outbox.noteWsBacklog(key, backlog): w.told = true
  if backlog > 0 and wsOverLimit(core, c, w): wsQueueDue(core, w)

proc wsRefused(core: ptr LoopCore, c: ptr Connection, w: WsConn,
               size: int): bool =
  ## Asked before a frame is queued: true when it must be dropped, because the
  ## WebSocket is being dropped for its backlog or this frame takes it there.
  if w.isMute: return true
  let limit = core.config.maxWsSendBacklog
  if limit > 0 and w.backedUp and size > limit - wsOwnBacklog(c, w):
    w.overflow = true
    wsQueueDue(core, w)
    return true

proc wireMax(w: WsConn): int =
  ## Most bytes a message may have on the wire. A compressed one may be larger than
  ## what comes out of it, if that did not compress; maxWsMessageSize is for the
  ## message, which is checked as it is decompressed (#486).
  result = w.maxMessage
  when defined(wsDeflate):
    if w.pmd: result = satAdd(result, result div 8 + 1024)

proc wsHoldCap*(w: WsConn): int {.inline.} = satAdd(w.wireMax, 1024)
  ## Room for any one frame: what an h2/h3 WebSocket buffers before it holds the
  ## peer up, and the limit of an HTTP/1 one's receive buffer.

proc unread(w: WsConn): int {.inline.} = w.inBuf.len - w.inPos

proc wsHoldsCredit*(w: WsConn): bool {.inline.} =
  ## Must the bytes just fed wait for their stream credit? While reading is paused,
  ## or frames wait for the next turn, they stay in `inBuf`, so the window the peer
  ## has left bounds it, and stops the peer. So it does once more than one message
  ## waits behind a ws.blocking body, as HTTP/1.1 stops reading: a peer that sends
  ## faster than the bodies run was closed with 1009 for it (#469). Nor is there
  ## more for a WebSocket that is over.
  w.isOver or w.readPaused or w.cut or w.unread > wsHoldCap(w)

proc wsTakeCredit*(w: WsConn): int {.inline.} =
  ## Bytes to return to the stream's window now. The connection's window got its
  ## share as they arrived: a paused WebSocket must not stop its siblings.
  if w.uncredited > 0 and not wsHoldsCredit(w):
    result = w.uncredited
    w.uncredited = 0

# --- handshake --------------------------------------------------------------

proc wsSetup*(core: ptr LoopCore, fd: int32, gen: uint32, maxMessage: int,
              stream: uint32, extensionsOffer, protocolsOffer: string,
              serverProtocols: openArray[string]):
              tuple[w: WsConn, protocol: string, extensions: string] =
  ## Build a `WsConn` and negotiate the subprotocol + permessage-deflate from
  ## the client's offers, without touching any wire buffer. Returns the
  ## chosen subprotocol ("" = none) and the Sec-WebSocket-Extensions response
  ## value ("" = no compression) for the caller's handshake. Shared by the
  ## HTTP/1.1, HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) accept paths. `fd`/`gen`
  ## identify the handle so callbacks can be delivered without a `Connection`.
  let w = WsConn(maxMessage: maxMessage, stream: stream, fd: fd, gen: gen)
  w.lastRx = core.nowSec
  # h2 (stream != 0) and h3 (fd < 0) multiplex many WebSockets over one
  # connection, so they can't use the per-connection deadline wheel h1 uses;
  # register them for the loop's per-stream idle sweep instead.
  if stream != 0 or fd < 0:
    core.wsIdle.add w
  result.w = w
  let chosen = negotiateProtocol(protocolsOffer, serverProtocols)
  if chosen.len > 0:
    w.subprotocol = chosen
    result.protocol = chosen
  when defined(wsDeflate):
    if core.config.wsCompression and extensionsOffer.len > 0:
      let neg = negotiatePmd(extensionsOffer)
      if neg.accept:
        w.pmd = true
        w.pmdWindow = neg.serverWindow
        w.serverNoCtx = neg.serverNoCtx
        w.clientNoCtx = neg.clientNoCtx
        result.extensions = neg.respHeader

proc wsAccept*(core: ptr LoopCore, c: ptr Connection, clientKey: string,
               maxMessage: int, extensionsOffer = "", protocolsOffer = "",
               serverProtocols: openArray[string] = []): WsConn =
  ## Write the 101 handshake into the connection's write buffer and switch
  ## it into WebSocket mode. Loop thread only. A dedicated serializer is
  ## needed because appendResponse always emits Content-Length, which a
  ## 101 upgrade must not carry. `extensionsOffer` is the client's
  ## Sec-WebSocket-Extensions value (permessage-deflate); `protocolsOffer`
  ## is its Sec-WebSocket-Protocol value, negotiated against
  ## `serverProtocols`.
  let (w, proto, ext) = wsSetup(core, c.fd, c.gen, maxMessage, 0,
                                extensionsOffer, protocolsOffer,
                                serverProtocols)
  w.serial = c.reqSerial
  w.flush = wsFlushH1
  c.wbuf.add "HTTP/1.1 101 Switching Protocols\r\n"
  if core.serverHeader.len > 0:
    c.wbuf.add "Server: "
    c.wbuf.add core.serverHeader
    c.wbuf.add "\r\n"
  c.wbuf.add "Upgrade: websocket\r\n"
  c.wbuf.add "Connection: Upgrade\r\n"
  c.wbuf.add "Sec-WebSocket-Accept: "
  c.wbuf.add acceptKey(clientKey)
  c.wbuf.add "\r\n"
  if proto.len > 0:
    c.wbuf.add "Sec-WebSocket-Protocol: "
    c.wbuf.add proto
    c.wbuf.add "\r\n"
  if ext.len > 0:
    c.wbuf.add "Sec-WebSocket-Extensions: "
    c.wbuf.add ext
    c.wbuf.add "\r\n"
  c.wbuf.add "\r\n"
  c.rs.responded = true
  c.rs.noteStatus(101)
  endH1(core, c)
  c.ws = w
  # Drop the consumed HTTP request bytes so the frame pump starts at the
  # first WebSocket byte (any the client pipelined after the upgrade).
  let consumed = c.parser.pos
  if consumed >= c.rlen:
    c.rlen = 0
  elif consumed > 0:
    moveMem(addr c.rbuf[0], addr c.rbuf[consumed], c.rlen - consumed)
    c.rlen -= consumed
  # Long-lived: replace the HTTP read deadline with the WebSocket keepalive.
  armWsPing(core, c)
  w

# --- output helpers (loop thread) -------------------------------------------

proc tellClose(core: ptr LoopCore, w: WsConn, code: uint16, reason: string) =
  ## Call onClose. A raise is contained: the WebSocket is over.
  w.closeTold = true
  if w.onClose == nil: return
  forgetReported()
  var cb = w.onClose              # it may set another in its own place
  try:
    cb(WebSocket(core: core, fd: w.fd, gen: w.gen, stream: w.stream), code, reason)
  except Exception as e: reportWsError(core, w.fd, w.stream, e)
  core.letGo cb

proc notifyClose(core: ptr LoopCore, w: WsConn, code: uint16, reason: string) =
  ## The WebSocket is over: have the loop call onClose, once, at the end of its pass.
  ## Not in here, as that may be a `send` of the application's that found the client
  ## gone, in the middle of its list of clients or with its lock taken
  ## (#588).
  if w.closeNotified: return
  w.closeNotified = true
  # If the peer closed first, that is how it ended, whatever came of the rest.
  let (code, reason) = if w.peerEnd: (w.peerCode, w.peerReason) else: (code, reason)
  let key = reqKey(w.fd, w.gen, w.stream, w.serial)
  # Until then it counts as a handler of the request, which stays readable for it.
  let reads = w.onClose != nil
  if reads: core.handlerWaits key
  core.afterPass proc () {.gcsafe.} =
    tellClose(core, w, code, reason)
    if reads: core.handlerDone key

proc failClose(core: ptr LoopCore, c: ptr Connection, w: WsConn,
               code: uint16) =
  ## Queue a close frame with `code`, make onClose due, and close the
  ## transport (connection for HTTP/1, stream for HTTP/2) once it flushes.
  if w.overflow or w.ended: return       # goes without a close frame (dropSlowWs)
  if not w.closeSent:
    w.closeSent = true
    put(c, w, dst): dst.appendClose(code)
  w.wantClose = true
  notifyClose(core, w, code, "")

proc wsFail*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## A callback of this WebSocket raised: it will not go on with what it was doing,
  ## so the WebSocket is closed (1011), and nothing else on its connection (#455).
  if w.ended: return                     # by the callback: `c` may be gone
  failClose(core, c, w, 1011)

proc validUtf8(s: openArray[char]): bool =
  ## Strict UTF-8 per RFC 3629: rejects overlong forms, surrogate code
  ## points (U+D800..U+DFFF), values above U+10FFFF, and truncated
  ## sequences. std/unicode.validateUtf8 accepts several of these, which
  ## fails the Autobahn UTF-8 cases.
  var i = 0
  let n = s.len
  while i < n:
    let b0 = uint8(s[i])
    if b0 < 0x80:
      inc i
    elif b0 shr 5 == 0b110:                       # 2-byte
      if i + 1 >= n or (uint8(s[i+1]) and 0xC0) != 0x80: return false
      let cp = (uint32(b0 and 0x1F) shl 6) or uint32(uint8(s[i+1]) and 0x3F)
      if cp < 0x80: return false                  # overlong
      i += 2
    elif b0 shr 4 == 0b1110:                      # 3-byte
      if i + 2 >= n or (uint8(s[i+1]) and 0xC0) != 0x80 or
         (uint8(s[i+2]) and 0xC0) != 0x80: return false
      let cp = (uint32(b0 and 0x0F) shl 12) or
               (uint32(uint8(s[i+1]) and 0x3F) shl 6) or
               uint32(uint8(s[i+2]) and 0x3F)
      if cp < 0x800 or (cp >= 0xD800 and cp <= 0xDFFF): return false
      i += 3
    elif b0 shr 3 == 0b11110:                     # 4-byte
      if i + 3 >= n or (uint8(s[i+1]) and 0xC0) != 0x80 or
         (uint8(s[i+2]) and 0xC0) != 0x80 or
         (uint8(s[i+3]) and 0xC0) != 0x80: return false
      let cp = (uint32(b0 and 0x07) shl 18) or
               (uint32(uint8(s[i+1]) and 0x3F) shl 12) or
               (uint32(uint8(s[i+2]) and 0x3F) shl 6) or
               uint32(uint8(s[i+3]) and 0x3F)
      if cp < 0x10000 or cp > 0x10FFFF: return false
      i += 4
    else:
      return false                                # stray continuation / F8+
  true

proc validCloseCode(code: uint16): bool =
  ## RFC 6455 7.4: application-usable close codes. Excludes the reserved
  ## 1004/1005/1006/1015, the unassigned 1016..2999, and 0..999. 1012-1014 were
  ## added to the IANA registry after the RFC.
  code in {1000'u16, 1001, 1002, 1003, 1007 .. 1014} or
  (code >= 3000 and code <= 4999)

const earlyHoldSec = 30
  ## How long messages are kept for a handler that has not asked for any. One that only
  ## sends never does, and must not hold up a client that talks to it all the same.

proc wsQueueSettle(core: ptr LoopCore, w: WsConn) =
  w.settleDue = true
  wsQueueDue(core, w)

proc wsWaitLater(core: ptr LoopCore, w: WsConn) =
  if w.waits: return
  w.waits = true
  core.wsWaits.add w

proc handlerRuns(core: ptr LoopCore, w: WsConn): bool =
  ## Is an async handler, or a `doAsync` body, of this WebSocket's still running?
  core.futuresOf(reqKey(w.fd, w.gen, w.stream, w.serial)) > 0 or
    (w.serial != 0 and core.futuresOf(reqKey(w.fd, w.gen, w.stream, 0)) > 0)

proc holdEarly(core: ptr LoopCore, w: WsConn, payload: string, kind: WsKind) =
  ## Nobody has asked for messages yet. Keep this one if somebody still may: within
  ## the bound of `ws.messages`, past which the client is held up in the same way.
  ## Pings and a close are seen meanwhile.
  if w.heard or not handlerRuns(core, w): return
  if w.earlyAt == 0:
    w.earlyAt = core.nowSec
    wsWaitLater(core, w)
  w.early.addLast (payload, kind)
  w.earlySize += payload.len + sizeof((string, WsKind))      # an empty one, too
  let limit = core.config.maxWsReceiveQueue
  if limit > 0 and w.earlySize >= limit and not w.readPaused:
    w.readPaused = true
    w.earlyPaused = true

proc endEarly(core: ptr LoopCore, w: WsConn, keep: bool) =
  ## From here messages go to onMessage, or are dropped without one. With `keep` the
  ## loop hands on those that came before.
  w.heard = true
  if not keep and w.early.len > 0:
    w.early = default(Deque[(string, WsKind)])
    w.earlySize = 0
  if w.earlyPaused:
    w.earlyPaused = false
    w.readPaused = false
    wsQueuePump(core, w)
  elif w.early.len > 0: wsQueuePump(core, w)

proc pinned(c: ptr Connection, w: WsConn): bool {.inline.} =
  ## Does a ws.blocking body run for it? Then messages wait, so that they are handled
  ## one at a time, in order. An upgraded HTTP/1 connection holds a pkWsBlocking
  ## connection pin -- the only pin kind that can be live on an upgraded conn, since no
  ## HTTP request can dispatch after the 101 (so this deliberately narrows the former
  ## totalPins gate to the ws kind). h2 and h3 use the per-stream pinnedByWorker
  ## instead, so one pinned stream never stalls its siblings' frames; on an h2 conn
  ## pins[pkWsBlocking] is always 0, and `c != nil` is only deref-safety for h3 (which
  ## has no Connection -- note QUIC stream ids start at 0, so w.stream alone cannot
  ## discriminate h1 from h3 here).
  (c != nil and c.pins[pkWsBlocking] > 0) or w.pinnedByWorker

proc wsWaitOver*(core: ptr LoopCore, w: WsConn): bool =
  ## Asked once a second: is there nothing left to wait for?
  if w.isHeld:
    # A handler that is stuck, or takes long over one message, does not hold the
    # WebSocket for ever. Only a worker is waited for, as before a close.
    let c = if w.fd >= 0: conn(core, w.fd, w.gen) else: nil
    if pinned(c, w): w.settleAt = core.nowSec
    result = core.nowSec - w.settleAt > int64(max(1, core.config.wsPongTimeout)) or
      (w.early.len > 0 and not w.heard and not handlerRuns(core, w))
    if result:
      w.settleNow = true
      wsQueueSettle(core, w)
      w.waits = false
    return
  result = w.isOver or w.heard
  if not result and
      (core.nowSec - w.earlyAt > earlyHoldSec or not handlerRuns(core, w)):
    endEarly(core, w, keep = false)
    result = true
  if result: w.waits = false

proc handOver(core: ptr LoopCore, c: ptr Connection, w: WsConn,
              payload: string, kind: WsKind): bool =
  ## Call onMessage. Returns false if it raised, and the WebSocket is closing.
  var cb = w.onMessage            # as in tellClose
  defer: core.letGo cb
  forgetReported()
  if w.peerEnd: w.settleAt = core.nowSec
  w.inMessage = true
  defer: w.inMessage = false
  try:
    cb(WebSocket(core: core, fd: w.fd, gen: w.gen, stream: w.stream),
       payload, kind)
  except Exception as e:
    reportWsError(core, w.fd, w.stream, e)
    wsFail(core, c, w)
    return false
  true

proc wsSettle*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## The peer has closed: go on with that as far as what it sent before is handled.
  ## First its messages, which onClose must not overtake, then the answers to them that
  ## are still being made, then our close frame. Nothing waits in the usual case, and it
  ## is all done at once. Loop only; the caller flushes. Called again, by way of
  ## wsQueueSettle, whenever some of it is done (#585).
  w.settleDue = false
  if not w.isHeld: return
  if not w.settleNow:
    if w.early.len > 0 or (w.reading != nil and w.reading.busy) or pinned(c, w):
      wsWaitLater(core, w)
      return
  w.early = default(Deque[(string, WsKind)])
  notifyClose(core, w, w.peerCode, w.peerReason)
  if w.answering > 0 and not w.settleNow:
    wsWaitLater(core, w)
    return
  w.closeSent = true
  put(c, w, dst): dst.appendClose(w.replyCode)
  w.wantClose = true

proc peerEnds(core: ptr LoopCore, c: ptr Connection, w: WsConn, code: uint16,
              reason: string, reply: uint16) =
  ## The peer closed the WebSocket, or its side of the transport: `code` is for onClose
  ## and `reply` for the close frame it gets.
  w.peerEnd = true
  w.peerCode = code
  w.peerReason = reason
  w.replyCode = reply
  w.settleAt = core.nowSec
  if w.reading != nil: w.reading.held = true
  if c != nil and c.ws != nil:         # HTTP/1: no pong is to be read any more
    c.deadline = 0
    c.dlKind = dkNone
  wsSettle(core, c, w)

proc deliverMessage(core: ptr LoopCore, c: ptr Connection, w: WsConn,
                    op: WsOpcode, payload: string): bool =
  ## Validate and hand one complete, already-decompressed message to onMessage.
  ## `payload` is a read-only view of the caller's buffer, never a copy of it.
  if op == opText and not validUtf8(payload):
    failClose(core, c, w, 1007)          # not valid UTF-8
    return false
  let kind = if op == opBinary: WsKind.Binary else: WsKind.Text
  if w.onMessage != nil: return handOver(core, c, w, payload, kind)
  holdEarly(core, w, payload, kind)
  true

proc dispatchMessage(core: ptr LoopCore, c: ptr Connection, w: WsConn,
                     op: WsOpcode, data: string, compressed: bool): bool =
  ## Deliver a complete message, decompressing first if it was compressed.
  ## Returns false if the connection is now closing.
  ##
  ## `data` is the pump's reusable frame payload (or the reassembly buffer) and
  ## is handed on to the callback as-is: the former `var payload = data` copied
  ## every inbound message once more just to have somewhere to put the
  ## decompressed form (#336). Only permessage-deflate produces a second buffer,
  ## which zlib allocates anyway.
  when defined(wsDeflate):
    if compressed:
      if not w.inflate.inited: w.inflate = initInflator(w.clientNoCtx)
      if not w.inflate.inited:
        failClose(core, c, w, 1011)      # no memory for it
        return false
      let r = w.inflate.decompress(data, w.maxMessage)
      case r.status
      of dsTooBig: failClose(core, c, w, 1009); return false   # bomb / too big
      of dsError:  failClose(core, c, w, 1002); return false   # bad deflate
      of dsOk:     return deliverMessage(core, c, w, op, r.data)
  deliverMessage(core, c, w, op, data)

proc rsv1Ok(w: WsConn, fr: WsFrame): bool =
  ## RSV1 is only legal on the first frame of a data message, and only when
  ## permessage-deflate was negotiated.
  if not fr.rsv1: return true
  when defined(wsDeflate):
    return w.pmd
  else:
    return false

proc handleFrame(core: ptr LoopCore, c: ptr Connection, w: WsConn,
                 fr: WsFrame): bool =
  ## Process one parsed frame. Returns false when the connection should
  ## stop reading (a close was initiated).
  if fr.rsv1 and fr.opcode.isControl:
    failClose(core, c, w, 1002)  # RSV1 has no meaning on a control frame
    return false
  case fr.opcode
  of opPing:
    answerPing(c, w, fr.payload)
    result = true
  of opPong:
    result = true                          # unsolicited pong: ignore
  of opClose:
    # A close payload is either empty or at least a 2-byte code; a lone
    # byte is a protocol error (RFC 6455 5.5.1).
    if fr.payload.len == 1:
      failClose(core, c, w, 1002)
      return false
    var code = closeNoStatus             # RFC 6455 7.1.5: none given
    var reason = ""
    if fr.payload.len >= 2:
      code = (uint16(uint8(fr.payload[0])) shl 8) or uint16(uint8(fr.payload[1]))
      if fr.payload.len > 2: reason = fr.payload[2 .. ^1]
      if not validCloseCode(code):
        failClose(core, c, w, 1002)        # reserved/invalid close code
        return false
      if not validUtf8(reason):
        failClose(core, c, w, 1007)        # reason must be valid UTF-8
        return false
    peerEnds(core, c, w, code, reason, code)   # echo the (valid) code, or its absence
    result = false
  of opText, opBinary:
    if w.fragging:
      failClose(core, c, w, 1002)          # data frame mid-fragment
      return false
    if not rsv1Ok(w, fr):
      failClose(core, c, w, 1002)          # RSV1 set without permessage-deflate
      return false
    let compressed = fr.rsv1
    if not compressed and fr.payload.len > w.maxMessage:
      failClose(core, c, w, 1009)          # past wireMax's allowance
      return false
    if fr.fin:
      result = dispatchMessage(core, c, w, fr.opcode, fr.payload, compressed)
    else:
      w.fragging = true
      w.fragOp = fr.opcode
      w.frag.setLen 0                      # keep the reassembly buffer (#336)
      w.frag.add fr.payload
      when defined(wsDeflate): w.msgCompressed = compressed
      result = true
  of opContinuation:
    if not w.fragging:
      failClose(core, c, w, 1002)          # continuation with nothing open
      return false
    if fr.rsv1:
      failClose(core, c, w, 1002)          # RSV1 only on the first frame
      return false
    var most = w.maxMessage
    when defined(wsDeflate):
      if w.msgCompressed: most = w.wireMax
    if w.frag.len + fr.payload.len > most:
      failClose(core, c, w, 1009)          # message too big (still compressed)
      return false
    w.frag.add fr.payload
    if fr.fin:
      w.fragging = false
      let op = w.fragOp
      var compressed = false
      when defined(wsDeflate): compressed = w.msgCompressed
      # Dispatch straight out of the reassembly buffer and keep it afterwards
      # (the former move-out handed it to the callback and left `frag` empty, so
      # the next fragmented message had to allocate one again).
      result = dispatchMessage(core, c, w, op, w.frag, compressed)
      w.frag.setLen 0
    else:
      result = true

# --- inbound pump -----------------------------------------------------------

var pumpFrame {.threadvar.}: WsFrame
  ## The frame every parseFrame call fills, reused for the life of the loop
  ## thread (#336): a steady stream of messages then allocates no payload buffer
  ## at all, and the retained capacity is one buffer per loop thread instead of
  ## one per connection (which would pin the largest message ever seen on each
  ## idle WebSocket). A thread-local is sound because frame dispatch never
  ## re-enters the pump: onMessage runs to completion inside handleFrame, and
  ## every pump entry point (wsInput / wsFeed / wsResume) is driven by the loop
  ## between dispatches, never from inside one.

const pumpFrameKeep = 64 * 1024
  ## Payload capacity the reused frame may carry between batches. Past this the
  ## buffer is dropped at the end of the pump, so one multi-megabyte message does
  ## not pin its buffer on the loop thread for the server's lifetime.

proc wsReleasePumpBuffer*() =
  ## Drop the loop thread's reused frame buffer. Called once by the loop thread
  ## on its way out: a thread-local is never destroyed at thread exit, so without
  ## this the last payload buffer outlives the thread as an unreachable heap
  ## block (valgrind memcheck reports it definitely lost in the ws scenario).
  reset(pumpFrame)

proc pumpEarly(core: ptr LoopCore, c: ptr Connection, w: WsConn): bool =
  ## Hand on the messages that came before onMessage was set. False: not all of them,
  ## and what came later has to wait.
  while w.early.len > 0:
    if w.isMute or w.readPaused or pinned(c, w) or w.onMessage == nil: return false
    let (payload, kind) = w.early.popFirst()
    w.earlySize -= payload.len + sizeof((string, WsKind))
    if not handOver(core, c, w, payload, kind): return false
    if core.turnOver and w.early.len > 0:
      w.cut = true
      return false
  # The last one may have gone to a worker.
  not pinned(c, w)

proc wsPump(core: ptr LoopCore, c: ptr Connection, w: WsConn,
            buf: string, avail: int, start = 0): int =
  ## Parse and dispatch complete frames from buf[start ..< avail]; return the
  ## position after the last one. Transport-agnostic (the buffer is the h1
  ## receive buffer or an h2 stream's inBuf); the caller compacts and flushes.
  ## `w.cut`: it stopped as the turn was over, and has to be called again.
  w.cut = false
  var pos = start
  var open = not w.heard or w.early.len == 0 or pumpEarly(core, c, w)
  var peak = 0
  while open:
    # Once onClose has been delivered (peer close, error, or teardown) the ws is
    # finished: do not dispatch further frames onto freed handler state.
    if w.isOver or w.readPaused: break
    case parseFrame(buf, avail, pos, w.wireMax, pumpFrame)
    of wpNeedMore:
      break
    of wpError:
      failClose(core, c, w, 1002)
      open = false
    of wpTooBig:
      failClose(core, c, w, 1009)
      open = false
    of wpFrame:
      if pumpFrame.payload.len > peak: peak = pumpFrame.payload.len
      open = handleFrame(core, c, w, pumpFrame)
      if pinned(c, w): break           # it went to a worker: the rest waits
      if pos < avail and core.turnOver:
        w.cut = true
        break
  if peak > pumpFrameKeep:
    pumpFrame.payload = ""     # don't pin an outsized buffer on the loop thread
  pos

proc freeInput(w: WsConn) =
  ## Of a WebSocket that is over; not from inside the pump, which reads from these.
  if w.isOver:
    w.inBuf = ""
    w.inPos = 0
    w.frag = ""

proc wsInput*(core: ptr LoopCore, c: ptr Connection) =
  ## Parse and dispatch every complete frame in the receive buffer, then
  ## compact. Loop thread only; called from the event loop's processInput.
  let w = WsConn(c.ws)
  let had = c.rlen
  let consumed = wsPump(core, c, w, c.rbuf, c.rlen)
  if w.peerEnd:
    # The connection gets no turn to read for a WebSocket that is over.
    if w.cut: wsQueuePump(core, w)
    wsSettle(core, c, w)
  wsFlushH1(core, c, w)                     # may set close
  if w.isOver:
    c.rlen = 0
    freeInput(w)
    return
  if consumed >= c.rlen:
    c.rlen = 0
  elif consumed > 0:
    moveMem(addr c.rbuf[0], addr c.rbuf[consumed], c.rlen - consumed)
    c.rlen -= consumed
  # Anything inbound means the peer is alive: restart the idle timer, which also
  # cancels a pending pong deadline. Part of a frame too, as over HTTP/2 and HTTP/3
  # (wsFeed): a pong cannot come before the end of a large one (#510).
  if had > 0 and c.ws != nil: armWsPing(core, c)

proc concludePeer(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## The peer ended its side: a normal close.
  if not w.isOver: peerEnds(core, c, w, 1006, "", 1000)

proc wsFeed*(core: ptr LoopCore, c: ptr Connection, w: WsConn,
               data: openArray[char]) =
  ## Feed inbound WebSocket bytes carried in an HTTP/2 or HTTP/3 DATA frame:
  ## buffer them and pump complete frames (unless a ws.blocking worker holds
  ## this stream), then flush any produced frames via the stream's transport.
  ## `c` is the h2 connection, or nil for h3 (the flush reaches the stream
  ## through the WsConn).
  if data.len > 0 and not w.isOver:
    w.lastRx = core.nowSec           # inbound frame(s): the peer is alive
    w.pingSent = false               # any frame answers an outstanding ping
    let old = w.inBuf.len
    w.inBuf.setLen(old + data.len)
    copyMem(addr w.inBuf[old], unsafeAddr data[0], data.len)
  if data.len > 0 and not w.pinnedByWorker and (w.cut or core.turnOver):
    # One frame per call would still add up: a read batch holds many DATA frames.
    w.cut = true
  elif not w.pinnedByWorker:
    # An incomplete frame at most is left, unless reading was paused, the turn is
    # over or the next message went to a worker as well.
    w.inPos = wsPump(core, c, w, w.inBuf, w.inBuf.len, w.inPos)
    let left = w.unread
    if left == 0:
      w.inBuf.setLen(0)
      w.inPos = 0
    elif w.inPos >= left:            # not for each of many small messages
      moveMem(addr w.inBuf[0], addr w.inBuf[w.inPos], left)
      w.inBuf.setLen(left)
      w.inPos = 0
  if w.cut and not w.pinnedByWorker:       # else the end of the worker's task does it
    wsQueuePump(core, w)
  if w.peerFin and not w.readPaused and not w.cut and not w.pinnedByWorker:
    w.peerFin = false
    concludePeer(core, c, w)
  if w.peerEnd: wsSettle(core, c, w)
  freeInput(w)
  if w.flush != nil:
    w.flush(core, c, w)

proc wsAcquireStreamPin*(core: ptr LoopCore, w: WsConn) =
  ## Pin one h2/h3 WebSocket stream for a ws.blocking worker: frame dispatch
  ## for this stream pauses until wsReleaseStreamPin. The per-stream twin of
  ## acquirePin(pkWsBlocking); loop thread only, same contract.
  doAssert currentThreadId() == core.threadId,
    "ws stream pins may only be acquired on the owning loop thread"
  w.pinnedByWorker = true

proc wsReleaseStreamPin*(core: ptr LoopCore, w: WsConn) =
  ## Release the stream pin. Loop thread only (applied from omWsDone).
  doAssert currentThreadId() == core.threadId,
    "ws stream pins may only be released on the owning loop thread"
  w.pinnedByWorker = false

proc wsResume*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## A per-stream ws.blocking worker (h2 or h3) finished: release the stream
  ## pin and pump any frames buffered while it ran.
  wsReleaseStreamPin(core, w)
  wsFeed(core, c, w, [])

when defined(wsDeflate):
  proc wsClosePmd(w: WsConn) =
    ## Free the permessage-deflate zlib contexts, exactly once. The guard is
    ## `pmdClosed`, not `pmd`: `pmd` records that the extension was negotiated
    ## and stays true afterwards, so gating on it alone handed the same
    ## z_stream to zlib twice whenever teardown ran twice. Every teardown path
    ## reaches the contexts through here (via wsStreamClosed).
    if not w.pmd or w.pmdClosed: return
    w.pmdClosed = true
    w.deflate.close()
    w.inflate.close()

proc wsDropBacklog*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## What waits to be sent never will be, as the connection is gone: let go of it,
  ## and of a worker that waits for it (#515).
  dropOutput(w)
  w.h2Pending = 0
  wsNoteBacklog(core, c, w)

proc callWsDrain(core: ptr LoopCore, w: WsConn) {.gcsafe, raises: [].}

proc wsStreamClosed*(core: ptr LoopCore, c: ptr Connection,
                     w: WsConn) {.raises: [].} =
  ## Tear down one WebSocket's WsConn: an abnormal onClose (1006) is due if
  ## the peer never closed cleanly, and zlib state is freed. Used for an h2
  ## stream reset and for every WS stream when the connection dies. Idempotent,
  ## so a second call on the same WsConn is a no-op. No code of the application's
  ## runs in here, the destructors of what its callbacks captured included.
  ##
  ## A caller that is about to `keep` the request does so after this, which may add
  ## to those that have to stay readable (notifyClose).
  if w.ended: return
  w.ended = true
  dropOutput(w)
  w.early = default(Deque[(string, WsKind)])
  wsNoteBacklog(core, c, w)
  notifyClose(core, w, 1006, w.abortReason)
  if w.onMessage != nil or w.onClose != nil or w.onDrain != nil:
    core.afterPass proc () {.gcsafe.} =
      # A body parked on onDrain would never go on, and keep its place among the
      # running handlers: like those of a response that ended, it is woken.
      if handlerRuns(core, w): callWsDrain(core, w)
      core.letGo w.onMessage
      core.letGo w.onClose
      core.letGo w.onDrain
  when defined(wsDeflate):
    wsClosePmd(w)

proc wsPeerClosed*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## The transport reports the peer closed without a WebSocket close frame
  ## (e.g. an h2 stream END_STREAM): queue a normal close and flush it. Frames held
  ## back came first, and so does what a ws.blocking body answers: then it waits for
  ## them (wsFeed, #487).
  if w.isOver: return
  if w.pinnedByWorker or
      ((w.readPaused or w.cut or w.resumeDue) and w.inBuf.len > 0):
    # `resumeDue`: the loop has yet to come to frames it was handed (#508).
    w.peerFin = true
    return
  concludePeer(core, c, w)
  if w.flush != nil:
    w.flush(core, c, w)

type WsSweep* = enum
  wsKeep                   ## keep tracking it
  wsGone                   ## finished: stop tracking it
  wsCloseStalled           ## the peer will not take our close: reset the stream

proc wsRestartIdle*(core: ptr LoopCore, w: WsConn) =
  ## Restart the h2/h3 keepalive clock: the peer could not be heard until now.
  w.lastRx = core.nowSec
  w.closeAt = 0
  w.pingSent = false

proc wsSweepIdle*(core: ptr LoopCore, c: ptr Connection, w: WsConn,
                  held = false): WsSweep =
  ## Per-stream WebSocket keepalive for h2/h3, called ~once a second by the loop
  ## for each tracked WsConn. After `wsPingInterval` idle seconds it sends a
  ## ping; if no frame arrives within `wsPongTimeout` after that, it closes the
  ## stream (1011) as an unresponsive peer. h1 uses the connection deadline wheel
  ## instead. `c` is the h2 connection, nil for h3.
  ##
  ## A closing one is pinged no more (nothing may follow a close frame), but it
  ## is tracked until its stream is done with it: a peer whose window is shut
  ## never takes the close, so the stream stayed open and onClose never fired.
  ## `wsPongTimeout` bounds that too, counted from the last byte the peer took,
  ## and whether or not the keepalive is enabled.
  ##
  ## Neither clock runs while the frame waits behind other streams (`held`): that
  ## is our doing. Both count from a sweep, and with `>`, as the seconds are whole:
  ## they are never early, and up to two seconds late.
  if w.ended: return wsGone
  if held:
    w.closeAt = 0
    w.pingAt = 0
  if w.isClosing:
    if w.closeAt == 0: w.closeAt = core.nowSec
    if core.nowSec - w.closeAt > int64(max(1, core.config.wsPongTimeout)):
      return wsCloseStalled
    return wsKeep
  if w.readPaused or w.uncredited > 0 or w.peerFin or w.peerEnd:
    # An answer would lie unread, or the peer has no window left to send it, or it
    # has ended its side and waits for what is left to be handled (#507).
    wsRestartIdle(core, w)
    return wsKeep
  if core.config.wsPingInterval <= 0: return wsKeep  # keepalive disabled
  if w.pingSent:
    if w.pingAt == 0: w.pingAt = core.nowSec
    if core.nowSec - w.pingAt > int64(core.config.wsPongTimeout):
      failClose(core, c, w, 1011)            # no reply: peer is gone
      if w.flush != nil: w.flush(core, c, w) # push the close / conclude the stream
  elif core.nowSec - w.lastRx > int64(core.config.wsPingInterval):
    put(c, w, dst): dst.appendFrame(opPing, "")
    w.pingSent = true
    w.pingQueued = true
    if w.flush != nil: w.flush(core, c, w)
    w.pingAt = core.nowSec
  wsKeep

proc wsCreditStall*(w: WsConn, gap: int64) =
  ## The loop thread did not run for `gap` seconds (see the loop's creditStall).
  ## Both keepalive decisions above are "how long since nowSec", so without this
  ## the stall is charged to the peer: a 14 s deschedule looks like 14 s of
  ## silence, which is enough to close a WebSocket whose pong was already in
  ## flight (wsPongTimeout defaults to 10 s). Shift the stamps by the time we
  ## were away so the keepalive measures peer silence while we could hear it.
  w.lastRx += gap
  if w.pingAt != 0: w.pingAt += gap
  if w.closeAt != 0: w.closeAt += gap

proc wsCreditWait*(w: WsConn, gap: int64) =
  ## The same for what wsWaitOver bounds.
  w.earlyAt += gap
  w.settleAt += gap

proc wsClosed*(core: ptr LoopCore, c: ptr Connection) =
  ## Called by the loop when an HTTP/1 connection is torn down.
  if c.ws == nil: return
  wsStreamClosed(core, c, WsConn(c.ws))
  c.ws = nil
  if c.upgraded != nil:
    core.keepAs(reqKey(c.fd, c.gen, 0, c.reqSerial), c.upgraded)    # for its onClose
    c.upgraded = nil

proc wsBackpressure*(core: ptr LoopCore, c: ptr Connection) =
  ## The socket refused the last write, so bytes are parked in the write
  ## buffer: remember it so onDrain fires once they flush. Loop thread only.
  let w = WsConn(c.ws)
  w.backedUp = true
  wsNoteBacklog(core, c, w)

proc wsMarkAborted*(w: WsConn) =
  ## Nothing more is sent (`overflow`), and dropSlowWs takes it down.
  w.aborted = true
  w.overflow = true

proc callWsDrain(core: ptr LoopCore, w: WsConn) {.raises: [].} =
  ## One that raises has its WebSocket closed, by the loop (wsFail).
  if w.onDrain == nil: return
  if w.isHeld: w.settleAt = core.nowSec      # an answer paced by it gets on
  noteDrainFire(core)             # #421
  forgetReported()
  var cb = w.onDrain              # as in tellClose
  core.nested:
    try: cb(WebSocket(core: core, fd: w.fd, gen: w.gen, stream: w.stream))
    except Exception as e:
      reportWsError(core, w.fd, w.stream, e)
      if not w.ended:
        w.failDue = true
        wsQueueDue(core, w)
    core.letGo cb

proc wsEmptied*(core: ptr LoopCore, w: WsConn) =
  ## Nothing is left of the backlog, on any protocol: have the loop call onDrain
  ## (wsNextTurn) if somebody may wait for it. Not only after the socket refused
  ## bytes: a sender stops for what `bufferedAmount` reports, and that counts frames
  ## that wait for the end of the batch, or for the loop to take them over, and which
  ## then leave at once (#506).
  if w.backedUp or w.told:
    w.backedUp = false
    w.told = true
    wsQueueDue(core, w)

proc wsTurnDue*(w: WsConn): bool = (w.told or w.late > 0) and not w.failDue

proc wsNextTurn*(core: ptr LoopCore, c: ptr Connection, w: WsConn) =
  ## Called by the loop, in a turn of its own: what was sent late counts no more, and
  ## onDrain is called if it is due. Never from inside a `send`: a producer that goes
  ## on from onDrain would run within itself, and send out of order.
  w.late = 0
  if w.told and wsOwnBacklog(c, w) == 0:
    w.told = false
    if not w.isMute: callWsDrain(core, w)

proc wsDrained*(core: ptr LoopCore, c: ptr Connection) =
  ## The write buffer just emptied. Loop thread only; called from the event loop's
  ## flushOut.
  let w = WsConn(c.ws)
  wsNoteBacklog(core, c, w)
  wsEmptied(core, w)

# --- public send/close API --------------------------------------------------

proc wsConnOf*(ws: WebSocket): (ptr Connection, WsConn) {.raises: [].} =
  ## Resolve the connection and WsConn for a handle: `c.ws` for HTTP/1.1, the
  ## stream's WsConn via a lookup hook for HTTP/2 / HTTP/3. `(nil, nil)` when
  ## the WebSocket is gone. For h3 (`fd < 0`) there is no `ptr Connection`, so
  ## the returned connection is nil and the flush reaches the stream through
  ## the WsConn.
  ##
  ## The hooks are plain table lookups, but proc pointers count as raising
  ## anything: contained, so that `ws.isAlive` and the like can be used in a chronos
  ## `{.async.}` body.
  if ws.fd < 0:
    if ws.core.hooks.wsH3Lookup != nil:
      try:
        return (nil, WsConn(ws.core.hooks.wsH3Lookup(cast[pointer](ws.core), ws.fd,
                                               ws.gen, ws.stream)))
      except Exception: discard
    return (nil, nil)
  let c = conn(ws.core, ws.fd, ws.gen)
  if c == nil: return (nil, nil)
  if ws.stream == 0:
    return (c, WsConn(c.ws))
  if ws.core.hooks.wsStreamLookup != nil:
    try: return (c, WsConn(ws.core.hooks.wsStreamLookup(cast[pointer](c), ws.stream)))
    except Exception: discard
  (c, nil)

proc wsConnForStream*(core: ptr LoopCore, c: ptr Connection,
                      stream: uint32): WsConn =
  ## Resolve the WsConn for a connection + stream (h1 `c.ws` or the h2 stream
  ## via the lookup hook). Used by the event loop's outbox routing.
  if stream == 0: return WsConn(c.ws)
  if core.hooks.wsStreamLookup != nil:
    return WsConn(core.hooks.wsStreamLookup(cast[pointer](c), stream))
  nil

proc wsConnForH3*(core: ptr LoopCore, fd: int32, gen: uint32,
                  stream: uint32): WsConn =
  ## Resolve an h3 stream's WsConn from a handle (`fd < 0`). Used by the event
  ## loop's outbox routing for HTTP/3 WebSockets.
  if core.hooks.wsH3Lookup != nil:
    return WsConn(core.hooks.wsH3Lookup(cast[pointer](core), fd, gen, stream))
  nil

proc wsFlushRaw*(core: ptr LoopCore, c: ptr Connection, w: WsConn,
                 data: string, close: bool) =
  ## Enqueue an already-serialized frame from an off-loop sender and flush it
  ## through the transport; `close` marks the WebSocket closing afterward.
  if w.isMute or (not close and wsRefused(core, c, w, data.len)):
    # Nothing may follow a close frame (RFC 6455 5.5.1): a send after the close, or
    # a second close racing the peer's. Flush what is buffered, no more.
    if w.flush != nil: w.flush(core, c, w)
    return
  put(c, w, dst): dst.add data
  if close:
    w.closeSent = true
    w.appClosed = not w.peerEnd
    w.wantClose = true
  if w.flush != nil:
    w.flush(core, c, w)

proc close*(ws: WebSocket, code: uint16 = 1000, reason = "") {.gcsafe, raises: [].}
  ## Forward declaration: sendFrame closes the connection if permessage-deflate
  ## compression fails (see below).

template withWsConn(ws: WebSocket; c, w, body: untyped) =
  ## Loop-thread contract for the WsConn-resolving entry points. Off the loop
  ## thread these cannot touch the ref (mutating/reading it would race the loop's
  ## non-atomic ORC refcount), so bail with the proc's default result; on-loop,
  ## resolve the (Connection, WsConn) pair into `c`/`w`, nil-guard, then run body.
  if currentThreadId() != ws.core.threadId: return
  let (c, w) = wsConnOf(ws)
  if w == nil: return
  body

template withWsConn(ws: WebSocket; c, w, offThread, body: untyped) =
  ## As above, but the entry point must still deliver off the loop thread: run
  ## `offThread` (route the frame through the outbox) before bailing.
  if currentThreadId() != ws.core.threadId:
    offThread
    return
  let (c, w) = wsConnOf(ws)
  if w == nil: return
  body

proc noteSend(core: ptr LoopCore, w: WsConn, n: int) =
  ## Called for each message, before it goes out. Once this WebSocket has had its
  ## share of the pass, what it sends counts as backlog until its next turn, though
  ## the client may have it already: the only thing a producer stops for is
  ## `bufferedAmount`, and one whose client keeps up never saw it grow and held the
  ## loop (#505). Nothing is held back for that, so it delays no message, and it
  ## does not count towards maxWsSendBacklog. The first message of a pass is never
  ## late, whatever its size.
  let size = n + 2                       # an empty one counts, too
  if core.shareSpent(w.writes):
    w.late += size
    wsQueueDue(core, w)
  core.noteWrite(w.writes, size)

proc sendFrame(ws: WebSocket, op: WsOpcode,
               data: openArray[char]) {.raises: [].} =
  # Declared {.raises: [].} (the flushHook proc pointer otherwise gives an
  # Exception effect) so send/close compose inside chronos {.async.}
  # bodies, which only permit CatchableError. A send is best-effort: a
  # failure just means the connection is going away.
  try:
    withWsConn(ws, c, w,
      (var frame = "";
       frame.appendFrame(op, data);
       pushWsFrame(ws.core.outbox, OutMsg(kind: omWs, fd: ws.fd, gen: ws.gen,
                                          stream: ws.stream, data: frame),
                   ws.core.config.maxWsSendBacklog))):
      if wsRefused(ws.core, c, w, data.len): return
      when defined(wsDeflate):
        # Compress data messages when permessage-deflate is negotiated; control
        # frames and empty messages go out uncompressed. (Off-loop sends above
        # are always uncompressed: the deflate stream is loop-thread state.)
        if w.pmd and (op == opText or op == opBinary) and data.len > 0:
          var comp: string
          try:
            if not w.deflate.inited:
              w.deflate = initDeflator(w.pmdWindow, w.serverNoCtx)
            comp = w.deflate.compress(data)
          except CatchableError:
            # A deflate failure corrupts the stateful pmd stream (context
            # takeover carries state across messages), so every later message
            # would be undecodable. Close with 1011 rather than dropping
            # silently or emitting a frame the peer can't decode (R13).
            ws.close(1011)
            return
          noteSend(ws.core, w, comp.len)
          put(c, w, dst): dst.appendFrame(op, comp, rsv1 = true)
          w.flush(ws.core, c, w)
          if ws.core.hooks.flushHook != nil:
            ws.core.hooks.flushHook(ws.core.loopPtr, ws.fd, ws.gen)
          return
      noteSend(ws.core, w, data.len)
      put(c, w, dst): dst.appendFrame(op, data)
      w.flush(ws.core, c, w)
      if ws.core.hooks.flushHook != nil:
        ws.core.hooks.flushHook(ws.core.loopPtr, ws.fd, ws.gen)
  except Exception:
    discard

proc send*(ws: WebSocket, data: openArray[char], kind = WsKind.Text) {.raises: [].} =
  ## Send a message. Safe from any thread; a no-op if the connection is
  ## gone. A client that has more than `maxWsSendBacklog` bytes waiting is dropped,
  ## see `bufferedAmount`.
  ##
  ## `WsKind.Text` must be valid UTF-8 (RFC 6455 5.6) and is not checked here: a
  ## browser ends the connection with 1007 on text that is not. Check data from
  ## elsewhere where it comes in, or send it as `WsKind.Binary`.
  sendFrame(ws, (if kind == WsKind.Binary: opBinary else: opText), data)

proc ping*(ws: WebSocket, data: openArray[char] = "") {.raises: [].} =
  ## Send a ping; the peer should answer with a pong. A control frame's payload
  ## is capped at 125 bytes (RFC 6455 5.5), so a longer one is truncated.
  if data.len > 125: sendFrame(ws, opPing, data.toOpenArray(0, 124))
  else: sendFrame(ws, opPing, data)

proc close*(ws: WebSocket, code: uint16 = 1000, reason = "") {.gcsafe, raises: [].} =
  ## Start the closing handshake: queue a close frame and close the transport
  ## (the connection for HTTP/1.1, the stream for HTTP/2) once it flushes.
  ## Safe from any thread. 1005, which `onClose` reports for a close without a
  ## code, sends a close without a code.
  try:
    withWsConn(ws, c, w,
      (var frame = "";
       frame.appendClose(code, reason);
       push(ws.core.outbox, OutMsg(kind: omWsClose, fd: ws.fd, gen: ws.gen,
                                   stream: ws.stream, data: frame)))):
      if w.isMute: return
      w.closeSent = true
      w.appClosed = not w.peerEnd
      put(c, w, dst): dst.appendClose(code, reason)
      w.wantClose = true
      w.flush(ws.core, c, w)
      if ws.core.hooks.flushHook != nil:
        ws.core.hooks.flushHook(ws.core.loopPtr, ws.fd, ws.gen)
  except Exception:
    discard

proc abort*(ws: WebSocket) {.raises: [].} =
  ## End the WebSocket without a close frame, and without waiting for a client that
  ## is behind: what it has not taken is dropped, and the connection is cut (HTTP/2
  ## and HTTP/3: the stream is reset). `onClose` gets code 1006, soon after and never
  ## inside this call; one that had run, for a close frame of the client's, does not
  ## run again. Works after `close` too, to bound how long a slow client may
  ## take to read up to the close frame. No-op if the connection is gone. Safe from
  ## any thread.
  withWsConn(ws, _, w,
    push(ws.core.outbox, OutMsg(kind: omWsAbort, fd: ws.fd, gen: ws.gen,
                                stream: ws.stream))):
    if w.ended or w.aborted: return
    wsMarkAborted(w)
    wsQueueDue(ws.core, w)

proc `onMessage=`*(ws: WebSocket, cb: WsMessageCb) =
  ## Loop-thread only (set it from the accept handler). Off-loop it is a no-op:
  ## resolving and mutating the WsConn ref from a worker would race the loop's
  ## non-atomic ORC refcount. Cross-thread output uses send/close, which route
  ## through the outbox.
  ##
  ## An async handler may await something between `acceptWebSocket` and this: messages
  ## that arrive meanwhile are kept, up to `maxWsReceiveQueue` bytes and for 30
  ## seconds, and delivered soon after, never inside this call. Without such a handler
  ## running, set it before returning to the event loop.
  withWsConn(ws, _, w):
    w.onMessage = cb
    endEarly(ws.core, w, keep = cb != nil)

proc `onClose=`*(ws: WebSocket, cb: WsCloseCb) =
  ## Loop-thread only (see onMessage=).
  ##
  ## Called once, whoever ended the WebSocket, by the event loop at the end of its
  ## current pass: never inside a `ws.send`, a `ws.close` or another call of the
  ## application's. So a loop over a list of clients may send to each of them though
  ## this removes one from the list. A send that found the client gone shows in
  ## `ws.isAlive` at once.
  ##
  ## If the client closed, this comes after its last message, but does not wait for the
  ## `ws.doAsync` bodies begun for them, which may wait for this in turn: what they send
  ## goes out all the same, behind anything that is sent in here.
  ##
  ## Callbacks may end or write to other requests, whose callbacks then run inside
  ## this one, up to a fixed depth; past that they run once it has returned. So do not
  ## poll the async dispatcher (`waitFor`) in a callback until another was made.
  withWsConn(ws, _, w):
    w.onClose = cb

proc `onDrain=`*(ws: WebSocket, cb: WsDrainCb) =
  ## Set a callback fired (on the loop thread) when the write backlog drains
  ## back to zero after a slow peer throttled send(), or after `bufferedAmount`
  ## reported one. Pair it with that to stop sending while the backlog is high and
  ## resume from here. It is called after `onClose` too, while a `ws.doAsync` body
  ## begun for a message still sends its answer to a client that has closed. And once
  ## more when the WebSocket is gone, if an async handler or `ws.doAsync` body of it
  ## still runs, which may wait for it: `bufferedAmount` is 0 then, and what is sent is
  ## dropped. No-op if the connection is gone. Loop-thread only (see onMessage=).
  withWsConn(ws, _, w):
    w.onDrain = cb

proc bufferedAmount*(ws: WebSocket): int {.raises: [].} =
  ## Bytes queued by send() but not yet written to the peer. Grows when the
  ## peer stops reading and drains as it catches up; poll it to throttle a
  ## slow consumer (browser WebSocket.bufferedAmount). For HTTP/2 and HTTP/3
  ## this is the stream's send backlog. 0 if the WebSocket is gone.
  ##
  ## A sender that has kept the event loop busy for its share of the time (2 ms or
  ## so) sees it grow however fast the client reads: what it sends from then on
  ## counts until its next turn, which `onDrain` tells it of. So one that stops at a
  ## mark and goes on from there lets other connections have their turn (#505).
  ##
  ## Any thread may read it, and frames other threads sent count from the moment
  ## `send` returns. Off the loop thread it is the state as of the loop's last
  ## write, so it can lag a little. Above `maxWsSendBacklog` the client is dropped:
  ## its `onClose` gets code 1006 and a reason that names the setting.
  let key: WsKey = (ws.fd, ws.gen, ws.stream)
  if currentThreadId() != ws.core.threadId:
    return ws.core.outbox.wsQueuedBytes(key, onLoop = false)
  let (c, w) = wsConnOf(ws)
  if w != nil:
    result = max(wsOwnBacklog(c, w), w.late) +
             ws.core.outbox.wsQueuedBytes(key, onLoop = true)
    if result > 0: w.told = true

proc pauseReading*(ws: WebSocket) {.raises: [].} =
  ## Stop reading this WebSocket, for an application that is behind with its
  ## messages: no callback runs for it, and the client is held up once the buffers
  ## in between are full. Other WebSockets of the same connection go on. The
  ## `ws.messages` and `ws.receive` of an async adapter do this by themselves (see
  ## `maxWsReceiveQueue`).
  ##
  ## Pings, pongs and the client's close frame wait as well, so there is no
  ## keepalive for a paused WebSocket, and a client that closes or goes away may be
  ## noticed only after `resumeReading`. Do not leave one paused for good. `send`
  ## and `close` work as always.
  ##
  ## Loop-thread only (see onMessage=); elsewhere, `ws.loop.post` a task.
  withWsConn(ws, _, w):
    w.readPaused = true
    w.earlyPaused = false

proc resumeReading*(ws: WebSocket) {.raises: [].} =
  ## Undo `pauseReading`. The messages held back are delivered soon after, never
  ## inside this call. Loop-thread only.
  withWsConn(ws, _, w):
    if w.readPaused:
      w.readPaused = false
      wsQueuePump(ws.core, w)

proc wsMoreEarly*(c: ptr Connection): bool {.inline.} =
  ## Has `c`, an HTTP/1.1 WebSocket, something to go on with that is not in rbuf?
  c.ws != nil and (WsConn(c.ws).early.len > 0 or WsConn(c.ws).isHeld)

proc wsReadHeld*(c: ptr Connection): bool {.inline.} =
  ## Is `c` an HTTP/1.1 WebSocket whose reading is paused, or that is over?
  c.ws != nil and (WsConn(c.ws).readPaused or WsConn(c.ws).isOver)

proc wsResumeQueued*(c: ptr Connection): bool {.inline.} =
  ## Was it paused, with the loop about to read on?
  c.ws != nil and WsConn(c.ws).due and WsConn(c.ws).resumeDue

proc takeDue*(core: ptr LoopCore): seq[RootRef] =
  ## The WebSockets queued by wsQueueDue, which may be queued again from here on.
  result = move core.wsDue
  for r in result: WsConn(r).due = false

proc putBackDue*(core: ptr LoopCore, rest: openArray[RootRef]) =
  ## The loop did not get to these after takeDue: ahead of those queued since.
  var first: seq[RootRef]
  for r in rest:
    if not WsConn(r).due:                  # else queued again already
      WsConn(r).due = true
      first.add r
  core.wsDue = first & core.wsDue

proc wsGiveUp*(w: WsConn) =
  ## The loop is about to drop this WebSocket.
  w.overflow = true
  dropOutput(w)
  w.abortReason = if w.aborted: "aborted by the server"
                  else: "send backlog over maxWsSendBacklog"

proc isAlive*(ws: WebSocket): bool {.raises: [].} =
  ## Is it open? False as soon as it has ended or is closing, by either side or for
  ## its backlog (`maxWsSendBacklog`), also before `onClose` was called. What a body
  ## that handles a message sends goes out all the same if it is the client that has
  ## closed: use this to end what goes on for as long as the client is there.
  ## Loop-thread only; off-loop it conservatively reports false rather than resolving
  ## the WsConn ref across threads.
  withWsConn(ws, _, w):
    result = not w.isOver

proc isAttached*(ws: WebSocket): bool {.raises: [].} =
  ## Internal, loop thread only: `isAlive`, or closing.
  withWsConn(ws, _, w):
    result = true

proc closeDue*(ws: WebSocket): bool {.raises: [].} =
  ## Internal, loop thread only: will an `onClose` set now run some day? Not on a
  ## handle that was dead when it was accepted, nor once the close has been told.
  withWsConn(ws, _, w):
    result = not w.closeTold

proc beginReading*(ws: WebSocket): WsReading {.raises: [].} =
  ## Internal, for the async adapters: a `ws.messages` loop begins.
  withWsConn(ws, _, w):
    result = WsReading(held: w.peerEnd)
    w.reading = result

proc noteReading*(ws: WebSocket) {.raises: [].} =
  ## Internal, for the async adapters: a loop that is `held` got on, or has ended.
  withWsConn(ws, _, w):
    w.settleAt = ws.core.nowSec
    if w.isHeld and not w.reading.busy: wsQueueSettle(ws.core, w)

proc handlersEnded*(ws: WebSocket): bool {.raises: [].} =
  ## Internal, for the async adapters: does no async handler or `doAsync` body of this
  ## WebSocket run any more?
  withWsConn(ws, _, w):
    result = not handlerRuns(ws.core, w)

proc beginAnswer*(ws: WebSocket): bool {.raises: [].} =
  ## Internal, for the async adapters: a `ws.doAsync` body goes on after its first
  ## await. If that was begun for a message, the close frame waits for `endAnswer`.
  withWsConn(ws, _, w):
    result = w.inMessage or (w.reading != nil and w.reading.busy)
    if result: inc w.answering

proc endAnswer*(ws: WebSocket) {.raises: [].} =
  withWsConn(ws, _, w):
    dec w.answering
    w.settleAt = ws.core.nowSec
    if w.isHeld: wsQueueSettle(ws.core, w)

proc wsSettles*(w: WsConn): bool {.inline.} = w.settleDue
  ## Is the loop to call wsSettle?

proc subprotocol*(ws: WebSocket): string =
  ## The negotiated subprotocol, or "" if none was agreed. Loop-thread only
  ## (see onMessage=): off-loop it reports "" rather than resolving the WsConn
  ## ref across threads. Read it from a handler callback (the accept handler,
  ## onMessage) and pass the value along if a worker needs it; the handle
  ## itself cannot carry the string, since copying one is what the guard
  ## exists to prevent.
  withWsConn(ws, _, w):
    result = w.subprotocol
