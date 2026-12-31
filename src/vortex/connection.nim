## Per-connection state. Connections live in a fixed pool indexed by fd;
## slots are recycled with a generation counter so late responses (from
## worker threads or deferred handlers) can never touch a connection that
## has since been closed and reused.

import std/[atomics, locks, options, uri, tables, json, hashes, monotimes,
            sets, deques]
from std/posix import nil
from std/oserrors import raiseOSError, osLastError
import ./http1/parser
import ./lifecycle
import ./oplog
import ./filesource

type
  PathParams* = seq[(string, string)]
    ## Route parameters captured by the router; exposed as req.params.

  KeptEntry* {.acyclic.} = ref object of RootObj
    ## What was kept of a request, see `keep`; request.nim adds what that is.
    left*: bool               ## its client went away before the response was complete
    counted: int              ## what it counts for in keptAnswered or keptLeft, in
                              ## bytes; 0: not yet

  ReqKey* = (int32, uint32, uint32, uint32)
    ## Identifies an in-flight request/stream: (fd, generation, stream id,
    ## request serial). HTTP/1 uses stream 0 and the connection's per-request
    ## serial (`Connection.reqSerial`), so an entry made through a handle of a
    ## finished keep-alive request never matches the next request on the same
    ## connection (#407); h2/h3 use the stream id (never reused inside a
    ## connection) and serial 0. Build one with `reqKey`. Keys the pending
    ## `res.headers` / `res.trailers` stores and the drain-kick queue below.

  ResponseHeaders* = object
    ## Response headers accumulated via `res.headers` before `send` is called.
    ## `[]=` overwrites by name (case-insensitive); `add` keeps duplicates (for
    ## Set-Cookie and friends). Operators live in request.nim (which is exported).
    s*: seq[(string, string)]

  PinKind* = enum
    ## Why an outstanding worker task pins a connection/h3 slot (typed pin
    ## accounting). Every acquisition names its kind and every release must
    ## name the same kind, so a mismatched or double release is a caught
    ## defect instead of a silently-masked counter imbalance.
    pkBlocking,   ## sync `blocking:` / `blocking(args)` body, or the sendFile
                  ## INITIAL read (serveResolved reads request headers /
                  ## preconditions, so it is a normal pin); pauses input on
                  ## HTTP/1, and on HTTP/2 past a limit (inputPausePins)
    pkAwait,      ## awaitable `req.blocking`; held until its omBlockingDone
                  ## (the body's own responses carry release = prNone); pauses
                  ## input as pkBlocking does
    pkFileChunk,  ## sendFile chunk read (dispatchNextRead): the worker only
                  ## reads a file, never protocol state, so it does NOT pause
                  ## input -- h2 flow-control frames keep flowing mid-stream
    pkWsBlocking  ## h1 `ws.blocking` (stream 0); pauses ws frame dispatch

  PinRelease* = enum
    ## Which pin (if any) applying an outbox message releases. The message IS
    ## the release token: the trampoline that owns a worker task decides the
    ## kind once (beginWorkerTask), the emit path stamps it into exactly one
    ## message, and processOutbox releases exactly that -- no ambient
    ## thread-local state, no per-message-kind release rules to keep in sync.
    prNone,       ## releases nothing (ws frames, an awaitable body's own
                  ## responses, duplicate sends). The default.
    prBlocking,   ## releases one pkBlocking (a sync task's first response)
    prAwait,      ## releases one pkAwait (omBlockingDone only)
    prFileChunk,  ## releases one pkFileChunk (a chunk-read task's message)
    prWsBlocking  ## releases one pkWsBlocking (omWsDone, h1 stream 0)

  PinSet* = object
    ## Typed pin counts for one carrier (Connection / H3SlotEntry). A value
    ## embedded in both, so the `for k in PinKind` accounting lives once instead
    ## of being re-implemented per carrier. Loop-thread only; the counts are
    ## non-atomic int32.
    counts: array[PinKind, int32]

  OutMsgKind* = enum
    omHttp,                   ## data is a packed HTTP response (see packResponse)
    omWs,                     ## data is a ready-to-write WebSocket frame
    omWsClose,                ## data is a WebSocket close frame; close after flush
    omWsAbort,                ## `ws.abort` from another thread
    omWsDone,                 ## a ws.blocking worker finished: unpin and resume
    omFileStart,              ## begin a streamed file: head + first chunk
    omFileChunk,              ## one more chunk of a streamed file
    omSendFile,               ## dispatch a sendFile called off the loop: `user`
                              ## is the worker proc, `data` its argument
    omWsOverflow,             ## a WebSocket had maxWsSendBacklog bytes waiting
                              ## and an off-loop sender added more: drop it
    omBlockingDone,           ## an awaitable req.blocking worker finished: `user`
                              ## is a BlockingResultBase; run its completion
    omTask                    ## a task posted to the loop (loops.post): `user` is
                              ## its box, `buf` the TaskRun that runs and frees
                              ## it. For the loop, not for a connection: fd and
                              ## gen mean nothing

  TaskRun* = proc (box: pointer, run: bool) {.nimcall, gcsafe.}
    ## Run a posted task, or with `run = false` only free it.

  AnswerKind* = enum
    akPlain                   ## what the application sent, as it is
    akCompressed              ## compressed by vortex, see dropRanges
    akFailed                  ## the 500 of a body that raised, see failTask

  OutMsg* = object
    ## A message produced off-loop (worker thread), routed back to the
    ## owning event loop. HTTP responses arrive in protocol-neutral packed
    ## form (the loop serializes them as HTTP/1 bytes or HTTP/2 frames);
    ## WebSocket frames arrive already serialized (server frames are
    ## unmasked and self-contained), the loop just appends them.
    kind*: OutMsgKind         ## omHttp by default (existing response path)
    fd*: int32
    gen*: uint32
    stream*: uint32           ## 0 for HTTP/1
    serial*: uint32           ## HTTP/1: the sending handle's request serial
                              ## (Connection.reqSerial). A response or file
                              ## message whose serial no longer matches belongs
                              ## to a request that already finished and is
                              ## dropped instead of landing in the next
                              ## keep-alive request (#407). 0 for h2/h3/ws.
    code*: int32
    data*: string             ## packed response, WS frame, or a file chunk
    # File-streaming (omFileStart/omFileChunk): the loop-pull mechanism carries
    # the open file, so the loop stays stateless between chunks.
    file*: FileSource         ## positioned at the next read; nil once this
                              ## message completes the file (or gives it up)
    user*: pointer            ## omBlockingDone: the boxed result.
                              ## omSendFile: a BlockingDataProc
    buf*: pointer             ## omFileChunk: the pooled read buffer (code = bytes read)
    n64*: int64               ## total Content-Length (omFileStart)
    answer*: AnswerKind       ## omHttp
    forFile*: bool            ## omHttp, omFileStart: from the task that fileAnswer
                              ## waits for
    release*: PinRelease      ## the pin this message releases when applied
                              ## (prNone = none). Exactly one message per pin
                              ## acquisition carries a non-prNone release: a
                              ## sync task's first response carries prBlocking,
                              ## a chunk read's omFileChunk carries prFileChunk,
                              ## an awaitable task's omBlockingDone carries
                              ## prAwait (its body's own responses carry
                              ## prNone -- releasing there too would double-dec
                              ## and free the slot under the worker, UAF), and
                              ## an h1 ws.blocking omWsDone carries prWsBlocking.

  WsKey* = (int32, uint32, uint32)
    ## A WebSocket: the fd, gen and stream of its handle.

  WsTally = object
    bytes: int     ## in frames this queue holds for the WebSocket
    over: bool     ## it passed the limit: the loop has been told to drop it
    told: bool     ## another thread read `bufferedAmount` with these the last to
                   ## leave: onDrain is owed once they have

  Outbox* = object
    ## MPSC channel into an event loop: workers push, the loop drains on
    ## its wakeup descriptor. Lives in shared memory (createShared).
    lock*: Lock
    msgs*: seq[OutMsg]
    wakeRead*: cint   ## the loop watches this for Read; drainWake empties it
    wakeWrite*: cint  ## wakeLoopFd writes here (the same fd for an eventfd)
    closed: bool      ## under `lock`: the loop is gone and push drops messages
    wsQueued: Table[WsKey, WsTally]  ## under `lock`: WebSocket frames in `msgs`
    wsTaken: Table[WsKey, WsTally]   ## under `lock`: those the loop is applying
    wsBacklog: Table[WsKey, WsTally] ## under `lock`: what the loop itself has
                                     ## unsent, entries for the slow ones only
    wsApplied: Table[WsKey, int]     ## loop thread only: bytes of `wsTaken` that
                                     ## have reached the loop's own count and not
                                     ## the one in `wsBacklog`
    waking: Atomic[int]
                      ## pushes between appending and writing the wakeup, so the
                      ## descriptor is not closed (and its number reused) under
                      ## that write. Raised under `lock`

  ConnState* = enum
    csFree,      ## slot unused
    csActive,    ## reading/handling requests
    csClosing,   ## flush pending output, then close
    csDraining   ## half-closed; read and discard peer bytes, then close

  WriteShare* = object
    ## What a response or a WebSocket has written in one pass of the loop: noteWrite,
    ## shareSpent.
    pass: uint32              ## LoopCore.pass
    cost: int

  StallClock* = object
    ## How long a multiplexed (h2, h3) peer has kept us from sending what we owe
    ## it (stallExpired). Only bytes the peer takes move it, never the frames it
    ## sends: those cost it nothing.
    since*: int64             ## the sweep it counts from, in coarse monotonic
                              ## seconds; 0 = not held back
    moved*: bool              ## since the last sweep an ordinary stream moved:
                              ## response bytes were taken, or request body bytes
                              ## came in
    wsMoved*: bool            ## the same for WebSocket output
    # The rest is h2 only: positions in the bytes written to the socket.
    taken*: int64             ## how many the socket has accepted
    respEnd*, wsEnd*: int64   ## where the last DATA of a response ends, and the
                              ## last DATA of a WebSocket
    respGone*, wsGone*: int64 ## how far of that the peer's kernel had
                              ## acknowledged when last looked, see noteDelivered

  StallSweep* = enum
    ## What the timeout sweep found out about such a peer, and what is to be done
    ## (h2SweepStall, h3SweepStall).
    ssNone                    ## nothing overdue
    ssReset                   ## its stalled responses were reset: send that
    ssClose                   ## nothing else on the connection is alive: close it

  DeadlineKind* = enum
    dkNone, dkHeader, dkBody, dkIdle, dkDrain,
    dkResponse, ## request fully read, waiting for a deferred/async response
    dkWsPing,   ## WebSocket idle: send a keepalive ping when it expires
    dkWsPong    ## ping sent: close the connection if it expires with no reply

  RespFraming* = enum
    ## How an open HTTP/1 streaming response body is delimited.
    rfNone,           ## no streaming response open / framing not decided
    rfChunked,        ## Transfer-Encoding: chunked
    rfContentLength,  ## known Content-Length (keep-alive survives finish)
    rfCloseDelimited  ## HTTP/1.0 with unknown length; close ends the body

  RespDrainCb* = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                       stream: uint32) {.gcsafe.}
    ## A streaming response's onDrain: called on the loop thread when the
    ## write backlog empties. Reconstructs a Response from the handle words
    ## and invokes the user callback (request.nim). Loop-thread only.

  DrainWaiter* = proc (resume: bool): bool {.gcsafe, raises: [].}
    ## A coroutine in `await res.drained()`. False if it waits no more (it was
    ## cancelled, say). `resume` lets it go on.

  RespDrain* = ref object
    ## Who waits for a streaming response to drain: the application's onDrain, of
    ## which there is one, and any number of coroutines (#460).
    app*: RespDrainCb
    waiters*: seq[DrainWaiter]

  BodyCb* = proc (chunk: openArray[char], last: bool) {.gcsafe.}
    ## An inbound streaming body sink (req.onBody): called on the loop thread
    ## as request body bytes arrive, `last` true on the final chunk. Set by a
    ## streaming handler dispatched at headers-complete.

  StreamRouteCb* = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                         stream: uint32): bool {.gcsafe.}
    ## Opt-in predicate: given a request whose head is parsed, returns whether
    ## it should be dispatched as a streaming route (handler runs at
    ## headers-complete, body delivered via onBody) instead of buffered. Set
    ## per loop from the router / start; nil = every request is buffered (the
    ## default, zero cost). Reconstructs a Request from the handle words.

  RawClosure* = tuple[prc, env: pointer]
    ## A closure's ABI (its proc + environment) captured as plain, untraced
    ## pointers. `start()` copies its handler/stream-route into every per-core
    ## loop thread; holding those as traced closures would incref/decref one
    ## shared environment concurrently across threads, racing its non-atomic
    ## ORC refcount (TSan-confirmed) -- the same reason the adapter hooks above
    ## are `nimcall` proc pointers, not closures. Storing the raw pair on the
    ## loop instead keeps all refcounting off the loop threads; the environment
    ## stays alive for the server's lifetime via the traced copy in the `Vortex`
    ## object. A closure is
    ## exactly `tuple[prc, env]` at the ABI level, so `cast` reinterprets it
    ## without a refcount, and calling `prc` with `env` as the trailing
    ## argument is precisely how the compiler invokes a closure. `prc == nil`
    ## means unset.

  RequestState* = object
    ## Per-request state common to every protocol carrier: the Connection for
    ## HTTP/1, an H2Stream, and an H3Stream each embed one as `rs`, so
    ## request.nim can resolve a single RequestState (see request.reqState)
    ## instead of re-implementing the h3/h2/h1 discrimination per accessor.
    ## Only the exact intersection lives here; carrier-specific request state
    ## (h1 sent100/respFraming, h2/h3 isHead/trailers/...) stays on the carrier.
    responded*: bool          ## current request has been answered
    fileAnswer*: bool         ## a worker is answering with a file (sendFile): the
                              ## response is over for the application, whose later
                              ## calls on it do nothing, but for `abort`, and stays
                              ## answered if the client leaves before the file is
                              ## out (#433)
    urlCached*: bool          ## lazy per-request caches (see request.url)
    queryCached*: bool
    jsonCached*: bool
    cachedUrl*: Uri
    cachedQuery*: Table[string, string]
    cachedJson*: JsonNode
    pathParams*: PathParams   ## written by the router at match time
    route*: string            ## the matched pattern, noted if a request hook is set
    respStreaming*: bool      ## a streamed response is open (res.sendHead)
    respComp*: RootRef        ## streaming compressor (Gzip/BrotliStream upcast);
                              ## nil = identity. Its =destroy frees the codec
                              ## state when the carrier is reset/deleted.
    respEnc*: string          ## "gzip"/"br" for respComp (empty = none)
    waitSince*: int64         ## HTTP/2 and 3: nowSec of the sweep from which
                              ## responseTimeout counts (unanswered); 0 = the next
    writes*: WriteShare       ## by res.write, see turnSpent
    onRespDrain*: RespDrain   ## who waits for the response to drain; nil = nobody
    drainKickQueued*: bool    ## this carrier's key is already on
                              ## LoopCore.drainKicks, so a burst of onDrain
                              ## registrations queues one kick, not one each
                              ## (cleared when runDrainKicks consumes it, #403)
    idleKicks*: int           ## HTTP/1: onDrain calls in a row that wrote nothing,
                              ## since the client closed its side
    idleAt*: int              ## what the connection had written at the last one
    reqStreaming*: bool       ## dispatched early; body flows to onBody
    onBodyCb*: BodyCb         ## inbound streaming sink (req.onBody). Cleared
                              ## as its last=true call is made, so a sink sees
                              ## exactly one end of body
    bodyEnded*: bool          ## the request body arrived whole (req.bodyComplete,
                              ## #434): the chunked terminator, the full
                              ## Content-Length, END_STREAM or FIN, with any
                              ## declared length matched. Set by the codec before
                              ## it delivers that end or dispatches a handler;
                              ## a teardown never sets it
    bodyLimit*: Option[int]   ## the route's own maxBodySize (#429); none = the
                              ## server's. See bodyCap
    streamRoute*: bool        ## HTTP/1: the route streams its body (reqStreaming
                              ## once its handler was dispatched so)
    bodyTaken*: bool          ## a sink was given body bytes, or the body's end
    bodySplit*: bool          ## a second sink took over after that: no sink sees
                              ## the whole body, so req.bodyComplete stays false
    bodyManualAck*: bool      ## defer flow-control credit to req.ackBody (the
                              ## async adapters set this; HTTP/1 then read-ahead-
                              ## bounds the socket, HTTP/2 the stream window)
    fwdCached*: bool          ## RFC 7239 Forwarded parsed once per request
    cachedForwarded*: seq[tuple[forr, proto, host: string]]
                              ## its elements, reused by forwardedProto/Host/clientIp
    life*: RequestLife        ## the request as `config.onComplete` will see it,
                              ## and its onDisconnect callbacks (#431); nil
                              ## without either, and once it is over (#430)

  HeldWork* = object
    ## What an HTTP/2 or HTTP/3 connection's `blocking:` tasks hold: request bodies,
    ## bounded with the number of tasks. Each task has its own copy, for as long as
    ## it is queued or running, whatever becomes of its stream: a reset frees the
    ## stream and its place under maxConcurrentStreams, but not this. At the bound
    ## HTTP/2 stops processing input (inputPausePins), and HTTP/3 stops giving the
    ## client credit for data and streams (h3SyncHold).
    bodies*: seq[(uint32, int)]     ## (stream, bytes), one entry per task
    bytes*: int                     ## their sum
    maxBytes*, maxTasks*: int       ## input pauses at either; maxTasks 0 = no limit

  HeldBodies* = object
    ## The request bodies that the handlers of an HTTP/2 or HTTP/3 connection hold,
    ## decoded: each from the call of its handler until that has ended, as it may have
    ## its own copy, and the stream is gone or has its whole response. Over `maxBytes`,
    ## the next request with a body waits for some of them to end (bodyWaits), and all
    ## else goes on.
    list: seq[tuple[stream: uint32, bytes: int, over: bool]]  ## over: no stream now
    bytes: int                      ## their sum
    maxBytes: int
    small: int                      ## A body up to this size is not counted and does not
                                    ## wait: with one each, all the handlers a connection
                                    ## may have hold no more than `maxBytes` once more,
                                    ## and one of them may be what another waits for.

  Connection* = object
    fd*: int32
    gen*: uint32              ## bumped on close; part of the Request handle
    reqSerial*: uint32        ## HTTP/1 per-request serial, bumped by every
                              ## resetRequestState (keep-alive reuse and slot
                              ## recycling alike), so it is never 0 for a live
                              ## request. h1 Request/Response handles carry it
                              ## (`serial`) and a mismatch resolves to nil, the
                              ## way a dead h2/h3 stream id does: a handle kept
                              ## from request N cannot reach request N+1's state
                              ## on the same connection (#407). `gen` stays the
                              ## connection identity (it guards worker pins,
                              ## pending flushes, TLS resume and WebSocket
                              ## handles, which outlive one request).
    state*: ConnState
    remoteAddr*: string       ## peer IP captured at accept (TCP; "" for HTTP/3)
    proxied*: bool            ## the peer is one of `trustedProxies`, and `remoteAddr`
                              ## the client that its PROXY header names
    rbuf*: string             ## receive buffer (grows, reused)
    rlen*: int                ## valid bytes in rbuf
    wbuf*: string             ## pending output
    wpos*: int                ## bytes of wbuf already written to the socket
    respStart*: int           ## HTTP/1: where in wbuf the output of the current
                              ## request begins, behind earlier responses
    parser*: RequestParser
    chunkBody*: string        ## decoded chunked request body (reused)
    bodyDecoded*: string      ## decompressed request body (Content-Encoding); used
    bodyDecodedSet*: bool     ## when set, req.body returns it instead of rbuf
    ssl*: pointer             ## SSL* for TLS connections, nil for plaintext
    handshaking*: bool        ## TLS handshake still in progress
    awaitingProxy*: bool      ## reading a PROXY-protocol header before TLS/HTTP
    proxySeen*: int32         ## bytes of an incomplete PROXY header at the last look
    proxySkip*: int32         ## bytes of an accepted PROXY header still to be read
    alpn*: string             ## negotiated protocol ("" until known)
    h2*: RootRef              ## http2.codec.H2Conn; nil = HTTP/1 (loop-only)
    ws*: RootRef              ## websocket.codec.WsConn; nil = not upgraded
    upgraded*: KeptEntry      ## HTTP/1: the request that became `ws`, readable for
                              ## as long as that is there, as a stream's is
    deadline*: int64          ## coarse monotonic seconds; 0 = no timeout
    dlKind*: DeadlineKind
    stall*: StallClock        ## h2: output held back by the peer's window
    outMoves*: uint64         ## h2: counts the times DATA left for the socket or
                              ## wbuf; a WebSocket frame still queued while this
                              ## grows waits for its turn, not for the peer
    writeDeadline*: int64     ## coarse monotonic seconds; 0 = none. Independent
                              ## of `deadline`: set when output is pending but the
                              ## socket is unwritable, so a slow-reading client
                              ## that stalls the write is closed (writeTimeout)
                              ## without clobbering the request/idle deadline.
    writeQueued*: int         ## the socket's send queue as the timeout sweep last
                              ## saw it while writeDeadline ran, plus one; 0 = not
                              ## looked since the socket last took bytes
    writeArmed*: bool         ## selector currently watching writability
    sslReadWantsWrite*: bool  ## TLS: the last SSL_read returned WANT_WRITE, so
                              ## OpenSSL owes the *same* call a retry once the
                              ## socket is writable (the bytes it must emit --
                              ## a TLS 1.3 KeyUpdate answer, a renegotiation
                              ## flight, an alert -- live in the SSL object's
                              ## write buffer, not in wbuf, so flushOut cannot
                              ## push them). The loop keeps write interest armed
                              ## and routes the write event into handleRead
                              ## while this is set (#372). Loop thread only.
    registered*: bool         ## fd registered with the selector
    pins*: PinSet
                              ## outstanding worker tasks by pin kind; the slot
                              ## can't recycle while any is held (totalPins).
                              ## pkFileChunk workers only read a file -- never
                              ## the HTTP/2 stream table -- so h2 input (flow
                              ## control frames, other streams' data) is safe to
                              ## process while only file pins are held
                              ## (inputPausePins excludes them). That keeps a
                              ## streamed response's own WINDOW_UPDATEs flowing
                              ## while it is mid-stream, instead of starving
                              ## them until the read unpins. Loop-thread only.
    h2Held*: HeldWork         ## what the workers of an HTTP/2 connection hold
    bodies*: HeldBodies       ## what the handlers of an HTTP/2 connection hold
    headBytes*: int           ## what the request header fields and trailers it holds
                              ## take, HTTP/2 only: see headsMax
    asyncRunning*: int32      ## its requests whose async handler was called and has
                              ## not ended, whatever became of them: a client gets
                              ## the place of a stream back with the end of its
                              ## response or its WebSocket, and the handler may go
                              ## on. At maxHandlers its next request waits for one
                              ## of them to end, and all else goes on
    flushHold*: int32         ## > 0 while a batch of loop-thread output is being
                              ## produced on this connection (a WebSocket read
                              ## batch, an outbox drain). Producers still append
                              ## to `wbuf`, but the opportunistic "push it to the
                              ## socket now" hook (LoopCore.hooks.flushHook) is
                              ## skipped, so N frames dispatched from one recv()
                              ## cost one send() instead of N (#333). Contract:
                              ## whoever takes a hold releases it in the same loop
                              ## turn (holdFlush/releaseFlushHold) and flushes once
                              ## when the count reaches 0; a direct flushOut is
                              ## always allowed (holding is an optimization, never
                              ## an ordering rule -- wbuf stays FIFO either way),
                              ## and the hook still flushes past respHighWater so a
                              ## handler that emits megabytes inside one dispatch
                              ## cannot buffer them all. Loop thread only.
    closeRequested*: bool     ## close deferred until unpinned
    rs*: RequestState         ## per-request state shared with the h2/h3 streams
    sent100*: bool            ## 100 Continue already sent for this request
    requestCount*: int        ## HTTP/1 requests served on this connection
    awaitingResponse*: bool   ## handler deferred; parsing is paused
    closeAfterFlush*: bool
    cutShort*: bool           ## with closeAfterFlush: `abort` ended the response, so
                              ## output of it that the socket does not take is
                              ## dropped (see cutOutput)
    lingerClose*: bool        ## drain peer before close (reliable error delivery)
    tlsCloseNotified*: bool   ## TLS close_notify already handed to OpenSSL by the
                              ## lingering close, so closeConn must not run a
                              ## second SSL_shutdown over a half-closed socket
    inStreamCall*: bool       ## HTTP/1: the loop is inside a streaming route's
                              ## handler or body sink, called from processInput.
                              ## A response completed there is wound up when the
                              ## call returns, not from its own kick: the sink
                              ## may be reading a slice of rbuf (loop thread only)
    drained*: int             ## bytes read and thrown away since this HTTP/1
                              ## connection stopped parsing (eventloop
                              ## discardInput), against its cap
    readQuiet*: bool          ## the selector reports this fd's EOF at most once
                              ## (see eventloop.setInterest)
    readParked*: bool         ## the recv loop left bytes in the kernel because a
                              ## worker pin or a paused body reader holds it:
                              ## reads are quiet until eventloop.unparkReads
    peerHalfClosed*: bool     ## peer sent FIN (half-close): no more requests,
                              ## but a buffered one still gets its response
    eventStream*: bool        ## HTTP/1: the streamed response is one of events
    quietAt*: int             ## what the response had written when eventloop.
                              ## leftOver looked last, in bytes on the connection,
    quietSince*: int64        ## and the second since which it is no more
    pipeHeld*: bool           ## HTTP/1: the next pipelined request waits, see
                              ## eventloop.holdPipeline (#453)
    inputLeft*: bool          ## its turn ended with input still to be handled in
                              ## rbuf, or HTTP/2 requests to be dispatched (#478)
    turnQueued*: bool         ## it is in Loop.turns
    # HTTP/1-only streaming state; the shared flags/callbacks live in `rs`.
    respFraming*: RespFraming ## how the open streaming body is delimited
    respBackedUp*: bool       ## write() reported backpressure, or an onDrain waits
                              ## for wbuf to be empty
    drainQueued*: bool        ## HTTP/1: its onDrain waits in LoopCore.laters
    bodyFed*: int             ## body bytes already delivered to onBody
    bodyUnacked*: int         ## manualAck streaming body: bytes delivered to
                              ## onBody but not yet ackBody'd. Bounds read-ahead
                              ## so an async pull-reader (await req.read) can't
                              ## buffer the whole upload faster than it hashes.
    sslPending*: bool         ## TLS: OpenSSL still holds decrypted plaintext that
                              ## the recv loop stopped consuming (it broke at the
                              ## read-ahead high-water, or under a pinned worker
                              ## that forbids growing rbuf). The socket itself is
                              ## drained, so a level-triggered fd never reports
                              ## readable for those bytes again: the loop owes
                              ## this connection another read once the block
                              ## clears (see eventloop Loop.turns, #366), and it
                              ## is noted here until that read.
    bodyReadPaused*: bool     ## reads paused: bodyUnacked hit the high-water, so
                              ## the socket recv loop stops pulling (kernel holds
                              ## the rest as TCP backpressure) until ackBody drains
                              ## the debt below the low-water. The fd stays armed;
                              ## the loop caps its selector wait while any such
                              ## connection exists so the async consumer still
                              ## drains on the pump (see eventloop bodyPausedConns)
    respContentLength*: int64 ## declared Content-Length of an open rfContentLength
                              ## streamed response (-1 = not length-delimited);
                              ## reconciled against respBodyWritten at finish()
    respBodyWritten*: int64   ## body bytes written so far on that stream (#248)
    ending*: seq[RequestLife] ## requests whose whole response is in wbuf but not
                              ## yet with the kernel, in that order (#430)

  ConnTable* = object
    ## The fd-indexed connection slots of one loop thread, held in fixed-size
    ## blocks so that growing the table never moves a `Connection`.
    ##
    ## That property is the whole point. A `blocking:` worker runs with
    ## `addr conns[fd]` in hand for the length of its handler, and the loop
    ## thread goes on accepting while it does. With one flat `seq[Connection]`
    ## those two facts could not both hold: an accepted fd past the end forces a
    ## realloc, a realloc moves every element, and the worker's pointer dangles
    ## into freed memory. The loop therefore had to refuse the connection
    ## whenever any slot was pinned, which is a silent drop of a perfectly good
    ## connection (#343).
    ##
    ## Blocks remove the conflict. Each block is a `seq[Connection]` sized once,
    ## at creation, and never resized or dropped for the loop's lifetime; only
    ## the outer `blocks` seq grows. A Nim seq is a (length, payload pointer)
    ## header whose elements live in a separately heap-allocated payload, and
    ## growing a `seq[seq[T]]` reallocates just the outer buffer: the inner
    ## headers are byte-copied to a new address and every payload pointer in them
    ## survives untouched. So a `ptr Connection` taken into a block stays valid
    ## across any number of later growths. Verified: with a slot held by
    ## `addr blocks[0][3]`, 40 further `blocks.add` left both that address and
    ## the slot's value (a string field included) identical.
    ##
    ## The flip side is that the outer `blocks` header and payload now move at
    ## arbitrary moments on the loop thread, where the old flat table stayed
    ## put for as long as any slot was pinned. So the table is loop-thread
    ## only in a stricter sense than "never copy it": another thread must not
    ## even read `len` or index it, because growth can free the block list
    ## under that read. Workers get a `ReqSnapshot` value or route through the
    ## outbox, never a live lookup; `conn` asserts the rule in debug builds.
    ##
    ## Loop-thread only, and loop-owned: never copy a ConnTable (that would
    ## deep-copy the payloads and leave every outstanding pointer aimed at the
    ## original), which is what the disabled `=copy` below enforces.
    blocks: seq[seq[Connection]]
    shift: int                ## log2 of the block size, so index -> block is a shift
    mask: int                 ## block size - 1, so index -> offset is an AND

  H3SlotEntry* = object
    ## HTTP/3 connections aren't fd-backed; they live in per-loop slots.
    ## A Request handle encodes slot i as fd = -(i+2); see h3SlotFd/h3SlotOf.
    conn*: RootRef            ## http3.codec.H3Conn; nil = free slot
    gen*: uint32
    pins*: PinSet
                              ## outstanding worker tasks by pin kind. Same
                              ## type as Connection for one code path
    held*: HeldWork           ## what the workers of the connection hold
    holding*: bool            ## at that bound: the client gets no more credit
    bodies*: HeldBodies       ## what its handlers hold
    asyncRunning*: int32      ## as in Connection
    stallSkipped*: bool       ## the last stall sweep found the slot pinned
    closeReq*: bool           ## free deferred until unpinned

  ChunkPool* = object
    ## Loop-owned free-list of raw `fileChunkCap` buffers for streamed file
    ## reads (res.sendFile). A worker fills a borrowed buffer (it never
    ## allocates); the loop copies it into the response and returns it here.
    ## alloc/free stay on the loop thread and buffers are recycled, so a
    ## slow-drained download no longer churns a fresh chunk per read hop through
    ## the per-thread allocator (which is what ballooned RSS under load).
    free*: seq[pointer]       ## available buffers (loop thread only)
    all*: seq[pointer]        ## every buffer created, for teardown

  LoopConfig* = object
    ## Read-only per-loop policy, populated once from `settings` when the loop
    ## starts. Grouped out of LoopCore's mutable/per-tick fields so the static
    ## knobs a Request consults live together. Read from any thread and at any
    ## time (see LoopCore), so never mutated after start.
    maxWsMessage*: int        ## largest inbound WebSocket message (bytes)
    maxWsSendBacklog*: int    ## unsent bytes a WebSocket may have (0 = no limit)
    maxWsReceiveQueue*: int   ## bytes `ws.messages` queues before it pauses reading
    wsPingInterval*: int      ## WebSocket idle before a keepalive ping (0 disables)
    wsPongTimeout*: int       ## after a keepalive ping, seconds to wait for a reply
    wsCompression*: bool      ## negotiate permessage-deflate (only with -d:wsDeflate)
    compress*: bool           ## gzip/brotli eligible responses (needs the flags)
    decompressRequest*: bool  ## decode gzip/br/zstd request bodies into req.body
    maxDecompressedBody*: int ## cap on a decoded request body (decompression bomb)
    creditHold*: int          ## seconds for which a connection's credit may be withheld
                              ## (H2Conn.holdUntil): bodyTimeout, or its default
    maxHandlers*: int         ## async handlers a connection may have running at once
                              ## (maxConcurrentStreams; 0 = no limit)
    trustedProxies*: seq[string]  ## CIDR/IP allowlist; forwarded headers
                                  ## (X-Forwarded-*, RFC 7239) are honored only
                                  ## from a peer in this list (empty = none)
    usesForwarded*: bool          ## of those, RFC 7239's (config.forwardedHeaders)
    onComplete*, onError*: RawClosure   ## config.onComplete and onError, see
                                  ## RawClosure (#430)
    tracksRequests*: bool         ## either is set: requests have a `life`

  AdapterHooks* = object
    ## The proc-pointer vtable an async adapter / the event loop registers on a
    ## LoopCore (all loop-thread only). Grouped so the hand-rolled hooks live in
    ## one place instead of loose fields on LoopCore.
    pumpHook*: proc (): int {.nimcall, gcsafe.}
      ## Registered by an adapter; called once per loop iteration to run
      ## ready async callbacks. Returns a max selector timeout in ms, 0
      ## while more is ready, or -1 for no constraint.
    teardownHook*: proc () {.nimcall, gcsafe.}
      ## Registered by an adapter alongside pumpHook; called once when the loop
      ## thread exits, to release the adapter's thread-local dispatcher (its
      ## selector fd and any lingering futures). Without it, a loop thread that
      ## used async leaks the dispatcher on exit (each server restart leaks one).
    pendingHook*: proc (): bool {.nimcall, gcsafe.}
      ## Registered by an adapter alongside pumpHook: true while a future the
      ## adapter watches (a handler, a `doAsync` body) is still outstanding and
      ## not parked on a wakeup only the loop delivers. A graceful shutdown keeps
      ## pumping until this reads false. Not pumpHook's wake cap: that one also
      ## honours timers the app owns (a detached heartbeat), which must not hold
      ## a drained loop for the full async drain deadline.
    ioFdHook*: proc (): int {.nimcall, gcsafe.}
      ## Registered by an adapter alongside pumpHook: the file descriptor of
      ## this loop thread's dispatcher selector (its kqueue or epoll fd), or -1
      ## if it has none. The loop registers it with its own selector
      ## for Read: a kqueue or epoll fd reads ready while it holds
      ## pending events, so the dispatcher's I/O wakes the loop like any socket
      ## (#419). Unregistered before teardownHook closes the dispatcher.
    ioReadyHook*: proc () {.nimcall, gcsafe.}
      ## Registered with ioFdHook: the loop's selector found the dispatcher's fd
      ## readable, so the pump at the end of this iteration must poll the
      ## dispatcher's I/O even though no timer or callback asks for it.
    bodyCompleteHook*: proc (key: ReqKey): bool {.nimcall, gcsafe.}
      ## Registered by an adapter alongside pumpHook: whether the streaming
      ## body its reader for `key` was fed ended for real (#434). An async
      ## handler resumes after a disconnect has freed the request's own state,
      ## which is when `req.bodyComplete` matters most; the adapter's reader
      ## outlives it, to the end of the handler. False for an unknown key.
    takeUnreadHook*: proc (key: ReqKey, data: var string): bool
                       {.nimcall, gcsafe.}
      ## Registered by an adapter alongside pumpHook: a sink is being registered
      ## (`req.onBody`) for `key`. If the adapter's reader has it and nothing was
      ## read from it yet, drop the reader, move what it queued into `data` and
      ## return true: the sink then gets the whole body (#439).
    kick*: proc (loopPtr: pointer, fd: int32, gen: uint32,
                 stream: uint32, serial: uint32) {.nimcall, gcsafe.}
      ## Flush/resume after a deferred same-thread respond (async
      ## completion). Set by the event loop; safe to call redundantly.
      ## `serial` is the handle's HTTP/1 request serial: a kick from a
      ## finished request's handle must not resume the next one (#407).
    flushHook*: proc (loopPtr: pointer, fd: int32,
                      gen: uint32) {.nimcall, gcsafe.}
      ## Flush a connection's write buffer now. Used by a loop-thread
      ## WebSocket send outside the read path. Set by the event loop.
    flushNowHook*: proc (loopPtr: pointer, fd: int32,
                         gen: uint32) {.nimcall, gcsafe.}
      ## Flush an h1/h2 connection's write buffer now, past any flush hold
      ## (the async pump's included). For a caller about to wait on the drain
      ## (`res.drained()`): the bytes must meet the socket for the wait to mean
      ## anything, and a held flush would cost it a loop iteration per call.
      ## A no-op for an h3 handle (fd < 0). Set by the event loop.
    resumeBodyHook*: proc (loopPtr: pointer, fd: int32, gen: uint32,
                           n: int) {.nimcall, gcsafe.}
      ## HTTP/1 flow-control credit (req.ackBody) for a manualAck streaming
      ## body: subtract `n` consumed bytes from the connection's read-ahead
      ## debt and, if reads were paused at the high-water, resume them. Set by
      ## the event loop; the HTTP/2/3 windows have their own ack paths.
    feedBodyHook*: proc (loopPtr: pointer, fd: int32, gen: uint32)
                         {.nimcall, gcsafe.}
      ## HTTP/1: a sink was registered (req.onBody) with the body still arriving.
      ## Give it what is already buffered, unless the dispatch now running does
      ## so on its return. Set by the event loop.
    wsStreamLookup*: proc (c: pointer, stream: uint32): RootRef
                       {.nimcall, gcsafe.}
      ## Resolve an HTTP/2 (RFC 8441) WebSocket stream's WsConn from a
      ## `WebSocket` handle. Set by the h2 codec; the WebSocket layer cannot
      ## import the h2 codec, so it reaches per-stream state through this.
    wsH3Lookup*: proc (core: pointer, fd: int32, gen: uint32,
                       stream: uint32): RootRef {.nimcall, gcsafe.}
      ## Resolve an HTTP/3 (RFC 9220) WebSocket stream's WsConn. Set by the h3
      ## codec. h3 handles have `fd < 0` (an h3 slot, not a `ptr Connection`),
      ## so this takes the whole handle rather than a connection pointer.

  ServerShared* = object
    ## What a server's threads and the application's share, one per server start
    ## and, like the LoopCores that point here, never freed: `isDraining` may be
    ## asked from any thread at any time, after `close()` too, and `workerStats`.
    stop*: Atomic[int]        ## the stop request, a StopLevel's ord. A plain
                              ## integer: a signal handler stores it
    # The worker pool's gauges. The pool writes them under its lock.
    workers*, busy*, queued*, shed*: Atomic[int]
    quicLoops*: Atomic[int]   ## loops not done with HTTP/3, see leaveQuic
    # Taking the server down, see serverstate.nim.
    closer*: Atomic[int]      ## the thread that does, see claimTeardown
    closed*: Atomic[bool]     ## it is done
    tlsUsers*: Atomic[int]    ## see useTls
    tlsGone*: Atomic[bool]

  WorkerStats* = object
    ## The worker pool at one moment. Each figure is current; taken one after the
    ## other, they need not add up exactly while the pool is at work.
    workers*: int             ## threads in the pool (`workerThreads`)
    busy*: int                ## of those, running a `blocking:` body
    queued*: int              ## bodies waiting for a free worker
    shed*: int                ## bodies refused because `maxBlockingQueue` were
                              ## already waiting, since the server started

  StopLevel* = enum
    slRun,                    ## serving
    slStop,                   ## graceful shutdown asked for, drainDelay first
    slStopNow                 ## the same without drainDelay: a start() that
                              ## failed is taken back

  LaterCall* = object
    ## One that waits its turn (`later`). An object, as generics instantiated
    ## for a bare closure type do not tell its `raises` from another's.
    call*: proc () {.gcsafe, raises: [].}

  LoopCore* = object
    ## The part of an event loop's state that `Request` handles must reach:
    ## connection slots plus per-loop cached strings.
    ##
    ## Shared memory that is never freed. Every handle points here, and handles
    ## are used on other threads: by a `blocking:` body, which may outlive its
    ## loop (one that died, see eventloop.releaseOnAbort), and by the
    ## application at any time, after `close()` too. The first fields are all
    ## that such a thread may read:
    ##  * `threadId`, by every call, to tell whether it is on the loop;
    ##  * `outbox`, to post to (`ws.send`, `res.send`, a file chunk, ...);
    ##  * `config`, by what works from a request snapshot: `req.clientIp`,
    ##    `scheme`, `host`, `isSecure`, and `res.send` when it compresses;
    ##  * `shared`, by `isDraining` and `workerStats`.
    ## They are set before the first handle exists and never change. retireCore
    ## leaves them as they are when the loop exits, with the outbox closed so
    ## that it drops what is posted, and releases everything else. A field that
    ## an off-loop path comes to read belongs up here.
    ##
    ## What stays per loop and server start is this struct and its Outbox, under
    ## 1 KB, plus the strings of `trustedProxies`.
    threadId*: int            ## owning thread; respond() routes on this
    id*: int                  ## the loop's index in its server
    outbox*: ptr Outbox
    config*: LoopConfig       ## read-only per-loop policy derived from settings
    shared*: ptr ServerShared ## the server's own, never freed
    nextRetired: ptr LoopCore ## retireCore's list
    # The fields above outlive the loop; `conns` must stay the first of the rest.
    conns*: ConnTable
    h3slots*: seq[H3SlotEntry]
    firstGen*: uint32         ## the generation a slot starts with. Random, as it
                              ## is part of every ReqKey: a client that could tell
                              ## the whole key would pick stream ids that all meet
                              ## in one slot of the tables of requests (#522)
    altSvc*: string           ## advertised on h1/h2 responses when h3 is on
    dateStr*: string          ## cached RFC 7231 date, refreshed once/second
    serverHeader*: string
    secHeaders*: seq[(string, string)]  ## OWASP baseline injected on responses
                                        ## when settings.securityHeaders is set
                                        ## (loop-thread only, precomputed once)
    nowSec*: int64            ## coarse monotonic seconds, as of the event being
                              ## handled. A timeout that starts now: deadlineIn
    turnEnds*: int64          ## getMonoTime ticks until which the connection the
                              ## loop is busy with may go on, see turnOver
    phaseEnds*: int64         ## see beginTurn
    turnAsked: int64          ## when turnOver last read the clock,
    turnStep, turnSkip: int32 ## for how many units, and how many it has yet to skip
    pass*: uint32             ## counts the passes of the event loop
    wsDue*: seq[RootRef]      ## WebSockets the loop has to look at once no user
                              ## code is on the stack: see wsQueueDue
    wsWaits*: seq[RootRef]    ## WebSockets of any protocol that keep something for a
                              ## while only, checked once a second (wsWaitOver)
    wsIdle*: seq[RootRef]     ## h2/h3 WebSocket streams tracked for idle keepalive
                              ## (WsConn upcast; h1 uses the connection deadline wheel)
    pool*: pointer            ## ptr WorkerPool (untyped to avoid a cycle)
    chunkPool*: ChunkPool     ## recycled sendFile read buffers (loop-owned)
    respHeaders*: Table[ReqKey, ResponseHeaders]
      ## Pending `res.headers` per in-flight request, merged in at send and
      ## dropped once the response is emitted (loop-thread only). Empty for the
      ## common case, so a non-user pays only one failed lookup per response.
    respTrailers*: Table[ReqKey, ResponseHeaders]
      ## Pending `res.trailers` per in-flight streamed response, emitted by
      ## `res.finish` after the body (loop-thread only). Empty for the common
      ## case, so a response that sets no trailers pays only one failed lookup.
    resumes*: seq[(int32, uint32)]
      ## The (fd, gen) of HTTP/2 and HTTP/3 connections whose turn was over before
      ## each stream that may go on had its onDrain called (h2ResumeProducers,
      ## h3ResumeProducers): the loop goes on with them on its next pass
      ## (driveResumes), which does not wait (#478).
    drainKicks*: seq[ReqKey]
      ## Streamed responses that just registered `res.onDrain` (directly or via
      ## `res.drained()`), each owed one loop pass that fires the callback if the
      ## response is already fully drained (request.runDrainKicks, #403). A
      ## drain is otherwise delivered only by an event -- a socket drain, a
      ## WINDOW_UPDATE, an h3 ack -- and a registration made while nothing is
      ## queued has no such event left to come. Loop-thread only; while
      ## non-empty the selector does not wait. fd+generation, so a recycled slot
      ## is skipped. At most one entry per carrier per pass
      ## (RequestState.drainKickQueued).
    drainFires*: uint
      ## Bumped (wrapping) each time the loop thread is about to run a user
      ## drain or teardown callback that a socket flush can fire: an HTTP/1
      ## `res.onDrain`, a WebSocket `onDrain` / `onClose`, an h2 producer's
      ## drain resume, a final onBody(last=true), and finish/abort's detached
      ## drain (`noteDrainFire`). Any of them can complete a Future whose
      ## continuation the adapter only queues, so the loop compares it across
      ## everything that runs after the pump computed its wake cap (the
      ## held-flush release, tick()'s timeout sweeps, the tail h3Drive) and,
      ## when it moved, does not sleep on that cap (#421). The HTTP/3
      ## backend's fire sites (stream close, connection free, stream-writable
      ## drain, ended-response drain, h3 WebSocket onDrain, request-body
      ## delivery) count too, for the tail h3Drive. Loop-thread only.
    callDepth*: int           ## of `nested`
    laters*: seq[LaterCall]
    nextPass*: seq[LaterCall]
      ## Calls into the application left for the next pass of the loop, which does
      ## not wait (`runNextPass`): callbacks that would otherwise go on for ever.
    slowPass*: seq[LaterCall]
    slowKicks*: seq[ReqKey]
      ## Of these two one each at a time, every `slowNs` (`runSlow`): over HTTP/1 a
      ## client that closed its side may read on, or may be gone for good.
    slowAt*: int64            ## when they are due, in ticks
    inSlow*: bool
    inLaters*: bool
    clientLefts*: HashSet[ReqKey]
      ## Requests whose client went away before the response was complete, the
      ## last `clientLeftCap` of them (`clientLeftOrder`, oldest first). Once a
      ## request's state is freed this is all that tells that case from an
      ## answered request, whose dropped `req.blocking` work must be reported
      ## (#433), and that tells a producer to stop (#479): so it has room for all
      ## the clients that may leave a loop together. Written only on such a
      ## teardown, so an ordinary request never touches it. An entry pushed out
      ## reads as answered: reported too often rather than not at all.
    clientLeftOrder*: Deque[ReqKey]
    running: seq[tuple[key: ReqKey, kept: KeptEntry]]
      ## The requests whose handler, or body sink, is on the stack, with what is left
      ## of those that ended meanwhile. Most HTTP/2 and HTTP/3 requests do: they are
      ## answered from inside their handler. So these stay out of `kept` (#478).
    runningKept: int          ## how many of `running` have such an entry
    awaited: Table[ReqKey, int]
      ## Those whose async handler is suspended, with the number of such futures.
      ## Message tasks of a WebSocket count with its handler.
    bodiesHeld*: int          ## entries in the HeldBodies of all connections
    unheld*: seq[(int32, uint32)]
      ## The (fd, gen) of connections that are no longer at maxHandlers, or over what
      ## HeldBodies allows, for driveUnheld. While non-empty the selector does not wait.
    kept*: Table[ReqKey, KeptEntry]
      ## What is left of requests that ended before their async handler: see `keep`.
    keptAnswered*, keptLeft*: int
      ## Bytes of `kept` that count towards keptAnsweredMax and keptLeftMax.
    events*: seq[RequestLife]
      ## Requests that are over (or whose client is, for `onDisconnect`), and the
      ## onClose of WebSockets that are (`afterPass`), for the loop to report at the
      ## end of its pass (eventloop.runEvents): a hook is never called from inside
      ## the code that ended the request, which may itself be a handler's `res.send`
      ## (#430).
      ## While non-empty the selector does not wait.
    # Async-adapter integration (see adapters/). All loop-thread only.
    loopPtr*: pointer         ## the owning Loop, for kick
    hooks*: AdapterHooks      ## adapter/event-loop proc-pointer vtable (below)
    streamRouteRaw*: RawClosure
      ## Opt-in inbound-streaming predicate (see StreamRouteCb), stored as a
      ## raw closure (see RawClosure) so it doesn't refcount across loop
      ## threads. `prc == nil` unless the server was started with streaming
      ## routes; the loop only consults it when set, so the buffered path pays
      ## nothing.
    pendingBlockingResults*: int
      ## Async `req.blocking` tasks dispatched but whose `omBlockingDone` the loop
      ## has not processed yet (loop-thread only). The graceful drain waits for
      ## this to reach 0 so a worker's completion always runs `onDone` (completing
      ## the awaiting future) before the loop exits -- otherwise a shutdown that
      ## races the worker would orphan the future + its suspended continuation
      ## (the response releases the connection pin one message before
      ## `omBlockingDone`, so the connection count alone can hit 0 too early).

  LoopHandle* = object
    ## One of a server's event loops. A plain value: copy it, keep it, use it from
    ## any thread at any time, after the server has closed too. From `req.loop`,
    ## `ws.loop`, `currentLoop()`, the server's `loops`, or a loop hook. See
    ## loops.nim.
    core*: ptr LoopCore       ## internal

# --- the connection table ---------------------------------------------------
#
# A growth-stable, fd-indexed slot table. See the ConnTable docstring for why it
# is segmented. These are the only ways in, and deliberately there is no
# value-returning `[]`: a slot is always reached as a `ptr Connection`, so the
# one way to hold onto one is the way that stays valid across growth.

const connBlockDefault* = 1024
  ## Slots per block, and so the initial table size: large enough that a server
  ## under normal fd pressure never grows the table at all, small enough that a
  ## loop thread's table costs well under a megabyte (712 B per Connection, so
  ## ~712 KiB a block). Rounded up to a power of two by `initConnTable`.
  ## Overridable at compile time with `-d:vortexConnBlock=N` (N >= 1): internal,
  ## and only the growth test has a reason to shrink it.

const connBlockConfigured {.intdefine: "vortexConnBlock".} = connBlockDefault
static: doAssert connBlockConfigured >= 1, "-d:vortexConnBlock must be >= 1"

proc `=copy`*(dst: var ConnTable, src: ConnTable) {.error:
  "a ConnTable is loop-owned and must never be copied: copying it would " &
  "duplicate the slot payloads and leave every ptr Connection a worker holds " &
  "pointing at the original".}

proc initConnTable*(blockSize = connBlockConfigured): ConnTable =
  ## One block of `blockSize` slots, ready for the usual fd range. `blockSize` is
  ## rounded up to a power of two so the index split is a shift plus an AND.
  var size = 1
  var shift = 0
  while size < blockSize:
    size = size shl 1
    inc shift
  result.shift = shift
  result.mask = size - 1
  result.blocks = @[newSeq[Connection](size)]

func len*(t: ConnTable): int {.inline.} =
  ## Number of slots, i.e. one past the highest fd the table can index.
  t.blocks.len shl t.shift

func blockSize*(t: ConnTable): int {.inline.} = t.mask + 1

proc at*(t: var ConnTable, i: int): ptr Connection {.inline.} =
  ## The slot for fd `i`. The pointer stays valid for the table's lifetime: the
  ## block it points into is never resized, moved or freed.
  addr t.blocks[i shr t.shift][i and t.mask]

proc grow*(t: var ConnTable, fd: int) =
  ## Append whole blocks until `fd` is a valid index. Existing blocks are left
  ## exactly where they are, so this is safe to call while workers hold pointers
  ## into them, which is the entire reason the table is shaped this way. There is
  ## no ceiling: `fd` is a file descriptor, so the fd rlimit already bounds the
  ## table, and the accept path backs off on EMFILE/ENFILE rather than coming
  ## here with an unbounded index.
  while fd >= t.len:
    t.blocks.add newSeq[Connection](t.mask + 1)

iterator slots*(t: var ConnTable): ptr Connection =
  ## Every slot in fd order, free ones included (the scans filter on `state`).
  ## Replaces `for i in 0 ..< conns.len: addr conns[i]`.
  for b in 0 ..< t.blocks.len:
    for i in 0 ..< t.blocks[b].len:
      yield addr t.blocks[b][i]

proc hasStreamRoute*(core: ptr LoopCore): bool {.inline.} =
  ## True when a streaming predicate is configured (see streamRouteRaw).
  core.streamRouteRaw.prc != nil

func h3SlotFd*(slot: int): int32 {.inline.} =
  ## Encode h3 slot index `slot` as a Request-handle fd: a negative fd tags an
  ## h3 slot (not a socket); the -2 offset keeps -1 free as the conventional
  ## invalid-fd sentinel (e.g. "no HTTP/3" udpFd), so slot 0 encodes as -2.
  int32(-(slot + 2))

func h3SlotOf*(fd: int32): int {.inline.} =
  ## Decode a negative h3 Request-handle fd back to its slot index (inverse of
  ## h3SlotFd). Callers must bounds/gen-check the slot; only valid for fd < 0.
  int(-fd) - 2

proc isDraining*(shared: ptr ServerShared): bool {.inline.} =
  ## Any thread. False for a server that was never started.
  shared != nil and shared.stop.load(moAcquire) != ord(slRun)

proc workerStats*(shared: ptr ServerShared): WorkerStats =
  ## Any thread, any time. All 0 for a server that was never started.
  if shared == nil: return
  WorkerStats(workers: shared.workers.load(moRelaxed),
              busy: shared.busy.load(moRelaxed),
              queued: shared.queued.load(moRelaxed),
              shed: shared.shed.load(moRelaxed))

template noteDrainFire*(core: ptr LoopCore) =
  ## A user drain or teardown callback is about to run (LoopCore.drainFires,
  ## #421). Unsigned, so it wraps rather than overflows.
  inc core.drainFires

# The outbox's wakeup descriptor is vortex's own (#418): an eventfd on Linux, a
# non-blocking pipe elsewhere. It used to be a std/selectors SelectEvent, but
# `trigger` raises (and allocates the exception) on a failed write, which a
# signal handler must not do, and its descriptors are private, so reaching them
# meant mirroring a layout std/selectors does not promise. Owning the descriptor,
# the worker push and the stop fan-out wake the loop with the same bare write()
# (wakeLoopFd), and the loop registers the read end as a plain handle and
# empties it itself (drainWake).
when defined(linux):
  var EFD_NONBLOCK {.importc, header: "<sys/eventfd.h>".}: cint
  var EFD_CLOEXEC {.importc, header: "<sys/eventfd.h>".}: cint
  proc eventfd(initval: cuint, flags: cint): cint
    {.importc, header: "<sys/eventfd.h>".}

proc newOutbox*(): ptr Outbox =
  ## Raises OSError when the kernel refuses the wakeup descriptor (descriptor
  ## exhaustion); nothing stays allocated then.
  var r, w: cint
  when defined(linux):
    # An eventfd counter: a write adds to it, one 8-byte read returns it and
    # resets it to 0, and it reads ready (level-triggered) while non-zero.
    r = eventfd(0, EFD_NONBLOCK or EFD_CLOEXEC)
    if r < 0: raiseOSError(osLastError(), "outbox wakeup eventfd")
    w = r
  else:
    var fds: array[2, cint]
    if posix.pipe(fds) != 0: raiseOSError(osLastError(), "outbox wakeup pipe")
    r = fds[0]
    w = fds[1]
    for fd in fds:
      # Both ends non-blocking: a write to a full pipe must fail (it already
      # holds a pending wakeup) rather than block a worker or a signal handler,
      # and drainWake reads until the pipe is empty. Close-on-exec so a child
      # process does not inherit a loop's wakeup.
      discard posix.fcntl(fd, posix.F_SETFL,
        posix.fcntl(fd, posix.F_GETFL) or posix.O_NONBLOCK)
      discard posix.fcntl(fd, posix.F_SETFD, posix.FD_CLOEXEC)
  result = createShared(Outbox)
  initLock result.lock
  result.wakeRead = r
  result.wakeWrite = w

proc sealOutbox*(ob: ptr Outbox): seq[OutMsg] =
  ## Drop everything pushed from now on, and hand over what is queued. Loop thread
  ## only, like the drain it is the last of.
  acquire ob.lock
  ob.closed = true
  swap(result, ob.msgs)
  reset ob.wsQueued
  reset ob.wsTaken
  reset ob.wsBacklog
  release ob.lock
  reset ob.wsApplied

proc closeOutbox*(ob: ptr Outbox) =
  ## Drop what is queued and everything pushed from now on. Idempotent.
  for m in sealOutbox(ob):
    if m.kind == omTask: cast[TaskRun](m.buf)(m.user, run = false)

proc closeOutboxFds*(ob: ptr Outbox) =
  ## Close a closed outbox's wakeup descriptor. Only after the loop has exited and
  ## the server's shutdown record is unregistered (so no stop fan-out can still
  ## be writing to it). The Outbox itself stays: see LoopCore.
  while ob.waking.load(moAcquire) > 0: cpuRelax()   # a push past its append
  discard posix.close(ob.wakeRead)
  if ob.wakeWrite != ob.wakeRead: discard posix.close(ob.wakeWrite)

proc freeOutbox*(ob: ptr Outbox) =
  ## Free an outbox no loop thread ever ran with (a failed start), so that no
  ## handle can reach.
  closeOutboxFds ob
  deinitLock ob.lock
  ob.msgs = @[]
  deallocShared ob

proc wakeLoopFd*(fd: cint) {.raises: [], gcsafe.} =
  ## Wake the loop whose outbox's `wakeWrite` is `fd`. Async-signal-safe: one
  ## write(), errno restored for the interrupted code. A failed write loses
  ## nothing: a full pipe (EAGAIN) already holds a wakeup the loop has not
  ## consumed, and an eventfd write fails only on a counter overflow no run
  ## reaches. 8 bytes is what an eventfd write must be; a pipe takes it whole or
  ## not at all (it is under PIPE_BUF).
  if fd < 0: return
  let saved = posix.errno
  var data: uint64 = 1
  discard posix.write(fd, addr data, sizeof(data))
  posix.errno = saved

proc drainWake*(ob: ptr Outbox) {.raises: [], gcsafe.} =
  ## Consume every pending wakeup (loop thread), so the level-triggered
  ## registration stops reading ready. Call BEFORE `drain`: a push between the
  ## two then lands in that drain (its wakeup is spurious, harmless), and one
  ## after it finds the queue empty and wakes again. Emptying the descriptor
  ## after the queue instead could swallow the wakeup of a push the queue
  ## drain missed, and the loop would sleep holding its message.
  when defined(linux):
    var v: uint64
    discard posix.read(ob.wakeRead, addr v, sizeof(v))   # resets the counter
  else:
    var buf: array[256, byte]
    while posix.read(ob.wakeRead, addr buf[0], buf.len) == buf.len:
      discard     # a short read, or -1 with EAGAIN, means the pipe is empty

proc append(ob: ptr Outbox, msg: sink OutMsg) {.inline.} =
  ## The end of a push: queue `msg`, release the lock the caller took, and wake the
  ## loop if the queue was empty (see tryPush).
  let wasEmpty = ob.msgs.len == 0
  if wasEmpty: discard ob.waking.fetchAdd(1, moRelaxed)
  ob.msgs.add msg
  release ob.lock
  if wasEmpty:
    wakeLoopFd(ob.wakeWrite)
    discard ob.waking.fetchSub(1, moRelease)

proc tryPush*(ob: ptr Outbox, msg: sink OutMsg): bool =
  ## Queue a message for the owning loop, waking it only on the empty ->
  ## non-empty transition (#338): a worker streaming frames used to pay a wakeup
  ## write() per message and the loop woke for one-message batches. Coalescing is
  ## safe because `drain` empties the queue in one swap under the same lock:
  ##  * A push that finds the queue non-empty is covered by the trigger of the
  ##    push that made it non-empty. That trigger is either still pending (the
  ##    loop has not drained yet, and the drain takes this message too) or was
  ##    already consumed -- in which case the loop's drain runs after it, again
  ##    taking this message, since both the append and the drain hold the lock.
  ##  * A push that finds it empty always triggers, so the queue can never go
  ##    from empty to non-empty without a wakeup. The trigger is issued outside
  ##    the lock, so a thread descheduled between the two can delay a wakeup, but
  ##    never drop it: it always runs, and the next drain takes everything.
  ##  * The loop never sleeps holding messages: after `drain` the queue is empty,
  ##    so the next push is a transition and triggers.
  ##
  ## Safe at any time, after the server has closed as well: a closed outbox drops
  ## the message (see LoopCore), and the result is false.
  acquire ob.lock
  if ob.closed:
    release ob.lock
    return false
  ob.append(msg)
  true

proc pushWsFrame*(ob: ptr Outbox, msg: sink OutMsg, limit: int) =
  ## tryPush for a WebSocket frame (omWs), counted against `limit` (0 = none): the
  ## frame that would take the WebSocket past it is dropped, with all later ones,
  ## and the loop is told to close the WebSocket.
  let key: WsKey = (msg.fd, msg.gen, msg.stream)
  let size = msg.data.len
  acquire ob.lock
  let ahead = ob.wsTaken.getOrDefault(key).bytes +
              ob.wsBacklog.getOrDefault(key).bytes
  if ob.closed:
    release ob.lock
    return
  var over = false
  ob.wsQueued.withValue(key, t):
    if t.over:
      release ob.lock
      return
    over = limit > 0 and size > limit - ahead - t.bytes
    if over: t.over = true
    else: t.bytes += size
  do:
    over = limit > 0 and size > limit - ahead
    ob.wsQueued[key] = WsTally(bytes: (if over: 0 else: size), over: over)
  if over:
    ob.append(OutMsg(kind: omWsOverflow, fd: key[0], gen: key[1], stream: key[2]))
  else: ob.append(msg)

proc push*(ob: ptr Outbox, msg: sink OutMsg) =
  ## tryPush for a message whose fate the sender does not follow.
  discard ob.tryPush(msg)

var retiredCores: Atomic[ptr LoopCore]
  ## Every retired LoopCore. Nothing reads the list; it keeps them reachable, so a
  ## leak checker reports real leaks only.

proc retireCore*(core: ptr LoopCore) =
  ## The loop has exited: close its outbox and release what its LoopCore owns,
  ## except for the part other threads read (see LoopCore), which is not even
  ## written to. Workers may still be on tasks of the loop's. The loop thread
  ## itself must call this, ahead of its last collection: the fields hold refs
  ## that were made on it.
  closeOutbox core.outbox
  # Taken out rather than destroyed in place, so that the fields read as empty
  # should the kernel hand this thread's id to a later one: that thread passes
  # for the loop's, and finds no connection.
  const kept = offsetOf(LoopCore, conns)
  let owned = cast[pointer](cast[int](core) + kept)
  var rest: LoopCore
  copyMem(cast[pointer](cast[int](addr rest) + kept), owned,
          sizeof(LoopCore) - kept)
  zeroMem(owned, sizeof(LoopCore) - kept)
  try: {.cast(gcsafe).}: `=destroy`(rest)
  except Exception: discard        # of something a callback captured, on a loop that
                                   # an exception ended: it was not all called
  wasMoved(rest)
  var head = retiredCores.load(moRelaxed)
  while true:
    core.nextRetired = head
    if retiredCores.compareExchangeWeak(head, core, moRelease, moRelaxed): break

proc drain*(ob: ptr Outbox, into: var seq[OutMsg]) =
  ## Swap out all pending messages; `into` should be empty. Must take ALL of them
  ## (never a partial batch) -- push's wakeup coalescing above relies on the queue
  ## being empty when this returns.
  acquire ob.lock
  swap(into, ob.msgs)
  if ob.wsQueued.len > 0: swap(ob.wsTaken, ob.wsQueued)
  release ob.lock

proc noteApplying*(ob: ptr Outbox, msg: OutMsg) =
  ## The loop is about to take over this WebSocket frame of its last `drain`: from
  ## here its own count has it. Loop thread only.
  ob.wsApplied.mgetOrPut((msg.fd, msg.gen, msg.stream), 0) += msg.data.len

proc noteApplied*(ob: ptr Outbox) =
  ## The loop is through with the messages of its last `drain`: their WebSocket
  ## frames are on the wire or in the backlogs it published. Loop thread only.
  if ob.wsTaken.len == 0: return      # only this thread writes it
  ob.wsApplied.clear()
  acquire ob.lock
  ob.wsTaken.clear()
  release ob.lock

proc wsUnsettled*(ob: ptr Outbox, key: WsKey): bool {.inline.} =
  ## Has the loop taken over frames of this WebSocket since it last published its
  ## backlog? Loop thread only.
  ob != nil and ob.wsApplied.len > 0 and key in ob.wsApplied   # nil: a unit test's

proc noteWsBacklog*(ob: ptr Outbox, key: WsKey, bytes: int): bool =
  ## Publish what a WebSocket has unsent on its loop. The frames taken over so far
  ## are part of that, or gone out: they stop counting as taken in the same step,
  ## so that no other thread sees them twice or not at all. True if nothing is left
  ## of what another thread was told of (wsQueuedBytes). Loop thread only.
  var applied: int
  discard ob.wsApplied.pop(key, applied)
  acquire ob.lock
  if not ob.closed:
    var told = ob.wsBacklog.getOrDefault(key).told
    if applied > 0:
      ob.wsTaken.withValue(key, t):
        t.bytes -= applied
        if t.told and t.bytes <= 0:
          told = true
          t.told = false
    if bytes > 0: ob.wsBacklog[key] = WsTally(bytes: bytes, told: told)
    else:
      ob.wsBacklog.del key
      result = told
  release ob.lock

proc wsQueuedBytes*(ob: ptr Outbox, key: WsKey, onLoop: bool): int =
  ## Bytes queued for a WebSocket and not sent; without what the loop itself holds
  ## when `onLoop`, whose own count is exact. Any thread, any time.
  var told = onLoop
  template count(table: Table[WsKey, WsTally]) =
    table.withValue(key, t):
      result += t.bytes
      if not told and t.bytes > 0:
        t.told = true
        told = true
  acquire ob.lock
  count ob.wsQueued               # the last to leave first
  count ob.wsTaken
  if not onLoop: count ob.wsBacklog
  release ob.lock
  if onLoop: result -= ob.wsApplied.getOrDefault(key)

func bodilessStatus*(code: int): bool {.inline.} =
  ## RFC 9110 8.6: 1xx, 204, and 304 responses carry no representation, so
  ## they must not advertise Content-Length (or Content-Type). Distinct from
  ## HEAD, which keeps the Content-Length a GET would have sent.
  code in 100 .. 199 or code == 204 or code == 304

proc addU32(s: var string, v: uint32) =
  s.add char(uint8(v))
  s.add char(uint8(v shr 8))
  s.add char(uint8(v shr 16))
  s.add char(uint8(v shr 24))

proc getU32(s: string, pos: int): uint32 =
  uint32(uint8(s[pos])) or (uint32(uint8(s[pos+1])) shl 8) or
  (uint32(uint8(s[pos+2])) shl 16) or (uint32(uint8(s[pos+3])) shl 24)

proc packResponse*(contentType: string,
                   headers: openArray[(string, string)],
                   body: openArray[char]): string =
  ## Protocol-neutral response payload for OutMsg.data.
  result = newStringOfCap(32 + contentType.len + body.len)
  result.addU32 uint32(contentType.len)
  result.add contentType
  result.addU32 uint32(headers.len)
  for (n, v) in headers:
    result.addU32 uint32(n.len)
    result.add n
    result.addU32 uint32(v.len)
    result.add v
  let old = result.len
  if body.len > 0:
    result.setLen(old + body.len)
    copyMem(addr result[old], unsafeAddr body[0], body.len)

proc unpackResponse*(data: string):
    tuple[contentType: string, headers: seq[(string, string)],
          bodyStart: int] =
  var pos = 0
  let ctLen = int(getU32(data, pos)); pos += 4
  result.contentType = data.substr(pos, pos + ctLen - 1); pos += ctLen
  let n = int(getU32(data, pos)); pos += 4
  for i in 0 ..< n:
    let nl = int(getU32(data, pos)); pos += 4
    let name = data.substr(pos, pos + nl - 1); pos += nl
    let vl = int(getU32(data, pos)); pos += 4
    let val = data.substr(pos, pos + vl - 1); pos += vl
    result.headers.add (name, val)
  result.bodyStart = pos

proc setSlice(dst: var string, src: string, start, n: int) {.inline.} =
  ## Overwrite `dst` with src[start ..< start+n], reusing dst's existing buffer
  ## (no allocation once it is large enough).
  dst.setLen(n)
  if n > 0: copyMem(addr dst[0], unsafeAddr src[start], n)

proc unpackResponseInto*(data: string, contentType: var string,
                         headers: var seq[(string, string)]): int =
  ## Decode a packed response (see packResponse) into caller-owned, reusable
  ## buffers instead of freshly-allocated strings + seq, and return bodyStart.
  ## The loop drains many worker responses per wakeup; reusing one `contentType`
  ## string and one `headers` seq (whose slot strings are overwritten in place)
  ## makes that path allocation-free after warmup -- the former unpackResponse
  ## allocated the seq plus a substr per header name and value every time. The
  ## buffers are only valid until the next call, which is fine: the loop copies
  ## them into the write buffer / header block before draining the next message.
  ## Loop-thread only.
  var pos = 0
  let ctLen = int(getU32(data, pos)); pos += 4
  contentType.setSlice(data, pos, ctLen); pos += ctLen
  let n = int(getU32(data, pos)); pos += 4
  headers.setLen(n)                 # keeps the seq buffer + surviving slot strings
  for i in 0 ..< n:
    let nl = int(getU32(data, pos)); pos += 4
    headers[i][0].setSlice(data, pos, nl); pos += nl
    let vl = int(getU32(data, pos)); pos += 4
    headers[i][1].setSlice(data, pos, vl); pos += vl
  result = pos

var pinThreadId {.threadvar.}: int

proc onOwnLoopThread(core: ptr LoopCore): bool {.inline.} =
  ## Same cached-getThreadId pattern as request.currentThreadId (a syscall on
  ## Linux; caching matters on per-chunk paths).
  if pinThreadId == 0: pinThreadId = getThreadId()
  pinThreadId == core.threadId

const clientLeftCap* = 16 * 1024          ## LoopCore.clientLefts: 1 MiB a loop

proc noteClientLeft*(core: ptr LoopCore, key: ReqKey) =
  ## The request `key` ends with its response incomplete (loop thread; called by
  ## each codec's teardown before it frees the request's state).
  if core.clientLefts.containsOrIncl(key): return
  core.clientLeftOrder.addLast key
  if core.clientLeftOrder.len > clientLeftCap:
    core.clientLefts.excl core.clientLeftOrder.popFirst()

func reqKey*(fd: int32, gen: uint32, stream: uint32,
             serial: uint32): ReqKey {.inline.} =
  ## The ReqKey for a handle's words: the serial counts only for an HTTP/1
  ## handle (fd >= 0, stream 0); h2/h3 keys carry 0 there, so their entries
  ## match by stream id alone as before (#407).
  (fd, gen, stream, (if fd >= 0 and stream == 0: serial else: 0'u32))

proc conn*(core: ptr LoopCore, fd: int32, gen: uint32): ptr Connection =
  ## Resolve a (fd, gen) handle; nil if the connection is gone. Loop-thread
  ## only: the table's block list reallocates on growth (see `ConnTable`), so
  ## an off-thread read of it races a free. Every off-thread entry point checks
  ## the thread or reads a snapshot before getting here; this is the backstop.
  assert core.onOwnLoopThread(),
    "conn() resolves the loop-owned connection table and is loop-thread only (#343)"
  if fd < 0 or int(fd) >= core.conns.len: return nil
  result = core.conns.at(int(fd))
  if result.gen != gen or result.state == csFree: return nil

# --- the clock --------------------------------------------------------------

when defined(linux):
  const clockMonotonicCoarse = posix.ClockId(6)
    ## CLOCK_MONOTONIC_COARSE (Linux 2.6.32+, stable kernel ABI value 6): a
    ## cheaper, vDSO-served monotonic clock. Only whole seconds are needed, so
    ## its coarser (~jiffy) resolution is irrelevant; this avoids the finer
    ## CLOCK_MONOTONIC read getMonoTime() does. Hardcoding the value (vs importing
    ## the C macro) keeps it independent of feature-test macros. Falls back to
    ## getMonoTime if the call ever fails.
  proc monoSec*(): int64 {.inline.} =
    var ts: posix.Timespec
    if posix.clock_gettime(clockMonotonicCoarse, ts) == 0:
      return int64(clong(ts.tv_sec))
    getMonoTime().ticks div 1_000_000_000
else:
  proc monoSec*(): int64 {.inline.} =
    getMonoTime().ticks div 1_000_000_000

const
  turnNs = 2_000_000
    ## How long one connection may keep the loop thread busy before the others get
    ## their turn: enough for a few megabytes of a plain upload, so that taking
    ## turns costs a busy connection next to nothing.
  phaseNs = 10_000_000
    ## How long the connections of one phase of a pass (those the selector
    ## reported, those that wait in `turns`, ...) may take such turns.
  lateTurnNs = 250_000
    ## The turn of the rest of them, so that very many busy ones add up to little.

proc startTurn(core: ptr LoopCore, now: int64) {.inline.} =
  core.turnEnds = now + (if now < core.phaseEnds: turnNs else: lateTurnNs)
  core.turnAsked = now
  core.turnStep = 1
  core.turnSkip = 0

proc beginPhase*(core: ptr LoopCore) =
  ## The first turn begins with it.
  let now = getMonoTime().ticks
  core.phaseEnds = now + phaseNs
  core.startTurn(now)

proc beginTurn*(core: ptr LoopCore) =
  ## The loop turns to the next connection: from now on `turnOver` tells when that
  ## has had its share.
  core.startTurn(getMonoTime().ticks)

proc phaseOver*(core: ptr LoopCore): bool =
  getMonoTime().ticks >= core.phaseEnds

const
  quickNs = 100_000
    ## Units that take less than this together are quick, see turnOver.
  quickUnits = 8
    ## Most of them that go by between two looks at the clock.

proc askClock(core: ptr LoopCore): bool =
  let now = getMonoTime().ticks
  core.turnStep = if now - core.turnAsked < quickNs: min(2 * core.turnStep, quickUnits)
                  else: 1
  core.turnSkip = core.turnStep - 1
  core.turnAsked = now
  result = now >= core.turnEnds
  if result: core.turnSkip = 0         # and still over when asked again

proc turnOver*(core: ptr LoopCore): bool {.inline.} =
  ## Has the connection the loop is busy with had its share of this pass? Asked
  ## after each unit of a client's work (a read, a frame, a message, a request)
  ## wherever one client can bring any number of them: what is left then waits for
  ## the next turn, and the loop's other connections get theirs (#478). Measured
  ## in time, as nothing else tells what a unit costs: a message of 1 KB may
  ## inflate to a megabyte.
  ##
  ## Asked after a unit, never before, so that each turn gets something done. The
  ## event loop sets the end (eventloop.beginTurn). Code that runs outside a turn
  ## finds an old one, does a few units at most and leaves the rest to the loop.
  ##
  ## A look at the clock costs up to half of what a small WebSocket message does. So
  ## while units are quick only every second, fourth and then eighth one takes it
  ## (#478): a turn can run over by seven slow units that follow on quick ones, and
  ## by one where all of them are slow.
  if core.turnSkip > 0:
    dec core.turnSkip
    return false
  core.askClock

func satAdd*(a, b: int): int {.inline.} =
  ## a + b for non-negative operands, high(int) instead of an OverflowDefect: a
  ## configured limit of high(int) is a valid "no limit".
  if a > high(int) - b: high(int) else: a + b

proc deadlineIn*(secs: int): int64 {.inline.} =
  ## The LoopCore.nowSec at which a timeout of `secs` seconds that starts now is
  ## over. Every deadline comes from here. The clock counts whole seconds, and the
  ## current one has partly gone by, so one is added: a timeout is never early, and
  ## up to about two seconds late. Read afresh, as `nowSec` may be older than the
  ## handler that ran since. (One that is kept as its start, `at`, is over once
  ## `nowSec - at > secs`, for the same reason.)
  satAdd(satAdd(int(monoSec()), secs), 1)

# --- typed pin accounting ---------------------------------------------------

func total*(ps: PinSet): int32 {.inline.} =
  ## Sum across every pin kind (the loop that used to be repeated per carrier).
  for k in PinKind: result += ps.counts[k]

func `[]`*(ps: PinSet, k: PinKind): int32 {.inline.} = ps.counts[k]
proc inc*(ps: var PinSet, k: PinKind) {.inline.} = inc ps.counts[k]
proc dec*(ps: var PinSet, k: PinKind) {.inline.} = dec ps.counts[k]
proc reset*(ps: var PinSet) {.inline.} =
  for k in PinKind: ps.counts[k] = 0

func totalPins*(c: Connection): int32 {.inline.} =
  ## Any outstanding worker task: the slot must not recycle and the loop must
  ## not touch the carrier's ORC-counted protocol refs. Replaces every former
  ## `pinned > 0` gate. Table growth is no longer one of the things a pin has to
  ## hold off: a ConnTable grows by appending a block, which moves nothing (#343).
  c.pins.total

func totalPins*(c: ptr Connection): int32 {.inline.} = totalPins(c[])

func totalPins*(s: H3SlotEntry): int32 {.inline.} = s.pins.total

func totalPins*(s: ptr H3SlotEntry): int32 {.inline.} = totalPins(s[])

func taskPins*(c: Connection | H3SlotEntry | ptr H3SlotEntry): int32 =
  ## Pins of `blocking:` work.
  c.pins[pkBlocking] + c.pins[pkAwait] + c.pins[pkWsBlocking]

func full*(h: HeldWork, tasks: int32): bool =
  h.bytes >= h.maxBytes or (h.maxTasks > 0 and tasks >= h.maxTasks)

func inputPausePins*(c: Connection): int32 =
  ## Pins that pause input processing, 0 while input may run. Never pkFileChunk:
  ## those workers only read a file.
  ##
  ## HTTP/1 pauses for any other: the request is a slice of rbuf, and the next one
  ## has to wait for its response anyway. An HTTP/2 worker reads the snapshot
  ## taken for it, never the stream table or rbuf, so the other streams go on
  ## (#430). There the pause is only the bound on what one client can have the
  ## server hold for it (HeldWork): bodies waiting for a worker, and, since a client
  ## can reset a stream and open another, tasks.
  result = c.taskPins
  if c.h2 != nil and not c.h2Held.full(result): result = 0

func inputPausePins*(c: ptr Connection): int32 {.inline.} = inputPausePins(c[])

func readsHeld*(c: ptr Connection): bool {.inline.} =
  ## A full receive buffer cannot be drained now: because of a worker, or, on
  ## HTTP/1, as the request in it is not answered yet or the next ones have to
  ## wait. What the client goes on sending stays in the kernel.
  if c.h2 != nil: c.inputPausePins > 0
  else: c.totalPins > 0 or (c.ws == nil and (c.awaitingResponse or c.pipeHeld))

proc hold*(h: var HeldWork, stream: uint32, bytes: int) =
  ## An empty body too: `drop` takes one entry per task, and must not take that of
  ## another task of the stream.
  h.bodies.add (stream, bytes)
  h.bytes += bytes

proc drop*(h: var HeldWork, stream: uint32) =
  for i, (sid, bytes) in h.bodies:
    if sid == stream:
      h.bytes -= bytes
      h.bodies.del i
      return

# --- header fields held for a multiplexed connection -------------------------
#
# maxHeaderSize bounds one request. A client that has a large field in the HPACK or
# QPACK table names it with a byte or two, so 256 open streams of maxHeaderSize each
# took it 10 KB to send. What one connection has decoded and not let go of is
# therefore bounded as well (#569).

func headsMax*(maxHeaderSize, maxStreams: int): int =
  ## Room for 12 KiB on each stream a client may have open, so a browser or a proxy
  ## with 8 KB of cookies in every request does not come near. 0 streams, which is no
  ## limit, count as the default. A few requests of maxHeaderSize always fit.
  ## Either setting may be high(int).
  let streams = if maxStreams > 0: maxStreams else: 256
  max(12 * 1024 * min(streams, high(int) div (12 * 1024)),
      8 * min(maxHeaderSize, high(int) div 8))

func headCost*(fields, listSize, cookies: int): int {.inline.} =
  ## What so many fields take in memory, roughly: 96 bytes each beside their text.
  ## `listSize` is their size by RFC 9113 6.5.2, which counts 32: two strings take
  ## more, up to 2.6 times that size for short ones. `cookies` of them are for
  ## joinCookies, and are counted as it leaves them.
  result = listSize + (96 - 32) * fields
  if cookies > 1: result -= (cookies - 1) * ("cookie".len + 96 - "; ".len)

func pinKindOf*(r: PinRelease): PinKind =
  ## The pin kind a non-prNone release names. Callers gate on prNone first.
  case r
  of prBlocking: pkBlocking
  of prAwait: pkAwait
  of prFileChunk: pkFileChunk
  of prWsBlocking: pkWsBlocking
  of prNone: raiseAssert "prNone names no pin kind"

proc acquirePin*(core: ptr LoopCore, c: ptr Connection, k: PinKind) {.inline.} =
  ## Pin `c` for one worker task of kind `k`. Loop thread only, by API
  ## contract; the doAssert turns the (unsupported) cross-thread acquisition --
  ## e.g. res.sendFile called from inside a `blocking:` body, a non-atomic
  ## int32 inc racing the loop -- from silent UB into a caught defect.
  doAssert onOwnLoopThread(core),
    "pins may only be acquired on the owning loop thread"
  c.pins.inc k

proc acquirePin*(core: ptr LoopCore, s: ptr H3SlotEntry,
                 k: PinKind) {.inline.} =
  doAssert onOwnLoopThread(core),
    "pins may only be acquired on the owning loop thread"
  s.pins.inc k

proc releasePin*(c: ptr Connection, k: PinKind) {.inline.} =
  ## Bare counter release (loop thread). Outbox message application must go
  ## through the eventloop wrapper, which adds the post-release hooks
  ## (deferred close, input resume); this primitive backs that wrapper and the
  ## same-stretch refusal path (request.undoPin), where no message applies.
  doAssert c.pins[k] > 0, "pin release without a matching acquire"
  c.pins.dec k

proc releasePin*(s: ptr H3SlotEntry, k: PinKind) {.inline.} =
  doAssert s.pins[k] > 0, "pin release without a matching acquire"
  s.pins.dec k

const
  fileChunkCap* = 256 * 1024
    ## Size of a pooled sendFile read buffer. Larger chunks spread the cost of the
    ## hop to a worker and back (#274).
  fileChunkStream* = 64 * 1024
    ## What an HTTP/2 or HTTP/3 stream has read into one, see fileChunkLen.

func fileChunkLen*(fd: int32, stream: uint32): int =
  ## The bytes a sendFile response reads at a time. A client that stops reading
  ## leaves up to two of these behind per response. Over HTTP/1.1 that takes a
  ## connection each. Over HTTP/2 and HTTP/3 one connection has hundreds, so there
  ## it is no more than a producer that paces itself leaves (respHighWater, #477),
  ## for some more time of the server's per byte.
  if fd >= 0 and stream == 0: fileChunkCap else: fileChunkStream

proc chunkTake*(p: var ChunkPool): pointer =
  ## Borrow a buffer for a file-read worker to fill (loop thread only).
  if p.free.len > 0: return p.free.pop()
  result = alloc(fileChunkCap)
  p.all.add result

const chunkPoolMaxFree* = 16
  ## Cap on idle pooled buffers kept per loop (16 x 256 KiB = 4 MiB). Without a cap
  ## the free-list floats to peak-ever concurrency and pins that memory for the
  ## loop's life after a burst subsides; buffers returned past the cap are freed.

proc chunkReturn*(p: var ChunkPool, buf: pointer) =
  ## Return a buffer after the loop copied it into the response (loop thread).
  ## Recycle up to the cap; free the rest so idle memory tracks current demand.
  if buf == nil: return
  if p.free.len < chunkPoolMaxFree:
    p.free.add buf
  else:
    dealloc(buf)
    for i in 0 ..< p.all.len:      # drop from the teardown list (small: ~peak concurrency)
      if p.all[i] == buf:
        p.all[i] = p.all[^1]; p.all.setLen(p.all.len - 1); break

proc chunkPoolFree*(p: var ChunkPool) =
  ## Free every pooled buffer at loop teardown (workers already joined).
  for b in p.all: dealloc(b)
  p.free.setLen 0
  p.all.setLen 0

const respHighWater* = 64 * 1024
  ## write() reports backpressure once the unsent backlog reaches this many
  ## bytes; the producer should pause and resume from onDrain. Lives here (not
  ## request.nim) so the HTTP/2 codec can apply the same connection-level cap.
  ## 64KiB (was 256KiB): the kernel socket send buffer already pipelines, so a
  ## smaller app-level high-water keeps the wire full while cutting the retained
  ## per-connection wbuf and per-stream pendingBody backlog ~4x (streamdownload
  ## RSS). Well above one segment batch, so streaming throughput is unaffected.

proc noteWrite*(core: ptr LoopCore, s: var WriteShare, n: int) =
  const perWrite = 4096          # so that sixteen small ones are enough, too
  if s.pass != core.pass: s = WriteShare(pass: core.pass)
  s.cost += n + perWrite

proc shareSpent*(core: ptr LoopCore, s: WriteShare): bool =
  ## Has this producer written its share of this pass of the loop (#502)? A client
  ## that reads fast never lets a backlog build up, so a producer that stops only for
  ## that would write all it has in one go. Time ends the share, as in turnOver, but
  ## not before the producer has written a fair amount itself: a broadcast that takes
  ## long because of its many clients must not make each of them look slow.
  s.pass == core.pass and s.cost >= respHighWater and core.turnOver

proc stallExpired*(s: var StallClock, now, limit: int64,
                   owesResponse, owesWs: bool): bool =
  ## Asked by the sweep, about once a second: has the peer held back what we owe
  ## it for `limit` seconds? Counted between sweeps, from the first one after it
  ## last moved, and `>` because the seconds are whole: it is never early, and up
  ## to two seconds late. A stalled response is not excused by a busy WebSocket
  ## beside it, only by an ordinary stream that moves; a stalled WebSocket by
  ## either.
  let moved = s.moved or (s.wsMoved and not owesResponse)
  s.moved = false
  s.wsMoved = false
  if not (owesResponse or owesWs):
    s.since = 0
    return false
  if s.since == 0 or moved: s.since = now
  now - s.since > limit

proc noteTaken*(s: var StallClock, n: int): bool {.inline.} =
  ## The socket accepted `n` more bytes. While h2 DATA is among them the client is
  ## reading, even if its window has been shut since: that is movement, and true.
  let resp = s.respEnd > s.taken
  let ws = s.wsEnd > s.taken
  s.taken += n
  if resp: s.moved = true
  if ws: s.wsMoved = true
  resp or ws

# --- application errors (#430) -------------------------------------------------

var lastReported {.threadvar.}: ref Exception
  ## The exception a loop thread reported last: one that is re-raised after its
  ## report (a handler's, on its way to becoming a 500) is met again further out.

proc forgetReported*() {.inline.} =
  ## Application code is about to run on its own account: the same exception
  ## object raised by it again is news.
  lastReported = nil

proc reportError*(core: ptr LoopCore, info: RequestInfo, e: ref Exception,
                  what = "") {.gcsafe, raises: [].} =
  ## Give an exception of the application's to `config.onError`, or else to the
  ## log, once. Any thread that runs application code. `what` names the code for
  ## the log when no request does.
  if getThreadId() == core.threadId:
    if e == lastReported: return
    lastReported = e
  try:
    if core.config.onError.prc != nil:
      {.gcsafe.}:
        cast[proc (info: RequestInfo, e: ref Exception, env: pointer) {.nimcall.}](
          core.config.onError.prc)(info, e, core.config.onError.env)
    else:
      # No query: it may carry what does not belong in a log.
      let subject = if info.httpMethod.len > 0: info.httpMethod & " " & info.path
                    elif what.len > 0: what
                    else: "a request that is over by now"
      opLog(printable(subject & " failed: " & $e.name & ": " & failureSummary(e)))
  except Exception as raised:
    opLog(printable("onError raised " & $raised.name & ": " & raised.msg))

# --- the request of a handler that still runs (#492) -------------------------
#
# An HTTP/2 stream is dropped as its response completes, an HTTP/3 stream once that
# was acknowledged, and an HTTP/1 connection moves on to its next request. Handlers
# may go on after that: middleware logs the request, an async handler awaits
# something more, either may raise. So what they can ask of the request is set
# aside where it ends, if its handler still runs, until that is done.
#
# Such a request counts towards no other limit: its stream and its connection are
# gone, and its client can open the next. What waits for async handlers is therefore
# bounded per loop (#492). Requests that the client gave up on have a bound of their
# own, so they cannot take the room of the answered ones.

const
  keptAnsweredMax* = 16 * 1024 * 1024     ## body included
  keptLeftMax* = 4 * 1024 * 1024          ## these are kept without their body

var keepRequest*: proc (core: ptr LoopCore, key: ReqKey) {.nimcall, gcsafe,
                                                           raises: [].}
  ## Internal: hands the request to `putKept`. Set by request.nim, which knows
  ## what there is to keep, as the program starts.

var keptCost*: proc (entry: KeptEntry): int {.nimcall, gcsafe, raises: [].}
  ## Internal, from request.nim too: the memory that `entry` takes, in bytes. More
  ## than 0.

var dropBody*: proc (core: ptr LoopCore, key: ReqKey): bool {.nimcall, gcsafe,
                                                               raises: [].}
  ## Internal, from request.nim: frees the body of an HTTP/2 or HTTP/3 request, if its
  ## response is complete. False if not.

proc handlersRun*(core: ptr LoopCore): bool {.inline.} =
  ## Internal, for `keep`: is there a handler that is not done yet?
  core.running.len > 0 or core.awaited.len > 0

proc count(core: ptr LoopCore, entry: KeptEntry): bool =
  ## Whether there is room for `entry`. One alone always has it, or a body as large
  ## as `maxBodySize` allows could be too large to keep.
  let (held, most) = if entry.left: (addr core.keptLeft, keptLeftMax)
                     else: (addr core.keptAnswered, keptAnsweredMax)
  let cost = block: {.cast(gcsafe).}: keptCost(entry)
  result = held[] == 0 or held[] + cost <= most
  if result:
    held[] += cost
    entry.counted = cost

proc isRunning(core: ptr LoopCore, key: ReqKey): bool =
  for r in core.running:
    if r.key == key: return true

proc putAwaited(core: ptr LoopCore, key: ReqKey, entry: KeptEntry) =
  if core.count(entry): core.kept[key] = entry

proc putKept*(core: ptr LoopCore, key: ReqKey, entry: KeptEntry) =
  ## Internal, for `keepRequest`. Without room for it the request reads as empty from
  ## now on. While its handler is on the stack there is no need to ask: a loop has
  ## only so many of those, and middleware that logs has to find its request.
  for r in core.running.mitems:
    if r.key == key:
      if r.kept == nil: inc core.runningKept
      r.kept = entry
      return
  core.putAwaited(key, entry)

proc anyKept*(core: ptr LoopCore): bool {.inline.} =
  ## Internal: is there anything for `keptOf` to find?
  core.runningKept > 0 or core.kept.len > 0

proc keptOf*(core: ptr LoopCore, key: ReqKey): KeptEntry =
  ## Internal: what was kept of the request, nil if nothing.
  if core.runningKept > 0:
    for r in core.running:
      if r.kept != nil and r.key == key: return r.kept
  if core.kept.len > 0: core.kept.getOrDefault(key) else: nil

proc keepIfHandled*(core: ptr LoopCore, key: ReqKey) {.raises: [].} =
  ## Internal, for `keep`.
  if core.kept.len > 0 and key in core.kept: return
  for r in core.running:
    if r.key == key:
      # By far the most common: answered from inside its handler (#478).
      if r.kept == nil: {.cast(gcsafe).}: keepRequest(core, key)
      return
  if core.awaited.len > 0 and key in core.awaited:
    {.cast(gcsafe).}: keepRequest(core, key)

proc keepAs*(core: ptr LoopCore, key: ReqKey, entry: KeptEntry) =
  ## `keep`, for a request that somebody has set aside already.
  if key in core.awaited and key notin core.kept: core.putKept(key, entry)

template keep*(core: ptr LoopCore, key: ReqKey) =
  ## The request `key` is about to go. Make this call while it can still be read.
  if core.handlersRun: core.keepIfHandled(key)

proc release(core: ptr LoopCore, key: ReqKey) =
  if core.kept.len == 0 or key in core.awaited or core.isRunning(key): return
  let entry = core.kept.getOrDefault(key)
  if entry == nil: return
  if entry.left: core.keptLeft -= entry.counted
  else: core.keptAnswered -= entry.counted
  core.kept.del key

proc startRunning*(core: ptr LoopCore, key: ReqKey) {.inline.} =
  ## Internal, for `handling`.
  core.running.add (key, nil)

proc letBodyGo*(core: ptr LoopCore, key: ReqKey) {.gcsafe, raises: [].}

proc doneRunning*(core: ptr LoopCore, key: ReqKey) =
  ## Internal, for `handling`.
  if core.running.len == 0: return
  let entry = move core.running[^1].kept
  core.running.setLen(core.running.len - 1)
  if core.bodiesHeld > 0: core.letBodyGo key
  if entry == nil:
    core.release key
    return
  dec core.runningKept
  if core.running.len > 0 and core.isRunning(key):
    core.putKept(key, entry)                               # further out as well
  elif core.awaited.len > 0 and key in core.awaited: core.putAwaited(key, entry)

template handling*(core: ptr LoopCore, key: ReqKey, call: untyped) =
  ## Make `call`, into the application, for the request `key`.
  let handled = key
  core.startRunning handled
  try: call
  finally: core.doneRunning handled

func full*(core: ptr LoopCore, asyncRunning: int32): bool {.inline.} =
  ## Must the connection's next request wait for a handler to end?
  core.config.maxHandlers > 0 and asyncRunning >= core.config.maxHandlers

template withRunning(core: ptr LoopCore, key: ReqKey, carrier, body: untyped) =
  ## `body` with the Connection or the H3SlotEntry of the request. Nothing if the
  ## connection has gone: the slot may be another client's by now.
  let (fd, gen) = (key[0], key[1])
  if fd < 0:
    let idx = h3SlotOf(fd)
    if idx in 0 ..< core.h3slots.len and core.h3slots[idx].gen == gen:
      let carrier = addr core.h3slots[idx]
      body
  else:
    let carrier = core.conn(fd, gen)
    if carrier != nil:
      body

# What the handlers of one connection hold of request bodies. A few KB of gzip stand
# for maxBodySize, and a handler that awaits something keeps its request, so without a
# bound 250 requests on one connection were 2 GB (#546). What the tasks of
# `blocking:` have, copies of their own, counts apart (HeldWork).

func full*(b: HeldBodies): bool {.inline.} = b.bytes > b.maxBytes

func counts*(b: HeldBodies, body: string): bool {.inline.} = body.len > b.small

proc initBodies*(core: ptr LoopCore, maxBytes: int): HeldBodies =
  let most = if core.config.maxHandlers > 0: core.config.maxHandlers else: 256
  HeldBodies(maxBytes: maxBytes, small: maxBytes div most)

proc dropBodies*(core: ptr LoopCore, b: var HeldBodies) =
  ## The connection is gone.
  core.bodiesHeld -= b.list.len
  b = default(HeldBodies)

proc bodyWaits*(core: ptr LoopCore, b: HeldBodies, body: string,
                headers: openArray[(string, string)]): bool =
  ## Must this request, its body complete, wait until others have ended?
  if not b.full or body.len == 0: return false
  if b.counts(body): return true
  if core.config.decompressRequest:
    for (name, _) in headers:
      if name == "content-encoding": return true        # it may grow
  false

proc resize(core: ptr LoopCore, b: var HeldBodies, i, bytes: int, key: ReqKey) =
  ## Whether a request waits is not known here: driveUnheld looks each time that the
  ## connection gets below its bound.
  let was = b.full
  b.bytes += bytes - b.list[i].bytes
  b.list[i].bytes = bytes
  if was and not b.full: core.unheld.add (key[0], key[1])

proc remove(core: ptr LoopCore, b: var HeldBodies, i: int, key: ReqKey) =
  core.resize(b, i, 0, key)
  b.list.del i
  dec core.bodiesHeld

proc holdBody*(core: ptr LoopCore, key: ReqKey, bytes: int) =
  ## The request's handler is to be called, with a body of so many bytes. Again once
  ## that is decoded.
  core.withRunning(key, carrier):
    let b = addr carrier.bodies
    for i in 0 ..< b.list.len:
      if b.list[i].stream == key[2] and not b.list[i].over:
        core.resize(b[], i, bytes, key)
        return
    if bytes <= b.small: return
    b.list.add (key[2], bytes, false)
    b.bytes += bytes
    inc core.bodiesHeld

proc endBody*(core: ptr LoopCore, key: ReqKey) =
  ## The request's stream is gone. If its handler is not, that may have the body.
  if core.bodiesHeld == 0: return
  core.withRunning(key, carrier):
    let b = addr carrier.bodies
    for i in 0 ..< b.list.len:
      if b.list[i].stream == key[2]:
        if core.isRunning(key) or key in core.awaited: b.list[i].over = true
        else: core.remove(b[], i, key)
        return

proc letBodyGo*(core: ptr LoopCore, key: ReqKey) =
  ## A handler has ended, or its call, or a response is complete. Once both are, nobody
  ## reads the body any more: a client that is slow to take the response, for which the
  ## stream stays, must not hold up the uploads of others behind the same proxy.
  if core.bodiesHeld == 0 or (key[0] >= 0 and key[2] == 0): return      # or HTTP/1.1
  if core.isRunning(key) or key in core.awaited: return
  core.withRunning(key, carrier):
    let b = addr carrier.bodies
    for i in 0 ..< b.list.len:
      if b.list[i].stream == key[2]:
        let gone = b.list[i].over or (block: {.cast(gcsafe).}: dropBody(core, key))
        if gone: core.remove(b[], i, key)
        return

proc handlerWaits*(core: ptr LoopCore, key: ReqKey) =
  ## A future of the request's handler is not finished yet: `handlerDone` follows.
  let futures = addr core.awaited.mgetOrPut(key, 0)
  inc futures[]
  if futures[] == 1: core.withRunning(key, carrier): inc carrier.asyncRunning

proc futuresOf*(core: ptr LoopCore, key: ReqKey): int {.inline.} =
  ## How many futures of the request's handler are not finished yet.
  core.awaited.getOrDefault(key)

proc handlerDone*(core: ptr LoopCore, key: ReqKey) =
  var last = false
  core.awaited.withValue(key, futures):
    dec futures[]
    last = futures[] == 0
  if not last: return
  core.awaited.del key
  core.withRunning(key, carrier):
    dec carrier.asyncRunning
    if carrier.asyncRunning == core.config.maxHandlers - 1:
      core.unheld.add (key[0], key[1])
  core.letBodyGo key
  core.release key

const maxCallDepth* = 16
  ## How deep the callbacks that streams, responses and connections get at their end,
  ## or once they have drained, are made inside each other. An application may end
  ## the next request in each, or write to it, and a few hundred overflow the stack.
  ## One that polls the async dispatcher at this depth, for another of them, waits
  ## for itself, as that one is made once it has returned.
static: doAssert maxCallDepth >= 1    # `runLaters` makes them one level up

template deep*(core: LoopCore | ptr LoopCore): bool =
  ## Make no such callback now: it has to wait its turn (`later`).
  core.callDepth >= maxCallDepth

proc later*(core: ptr LoopCore, call: proc () {.gcsafe, raises: [].}) =
  ## If `core.deep`: call this once the deepest callback has returned, in order.
  core.laters.add LaterCall(call: call)

proc runLaters*(core: ptr LoopCore) {.raises: [].} =
  ## One level up, so that each can make its callback, and one at a time: what they
  ## add waits for this loop.
  let depth = core.callDepth
  core.callDepth = maxCallDepth - 1
  core.inLaters = true
  while core.laters.len > 0:
    var batch = move core.laters
    for i in 0 ..< batch.len:
      try:
        let next = move batch[i]     # freed here: what it captured may raise
        next.call()
      except Exception as e: core.reportError(RequestInfo(), e)
  core.inLaters = false
  core.callDepth = depth

proc runCalls(core: ptr LoopCore, queue: var seq[LaterCall]) {.raises: [].} =
  ## Make the calls of `queue`, each a turn; what they add waits for the next time,
  ## and those the phase has no time for keep their place.
  if queue.len == 0: return
  var due = move queue
  core.beginPhase()
  for i in 0 ..< due.len:
    if i > 0 and core.phaseOver:
      queue = due[i .. ^1] & queue
      break
    core.beginTurn()
    try:
      let next = move due[i]         # freed here, as in runLaters
      next.call()
    except Exception as e: core.reportError(RequestInfo(), e)

proc runNextPass*(core: ptr LoopCore) {.raises: [].} = core.runCalls(core.nextPass)

const slowNs = 10_000_000

proc isSlow*(core: ptr LoopCore): bool {.inline.} =
  core.slowPass.len > 0 or core.slowKicks.len > 0

proc noteSlow*(core: ptr LoopCore) =
  ## Called ahead of an addition.
  if not core.isSlow: core.slowAt = getMonoTime().ticks + slowNs

proc slowWait*(core: ptr LoopCore): int =
  ## Milliseconds until they are due.
  int(clamp((core.slowAt - getMonoTime().ticks + 999_999) div 1_000_000, 0, 1000))

proc runSlow*(core: ptr LoopCore,
              kick: proc (core: ptr LoopCore): int {.nimcall, raises: [], gcsafe.}) =
  if not core.isSlow or getMonoTime().ticks < core.slowAt: return
  core.slowAt = getMonoTime().ticks + slowNs
  if core.slowKicks.len > 0:
    let others = move core.drainKicks
    core.drainKicks = move core.slowKicks
    core.inSlow = true
    discard core.kick()
    core.inSlow = false
    core.drainKicks.add others
  core.runCalls(core.slowPass)

template nested*(core: ptr LoopCore, call: untyped) =
  ## Make `call`, one of those callbacks, a level deeper.
  inc core.callDepth
  try: call
  finally:
    if core.laters.len > 0 and not core.inLaters: core.runLaters()
    dec core.callDepth

proc letGo*[T](core: ptr LoopCore, held: var T) {.raises: [].} =
  ## Free what the application gave us. The destructor of something it captured may
  ## answer another request, or raise a Defect, which the caller must not get.
  let last = lastReported     # by the callback, whose raise may be on its way out
  try:
    let over {.used.} = move held
  except Exception as e: core.reportError(RequestInfo(), e)
  lastReported = last

proc callSink*(core: ptr LoopCore, sink: var BodyCb) {.raises: [].} =
  ## Take a body sink and give it its last call, as truncated.
  if sink == nil: return
  var cb: BodyCb
  swap(cb, sink)
  core.nested:
    noteDrainFire(core)                  # a teardown callback runs (#421)
    try: cb(toOpenArray("", 0, -1), true)
    except Exception: discard            # attachSink's do not raise
    core.letGo cb

proc callDrain*(core: ptr LoopCore, drain: var RespDrain, fd: int32,
                gen, stream: uint32): bool {.raises: [], discardable.} =
  ## Take an onDrain and call it, and resume every coroutine that waits. False if the
  ## onDrain raised: a producer of a response still open will not go on with that, so
  ## it is to be cut.
  if drain == nil: return true
  var cb: RespDrain
  swap(cb, drain)
  result = true
  core.nested:
    noteDrainFire(core)                  # #421
    if cb.app != nil:
      try: cb.app(core, fd, gen, stream)
      except Exception: result = false   # reported by onDrain
    for wake in cb.waiters: discard wake(resume = true)
    core.letGo cb

proc callSinkLater(core: ptr LoopCore, sink: BodyCb) =
  var sink = sink
  core.later(proc () {.gcsafe, raises: [].} = core.callSink(sink))

proc callDrainLater(core: ptr LoopCore, drain: RespDrain, fd: int32,
                    gen, stream: uint32) =
  var drain = drain
  core.later(proc () {.gcsafe, raises: [].} = core.callDrain(drain, fd, gen, stream))

proc endSink*(core: ptr LoopCore, sink: var BodyCb) {.raises: [].} =
  ## The request of this sink is over: callSink, now or in its turn.
  if sink != nil and core.deep: core.callSinkLater(move sink)
  else: core.callSink(sink)

proc endDrain*(core: ptr LoopCore, drain: var RespDrain, fd: int32,
               gen, stream: uint32) {.raises: [].} =
  ## The response of this onDrain is over: callDrain, now or in its turn.
  if drain != nil and core.deep: core.callDrainLater(move drain, fd, gen, stream)
  else: core.callDrain(drain, fd, gen, stream)

proc reportWsError*(core: ptr LoopCore, fd: int32, stream: uint32,
                    e: ref Exception) {.gcsafe, raises: [].} =
  ## The same for a WebSocket's callbacks, whose request is long over.
  var info: RequestInfo
  info.protocol = if fd < 0: HttpProtocol.Http3
                  elif stream != 0: HttpProtocol.Http2
                  else: HttpProtocol.Http11
  reportError(core, info, e, "a WebSocket callback")

proc callStreamRoute*(core: ptr LoopCore, fd: int32, gen: uint32,
                      stream: uint32): bool {.gcsafe, raises: [].} =
  ## Invoke the streaming predicate from its raw (proc, env) pair -- exactly how
  ## the compiler calls a closure -- without touching any refcount. See
  ## RawClosure. Only call when hasStreamRoute(core).
  ##
  ## One that raises has not picked the request, which is served as a buffered one:
  ## the parser that asks has no request to give up yet, only a connection (#455).
  forgetReported()
  try:
    result = cast[proc (core: ptr LoopCore, fd: int32, gen: uint32,
                        stream: uint32, env: pointer): bool {.nimcall, gcsafe.}](
      core.streamRouteRaw.prc)(core, fd, gen, stream, core.streamRouteRaw.env)
  except Exception as e: core.reportError(RequestInfo(), e, "the streamRoute predicate")

proc noteDelivered*(s: var StallClock, queued: int) =
  ## `queued` bytes of what the socket accepted are still in its send queue. A
  ## slow client may read from there long after the last DATA left us, and returns
  ## credit only for bytes that have reached it, so DATA leaving the queue is
  ## movement too. Frames sent in answer to its own are not DATA and do not count.
  let gone = s.taken - queued
  if min(gone, s.respEnd) > s.respGone:
    s.respGone = min(gone, s.respEnd)
    s.moved = true
  if min(gone, s.wsEnd) > s.wsGone:
    s.wsGone = min(gone, s.wsEnd)
    s.wsMoved = true

proc credit*(s: var StallClock, gap: int64) =
  ## The loop was away for `gap` seconds: not the peer's doing.
  if s.since != 0: s.since += gap

proc pendingOut*(c: ptr Connection): int {.inline.} =
  c.wbuf.len - c.wpos

# --- request lifecycle (#430) ------------------------------------------------
#
# A request's `life` starts with it and leaves its RequestState when it ends, so
# whatever comes later finds nil and it is reported once. An HTTP/1 or HTTP/2
# response is over when the socket has taken its last byte: endLifeAt parks the
# life on the connection until then.

proc beginLife*(core: ptr LoopCore, rs: var RequestState,
                protocol: HttpProtocol, remoteAddr: string) {.inline.} =
  if core.config.tracksRequests:
    rs.life = newRequestLife()
    rs.life.info.protocol = protocol
    rs.life.info.remoteAddress = remoteAddr

template noteStatus*(rs: RequestState, code: int) =
  if rs.life != nil: rs.life.info.status = code

template noteSent*(rs: RequestState, n: int) =
  ## `n` more response body bytes are on their way.
  if rs.life != nil: rs.life.info.bytesSent += n

template noteSentH2*(rs: RequestState, c: ptr Connection, n: int) =
  ## `noteSent` for a DATA frame that was just added to `c.wbuf`, whole.
  if rs.life != nil:
    rs.life.info.bytesSent += n
    rs.life.noteQueued(c.stall.taken + c.pendingOut, c.stall.taken, n)

proc fireGone*(core: ptr LoopCore, rs: var RequestState) {.raises: [].} =
  ## The client is gone, or the request was ended over the application's head:
  ## its onDisconnect callbacks are due, once (#431).
  if rs.life != nil and rs.life.onGone.len > 0:
    core.events.add RequestLife(onGone: move rs.life.onGone)

func fileDue*(rs: RequestState): bool {.inline.} =
  ## `sendFile` has the request, and the head is still to come from the worker.
  rs.fileAnswer and not rs.responded

proc dropGone*(core: ptr LoopCore, rs: var RequestState) {.inline.} =
  ## The application ended the request itself: there is nothing to tell it. The
  ## loop frees the callbacks, at the end of its pass: a destructor of what they
  ## captured may answer another request, which moves `rs` under the caller.
  if rs.life != nil and rs.life.onGone.len > 0:
    core.events.add RequestLife(onGone: move rs.life.onGone, dropped: true)

proc fillHead*(core: ptr LoopCore, rs: var RequestState,
               headers: seq[(string, string)]) {.inline.} =
  ## An HTTP/2 or HTTP/3 request is about to end: its life gets a copy of the head,
  ## for onComplete. Not before, or each open request would hold two.
  if rs.life != nil and core.config.onComplete.prc != nil and
      rs.life.info.headers.len == 0: rs.life.setHead(headers)

proc endLife*(core: ptr LoopCore, rs: var RequestState,
              outcome: RequestOutcome) {.raises: [].} =
  ## The request is over, now. (HTTP/1 goes through endH1.)
  if rs.life == nil: return
  if outcome == RequestOutcome.Completed: dropGone(core, rs)
  rs.life.info.route = rs.route
  let life = move rs.life
  if core.config.onComplete.prc != nil: life.conclude(outcome)
  if life.over or life.onGone.len > 0: core.events.add life

proc endLifeAt*(core: ptr LoopCore, c: ptr Connection,
                rs: var RequestState, headHeld = 0) {.raises: [].} =
  ## The whole response is in c.wbuf: over once the last of it has left. Until then
  ## the connection holds the head, which counts as `headHeld` towards headsMax.
  if rs.life == nil: return
  if c.pendingOut == 0 or core.config.onComplete.prc == nil:
    endLife(core, rs, RequestOutcome.Completed)
  else:
    dropGone(core, rs)
    rs.life.info.route = rs.route
    rs.life.endPos = c.stall.taken + c.pendingOut
    rs.life.headHeld = headHeld
    c.headBytes += headHeld
    c.ending.add move rs.life

proc afterPass*(core: ptr LoopCore, call: proc () {.gcsafe.}) {.raises: [].} =
  ## Have the loop make `call` at the end of its pass, among the events, so with no
  ## code of the application's on the stack.
  core.events.add RequestLife(onGone: @[call])

proc releaseEnding*(core: ptr LoopCore, c: ptr Connection) =
  ## The socket took bytes: report the responses it now has whole.
  var n = 0
  while n < c.ending.len and c.ending[n].endPos <= c.stall.taken:
    c.headBytes -= c.ending[n].headHeld
    c.ending[n].conclude(RequestOutcome.Completed)
    core.events.add c.ending[n]
    inc n
  if n == c.ending.len: c.ending.setLen(0)
  elif n > 0: c.ending = c.ending[n .. ^1]

proc fillH1(c: ptr Connection) =
  ## Copy the HTTP/1 request head out of rbuf into its life, as far as it was
  ## parsed. Done at the end: the parser holds it until then.
  template slice(start, len: int32): string =
    c.rbuf.substr(int(start), int(start + len) - 1)
  let info = addr c.rs.life.info
  if c.parser.pathLen == 0: return           # no readable request line
  info.httpMethod = $c.parser.httpMethod
  info[].setTarget(slice(c.parser.pathStart, c.parser.pathLen))
  if c.parser.minor == 0: info.protocol = HttpProtocol.Http10
  for h in c.parser.headers:
    info.headers.add (slice(h.nameStart, h.nameLen), slice(h.valStart, h.valLen))
  let added = c.parser.addedHost
  if added.len > 0: info.headers.add ("host", slice(added.start, added.len))

proc endH1*(core: ptr LoopCore, c: ptr Connection,
            outcome = RequestOutcome.Completed) {.raises: [].} =
  ## The HTTP/1 request on `c` is over: its whole response is in wbuf, or it is
  ## cut short here.
  if c.rs.life == nil: return
  if core.config.onComplete.prc != nil: fillH1(c)
  if outcome == RequestOutcome.Completed: endLifeAt(core, c, c.rs)
  else: endLife(core, c.rs, outcome)

proc endAllH1*(core: ptr LoopCore, c: ptr Connection, outcome: RequestOutcome) =
  ## The connection is going away under whatever is still open on it. (HTTP/2
  ## streams are the codec's, see h2EndAll.)
  for life in c.ending:
    if c.h2 != nil: life.dropUnsent(c.stall.taken)
    else:
      life.info.bytesSent = max(0, life.info.bytesSent -
                                   (life.endPos - c.stall.taken))
    life.conclude(outcome)
    core.events.add life
  c.ending.setLen(0)
  if c.rs.life != nil:
    if c.parser.headDone or c.rs.responded:
      c.rs.life.info.bytesSent = max(0, c.rs.life.info.bytesSent - c.pendingOut)
      endH1(core, c, outcome)
    else: c.rs.life = nil              # no whole head: never was a request

proc holdFlush*(c: ptr Connection) {.inline.} =
  ## Take one flush hold for the batch about to run (see Connection.flushHold).
  ## Loop thread only; pair with releaseFlushHold in the same loop turn.
  inc c.flushHold

proc releaseFlushHold*(c: ptr Connection): bool {.inline.} =
  ## Drop one flush hold; true when it was the last one, i.e. the caller now owes
  ## the single end-of-batch flush. Nested holds (an outbox batch whose message
  ## resumes a WebSocket read batch) collapse to one flush, by the outermost.
  if c.flushHold > 0: dec c.flushHold
  c.flushHold == 0

proc endedEarly*(c: ptr Connection): bool {.inline.} =
  ## HTTP/1: the response is over while request body bytes are still to come. The
  ## parser is somewhere inside that body, so the connection must never parse
  ## another request: what follows is the peer's body data, not a request head.
  c.rs.responded and not c.rs.respStreaming and not c.rs.bodyEnded

proc owesPrompt*(c: ptr Connection): bool {.inline.} =
  ## HTTP/1: the client asked for a `100 Continue` before it sends the body, and
  ## neither that nor a response has been sent: it may rightly be waiting.
  c.parser.expectContinue and not c.sent100 and not c.rs.responded and
    not c.rs.bodyEnded

proc declinedBody*(c: ptr Connection): bool {.inline.} =
  ## HTTP/1: the client asked for a `100 Continue`, and a streamed response went
  ## out instead. That tells it that the body is not wanted (RFC 9110 10.1.1), and
  ## none of it is here.
  c.parser.expectContinue and not c.sent100 and c.rs.respStreaming and
    not c.rs.bodyEnded and not c.rs.bodyTaken and
    c.rlen <= c.parser.bodyStart and c.chunkBody.len == 0

proc closeInProgress*(c: ptr Connection): bool {.inline.} =
  ## closeConn is delivering this connection's teardown callbacks right now
  ## (closeRequested with no pin left; a close deferred while pinned has pins
  ## and has not started). finish/abort then leave drain delivery to that path,
  ## which fires every callback parked before the close exactly once (#408): a
  ## producer re-registering and ending its response from inside its own close
  ## notification must not be called back a second time.
  c.closeRequested and c.totalPins == 0

proc bodyCap*(rs: RequestState, serverMax: int): int {.inline.} =
  ## The largest body this request may have.
  if rs.bodyLimit.isSome: rs.bodyLimit.get else: serverMax

proc unanswered*(rs: var RequestState, now, limit: int64): bool =
  ## responseTimeout for a stream (#457), asked once a second: has this request,
  ## which has arrived in full, been without a response for `limit` seconds? Counted
  ## from a sweep, and with `>`, as the seconds are whole: never early, and up to two
  ## seconds late.
  if rs.responded or not rs.bodyEnded: return false
  if rs.waitSince == 0: rs.waitSince = now
  now - rs.waitSince > limit

proc clearRespHeaders*(core: ptr LoopCore, fd: int32, gen: uint32) =
  ## Drop any pending `res.headers` for a connection/slot being torn down (a
  ## request that set headers but never sent). No-op when unused; the table is
  ## normally near-empty, so the scan is cheap.
  if core.respHeaders.len > 0:
    var stale: seq[ReqKey]
    for k in core.respHeaders.keys:
      if k[0] == fd and k[1] == gen: stale.add k
    for k in stale: core.respHeaders.del k
  if core.respTrailers.len > 0:
    var stale: seq[ReqKey]
    for k in core.respTrailers.keys:
      if k[0] == fd and k[1] == gen: stale.add k
    for k in stale: core.respTrailers.del k

proc dropRequestEntries*(core: ptr LoopCore, c: ptr Connection) =
  ## Drop the `res.headers` / `res.trailers` the ending HTTP/1 request set but
  ## never emitted, before resetForNextRequest bumps its serial (#407). Keyed by
  ## the serial, such an entry can no longer leak into the next request, but it
  ## would otherwise sit in the table until the connection closes, one per
  ## request on a long keep-alive connection. Two O(1) len checks when unused.
  core.keep reqKey(c.fd, c.gen, 0, c.reqSerial)
  endH1(core, c)              # every response path did; a no-op then (#430)
  if core.respHeaders.len > 0:
    core.respHeaders.del reqKey(c.fd, c.gen, 0, c.reqSerial)
  if core.respTrailers.len > 0:
    core.respTrailers.del reqKey(c.fd, c.gen, 0, c.reqSerial)

proc resetRequest*(rs: var RequestState) =
  ## Clear every shared per-request field for carrier reuse. cachedUrl and
  ## cachedQuery deliberately keep their storage (the `urlCached`/`queryCached`
  ## flags guard reads, and the lazy caches overwrite in place on next use --
  ## see request.lazyQuery); cachedJson is dropped so a large parsed body is
  ## released between keep-alive requests.
  rs.responded = false
  rs.fileAnswer = false
  rs.waitSince = 0
  rs.idleKicks = 0
  rs.urlCached = false
  rs.queryCached = false
  rs.jsonCached = false
  rs.cachedJson = nil
  rs.pathParams.setLen(0)
  rs.route = ""
  rs.respStreaming = false
  rs.respComp = nil           # frees the streaming codec state (=destroy)
  rs.respEnc = ""
  rs.onRespDrain = nil
  rs.writes = default(WriteShare)
  rs.drainKickQueued = false  # a kick still queued for the old request finds
                              # no callback; a new registration queues afresh
  rs.reqStreaming = false
  rs.onBodyCb = nil
  rs.bodyEnded = false        # never carried into the next request (#434)
  rs.bodyLimit = none(int)
  rs.streamRoute = false
  rs.bodyTaken = false
  rs.bodySplit = false
  rs.bodyManualAck = false
  rs.life = nil
  rs.fwdCached = false        # keep cachedForwarded storage; overwritten on next use

proc resetRequestState(c: var Connection) =
  ## Clear the per-request fields shared by resetForNextRequest (keep-alive)
  ## and clear (slot recycling).
  c.chunkBody.setLen(0)
  c.bodyDecoded.setLen(0)
  c.bodyDecodedSet = false
  c.rs.resetRequest()
  c.sent100 = false
  c.awaitingResponse = false
  c.respFraming = rfNone
  c.respBackedUp = false
  c.bodyFed = 0
  c.bodyUnacked = 0
  c.bodyReadPaused = false    # the loop-side paused-conns slot is released by
                              # eventloop.clearBodyPause at every call site (#344)
  c.respContentLength = -1
  c.respBodyWritten = 0
  c.parser.reset(0)
  # A new request (or a new occupant): every h1 handle minted for the previous
  # one now resolves to nil (#407). Skip 0 on wrap so a live request never
  # shares the default serial of a handle built without one.
  inc c.reqSerial
  if c.reqSerial == 0: inc c.reqSerial

proc resetForNextRequest*(c: var Connection) =
  ## Compact consumed bytes and prepare the parser for a pipelined or
  ## subsequent keep-alive request.
  let consumed = c.parser.pos
  if consumed >= c.rlen:
    c.rlen = 0
  else:
    moveMem(addr c.rbuf[0], addr c.rbuf[consumed], c.rlen - consumed)
    c.rlen -= consumed
  c.respStart = c.wbuf.len
  c.resetRequestState()

proc clear*(c: var Connection, initialBufSize: int) =
  ## Recycle a slot for a fresh connection (fd stays, gen already bumped).
  const shrinkThreshold = 256 * 1024
  if c.rbuf.len == 0 or c.rbuf.len > shrinkThreshold:
    c.rbuf = newString(initialBufSize)
  if c.wbuf.len > shrinkThreshold:
    c.wbuf = ""
  c.wbuf.setLen(0)
  c.remoteAddr = ""
  c.proxied = false
  c.rlen = 0
  c.wpos = 0
  c.respStart = 0
  c.ssl = nil                # owner (closeConn) frees before recycling
  c.handshaking = false
  c.awaitingProxy = false
  c.proxySeen = 0
  c.proxySkip = 0
  c.alpn = ""
  c.h2 = nil
  c.h2Held = default(HeldWork)
  c.bodies = default(HeldBodies)
  c.headBytes = 0
  c.asyncRunning = 0
  c.ws = nil
  c.upgraded = nil
  c.deadline = 0
  c.dlKind = dkNone
  c.writeArmed = false
  c.sslReadWantsWrite = false
  c.sslPending = false
  # A recycled slot must never inherit pin residue (R4): leftover counts would
  # make totalPins/inputPausePins lie for the next occupant -- input running
  # under a live worker (UAF) or a permanently-paused fresh connection. A
  # nonzero count here means some release was mis-skipped upstream (e.g. by a
  # staleness-check bug); crash at the source in debug, scrub in release.
  doAssert c.totalPins == 0, "slot recycled with live worker pins"
  c.pins.reset()
  c.flushHold = 0            # a hold never outlives its loop turn; scrub anyway
  c.closeRequested = false
  c.drainQueued = false
  c.pipeHeld = false
  c.inputLeft = false
  c.turnQueued = false
  c.closeAfterFlush = false
  c.cutShort = false
  c.lingerClose = false
  c.tlsCloseNotified = false
  c.inStreamCall = false
  c.drained = 0
  c.peerHalfClosed = false
  c.quietSince = 0
  c.readQuiet = false
  c.readParked = false
  c.requestCount = 0
  c.ending.setLen(0)
  c.resetRequestState()
  c.state = csActive
