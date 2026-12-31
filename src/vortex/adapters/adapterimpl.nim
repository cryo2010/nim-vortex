# Shared implementation of the async runtime adapters: the entire
# user-facing API (doAsync, AsyncRequestHandler, the router verb
# overloads, streaming reads/writes, WebSocket receive/messages, the
# awaitable `blocking`). Included -- not imported -- by
# adapters/asyncdispatch.nim and adapters/chronos.nim, so every symbol
# below compiles (and exports) as if written in the backend module and
# the two adapters stay byte-compatible in their public API.
#
# Each backend declares, before the include:
# - the runtime import/export itself (Future[T], newFuture, complete,
#   fail, addCallback, the `{.async.}` macro, `await`)
# - `pump` / `teardown` procs (the loop hooks wired by `ensurePump`)
# - `ioFd` / `onIoReady` procs: the dispatcher's selector fd (-1 if it has
#   none) and its readiness callback, which the loop registers and calls so the
#   dispatcher's I/O wakes it (#419)
# - `noteDispatcher()`: the pump, the fd registration and the teardown may use
#   this thread's dispatcher from now on; neither runtime can say whether a
#   thread already has one without creating it (#422)
# - `descriptorsTaken`: how many descriptors that dispatcher takes
# - `template onCompleted(fut, body)`: run `body` when `fut` completes,
#   absorbing the backend's addCallback callback signature (and, for
#   chronos, the pendingOps bookkeeping that drives its pump)
# - `trackParked` / `untrackParked`: a future has parked on / woken from a
#   wakeup only the vortex loop delivers (chronos counts these so its pump can
#   stop spinning; asyncdispatch no-ops)
# - `completeSoon(fut: Future[void])`: complete `fut` on a later turn of the
#   event loop, never inside the call (chronos: callSoon; asyncdispatch: a zero
#   timer, since its callback queue drains callbacks queued while it runs)
# - `template runAsyncBody(body)`: an immediately-invoked async closure
#   (the backends need different pragma spellings)

when not declared(onCompleted):
  {.error: "adapterimpl.nim must be included by a backend adapter (vortex/adapters/asyncdispatch or vortex/adapters/chronos), not compiled or imported directly".}

proc watchedPending(): bool {.nimcall, gcsafe.} =
  ## LoopCore.hooks.pendingHook: a watched future is outstanding and at least
  ## one of them waits on something the adapter's dispatcher drives (not all
  ## are parked on a loop wakeup, which a drained loop never delivers). A
  ## graceful shutdown waits on this, not on the pump's wake cap, so a timer the
  ## app owns (a detached heartbeat loop) does not hold it for the full drain
  ## deadline.
  {.gcsafe.}:
    pendingOps > 0 and parkedOps < pendingOps

proc teardownAdapter() {.nimcall, gcsafe.}
  ## LoopCore.hooks.teardownHook: the backend's teardown, then this file's own
  ## thread-local state (defined at the end, after the tables it clears).

proc readerBodyComplete(key: ReqKey): bool {.nimcall, gcsafe.}
  ## LoopCore.hooks.bodyCompleteHook (defined with the body readers, below).

proc takeUnread(key: ReqKey, data: var string): bool {.nimcall, gcsafe.}
  ## LoopCore.hooks.takeUnreadHook (likewise).

proc ensurePump*(core: ptr LoopCore) {.inline.} =
  ## Have this loop thread's dispatcher driven. Idempotent. Each loop calls it
  ## before its first event (installAsync), so that whatever the application runs
  ## there finds it done; the entry points below do so too, for a program with both
  ## adapters.
  noteDispatcher()
  if core.hooks.pumpHook == nil:
    core.hooks.pumpHook = pump
    core.hooks.teardownHook = teardownAdapter
    core.hooks.pendingHook = watchedPending
    core.hooks.bodyCompleteHook = readerBodyComplete
    core.hooks.takeUnreadHook = takeUnread
    core.hooks.ioFdHook = ioFd          # the loop watches the dispatcher (#419)
    core.hooks.ioReadyHook = onIoReady

installAsync = proc (core: ptr LoopCore) {.nimcall, gcsafe.} = ensurePump(core)
dispatcherDescriptors = descriptorsTaken
inc asyncAdapters

proc handlerLeft(ws: WebSocket) {.gcsafe, raises: [].}

proc complete(req: Request, failed: bool) {.gcsafe.} =
  ## 500 on failure, or the end of a response left open by it, which nobody else
  ## would finish (#456); then flush/resume the connection.
  if failed: req.failRequest()
  if req.core.hooks.kick != nil:
    req.core.hooks.kick(req.core.loopPtr, req.fd, req.gen, req.stream,
                        req.serial)

proc ordinaryFailure(core: ptr LoopCore, e: ref Exception): bool =
  ## Whether a watched body's error is the application's to hear of (#430).
  ## Worker work dropped because the client left is traffic, not a fault. Dropped
  ## by a request answered already it is one (#433), with a line of its own when
  ## there is no hook.
  if not (e of RequestGoneError): return true
  if not (ref RequestGoneError)(e).answered: return false
  if core.config.onError.prc != nil: return true
  noteDroppedWork()

proc reportFailure(req: Request, fut: Future[void]) =
  if req.core.ordinaryFailure(fut.error): req.reportError(fut.error)

proc reportFailure(ws: WebSocket, fut: Future[void]) =
  if ws.core.ordinaryFailure(fut.error):
    reportWsError(ws.core, ws.fd, ws.stream, fut.error)

proc brokeOff(req: Request, fut: Future[void], counted: int): bool =
  ## Did the body end without having done its part? One that was cancelled (chronos)
  ## has failed only if the request is still open and nobody is known to answer it:
  ## neither another body of the request that still runs, which may have cancelled
  ## this one, nor a worker with a file. Nor has it if the request is a WebSocket by
  ## now, whose callbacks go on. `counted`: this one's own part of futuresOf.
  when compiles(fut.cancelled):
    if fut.cancelled:
      let key = reqKey(req.fd, req.gen, req.stream, req.serial)
      if req.ownsConnection and WebSocket(core: req.core, fd: req.fd, gen: req.gen,
                                          stream: req.stream).isAttached: return false
      return req.core.futuresOf(key) == counted and not response(req).answerDue
  fut.failed

proc watch(req: Request, fut: Future[void]) =
  ## Attach completion handling to a running future: 500 on failure,
  ## then flush/resume the connection.
  # Install the pump even when the future completed without suspending: the
  # handler may have detached a task (an asyncCheck'ed or asyncSpawn'ed
  # producer) that suspends on the adapter's dispatcher and answers later. With
  # no pump on this loop thread nothing would ever poll that task, and the
  # request was never answered. Idempotent, and an idle pump costs nothing.
  ensurePump(req.core)
  if fut.finished:
    # Completed without suspending (httpbeast's nil-future case): any
    # send already ran inline during dispatch, so skip the callback
    # queue and the kick.
    if req.brokeOff(fut, counted = 0):
      req.reportFailure(fut)
      req.failRequest()
    return
  let watched = fut
  let target = req
  let key = reqKey(req.fd, req.gen, req.stream, req.serial)
  req.core.handlerWaits key          # the request stays readable (#492)
  onCompleted(watched):
    let failed = target.brokeOff(watched, counted = 1)
    if failed:
      forgetReported()
      target.reportFailure(watched)
    target.core.handlerDone key
    handlerLeft WebSocket(core: target.core, fd: target.fd, gen: target.gen,
                          stream: target.stream)
    complete(target, failed)

template doAsync*(req: Request, body: untyped) =
  ## Run `body` asynchronously on the loop thread; it must eventually
  ## call `res.send`. Captures are allowed.
  watch(req, runAsyncBody(body))

proc watchWs(ws: WebSocket, fut: Future[void], accepts = Request()) =
  ## Fire-and-forget for a WebSocket: drive the future to completion on the
  ## loop; an uncaught exception closes the socket with 1011 (there is no
  ## HTTP response to answer with a 500). With the request that `ws` is made
  ## from in `accepts`, only while the connection is still that one's: its handler
  ## may have refused, and a later one accepted (#518).
  proc fail(ws: WebSocket) =
    if (accepts.core == nil or accepts.ownsConnection) and ws.isAlive: ws.close(1011)
  ensurePump(ws.core)                # before the fast path, as in watch
  if fut.finished:
    if fut.failed:
      ws.reportFailure(fut)
      fail(ws)
    return
  let watched = fut
  let target = ws
  # One key, and so one place (asyncRunning), for all that runs for this WebSocket.
  let key = if accepts.core != nil: reqKey(accepts.fd, accepts.gen,
                                           accepts.stream, accepts.serial)
            else: reqKey(ws.fd, ws.gen, ws.stream, 0)
  ws.core.handlerWaits key
  let answers = accepts.core == nil and ws.beginAnswer
  onCompleted(watched):
    target.core.handlerDone key
    if answers: target.endAnswer
    handlerLeft target
    if watched.failed:
      forgetReported()
      target.reportFailure(watched)
      fail(target)

template doAsync*(ws: WebSocket, body: untyped) =
  ## Run `body` asynchronously on the loop thread in response to a
  ## WebSocket message: `await` async drivers, then reply with `ws.send`.
  ## Captures are allowed. Fire-and-forget: an uncaught exception closes
  ## the socket with 1011 rather than reaching the peer.
  ##
  ## ```nim
  ## ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
  ##   ws.doAsync:
  ##     let user = await db.getUser(data)
  ##     ws.send(user.toJson)
  ## ```
  watchWs(ws, runAsyncBody(body))

type
  AsyncRequestHandler* =
    proc (req: Request, res: Response): Future[void] {.gcsafe.}

# --- awaitable outbound backpressure (await res.drained) --------------------

proc failSoon[T](fut: Future[T], err: ref CatchableError) =
  ## Fail `fut` on a later turn of the event loop, never inside this call, because
  ## its request is over (#433). The call can come from inside the connection's
  ## teardown (a body sink or an onClose that closeConn is firing), so the handler
  ## unwinds from the pump instead, and a loop that catches the error and tries
  ## again yields to the loop on each turn rather than freezing its thread (the
  ## `drained()` rule, #408). onCompleted counts the wait as watched, so a graceful
  ## shutdown stays for it even when the caller is a detached task.
  let turn = newFuture[void]("vortex.gone")
  onCompleted(turn):
    if not fut.finished: fut.fail(err)
  try: completeSoon(turn)
  except CatchableError, Defect:
    if not turn.finished: turn.complete()   # no dispatcher (fd exhaustion)

proc completeSoon[T](fut: Future[T], val: T) =
  ## The same for an answer that is always there, such as the end of a body that is
  ## read again: a loop that never looks for it must not freeze the thread.
  let turn = newFuture[void]("vortex.again")
  onCompleted(turn):
    if not fut.finished: fut.complete(val)
  try: completeSoon(turn)
  except CatchableError, Defect:
    if not turn.finished: turn.complete()

proc cutOffError(): ref RequestGoneError =
  (ref RequestGoneError)(msg: cutOffMsg)

proc drained*(res: Response): Future[void] =
  ## Await until a streamed response's write backlog has drained (by the rule
  ## `res.onDrain` documents per protocol), so a producer can resume after
  ## `res.write` reported backpressure (returned false) without the onDrain
  ## callback trampoline:
  ##
  ##   res.sendHead(Http200, "application/octet-stream")
  ##   for chunk in source:
  ##     if not res.write(chunk): await res.drained()
  ##   res.finish()
  ##
  ## Safe to await at any other time too, after a write that returned true or
  ## from a timer: it first writes what is queued (an HTTP/1.1 or HTTP/2
  ## write made from an async continuation is otherwise held to the end of the
  ## loop's async pass), then with nothing left it completes at once (or on
  ## the next pass, if this response has had its share of this one, #502), and with
  ## a backlog left it completes once that drains (#403: on HTTP/2 a wait
  ## registered without a preceding false used to park forever). On HTTP/2
  ## "drained" is the under-the-mark rule, so it can complete with
  ## `bufferedAmount > 0` still; a flush-before-finish loop (`while
  ## res.bufferedAmount > 0: await res.drained()`) then waits for the next
  ## WINDOW_UPDATE or socket drain on each turn, and parks (without spinning)
  ## while the peer reads nothing.
  ##
  ## Any number of tasks may wait at once, and all go on, whether the drain or the
  ## end of the response lets them.
  ##
  ## Once the client has left, or vortex has ended the response for a reason of its
  ## own (a timeout, a shutdown), this fails with `RequestGoneError`, whether the
  ## wait began before that or after (#479). Let it unwind the producer: each
  ## `finally` runs, and vortex takes it for the ordinary event it is. Nothing is
  ## answered or logged, and `onComplete` reports the client gone.
  ##
  ## A response that the application ended itself (`res.finish()`, `res.abort()`, a
  ## buffered `res.send`, a HEAD over HTTP/2 or HTTP/3) is no error (#408): a wait
  ## parked here while another task does so resumes, and one started later
  ## completes on the next turn of the event loop. The next `res.write` returns
  ## false and is a no-op, so stop on `res.ended`. A producer that does not, and
  ## goes on with `await res.write`, runs to the end of its source, though each
  ## turn yields to the loop (an `await` on an already-completed Future does not,
  ## which froze the loop thread in exactly that loop).
  result = newFuture[void]("res.drained")
  if res.cutOff:
    failSoon(result, cutOffError())
    return
  if res.ended:
    completeSoon(result)
    return
  if res.bufferedAmount > 0 and res.fd >= 0 and
      res.core.hooks.flushNowHook != nil:
    # A write made while the async pump runs is held to the pump's end (#412),
    # so its bytes are still queued here. Put them on the socket now and
    # re-check: a `write` then `await res.drained()` loop otherwise parks on
    # every chunk and pays a full loop iteration for it. The flush can run a
    # drain callback; one that raises must not escape into the producer.
    try: res.core.hooks.flushNowHook(res.core.loopPtr, res.fd, res.gen)
    except Exception: discard
    if res.cutOff:
      failSoon(result, cutOffError())
      return
    if res.ended:
      completeSoon(result)
      return
  if res.bufferedAmount == 0 and not res.turnSpent:
    complete(result)
    return
  let fut = result
  res.addDrainWaiter proc (resume: bool): bool {.gcsafe, raises: [].} =
    result = not fut.finished
    if result and resume:
      try:
        if res.cutOff: failSoon(fut, cutOffError())
        else: complete(fut)
      except Exception: discard          # neither runtime runs a callback in it

proc write*(res: Response, data: string) {.async.} =
  ## Async streamed write with built-in backpressure: append `data`, and if that
  ## reported backpressure await the drain. The awaitable companion to the sync
  ## `res.write(openArray[char]): bool`; use inside `res.stream`:
  ##
  ##   res.stream(Http200, "text/csv"):
  ##     for row in rows: await res.write(row)
  ##
  ## (Forgetting `await` compiles -- the async transform discards the Future --
  ## but then skips backpressure; the write still happens.)
  ##
  ## Fails with `RequestGoneError` once the client has left, which ends the
  ## producer: see `drained`. On a response that the application itself has ended
  ## (`res.ended`) the write is a no-op and the await yields one loop turn (#408).
  if not write(res, data.toOpenArray(0, data.len - 1)):
    await res.drained()

# --- pull-based request-body reading (await req.read) -----------------------
#
# The core delivers the body push-style via req.onBody; this wraps that into an
# awaitable read(). A streamed request (a `streaming = true` route, or one the
# server's `streamRoute` predicate picked) gets a per-request reader, fed from
# onBody; the handler pulls chunks with `await req.read()`, getting "" at end of
# body.

# --- generic single-consumer awaitable reader ------------------------------
# A queue with at most one parked waiter, shared by the request-body reader
# (T = a body chunk string) and the WebSocket message reader (T = WsMessage):
# feed hands an item to a parked take, else enqueues; markEof records the
# terminal value; take drains the queue then returns that eof value, rejecting a
# concurrent second waiter. Every item handed to the consumer passes through
# dequeue, so onConsume (nil unless set) fires exactly once per item -- the body
# reader grants manualAck flow-control credit there.

type
  AwaitableReader[T] = ref object
    queue: Deque[T]
    closed: bool
    eofVal: T                      ## value handed out on/after end of stream
    eofTaken: bool                 ## take() has done so
    waiter: Future[T]              ## a take() suspended on an empty queue
    parked: bool                   ## `waiter` is counted in the backend's
                                   ## parked-op tally (see park / unpark)
    onConsume: proc (item: T) {.gcsafe, raises: [].}
    whole: bool                    ## body reader: the body ended for real, not
                                   ## at a teardown (req.bodyComplete, #434)
    touched: bool                  ## take() was called
    reading: WsReading             ## of a WebSocket's

proc park[T](r: AwaitableReader[T], fut: Future[T]) =
  ## Suspend a take() on this reader. Only a core callback running on the loop
  ## thread can ever complete the future handed back -- an inbound WebSocket
  ## message, a request-body chunk -- never the async runtime's own dispatcher,
  ## so tell the backend (trackParked): while every outstanding future is parked
  ## like this its pump has nothing to poll for and the loop may sleep. The
  ## `parked` flag keeps the tally idempotent, so re-parking over a waiter that
  ## was cancelled rather than completed cannot double-count.
  r.waiter = fut
  if not r.parked:
    r.parked = true
    trackParked()

proc unpark[T](r: AwaitableReader[T]) =
  ## The take() is no longer parked: it just got its value, or the reader is
  ## being dropped. Idempotent, so every drop site may call it unconditionally.
  r.waiter = nil
  if r.parked:
    r.parked = false
    untrackParked()

proc dequeue[T](r: AwaitableReader[T]): T =
  result = r.queue.popFirst()
  if r.onConsume != nil: r.onConsume(result)

proc feed[T](r: AwaitableReader[T], item: sink T) =
  ## Deliver an item: hand it to a parked take (via dequeue, so onConsume fires),
  ## else enqueue it. `sink` so the caller's freshly-built item is moved into the
  ## queue rather than copied into it: an inbound WebSocket message must be
  ## copied out of the pump's reusable frame buffer to be queued, but exactly
  ## once (#336).
  r.queue.addLast item
  if r.waiter != nil and not r.waiter.finished:
    let w = r.waiter
    r.unpark()
    w.complete(r.dequeue())

proc markEof[T](r: AwaitableReader[T], eofVal: T) =
  ## End of stream: record the terminal value and hand it to a parked take (a
  ## waiter is only parked on an empty queue, so nothing queued is skipped).
  r.closed = true
  r.eofVal = eofVal
  if r.waiter != nil and not r.waiter.finished:
    let w = r.waiter
    r.unpark()
    r.eofTaken = true
    w.complete(eofVal)

proc drained[T](r: AwaitableReader[T]): bool {.inline.} =
  ## Closed with the queue empty: nothing more will ever be handed out, so the
  ## owner may reap the reader's table entry.
  r.closed and r.queue.len == 0

proc take[T](r: AwaitableReader[T]): Future[T] =
  ## One pull: a queued item, the terminal eof value once drained, or park a
  ## single waiter (a concurrent second reader is rejected -- it would leak the
  ## first future). raises-safe under chronos's strict async effect tracking.
  result = newFuture[T]("AwaitableReader.take")
  r.touched = true
  if r.queue.len > 0:
    result.complete(r.dequeue())
  elif r.closed and not r.eofTaken:
    r.eofTaken = true
    result.complete(r.eofVal)
  elif r.closed: completeSoon(result, r.eofVal)
  elif r.waiter != nil and not r.waiter.finished:
    result.fail(newException(ValueError, "concurrent read on one reader is unsupported"))
  else:
    r.park(result)

# --- pull-based request-body reading (await req.read) -----------------------

var bodyReaders {.threadvar.}: Table[ReqKey, AwaitableReader[string]]
  ## Keyed like the core tables (fd, gen, stream, h1 request serial), so a
  ## handle kept past its request finds no reader instead of the next
  ## keep-alive request's (#407).

proc readerBodyComplete(key: ReqKey): bool {.nimcall, gcsafe.} =
  ## Answers `req.bodyComplete` once the core's own request state is gone (#434).
  ## Bounded by the handlers in flight: a reader leaves the table when its
  ## handler's future completes.
  {.gcsafe.}:
    let r = bodyReaders.getOrDefault(key)
    r != nil and r.whole

proc takeUnread(key: ReqKey, data: var string): bool {.nimcall, gcsafe.} =
  ## The handler registers a sink of its own (#439): hand over what the reader
  ## queued, unless the body was already being read through it.
  {.gcsafe.}:
    let r = bodyReaders.getOrDefault(key)
    if r == nil: return false
    if r.touched:
      r.markEof("")            # nothing feeds it now: release a parked read
      return false
    for chunk in r.queue: data.add chunk
    bodyReaders.del(key)
    true

proc toStr(a: openArray[char]): string =
  result = newString(a.len)
  if a.len > 0: copyMem(addr result[0], unsafeAddr a[0], a.len)

proc newBodyReader(req: Request): AwaitableReader[string] =
  ## A body reader whose onConsume grants manualAck flow-control credit for each
  ## consumed chunk: the peer may send more only once the handler has pulled it.
  ## ackBody reaches a loop hook (untyped effect); contain it.
  result = AwaitableReader[string](queue: initDeque[string]())
  let rq = req
  result.onConsume = proc (chunk: string) {.gcsafe, raises: [].} =
    try: rq.ackBody(chunk.len)
    except Exception: discard

proc read*(req: Request): Future[string] =
  ## Await the next request-body chunk in an async streaming handler; resolves
  ## to "" at end of body. For a request whose body streams: a router route with
  ## `streaming = true`, or one the server's `streamRoute` predicate picked
  ## (`newVortex(handler, streamRoute = streamPaths("/upload"))`).
  ##
  ## Anywhere else nothing feeds it, and it fails with a `ValueError` rather than
  ## pass for an empty body (#439): on a buffered route (use `req.body`), in a
  ## `doAsync` block of a sync handler (use `req.onBody`), or off the loop thread.
  ##
  ## "" also comes when the client went away partway through, so check
  ## `req.bodyComplete` after it before storing or acknowledging the upload; the
  ## answer stays right until the handler returns.
  ##
  ## Over HTTP/1.1 a client that sent `Expect: 100-continue` gets its
  ## `100 Continue` from the first read that has to wait for it, so a handler that
  ## answers without reading refuses the upload before any of it is sent (#428).
  ## `res.sendHead` sends it too, ahead of a 2xx status. Any other status refuses
  ## the body: a read after it gets "" at once unless some had been sent anyway.
  let r = bodyReaders.getOrDefault(reqKey(req.fd, req.gen, req.stream,
                                          req.serial))
  if r == nil:
    result = newFuture[string]("request.read")
    # A task the handler detached finds no reader either, once the handler has
    # returned: that is an end, whole or cut short as req.bodyComplete says.
    if req.core.threadId != getThreadId():
      result.fail(newException(ValueError,
        "req.read() belongs on the request's own loop thread"))
    elif req.bodyUnclaimed:
      result.fail(newException(ValueError,
        "req.read() has no body stream to read: the route is not streaming " &
        "(register it with streaming = true, pass newVortex a streamRoute, or " &
        "use req.body)"))
    else: completeSoon(result, "")
  else:
    result = r.take()
    if not result.finished:                    # it has to come from the client
      req.promptBody()
      req.endDeclinedBody()                    # which was told not to send it

proc streamToHandler(inner: AsyncRequestHandler): RequestHandler =
  let h = inner
  proc (req: Request, res: Response) {.gcsafe.} =
    {.gcsafe.}:
      let r = newBodyReader(req)
      let k = reqKey(req.fd, req.gen, req.stream, req.serial)
      # No 100 Continue yet: the handler may refuse the upload first (#428).
      req.attachSink(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        # Before the feed: it can resume the handler, which may ask at once.
        if last: r.whole = req.bodyComplete
        if chunk.len > 0: r.feed(toStr(chunk))
        if last: r.markEof(""), manualAck = true, prompt = false)
      bodyReaders[k] = r       # after onBody, which takes over from a reader here
      let fut = try: h(req, res)
                except Exception:      # chronos: a Defect before the first await
                  bodyReaders.del(k)
                  raise
      onCompleted(fut):
        # unpark before dropping: if the handler unwound while a read was still
        # parked, the tally would otherwise keep counting a reader nobody holds.
        # A read parked by a task the handler detached ends too, with "" like
        # every later read of this request, instead of never completing.
        let stale = bodyReaders.getOrDefault(k)
        if stale != nil:
          if not stale.drained: req.noteBodyDropped()
          stale.markEof("")
          stale.unpark()
        bodyReaders.del(k)
      watch(req, fut)

proc wsToHandler*(inner: AsyncRequestHandler): RequestHandler =
  ## Like toHandler, but with WebSocket completion semantics: an unhandled
  ## exception closes the socket with 1011 (not an HTTP 500), and there is no
  ## HTTP resume -- the upgraded connection is owned by the WebSocket.
  ##
  ## `Router.ws` wraps with this already, for both legs of the handshake. Use it
  ## directly for a route you register by hand whose handler completes as a
  ## WebSocket: a custom method, a `streamRoute`-style predicate, or a leg your
  ## own registration helper adds.
  ##
  ##   router.addRoute(HttpConnect, "/ws", wsToHandler(chat))
  ##
  ## `toHandler` is the wrong wrapper there for the reason above. This wrapper
  ## does not screen the request, though: a hand-registered route is matched on
  ## method and path alone, so the handler must check `req.isWebSocketUpgrade`
  ## itself and answer a non-handshake with a normal response. An HTTP/1.1
  ## proxy-style CONNECT (RFC 9110 9.3.6) matches a CONNECT route and carries no
  ## handshake, a plain GET matches a GET route, and an h2/h3 Extended CONNECT
  ## is classified on `:protocol` alone, so a missing or unsupported
  ## `Sec-WebSocket-Version` reaches the route too. `acceptWebSocket` refuses
  ## all of those (the handle comes back dead), but it answers none of them --
  ## the caller owns the response. `Router.ws` does that screening for you, on
  ## both legs; see `isWebSocketIntent` for the status it picks.
  let h = inner
  proc (req: Request, res: Response) {.gcsafe.} =
    {.gcsafe.}:
      let ws = WebSocket(core: req.core, fd: req.fd,
                         gen: req.gen, stream: req.stream)
      let fut = h(req, res)
      watchWs(ws, fut, req)
      onCompleted(fut):                # failed before it accepted: still a request
        if fut.failed and not response(req).responded: complete(req, failed = true)

proc wsGuarded(inner: AsyncRequestHandler): RequestHandler =
  ## Both legs of `Router.ws`: the handler runs only for a request that really
  ## is a handshake, and everything else is answered here instead of reaching
  ## it. Each leg can be matched by a request that never asked for a WebSocket
  ## -- an HTTP/1.1 proxy-style CONNECT (RFC 9110 9.3.6) or a plain GET (and a
  ## HEAD, which falls back to the GET slot) -- and the h2/h3 codecs classify an
  ## Extended CONNECT on `:protocol` alone, so one with a missing or unsupported
  ## `Sec-WebSocket-Version` arrives here too. Running the WebSocket handler on
  ## any of them would return without answering and park the connection
  ## (`responseTimeout` is off by default).
  ##
  ## The status follows RFC 6455 4.2.2(4), which RFC 8441 5 keeps for h2 and
  ## h3: a request that shows WebSocket intent but is not a completable
  ## handshake gets `426 Upgrade Required` plus the `Sec-WebSocket-Version: 13`
  ## this server speaks, so the client can retry; no intent at all gets a plain
  ## 400.
  let h = wsToHandler(inner)
  proc (req: Request, res: Response) {.gcsafe.} =
    {.gcsafe.}:
      if req.isWebSocketUpgrade: h(req, res)
      elif req.isWebSocketIntent:
        res.send(Http426, "426 Upgrade Required",
                 {"Sec-WebSocket-Version": "13"})
      else: res.send(Http400, "400 Bad Request")

proc ws*(r: Router, path: string, h: AsyncRequestHandler) =
  ## Register an async WebSocket handler for both spellings of the handshake: a
  ## GET with `Upgrade: websocket` over HTTP/1.1 (RFC 6455), and an Extended
  ## CONNECT with `:protocol = websocket` over HTTP/2 (RFC 8441) or HTTP/3 (RFC
  ## 9220). Write a plain `{.async.}` proc that accepts the socket and loops --
  ## e.g. with `ws.messages` -- and `await` freely; on an unhandled exception the
  ## socket closes with 1011. Prefer this over `get` for WebSocket routes: `get`
  ## would answer a failure with an HTTP 500 written into the WebSocket stream,
  ## and would never be reached by an h2/h3 client at all.
  ##
  ##   proc chat(req: Request, res: Response) {.async.} =
  ##     let ws = req.acceptWebSocket()
  ##     ws.messages(msg):
  ##       ws.send(msg)
  ##   router.ws("/chat", chat)
  ##
  ## Because the path carries a CONNECT route, CONNECT appears in the `Allow`
  ## header the router builds for a 405 or an automatic OPTIONS on it. Both legs
  ## are screened before the handler: a request that is not a handshake never
  ## reaches it, and is answered with a `426 Upgrade Required` carrying
  ## `Sec-WebSocket-Version: 13` if it asked for a WebSocket at all (a missing
  ## or unsupported version, RFC 6455 4.2.2(4)), or a 400 if it did not (an
  ## HTTP/1.1 proxy-style CONNECT, a plain GET or HEAD).
  ##
  ## `ws` registers both methods itself, so an app that used to add the CONNECT
  ## leg by hand beside it must drop that `addRoute`: registering the same
  ## method and path twice raises `RouteConflictError` at startup, as it does
  ## for any duplicate route.
  r.addRoute(HttpGet, path, wsGuarded(h))
  r.addRoute(HttpConnect, path, wsGuarded(h))

proc toHandler*(h: AsyncRequestHandler): RequestHandler =
  ## Adapt an async handler to the core handler type (route parameters
  ## arrive via req.params either way).
  ##
  ## A request the server's `streamRoute` predicate picks is served as by a
  ## `streaming = true` route: the handler runs at once and `await req.read()`
  ## pulls the body. Any other request is buffered, with the body in `req.body`.
  let inner = h
  let streamed = streamToHandler(h)
  proc (req: Request, res: Response) {.gcsafe.} =
    {.gcsafe.}:
      if req.isStreamed: streamed(req, res)
      else: watch(req, inner(req, res))

proc newVortex*(h: AsyncRequestHandler, config = initVortexConfig(),
                streamRoute: StreamRouteCb = nil): Vortex =
  ## Build a server directly from an async handler (wraps it with `toHandler`),
  ## so `newVortex(handler)` works without the explicit wrap. `streamRoute`
  ## decides per request which bodies stream to `req.read()` (see `toHandler`).
  newVortex(toHandler(h), config, streamRoute)

proc route(r: Router, meth: HttpMethod, path: string,
           h: AsyncRequestHandler, streaming: bool, maxBodySize: int) =
  # A streaming route is dispatched at headers-complete and pulls the body with
  # `await req.read()`, so it wraps with streamToHandler; a buffered route uses
  # the plain adapter. Pass `router.streamPredicate` to `start` so the loop
  # dispatches streaming routes early.
  let handler = if streaming: streamToHandler(h) else: toHandler(h)
  r.addRoute(meth, path, handler, streaming, maxBodySize)

proc get*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpGet, path, h, streaming, maxBodySize)
proc post*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpPost, path, h, streaming, maxBodySize)
proc put*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpPut, path, h, streaming, maxBodySize)
proc delete*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpDelete, path, h, streaming, maxBodySize)
proc patch*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpPatch, path, h, streaming, maxBodySize)
proc head*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpHead, path, h, streaming, maxBodySize)
proc options*(r: Router, path: string, h: AsyncRequestHandler, streaming = false,
           maxBodySize = -1) =
  r.route(HttpOptions, path, h, streaming, maxBodySize)

# --- pull-loop sugar + SSE backpressure -------------------------------------

template stream*(req: Request, chunk, body: untyped) =
  ## Consume a streaming request body with a pull loop: `body` runs once with
  ## `chunk: string` rebound each iteration, until end of body. On a clean exit,
  ## a `break` or `return` too, it auto-acks with an empty `200` **unless the handler already responded
  ## from inside the block** (so a `res.send(Http201, id)` / 4xx *inside* the
  ## loop wins). A response *after* the block is too late -- the 200 already
  ## went out on block exit -- so to reply once you've consumed the whole body,
  ## use the explicit `while (let c = await req.read(); c.len > 0)` loop instead.
  ## If `body` raises, the response is aborted and the exception propagates (a
  ## failed upload becomes a 500, never a 200). Use inside an async body.
  ##
  ## A body cut short (the client disconnected or reset partway) ends the loop
  ## too, but never sends the 200; it is an ordinary event, so nothing is raised
  ## and the code after the block runs. Check `req.bodyComplete` there before
  ## committing what the loop stored:
  ##
  ##   proc upload(req: Request, res: Response) {.async.} =
  ##     req.stream(chunk):
  ##       await save(chunk)         # -> empty 200 on success
  ##     if not req.bodyComplete: await discardPartial()
  block:
    let capturedReq = req
    var truncated = false            # a `break` in body is the app's choice,
    runBlock do:                     # only an end of input can be a cut (#434)
      while true:
        let chunk = await read(capturedReq)
        if chunk.len == 0:
          truncated = not capturedReq.bodyComplete
          break
        body
    do:
      let res = response(capturedReq)
      if not res.responded:
        # Truncated and still answerable is rare (a dead stream reads as
        # responded): a route that is not streaming-registered, say.
        if truncated: res.send(Http400, "incomplete request body")
        else: res.send(Http200)
    do:
      response(capturedReq).abort()

proc drained*(s: SseStream): Future[void] = s.response.drained()
  ## Await until the SSE stream's write backlog empties, so a producer can
  ## resume after `s.send` reported backpressure (returned false).

# --- awaitable WebSocket message reading (await ws.receive / ws.messages) ----
#
# Wraps the core's push ws.onMessage/onClose into an awaitable receive(), so an
# async handler loops over messages instead of nesting them in callbacks. The
# `messages` template is the WebSocket twin of `req.stream`; it owns
# onMessage/onClose while active (don't set them yourself). Setup/teardown live
# in raises-[] helpers (not the awaited receive) so the loop stays effect-clean
# under chronos's strict async effect tracking.

type
  WsMessage* = object
    ## One inbound WebSocket message, or the terminal close (`closed` = true,
    ## carrying the peer's `code`/`reason`).
    data*: string
    kind*: WsKind
    closed*: bool
    code*: uint16
    reason*: string

func queueCost(m: WsMessage): int = m.data.len + sizeof(WsMessage)
  ## What a queued message counts for: empty ones take memory too.

var wsReaders {.threadvar.}: Table[(int32, uint32, uint32), AwaitableReader[WsMessage]]
var unclaimed {.threadvar.}: Deque[(int32, uint32, uint32)]
  ## Readers whose close nobody was waiting for, oldest first.
const maxUnclaimed = 1024

proc noteBusy(r: AwaitableReader[WsMessage], ws: WebSocket, busy: bool) =
  ## `busy`: the loop has something to handle. Else it asks for more and there is
  ## none, or it has ended.
  if r.reading == nil: return
  r.reading.busy = busy
  if r.reading.held: ws.noteReading()

proc installWsReader*(ws: WebSocket) {.raises: [].} =
  ## Install ws.onMessage/onClose feeding a per-handle reader, so `receive` can
  ## pull messages. Called by `messages`; call it yourself before a manual
  ## `receive` loop. Idempotent; loop-thread only.
  try:
    let key = (ws.fd, ws.gen, ws.stream)
    if wsReaders.hasKey(key): return
    # The client may have left while the handler awaited something, before it
    # accepted or since. Nothing would ever feed a reader then, and the handler
    # waited in `receive` for good (#520). `receive` without a reader is `closed`.
    if not ws.closeDue: return
    let r = AwaitableReader[WsMessage](queue: initDeque[WsMessage](),
                                       reading: ws.beginReading)
    wsReaders[key] = r
    # Reading pauses while the queue is over the limit. That cannot lock up: only
    # taking a message lifts the pause, a handler that takes none has no use for
    # more, and one that ends the loop or closes the WebSocket lifts it as well.
    let limit = ws.core.config.maxWsReceiveQueue
    let queued = new int
    r.onConsume = proc(m: WsMessage) {.gcsafe, raises: [].} =
      queued[] -= m.queueCost
      if limit > 0 and queued[] <= limit div 2:
        ws.resumeReading()               # does nothing unless it is paused
    ws.onMessage = proc(s: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      let m = WsMessage(data: data, kind: kind)
      if r.reading == nil or not r.reading.left:
        r.noteBusy(s, true)              # before the feed, which may go on in the loop
      queued[] += m.queueCost
      r.feed(m)
      if limit > 0 and queued[] >= limit: s.pauseReading()
    ws.onClose = proc(s: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      let told = r.waiter != nil and not r.waiter.finished
      r.markEof(WsMessage(closed: true, code: code, reason: reason))
      r.unpark()                 # markEof already answered a live waiter; this
                                 # only clears a cancelled one from the tally
      # A handler busy with something else has yet to be told, code and reason
      # included: receive() reaps the entry when it hands them out. One that never
      # asks again must not leak it (R12), so only the last so many are kept.
      if told: wsReaders.del(key)
      else:
        unclaimed.addLast key
        if unclaimed.len > maxUnclaimed:
          let oldest = unclaimed.popFirst()
          let left = wsReaders.getOrDefault(oldest)
          if left != nil and left.drained: wsReaders.del(oldest)
  except Exception:
    discard

proc clearWsReader*(ws: WebSocket) {.raises: [].} =
  ## Drop the reader and stop feeding it (run when a `messages` loop ends).
  try:
    let key = (ws.fd, ws.gen, ws.stream)
    let r = wsReaders.getOrDefault(key)
    if r != nil:
      r.unpark()                # never leave a dropped reader in the parked tally
      r.noteBusy(ws, false)
    wsReaders.del(key)
    ws.onMessage = nil
    ws.onClose = nil
    ws.resumeReading()          # the client's close is still to be read
  except Exception:
    discard

proc handlerLeft(ws: WebSocket) =
  ## An async handler has ended. If it was the last one of a WebSocket, and nobody
  ## waits in `receive`, the message taken last is dealt with, and those to come are
  ## nobody's: a close of the client's does not wait for them. Costs nothing to those
  ## that read no WebSocket.
  if wsReaders.len == 0: return
  let r = wsReaders.getOrDefault((ws.fd, ws.gen, ws.stream))
  if r == nil or r.reading == nil or not ws.handlersEnded: return
  if r.waiter != nil and not r.waiter.finished: return    # a task of its own reads
  r.reading.left = true
  r.noteBusy(ws, false)

proc receive*(ws: WebSocket): Future[WsMessage] =
  ## Await the next WebSocket message; the result's `closed` is true (carrying
  ## the peer's `code`/`reason`) once the socket closes. The reader must be
  ## installed first (via `messages`, or `installWsReader`). Loop-thread only.
  let key = (ws.fd, ws.gen, ws.stream)
  let r = wsReaders.getOrDefault(key)
  if r == nil:
    result = newFuture[WsMessage]("ws.receive")
    completeSoon(result, WsMessage(closed: true))
  else:
    # Reap the entry once the terminal (closed) message is the thing being handed
    # out -- i.e. the queue was already drained and the reader closed. A pull that
    # merely dequeues the last data message must NOT delete yet: the next receive
    # still owes the closed message (with code/reason).
    let handingOutEof = r.drained
    if r.reading != nil: r.reading.left = false
    r.noteBusy(ws, r.queue.len > 0)      # it is done with the one before
    result = r.take()
    if handingOutEof: wsReaders.del(key)

template messages*(ws: WebSocket, msg, body: untyped) =
  ## Async loop over incoming WebSocket messages: `body` runs per text/binary
  ## message with `msg: string` in scope, until the peer closes. Sugar over
  ## `await ws.receive()` (the WebSocket twin of `req.stream`); owns
  ## ws.onMessage/onClose. Use in a WS-owned async context (`ws.doAsync:`):
  ##
  ##   proc chat(req: Request, res: Response) {.gcsafe.} =
  ##     let ws = req.acceptWebSocket()
  ##     ws.doAsync:
  ##       ws.messages(msg):
  ##         ws.send(msg)
  block:
    installWsReader(ws)
    try:
      while true:
        let m = await ws.receive()
        if m.closed: break
        let msg {.inject.} = m.data
        body
    finally:
      clearWsReader(ws)

template messages*(ws: WebSocket, msg, kindName, body: untyped) =
  ## Two-variable form of `messages`, `ws.messages(msg, kind): body`: `msg: string`
  ## plus `kind: WsKind` (`WsKind.Text` / `WsKind.Binary`), under names of your own.
  block:
    installWsReader(ws)
    try:
      while true:
        let m = await ws.receive()
        if m.closed: break
        let msg {.inject.} = m.data
        let kindName {.inject.} = m.kind       # not `kind`, which would name the field
        body
    finally:
      clearWsReader(ws)

# --- awaitable req.blocking (async) -----------------------------------------
# Overrides the core (sync, terminal) `blocking` for async programs: the block
# runs on the worker pool, its result is moved back, and the returned Future
# completes on the loop. The `vortex/asyncdispatch` and `vortex/chronos`
# facades re-export the core API `except blocking`, so async code sees only
# this awaitable form.

proc blockingRun*[A, R](req: Request,
    body: proc (req: Request, res: Response, args: A): R {.nimcall, gcsafe.},
    args: sink A): Future[R] =
  ## Internal helper behind the async `req.blocking(...)` macro. Runs `body` on
  ## a worker with the moved-in `args`, resolving the Future with its result (or
  ## failing it if the body raised, or never ran: RequestGoneError,
  ## PoolSaturatedError).
  let fut = newFuture[R]("req.blocking")
  let box = BlockingResultBox[A, R](body: body, args: args)
  box.onDone = proc (self: BlockingResultBase) {.gcsafe.} =
    let b = BlockingResultBox[A, R](self)     # downcast; closure captures fut only
    if b.err != nil:
      if b.err of RequestGoneError: failSoon(fut, b.err)
      else: fut.fail(b.err)
    else: fut.complete(b.value)
  ensurePump(req.core)
  dispatchBlockingResult(req, box)
  fut

proc blockingRun*[A](req: Request,
    body: proc (req: Request, res: Response, args: A) {.nimcall, gcsafe.},
    args: sink A): Future[void] =
  ## Void overload: the block responds itself (no value flows back). A void
  ## body doesn't infer `R = void` through the generic above, so it binds here.
  let fut = newFuture[void]("req.blocking")
  let box = BlockingResultBox[A, void](body: body, args: args)
  box.onDone = proc (self: BlockingResultBase) {.gcsafe.} =
    let b = BlockingResultBox[A, void](self)
    if b.err != nil:
      if b.err of RequestGoneError: failSoon(fut, b.err)
      else: fut.fail(b.err)
    else: fut.complete()
  ensurePump(req.core)
  dispatchBlockingResult(req, box)
  fut

macro blocking*(request: Request, args: varargs[untyped]): untyped =
  ## Run a block on the worker pool and suspend until it finishes, yielding its
  ## result (async form). Values named in the call are **moved** in and usable by
  ## name inside; `req`/`res` are injected. The block's last expression is the
  ## value; the `await` is implicit, so it reads like the sync form:
  ##
  ##   let report = req.blocking(user, cfg):
  ##     buildReport(user, cfg)          # runs on a worker; handler suspends here
  ##   res.send(Http200, report)
  ##
  ## Use inside an async handler. Capturing an unnamed surrounding local is a
  ## compile error (the block is a capture-free nimcall body), so only the named
  ## values cross the thread. Only value data may cross: a ref/ptr/closure (or a
  ## value with one nested) is rejected at compile time; move a uniquely-owned
  ## reference in with `isolate(...)` as a `var` (see the sync `blocking` docs).
  ##
  ## Raises `RequestGoneError` instead of running the block when the request is
  ## over: the client disconnected or reset the stream, or the response is
  ## complete (do worker work before answering). Never retry on it. Raises
  ## `PoolSaturatedError` when the worker pool is at `maxBlockingQueue`.
  let body = args[^1]
  var names: seq[NimNode]
  for i in 0 ..< args.len - 1: names.add args[i]
  let payload = genSym(nskParam, "payload")
  # prepArg statically rejects ref/ptr/closure args and extracts an isolate(...);
  # prepare into locals first, then build the tuple from them. The locals are
  # fields of the coroutine's environment, which the compiler copies from unless
  # told to move: the environment then shared an isolated ref with the worker.
  var prelude = newStmtList()
  var tup = nnkTupleConstr.newTree()
  for n in names:
    let a = genSym(nskVar, "barg")
    prelude.add newVarStmt(a, newCall(bindSym"prepArg", n))
    tup.add newCall(bindSym"move", a)
  var inner = newStmtList()
  for i, n in names:
    inner.add newLetStmt(n, nnkBracketExpr.newTree(payload, newLit(i)))
  inner.add body
  # Emit the `await` here: `await req.blocking(x): body` would bind the colon
  # block to `await`, not to `blocking`, so the macro adds it instead.
  result = newCall(ident"await", quote do:
    (block:
      `prelude`
      var moved = `tup`
      blockingRun(`request`, proc (req {.inject.}: Request,
          res {.inject.}: Response, `payload`: typeof(moved)): auto
          {.nimcall, gcsafe.} =
        `inner`, move moved)))

template blocking*(socket: WebSocket, message: string, body: untyped) =
  ## Re-provided for async programs (the facade hides the core `blocking`); same
  ## as the core WebSocket `blocking`: run `body` on a worker for one message.
  dispatchWsBlocking(socket, message,
    proc (ws {.inject.}: WebSocket, msg {.inject.}: string)
        {.nimcall, gcsafe.} =
      body)

proc teardownAdapter() {.nimcall, gcsafe.} =
  teardown()
  {.gcsafe.}:
    # The reader tables are threadvars, which nothing destroys when the thread
    # exits: their slot storage (2.5 KB once a table has held an entry) leaked
    # with every loop thread that ever streamed a body or read a WebSocket
    # through the adapter (#422). Any reader still in them belongs to a
    # connection that is gone.
    reset(bodyReaders)
    reset(wsReaders)
    reset(unclaimed)
