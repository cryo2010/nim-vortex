# Async-adapter conformance suite, shared by both backends (template method
# via a backend define): a plain build tests vortex/asyncdispatch (the default
# suite's tests/test_*.nim glob picks it up); compiling with -d:vortexChronos
# tests vortex/chronos (`nimble testchronos`; chronos is an opt-in dependency,
# so that build stays out of the default suite). The adapters share
# src/vortex/adapters/adapterimpl.nim, but the backend primitives
# (onCompleted, pump, pendingOps) differ, so the full scenario matrix runs
# against each backend.
import std/[unittest, net, httpcore, strutils, os, osproc, posix, atomics,
            exitprocs, monotimes, selectors, streams, sets]
import std/httpclient except Response
import std/times except milliseconds        # chronos exports its own
import vortex/[settings, server, routing]   # not `request`: its (sync) blocking
from vortex/request as syncreq import nil
import vortex/staticfiles                    # res.sendFile (fresh-server suite)
import ./drainhelper
import ./hooklog
import vortex/lifecycle
import ./helper                              # macro would clash with the async
import ./h2client
import ./wsclient
when defined(ssl): import ./tlsclient
import vortex/http2/frames
from vortex/connection import LoopCore, conn, totalPins, h3SlotOf, reqKey,
  noteClientLeft, clientLeftCap
from vortex/request import clientLeftMsg
from vortex/adapters/detachedfailure import failureSummary   # #423 log line
when defined(vortexChronos):
  import vortex/chronos as nhsasync          # adapter's; Request/Response via facade
  import pkg/chronos/config as chronosCfg    # chronosEventEngine (#419 CPU check)
  const suiteName = "chronos adapter"
  # chronos's sleepAsync takes a Duration; asyncdispatch's takes plain ms.
  template sleepMs(n: int): untyped = sleepAsync(n.milliseconds)
else:
  import vortex/asyncdispatch as nhsasync    # adapter's; Request/Response via facade
  import std/asyncnet                        # AsyncSocket (#419 I/O wait)
  const suiteName = "asyncdispatch adapter"
  template sleepMs(n: int): untyped = sleepAsync(n)

when defined(macosx):
  # tests/leakcheck.sh runs this suite under `leaks --atExit` with
  # MallocStackLogging set (leaks adds more Malloc* variables), and every child
  # inheriting them prints malloc's notices on stderr: keep those out of the
  # curl output the h2/h3 cases read.
  block:
    var mallocVars: seq[string]
    for k, _ in envPairs():
      if k.startsWith("Malloc"): mallocVars.add k
    for k in mallocVars: delEnv(k)

proc hRoot(req: Request, res: Response) {.async.} =
  # No await at all: completes synchronously through the async path.
  res.send(Http200, "sync-in-async")

proc hDelay(req: Request, res: Response) {.async.} =
  await sleepMs(150)                    # loop keeps serving meanwhile
  res.send(Http200, "slept")

proc hCapture(req: Request, res: Response) {.async.} =
  # Captures work: the future never leaves the loop thread.
  let who = req.param("name")
  await sleepMs(20)
  res.send(Http200, "hello " & who)

proc hFanIn(req: Request, res: Response) {.async.} =
  var total = 0
  for i in 1 .. 3:
    await sleepMs(10)
    total += i
  res.send(Http200, $total)

proc hBoom(req: Request, res: Response) {.async.} =
  await sleepMs(10)
  raise newException(ValueError, "async exploded")

proc hBoomSync(req: Request, res: Response) {.async.} =
  # Fails before any await: the future completes (failed) synchronously,
  # exercising the finished-future fast path in the adapter.
  raise newException(ValueError, "sync exploded")

proc hBlockingInside(req: Request, res: Response) {.async.} =
  await sleepMs(10)
  req.blocking:                          # sync escape inside async
    sleep(50)
    res.send(Http200, "worker done")

proc hBlockingValue(req: Request, res: Response) {.async.} =
  let name = req.param("name")
  let n = 3
  let data = req.blocking(name, n):      # awaitable: values moved in, result back
    sleep(20)
    name & ":" & $(n * 2)
  res.send(Http200, data)                # loop-side send after the await

const streamChunk = "0123456789abcdef".repeat(1024)   # 16 KiB
const streamCount = 100                                # 1.6 MiB, > respHighWater

proc hStream(req: Request, res: Response) {.async.} =
  # await res.write writes and awaits the drain under backpressure automatically.
  res.stream(Http200, "application/octet-stream"):
    for i in 0 ..< streamCount:
      await res.write(streamChunk)

proc hStreamRaw(req: Request, res: Response) {.async.} =
  # Manual outbound streaming with awaitable backpressure (write + await drain).
  res.sendHead(Http200, "text/plain")
  for i in 0 ..< 50:
    await res.write("chunk")
  res.finish()

proc hStreamEmit(req: Request, res: Response) {.async.} =
  # res.stream block form with the awaitable write (built-in backpressure).
  res.stream(Http200, "text/plain"):
    for i in 0 ..< 50: await res.write("chunk")


proc hHeadLate(req: Request, res: Response) {.async.} =
  # sendHead with no length after the first await, then an SSE-style loop that
  # keeps the handler future pending. A HEAD must get its head at once, not
  # when the loop ends (#410); a GET streams the ticks as usual.
  let n = parseInt(req.param("n"))
  await sleepMs(20)
  res.sendHead(Http200, "text/plain")
  var i = 0
  while req.isAlive and i < n:
    await sleepMs(100)
    discard res.write("tick")
    inc i
  res.finish()

proc hUpload(req: Request, res: Response) {.async.} =
  # Consume the whole body; no explicit response -> auto-200 on block exit.
  req.stream(chunk):
    discard chunk
    await sleepMs(0)                      # a real suspend mid-stream

proc hUploadReject(req: Request, res: Response) {.async.} =
  # Respond from inside the block: this overrides the auto-200.
  req.stream(chunk):
    if "BAD" in chunk:
      res.send(Http400, "bad chunk")
      return
  # a clean, unanswered exit still auto-200s (good body case)

proc hUploadBoom(req: Request, res: Response) {.async.} =
  req.stream(chunk):
    discard chunk
    raise newException(ValueError, "save failed")   # -> 500, never 200

proc hUploadRead(req: Request, res: Response) {.async.} =
  # Pull-based body streaming: await req.read() until "".
  var total = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    total += chunk.len
  res.send(Http200, "got " & $total)

var staleAsyncBuffered: Atomic[int]     # bufferedAmount through the kept handle
var staleAsyncDrained: Atomic[int]      # its `await res.drained()` completed
var staleAsyncWrite: Atomic[int]        # 1 = its write reported success

proc hStaleKeep(req: Request, res: Response) {.async.} =
  ## Request N of a keep-alive pair (#407): answer at once, then keep running
  ## past the request boundary holding `res`, while N+1 streams on the same
  ## connection. Every call through the kept handle must miss N+1: before the
  ## h1 request serial `drained` read N+1's backlog (and could replace its drain
  ## callback), the write spliced into N+1's chunked body, the finish ended it,
  ## and this future's completion kick resumed N+1 as "left mid-stream" and
  ## closed the connection under it.
  res.send(Http200, "kept")
  await sleepMs(100)                     # the connection moves on to N+1
  staleAsyncBuffered.store(res.bufferedAmount)
  await res.drained()                    # must complete, not park or hijack
  staleAsyncDrained.store(1)
  if res.write("STALE".toOpenArray(0, 4)): staleAsyncWrite.store(1)
  res.finish()

proc hStaleVictim(req: Request, res: Response) {.async.} =
  ## Request N+1: a streamed body that stays open across the kept handle's use.
  res.sendHead(Http200, "text/plain")
  discard res.write("part1|".toOpenArray(0, 5))
  await sleepMs(300)
  discard res.write("part2".toOpenArray(0, 4))
  res.finish()

proc hWs(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync:
      await sleepMs(15)                   # adapter await, loop keeps serving
      ws.send("async: " & data)

proc hWsMsg(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg):                          # async iterator over messages
    ws.send("echo: " & msg)

proc hWsIdle(req: Request, res: Response) {.async.} =
  # Like hWsMsg, but the reply suspends on the async runtime again after the
  # message wakes the parked receive -- the ordering the idle-socket test below
  # pins down.
  let ws = req.acceptWebSocket()
  ws.messages(msg):
    await sleepMs(10)
    ws.send("slept: " & msg)

# --- a coroutine parked on a drain while another task ends the response (#408)
#
# The producer fills the stream until `write` reports backpressure against a
# peer that reads nothing (HTTP/1.1: a client that never recv()s; HTTP/2: a
# 16 KiB stream window it never credits; HTTP/3: curl --limit-rate), then parks
# in `await res.drained()` (or `await res.write`, which awaits it after a
# false verdict) while a second task ends the response. finish/abort used to
# drop the drain callback, the only thing that completes that Future, so the
# coroutine stayed parked until the connection died: the HTTP/1.1 write
# timeout (30 s), or for an idle-looking h2 connection, longer still.

var parkResumeMs, parkWasParked, parkWriteAfter, parkDrainedAgain,
    parkEnded, parkResponded, parkBytes, parkDone: Atomic[int]

proc resetPark() =
  for a in [addr parkResumeMs, addr parkWasParked, addr parkWriteAfter,
            addr parkDrainedAgain, addr parkEnded, addr parkResponded,
            addr parkBytes, addr parkDone]:
    a[].store(-1)

const
  parkChunk = 64 * 1024
  parkEndAfterMs = 100      ## the second task ends the response this late
  parkDeclared = 1 shl 30   ## the "short" route declares far more than it sends

proc hParked(req: Request, res: Response) {.async.} =
  ## /park/<how>/<kind>: how = drained | write, kind = abort | finish | short
  ## (finish under a missed Content-Length, the internal abort) | trailers.
  let how = req.param("how")
  let kind = req.param("kind")
  if kind == "short":
    res.sendHead(Http200, "application/octet-stream", contentLength = parkDeclared)
  else:
    res.sendHead(Http200, "application/octet-stream")
  var chunk = newString(parkChunk)
  for i in 0 ..< chunk.len: chunk[i] = char(byte(i mod 251))
  var sent = 0
  let r = res
  let endAt = new(float)               # when the second task ended it
  proc ender() {.async.} =
    await sleepMs(parkEndAfterMs)
    endAt[] = epochTime()
    if kind == "abort": r.abort()
    else:
      if kind == "trailers": r.trailers["x-done"] = "1"
      r.finish()
  let endFut = ender()                 # a second task on the same response
  var waitStart = 0.0
  # Fill until the verdict says backpressure and park; a genuine drain (the
  # kernel's send buffer can still grow on HTTP/1.1) just goes round again, so
  # the wait that counts is the one the end of the response resumes.
  while sent < 512 * 1024 * 1024:
    while sent < 512 * 1024 * 1024:
      sent += chunk.len
      if not res.write(chunk.toOpenArray(0, chunk.high)): break
    waitStart = epochTime()
    if how == "write":
      sent += chunk.len
      await res.write(chunk)           # write + await drained() on the false
    else:
      await res.drained()
    if res.ended: break
  let resumedAt = epochTime()
  # Parked before the end, and resumed after it, within the bound below.
  parkWasParked.store(if endAt[] > 0 and waitStart < endAt[]: 1 else: 0)
  parkResumeMs.store(int((resumedAt - endAt[]) * 1000))
  parkWriteAfter.store(
    if res.write(chunk.toOpenArray(0, 15)): 1 else: 0)  # must refuse, no-op
  # A new drained() on the ended response completes, but on a later loop turn
  # (not inside the call), so a loop that ignores the verdict still yields.
  let again = res.drained()
  let againSync = again.finished
  await again
  parkDrainedAgain.store(if againSync: 0 else: 1)
  parkEnded.store(if res.ended: 1 else: 0)
  parkResponded.store(if res.responded: 1 else: 0)
  parkBytes.store(sent)
  await endFut
  parkDone.store(1)

proc waitPark(ms = 5000): bool =
  ## The parked coroutine ran to its end (it resumed and recorded its checks).
  let deadline = epochTime() + ms / 1000
  while epochTime() < deadline:
    if parkDone.load() == 1: return true
    sleep(10)
  false

template checkResumedOnEnd() =
  ## The parked coroutine resumed because the response ended, promptly (not on
  ## a connection timeout), and then saw a dead response.
  check waitPark()
  check parkWasParked.load() == 1        # waiting when the other task ended it
  check parkResumeMs.load() >= 0
  check parkResumeMs.load() < 2000       # prompt: the h1 write timeout is 30 s
  check parkWriteAfter.load() == 0       # write returns false on it
  check parkDrainedAgain.load() == 1     # a new drained() completes, next turn
  check parkEnded.load() == 1
  check parkResponded.load() == 1


# --- a drain wait parked before the head, answered by a buffered send (#408) --
#
# On HTTP/1.1 `bufferedAmount` is the connection's pending output, so behind an
# earlier pipelined response that is still queued `await res.drained()` parks
# before any head. Another task then answers with a buffered `res.send`; that
# went straight to the keep-alive reset, which dropped the drain callback with
# the rest of the request state, so the wait stayed parked for good.

const preBigLen = 8 * 1024               ## of each response ahead of /pre-parked

proc preBigByte(i: int): char = char(byte((i * 7 + 3) mod 251))

var preServed, preBacklog: Atomic[int]   ## see fillUnread
var preBuffered, preResolved, preResolveMs, preEnded, preWrite: Atomic[int]

proc hPreBig(req: Request, res: Response) {.async.} =
  var body = newString(preBigLen)
  for i in 0 ..< body.len: body[i] = preBigByte(i)
  preBacklog.store(res.bufferedAmount)
  preServed.atomicInc
  res.send(Http200, body)

proc hPreParked(req: Request, res: Response) {.async.} =
  let r = res
  let sentAt = new(float)
  proc answer() {.async.} =
    await sleepMs(50)
    sentAt[] = epochTime()
    r.send(Http200, "pre")             # a buffered send from a second task
  let other = answer()
  preBuffered.store(res.bufferedAmount)
  await res.drained()                  # parks: /big is still queued
  preResolveMs.store(int((epochTime() - sentAt[]) * 1000))
  preResolved.store(1)
  preEnded.store(if res.ended: 1 else: 0)
  preWrite.store(if res.write("late".toOpenArray(0, 3)): 1 else: 0)
  await other

# --- a producer that ignores write's verdict after another task ends it -------
#
# `drained()` on an ended response used to complete inside the call, and an
# `await` on a completed Future never yields, so `while true: await
# res.write(...)` ignoring the verdict froze the loop thread once a second task
# aborted the response. It now completes on the next loop turn: each turn of
# such a loop yields, and other connections are served meanwhile.

const runawaySecs = 2.0                  ## how long the producer goes on

var runawayIter, runawayEnded, runawayWrite, runawayDone, pingAtIter: Atomic[int]

proc hRunaway(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "application/octet-stream")
  let chunk = repeat('r', 64 * 1024)
  let r = res
  proc ender() {.async.} =
    await sleepMs(100)
    r.abort()
  let endFut = ender()
  let until = epochTime() + runawaySecs   # in time: turns have no fixed length
  var i = 0
  while epochTime() < until:
    inc i
    runawayIter.store(i)
    await res.write(chunk)             # verdict ignored on purpose
  runawayEnded.store(if res.ended: 1 else: 0)
  runawayWrite.store(if res.write(chunk.toOpenArray(0, 15)): 1 else: 0)
  await endFut
  runawayDone.store(1)

proc hPing(req: Request, res: Response) {.async.} =
  pingAtIter.store(runawayIter.load())
  res.send(Http200, "pong")

# --- a buffered send from a detached task (#412) ------------------------------
#
# The handler starts a producer it does not await and returns, so the handler's
# future (and with it the adapter's completion kick) completes before the
# producer's buffered `res.send`. That send filled the write buffer and nothing
# flushed it or resumed the pipeline: the response left only when the client's
# next request arrived, and that request was never answered.

template detach(f: untyped) =
  when defined(vortexChronos): asyncSpawn f
  else: asyncCheck f

proc producerBuffered(res: Response) {.async.} =
  await sleepMs(100)
  res.send(Http200, "detached buffered")

proc hDetachedBuf(req: Request, res: Response) {.async.} =
  await sleepMs(10)
  detach producerBuffered(res)          # the handler future completes first

proc hSendThenLinger(req: Request, res: Response) {.async.} =
  # The other order: a buffered send after an await, then the handler keeps
  # running. The send answers the request (and serves a pipelined one) at
  # once; the completion kick that follows holds a stale serial (#407).
  await sleepMs(10)
  res.send(Http200, "answered early")
  await sleepMs(300)

proc hStreamLate(req: Request, res: Response) {.async.} =
  # A streamed body produced after awaits, so sendHead, both writes and finish
  # run from the async pump, after the loop's h3Drive for that iteration.
  await sleepMs(30)
  res.sendHead(Http200, "text/plain")
  discard res.write("late-".toOpenArray(0, 4))
  await sleepMs(30)
  discard res.write("stream".toOpenArray(0, 5))
  res.finish()

proc hBatch(req: Request, res: Response) {.async.} =
  # Many of these on one h2 connection wake in the same pump pass (#412).
  await sleepMs(80)
  res.send(Http200, "batched")

proc hCloseLinger(req: Request, res: Response) {.async.} =
  # Answer, then keep running well past the send: the handler's completion
  # kick lands on a connection the send already moved into its linger close.
  await sleepMs(10)
  res.send(Http200, "linger-close")
  await sleepMs(2500)

proc drainBoom(r: Response) {.gcsafe.} =
  raise newException(ValueError, "drain boom")

proc hRaiseDrain(req: Request, res: Response) {.async.} =
  # The write's flush is held to the pump's end, so the raising callback runs
  # from the loop's release of that hold rather than inside `res.write`.
  await sleepMs(5)
  res.sendHead(Http200, "text/plain")
  res.onDrain drainBoom
  discard res.write("abc".toOpenArray(0, 2))
  await sleepMs(300)
  res.finish()

var drainedAtOnce: Atomic[int]           # 1 = drained() was complete on return

proc hDrainedNow(req: Request, res: Response) {.async.} =
  # A small write on an idle socket, then drained(): the write's flush is held
  # to the pump's end, and drained() must put the bytes out itself rather than
  # park on the drain kick (a loop iteration per chunk).
  await sleepMs(5)
  res.sendHead(Http200, "text/plain")
  let chunk = "d".repeat(1024)
  discard res.write(chunk.toOpenArray(0, chunk.len - 1))
  let f = res.drained()
  drainedAtOnce.store(if f.finished: 1 else: 0)
  await f
  res.finish()

proc waitCount(v: var Atomic[int], n: int, ms = 15_000): bool =
  for _ in 0 ..< ms div 10:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

# --- req.bodyComplete (#434) --------------------------------------------------
# What an async upload handler concluded about its body, for the tests to poll:
# each handler run ends in exactly one of the two counters.

var upOpened: Atomic[int]          # upload handlers that got a first look
var upWhole: Atomic[int]           # handlers that finished on a complete body
var upCut: Atomic[int]             # handlers that finished on a truncated one
var upBytes: Atomic[int]           # body bytes the handlers read
var upFlips: Atomic[int]           # answers that changed while draining

proc resetUploads() =
  for v in [addr upOpened, addr upWhole, addr upCut, addr upBytes, addr upFlips]:
    v[].store(0)

proc hCutRead(req: Request, res: Response) {.async.} =
  upOpened.atomicInc
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    upBytes.atomicInc(chunk.len)
  await sleepMs(20)                       # the connection's slot is long freed
  if req.bodyComplete: upWhole.atomicInc
  else: upCut.atomicInc
  res.send(Http200, "stored")

proc hCutStream(req: Request, res: Response) {.async.} =
  upOpened.atomicInc
  req.stream(chunk):
    upBytes.atomicInc(chunk.len)
  # A cut body ends the block normally: a disconnect is not a server fault.
  if req.bodyComplete: upWhole.atomicInc
  else: upCut.atomicInc

proc hCutLate(req: Request, res: Response) {.async.} =
  ## Reads nothing until the client is gone, then drains what was queued.
  upOpened.atomicInc
  if req.header("x-wait") == "whole":
    while not req.bodyComplete: await sleepMs(5)
    upWhole.atomicInc
  while req.isAlive: await sleepMs(5)
  let first = req.bodyComplete
  while true:
    let chunk = await req.read()
    if req.bodyComplete != first: upFlips.atomicInc
    if chunk.len == 0: break
    upBytes.atomicInc(chunk.len)
  if first: upWhole.atomicInc
  else: upCut.atomicInc

proc hBufferedLate(req: Request, res: Response) {.async.} =
  ## Buffered route: the whole body was there, whatever the client does next.
  upOpened.atomicInc
  while req.isAlive: await sleepMs(5)
  if req.bodyComplete: upWhole.atomicInc
  else: upCut.atomicInc

# Async sinks where the body does not stream in: registered after an await, or
# on a request dispatched as buffered (a server without the stream predicate).

proc hSinkRead(req: Request, res: Response) {.async.} =
  upOpened.atomicInc
  var n = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    n += chunk.len
  res.send(Http200, $n & "," & $req.bodyComplete)

proc hSinkStream(req: Request, res: Response) {.async.} =
  var n = 0
  req.stream(chunk):
    n += chunk.len
    if n == 5: res.send(Http200, $n & "," & $req.bodyComplete)

proc countSink(req: Request, onEnd: proc(n: int) {.gcsafe.}) {.raises: [].} =
  ## req.onBody can run the sink there and then, so chronos's async procs, which
  ## track exceptions, cannot call it bare.
  try:
    var n = 0
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      n += chunk.len
      upBytes.atomicInc(chunk.len)
      if last: onEnd(n)
  except Exception: discard

proc hSinkLate(req: Request, res: Response) {.async.} =
  ## A sync sink registered by a continuation, on a route with no reader.
  upOpened.atomicInc
  await sleepMs(50)
  countSink(req, proc(n: int) {.gcsafe.} =
    res.send(Http200, $n & "," & $req.bodyComplete))

proc hSinkSecond(req: Request, res: Response) {.async.} =
  ## The reader has the whole body; a sink on top of it gets none.
  var n = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    n += chunk.len
  let own = req.bodyComplete
  var late = "unset"
  countSink(req, proc(n: int) {.gcsafe.} =
    late = $n & "," & $req.bodyComplete)
  res.send(Http200, $n & "," & $own & ";" & late)

proc hCutBlocking(req: Request, res: Response) {.async.} =
  let early = req.blocking: req.bodyComplete
  upOpened.atomicInc
  while (await req.read()).len > 0: discard
  let late = req.blocking: req.bodyComplete
  res.send(Http200, $early & "," & $late)

proc hNoReader(req: Request, res: Response) {.gcsafe.} =
  ## A sync streaming route: nothing feeds `req.read` here, so the pull loop
  ## fails instead of passing for an empty upload (#439).
  req.doAsync:
    req.stream(chunk):
      discard chunk

# --- a response completed before its request body ------------------------------

var earlyCanary: Atomic[int]       # requests found inside a body: must stay 0

proc earlyReader(req: Request) {.async.} =
  ## Parked in req.read() when the answer goes out: it must be released.
  while (await req.read()).len > 0: discard
  if req.bodyComplete: upWhole.atomicInc
  else: upCut.atomicInc

proc hEarlySend(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  res.send(Http403, "denied")

proc hEarlyInline(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  res.send(Http403, "denied")        # no await: answered from the dispatch

proc hEarlyFinish(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  res.sendHead(Http403, "text/plain")
  await res.write("denied")
  res.finish()

proc hEarlyAbort(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  res.sendHead(Http403, "text/plain")
  await res.write("denied")
  res.abort()

proc hEarlyRaise(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  raise newException(ValueError, "failed before the body arrived")

proc hEarlyRaiseMid(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  res.sendHead(Http403, "text/plain")
  await res.write("denied")
  raise newException(ValueError, "failed with the response open")

proc hEarlyAwaitWorker(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  let verdict = req.blocking:
    sleep(30)
    "denied"
  res.send(Http403, verdict)

proc hEarlySse(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  let s = res.sse()
  s.send("denied")
  await s.drained()
  s.close()

proc hEarlyRedirect(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  await sleepMs(30)
  res.redirect("/elsewhere", preserveMethod = true)

var earlyThreads: array[8, Thread[Response]]   # threads the app owns
var earlyThreadsUsed = 0                       # loop thread only
proc earlyFromThread(res: Response) {.thread.} =
  sleep(30)
  res.send(Http403, "denied")

proc hEarlyThread(req: Request, res: Response) {.gcsafe, async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  {.cast(gcsafe).}:
    createThread(earlyThreads[earlyThreadsUsed], earlyFromThread, res)
    inc earlyThreadsUsed

proc hEarlyWorker(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  let done = req.blocking:
    sleep(30)
    res.send(Http403, "denied")        # answered from the worker's outbox
    true
  discard done

proc answerLater(res: Response) {.async.} =
  await sleepMs(30)
  res.send(Http403, "denied")

proc hEarlyDetached(req: Request, res: Response) {.async.} =
  detach earlyReader(req)
  upOpened.atomicInc
  detach answerLater(res)              # the handler's own future completes first

proc hEarlyCanary(req: Request, res: Response) {.async.} =
  earlyCanary.atomicInc
  res.send(Http200, "canary")

var appRouter = newRouter()
appRouter.post("/early/send", hEarlySend, streaming = true)
appRouter.post("/early/inline", hEarlyInline, streaming = true)
appRouter.post("/early/finish", hEarlyFinish, streaming = true)
appRouter.post("/early/abort", hEarlyAbort, streaming = true)
appRouter.post("/early/raise", hEarlyRaise, streaming = true)
appRouter.post("/early/raise-mid", hEarlyRaiseMid, streaming = true)
appRouter.post("/early/await-worker", hEarlyAwaitWorker, streaming = true)
appRouter.post("/early/worker", hEarlyWorker, streaming = true)
appRouter.post("/early/detached", hEarlyDetached, streaming = true)
appRouter.post("/early/sse", hEarlySse, streaming = true)
appRouter.post("/early/redirect", hEarlyRedirect, streaming = true)
appRouter.post("/early/thread", hEarlyThread, streaming = true)
appRouter.get("/early/canary", hEarlyCanary)
appRouter.post("/cut-read", hCutRead, streaming = true)
appRouter.post("/cut-stream", hCutStream, streaming = true)
appRouter.post("/sink/read", hSinkRead, streaming = true)
appRouter.get("/sink/read", hSinkRead, streaming = true)
appRouter.post("/sink/stream", hSinkStream, streaming = true)
appRouter.addRoute(HttpPost, "/sink/late", toHandler(hSinkLate), streaming = true)
appRouter.post("/sink/second", hSinkSecond, streaming = true)
appRouter.post("/cut-late", hCutLate, streaming = true)
appRouter.post("/cut-buffered", hBufferedLate)
appRouter.post("/cut-blocking", hCutBlocking, streaming = true)
appRouter.addRoute(HttpPost, "/no-reader", RequestHandler(hNoReader),
                   streaming = true)
appRouter.get("/pre-big", hPreBig)
appRouter.get("/pre-parked", hPreParked)
appRouter.get("/runaway", hRunaway)
appRouter.get("/ping", hPing)
appRouter.get("/park/:how/:kind", hParked)
appRouter.get("/ws", hWs)
appRouter.ws("/wsmsg", hWsMsg)
appRouter.ws("/wsidle", hWsIdle)
appRouter.get("/", hRoot)
appRouter.get("/delay", hDelay)
appRouter.get("/hello/:name", hCapture)
appRouter.get("/fan", hFanIn)
appRouter.get("/stale-keep", hStaleKeep)
appRouter.get("/stale-victim", hStaleVictim)
appRouter.get("/boom", hBoom)
appRouter.get("/boomsync", hBoomSync)
appRouter.get("/worker", hBlockingInside)
appRouter.get("/worker-value/:name", hBlockingValue)
appRouter.get("/stream", hStream)
appRouter.get("/streamraw", hStreamRaw)
appRouter.get("/streamemit", hStreamEmit)
appRouter.get("/headlate/:n", hHeadLate)
appRouter.get("/detached-buf", hDetachedBuf)
appRouter.get("/send-linger", hSendThenLinger)
appRouter.get("/streamlate", hStreamLate)
appRouter.get("/batch", hBatch)
appRouter.get("/close-linger", hCloseLinger)
appRouter.get("/raise-drain", hRaiseDrain)
appRouter.get("/drained-now", hDrainedNow)
appRouter.post("/upload", hUpload, streaming = true)
appRouter.post("/upload-reject", hUploadReject, streaming = true)
appRouter.post("/upload-boom", hUploadBoom, streaming = true)
appRouter.post("/upload-read", hUploadRead, streaming = true)

# --- a fresh server: a detach with no await, a saturated pool, shutdown ------
#
# Its own server, so the first request it serves is one whose handler never
# suspends (no earlier handler has installed the adapter's pump on its loop
# thread), with one worker and a one-deep queue so a `blocking:` dispatch can be
# refused, and so the last test can time its shutdown.

proc hNoAwait(req: Request, res: Response) {.async.} =
  # Detach and return without ever suspending: the handler's future is already
  # complete when the adapter sees it (the watch fast path).
  detach producerBuffered(res)

var hogsRunning: Atomic[int]             # bumped by a hog body once dequeued

proc hHog(req: Request, res: Response) {.async.} =
  req.blocking:                          # occupies the single worker (or queues)
    discard hogsRunning.fetchAdd(1)
    sleep(1500)
    res.send(Http200, "hog")

var detFile: string                      # set before the server starts

proc producerFile(res: Response) {.async.} =
  await sleepMs(50)
  {.gcsafe.}:
    res.sendFile(detFile)                # refused by the saturated pool: 503

proc hDetFile(req: Request, res: Response) {.async.} =
  detach producerFile(res)

proc heartbeat() {.async.} =
  while true:
    await sleepMs(10_000)                # an app-owned timer no request waits on

var beatStarted {.threadvar.}: bool

proc hBeat(req: Request, res: Response) {.async.} =
  if not beatStarted:
    beatStarted = true
    detach heartbeat()
  res.send(Http200, "beating")

# --- a route's own maxBodySize on async handlers (#429) ----------------------

var limitRuns: Atomic[int]
proc hLimitBuffered(req: Request, res: Response) {.async.} =
  limitRuns.atomicInc
  res.send(Http200, "got " & $req.body.len)

block:
  let limitRouter = newRouter()
  limitRouter.post("/buf", hLimitBuffered, maxBodySize = 1000)
  limitRouter.put("/buf", hLimitBuffered, maxBodySize = 300_000)
  limitRouter.post("/str", hUploadRead, streaming = true, maxBodySize = 1000)
  limitRouter.put("/str", hUploadRead, streaming = true, maxBodySize = 300_000)
  suite "per-route maxBodySize, async handlers (#429)":
    withServer(limitRouter.toHandler, initVortexConfig(numThreads = 1,
        maxBodySize = 100_000), limitRouter.streamPredicate, lsrv):
      proc ask(meth, path: string, size: int, chunked: bool): string =
        let s = connectTimeout(lsrv.port, 5000)
        defer: s.close()
        s.send(meth & " " & path & " HTTP/1.1\r\nHost: h\r\n" & (
          if chunked: "Transfer-Encoding: chunked\r\n\r\n" & size.toHex(8) &
                      "\r\n" & "x".repeat(size) & "\r\n0\r\n\r\n"
          else: "Content-Length: " & $size & "\r\n\r\n" & "x".repeat(size)))
        let r = s.readHttpResponse(5000)
        r.head.split(' ')[1] & " " & r.body
      for path in ["/buf", "/str"]:
        for chunked in [false, true]:
          test "raised and lowered, " & path & " chunked: " & $chunked:
            check ask("POST", path, 1000, chunked) == "200 got 1000"
            check ask("PUT", path, 300_000, chunked) == "200 got 300000"
            let before = limitRuns.load
            check ask("POST", path, 1001, chunked).startsWith("413")
            check ask("PUT", path, 300_001, chunked).startsWith("413")
            check limitRuns.load == before

# --- sendFile and an async handler that outlives the call (#424) --------------

var awaitedFile: string
proc hFileAwaited(req: Request, res: Response) {.async.} =
  var path: string
  {.cast(gcsafe).}: path = awaitedFile
  let found = req.blocking(path):
    res.sendFile(path)
    true
  doAssert found

proc hFileThenSleep(req: Request, res: Response) {.async.} =
  {.cast(gcsafe).}: res.sendFile(awaitedFile)
  await sleepMs(20)                    # completes with the file still going out

block:
  awaitedFile = getTempDir() / ("vortex_adapter_file_" & $getCurrentProcessId())
  const size = 24 * 1024 * 1024
  writeFile(awaitedFile, "f".repeat(size))
  let fileRouter = newRouter()
  fileRouter.get("/awaited", hFileAwaited)
  fileRouter.get("/sleep", hFileThenSleep)
  fileRouter.get("/ping", hPing)
  suite "sendFile outlived by its async handler (#424)":
    withServer(fileRouter.toHandler, initVortexConfig(numThreads = 1), fsrv):
      for path in ["/awaited", "/sleep"]:
        test "the whole file arrives and the connection goes on, " & path:
          let s = connectTimeout(fsrv.port, 8000)
          defer: s.close()
          s.send("GET " & path & " HTTP/1.1\r\nHost: h\r\n\r\n")
          sleep 200                    # unread: the handler is long done
          let r = s.readHttpResponse(8000)
          check r.head.startsWith("HTTP/1.1 200")
          check r.body.len == size
          s.send("GET /ping HTTP/1.1\r\nHost: h\r\n\r\n")
          check s.readHttpResponse(8000).head.startsWith("HTTP/1.1 200")
  removeFile(awaitedFile)

block:
  let freshRouter = newRouter()
  freshRouter.get("/noawait", hNoAwait)
  freshRouter.get("/hog", hHog)
  freshRouter.get("/det-file", hDetFile)
  freshRouter.get("/beat", hBeat)
  detFile = getTempDir() / ("vortex_adapter_det_" & $getCurrentProcessId())
  writeFile(detFile, "file body")
  var fresh = newVortex(freshRouter.toHandler, initVortexConfig(
    numThreads = 1, workerThreads = 1, maxBlockingQueue = 1)).start(0)
  var closed = false
  defer:
    if not closed: fresh.close()
    removeFile(detFile)

  suite suiteName & " (fresh server)":
    test "a detach from a handler that never suspends is answered (#412)":
      # First request on this server: nothing has installed the pump yet, and
      # the handler's future is complete on return, so the producer's timer was
      # never polled and the request was never answered.
      let s = connectTimeout(fresh.port, 3000)
      defer: s.close()
      let t0 = epochTime()
      s.send("GET /noawait HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse(2000)
      check r.ok and r.body == "detached buffered"
      check epochTime() - t0 < 1.0

    test "a detached sendFile refused by a saturated pool answers 503 at once (#412)":
      # One hog runs, one queues: the pool is at maxBlockingQueue. The 503 for
      # the refused sendFile used to sit in the write buffer: it left with the
      # client's next request, which was never answered.
      # Saturate deterministically. The cap counts tasks not yet started, so
      # three hogs sent at once can see TWO refusals on a loaded runner (the
      # worker has not dequeued the first when the next two arrive) and leave
      # the queue empty. So: one hog, wait until its body is running (queue
      # empty), then two more: one queues, the other is refused at once (its
      # awaitable blocking: body fails with PoolSaturatedError, a 500). From
      # that refusal on, the pool stays full until the running hog finishes.
      var hogs: seq[Socket]
      template sendHog() =
        let h = connectTimeout(fresh.port, 3000)
        h.send("GET /hog HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        hogs.add h
      let before = hogsRunning.load
      sendHog()
      var deadline = epochTime() + 5.0
      while hogsRunning.load == before and epochTime() < deadline: sleep(5)
      check hogsRunning.load == before + 1
      sendHog()
      sendHog()
      var refused = -1
      deadline = epochTime() + 5.0
      while refused < 0 and epochTime() < deadline:
        for i in 1 ..< hogs.len:
          let hr = hogs[i].readHttpResponse(100)
          if hr.ok:
            check hr.head.startsWith("HTTP/1.1 5")
            refused = i
            break
      check refused >= 0
      let s = connectTimeout(fresh.port, 3000)
      defer: s.close()
      s.send("GET /det-file HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse(1500)
      # A 503 means the refusal was answered while the pool was still full
      # (the running hog holds it for 1.5 s); a 200 would mean the sendFile was
      # dispatched after all, and no response is the bug (the 503 waits in the
      # write buffer for the client's next request).
      check r.ok
      check r.head.startsWith("HTTP/1.1 503")
      s.send("GET /noawait HTTP/1.1\r\nHost: x\r\n\r\n")
      let b = s.readHttpResponse(2000)   # the connection moved on
      check b.ok and b.body == "detached buffered"
      for h in hogs:
        discard h.recvUntilClose(4000)
        h.close()

    test "a live app timer does not hold a graceful shutdown (#412)":
      # A detached heartbeat keeps a 10 s timer in the dispatcher for good. The
      # drain used to read the pump's wake cap as pending work and wait out its
      # whole 3 s deadline; nothing the server watches is pending here.
      let s = connectTimeout(fresh.port, 3000)
      s.send("GET /beat HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.recvUntilClose(2000).endsWith("beating")
      s.close()
      sleep(300)                          # let the loop settle into its wait
      let t0 = epochTime()
      fresh.close()
      closed = true
      # A stuck drain takes 2 s or more. Under 0.2 s also needs the stop to
      # wake the loop (#418): chronos's pump caps the wait at the heartbeat's
      # 10 s timer, so the loop sat out its 1 s idle wait before it saw the
      # flag (measured 0.7 s); asyncdispatch's 5 ms cap hid it.
      let took = epochTime() - t0
      echo "    close() with a live heartbeat took ", int(took * 1000), " ms"
      check took < 0.2

# --- req.blocking while the server drains (#435) ---------------------------
#
# The pool refused everything from the moment a stop was requested, so a handler
# between two awaitable blocking calls got PoolSaturatedError on the second,
# with the whole shutdownGrace still ahead of it.

var
  drainEntered: Atomic[int]               # first steps under way
  drainGate: Atomic[bool]                 # lets the first steps end
  drainHold: Atomic[bool]                 # lets the shed test's bodies end
  drainShed: Atomic[int]                  # dispatches refused as saturated
  drainRounds: Atomic[int]                # bodies /forever completed
  drainLate: Atomic[int]                  # /late dispatches after the grace
  drainLateRan: Atomic[int]               # bodies of those that ran

proc hDrainTwo(req: Request, res: Response) {.async.} =
  let n = 1
  let a = req.blocking(n):
    discard drainEntered.fetchAdd(1)
    while not drainGate.load: sleep(2)
    n
  let b = req.blocking(a):
    a + 1
  res.send(Http200, "two=" & $b)

proc hDrainAwait(req: Request, res: Response) {.async.} =
  # Not in the pool when the drain begins: no pin marks the request in flight.
  discard drainEntered.fetchAdd(1)
  while not drainGate.load: await sleepMs(5)
  let n = 1
  let b = req.blocking(n):
    n + 1
  res.send(Http200, "two=" & $b)

proc hDrainShed(req: Request, res: Response) {.async.} =
  discard drainEntered.fetchAdd(1)
  while not drainGate.load: await sleepMs(5)
  let n = 1
  try:
    discard req.blocking(n):
      while not drainHold.load: sleep(2)
      n
    res.send(Http200, "ran")
  except PoolSaturatedError:
    discard drainShed.fetchAdd(1)
    res.send(Http503, "shed")

proc hDrainForever(req: Request, res: Response) {.async.} =
  let pause = parseInt(req.param("ms"))
  while true:
    discard req.blocking(pause):
      sleep(pause)
      pause
    discard drainRounds.fetchAdd(1)

proc hDrainHold(req: Request, res: Response) {.async.} =
  let n = 1
  discard req.blocking(n):
    discard drainEntered.fetchAdd(1)
    while not drainGate.load: sleep(2)
    n

proc hDrainLate(req: Request, res: Response) {.async.} =
  # Waits for the forced close of its connection, which another request's
  # worker defers, then dispatches the way the sync `req.blocking:` does. That
  # has no check of its own for a request that is gone, as the awaitable form
  # has: only taking the pin can refuse it.
  proc closing(): bool =
    if req.fd < 0: req.core.h3slots[h3SlotOf(req.fd)].closeReq
    else: conn(req.core, req.fd, req.gen).closeRequested
  discard drainEntered.fetchAdd(1)
  while not closing(): await sleepMs(5)
  discard drainLate.fetchAdd(1)
  syncreq.dispatchBlocking(req, proc(req: Request, res: Response)
                                    {.nimcall, gcsafe.} =
    discard drainLateRan.fetchAdd(1)
    res.send(Http200, "late"))

block:
  let drainRouter = newRouter()
  drainRouter.get("/hold", hDrainHold)
  drainRouter.get("/late", hDrainLate)
  drainRouter.get("/two", hDrainTwo)
  drainRouter.get("/await", hDrainAwait)
  drainRouter.get("/shed", hDrainShed)
  drainRouter.get("/forever/{ms}", hDrainForever)

  proc drainServer(workers = 2, queue = 0, grace = 20,
                   cert = ("", "")): Vortex =
    drainEntered.store(0)
    drainGate.store(false)
    drainHold.store(false)
    drainShed.store(0)
    drainRounds.store(0)
    drainLate.store(0)
    drainLateRan.store(0)
    newVortex(drainRouter.toHandler, initVortexConfig(
      numThreads = 1, workerThreads = workers, maxBlockingQueue = queue,
      shutdownGrace = grace, shutdownHardTimeout = 60,
      certFile = cert[0], keyFile = cert[1])).start(0)

  proc sendGet(s: Socket, path: string) =
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")

  const promptMs = 15_000                 # under the 20 s grace

  suite suiteName & " (blocking during the drain, #435)":
    for path in ["/two", "/await"]:
      test "h1: " & path & " dispatches its next req.blocking in the grace":
        let srv = drainServer()
        let s = connectTimeout(srv.port, 10_000)
        s.sendGet(path)
        check until(proc(): bool = drainEntered.load == 1)
        var k: Closer
        k.beginClose(srv)
        drainGate.store(true)
        let r = s.recvUntilClose(10_000)
        s.close()
        check r.startsWith("HTTP/1.1 200")
        check r.endsWith("two=2")
        check k.finishClose() < promptMs

      test "h2: " & path & " dispatches its next req.blocking in the grace":
        let srv = drainServer()
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":authority": "x", ":path": path})
        c.sendRaw(f)
        check until(proc(): bool = drainEntered.load == 1)
        var k: Closer
        k.beginClose(srv)
        drainGate.store(true)
        check c.streamData(1, proc(acc: string): bool = acc == "two=2") == "two=2"
        c.close()
        check k.finishClose() < promptMs

    test "a saturated pool still sheds during the drain":
      # One worker and a one-deep queue against four dispatches: at least two
      # are refused (one runs, one queues), and what was accepted is answered.
      let srv = drainServer(workers = 1, queue = 1)
      var socks: seq[Socket]
      for i in 0 ..< 4:
        let s = connectTimeout(srv.port, 10_000)
        s.sendGet("/shed")
        socks.add s
      check until(proc(): bool = drainEntered.load == 4)
      var k: Closer
      k.beginClose(srv)
      drainGate.store(true)
      check until(proc(): bool = drainShed.load >= 2)
      drainHold.store(true)
      var ran, shed = 0
      for s in socks:
        let r = s.recvUntilClose(10_000)
        if r.endsWith("ran"): inc ran
        elif r.endsWith("shed"): inc shed
        s.close()
      check ran >= 1
      check shed == drainShed.load
      check ran + shed == 4
      check k.finishClose() < promptMs

    test "a handler that never stops dispatching does not outlast the grace":
      let srv = drainServer(grace = 1)
      let s = connectTimeout(srv.port, 10_000)
      s.sendGet("/forever/30")
      check until(proc(): bool = drainRounds.load > 0)
      var k: Closer
      k.beginClose(srv)
      # The grace, a last body, and at most 3 s for the adapter to settle; the
      # hard timeout that would detach the loop is 60 s away.
      check k.finishClose() < 30_000
      s.close()

    template lateDispatchRefused(srv: Vortex) =
      ## Both requests are in, on one connection.
      check until(proc(): bool = drainEntered.load == 2)
      var k: Closer
      k.beginClose(srv)
      check until(proc(): bool = drainLate.load == 1)
      sleep(200)                          # an idle worker had time to run it
      check drainLateRan.load == 0
      drainGate.store(true)
      check k.finishClose() < 30_000

    test "h2: nothing is dispatched for a connection the grace has closed":
      let srv = drainServer(grace = 1)
      var c = newH2TestConn(srv.port)
      var f = ""
      # /late first: a worker's pin holds back the input behind it.
      for (sid, path) in [(1'u32, "/late"), (3'u32, "/hold")]:
        f.addRequest(sid, {":method": "GET", ":scheme": "http",
                           ":authority": "x", ":path": path})
      c.sendRaw(f)
      lateDispatchRefused(srv)
      c.close()

    let h3bin = findH3Curl()
    if h3bin.len == 0:
      echo "SKIP: drain over HTTP/3 (no HTTP/3-capable curl found)"
    else:
      let cert = makeCertPair("vortex_adapter_drain_")
      test "h3: /two dispatches its next req.blocking in the grace":
        let srv = drainServer(cert = cert)
        let p = startProcess(h3bin, args = ["-sk", "--http3-only", "-m", "30",
          "https://localhost:" & $srv.port & "/two"],
          options = {poStdErrToStdOut})
        check until(proc(): bool = drainEntered.load == 1)
        var k: Closer
        k.beginClose(srv)
        drainGate.store(true)
        check p.waitForExit(30_000) == 0
        check p.outputStream.readAll() == "two=2"
        p.close()
        check k.finishClose() < promptMs

      test "h3: nothing is dispatched for a connection the grace has closed":
        let srv = drainServer(grace = 1, cert = cert)
        let base = "https://localhost:" & $srv.port
        let p = startProcess(h3bin, args = ["-sk", "-Z", "--http3-only", "-m",
          "60", base & "/late", base & "/hold"], options = {poStdErrToStdOut})
        lateDispatchRefused(srv)
        p.terminate()
        discard p.waitForExit(10_000)
        p.close()

      test "h3: streams dispatching in turn do not outlast the grace":
        # One stream's task holds the connection pinned while another dispatches
        # its next one. Were that granted after the grace, the pins would never
        # all clear, the forced close they defer would never come, and shutdown
        # would run into the hard timeout.
        let srv = drainServer(workers = 6, grace = 1, cert = cert)
        var args = @["-sk", "-Z", "--http3-only", "-m", "90"]
        for ms in [40, 47, 55, 62, 70, 77]:
          args.add "https://localhost:" & $srv.port & "/forever/" & $ms
        let p = startProcess(h3bin, args = args, options = {poStdErrToStdOut})
        check until(proc(): bool = drainRounds.load > 20)
        var k: Closer
        k.beginClose(srv)
        check k.finishClose() < 30_000
        p.terminate()
        discard p.waitForExit(10_000)
        p.close()
      removeDir(cert.cert.parentDir)

# --- HTTP/1.1 clients that half-close ---------------------------------------
#
# The FIN arrives while the handler is suspended or between two writes. It said
# "close once this is flushed" to a response that had not begun, so whatever
# came in more than one piece was cut at the first empty write buffer.

const
  halfLen = 3 * 1024 * 1024
  halfPiece = 100_000
let halfPath = getTempDir() / ("vortex_half_adapter_" & $getCurrentProcessId())
let halfBody = block:
  var s = newString(halfLen)
  for i in 0 ..< halfLen: s[i] = char(ord('a') + i mod 23)
  s
var
  halfGate: Atomic[bool]                  # the FIN has been sent
  halfSeen: Atomic[int]                   # handlers started
  halfRead: Atomic[int]                   # request body bytes a handler read
  halfWhole: Atomic[int]                  # req.bodyComplete afterwards, 1 or 2

template awaitFin() =
  discard halfSeen.fetchAdd(1)
  while not halfGate.load: await sleepMs(5)
  await sleepMs(50)                       # and the loop has read it

proc hHalfSend(req: Request, res: Response) {.async.} =
  awaitFin()
  {.gcsafe.}: res.send(Http200, halfBody)

proc hHalfFile(req: Request, res: Response) {.async.} =
  awaitFin()
  {.gcsafe.}: res.sendFile(halfPath)

proc hHalfServe(req: Request, res: Response) {.async.} =
  awaitFin()
  {.gcsafe.}: req.serveContent(res, halfBody, "text/plain", etag = "\"h\"")

proc halfPieces(res: Response) {.async.} =
  var at = 0
  while at < halfLen:
    let n = min(halfPiece, halfLen - at)
    {.gcsafe.}: await res.write(halfBody[at ..< at + n])
    at += n
    await sleepMs(2)                      # the write buffer empties here

proc hHalfStream(req: Request, res: Response) {.async.} =
  awaitFin()
  res.sendHead(Http200, "text/plain")
  await halfPieces(res)
  res.finish()

proc hHalfLength(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain", contentLength = halfLen)
  awaitFin()
  await halfPieces(res)
  res.finish()

proc hHalfSse(req: Request, res: Response) {.async.} =
  awaitFin()
  let s = res.sse()
  for i in 1 .. 5:
    discard s.send($i)
    await sleepMs(10)
  s.close()

proc hHalfRaise(req: Request, res: Response) {.async.} =
  awaitFin()
  raise newException(ValueError, "after the FIN")

proc hHalfWs(req: Request, res: Response) {.async.} =
  awaitFin()
  let ws = req.acceptWebSocket()
  ws.send("hello")

proc hHalfUpload(req: Request, res: Response) {.async.} =
  # Leaves the body unread past the read-ahead mark, so the loop stops reading.
  discard halfSeen.fetchAdd(1)
  while not halfGate.load: await sleepMs(5)
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    discard halfRead.fetchAdd(chunk.len)
  halfWhole.store(if req.bodyComplete: 2 else: 1)
  res.send(Http200, "read")

proc hPartAck(req: Request, res: Response) {.async.} =
  # Acknowledges now and then, and never the last 700 KB: under the 1 MiB mark
  # at which the loop stops reading, over the one where a pause is lifted.
  var owed, total = 0
  var done = false
  {.cast(raises: [CatchableError]).}:    # chronos wants the effects listed
    req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      owed += chunk.len
      total += chunk.len
      if last: done = true, manualAck = true)
  while not done:
    await sleepMs(1)
    if owed > 700_000:
      let n = owed - 700_000
      owed = 700_000
      {.cast(raises: [CatchableError]).}: req.ackBody(n)
  res.send(Http200, $total)

block:
  writeFile(halfPath, halfBody)
  let halfRouter = newRouter()
  halfRouter.get("/send", hHalfSend)
  halfRouter.get("/file", hHalfFile)
  halfRouter.get("/serve", hHalfServe)
  halfRouter.get("/stream", hHalfStream)
  halfRouter.get("/length", hHalfLength)
  halfRouter.get("/sse", hHalfSse)
  halfRouter.get("/raise", hHalfRaise)
  halfRouter.get("/ws", hHalfWs)
  halfRouter.post("/upload", hHalfUpload, streaming = true)
  halfRouter.post("/part-ack", hPartAck, streaming = true)
  let hsrv = newVortex(halfRouter.toHandler, initVortexConfig(
    numThreads = 1, workerThreads = 2, shutdownGrace = 1,
    maxBodySize = 1024 * 1024 * 1024),
    halfRouter.streamPredicate).start(0)

  when defined(ssl):
    let (halfCert, halfKey) = makeCertPair("vortex_half_adapter_tls_")
    let hsrvTls = newVortex(halfRouter.toHandler, initVortexConfig(
      numThreads = 1, workerThreads = 2, shutdownGrace = 1,
      certFile = halfCert, keyFile = halfKey),
      halfRouter.streamPredicate).start(0)

  proc halfExchange(path: string, meth = "GET", extra = "", tls = false): string =
    ## Request, wait for the handler, FIN, then everything up to the EOF. With
    ## `tls` a close_notify takes the place of the FIN (#432).
    halfGate.store(false)
    let seen = halfSeen.load
    when defined(ssl):
      if tls:
        let c = connectTls(hsrvTls.port)
        c.send(meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n")
        discard until(proc(): bool = halfSeen.load > seen)
        c.closeNotify()
        halfGate.store(true)
        result = c.recvUntilClose()
        c.close()
        return
    let s = connectTimeout(hsrv.port, 20_000)
    s.send(meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n")
    discard until(proc(): bool = halfSeen.load > seen)
    discard shutdown(s.getFd, SHUT_WR)
    halfGate.store(true)
    result = s.recvUntilClose(20_000)
    s.close()

  proc dechunk(raw: string): string =
    ## The chunked body of `raw`; "" when it was cut before its last chunk.
    var at = raw.find("\r\n\r\n") + 4
    while true:
      let le = raw.find("\r\n", at)
      if le < 0: return ""
      let n = fromHex[int](raw[at ..< le])
      if n == 0: return
      if le + 2 + n > raw.len: return ""
      result.add raw[le + 2 ..< le + 2 + n]
      at = le + 2 + n + 2

  for tls in (when defined(ssl): @[false, true] else: @[false]):
    suite suiteName & " (half-closed HTTP/1.1 client" &
        (if tls: " over TLS)" else: ")"):
      for path in ["/send", "/file", "/serve", "/length", "/stream"]:
        test path & " answers in full after the client's FIN":
          let raw = halfExchange(path, tls = tls)
          check raw.startsWith("HTTP/1.1 200")
          let body =
            if path == "/stream": raw.dechunk
            else: raw[raw.find("\r\n\r\n") + 4 .. ^1]
          check body.len == halfLen
          let same = body == halfBody
          check same

      for path in ["/send", "/file", "/length", "/stream"]:
        test "HEAD " & path & " answers after the client's FIN":
          let raw = halfExchange(path, "HEAD", tls = tls)
          check raw.startsWith("HTTP/1.1 200")
          check raw.endsWith("\r\n\r\n")

      test "an event stream and an error answer after the client's FIN":
        check halfExchange("/sse", tls = tls).dechunk.count("data: ") == 5
        check halfExchange("/raise", tls = tls).startsWith("HTTP/1.1 500")

      test "a WebSocket accepted after the client's FIN is closed":
        let t0 = getMonoTime()
        let raw = halfExchange("/ws", extra = "Upgrade: websocket\r\n" &
          "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", tls = tls)
        check "101 Switching" in raw
        check raw.endsWith("hello\x88\x02\x03\xe8")    # and a close frame, 1000
        # recvUntilClose also gives up, after 20 s, on a socket left open.
        check (getMonoTime() - t0).inMilliseconds < 15_000

  when defined(ssl):
    suite suiteName & " (uploads ended by a close_notify)":
      test "a body is whole when all of it came, truncated when not (#432)":
        for (length, whole) in [(5, 2), (6, 1)]:
          for early in [false, true]:   # is the handler waiting for the rest?
            halfRead.store(0)
            halfWhole.store(0)
            halfGate.store(early)
            let seen = halfSeen.load
            let c = connectTls(hsrvTls.port)
            c.send("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: " &
                   $length & "\r\n\r\nhel")
            check until(proc(): bool = halfSeen.load > seen)
            c.send("lo")
            c.closeNotify()
            sleep(50)
            halfGate.store(true)
            check c.recvUntilClose().endsWith("read") == (whole == 2)
            check until(proc(): bool = halfWhole.load != 0)
            check halfWhole.load == whole
            c.close()

  suite suiteName & " (half-closed HTTP/1.1 uploads)":
    test "an upload its handler is slow to read costs no CPU and arrives whole":
      # The rest of it, FIN included, waits in the kernel and stays readable.
      halfGate.store(false)
      halfRead.store(0)
      halfWhole.store(0)
      let seen = halfSeen.load
      let s = connectTimeout(hsrv.port, 20_000)
      const total = 1_200_000             # past the 1 MiB read-ahead mark
      s.send("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: " & $total &
             "\r\n\r\n")
      check until(proc(): bool = halfSeen.load > seen)
      s.send(repeat('u', total))
      discard shutdown(s.getFd, SHUT_WR)
      sleep(300)
      var a, b: Rusage
      discard getrusage(RUSAGE_SELF, addr a)
      sleep(1000)
      discard getrusage(RUSAGE_SELF, addr b)
      proc ms(r: Rusage): int =
        (int(r.ru_utime.tv_sec) + int(r.ru_stime.tv_sec)) * 1000 +
          (int(r.ru_utime.tv_usec) + int(r.ru_stime.tv_usec)) div 1000
      checkpoint("CPU ms in one idle second: " & $(b.ms - a.ms))
      check b.ms - a.ms < 500
      halfGate.store(true)
      check s.recvUntilClose(20_000).endsWith("read")
      check halfRead.load == total
      check halfWhole.load == 2
      s.close()

    proc bigUpload(path: string, size: int): string =
      ## Send `size` bytes and read the answer; short of it, fail, do not hang.
      let s = connectTimeout(hsrv.port, 20_000)
      let piece = repeat('u', 1_000_000)
      s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" &
             "Content-Length: " & $size & "\r\n\r\n")
      var tv = Timeval(tv_sec: posix.Time(20))
      discard setsockopt(s.getFd, SOL_SOCKET, SO_SNDTIMEO, addr tv,
                         SockLen(sizeof(tv)))
      var sent = 0
      while sent < size:
        let off = sent mod piece.len
        let n = posix.send(s.getFd, unsafeAddr piece[off],
                           min(piece.len - off, size - sent), cint(0))
        if n <= 0: break
        sent += n
      result = s.recvUntilClose(20_000)
      s.close()

    # Reads stop and resume at the read-ahead mark over and over.
    test "a large upload its handler keeps up with is never left waiting":
      halfGate.store(true)
      halfRead.store(0)
      check bigUpload("/upload", 256_000_000).endsWith("read")
      check halfRead.load == 256_000_000

    test "nor is one its handler acknowledges only in part":
      check bigUpload("/part-ack", 32_000_000).endsWith("32000000")

  hsrv.close()
  when defined(ssl):
    hsrvTls.close()
    removeDir(halfCert.parentDir)
  removeFile(halfPath)

# --- a paused upload, and a batch of awaitable results ---------------------
#
# An upload whose reader falls a full read-ahead behind is not read until the
# debt is paid, by an ack that may come while a worker holds the connection, or
# until another sink takes over. And one connection that fails when its worker's
# result is applied (what it had buffered runs then) must not take the other
# results of the batch with it. The sync side of both is in test_upload_pause.nim
# and test_outbox_batch.nim.

const pauseMark = 1024 * 1024
var pauseSeen, pauseGo, pauseDone: Atomic[int]

proc pauseSink(req: Request, manualAck: bool,
               cb: proc(chunk: openArray[char], last: bool) {.gcsafe.})
              {.raises: [].} =
  try: req.onBody(cb, manualAck)
  except Exception: discard

proc busy(req: Request, ms: int) {.async.} =
  req.blocking(ms): sleep(ms)

proc hReadThenDiscard(req: Request, res: Response) {.async.} =
  var total = 0
  for _ in 0 ..< 2: total += (await req.read()).len
  await sleepMs(200)                       # behind by now: reads are paused
  req.pauseSink(false, proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    total += chunk.len
    if last: res.send(Http200, "all " & $(total > 0 and not req.bodyComplete)))

proc hAckWhileBusy(req: Request, res: Response) {.async.} =
  ## Pays most of the debt while a worker holds the connection, keeping back
  ## more than the mark at which a pause is lifted, and then what comes as it
  ## comes.
  var total, owed = 0
  var asItComes, done = false
  req.pauseSink(true, proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    total += chunk.len
    if asItComes: req.ackBody(chunk.len) else: owed += chunk.len
    if last: done = true)
  while owed < pauseMark: await sleepMs(5)
  await sleepMs(100)
  asItComes = true
  let work = busy(req, 200)
  await sleepMs(20)
  {.cast(raises: [CatchableError]).}: req.ackBody(owed - 600_000)
  await work
  while not done: await sleepMs(5)
  res.send(Http200, $total)

proc hBatchCulprit(req: Request, res: Response) {.async.} =
  let work = (proc(): Future[void] {.async.} =   # started, awaited below
    req.blocking:
      while pauseGo.load == 0: sleep(2)
      pauseDone.store(1))()
  await sleepMs(5)                         # what is buffered waits for the worker
  req.pauseSink(false, proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    if chunk.len > 0: raise newException(ValueError, "the sink failed"))
  pauseSeen.atomicInc
  await work
  await sleepMs(50)                        # an answer now would end the body
  res.send(Http200, "culprit")

proc hBatchVictim(req: Request, res: Response) {.async.} =
  pauseSeen.atomicInc
  let n = req.blocking:
    while pauseDone.load == 0: sleep(2)
    sleep(20)
    42
  res.send(Http200, $n)

proc hBatchHold(req: Request, res: Response) {.async.} =
  pauseGo.store(1)
  sleep(600)                               # the loop: one batch for them all
  res.send(Http200, "held")

block:
  let pauseRouter = newRouter()
  pauseRouter.post("/discard", hReadThenDiscard, streaming = true)
  pauseRouter.post("/ack-busy", hAckWhileBusy, streaming = true)
  # Without the reader an async route gets, which would take the first bytes.
  pauseRouter.addRoute(HttpPost, "/culprit", toHandler(hBatchCulprit),
                       streaming = true)
  pauseRouter.get("/victim", hBatchVictim)
  pauseRouter.get("/hold", hBatchHold)
  let (pauseCert, pauseKey) = makeCertPair("vortex_adapter_pause_")

  proc pauseServer(tls: bool): auto =
    newVortex(pauseRouter.toHandler, initVortexConfig(
      numThreads = 1, workerThreads = 6, shutdownGrace = 1,
      shutdownHardTimeout = 20, maxBodySize = 64 * pauseMark,
      certFile = (if tls: pauseCert else: ""),
      keyFile = (if tls: pauseKey else: "")),
      pauseRouter.streamPredicate).start(0)

  proc pauseConn(port: Port, data: string, tls: bool): Socket =
    result = connectTimeout(port, 15_000)
    var tv = Timeval(tv_sec: posix.Time(10))  # a stall fails, not hangs
    discard setsockopt(result.getFd, SOL_SOCKET, SO_SNDTIMEO, addr tv,
                       SockLen(sizeof(tv)))
    if tls: newContext(verifyMode = CVerifyNone).wrapConnectedSocket(
      result, handshakeAsClient, "localhost")
    result.send(data)

  proc pauseText(s: Socket): string =
    result = newString(4096)
    var n = 0
    try: n = s.recv(addr result[0], result.len)
    except CatchableError: discard
    result.setLen(max(0, n))

  proc pauseUpload(port: Port, path: string, size: int, tls: bool): string =
    let s = pauseConn(port, "POST " & path & " HTTP/1.1\r\nHost: x\r\n" &
      "Content-Length: " & $size & "\r\n\r\n", tls)
    defer: s.close()
    let data = repeat('u', size)
    var off = 0
    if tls:
      try: s.send(data)
      except CatchableError: return "stalled"
    else:
      while off < size:
        let n = posix.send(s.getFd, unsafeAddr data[off], size - off, cint(0))
        if n <= 0: return "stalled"
        off += n
    s.pauseText

  suite suiteName & " (paused uploads and batched results)":
    for tls in [false, true]:
      let kind = if tls: " over TLS" else: ""
      let srv = pauseServer(tls)
      test "another sink after a read gets the rest" & kind & " (upload pause)":
        # Well past the mark; and all of it here, the tail maybe inside OpenSSL.
        for size in [8 * pauseMark, pauseMark + 5000]:
          check pauseUpload(srv.port, "/discard", size, tls).endsWith("all true")

      test "a partial ack under a worker reads on" & kind & " (upload pause)":
        for size in [8 * pauseMark, pauseMark + 5000]:
          check pauseUpload(srv.port, "/ack-busy", size, tls).endsWith($size)

      if tls:
        test "another sink after a read, HTTP/2 and HTTP/3 (upload pause)":
          let up = pauseCert.parentDir / "up.bin"
          writeFile(up, repeat('u', 8 * pauseMark))
          for proto in ["--http2", "--http3-only"]:
            let bin = if proto == "--http2": "curl" else: findH3Curl()
            if bin.len == 0: continue
            let (output, rc) = execCmdEx(bin & " -sk -m 20 " & proto &
              " --data-binary @" & up & " https://localhost:" & $srv.port &
              "/discard")
            check rc == 0
            check output.strip == "all true"
      srv.close()

    test "a failing sink costs no other awaitable its answer (upload pause)":
      pauseSeen.store(0)
      let srv = pauseServer(false)
      let bad = pauseConn(srv.port, "POST /culprit HTTP/1.1\r\nHost: x\r\n" &
                          "Content-Length: 9\r\n\r\npart", false)
      check until(proc(): bool = pauseSeen.load >= 1)
      var victims: seq[Socket]
      for _ in 0 .. 2:
        victims.add pauseConn(srv.port, "GET /victim HTTP/1.1\r\nHost: x\r\n\r\n",
                              false)
      check until(proc(): bool = pauseSeen.load >= 4)
      sleep(100)
      let hold = pauseConn(srv.port, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n",
                           false)
      check hold.pauseText.endsWith("held")
      for v in victims:
        check v.pauseText.endsWith("42")
        v.close()
      hold.close()
      bad.close()
      # A pin that was not released holds the shutdown to its hard timeout.
      let t0 = getMonoTime()
      srv.close()
      check (getMonoTime() - t0).inMilliseconds < 8000
  removeDir(pauseCert.parentDir)

# --- an awaitable blocking body that raises a Defect (#416) ----------------
#
# Its own server, so the last test can time its shutdown. The awaitable
# trampoline caught only CatchableError: a Defect escaped it, skipping the
# omBlockingDone push, so the awaiting future never completed (no response
# at all), the task's pkAwait pin stayed held, and close() waited out the
# async drain deadline (3 s) for the outstanding result.

proc hDefectValue(req: Request, res: Response) {.async.} =
  let n = 7
  let v = req.blocking(n):
    doAssert n < 0, "defect in a blocking body"
    n
  res.send(Http200, $v)                   # never reached: the await raises

proc hDefectVoid(req: Request, res: Response) {.async.} =
  let n = 1
  req.blocking(n):
    # Raised outright: an out-of-range `s[n]` is undefined under -d:danger
    # (no bounds checks), so it would not raise there.
    if n > 0: raise newException(IndexDefect, "index " & $n & " out of bounds")
    res.send(Http200, "unreachable")

proc hCatchDefect(req: Request, res: Response) {.async.} =
  let n = 7
  try:
    let v = req.blocking(n):
      doAssert n < 0, "caught by the handler"
      n
    res.send(Http200, "no error " & $v)
  except BlockingDefectError as e:
    res.send(Http200, e.msg)

proc hOwnPins(req: Request, res: Response) {.async.} =
  # Loop thread: this connection's pin count once the defect request is done.
  let c = conn(req.core, req.fd, req.gen)
  res.send(Http200, if c == nil: "gone" else: $c.totalPins)

proc hErrNow(req: Request, res: Response) {.async.} =
  raise newException(ValueError, "secret at once")

proc hErrLater(req: Request, res: Response) {.async.} =
  await sleepMs(1)
  raise newException(ValueError, "secret after an await")

proc hErrDoAsync(req: Request, res: Response) {.gcsafe.} =
  req.doAsync:
    await sleepMs(1)
    raise newException(ValueError, "secret in doAsync")

proc hErrBlocking(req: Request, res: Response) {.async.} =
  req.blocking: raise newException(ValueError, "secret on a worker")

proc hErrCaught(req: Request, res: Response) {.async.} =
  try:
    req.blocking: raise newException(ValueError, "handled")
  except CatchableError: discard
  res.send(Http200, "caught")

proc hErrGone(req: Request, res: Response) {.async.} =
  await sleepMs(300)                      # the client leaves meanwhile
  req.blocking: discard                   # RequestGoneError

proc hErrWs(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.doAsync:
      await sleepMs(1)
      raise newException(ValueError, "secret in ws.doAsync")

block:
  let errRouter = newRouter()
  errRouter.get("/now/:id", hErrNow)
  errRouter.get("/later/:id", hErrLater)
  errRouter.get("/doasync/:id", hErrDoAsync)
  errRouter.get("/blocking/:id", hErrBlocking)
  errRouter.get("/caught", hErrCaught)
  errRouter.get("/gone", hErrGone)
  errRouter.get("/ws", hErrWs)

  template withErr(hook: ErrorHook, srv, body: untyped) =
    var srv = newVortex(errRouter.toHandler, initVortexConfig(numThreads = 1,
      workerThreads = 1, onError = hook, onComplete = record)).start(0)
    try: body
    finally: srv.close()

  proc errGet(port: Port, path: string): HttpResp =
    let s = connectTimeout(port, 3000)
    defer: s.close()
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
    s.readHttpResponse(3000)

  suite suiteName & " (onError, #430)":
    test "an async handler's exception reaches onError once, on every path (#430)":
      withErr(recordError, srv):
        for (path, msg) in [("/now", "secret at once"),
                            ("/later", "secret after an await"),
                            ("/doasync", "secret in doAsync"),
                            ("/blocking", "secret on a worker")]:
          let r = errGet(srv.port, path & "/7")
          check r.head.startsWith("HTTP/1.1 500")
          check r.body == "500 Internal Server Error"
          let got = takeErrors(1)
          check got.len == 1
          if got.len == 1:
            check got[0].name == "ValueError" and got[0].msg.startsWith(msg)
            check got[0].info.path == path & "/7"
            check got[0].info.route == path & "/:id"
          check take1().line == "GET " & path & "/7 " & path &
            "/:id 500 25 HTTP/1.1 completed"
        let (o, _) = h2curl("http://127.0.0.1:" & $srv.port & "/later/8")
        check o == "500 Internal Server Error"
        let got = takeErrors(1)
        check got.len == 1 and got[0].info.path == "/later/8" and
              got[0].info.protocol == HttpProtocol.Http2
        discard take1()

    test "a WebSocket's async body reaches onError (#430)":
      withErr(recordError, srv):
        let (s, _) = openWs(srv.port, "/ws")
        s.sendText("x")
        let got = takeErrors(1)
        check got.len == 1 and got[0].msg.startsWith("secret in ws.doAsync")
        s.close()
        check take1().status == 101

    test "neither a caught error nor a departed client is reported (#430)":
      withErr(recordError, srv):
        check errGet(srv.port, "/caught").body == "caught"
        check take1().status == 200
        let s = connectTimeout(srv.port)
        s.send("GET /gone HTTP/1.1\r\nHost: x\r\n\r\n")
        sleep(50)
        var hard = TLinger(l_onoff: 1, l_linger: 0)      # a reset: a FIN alone
        discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER,   # may be a client
                           addr hard, SockLen(sizeof(hard))) # that still reads
        s.close()
        check take1().line == "GET /gone /gone 0 0 HTTP/1.1 client gone"
        sleep(500)
        check takeErrors(0).len == 0

    test "without a hook each is one line on stderr (#430)":
      withErr(nil, srv):
        let log = stderrOf:
          for path in ["/now/1", "/later/1", "/doasync/1", "/blocking/1"]:
            discard errGet(srv.port, path)
          sleep(50)
        check log == "vortex: GET /now/1 failed: ValueError: secret at once\n" &
          "vortex: GET /later/1 failed: ValueError: secret after an await\n" &
          "vortex: GET /doasync/1 failed: ValueError: secret in doAsync\n" &
          "vortex: GET /blocking/1 failed: ValueError: secret on a worker\n"
        check take(4).len == 4

    test "a hook that raises leaves the 500 and the loop alone (#430)":
      let hook: ErrorHook = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
        raiseAssert "hook"
      withErr(hook, srv):
        for path in ["/now/1", "/later/1", "/blocking/1"]:
          check errGet(srv.port, path).head.startsWith("HTTP/1.1 500")
        check errGet(srv.port, "/caught").body == "caught"
        check take(4).len == 4

block:
  let defRouter = newRouter()
  defRouter.get("/defect-value", hDefectValue)
  defRouter.get("/defect-void", hDefectVoid)
  defRouter.get("/defect-caught", hCatchDefect)
  defRouter.get("/pins", hOwnPins)
  var dsrv = newVortex(defRouter.toHandler, initVortexConfig(
    numThreads = 1, workerThreads = 1)).start(0)
  var closed = false
  defer:
    if not closed: dsrv.close()

  suite suiteName & " (blocking body Defect, #416)":
    for path in ["/defect-value", "/defect-void"]:
      test "a Defect in an awaitable blocking body answers 500 and unpins (" &
          path & ")":
        let s = connectTimeout(dsrv.port, 3000)
        defer: s.close()
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        let r = s.readHttpResponse(2000)
        check r.ok
        check r.head.startsWith("HTTP/1.1 500")
        # Same connection: it moved on, and the task's pin is released.
        s.send("GET /pins HTTP/1.1\r\nHost: x\r\n\r\n")
        let p = s.readHttpResponse(2000)
        check p.ok and p.body == "0"

    test "the Defect reaches the handler as a BlockingDefectError":
      let s = connectTimeout(dsrv.port, 3000)
      defer: s.close()
      s.send("GET /defect-caught HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse(2000)
      check r.ok
      check r.body.startsWith("AssertionDefect: ")
      check "caught by the handler" in r.body
      # The trace sits under a "Stack trace:" header, so a one-line log
      # summary (#423) stops before it instead of flattening it.
      check "\nStack trace:\n" in r.body

    test "close() after a Defect in a blocking body does not wait out the drain":
      let s = connectTimeout(dsrv.port, 3000)
      s.send("GET /defect-value HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      discard s.recvUntilClose(2000)
      s.close()
      let t0 = getMonoTime()
      dsrv.close()
      closed = true
      # The drain deadline is 3 s and the unfixed case took about 18 s; the
      # bound leaves headroom for a loaded host.
      check (getMonoTime() - t0).inMilliseconds < 2500

# --- a handler that is cancelled (chronos) ------------------------------------

when defined(vortexChronos):
  proc hCancelled(req: Request, res: Response) {.async.} =
    ## What it awaits is cancelled: at once, after an await, or once it has answered.
    let how = req.param("how")
    if how == "answered": res.send(Http200, "answered")
    let work = sleepAsync(60_000.milliseconds)
    if how != "now": await sleepMs(5)
    work.cancelSoon()
    await work

  proc hCancelledTimer(req: Request, res: Response) {.gcsafe.} =
    ## The task that answers has cancelled the one that would do so if it is late.
    let late = sleepAsync(60_000.milliseconds)
    req.doAsync:
      await late
      res.send(Http504, "late")
    req.doAsync:
      await sleepMs(5)
      late.cancelSoon()
      await sleepMs(50)
      res.send(Http200, "in time")

  proc hAllCancelled(req: Request, res: Response) {.gcsafe.} =
    proc cancelledAfter(ms: int) =
      req.doAsync:
        let work = sleepAsync(60_000.milliseconds)
        await sleepMs(ms)
        work.cancelSoon()
        await work
    cancelledAfter(5)
    cancelledAfter(30)

  proc hCancelledWs(req: Request, res: Response) {.async.} =
    ## The callbacks go on without the handler.
    req.acceptWebSocket().onMessage =
      proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} = ws.send(data)
    let work = newFuture[void]("cancelled")
    await sleepMs(5)
    work.cancelSoon()
    await work

  let cancelledFile = getTempDir() / "vortex_adapter_cancelled"
  writeFile(cancelledFile, "a file".repeat(1_000_000))
  proc hCancelledFile(req: Request, res: Response) {.async.} =
    ## Workers answer: the head is still to come, or the rest of the file.
    {.gcsafe.}: res.sendFile(cancelledFile)
    if req.path == "/file-begun":
      while not res.responded: await sleepMs(1)
    let work = newFuture[void]("cancelled")
    work.cancelSoon()
    await work

  block:
    let router = newRouter()
    router.get("/cancelled/:how", hCancelled)
    router.get("/timer", hCancelledTimer)
    router.get("/all", hAllCancelled)
    router.get("/file", hCancelledFile)
    router.get("/file-begun", hCancelledFile)
    router.get("/ws", hCancelledWs)
    var srv = newVortex(router.toHandler, initVortexConfig(numThreads = 1)).start(0)
    suite suiteName & " (a cancelled handler)":
      test "answers 500, unless it had answered":
        let s = connectTimeout(srv.port, 3000)
        defer: s.close()
        for (how, status) in {"now": "500", "later": "500", "answered": "200"}:
          s.send("GET /cancelled/" & how & " HTTP/1.1\r\nHost: x\r\n\r\n")
          let r = s.readHttpResponse(2000)
          check r.ok
          check r.head.startsWith("HTTP/1.1 " & status)

      test "leaves the answer to whoever is still at it":
        for (path, answer) in {"/timer": "200 7", "/file": "200 6000000",
                               "/file-begun": "200 6000000", "/all": "500 25"}:
          for version in ["--http1.1", "--http2-prior-knowledge"]:
            let (got, _) = execCmdEx("curl -s -m 5 -o /dev/null " & version &
              " -w '%{http_code} %{size_download}' http://127.0.0.1:" &
              $srv.port & path)
            checkpoint version & " " & path
            check got.strip == answer

      test "leaves a WebSocket it has accepted to its callbacks":
        let (s, _) = openWs(srv.port, "/ws")
        defer: s.close()
        sleep(100)
        s.sendText("still here")
        let echo = s.recvFrame()
        check echo.op == 1 and echo.payload == "still here"
    srv.close()
    removeFile(cancelledFile)

# --- an idle loop thread with live long timers (#417) -------------------------
#
# A timer nobody waits on (a detached heartbeat, the leftover timer of a
# `withTimeout` whose operation finished early) must cost the loop thread one
# wakeup when it is due, not one every few ms for as long as it lives. The
# asyncdispatch pump answered any such timer with a 5 ms wake cap.

proc loopThreadCpuNs(): int64 =
  var ts: Timespec
  discard clock_gettime(CLOCK_THREAD_CPUTIME_ID, ts)
  int64(ts.tv_sec) * 1_000_000_000 + int64(ts.tv_nsec)

proc hArmTimers(req: Request, res: Response) {.async.} =
  detach heartbeat()                     # a 10 s timer, re-armed for good
  # Finishes after 5 ms; its 30 s timeout timer stays in the dispatcher's heap.
  when defined(vortexChronos):
    discard await withTimeout(sleepMs(5), 30_000.milliseconds)
  else:
    discard await withTimeout(sleepMs(5), 30_000)
  res.send(Http200, "armed")

proc hLoopCpu(req: Request, res: Response) {.async.} =
  res.send(Http200, $loopThreadCpuNs())  # runs on the (only) loop thread

# The idle loop-CPU ceiling of the #417 and #419 checks below. A loop that
# sleeps its full wait costs under a millisecond over their 2 s windows (0.0008
# s measured), but a sanitizer build slows each wakeup: macOS ASan measured
# 0.0019-0.0021 s on chronos, about 1.4x headroom under 0.003, and CI's Linux
# leakcheck job runs this suite under ASan+LSan (tests/leakcheck.sh; -d:useMalloc
# is what NIM_SANITIZE=1 implies). The fallbacks the checks must still catch, a
# 5 ms wake cap on a timer or on the dispatcher's I/O, cost 0.013 s and more, so
# three times the limit still fails them.
const idleCpuLimit = when defined(useMalloc): 0.009 else: 0.003

# --- a detached task parked on the adapter's own I/O (#419) -------------------
#
# The task waits only on a socket of the adapter's dispatcher: no timer, no
# callback, nothing the pump can see, and the loop's selector could not see the
# dispatcher's fds, so the task ran only when the loop woke for some other
# reason (the 1 s idle wait, or a timer cap).

var ioPeerPort: Atomic[int]              # the test's plain listener

# Whether the loop can watch the dispatcher's selector fd. chronos's poll
# engine has none, so its pump keeps a 5 ms wake cap for registered I/O by
# design, and the loop-CPU check below does not apply there.
const pollableDispatcher =
  when defined(vortexChronos):
    chronosCfg.chronosEventEngine in ["epoll", "kqueue"]
  else: true

proc ioWaiter(res: Response, port: int) {.async.} =
  try:
    when defined(vortexChronos):
      let t = await connect(initTAddress("127.0.0.1", Port(port)))
      var buf = newString(5)
      await t.readExactly(addr buf[0], 5)
      await t.closeWait()
    else:
      let t = newAsyncSocket(buffered = false)
      await t.connect("127.0.0.1", Port(port))
      let buf = await t.recv(5)
      t.close()
    res.send(Http200, buf)
  except CatchableError as e:
    res.send(Http500, e.msg)

proc hIoWait(req: Request, res: Response) {.async.} =
  detach ioWaiter(res, ioPeerPort.load)  # the handler answers nothing itself

proc hSlowPending(req: Request, res: Response) {.async.} =
  await sleepMs(1500)                    # a watched future on a far timer
  res.send(Http200, "slow")

block:
  let idleRouter = newRouter()
  idleRouter.get("/arm", hArmTimers)
  idleRouter.get("/cpu", hLoopCpu)
  idleRouter.get("/iowait", hIoWait)
  idleRouter.get("/slow", hSlowPending)
  var idle = newVortex(idleRouter.toHandler,
                       initVortexConfig(numThreads = 1)).start(0)
  defer: idle.close()

  proc idleGet(path: string): string =
    let s = connectTimeout(idle.port, 3000)
    defer: s.close()
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    let r = s.readHttpResponse(3000)
    doAssert r.ok, path
    r.body

  suite suiteName & " (idle loop)":
    test "live long timers do not wake an idle loop thread (#417)":
      check idleGet("/arm") == "armed"
      sleep(50)
      let c0 = parseBiggestInt(idleGet("/cpu"))
      sleep(2000)                        # idle: only the two long timers live
      let c1 = parseBiggestInt(idleGet("/cpu"))
      let cpu = float(c1 - c0) / 1e9
      # A 5 ms wake cap costs 0.019 to 0.036 s of loop CPU over this window,
      # depending on the host (0.094 s per 5 s measured); one wakeup per second
      # of idle wait costs under a millisecond (0.0008 s measured).
      echo "    loop thread CPU over 2 s idle: ", formatFloat(cpu, ffDecimal, 4),
        " s"
      check cpu < idleCpuLimit

    # Accept the detached task's connection, let the loop settle into its idle
    # wait, then write: the response must follow the write, not the loop's
    # next unrelated wakeup (up to ~1 s later). With `cpuWindowMs` > 0 it also
    # measures the loop thread's CPU over that long an idle window while the
    # task is parked, before the write: a pump that keeps a wake cap for the
    # dispatcher's I/O (the 5 ms cap asyncdispatch had before #419, which also
    # answered the write in time) spins the loop through it.
    proc ioWaitRoundTrip(lis: Socket, client: Socket,
                         cpuWindowMs = 0): tuple[took, cpu: float] =
      var sel = newSelector[int]()
      defer: sel.close()
      sel.registerHandle(lis.getFd, {Event.Read}, 0)
      doAssert sel.select(3000).len > 0, "the detached task never connected"
      var peer: Socket
      lis.accept(peer)
      defer: peer.close()
      if cpuWindowMs > 0:
        sleep(20)                        # the task reaches its read
        let c0 = parseBiggestInt(idleGet("/cpu"))
        sleep(cpuWindowMs)
        let c1 = parseBiggestInt(idleGet("/cpu"))
        result.cpu = float(c1 - c0) / 1e9
      sleep(200)                         # the loop is asleep on its selector
      let t0 = epochTime()
      peer.send("hello")
      let r = client.readHttpResponse(3000)
      result.took = epochTime() - t0
      check r.ok and r.body == "hello"

    proc ioListener(): Socket =
      result = newSocket()
      result.setSockOpt(OptReuseAddr, true)
      result.bindAddr(Port(0), "127.0.0.1")
      result.listen()
      ioPeerPort.store(int(result.getLocalAddr()[1]))

    test "a detached task parked on adapter I/O alone resumes on that I/O (#419)":
      let lis = ioListener()
      defer: lis.close()
      let c = connectTimeout(idle.port, 3000)
      defer: c.close()
      c.send("GET /iowait HTTP/1.1\r\nHost: x\r\n\r\n")
      let (took, cpu) = ioWaitRoundTrip(lis, c, cpuWindowMs = 2000)
      checkpoint "write to response: " & $took & " s"
      echo "    loop thread CPU over 2 s parked on I/O: ",
        formatFloat(cpu, ffDecimal, 4), " s"
      check took < 0.3
      # The 5 ms I/O wake cap asyncdispatch kept until #419 costs 0.013 s over
      # this window (and answers the write within 7 ms, so `took` alone cannot
      # tell); sleeping on the dispatcher's fd costs 0.0007 s.
      when pollableDispatcher:
        check cpu < idleCpuLimit

    test "a detached task resumes on adapter I/O while another request is in flight (#419)":
      let lis = ioListener()
      defer: lis.close()
      let slow = connectTimeout(idle.port, 3000)
      defer: slow.close()
      slow.send("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
      sleep(20)                          # its handler is parked on the timer
      let c = connectTimeout(idle.port, 3000)
      defer: c.close()
      c.send("GET /iowait HTTP/1.1\r\nHost: x\r\n\r\n")
      let took = ioWaitRoundTrip(lis, c).took
      checkpoint "write to response: " & $took & " s"
      check took < 0.3
      let r = slow.readHttpResponse(3000)
      check r.ok and r.body == "slow"

# --- the dispatcher cannot be created (#422) ----------------------------------
#
# The accept takes the process's last descriptor, so the handler's first use of
# the dispatcher, which opens its kqueue/epoll fd, fails with EMFILE. The
# asyncdispatch adapter marked the dispatcher live anyway, its pump then asked
# for it outside any guard, and the OSError ended the loop thread ("Too many
# open files"): every later connection to that loop was refused. asyncdispatch
# only: chronos raises an OSDefect from newDispatcher there, which its adapter
# already survived, but that Defect object stays referenced and its
# newDispatcher allocation stack would trip tests/leakcheck.sh.

proc hFirstAwait(req: Request, res: Response) {.async.} =
  await sleepMs(1)
  res.send(Http200, "ok")

when not defined(vortexChronos):
  block:
    let emRouter = newRouter()
    emRouter.get("/", hFirstAwait)
    var emSrv = newVortex(emRouter.toHandler,
                          initVortexConfig(numThreads = 1, workerThreads = 1)).start(0)
    defer: emSrv.close()

    proc emGet(): HttpResp =
      try:
        let s = connectTimeout(emSrv.port, 1000)
        defer: s.close()
        s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        s.readHttpResponse(2000)
      except CatchableError: (false, "", "", "")

    suite suiteName & " (no descriptor for the dispatcher, #422)":
      test "a loop thread survives a dispatcher it cannot create (#422)":
        sleep(50)                          # the loop is up and idle
        var openFds: seq[int]
        for fd in 0 ..< 4096:
          if fcntl(cint(fd), F_GETFD) != -1: openFds.add fd
        var lim, saved: RLimit
        doAssert getrlimit(RLIMIT_NOFILE, lim) == 0
        saved = lim
        # The smallest limit with two free descriptor numbers under it: one for
        # this client's socket, one for the connection the server accepts.
        var limit = 0
        var free = 0
        while free < 2:
          if limit notin openFds: inc free
          inc limit
        lim.rlim_cur = limit
        doAssert setrlimit(RLIMIT_NOFILE, lim) == 0
        var first: HttpResp
        try:
          first = emGet()
        finally:
          doAssert setrlimit(RLIMIT_NOFILE, saved) == 0
        # The handler's own sleepAsync met the EMFILE and failed its request.
        check first.ok and first.head.startsWith("HTTP/1.1 500")
        sleep(50)
        let second = emGet()
        check second.ok and second.body == "ok"

# --- a detached task that fails (#423) ----------------------------------------
#
# A task the handler detached (asyncCheck / asyncSpawn) whose future fails has
# its error raised by the dispatcher's own callback, inside the pump's poll:
# asyncCheck re-raises the error, and chronos's asyncSpawn raises a
# FutureDefect. Nothing between the pump and the loop thread's entry caught it,
# so the loop thread exited ("event-loop thread exited on error"), its listener
# closed, and a one-thread server refused every connection after one failing
# detached task. Its own one-thread server, so a dead loop takes nothing else
# down.

proc failingTask() {.async.} =
  await sleepMs(10)
  raise newException(ValueError, "detached boom (#423)")

proc hDetachFail(req: Request, res: Response) {.async.} =
  detach failingTask()
  res.send(Http200, "detached")

proc hAlive(req: Request, res: Response) {.async.} =
  await sleepMs(1)                       # through the pump, after the failure
  res.send(Http200, "alive")

block:
  let failRouter = newRouter()
  failRouter.get("/fail", hDetachFail)
  failRouter.get("/alive", hAlive)
  var failSrv = newVortex(failRouter.toHandler,
                          initVortexConfig(numThreads = 1)).start(0)
  var closed = false
  defer:
    if not closed: failSrv.close()

  proc failGet(path: string): string =
    ## The body, or "" when the request was refused or went unanswered.
    try:
      let s = connectTimeout(failSrv.port, 1000)
      defer: s.close()
      s.send("GET " & path &
             " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      let r = s.readHttpResponse(2000)
      if r.ok: r.body else: ""
    except CatchableError: ""

  suite suiteName & " (failing detached task, #423)":
    test "a detached task that fails does not end the loop thread (#423)":
      for i in 0 ..< 3:
        check failGet("/fail") == "detached"
        sleep(50)                        # the task fails 10 ms in
        check failGet("/alive") == "alive"

    test "close() after a failed detached task is prompt (#423)":
      check failGet("/fail") == "detached"
      sleep(50)
      let t0 = epochTime()
      failSrv.close()
      closed = true
      let took = epochTime() - t0
      echo "    close() after a failed detached task took ", int(took * 1000),
        " ms"
      check took < 0.2

# --- a raise costs its own request only (#455) ------------------------------

proc hEagerDefect(req: Request, res: Response) {.async.} =
  ## chronos lets this one out of the call; asyncdispatch fails the future.
  raise newException(IndexDefect, "secret before an await")

proc hWsEarly(req: Request, res: Response) {.async.} =
  await sleepMs(1)
  raise newException(ValueError, "secret before the accept")

proc hMidNow(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  discard syncreq.write(res, "part")
  raise newException(ValueError, "secret with the response open")

proc hMidLater(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  await res.write("part")
  await sleepMs(1)
  raise newException(ValueError, "secret with the response open")

proc hWsAccepted(req: Request, res: Response) {.async.} =
  ## Registered with `get`, whose failures are an HTTP request's.
  discard req.acceptWebSocket()
  await sleepMs(1)
  raise newException(ValueError, "secret after the accept")

proc hSlow(req: Request, res: Response) {.async.} =
  await sleepMs(400)
  res.send(Http200, "slow")

block:
  let oneRouter = newRouter()
  oneRouter.get("/defect", hEagerDefect)
  oneRouter.post("/defect", hEagerDefect, streaming = true)
  oneRouter.ws("/ws-early", hWsEarly)
  oneRouter.get("/slow", hSlow)
  oneRouter.get("/mid-now", hMidNow)
  oneRouter.get("/mid-later", hMidLater)
  oneRouter.get("/ws-accepted", hWsAccepted)

  suite suiteName & " (a raise costs its own request only, #455)":
    test "a Defect before the first await, and a WebSocket handler that never accepted":
      var srv = newVortex(oneRouter.toHandler, initVortexConfig(numThreads = 1,
        onError = recordError, onComplete = record),
        oneRouter.streamPredicate).start(0)
      defer: srv.close()
      for head in ["GET /defect HTTP/1.1\r\nHost: x\r\n",
                   "POST /defect HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n",
                   "GET /ws-early HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
                   "Connection: Upgrade\r\nSec-WebSocket-Key: " & wsTestKey &
                   "\r\nSec-WebSocket-Version: 13\r\n"]:
        checkpoint head
        let s = connectTimeout(srv.port, 4000)
        s.send(head & "\r\n")
        check s.readHttpResponse(4000).head.startsWith("HTTP/1.1 500")
        s.close()
        check takeErrors(1).len == 1
        check take1().status == 500
      var c = newH2TestConn(srv.port)
      var f = ""
      for (sid, meth, path) in [(1'u32, "GET", "/slow"), (3'u32, "GET", "/defect"),
                                (5'u32, "POST", "/defect")]:
        f.addRequest(sid, [(":method", meth), (":scheme", "http"),
          (":path", path), (":authority", "x")], endStream = meth == "GET")
      c.sendAll(f)
      check c.extendedConnect(7, "/ws-early") == "500"
      check c.streamData(1, proc (acc: string): bool = acc.len > 0) == "slow"
      for sid in [3'u32, 5, 7]:
        check c.streamData(sid, proc (acc: string): bool = acc.len > 0) ==
              "500 Internal Server Error"
      c.close()
      check takeErrors(3).len == 3
      check take(4).len == 4

    test "a raise after sendHead resets the stream, or cuts the response (#456)":
      var srv = newVortex(oneRouter.toHandler, initVortexConfig(numThreads = 1,
        onError = recordError, onComplete = record),
        oneRouter.streamPredicate).start(0)
      defer: srv.close()
      for path in ["/mid-now", "/mid-later"]:
        checkpoint path
        let raw = rawExchange(srv.port, "GET " & path &
                              " HTTP/1.1\r\nHost: x\r\n\r\n", 5000)
        check raw.startsWith("HTTP/1.1 200") and raw.endsWith("4\r\npart\r\n")
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, [(":method", "GET"), (":scheme", "http"),
                         (":path", path), (":authority", "x")])
        c.sendAll(f)
        let fs = c.readFrames(5000, until = proc (fs: seq[Frame]): bool =
          fs.rstError(1) >= 0)
        check fs.rstError(1) == int(errInternal)
        c.close()
        check takeErrors(2).len == 2
        for i in take(2): check $i.outcome == "aborted"
      let s = openWs(srv.port, "/ws-accepted", timeoutMs = 5000).sock
      check s.recvFrame().payload == "\x03\xF3"            # 1011
      s.close()
      check takeErrors(1).len == 1
      discard take(1)

# --- several coroutines wait for one response to drain (#460) ---------------

const
  writerChunk = 64 * 1024
  writerChunks = 200                      # 37 MB in all: past any socket buffer
var writersDone, writersHeard: Atomic[int]

proc writer(res: Response, left: ref int) {.async.} =
  ## Each await comes back when the client leaves, too, and ends the writer.
  try:
    for i in 1 .. writerChunks: await res.write(repeat('w', writerChunk))
  finally:
    dec left[]
    if left[] == 0: res.finish()
    writersDone.atomicInc

proc hWriters(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "application/octet-stream")
  let left = new(int)
  left[] = 3
  # The application's own callback, beside them.
  res.onDrain(proc (res: Response) {.gcsafe.} = writersHeard.atomicInc)
  for i in 1 .. 3: detach writer(res, left)

block:
  let writersRouter = newRouter()
  writersRouter.get("/writers", hWriters)

  suite suiteName & " (several coroutines wait for one drain, #460)":
    setup:
      writersDone.store(0)
      writersHeard.store(0)
      var srv = newVortex(writersRouter.toHandler,
                          initVortexConfig(numThreads = 1)).start(0)
    teardown:
      srv.close()

    proc done(n: int): bool = until(proc(): bool = writersDone.load >= n, 8000)

    test "all of them go on once it drains":
      let u = "http://127.0.0.1:" & $srv.port & "/writers"
      let want = $(3 * writerChunks * writerChunk)
      let (o1, _) = execCmdEx("curl -s -m 20 -o /dev/null -w '%{size_download}' " & u)
      check o1.strip == want
      check done(3)
      check writersHeard.load == 1
      let (o2, _) = h2curl("-m 20 -o /dev/null -w '%{size_download}' " & u)
      check o2 == want
      check done(6)
      check writersHeard.load == 2

    test "and when the client leaves":
      let s = connectTimeout(srv.port)
      s.send("GET /writers HTTP/1.1\r\nHost: x\r\n\r\n")
      sleep(300)
      check writersDone.load == 0
      s.close()
      check done(3)
      var c = newH2TestConn(srv.port)
      for sid in [1'u32, 3]:
        var f = ""
        f.addRequest(sid, [(":method", "GET"), (":scheme", "http"),
                           (":path", "/writers"), (":authority", "x")])
        c.sendAll(f)
        sleep(200)
        if sid == 1:
          c.sendRst(1)
          check done(6)
      check writersDone.load == 6
      c.close()
      check done(9)

when defined(ssl) and not defined(plainHttp):
  suite suiteName & " (several coroutines wait for one drain over h3, #460)":
    test "h3: all of them go on once it drains":
      let bin = findH3Curl()
      if bin.len == 0: skip()
      else:
        let (cert, key) = makeCertPair("vortex_writers_h3_")
        defer: removeDir(cert.parentDir)
        let r = newRouter()
        r.get("/writers", hWriters)
        var srv = newVortex(r.toHandler, initVortexConfig(numThreads = 1,
          certFile = cert, keyFile = key)).start(0)
        defer: srv.close()
        writersDone.store(0)
        let (o, _) = h3curl(bin, "-o /dev/null -w '%{size_download}' " &
                            "https://127.0.0.1:" & $srv.port & "/writers")
        check o == $(3 * writerChunks * writerChunk)
        check until(proc(): bool = writersDone.load == 3, 8000)

# --- responseTimeout and awaited blocking work (#457) ------------------------

proc hWorkThenHang(req: Request, res: Response) {.async.} =
  req.blocking: sleep(4500)              # longer than the time there is to answer
  await newFuture[void]("never")

proc hWorkThenSend(req: Request, res: Response) {.async.} =
  req.blocking: sleep(4500)
  await sleepMs(1500)
  res.send(Http200, "worked")

block:
  let timeRouter = newRouter()
  timeRouter.get("/hang", hWorkThenHang)
  timeRouter.get("/send", hWorkThenSend)

  suite suiteName & " (responseTimeout, #457)":
    test "the time to answer in starts over when a worker is done":
      var srv = newVortex(timeRouter.toHandler, initVortexConfig(numThreads = 1,
        workerThreads = 4, responseTimeout = 3)).start(0)
      defer: srv.close()
      let t0 = getMonoTime()
      template ms(): int64 = (getMonoTime() - t0).inMilliseconds
      let hang = connectTimeout(srv.port, 15_000)
      let send = connectTimeout(srv.port, 15_000)
      hang.send("GET /hang HTTP/1.1\r\nHost: x\r\n\r\n")
      send.send("GET /send HTTP/1.1\r\nHost: x\r\n\r\n")
      var c = newH2TestConn(srv.port)
      var f = ""
      for (sid, path) in [(1'u32, "/hang"), (3'u32, "/send")]:
        f.addRequest(sid, [(":method", "GET"), (":scheme", "http"),
                           (":path", path), (":authority", "x")])
      c.sendAll(f)
      check send.readHttpResponse(15_000).body == "worked"
      check hang.readHttpResponse(15_000).head.startsWith("HTTP/1.1 503")
      check ms >= 6500                     # 4500, and at least 2 whole seconds more
      let fs = c.readFrames(15_000, until = proc (fs: seq[Frame]): bool =
        fs.hasResponse(1) and fs.hasResponse(3))
      check ms >= 7500                     # over HTTP/2 the whole time
      var status = ""
      for sid in [1'u32, 3]:
        for (n, v) in decodeHeaders(fs.headerPayload(sid)):
          if n == ":status": status.add v & " "
      check status == "503 200 "
      for s in [hang, send]: s.close()
      c.close()

# --- a Defect past an await (#423) -------------------------------------------
#
# chronos's async transform does not catch a Defect (not even under
# handleException): one raised after an await leaves the continuation inside
# the pump's poll and the body's future never completes. The pump finds that body
# and has it fail, so that whoever awaits it goes on and the request gets its 500,
# as the asyncdispatch transform does for any async body. One it cannot find, in a
# detached task or behind a combinator's future, it reports as what it is.

proc hGoneFuture(req: Request, res: Response) {.async.} =
  # The await ends with the client, not with a timer.
  let left = newFuture[void]("left")
  req.onDisconnect(proc (req: Request) {.gcsafe.} =
    if not left.finished: left.complete())
  await left
  record(RequestInfo(path: "resumed"))

proc hGoneSse(req: Request, res: Response) {.async.} =
  let s = res.sse()
  let left = newFuture[void]("left")
  s.onDisconnect(proc (s: SseStream) {.gcsafe.} =
    if not left.finished: left.complete())
  await left
  record(RequestInfo(path: "resumed"))

proc hGoneNever(req: Request, res: Response) {.async.} =
  req.onDisconnect(proc (req: Request) {.gcsafe.} =
    record(RequestInfo(path: "never")))
  await sleepMs(1)
  res.send(Http200, "ok")

proc hGoneRaise(req: Request, res: Response) {.async.} =
  req.onDisconnect(proc (req: Request) {.gcsafe.} =
    record(RequestInfo(path: "never")))
  await sleepMs(1)
  raise newException(ValueError, "after registering")

block:
  let goneRouter = newRouter()
  goneRouter.get("/future", hGoneFuture)
  goneRouter.get("/sse", hGoneSse)
  goneRouter.get("/never", hGoneNever)
  goneRouter.get("/raise", hGoneRaise)
  suite suiteName & " (onDisconnect, #431)":
    test "a departing client resumes the handler that waits for it (#431)":
      var srv = newVortex(goneRouter.toHandler,
                          initVortexConfig(numThreads = 1)).start(0)
      defer: srv.close()
      for path in ["/future", "/sse"]:
        let s = connectTimeout(srv.port)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        sleep(100)
        check reported() == 0
        s.close()
        check take1().path == "resumed"
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, [(":method", "GET"), (":scheme", "http"),
                         (":path", path), (":authority", "x")])
        c.sendRaw f
        sleep(100)
        check reported() == 0
        c.sendRst(1)
        check take1().path == "resumed"
        c.close()

    test "one that is answered, or fails, hears nothing (#431)":
      var srv = newVortex(goneRouter.toHandler, initVortexConfig(
        numThreads = 1, onError = recordError)).start(0)
      defer: srv.close()
      for path in ["/never", "/raise"]:
        let s = connectTimeout(srv.port)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        check s.readHttpResponse(3000).ok
        s.close()
        discard h2curl("http://127.0.0.1:" & $srv.port & path)
      sleep(100)
      check reported() == 0
      check takeErrors(2).len == 2

proc hDefectAfterAwait(req: Request, res: Response) {.async.} =
  await sleepMs(1)
  raise newException(IndexDefect, "handler defect (#423)")

proc defective(): Future[int] {.async.} =
  await sleepMs(1)
  raise newException(IndexDefect, "nested defect")

proc hNestedDefect(req: Request, res: Response) {.async.} =
  ## Whoever awaits the body gets to clean up, and may catch it.
  var cleaned = 0
  try:
    try: discard await defective()
    finally: inc cleaned
  except CatchableError, Defect: inc cleaned
  res.send(Http200, "cleaned " & $cleaned)

proc hDefectWs(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg): discard await defective()

proc hDetachedDefect(req: Request, res: Response) {.async.} =
  let task = defective()
  await sleepMs(20)
  res.send(Http200, "detached " & $task.finished)

when defined(vortexChronos):
  type NoAnswer = object of CatchableError

  proc strictDefect(): Future[int] {.async: (raises: [NoAnswer, CancelledError]).} =
    await sleepMs(1)
    raise newException(IndexDefect, "strict defect")

  proc strict(): Future[string] {.async: (raises: [NoAnswer, CancelledError]).} =
    ## Lets the error of what it awaits pass, as it is none of its own.
    result = "half a result"
    discard await strictDefect()

  proc hStrictDefect(req: Request, res: Response) {.async.} =
    res.send(Http200, await strict())

  var lost {.threadvar.}: Future[int]
  proc hLoseDefect(req: Request, res: Response) {.async.} =
    lost = defective()                 # nobody awaits it when it raises
    await sleepMs(20)
    res.send(Http200, "lost")

  proc hAwaitLost(req: Request, res: Response) {.async.} =
    discard await lost

  proc hAwaitEachOther(req: Request, res: Response) {.async.} =
    var second: Future[void]
    let begun = newFuture[void]("begun")
    proc first() {.async.} =
      await begun
      await second
    let one = first()
    proc other() {.async.} = await one
    second = other()
    begun.complete()
    await second

proc hDoAsyncDefect(req: Request, res: Response) {.gcsafe.} =
  req.doAsync:
    await sleepMs(1)
    raise newException(IndexDefect, "doAsync defect (#423)")

template captureStderr(body: untyped): string =
  ## What the process wrote to fd 2 while `body` ran (opLog's sink).
  let capPath = getTempDir() / ("vortex_adapter_stderr_" &
                                $getCurrentProcessId() & ".log")
  let capFd = posix.open(capPath.cstring, O_WRONLY or O_CREAT or O_TRUNC, 0o600)
  let savedFd = dup(2)
  discard dup2(capFd, 2)
  try:
    body
  finally:
    discard dup2(savedFd, 2)
    discard posix.close(savedFd)
    discard posix.close(capFd)
  let captured = readFile(capPath)
  removeFile(capPath)
  captured

block:
  let defRouter = newRouter()
  defRouter.get("/defect", hDefectAfterAwait)
  defRouter.get("/doasync", hDoAsyncDefect)
  defRouter.get("/nested", hNestedDefect)
  defRouter.get("/detached", hDetachedDefect)
  defRouter.ws("/ws", hDefectWs)
  when defined(vortexChronos):
    defRouter.get("/strict", hStrictDefect)
    defRouter.get("/lose", hLoseDefect)
    defRouter.get("/await-lost", hAwaitLost)
    defRouter.get("/each-other", hAwaitEachOther)
  defRouter.get("/alive", hAlive)
  var defSrv = newVortex(defRouter.toHandler,
                         initVortexConfig(numThreads = 1)).start(0)
  defer: defSrv.close()

  proc defGet(path: string, ms = 2000): HttpResp =
    try:
      let s = connectTimeout(defSrv.port, 1000)
      defer: s.close()
      s.send("GET " & path &
             " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      s.readHttpResponse(ms)
    except CatchableError: (false, "", "", "")

  suite suiteName & " (Defect past an await, #423)":
    test "a doAsync: body's Defect after an await answers 500 (#423)":
      let r = defGet("/doasync")
      check r.ok and r.head.startsWith("HTTP/1.1 500")
      check defGet("/alive").body == "alive"

    test "a handler's Defect after an await answers 500 (#423)":
      var r: HttpResp
      let log = captureStderr:
        r = defGet("/defect")
        sleep(50)
      check r.ok and r.head.startsWith("HTTP/1.1 500")
      check "GET /defect failed: " in log
      check "handler defect (#423)" in log
      check "async adapter" notin log
      check defGet("/alive").body == "alive"

    test "a Defect in what a handler awaits goes to that handler":
      check defGet("/nested").body == "cleaned 2"
      let s = openWs(defSrv.port, "/ws").sock
      s.sendText("hi")
      let f = s.recvFrame()
      check f.op == 0x8 and f.payload.startsWith("\x03\xf3")    # 1011
      s.close()

    when defined(vortexChronos):
      test "a Defect behind a body that raises only what it lists is no result":
        let r = defGet("/strict")
        check r.head.startsWith("HTTP/1.1 500")
        check "half a result" notin r.body

      test "a Defect ends its own handler beside others that raised unseen":
        for _ in 1 .. 8:               # whichever the adapter comes to first
          check defGet("/lose").body == "lost"
          let waits = connectTimeout(defSrv.port, 1000)
          waits.send("GET /await-lost HTTP/1.1\r\nHost: x\r\n\r\n")
          sleep(20)
          check defGet("/defect").head.startsWith("HTTP/1.1 500")
          check waits.readHttpResponse(2000).head.startsWith("HTTP/1.1 500")
          waits.close()

      test "a Defect while two bodies await each other leaves the loop running":
        var other = newVortex(defRouter.toHandler, initVortexConfig(numThreads = 1,
          shutdownGrace = 1)).start(0)
        var stuck: seq[Socket]
        for _ in 1 .. 8:               # whichever the adapter comes to first
          stuck.add connectTimeout(other.port, 1000)
          stuck[^1].send("GET /each-other HTTP/1.1\r\nHost: x\r\n\r\n")
        sleep(50)
        let s = connectTimeout(other.port, 1000)
        s.send("GET /defect HTTP/1.1\r\nHost: x\r\n\r\n")
        check s.readHttpResponse(2000).head.startsWith("HTTP/1.1 500")
        s.close()
        for s in stuck: s.close()
        other.close()

    test "a Defect that nobody awaits is reported":
      var r: HttpResp
      let log = captureStderr: r = defGet("/detached")
      when defined(vortexChronos):
        check r.body == "detached false"
        check "async adapter: an async body raised a Defect past an await" in log
        check "IndexDefect: nested defect" in log
      else: check r.body == "detached true"

suite suiteName & " (failure summary, #423)":
  test "the log line stops at the runtime's traceback and is capped":
    check failureSummary(newException(ValueError,
      "boom\nStack trace:\nfoo.nim(1) bar\nbaz.nim(2) qux")) == "boom"
    check failureSummary(newException(ValueError,
      "two\nlines\nAsync traceback:\n  frame")) == "two lines"
    check failureSummary(newException(ValueError, "")) == "ValueError"
    let long = failureSummary(newException(ValueError, repeat('x', 5000)))
    check long.len <= 503 and long.endsWith("...")

# --- a Future completed by the pump's held-flush release (#421) ---------------
#
# Since #412 the loop holds the flushes the async pump makes and releases them
# after the pump returns, but the pump computed the loop's wake cap before that.
# A release flush that empties a backed-up WebSocket fires its onDrain; an app
# that turns that sync callback into a Future completes it there, and the
# adapter only queues the continuation. With the pump's cap saying "nothing
# pending" (-1) the selector then slept its full 1 s idle wait before the
# producer resumed.
#
# The window needs a connection that is backed up (it hit EAGAIN and has not
# drained to zero since) with less than respHighWater buffered (a bigger buffer
# is flushed at send time, inside the pump, where the continuation runs in the
# same pass), a pump write to it, and room in the socket by the time the pump
# returns although the pass saw no writability. The client builds it, one step
# per message, without depending on how the kernel sizes its socket buffers:
#  * "s" (client not reading): the server sends three 16 KiB frames from the
#    pump, held and released together; "q", read on a later pass, publishes
#    ws.bufferedAmount. The client repeats both until the release hit EAGAIN:
#    the socket is full and up to 48 KiB stay buffered, backed up.
#  * "w": a waiter parks on a drain Future made from the sync ws.onDrain.
#  * "x", then the client starts reading 5 ms later: the reply spins 30 ms in
#    the pump (the pass that read "x" saw a full socket) and sends "e" behind
#    the backlog; by the time the pump returns the client has emptied the
#    kernel buffers, so the release writes everything and fires onDrain.
# Nothing else wakes the loop then (no timer, the client sends nothing), so
# before the fix the waiter's "r" arrived ~1 s after "e".

const drainFrame = 16 * 1024
var drainQ, drainQSeq, drainSent: Atomic[int]

proc wsDrainedFut(ws: WebSocket): Future[void] =
  ## A sync `ws.onDrain` turned into a Future, the way an app awaits a drain.
  let f = newFuture[void]("wsDrainedFut")
  proc cb(ws: WebSocket) {.gcsafe.} =
    if not f.finished: f.complete()
  try: ws.onDrain = cb
  except Exception: discard
  f

proc wsSafeSend(ws: WebSocket, data: string) {.raises: [], gcsafe.} =
  try: ws.send(data, WsKind.Binary)
  except Exception: discard

proc wsPublishBuffered(ws: WebSocket) {.raises: [], gcsafe.} =
  try: drainQ.store(ws.bufferedAmount)
  except Exception: drainQ.store(-1)
  drainQSeq.atomicInc

proc wsDrainWaiter(ws: WebSocket) {.async.} =
  await wsDrainedFut(ws)
  wsSafeSend(ws, "r")

proc hWsDrain(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg):
    case msg
    of "s":
      for i in 0 ..< 3: wsSafeSend(ws, repeat('x', drainFrame))
      drainSent.atomicInc
    of "q":
      wsPublishBuffered(ws)
    of "w":
      detach wsDrainWaiter(ws)
    of "x":
      let t0 = epochTime()
      while epochTime() - t0 < 0.03: discard   # hold the pump: see above
      wsSafeSend(ws, "e")

block:
  let drainRouter = newRouter()
  drainRouter.ws("/wsdrain", hWsDrain)
  var dsrv = newVortex(drainRouter.toHandler,
    initVortexConfig(numThreads = 1, workerThreads = 1)).start(0)
  defer: dsrv.close()

  suite suiteName & " (held-flush release)":
    test "a WebSocket onDrain Future completed by a held flush resumes at once (#421)":
      let s = openWs(dsrv.port, "/wsdrain", timeoutMs = 5000).sock
      defer: s.close()
      var gaps: seq[int]
      for cycle in 0 ..< 3:
        # Fill the socket without reading until a release hits EAGAIN.
        var buffered = 0
        var rounds = 0
        while buffered == 0 and rounds < 2000:
          inc rounds
          let sent = drainSent.load
          s.sendBin("s")
          var deadline = epochTime() + 3.0
          while drainSent.load == sent and epochTime() < deadline: sleep(0)
          # "q" must be read on a later pass than "s", after the release:
          # in the same batch it would see the frames still held.
          sleep(2)
          let before = drainQSeq.load
          s.sendBin("q")
          deadline = epochTime() + 3.0
          while drainQSeq.load == before and epochTime() < deadline: sleep(0)
          buffered = drainQ.load
        check buffered > 0 and buffered < 64 * 1024
        s.sendBin("w")
        sleep(20)                    # the waiter parks
        s.sendBin("x")
        sleep(5)                     # read only once the pump is spinning
        var tE = 0.0
        while true:
          let f = s.recvFrame()
          if f.payload == "e": tE = epochTime()
          elif f.payload == "r": break
        gaps.add int((epochTime() - tE) * 1000)
      echo "    drain-to-resume gap per cycle (ms): ", gaps
      check max(gaps) < 300

# The same window, opened by the loop's timeout sweeps instead of a held flush:
# tick() runs after the pump, and a WebSocket whose client never answers the
# keepalive ping is closed there (an h1 WebSocket rides the deadline sweep:
# sweepTimeouts -> closeConn -> onClose), which
# completes the handler's `ws.messages` Future. Its continuation was queued
# under the pump's stale cap, so the handler resumed ~1 s after the close.

var sweepDoneNs: Atomic[int64]

proc hWsSweep(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg):
    discard msg
  sweepDoneNs.store(getMonoTime().ticks)

block:
  let sweepRouter = newRouter()
  sweepRouter.ws("/wssweep", hWsSweep)
  var sweepCfg = initVortexConfig(numThreads = 1, workerThreads = 1)
  sweepCfg.wsPingInterval = 1          # ping after 1 s idle,
  sweepCfg.wsPongTimeout = 1           # close 1 s later without a reply
  var ssrv = newVortex(sweepRouter.toHandler, sweepCfg).start(0)
  defer: ssrv.close()

  suite suiteName & " (timeout sweep close)":
    test "a handler resumes at once when a timeout sweep closes its WebSocket (#421)":
      sweepDoneNs.store(0)
      let s = openWs(ssrv.port, "/wssweep", timeoutMs = 8000).sock
      defer: s.close()
      # Never answer the ping: read (and drop) until the server closes.
      var buf = newString(256)
      var eofNs = 0'i64
      while eofNs == 0:
        var n = -1
        try: n = s.recv(addr buf[0], buf.len)
        except CatchableError: n = -1
        if n <= 0: eofNs = getMonoTime().ticks
      var waited = 0
      while sweepDoneNs.load == 0 and waited < 3000:
        sleep(1)
        inc waited
      let done = sweepDoneNs.load
      check done != 0
      let gapMs = (done - eofNs) div 1_000_000
      echo "    sweep close to handler resume: ", gapMs, " ms"
      check gapMs < 300

# --- a producer whose client has left (#479) ---------------------------------
#
# Each await completed at once on the dead response, so the loop that the README
# recommends went through its whole source, at full speed and for nobody.

const lastingChunks = 1_000_000          # 64 GB: only an error ends it in time
var lastingBegun, lastingEnded, lastingGone, lastingErrors,
  lastingLeft: Atomic[int]

proc lasting(res: Response, how: string) {.async.} =
  let chunk = repeat('l', 64 * 1024)
  try:
    case how
    of "write":
      res.sendHead(Http200, "application/octet-stream")
      for i in 1 .. lastingChunks:
        lastingBegun.atomicInc
        await res.write(chunk)
    of "drained":
      res.sendHead(Http200, "application/octet-stream")
      for i in 1 .. lastingChunks:
        lastingBegun.atomicInc
        if not res.write(chunk.toOpenArray(0, chunk.high)): await res.drained()
    of "sse":
      let s = res.sse()
      for i in 1 .. lastingChunks:
        lastingBegun.atomicInc
        if not s.send(chunk): await s.drained()
    of "slow":                             # not waiting when the client leaves
      res.sendHead(Http200, "text/plain")
      for i in 1 .. lastingChunks:
        lastingBegun.atomicInc
        await res.write("tick")
        await sleepMs(50)
    else:
      res.stream(Http200, "text/csv"):
        for i in 1 .. lastingChunks:
          lastingBegun.atomicInc
          await res.write(chunk)
  except RequestGoneError as e:
    if not e.answered: lastingGone.atomicInc
    raise e
  finally:
    await sleepMs(1)                       # what cleans up may wait as well
    lastingEnded.atomicInc

proc hLasting(req: Request, res: Response) {.async.} =
  await lasting(res, req.param("how"))
proc hLastingTask(req: Request, res: Response) {.async.} =
  detach lasting(res, req.param("how"))

block:
  let lastingRouter = newRouter()
  lastingRouter.get("/own/:how", hLasting)
  lastingRouter.get("/task/:how", hLastingTask)
  var cfg = initVortexConfig(numThreads = 1)
  cfg.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} = lastingErrors.atomicInc
  cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
    if info.outcome == RequestOutcome.ClientGone: lastingLeft.atomicInc

  suite suiteName & " (a producer whose client has left, #479)":
    setup:
      var srv = newVortex(lastingRouter.toHandler, cfg).start(0)
      for v in [addr lastingBegun, addr lastingEnded, addr lastingGone,
                addr lastingErrors, addr lastingLeft]: v[].store(0)
    teardown:
      srv.close()

    template checkEnded(n: int) =
      check until(proc(): bool = lastingEnded.load == n, 8000)
      check lastingGone.load == n
      check lastingBegun.load < 20_000
      check until(proc(): bool = lastingLeft.load == n, 3000)
      check lastingErrors.load == 0

    for whose in ["/own/", "/task/"]:
      for how in ["write", "drained", "stream", "sse", "slow"]:
        let path = whose & how
        test "ends: " & path:
          let log = captureStderr:
            let s = connectTimeout(srv.port)
            s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
            check until(proc(): bool = lastingBegun.load > 0, 3000)
            sleep(100)
            s.close()
            checkEnded(1)
            var c = newH2TestConn(srv.port)
            for sid in [1'u32, 3]:         # one reset, one with its connection
              let begun = lastingBegun.load
              var f = ""
              f.addRequest(sid, [(":method", "GET"), (":scheme", "http"),
                                 (":path", path), (":authority", "x")])
              c.sendAll(f)
              check until(proc(): bool = lastingBegun.load > begun, 3000)
              sleep(100)
              if sid == 1:
                c.sendRst(1)
                checkEnded(2)
            c.close()
            checkEnded(3)
          check "failed" notin log and "exited on error" notin log

    when defined(ssl) and not defined(plainHttp):
      test "ends: over HTTP/3":
        let bin = findH3Curl()
        if bin.len == 0: skip()
        else:
          let (cert, key) = makeCertPair("vortex_lasting_h3_")
          defer: removeDir(cert.parentDir)
          var cfg3 = cfg
          cfg3.certFile = cert
          cfg3.keyFile = key
          var srv3 = newVortex(lastingRouter.toHandler, cfg3).start(0)
          defer: srv3.close()
          let p = startProcess(bin, args = ["-sk", "--http3-only", "-m", "1",
            "-o", "/dev/null", "https://127.0.0.1:" & $srv3.port & "/own/write"])
          discard p.waitForExit()
          p.close()
          check until(proc(): bool = lastingEnded.load == 1, 8000)
          check lastingGone.load == 1
          check lastingErrors.load == 0

# --- a producer whose client keeps up (#502) ---------------------------------
#
# Nothing is ever left to drain then, so no await suspended, and the whole
# response was written in one go while the other connections waited.

const keepsUpWrites = 400                  # of 1 ms each
var keepsUpDone: Atomic[int]

proc keepsUp(res: Response, how: string) {.async.} =
  for i in 1 .. keepsUpWrites:
    sleep(1)                               # a source that holds the thread
    keepsUpDone.atomicInc
    if how == "write": await res.write("tick")
    elif not res.write("tick".toOpenArray(0, 3)): await res.drained()

proc hKeepsUp(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  if req.param("when") == "later": await sleepMs(1)     # from the pump, then
  await keepsUp(res, req.param("how"))
  res.finish()

proc hWsKeepsUp(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.messages(msg):
    let p = msg.split(' ')                 # mark, bytes, ms
    let mark = parseInt(p[0])
    if p[2] == "0": await sleepMs(1)       # from the pump, then
    for i in 1 .. keepsUpWrites:
      sleep(parseInt(p[2]))
      keepsUpDone.atomicInc
      wsSafeSend(ws, repeat('t', parseInt(p[1])))
      if ws.bufferedAmount >= mark: await wsDrainedFut(ws)
    ws.close(4000)

block:
  let keepsUpRouter = newRouter()
  keepsUpRouter.ws("/ws", hWsKeepsUp)
  keepsUpRouter.get("/ticks/:how/:when", hKeepsUp)
  keepsUpRouter.get("/", proc (req: Request, res: Response) {.async.} =
    res.send(Http200, $keepsUpDone.load))

  suite suiteName & " (a producer whose client keeps up, #502)":
    for path in ["/ticks/write/now", "/ticks/write/later", "/ticks/drained/now",
                 "/ticks/drained/later"]:
      test "other connections get their turn: " & path:
        var srv = newVortex(keepsUpRouter.toHandler,
                            initVortexConfig(numThreads = 1)).start(0)
        defer: srv.close()
        template probe() =
          check until(proc(): bool = keepsUpDone.load > 0, 5000)
          let other = connectTimeout(srv.port, 5000)
          other.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
          let r = other.readHttpResponse(5000)
          check r.ok and parseInt(r.body) in 1 .. keepsUpWrites div 2
          other.close()
        keepsUpDone.store(0)
        let s = connectTimeout(srv.port, 10_000)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        probe()
        check s.recvUntilClose(20_000).count("tick") == keepsUpWrites
        s.close()
        keepsUpDone.store(0)
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, [(":method", "GET"), (":scheme", "http"),
                         (":path", path), (":authority", "x")])
        c.sendAll(f)
        probe()
        check c.streamData(1, (proc (acc: string): bool =
          acc.count("tick") == keepsUpWrites), tries = 2 * keepsUpWrites
          ).count("tick") == keepsUpWrites
        c.close()

    test "other connections get their turn: a ws.messages loop (#505)":
      var srv = newVortex(keepsUpRouter.toHandler,
                          initVortexConfig(numThreads = 1)).start(0)
      defer: srv.close()
      template probe() =
        check until(proc(): bool = keepsUpDone.load > 0, 5000)
        let other = connectTimeout(srv.port, 5000)
        other.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        let r = other.readHttpResponse(5000)
        check r.ok and parseInt(r.body) in 1 .. keepsUpWrites div 2
        other.close()
      keepsUpDone.store(0)
      let s = openWs(srv.port, "/ws").sock
      s.sendText("5000 100 1")
      probe()
      check s.recvUntilClose(20_000).count('t') == 100 * keepsUpWrites
      s.close()
      keepsUpDone.store(0)
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      c.sendData(1, buildFrame(1, "5000 100 1"))
      probe()
      check c.streamData(1, (proc (acc: string): bool =
        acc.count('t') == 100 * keepsUpWrites), tries = 2 * keepsUpWrites
        ).count('t') == 100 * keepsUpWrites
      c.close()

    # The pump holds the flush, so a task saw a backlog that then left in one go.
    for mark in [1, 32_000, 100_000]:
      test "a task that waits for a WebSocket to drain goes on: " & $mark & " (#506)":
        var srv = newVortex(keepsUpRouter.toHandler,
                            initVortexConfig(numThreads = 1)).start(0)
        defer: srv.close()
        let command = $mark & " 1000 0"
        let s = openWs(srv.port, "/ws").sock
        s.sendText(command)
        check s.recvUntilClose(10_000).count('t') == 1000 * keepsUpWrites
        s.close()
        var c = newH2TestConn(srv.port)
        check c.extendedConnect(1, "/ws") == "200"
        var f = ""
        f.addWindowUpdate(0, 1 shl 20)
        f.addWindowUpdate(1, 1 shl 20)
        f.addData(1, buildFrame(1, command))
        c.sendAll(f)
        check c.streamData(1, (proc (acc: string): bool =
          acc.count('t') == 1000 * keepsUpWrites), tries = 2 * keepsUpWrites
          ).count('t') == 1000 * keepsUpWrites
        c.close()

# --- an awaitable blocking call on a gone request (#433) ---------------------
#
# The dispatch refused a dead connection without completing the future, so the
# handler stayed suspended for good and its `finally` never ran.

type GoneOutcome = enum
  goNone, goValue, goOther
  goGone                                 # RequestGoneError: the client left
  goAnswered                             # ... the response was complete
var goneOutcome: Atomic[int]             # GoneOutcome of the last scenario
var goneFinally: Atomic[int]
var goneBodies: Atomic[int]              # worker bodies that started
var goneHogging: Atomic[int]             # /hog requests under way
var goneEnded: Atomic[int]               # handlers past their answer
var goneStarted: Atomic[int]             # handlers that got their first chunk
var goneStop, goneRetryDone: Atomic[bool]
var goneGates: array[1000, Atomic[bool]]
  ## One for each scenario, never closed again: a worker that sleeps between two
  ## looks would miss that and keep its place in the pool. Whoever waits, or opens
  ## it late, does so for the `goneTurn` its request came in.
var goneTurn: Atomic[int]
var goneInSink {.threadvar.}: bool       # inside the raw onBody callback
var goneResumedInSink: Atomic[bool]

proc goneReset() =
  goneOutcome.store(0)
  goneFinally.store(0)
  goneBodies.store(0)
  goneStarted.store(0)
  goneEnded.store(0)
  goneHogging.store(0)
  goneStop.store(false)
  goneTurn.atomicInc
  goneResumedInSink.store(false)

proc goneOpen() = goneGates[goneTurn.load].store(true)
proc goneIsOpen(): bool = goneGates[goneTurn.load].load

proc goneBlock(req: Request, ms: int) {.async.} =
  ## One awaitable blocking call; records how it ended and lets the error out.
  try:
    let v = req.blocking(ms):
      goneBodies.atomicInc
      sleep(ms)
      41 + 1
    goneOutcome.store(ord(if v == 42: goValue else: goOther))
  except RequestGoneError as e:
    if goneInSink: goneResumedInSink.store(true)
    goneOutcome.store(ord(if e.answered: goAnswered else: goGone))
    raise e
  except CatchableError as e:
    goneOutcome.store(ord(goOther))
    raise e
  finally:
    goneFinally.atomicInc

proc goneRead(req: Request) {.async.} =
  ## Read the upload to its end, which a disconnect or a reset also delivers.
  while true:
    let c = await req.read()
    if c.len == 0: break
    goneStarted.atomicInc

proc hGoneUpload(req: Request, res: Response) {.async.} =
  await goneRead(req)
  await goneBlock(req, 0)                # uncaught in the handler
  res.send(Http200, "stored")

proc hGoneDetached(req: Request, res: Response) {.async.} =
  await goneRead(req)
  detach goneBlock(req, 0)               # uncaught in a detached task

proc hGoneRetry(req: Request, res: Response) {.async.} =
  # Catches the error and tries again at once, never yielding on its own.
  await goneRead(req)
  let until = epochTime() + 4.0
  while not goneStop.load and epochTime() < until:
    try: await goneBlock(req, 0)
    except RequestGoneError: discard
  goneRetryDone.store(true)

proc hGoneSink(req: Request, res: Response) {.gcsafe.} =
  # A raw body sink: its last call runs inside the connection's teardown, and
  # so does the blocking call made from it.
  let r = req
  req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    if chunk.len > 0: goneStarted.atomicInc
    if last:
      goneInSink = true
      detach goneBlock(r, 0)
      goneInSink = false)

proc hGoneAnswered(req: Request, res: Response) {.async.} =
  # The request is over at the send: on h2/h3 the stream goes, on h1 the
  # keep-alive connection moves on. The connection itself lives.
  await sleepMs(1)
  res.send(Http200, "answered")
  while req.isAlive: await sleepMs(2)
  await goneBlock(req, 0)

let goneFile = getTempDir() / ("vortex_gone_file_" & $getCurrentProcessId())
writeFile(goneFile, 'f'.repeat(3_000_000))
addExitProc(proc() = removeFile(goneFile))
let goneHuge = goneFile & "_huge"          # more than any socket buffer takes
writeFile(goneHuge, "")
doAssert truncate(goneHuge.cstring, 64 * 1024 * 1024) == 0
addExitProc(proc() = removeFile(goneHuge))

proc hGoneAfter(req: Request, res: Response) {.async.} =
  ## Complete the response one way or another, then call req.blocking at once.
  ## Whatever the transport still has to write, the outcome is the same.
  ## Under /left it first waits until its client has left (or its stream ended).
  let how = req.param("how")
  let left = req.path.startsWith("/left/")
  let turn = goneTurn.load
  if how != "inline": await sleepMs(5)
  goneStarted.atomicInc
  case how
  of "big": res.send(Http200, 'b'.repeat(3_000_000))
  of "finish", "abort":
    res.sendHead(Http200, "text/plain")
    discard res.write("part")
    if how == "finish": res.finish()
    else: res.abort()
  of "worker":
    req.blocking: res.send(Http200, "from the worker")
  of "file", "file-later":               # still being read, or being sent
    {.gcsafe.}: res.sendFile(goneFile)
    if how == "file-later": await sleepMs(150)
  of "huge":
    {.gcsafe.}: res.sendFile(goneHuge)
  of "missing": res.sendFile("/nonexistent/vortex")
  of "sse":
    let s = res.sse()
    discard s.send("event")
    s.close()
  of "sse-open":                         # still open at the call
    discard res.sse().send("event")
  of "drain":
    while not goneGates[turn].load: await sleepMs(5)
    res.send(Http200, "small")
  of "gate":                             # its client leaves first
    while not goneGates[turn].load: await sleepMs(5)
  else: res.send(Http200, "small")
  goneEnded.atomicInc
  if left:
    let until = epochTime() + 10.0
    while req.isAlive and epochTime() < until: await sleepMs(2)
    doAssert not req.isAlive
  await goneBlock(req, 0)
  if how == "sse-open": res.finish()

proc hGoneHog(req: Request, res: Response) {.async.} =
  ## Hold a worker, or a place in its queue, until the gate opens.
  let turn = goneTurn.load
  goneHogging.atomicInc
  discard req.blocking(turn):
    while not goneGates[turn].load: sleep(2)
    1
  res.send(Http200, "hog")

proc hGoneOpen(req: Request, res: Response) {.async.} =
  ## The response is still open, so the call is part of answering.
  await sleepMs(5)
  res.sendHead(Http200, "text/plain")
  discard res.write("head,")
  await goneBlock(req, 0)
  discard res.write("tail")
  res.finish()

proc hGoneAfterDetached(req: Request, res: Response) {.async.} =
  await sleepMs(5)
  res.send(Http200, "small")
  detach goneBlock(req, 0)

proc hGonePinned(req: Request, res: Response) {.async.} =
  ## A worker's pin holds the connection's teardown back, so the request's state
  ## is still there after the client has gone.
  let turn = goneTurn.load
  proc hold(req: Request, turn: int) {.async.} =
    discard req.blocking(turn):
      while not goneGates[turn].load: sleep(2)
      1
  let file = req.path == "/pinned-file"
  detach hold(req, turn)
  goneStarted.atomicInc
  let until = epochTime() + 10.0
  proc closing(): bool =
    if req.fd < 0: req.core.h3slots[h3SlotOf(req.fd)].closeReq
    else: conn(req.core, req.fd, req.gen).closeRequested
  while not closing() and epochTime() < until: await sleepMs(5)
  doAssert closing() and req.isAlive     # the state the test is about
  if file:                               # refused: this answers nothing
    {.gcsafe.}: res.sendFile(goneFile)
  try: await goneBlock(req, 0)
  finally: goneGates[turn].store(true)

proc hGoneWs(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  goneStarted.atomicInc
  if req.param("who") == "app": ws.close(1000)
  while req.isAlive: await sleepMs(2)
  await goneBlock(req, 0)

proc raiseLookalike(kind: string) {.async.} =
  ## What an application may raise that only resembles vortex's own error.
  type Sub = object of RequestGoneError
  await sleepMs(1)
  case kind
  of "sub": raise newException(Sub, clientLeftMsg)
  of "wrapped": raise newException(ValueError, clientLeftMsg)
  of "message": raise newException(RequestGoneError, "my own text")
  else:
    type RequestGoneError = object of CatchableError
    raise newException(RequestGoneError, "from the application")

proc hLookalike(req: Request, res: Response) {.async.} =
  detach raiseLookalike(req.param("kind"))
  res.send(Http200, "ok")

proc hGoneSlow(req: Request, res: Response) {.async.} =
  goneStarted.atomicInc
  await goneBlock(req, 400)
  res.send(Http200, "slow done")

proc hGoneReport(req: Request, res: Response) {.async.} =
  ## Wait for the scenario's `finally`, then say how it ended.
  let until = epochTime() + 5.0
  while goneFinally.load == 0 and epochTime() < until: await sleepMs(5)
  res.send(Http200, $GoneOutcome(goneOutcome.load) & " bodies=" &
                    $goneBodies.load)

let goneRouter = newRouter()
goneRouter.post("/upload", hGoneUpload, streaming = true)
goneRouter.post("/detached", hGoneDetached, streaming = true)
goneRouter.post("/retry", hGoneRetry, streaming = true)
goneRouter.post("/sink", RequestHandler(hGoneSink), streaming = true)
goneRouter.get("/answered", hGoneAnswered)
goneRouter.get("/after/{how}", hGoneAfter)
goneRouter.post("/after/{how}", hGoneAfter, streaming = true)
goneRouter.get("/after-detached", hGoneAfterDetached)
goneRouter.get("/open", hGoneOpen)
goneRouter.get("/pinned", hGonePinned)
goneRouter.get("/pinned-file", hGonePinned)
goneRouter.get("/left/{how}", hGoneAfter)
goneRouter.get("/hog", hGoneHog)
goneRouter.ws("/ws/{who}", hGoneWs)
goneRouter.get("/lookalike/{kind}", hLookalike)
goneRouter.get("/slow", hGoneSlow)
goneRouter.get("/report", hGoneReport)
goneRouter.get("/pins", hOwnPins)
goneRouter.get("/alive", hAlive)

template checkGone(why = goGone) =
  ## The await failed with RequestGoneError, once, and no worker ran the body.
  check waitCount(goneFinally, 1)
  check GoneOutcome(goneOutcome.load) == why
  check goneBodies.load == 0

proc resetSock(s: Socket) =
  ## Close with a RST instead of a FIN.
  var l = TLinger(l_onoff: 1, l_linger: 0)
  discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l,
                     SockLen(sizeof(l)))
  s.close()

proc h2Body(c: var H2TestConn, sid: uint32, path: string): string =
  var req = ""
  req.addRequest(sid, {":method": "GET", ":scheme": "http",
                       ":path": path, ":authority": "localhost"})
  c.sendRaw(req)
  let frames = c.readFrames(6000, until = proc(f: seq[Frame]): bool =
    for x in f:
      if x.streamId == sid and (x.flags and flagEndStream) != 0: return true
    false)
  for f in frames:
    if f.streamId == sid and f.typ == uint8(ftData): result.add f.payload

type Hogs = tuple[socks: seq[Socket], curls: seq[Process]]

proc goneHogs(port: Port, curlBin = ""): Hogs =
  ## Fill a 1-worker, 1-place pool until goneRelease. With `curlBin` the server
  ## speaks TLS. One at a time: the second must find the first one running.
  for i in 1 .. 2:
    if curlBin.len > 0:
      result.curls.add startProcess(curlBin, args = ["-sk", "--http1.1", "-m",
        "30", "https://localhost:" & $port & "/hog"],
        options = {poStdErrToStdOut})
    else:
      let s = connectTimeout(port, 3000)
      s.send("GET /hog HTTP/1.1\r\nHost: x\r\n\r\n")
      result.socks.add s
    check waitCount(goneHogging, i)
    sleep(50)                            # the worker has picked it up

proc goneRelease(h: Hogs) =
  goneOpen()
  for s in h.socks:
    check s.readHttpResponse(3000).body == "hog"
    s.close()
  for p in h.curls:
    check p.waitForExit(10_000) == 0
    p.close()

block:
  var gsrv = newVortex(goneRouter.toHandler, initVortexConfig(
    numThreads = 1, workerThreads = 1, shutdownGrace = 1),
    goneRouter.streamPredicate).start(0)
  var closed = false
  defer:
    if not closed: gsrv.close()

  proc abortUpload(path: string) =
    ## Send one chunk of a chunked upload, then reset the connection.
    let s = connectTimeout(gsrv.port, 3000)
    s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" &
           "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
    doAssert waitCount(goneStarted, 1)
    s.resetSock()

  proc oneGet(path: string, ms = 3000): string =
    let s = connectTimeout(gsrv.port, 3000)
    defer: s.close()
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    let r = s.readHttpResponse(ms)
    if r.ok: r.body else: ""

  suite suiteName & " (blocking on a gone request, #433)":
    for path in ["/upload", "/detached"]:
      test "h1: a client reset mid-upload fails the await (" & path & ")":
        goneReset()
        let log = captureStderr:
          abortUpload(path)
          checkGone()
          check oneGet("/alive") == "alive"   # and the loop has moved on
        check "async adapter" notin log       # a disconnect is not a fault
        check "exited on error" notin log

    test "h1: a call made inside the connection's teardown fails outside it":
      goneReset()
      abortUpload("/sink")
      checkGone()
      check not goneResumedInSink.load
      check oneGet("/alive") == "alive"

    test "h1: retrying on a gone request yields to the loop":
      goneReset()
      abortUpload("/retry")
      check waitCount(goneFinally, 20)
      check oneGet("/alive", 2000) == "alive"
      goneStop.store(true)               # and out of the next scenario's way
      let until = epochTime() + 5.0
      while not goneRetryDone.load and epochTime() < until: sleep(2)
      check goneRetryDone.load
      check goneBodies.load == 0

    test "h1: an answered request is over, its connection is not":
      goneReset()
      let s = connectTimeout(gsrv.port, 3000)
      defer: s.close()
      s.send("GET /answered HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse(3000)
      check r.ok and r.body == "answered"
      checkGone(goAnswered)
      s.send("GET /pins HTTP/1.1\r\nHost: x\r\n\r\n")
      let p = s.readHttpResponse(3000)       # no stray response in between
      check p.ok and p.body == "0"

    proc h2Upload(c: var H2TestConn, sid: uint32, path: string) =
      var req = ""
      req.addRequest(sid, {":method": "POST", ":scheme": "http",
                           ":path": path, ":authority": "localhost"},
                     endStream = false)
      req.addData(sid, "hello", endStream = false)
      c.sendRaw(req)
      doAssert waitCount(goneStarted, 1)

    test "h2: a reset stream fails the await while the connection lives":
      goneReset()
      var c = newH2TestConn(gsrv.port)
      defer: c.close()
      c.h2Upload(1, "/upload")
      c.sendRst(1)
      checkGone()
      check c.h2Body(3, "/report") == "goGone bodies=0"
      check c.h2Body(5, "/pins") == "0"

    test "h2: an answered stream is over while the connection lives":
      goneReset()
      var c = newH2TestConn(gsrv.port)
      defer: c.close()
      check c.h2Body(1, "/answered") == "answered"
      checkGone(goAnswered)
      check c.h2Body(3, "/pins") == "0"

    const completions = ["inline", "small", "big", "finish", "abort", "worker",
                         "file", "file-later", "huge", "missing", "sse"]

    for how in completions:
      test "h1: a complete response ends the request for blocking (" & how & ")":
        goneReset()
        let s = connectTimeout(gsrv.port, 3000)
        defer: s.close()
        # Nothing is read before the check, so the big body is still queued.
        s.send("GET /after/" & how & " HTTP/1.1\r\nHost: x\r\n\r\n")
        checkGone(goAnswered)

      test "h2: a complete response ends the request for blocking (" & how & ")":
        goneReset()
        var c = newH2TestConn(gsrv.port)
        defer: c.close()
        var req = ""                     # no window update: the big body stalls
        req.addRequest(1, {":method": "GET", ":scheme": "http",
                           ":path": "/after/" & how, ":authority": "localhost"})
        c.sendRaw(req)
        checkGone(goAnswered)

    # The same endings, but the client leaves before the call; one it left with
    # the response still open is the control.
    for how in @completions & "sse-open":
      let why = if how == "sse-open": goGone else: goAnswered
      test "h1: why it is over survives the client leaving (" & how & ")":
        goneReset()
        let s = connectTimeout(gsrv.port, 3000)
        s.send("GET /left/" & how & " HTTP/1.1\r\nHost: x\r\n\r\n")
        check waitCount(goneEnded, 1)
        sleep(50)                        # a file is on its way by now
        s.resetSock()
        checkGone(why)

      for rst in [true, false]:
        test "h2: why it is over survives the " &
            (if rst: "stream's reset (" else: "connection's loss (") & how & ")":
          goneReset()
          var c = newH2TestConn(gsrv.port)
          var req = ""
          req.addRequest(1, {":method": "GET", ":scheme": "http",
                             ":path": "/left/" & how, ":authority": "localhost"})
          c.sendRaw(req)
          check waitCount(goneEnded, 1)
          sleep(50)
          if rst:
            c.sendRst(1)
            checkGone(why)
          c.close()
          checkGone(why)

    test "an open SSE stream may use blocking, h1 and h2":
      goneReset()
      check "event" in oneGet("/after/sse-open")
      check GoneOutcome(goneOutcome.load) == goValue
      goneReset()
      var c = newH2TestConn(gsrv.port)
      defer: c.close()
      check "event" in c.h2Body(1, "/after/sse-open")
      check waitCount(goneFinally, 1)
      check GoneOutcome(goneOutcome.load) == goValue

    test "a sendFile after the client left answers nothing, h1 and h2":
      goneReset()
      let s = connectTimeout(gsrv.port, 3000)
      s.send("GET /pinned-file HTTP/1.1\r\nHost: x\r\n\r\n")
      check waitCount(goneStarted, 1)
      s.resetSock()
      checkGone()
      goneReset()
      var c = newH2TestConn(gsrv.port)
      var req = ""
      req.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":path": "/pinned-file", ":authority": "localhost"})
      c.sendRaw(req)
      check waitCount(goneStarted, 1)
      c.close()
      checkGone()

    for how in ["inline", "small"]:
      test "h1: an answer ahead of the request body ends it too (" & how & ")":
        goneReset()
        let s = connectTimeout(gsrv.port, 3000)
        defer: s.close()
        s.send("POST /after/" & how & " HTTP/1.1\r\nHost: x\r\n" &
               "Content-Length: 1000\r\n\r\npart")
        checkGone(goAnswered)

    test "a response still open may use blocking, h1 and h2":
      goneReset()
      check "head," in oneGet("/open")   # chunked framing around each piece
      check GoneOutcome(goneOutcome.load) == goValue
      goneReset()
      var c = newH2TestConn(gsrv.port)
      defer: c.close()
      check c.h2Body(1, "/open") == "head,tail"
      check GoneOutcome(goneOutcome.load) == goValue

    test "a sendHead for a HEAD request completes the response, h1 and h2":
      goneReset()
      let s = connectTimeout(gsrv.port, 3000)
      defer: s.close()
      s.send("HEAD /open HTTP/1.1\r\nHost: x\r\n\r\n")
      checkGone(goAnswered)
      goneReset()
      var c = newH2TestConn(gsrv.port)
      defer: c.close()
      var req = ""
      req.addRequest(1, {":method": "HEAD", ":scheme": "http",
                         ":path": "/open", ":authority": "localhost"})
      c.sendRaw(req)
      checkGone(goAnswered)

    test "h1: a client gone under another worker's pin fails the await":
      goneReset()
      let s = connectTimeout(gsrv.port, 3000)
      s.send("GET /pinned HTTP/1.1\r\nHost: x\r\n\r\n")
      check waitCount(goneStarted, 1)
      s.resetSock()
      checkGone()
      check until(goneIsOpen, 5000)
      check oneGet("/alive") == "alive"

    test "h2: a client gone under another worker's pin fails the await":
      goneReset()
      var c = newH2TestConn(gsrv.port)
      var req = ""
      req.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":path": "/pinned", ":authority": "localhost"})
      c.sendRaw(req)
      check waitCount(goneStarted, 1)
      c.close()
      checkGone()
      check until(goneIsOpen, 5000)
      check oneGet("/alive") == "alive"

    for (who, why) in {"app": goAnswered, "peer": goGone}:
      test "a WebSocket that is over tells who closed it (" & who & ")":
        goneReset()
        let s = openWs(gsrv.port, "/ws/" & who).sock
        check waitCount(goneStarted, 1)
        s.resetSock()
        checkGone(why)
        goneReset()
        var c = newH2TestConn(gsrv.port)
        check c.extendedConnect(1, "/ws/" & who) == "200"
        check waitCount(goneStarted, 1)
        c.sendRst(1)
        checkGone(why)
        c.close()

    test "the record of departed clients is bounded and keeps the latest":
      var core: LoopCore
      for i in 1 .. clientLeftCap + 10:
        noteClientLeft(addr core, reqKey(5, uint32(i), 0, 1))
      check core.clientLefts.len == clientLeftCap
      check reqKey(5, uint32(clientLeftCap + 10), 0, 1) in core.clientLefts
      check reqKey(5, 11, 0, 1) in core.clientLefts
      check reqKey(5, 10, 0, 1) notin core.clientLefts

    for path in ["/upload", "/sink"]:
      test "h2: a dropped connection fails the await (" & path & ")":
        goneReset()
        var c = newH2TestConn(gsrv.port)
        c.h2Upload(1, path)
        c.close()
        checkGone()
        check not goneResumedInSink.load
        check oneGet("/alive") == "alive"

    test "a client gone after the dispatch still gets its await completed":
      # One worker: the first body is running and the second is queued when
      # both connections are reset. Both were dispatched, so both run.
      goneReset()
      var socks: seq[Socket]
      for i in 1 .. 2:
        let s = connectTimeout(gsrv.port, 3000)
        s.send("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        doAssert waitCount(goneStarted, i)
        socks.add s
      check waitCount(goneBodies, 1)
      for s in socks: s.resetSock()
      check waitCount(goneFinally, 2)
      check GoneOutcome(goneOutcome.load) == goValue
      check goneBodies.load == 2
      check goneFinally.load == 2
      check oneGet("/alive") == "alive"

    test "a forced shutdown completes the await before close() returns":
      goneReset()
      let s = connectTimeout(gsrv.port, 3000)
      defer: s.close()
      for i in 1 .. 4:                   # 1.6 s of work behind one worker
        let q = connectTimeout(gsrv.port, 3000)
        q.send("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        doAssert waitCount(goneStarted, i)
        q.resetSock()
      gsrv.close()                       # grace is 1 s
      closed = true
      check goneFinally.load == 4
      check goneBodies.load == 4

# What reaches the operator log. Each case has its own server: the lines are
# rate limited per loop thread, so an earlier case would hide a later one's.
suite suiteName & " (dropped blocking work is reported, #433)":
  template withGoneServer(srvVar, body: untyped) =
    withServer(goneRouter.toHandler,
               initVortexConfig(numThreads = 1, workerThreads = 1),
               goneRouter.streamPredicate, srvVar):
      body

  proc plainGet(port: Port, path: string): bool =
    let s = connectTimeout(port, 3000)
    defer: s.close()
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
    s.readHttpResponse(3000).ok

  for path in ["/after/small", "/after/inline", "/after-detached"]:
    test "work dropped after the answer is logged, once a while (" & path & ")":
      withGoneServer(lsrv):
        goneReset()
        let log = captureStderr:
          for i in 1 .. 3:
            check plainGet(lsrv.port, path)
            check waitCount(goneFinally, i)
          check plainGet(lsrv.port, "/alive")
        check log.count("a req.blocking body was dropped") == 1
        check "do worker work before answering" in log
        check "a detached task failed" notin log

  test "dropped work is logged again once the interval has passed":
    withGoneServer(lsrv):
      goneReset()
      let log = captureStderr:
        for i in 1 .. 3:
          if i == 3: sleep(5_200)          # the log interval is 5 s
          check plainGet(lsrv.port, "/after/small")
          check waitCount(goneFinally, i)
        check plainGet(lsrv.port, "/alive")
      check log.count("a req.blocking body was dropped") == 2
      check "[1 on this loop thread so far]" in log
      check "[3 on this loop thread so far]" in log

  test "a download the client gave up on is still reported":
    withGoneServer(lsrv):
      goneReset()
      let log = captureStderr:
        let s = connectTimeout(lsrv.port, 3000)
        s.send("GET /left/huge HTTP/1.1\r\nHost: x\r\n\r\n")
        check waitCount(goneEnded, 1)
        s.resetSock()
        checkGone(goAnswered)
        check plainGet(lsrv.port, "/alive")
      check log.count("a req.blocking body was dropped") == 1

  test "h1 and h2: a sendFile the saturated pool refused is an answer":
    for path in ["/after/file", "/left/file"]:
      withServer(goneRouter.toHandler,
                 initVortexConfig(numThreads = 1, workerThreads = 1,
                                  maxBlockingQueue = 1),
                 goneRouter.streamPredicate, hsrv):
        goneReset()
        let hogs = goneHogs(hsrv.port)
        defer: goneRelease(hogs)
        let s = connectTimeout(hsrv.port, 3000)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        check s.readHttpResponse(3000).head.startsWith("HTTP/1.1 503")
        s.resetSock()
        checkGone(goAnswered)
        goneFinally.store(0)
        goneOutcome.store(0)
        var c = newH2TestConn(hsrv.port)
        check c.h2Body(1, path) == "503 Service Unavailable"
        c.close()
        checkGone(goAnswered)

  test "h2: a freed stream's dropped work is logged, a reset one's is not":
    withGoneServer(lsrv):
      for reset in [true, false]:
        goneReset()
        let log = captureStderr:
          var c = newH2TestConn(lsrv.port)
          var req = ""
          req.addRequest(1, {":method": "GET", ":scheme": "http",
            ":path": (if reset: "/after/gate" else: "/answered"),
            ":authority": "localhost"})
          c.sendRaw(req)
          if reset:
            check waitCount(goneStarted, 1)
            c.sendRst(1)
            var ping = ""
            ping.addPing()
            c.sendRaw(ping)              # its ack: the reset was processed
            check c.readFrames(3000, until = proc(f: seq[Frame]): bool =
              f.count(ftPing) > 0).count(ftPing) > 0
            goneOpen()
          checkGone(if reset: goGone else: goAnswered)
          check plainGet(lsrv.port, "/alive")
          c.close()
        check ("a req.blocking body was dropped" in log) == not reset

  test "h1: a client that left before the answer is not logged":
    withGoneServer(lsrv):
      goneReset()
      let log = captureStderr:
        let s = connectTimeout(lsrv.port, 3000)
        s.send("GET /after/gate HTTP/1.1\r\nHost: x\r\n\r\n")
        check waitCount(goneStarted, 1)
        s.resetSock()
        check plainGet(lsrv.port, "/alive")
        sleep(100)                       # and its reset has been read
        goneOpen()
        checkGone()
        check plainGet(lsrv.port, "/alive")
      check "dropped" notin log

  for kind in ["own", "sub", "wrapped", "message"]:
    test "an application's lookalike error is still logged (" & kind & ")":
      withGoneServer(lsrv):
        let log = captureStderr:
          check plainGet(lsrv.port, "/lookalike/" & kind)
          sleep(100)
          check plainGet(lsrv.port, "/alive")
        check "a detached task failed" in log

  test "h1: a WebSocket closed inside its handler closes its fd once":
    # The second close hit whatever had the fd number by then: here the async
    # dispatcher's selector, created while the handler ran, so that every later
    # request that suspended was never answered.
    withGoneServer(lsrv):
      goneReset()
      for i in 1 .. 2:
        let s = openWs(lsrv.port, "/ws/app").sock
        check s.waitForClose()
        s.close()
        check waitCount(goneFinally, i)
        check plainGet(lsrv.port, "/after/small")
        check waitCount(goneFinally, i + 1)
        goneFinally.store(i)

  test "h1 and h2: an answer during a graceful drain ends the request":
    for h2 in [false, true]:
      goneReset()
      let dsrv = newVortex(goneRouter.toHandler, initVortexConfig(
        numThreads = 1, workerThreads = 1, shutdownGrace = 20)).start(0)
      var s: Socket
      var c: H2TestConn
      if h2:
        c = newH2TestConn(dsrv.port)
        var req = ""
        req.addRequest(1, {":method": "GET", ":scheme": "http",
          ":path": "/after/drain", ":authority": "localhost"})
        c.sendRaw(req)
      else:
        s = connectTimeout(dsrv.port, 3000)
        s.send("GET /after/drain HTTP/1.1\r\nHost: x\r\n\r\n")
      check waitCount(goneStarted, 1)
      var k: Closer
      k.beginClose(dsrv)
      goneOpen()
      checkGone(goAnswered)
      if h2: c.close() else: s.close()
      check k.finishClose() < 15_000

withServer(appRouter.toHandler,
           initVortexConfig(numThreads = 1, workerThreads = 2),
           appRouter.streamPredicate, srv):
  let base = "http://127.0.0.1:" & $srv.port

  proc fetch(path: string): string =
    var client = newHttpClient()
    defer: client.close()
    client.getContent(base & path)

  suite suiteName:
    test "async handler without await":
      check fetch("/") == "sync-in-async"

    test "deferred response after sleepAsync":
      check fetch("/delay") == "slept"

    test "captures in async body":
      check fetch("/hello/craig") == "hello craig"

    test "multiple sequential awaits":
      check fetch("/fan") == "6"

    test "keep-alive works across deferred responses":
      var client = newHttpClient()
      defer: client.close()
      check client.getContent(base & "/delay") == "slept"
      check client.getContent(base & "/") == "sync-in-async"
      check client.getContent(base & "/delay") == "slept"

    test "concurrent delays overlap (loop is not blocked)":
      # Two /delay requests on separate connections should complete in
      # ~150ms total, not ~300ms: the loop must keep serving during await.
      var socks: seq[Socket]
      let t0 = epochTime()
      for i in 0 ..< 2:
        let s = newSocket(buffered = false)
        s.connect("127.0.0.1", srv.port)
        s.send("GET /delay HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        socks.add s
      for s in socks:
        let resp = s.recvUntilClose(2000)
        s.close()
        check resp.endsWith("slept")
      let elapsed = epochTime() - t0
      check elapsed < 0.28

    test "exception in async body gives 500":
      var client = newHttpClient()
      defer: client.close()
      check client.get(base & "/boom").code == Http500

    test "exception before first await gives 500 (fast path)":
      var client = newHttpClient()
      defer: client.close()
      check client.get(base & "/boomsync").code == Http500

    test "blocking: works inside an async handler":
      check fetch("/worker") == "worker done"

    test "awaitable req.blocking moves values in and returns the result":
      check fetch("/worker-value/ada") == "ada:6"

    test "res.stream + await res.write streams with backpressure, body intact":
      let body = fetch("/stream")
      check body.len == streamChunk.len * streamCount
      check body == streamChunk.repeat(streamCount)

    test "sendHead/write/finish + await res.write streams an outbound body":
      check fetch("/streamraw") == "chunk".repeat(50)

    test "res.stream(emit) block form streams an outbound body":
      check fetch("/streamemit") == "chunk".repeat(50)

    test "a no-length sendHead after an await answers a HEAD at once (#410)":
      # The head used to sit in the write buffer until the handler's future
      # completed (~3 s here, never for an endless loop).
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      let t0 = epochTime()
      s.send("HEAD /headlate/30 HTTP/1.1\r\nHost: x\r\n\r\n")
      let head = s.recvAvailable(3000)
      let elapsed = epochTime() - t0
      check head.startsWith("HTTP/1.1 200")
      check head.endsWith("\r\n\r\n")       # head only, no body
      check "Transfer-Encoding: chunked" in head
      check "Content-Length" notin head
      check elapsed < 0.2
      # The connection moved on to the next request while the handler is
      # still looping; its writes on the stale handle reach nothing (#407).
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
      let next = s.readHttpResponse()
      check next.ok and next.body == "sync-in-async"
      check "tick" notin next.body

    test "the same route streams normally on a GET (#410)":
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      s.send("GET /headlate/3 HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse()
      check r.ok
      check "Transfer-Encoding: chunked" in r.head
      check r.body == "tick".repeat(3)

    test "a buffered send from a detached task is flushed at once (#412)":
      # The response used to sit in the write buffer until the client sent
      # something else, and the request after it was never answered.
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      let t0 = epochTime()
      s.send("GET /detached-buf HTTP/1.1\r\nHost: x\r\n\r\n")
      let a = s.readHttpResponse(2000)  # nothing else is sent meanwhile
      check a.ok and a.body == "detached buffered"
      check "Content-Length: 17" in a.head
      check epochTime() - t0 < 1.0
      s.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      let b = s.readHttpResponse(2000)
      check b.ok and b.body == "pong"

    proc readPipelined(s: Socket, want: int, timeoutMs = 2000): seq[string] =
      ## The bodies of `want` Content-Length responses read off one socket,
      ## fewer if it goes quiet for `timeoutMs` first.
      s.setRecvTimeout(timeoutMs)
      var raw = ""
      var tmp = newString(8192)
      while true:
        var pos = 0
        result.setLen(0)
        while true:
          let he = raw.find("\r\n\r\n", pos)
          if he < 0: break
          var clen = 0
          for line in raw[pos ..< he].split("\r\n"):
            if line.toLowerAscii.startsWith("content-length:"):
              clen = parseInt(line.split(':', 1)[1].strip)
          if he + 4 + clen > raw.len: break
          result.add raw[he + 4 ..< he + 4 + clen]
          pos = he + 4 + clen
        if result.len >= want: return
        let n = recv(s.getFd, addr tmp[0], tmp.len, cint(0))
        if n <= 0: return
        raw.add tmp.substr(0, n - 1)

    test "a detached buffered send answers, then serves the pipelined request (#412)":
      # /ping is already buffered behind /detached-buf, so no later read event
      # could have brought either response out.
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      s.send("GET /detached-buf HTTP/1.1\r\nHost: x\r\n\r\n" &
             "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      check s.readPipelined(2) == @["detached buffered", "pong"]

    test "a detached buffered send answers a HEAD at once (#412)":
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      s.send("HEAD /detached-buf HTTP/1.1\r\nHost: x\r\n\r\n")
      let head = s.recvAvailable(2000)
      check head.startsWith("HTTP/1.1 200")
      check "Content-Length: 17" in head
      check head.endsWith("\r\n\r\n")       # head only, no body
      s.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      let b = s.readHttpResponse(2000)
      check b.ok and b.body == "pong"

    test "a detached buffered send on Connection: close answers and closes (#412)":
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      let t0 = epochTime()
      s.send("GET /detached-buf HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      let raw = s.recvUntilClose(2000)
      check raw.startsWith("HTTP/1.1 200")
      check raw.endsWith("\r\n\r\ndetached buffered")
      check epochTime() - t0 < 1.0       # closed by the server, not a timeout

    test "a buffered send before the handler returns serves the next request at once (#412)":
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      let t0 = epochTime()
      s.send("GET /send-linger HTTP/1.1\r\nHost: x\r\n\r\n" &
             "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      check s.readPipelined(2) == @["answered early", "pong"]
      check epochTime() - t0 < 0.25      # not after the handler's 300 ms linger
      sleep(350)                         # its completion kick finds a stale serial
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
      let c = s.readHttpResponse(2000)
      check c.ok and c.body == "sync-in-async"

    test "h2: a buffered send from a detached task is flushed at once (#412)":
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var req = ""
      req.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":path": "/detached-buf", ":authority": "localhost"})
      c.sendRaw(req)
      let t0 = epochTime()
      let frames = c.readFrames(2000, until = proc(f: seq[Frame]): bool =
        for x in f:
          if x.streamId == 1 and (x.flags and flagEndStream) != 0: return true
        false)
      check epochTime() - t0 < 1.0
      var body = ""
      var ended = false
      for f in frames:
        if f.streamId != 1: continue
        if f.typ == uint8(ftData): body.add f.payload
        if (f.flags and flagEndStream) != 0: ended = true
      check ended
      check body == "detached buffered"

    test "h2: fifty streams answered in one pump pass all arrive (#412)":
      # Every handler wakes on the same timer tick, so their sends land in one
      # pump pass; the loop holds their flushes to the pump's end and writes
      # them in one send() rather than one per stream.
      const n = 50
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var req = ""
      for i in 0 ..< n:
        req.addRequest(uint32(1 + 2 * i), {":method": "GET", ":scheme": "http",
                       ":path": "/batch", ":authority": "localhost"})
      c.sendRaw(req)
      let t0 = epochTime()
      let frames = c.readFrames(3000, until = proc(f: seq[Frame]): bool =
        var done = 0
        for x in f:
          if (x.flags and flagEndStream) != 0 and x.streamId != 0: inc done
        done >= n)
      check epochTime() - t0 < 1.0
      var bodies = newSeq[string](n)
      var ended = 0
      for f in frames:
        if f.streamId == 0: continue
        let i = int(f.streamId - 1) div 2
        if f.typ == uint8(ftData): bodies[i].add f.payload
        if (f.flags and flagEndStream) != 0: inc ended
      check ended == n
      for b in bodies: check b == "batched"

    test "drained() after a write held by the pump flushes it at once (#412)":
      # Count-free check of the write-then-drained() throughput fix: with the
      # bytes on the socket the wait completes inside the call. Parked on the
      # drain kick instead, it cost a loop iteration per chunk.
      drainedAtOnce.store(-1)
      let s = connectTimeout(srv.port, 3000)
      defer: s.close()
      s.send("GET /drained-now HTTP/1.1\r\nHost: x\r\n\r\n")
      let r = s.readHttpResponse(2000)
      check r.ok and r.body == "d".repeat(1024)
      check drainedAtOnce.load == 1

    test "h2: drained() after a write held by the pump flushes it at once (#412)":
      drainedAtOnce.store(-1)
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var req = ""
      req.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":path": "/drained-now", ":authority": "localhost"})
      c.sendRaw(req)
      let frames = c.readFrames(2000, until = proc(f: seq[Frame]): bool =
        for x in f:
          if x.streamId == 1 and (x.flags and flagEndStream) != 0: return true
        false)
      var body = ""
      for f in frames:
        if f.streamId == 1 and f.typ == uint8(ftData): body.add f.payload
      check body == "d".repeat(1024)
      check drainedAtOnce.load == 1

    test "a raising onDrain from a held flush does not end the loop thread (#412)":
      # The pump's release of its flush hold ran the HTTP/1 drain callback
      # outside any guard: the exception escaped run(), the loop thread exited
      # and closed its listener, so a new connection was refused. The callback's
      # own connection is closed instead, as for a dispatch error.
      block:
        let s = connectTimeout(srv.port, 3000)
        defer: s.close()
        s.send("GET /raise-drain HTTP/1.1\r\nHost: x\r\n\r\n")
        let raw = s.recvUntilClose(2000)
        check raw.startsWith("HTTP/1.1 200")
      let s2 = connectTimeout(srv.port, 3000)
      defer: s2.close()
      s2.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      let b = s2.readHttpResponse(2000)
      check b.ok and b.body == "pong"

    test "await req.read() streams a request body":
      let body = "z".repeat(200 * 1024)
      let s = newSocket(buffered = false)
      defer: s.close()
      s.connect("127.0.0.1", srv.port)
      s.send("POST /upload-read HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" &
             "Content-Length: " & $body.len & "\r\n\r\n")
      var off = 0
      while off < body.len:
        let n = min(16 * 1024, body.len - off)
        s.send(body[off ..< off + n]); inc off, n
      s.setRecvTimeout(4000)
      var resp: string
      var buf = newString(65536)
      while true:
        let k = recv(s.getFd, addr buf[0], buf.len, cint(0))
        if k <= 0: break
        resp.add buf[0 ..< k]
      check resp.endsWith("got " & $body.len)

    test "upload: req.stream auto-200 on clean exit":
      var client = newHttpClient()
      defer: client.close()
      let r = client.post(base & "/upload", "hello world")
      check r.code == Http200
      check r.body == ""

    test "upload: a response from inside the block overrides the auto-200":
      var client = newHttpClient()
      defer: client.close()
      check client.post(base & "/upload-reject", "BAD").code == Http400
      check client.post(base & "/upload-reject", "fine").code == Http200   # auto-200

    test "upload: a raise in the block gives 500, never 200":
      var client = newHttpClient()
      defer: client.close()
      check client.post(base & "/upload-boom", "x").code == Http500

    proc openUpload(path, headers, body: string, meth = "POST"): Socket =
      resetUploads()
      result = connectTimeout(srv.port, 5000)
      result.send(meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & headers &
                  "\r\n\r\n" & body)
      check waitCount(upOpened, 1)

    proc resetClose(s: Socket) =
      ## A RST: after a whole request, a plain close reads as a half-close.
      var l = TLinger(l_onoff: 1, l_linger: 0)
      check setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l,
                       SockLen(sizeof(l))) == 0
      s.close()

    test "bodyComplete is true after a whole upload, h1 and h2 (#434)":
      for path in ["/cut-read", "/cut-stream"]:
        for (headers, body) in [
            ("Content-Length: 5", "hello"),
            ("Transfer-Encoding: chunked", "5\r\nhello\r\n0\r\n\r\n")]:
          let s = openUpload(path, headers, body)
          check s.readHttpResponse(5000).head.startsWith("HTTP/1.1 200")
          s.close()
          check waitCount(upWhole, 1)
          check upCut.load == 0
        resetUploads()
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
          (":path", path), (":authority", "localhost")], endStream = false)
        f.addData(1, "hello", endStream = true)
        c.sendAll(f)
        check waitCount(upWhole, 1)
        check upCut.load == 0
        c.close()

    test "bodyComplete is false after an h1 disconnect partway (#434)":
      for path in ["/cut-read", "/cut-stream"]:
        for (headers, body) in [
            ("Content-Length: 10", "hello"),
            ("Transfer-Encoding: chunked", "5\r\nhello\r\n")]:
          let s = openUpload(path, headers, body)
          check waitCount(upBytes, 5)
          s.close()
          check waitCount(upCut, 1)
          check upWhole.load == 0

    test "bodyComplete is false after an h2 reset or disconnect (#434)":
      for path in ["/cut-read", "/cut-stream"]:
        for rst in [true, false]:
          resetUploads()
          var c = newH2TestConn(srv.port)
          var f = ""
          f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
            (":path", path), (":authority", "localhost")], endStream = false)
          f.addData(1, "hello", endStream = false)
          c.sendAll(f)
          check waitCount(upBytes, 5)
          if rst: c.sendRst(1)
          else: c.close()
          check waitCount(upCut, 1)
          check upWhole.load == 0
          if rst: c.close()

    test "queued chunks drained after a disconnect keep one answer (#434)":
      # Cut short: false at every step, the queued bytes still delivered.
      let a = openUpload("/cut-late", "Content-Length: 10", "hello")
      a.close()
      check waitCount(upCut, 1)
      check upBytes.load in [0, 5]        # the FIN can beat the first read
      check upWhole.load == 0 and upFlips.load == 0
      # Arrived whole before the client vanished: true at every step.
      let b = openUpload("/cut-late", "X-Wait: whole\r\nContent-Length: 5",
                         "hello")
      check waitCount(upWhole, 1)
      b.resetClose()
      check waitCount(upWhole, 2)
      check upBytes.load == 5
      check upCut.load == 0 and upFlips.load == 0

    test "a buffered handler reads true after its client left (#434)":
      let s = openUpload("/cut-buffered", "Content-Length: 5", "hello")
      s.resetClose()
      check waitCount(upWhole, 1)
      check upCut.load == 0

    test "a blocking body reads bodyComplete as of its dispatch (#434)":
      let s = openUpload("/cut-blocking", "Content-Length: 5", "he")
      defer: s.close()
      s.send("llo")
      check s.readHttpResponse(5000).body == "false,true"

    test "req.stream never auto-200s a body that did not arrive (#434)":
      resetUploads()
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      s.send("POST /no-reader HTTP/1.1\r\nHost: x\r\n" &
             "Content-Length: 5\r\n\r\nhe")
      check s.readHttpResponse(5000).head.startsWith("HTTP/1.1 500")

    test "a body read on a request dispatched as buffered is whole (body sink)":
      let plain = newVortex(appRouter.toHandler, initVortexConfig(numThreads = 1)).start(0)
      defer: plain.close()
      for port in [plain.port, srv.port]:
        for path in ["/sink/read", "/sink/stream"]:
          let s = connectTimeout(port, 5000)
          defer: s.close()
          for _ in 0 .. 1:                     # keep-alive goes on
            s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" &
                   "Content-Length: 5\r\n\r\nhello")
            check s.readHttpResponse(5000).body == "5,true"
          let (output, rc) = execCmdEx("curl -s -m 10 --http2-prior-knowledge " &
            "-d hello http://127.0.0.1:" & $port & path)
          check rc == 0
          check output.strip == "5,true"

    test "HEAD on a streaming GET route reads its body (body sink)":
      let s = openUpload("/sink/read", "Content-Length: 5", "he", "HEAD")
      defer: s.close()
      s.send("llo")
      let raw = s.recvAvailable(5000)
      check raw.startsWith("HTTP/1.1 200") and "Content-Length: 6\r\n" in raw

    test "onBody after an await gets every byte, before and after (body sink)":
      for (headers, first, rest) in [
          ("Content-Length: 5", "hello", ""), ("Content-Length: 5", "he", "llo"),
          ("Transfer-Encoding: chunked", "2\r\nhe\r\n", "3\r\nllo\r\n0\r\n\r\n"),
          ("Expect: 100-continue\r\nContent-Length: 5", "", "hello")]:
        let s = openUpload("/sink/late", headers, first)
        defer: s.close()
        if first.len == 0:
          check s.recvAvailable(5000) == "HTTP/1.1 100 Continue\r\n\r\n"
        elif rest.len > 0:
          check waitCount(upBytes, 2)          # not held for the next bytes
        if rest.len > 0: s.send(rest)
        check s.readHttpResponse(5000).body == "5,true"
      # The client leaves before the registration, or with part of the body sent.
      let a = openUpload("/cut-late", "Content-Length: 5", "he")
      a.resetClose()
      check waitCount(upCut, 1)
      check upWhole.load == 0

    test "Expect: 100-continue: reads prompt, and a cut is a cut (body sink)":
      for part in ["", "he", "hello"]:
        resetUploads()
        let s = connectTimeout(srv.port, 5000)
        s.send("POST /cut-read HTTP/1.1\r\nHost: x\r\n" &
               "Expect: 100-continue\r\nContent-Length: 5\r\n\r\n")
        check s.recvAvailable(5000) == "HTTP/1.1 100 Continue\r\n\r\n"
        if part.len > 0:
          s.send(part)
          check waitCount(upBytes, part.len)
        if part == "hello":
          check s.readHttpResponse(5000).body == "stored"
          check upWhole.load == 1 and upCut.load == 0
          s.close()
        else:
          s.close()
          check waitCount(upCut, 1)
          check upWhole.load == 0

    test "a sink on top of a finished reader is told it has nothing (body sink)":
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      s.send("POST /sink/second HTTP/1.1\r\nHost: x\r\n" &
             "Content-Length: 5\r\n\r\nhello")
      check s.readHttpResponse(5000).body == "5,true;0,false"

    for (path, status, tail) in [
        ("/early/send", "403", "denied"), ("/early/inline", "403", "denied"),
        ("/early/detached", "403", "denied"),
        ("/early/sse", "200", "data: denied\n\n\r\n0\r\n\r\n"),
        ("/early/redirect", "307", "\r\n\r\n"),
        ("/early/thread", "403", "denied"),
        ("/early/finish", "403", "\r\n0\r\n\r\n"),
        ("/early/abort", "403", "denied\r\n"),
        ("/early/raise", "500", "500 Internal Server Error"),
        ("/early/raise-mid", "403", "denied\r\n"),
        ("/early/await-worker", "403", "denied"),
        ("/early/worker", "403", "denied")]:
      test "answered before the body: " & path & " closes, parsing no more (early answer)":
        const inner = "GET /early/canary HTTP/1.1\r\nHost: x\r\n\r\n"
        for chunked in [false, true]:
          for bodyFirst in [false, true]:
            earlyCanary.store(0)
            let s = openUpload(path,
              if chunked: "Transfer-Encoding: chunked" else: "Content-Length: 99",
              if chunked: "1\r\nz\r\n40\r\n" else: "z")
            defer: s.close()
            var raw = ""
            if not bodyFirst: raw = s.recvAvailable(10_000)
            try: s.send(inner)
            except OSError: discard          # already closed: nothing to parse
            # Runs to EOF: an answer left unflushed, or a connection left open,
            # times out here instead.
            while true:
              var buf = newString(4096)
              let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
              check n >= 0
              if n <= 0: break
              raw.add buf[0 ..< n]
            check raw.startsWith("HTTP/1.1 " & status)
            check raw.count("HTTP/1.1 ") == 1
            check raw.endsWith(tail)
            check waitCount(upCut, 1)        # the parked reader was released
            check upWhole.load == 0
            check earlyCanary.load == 0

    test "answered after the whole body: the pipeline goes on (early answer)":
      for path in ["/early/send", "/early/finish", "/early/await-worker",
                   "/early/worker"]:
        earlyCanary.store(0)
        let s = openUpload(path, "Content-Length: 5",
                           "helloGET /early/canary HTTP/1.1\r\nHost: x\r\n\r\n")
        defer: s.close()
        check waitCount(earlyCanary, 1)

    test "async handler over HTTP/2":
      let (output, rc) = execCmdEx(
        "curl -s --http2-prior-knowledge -w '|%{http_version}' " &
        base & "/delay")
      check rc == 0
      check output.strip() == "slept|2"

    test "ws.doAsync: await inside a websocket message handler":
      let s = openWs(srv.port, "/ws").sock
      defer: s.close()
      s.sendText("howdy")
      let r = s.recvFrame()
      check r.op == 0x1
      check r.payload == "async: howdy"

    test "ws.messages: async iterator loop echoes each message":
      let s = openWs(srv.port, "/wsmsg").sock
      defer: s.close()
      s.sendText("one")
      check s.recvFrame().payload == "echo: one"
      s.sendText("two")
      check s.recvFrame().payload == "echo: two"

    test "router.ws also serves the h2 Extended CONNECT leg (#400)":
      # Same route, the other spelling of the handshake: `:method CONNECT` plus
      # `:protocol websocket` (RFC 8441), with WebSocket framing inside DATA.
      var c = newH2TestConn(srv.port)
      defer: c.close()
      check c.extendedConnect(1, "/wsmsg") == "200"
      c.sendData(1, buildFrame(0x1, "over-h2"))
      let msgs = parseFrames(c.streamData(1, firstWsFrame))[0]
      check msgs.len >= 1
      check msgs[0].op == 0x1
      check msgs[0].payload == "echo: over-h2"

    test "an idle awaited WebSocket still wakes promptly once the loop sleeps":
      # A parked `ws.messages` receive can only be completed by a core callback
      # on the loop thread, so the pump stops spinning and lets the loop block on
      # its selector -- up to its full 1 s idle wait -- while every socket is
      # quiet. Go quiet long enough to be inside that wait, then require a
      # message to still round-trip promptly, including the reply's own
      # runtime-driven await after the resume: that suspension is the one a wrong
      # early exit would strand until the next timeout, so a round trip slower
      # than the idle wait is the failure signature.
      let s = openWs(srv.port, "/wsidle").sock
      defer: s.close()
      sleep(1200)                        # longer than the loop's idle wait
      let t0 = epochTime()
      s.sendText("after-idle")
      check s.recvFrame().payload == "slept: after-idle"
      check epochTime() - t0 < 0.5       # woken by the socket, not by a timeout
      s.sendText("again")
      check s.recvFrame().payload == "slept: again"

    test "a coroutine holding res across the keep-alive boundary misses the next request (#407)":
      staleAsyncBuffered.store(-1)
      staleAsyncDrained.store(0)
      staleAsyncWrite.store(0)
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send("GET /stale-keep HTTP/1.1\r\nHost: x\r\n\r\n")
      let a = s.readHttpResponse()
      check a.ok and a.body == "kept"
      s.send("GET /stale-victim HTTP/1.1\r\nHost: x\r\n\r\n")
      let b = s.readHttpResponse()
      check b.ok
      check b.body == "part1|part2"
      check staleAsyncDrained.load == 1  # drained() resolved on the dead handle
      check staleAsyncBuffered.load == 0
      check staleAsyncWrite.load == 0
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")   # still in sync, not closed
      let c = s.readHttpResponse()
      check c.ok and c.body == "sync-in-async"

    # --- #408: a parked drain wait resumes when another task ends the response

    proc h1Parked(path: string): string =
      ## Request `path` over HTTP/1.1 and read nothing until the handler's
      ## parked coroutine has resumed; then read the whole response to close.
      let s = newSocket(buffered = false)
      defer: s.close()
      var rcv = cint(4096)               # keep the kernel's share small
      discard setsockopt(s.getFd, SOL_SOCKET, SO_RCVBUF, addr rcv,
                         SockLen(sizeof(rcv)))
      s.connect("127.0.0.1", srv.port)
      s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      discard waitPark()                 # checked by the test, below
      s.recvUntilClose(3000)

    proc h2Parked(path: string): seq[Frame] =
      ## Request `path` over h2c with a 16 KiB stream window and credit nothing
      ## until the parked coroutine has resumed; then open the window and
      ## collect stream 1 to its END_STREAM or RST_STREAM.
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var req = ""
      var settings = ""
      settings.addSetting(setInitialWindowSize, uint32(16 * 1024))
      req.addFrameHeader(settings.len, ftSettings, 0, 0)
      req.add settings
      req.addRequest(1, {":method": "GET", ":scheme": "http",
                         ":path": path, ":authority": "localhost"})
      c.sendRaw(req)
      discard waitPark()                 # checked by the test, below
      var wu = ""
      wu.addWindowUpdate(0, 1 shl 30)
      wu.addWindowUpdate(1, 1 shl 30)
      discard c.rawSend(wu)
      c.readFrames(3000, until = proc(f: seq[Frame]): bool =
        for x in f:
          if x.streamId == 1 and (x.typ == uint8(ftRstStream) or
              (x.flags and flagEndStream) != 0): return true
        false)

    proc h2DataBytes(frames: seq[Frame]): int =
      for f in frames:
        if f.typ == uint8(ftData) and f.streamId == 1: result += f.payload.len

    proc h2Ended(frames: seq[Frame]): bool =
      for f in frames:
        if f.streamId == 1 and (f.flags and flagEndStream) != 0: return true

    for how in ["drained", "write"]:
      let waitDesc = if how == "write": "await res.write" else: "await res.drained()"

      test "h1: " & waitDesc & " parked on a stalled peer resumes on abort() (#408)":
        resetPark()
        let resp = h1Parked("/park/" & how & "/abort")
        checkResumedOnEnd()
        check resp.startsWith("HTTP/1.1 200")
        check not resp.endsWith("0\r\n\r\n")    # closed with no last-chunk

      test "h1: " & waitDesc & " parked on a stalled peer resumes on finish() (#408)":
        resetPark()
        let resp = h1Parked("/park/" & how & "/finish")
        checkResumedOnEnd()
        check resp.endsWith("\r\n0\r\n\r\n")    # a clean chunked end

      test "h1: " & waitDesc & " resumes on a finish() that misses its Content-Length":
        resetPark()
        let resp = h1Parked("/park/" & how & "/short")
        checkResumedOnEnd()
        check resp.startsWith("HTTP/1.1 200")
        check ("content-length: " & $parkDeclared) in resp.toLowerAscii
        check resp.len < parkDeclared           # cut short, then closed

      test "h1: " & waitDesc & " resumes on a finish() with trailers":
        resetPark()
        let resp = h1Parked("/park/" & how & "/trailers")
        checkResumedOnEnd()
        check resp.toLowerAscii.endsWith("\r\n0\r\nx-done: 1\r\n\r\n")

      test "h2: " & waitDesc & " parked on a closed window resumes on abort() (#408)":
        resetPark()
        let frames = h2Parked("/park/" & how & "/abort")
        checkResumedOnEnd()
        check frames.rstError(1) == int(errInternal)
        check not frames.h2Ended

      test "h2: " & waitDesc & " parked on a closed window resumes on finish() (#408)":
        resetPark()
        let frames = h2Parked("/park/" & how & "/finish")
        checkResumedOnEnd()
        check frames.rstError(1) == -1
        check frames.h2Ended
        check frames.h2DataBytes == parkBytes.load()   # nothing lost, nothing late

      test "h2: " & waitDesc & " resumes on a finish() that misses its Content-Length":
        resetPark()
        let frames = h2Parked("/park/" & how & "/short")
        checkResumedOnEnd()
        check frames.rstError(1) == int(errInternal)  # the #345 abort
        check not frames.h2Ended

      test "h2: " & waitDesc & " resumes on a finish() with trailers":
        resetPark()
        let frames = h2Parked("/park/" & how & "/trailers")
        checkResumedOnEnd()
        check frames.rstError(1) == -1
        check frames.h2DataBytes == parkBytes.load()
        var trailer: seq[(string, string)]
        for f in frames:
          if f.typ == uint8(ftHeaders) and f.streamId == 1 and
              (f.flags and flagEndStream) != 0:
            trailer = decodeHeaders(f.payload)
        check ("x-done", "1") in trailer

    proc splitPipelined(raw: string): seq[tuple[head, body: string]] =
      ## Cut a stream of Content-Length responses into (head, body) pairs.
      var pos = 0
      while pos < raw.len:
        let he = raw.find("\r\n\r\n", pos)
        if he < 0: break
        let head = raw[pos ..< he]
        var clen = 0
        for line in head.split("\r\n"):
          if line.toLowerAscii.startsWith("content-length:"):
            clen = parseInt(line.split(':', 1)[1].strip)
        let bodyStart = he + 4
        if bodyStart + clen > raw.len: break
        result.add (head, raw[bodyStart ..< bodyStart + clen])
        pos = bodyStart + clen

    test "h1: a drain wait parked before the head resumes when a buffered send answers it (#408)":
      for a in [addr preBuffered, addr preResolved, addr preResolveMs,
                addr preEnded, addr preWrite]:
        a[].store(-1)
      let s = newSocket(buffered = false)
      defer: s.close()
      var rcv = cint(4096)               # keep /pre-big queued in the server
      discard setsockopt(s.getFd, SOL_SOCKET, SO_RCVBUF, addr rcv,
                         SockLen(sizeof(rcv)))
      s.connect("127.0.0.1", srv.port)
      let ahead = s.fillUnread("GET /pre-big HTTP/1.1\r\nHost: x\r\n\r\n",
                               preServed, preBacklog)
      s.send("GET /pre-parked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      # Read nothing until the wait has resumed (or clearly will not). The answer
      # lands 50 ms in.
      for _ in 0 ..< 1000:
        if preResolved.load() == 1: break
        sleep(10)
      check preResolved.load() == 1      # used to stay parked for good
      check preBuffered.load() > 0       # it really parked behind /pre-big
      check preResolveMs.load() >= 0
      check preResolveMs.load() < 500    # resumed by the send, not the close
      check preEnded.load() == 1
      check preWrite.load() == 0         # write refused on the answered request
      let raw = s.recvUntilClose(5000)
      let parts = splitPipelined(raw)
      check parts.len == ahead + 1
      if parts.len == ahead + 1:
        for part in parts[0 ..< ahead]:
          var intact = part.head.startsWith("HTTP/1.1 200") and
                       part.body.len == preBigLen
          if intact:
            for i in 0 ..< preBigLen:
              if part.body[i] != preBigByte(i):
                intact = false
                break
          if not intact: check intact    # not `check body == ...`: no 8 KiB dump
        check parts[ahead].head.startsWith("HTTP/1.1 200")
        check parts[ahead].body == "pre" # nothing from the late write

    test "h1: a producer ignoring write's verdict after an abort yields to the loop (#408)":
      for a in [addr runawayIter, addr runawayEnded, addr runawayWrite,
                addr runawayDone, addr pingAtIter]:
        a[].store(-1)
      let s = newSocket(buffered = false)
      defer: s.close()
      var rcv = cint(4096)               # a peer that reads nothing: backs up
      discard setsockopt(s.getFd, SOL_SOCKET, SO_RCVBUF, addr rcv,
                         SockLen(sizeof(rcv)))
      s.connect("127.0.0.1", srv.port)
      s.send("GET /runaway HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      sleep(150)                         # the abort lands at 100 ms
      let p = connectTimeout(srv.port, 3000)
      defer: p.close()
      let t0 = epochTime()
      p.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      let pong = p.readHttpResponse()
      let pingMs = int((epochTime() - t0) * 1000)
      check pong.ok and pong.body == "pong"
      check pingMs < 500                 # the loop thread was not frozen
      # Answered while the producer was still looping, not after it gave up.
      check pingAtIter.load() > 0
      check runawayDone.load() != 1
      for _ in 0 ..< 1500:               # the producer's time runs out
        if runawayDone.load() == 1: break
        sleep(10)
      check runawayDone.load() == 1
      check runawayIter.load() > pingAtIter.load()
      check runawayEnded.load() == 1     # the check a producer must make
      check runawayWrite.load() == 0     # and the verdict it ignored

    test "newVortex overload accepts a bare async handler (no toHandler)":
      proc bare(req: Request, res: Response) {.async.} =
        res.send(Http200, "bare-async")
      let s = newVortex(bare).start(0)
      defer: s.close()
      var client = newHttpClient()
      defer: client.close()
      check client.getContent("http://127.0.0.1:" & $s.port & "/") == "bare-async"

# A Connection: close request answered by a send while its handler keeps
# running, over TLS. The send kicks the connection at once: it flushes, queues
# close_notify, half-closes and arms the drain deadline (the linger close). The
# handler's completion kick follows 2.5 s later with the same request serial and
# must find nothing to do: resuming again flipped the connection back to
# csClosing and ran the linger close a second time (another close_notify and
# SHUT_WR, and a drain deadline re-armed from the late kick), so a client that
# keeps its socket open was held about 2.5 s past the drain timeout.
block:
  let (tlsCert, tlsKey) = makeCertPair("vortex_adapter_tls_")
  withServer(appRouter.toHandler,
             initVortexConfig(numThreads = 1, workerThreads = 2,
                              certFile = tlsCert, keyFile = tlsKey),
             appRouter.streamPredicate, srvT):
    suite suiteName & " over TLS (#412)":
      test "a late completion kick does not restart the linger close":
        let ctx = newContext(verifyMode = CVerifyNone)
        let s = newSocket(buffered = false)
        defer: s.close()
        s.connect("127.0.0.1", srvT.port)
        ctx.wrapConnectedSocket(s, handshakeAsClient, "localhost")
        s.send("GET /close-linger HTTP/1.1\r\nHost: x\r\n" &
               "Connection: close\r\n\r\n")
        let t0 = epochTime()
        s.setRecvTimeout(2000)
        var resp = ""
        var buf = newString(4096)
        while not resp.endsWith("linger-close"):
          var n = 0
          try: n = s.recv(addr buf[0], buf.len)
          except CatchableError: break
          if n <= 0: break
          resp.add buf[0 ..< n]
        check resp.startsWith("HTTP/1.1 200")
        check resp.endsWith("\r\n\r\nlinger-close")
        check epochTime() - t0 < 1.0
        # Keep the socket open and poke it with raw bytes below the TLS layer:
        # a draining server reads and discards them, a closed one answers with
        # a reset, which the next send or read reports.
        let noSig = when defined(linux): MSG_NOSIGNAL else: cint(0)
        let probe = "x"
        s.setRecvTimeout(20)             # each read below waits at most 20 ms
        var closedAfter = -1.0
        while epochTime() - t0 < 9.0:
          sleep(100)
          let w = posix.send(s.getFd, unsafeAddr probe[0], 1, noSig)
          var b: array[64, char]
          let r = posix.recv(s.getFd, addr b[0], b.len, cint(0))
          let err = errno
          if w < 0 or (r < 0 and err != EAGAIN and err != EWOULDBLOCK):
            closedAfter = epochTime() - t0
            break
        # The drain deadline is 5 s on a whole-second clock, armed at the send:
        # closed 5 to 6 s in. Re-armed by the late kick it would be 7.5 s or more.
        check closedAfter > 0
        check closedAfter < 7.0
  removeDir(tlsCert.parentDir)

# The same #408 scenario over HTTP/3, against curl reading at a trickle so QUIC
# flow control holds the stream's backlog. Skipped without an HTTP/3 curl. The
# peer-side check is the reset curl reports on abort (and on the short finish);
# a clean finish is checked server-side only, since curl would need minutes to
# read the backlog at that rate.
let h3curlBin = findH3Curl()
if h3curlBin.len == 0:
  echo "SKIP: " & suiteName & " over HTTP/3 (no HTTP/3-capable curl found)"
else:
  let (certFile, keyFile) = makeCertPair("vortex_adapter_h3_")
  withServer(appRouter.toHandler,
             initVortexConfig(numThreads = 1, workerThreads = 2,
                              certFile = certFile, keyFile = keyFile),
             appRouter.streamPredicate, srv3):
    proc h3Parked(path: string): Process =
      ## Start curl on `path` at 16 KiB/s and wait for the parked coroutine.
      result = startProcess(h3curlBin, args = ["-sk", "--http3-only",
        "-m", "30", "--limit-rate", "16K", "-o", "/dev/null",
        "https://localhost:" & $srv3.port & path],
        options = {poStdErrToStdOut})
      discard waitPark()                 # checked by the test, below

    proc curlRc(p: Process, kill: bool): int =
      if kill: p.terminate()
      result = p.waitForExit(15000)
      p.close()

    suite suiteName & " over HTTP/3 (#412)":
      test "h3: a buffered send from a detached task is flushed at once":
        # It used to wait in the QUIC send buffer for the loop's next wakeup:
        # the selector's idle wait, about 1 s after the send. First on this
        # server, so no earlier test's QUIC connection (a killed curl's
        # retransmit timers) wakes the loop early and hides the stall.
        for i in 0 ..< 3:
          let (output, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 5 " &
            "-w '|%{time_appconnect}|%{time_starttransfer}' " &
            "https://localhost:" & $srv3.port & "/detached-buf")
          check rc == 0
          let parts = output.strip.split('|')
          check parts.len == 3
          if parts.len == 3:
            check parts[0] == "detached buffered"
            # From the handshake to the first response byte: the producer's
            # 110 ms plus a loopback round trip, not the idle wait.
            let waitS = parseFloat(parts[2]) - parseFloat(parts[1])
            check waitS < 0.6

      test "h3: a body streamed after an await is driven out at once":
        # sendHead, write and finish from the async pump left their bytes in
        # the QUIC send buffer for the selector's idle wait: about 1.1 s per
        # response instead of the handler's 60 ms.
        for i in 0 ..< 3:
          let (output, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 5 " &
            "-w '|%{time_appconnect}|%{time_total}' " &
            "https://localhost:" & $srv3.port & "/streamlate")
          check rc == 0
          let parts = output.strip.split('|')
          check parts.len == 3
          if parts.len == 3:
            check parts[0] == "late-stream"
            let waitS = parseFloat(parts[2]) - parseFloat(parts[1])
            check waitS < 0.6

    suite suiteName & " over HTTP/3 (blocking on a gone request, #433)":
      # curl says goodbye in a single UDP datagram, which a busy machine may drop.
      # The idle timeout then ends the connection, inside checkGone's wait.
      withServer(goneRouter.toHandler,
                 initVortexConfig(numThreads = 1, workerThreads = 1,
                                  keepAliveTimeout = 5,
                                  certFile = certFile, keyFile = keyFile),
                 goneRouter.streamPredicate, gsrv3):
        let base3 = "https://localhost:" & $gsrv3.port

        test "h3: an answered stream is over while the connection lives":
          goneReset()
          # The second transfer reuses the connection (0 new connects) and is
          # answered on it after the first one's await has failed.
          let (output, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 15 " &
            "-w '|%{num_connects}|' " & base3 & "/answered " & base3 & "/report")
          check rc == 0
          check output.strip.endsWith("|goAnswered bodies=0|0|")
          checkGone(goAnswered)

        for how in ["inline", "small", "big", "finish", "abort", "worker",
                    "file", "file-later", "huge", "missing", "sse"]:
          test "h3: a complete response ends the request for blocking (" &
              how & ")":
            goneReset()
            # A slow reader: the big body is still being written at the call.
            var p = startProcess(h3curlBin, args = ["-sk", "--http3-only",
              "-m", "20", "--limit-rate", "64K", "-o", "/dev/null",
              base3 & "/after/" & how], options = {poStdErrToStdOut})
            checkGone(goAnswered)
            p.terminate()
            discard p.waitForExit(5000)
            p.close()

        for how in ["huge", "big", "missing", "sse", "sse-open"]:
          test "h3: why it is over survives the client leaving (" & how & ")":
            goneReset()
            # 3 s: a slow machine needs one for the handshake alone
            discard execCmdEx(h3curlBin & " -sk --http3-only -m 3 " &
              "--limit-rate 64K -o /dev/null " & base3 & "/left/" & how)
            check goneEnded.load == 1
            checkGone(if how == "sse-open": goGone else: goAnswered)

        test "h3: a sendFile after the client left answers nothing":
          goneReset()
          discard execCmdEx(h3curlBin & " -sk --http3-only -m 1 " & base3 &
            "/pinned-file")
          checkGone()

        test "h3: a sendFile the saturated pool refused is an answer":
          for path in ["/after/file", "/left/file"]:
            withServer(goneRouter.toHandler,
                       initVortexConfig(numThreads = 1, workerThreads = 1,
                                        maxBlockingQueue = 1,
                                        certFile = certFile, keyFile = keyFile),
                       goneRouter.streamPredicate, hsrv3):
              goneReset()
              let hogs = goneHogs(hsrv3.port, h3curlBin)
              defer: goneRelease(hogs)
              let (output, _) = execCmdEx(h3curlBin & " -sk --http3-only -m 5 " &
                "-w '%{http_code}' -o /dev/null https://localhost:" &
                $hsrv3.port & path)
              check output.strip == "503"
              checkGone(goAnswered)

        test "h3: a response still open may use blocking":
          goneReset()
          let (output, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 10 " &
            base3 & "/open")
          check rc == 0
          check output.strip == "head,tail"
          check GoneOutcome(goneOutcome.load) == goValue

        test "h3: a client gone under another worker's pin fails the await":
          goneReset()
          let (_, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 1 " &
            base3 & "/pinned")
          check rc != 0
          checkGone()
          check until(goneIsOpen, 5000)

        proc h3AbortUpload(base, path: string) =
          ## curl gives up after 2 s with most of the body unsent, and closes
          ## the QUIC connection.
          let bodyFile = getTempDir() / ("vortex_gone_h3_" &
                                         $getCurrentProcessId())
          writeFile(bodyFile, 'x'.repeat(4 * 1024 * 1024))
          defer: removeFile(bodyFile)
          let (_, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 2 " &
            "--limit-rate 64K -T " & bodyFile & " -X POST " & base & path)
          check rc != 0
          check goneStarted.load > 0

        proc h3Alive(base: string): bool =
          let (output, rc) = execCmdEx(h3curlBin & " -sk --http3-only -m 5 " &
            base & "/alive")
          rc == 0 and output.strip == "alive"

        for path in ["/upload", "/sink"]:
          test "h3: a client gone mid-upload fails the await (" & path & ")":
            goneReset()
            h3AbortUpload(base3, path)
            checkGone()
            check not goneResumedInSink.load
            check h3Alive(base3)

    suite suiteName & " over HTTP/3 (#434)":
      test "h3: bodyComplete tells a whole upload from one curl gave up on":
        let bodyFile = certFile.parentDir / "upload.bin"
        writeFile(bodyFile, "u".repeat(256 * 1024))
        for path in ["/cut-read", "/cut-stream"]:
          for cut in [false, true]:
            resetUploads()
            let (_, rc) = execCmdEx(h3curlBin & " -sk --http3-only " &
              (if cut: "-m 3 --limit-rate 8K " else: "-m 20 ") &
              "-o /dev/null --data-binary @" & bodyFile &
              " https://localhost:" & $srv3.port & path)
            check (rc != 0) == cut
            if cut:
              check waitCount(upCut, 1)
              check upWhole.load == 0
            else:
              check waitCount(upWhole, 1)
              check upCut.load == 0

    suite suiteName & " over HTTP/3 (#408)":
      for how in ["drained", "write"]:
        let waitDesc = if how == "write": "await res.write" else: "await res.drained()"

        test "h3: " & waitDesc & " parked on flow control resumes on abort()":
          resetPark()
          let p = h3Parked("/park/" & how & "/abort")
          checkResumedOnEnd()
          check p.curlRc(kill = false) != 0      # curl saw the stream reset

        test "h3: " & waitDesc & " parked on flow control resumes on finish()":
          resetPark()
          let p = h3Parked("/park/" & how & "/finish")
          checkResumedOnEnd()
          discard p.curlRc(kill = true)

        test "h3: " & waitDesc & " resumes on a finish() that misses its Content-Length":
          resetPark()
          let p = h3Parked("/park/" & how & "/short")
          checkResumedOnEnd()
          check p.curlRc(kill = false) != 0      # the #345 reset

        test "h3: " & waitDesc & " resumes on a finish() with trailers":
          resetPark()
          let p = h3Parked("/park/" & how & "/trailers")
          checkResumedOnEnd()
          discard p.curlRc(kill = true)
  removeDir(certFile.parentDir)

include ./adapter_bodystream

for i in 0 ..< earlyThreadsUsed: joinThread(earlyThreads[i])
echo "server shut down cleanly"
