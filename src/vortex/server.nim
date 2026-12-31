## Server lifecycle: N event-loop threads (each with its own SO_REUSEPORT
## listener; the kernel load-balances connections) plus a shared worker
## pool for `blocking:` code.

import std/[atomics, cpuinfo, locks, monotimes, os, times]
when defined(nimdoc):
  # See eventloop.nim: `nim doc` (-d:nimdoc) flips net/nativesockets to winlean
  # types, colliding with std/posix. Resolve the two clashing names from posix
  # for doc builds; the real build (`else`) is unchanged.
  import std/nativesockets except SocketHandle, osInvalidSocket
  import std/posix
  const osInvalidSocket = SocketHandle(-1)
else:
  import std/[posix, nativesockets, net]
import ./settings, ./lifecycle, ./oplog, ./request, ./eventloop, ./connection, ./workerpool, ./startgate, ./sharedrefs, ./serverstate
from ./loops import installAsync, loopOfThread
when not defined(plainHttp):
  import ./transport/tls
  import ./http3/handover
  # CertReload lives in transport/tls; the per-loop ngtcp2 engine is built in
  # eventloop.newLoop.

# Each Server owns its own stop flag (shared memory, one per instance) so that
# stopping or starting one server never disturbs another in the same process.
# A small lock-free registry of the live servers lets a signal handler (and the
# no-arg requestShutdown) fan a stop out to every server without a lock or
# allocation, which a signal handler must avoid.
#
# Setting the flag alone is not enough: a loop thread asleep in its selector
# wait reads it only when it next wakes, up to its 1 s idle wait, so close() on
# an idle server took up to a second (#418). Each entry is therefore a
# ShutdownRecord holding the flag AND the descriptor that wakes each of the
# server's loops (its outbox's wakeup descriptor, see connection.newOutbox), so
# both paths store the flag and then wake every loop with one bare write()
# apiece.
#
# Every path that reads a record does so under a reader count that lives in
# static memory, never in the record: the no-arg fan-out under its slot's
# count, requestShutdown(server) under its slot's count too (by the slot index
# and generation the Server kept, so a record freed and its slot reused by
# another server is recognised, not fired), and an unregistered server's
# per-server request under overflowUsers. Teardown unpublishes the record,
# waits for its count to reach 0, and only then frees the record and closes the
# outboxes' descriptors, so no request, from a signal or from an application
# thread racing the owner's waitFor, reads a freed record or writes to a closed
# (or reused) descriptor.
type
  ShutdownRecord = object
    shared: ptr ServerShared            ## holds the stop flag
    gen: uint                           ## registration tag (ABA guard)
    boundTo: BoundAddr                  ## what it listens on, see claimAddress
    nWake: int                          ## loops; fixed at allocation
    wake: UncheckedArray[Atomic[cint]]  ## per loop, -1 until its outbox exists

const maxRegisteredServers = 256
var serverRecords: array[maxRegisteredServers, Atomic[pointer]]  # ptr ShutdownRecord
var serverRecordUsers: array[maxRegisteredServers, Atomic[int]]
  ## Requests currently reading slot i. unregisterServer clears the slot and
  ## waits for this to reach 0 before the record is freed and the outboxes'
  ## descriptors closed, so a request that loaded the record just before the
  ## clear never writes to a closed (or reused) descriptor. A request never
  ## waits, so a signal landing on the thread that is waiting here cannot
  ## deadlock it.
var overflowUsers: Atomic[int]
  ## The same count for requestShutdown(server) on a server the full registry
  ## could not take (no slot): it reads the Server's own record pointer, which
  ## teardown clears before waiting this out.
var registrations: Atomic[uint]
  ## Source of ShutdownRecord.gen. Starts the first tag at 1, so a Server that
  ## was never started (gen 0) never matches a live record.

proc newShutdownRecord(shared: ptr ServerShared, loops: int): ptr ShutdownRecord =
  result = cast[ptr ShutdownRecord](allocShared0(
    sizeof(ShutdownRecord) + loops * sizeof(Atomic[cint])))
  result.shared = shared
  result.gen = registrations.fetchAdd(1) + 1
  result.nWake = loops
  for i in 0 ..< loops: result.wake[i].store(-1)

proc fire(rec: ptr ShutdownRecord, level = slStop) {.raises: [], gcsafe.} =
  ## Store the stop flag, then wake each loop so it reads it now instead of at
  ## the end of its selector wait. Async-signal-safe: atomics and write() only.
  ## The loop's wakeup branch drains an empty outbox (harmless) and the flag is
  ## read, with acquire, at the top of its next iteration. The caller must hold
  ## a reader count that covers `rec` (or own it, as startServer's unwind does).
  if level == slStopNow: rec.shared.stop.store(ord(level))    # over a slStop too
  else:
    var running = ord(slRun)            # never lowers an earlier slStopNow
    discard rec.shared.stop.compareExchange(running, ord(level))
  for i in 0 ..< rec.nWake:
    wakeLoopFd(rec.wake[i].load(moAcquire))

proc registerServer(rec: ptr ShutdownRecord): int =
  ## The slot `rec` took, or -1 when the registry is full (>256 live servers):
  ## the global/signal fan-out won't reach that one, but close(server) still
  ## stops and wakes it through the overflow path of requestShutdown(server).
  for i in 0 ..< maxRegisteredServers:
    var expected: pointer = nil
    if serverRecords[i].compareExchange(expected, cast[pointer](rec)):
      return i
  -1

proc unregisterServer(rec: ptr ShutdownRecord, slot: int) =
  ## Unpublish `rec` and wait out every request still reading it; `rec` may be
  ## freed once this returns. `slot` is registerServer's result.
  if slot >= 0:
    var expected = cast[pointer](rec)
    if serverRecords[slot].compareExchange(expected, pointer(nil)):
      while serverRecordUsers[slot].load() != 0:
        cpuRelax()
  else:
    # The overflow path read the record through the Server's own field (the
    # caller has cleared it); a request that loaded it before the clear holds
    # overflowUsers.
    while overflowUsers.load() != 0:
      cpuRelax()

var claimLock: Lock                     # guards the records' boundTo
initLock(claimLock)

proc claimAddress(rec: ptr ShutdownRecord, fd: SocketHandle) =
  ## Note what `fd` is bound to as `rec`'s, or raise if another server of this
  ## process serves it (#501). The kernel would not object: the loops share their
  ## port by SO_REUSEPORT, as would the two servers, and the connections would be
  ## split between two applications at random. A server that has been asked to stop
  ## no longer counts, so its successor can take over; nor does another process,
  ## which is how a restart overlaps.
  ##
  ## Nor does a specific address beside the wildcard (#501). There nothing is random:
  ## the kernel gives the more specific socket all that is sent to its address, in
  ## whatever order the two were bound, TCP and UDP alike.
  let want = boundAddr(fd)
  withLock claimLock:
    for i in 0 ..< maxRegisteredServers:
      discard serverRecordUsers[i].fetchAdd(1)    # as in requestShutdown
      let other = cast[ptr ShutdownRecord](serverRecords[i].load())
      let taken = other != nil and other != rec and other.boundTo == want and
                  not other.shared.isDraining
      discard serverRecordUsers[i].fetchSub(1)
      if taken:
        raise newOSError(OSErrorCode(EADDRINUSE), "port " &
          $int(boundPort(fd)) & " is served by another server of this process, " &
          "which would get only a part of the connections from now on; ask that " &
          "one to stop first, or serve on another port")
    rec.boundTo = want

proc requestShutdown*() =
  ## Ask every running server's event loops to stop after their current tick,
  ## waking any that are asleep in their selector wait.
  ## Async-signal-safe (only atomics and write(), no lock or allocation).
  for i in 0 ..< maxRegisteredServers:
    discard serverRecordUsers[i].fetchAdd(1)
    let p = serverRecords[i].load()
    if p != nil:
      fire(cast[ptr ShutdownRecord](p))
    discard serverRecordUsers[i].fetchSub(1)

proc installSignalHandlers() =
  proc onSignal(sig: cint) {.noconv.} =
    requestShutdown()
  signal(SIGINT, onSignal)
  signal(SIGTERM, onSignal)
  signal(SIGPIPE, SIG_IGN)

type
  Server* = object
    threads: seq[Thread[LoopThreadArg]]
    startedLoops: int           ## loop threads created, the first of `threads`
    handler, streamRoute, onComplete, onError: RawClosure
                                ## what the loops call, owned by the Vortex
                                ## object (see abandon)
    outboxes: seq[ptr Outbox]
    cores: seq[ptr LoopCore]    ## one per loop, never freed; kept after teardown,
                                ## for `loops`
    pool: ptr WorkerPool
    shared: ptr ServerShared    ## this server's own stop signal; never freed, and
                                ## kept here after teardown for isDraining
    drainDelay: int             ## settings.drainDelay, on top of hardShutdownSec
    shutdown: ptr ShutdownRecord  ## the flag plus each loop's wake fd (#418);
                                  ## read atomically by the overflow path
    shutdownSlot: int           ## registry slot of `shutdown`, -1 = none (full
                                ## registry); with shutdownGen, set once at
                                ## start and never cleared, so a request racing
                                ## teardown finds the slot cleared or reused
                                ## instead of reading a freed record. A
                                ## never-started Server holds 0 here, which is
                                ## harmless: its gen 0 never matches a record
    shutdownGen: uint           ## `shutdown.gen`; 0 = never started (no live
                                ## record has gen 0)
    gate: ptr StartGate         ## start()'s wait for the loops; freed once they
                                ## are joined, so none is still leaving it
    loopsAlive: ptr Atomic[int] ## live loop threads (shared memory); each
                                ## decrements on exit. waitFor stops the pool
                                ## only at 0, and detaches a loop held by a
                                ## never-returning `blocking:` body instead of
                                ## hanging. The pool counts its own workers
    hardShutdownSec: int        ## waitFor's cap before detaching stuck threads
    tls: pointer               ## ptr TlsConfig or nil
    quicReload: pointer        ## ptr CertReload: signals loops to reload h3 certs
    handover: pointer          ## ptr Handover: passes QUIC packets between loops
    port*: Port                ## actual bound port (settings may say 0)

export AcceptDrops, AcceptDropCause, WorkerStats
export eventloop.acceptDrops   ## the no-argument, process-wide form (see below)

proc requestShutdown*(server: var Server) =
  ## Ask just this server's event loops to stop after their current tick,
  ## waking any that are asleep in their selector wait (#418). Safe from any
  ## thread while the owner blocks in `serve()` / `waitFor` and tears the
  ## server down: the record is read only under a reader count teardown waits
  ## out (see the registry above), so a request that loses that race does
  ## nothing rather than touch freed memory. A no-op on a server that was never
  ## started or is already torn down. Lock- and allocation-free.
  let slot = server.shutdownSlot
  if slot >= 0:
    discard serverRecordUsers[slot].fetchAdd(1)
    let p = cast[ptr ShutdownRecord](serverRecords[slot].load())
    # Covered by the count from here: unregisterServer clears the slot first
    # and then waits for it, so `p` cannot be freed under us. The tag tells a
    # record another server registered in the slot since (at an address the
    # allocator may well have reused) from ours.
    if p != nil and p.gen == server.shutdownGen:
      fire(p)
    discard serverRecordUsers[slot].fetchSub(1)
  else:
    # Registry was full at start: no slot, so read the Server's own pointer,
    # which teardown clears (atomically) before waiting out overflowUsers.
    discard overflowUsers.fetchAdd(1)
    let p = atomicLoadN(addr server.shutdown, ATOMIC_SEQ_CST)
    if p != nil:
      fire(p)
    discard overflowUsers.fetchSub(1)

proc isDraining*(server: Server): bool =
  ## True from the moment this server is asked to stop, by `requestShutdown`,
  ## `close` or a signal, and from then on, after it has closed as well. False for
  ## one never started. Any thread, any time.
  ##
  ## This is what a readiness check answers from. Set `drainDelay` so that a load
  ## balancer gets to see it fail while the server still accepts connections. In a
  ## handler, `req.isDraining` says the same.
  server.shared.isDraining

proc workerStats*(server: Server): WorkerStats =
  ## The worker pool's gauges, for a metrics endpoint or an autoscaler. Any thread,
  ## any time, without waiting for the pool. In a handler, `req.workerStats` says
  ## the same. After the server has closed, `shed` keeps its total and the rest
  ## read 0.
  server.shared.workerStats

proc loops*(server: Server): seq[LoopHandle] =
  ## The server's event loops, by `id`: `server.loops[i].id == i`. Empty for a
  ## server that was never started; after it has closed the handles are still safe
  ## to use, and refuse tasks. Any thread. See `post`.
  for core in server.cores: result.add LoopHandle(core: core)

proc retireShutdownRecord(server: var Server) =
  ## Unpublish and free this server's ShutdownRecord. Once this returns no stop
  ## request (signal, no-arg fan-out, or requestShutdown(server) from another
  ## thread) can still be reading it or writing to the outboxes' wakeup
  ## descriptors, so those may be closed. The loops never touch the record
  ## (they read the stop flag and their outbox), so this is safe with loop or
  ## worker threads still running.
  let rec = server.shutdown
  if rec == nil: return
  atomicStoreN(addr server.shutdown, nil, ATOMIC_SEQ_CST)
  unregisterServer(rec, server.shutdownSlot)
  deallocShared rec

proc acceptDrops*(server: Server): AcceptDrops =
  ## Connections this process accepted and then dropped, per cause: the
  ## `maxConnections` cap (`cap`), a failed TLS session setup (`tls`), and a
  ## selector registration the kernel refused (`register`). Each of those
  ## reaches the client as a connection that opened and died with nothing on it,
  ## which is indistinguishable from a network fault -- sample this to tell "the
  ## server refused you on purpose" from "the network broke" (#388). `total`
  ## sums exactly those three.
  ##
  ## `acceptSuspend` is reported alongside them but is NOT in `total`: it counts
  ## the times accept() itself failed with fd/memory exhaustion and the listener
  ## backed off for ~1s. Nothing was accepted there, so no connection was
  ## dropped -- the backlog waits for the listener to come back, or times out in
  ## it. Treat it as "the process is out of descriptors", i.e. raise the fd
  ## rlimit.
  ##
  ## Every one of the four writes one rate-limited line to stderr saying why.
  ##
  ## The tally is process-wide, not per-server: the loop threads keep the
  ## counters and have no back-pointer to their `Server`. With one server per
  ## process (the normal case) that distinction does not arise. The
  ## no-argument `acceptDrops()` reads the same numbers and is what a
  ## `{.gcsafe.}` handler can call.
  eventloop.acceptDrops()

proc validateConfig(s: VortexConfig) =
  ## Reject nonsensical/dangerous configurations up front rather than failing
  ## silently at run time.
  let hasCert = s.certFile.len > 0 or s.certPem.len > 0
  let hasKey = s.keyFile.len > 0 or s.keyPem.len > 0
  if hasKey and not hasCert:
    raise newException(CatchableError,
      "a private key is set but no certificate: this would serve plaintext. " &
      "Set both (file or PEM) to enable TLS, or neither for plain HTTP.")
  if hasCert and not hasKey:
    raise newException(CatchableError, "a certificate is set but no private key.")
  if s.verifyClient != ClientVerify.None and
     s.clientCaFile.len == 0 and s.clientCaPem.len == 0:
    raise newException(CatchableError,
      "verifyClient is set but no client CA is: client certificates would be " &
      "verified against an empty trust store, so every one of them would be " &
      "rejected. Set clientCaFile or clientCaPem, or verifyClient = None.")
  if s.minTlsVersion == TlsVersion.V13 and s.maxTlsVersion == TlsVersion.V12:
    raise newException(CatchableError,
      "maxTlsVersion (TLS 1.2) is below minTlsVersion (TLS 1.3).")
  if hasCert and s.http3 and s.maxTlsVersion == TlsVersion.V12:
    # QUIC mandates TLS 1.3 (RFC 9001 4.2), so h3 cannot honor a TLS 1.2
    # ceiling. Serving it anyway would apply the policy on TCP and silently
    # break it on every HTTP/3 connection (#359), so make the operator choose.
    raise newException(CatchableError,
      "maxTlsVersion (TLS 1.2) cannot be served over HTTP/3, which requires " &
      "TLS 1.3. Set http3 = false to keep the TLS 1.2 ceiling, or raise " &
      "maxTlsVersion.")
  # Whatever is a number: no setting has a use for a negative one.
  for name, val in fieldPairs(s):
    when val is int:
      if val < 0:
        raise newException(CatchableError,
          "setting '" & name & "' must not be negative (got " & $val & ")")

proc withinBounds(s: VortexConfig): VortexConfig =
  ## A value like high(int) says unlimited, but what the loops and the protocols do
  ## with it has its bounds: a time is added to the clock, or multiplied to
  ## nanoseconds, and a window has only so many bits on the wire. So it is replaced by
  ## one that nothing overflows and that nobody will tell from no limit (#553).
  ## `satAdd` alone does not do for the times: the loops also move deadlines on, by the
  ## seconds that they missed.
  result = s
  for name, val in fieldPairs(result):
    when val is int:
      const limit = case name
        of "headerTimeout", "bodyTimeout", "keepAliveTimeout", "responseTimeout",
           "writeTimeout", "wsPingInterval", "wsPongTimeout", "shutdownGrace",
           "drainDelay", "shutdownHardTimeout":
          1_000_000_000                      # seconds, 31 years
        of "listenBacklog", "maxConcurrentStreams", "maxResetStreams",
           "maxControlFrames", "h2StreamWindow", "h2ConnWindow":
          int(high(int32))                   # listen(2); RFC 9113 6.5.2, 6.9
        of "h3StreamWindow", "h3ConnWindow":
          1 shl 60                           # RFC 9000 16: a varint has 62 bits
        else: high(int)
      val = min(val, limit)

proc teardownResources(server: var Server) =
  ## Free every shared resource a Server owns, in one place, and null the handles
  ## so a repeat close/waitFor is a no-op. The caller must have already joined (or
  ## detached) the loop threads; this does not touch the listen fds (the loops own
  ## and close those on exit). Used by both the startServer unwind path and the
  ## clean waitFor path so the resource list lives once.
  server.threads.setLen(0)
  # Before the outboxes go: once the record is retired no stop request can
  # still be writing to their wakeup descriptors.
  server.retireShutdownRecord()
  # Order matters: shut the worker pool down (joining the worker threads) BEFORE
  # freeing the outboxes, because workers post blocking: results into the outboxes
  # and hold their locks -- freeing an outbox lock under a live worker is a race
  # (helgrind caught this). Loop threads were already joined by the caller.
  if server.pool != nil:
    server.pool.shutdown()
    deallocShared server.pool
    server.pool = nil
  if server.loopsAlive != nil:
    deallocShared server.loopsAlive
    server.loopsAlive = nil
  if server.gate != nil:
    freeStartGate server.gate
    server.gate = nil
  for i, ob in server.outboxes:
    if ob == nil: continue
    if i < server.startedLoops: closeOutboxFds ob   # handles may still refer to it
    else: freeOutbox ob
  server.outboxes.setLen(0)
  when not defined(plainHttp):
    server.shared.endTls(wait = true)    # reloadTls on another thread, say
    if server.tls != nil:
      freeTlsConfig(cast[ptr TlsConfig](server.tls))
      server.tls = nil
    if server.quicReload != nil:
      deinitCertReload(cast[ptr CertReload](server.quicReload))
      deallocShared server.quicReload
      server.quicReload = nil
    if server.handover != nil:
      free(cast[ptr Handover](server.handover))
      server.handover = nil

proc prepareAsync(core: ptr LoopCore) =
  ## Have the async adapter create this loop thread's dispatcher; raises if it cannot.
  ##
  ## That takes descriptors, up to `dispatcherMost`. The adapters would create it at the
  ## first use of async on the loop, which is any time later, a task posted to the
  ## loop included, and a client can use up the process's descriptors until then:
  ## the chronos adapter's pump then raised, which ended the loop. With asyncdispatch
  ## a completed future had no queue to resume its handler from. At the start there
  ## is still somebody to tell.
  posix.errno = 0
  installAsync(core)
  # asyncdispatch's adapter creates it in there and keeps a failure to itself:
  # errno is what is left of that.
  let failure = posix.errno
  if core.hooks.ioFdHook() >= 0: return        # chronos's adapter creates it here
  if failure != 0: raiseOSError(OSErrorCode(failure))
  # A dispatcher without a descriptor of its own to watch (chronos on poll).
  discard core.hooks.pumpHook()

const
  ownDescriptors = when defined(linux): 2 else: 4
    ## A loop's own: its wakeup (an eventfd, or a pipe) and its selector (with kqueue,
    ## std/selectors holds a socket too).
  dispatcherMost = 3
    ## An async dispatcher's, at most: chronos 4.6 has a selector and a socket pair.

proc freeDescriptors(like: SocketHandle, wanted: int): seq[cint] =
  ## The numbers of up to `wanted` free descriptors, lowest first: the ones that the
  ## process gets next. Fewer if there are not so many, and errno then says why.
  while result.len < wanted:
    let fd = fcntl(cint(like), F_DUPFD_CLOEXEC, 0)
    if fd < 0: break
    result.add fd
  let failure = posix.errno
  for fd in result: discard posix.close(fd)
  posix.errno = failure

var dispatcherNeeds: Atomic[int]
  ## One more than an async dispatcher of this program takes, 0 before it is known. It
  ## depends on the adapter, its version and the system: none for chronos on poll.

proc measureDispatcher(like: SocketHandle) {.thread.} =
  ## Create one, on a thread of its own as they are per thread, and see which of the
  ## next descriptors it took. Others may be opened meanwhile, which counts too much.
  let next = freeDescriptors(like, dispatcherMost)
  if next.len < dispatcherMost: return
  guardThread()
  let core = createShared(LoopCore)
  try:
    prepareAsync(core)
    var took = 0
    for fd in next: took += ord(fcntl(fd, F_GETFD) >= 0)
    dispatcherNeeds.store(took + 1)
  except CatchableError, Defect: discard       # then the most is asked for
  if core.hooks.teardownHook != nil: core.hooks.teardownHook()
  deallocShared core
  unguardThread()

proc checkDescriptors(like: SocketHandle, loops: int) =
  ## Raise unless there are enough of them for `loops` event loops. Asked before any
  ## loop starts, and not left to the dispatchers: chronos 4.6 frees a dispatcher
  ## that gets a selector and no wakeup descriptor twice, and leaks the selector.
  if dispatcherNeeds.load == 0:
    var probe: Thread[SocketHandle]
    createThread(probe, measureDispatcher, like)
    joinThread probe
  let known = dispatcherNeeds.load
  let needed = loops * (ownDescriptors + (if known > 0: known - 1 else: dispatcherMost))
  let there = freeDescriptors(like, needed).len
  if there < needed:
    raiseOSError(OSErrorCode(posix.errno), $loops & " event loops with an async adapter" &
      " need " & $needed & " free file descriptors, there are " & $there)

proc loopThread(arg: LoopThreadArg) {.thread, gcsafe.} =
  ## `runLoopThread`, with a dispatcher there from before the first event to after the
  ## last. A program without an async adapter has none.
  let core = arg.core
  if installAsync == nil:
    runLoopThread(arg)
    return
  var failure = ""
  try: prepareAsync(core)
  except CatchableError, Defect:
    failure = "the async dispatcher of event loop " & $core.id &
              " cannot be created: " & getCurrentExceptionMsg()
  if failure.len > 0:
    # As runLoopThread does for a loop that cannot be created, but this start fails:
    # better than a server that would lose the loop later.
    closeOutbox core.outbox
    arg.gate.arrive(failure)
    if arg.listenFd != osInvalidSocket: discard posix.close(cint(arg.listenFd))
    if arg.udpFd != osInvalidSocket: discard posix.close(cint(arg.udpFd))
    retireCore(core)
    unguardThread()      # collects on this thread, see runLoopThread
    discard arg.alive[].fetchSub(1, moAcquireRelease)
    return
  let release = core.hooks.teardownHook        # retireCore clears the hooks
  runLoopThread(arg)
  release()              # for a loop that could not be created; else done already

proc startServer(handler: RequestHandler, config: VortexConfig,
                 streamRoute: StreamRouteCb,
                 closures: openArray[ptr pointer]): Server =
  ## Internal: bind, start loops + workers in the background, return immediately.
  ## The public entry point is the `Vortex` object (`newVortex`, `serve`,
  ## `start`) at the bottom of this module. `closures` are where the
  ## environments of the application's are kept, for `share`.
  validateConfig(config)
  let settings = config.withinBounds
  signal(SIGPIPE, SIG_IGN)   # a mid-response client reset must not kill us
                             # (OpenSSL's raw write on Linux has no MSG_NOSIGNAL)
  result.handler = cast[RawClosure](handler)     # `handler` outlives the loops:
  result.streamRoute = cast[RawClosure](streamRoute)   # see abandon
  result.onComplete = cast[RawClosure](settings.onComplete)
  result.onError = cast[RawClosure](settings.onError)
  result.shared = newServerShared(settings)      # never freed, see its type
  result.drainDelay = settings.drainDelay
  var numLoops =
    if settings.numThreads > 0: settings.numThreads
    else: max(1, countProcessors())
  if not settings.reusePort:
    numLoops = 1               # per-thread listeners require SO_REUSEPORT
  result.shutdown = newShutdownRecord(result.shared, numLoops)
  result.shutdownSlot = registerServer(result.shutdown)
  result.shutdownGen = result.shutdown.gen
  let numWorkers =
    if settings.workerThreads > 0: settings.workerThreads
    else: numLoops * 2

  # Live loop threads: each decrements it on exit, so waitFor can wait a bounded
  # time and then detach one held by a never-returning `blocking:` body instead
  # of joining it forever.
  result.loopsAlive = createShared(Atomic[int])
  result.loopsAlive[].store(numLoops)
  result.hardShutdownSec =
    if settings.shutdownHardTimeout > 0: settings.shutdownHardTimeout
    else: max(1, settings.shutdownGrace) + 5    # loop grace + margin

  var fds = newSeq[SocketHandle](numLoops)
  var udpFds = newSeq[SocketHandle](numLoops)
  for i in 0 ..< numLoops:
    fds[i] = osInvalidSocket
    udpFds[i] = osInvalidSocket
  # Anything past the shutdown record's registration can fail (the worker
  # pool's createThread, a bad certificate or key in newTlsConfig, a taken port,
  # fd exhaustion, createThread). Unwind everything acquired so far, the
  # registration included, so a caught-and-retried start() does not leak
  # threads, fds, memory, or one of the registry's 256 slots for good (#418).
  try:
    share closures           # before any thread can call them
    result.pool = createShared(WorkerPool)
    result.pool.start(numWorkers, settings.maxBlockingQueue, result.shared,
                      settings.onWorkerStart, settings.onWorkerStop)

    when not defined(plainHttp):
      if settings.hasTls:
        let minVer = case settings.minTlsVersion
                     of TlsVersion.None, TlsVersion.V12: TLS1_2_VERSION  # None: secure default floor
                     of TlsVersion.V13: TLS1_3_VERSION
        result.tls = cast[pointer](
          newTlsConfig(settings.certFile, settings.keyFile, enableH2 = true,
                       minProtoVersion = minVer,
                       cipherList = settings.tlsCipherList,
                       cipherSuites = settings.tlsCipherSuites,
                       certPem = settings.certPem, keyPem = settings.keyPem,
                       keyPassword = settings.keyPassword,
                       pkcs12File = settings.pkcs12File, pkcs12 = settings.pkcs12,
                       verify = tlsVerifyMode(settings.verifyClient),
                       clientCaFile = settings.clientCaFile,
                       clientCaPem = settings.clientCaPem,
                       sni = toSniCerts(settings),
                       maxProtoVersion = tlsMaxVer(settings.maxTlsVersion),
                       ocsp = ocspBytes(settings),
                       ocspFile = ocspSourceFile(settings)))
    else:
      if settings.hasTls:
        raise newException(CatchableError,
          "TLS requested but built with -d:plainHttp")

    var quic = false
    when not defined(plainHttp):
      quic = result.tls != nil and settings.http3
    let rec = result.shutdown
    result.port = openListeners(settings, quic, fds, udpFds,
      claim = proc (fd: SocketHandle) = rec.claimAddress(fd))
    var cfg = settings
    cfg.port = result.port
    cfg.onError = nil
    cfg.onComplete = nil       # no refs to the loop threads, see LoopThreadArg

    when not defined(plainHttp):
      if quic:
        # The TCP TLS config above already validated the same cert/key, so no
        # separate QUIC probe is needed: each loop builds its own ngtcp2 engine
        # (which loads the cert) in newLoop, and a valid udpFd is the loops'
        # "h3 enabled" signal.
        result.quicReload = createShared(CertReload)
        initCertReload(cast[ptr CertReload](result.quicReload))
        if numLoops > 1: result.handover = newHandover(numLoops)

    result.threads = newSeq[Thread[LoopThreadArg]](numLoops)
    result.outboxes = newSeq[ptr Outbox](numLoops)
    result.cores = newSeq[ptr LoopCore](numLoops)
    if installAsync != nil: checkDescriptors(fds[0], numLoops)
    # Also without a hook: a loop that could not be created refuses tasks by the
    # time anybody has a handle to it, instead of losing those it took.
    result.gate = newStartGate(numLoops)
    for i in 0 ..< numLoops:
      result.outboxes[i] = newOutbox()
      result.cores[i] = createShared(LoopCore)
      result.cores[i].id = i
      result.cores[i].outbox = result.outboxes[i]
      result.cores[i].shared = result.shared
      result.shutdown.wake[i].store(result.outboxes[i].wakeWrite, moRelease)
      createThread(result.threads[i], loopThread,
                   (settings: cfg, handler: result.handler,
                    shared: result.shared, listenFd: fds[i],
                    pool: cast[pointer](result.pool),
                    core: result.cores[i], tls: result.tls,
                    udpFd: udpFds[i],
                    streamRoute: result.streamRoute, quicReload: result.quicReload,
                    handover: result.handover,
                    onComplete: result.onComplete, onError: result.onError,
                    alive: result.loopsAlive, gate: result.gate))
      inc result.startedLoops
    let err = result.gate.await()
    if err.len > 0: raise newException(CatchableError, err)
  except CatchableError:
    # Stop and join any loops already started (they own their listen/udp fds and
    # close them on exit), then free everything else and re-raise.
    fire(result.shutdown, slStopNow)   # wakes the started loops
    for i in 0 ..< result.startedLoops: joinThread result.threads[i]
    for i in result.startedLoops ..< result.cores.len:   # nobody has a handle
      if result.cores[i] != nil: deallocShared result.cores[i]
    for i in result.startedLoops ..< numLoops:   # fds of loops that never started
      if fds[i] != osInvalidSocket: discard posix.close(cint(fds[i]))
      if udpFds[i] != osInvalidSocket: discard posix.close(cint(udpFds[i]))
    teardownResources(result)
    if result.startedLoops == 0: deallocShared result.shared   # no handle to it
    raise

proc abandon(server: var Server) =
  ## Let go of loop threads that go on running, and keep for good what they read
  ## that is not theirs. Does nothing when there are none.
  ##
  ## A thread reads its argument (the settings, the handlers) in place, from the
  ## Thread object in `threads`, so that memory has to stay. The handlers'
  ## environments the loops hold as raw pointers, while the `Vortex` object owns
  ## them and is or may soon be gone. This only adds a reference, so it registers
  ## nothing with this thread's cycle collector. The rest of what a loop or
  ## worker uses is in shared memory that only teardownResources frees.
  if server.threads.len == 0: return
  let threads = createShared(seq[Thread[LoopThreadArg]])
  threads[] = move server.threads
  let pin = createShared(tuple[handler: RequestHandler, route: StreamRouteCb,
                               onComplete: CompleteHook, onError: ErrorHook])
  pin.handler = cast[ptr RequestHandler](addr server.handler)[]
  pin.route = cast[ptr StreamRouteCb](addr server.streamRoute)[]
  pin.onComplete = cast[ptr CompleteHook](addr server.onComplete)[]
  pin.onError = cast[ptr ErrorHook](addr server.onError)[]

proc wouldWaitForItself(server: Server): bool =
  ## Is this one of the server's loops or workers? Or a signal handler that
  ## interrupted a reloadTls, which teardown sees to its end?
  (loopOfThread != nil and loopOfThread.shared == server.shared) or
    workerOf == server.shared or holdsTls()

proc takeDown(server: var Server)

proc waitFor*(server: var Server) =
  ## Block until this server is asked to stop and its loops and workers have
  ## exited, then tear down. How long that may take at most, see
  ## `shutdownHardTimeout`.
  ##
  ## Several threads may do this, or `close`, at once: one takes the server down, and
  ## the others return when it is down. On one of the server's own threads (in a
  ## handler, a `blocking:` body or a hook) it returns at once, as those have to end
  ## first.
  # waitFor doubles as the blocking body of serve(): until a signal /
  # requestShutdown asks it to stop, the loops keep serving, so we must NOT touch
  # the pool yet -- signalStop here would set pool.stopping and make every
  # subsequent `blocking:` dispatch shed a 503. The same holds while the loops
  # drain (see takeDown, #435).
  # Poll the stop flag (10ms granularity), never timing out: a healthy server may
  # serve for days before its first stop request.
  if server.shared == nil or server.wouldWaitForItself: return
  while not server.shared.isDraining:
    sleep(10)
  if server.shared.claimTeardown:
    try: server.takeDown()
    finally: server.shared.teardownOver()
  else: server.shared.awaitTeardown()

proc takeDown(server: var Server) =
  ## Wait for the threads of a server asked to stop, and free it. Bounded: Nim cannot
  ## cancel a running thread, so a `blocking:` handler that never returns would
  ## otherwise hang joinThread forever. After `hardShutdownSec` we stop waiting,
  ## DETACH the stuck loop/worker threads, and intentionally leak the resources
  ## they still reference rather than freeing them under a live thread. This
  ## mirrors Go's `Server.Shutdown(ctx)` returning on the ctx deadline and tokio's
  ## `Runtime::shutdown_timeout` abandoning blocking threads: the leaked threads
  ## keep running against still-valid shared state until the process exits.
  # One deadline for both phases. First the loops: a request in flight may still
  # dispatch blocking work (the second req.blocking of a handler, the next chunk
  # of a sendFile), so the pool keeps taking it until every loop has exited.
  # Stopping it with the loops still draining failed those requests with a 500 or
  # 503 (#435). A loop exits only when no worker is left on a task of its own
  # (drainComplete), so the second phase finds an idle pool.
  #
  # The loops go on serving for drainDelay first, so that comes on top.
  let start = getMonoTime()
  let deadline = start + initDuration(seconds =      # no overflow: see withinBounds
    server.drainDelay + max(1, server.hardShutdownSec))
  template awaitZero(count: untyped) =
    while count > 0:
      let now = getMonoTime()
      if now >= deadline: break
      # Fine-grained at first: an idle server stops within a few ms.
      sleep(if now - start < initDuration(milliseconds = 100): 1 else: 10)
  template liveLoops(): int =
    (if server.loopsAlive != nil: server.loopsAlive[].load(moAcquire) else: 0)
  template liveWorkers(): int =
    (if server.pool != nil: server.pool.liveWorkers() else: 0)
  awaitZero(liveLoops())
  # Every loop is gone, or the deadline passed: wake idle workers to exit.
  if server.pool != nil: server.pool.signalStop()
  awaitZero(liveWorkers())
  if liveLoops() > 0 or liveWorkers() > 0:
    # Stuck thread(s) inside a never-returning body: detach and leak. Do NOT join
    # (it would hang) and do NOT free anything they still reference (pool,
    # outboxes, tls, quicReload, handover, loopsAlive, gate). Drop our handles, but
    # for the last two of TLS: a stuck worker may be in reloadTls, reading them.
    #
    # Past the deadline the idle workers were only just told to stop, so count
    # the busy ones rather than every worker still alive.
    let busy = if server.pool != nil: server.pool.busyWorkers() else: 0
    opLog($liveLoops() & " event-loop and " & $busy & " worker thread(s) " &
      "still running after " & $(server.drainDelay + server.hardShutdownSec) &
      "s; detaching and " &
      "leaking their resources so shutdown returns (a blocking: handler has " &
      "not returned, or shutdownHardTimeout is shorter than the drain)")
    #
    # The shutdown record is the exception: retire it (unregister, wait out
    # any request reading it, free it) even here. No loop or worker thread
    # touches it, only stop requests do, and a stuck server's flag is already
    # set. Left registered, every later no-arg requestShutdown() (each signal)
    # would write a wakeup into the leaked outboxes' descriptors, which no
    # exited loop drains: a pipe fills after a few thousand, and from then a
    # stuck worker's push to that outbox would find its wakeup write failing.
    # That is harmless (the write is a bare write() whose failure is ignored,
    # and a full pipe already reads ready) but pointless; retired, the leaked
    # descriptors see only the stuck threads' own pushes. They stay open, with
    # the outboxes, for those threads.
    server.retireShutdownRecord()
    server.abandon()
    server.outboxes.setLen(0)
    server.pool = nil
    server.loopsAlive = nil
    server.gate = nil
    server.handover = nil
    server.shared.endTls(wait = false)
    return
  # Clean path: every thread exited, so the joins below return immediately.
  for t in server.threads.mitems:
    joinThread t
  teardownResources(server)   # workers already exited; frees pool/outboxes/etc.

proc close*(server: var Server) =
  ## Stop and tear down. Stops only this server, not others in the process.
  ##
  ## Any thread may call it, also while another is in `close`, `waitFor` or `serve`: it
  ## returns once the server is down, whoever got it there. On one of the server's own
  ## threads (in a handler, a `blocking:` body or a hook) it is `requestShutdown`: it
  ## returns at once, since that thread has to end first, and `close` or `waitFor` on
  ## another thread then frees what the server used.
  server.requestShutdown()
  server.waitFor()

const
  noTlsReason = "TLS is not enabled on this server"
  closedReason = "the server is closed"
  ## The reload rejections that have no TlsConfig to record themselves on, so both
  ## reloadTls and lastTlsReloadError name them from here.

proc logNoTls(reason: string) =
  ## The logged half of a rejection reloadTlsConfig never sees, in the same
  ## shape it writes for the ones it does (#378), through the loop's one
  ## operator-log sink (#388).
  opLog("TLS reload failed: " & reason)

when not defined(plainHttp):
  template withTls(server: Server, without, body: untyped) =
    ## `body` with the server's TlsConfig as `tls`, which cannot be freed meanwhile;
    ## `without`, with the `reason`, if there is none.
    if server.shared != nil and server.shared.useTls:
      defer: server.shared.doneWithTls()
      let tls {.inject.} = cast[ptr TlsConfig](server.tls)
      if tls == nil:
        let reason {.inject.} = noTlsReason
        without
      else: body
    else:
      let reason {.inject.} = if server.shared == nil: noTlsReason else: closedReason
      without

proc reloadTls*(server: var Server, certFile = "", keyFile = "",
                ocspFile = "", ocspResponse = "", clearOcsp = false,
                sni: openArray[SniCertEntry] = [],
                clientCaFile = "", clientCaPem = ""): bool =
  ## Hot-reload the TLS certificate/key for new HTTPS (HTTP/1.1 and HTTP/2)
  ## connections, without a restart and without dropping in-flight ones. Pass
  ## new paths, or leave empty to re-read the originally configured files (e.g.
  ## after certbot renewed them in place). Returns false if TLS is not enabled,
  ## or the new cert/key is missing/invalid/mismatched -- in which case the
  ## running certificate is kept, so a bad renewal never takes the server down.
  ## A `keyFile`-only call against a server whose current material is a PKCS#12
  ## bundle is one such rejection: the bundle carries both halves, so rotate
  ## both (`certFile` + `keyFile`) rather than the key alone.
  ##
  ## Per-host (SNI) certificates rotate on the same call, on both transports.
  ## Each one is rebuilt from the material it was configured with, so a bare
  ## `reloadTls()` re-reads the per-host files as well and a renewal that
  ## replaces them in place is picked up without naming them. Pass `sni` to
  ## replace the per-host material wholesale -- the host set may change, and the
  ## new material may be in-memory PEM -- and the HTTP/3 engine takes the
  ## replacement set too, so a host added here is served its own certificate
  ## over h3 and a host removed here stops being served over h3. It is persisted
  ## only on success, like the default pair, and an empty `sni` means "keep what
  ## is configured" (there is no spelling for "drop every host"). The whole
  ## reload is all-or-nothing: one bad per-host certificate rejects it and
  ## leaves the default certificate and every host exactly as they were.
  ##
  ## The stapled OCSP response rotates on the same call: `ocspResponse` supplies
  ## DER bytes, `ocspFile` a path read now (an unreadable one rejects the reload
  ## like a bad cert), `clearOcsp = true` drops the staple. With all three empty
  ## a configured `ocspFile` is re-read best-effort (so a bare `reloadTls()`
  ## after certbot picks up a refreshed staple without failing on a stale one).
  ## Staple rotation covers the default cert only: SNI ctxs and HTTP/3 do not
  ## staple, so the h3 reload signal below carries the cert/key paths and the
  ## per-host set, never a staple.
  ##
  ## The client CA (`verifyClient`) rotates on the same call, for every protocol
  ## and every SNI host: `clientCaPem` supplies a PEM bundle, `clientCaFile` a
  ## path read now; with both empty a configured `clientCaFile` is re-read and an
  ## in-memory CA is kept. The new bundle replaces the old one, so to move clients
  ## over gradually pass one that holds both CAs first and the new one alone
  ## later. A session a client saved under another CA is not resumed: it has to
  ## present its certificate again. Connections that are already open stay open,
  ## and keep the identity they were accepted with.
  ##
  ## Call from an ordinary thread (e.g. your own SIGHUP handling loop), not from
  ## inside a raw signal handler. Two threads may call it at once (a SIGHUP
  ## loop plus an admin endpoint, say): the reloads serialise internally. Nor does
  ## it matter if another thread closes the server: a reload that has begun is
  ## completed first, and once the server is closed this returns false.
  ## Covers HTTP/1.1, HTTP/2, and (when enabled)
  ## HTTP/3: each h3 loop builds a replacement QUIC ctx on its next tick and
  ## swaps it in only once the material has loaded and the key matches, so new
  ## h3 handshakes use the new certificate while in-flight ones keep theirs.
  when defined(plainHttp):
    logNoTls(noTlsReason)
    false
  else:
    server.withTls:
      logNoTls(reason)
      return false
    do:
      # Reuse eventloop's single SniCertEntry -> SniCert mapping rather than
      # repeating the field list here; the other VortexConfig fields are unused by
      # it. An empty `sni` stays empty, which reloadTlsConfig reads as "keep the
      # configured per-host material and re-read its files".
      result = reloadTlsConfig(tls, certFile, keyFile,
                               ocspFile, ocspResponse, clearOcsp,
                               toSniCerts(VortexConfig(sni: @sni)),
                               clientCaFile, clientCaPem)
      # Only signal the h3 loops when the TCP reload succeeded, so TCP and h3
      # never end up on different certificates and the returned bool applies to
      # both. A per-loop h3 apply failure (e.g. a transient bad read) is logged by
      # the loop; re-issue reloadTls to retry it.
      if result and server.quicReload != nil:
        # The per-host set and the client CA travel with the paths, so h3 ends up
        # on the same material as the TCP listener (#356, #432).
        requestCertReload(cast[ptr CertReload](server.quicReload), tls)

proc lastTlsReloadError*(server: Server): string =
  ## Why the most recent `reloadTls` returned false; "" when the last one
  ## succeeded, or none has run. A bare false left a certbot deploy hook with no
  ## way to tell an unreadable certificate from a mismatched key, a missing OCSP
  ## file or a rejected cipher string (#378). The same reason also goes to stderr
  ## as one `vortex: TLS reload failed: <reason>` line, so a hook that ignores
  ## the bool still leaves a trace. Under `-d:plainHttp`, where `reloadTls`
  ## never succeeds, it always names that. After the server has closed it says so.
  when defined(plainHttp):
    noTlsReason
  else:
    server.withTls: result = reason
    do: result = lastTlsReloadError(tls)

# --- the Vortex object API --------------------------------------------------

type
  VortexObj = object
    handler: RequestHandler
    streamRoute: StreamRouteCb
    onComplete: CompleteHook  ## the running server's, whatever becomes of
    onError: ErrorHook        ## `config`'s
    config*: VortexConfig     ## Mutable until `serve`/`start`, which copy it
                              ## into the loop threads; changing it after has no
                              ## effect (set everything before serving).
    server: Server
    started: bool

  Vortex* = ref VortexObj
    ## A configured HTTP server. Build one with `newVortex`, tweak `config`,
    ## then `serve` (blocking) or `start` (non-blocking).
    ##
    ## End a started server with `close` (or `waitFor` after a stop request):
    ## that is what stops its threads and frees them. Dropping the last reference
    ## does neither. The server goes on serving, with nothing left to stop it but
    ## the no-argument `requestShutdown` or a signal, and what it uses is never
    ## freed.

proc `=destroy`(v: var VortexObj) =     # var: refc takes no other signature
  # Loops still running: they must not lose what they read (see abandon). Before
  # the fields, one of which is the handler.
  abandon(v.server)
  `=destroy`(v.handler)
  `=destroy`(v.streamRoute)
  `=destroy`(v.onComplete)
  `=destroy`(v.onError)
  `=destroy`(v.config)
  `=destroy`(v.server)

proc `=trace`(v: var VortexObj, env: pointer) =
  # A handler that captures its own Vortex makes a cycle. The collector clears
  # the references of what it frees before the destructor above runs, which would
  # then find no handler to keep. So a running server hides them: they count as
  # held from outside, as in effect they are, by the loops.
  if v.server.threads.len > 0: return
  `=trace`(v.handler, env)
  `=trace`(v.streamRoute, env)
  `=trace`(v.onComplete, env)
  `=trace`(v.onError, env)
  `=trace`(v.config, env)

proc newVortex*(handler: RequestHandler, config = initVortexConfig(),
                streamRoute: StreamRouteCb = nil): Vortex =
  ## Create a server for `handler`. Pass a `config` to override defaults (or edit
  ## `vortex.config` before serving). `streamRoute` (e.g. `router.streamPredicate`)
  ## opts requests into inbound streaming; nil keeps every request buffered.
  Vortex(handler: handler, config: config, streamRoute: streamRoute)

proc start*(v: Vortex, port = -1, address = ""): Vortex {.discardable.} =
  ## Start serving in the background and return immediately (for embedding and
  ## tests). Read the resolved port from `v.port`, stop with `v.close`. `port`
  ## overrides `config.port` when >= 0 (0 = pick a free port); -1 keeps the
  ## configured port. Returns `v` for chaining: `newVortex(h).start(0)`.
  if port >= 0: v.config.port = Port(port)
  if address.len > 0: v.config.address = address
  template environment(closure: untyped): ptr pointer =
    addr cast[ptr RawClosure](addr closure).env
  var server = startServer(v.handler, v.config, v.streamRoute,
    [environment(v.handler), environment(v.streamRoute),
     environment(v.config.onComplete), environment(v.config.onError)])
  abandon(v.server)          # started before and not closed: it goes on running
  v.server = move server     # not a copy: the loops read from its `threads`
  v.onError = v.config.onError
  v.onComplete = v.config.onComplete     # after abandon, which reads the old one
  v.started = true
  v

proc serve*(v: Vortex, port = -1, address = "") =
  ## Start serving and block until SIGINT/SIGTERM or `requestShutdown`, then shut
  ## down gracefully. `port`/`address` override `config` as in `start`.
  installSignalHandlers()
  discard v.start(port, address)
  v.server.waitFor()

proc port*(v: Vortex): Port =
  ## The actual bound port (useful after `start(0)`); Port(0) before serving.
  ## `$v.port` gives the number for building URLs.
  v.server.port

proc requestShutdown*(v: Vortex) =
  ## Ask this server's loops to stop after their current tick (non-blocking).
  v.server.requestShutdown()

proc isDraining*(v: Vortex): bool =
  ## True once this server has been asked to stop (see the `Server` overload).
  ## Any thread, any time.
  v.server.isDraining

proc workerStats*(v: Vortex): WorkerStats =
  ## The worker pool's gauges (see the `Server` overload). Any thread, any time.
  v.server.workerStats

proc loops*(v: Vortex): seq[LoopHandle] =
  ## This server's event loops, to `post` tasks to (see the `Server` overload).
  v.server.loops

proc acceptDrops*(v: Vortex): AcceptDrops =
  ## Accept-path drops per cause (see the `Server` overload for what each one
  ## means and why the tally is process-wide).
  v.server.acceptDrops()

proc waitFor*(v: Vortex) =
  ## Block until the server is down (after `requestShutdown` or a signal). Several
  ## threads may; see the `Server` overload.
  v.server.waitFor()

proc close*(v: Vortex) =
  ## Stop and tear down this server (only this one, not others in the process). Any
  ## thread may, several at once too: each returns once the server is down. In a
  ## handler, a `blocking:` body or a hook it only asks the server to stop (see the
  ## `Server` overload).
  v.server.close()

proc stop*(v: Vortex) =
  ## Alias for `close`.
  v.server.close()

proc reloadTls*(v: Vortex, certFile = "", keyFile = "",
                ocspFile = "", ocspResponse = "", clearOcsp = false,
                sni: openArray[SniCertEntry] = [],
                clientCaFile = "", clientCaPem = ""): bool =
  ## Hot-reload the TLS cert/key (and optionally rotate/clear the OCSP staple,
  ## replace the per-host SNI material or the client CA) for new connections without a
  ## restart (see the Server-level docs). Returns false if TLS is off or the new
  ## material is bad.
  v.server.reloadTls(certFile, keyFile, ocspFile, ocspResponse, clearOcsp, sni,
                     clientCaFile, clientCaPem)

proc lastTlsReloadError*(v: Vortex): string =
  ## Why the most recent `reloadTls` returned false; "" when the last one
  ## succeeded, or none has run (see the Server-level docs).
  v.server.lastTlsReloadError
