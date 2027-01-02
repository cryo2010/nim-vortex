## Runs vortex's event loop, as it is, on the fuzz thread. For the targets that talk to a
## whole server: they `include` this.
##
## The harness has the loop's pump hook, which the loop calls once per pass. There it plays
## all the other parts: the clients, the application and the worker thread. Nothing waits
## and nothing is random (src/vortex/clock.nim), so an input always does the same.
##
## What holds after any input: the loop ends, has no connection left and leaves no
## descriptor open. The debug audits of the loop (checkParked and the like) run as well.

include vortex/eventloop
import std/[importutils, locks]
import vortex/workerpool {.all.}
import vortex/connection {.all.}
from vortex/server {.all.} import validateConfig, withinBounds
from std/os import getCurrentProcessId, getTempDir
include ./fuzzlib

privateAccess WorkerPool

# --- the clients --------------------------------------------------------------

type Client = ref object
  fd: cint
  toSend: seq[string]       ## a piece per pass, the next one once it has gone
  got: string               ## all that the server sent
  readMax: int              ## bytes read per pass, for a client that is behind
  ended: bool               ## the server closed or reset the connection
  shut: bool                ## half closed by the client
  moved: bool               ## something happened in this pass

var clients: seq[Client]    ## of this run
var listener: cint = -1
var listenAt: Sockaddr_un

proc listen() =
  ## One for all runs, as the loop closes the duplicate that it gets.
  if listener >= 0: return
  let path = getTempDir() & "vortex-fuzz-" & $getCurrentProcessId() & ".sock"
  discard posix.unlink(path.cstring)
  listener = cint(posix.socket(posix.AF_UNIX, posix.SOCK_STREAM, 0))
  doAssert listener >= 0
  listenAt.sun_family = TSa_Family(posix.AF_UNIX)
  doAssert path.len < listenAt.sun_path.len
  for i, c in path: listenAt.sun_path[i] = c
  doAssert bindSocket(SocketHandle(listener), cast[ptr SockAddr](addr listenAt),
                      SockLen(sizeof(listenAt))) == 0
  doAssert posix.listen(SocketHandle(listener), 64) == 0
  setBlocking(SocketHandle(listener), false)

proc newClient(readMax = high(int)): Client =
  let fd = posix.socket(posix.AF_UNIX, posix.SOCK_STREAM, 0)
  doAssert cint(fd) >= 0
  doAssert connect(fd, cast[ptr SockAddr](addr listenAt), SockLen(sizeof(listenAt))) == 0
  setBlocking(fd, false)
  result = Client(fd: cint(fd), readMax: readMax)
  clients.add result

proc close(c: Client) =
  if c.fd >= 0: discard posix.close(c.fd)
  c.fd = -1

proc halfClose(c: Client) =
  if c.fd >= 0 and not c.shut: discard shutdown(SocketHandle(c.fd), SHUT_WR)
  c.shut = true

let noSignal = when defined(linux): MSG_NOSIGNAL else: 0.cint

proc pass(c: Client) =
  ## What this client does in one pass of the loop.
  c.moved = false
  if c.fd < 0: return
  if c.shut: c.toSend.setLen 0
  if c.toSend.len > 0:
    let piece = c.toSend[0]
    let n = if piece.len == 0: 0
            else: posix.send(SocketHandle(c.fd), unsafeAddr piece[0], piece.len, noSignal)
    if n == piece.len:
      c.toSend.delete 0
      c.moved = true
    elif n > 0:
      c.toSend[0] = piece.substr(n)
      c.moved = true
    elif errno != EAGAIN and errno != EWOULDBLOCK:
      c.toSend.setLen 0                        # the server has gone
  var left = c.readMax
  while left > 0 and not c.ended:
    var buf {.noinit.}: array[16384, char]
    let n = posix.recv(SocketHandle(c.fd), addr buf[0], min(left, buf.len), 0)
    if n > 0:
      let at = c.got.len
      c.got.setLen at + n
      copyMem(addr c.got[at], addr buf[0], n)
      left -= n
      c.moved = true
    elif n == 0 or (errno != EAGAIN and errno != EWOULDBLOCK):
      c.ended = true
      c.moved = true
    else: break

# --- the worker thread --------------------------------------------------------

var
  worker: Thread[void]
  workerLock: Lock
  workerCond: Cond
  workerTask: ptr WorkerTask        ## handed over, nil once it is done
  pool: ptr WorkerPool              ## without threads of its own

proc workerMain() {.thread.} =
  {.cast(gcsafe).}:
    workerOf = pool.shared
    acquire workerLock
    while true:
      while workerTask == nil: wait(workerCond, workerLock)
      # As serveTasks does.
      workerSnapshot = addr workerTask.snap
      workerFile = addr workerTask.file
      workerTask.fn(workerTask.user, workerTask.core, workerTask.fd, workerTask.gen,
                    workerTask.stream, workerTask.serial, move workerTask.data)
      workerSnapshot = nil
      workerFile = nil
      reset(workerTask[])
      workerTask = nil
      broadcast workerCond

proc runOneTask(): bool =
  ## Have the worker do the next task, and wait for it.
  if pool == nil or pool.tasks.len == 0: return false
  var task = pool.tasks.popFirst()
  acquire workerLock
  workerTask = addr task
  broadcast workerCond
  while workerTask != nil: wait(workerCond, workerLock)
  release workerLock
  wasMoved(task)
  true

proc startWorker(shared: ptr ServerShared) =
  if pool == nil:
    initLock workerLock
    initCond workerCond
    pool = createShared(WorkerPool)
    pool.start(0, 0, shared, nil, nil)
    createThread(worker, workerMain)
  pool.shared = shared
  pool.stopping = false

# --- the run ------------------------------------------------------------------

type Later = tuple[at: int, run: proc () {.gcsafe.}]

var
  passes: int                       ## of the loop, since it started
  toDo: seq[Later]                 ## what the application does in a later pass
  theLoop: Loop
  theShared: ptr ServerShared
  onPass: proc (): bool             ## the script: false ends the run
  stopping: bool
  passNs = 2_000_000                ## how long a pass takes
  seconds: int                      ## that are to go by, one in each pass. All at once they
                                    ## would be taken for a stop of the whole process, which
                                    ## no client has to answer for (creditStall).
  atStop: proc ()                   ## once per pass while the loop shuts down, or nil
  udpPort: int                      ## where it listens with QUIC
  dualStack: bool                   ## of this run: for IPv6 as well
  tracks: bool                      ## of this run: onComplete is set
  completed: seq[RequestInfo]       ## what it was told
  awaiting: int                     ## handlers that wait for something, see awaits

const
  quietPasses = 12
    ## So many in which nothing happens mean that nothing more will. More than the 10 ms
    ## (slowNs) that the loop puts some work off for.
  maxPasses = 200_000

proc after(passCount: int, run: proc () {.gcsafe.}) =
  ## For the application: `run` is called that many passes later.
  toDo.add (passes + passCount, run)

proc awaits(req: Request, passCount: int, run: proc () {.gcsafe.}) =
  ## As an async handler that suspends, and goes on that many passes later: what an adapter's
  ## `watch` does. The request stays readable until then.
  let key = reqKey(req.fd, req.gen, req.stream, req.serial)
  let core = req.core
  core.handlerWaits key
  inc awaiting
  after(passCount, proc () {.gcsafe.} =
    {.cast(gcsafe).}:
      run()
      dec awaiting
      core.handlerDone key
      if core.hooks.kick != nil:
        core.hooks.kick(core.loopPtr, req.fd, req.gen, req.stream, req.serial))

proc awaitsAny(): bool {.nimcall, gcsafe.} =
  {.cast(gcsafe).}: awaiting > 0

proc pump(): int {.nimcall, gcsafe.} =
  {.cast(gcsafe).}:
    inc passes
    fuzzNs += passNs
    if seconds > 0:
      dec seconds
      fuzzNs += 1_000_000_000
    when defined(fuzzTrace):                  # for one input, to see what goes on
      if passes < 200 or passes mod 10_000 == 0:
        echo "pass ", passes, " later ", toDo.len, " conns ", theLoop.connCount,
          " draining ", theLoop.draining, " stopping ", stopping, " turns ", theLoop.turns.len, " resumes ",
          theLoop.core.resumes.len, " next ", theLoop.core.nextPass.len, " slow ",
          theLoop.core.slowPass.len, "/", theLoop.core.slowKicks.len
        for c in theLoop.core.conns.slots:
          if c.state != csFree:
            echo "  fd ", c.fd, " ", c.state, " rlen ", c.rlen, " out ", c.pendingOut,
              " turn ", c.turnQueued, " inputLeft ", c.inputLeft, " kind ", c.dlKind
    doAssert passes < maxPasses, "the loop goes on for ever"
    # A UNIX socket has no address. Nobody has sent anything on a new one yet.
    for c in theLoop.core.conns.slots:
      if c.state != csFree and c.remoteAddr.len == 0: c.remoteAddr = "127.0.0.1"
    discard runOneTask()
    var i = 0
    while i < toDo.len:
      if toDo[i].at <= passes:
        let run = toDo[i].run
        toDo.delete i
        run()
      else: inc i
    if stopping:
      fuzzNs += 100_000_000                     # so that the grace period ends
      for c in clients: c.pass()
      if atStop != nil: atStop()
    elif not onPass():
      stopping = true
      theShared.stop.store(ord(slStopNow), moRelease)
    theLoop.noWait = true                       # not for a timer of QUIC's either
  0                                           # never wait

proc lowestFree(): cint =
  result = posix.fcntl(listener, F_DUPFD, 0)
  discard posix.close(result)

proc newUdp(): SocketHandle =
  ## Bound to the loopback interface, on any port.
  result = posix.socket(posix.AF_INET, posix.SOCK_DGRAM, 0)
  var at = Sockaddr_in(sin_family: TSa_Family(posix.AF_INET))
  at.sin_addr.s_addr = posix.htonl(INADDR_LOOPBACK)
  var size = SockLen(sizeof(at))
  doAssert bindSocket(result, cast[ptr SockAddr](addr at), size) == 0
  doAssert posix.getsockname(result, cast[ptr SockAddr](addr at), addr size) == 0
  udpPort = int(posix.ntohs(at.sin_port))
  setBlocking(result, false)

proc newUdp6(dual: bool): SocketHandle =
  ## The same for IPv6, or for both on any address.
  result = posix.socket(posix.AF_INET6, posix.SOCK_DGRAM, 0)
  var only = cint(not dual)
  doAssert setsockopt(result, posix.IPPROTO_IPV6, IPV6_V6ONLY, addr only, SockLen(sizeof(only))) == 0
  var at = Sockaddr_in6(sin6_family: TSa_Family(posix.AF_INET6),
                        sin6_addr: if dual: in6addr_any else: in6addr_loopback)
  var size = SockLen(sizeof(at))
  doAssert bindSocket(result, cast[ptr SockAddr](addr at), size) == 0, "no IPv6 in this container"
  if dual:
    doAssert posix.getsockname(result, cast[ptr SockAddr](addr at), addr size) == 0
    udpPort = int(posix.ntohs(at.sin6_port))
  setBlocking(result, false)

proc freeCore(core: ptr LoopCore) =
  ## vortex keeps what is left of a loop for handles that outlive it. Here none do.
  retiredCores.store(nil)
  let outbox = core.outbox
  closeOutboxFds outbox
  reset(outbox[])
  deallocShared(outbox)
  reset(core.config)
  deallocShared(core)

proc serve(config: VortexConfig, handler: RequestHandler, streamRoute: StreamRouteCb,
           script: proc (): bool, quic = false) =
  ## Start a loop, call `script` once per pass until it returns false, shut down.
  listen()
  let free = lowestFree()
  completed.setLen 0
  awaiting = 0
  seconds = 0
  validateConfig(config)
  fuzzNs = 1_000_000_000_000
  passes = 0
  toDo.setLen 0
  clients.setLen 0
  stopping = false
  onPass = script
  theShared = createShared(ServerShared)
  startWorker(theShared)
  let gate = newStartGate(1)
  let core = createShared(LoopCore)
  core.outbox = newOutbox()
  core.shared = theShared
  loopOfThread = core
  guardThread()
  block:
    theLoop = newLoop(core, config.withinBounds, cast[RawClosure](handler), theShared,
                      SocketHandle(posix.dup(listener)), pool, nil,
                      if not quic: osInvalidSocket elif dualStack: newUdp6(true)
                      else: newUdp(),
                      cast[RawClosure](streamRoute), nil, nil)
    theLoop.core.hooks.pumpHook = pump
    # What runLoopThread does with the two hooks.
    let onError: ErrorHook = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
      doAssert e of ValueError, "an error that is not the application's: " & e.msg
    let onComplete: CompleteHook = proc (info: RequestInfo) {.gcsafe.} =
      {.cast(gcsafe).}: completed.add info
    theLoop.core.config.onError = cast[RawClosure](onError)    # or each is a line in the log
    if tracks: theLoop.core.config.onComplete = cast[RawClosure](onComplete)
    theLoop.core.config.tracksRequests = true
    theLoop.core.hooks.pendingHook = awaitsAny
    theLoop.gate = gate
    theLoop.noWait = true                       # the first pass, before any pump
    theLoop.run()
    for c in clients: c.pass()                  # the last that it sent
    doAssert theLoop.connCount == 0, "connections are left"
    when not defined(plainHttp):
      doAssert theLoop.activeH3Conns == 0, "HTTP/3 connections are left"
    doAssert pool.tasks.len == 0, "tasks are left"
    theLoop = nil
  toDo.setLen 0
  onPass = nil
  atStop = nil
  forgetReported()
  retireCore(core)
  unguardThread()
  wsReleasePumpBuffer()
  loopOfThread = nil
  freeCore(core)
  freeStartGate(gate)
  deallocShared(theShared)
  # A connection that no loop has taken would be the next run's.
  while true:
    let fd = posix.accept(SocketHandle(listener), nil, nil)
    if cint(fd) < 0: break
    discard posix.close(fd)
  doAssert lowestFree() == free, "descriptors are left open"

proc working(): bool =
  ## Is the application or the loop to go on by itself?
  let core = addr theLoop.core
  seconds > 0 or toDo.len > 0 or theLoop.turns.len > 0 or core.resumes.len > 0 or core.unheld.len > 0 or
    core.wsDue.len > 0 or core.nextPass.len > 0 or core.isSlow or pool.tasks.len > 0

proc smallBuffers() =
  ## For the connections there are now: the server soon cannot write on.
  for c in theLoop.core.conns.slots:
    if c.state != csFree:
      var size = cint(4096)
      discard setsockopt(SocketHandle(c.fd), SOL_SOCKET, SO_SNDBUF, addr size,
                         SockLen(sizeof(size)))
