## Worker pool for `blocking:` handler code. A plain mutex+condvar task
## queue: blocking work is milliseconds-scale, so queue overhead is noise
## here; the zero-overhead requirement applies to the event-loop fast
## path, which never touches this module.
##
## Tasks are plain-data structs (proc pointer + request handle words):
## nothing garbage-collected crosses threads. Closures must not be used
## here: ORC's cycle-collector registry is thread-local, so destroying a
## closure on a foreign thread corrupts it.

import std/[locks, deques, httpcore, atomics]
import ./lifecycle
import ./filesource
import ./connection, ./settings, ./startgate, ./sharedrefs
from ./oplog import opLog

type
  ReqSnapshot* = object
    ## A plain-data copy of a request, captured on the loop thread at
    ## dispatch and carried into a `blocking:` worker task (IMP2, closing C3).
    ## Every field is a value type -- no GC refs -- so it crosses to the worker
    ## by move, and the worker reads it instead of live loop memory (which would
    ## race the loop's non-atomic ORC refcounts on H2Conn/H3Conn). `present`
    ## marks a task that actually carries one (HTTP blocking bodies do; the
    ## WebSocket/file trampolines don't).
    present*: bool
    httpMethod*: HttpMethod
    target*: string                    ## raw request-target (path + query)
    headers*: seq[(string, string)]    ## all request headers, pseudo-headers kept
    trailers*: seq[(string, string)]   ## request trailers (fields after the body)
    respHeaders*: seq[(string, string)] ## res.headers as of the dispatch: what
                                       ## a worker's send is merged with
    body*: string
    params*: seq[(string, string)]     ## route params captured by the router
    remoteAddr*: string
    secure*: bool
    clientCertDer*: string             ## mTLS client certificate ("" if none),
                                       ## parsed only if the body asks for it
    bodyComplete*: bool                ## req.bodyComplete at dispatch (#434)
    route*: string                     ## for config.onError, and empty without a
    protocol*: HttpProtocol            ## hook: the matched route pattern

  WorkerTask* = object
    ## `fn` is a trampoline (see request.dispatchBlocking) that rebuilds
    ## the Request/WebSocket from the handle words and runs the user's body.
    fn*: proc (user, core: pointer, fd: int32, gen: uint32, stream: uint32,
               serial: uint32, data: string) {.nimcall, gcsafe.}
    user*: pointer            ## the user body proc pointer
    core*: pointer            ## ptr LoopCore
    fd*: int32
    gen*: uint32
    stream*: uint32           ## HTTP/2 stream id, 0 for HTTP/1
    serial*: uint32           ## HTTP/1 request serial of the dispatching handle
                              ## (Connection.reqSerial; 0 for h2/h3/ws), so the
                              ## worker's Response stamps it on its outbox
                              ## messages (#407)
    data*: string             ## moved-in payload (a WebSocket message); "" for HTTP
    snap*: ReqSnapshot        ## request snapshot for an HTTP blocking body
    file*: FileSource         ## the file a sendFile chunk read continues

  # Set by the worker loop to the running task's snapshot, so a blocking
  # trampoline can point its Request at it without changing the trampoline ABI.
  # nil on the loop thread (the inline no-pool path reads live memory instead).

  WorkerPool* = object
    lock: Lock
    cond: Cond
    tasks: Deque[WorkerTask]
    stopping: bool
    maxQueue: int                 ## reject enqueue past this many waiting tasks
                                  ## (0 = unbounded); the load-shedding cap
    running: seq[pointer]         ## the LoopCore of each running task, nil in a
                                  ## free slot (one slot per worker). With the
                                  ## queue it answers tasksFor (#435)
    live: Atomic[int]             ## worker threads that have not exited yet, so a
                                  ## timed shutdown can tell a stuck one
    shared: ptr ServerShared      ## the gauges (WorkerStats), written under `lock`
    onStart, onStop: WorkerHook
    gate: ptr StartGate           ## start's wait for onStart; nil without one
    threads: seq[Thread[WorkerArg]]

  WorkerArg = tuple[pool: ptr WorkerPool, worker: int]

var workerSnapshot* {.threadvar.}: ptr ReqSnapshot
  ## The current task's snapshot on a worker thread (see ReqSnapshot).
var workerFile* {.threadvar.}: ptr FileSource
  ## The current task's file, likewise.
var workerOf* {.threadvar.}: ptr ServerShared
  ## On a worker thread, the server whose worker it is.

proc serveTasks(pool: ptr WorkerPool) =
  var slot = -1                  # this worker's entry in pool.running
  while true:
    acquire pool.lock
    if slot >= 0:
      # Only now, with the previous task's body, trampoline and destructors
      # behind it, does this thread hold nothing of the task's loop: from here
      # that loop may exit (see tasksFor).
      pool.running[slot] = nil
      slot = -1
      discard pool.shared.busy.fetchSub(1, moRelaxed)
    while pool.tasks.len == 0 and not pool.stopping:
      wait(pool.cond, pool.lock)
    if pool.tasks.len == 0:
      release pool.lock
      break                        # stopping and drained
    var task = pool.tasks.popFirst()
    slot = pool.running.find(nil)     # never -1: one slot per worker
    pool.running[slot] = task.core
    discard pool.shared.busy.fetchAdd(1, moRelaxed)
    pool.shared.queued.store(pool.tasks.len, moRelaxed)
    release pool.lock
    workerSnapshot = addr task.snap   # the trampoline reads this (nil off-pool)
    workerFile = addr task.file
    {.gcsafe.}:
      try:
        task.fn(task.user, task.core, task.fd, task.gen, task.stream,
                task.serial, move task.data)
      except Exception:
        # Catch Defect too (where catchable, i.e. not --panics:on): a bug in a
        # user blocking body must not take down the worker thread and the whole
        # server. The trampoline already responded and released the pin.
        discard
    workerSnapshot = nil            # don't dangle at a freed task between runs
    workerFile = nil

proc workerThread(arg: WorkerArg) {.thread.} =
  let pool = arg.pool
  workerOf = pool.shared
  guardThread()
  var err = ""
  if pool.onStart != nil:
    try: pool.onStart(arg.worker)
    except Exception as e: err = hookError("onWorkerStart", e)
  if pool.gate != nil: pool.gate.arrive(err)
  if err.len == 0:
    pool.serveTasks()
    if pool.onStop != nil:
      try: pool.onStop(arg.worker)
      except Exception as e: opLog(hookError("onWorkerStop", e))
  # The same rule as runLoopThread's post-run collection: under ORC a cyclic
  # object decref'd on this thread (a task's closure, the result box the
  # blocking trampoline hands back) is only queued in this thread's cycle-root
  # buffer, and a thread that exits with it still queued leaks the buffer
  # (20 KB per worker in the adapter suite's leak report, #422) and leaves the
  # process-exit collection a gone thread's buffer to walk. Collect it here, on
  # the owning thread, while it still exists.
  unguardThread()
  # Exited cleanly: mark this worker no longer alive so a timed shutdown knows.
  # A worker still running a never-returning body never reaches here -- which is
  # exactly what lets the timed shutdown detect it and detach instead of hang.
  discard pool.live.fetchSub(1, moAcquireRelease)

proc start*(pool: ptr WorkerPool, n: int, maxQueue: int,
            shared: ptr ServerShared, onStart, onStop: WorkerHook) =
  ## Raises, with some of the workers running, if one of them could not be created
  ## or its onStart raised; the caller then calls `shutdown`.
  initLock pool.lock
  initCond pool.cond
  pool.tasks = initDeque[WorkerTask]()
  pool.stopping = false
  pool.maxQueue = maxQueue
  pool.shared = shared
  pool.onStart = onStart
  pool.onStop = onStop
  if onStart != nil: pool.gate = newStartGate(n)
  pool.running = newSeq[pointer](n)
  pool.live.store(n)
  pool.threads = newSeq[Thread[WorkerArg]](n)
  for i in 0 ..< n:
    try:
      createThread(pool.threads[i], workerThread, (pool, i))
    except CatchableError:
      # Keep only the workers that exist, so the caller's unwind (shutdown)
      # joins those and never a Thread that was not created.
      pool.threads.setLen(i)
      discard pool.live.fetchSub(n - i, moAcquireRelease)
      raise
  shared.workers.store(n, moRelaxed)
  if pool.gate != nil:
    let err = pool.gate.await()
    if err.len > 0: raise newException(CatchableError, err)

proc enqueue*(pool: ptr WorkerPool, task: WorkerTask) =
  acquire pool.lock
  pool.tasks.addLast task
  pool.shared.queued.store(pool.tasks.len, moRelaxed)
  # Signal while holding the lock: queue overhead is noise here (blocking work
  # is ms-scale) and it keeps the condvar wakeup race-clean for helgrind.
  signal pool.cond
  release pool.lock

proc tryEnqueue*(pool: ptr WorkerPool, task: sink WorkerTask,
                 newWork = true): bool =
  ## Enqueue unless the pool is closing or its backlog of not-yet-started tasks
  ## is at the configured cap (load shedding): when every worker is busy and the
  ## queue has backed up to maxQueue, reject so the caller can fail fast (503)
  ## instead of queuing unboundedly behind slow/stuck work. Returns false when
  ## rejected. maxQueue = 0 never rejects (unbounded, the default).
  ##
  ## The cap is for `newWork`. A task that goes on with a response whose head is out
  ## has no 503 to fall back on, so it is queued regardless (#461).
  acquire pool.lock
  if pool.stopping or
      (newWork and pool.maxQueue > 0 and pool.tasks.len >= pool.maxQueue):
    if not pool.stopping: discard pool.shared.shed.fetchAdd(1, moRelaxed)
    release pool.lock
    return false
  pool.tasks.addLast task
  pool.shared.queued.store(pool.tasks.len, moRelaxed)
  signal pool.cond
  release pool.lock
  true

proc tasksFor*(pool: ptr WorkerPool, core: pointer): int =
  ## Tasks queued or running for the loop that owns `core`. A pin does not cover
  ## all of a task: a sync body releases it with its first send and may run on
  ## (or stream) after that, and an h2/h3 `ws.blocking` holds only its stream's.
  ## Every task pushes to its loop's outbox through `core`, and a loop that has
  ## exited drops what arrives there, so a draining loop waits for this to be 0
  ## (#435). Takes the lock and scans the queue: for a draining loop, not for the
  ## request path.
  acquire pool.lock
  for c in pool.running:
    if c == core: inc result
  for t in pool.tasks:
    if t.core == core: inc result
  release pool.lock

proc busyWorkers*(pool: ptr WorkerPool): int =
  ## Workers inside a task right now.
  acquire pool.lock
  for c in pool.running:
    if c != nil: inc result
  release pool.lock

proc liveWorkers*(pool: ptr WorkerPool): int =
  ## Worker threads that have not exited yet.
  pool.live.load(moAcquire)

proc signalStop*(pool: ptr WorkerPool) =
  ## Ask workers to finish the queue and exit, WITHOUT joining. Idle workers wake
  ## and drain; a worker inside a never-returning body stays running. Lets a
  ## timed shutdown wake the pool, then decide (join vs detach) via
  ## `liveWorkers`. From here tryEnqueue refuses everything, so a graceful
  ## shutdown calls it only once every loop has exited (#435).
  acquire pool.lock
  pool.stopping = true
  broadcast pool.cond          # under the lock (see enqueue)
  release pool.lock

proc shutdown*(pool: ptr WorkerPool) =
  ## Finish queued tasks, then stop and join the workers. Only safe to call once
  ## every worker has actually exited (see server.waitFor's timed wait); a worker
  ## stuck in a never-returning body would make joinThread block forever.
  pool.signalStop()
  for t in pool.threads.mitems:
    joinThread t
  # The pool is a manually-managed `ptr WorkerPool` (createShared), so
  # deallocShared frees only the struct, not these seq/deque payloads. Free
  # them here (setLen(0) would keep the buffer), or they leak per pool -- one
  # leak per served-then-closed server instance.
  reset(pool.threads)
  reset(pool.tasks)
  reset(pool.running)
  pool.shared.workers.store(0, moRelaxed)
  if pool.gate != nil:
    freeStartGate pool.gate
    pool.gate = nil
  deinitLock pool.lock
  deinitCond pool.cond
