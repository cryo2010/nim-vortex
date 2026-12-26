## The worker pool's lifecycle and gauges (#430): `onWorkerStart` and
## `onWorkerStop` run once per worker, on the worker's own thread, around every
## `blocking:` body; a start hook that raises fails the start; and
## `workerStats` counts busy workers, waiting bodies and refused ones.

import std/[unittest, net, os, strutils, atomics, httpcore]
import vortex/[settings, request, server]
import ./helper
import ./drainhelper

const maxWorkers = 8
var
  resource {.threadvar.}: int           # what a start hook "opens", 0 = none
  starts, stops, live: Atomic[int]
  startedBy, stoppedBy: array[maxWorkers, Atomic[int]]   # thread ids
  badWorker: Atomic[int]                # the start hook of this one raises
  liveAtLastBody: Atomic[int]
  entered: Atomic[int]
  gate: Atomic[bool]

proc reset() =
  for a in [addr starts, addr stops, addr live, addr entered,
            addr liveAtLastBody]: a[].store(0)
  for i in 0 ..< maxWorkers:
    startedBy[i].store(0)
    stoppedBy[i].store(0)
  badWorker.store(-1)
  gate.store(false)

proc open(worker: int) {.gcsafe.} =
  if worker == badWorker.load: raise newException(IOError, "no database")
  sleep(50)                             # start() must wait for this
  resource = worker + 100
  startedBy[worker].store(getThreadId())
  discard starts.fetchAdd(1)
  discard live.fetchAdd(1)

proc close(worker: int) {.gcsafe.} =
  doAssert resource == worker + 100
  resource = 0
  stoppedBy[worker].store(getThreadId())
  discard stops.fetchAdd(1)
  discard live.fetchSub(1)
  raise newException(IOError, "logged, and no more")

proc `$`(w: WorkerStats): string =
  $w.workers & " " & $w.busy & " " & $w.queued & " " & $w.shed

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/use":
    req.blocking: res.send(Http200, $resource)
  of "/hold":
    req.blocking:
      discard entered.fetchAdd(1)
      while not gate.load: sleep(2)
      liveAtLastBody.store(live.load)
      res.send(Http200, "held " & $resource & " | " & $req.workerStats)
  of "/stats": res.send(Http200, $req.workerStats)
  else: res.send(Http404)

proc get(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

proc config(workers: int, maxQueue = 0): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = workers,
    maxBlockingQueue = maxQueue, onWorkerStart = open, onWorkerStop = close)

suite "worker lifecycle hooks (#430)":
  test "each worker runs them once, on its own thread, around every body":
    reset()
    let srv = newVortex(RequestHandler(handler), config(3)).start(0)
    check starts.load == 3                      # before start() returned
    var ids: seq[int]
    for i in 0 ..< 3:
      check startedBy[i].load notin ids & @[0, getThreadId()]
      ids.add startedBy[i].load
    for i in 0 ..< 6:
      let r = rawExchange(srv.port, get("/use"))
      check r[^3 .. ^1] in ["100", "101", "102"]
    # A body still running at the drain ends before any hook closes anything.
    let s = connectTimeout(srv.port, 10_000)
    s.send(get("/hold"))
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    sleep(200)
    check stops.load == 0
    gate.store(true)
    check "held 10" in s.recvUntilClose(5000)
    s.close()
    discard k.finishClose()
    check liveAtLastBody.load == 3
    check stops.load == 3
    for i in 0 ..< 3: check stoppedBy[i].load == startedBy[i].load

  test "a start hook that raises fails the start, and takes the others back":
    reset()
    badWorker.store(1)
    let srv = newVortex(RequestHandler(handler), config(4))
    try:
      srv.start(0)
      check false
    except CatchableError as e:
      check e.msg == "onWorkerStart raised IOError: no database"
    check starts.load == 3
    check stops.load == 3
    check stoppedBy[1].load == 0                # it had nothing to close
    badWorker.store(-1)
    srv.start(0)                                # and it can be tried again
    check "200" in rawExchange(srv.port, get("/use"))
    srv.close()
    check live.load == 0

  test "without hooks nothing changes":
    reset()
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1, workerThreads = 2)).start(0)
    check rawExchange(srv.port, get("/use"))[^1] == '0'
    srv.close()

suite "worker gauges (#430)":
  test "busy, queued and shed, from the owner, the loop and a worker":
    reset()
    let srv = newVortex(RequestHandler(handler),
                        initVortexConfig(numThreads = 1, workerThreads = 2,
                                         maxBlockingQueue = 3))
    check $srv.workerStats == "0 0 0 0"
    srv.start(0)
    check $srv.workerStats == "2 0 0 0"
    var held: seq[Socket]
    for i in 0 ..< 2:
      held.add connectTimeout(srv.port, 10_000)
      held[^1].send(get("/hold"))
    check until(proc(): bool = entered.load == 2)
    for i in 0 ..< 3:
      held.add connectTimeout(srv.port, 10_000)
      held[^1].send(get("/hold"))
    check until(proc(): bool = srv.workerStats.queued == 3)
    check "503" in rawExchange(srv.port, get("/hold"))
    check "503" in rawExchange(srv.port, get("/hold"))
    check $srv.workerStats == "2 2 3 2"
    check rawExchange(srv.port, get("/stats")).endsWith("2 2 3 2")
    gate.store(true)
    for s in held:
      check " | 2 " in s.recvUntilClose(5000)   # as read on the worker
      s.close()
    check until(proc(): bool = $srv.workerStats == "2 0 0 2")
    srv.close()
    check $srv.workerStats == "0 0 0 2"
