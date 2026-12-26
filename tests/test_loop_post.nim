## Running work on an event loop (#431): `post` from any thread, `onLoopStart`,
## `onLoopDrain` and `onLoopStop`, loop ids, and what a post to a loop that is
## stopping, has stopped or has died does. The async adapters' half is in
## test_adapter_loops.nim. Also run under TSan by `nimble testrace`.

import std/[unittest, net, os, strutils, sequtils, atomics, httpcore, monotimes,
            locks]
from std/posix import RLimit, RLIMIT_NOFILE, F_GETFD, getrlimit, setrlimit, fcntl
from std/times import inMilliseconds
import vortex/[settings, request, server, lifecycle]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client

const maxLoops = 4
type
  Note = object
    text: string
    parts: seq[int]
  Tree = ref object
    left, right: Tree
    name: string

var
  mine {.threadvar.}: int              # set by onLoopStart: id + 100
  posted {.threadvar.}: seq[string]    # what this loop's tasks were given
  starts, drains, stops, ran, wrongLoop, early, raised: Atomic[int]
  threadOf: array[maxLoops, Atomic[int]]
  badLoop: Atomic[int]
  drainState: Atomic[int]              # what onLoopDrain found
  gate: Atomic[bool]
  entered: Atomic[int]
  serverPort: Atomic[int]
  logLock: Lock
  logged {.guard: logLock.}: seq[string]   # see event
initLock logLock

proc event(s: string) {.gcsafe.} =
  {.gcsafe.}:
    withLock logLock: logged.add s

proc events(): seq[string] =
  withLock logLock: result = logged

proc reset() =
  for a in [addr starts, addr drains, addr stops, addr ran, addr wrongLoop,
            addr early, addr raised, addr drainState, addr entered]: a[].store(0)
  badLoop.store(-1)
  gate.store(false)
  withLock logLock: logged.setLen(0)

proc onStart(loop: LoopHandle) {.gcsafe.} =
  if loop.id == badLoop.load: raise newException(IOError, "no broker")
  doAssert loop == currentLoop()
  sleep(50)                            # start() must wait for this
  mine = loop.id + 100
  threadOf[loop.id].store(getThreadId())
  discard starts.fetchAdd(1)
  # Its own first task, which must not run inside the call.
  doAssert loop.post(loop.id, proc (id: int) {.nimcall, gcsafe.} =
    if mine != id + 100: discard wrongLoop.fetchAdd(1))

proc onDrain(loop: LoopHandle) {.gcsafe.} =
  discard drains.fetchAdd(1)
  if loop.isDraining: discard drainState.fetchAdd(1)
  try: connectTimeout(Port(serverPort.load), 1000).close()
  except OSError: discard drainState.fetchAdd(100)      # refused: closed already

proc onStop(loop: LoopHandle) {.gcsafe.} =
  if mine != loop.id + 100: discard wrongLoop.fetchAdd(1)
  if loop.post(proc () {.nimcall, gcsafe.} = discard raised.fetchAdd(1)):
    discard early.fetchAdd(1)                            # too late for that
  discard stops.fetchAdd(1)
  raise newException(IOError, "logged, and no more")

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/id": res.send(Http200, $req.loop.id & " " & $currentLoop().id)
  of "/posted": res.send(Http200, posted.join(","))
  of "/worker":
    req.blocking:
      # Off the loop: no current one, but the request knows its own.
      let none = currentLoop().isNil and currentLoop().id == -1
      let ok = req.loop.post((req.loop.id, "from a worker"),
        proc (a: (int, string)) {.nimcall, gcsafe.} =
          if mine != a[0] + 100: discard wrongLoop.fetchAdd(1)
          posted.add a[1])
      res.send(Http200, $none & " " & $ok)
  of "/hold":
    req.blocking:
      discard entered.fetchAdd(1)
      while not gate.load: sleep(2)
      res.send(Http200, "held")
  else: res.send(Http200, "ok")

proc get(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

proc body(r: string): string =
  let at = r.find("\r\n\r\n")
  if at < 0: "" else: r[at + 4 .. ^1]

proc capturing(loop: LoopHandle): bool =
  ## Does a task that captures a local compile? It must not.
  var n = 0
  inc n
  compiles(loop.post(proc () = inc n))

proc config(loops: int, grace = 20): VortexConfig =
  initVortexConfig(numThreads = loops, workerThreads = 2, shutdownGrace = grace,
    onLoopStart = onStart, onLoopDrain = onDrain, onLoopStop = onStop)

proc begin(loops: int): Vortex =
  result = newVortex(RequestHandler(handler), config(loops)).start(0)
  serverPort.store(int(result.port))

proc count(id: int) {.gcsafe.} =
  if mine != id + 100: discard wrongLoop.fetchAdd(1)
  discard ran.fetchAdd(1)

suite "loop hooks and post (#431)":
  test "each loop runs the hooks on its thread, and the tasks posted to it":
    reset()
    let srv = begin(3)
    check starts.load == 3                       # before start() returned
    let loops = srv.loops
    check loops.len == 3
    for i, loop in loops:
      check loop.id == i
      check threadOf[i].load notin [0, getThreadId()]
      for j in 0 ..< i: check threadOf[i].load != threadOf[j].load
      check loop.post(i, count)
    check until(proc(): bool = ran.load == 3)
    for i in 0 ..< 9:
      let r = rawExchange(srv.port, get("/id")).body.split(' ')
      check r[0] == r[1]
      check parseInt(r[0]) in 0 .. 2
    check currentLoop().isNil
    srv.close()
    check drains.load == 3
    check drainState.load mod 100 == 3           # draining
    check stops.load == 3
    check early.load == 0
    check raised.load == 0

  test "a loop no longer listens when onLoopDrain runs":
    reset()
    begin(1).close()       # one loop: on Linux others may still hold the port
    check drainState.load == 1 + 100
    check wrongLoop.load == 0

  test "tasks keep the order of one thread's posts and own their data":
    reset()
    let srv = begin(1)
    let loop = srv.loops[0]
    for i in 0 ..< 50:
      var note = Note(text: "n" & $i, parts: @[i])
      check loop.post(note, proc (n: Note) {.nimcall, gcsafe.} =
        posted.add n.text & ":" & $n.parts[0])
      note.text[0] = 'X'                         # the task has a copy
      note.parts[0] = -1
    check rawExchange(srv.port, get("/worker")).body == "true true"
    var want: seq[string]
    for i in 0 ..< 50: want.add "n" & $i & ":" & $i
    check rawExchange(srv.port, get("/posted")).body ==
      want.join(",") & ",from a worker"
    srv.close()

  test "a post from the loop itself does not run inside the call":
    reset()
    let srv = begin(1)
    check srv.loops[0].post(proc () {.nimcall, gcsafe.} =
      let n = posted.len
      discard currentLoop().post(proc () {.nimcall, gcsafe.} =
        posted.add "inner")
      if posted.len != n: discard early.fetchAdd(1)
      posted.add "outer")
    check until(proc(): bool =
      rawExchange(srv.port, get("/posted")).body == "outer,inner")
    check early.load == 0
    srv.close()

  test "an idle loop runs a task at once":
    reset()
    let srv = begin(1)
    sleep(300)
    let t0 = getMonoTime()
    for i in 1 .. 20:
      check srv.loops[0].post(0, count)
      check until(proc(): bool = ran.load == i)
    check (getMonoTime() - t0).inMilliseconds < 1000     # not 20 idle waits
    srv.close()

  test "a task that raises is logged, and the loop goes on":
    reset()
    let srv = begin(1)
    let loop = srv.loops[0]
    check loop.post("broken", proc (s: string) {.nimcall, gcsafe.} =
      raise newException(ValueError, s))
    check loop.post(proc () {.nimcall, gcsafe.} =
      var a: seq[int]
      let i = a.len
      discard a[i])                              # a Defect
    check loop.post(0, count)
    check until(proc(): bool = ran.load == 1)
    check rawExchange(srv.port, get("/id")).body == "0 0"
    srv.close()

  test "a start hook that raises fails the start, and takes the others back":
    reset()
    badLoop.store(1)
    let srv = newVortex(RequestHandler(handler), config(3))
    try:
      srv.start(0)
      check false
    except CatchableError as e:
      check e.msg == "onLoopStart raised IOError: no broker"
    check starts.load == 2
    check stops.load == 2
    badLoop.store(-1)
    srv.start(0)                                 # and it can be tried again
    check rawExchange(srv.port, get("/")).body == "ok"
    srv.close()
    check stops.load == 5

  test "a start that fails after a stop was requested does not wait for drainDelay":
    # A SIGTERM during the start asks for the stop in the same way.
    var cfg = initVortexConfig(numThreads = 2, drainDelay = 20)
    cfg.onLoopStart = proc (loop: LoopHandle) {.nimcall, gcsafe.} =
      if loop.id == 1:
        sleep(200)                               # the other loop runs by now
        requestShutdown()
        raise newException(IOError, "no broker")
    let t0 = getMonoTime()
    expect CatchableError: newVortex(RequestHandler(handler), cfg).start(0)
    check (getMonoTime() - t0).inMilliseconds < 10_000

  test "a ref crosses only when isolated, a handle as it is":
    reset()
    let srv = begin(1)
    let loop = srv.loops[0]
    check loop.post(isolate(Tree(name: "t", left: Tree(name: "l"))),
      proc (t: Tree) {.nimcall, gcsafe.} = posted.add t.name & t.left.name)
    check loop.post(loop, proc (l: LoopHandle) {.nimcall, gcsafe.} =
      posted.add $l.id)
    check rawExchange(srv.port, get("/posted")).body == "tl,0"
    check not capturing(loop)
    let tree = Tree()
    var n = 0
    check not compiles(loop.post(tree, proc (t: Tree) {.nimcall, gcsafe.} = discard))
    check not compiles(loop.post(@[tree], proc (t: seq[Tree]) {.nimcall, gcsafe.} = discard))
    check not compiles(loop.post(addr n, proc (t: ptr int) {.nimcall, gcsafe.} = discard))
    check compiles(loop.post(WebSocket(), proc (w: WebSocket) {.nimcall, gcsafe.} = discard))
    check compiles(loop.post(Response(), proc (w: Response) {.nimcall, gcsafe.} = discard))
    check compiles(loop.post(SseStream(), proc (w: SseStream) {.nimcall, gcsafe.} = discard))
    srv.close()

suite "posts to a loop that is stopping (#431)":
  test "it takes them while it drains, and refuses for good once it has ended":
    reset()
    let srv = begin(1)
    let loop = srv.loops[0]
    let s = connectTimeout(srv.port, 10_000)
    s.send(get("/hold"))
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    check until(proc(): bool = drains.load == 1)
    check loop.isDraining
    check loop.post(0, count)
    check until(proc(): bool = ran.load == 1)
    gate.store(true)
    check "held" in s.recvUntilClose(5000)
    s.close()
    discard k.finishClose()
    check not loop.post(0, count)
    check not srv.loops[0].post(0, count)
    check loop.id == 0
    check loop.isDraining
    check ran.load == 1
    check not LoopHandle().post(0, count)

  type Poster = tuple[loops: array[2, LoopHandle], accepted: ptr Atomic[int]]
  proc hammer(p: Poster) {.thread.} =
    ## Posts until both loops refuse, and counts what they took.
    var open = [true, true]
    var i = 0
    while open[0] or open[1]:
      inc i
      let n = i mod 2
      if not open[n]: continue
      if p.loops[n].post((n, "payload " & $i),
          proc (a: (int, string)) {.nimcall, gcsafe.} =
            if not a[1].startsWith("payload "): discard wrongLoop.fetchAdd(1)
            count(a[0])):
        discard p.accepted[].fetchAdd(1)
      else: open[n] = false
      if i mod 64 == 0: sleep(1)

  test "every task a closing server accepted ran, exactly once":
    for round in 0 ..< 5:
      reset()
      let srv = begin(2)
      var accepted: Atomic[int]
      var threads: array[4, Thread[Poster]]
      for t in threads.mitems:
        createThread(t, hammer, ([srv.loops[0], srv.loops[1]], addr accepted))
      sleep(100)
      srv.close()
      for t in threads.mitems: joinThread t
      check accepted.load > 100
      check ran.load == accepted.load
      check wrongLoop.load == 0
      check stops.load == 2

  test "a loop that dies runs what it had accepted and its stop hook":
    reset()
    let srv = begin(1)
    let loop = srv.loops[0]
    check loop.post(loop, proc (l: LoopHandle) {.nimcall, gcsafe.} =
      # Nothing of the public API ends a loop thread, so break it from inside.
      l.core.hooks.pumpHook = proc (): int {.nimcall, gcsafe.} =
        discard currentLoop().post(0, count)
        raise newException(ValueError, "pump failed"))
    check until(proc(): bool = stops.load == 1)
    check ran.load == 1
    check until(proc(): bool = not loop.post(0, count))
    srv.close()
    check ran.load == 1

  test "a loop that dies reports its requests before its stop hook runs":
    reset()
    var cfg = initVortexConfig(numThreads = 1, workerThreads = 1, shutdownGrace = 3)
    cfg.onLoopStop = proc (loop: LoopHandle) {.nimcall, gcsafe.} = event "stop"
    cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
      event "complete " & $info.outcome
    let srv = newVortex(RequestHandler(proc (req: Request, res: Response) {.gcsafe.} =
      req.onDisconnect(proc (req: Request) {.gcsafe.} = event "gone")
      discard entered.fetchAdd(1)), cfg).start(0)     # and never answers
    let s = connectTimeout(srv.port, 5000)
    s.send(get("/"))
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, {":method": "GET", ":scheme": "http", ":authority": "x",
                     ":path": "/"})
    c.sendRaw(f)
    check until(proc(): bool = entered.load == 2)
    check srv.loops[0].post(proc () {.nimcall, gcsafe.} =
      currentLoop().core.hooks.pumpHook = proc (): int {.nimcall, gcsafe.} =
        discard currentLoop().post(proc () {.nimcall, gcsafe.} = event "task")
        raise newException(ValueError, "pump failed"))
    check until(proc(): bool = "stop" in events())
    srv.close()
    s.close()
    c.close()
    check events().len == 6
    check events()[^1] == "stop"
    check events().count("gone") == 2
    check events().count("complete " & $RequestOutcome.Aborted) == 2
    check events().count("task") == 1

  test "what a failing start hook had posted runs, exactly once":
    reset()
    let cfg = initVortexConfig(numThreads = 1, onLoopStart = proc (loop: LoopHandle)
        {.nimcall, gcsafe.} =
      if loop.post(proc () {.nimcall, gcsafe.} = discard ran.fetchAdd(1)):
        discard entered.fetchAdd(1)
      raise newException(IOError, "no broker"))
    expect CatchableError: newVortex(RequestHandler(handler), cfg).start(0)
    check entered.load == 1
    check ran.load == 1

  test "a loop that could not be created refuses":
    # Few enough descriptors for the start to work and a loop's own to fail.
    var saved: RLimit
    doAssert getrlimit(RLIMIT_NOFILE, saved) == 0
    var top = 0
    for fd in 0 .. 1000:
      if fcntl(cint(fd), F_GETFD) >= 0: top = fd
    var lost = 0
    for room in 1 .. 24:
      reset()
      var lim = saved
      lim.rlim_cur = top + 1 + room
      let v = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1,
        workerThreads = 1, shutdownGrace = 1))
      doAssert setrlimit(RLIMIT_NOFILE, lim) == 0
      let up = try: (v.start(0); true)
               except CatchableError: false
      var accepted = 0
      if up:
        for i in 0 ..< 200:
          for loop in v.loops:
            if loop.post(proc () {.nimcall, gcsafe.} = discard ran.fetchAdd(1)):
              inc accepted
            else: inc lost
      doAssert setrlimit(RLIMIT_NOFILE, saved) == 0
      if up: v.close()
      check ran.load == accepted
    check lost > 0                          # there was such a loop
