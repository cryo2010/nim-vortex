## Application closures that make closures (#489). A handler that captures a value
## and makes a closure for each request copies a reference to one environment on
## every loop thread, and ORC does not count atomically: the environment was freed
## in use, within seconds of ordinary load. Also run under TSan by `nimble testrace`.
##
## `Canary` tells of its end, so a test need not wait for a crash.

import std/[unittest, net, atomics, httpcore]
import vortex
import ./helper

when defined(gcOrc):
  import vortex/sharedrefs
  import system {.all.}
  import std/importutils
  privateAccess(RefHeader)
  privateAccess(CellSeq)
  privateAccess(TNimTypeV2)

type Canary = object
  alive: ptr Atomic[int]

proc `=destroy`(c: Canary) =
  if c.alive != nil: c.alive[].atomicDec

proc `=copy`(a: var Canary, b: Canary) {.error.}

proc canary(alive: var Atomic[int]): Canary =
  alive.atomicInc
  Canary(alive: addr alive)

proc use(c: Canary): int {.inline.} = ord(c.alive != nil)

# Under a sanitizer everything takes some ten times as long.
const
  loops = 8
  rounds = when defined(useMalloc): 2_000 else: 200_000
    ## closures per request
  requests = 3

var
  alive, inHook, wrong, crashed: Atomic[int]
  sum {.threadvar.}: int
  held {.threadvar.}: array[16, proc () {.gcsafe.}]

type Make = proc (i: int): proc () {.gcsafe.}

var makers: array[2, tuple[prc, env: pointer]]
  ## The `make` of `noisy` and that of `hook`, not counted as references.

proc busy(make: Make) =
  ## What `rounds` requests do that keep a callback each: make it, let it wait next
  ## to others and drop it. Each closure of `make` refers to the environment that
  ## `make` itself has, the shared one.
  for i in 0 ..< rounds:
    held[i and 15] = make(i)
    if (i and 15) == 7: held[3]()
  for c in held.mitems: c = nil

proc noisy(alive: var Atomic[int]): Middleware =
  ## The shape README.md teaches, around a captured value.
  let c = canary(alive)
  proc make(i: int): proc () {.gcsafe.} =
    result = proc () {.gcsafe.} = sum += c.use + i
  makers[0] = (rawProc(make), rawEnv(make))
  result = proc (next: RequestHandler): RequestHandler =
    let inner = next
    proc (req: Request, res: Response) =
      req.onDisconnect(proc (req: Request) {.gcsafe.} = sum += c.use)
      {.gcsafe.}: busy(make)
      inner(req, res)

proc hook(alive: var Atomic[int]): CompleteHook =
  let c = canary(alive)
  proc make(i: int): proc () {.gcsafe.} =
    result = proc () {.gcsafe.} = sum += c.use + i
  makers[1] = (rawProc(make), rawEnv(make))
  result = proc (info: RequestInfo) {.gcsafe.} =
    {.gcsafe.}: busy(make)

proc hello(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "hello")

proc onLoop() {.nimcall, gcsafe.} =
  ## The same work on a given loop: macOS hands one loop every connection.
  {.gcsafe.}:
    for m in makers.mitems:
      if m.prc == nil: continue
      let make {.cursor.} = cast[ptr Make](addr m)[]
      busy(make)

proc client(port: Port) {.thread.} =
  {.gcsafe.}:
    for i in 1 .. requests:
      try:
        let s = connectTimeout(port, 60_000)      # a new one: any of the loops
        s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        if s.readHttpResponse(60_000).body != "hello": wrong.atomicInc
        s.close()
      except CatchableError: wrong.atomicInc

proc load(srv: Vortex) =
  var threads: array[2 * loops, Thread[Port]]
  for i in 1 .. 20:
    for loop in srv.loops: loop.post(onLoop)
  for t in threads.mitems: createThread(t, client, srv.port)
  joinThreads threads

proc build(): Router =
  result = newVortex()
  result.use(noisy(alive))
  result.get("/", hello)

proc start(app: Router): Vortex =
  app.start(0, "127.0.0.1", initVortexConfig(numThreads = loops,
                                                 onComplete = hook(inHook)))

proc tick(ticks: ptr Atomic[int]): RequestHandler =
  result = proc (req: Request, res: Response) {.gcsafe.} =
    ticks[].atomicInc
    res.send(Http200, "hello")

suite "closures shared by the loop threads":
  setup:
    for n in [addr alive, addr inHook, addr wrong]: n[].store(0)
    reset makers

  test "what a middleware and a hook capture lives while closures over it come and go":
    let srv = start(build())
    load(srv)
    check wrong.load == 0
    when defined(gcOrc):
      # Whatever became of the count, it is nowhere near zero.
      for m in makers: check head(m.env).rc shr rcShift > 1 shl 56
    check alive.load == 1
    check inHook.load == 1
    srv.close()
    check alive.load == 1            # `srv` still has the handler
    check inHook.load == 1

  test "it is freed with the server, however many start and close":
    proc once() =
      let app = build()              # the program's own hold on it is no obstacle
      let srv = start(app)
      let s = connectTimeout(srv.port, 60_000)
      s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(60_000).body == "hello"
      s.close()
      srv.close()
      srv.start(0)                   # once more, the same one
      srv.close()
    for i in 1 .. 5: once()
    when not defined(gcRefc):
      GC_fullCollect()
      check alive.load == 0
      # Kept, since the program can read `config`; an atomic count needs no such care.
      check inHook.load == (when defined(gcOrc): 5 else: 0)

  test "it is freed when the server cannot start":
    proc once() =
      let taken = newSocket()
      defer: taken.close()
      taken.bindAddr(Port(0), "127.0.0.1")
      taken.listen()
      expect CatchableError:
        discard build().start(int(taken.getLocalAddr[1]), "127.0.0.1",
                              initVortexConfig(numThreads = 2))
    once()
    GC_fullCollect()
    check alive.load == 0

  test "what the program captured itself stays valid after the server":
    proc once(): proc (): string =
      var log = "a"
      let c = canary(alive)
      let srv = newVortex(proc (req: Request, res: Response) {.gcsafe.} =
        res.send(Http200, log & $c.use)).start(0, "127.0.0.1")
      let s = connectTimeout(srv.port, 10_000)
      s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(10_000).body == "a1"
      s.close()
      result = proc (): string = log & "b"     # made while the server runs
      srv.close()
    let after = once()
    GC_fullCollect()
    check alive.load == 1
    check after() == "ab"

  test "what a second server took from a running one stays when that one closes":
    proc once(): Vortex =
      let app = build()
      app.notFound = noisy(alive)(hello)
      let first = app.start(0, "127.0.0.1", initVortexConfig(numThreads = 2,
        onComplete = hook(inHook)))
      result = newVortex(app.toHandler, first.config)
      let nested = newVortex()
      nested.use("/nested", app)
      first.close()
    let srv = once()
    GC_fullCollect()
    check alive.load == 2
    check inHook.load == 1
    srv.start(0)
    for path in ["/", "/none"]:
      let s = connectTimeout(srv.port, 10_000)
      s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(60_000).body == "hello"
      s.close()
    srv.close()
    check alive.load == 2

  test "one handler in two servers, one of which closes":
    var ticks: Atomic[int]
    let c = tick(addr ticks)
    let guard = noisy(alive)
    let a = newVortex(guard(c), initVortexConfig(numThreads = 2)).start(0, "127.0.0.1")
    let b = newVortex(guard(c), initVortexConfig(numThreads = 2)).start(0, "127.0.0.1")
    a.close()
    load(b)
    b.close()
    check wrong.load == 0
    check ticks.load == 2 * loops * requests
    check alive.load == 1

when defined(gcOrc):
  suite "what sharedrefs.nim relies on in the runtime":
    # If one of these fails with a new Nim, read its lib/system/orc.nim again before
    # anything else: the module is written for how that worked.

    proc factory(c: sink Canary): proc (): proc (): int =
      let kept = c
      result = proc (): proc (): int =
        result = proc (): int = kept.use

    proc cellOf[T: proc](c: T): Cell = head(rawEnv(c))
    proc slot[T: proc](c: var T): ptr pointer =
      addr cast[ptr tuple[prc, env: pointer]](addr c).env

    setup:
      alive.store 0

    test "a shared environment cannot be freed, listed or walked":
      var make = factory(canary(alive))
      let before = cellOf(make).rc
      var refs = share([slot make], [])
      check refs.len == 1
      let cell = cellOf(make)
      check cell.rc shr rcShift > 1 shl 56
      for i in 1 .. 100: cell.rc = cell.rc -% rcIncrement     # lost updates
      GC_runOrc()
      let listed = roots.len
      for i in 1 .. 100: discard make()
      var other = make
      other = nil                            # a decrement that is not the last lists
      check roots.len == listed
      check cast[ptr PNimTypeV2](rawEnv(make))[].traceImpl == nil
      unshare refs
      check cell.rc == before
      check cell.rootIdx == 0
      make = nil
      GC_fullCollect()
      check alive.load == 0

    test "a collection that finds another thread's mark frees nothing in use":
      var make = factory(canary(alive))
      var refs = share([slot make], [])
      let cell = cellOf(make)
      for round in 1 .. 3:                   # each collection must hang the next
        var closures: seq[proc (): int]
        for i in 1 .. 50:
          closures.add make()
          var again = closures[^1]
          again = nil                        # lists it
        check cellOf(closures[0]).rootIdx > 0
        cell.rc = cell.rc and not colorMask or colGray
        GC_runOrc()
        for c in closures:
          check rawEnv(c) != nil
          check c() == 1
      unshare refs
      make = nil
      GC_fullCollect()
      check alive.load == 0

    test "the end of a thread leaves nothing listed":
      proc body(n: int) {.thread.} =
        guardThread()
        GC_runOrc()
        if roots.len == 0: crashed.atomicInc
        unguardThread()
        if roots.len != 0 or roots.d != nil: crashed.atomicInc
      # Not Thread[void]: joinThread copies one that small, which TSan reports.
      var t: Thread[int]
      createThread(t, body, 0)
      joinThread t
      check crashed.load == 0
