## Application closures that make closures (#489). A handler that captures a value
## and makes a closure for each request copies a reference to one environment on
## every loop thread, and ORC does not count atomically: the environment was freed
## in use, within seconds of ordinary load. Also run under TSan by `nimble testrace`.
##
## `Canary` tells of its end, so a test need not wait for a crash.

import std/[unittest, net, atomics, httpcore, locks, os, osproc, strutils, tables]
import vortex
import ./helper

when defined(gcOrc):
  import vortex/sharedrefs
  import system {.all.}
  import std/importutils
  privateAccess(RefHeader)
  privateAccess(CellSeq)
  privateAccess(TNimTypeV2)
  privateAccess(GcEnv)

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
  loops = when defined(gcArc) and not defined(gcAtomicArc): 1 else: 8  # arc: see sharedrefs.nim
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

var asked: tuple[routers: ptr UncheckedArray[Router], count: int,
                 done, turn: ptr Atomic[int]]

proc askAll(thread: int) {.thread.} =
  {.gcsafe.}:
    when defined(gcOrc): guardThread()
    for i in 0 ..< asked.count:
      let router {.cursor.} = asked.routers[i]
      asked.turn[].atomicInc
      while asked.turn[].load < loops * (i + 1): sleep(0)     # all at once
      let handler = router.toHandler()
      if rawEnv(handler) != nil: sum += 1
    when defined(gcOrc): unguardThread()
  asked.done[].atomicInc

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
    check alive.load == 1
    check inHook.load == 1

  when defined(gcOrc):
    test "the same application costs nothing to start again (#489)":
      let app = build()
      let routes = newStreamRoutes()
      routes.streamPath "/up"
      let config = initVortexConfig(numThreads = 2, onComplete = hook(inHook))
      proc restart(): int =
        let first = app.start(0, "127.0.0.1", config)     # overlap, as when a
        let second = newVortex(app.toHandler, config,     # new one takes over
                               routes.predicate).start(0, "127.0.0.1")
        first.close()
        second.close()
        sharedCells()
      let once = restart()
      check once > 0
      for i in 1 .. 5: check restart() == once
      check alive.load == 1

    test "what is added to a router between two starts is shared too (#489)":
      let app = build()
      let handler = app.toHandler              # taken before
      newVortex(handler).start(0, "127.0.0.1").close()
      var more: array[3, Atomic[int]]
      var envs: seq[pointer]
      proc made(alive: var Atomic[int]): Middleware =
        result = noisy(alive)
        envs.add makers[0].env
      app.get("/late/:id", made(more[0])(hello))
      app.notFound = made(more[1])(hello)
      for env in envs: check head(env).rc shr rcShift > 1 shl 56
      app.use made(more[2])                    # makes for a new handler
      let srv = app.start(0, "127.0.0.1")
      for env in envs: check head(env).rc shr rcShift > 1 shl 56
      for path in ["/", "/late/1", "/none"]:
        let s = connectTimeout(srv.port, 60_000)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        check s.readHttpResponse(60_000).body == "hello"
        s.close()
      srv.close()

  test "a closure queued for the program is good after the server (#489)":
    # Nim 2.2's allocator can crash on freeing what a thread that has ended made.
    const canFree = (NimMajor, NimMinor) >= (2, 4) or defined(useMalloc)
    var jobs: Channel[proc (): string {.gcsafe.}]
    jobs.open()                    # and not closed: a loop made its buffer
    let queue = addr jobs
    proc serve(): Vortex =
      let c = canary(alive)
      let sender = "from " & $c.use
      newVortex(proc (req: Request, res: Response) {.gcsafe.} =
        let path = req.path
        queue[].send(proc (): string {.gcsafe.} = sender & " to " & path & $c.use)
        res.send(Http200, "hello")).start(0, "127.0.0.1")
    proc once() =
      let srv = serve()
      for i in 1 .. 3:
        let s = connectTimeout(srv.port, 60_000)
        s.send("GET /" & $i & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        check s.readHttpResponse(60_000).body == "hello"
        s.close()
      srv.close()
    once()
    GC_fullCollect()
    check alive.load == 1
    for i in 1 .. 3:
      var job = jobs.recv()
      check job() == "from 1 to /" & $i & "1"
      when not canFree: wasMoved job

  test "a captured ref that handlers put another in the place of (#489)":
    type Backend = ref object
      name: string
      c: Canary
      fallback: Backend
    proc balancer(): RequestHandler =
      var all: seq[Backend]
      for i in 0 .. 2: all.add Backend(name: "number " & $i, c: canary(alive))
      var lock: Lock
      initLock lock
      var current: Backend
      result = proc (req: Request, res: Response) {.gcsafe.} =
        withLock lock:
          current = all[parseInt(req.path[1 .. ^1]) mod 3]
          if current.c.use != 1: wrong.atomicInc
        res.send(Http200, "hello")
    proc routes(): Router =
      result = newVortex()
      result.get("/*", balancer())
    proc once() =
      let srv = routes().start(0, "127.0.0.1", initVortexConfig(numThreads = 1))
      for round in 1 .. 2:
        for i in 0 .. 4:
          let s = connectTimeout(srv.port, 60_000)
          s.send("GET /" & $i & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
          check s.readHttpResponse(60_000).body == "hello"
          s.close()
        srv.close()
        if round == 1: srv.start(0)
    for i in 1 .. 5: once()
    GC_fullCollect()
    check wrong.load == 0
    when defined(gcOrc): check alive.load == 15
    else: check alive.load >= 0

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

  test "handlers that are the first to ask a router for its handler (#489)":
    proc run() =                 # so that the handler captures the routers
      var subs: seq[Router]
      var wraps, done, turn: Atomic[int]
      let wrapped = addr wraps
      for i in 1 .. 300:
        let sub = newVortex()
        sub.use(proc (next: RequestHandler): RequestHandler =
          wrapped[].atomicInc
          result = proc (req: Request, res: Response) {.gcsafe.} = next(req, res))
        sub.get("/", hello)
        subs.add sub
      let srv = newVortex(proc (req: Request, res: Response) {.gcsafe.} =
        subs[0].toHandler()(req, res)).start(0, "127.0.0.1")
      asked = (cast[ptr UncheckedArray[Router]](addr subs[0]), subs.len,
               addr done, addr turn)
      var threads: array[loops, Thread[int]]
      for i, t in threads.mpairs: createThread(t, askAll, i)
      joinThreads threads
      check done.load == loops
      check wraps.load == subs.len
      let s = connectTimeout(srv.port, 10_000)
      s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(10_000).body == "hello"
      s.close()
      srv.close()
    run()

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

    proc entered(p: pointer): int =
      ## How many references a collector finds in the object, which carries its type.
      let env = beginTrace()
      cast[TraceProc](cast[ptr PNimTypeV2](p)[].traceImpl)(p, env)
      result = cast[ptr GcEnv](env).traceStack.len
      dropTrace(env)

    setup:
      alive.store 0

    test "a shared environment cannot be freed, listed or walked":
      var make = factory(canary(alive))
      share([slot make])
      let cell = cellOf(make)
      check cell.rc shr rcShift > 1 shl 56
      for i in 1 .. 100: cell.rc = cell.rc -% rcIncrement     # lost updates
      GC_runOrc()
      let listed = roots.len
      for i in 1 .. 100: discard make()
      var other = make
      other = nil                            # a decrement that is not the last lists
      check roots.len == listed
      check entered(rawEnv(make)) == 0
      let own = make()                       # of another type, with a reference to it
      check entered(rawEnv(own)) == 1
      make = nil
      GC_fullCollect()
      check alive.load == 1

    test "a collector does not enter a shared object of any kind (#489)":
      # Changed under a lock that no collector takes.
      type
        Plain = ref object                   # does not carry its type
          items: Table[int, proc () {.gcsafe.}]
          next: Plain
        Typed = ref object of RootObj
          items: seq[Typed]
        Last {.final.} = object of RootObj   # carries it, but is traced as if not
          items: seq[ref Last]
        Other[N: static int] = ref object
          next: Other[N]
      proc edges[T](x: ref T): int =
        ## How many references a collector finds in the object.
        var r = x
        let env = beginTrace()
        `=trace`(r, env)
        let j = cast[ptr GcEnv](env)
        let (slot, desc) = j.traceStack.pop()
        cast[TraceProc](desc.traceImpl)(slot[], env)
        result = j.traceStack.len
        dropTrace env
      proc plain(): Plain =
        result = Plain(next: Plain())
        for i in 1 .. 3:
          let n = i
          result.items[i] = proc () {.gcsafe.} = sum += n
      proc last(): ref Last =
        result = (ref Last)()
        result.items.add (ref Last)()
      proc run() =                           # so that closures capture its variables
        let p = plain()
        let t = Typed(items: @[Typed(), Typed()])
        let l = last()
        check (edges(p), edges(t), edges(l)) == (4, 2, 1)
        var use = proc () = echo p.items.len, t.items.len, l.items.len
        share([slot use])
        check (edges(p), edges(t), edges(l)) == (0, 0, 0)
        # One that is not shared is entered, by collectors that must see it all.
        check (edges(plain()), edges(Typed(items: @[t])), edges(last())) == (4, 1, 1)
        GC_fullCollect()
        check (p.items.len, t.items.len, l.items.len) == (3, 2, 1)
      run()

      # More types than the first map of them has room for.
      proc many[N: static int]() =
        let x = Other[N](next: Other[N]())
        var f = proc (): bool = x.next == nil
        check edges(x) == 1
        share([slot f])
        check edges(x) == 0
        check edges(Other[N](next: x)) == 1
        check entered(rawEnv(f)) == 0
        when N > 0: many[N - 1]()
      many[40]()

    test "a router that a handler captures is shared as well (#489)":
      proc index(r: Router): RequestHandler =
        result = proc (req: Request, res: Response) {.gcsafe.} =
          let count = proc (): string = $r.hasStreamRoutes     # copies `r`
          res.send(Http200, count())
      let app = newVortex()
      app.get("/", index(app))
      let srv = app.start(0, "127.0.0.1", initVortexConfig(numThreads = 2))
      let s = connectTimeout(srv.port, 5000)
      s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(5000).body == "false"
      s.close()
      srv.close()
      check head(cast[pointer](app)).rc shr rcShift > 1 shl 56

    test "which refs behind others are found, as the guide has it (#489)":
      type
        Store = ref object of RootObj
          name: string
        Node = ref object
          next: Node
        Entry = object
          store: Store
          node: Node
        State = ref object                   # not part of a cycle itself
          title: string
          byName: Table[string, Store]
          entries: seq[Entry]
        Nodes = ref object
          byName: Table[string, Node]
      proc found[T](x: ref T): bool = isSharedRef(cast[pointer](x))
      proc run() =
        let direct = Node(next: Node())
        let state = State(title: "s", entries: @[Entry(store: Store(name: "e"))])
        state.byName["a"] = Store(name: "a")
        var stores: Table[string, Store]
        stores["b"] = Store(name: "b")
        let entries = @[Entry(store: Store(name: "c"))]
        let nodes = Nodes()
        nodes.byName["n"] = Node()
        var use = proc () =
          echo direct.isNil, state.title, stores.len, entries.len, nodes.byName.len
        share([slot use])
        check found(direct) and found(direct.next)
        check found(stores["b"]) and found(entries[0].store)
        check found(state) and found(state.byName["a"]) and found(state.entries[0].store)
        # Not found. If that changes with a new Nim, the guide can say so.
        check not found(nodes.byName["n"])
      run()

    test "a 32 bit target is refused, whose counts are too small (#489)":
      const file = currentSourcePath.parentDir.parentDir / "src/vortex/sharedrefs.nim"
      proc build(mm: string): string =
        execCmdEx("nim check --cpu:i386 --threads:on --hints:off --mm:" & mm & " " &
                  quoteShell(file))[0]
      check "Use --mm:atomicArc on this 32 bit target" in build("orc")
      check "Error" notin build("atomicArc")

    test "a define that Nim resets is reported (#489)":
      const file = currentSourcePath.parentDir.parentDir / "src/vortex/sharedrefs.nim"
      let probe = getTempDir() / "vortex_probe_" & $getCurrentProcessId() & ".nim"
      writeFile probe, "when defined(gcAtomicArc): {.hint: \"IN EFFECT\".}\n"
      defer: removeFile probe
      proc build(flags, file: string): string =
        execCmdEx("nim check --threads:on " & flags & " " & quoteShell(file))[0]
      for flags in ["--mm:orc -d:gcAtomicArc", "-d:gcAtomicArc --mm:orc",
                    "--mm:orc --define:gc_atomicArc", "--define:gc_atomicArc --mm:orc"]:
        checkpoint flags
        check ("-d:gcAtomicArc has no effect" in build(flags, file)) ==
              ("IN EFFECT" notin build(flags, probe))
      check "has no effect" notin build("--mm:orc", file)

    test "a collection that finds another thread's mark frees nothing in use":
      var make = factory(canary(alive))
      share([slot make])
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
      make = nil
      GC_fullCollect()
      check alive.load == 1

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
