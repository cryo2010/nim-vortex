# The async adapters' half of the loop features, shared by both backends like
# test_adapter.nim: a plain build tests vortex/asyncdispatch (the default suite's
# glob picks it up), -d:vortexChronos tests vortex/chronos (`nimble testchronos`).
# The loop hooks and posted tasks may start coroutines (#431), with no request
# having touched the adapter on that loop thread yet. Also refs that cross threads
# through an awaited req.blocking (test_ref_crossing.nim has the sync forms).
import std/[unittest, net, httpcore, strutils, os, atomics, monotimes]
from std/times import inMilliseconds, cpuTime
from std/posix import RLimit, RLIMIT_NOFILE, F_GETFD, getrlimit, setrlimit, fcntl,
  dup, close
import vortex/[settings, server, routing]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
import ./reftree
when defined(vortexChronos):
  import vortex/chronos as nhsasync
  const suiteName = "chronos: "
  template sleepMs(n: int): untyped = sleepAsync(n.milliseconds)
  template detach(f: untyped) = asyncSpawn f
else:
  import vortex/asyncdispatch as nhsasync
  const suiteName = "asyncdispatch: "
  template sleepMs(n: int): untyped = sleepAsync(n)
  template detach(f: untyped) = asyncCheck f

proc ms(since: MonoTime): int = int((getMonoTime() - since).inMilliseconds)

var
  ticks, ended, stops: Atomic[int]
  streams {.threadvar.}: seq[SseStream]

proc ticker() {.async.} =
  ## What a loop would run from its start: a subscriber, a heartbeat.
  while not currentLoop().isDraining:
    discard ticks.fetchAdd(1)
    await sleepMs(20)

proc onStart(loop: LoopHandle) {.gcsafe.} =
  {.gcsafe.}: detach ticker()

proc onStop(loop: LoopHandle) {.gcsafe.} = discard stops.fetchAdd(1)

proc events(req: Request, res: Response) {.async.} =
  let s = res.sse()
  streams.add s
  s.send("hello")
  while s.alive and not req.isDraining: await sleepMs(20)
  s.send("bye")
  s.close()
  discard ended.fetchAdd(1)

proc parked(req: Request, res: Response) {.async.} =
  ## Its stream is ended by onLoopDrain, while it waits for room to write.
  let s = res.sse()
  streams.add s
  while s.alive:
    if not s.send(repeat('x', 1000)): await s.drained()
    else: await sleepMs(1)
  discard ended.fetchAdd(1)

proc onDrain(loop: LoopHandle) {.gcsafe.} =
  proc farewell() {.async.} =
    ## A coroutine may do it too.
    await sleepMs(100)
    for s in streams:
      discard s.send("bye")
      s.close()
    streams.setLen(0)
  {.gcsafe.}: detach farewell()

proc ok(req: Request, res: Response) {.async.} = res.send(Http200, "ok")

type Odd = ref object of ValueError
  tree: Tree

proc crossing(req: Request, res: Response) {.async.} =
  ## Refs that ORC may list as a possible cycle, there and back.
  var given = isolate(build(5))
  let back = req.blocking(given):
    given.kids.add given.kids[0]
    let held = given.kids[0].parent
    doAssert held.name == "leaf"
    let made = build(given.count)
    made
  var told = ""
  try:
    req.blocking():
      GC_fullCollect()          # goes over what earlier bodies left listed
      raise Odd(msg: "odd", tree: build(3))
  except ValueError as e: told = e.msg.split('\n')[0]
  res.send(Http200, $back.count & told)

var worked, arrived: Atomic[int]

proc slowWork(req: Request, res: Response) {.async.} =
  let got = req.blocking():
    sleep 200
    discard worked.fetchAdd(1)
    "a result"
  discard arrived.fetchAdd(got.len)

proc turns(req: Request, res: Response) {.async.} =
  ## Work that is ready again each time it yields, as a client library reading a
  ## fast connection is.
  for i in 0 ..< 16_000: await sleepMs(0)
  res.send(Http200, "done")

let app = newRouter()
app.get("/turns", turns)
app.get("/slow-work", slowWork)
app.get("/crossing", crossing)
app.get("/events", events)
app.get("/parked", parked)
app.get("/", ok)

proc server(hooks = true): Vortex =
  for a in [addr ticks, addr ended, addr stops]: a[].store(0)
  var cfg = initVortexConfig(numThreads = 1, shutdownGrace = 20)
  if hooks:
    cfg.onLoopStart = onStart
    cfg.onLoopStop = onStop
  newVortex(app.toHandler, cfg).start(0)

proc later(text: string): Future[void] {.async.} =
  await sleepMs(50)
  for s in streams: discard s.send(text)

proc crossings(port: Port) {.thread.} =
  {.gcsafe.}:
    let s = connectTimeout(port, 10_000)
    for i in 0 ..< 400:
      s.send("GET /crossing HTTP/1.1\r\nHost: x\r\n\r\n")
      if s.readHttpResponse(10_000).body == "7odd": discard ticks.fetchAdd(1)
    s.close()

suite suiteName & "an awaited req.blocking":
  test "takes, returns and raises refs that may be in a cycle":
    ticks.store(0)
    let srv = newVortex(app.toHandler,
      # One loop: std/asyncfutures numbers its futures in a plain global.
      initVortexConfig(numThreads = 1, workerThreads = 4)).start(0)
    var threads: array[4, Thread[Port]]
    for t in threads.mitems: createThread(t, crossings, srv.port)
    joinThreads threads
    check ticks.load == 4 * 400
    srv.close()

  test "arrives although its loop dies":
    worked.store(0); arrived.store(0)
    let srv = server()
    let s = connectTimeout(srv.port, 5000)
    s.send("GET /slow-work HTTP/1.1\r\nHost: x\r\n\r\n")
    sleep 100
    check srv.loops[0].post(proc () {.nimcall, gcsafe.} =
      while worked.load == 0: sleep 5
      sleep 100                             # its message is in the queue by then
      # Nothing of the public API ends a loop thread, so break it from inside.
      currentLoop().core.hooks.pumpHook = proc (): int {.nimcall, gcsafe.} =
        raise newException(ValueError, "pump failed"))
    check until(proc(): bool = stops.load == 1)
    check until(proc(): bool = arrived.load == "a result".len)
    s.close()
    srv.close()

suite suiteName & "a coroutine that yields":
  test "is resumed at once, and the loop sleeps when it is done (#432)":
    let srv = server(hooks = false)
    let s = connectTimeout(srv.port, 5000)
    let t = getMonoTime()
    s.send("GET /turns HTTP/1.1\r\nHost: x\r\n\r\n")
    check s.readHttpResponse(60_000).body == "done"
    # The pump takes 8 turns a pass: 2 s of waits if each pass slept 1 ms.
    check ms(t) < 1500
    let cpu = cpuTime()
    sleep 1000
    check cpuTime() - cpu < 0.2
    s.close()
    srv.close()

suite suiteName & "loop hooks and posted tasks (#431)":
  test "a coroutine started by onLoopStart runs before any request":
    let srv = server()
    sleep(600)
    check ticks.load > 10
    let t0 = getMonoTime()
    srv.close()
    check t0.ms < 3000
    check stops.load == 1

  test "a posted task may start a coroutine, also as the loop's first use of async":
    let srv = server(hooks = false)
    check srv.loops[0].post(5, proc (n: int) {.nimcall, gcsafe.} =
      proc add(n: int) {.async.} =
        await sleepMs(20)
        discard ticks.fetchAdd(n)
      {.gcsafe.}: detach add(n))
    let t0 = getMonoTime()
    check until(proc(): bool = ticks.load == 5)
    check t0.ms < 800                       # not a selector timeout later
    srv.close()

  test "a task posted from another thread reaches an SSE stream through one":
    let srv = server()
    let s = connectTimeout(srv.port, 5000)
    s.send("GET /events HTTP/1.1\r\nHost: x\r\n\r\n")
    var got = ""
    while "data: hello" notin got: got.add s.recvAvailable(5000)
    check srv.loops[0].post("news", proc (t: string) {.nimcall, gcsafe.} =
      {.gcsafe.}: detach later(t))
    while "data: news" notin got:
      let more = s.recvAvailable(5000)
      check more.len > 0
      if more.len == 0: break
      got.add more
    # and the handler, watching isDraining, ends the stream at the shutdown
    var k: Closer
    k.beginClose(srv)
    got.add s.recvUntilClose(5000)
    check "data: bye" in got
    check got.endsWith("0\r\n\r\n")
    s.close()
    check k.finishClose() < 5000
    check ended.load == 1

  test "onLoopDrain ends the streams of parked handlers, on h1 and h2":
    for a in [addr ticks, addr ended, addr stops]: a[].store(0)
    let srv = newVortex(app.toHandler, initVortexConfig(numThreads = 1,
      shutdownGrace = 20, onLoopDrain = onDrain)).start(0)
    let s = connectTimeout(srv.port, 5000)
    s.send("GET /parked HTTP/1.1\r\nHost: x\r\n\r\n")
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, {":method": "GET", ":scheme": "http", ":authority": "x",
                     ":path": "/parked"})
    c.sendRaw(f)
    sleep(1500)                     # the h2 stream has used up its window
    var k: Closer
    k.beginClose(srv)
    check s.recvUntilClose(8000).endsWith("data: bye\n\n\r\n0\r\n\r\n")
    s.close()
    var body = ""
    var ends = false
    f = ""
    f.addWindowUpdate(0, 10_000_000)
    f.addWindowUpdate(1, 10_000_000)
    c.sendRaw(f)
    for x in c.readFrames(8000):
      if x.typ == uint8(ftData) and x.streamId == 1:
        body.add x.payload
        ends = (x.flags and flagEndStream) != 0
    check body.endsWith("data: bye\n\n")
    check ends
    c.close()
    check k.finishClose() < 10_000
    check ended.load == 2

proc openFds(): seq[cint] =
  for fd in 0.cint ..< 4096:
    if fcntl(fd, F_GETFD) != -1: result.add fd

template withFdLimit(limit: int, body: untyped) =
  var saved: RLimit
  doAssert getrlimit(RLIMIT_NOFILE, saved) == 0
  var lowered = saved
  lowered.rlim_cur = limit
  doAssert setrlimit(RLIMIT_NOFILE, lowered) == 0
  try: body
  finally: doAssert setrlimit(RLIMIT_NOFILE, saved) == 0

suite suiteName & "no descriptor left":
  test "tasks run, and may start coroutines, as the loop's first use of async":
    let srv = server(hooks = false)
    withFdLimit(openFds()[^1] + 1):
      var taken: seq[cint]
      while (let fd = dup(0); fd >= 0): taken.add fd
      try:
        for i in 1 .. 100:
          check srv.loops[0].post(proc () {.nimcall, gcsafe.} =
            discard ticks.fetchAdd(1))
        check srv.loops[0].post(proc () {.nimcall, gcsafe.} =
          proc sleeper() {.async.} =
            await sleepMs(20)
            discard ended.fetchAdd(1)
          {.gcsafe.}: detach sleeper())
        check until(proc(): bool = ended.load == 1)
        check ticks.load == 100
        let cpu = cpuTime()
        sleep 1000
        check cpuTime() - cpu < 0.2         # it does not spin until there are some
      finally:
        for fd in taken: discard close(fd)
    let s = connectTimeout(srv.port, 5000)
    s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check s.readHttpResponse(5000).body == "ok"
    s.close()
    srv.close()
    check ticks.load == 100
    check ended.load == 1

  test "start raises when there are too few for the loops' dispatchers":
    let before = openFds()
    var told = 0
    for room in 1 .. 30:
      ticks.store(0)
      let srv = newVortex(app.toHandler, initVortexConfig(numThreads = 2,
        workerThreads = 1, shutdownGrace = 1))
      var up = false
      var accepted = 0
      withFdLimit(before[^1] + 1 + room):
        try:
          srv.start(0)
          up = true
        except CatchableError as e:
          if "need" in e.msg and "free file descriptors" in e.msg: inc told
        if up:
          for loop in srv.loops:
            if loop.post(proc () {.nimcall, gcsafe.} = discard ticks.fetchAdd(1)):
              inc accepted
      if up: srv.close()
      check accepted == (if up: 2 else: 0)  # no loop was lost on the way
      check ticks.load == accepted
      check openFds() == before
    check told > 0

  test "but it asks for no more than they take":
    const loops = 8
    let cfg = initVortexConfig(numThreads = loops, workerThreads = 1, shutdownGrace = 1)
    let before = openFds()
    let srv = newVortex(app.toHandler, cfg).start(0)
    let need = openFds().len - before.len      # listeners, wakeups, selectors, dispatchers
    srv.close()
    checkpoint $need & " descriptors for " & $loops & " loops"
    var limit = 0                              # with `need` free ones below it
    var free = 0
    while free < need:
      if cint(limit) notin before: inc free
      inc limit
    for i in 1 .. 3:
      let tight = newVortex(app.toHandler, cfg)
      withFdLimit(limit):
        tight.start(0)
        for loop in tight.loops:
          check loop.post(proc () {.nimcall, gcsafe.} = discard)
      tight.close()
      check openFds() == before
    withFdLimit(limit - 1):
      expect CatchableError: newVortex(app.toHandler, cfg).start(0)
    check openFds() == before
