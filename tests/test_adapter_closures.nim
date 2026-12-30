# Coroutines over what a handler captured, on every loop at once (#489; the sync
# forms are in test_shared_closures.nim). Shared by both backends like
# test_adapter.nim. Also run under TSan by `nimble testrace`.
import std/[unittest, net, httpcore, atomics]
import vortex/[settings, server]
import ./helper
import ./drainhelper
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

type Canary = object
  gone: ptr Atomic[int]

proc `=destroy`(c: Canary) =
  if c.gone != nil: c.gone[].atomicInc

proc `=copy`(a: var Canary, b: Canary) {.error.}

const greetings = when defined(useMalloc): 50 else: 1000   ## of 100 coroutines each

var
  gone, greeted: Atomic[int]
  greeting: tuple[prc, env: pointer]     ## the closure under test, not counted

proc greeter(): AsyncRequestHandler =
  let c = Canary(gone: addr gone)
  proc greet() {.async.} =
    if c.gone != nil: await sleepMs(0)
    if c.gone == nil: gone.atomicInc
  greeting = (rawProc(greet), rawEnv(greet))
  result = proc (req: Request, res: Response) {.async.} =
    await greet()
    res.send(Http200, if c.gone != nil: "hello" else: "")

proc greetAll() {.async.} =
  type Greet = typeof(block:
    let c = 0
    (proc () {.async.} = (if c > 0: await sleepMs(0))))
  let greet {.cursor.} = cast[ptr Greet](addr greeting)[]
  for i in 1 .. greetings:
    var all: seq[typeof(greet())]
    for j in 1 .. 100: all.add greet()
    for f in all: await f
  greeted.atomicInc

const loops = when defined(gcArc) and not defined(gcAtomicArc): 1 else: 8
  ## The counts of --mm:arc are not atomic: vortex warns that several loops race there.

suite suiteName & "handlers made by a proc":
  test "what they capture lives while every loop runs coroutines over it":
    proc once() =
      let srv = nhsasync.newVortex(greeter(), initVortexConfig(numThreads = loops)).start(0)
      for loop in srv.loops:
        loop.post(proc () {.nimcall, gcsafe.} =
          {.gcsafe.}: detach greetAll())
      check until(proc (): bool = greeted.load == loops, 120_000)
      let s = connectTimeout(srv.port, 5000)
      s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      check s.readHttpResponse(5000).body == "hello"
      s.close()
      check gone.load == 0
      srv.close()
    once()
    when defined(gcOrc): GC_fullCollect()
    # Kept for good, see sharedrefs.nim; an atomic count needs no such care.
    check gone.load == (when defined(gcOrc): 0 else: 1)
