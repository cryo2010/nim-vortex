## `-d:gcAtomicArc`: handlers on several loops may copy a plain ref that they capture
## (#489). vortex cannot find such a ref by itself, see src/vortex/sharedrefs.nim.
## Also run under TSan by `nimble testrace`.

import std/[unittest, atomics]
import vortex
import ./drainhelper

when defined(gcOrc) and not defined(gcAtomicArc):
  # The .nims file has it, but Nim 2.4 resets it at an --mm:orc on the command line.
  {.error: "this suite needs -d:gcAtomicArc after --mm:orc (#489)".}

type
  StoreObj = object
    name: string
    freed: ptr Atomic[int]
  Store = ref StoreObj          ## cannot be part of a cycle, so ORC does not trace it

proc `=destroy`(s: StoreObj) =
  if s.freed != nil: s.freed[].atomicInc
  `=destroy`(s.name)

const
  loops = 8
  rounds = when defined(useMalloc): 20_000 else: 2_000_000

var
  freed, done: Atomic[int]
  copies: ptr proc () {.gcsafe.}
  held {.threadvar.}: array[16, Store]

proc keepCopies(): RequestHandler =
  let store = Store(name: "s", freed: addr freed)
  let copy = proc () {.gcsafe.} =
    for i in 0 ..< rounds: held[i and 15] = store
    for h in held.mitems: h = nil
  copies = createShared(typeof(copy))
  copies[] = copy
  result = proc (req: Request, res: Response) {.gcsafe.} =
    copy()
    res.send(Http200, store.name)

proc onLoop() {.nimcall, gcsafe.} =
  {.gcsafe.}: copies[]()
  done.atomicInc

suite "a plain ref that handlers copy":
  test "it is freed once, after the server":
    let srv = newVortex(keepCopies(), initVortexConfig(numThreads = loops)).start(0)
    for loop in srv.loops: loop.post(onLoop)
    check until(proc (): bool = done.load == loops, 120_000)
    check freed.load == 0
    srv.close()
    check freed.load == 0
    copies[] = nil
    deallocShared copies
