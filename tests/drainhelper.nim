## Shared by the graceful-drain suites (#435): close() on a thread of its own,
## as `serve` runs it, so a test can act as a client while the drain is on.

import std/[net, os, monotimes]
from std/times import inMilliseconds
import vortex/server

proc until*(cond: proc(): bool, ms = 20_000): bool =
  ## Poll `cond`; false if it did not hold within `ms`.
  let t0 = getMonoTime()
  while not cond():
    if (getMonoTime() - t0).inMilliseconds > ms: return false
    sleep(2)
  true

type Closer* = object
  th: Thread[(pointer, ptr int)]
  ms: ptr int

proc closeThread(a: (pointer, ptr int)) {.thread.} =
  {.gcsafe.}:
    let t0 = getMonoTime()
    cast[Vortex](a[0]).close()
    a[1][] = int((getMonoTime() - t0).inMilliseconds)

proc beginClose*(k: var Closer, srv: Vortex) =
  ## Start close() and return once the drain is under way: a loop closes its
  ## listener as the drain begins.
  k.ms = createShared(int)
  let port = srv.port
  createThread(k.th, closeThread, (cast[pointer](srv), k.ms))
  doAssert until(proc(): bool =
    let s = newSocket()
    defer: s.close()
    try: s.connect("127.0.0.1", port, 500)
    except CatchableError: return true
    false)
  sleep(50)                     # past waitFor's first look at the stop flag

proc finishClose*(k: var Closer): int =
  ## Wait for close() to return; the milliseconds it took.
  joinThread k.th
  result = k.ms[]
  deallocShared k.ms
  echo "    close() took ", result, " ms"
