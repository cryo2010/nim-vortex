## A start() that waits for its threads: each reports once that it is ready, or
## why it is not (onLoopStart, a worker's onWorkerStart). Shared memory, plain data.

import std/locks

type StartGate* = object
  lock: Lock
  cond: Cond
  left: int                 ## threads that have not reported
  err: string               ## the first failure reported

proc newStartGate*(threads: int): ptr StartGate =
  result = createShared(StartGate)
  initLock result.lock
  initCond result.cond
  result.left = threads

proc arrive*(g: ptr StartGate, err = "") =
  ## One thread reports, with an `err` if it cannot serve.
  acquire g.lock
  dec g.left
  if err.len > 0 and g.err.len == 0: g.err = err
  signal g.cond
  release g.lock

proc await*(g: ptr StartGate): string =
  ## Wait for every thread's report; the first failure among them, "" for none.
  acquire g.lock
  while g.left > 0: wait(g.cond, g.lock)
  result = g.err
  release g.lock

proc freeStartGate*(g: ptr StartGate) =
  ## Only once every thread that reports here has been joined: one may still be
  ## inside `release` when `await` returns, which Helgrind reports as a race.
  deinitLock g.lock
  deinitCond g.cond
  reset g.err
  deallocShared g

proc hookError*(hook: string, e: ref Exception): string =
  hook & " raised " & $e.name & ": " & e.msg
