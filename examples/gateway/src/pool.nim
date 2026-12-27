## The origins' state, one for the whole process: every loop counts its requests here
## and picks from the same numbers. All of it is atomics in global memory.

import std/[atomics, monotimes, times]

const maxOrigins* = 64

type
  OriginState = object
    inFlight: Atomic[int]
    down: Atomic[bool]            ## the health check says so
    failures: Atomic[int]         ## consecutive, of requests
    failedAt: Atomic[int64]       ## when the last of them was counted, ns
    ejectedUntil: Atomic[int64]   ## ms; no requests before then
    requests, errors, ejections: Atomic[int]
  Pool* = object
    origins: array[maxOrigins, OriginState]
    count: int
    turn: Atomic[int]             ## breaks ties
    maxFailures: int
    ejectMs: int64

proc nowMs*(): int64 = (getMonoTime() - MonoTime()).inMilliseconds
proc nowNs*(): int64 = getMonoTime().ticks

proc init*(p: var Pool, count, maxFailures: int, ejectSeconds: float) =
  doAssert count <= maxOrigins
  p.count = count
  p.maxFailures = maxFailures
  p.ejectMs = int64(ejectSeconds * 1000)

proc available*(p: var Pool, i: int): bool =
  not p.origins[i].down.load and nowMs() >= p.origins[i].ejectedUntil.load

proc acquire*(p: var Pool, among: openArray[int], avoid = -1): int =
  ## The available origin with the fewest requests in flight, counted as having one
  ## more; -1 when there is none. Pair it with `release`.
  result = -1
  var least = int.high
  let start = p.turn.fetchAdd(1, moRelaxed)
  for k in 0 ..< among.len:
    let i = among[(start + k) mod among.len]
    if i == avoid or not p.available(i): continue
    let n = p.origins[i].inFlight.load
    if n < least:
      least = n
      result = i
  if result >= 0:
    p.origins[result].inFlight.atomicInc
    p.origins[result].requests.atomicInc

proc release*(p: var Pool, i: int) = p.origins[i].inFlight.atomicDec

proc succeeded*(p: var Pool, i: int) =
  if p.origins[i].failures.load(moRelaxed) != 0: p.origins[i].failures.store(0)

proc failed*(p: var Pool, i: int, began: int64) =
  ## Passive ejection: enough failures in a row take the origin out for a while. The
  ## next failure after that takes it out again. Requests that were on the way together,
  ## the first of them since `began`, fail together and count once: one connection that
  ## ends, or one client that asks for several slow pages, is no row of failures.
  p.origins[i].errors.atomicInc
  var last = p.origins[i].failedAt.load
  if began < last or not p.origins[i].failedAt.compareExchange(last, nowNs()): return
  if p.origins[i].failures.fetchAdd(1) + 1 >= p.maxFailures:
    p.origins[i].ejectedUntil.store(nowMs() + p.ejectMs)
    p.origins[i].ejections.atomicInc

proc checked*(p: var Pool, i: int, healthy: bool): bool =
  ## Record a health check; true when the verdict changed.
  p.origins[i].down.exchange(not healthy) == healthy

type OriginStats* = tuple[inFlight, requests, errors, ejections: int, available: bool]

proc stats*(p: var Pool, i: int): OriginStats =
  (p.origins[i].inFlight.load, p.origins[i].requests.load, p.origins[i].errors.load,
   p.origins[i].ejections.load, p.available(i))
