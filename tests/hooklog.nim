## Shared by the request-hook suites (#430): what the hooks reported, gathered
## from every loop and worker thread.

import std/[locks, monotimes, os, strutils]
from std/times import inMilliseconds
import vortex/lifecycle

var
  lock: Lock
  done {.guard: lock.}: seq[RequestInfo]
initLock lock

proc record*(info: RequestInfo) {.gcsafe.} =
  ## An `onComplete` hook.
  {.gcsafe.}:
    withLock lock: done.add info

proc reported*(): int =
  {.gcsafe.}:
    withLock lock: result = done.len

proc take*(n: int, ms = 8_000): seq[RequestInfo] =
  ## The next `n` reports, taken off the log. Then waits a little longer, so a
  ## request reported twice shows as one report too many.
  let t0 = getMonoTime()
  while reported() < n and (getMonoTime() - t0).inMilliseconds < ms: sleep 2
  sleep 30
  {.gcsafe.}:
    withLock lock:
      result = done
      done.setLen(0)

proc take1*(ms = 8_000): RequestInfo =
  let got = take(1, ms)
  doAssert got.len == 1, "expected one report, got " & $got.len & ": " & $got
  got[0]

proc line*(i: RequestInfo): string =
  ## What an assertion mostly wants to see at once.
  [i.httpMethod, i.path, i.route, $i.status, $i.bytesSent, $i.protocol,
   $i.outcome].join(" ")
