## Shared by the request-hook suites (#430): what the hooks reported, gathered
## from every loop and worker thread.

import std/[locks, monotimes, os, posix, strutils]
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

var errors {.guard: lock.}: seq[tuple[info: RequestInfo, name, msg: string]]

proc recordError*(info: RequestInfo, e: ref Exception) {.gcsafe.} =
  ## An `onError` hook.
  {.gcsafe.}:
    withLock lock: errors.add (info, $e.name, e.msg)

proc takeErrors*(n: int, ms = 8_000): seq[tuple[info: RequestInfo, name, msg: string]] =
  ## As `take`, for `recordError`.
  let t0 = getMonoTime()
  while true:
    {.gcsafe.}:
      withLock lock:
        if errors.len >= n: break
    if (getMonoTime() - t0).inMilliseconds >= ms: break
    sleep 2
  sleep 30
  {.gcsafe.}:
    withLock lock:
      result = errors
      errors.setLen(0)

template stderrOf*(body: untyped): string =
  ## What the process wrote to fd 2 while `body` ran (opLog's sink).
  block:
    let path = getTempDir() / ("vortex_stderr_" & $getCurrentProcessId())
    let fd = posix.open(path.cstring, O_WRONLY or O_CREAT or O_TRUNC, 0o600)
    let saved = dup(2)
    discard dup2(fd, 2)
    try: body
    finally:
      discard dup2(saved, 2)
      discard posix.close(saved)
      discard posix.close(fd)
    let text = readFile(path)
    removeFile(path)
    text

proc line*(i: RequestInfo): string =
  ## What an assertion mostly wants to see at once.
  [i.httpMethod, i.path, i.route, $i.status, $i.bytesSent, $i.protocol,
   $i.outcome].join(" ")
