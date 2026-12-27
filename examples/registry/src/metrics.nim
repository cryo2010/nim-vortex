## Prometheus metrics, fed by vortex's `onComplete` and a few counters.

import std/[atomics, locks, os, strutils, tables, algorithm]
import vortex/chronos

type
  Counter* = enum
    uploadedBytes = "registry_upload_bytes_total",
    storedBlobs = "registry_blobs_stored_total",
    cutUploads = "registry_uploads_cut_total",
    expiredUploads = "registry_uploads_expired_total"

const knownMethods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

var
  counters: array[Counter, Atomic[int]]
  activeHandlers*: Atomic[int]        ## requests a registry handler is working on
  requestLock: Lock
  requests: CountTable[string]        ## by label set; the routes are few

initLock(requestLock)

proc count*(c: Counter, n = 1) = counters[c].atomicInc(n)

proc onComplete*(info: RequestInfo) {.gcsafe.} =
  # The method is the client's own text: any number of them, or a quote.
  let verb = if info.httpMethod in knownMethods: info.httpMethod else: "other"
  let labels = "route=\"" & info.route & "\",method=\"" & verb &
    "\",status=\"" & $info.status & "\",protocol=\"" & $info.protocol &
    "\",outcome=\"" & $info.outcome & "\""
  {.gcsafe.}:
    withLock(requestLock): requests.inc(labels)

proc residentBytes(): int =
  try: parseInt(readFile("/proc/self/statm").split(' ')[1]) * 4096
  except CatchableError, IndexDefect: 0        # not Linux

proc openFds(): int =
  for _ in walkDir(when defined(linux): "/proc/self/fd" else: "/dev/fd"): inc result

proc render*(workers: WorkerStats, claimedUploads: int): string {.gcsafe.} =
  ## Reads /proc: call it on a worker.
  proc line(name: string, value: int): string = name & " " & $value & "\n"
  for c in Counter: result.add line($c, counters[c].load)
  result.add line("registry_uploads_active", claimedUploads)
  result.add line("registry_handlers_active", activeHandlers.load)
  result.add line("registry_workers_busy", workers.busy)
  result.add line("registry_workers_queued", workers.queued)
  result.add line("registry_open_fds", openFds())
  result.add line("registry_resident_bytes", residentBytes())
  var lines: seq[string]
  {.gcsafe.}:
    withLock(requestLock):
      for labels, n in requests: lines.add line("registry_requests_total{" & labels & "}", n)
  lines.sort()
  result.add lines.join("")
