## Counters and gauges for GET /metrics. Atomics: every thread writes them.

import std/[atomics, os, strutils]

type Metric* = enum
  putsActive = "hls_ingest_puts_active"
  putsStored = "hls_ingest_objects_total"
  putsTruncated = "hls_ingest_truncated_total"
  putsRejected = "hls_ingest_rejected_total"
  bytesIn = "hls_ingest_bytes_total"
  segmentsPublished = "hls_segments_published_total"
  segmentsLost = "hls_playlists_incomplete_total"
  waitersNow = "hls_waiters"
  waitersAnswered = "hls_waiters_answered_total"
  waitersExpired = "hls_waiters_expired_total"
  waitersLeft = "hls_waiters_left_total"
  edgeRequests = "hls_edge_requests_total"
  edgeErrors = "hls_edge_5xx_total"
  bytesOut = "hls_edge_bytes_total"

const gauges = {putsActive, waitersNow}

var values: array[Metric, Atomic[int]]

proc add*(m: Metric, n = 1) = discard values[m].fetchAdd(n)
proc get*(m: Metric): int = values[m].load
proc take*(m: Metric, limit: int): bool =
  ## Add one unless there are `limit`. Checked and counted in one step, for threads
  ## that hold no common lock.
  result = values[m].fetchAdd(1) < limit
  if not result: m.add -1

proc openFds(): int =
  ## Linux only; 0 elsewhere.
  for _ in walkDir("/proc/self/fd"): inc result

proc renderMetrics*(): string =
  for m in Metric:
    result.add "# TYPE $1 $2\n$1 $3\n" % [$m, if m in gauges: "gauge" else: "counter",
                                       $m.get]
  result.add "# TYPE process_open_fds gauge\nprocess_open_fds " & $openFds() & "\n"
