## Process-wide counters, and the log. Any thread writes them.

import std/[atomics, strutils]

type
  Metric* = enum
    SseSubscribers = "relay_subscribers{transport=\"sse\"}"
    WsSubscribers = "relay_subscribers{transport=\"ws\"}"
    BacklogBytes = "relay_backlog_bytes"
    BacklogPeak = "relay_backlog_peak_bytes"   ## the most one subscriber ever had
    Published = "relay_published_total"
    PublishFailed = "relay_publish_failed_total"
    Tailed = "relay_tailed_total"
    Delivered = "relay_delivered_total"
    Replayed = "relay_replayed_total"
    Resets = "relay_resets_total"
    Resyncs = "relay_resyncs_total"
    Evicted = "relay_evicted_total"
    Drained = "relay_drained_total"
    RedisErrors = "relay_redis_errors_total"

const gauges = {SseSubscribers .. BacklogPeak}

var values: array[Metric, Atomic[int]]

proc add*(m: Metric, n = 1) {.inline.} = discard values[m].fetchAdd(n, moRelaxed)
proc raiseTo*(m: Metric, n: int) =
  var seen = values[m].load(moRelaxed)
  while n > seen and not values[m].compareExchange(seen, n, moRelaxed): discard
proc get*(m: Metric): int = values[m].load(moRelaxed)

proc logLine*(parts: varargs[string, `$`]) =
  ## One write per line, so that threads do not mix theirs.
  let line = "relay: " & parts.join("") & "\n"
  discard stderr.writeBuffer(unsafeAddr line[0], line.len)

proc residentBytes*(): int =
  try: parseInt(readFile("/proc/self/statm").split(' ')[1]) * 4096
  except CatchableError: 0

proc render*(): string =
  var family = ""
  for m in Metric:
    let name = ($m).split('{')[0]
    if name != family:
      family = name
      result.add "# TYPE " & name & (if m in gauges: " gauge\n" else: " counter\n")
    result.add $m & " " & $m.get & "\n"
  result.add "# TYPE process_resident_memory_bytes gauge\n"
  result.add "process_resident_memory_bytes " & $residentBytes() & "\n"
