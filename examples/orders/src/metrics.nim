## Counters in the Prometheus text format. Labels come from fixed sets only: the
## route is the router's pattern, never the path.

import std/[algorithm, atomics, locks, strutils, tables]

const
  buckets = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000]  ## ms
  knownMethods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
                  "CONNECT", "TRACE"]

type Histogram = object
  counts: array[buckets.len, int]
  total: int
  sumUs: int64

var
  lock: Lock
  requests {.guard: lock.}: CountTable[string]
  outcomes {.guard: lock.}: CountTable[string]
  exceptions {.guard: lock.}: CountTable[string]
  durations {.guard: lock.}: Table[string, Histogram]
  responseBytes: Atomic[int64]
  dbConnects*, dbUnavailable*, dbTimeouts*, expiredInQueue*: Atomic[int]
  drained*: Atomic[bool]        ## the public server has ended; counts are final

initLock lock

proc routeLabel(route: string): string =
  if route.len > 0: route else: "unmatched"

proc countRequest*(httpMethod, route, outcome: string, status: int,
                   bytes, durationUs: int64) {.gcsafe.} =
  let verb = if httpMethod in knownMethods: httpMethod else: "other"
  let route = routeLabel(route)
  responseBytes.atomicInc(bytes)
  {.cast(gcsafe).}:
    withLock lock:
      requests.inc "method=\"" & verb & "\",route=\"" & route &
        "\",status=\"" & $status & "\""
      outcomes.inc "outcome=\"" & outcome & "\""
      let h = addr durations.mgetOrPut(route, Histogram())
      inc h.total
      h.sumUs += durationUs
      for i, ms in buckets:
        if durationUs <= int64(ms) * 1000: inc h.counts[i]

proc countException*(route: string) {.gcsafe.} =
  {.cast(gcsafe).}:
    withLock lock: exceptions.inc "route=\"" & routeLabel(route) & "\""

type Exposition* = object
  text*: string

proc head(e: var Exposition, name, kind, help: string) =
  e.text.add "# HELP " & name & " " & help & "\n# TYPE " & name & " " & kind & "\n"

proc one*(e: var Exposition, name, kind, help: string, value: int64) =
  e.head(name, kind, help)
  e.text.add name & " " & $value & "\n"

proc labelled(e: var Exposition, name, help: string, counts: CountTable[string]) =
  e.head(name, "counter", help)
  var keys: seq[string]
  for k in counts.keys: keys.add k
  sort keys
  for k in keys: e.text.add name & "{" & k & "} " & $counts[k] & "\n"

proc addCounters*(e: var Exposition) {.gcsafe.} =
  {.cast(gcsafe).}:
    withLock lock:
      e.labelled("orders_http_requests_total",
        "Requests by method, route pattern and status (0: none was sent).", requests)
      e.labelled("orders_http_outcomes_total",
        "Requests by how they ended.", outcomes)
      e.labelled("orders_exceptions_total",
        "Exceptions that escaped a handler.", exceptions)
      const name = "orders_http_request_duration_seconds"
      e.head(name, "histogram", "Time from the first byte of a request to its end.")
      var routes: seq[string]
      for r in durations.keys: routes.add r
      sort routes
      for r in routes:
        let h = durations[r]
        for i, ms in buckets:
          e.text.add name & "_bucket{route=\"" & r & "\",le=\"" &
            formatFloat(ms / 1000, ffDecimal, 3) & "\"} " & $h.counts[i] & "\n"
        e.text.add name & "_bucket{route=\"" & r & "\",le=\"+Inf\"} " & $h.total & "\n"
        e.text.add name & "_sum{route=\"" & r & "\"} " &
          formatFloat(h.sumUs.float / 1e6, ffDecimal, 6) & "\n"
        e.text.add name & "_count{route=\"" & r & "\"} " & $h.total & "\n"
  e.one("orders_http_response_bytes_total", "counter",
    "Response body bytes sent.", responseBytes.load())
  e.one("orders_db_connects_total", "counter",
    "Database connections opened.", dbConnects.load())
  e.one("orders_db_unavailable_total", "counter",
    "Failed attempts to connect to the database.",
    dbUnavailable.load())
  e.one("orders_db_timeouts_total", "counter",
    "Statements given up on after ORDERS_DB_TIMEOUT_MS.", dbTimeouts.load())
  e.one("orders_expired_in_queue_total", "counter",
    "Requests refused because they had waited too long for a worker.",
    expiredInQueue.load())
