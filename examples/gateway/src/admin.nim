## A second, plaintext listener for operators, on a port of its own that clients
## cannot reach through the gateway.

import std/[atomics, httpcore, strutils]
import vortex/chronos
import ./[certs, config, pool, state]

proc residentBytes(): int =
  ## 0 where there is no /proc.
  try:
    for line in lines("/proc/self/status"):
      if line.startsWith("VmRSS:"): return parseInt(line.splitWhitespace[1]) * 1024
  except CatchableError: discard

proc metrics(): string =
  template line(name: string, value: untyped, labels = "") =
    result.add "gateway_" & name & labels & " " & $value & "\n"
  line "failed_total", counters.failed.load
  line "retries_total", counters.retries.load
  line "aborted_total", counters.aborted.load
  line "cancelled_total", counters.cancelled.load
  line "rate_limited_total", counters.limited.load
  line "requests_total", counters.requests.load
  line "websockets", counters.websockets.load
  line "certificate_reloads_total", reloads.load
  line "certificate_reload_failures_total", failedReloads.load
  line "resident_bytes", residentBytes()
  for i, o in cfg().origins:
    let s = origins.stats(i)
    let labels = "{origin=\"" & o.name & "\"}"
    line "origin_available", ord(s.available), labels
    line "origin_in_flight", s.inFlight, labels
    line "origin_requests_total", s.requests, labels
    line "origin_errors_total", s.errors, labels
    line "origin_ejections_total", s.ejections, labels

proc adminHandler*(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/healthz": res.send(Http200, "ok\n")
  of "/readyz":
    if req.isDraining: res.send(Http503, "shutting down\n")
    else: res.send(Http200, "ok\n")
  of "/metrics": res.send(Http200, metrics())
  else: res.send(Http404, "not found\n")
