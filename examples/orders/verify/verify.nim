## The judge of the example, run by run.sh inside its network. See the README.

import std/[os, strutils]
import navi/chronos
import client, load, outage, reconcile, security

proc scrape() {.async.} =
  ## What a Prometheus server would do: keep the last page of every process.
  createDir(results / "metrics")
  proc watch(host: string) {.async: (raises: []).} =
    while true:
      try:
        let page = await fetchPlain("http://" & host & ":9000/metrics")
        let path = results / "metrics" / page.instanceOf & ".prom"
        writeFile(path & ".new", page)
        moveFile(path & ".new", path)
      except CatchableError: discard   # being replaced
      except Exception: discard
      try: await sleepAsync(200.milliseconds)
      except CancelledError: return
  asyncSpawn watch("orders-a")
  await watch("orders-b")

proc waitUp(server: string) {.async.} =
  ## Until HAProxy sends new connections to `server`.
  let deadline = nowMs() + 60_000
  while nowMs() < deadline:
    try:
      for line in (await fetchPlain("http://haproxy:8404/stats;csv")).splitLines():
        let cells = line.split(',')
        if cells.len > 17 and cells[0] == "orders" and cells[1] == server and
           cells[17].startsWith("UP"): return
    except CatchableError: discard
    await sleepAsync(100.milliseconds)
  fail("HAProxy does not see " & server & " up")

proc noneRefused() {.async.} =
  ## HAProxy hides a refused connection by trying the other replica, so ask it: a
  ## replica must be out of rotation before it closes its listener.
  var seen = 0
  for line in (await fetchPlain("http://haproxy:8404/stats;csv")).splitLines():
    let cells = line.split(',')
    if cells.len > 17 and cells[0] == "orders" and cells[1] in ["a", "b"]:
      inc seen
      let (errors, retries, moved) = (cells[13], cells[15], cells[16])
      echo "  orders-", cells[1], ": ", cells[7], " connections, ", errors, " failed, ", retries,
        " tried again, ", moved, " moved to the other replica"
      check errors == "0" and retries == "0" and moved == "0",
        "orders-" & cells[1] & " refused connections HAProxy still sent it"
  check seen == 2, "no statistics"

proc number(i: int): int = parseInt(paramStr(i))

try:
  case paramStr(1)
  of "scrape": waitFor scrape()
  of "wait-up": waitFor waitUp(paramStr(2))
  of "none-refused": waitFor noneRefused()
  of "attempts": waitFor everyAttemptCounts()
  of "load":                    # phase h1/s h2/s seconds stop-file [allow-503]
    waitFor runLoad(paramStr(2), [number(3), number(4)], number(5), paramStr(6),
                    paramCount() > 6 and paramStr(7) == "allow-503")
  of "security": waitFor security()
  of "rejects": rejects()
  of "cookies": waitFor cookies(paramStr(2), number(3))
  of "fault": waitFor fault()
  of "cardinality": waitFor cardinality()
  of "outage": waitFor outage(number(2))   # seconds of overload
  of "health": waitFor health()
  of "reconcile": reconcile(number(2))
  else: quit("unknown command", 2)
except CatchableError as e:
  quit("FAILED: " & e.msg, 1)
