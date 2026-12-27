## Postgres stops answering (its container is paused), under more load than the
## workers can hold.

import std/[algorithm, json, os, strutils, tables]
import navi/chronos
import client

const
  replicas = ["orders-a", "orders-b"]
  perSecond = 300

type
  Probe = ref object
    client: Client              ## one h2 connection
    pending: int                ## queries on it without an answer
  Health = ref object
    auth: seq[(string, string)]
    problems: seq[string]
    millis: seq[int64]          ## how long each /healthz took
    besidePending, open: int
  State = ref object
    ledger: Ledger
    auth: seq[(string, string)]
    refused: seq[string]          ## keys that got a 503
    answers: CountTable[int]
    problems: seq[string]
    started, finished: int

proc waitFor(name: string) {.async.} =
  while not fileExists(results / name): await sleepAsync(50.milliseconds)

proc place(s: State, c: Client, key: string) {.async: (raises: []).} =
  try:
    let a = await c.send(POST, "/orders", s.auth & jsonType, orderBody(key), key)
    s.answers.inc a.status
    if a.status != 503: s.problems.add "answered " & $a.status & " without a database"
    elif a.headers.get("retry-after", "").len == 0: s.problems.add "503 without Retry-After"
    s.refused.add key
  except CatchableError as e: s.problems.add e.msg
  inc s.finished

# --- /healthz, from a process that does nothing else ------------------------

proc query(h: Health, p: Probe) {.async: (raises: []).} =
  ## A query on the probe's connection; it waits for a worker, then for Postgres.
  inc p.pending
  try:
    let a = await p.client.send(GET, "/orders", h.auth)
    # 200: it was still waiting when Postgres came back.
    if a.status notin [200, 503]: h.problems.add "a query answered " & $a.status
  except CatchableError as e: h.problems.add e.msg
  dec p.pending

proc healthz(h: Health, p: Probe) {.async: (raises: []).} =
  inc h.open
  let before = p.pending
  let t = nowMs()
  try:
    let a = await p.client.send(GET, "/healthz")
    h.millis.add nowMs() - t
    if a.status != 200: h.problems.add "/healthz answered " & $a.status
    if before > 0 and p.pending > 0: inc h.besidePending
  except CatchableError as e: h.problems.add e.msg
  dec h.open

proc health*() {.async.} =
  ## Asks for /healthz all through the outage, beside pending queries. The load comes
  ## from another process, so nothing here holds an answer up, and the time measured
  ## is taken as it is: a pause of the server cannot pass for one of the client.
  let ledger = openLedger("health")
  let h = Health(auth: bearer(loadAccounts().tokens[0]))
  let probes = [Probe(client: newClient(ledger, h2)), Probe(client: newClient(ledger, h2))]
  for p in probes: check (await p.client.send(GET, "/orders", h.auth)).status == 200, "before the outage"
  writeFile(results / "health.ready", "")
  await waitFor("outage.paused")
  var next = nowMs()
  while not fileExists(results / "outage.done"):
    if nowMs() >= next:
      next += 50
      for p in probes:
        if p.pending < 5: asyncSpawn h.query(p)
        asyncSpawn h.healthz(p)
    await sleepAsync(2.milliseconds)
  while h.open + probes[0].pending + probes[1].pending > 0: await sleepAsync(20.milliseconds)
  for p in probes: await p.client.close()
  ledger.close()
  sort h.millis
  check h.millis.len > 0, "/healthz never answered: " & $h.problems
  echo "  /healthz: ", h.millis.len, " times, ", h.besidePending,
    " of them beside a pending query on the same h2 connection; ms p50 ",
    h.millis[h.millis.len div 2], ", p99 ", h.millis[h.millis.len * 99 div 100],
    ", max ", h.millis[^1]
  for i, p in h.problems:
    if i < 10: echo "  FAILED ", p
  check h.problems.len == 0, $h.problems.len & " problems with /healthz"
  check h.besidePending >= 100, "too few samples beside a pending query"
  # A loop that waits for Postgres is held up for ORDERS_DB_TIMEOUT_MS (2 s), or for the
  # connect_timeout (2 s). One answer may be late because the machine is busy.
  let p99 = h.millis[h.millis.len * 99 div 100]
  check p99 <= 100, "the p99 of /healthz was " & $p99 & " ms"
  check h.millis[^1] <= 500, "/healthz took " & $h.millis[^1] & " ms"

# --- the load ---------------------------------------------------------------

proc outage*(seconds: int) {.async.} =
  let s = State(ledger: openLedger("outage"), auth: bearer(loadAccounts().tokens[0]))
  var instances: seq[string]
  for r in replicas: instances.add instanceOf(await fetchPlain("http://" & r & ":9000/metrics"))
  writeFile(results / "outage.ready", "")
  await waitFor("outage.paused")

  # First only the few queries of `health`: they wait for Postgres, not for a worker.
  await sleepAsync(3.seconds)

  # Then far more than 16 workers and a queue of 256 can take.
  var clients: array[Proto, Client]
  for p in Proto: clients[p] = newClient(s.ledger, p)
  let start = nowMs()
  var rss: array[replicas.len, seq[float]]
  var nextRss = start
  while nowMs() - start < seconds * 1000:
    while int64(s.started) * 1000 div perSecond <= nowMs() - start:
      inc s.started
      asyncSpawn s.place(clients[Proto(s.started mod 2)], "outage-" & $s.started)
    if nowMs() >= nextRss:
      nextRss += 500
      for i, r in replicas:
        rss[i].add metric(await fetchPlain("http://" & r & ":9000/metrics"),
                          "process_resident_memory_bytes") / 1e6
    await sleepAsync(2.milliseconds)
  while s.finished < s.started: await sleepAsync(20.milliseconds)
  for i, r in replicas:
    let half = rss[i].len div 2
    let (early, late) = (max(rss[i][0 ..< half]), max(rss[i][half .. ^1]))
    echo "  ", r, ": at most ", early.formatFloat(ffDecimal, 1), " MB in the first half, ",
      late.formatFloat(ffDecimal, 1), " MB in the second"
    check late < early * 1.05 + 2, r & " keeps growing"
  echo "  ", s.started, " orders at ", perSecond, "/s; answers: ",
    s.answers
  for i, p in s.problems:
    if i < 10: echo "  FAILED ", p
  check s.problems.len == 0, $s.problems.len & " problems during the outage"
  var shed = 0.0
  for r in replicas:
    shed += metric(await fetchPlain("http://" & r & ":9000/metrics"), "orders_shed_total")
  check shed > 0, "nothing was shed"

  # Service comes back by itself, and every refused key can be sent again.
  writeFile(results / "outage.done", "")
  await waitFor("outage.over")
  let back = nowMs()
  while true:
    let a = await clients[h2].send(GET, "/orders", s.auth)
    if a.status == 200: break
    check nowMs() - back < 15_000, "no recovery within 15 s"
    await sleepAsync(100.milliseconds)
  echo "  recovered ", nowMs() - back, " ms after Postgres did"
  await sleepAsync(3.seconds)   # requests from the outage have left the queue
  for i in 0 ..< min(s.refused.len, 500):
    let key = s.refused[i]
    let a = await clients[Proto(i mod 2)].send(POST, "/orders", s.auth & jsonType,
                                                orderBody(key), key)
    check a.status == 201, "after the outage: " & $a.status & " " & a.body
  for i, r in replicas:
    check instanceOf(await fetchPlain("http://" & r & ":9000/metrics")) == instances[i],
          r & " was restarted"
  for c in clients: await c.close()
  s.ledger.close()

proc seriesOf(page: string): seq[string] =
  for line in page.splitLines():
    if line.len > 0 and line[0] != '#': result.add line[0 ..< line.rfind(' ')]

proc cardinality*() {.async.} =
  ## 10,000 order ids must not add a metric series.
  let ledger = openLedger("cardinality")
  let auth = bearer(loadAccounts().tokens[0])
  let c = [newClient(ledger, h2), newClient(ledger, h2), newClient(ledger, h2),
           newClient(ledger, h2)]
  proc batch(first, count: int) {.async.} =
    var all: seq[Future[Answer]]
    for i in first ..< first + count:
      all.add c[i mod c.len].send(GET, "/orders/ord_" & toHex(i, 24).toLowerAscii, auth)
    for f in all: check (await f).status == 404, "unknown order"
  await batch(0, 40)            # so that the series for a 404 exists on both
  var before: array[replicas.len, seq[string]]
  for i, r in replicas: before[i] = seriesOf(await fetchPlain("http://" & r & ":9000/metrics"))
  for i in 1 .. 250: await batch(i * 40, 40)
  for i, r in replicas:
    let now = seriesOf(await fetchPlain("http://" & r & ":9000/metrics"))
    check now == before[i], r & " has new series"
    echo "  ", r, ": ", now.len, " series before and after"
  for x in c: await x.close()
  ledger.close()
