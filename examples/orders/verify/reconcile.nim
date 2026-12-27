## Four records of one run, kept by different parties, must tell the same story:
## the client's ledger, the replicas' access logs, their metrics, and the rows in
## Postgres.

import std/[algorithm, json, os, parsecsv, sets, strutils, tables]
import client

type
  Sent = object
    id, client, verb, path, key, order, error, trace: string
    status: int
    replayed: bool
  Logged = object
    instance, client, trace: string
    status: int

var problems = 0

proc problem(msg: string) =
  inc problems
  if problems <= 40: echo "  MISMATCH ", msg

proc reconcile*(expectReplacements: int) =
  # --- read the four ---
  var ledger: seq[Sent]
  for f in walkFiles(results / "ledger" / "*.jsonl"):
    for line in lines(f):
      let j = parseJson(line)
      ledger.add Sent(id: j["id"].getStr, client: j["client"].getStr,
        verb: j["method"].getStr, path: j["path"].getStr.split('?')[0],
        key: j["key"].getStr, status: j["status"].getInt,
        order: j["order"].getStr, error: j["error"].getStr,
        trace: j["trace"].getStr, replayed: j["replayed"].getBool)

  var logged: Table[string, Logged]            # by request id
  var anonymous, logStatus, ledgerStatus, metricStatus: CountTable[int]
  var logSeries, metricSeries: CountTable[string]   # instance + labels
  var causes: CountTable[string]               # request id -> exception lines
  var started, stopped: seq[string]
  var addresses: HashSet[string]               # of the clients
  for s in ledger: addresses.incl s.client
  for f in walkFiles(results / "logs" / "*.log"):
    var instance = ""
    for line in lines(f):
      let j = parseJson(line)                  # a line that is not JSON raises
      case j["event"].getStr
      of "started":
        instance = j["instance"].getStr
        started.add instance
      of "stopped": stopped.add instance
      of "exception":
        causes.inc j["request_id"].getStr
        if "SQLSTATE 42P01" notin j["message"].getStr:
          problem "an unexpected exception: " & line
      of "request":
        let (id, status) = (j["request_id"].getStr, j["status"].getInt)
        logStatus.inc status
        logSeries.inc instance & " " & j["route"].getStr & " " & $status
        if id.len == 0:
          anonymous.inc status
          if j["client"].getStr notin addresses:
            problem "not a client's address: " & j["client"].getStr
        elif id in logged: problem "logged twice: " & id
        else:
          logged[id] = Logged(instance: instance, client: j["client"].getStr,
                              trace: j["trace_id"].getStr, status: status)
      else: discard
  if started.sorted != stopped.sorted: problem "a replica did not stop cleanly"

  var finals: HashSet[string]
  for f in walkFiles(results / "metrics" / "*.prom"):
    let page = readFile(f)
    let instance = instanceOf(page)
    if metric(page, "orders_drained") == 1: finals.incl instance
    if metric(page, "orders_log_lines_dropped_total") != 0: problem "log lines were dropped"
    for line in page.splitLines():
      if line.startsWith("orders_http_requests_total{"):
        let count = line[line.rfind(' ') + 1 .. ^1].parseInt
        let route = line.split("route=\"")[1].split('"')[0]
        let status = line.split("status=\"")[1].split('"')[0].parseInt
        metricStatus.inc status, count
        metricSeries.inc instance & " " & (if route == "unmatched": "" else: route) &
          " " & $status, count
  for i in started:
    if i notin finals: problem "no final metrics from " & i
  if started.len != 2 * (1 + expectReplacements):
    problem $started.len & " replicas ran, not " & $(2 * (1 + expectReplacements))

  # --- ledger and log, request by request ---
  var unanswered, unansweredLogged = 0
  var rawByStatus: CountTable[int]
  for s in ledger:
    ledgerStatus.inc s.status
    if s.id.len == 0:
      rawByStatus.inc s.status
      continue
    if s.id notin logged:
      if s.status != 0: problem "not logged: " & s.id & " " & $s.status
      else: inc unanswered
      continue
    let l = logged[s.id]
    if s.status == 0:
      inc unanswered
      inc unansweredLogged
    if l.status != s.status:
      problem s.id & " " & s.verb & " " & s.path & ": the client saw " & $s.status &
        " (" & s.error & "), the log says " & $l.status
    if l.client != s.client:
      problem s.id & ": logged for " & l.client & ", sent by " & s.client
    if l.trace != s.trace: problem s.id & ": trace id " & l.trace
  var sentIds: HashSet[string]
  for s in ledger: sentIds.incl s.id
  for id in logged.keys:
    if id notin sentIds: problem "logged but never sent: " & id
  if anonymous != rawByStatus:
    problem "requests without an id: sent " & $rawByStatus & ", logged " & $anonymous

  # --- log and metrics, replica by replica ---
  if logSeries != metricSeries: problem "log and metrics differ by replica, route or status"

  # --- exceptions ---
  for s in ledger:
    if s.id.len > 0 and (s.status == 500) != (causes.getOrDefault(s.id) == 1):
      problem s.id & ": status " & $s.status & " with " & $causes.getOrDefault(s.id) &
        " exception lines"

  # --- ledger and database ---
  var rows: Table[string, seq[string]]         # key -> tenant, id, status, events
  var perKey: CountTable[string]
  var csv: CsvParser
  csv.open(results / "orders.csv")
  csv.readHeaderRow()
  while csv.readRow():
    let key = csv.rowEntry("tenant_id") & " " & csv.rowEntry("idempotency_key")
    if rows.hasKeyOrPut(key, @[csv.rowEntry("id"), csv.rowEntry("status"),
                               csv.rowEntry("created"), csv.rowEntry("cancelled")]):
      problem "two rows for " & key
    perKey.inc csv.rowEntry("idempotency_key")
    if csv.rowEntry("created") != "1": problem "events of " & key
    if (csv.rowEntry("cancelled") == "1") != (csv.rowEntry("status") == "cancelled"):
      problem "status and events differ: " & key
  csv.close()
  var ids: Table[string, string]               # order id -> status in the database
  for r in rows.values: ids[r[0]] = r[1]
  var confirmed, uncertain: HashSet[string]
  var replies = 0
  for s in ledger:
    if s.verb != "POST" or s.path != "/orders" or s.key.len == 0: continue
    if s.status == 201:
      inc replies
      confirmed.incl s.key
      if s.order notin ids: problem "no row for order " & s.order
      # "sec-1" was sent by two tenants on purpose; every other key has one row.
      elif perKey[s.key] != (if s.key == "sec-1": 2 else: 1):
        problem $perKey[s.key] & " rows for key " & s.key
    elif s.status in [0, 503]: uncertain.incl s.key
  var orderOf: Table[string, string]
  for s in ledger:
    if s.verb == "POST" and s.path == "/orders" and s.status == 201 and s.key != "sec-1":
      if orderOf.mgetOrPut(s.key, s.order) != s.order:
        problem "key " & s.key & " was answered with two orders"
  var onlyUncertain = 0
  for key in perKey.keys:
    if key notin confirmed:
      if key in uncertain: inc onlyUncertain
      else: problem "a row nobody was told of: " & key
  for s in ledger:
    if s.path.endsWith("/cancel") and s.status == 200 and
       ids.getOrDefault(s.path.split('/')[2]) != "cancelled":
      problem "cancelled for the client, not in the database: " & s.path

  # --- keys answered by a replica and again by another ---
  var answeredBy: Table[string, HashSet[string]]
  for s in ledger:
    if s.verb == "POST" and s.path == "/orders" and s.status == 201 and s.id in logged:
      answeredBy.mgetOrPut(s.key, initHashSet[string]()).incl logged[s.id].instance
  var moved, retried = 0
  for set in answeredBy.values:
    if set.len > 1: inc moved
  for i, s in ledger:
    if s.status == 0 and s.key.len > 0 and s.key in confirmed: inc retried
  if moved == 0: problem "no key was answered by two replicas"

  # --- requests a replica carried out and then left without an answer ---
  # The retry of such a request finds the order of the first try. A drain must not do
  # that to anyone, even where the retry hides it. (Keys sent twice at once are left
  # out: there the retry may find the other request's order.)
  var open, known: HashSet[string]
  for s in ledger:
    if s.verb != "POST" or s.path != "/orders" or s.key.startsWith("race-"): continue
    if s.status == 0:
      if s.key notin known: open.incl s.key
    elif s.status == 201:
      if s.replayed and s.key in open and s.key notin known:
        problem "carried out but never answered: " & s.key
      known.incl s.key

  # --- the table ---
  echo "  status   client      log  metrics"
  var all: seq[int]
  for t in [ledgerStatus, logStatus, metricStatus]:
    for k in t.keys:
      if k notin all: all.add k
  for k in sorted(all):
    echo "  ", align(if k == 0: "none" else: $k, 6), align($ledgerStatus.getOrDefault(k), 9),
      align($logStatus.getOrDefault(k), 9), align($metricStatus.getOrDefault(k), 9)
    if k != 0 and (ledgerStatus.getOrDefault(k) != logStatus.getOrDefault(k) or
                   logStatus.getOrDefault(k) != metricStatus.getOrDefault(k)):
      problem "totals differ for status " & $k
  echo "  ", unanswered, " requests got no response and were sent again; the servers logged ",
    unansweredLogged, " of them"
  echo "  ", rows.len, " rows for ", confirmed.len, " confirmed keys (", replies,
    " confirmations) and ", onlyUncertain, " whose only answer was a 503"
  echo "  ", moved, " keys were answered by more than one replica, ", retried,
    " after a request without a response"
  check problems == 0, $problems & " mismatches"
