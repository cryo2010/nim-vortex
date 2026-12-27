## Open-loop load: requests start on a fixed schedule whether or not earlier ones
## were answered, as independent clients do. Every answer is checked.

import std/[algorithm, json, math, os, random, sets, strutils]
import navi/chronos
import client

type
  Placed = object               ## an order known to exist
    account: int
    key, body, id: string
  Browser = ref object
    client: Client
    csrf, cookie: string
    account: int
  Load = ref object
    accounts: Accounts
    ledger: Ledger
    clients: array[Proto, seq[Client]]
    browsers: seq[Browser]
    placed: seq[Placed]
    allow503: bool
    rng: Rand
    started, finished, refused, visits: int
    lastVisitMs: int64
    failures: seq[string]
    latencies: seq[float]

  Refused = object of CatchableError   ## a 503 while the database is away

proc pick(l: Load, proto: Proto): Client = l.rng.sample(l.clients[proto])

proc expect(l: Load, a: Answer, status: int, what: string) =
  if a.status == 503 and l.allow503:
    check a.headers.get("retry-after", "").len > 0, what & ": 503 without Retry-After"
    raise newException(Refused, what)
  check a.status == status, what & ": " & $a.status & " instead of " & $status &
    " " & a.body[0 ..< min(a.body.len, 200)]

proc signIn(l: Load, proto: Proto, account: int): Future[Browser] {.async.} =
  ## A browser has a client of its own; navi's cookie jar holds the session.
  let b = Browser(client: newClient(l.ledger, proto))
  let user = l.accounts.users[account]
  b.account = l.accounts.tenants.find(user.tenant)
  let a = await b.client.send(POST, "/login", @[jsonType], loginBody(user))
  l.expect(a, 200, "login")
  b.csrf = parseJson(a.body)["csrfToken"].getStr
  b.cookie = a.cookieOf
  return b

proc create(l: Load, c: Client, auth: seq[(string, string)], account: int) {.async.} =
  let key = "key-" & l.ledger.nextId()
  let body = orderBody(key, l.rng.rand(1 .. 50))
  let a = await c.send(POST, "/orders", auth & jsonType, body, key)
  l.expect(a, 201, "create")
  l.placed.add Placed(account: account, key: key, body: body,
                      id: parseJson(a.body)["id"].getStr)

proc visit(l: Load, proto: Proto) {.async.} =
  ## Sign in, order, sign out, and find the session gone.
  inc l.visits
  let b = await l.signIn(proto, l.visits mod l.accounts.users.len)
  try:
    await l.create(b.client, @[("x-csrf-token", b.csrf)], b.account)
    l.expect(await b.client.send(POST, "/logout", @[("x-csrf-token", b.csrf)]), 204, "logout")
    l.expect(await b.client.send(GET, "/orders", @[("cookie", b.cookie)]), 401,
             "a request after logout")
  finally: await b.client.close()

proc one(l: Load, proto: Proto) {.async.} =
  let c = l.pick(proto)
  let account = l.rng.rand(l.accounts.tokens.high)
  let auth = bearer(l.accounts.tokens[account])
  let dice = if l.placed.len == 0: 0 else: l.rng.rand(99)
  template earlier(): Placed = l.rng.sample(l.placed)
  if dice < 24: await l.create(c, auth, account)
  elif dice < 35:
    let b = l.rng.sample(l.browsers)
    await l.create(b.client, @[("x-csrf-token", b.csrf)], b.account)
  elif dice < 47:
    let p = earlier()           # often placed at a replica that is gone by now
    let a = await c.send(POST, "/orders", bearer(l.accounts.tokens[p.account]) & jsonType,
                         " " & p.body, p.key)
    l.expect(a, 201, "repeated key")
    check parseJson(a.body)["id"].getStr == p.id, "a repeated key made a second order"
    check a.headers.get("idempotent-replayed", "") == "true", "replay is not marked"
  elif dice < 50:
    let p = earlier()
    l.expect(await c.send(POST, "/orders", bearer(l.accounts.tokens[p.account]) & jsonType,
             orderBody("different"), p.key), 422, "key reused for another body")
  elif dice < 55:
    let key = "race-" & l.ledger.nextId()
    let other = l.pick(if proto == h1: h2 else: h1)
    let first = c.send(POST, "/orders", auth & jsonType, orderBody(key), key)
    let second = other.send(POST, "/orders", auth & jsonType, orderBody(key), key)
    await allFutures(first, second)
    let (a, b) = (await first, await second)
    l.expect(a, 201, "first of two at once")
    l.expect(b, 201, "second of two at once")
    check parseJson(a.body)["id"] == parseJson(b.body)["id"], "one key made two orders"
  elif dice < 70:
    let p = earlier()
    let a = await c.send(GET, "/orders/" & p.id, bearer(l.accounts.tokens[p.account]))
    l.expect(a, 200, "get")
    check parseJson(a.body)["id"].getStr == p.id, "wrong order"
  elif dice < 77:
    let a = await c.send(GET, "/orders?limit=10", auth)
    l.expect(a, 200, "list")
    let page = parseJson(a.body)
    if page["nextCursor"].kind == JString:
      let b = await c.send(GET, "/orders?limit=10&cursor=" & page["nextCursor"].getStr, auth)
      l.expect(b, 200, "next page")
      var seen: HashSet[string]
      for list in [page, parseJson(b.body)]:
        for o in list["orders"]:
          check not seen.containsOrIncl(o["id"].getStr), "an order is on two pages"
  elif dice < 83:
    let p = earlier()
    let a = await c.send(POST, "/orders/" & p.id & "/cancel",
                         bearer(l.accounts.tokens[p.account]))
    l.expect(a, 200, "cancel")
    check parseJson(a.body)["status"].getStr == "cancelled", "not cancelled"
  elif dice < 85: l.expect(await c.send(GET, "/healthz"), 200, "healthz")
  elif dice < 88:
    l.expect(await c.send(GET, "/orders/ord_" & "0".repeat(24), auth), 404, "unknown order")
  elif dice < 90: l.expect(await c.send(GET, "/no/such/path"), 404, "unknown path")
  elif dice < 92: l.expect(await c.send(PUT, "/orders", auth), 405, "wrong method")
  elif dice < 94:
    l.expect(await c.send(POST, "/orders", auth & jsonType, "{\"items\":[", "k"), 400, "bad JSON")
  elif dice < 96:
    l.expect(await c.send(POST, "/orders", auth & jsonType, "{\"items\":[]}", "k"), 422, "invalid order")
  elif dice < 97: l.expect(await c.send(GET, "/orders"), 401, "no credentials")
  elif dice < 98:
    l.expect(await c.send(POST, "/orders", auth & jsonType, 'x'.repeat(40 * 1024), "k"),
             413, "too large")
  elif nowMs() - l.lastVisitMs > 400:   # logins are limited per account
    l.lastVisitMs = nowMs()
    await l.visit(proto)
  else: l.expect(await c.send(GET, "/healthz"), 200, "healthz")

proc timed(l: Load, proto: Proto, dueMs: int64) {.async: (raises: []).} =
  try:
    await l.one(proto)
    # From when it was due, so time spent waiting for the client counts as well.
    l.latencies.add float(nowMs() - dueMs)
  except Refused: inc l.refused
  except CatchableError as e: l.failures.add e.msg
  inc l.finished

proc percentile(sorted: seq[float], p: float): float =
  if sorted.len == 0: 0.0 else: sorted[min(sorted.high, int(ceil(p * sorted.len.float)) - 1)]

proc runLoad*(phase: string, rate: array[Proto, int], maxSeconds: int, stopFile: string,
              allow503: bool) {.async.} =
  ## Runs until `stopFile` exists or `maxSeconds` are over. Raises on any failure.
  let l = Load(accounts: loadAccounts(), ledger: openLedger(phase), allow503: allow503,
               rng: initRand(430))
  for i in 1 .. 2: l.clients[h1].add newClient(l.ledger, h1)
  for i in 1 .. 4: l.clients[h2].add newClient(l.ledger, h2)
  for i in 0 .. 3: l.browsers.add await l.signIn(Proto(i mod 2), i * 4)
  writeFile(results / phase & ".running", "")
  let start = nowMs()
  var due: array[Proto, int]
  var lateMs = 0'i64
  while nowMs() - start < maxSeconds * 1000 and
        (stopFile == "none" or not fileExists(results / stopFile)):
    for proto in Proto:
      while true:
        let at = start + int64(due[proto]) * 1000 div rate[proto]
        if at > nowMs(): break
        lateMs = max(lateMs, nowMs() - at)
        inc due[proto]
        inc l.started
        asyncSpawn l.timed(proto, at)
    await sleepAsync(2.milliseconds)
  let seconds = float(nowMs() - start) / 1000
  while l.finished < l.started: await sleepAsync(10.milliseconds)
  for list in l.clients:
    for c in list: await c.close()
  var cookies = newJArray()
  for b in l.browsers:
    cookies.add %b.cookie
    await b.client.close()
  writeFile(results / phase & ".cookies", $cookies)
  l.ledger.close()
  sort l.latencies
  echo phase, ": ", l.started, " operations in ", seconds.formatFloat(ffDecimal, 1),
    " s (", rate[h1], "/s h1, ", rate[h2], "/s h2), ", l.ledger.retries, " retried once, ",
    l.refused, " refused with 503, ", l.failures.len, " failed; ms p50 ",
    percentile(l.latencies, 0.5).int, ", p99 ", percentile(l.latencies, 0.99).int,
    ", max ", percentile(l.latencies, 1).int, "; schedule at most ", lateMs, " ms late"
  for i, f in l.failures:
    if i < 20: echo "  FAILED ", f
  check l.failures.len == 0, phase & ": " & $l.failures.len & " operations failed"
  check allow503 or l.refused == 0, "refused"
