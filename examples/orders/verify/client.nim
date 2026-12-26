## The HTTP client side of the checks: nim-navi, one retry rule, and a ledger
## that has a line for every request put on the wire.

import std/[json, monotimes, os, streams, strutils, sysrand]
import navi/chronos

type
  Proto* = enum h1 = "HTTP/1.1", h2 = "HTTP/2"

  Ledger* = ref object
    file: FileStream
    phase, address: string
    sent: int
    retries*: int

  Client* = ref object
    proto*: Proto
    navi: Navi
    ledger: Ledger
    base: string

  Answer* = object
    status*: int
    body*: string
    headers*: Headers
    retried*: bool

  Failed* = object of CatchableError   ## a request the client had to give up on

const
  apiBase* = "https://orders:8443"
  results* = "/results"

proc fail*(msg: string) {.noreturn.} = raise newException(Failed, msg)

proc nowMs*(): int64 = getMonoTime().ticks div 1_000_000

proc randomHex(bytes: int): string =
  for b in urandom(bytes): result.add toHex(b).toLowerAscii

proc openLedger*(phase: string): Ledger =
  createDir(results / "ledger")
  let name = phase & "-" & randomHex(4)
  # The address other containers on the network see this one at.
  let address = readFile("/etc/hosts").strip().splitLines()[^1].splitWhitespace()[0]
  Ledger(phase: name, address: address,
         file: openFileStream(results / "ledger" / name & ".jsonl", fmWrite))

proc close*(l: Ledger) = l.file.close()

proc nextId*(l: Ledger): string =
  inc l.sent
  l.phase & "-" & $l.sent

proc note*(l: Ledger, id, proto, verb, path, key: string, status: int, error = "",
           order = "", trace = "", replayed = false) =
  ## `status` 0: no response came.
  l.file.writeLine($(%*{"id": id, "client": l.address, "proto": proto,
    "method": verb, "path": path, "key": key, "status": status, "error": error,
    "order": order, "trace": trace,
    "replayed": replayed}))

proc newNaviFor(proto: Proto): Navi =
  var config = initNaviConfig()
  config.http = if proto == h1: {H1} else: {H2}
  config.tls.caFile = "/certs/ca.pem"
  config.throwHttpErrors = false
  config.maxRedirects = 0
  config.retry.limit = 0
  # Not even when a pooled connection turns out to be closed: the ledger must have a
  # line for each attempt.
  config.retry.noReplay = true
  config.maxIdleConnsPerHost = 64
  config.timeouts.connect = 10_000
  config.timeouts.total = 30_000
  newNavi(config)

proc newClient*(ledger: Ledger, proto: Proto, base = apiBase): Client =
  Client(proto: proto, ledger: ledger, base: base, navi: newNaviFor(proto))

proc close*(c: Client): Future[void] {.async.} = await c.navi.close()

proc send*(c: Client, verb: HttpVerb, path: string, headers: seq[(string, string)] = @[],
           body = "", key = "", retry = true): Future[Answer] {.async.} =
  ## One request. It may be repeated once, on a new connection, and only if the
  ## first was turned away by a GOAWAY or its connection closed before a byte of
  ## the response (navi's UnprocessedError and KeepAliveRaceError).
  var navi = c.navi
  for attempt in 1 .. 2:
    let id = c.ledger.nextId()
    var hs = initHeaders()
    for (n, v) in headers: hs.add(n, v)
    hs["x-request-id"] = id
    if key.len > 0: hs["idempotency-key"] = key
    let trace = randomHex(16)
    hs["traceparent"] = "00-" & trace & "-00f067aa0ba902b7-01"
    var error = ""
    var again = false
    try:
      let r = await navi.request(verb, c.base & path, headers = hs, body = body)
      if r.httpVersion != $c.proto and not (c.proto == h2 and r.httpVersion.startsWith("HTTP/2")):
        fail("answered over " & r.httpVersion & " instead of " & $c.proto)
      var order = ""
      if r.status in {200, 201} and path.startsWith("/orders") and r.body.startsWith("{"):
        order = r.data{"id"}.getStr
      c.ledger.note(id, $c.proto, $verb, path, key, r.status,
                    order = order, trace = trace,
                    replayed = r.headers.get("idempotent-replayed", "") == "true")
      if attempt == 2: await navi.close()
      return Answer(status: r.status, body: r.body, headers: r.headers,
                    retried: attempt == 2)
    except CancelledError as e: raise e
    except UnprocessedError as e: (error, again) = ("unprocessed: " & e.msg, true)
    except KeepAliveRaceError as e: (error, again) = ("closed: " & e.msg, true)
    except CatchableError as e: error = $e.name & ": " & e.msg
    c.ledger.note(id, $c.proto, $verb, path, key, 0, error, trace = trace)
    if attempt == 2: await navi.close()
    if not (again and retry) or attempt == 2:
      fail($c.proto & " " & $verb & " " & path & " (" & id & "): " & error)
    inc c.ledger.retries
    navi = newNaviFor(c.proto)
    navi.jar = c.navi.jar
  fail("unreachable")

proc everyAttemptCounts*() {.async.} =
  ## The ledger must have a line for each request that goes on the wire. The replicas
  ## cannot tell when one is missing: they never read a request that meets a closing
  ## connection. So here a server counts, that closes each connection on its second
  ## request without an answer.
  var received = 0
  proc serve(server: StreamServer, conn: StreamTransport) {.async: (raises: []).} =
    try:
      for i in 1 .. 2:
        if (await conn.readLine()).len == 0: break          # the client closed it
        while (await conn.readLine()).len > 0: discard     # no request has a body
        inc received
        if i == 1:
          discard await conn.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    except CatchableError: discard
    await conn.closeWait()
  let server = createStreamServer(initTAddress("127.0.0.1:0"), serve)
  server.start()
  let ledger = Ledger(phase: "attempts", file: openFileStream("/dev/null", fmWrite))
  let c = newClient(ledger, h1, "http://127.0.0.1:" & $server.localAddress.port.int)
  for (verb, key) in [(GET, ""), (GET, ""), (POST, ""), (POST, "k")]:
    if (await c.send(verb, "/", key = key)).status != 200: fail("no answer")
  await c.close()
  server.stop()
  await server.closeWait()
  if received != ledger.sent or ledger.retries == 0:
    fail($received & " requests on the wire, " & $ledger.sent & " in the ledger")
  echo "  ", received, " requests on the wire and in the ledger, ", ledger.retries, " of them repeats"

# --- the accounts run.sh made up ------------------------------------------

type
  User* = object
    tenant*, email*, password*: string
  Accounts* = object
    tenants*: seq[string]
    tokens*: seq[string]        ## one per tenant, same order
    users*: seq[User]

proc loadAccounts*(): Accounts =
  for t in parseFile("/secrets/seed.json")["tenants"]:
    result.tenants.add t["id"].getStr
    result.tokens.add t["tokens"][0].getStr
    for u in t["users"]:
      result.users.add User(tenant: t["id"].getStr, email: u["email"].getStr,
                            password: u["password"].getStr)

proc bearer*(token: string): seq[(string, string)] =
  @[("authorization", "Bearer " & token)]

const jsonType* = ("content-type", "application/json")

proc loginBody*(u: User): string =
  $ %*{"tenant": u.tenant, "email": u.email, "password": u.password}

proc orderBody*(reference: string, quantity = 1): string =
  $ %*{"currency": "EUR", "reference": reference,
       "items": [{"sku": "A-1", "quantity": quantity, "unitPriceCents": 1250},
                 {"sku": "B.2", "quantity": 2, "unitPriceCents": 99}]}

template check*(cond: bool, msg: string) =
  if not cond: fail(msg)

proc cookieOf*(a: Answer): string =
  ## name=value of the Set-Cookie header.
  a.headers.get("set-cookie", "").split(';')[0]

# --- the replicas' own metrics --------------------------------------------

proc fetchPlain*(url: string): Future[string] {.async.} =
  var config = initNaviConfig()
  config.retry.limit = 0
  config.timeouts.total = 1500
  let navi = newNavi(config)
  try: result = (await navi.get(url)).body
  finally: await navi.close()

proc metric*(page, name: string): float =
  ## The value of a series without labels.
  for line in page.splitLines():
    if line.startsWith(name & " "): return parseFloat(line[name.len + 1 .. ^1])
  fail("no metric " & name)

proc instanceOf*(page: string): string =
  const start = "orders_instance_info{instance=\""
  for line in page.splitLines():
    if line.startsWith(start): return line[start.len .. ^1].split('"')[0]
  fail("no instance in the metrics")
