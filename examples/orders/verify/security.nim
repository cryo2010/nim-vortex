## Attacks on the sessions and the tenant boundary, and requests that vortex
## itself has to turn away.

import std/[json, net, os, strutils]
import navi/chronos
import client

proc json(a: Answer): JsonNode = parseJson(a.body)

proc expect(a: Answer, status: int, what: string, code = "") =
  check a.status == status, what & ": got " & $a.status & " " & a.body
  if code.len > 0:
    check a.json["error"]["code"].getStr == code, what & ": " & a.body
  echo "  ok ", status, " ", what

proc security*() {.async.} =
  let ledger = openLedger("security")
  let accounts = loadAccounts()
  # Every request goes on a new client, so navi's cookie jar never adds a cookie.
  var proto = h1
  proc ask(verb: HttpVerb, path: string, headers: seq[(string, string)] = @[],
           body = "", key = ""): Future[Answer] {.async.} =
    let c = newClient(ledger, proto)
    proto = if proto == h1: h2 else: h1
    result = await c.send(verb, path, headers, body, key)
    await c.close()
  proc order(headers: seq[(string, string)], key: string): Future[Answer] =
    ask(POST, "/orders", headers & jsonType, orderBody(key), key)

  let (alice, bob) = (accounts.users[0], accounts.users[1])
  let mallory = accounts.users[^1]
  check alice.tenant == bob.tenant and mallory.tenant != alice.tenant, "test accounts"

  proc signIn(u: User, headers: seq[(string, string)] = @[]):
      Future[tuple[cookie, csrf, setCookie: string]] {.async.} =
    let a = await ask(POST, "/login", headers & jsonType, loginBody(u))
    check a.status == 200, "login: " & a.body
    return (a.cookieOf, a.json["csrfToken"].getStr, a.headers.get("set-cookie", ""))

  # The cookie itself.
  let a = await signIn(alice)
  for part in ["__Host-session=", "Secure", "HttpOnly", "SameSite=Lax", "Path=/"]:
    check part in a.setCookie, "Set-Cookie lacks " & part
  expect await ask(GET, "/orders", @[("cookie", a.cookie)]), 200, "a session reads orders"

  # Session fixation: an id from before the login is never the one after it.
  const planted = "__Host-session=attacker-chosen-id"
  let fixed = await signIn(bob, @[("cookie", planted)])
  check fixed.cookie.split('.')[0] != planted, "a planted session id was adopted"
  expect await ask(GET, "/orders", @[("cookie", planted)]), 401, "a planted session id"
  let before = await signIn(bob)
  let after = await signIn(bob, @[("cookie", before.cookie)])
  check before.cookie != after.cookie, "login kept the session id"
  expect await ask(GET, "/orders", @[("cookie", before.cookie)]), 401,
         "the session from before a new login"
  expect await ask(GET, "/orders", @[("cookie", after.cookie)]), 200, "the one after it"

  # CSRF.
  expect await order(@[("cookie", a.cookie)], "csrf-none"), 403, "no CSRF token", "csrf"
  expect await order(@[("cookie", a.cookie), ("x-csrf-token", after.csrf)], "csrf-other"),
         403, "another session's CSRF token", "csrf"
  let mine = await order(@[("cookie", a.cookie), ("x-csrf-token", a.csrf)], "sec-1")
  expect mine, 201, "the session's own CSRF token"
  let id = mine.json["id"].getStr
  expect await ask(POST, "/orders/" & id & "/cancel", @[("cookie", a.cookie)]), 403,
         "cancel without a CSRF token", "csrf"
  expect await ask(POST, "/logout", @[("cookie", a.cookie)]), 403,
         "logout without a CSRF token", "csrf"
  expect await order(bearer(accounts.tokens[0]), "sec-2"), 201, "a bearer token needs none"
  expect await order(@[("cookie", a.cookie), ("authorization", "Bearer nonsense")], "sec-3"),
         401, "a bad bearer token beside a good cookie"

  # Tampering: flip each part of the cookie.
  let value = a.cookie.split('=', 1)[1]
  let dot = value.find('.')
  for (what, at) in [("id", 0), ("signature", dot + 1)]:
    var forged = value
    forged[at] = if forged[at] == 'a': 'b' else: 'a'
    expect await ask(GET, "/orders", @[("cookie", "__Host-session=" & forged)]), 401,
           "a cookie with a changed " & what
  expect await ask(GET, "/orders", @[("cookie", "__Host-session=" & value[0 ..< dot])]),
         401, "a cookie without its signature"

  # Another tenant's orders look like ones that do not exist.
  let m = await signIn(mallory)
  let other = @[("cookie", m.cookie), ("x-csrf-token", m.csrf)]
  expect await ask(GET, "/orders/" & id, other), 404, "another tenant's order", "not_found"
  expect await ask(POST, "/orders/" & id & "/cancel", other), 404,
         "cancelling another tenant's order", "not_found"
  let list = await ask(GET, "/orders?limit=100", other)
  check id notin list.body, "another tenant's order is listed"
  let same = await order(other, "sec-1")
  expect same, 201, "the same Idempotency-Key at another tenant"
  check same.json["id"].getStr != id, "idempotency keys are shared between tenants"
  expect await ask(GET, "/orders/" & id, @[("cookie", a.cookie)]), 200, "the owner still sees it"

  # Logins.
  var wrong = alice
  wrong.password = "wrong"
  expect await ask(POST, "/login", @[jsonType], loginBody(wrong)), 401, "a wrong password",
         "invalid_credentials"
  wrong = mallory
  wrong.tenant = alice.tenant
  expect await ask(POST, "/login", @[jsonType], loginBody(wrong)), 401,
         "a user of another tenant", "invalid_credentials"
  wrong.email = "guess@example.com"
  var limited = 0
  for i in 1 .. 40:
    let r = await ask(POST, "/login", @[jsonType], loginBody(wrong))
    if r.status == 429: inc limited else: check r.status == 401, "guessing: " & r.body
  check limited > 0, "password guessing is not limited"
  echo "  ok 429 after a run of wrong passwords"
  # One password at many accounts, all at once.
  limited = 0
  var tries: seq[Future[Answer]]
  for i in 1 .. 40:
    wrong.email = "guess" & $i & "@example.com"
    tries.add ask(POST, "/login", @[jsonType], loginBody(wrong))
  for t in tries:
    let r = await t
    # 503: on a busy host the hashes of the first ones can hold up the others for long.
    if r.status == 429: inc limited else: check r.status in [401, 503], "guessing: " & r.body
  check limited > 0, "guessing at many accounts is not limited"
  echo "  ok 429 after guesses at many accounts"

  # Input.
  for (body, status, code) in [
      ("", 400, "malformed_json"), ("{", 400, "malformed_json"),
      ("{} x", 400, "malformed_json"), ("\xff\xfe", 400, "malformed_json"),
      ("[".repeat(20_000), 400, "malformed_json"), ("[]", 422, "validation_failed"),
      ("null", 422, "validation_failed"), ("{}", 422, "validation_failed"),
      ("""{"currency":"EUR","items":[{"sku":"a\u0000b","quantity":1,"unitPriceCents":1}]}""",
       422, "validation_failed"),
      ("""{"currency":"EUR","items":[{"sku":"a","quantity":99999999999999999999,"unitPriceCents":1.5}]}""",
       422, "validation_failed"),
      ("""{"currency":"EUR","x":1,"items":[{"sku":"a","quantity":"1","unitPriceCents":-1}]}""",
       422, "validation_failed")]:
    let r = await ask(POST, "/orders", bearer(accounts.tokens[0]) & jsonType, body, "bad-input")
    expect r, status, "body " & body[0 ..< min(body.len, 40)].escape, code
    if body.startsWith("""{"currency":"EUR","x"""):
      var fields: seq[string]
      for f in r.json["error"]["fields"]: fields.add f["field"].getStr
      check fields == @["x", "items[0].quantity", "items[0].unitPriceCents"],
            "fields " & $fields
  expect await ask(POST, "/orders", bearer(accounts.tokens[0]) & jsonType, orderBody("x")),
         400, "no Idempotency-Key", "idempotency_key_required"
  expect await ask(POST, "/orders", bearer(accounts.tokens[0]), orderBody("x"), "text"),
         415, "a body that is not JSON", "unsupported_media_type"
  for q in ["cursor=nonsense", "cursor=MTotNQ", "limit=0", "limit=101", "limit=x"]:
    expect await ask(GET, "/orders?" & q, bearer(accounts.tokens[0])), 400, q
  ledger.close()

proc cookies*(file: string, status: int) {.async.} =
  ## The sessions a load run left open: do they still work?
  let ledger = openLedger("cookies")
  let c = newClient(ledger, h2)
  for cookie in parseFile(results / file):
    expect await c.send(GET, "/orders?limit=1", @[("cookie", cookie.getStr)]), status,
           "a session of " & file
  await c.close()
  ledger.close()

proc fault*() {.async.} =
  ## run.sh has renamed the orders table, so every statement on it raises.
  let ledger = openLedger("fault")
  let auth = bearer(loadAccounts().tokens[0])
  for proto in Proto:
    let c = newClient(ledger, proto)
    for a in [await c.send(GET, "/orders", auth),
              await c.send(POST, "/orders", auth & jsonType, orderBody("fault"), "fault")]:
      expect a, 500, "an exception in a blocking: body over " & $proto
      check a.body == "500 Internal Server Error", "the 500 says: " & a.body
    await c.close()
  ledger.close()

# --- requests navi cannot be made to send ----------------------------------

proc rejects*() =
  let ledger = openLedger("rejects")
  let ctx = newContext(caFile = "/certs/ca.pem")
  proc raw(what, bytes: string, status: int) =
    let s = newSocket()
    ctx.wrapSocket(s)
    s.connect("orders", Port(8443), 5000)
    s.send(bytes)
    let line = s.recvLine(timeout = 15_000)
    s.close()
    let got = if line.startsWith("HTTP/1.1 "): parseInt(line[9 .. 11]) else: 0
    ledger.note("", "HTTP/1.1", "", "", "", got)
    check got == status, what & ": " & line
    echo "  ok ", status, " ", what
  const host = "Host: orders\r\n"
  raw("a request line that is not one", "nonsense\r\n\r\n", 400)
  raw("two lengths", "POST /orders HTTP/1.1\r\n" & host &
      "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", 400)
  raw("no Host", "GET /healthz HTTP/1.1\r\n\r\n", 400)
  raw("an unknown version", "GET /healthz HTTP/3.7\r\n" & host & "\r\n", 505)
  raw("a 20 KiB header", "GET /healthz HTTP/1.1\r\n" & host & "X: " &
      'x'.repeat(20 * 1024) & "\r\n\r\n", 431)
  raw("a 20 KiB path", "GET /" & 'x'.repeat(20 * 1024) & " HTTP/1.1\r\n" & host & "\r\n", 414)
  ledger.close()
