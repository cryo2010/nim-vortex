## The public API. Every route that needs the database is one `blocking:` body on
## a worker thread, holding its whole transaction.

import std/[atomics, httpcore, json, monotimes, strutils, tables]
import vortex
import apierror, auth, db, jsonlog, metrics, secrets, settings, validation

type Reply = object
  status: int
  body: string
  headers: seq[(string, string)]

var
  config: Settings              ## written once, before the server starts
  accountLimiter, addressLimiter: RateLimiter   ## of logins

proc cfg(): ptr Settings {.gcsafe.} =
  {.cast(gcsafe).}: addr config

proc reply(status: int, body: JsonNode, headers: seq[(string, string)] = @[]): Reply =
  Reply(status: status, body: $body, headers: headers)

proc unavailable(msg: string): ref ApiError =
  newApiError(503, "unavailable", msg, headers = @[("Retry-After", "1")])

# --- running a handler on a worker ----------------------------------------

type Handler = proc (req: Request): Reply {.nimcall, gcsafe.}

proc attempt(req: Request, handler: Handler): Reply =
  ## Run `handler` on this worker's connection. A connection found dead (Postgres
  ## restarted) is replaced and the handler runs once more: every write below may
  ## be repeated (a logout that had taken effect is then a 401). After a timeout it
  ## is not: the database is too slow already.
  for again in [false, true]:
    try:
      connect(cfg().databaseUrl, cfg().dbTimeoutMs)
      return handler(req)
    except DbUnavailable as e:
      if again or not e.lost:
        var f: Fields
        f.add "message", e.msg
        log "database_unavailable", f
        raise unavailable("the database is not available")

proc serve(req: Request, res: Response, received: int64, handler: Handler) =
  var r: Reply
  try:
    let waitedMs = (getMonoTime().ticks - received) div 1_000_000
    if waitedMs > cfg().queueTimeoutMs:
      expiredInQueue.atomicInc()
      raise unavailable("the server is overloaded")
    r = attempt(req, handler)
  except ApiError as e:
    r = Reply(status: e.status, body: e.body, headers: e.headers)
  r.headers.add ("Content-Type", "application/json")
  r.headers.add ("Cache-Control", "no-store")
  res.send(HttpCode(r.status), r.body, r.headers)

proc onWorker(handler: Handler): RequestHandler =
  # Any exception `serve` lets through becomes a bare 500 and a call of onError.
  # With ORDERS_QUEUE requests waiting, vortex answers 503 without a worker.
  proc (req: Request, res: Response) {.gcsafe.} =
    let received = getMonoTime().ticks
    req.blocking(received, handler):
      serve(req, res, received, handler)

# --- sessions --------------------------------------------------------------

proc login(req: Request): Reply {.nimcall, gcsafe.} =
  let given = parseLogin(parseBody(req.mediaType, req.body))
  var allowed: bool
  {.cast(gcsafe).}:
    # The second bounds what one client can spend on password hashes, which cost a
    # worker some 100 ms each, and on trying one password at many accounts.
    allowed = accountLimiter.allow(req.remoteAddress & " " & given.tenant & " " & given.email) and
      addressLimiter.allow(req.remoteAddress)
  if not allowed:
    raise newApiError(429, "too_many_logins", "try again later",
                      headers = @[("Retry-After", "5")])
  let rows = query("select u.id, u.password_hash from users u " &
                   "where u.tenant_id = $1 and u.email = $2", given.tenant, given.email)
  if not checkPassword(given.password, if rows.len == 1: rows[0][1] else: ""):
    raise newApiError(401, "invalid_credentials", "unknown user or wrong password")
  # A new id at every login, never one the client brought: an id planted before
  # the login (session fixation) stays worthless, and the old session ends.
  let (user, id, csrf) = (rows[0][0], randomHex(32), randomHex(32))
  let previous = req.sessionId(cfg().sessionSecrets)
  let seconds = cfg().sessionHours * 3600
  transaction:
    if previous.len > 0:
      query("delete from sessions where id_hash = $1", sha256Hex(previous))
    query("delete from sessions where user_id = $1 and expires_at < now()", user)
    query("insert into sessions (id_hash, tenant_id, user_id, csrf_token, expires_at) " &
          "values ($1, $2, $3, $4, now() + make_interval(secs => $5::int))",
          sha256Hex(id), given.tenant, user, csrf, $seconds)
  reply(200, %*{"tenant": given.tenant, "user": user, "csrfToken": csrf,
                "expiresIn": seconds},
        @[sessionCookie(id, cfg().sessionSecrets, seconds)])

proc logout(req: Request): Reply {.nimcall, gcsafe.} =
  let who = req.authenticate(cfg().sessionSecrets)
  if who.session.len == 0:
    raise newApiError(400, "no_session", "an API token has no session to end")
  req.requireCsrf(who)
  query("delete from sessions where id_hash = $1", who.session)
  Reply(status: 204, headers: @[clearedCookie()])

# --- orders ----------------------------------------------------------------

const columns = "id, status, currency, reference, total_cents, items, " &
  "to_char(created_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')"

proc orderJson(row: Row): JsonNode =
  %*{"id": row[0], "status": row[1], "currency": row[2], "reference": row[3],
     "totalCents": parseBiggestInt(row[4]), "items": parseJson(row[5]),
     "createdAt": row[6]}

proc notFound(): ref ApiError = newApiError(404, "not_found", "no such order")

proc createOrder(req: Request): Reply {.nimcall, gcsafe.} =
  let who = req.authenticate(cfg().sessionSecrets)
  req.requireCsrf(who)
  let key = parseIdempotencyKey(req.header("idempotency-key"))
  let order = parseNewOrder(parseBody(req.mediaType, req.body))
  let items = $(%order.items)
  # Over the checked values, so other white space or field order is the same request.
  let hash = sha256Hex($ %*[order.currency, order.reference, items])
  let id = "ord_" & randomHex(12)
  transaction:
    # The unique index on (tenant_id, idempotency_key) decides: of two requests
    # with one key the second waits here for the first to commit, then finds its row.
    let created = query("insert into orders (id, tenant_id, idempotency_key, " &
      "request_hash, currency, reference, total_cents, items) " &
      "values ($1, $2, $3, $4, $5, $6, $7::bigint, $8::jsonb) " &
      "on conflict (tenant_id, idempotency_key) do nothing returning " & columns,
      id, who.tenant, key, hash, order.currency, order.reference, $order.total, items)
    if created.len == 1:
      result = reply(201, orderJson(created[0]), @[("Location", "/orders/" & id)])
      query("update orders set response = $2 where id = $1", id, result.body)
      query("insert into order_events (order_id, kind) values ($1, 'created')", id)
    else:
      let first = query("select id, request_hash, response from orders " &
        "where tenant_id = $1 and idempotency_key = $2", who.tenant, key)[0]
      if first[1] != hash:
        raise newApiError(422, "idempotency_key_reused",
          "this Idempotency-Key was used for a different order")
      result = Reply(status: 201, body: first[2],
        headers: @[("Location", "/orders/" & first[0]), ("Idempotent-Replayed", "true")])

proc getOrder(req: Request): Reply {.nimcall, gcsafe.} =
  let who = req.authenticate(cfg().sessionSecrets)
  let id = req.param("id")
  if not id.isOrderId: raise notFound()
  # Another tenant's order is a 404 like one that does not exist.
  let rows = query("select " & columns & " from orders where tenant_id = $1 and id = $2",
                   who.tenant, id)
  if rows.len == 0: raise notFound()
  reply(200, orderJson(rows[0]))

proc listOrders(req: Request): Reply {.nimcall, gcsafe.} =
  let who = req.authenticate(cfg().sessionSecrets)
  let params = req.query
  let limit = parseLimit(params.getOrDefault("limit"))
  let below = parseCursor(params.getOrDefault("cursor"))
  let rows = query("select " & columns & ", seq from orders " &
    "where tenant_id = $1 and seq < $2::bigint order by seq desc limit $3::int",
    who.tenant, $below, $(limit + 1))
  let orders = newJArray()
  for i in 0 ..< min(rows.len, limit): orders.add orderJson(rows[i])
  let next = if rows.len > limit: %encodeCursor(parseBiggestInt(rows[limit - 1][7]))
             else: newJNull()
  reply(200, %*{"orders": orders, "nextCursor": next})

proc cancelOrder(req: Request): Reply {.nimcall, gcsafe.} =
  let who = req.authenticate(cfg().sessionSecrets)
  req.requireCsrf(who)
  let id = req.param("id")
  if not id.isOrderId: raise notFound()
  transaction:
    let changed = query("update orders set status = 'cancelled' where tenant_id = $1 " &
      "and id = $2 and status = 'open' returning " & columns, who.tenant, id)
    if changed.len == 1:
      query("insert into order_events (order_id, kind) values ($1, 'cancelled')", id)
      result = reply(200, orderJson(changed[0]))
    else:
      # Cancelled before: the same answer, so a client may simply repeat it.
      let rows = query("select " & columns & " from orders where tenant_id = $1 " &
                       "and id = $2", who.tenant, id)
      if rows.len == 0: raise notFound()
      result = reply(200, orderJson(rows[0]))

proc healthz*(req: Request, res: Response) {.gcsafe.} =
  ## The process and its event loop are alive; says nothing of the database.
  res.send(Http200, "ok\n")

proc newApi*(settings: Settings): Router =
  config = settings
  accountLimiter = newRateLimiter(0.2, 10)   # per client address and account
  addressLimiter = newRateLimiter(3, 10)     # per client address
  result = newVortex()
  result.get("/healthz", healthz)
  result.post("/login", onWorker(login), maxBodySize = 4 * 1024)
  result.post("/logout", onWorker(logout), maxBodySize = 0)
  result.post("/orders", onWorker(createOrder))
  result.get("/orders", onWorker(listOrders))
  result.get("/orders/:id", onWorker(getOrder))
  result.post("/orders/:id/cancel", onWorker(cancelOrder), maxBodySize = 4 * 1024)
