## A realtime event hub: backends POST events to channels, clients subscribe over
## SSE or WebSocket and resume by event id. See ../README.md.

import std/[atomics, json, posix, strutils, tables, times]
import vortex/chronos
import ./[config, eventlog, hub, metrics, payload, presence, resp, tailer, tokens]

const demoPage = staticRead("demo.html")

# The relay's own, and the one that an EventSource reports a lost connection with.
const reservedNames = ["open", "reset", "error"]

type PublishResult = object
  ok: bool
  published: eventlog.Published

var settings: Config           # set before the server starts, only read after
var stopAsked: Atomic[bool]    # by a signal
var redis {.threadvar.}: Redis # each worker's own

proc cfg(): ptr Config {.inline, gcsafe.} =
  {.cast(gcsafe).}: addr settings

proc refuse(res: Response, code: HttpCode, error: string) =
  res.send(code, %*{"error": error}, {"Cache-Control": "no-store"})

proc unavailable(res: Response, error: string) =
  res.send(Http503, %*{"error": error},
           {"Cache-Control": "no-store", "Retry-After": "1"})

proc authorize(req: Request, res: Response, scope: Scope): Grant =
  ## The token's grant, or, with the refusal sent, one without a channel.
  let header = req.header("authorization")
  let token = if header.toLowerAscii.startsWith("bearer "): header[7 .. ^1].strip
              else: req.query.getOrDefault("token")
  let (verdict, grant) = check(cfg().secret, token, scope, req.param("name"))
  case verdict
  of Accepted: return grant
  of Missing, Invalid, Expired:
    res.send(Http401, %*{"error": "token " & toLowerAscii($verdict)},
             {"Cache-Control": "no-store", "WWW-Authenticate": "Bearer"})
  of WrongScope: res.refuse(Http403, "token does not allow this")
  of WrongChannel: res.refuse(Http403, "token is for another channel")

proc startAfter(req: Request): tuple[ok, fresh: bool, id: EventId] =
  ## The id to resume after. EventSource sends the header when it reconnects; a
  ## WebSocket can only use the query.
  var s = req.lastEventId
  if s.len == 0: s = req.query.getOrDefault("last_event_id")
  if s.len == 0: return (true, true, EventId())
  try: (true, false, parseEventId(s))
  except ValueError: (false, false, EventId())

# --- routes -------------------------------------------------------------------

proc publishEvent(req: Request, res: Response) {.async.} =
  if req.authorize(res, Publish).channel.len == 0: return
  var body: JsonNode
  try: body = parseJson(req.body)
  except CatchableError: body = nil
  if body == nil or body.kind != JObject or "data" notin body:
    res.refuse(Http400, "the body must be a JSON object with `data`")
    return
  let name = body{"event"}.getStr
  if name.len > 0 and (not name.validName or name in reservedNames) or
     "event" in body and name.len == 0:
    res.refuse(Http400, "bad event name")
    return
  let key = req.header("idempotency-key")
  if key.len > 0 and not key.validName:
    res.refuse(Http400, "bad Idempotency-Key")
    return
  var data = ""
  try: data = payload(body["data"])
  except ValueError:
    res.refuse(Http400, "`data` is not valid JSON")
    return
  if data.len > cfg().maxEventBytes:
    res.refuse(Http413, "event too large")
    return
  let channel = req.param("name")
  var r: PublishResult
  try:
    r = req.blocking(channel, name, data, key):
      # Every worker keeps a connection. The reply means that the event is on
      # Redis's disk; without one the outcome is unknown, and the client repeats
      # the call with the same Idempotency-Key.
      var r = PublishResult()
      for attempt in 0 .. 1:
        let reused = redis.connected
        try:
          if not reused: redis.open(cfg()[])
          r.published = redis.publish(cfg()[], channel, name, data, key)
          r.ok = true
          break
        except CatchableError as e:
          RedisErrors.add
          redis.close()
          # An idle connection may have died with an earlier Redis. Only with a
          # key is it safe to go on.
          if not reused or key.len == 0:
            stderr.writeLine "relay: publish: ", e.msg
            break
      r
  except PoolSaturatedError: discard
  if r.ok:
    metrics.Published.add
    res.send(Http200, %*{"id": r.published.id, "duplicate": r.published.duplicate})
  else:
    PublishFailed.add
    res.unavailable("the log is not available")

proc sse(req: Request, res: Response) {.async.} =
  let grant = req.authorize(res, Subscribe)
  if grant.channel.len == 0: return
  let start = req.startAfter
  if not start.ok: res.refuse(Http400, "bad event id")
  else:
    subscribeSse(req, res, grant.channel, grant.member, grant.expires, start.id,
                 start.fresh)

proc ws(req: Request, res: Response) {.async.} =
  # A browser sends the origin of the page that opens the WebSocket, and lets any
  # page do so. Other clients send none; for them the token has to do.
  if not req.originAllowed(cfg().origins, allowMissing = true):
    res.refuse(Http403, "origin not allowed")
    return
  let grant = req.authorize(res, Subscribe)
  if grant.channel.len == 0: return
  let start = req.startAfter
  if not start.ok: res.refuse(Http400, "bad event id")
  else:
    subscribeWs(req.acceptWebSocket(), grant.channel, grant.member, grant.expires,
                start.id, start.fresh)

proc present(req: Request, res: Response) {.async.} =
  if req.authorize(res, Subscribe).channel.len == 0: return
  let channel = req.param("name")
  var answer = ""
  try:
    answer = req.blocking(channel):
      var answer = ""
      try:
        if not redis.connected: redis.open(cfg()[])
        let p = redis.presence(channel)
        var members = newJObject()
        var connections = 0
        for name, n in p.members:
          members[name] = %n
          connections += n
        answer = $(%*{"channel": channel, "count": members.len,
                      "connections": connections, "members": members})
      except CatchableError:
        RedisErrors.add
        redis.close()
      answer
  except PoolSaturatedError: discard
  if answer.len > 0:
    res.send(Http200, answer, {"Content-Type": "application/json",
                               "Cache-Control": "no-store"})
  else: res.unavailable("presence is not available")

proc healthz(req: Request, res: Response) {.async.} = res.send(Http200, "ok\n")

proc readyz(req: Request, res: Response) {.async.} =
  # Not a check of Redis: it is shared, so all replicas would fail at once, and
  # those who are connected are better off staying.
  if req.isDraining: res.send(Http503, "draining\n")
  else: res.send(Http200, "ready\n")

proc metricsPage(req: Request, res: Response) {.async.} =
  let w = req.workerStats
  res.send(Http200, metrics.render() &
    "# TYPE relay_workers_busy gauge\nrelay_workers_busy " & $w.busy &
    "\n# TYPE relay_workers_queued gauge\nrelay_workers_queued " & $w.queued & "\n",
    {"Content-Type": "text/plain; version=0.0.4"})

proc demo(req: Request, res: Response) {.async.} =
  res.send(Http200, demoPage, {"Content-Type": "text/html; charset=utf-8"})

proc demoToken(req: Request, res: Response) {.async.} =
  ## A real application issues tokens where it knows its users.
  let q = req.query
  let member = q.getOrDefault("member")
  let channel = q.getOrDefault("channel")
  let scope = q.getOrDefault("scope")
  if not member.validName or not channel.validName or scope notin ["pub", "sub"]:
    res.refuse(Http400, "bad member, channel or scope")
    return
  let g = Grant(scope: parseEnum[Scope](scope), channel: channel, member: member,
                expires: getTime().toUnix + 3600)
  res.send(Http200, %*{"token": issue(cfg().secret, g)}, {"Cache-Control": "no-store"})

# --- main ---------------------------------------------------------------------

proc main() =
  settings = loadConfig()
  setupHub(settings)
  # A signal may come before there is a server to stop, and as process 1 of a container
  # the relay does not end by itself then.
  proc onSignal(sig: cint) {.noconv.} =
    stopAsked.store true
    requestShutdown()
  signal(SIGINT, onSignal)
  signal(SIGTERM, onSignal)
  signal(SIGPIPE, SIG_IGN)
  let start = firstId(settings, stopAsked)
  if stopAsked.load:
    echo "relay ", settings.replica, " stopped"
    return

  var app = newVortex()
  app.post("/channels/:name/events", publishEvent,
           maxBodySize = settings.maxEventBytes * 2 + 1024)
  app.get("/channels/:name/sse", sse)
  app.ws("/channels/:name/ws", ws)
  app.get("/channels/:name/presence", present)
  app.get("/healthz", healthz)
  app.get("/readyz", readyz)
  app.get("/metrics", metricsPage)
  if settings.demo:
    app.get("/", demo)
    app.get("/demo/token", demoToken)

  startPresence(settings)
  let server = app.start(settings.port, config = initVortexConfig(
    numThreads = settings.loops,
    workerThreads = settings.workers,
    maxBlockingQueue = 4096,
    certFile = settings.certFile, keyFile = settings.keyFile,
    maxWsSendBacklog = settings.maxBacklog,
    maxWsMessageSize = 4096,       # subscribers have nothing to say
    onLoopStart = startLoop, onLoopDrain = drainLoop, onLoopStop = stopLoop,
    drainDelay = settings.noticeSec + settings.spreadSec,
    shutdownGrace = settings.graceSec))
  startTail(settings, server.loops, start)

  if stopAsked.load: requestShutdown()   # since then
  echo "relay ", settings.replica, " listening on ", server.port
  flushFile(stdout)

  server.waitFor()
  stopTail()
  stopPresence()
  echo "relay ", settings.replica, " stopped"

main()
