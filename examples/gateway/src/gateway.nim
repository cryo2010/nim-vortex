## A reverse proxy and load balancer: vortex faces the clients, nim-navi the origins.
## See README.md. Usage: gateway CONFIG

import std/[atomics, httpcore, json, os, posix]
from std/times import inMilliseconds
import vortex/chronos, vortex/streaming
import ./[admin, certs, config, headers, health, proxy, relay, state]

proc route(req: Request, res: Response): int =
  ## The route of a request that may go on; otherwise it has been answered and is -1.
  counters.requests.atomicInc
  if not req.path.validTarget:
    res.send(Http400, "Bad request target.\n")
    return -1
  result = cfg()[].findRoute(req.host.bareHost, req.path.routePath)
  if result < 0:
    res.send(Http404, "No route.\n")
  elif req.fieldsOf.looped(cfg().name):
    res.send(Http508, "The request came back to this gateway.\n")
    result = -1
  elif not allowed(result, req.remoteAddress.clientKey):
    res.send(Http429, "Too many requests.\n", @[("Retry-After", "1")])
    result = -1

proc http(req: Request, res: Response) {.async.} =
  let r = route(req, res)
  if r >= 0: await exchange(req, res, r)

proc socket(req: Request, res: Response) {.async.} =
  let r = route(req, res)
  if r >= 0: await webSocket(req, res, r)

let
  serveHttp = http.toHandler
  serveSocket = socket.wsToHandler

proc handler(req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}:
    if req.isWebSocketUpgrade: serveSocket(req, res)
    elif req.isWebSocketIntent:
      res.send(Http426, "Upgrade Required\n", @[("Sec-WebSocket-Version", "13")])
    else: serveHttp(req, res)

# --- the loops ----------------------------------------------------------------

var background {.threadvar.}: seq[Future[void]]

proc loopStarted(loop: LoopHandle) {.nimcall, gcsafe.} =
  openClients()
  background.add sweep()
  if loop.id == 0: background.add watchOrigins()

proc loopStopped(loop: LoopHandle) {.nimcall, gcsafe.} =
  proc finish() {.async.} =
    for f in background: await f.cancelAndWait()
    await closeClients()
  try: discard waitFor finish().withTimeout(3.seconds)
  except CatchableError as e: logLine "closing the connections to the origins: ", e.msg

proc completed(info: RequestInfo) {.gcsafe.} =
  let line = %*{"method": info.httpMethod, "path": info.path, "status": info.status,
                "bytes": info.bytesSent, "ms": info.duration.inMilliseconds,
                "protocol": $info.protocol, "outcome": $info.outcome,
                "client": info.remoteAddress}
  logLine $line

var stopping: Atomic[bool]

proc stopOnSignal(sig: cint) {.noconv.} =
  stopping.store(true)
  requestShutdown()                       # of both servers, if they have started

proc main() =
  signal(SIGTERM, stopOnSignal)
  signal(SIGINT, stopOnSignal)
  signal(SIGPIPE, SIG_IGN)
  let path = if paramCount() == 1: paramStr(1) else: getEnv("GATEWAY_CONFIG")
  if path.len == 0: quit "usage: gateway CONFIG", 2
  try: setup(parseConfig(readFile(path)))
  except CatchableError as e: quit "gateway: " & e.msg, 1
  let c = cfg()

  var largest = 0
  for r in c.routes: largest = max(largest, r.maxBody)
  var settings = initVortexConfig(
    port = Port(c.port), numThreads = c.threads, workerThreads = 1,
    certFile = c.cert, keyFile = c.key,
    serverHeader = "",                    # the origin's is passed on
    maxBodySize = largest, maxWsMessageSize = maxMessage,
    maxHeaderSize = 2 * c.maxHeader,   # what is in between gets a 431
    drainDelay = c.drainDelay, shutdownGrace = c.shutdownGrace,
    onLoopStart = loopStarted, onLoopStop = loopStopped)
  if c.clientCa.len > 0:
    settings.verifyClient = ClientVerify.Optional
    settings.clientCaFile = c.clientCa
  for s in c.sni:
    settings.sni.add SniCertEntry(host: s.host, certFile: s.cert, keyFile: s.key)
  if c.accessLog: settings.onComplete = completed

  # Every body streams; a WebSocket handshake has none.
  let bodies = streamWhen(proc(req: Request): bool {.gcsafe.} = not req.isWebSocketIntent)
  var server = newVortex(handler, settings, bodies)
  let operators = newVortex(adminHandler,
    initVortexConfig(port = Port(c.adminPort), numThreads = 1, workerThreads = 1,
                     drainDelay = c.drainDelay))     # /readyz has to say so meanwhile

  operators.start()
  server.start()
  if stopping.load: requestShutdown()     # it came while they started
  startWatcher(server)
  logLine "serving on port ", c.port
  server.waitFor()
  stopWatcher()
  operators.close()
  logLine "stopped"

main()
