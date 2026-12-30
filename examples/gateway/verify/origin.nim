## The origin behind the gateway, for the demo and for the tests: it tells what it
## received, and it can stall, break off and stay silent on request. What reached it
## goes to ORIGIN_LOG, one JSON object per line, which the tests read back.
##
##   ORIGIN_NAME ORIGIN_CERT ORIGIN_KEY ORIGIN_CLIENT_CA ORIGIN_LOG ORIGIN_PORT

import std/[httpcore, json, locks, os, posix, strutils, tables, uri]
from std/times import epochTime
import vortex/chronos, vortex/streaming
import ./pattern

let
  name = getEnv("ORIGIN_NAME", "origin")
  logFile = getEnv("ORIGIN_LOG")
var logFd: cint = -1

type Asked = tuple[id, httpMethod, target, cookie: string]
  ## What a record says about a request. Taken at the start: a request that is over
  ## answers nothing any more.

proc asked(req: Request): Asked = (req.header("x-id"), $req.method, req.path,
                                req.header("cookie"))

proc log(event: string, asked: Asked, more: JsonNode = newJObject()) {.gcsafe.} =
  {.cast(gcsafe).}:
    let line = %*{"origin": name, "event": event, "method": asked.httpMethod,
                  "target": asked.target, "id": asked.id, "cookie": asked.cookie,
                  "ms": int64(epochTime() * 1000)}
    for k, v in more: line[k] = v
    if logFd >= 0:
      let text = $line & "\n"
      discard posix.write(logFd, unsafeAddr text[0], text.len)      # O_APPEND: whole lines

# How far the transfers are, for a test that wants to see one stand still.
var
  progress: Table[string, int]
  progressLock: Lock

proc advance(asked: Asked, size: int) {.gcsafe.} =
  if asked.id.len > 0:
    {.cast(gcsafe).}:
      withLock progressLock: progress[asked.id] = size

proc advanced(id: string): int {.gcsafe.} =
  {.cast(gcsafe).}:
    withLock progressLock: result = progress.getOrDefault(id)

proc param(req: Request, key, default: string): string =
  let q = req.path.find('?')
  if q >= 0:
    for k, v in decodeQuery(req.path[q + 1 .. ^1]):
      if k == key: return v
  default

proc setsCookie(res: Response, req: Request) =
  ## `cookie=VALUE` in any target has the answer set one.
  let value = req.param("cookie", "")
  if value.len > 0: res.headers.add("set-cookie", "session=" & value & "; Path=/")

proc num(req: Request, key: string, default = 0): int = parseInt(req.param(key, $default))

proc received(req: Request): seq[(string, string)] =
  for (n, v) in req.headers: result.add (n, v)

proc reflect(req: Request, res: Response) {.async.} =
  ## Everything about the request, as JSON.
  let asked = req.asked
  var digest = newDigest()
  var size = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    digest.update chunk
    size += chunk.len
  if not req.bodyComplete:
    log("incomplete", asked)
    res.abort()
    return
  log("request", asked)
  let headers, trailers = newJArray()
  for (n, v) in req.received: headers.add %*[n, v]
  for (n, v) in req.trailers: trailers.add %*[n, v]
  {.cast(gcsafe).}:
    res.send(Http200, %*{"origin": name, "method": $req.method, "target": req.path,
      "headers": headers, "trailers": trailers, "size": size, "sha256": digest.finish,
      "host": req.host, "protocol": req.httpVersion,
      "clientCert": req.clientCert.subject})

proc mirror(req: Request, res: Response) {.async.} =
  ## The body comes back while it is still arriving, with `x-echo-*` headers and
  ## trailers as headers and trailers of the response.
  let asked = req.asked
  var headers: seq[(string, string)]
  for (n, v) in req.received:
    if n.toLowerAscii.startsWith("x-echo-"): headers.add (n, v)
  let ct = req.header("content-type")
  if ct.len > 0: headers.add ("content-type", ct)
  headers.add ("trailer", "x-end")
  res.sendHead(HttpCode(req.num("status", 200)), headers = headers)
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    try: await res.write(chunk)
    except RequestGoneError: break
  if not req.bodyComplete:
    log("incomplete", asked)
    res.abort()
    return
  log("request", asked)
  for (n, v) in req.trailers: res.trailers.add(n, v)
  res.trailers.add("x-end", "1")
  res.finish()

proc status(req: Request, res: Response) {.async.} =
  let asked = req.asked
  log("request", asked)
  var headers = @[("x-origin", "yes"), ("date", "Thu, 01 Jan 1970 00:00:00 GMT"),
                  ("server", "demo"), ("set-cookie", "a=1"), ("set-cookie", "b=2; Path=/"),
                  ("alt-svc", "h3=\":1\""), ("connection", "x-private"), ("x-private", "1")]
  let code = req.num("code", 200)
  # (`send` with a `set-cookie` of its own replaces what `setsCookie` has set.)
  if req.param("cookie", "").len > 0: headers.add ("set-cookie", "session=" & req.param("cookie", ""))
  if code in 300 .. 399: headers.add ("location", "/elsewhere")
  res.send(HttpCode(code), req.param("body", "status " & $code), headers)

proc download(req: Request, res: Response) {.async.} =
  ## `bytes` of the pattern; with `cut`, breaks off after that many. The SHA-256 is a
  ## trailer.
  let asked = req.asked
  log("request", asked)
  let total = req.num("bytes", 1000)
  let cut = req.num("cut", total)
  if req.param("length", "1") == "1": res.sendHead(Http200, contentLength = total)
  else: res.sendHead(Http200)
  var digest = newDigest()
  var at = 0
  while at < cut:
    let chunk = pattern(at, min(chunkSize, cut - at))
    digest.update chunk
    try: await res.write(chunk)
    except RequestGoneError:
      log("download-ended", asked, %*{"at": at})
      return
    at += chunk.len
    asked.advance at
  if cut < total:
    await sleepAsync(50.milliseconds)
    res.abort()
  else:
    res.trailers.add("x-sha256", digest.finish)
    res.finish()

proc upload(req: Request, res: Response) {.async.} =
  ## Records an upload, complete or not. With `stall`, stops reading for that many
  ## seconds after `at` bytes.
  let asked = req.asked
  var digest = newDigest()
  var size = 0
  var stall = req.num("stall")
  var half = false
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    digest.update chunk
    size += chunk.len
    if size >= 2 * 1024 * 1024 and not half:
      half = true
      log("half", asked)
    if stall > 0 and size >= req.num("at"):
      log("stalled", asked, %*{"size": size})
      await sleepAsync(stall.seconds)
      stall = 0
  if not req.bodyComplete:
    log("incomplete", asked, %*{"size": size})
    return
  let sum = digest.finish
  log("complete", asked, %*{"size": size, "sha256": sum})
  res.send(Http200, %*{"size": size, "sha256": sum})

proc silent(req: Request, res: Response) {.async.} =
  ## No answer, or after the first bytes with `head`, until the client is gone.
  let asked = req.asked
  log("silent", asked)
  if req.param("head", "") == "1":
    res.sendHead(Http200)
    await res.write("first")
  let gone = newFuture[void]("silent")
  req.onDisconnect(proc(req: Request) {.gcsafe.} =
    log("cancelled", asked)
    if not gone.finished: gone.complete())
  discard await gone.withTimeout(60.seconds)

proc flaky(req: Request, res: Response) {.async.} =
  ## Takes the whole request, and then breaks off without an answer if this origin is the
  ## one that `fail` names.
  let asked = req.asked
  var digest = newDigest()
  var size = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    digest.update chunk
    size += chunk.len
  if not req.bodyComplete: return
  log("flaky", asked)
  {.cast(gcsafe).}:
    # The connection, for there is no way to end just a request that has no answer yet.
    if req.param("fail", "") == name: discard posix.shutdown(SocketHandle(req.fd), SHUT_RDWR)
    else: res.send(Http200, name & " " & $size & " " & digest.finish)

proc effect(req: Request, res: Response) {.async.} =
  ## Work with an effect: every run is on record, and it takes `ms`.
  let asked = req.asked
  log("run", asked)
  var size = 0
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    size += chunk.len
  await sleepAsync(req.num("ms", 5).milliseconds)
  {.cast(gcsafe).}: res.send(Http200, name & " " & $size)

proc events(req: Request, res: Response) {.async.} =
  let asked = req.asked
  log("request", asked)
  let s = res.sse()
  for i in 1 .. req.num("n", 5):
    s.send("event " & $i, event = "tick", id = $i)
    await sleepAsync(req.num("ms", 100).milliseconds)
  s.close()

proc socket(req: Request, res: Response) {.async.} =
  ## Echoes. `close CODE REASON` closes, `many N SIZE` sends N messages, no faster than
  ## they are taken.
  let asked = req.asked
  if "refuse=1" in req.path:
    res.setsCookie(req)
    res.send(Http403, "no\n", @[("x-why", "refused")])
    return
  let ws = req.acceptWebSocket(["json", "chat"])
  log("open", asked, %*{"protocol": ws.subprotocol,
                      "for": req.header("x-forwarded-for")})
  ws.installWsReader()
  while true:
    let m = await ws.receive()
    if m.closed:
      log("closed", asked, %*{"code": int(m.code), "reason": m.reason})
      break
    let words = m.data.split(' ', 2)
    case words[0]
    of "close":
      ws.close(uint16(parseInt(words[1])), if words.len > 2: words[2] else: "")
    of "many":
      for i in 0 ..< parseInt(words[1]):
        ws.send(pattern(i * chunkSize, parseInt(words[2])), WsKind.Binary)
        asked.advance (i + 1) * chunkSize
        while ws.isAlive and ws.bufferedAmount > 1024 * 1024:
          await sleepAsync(5.milliseconds)
      log("many-sent", asked)
    else: ws.send(m.data, m.kind)

const page = staticRead("index.html")

let
  ws = socket.wsToHandler
  http = toHandler(proc(req: Request, res: Response) {.async.} =
    res.setsCookie(req)
    case req.path.split('?')[0]
    of "/": res.send(Http200, page, @[("Content-Type", "text/html; charset=utf-8")])
    of "/healthz": res.send(Http200, "ok")
    of "/counter": res.send(Http200, $advanced(req.param("id", "")))
    of "/mirror": await mirror(req, res)
    of "/status": await status(req, res)
    of "/download": await download(req, res)
    of "/upload": await upload(req, res)
    of "/silent": await silent(req, res)
    of "/flaky": await flaky(req, res)
    of "/effect": await effect(req, res)
    of "/events": await events(req, res)
    else: await reflect(req, res))

proc handler(req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}:
    if req.isWebSocketUpgrade: ws(req, res) else: http(req, res)

proc main() =
  initLock progressLock
  if logFile.len > 0:
    logFd = posix.open(logFile.cstring, O_WRONLY or O_CREAT or O_APPEND, 0o644)
    if logFd < 0: quit "origin: cannot write " & logFile, 1
  var settings = initVortexConfig(
    port = Port(parseInt(getEnv("ORIGIN_PORT", "9443"))), numThreads = 2, workerThreads = 1,
    certFile = getEnv("ORIGIN_CERT"), keyFile = getEnv("ORIGIN_KEY"),
    maxBodySize = 4 * 1024 * 1024 * 1024, bodyTimeout = 60, writeTimeout = 60,
    maxWsMessageSize = 16 * 1024 * 1024, http3 = false, shutdownGrace = 3)
  if not settings.hasTls: quit "origin: ORIGIN_CERT and ORIGIN_KEY are not set", 1
  let ca = getEnv("ORIGIN_CLIENT_CA")
  if ca.len > 0:
    # Only the gateway may connect: it has a certificate from this CA.
    settings.verifyClient = ClientVerify.Require
    settings.clientCaFile = ca
  newVortex(handler, settings,
            streamWhen(proc(req: Request): bool {.gcsafe.} = not req.isWebSocketIntent)).serve()

main()
