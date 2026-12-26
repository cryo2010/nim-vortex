## What the checks share: clients for the three protocols, the origins' logs, and the
## gateway's metrics.

import std/[json, os, strutils, tables]
from std/times import epochTime
import navi/chronos
import ./pattern

export chronos, json, strutils, tables, pattern

proc port(): string = getEnv("GATEWAY_PORT", "8443")
proc admin(): string = getEnv("GATEWAY_ADMIN", "http://gateway:9090")
proc certs*(): string = getEnv("CERTS", "/certs")
proc logs*(): string = getEnv("LOGS", "/logs")

type
  Proto* = enum h1, h2, h3
  Reply* = object
    status*: int
    headers*, trailers*: Headers
    body*: string
  Failed* = object of CatchableError

proc fail*(msg: string) {.noreturn.} = raise newException(Failed, msg)

template expect*(cond: bool, msg: untyped) =
  if not cond: fail(msg)

proc url*(host, path: string): string = "https://" & host & ":" & port() & path

proc newClient*(p: Proto, cert = "", verify: CertVerifyProc = nil, readMs = 60_000,
                ca = "ca.pem", window = 0): Navi =
  ## A client that shows what is on the wire. For HTTP/3 see `ready`.
  {.cast(gcsafe).}:
    var c = initNaviConfig()
    c.http = case p
      of h1: {H1}
      of h2: {H2}
      of h3: {H1, H3}
    c.tls.caFile = certs() / ca
    if cert.len > 0:
      c.tls.certFile = certs() / cert & ".pem"
      c.tls.keyFile = certs() / cert & ".key"
    c.tls.verifyCallback = verify
    c.decompress = false
    c.throwHttpErrors = false
    c.maxRedirects = 0
    c.retry.limit = 0
    c.timeouts.connect = 5000
    c.timeouts.read = readMs
    c.h2StreamWindow = window
    result = newNavi(c)
    result.jar = nil                   # a cookie that comes back is the gateway's doing

proc expected(p: Proto): string =
  case p
  of h1: "HTTP/1.1"
  of h2: "HTTP/2"
  of h3: "HTTP/3"

proc ready*(api: Navi, p: Proto, host: string) {.async.} =
  ## HTTP/3 is used once an answer has advertised it (`Alt-Svc`).
  if p == h3:
    let sr = await api.stream(GET, url(host, "/healthz"))
    await sr.close()

proc checkProto*(sr: StreamResponse, p: Proto) =
  expect p.expected in sr.httpVersion, "the exchange ran over " & sr.httpVersion

proc collect*(sr: StreamResponse): Future[string] {.async.} =
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0: break
    result.add chunk

proc send*(api: Navi, p: Proto, verb: HttpVerb, host, path: string,
           headers: seq[(string, string)] = @[], body = "", chunked = false,
           trailers: seq[(string, string)] = @[]): Future[Reply] {.async.} =
  var sent = false
  proc produce(): Future[string] {.async.} =
    if not sent:
      sent = true
      result = body
  let sr =
    if chunked or trailers.len > 0:
      await api.stream(verb, url(host, path), initHeaders(headers),
                       body = AsyncBodyProducer(produce), trailers = initHeaders(trailers))
    else: await api.stream(verb, url(host, path), initHeaders(headers), body = body)
  try:
    sr.checkProto p
    result.status = sr.status
    result.headers = sr.headers
    result.body = await sr.collect()
    result.trailers = sr.trailers
  finally: await sr.close()

proc patternBody*(total: int, sent: ref int = nil, stopAt = -1): AsyncBodyProducer =
  ## `total` bytes of the pattern, counted in `sent` as they are taken; with `stopAt`
  ## the upload breaks off there.
  var at = 0
  proc next(): Future[string] {.async.} =
    if stopAt >= 0 and at >= stopAt: raise newException(IOError, "breaking off on purpose")
    if at >= total: return
    result = pattern(at, min(chunkSize, total - at))
    at += result.len
    if sent != nil: sent[] = at
  AsyncBodyProducer(next)

var serial = 0
proc freshId*(what: string): string =
  {.cast(gcsafe).}:
    inc serial
    what & "-" & $getCurrentProcessId() & "-" & $serial & "-" & $int(epochTime() * 1000)

proc events*(id: string): seq[JsonNode] {.gcsafe.} =
  ## What the origins recorded about a request.
  for path in walkFiles(logs() / "origin-*.jsonl"):
    for line in lines(path):
      if id in line:
        let n = parseJson(line)
        if n["id"].getStr == id: result.add n

proc has*(all: seq[JsonNode], event: string): bool =
  for n in all:
    if n["event"].getStr == event: return true

proc waitFor*(id, event: string, seconds = 5.0): Future[JsonNode] {.async.} =
  ## The origin's record of `event`, as soon as it is there.
  let until = epochTime() + seconds
  while true:
    for n in events(id):
      if n["event"].getStr == event: return n
    if epochTime() > until: fail("no '" & event & "' for " & id & " at an origin after " &
                                 $seconds & " s")
    await sleepAsync(20.milliseconds)

let operator = newNavi()
proc metrics*(): Future[Table[string, float]] {.async.} =
  {.cast(gcsafe).}:
    let sr = await operator.stream(GET, admin() & "/metrics")
    for line in (await sr.collect()).splitLines:
      let parts = line.split(' ')
      if parts.len == 2: result[parts[0]] = parseFloat(parts[1])

proc available*(origin: string): Future[bool] {.async.} =
  (await metrics())["gateway_origin_available{origin=\"" & origin & "\"}"] == 1

proc bothAvailable*() {.async.} =
  ## Failures in a row have taken an origin out for 2 s.
  for o in ["a", "b"]:
    while not await available(o): await sleepAsync(50.milliseconds)

proc ready*(): Future[int] {.async.} =
  ## The status of `/readyz`, on a connection of its own.
  let api = newNavi()
  let sr = await api.stream(GET, admin() & "/readyz")
  result = sr.status
  await sr.close()
  await api.close()

proc resident*(): Future[int] {.async.} =
  int((await metrics())["gateway_resident_bytes"])

proc mib*(bytes: int): string = formatFloat(bytes / (1024 * 1024), ffDecimal, 1) & " MiB"
