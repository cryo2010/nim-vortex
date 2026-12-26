## What the checks share: a nim-navi client pinned to one protocol, a raw HTTP/1.1
## connection for what a well-behaved client will not send, and a playlist reader of
## its own, so that the server's is not its own judge.

import std/[asyncnet, json, monotimes, os, strutils, times]
import navi/asyncdispatch
import checksums/sha2

export asyncdispatch, asyncnet, json, monotimes, os, strutils, times

type
  Failure* = object of CatchableError

  Entry* = object
    msn*: int
    uri*, init*: string
    duration*: float
    discontinuity*: bool

  Media* = object
    targetDuration*, discontinuities*: int
    ended*: bool
    entries*: seq[Entry]

let
  edge* = getEnv("EDGE", "https://hls:8443")
  ingestHost* = getEnv("INGEST_HOST", "hls")
  ingestPort* = Port(parseInt(getEnv("INGEST_PORT", "8080")))
  target* = getEnv("STREAM", "demo")
  token* = getEnv("TOKEN")
  key* = getEnv("KEY")
  dataDir* = getEnv("DATA", "/data")

proc fail*(msg: string) = raise newException(Failure, msg)

template must*(cond: bool, msg: string) =
  if not cond: fail(msg)

proc seconds*(since: MonoTime): float =
  float((getMonoTime() - since).inMilliseconds) / 1000

proc sha256*(data: string): string =
  var h = initSha_256()
  h.update(data)
  $h.digest()

proc newClient*(proto: string, totalMs = 30_000): Navi =
  ## Verifies the server against the private CA. Never retries: a retry would hide
  ## what is being tested.
  var c = initNaviConfig()
  c.http = case proto
    of "h1": {H1}
    of "h2": {H2}
    of "h3": {H3}
    else: raise newException(Failure, "unknown protocol " & proto)
  c.tls.caFile = getEnv("CA", "/certs/ca.pem")
  c.throwHttpErrors = false
  c.retry.limit = 0
  c.maxRedirects = 0
  c.timeouts.total = totalMs
  newNavi(c)

proc version*(proto: string): string =
  case proto
  of "h1": "HTTP/1.1"
  of "h2": "HTTP/2"
  else: "HTTP/3"

proc play*(path: string, tok = token, name = target): string =
  edge & "/play/" & tok & "/" & name & "/" & path

proc connect*(proto: string, totalMs = 30_000): Future[Navi] {.async.} =
  ## A client that has settled on `proto`: HTTP/3 is found through Alt-Svc, so the
  ## first request of such a client goes over TCP.
  let api = newClient(proto, totalMs)
  if proto == "h3":
    for _ in 0 ..< 5:
      let r = await api.get(edge & "/")
      if r.httpVersion == version(proto): return api
    fail("the server never offered HTTP/3")
  return api

proc fetch*(api: Navi, proto, url: string, headers = initHeaders(),
            verb = GET): Future[Response] {.async.} =
  let r = await api.request(verb, url, headers = headers)
  must r.httpVersion == version(proto),
    "asked for " & proto & ", answered over " & r.httpVersion
  return r

proc parseMedia*(text: string): Media =
  must text.startsWith("#EXTM3U\n"), "not a playlist: " & text[0 ..< min(80, text.len)]
  var next = Entry()
  var init = ""
  for line in text.splitLines:
    template value(): string = line[line.find(':') + 1 .. ^1]
    if line.startsWith("#EXT-X-TARGETDURATION:"): result.targetDuration = parseInt(value)
    elif line.startsWith("#EXT-X-MEDIA-SEQUENCE:"): next.msn = parseInt(value)
    elif line.startsWith("#EXT-X-DISCONTINUITY-SEQUENCE:"):
      result.discontinuities = parseInt(value)
    elif line == "#EXT-X-DISCONTINUITY": next.discontinuity = true
    elif line == "#EXT-X-ENDLIST": result.ended = true
    elif line.startsWith("#EXT-X-MAP:"): init = line.split('"')[1]
    elif line.startsWith("#EXTINF:"): next.duration = parseFloat(value.strip(chars = {','}))
    elif line.len > 0 and line[0] != '#':
      next.uri = line
      next.init = init
      result.entries.add next
      next = Entry(msn: next.msn + 1)

proc variantsOf*(master: string): seq[string] =
  for line in master.splitLines:
    if line.len > 0 and line[0] != '#': result.add line

proc last*(m: Media): Entry =
  must m.entries.len > 0, "the playlist is empty"
  m.entries[^1]

proc media*(api: Navi, proto, variant: string, query = "",
            name = target, tok = token): Future[Media] {.async.} =
  let r = await api.fetch(proto, play(variant & "/index.m3u8" & query, tok, name))
  must r.status == 200, variant & query & ": status " & $r.status
  return parseMedia(r.body)

# --- raw HTTP/1.1 ------------------------------------------------------------

proc rawConnect*(host = ingestHost, port = ingestPort): Future[AsyncSocket] {.async.} =
  result = newAsyncSocket(buffered = false)
  await result.connect(host, port)

proc within*[T](f: Future[T], ms: int, what: string): Future[T] {.async.} =
  must await(withTimeout(f, ms)), "timed out: " & what
  when T is void: await f
  else: return await f

proc readResponse*(s: AsyncSocket, ms = 15_000): Future[(int, string)] {.async.} =
  ## Status and everything received until the headers are complete, or the peer closes.
  var got = ""
  let deadline = getMonoTime() + initDuration(milliseconds = ms)
  while "\r\n\r\n" notin got:
    let left = int((deadline - getMonoTime()).inMilliseconds)
    let part = await s.recv(4096).within(max(1, left), "a response")
    if part.len == 0: break
    got.add part
  must got.startsWith("HTTP/1.1 "), "no response, got " & got.escape
  return (parseInt(got[9 .. 11]), got)

proc putHead*(path, key: string): string =
  "PUT " & path & " HTTP/1.1\r\nHost: hls\r\nTransfer-Encoding: chunked\r\n" &
    "Authorization: Bearer " & key & "\r\n\r\n"

proc chunk*(data: string): string = toHex(data.len) & "\r\n" & data & "\r\n"

proc put*(path, body: string, k = key): Future[int] {.async.} =
  ## A chunked PUT as ffmpeg sends it, on a connection of its own.
  let s = await rawConnect()
  defer: s.close()
  var wire = putHead(path, k)
  if body.len > 0: wire.add chunk(body)
  try: await s.send(wire & "0\r\n\r\n")
  except OSError: discard              # refused before the body was read
  let (status, _) = await s.readResponse()
  return status

proc metric*(name: string): Future[int] {.async.} =
  let c = newClient("h1")
  defer: await c.close()
  let r = await c.get("http://" & ingestHost & ":" & $ingestPort.int & "/metrics")
  for line in r.body.splitLines:
    if line.startsWith(name & " "): return parseInt(line[name.len + 1 .. ^1])
  fail("no metric " & name)
