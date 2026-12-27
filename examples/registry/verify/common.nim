## Shared by the test programs: checks, reproducible content, and a registry
## client on nim-navi with its protocol pinned.
##
## Nothing here uses the registry's own code, so that it cannot vouch for itself.

import std/[os, strutils, base64, tables]
import navi/chronos
import pkg/nimcrypto/sha2

export os, strutils, tables, chronos

type
  Failure* = object of CatchableError

  Proto* = enum
    h1, h2, h3

  Client* = ref object
    api*: Navi
    proto*: Proto
    base*: string
    auth*: string             ## the Authorization value, "" for none

const
  mib* = 1024 * 1024
  ociManifest* = "application/vnd.oci.image.manifest.v1+json"
  ociIndex* = "application/vnd.oci.image.index.v1+json"
  ociConfig* = "application/vnd.oci.image.config.v1+json"
  ociLayer* = "application/vnd.oci.image.layer.v1.tar"

proc fail*(message: string) {.noreturn.} = raise newException(Failure, message)

template expect*(condition: bool, message: string) =
  if not condition: fail(message)

proc say*(message: string) =
  echo message
  flushFile(stdout)

proc env*(name: string, default = ""): string =
  result = getEnv(name, default)
  if result.len == 0: fail(name & " is not set")

# --- content -----------------------------------------------------------------

proc word(x: uint64): uint64 =
  var z = x + 0x9E3779B97F4A7C15'u64         # splitmix64
  z = (z xor (z shr 30)) * 0xBF58476D1CE4E5B9'u64
  z = (z xor (z shr 27)) * 0x94D049BB133111EB'u64
  z xor (z shr 31)

proc content*(seed: uint64, offset, size: int): string =
  ## Bytes `offset ..< offset + size` of an endless stream only `seed` decides.
  result = newString(size)
  let base = word(seed)
  var i = 0
  while i < size:
    let at = offset + i
    var w = word(base + uint64(at div 8))
    let skip = at mod 8
    let n = min(8 - skip, size - i)
    copyMem(addr result[i], cast[pointer](cast[uint](addr w) + uint(skip)), n)
    i += n

type Hasher* = object
  ctx: sha256

proc initHasher*(): Hasher = result.ctx.init()
proc update*(h: var Hasher, data: string) = h.ctx.update(data)
proc digest*(h: var Hasher): string = "sha256:" & toLowerAscii($h.ctx.finish())

proc digestOf*(data: string): string =
  var h = initHasher()
  h.update(data)
  h.digest

proc digestOfContent*(seed: uint64, size: int): string =
  var h = initHasher()
  var at = 0
  while at < size:
    let n = min(mib, size - at)
    h.update(content(seed, at, n))
    at += n
  h.digest

proc digestOfFile*(path: string): string =
  var h = initHasher()
  let f = open(path)
  defer: f.close()
  var buf = newString(mib)
  while true:
    let n = f.readBuffer(addr buf[0], buf.len)
    if n == 0: break
    h.update(buf.substr(0, n - 1))
  h.digest

# --- the client --------------------------------------------------------------

proc basic*(name, password: string): string = "Basic " & encode(name & ":" & password)
proc pusher*(): string = basic("pusher", env("PUSHER_PASSWORD"))
proc puller*(): string = basic("puller", env("PULLER_PASSWORD"))

proc newClient*(proto: Proto, auth = pusher(), base = env("REGISTRY_URL")): Client =
  var c = initNaviConfig()
  c.http = case proto
    of h1: {H1}
    of h2: {H2}
    of h3: {H3}
  c.tls.caFile = env("REGISTRY_CA")
  c.throwHttpErrors = false
  c.maxRedirects = 0
  c.retry.limit = 0
  c.timeouts.total = 120_000
  Client(api: newNavi(c), proto: proto, base: base, auth: auth)

proc close*(c: Client) {.async.} =
  try: await c.api.close()
  except CatchableError: discard

proc headers*(c: Client, extra: seq[(string, string)] = @[]): Headers =
  result = initHeaders(extra)
  if c.auth.len > 0: result.add("authorization", c.auth)

proc checkProtocol(c: Client, version: string) =
  let want = case c.proto
    of h1: "1.1"
    of h2: "2"
    of h3: "3"
  expect version.endsWith(want), "negotiated " & version & " instead of " & $c.proto

proc ready*(c: Client) {.async.} =
  ## The first request of an h3 client finds the QUIC endpoint through Alt-Svc.
  if c.proto != h3: return
  for _ in 1 .. 5:
    let res = await c.api.request(GET, c.base & "/healthz")
    if res.httpVersion.endsWith("3"): return
  fail("HTTP/3 was never negotiated")

proc call*(c: Client, verb: HttpVerb, path: string, body = "",
           extra: seq[(string, string)] = @[]): Future[Response] {.async.} =
  let res = await c.api.request(verb, c.base & path, headers = c.headers(extra),
                                body = body)
  c.checkProtocol(res.httpVersion)
  return res

proc send*(c: Client, verb: HttpVerb, path: string, producer: BodyProducer,
           extra: seq[(string, string)] = @[]): Future[Response] {.async.} =
  ## A body of undeclared length.
  let res = await c.api.request(verb, c.base & path, headers = c.headers(extra),
                                body = producer)
  c.checkProtocol(res.httpVersion)
  return res

proc open*(c: Client, path: string,
           extra: seq[(string, string)] = @[]): Future[StreamResponse] {.async.} =
  let res = await c.api.stream(GET, c.base & path, headers = c.headers(extra))
  c.checkProtocol(res.httpVersion)
  return res

proc expectStatus*(res: Response, status: int, what: string) =
  if res.status != status:
    fail(what & ": got " & $res.status & " instead of " & $status & ": " & res.body)

# --- registry operations -----------------------------------------------------

proc pieces*(seed: uint64, first, last: int, step = 64 * 1024): BodyProducer =
  ## Content `first ..< last` in steps, as a request body.
  var at = first
  result = proc (): string {.closure, raises: [CatchableError].} =
    let n = min(step, last - at)
    if n <= 0: return ""
    result = content(seed, at, n)
    at += n

proc pausing*(next: BodyProducer, pause: Duration, error = ""): AsyncBodyProducer =
  ## `next`, but the body ends only after a pause, or fails there with `error`, for
  ## which the client drops the request. Not for h3: navi buffers these bodies.
  result = proc (): Future[string] {.closure.} =
    proc step(): Future[string] {.async.} =
      var piece: string
      {.cast(gcsafe).}: piece = next()
      if piece.len > 0: return piece
      await sleepAsync(pause)
      if error.len > 0: raise newException(IOError, error)
      return ""
    step()

proc startUpload*(c: Client, repo: string): Future[string] {.async.} =
  ## The session's URL.
  let res = await c.call(POST, "/v2/" & repo & "/blobs/uploads/")
  res.expectStatus(202, "opening an upload")
  return res.headers["location"]

proc uploadedBytes*(res: Response): int =
  ## The offset in a session's `Range: 0-<last>`; `0-0` is an empty session here,
  ## as no test stops after one byte.
  let last = parseInt(res.headers["range"].split('-')[1])
  if last == 0: 0 else: last + 1

proc putBlob*(c: Client, repo, data: string): Future[string] {.async.} =
  ## POST, then PUT.
  let digest = digestOf(data)
  let url = await c.startUpload(repo)
  let res = await c.call(PUT, url & "?digest=" & digest, data)
  res.expectStatus(201, "pushing a blob")
  return digest

proc hasBlob*(c: Client, repo, digest: string): Future[bool] {.async.} =
  let res = await c.call(HEAD, "/v2/" & repo & "/blobs/" & digest)
  expect res.status in [200, 404], "HEAD blob: " & $res.status
  return res.status == 200

proc fetchDigest*(c: Client, path: string): Future[(string, int)] {.async.} =
  ## Download and hash: (digest, size).
  let res = await c.open(path)
  expect res.status == 200, "GET " & path & ": " & $res.status
  var h = initHasher()
  var size = 0
  while true:
    let chunk = await res.readChunk()
    if chunk.len == 0: break
    h.update(chunk)
    size += chunk.len
  return (h.digest, size)

proc descriptor*(mediaType, digest: string, size: int): string =
  "{\"mediaType\":\"" & mediaType & "\",\"digest\":\"" & digest & "\",\"size\":" &
    $size & "}"

proc manifestOf*(config: string, layers: seq[string]): string =
  ## From the descriptors of its parts.
  "{\"schemaVersion\":2,\"mediaType\":\"" & ociManifest & "\",\"config\":" &
    config & ",\"layers\":[" & layers.join(",") & "]}"

proc putManifest*(c: Client, repo, reference, body: string,
                  mediaType = ociManifest): Future[Response] {.async.} =
  return await c.call(PUT, "/v2/" & repo & "/manifests/" & reference, body,
                      @{"content-type": mediaType})

proc metrics*(c: Client): Future[Table[string, int]] {.async.} =
  let res = await c.call(GET, "/metrics")
  res.expectStatus(200, "metrics")
  var values: Table[string, int]
  for line in res.body.splitLines:
    let space = line.rfind(' ')
    if space > 0: values[line.substr(0, space - 1)] = parseInt(line.substr(space + 1))
  return values
