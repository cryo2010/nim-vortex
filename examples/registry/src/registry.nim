## A private OCI image registry on vortex and chronos. See README.md.
##
##   registry serve                  run the server (configured by REGISTRY_*)
##   registry gc [--dry-run] [--min-age=SECONDS]
##   registry passwd NAME ro|rw      print a users file line; password on stdin

import std/[atomics, json, os, posix, strutils, sysrand, uri]
import vortex/chronos
import ./auth, ./content, ./fsutil, ./metrics, ./store, ./uploads

const
  batchBytes = 1024 * 1024            ## of an upload per worker hop
  maxManifestBytes = 4 * 1024 * 1024
  uploadsUrl = "/blobs/uploads/"

type
  Settings = object
    data, usersFile, certFile, keyFile: string
    tlsAddress, localAddress: string
    tlsPort, localPort: int           ## localPort -1: no plaintext listener
    threads, maxBlobBytes, uploadTtl, bodyTimeout: int
    drainDelay, shutdownGrace: int
    demo: bool

var
  settings: Settings                  ## set before serving, then read only
  passwordLimit = newRateLimiter(ratePerSec = 5, burst = 50)

proc logLine(parts: varargs[string, `$`]) =
  ## One write per line, so that threads do not mix theirs.
  let line = "registry: " & parts.join("") & "\n"
  discard stderr.writeBuffer(unsafeAddr line[0], line.len)

# --- responses ---------------------------------------------------------------

proc fail(res: Response, status: int, code, message: string,
          headers: openArray[(string, string)] = []) =
  res.send(status, %*{"errors": [{"code": code, "message": message}]}, headers)

proc fail(res: Response, r: Refusal) =
  if r.status == 405: res.fail(r.status, r.code, r.message, {"Allow": "GET, HEAD"})
  else: res.fail(r.status, r.code, r.message)

proc failStorage(res: Response, e: ref OSError) =
  if e.isFull: res.fail(507, "UNKNOWN", "the registry's storage is full")
  else:
    logLine "storage error: ", e.msg
    res.fail(500, "UNKNOWN", "storage error")

# --- who may do what ---------------------------------------------------------

proc authorize(req: Request, res: Response, need: Role): Future[bool] {.async.} =
  ## Answers the request itself when the result is false.
  proc challenge(message: string) =
    res.fail(401, "UNAUTHORIZED", message,
             {"WWW-Authenticate": "Basic realm=\"vortex registry\", charset=\"UTF-8\""})
  var credentials: Credentials
  if not parseBasic(req.header("authorization"), credentials):
    challenge("authentication required")
    return false
  var role = knownRole(credentials)
  if role == noAccess:
    # Checking a password is expensive by design, so nobody gets to order it freely.
    if not (block: {.gcsafe.}: passwordLimit.allow(req.remoteAddress)):
      res.fail(429, "TOOMANYREQUESTS", "too many password checks", {"Retry-After": "1"})
      return false
    role = req.blocking(credentials): verify(credentials)
    if role == noAccess:
      challenge("wrong user name or password")
      return false
  if role < need:
    res.fail(403, "DENIED", "this user may only pull")
    return false
  return true

template endpoint(handler: untyped, need: Role, body: untyped) =
  ## An authenticated handler. Each one is a plain top-level proc: event loops run
  ## it at the same time and there is no closure for them to share.
  proc handler(req {.inject.}: Request, res {.inject.}: Response) {.async.} =
    activeHandlers.atomicInc
    try:
      if not await authorize(req, res, need): return
      let name {.inject, used.} = req.param("name")
      if req.param("name").len > 0 and not name.validName:
        res.fail(400, "NAME_INVALID", "invalid repository name")
        return
      body
    except RequestGoneError as e: raise e        # the client left; vortex knows
    except PoolSaturatedError:
      res.fail(503, "UNAVAILABLE", "overloaded", {"Retry-After": "1"})
    except OSError as e: res.failStorage(e)
    finally: activeHandlers.atomicDec

template digestParam(value: string): Digest =
  ## A digest from the client; ends the handler with 400 if it is none.
  var digest: Digest
  if not value.parseDigest(digest):
    res.fail(400, "DIGEST_INVALID", "malformed digest or unsupported algorithm")
    return
  digest

proc queryParam(req: Request, key: string): string =
  for (k, v) in decodeQuery(req.url.query):
    if k == key: return v

# --- operations --------------------------------------------------------------

proc healthz(req: Request, res: Response) {.async.} = res.send(Http200, "ok")

proc readyz(req: Request, res: Response) {.async.} =
  if req.isDraining: res.send(Http503, "draining")
  else: res.send(Http200, "ready")

endpoint(metricsText, readOnly):
  let workers = req.workerStats
  let text = req.blocking(workers): render(workers, claimedUploads())
  res.send(Http200, text, {"Content-Type": "text/plain; version=0.0.4"})

endpoint(apiVersion, readOnly):
  res.send(Http200, %*{}, {"Docker-Distribution-API-Version": "registry/2.0"})

# --- blobs -------------------------------------------------------------------

proc serveContent(res: Response, d: Digest, contentType, cache: string) =
  ## Bytes that are named by their digest: that is the ETag, and what a client
  ## already downloading keeps getting even if the file is deleted meanwhile.
  res.headers["Docker-Content-Digest"] = $d
  res.sendFile(blobPath(d), staticOptions(entityTag = $d, contentType = contentType,
                                          cacheControl = cache))

endpoint(getBlob, readOnly):
  let digest = digestParam(req.param("digest"))
  let size = req.blocking(name, digest): blobSize(name, digest)
  if size < 0: res.fail(404, "BLOB_UNKNOWN", "blob unknown to repository")
  else: res.serveContent(digest, "application/octet-stream",
                         "private, max-age=31536000, immutable")

endpoint(removeBlob, readWrite):
  let digest = digestParam(req.param("digest"))
  let refusal = req.blocking(name, digest): deleteBlob(name, digest)
  if refusal.status != 0: res.fail(refusal)
  else: res.send(Http202)

# --- blob uploads ------------------------------------------------------------

type
  Upload = ref object
    ## A request's side of an upload session.
    writer: Writer
    batch: string             ## received, not written yet
    claimed: bool             ## `writer` is ours to give up
    stop: int64               ## where Content-Range says the body ends, 0: no range

  Batch {.acyclic.} = ref object
    ## Moves a batch to a worker, and its buffer back. As a string it would be
    ## copied several times on the way.
    data: string

  Received = enum
    complete, cut, stalled, tooLarge, wrongLength

  Release = object
    ## For the thread that ends the writing of a request that cannot any more: with
    ## the client gone, `req.blocking` no longer runs for it.
    writer: Writer
    batch: string
    keep, stop: bool

var releases: Channel[Release]

proc releaseLoop() {.thread.} =
  while true:
    var r = releases.recv()
    if r.stop: return
    try:
      if r.keep:
        {.gcsafe.}: r.writer.suspend(r.batch)
      else: r.writer.drop()
    except CatchableError as e:
      logLine "upload ", r.writer.id, " not saved: ", e.msg
      r.writer.drop()

proc release(u: Upload, keep: bool) =
  if not u.claimed: return
  u.claimed = false
  {.gcsafe.}: releases.send Release(writer: u.writer, batch: u.batch, keep: keep)

template toWorker(u: Upload): Isolated[Batch] =
  ## Should the block not run, as the client is gone, these bytes are forgotten:
  ## the session then ends before them.
  isolate(Batch(data: move u.batch))

proc finish(req: Request, u: Upload, keep: bool) {.async.} =
  ## `release` for a client that is still there: done when the answer goes out, so
  ## that the client's next request finds the session free.
  let writer = u.writer
  var batch = u.toWorker
  req.blocking(writer, batch, keep):
    var w = writer
    if keep: w.suspend(batch.data)
    else: w.drop()
  u.claimed = false

proc sessionUrl(name, id: string): string = "/v2/" & name & uploadsUrl & id
proc blobUrl(name: string, d: Digest): string = "/v2/" & name & "/blobs/" & $d

proc sessionHeaders(name, id: string, offset: int64): seq[(string, string)] =
  ## `0-0` also stands for an empty session, as in every other registry.
  @{"Location": sessionUrl(name, id), "Range": "0-" & $max(0, offset - 1),
    "Docker-Upload-UUID": id}

proc writeBatch(req: Request, u: Upload) {.async.} =
  let writer = u.writer
  count(uploadedBytes, u.batch.len)
  var batch = u.toWorker
  let written = req.blocking(writer, batch):
    var w = writer
    w.append(batch.data)
    batch.data.setLen(0)
    (w, batch)
  u.writer = written[0]
  u.batch = move written[1].data

proc receive(req: Request, u: Upload): Future[Received] {.async.} =
  ## Write the request's body to the session, but for the last batch. Reading only
  ## after a batch is on disk is what slows a client down to the disk's speed.
  let limit = block: {.gcsafe.}: settings.maxBlobBytes
  let patience = block: {.gcsafe.}: seconds(settings.bodyTimeout)
  while true:
    let next = req.read()
    if not next.finished:
      # vortex has no body timeout over HTTP/3, so a client that hangs, or lost its
      # network, would keep the session claimed.
      let timer = sleepAsync(patience)
      discard await race(next, timer)
      if not next.finished: return stalled
      timer.cancelSoon()
    let chunk = await next
    if chunk.len == 0: break
    if u.writer.offset + u.batch.len + chunk.len > limit: return tooLarge
    u.batch.add chunk
    if u.batch.len >= batchBytes: await writeBatch(req, u)
  # The end of the body or of the connection: only this tells.
  if not req.bodyComplete: return cut
  if u.stop > 0 and u.writer.offset + u.batch.len != u.stop: return wrongLength
  return complete

template refuseBody(outcome: Received) =
  ## Ends the handler unless the whole body arrived.
  case outcome
  of complete: discard
  of cut:
    count(cutUploads)
    u.release(keep = true)              # to be resumed
    res.fail(400, "BLOB_UPLOAD_INVALID", "incomplete request body")
    return
  of stalled:
    count(cutUploads)
    u.release(keep = true)
    res.fail(408, "BLOB_UPLOAD_INVALID", "no more data came")
    return
  of tooLarge:
    await req.finish(u, keep = false)
    res.fail(413, "SIZE_INVALID", "blob is larger than this registry accepts")
    return
  of wrongLength:
    await req.finish(u, keep = false)
    res.fail(400, "SIZE_INVALID", "the body does not have the length of its Content-Range")
    return

proc commitUpload(req: Request, res: Response, u: Upload, name: string,
                  digest: Digest) {.async.} =
  if u.writer.hashAlg != digest.alg:
    var hash = initHash(digest.alg)
    var done = 0'i64
    if u.batch.len > 0: await writeBatch(req, u)
    while done < u.writer.offset:
      let writer = u.writer
      (hash, done) = req.blocking(writer, hash, done):
        var h = hash
        var d = done
        writer.rehashStep(h, d)
        (h, d)
    u.writer.useHash(hash)
  let writer = u.writer
  count(uploadedBytes, u.batch.len)
  var batch = u.toWorker
  let stored = req.blocking(writer, batch, digest):
    var w = writer
    w.commit(batch.data, digest)
  u.claimed = false
  if stored:
    count(storedBlobs)
    res.send(Http201, "", {"Location": blobUrl(name, digest),
                           "Docker-Content-Digest": $digest})
  else: res.fail(400, "DIGEST_INVALID", "the content does not match the digest")

proc parseRange(s: string, first, last: var int64): bool =
  ## `Content-Range: <first>-<last>`, both inclusive: the spec's own syntax.
  let parts = s.split('-')
  if parts.len != 2: return false
  for p in parts:
    if p.len notin 1 .. 18 or not p.allCharsInSet({'0'..'9'}): return false
  first = parseBiggestInt(parts[0])
  last = parseBiggestInt(parts[1])
  first <= last

template claimSession(u: Upload) =
  ## Claim the session in the path and check that the chunk goes where it ends.
  let id = req.param("id")
  let opened = req.blocking(name, id): openUpload(name, id)
  case opened.status
  of osUnknown:
    res.fail(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown to registry")
    return
  of osBusy:
    res.fail(409, "BLOB_UPLOAD_INVALID",
      "another request is writing to this upload", {"Retry-After": "1"})
    return
  of osClaimed:
    u.writer = opened.writer
    u.claimed = true
  let range = req.header("content-range")
  if range.len > 0:
    var first, last: int64
    if not range.parseRange(first, last):
      await req.finish(u, keep = true)
      res.fail(400, "BLOB_UPLOAD_INVALID", "invalid Content-Range")
      return
    if first != u.writer.offset:
      await req.finish(u, keep = true)
      res.fail(416, "BLOB_UPLOAD_INVALID", "chunk out of order",
               sessionHeaders(name, id, u.writer.offset))
      return
    u.stop = last + 1

template withUpload(u, body: untyped) =
  ## Whatever way `body` ends, the session is given up: kept if the client went
  ## away, dropped if storing it failed.
  let u = Upload()
  try: body
  except OSError as e:
    u.release(keep = false)
    raise e
  finally: u.release(keep = true)

endpoint(startUpload, readWrite):
  ## Mount a blob, take a whole one in one request, or open a session.
  let mount = req.queryParam("mount")
  if mount.len > 0:
    let digest = digestParam(mount)
    let source = req.queryParam("from")
    if source.len > 0 and not source.validName:
      res.fail(400, "NAME_INVALID", "invalid repository name")
      return
    let mounted = req.blocking(name, source, digest): mountBlob(name, source, digest)
    if mounted:
      res.send(Http201, "", {"Location": blobUrl(name, digest),
                             "Docker-Content-Digest": $digest})
      return
  let whole = req.queryParam("digest")
  let wanted = if whole.len > 0: digestParam(whole) else: Digest()
  var alg = wanted.alg
  let named = req.queryParam("digest-algorithm")
  if named.len > 0 and not named.parseAlg(alg):
    res.fail(400, "DIGEST_INVALID", "unsupported digest algorithm")
    return
  withUpload(u):
    u.writer = req.blocking(name, alg): createUpload(name, alg)
    u.claimed = true
    if whole.len > 0:
      refuseBody(await receive(req, u))
      await commitUpload(req, res, u, name, wanted)
    else:
      let id = u.writer.id
      await req.finish(u, keep = true)
      res.send(Http202, "", sessionHeaders(name, id, 0))

endpoint(patchUpload, readWrite):
  withUpload(u):
    claimSession(u)
    refuseBody(await receive(req, u))
    let offset = u.writer.offset + u.batch.len
    count(uploadedBytes, u.batch.len)
    await req.finish(u, keep = true)
    res.send(Http202, "", sessionHeaders(name, req.param("id"), offset))

endpoint(finishUpload, readWrite):
  let digest = digestParam(req.queryParam("digest"))
  withUpload(u):
    claimSession(u)
    refuseBody(await receive(req, u))
    await commitUpload(req, res, u, name, digest)

endpoint(uploadStatus, readWrite):
  let id = req.param("id")
  let offset = req.blocking(name, id): uploadOffset(name, id)
  if offset < 0: res.fail(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown to registry")
  else: res.send(Http204, "", sessionHeaders(name, id, offset))

endpoint(cancelUpload, readWrite):
  withUpload(u):
    claimSession(u)
    await req.finish(u, keep = false)
    res.send(Http204)

# --- manifests, tags, referrers ----------------------------------------------

endpoint(getManifest, readOnly):
  let reference = req.param("reference")
  let info = req.blocking(name, reference): resolveManifest(name, reference)
  if not info.found: res.fail(404, "MANIFEST_UNKNOWN", "manifest unknown")
  else: res.serveContent(info.digest, info.mediaType,
          if reference.validTag: "no-cache" else: "private, max-age=31536000, immutable")

endpoint(putManifest, readWrite):
  let reference = req.param("reference")
  var parsed: Digest
  if not reference.validTag and not reference.parseDigest(parsed):
    res.fail(400, "MANIFEST_INVALID", "neither a tag nor a digest")
    return
  var tags: seq[string]
  for (k, v) in decodeQuery(req.url.query):
    if k != "tag": continue
    if not v.validTag:
      res.fail(400, "TAG_INVALID", "invalid tag")
      return
    tags.add v
  let contentType = req.header("content-type").split(';')[0].strip.toLowerAscii
  let body = req.body
  let put = req.blocking(name, reference, contentType, body, tags):
    putManifest(name, reference, contentType, body, tags)
  if put.refusal.status != 0:
    res.fail(put.refusal)
    return
  var headers = @{"Location": "/v2/" & name & "/manifests/" & $put.digest,
                  "Docker-Content-Digest": $put.digest}
  if put.subject.len > 0: headers.add ("OCI-Subject", put.subject)
  if tags.len > 0: headers.add ("OCI-Tag", tags.join(", "))
  res.send(Http201, "", headers)

endpoint(removeManifest, readWrite):
  let reference = req.param("reference")
  let refusal = req.blocking(name, reference): deleteManifest(name, reference)
  if refusal.status != 0: res.fail(refusal)
  else: res.send(Http202)

proc nextLink(req: Request, params: openArray[(string, string)]): (string, string) =
  # With one slash in front: `<//v2/...>` would name a host.
  let path = "/" & req.url.path.strip(trailing = false, chars = {'/'})
  ("Link", "<" & path & "?" & encodeQuery(params) & ">; rel=\"next\"")

endpoint(tagList, readOnly):
  let wanted = req.queryParam("n")
  let last = req.queryParam("last")
  var limit = maxPageTags
  if wanted.len > 0:
    if wanted.len > 9 or not wanted.allCharsInSet({'0'..'9'}):
      res.fail(400, "PAGINATION_NUMBER_INVALID", "n must be a number")
      return
    limit = min(limit, parseInt(wanted))
  let page = req.blocking(name, limit, last): listTags(name, limit, last)
  if page.refusal.status != 0:
    res.fail(page.refusal)
    return
  var headers: seq[(string, string)]
  if page.next.len > 0:
    headers.add req.nextLink({"n": $limit, "last": page.next})
  res.send(Http200, %*{"name": name, "tags": page.items}, headers)

endpoint(referrers, readOnly):
  let subject = digestParam(req.param("digest"))
  let artifactType = req.queryParam("artifactType")
  let last = req.queryParam("last")
  let page = req.blocking(name, subject, artifactType, last):
    listReferrers(name, subject, artifactType, last)
  var headers = @{"Content-Type": ociIndex}
  if artifactType.len > 0: headers.add ("OCI-Filters-Applied", "artifactType")
  if page.next.len > 0:
    var params = @{"last": page.next}
    if artifactType.len > 0: params.add ("artifactType", artifactType)
    headers.add req.nextLink(params)
  res.send(Http200, "{\"schemaVersion\":2,\"mediaType\":\"" & ociIndex &
    "\",\"manifests\":[" & page.items.join(",") & "]}", headers)

# --- serving -----------------------------------------------------------------

proc routes(maxBlobBytes: int): Router =
  let app = newRouter()
  app.get("/healthz", healthz)
  app.get("/readyz", readyz)
  app.get("/metrics", metricsText)
  app.get("/v2", apiVersion)
  const upload = "/v2/*name/blobs/uploads/:id"
  # The router compares segments, so these also match with a trailing slash.
  app.post("/v2/*name/blobs/uploads", startUpload, streaming = true,
           maxBodySize = maxBlobBytes)
  app.patch(upload, patchUpload, streaming = true, maxBodySize = maxBlobBytes)
  app.put(upload, finishUpload, streaming = true, maxBodySize = maxBlobBytes)
  app.get(upload, uploadStatus)
  app.delete(upload, cancelUpload)
  app.get("/v2/*name/blobs/:digest", getBlob)
  app.delete("/v2/*name/blobs/:digest", removeBlob)
  app.get("/v2/*name/manifests/:reference", getManifest)
  app.put("/v2/*name/manifests/:reference", putManifest,
          maxBodySize = maxManifestBytes)
  app.delete("/v2/*name/manifests/:reference", removeManifest)
  app.get("/v2/*name/tags/list", tagList)
  app.get("/v2/*name/referrers/:digest", referrers)
  app

proc die(message: string) {.noreturn.} =
  logLine message
  quit(1)

proc envInt(name: string, default: int): int =
  let text = getEnv(name)
  if text.len == 0: return default
  try: parseInt(text)
  except ValueError: die(name & " is not a number: " & text)

proc loadSettings(): Settings =
  Settings(
    data: getEnv("REGISTRY_DATA", "/var/lib/registry"),
    usersFile: getEnv("REGISTRY_USERS_FILE"),
    certFile: getEnv("REGISTRY_TLS_CERT"),
    keyFile: getEnv("REGISTRY_TLS_KEY"),
    tlsAddress: getEnv("REGISTRY_TLS_ADDRESS"),
    tlsPort: envInt("REGISTRY_TLS_PORT", 8443),
    localAddress: getEnv("REGISTRY_LOCAL_ADDRESS", "127.0.0.1"),
    localPort: envInt("REGISTRY_LOCAL_PORT", 5000),
    threads: envInt("REGISTRY_THREADS", 4),
    maxBlobBytes: envInt("REGISTRY_MAX_BLOB_BYTES", 16 * 1024 * 1024 * 1024),
    uploadTtl: envInt("REGISTRY_UPLOAD_TTL", 24 * 60 * 60),
    bodyTimeout: envInt("REGISTRY_BODY_TIMEOUT", 30),
    drainDelay: envInt("REGISTRY_DRAIN_DELAY", 0),
    shutdownGrace: envInt("REGISTRY_SHUTDOWN_GRACE", 20),
    demo: getEnv("REGISTRY_DEMO") == "1")

proc demoUsers(): string =
  ## Users for a trial run, their passwords in the log and nowhere else.
  for (name, role) in {"pusher": readWrite, "puller": readOnly}:
    var password = ""
    for b in urandom(12): password.add toHex(b).toLowerAscii
    echo "registry: demo user ", name, " password ", password
    result.add userLine(name, role, password) & "\n"

proc serverConfig(tls: bool): VortexConfig =
  let threads = max(1, if tls: settings.threads else: (settings.threads + 1) div 2)
  result = initVortexConfig(
    port = Port(if tls: settings.tlsPort else: settings.localPort),
    address = if tls: settings.tlsAddress else: settings.localAddress,
    numThreads = threads,
    workerThreads = threads * 2,
    maxBlockingQueue = 4096,
    maxBodySize = 64 * 1024,          # the routes that take more say so
    bodyTimeout = settings.bodyTimeout,
    drainDelay = settings.drainDelay,
    shutdownGrace = settings.shutdownGrace,
    serverHeader = "vortex-registry",
    onComplete = metrics.onComplete)
  if tls:
    result.certFile = settings.certFile
    result.keyFile = settings.keyFile
  else: result.http3 = false

proc serve() =
  settings = loadSettings()
  if settings.certFile.len == 0 or settings.keyFile.len == 0:
    die("REGISTRY_TLS_CERT and REGISTRY_TLS_KEY are required")
  if settings.usersFile.len == 0 and not settings.demo:
    die("REGISTRY_USERS_FILE is required (REGISTRY_DEMO=1 makes up users)")
  try:
    loadUsers(if settings.usersFile.len > 0: readFile(settings.usersFile)
              else: demoUsers())
  except CatchableError as e: die(e.msg)
  if not openStore(settings.data):
    die(settings.data & " is in use by another registry process")

  releases.open()
  var releaser: Thread[void]
  createThread(releaser, releaseLoop)

  let app = routes(settings.maxBlobBytes)
  var servers: seq[Vortex]
  for tls in [true, false]:
    if not tls and settings.localPort < 0: continue
    servers.add newVortex(app.toHandler, serverConfig(tls),
                          app.streamPredicate).start()
  proc onSignal(sig: cint) {.noconv.} = requestShutdown()
  posix.signal(SIGINT, onSignal)
  posix.signal(SIGTERM, onSignal)
  posix.signal(SIGPIPE, SIG_IGN)
  echo "registry: listening on ", settings.tlsPort, " (h1, h2, h3)",
    (if servers.len > 1: " and " & settings.localAddress & ":" &
      $settings.localPort & " (plaintext)" else: "")

  # This thread clears expired uploads until a stop request.
  let interval = clamp(settings.uploadTtl div 4, 1, 600) * 1000
  var waited = interval
  while not servers[0].isDraining:
    if waited >= interval:
      waited = 0
      try: count(expiredUploads, sweepUploads(settings.uploadTtl))
      except CatchableError as e: logLine "sweep: ", e.msg
    sleep(200)
    waited += 200

  echo "registry: stopping"
  for s in servers: s.requestShutdown()
  for s in servers: s.waitFor()
  releases.send Release(stop: true)     # after the uploads it still has to save
  joinThread(releaser)
  echo "registry: stopped"

proc gc(args: seq[string]) =
  var minAge = 24 * 60 * 60
  var dryRun = false
  for a in args:
    if a == "--dry-run": dryRun = true
    elif a.startsWith("--min-age="):
      try: minAge = parseInt(a.substr("--min-age=".len))
      except ValueError: die("--min-age wants seconds")
    else: die("unknown option " & a)
  let data = loadSettings().data
  if not openStore(data):
    die(data & " is in use: stop the server before collecting garbage")
  let s = collectGarbage(minAge, dryRun)
  echo (if dryRun: "would hide " else: "hid "), s.hidden, " unreferenced blobs, ",
    (if dryRun: "would delete " else: "deleted "), s.removed, " files, ", s.bytes, " bytes"

when isMainModule:
  let args = commandLineParams()
  if args.len == 0 or args == @["serve"]: serve()
  elif args[0] == "gc": gc(args[1 .. ^1])
  elif args[0] == "passwd" and args.len == 3 and args[2] in ["ro", "rw"]:
    try: echo userLine(args[1], if args[2] == "rw": readWrite else: readOnly,
                       stdin.readLine)
    except CatchableError as e: die(e.msg)
  else: die("usage: registry [serve | gc [--dry-run] [--min-age=SECONDS] | passwd NAME ro|rw]")
