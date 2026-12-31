## The viewers' side: HTTPS over HTTP/1.1, 2 and 3, one event loop per core.

import std/[os, strutils, tables]
import vortex/asyncdispatch
import ./config, ./metrics, ./publisher, ./store, ./tokens

const pageHeaders = @{
  "Content-Security-Policy": "default-src 'self'; media-src 'self' blob:; " &
    "worker-src blob:; img-src 'self' data:; object-src 'none'; base-uri 'none'",
  "Referrer-Policy": "no-referrer"}         # the page's URL may hold a token

proc authorized(req: Request, res: Response): ptr Stream =
  ## The stream the token in the path is for, or nil and a 403.
  let stream = req.param("stream")
  if mayPlay(conf.playSecret, stream, req.param("token")):
    result = findStream(stream)
    if result == nil: res.sendError(Http404, "no such stream")
  else: res.sendError(Http403, "bad or expired token")

proc master(req: Request, res: Response) {.gcsafe.} =
  let s = authorized(req, res)
  if s == nil: return
  let body = s.masterPlaylist(req.query.getOrDefault("dvr") == "1")
  if body.len == 0: res.sendError(Http404, "nothing published yet")
  else: req.serveContent(res, body, "application/vnd.apple.mpegurl",
                         cacheControl = "max-age=1")

proc media(req: Request, res: Response) {.gcsafe.} =
  ## With `_HLS_msn=N`, answered once segment N exists (RFC 8216bis 6.2.5.2).
  let s = authorized(req, res)
  if s == nil: return
  var msn = -1
  if "_HLS_msn" in req.query:
    let arg = req.query["_HLS_msn"]
    if arg.len notin 1 .. 15 or not arg.allCharsInSet(Digits):
      res.sendError(Http400, "bad _HLS_msn")
      return
    msn = parseInt(arg)
  let found = s.playlist(req.param("variant"),
                         req.query.getOrDefault("dvr") == "1", msn, res)
  case found.status
  of Ready:
    req.serveContent(res, found.body, "application/vnd.apple.mpegurl",
                     etag = found.tag, cacheControl = "max-age=1")
  of Parked:
    # Not answered here but by another thread. If the client goes, by whoever takes
    # the waiter out: over HTTP/1.1 one that has left looks like one that has only
    # ended its sending side, and its connection stays until there is an answer.
    let waiter = found.waiter
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      if s.leave(waiter): res.sendError(Http400, "the connection was closed"))
  of UnknownVariant: res.sendError(Http404, "no such playlist")
  of TooFarAhead: res.sendError(Http400, "_HLS_msn is too far ahead")
  of NoRoom: res.sendError(Http503, "too many viewers are waiting", 1)

proc mediaObject(req: Request, res: Response) {.gcsafe.} =
  let s = authorized(req, res)
  if s == nil: return
  let obj = req.param("object")
  let digest = s.lookupObject(req.param("variant"), obj)
  if digest.len == 0:                  # only what was published can be named
    res.sendError(Http404, "no such object")
    return
  res.sendFile(objectPath(s.name, obj), staticOptions(
    cacheControl = "public, max-age=31536000, immutable",
    entityTag = digest, lastModified = false))

proc varyOnOrigin(next: RequestHandler): RequestHandler {.gcsafe.} =
  ## `cors` answers with or without its headers. Shared caches must know.
  let inner = next
  proc (req: Request, res: Response) {.gcsafe.} =
    res.headers.add("Vary", "Origin")
    inner(req, res)

proc completed(info: RequestInfo) {.gcsafe.} =
  edgeRequests.add
  bytesOut.add int(info.bytesSent)
  if info.status >= 500 and info.status != 503:
    edgeErrors.add
    note "edge", $info.status, info.route     # not the path: it holds the token

proc startEdge*(): Vortex =
  var app = newVortex()
  app.use(varyOnOrigin)
  app.use(cors(initCorsOptions(methods = @["GET", "HEAD", "OPTIONS"],
    exposeHeaders = @["ETag", "Content-Range", "Content-Length"], maxAge = 3600)))
  app.get("/play/:token/:stream/master.m3u8", master)
  app.get("/play/:token/:stream/:variant/index.m3u8", media)
  app.get("/play/:token/:stream/:variant/:object", mediaObject)
  let index = conf.assetsDir / "index.html"
  app.get("/", proc (req: Request, res: Response) =
    for (name, value) in pageHeaders: res.headers[name] = value
    res.sendFile(index))
  app.get("/assets/*", staticHandler(conf.assetsDir,
    staticOptions(index = "", cacheControl = "max-age=3600")))
  app.notFound = proc (req: Request, res: Response) {.gcsafe.} =
    res.sendError(Http404, "not found")
  app.start(config = initVortexConfig(
    port = Port(conf.edgePort), numThreads = conf.edgeThreads,
    certFile = conf.certFile, keyFile = conf.keyFile,
    securityHeaders = true,
    shutdownGrace = 4, onComplete = completed))
