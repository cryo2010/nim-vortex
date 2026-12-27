## The publisher's side: plaintext HTTP/1.1 on a private network, one event loop.

import std/[atomics, strutils, tables]
import vortex/asyncdispatch
import nimcrypto/sha2
import ./config, ./m3u8, ./metrics, ./publisher, ./store, ./tokens

const
  batchSize = 256 * 1024
  maxPlaylistBytes = 1024 * 1024

var
  draining*: Atomic[bool]     ## no new uploads, and /readyz says so
  putIds: Atomic[int64]

proc authorized(req: Request, stream: string): bool =
  let key = conf.publishKeys.getOrDefault(stream)
  # The comparison also runs for an unknown stream: both look the same.
  let same = sameSecret(req.header("authorization"), "Bearer " & key)
  same and key.len > 0

proc putPlaylist(req: Request, res: Response, s: ptr Stream,
                 variant: string): Future[bool] {.async.} =
  ## True once the publisher thread has the playlist, and with it the reply.
  var text = ""
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    if text.len + chunk.len > maxPlaylistBytes:
      res.sendError(Http413, "playlist too large")
      return false
    text.add chunk
  if not req.bodyComplete:
    putsTruncated.add
    return false
  var playlist: Playlist
  try:
    playlist = parsePlaylist(text)
    if playlist.isMaster != (variant.len == 0):
      raise newException(ValueError, "master and media playlist mixed up")
  except ValueError as e:
    res.sendError(Http400, "bad playlist: " & e.msg)
    return false
  submit Job(kind: NewPlaylist, stream: s, variant: variant, playlist: playlist,
             res: res)
  return true

proc putMedia(req: Request, res: Response, s: ptr Stream,
              variant, name: string) {.async.} =
  ## Write the body to a part file on the worker pool, 256 KiB at a time. The
  ## publisher thread writes the rest and does everything after that: ffmpeg may
  ## have hung up by then, and `req.blocking` needs a live request.
  let id = putIds.fetchAdd(1) + 1
  let part = partPath(s.name, id)
  submit Job(kind: Began, stream: s, variant: variant, name: name, start: id)
  var digest: sha256
  digest.init()
  var batch = ""
  var whole = false
  try:
    while true:
      let chunk = await req.read()
      if chunk.len == 0: break
      bytesIn.add chunk.len
      batch.add chunk
      if batch.len >= batchSize and req.isAlive:
        digest = req.blocking(part, batch, digest):
          let f = open(part, fmAppend)
          try: f.write batch
          finally: f.close()
          var d = digest
          d.update batch
          d
        batch.setLen 0
    whole = req.bodyComplete
  except CatchableError as e:
    note "upload failed", s.name & "/" & variant & "/" & name, e.msg
    res.sendError(Http507, "cannot store the segment")
  if whole:
    submit Job(kind: Stored, stream: s, variant: variant, name: name, start: id,
               tail: batch, digest: digest, res: res)
  else:
    putsTruncated.add
    submit Job(kind: Truncated, stream: s, variant: variant, name: name, start: id)

proc put(req: Request, res: Response) {.async.} =
  let stream = req.param("stream")
  if not req.authorized(stream):
    res.sendError(Http401, "bad publish key")
    return
  if draining.load:
    res.sendError(Http503, "shutting down", 1)
    return
  let path = req.param("path").split('/')       # raw, so "%2e" is no safe name
  for part in path:
    if not part.isSafeName:
      res.sendError(Http404, "no such place")
      return
  let s = findStream(stream)
  inFlight += 1
  putsActive.add
  try:
    if path.len <= 2 and path[^1].endsWith(".m3u8"):
      let variant = if path.len == 2: path[0] else: ""
      if not await putPlaylist(req, res, s, variant): inFlight -= 1
    elif path.len == 2 and path[1].mediaExt.len > 0:
      await putMedia(req, res, s, path[0], path[1])
    else:
      inFlight -= 1
      res.sendError(Http404, "no such place")
  finally:
    putsActive.add -1

proc showMetrics(req: Request, res: Response) {.async.} =
  let text = req.blocking: renderMetrics()        # reads a directory
  res.send(Http200, text, @{"Content-Type": "text/plain; version=0.0.4"})

proc completed(info: RequestInfo) {.gcsafe.} =
  ## ffmpeg does not read its responses, so a refusal has to show up here.
  if info.httpMethod == "PUT" and info.status >= 400:
    putsRejected.add
    note "rejected", $info.status, info.path, "from", info.remoteAddress

proc startIngest*(): Vortex =
  var app = newVortex()
  app.put("/ingest/:stream/*path", put, streaming = true,
          maxBodySize = conf.maxSegmentBytes)
  # The DVR window decides what is deleted, not the publisher's.
  app.delete("/ingest/:stream/*path", proc (req: Request, res: Response) =
    if req.authorized(req.param("stream")): res.send(Http204)
    else: res.sendError(Http401, "bad publish key"))
  app.get("/healthz", proc (req: Request, res: Response) = res.send(Http200, "ok\n"))
  app.get("/readyz", proc (req: Request, res: Response) =
    if draining.load: res.sendError(Http503, "draining") else: res.send(Http200, "ok\n"))
  app.get("/metrics", showMetrics)
  app.start(config = initVortexConfig(
    port = Port(conf.ingestPort), numThreads = 1, workerThreads = 4,
    maxConnections = 1024,
    bodyTimeout = 60,         # ffmpeg opens the init file's PUT long before it
                              # has the first segment, and with it the content
    shutdownGrace = 1, onComplete = completed))
