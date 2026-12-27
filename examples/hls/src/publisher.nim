## The publisher thread. It alone owns the timelines: the ingest handlers send it
## jobs through one queue, it does the file work, decides what becomes visible,
## persists that, and only then shows it to the viewers.
##
## A thread of its own rather than `req.blocking` because this work has to be done
## for a client that is gone: ffmpeg closes its connection right after the last
## byte of an upload unless `-http_persistent 1` is set.

import std/[atomics, deques, json, locks, monotimes, os, posix, strutils, tables, times]
import vortex/asyncdispatch
import nimcrypto/sha2
import ./config, ./m3u8, ./metrics, ./store, ./timeline, ./tokens

type
  JobKind* = enum
    Began, Stored, Truncated, NewPlaylist, Tick, Closing, Stop

  Job* = object
    stream*: ptr Stream
    res*: Response            ## answered when the job is done
    variant*, name*: string
    start*: int64             ## identifies the PUT, see timeline.nim
    case kind*: JobKind
    of Stored:
      tail*: string           ## what the handler has not written to the part file
      digest*: sha256         ## of everything before the tail
    of NewPlaylist: playlist*: Playlist
    else: discard

  Channel = object            ## a variant and what its publisher waits for
    timeline: Variant
    replies: seq[Response]    ## playlist PUTs held back
    blockedSince: MonoTime

  Timeline = object           ## a stream
    channels: OrderedTable[string, Channel]
    renditions: seq[Rendition]
    digests: Table[string, string]    ## object -> SHA-256
    updated: int64            ## unix time of the last upload or change

const maxVariants = 32        ## of one stream; each may hold uploads no playlist names

var
  queueLock: Lock
  queueCond: Cond
  queue: Deque[Job]
  inFlight*: Atomic[int]      ## PUTs being received, plus jobs with a reply due
  thread: Thread[void]
  timelines {.threadvar.}: Table[string, Timeline]
  recovered: Table[string, Timeline]    ## handed to the thread at its start

initLock queueLock
initCond queueCond

proc submit*(job: sink Job) {.gcsafe.} =
  {.cast(gcsafe).}:
    withLock queueLock:
      queue.addLast job
      signal queueCond

proc note*(parts: varargs[string]) =
  ## One log line, whole even with several threads writing.
  try: stderr.write(getTime().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'") & " " &
                    parts.join(" ") & "\n")
  except IOError: discard

# --- persistence -------------------------------------------------------------

proc timelinePath(stream: string): string = conf.dataDir / stream / "timeline.json"

proc save(s: ptr Stream, t: Timeline) =
  ## Atomic: a crash, or a power cut, leaves the old file or the new one. The server
  ## does not start with a damaged one, so it is flushed before it gets its name.
  let doc = newJObject()
  doc["updated"] = %t.updated
  doc["renditions"] = %t.renditions
  doc["objects"] = %t.digests
  let variants = newJArray()
  for c in t.channels.values: variants.add c.timeline.toJson
  doc["variants"] = variants
  let path = timelinePath(s.name)
  try:
    let f = open(path & ".new", fmWrite)
    try:
      f.write $doc
      f.flushFile()
      if fsync(f.getFileHandle) != 0: raiseOSError(osLastError())
    finally: f.close()
    moveFile(path & ".new", path)
  except CatchableError as e:     # a full disk: the stream goes on in memory
    note "cannot save", path, e.msg

proc load(stream: string): Timeline =
  let doc = parseFile(timelinePath(stream))
  result.updated = doc["updated"].getBiggestInt
  result.renditions = doc["renditions"].to(seq[Rendition])
  result.digests = doc["objects"].to(Table[string, string])
  for v in doc["variants"]:
    let variant = parseVariant(v)
    result.channels[variant.name] = Channel(timeline: variant)

# --- visibility --------------------------------------------------------------

func ended(t: Timeline): bool =
  result = t.channels.len > 0
  for c in t.channels.values: result = result and c.timeline.ended

proc masters(t: Timeline): array[bool, string] =
  ## Nothing until every rendition the publisher announced has a segment, so that
  ## no viewer starts with half of them. Once the stream has ended everybody gets
  ## all of it.
  if t.renditions.len == 0: return
  for r in t.renditions:
    if r.variant notin t.channels or
        t.channels[r.variant].timeline.segments.len == 0: return
  for dvr in [false, true]:
    result[dvr] = renderMaster(t.renditions,
                               if dvr or t.ended: "?dvr=1" else: "")

proc view(v: Variant): PlaylistView =
  result = PlaylistView(nextMsn: v.nextMsn, targetDuration: v.targetDuration,
                        ended: v.ended)
  let live = v.live(conf.liveWindow)
  result.body[false] = renderMedia(v.segments.toOpenArray(live.first,
    v.segments.high), v.targetDuration, live.discontinuities, v.independent, v.ended)
  result.body[true] = renderMedia(v.segments, v.targetDuration, v.discontinuities,
    v.independent, v.ended)
  for dvr in [false, true]:
    result.tag[dvr] = "\"" & toLowerAscii(($sha256.digest(result.body[dvr]))[0 ..< 32]) & "\""

proc show(s: ptr Stream, t: Timeline, v: Variant, retire: openArray[string]) =
  var fresh: seq[(string, StoredObject)]
  for obj in v.objects:
    fresh.add (obj, StoredObject(variant: v.name, sha256: t.digests[obj]))
  s.publish(v.name, v.view, t.masters, fresh, retire)

proc discardObjects(s: ptr Stream, t: var Timeline, objs: openArray[string]) =
  ## Stored, but never published.
  for obj in objs:
    t.digests.del obj
    discard tryRemoveFile(objectPath(s.name, obj))

proc settle(s: ptr Stream, t: var Timeline, name: string, force = false) =
  ## Publish what the newest playlist of a variant adds, if it is all there.
  let before = t.channels[name].timeline.nextMsn
  var garbage: seq[string]
  let outcome = t.channels[name].timeline.advance(conf.dvrSeconds.float, force,
                                                  garbage)
  let c = addr t.channels[name]
  if outcome == Blocked: return
  if force:
    segmentsLost.add
    note "incomplete", s.name & "/" & name,
      "gave up on segments that never arrived"
  # Published objects stay for the viewers that still have an older playlist.
  # Leftovers that were never in one can go at once.
  var retire, unseen: seq[string]
  for obj in garbage:
    if s.isPublished(obj): retire.add obj else: unseen.add obj
  s.discardObjects(t, unseen)
  for obj in retire: t.digests.del obj
  if outcome == Published:
    segmentsPublished.add c.timeline.nextMsn - before
    s.save t                      # before anybody can see it
    s.show(t, c.timeline, retire)
  inFlight -= c.replies.len
  for res in c.replies:
    if force: res.sendError(Http409, "a segment of this playlist never arrived")
    else: res.send(Http204)
  c.replies.setLen 0

# --- jobs --------------------------------------------------------------------

proc store(s: ptr Stream, t: var Timeline, job: var Job) =
  ## Finish the part file and make it an object.
  let part = partPath(s.name, job.start)
  let obj = randomHex(12) & job.name.mediaExt
  var stored = false
  try:
    let f = open(part, fmAppend)
    try: f.write job.tail
    finally: f.close()
    job.digest.update job.tail
    if t.channels[job.variant].timeline.finish(job.name, job.start, obj):
      moveFile(part, objectPath(s.name, obj))
      t.digests[obj] = toLowerAscii($job.digest.finish)
      stored = true
  except CatchableError as e:
    note "store failed", s.name & "/" & job.variant & "/" & job.name, e.msg
    t.channels[job.variant].timeline.abort(job.name, job.start)
    discard tryRemoveFile(part)
    job.res.sendError(Http507, "cannot store the segment")
    return
  if stored:
    putsStored.add
    job.res.send(Http201)
  else:
    discard tryRemoveFile(part)
    job.res.sendError(Http409, "replaced by a newer upload")

proc handle(job: var Job) =
  let s = job.stream
  let t = addr timelines.mgetOrPut(s.name, Timeline())
  template channel(): untyped = t.channels[job.variant]
  t.updated = getTime().toUnix          # the stream is in use, published or not
  if job.variant.len > 0 and job.variant notin t.channels:
    if t.channels.len >= maxVariants:
      if job.kind != Began:             # the reply waits for the end of the upload
        discard tryRemoveFile(partPath(s.name, job.start))
        if job.kind != Truncated: job.res.sendError(Http409, "too many variants")
        inFlight -= 1
      return
    t.channels[job.variant] = Channel(timeline: initVariant(job.variant))
  case job.kind
  of Began:
    s.discardObjects(t[], channel.timeline.begin(job.name, job.start))
  of Stored:
    s.store(t[], job)
    inFlight -= 1
    s.settle(t[], job.variant)
  of Truncated:
    channel.timeline.abort(job.name, job.start)
    discard tryRemoveFile(partPath(s.name, job.start))
    inFlight -= 1
  of NewPlaylist:
    if job.playlist.isMaster:
      t.renditions = job.playlist.renditions
      s.save t[]
      for c in t.channels.values:
        if c.timeline.segments.len > 0:
          s.show(t[], c.timeline, [])
          break
      job.res.send(Http204)
      inFlight -= 1
    else:
      if not channel.timeline.waiting: channel.blockedSince = getMonoTime()
      channel.timeline.propose(move job.playlist)
      channel.replies.add job.res
      s.settle(t[], job.variant)
  of Tick, Closing, Stop: discard

proc refuseHeld(t: var Timeline, status: HttpCode, why: string,
                retryAfter = 0) =
  ## Answer the playlists that wait for segments: those will not come.
  for c in t.channels.mvalues:
    inFlight -= c.replies.len
    for res in c.replies: res.sendError(status, why, retryAfter)
    c.replies.setLen 0

proc tick() =
  let patience = initDuration(seconds = conf.gateSeconds)
  for i in 0 ..< streamCount():
    let s = streamAt(i)
    if s.name notin timelines: continue
    let t = addr timelines[s.name]
    var late: seq[string]
    for name, c in t.channels.mpairs:
      if c.timeline.waiting and getMonoTime() - c.blockedSince > patience:
        late.add name
    for name in late: s.settle(t[], name, force = true)
    if getTime().toUnix - t.updated > conf.vodTtlSeconds:
      note "expired", s.name
      t[].refuseHeld(Http409, "the stream has expired")
      s.expireStream()
      var unlisted: seq[string]         # uploads that no playlist ever named
      for obj in t.digests.keys: unlisted.add obj
      s.discardObjects(t[], unlisted)
      timelines.del s.name
      removeFile timelinePath(s.name)

proc run() {.thread.} =
  {.cast(gcsafe).}:
    timelines = move recovered
    while true:
      var job: Job
      withLock queueLock:
        while queue.len == 0: wait(queueCond, queueLock)
        job = queue.popFirst()
      try:
        case job.kind
        of Stop: break
        of Tick: tick()
        of Closing:
          for t in timelines.mvalues: t.refuseHeld(Http503, "shutting down", 1)
        else: handle(job)
      except CatchableError as e:
        # A full disk, most likely. The timeline in memory goes on.
        note "publisher:", $e.name, e.msg

# --- start and stop ----------------------------------------------------------

proc recover(s: ptr Stream) =
  ## Read a stream back from disk and delete what its timeline does not mention.
  let dir = conf.dataDir / s.name
  removeDir dir / "tmp"
  createDir dir / "tmp"
  createDir dir / "obj"
  var t: Timeline
  if fileExists(timelinePath(s.name)):
    t = load(s.name)
    for c in t.channels.values: s.show(t, c.timeline, [])
  var known = 0
  for _, path in walkDir(dir / "obj"):
    if path.extractFilename in t.digests: inc known
    else: removeFile path
  if t.channels.len > 0:
    note "recovered", s.name, $known, "objects"
    recovered[s.name] = t

proc startPublisher*() =
  ## Raises if a timeline cannot be read: serving without it would lose the stream.
  var names: seq[string]
  for name in conf.publishKeys.keys: names.add name
  for kind, path in walkDir(conf.dataDir):
    let name = path.extractFilename
    if kind == pcDir and name.isSafeName and name notin names and
        fileExists(path / "timeline.json"): names.add name
  for name in names: recover(addStream(name))
  createThread(thread, run)

proc stopPublisher*() =
  ## Returns once every job submitted before is done.
  submit Job(kind: Stop)
  joinThread thread
