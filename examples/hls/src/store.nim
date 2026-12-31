## What the threads share: per stream, one lock around plain values.
##
## The publisher thread writes (publisher.nim), the edge's event loops read, the
## sweeper thread expires. A `Response` is a plain handle, so a parked viewer is one
## more value: whoever takes it out of the table, under the lock, answers it.

import std/[atomics, locks, monotimes, os, tables, times]
from std/posix import fsync
import vortex/asyncdispatch
import ./config, ./metrics

type
  PlaylistView* = object
    ## The rendered playlists of one variant, [false] live and [true] with DVR.
    body*, tag*: array[bool, string]
    nextMsn*: int
    targetDuration*: int
    ended*: bool

  StoredObject* = object
    variant*, sha256*: string

  Waiter = object
    res: Response
    variant: string
    msn: int
    dvr: bool
    deadline: MonoTime

  Stream* = object
    name*: string             ## never changes, may be read without the lock
    lock: Lock
    master: array[bool, string]             ## guarded by lock, as all below
    views: Table[string, PlaylistView]
    objects: Table[string, StoredObject]    ## every object a viewer may fetch
    retired: Table[string, int64]           ## objects out of every playlist, and
                                            ## the unix time to delete them at
    waiters: Table[int, Waiter]

  Reload* = enum
    Ready, Parked, UnknownVariant, TooFarAhead, NoRoom

  Lookup* = object
    status*: Reload
    waiter*: int
    body*, tag*: string

var
  streams: seq[ptr Stream]    ## as `conf`: complete before the threads start. The
                              ## streams themselves are shared memory
  closing: Atomic[bool]       ## no viewer may park any more
  waiterIds: Atomic[int]

proc objectPath*(stream, obj: string): string = conf.dataDir / stream / "obj" / obj
proc partPath*(stream: string, start: int64): string =
  conf.dataDir / stream / "tmp" / $start & ".part"

proc writeOut*(path, data: string, mode: FileMode, sync = false) =
  ## Raises unless all of it was written. Unbuffered for that: what a File still holds
  ## in its buffer is lost without an error if the disk is full by the time of
  ## `flushFile` or `close`.
  let f = open(path, mode, bufSize = 0)
  try:
    f.write data
    if sync and fsync(f.getFileHandle) != 0: raiseOSError(osLastError())
  finally: f.close()

proc addStream*(name: string): ptr Stream =
  result = createShared(Stream)
  result.name = name
  initLock result.lock
  streams.add result

proc streamCount*(): int = {.cast(gcsafe).}: streams.len
proc streamAt*(i: int): ptr Stream = {.cast(gcsafe).}: streams[i]

proc findStream*(name: string): ptr Stream =
  {.cast(gcsafe).}:
    for s in streams:
      if s.name == name: return s

template locked(s: ptr Stream, body: untyped) =
  acquire s.lock
  try: body
  finally: release s.lock

proc sendPlaylist*(res: Response, body, tag: string) =
  ## From any thread. The live and the DVR playlist change with every segment.
  res.send(Http200, body, @{"Content-Type": "application/vnd.apple.mpegurl",
                            "Cache-Control": "max-age=1", "ETag": tag})

proc sendError*(res: Response, code: HttpCode, text: string, retryAfter = 0) =
  var headers = @{"Cache-Control": "no-store"}
  if retryAfter > 0: headers.add ("Retry-After", $retryAfter)
  res.send(code, text & "\n", headers)

# --- the edge ----------------------------------------------------------------

proc masterPlaylist*(s: ptr Stream, dvr: bool): string =
  locked(s): result = s.master[dvr]

proc lookupObject*(s: ptr Stream, variant, obj: string): string =
  ## The SHA-256 of a published object of `variant`, "" if there is none.
  locked(s):
    let o = s.objects.getOrDefault(obj)
    if o.variant == variant: result = o.sha256

proc playlist*(s: ptr Stream, variant: string, dvr: bool, msn: int,
               res: Response): Lookup =
  ## The current playlist if it has segment `msn` (-1 for whatever there is).
  ## Otherwise `res` is parked: the publisher or the sweeper will answer it.
  locked(s):
    if variant notin s.views: return Lookup(status: UnknownVariant)
    let v = addr s.views[variant]
    if msn < v.nextMsn or v.ended:
      return Lookup(status: Ready, body: v.body[dvr], tag: v.tag[dvr])
    if msn > v.nextMsn + 1: return Lookup(status: TooFarAhead)
    # `closing` is read under the lock: closeStore takes it after setting the flag.
    if closing.load or not waitersNow.take(conf.maxWaiters):
      return Lookup(status: NoRoom)
    result = Lookup(status: Parked, waiter: waiterIds.fetchAdd(1))
    s.waiters[result.waiter] = Waiter(res: res, variant: variant, msn: msn,
      dvr: dvr, deadline: getMonoTime() +
        initDuration(seconds = 3 * max(1, v.targetDuration)))

proc leave*(s: ptr Stream, waiter: int): bool =
  ## The client of a parked request went away. True if the caller has to answer it,
  ## false if another thread does.
  locked(s):
    var w: Waiter
    result = s.waiters.pop(waiter, w)
    if result:
      waitersNow.add -1
      waitersLeft.add

# --- the publisher thread ----------------------------------------------------

proc publish*(s: ptr Stream, variant: string, view: sink PlaylistView,
              master: array[bool, string],
              fresh: openArray[(string, StoredObject)],
              retire: openArray[string]) =
  ## Make a new state of `variant` visible and answer the viewers it was for.
  var ready: seq[Waiter]
  let deleteAt = getTime().toUnix + conf.retainSeconds
  locked(s):
    for (obj, o) in fresh: s.objects[obj] = o
    for obj in retire: s.retired[obj] = deleteAt
    s.master = master
    var ids: seq[int]
    for id, w in s.waiters:
      if w.variant == variant and (w.msn < view.nextMsn or view.ended): ids.add id
    for id in ids:
      ready.add s.waiters[id]
      s.waiters.del id
    s.views[variant] = view
  waitersNow.add -ready.len
  waitersAnswered.add ready.len
  # Outside the lock: thousands of viewers may be waiting for one segment.
  for w in ready: w.res.sendPlaylist(view.body[w.dvr], view.tag[w.dvr])

proc expireStream*(s: ptr Stream) =
  ## Forget a stream whose time is up. Its files go now: nobody publishes it, and
  ## it was in no live playlist for longer than any viewer waits.
  var gone: seq[string]
  locked(s):
    for obj in s.objects.keys: gone.add obj
    s.objects.clear()
    s.retired.clear()
    s.views.clear()
    reset s.master
  for obj in gone: discard tryRemoveFile(objectPath(s.name, obj))

proc isPublished*(s: ptr Stream, obj: string): bool =
  locked(s): result = obj in s.objects

# --- the sweeper thread ------------------------------------------------------

proc sweep*(s: ptr Stream) =
  ## Answer the viewers who waited long enough, delete what was retired.
  let now = getMonoTime()
  let unix = getTime().toUnix
  var late: seq[Response]
  var dead: seq[string]
  locked(s):
    var ids: seq[int]
    for id, w in s.waiters:
      if w.deadline <= now: ids.add id
    for id in ids:
      late.add s.waiters[id].res
      s.waiters.del id
    for obj, at in s.retired:
      if at <= unix: dead.add obj
    for obj in dead:
      s.retired.del obj
      s.objects.del obj
  waitersNow.add -late.len
  waitersExpired.add late.len
  for res in late: res.sendError(Http503, "no new segment yet", 1)
  for obj in dead: discard tryRemoveFile(objectPath(s.name, obj))

proc closeStore*() =
  ## Answer everyone who is parked; from here on nobody can park.
  closing.store true
  for i in 0 ..< streamCount():
    let s = streamAt(i)
    var rest: seq[Response]
    locked(s):
      for w in s.waiters.values: rest.add w.res
      s.waiters.clear()
    waitersNow.add -rest.len
    for res in rest: res.sendError(Http503, "shutting down", 1)
