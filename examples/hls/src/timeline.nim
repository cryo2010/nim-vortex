## What is published of one variant, and what is still missing for the publisher's
## newest playlist. Plain state without I/O or locks: the publisher thread owns it
## (publisher.nim), the unit tests drive it directly.
##
## The publisher names its files 00000000.m4s, 00000001.m4s, ... and starts over
## when it is restarted, so its names cannot be ours: every upload gets an object
## name of its own, and `advance` maps one to the other. When the publisher's media
## sequence goes backwards, or it uploads a published segment again, a new run of it
## has begun: an epoch, separated by a discontinuity.

import std/[json, tables]
import ./m3u8

type
  Upload = object
    start: int64              ## order in which the PUTs began
    obj: string               ## the stored object, "" while it is arriving

  Variant* = object
    name*: string
    segments*: seq[Segment]   ## the DVR window, oldest first
    targetDuration*: int
    independent*: bool
    ended*: bool              ## the publisher sent EXT-X-ENDLIST
    nextMsn*: int
    discontinuities*: int     ## those that left the window with their segments
    lastSequence: int         ## the publisher's number of the last segment dealt
                              ## with, -1 for none
    gap: bool                 ## a segment before the next one is missing
    uploads: Table[string, Upload]
                              ## the newest PUT of each file name: segments until
                              ## they are published, and the init files
    offer: Playlist           ## the newest playlist, until it is dealt with
    offered: bool

  Advance* = enum
    Unchanged,                ## nothing left to do
    Blocked,                  ## the newest playlist waits for an upload
    Published                 ## what the viewers get has changed

const maxPending = 64         ## uploads remembered while no playlist names them

proc initVariant*(name: string): Variant =
  Variant(name: name, lastSequence: -1)

func waiting*(v: Variant): bool = v.offered

func usesInit(v: Variant, obj: string): bool =
  for s in v.segments:
    if s.init == obj: return true

proc forget(v: var Variant, name: string, garbage: var seq[string]) =
  ## Drop an upload; its object too, unless a published segment needs it.
  var u: Upload
  if v.uploads.pop(name, u) and u.obj.len > 0 and not v.usesInit(u.obj):
    garbage.add u.obj

proc begin*(v: var Variant, name: string, start: int64): seq[string] =
  ## A PUT of `name` began. It replaces any earlier one, finished or not. Returns
  ## the objects nothing refers to any more.
  v.forget(name, result)
  if v.uploads.len >= maxPending:
    # Segments no playlist ever named. Lose the oldest, not the disk.
    var oldest = ""
    for other, u in v.uploads:
      if u.obj.len > 0 and not v.usesInit(u.obj) and
          (oldest.len == 0 or u.start < v.uploads[oldest].start): oldest = other
    v.forget(oldest, result)
  v.uploads[name] = Upload(start: start)

proc finish*(v: var Variant, name: string, start: int64, obj: string): bool =
  ## The PUT begun as `start` arrived whole and is stored as `obj`. False when
  ## a newer one has taken its place: then `obj` is garbage.
  v.uploads.withValue(name, u):
    if u.start == start:
      u.obj = obj
      return true
  false

proc abort*(v: var Variant, name: string, start: int64) =
  ## The PUT begun as `start` was cut short.
  if name in v.uploads and v.uploads[name].start == start: v.uploads.del(name)

proc propose*(v: var Variant, playlist: sink Playlist) =
  ## The publisher's newest playlist; `advance` acts on it.
  v.offer = playlist
  v.offered = true

func stored(v: Variant, name: string): bool =
  name in v.uploads and v.uploads[name].obj.len > 0

func stored(v: Variant, s: SrcSegment): bool =
  v.stored(s.name) and (s.init.len == 0 or v.stored(s.init))

proc trim(v: var Variant, keep: int, garbage: var seq[string]) =
  ## Drop the oldest segments, all but `keep`.
  let gone = v.segments[0 ..< v.segments.len - keep]
  v.segments = v.segments[gone.len .. ^1]
  for i, s in gone:
    garbage.add s.obj
    if s.discontinuity: inc v.discontinuities
    let last = i == gone.high or gone[i + 1].init != s.init
    if last and s.init.len > 0 and not v.usesInit(s.init):
      var current = false
      for u in v.uploads.values: current = current or u.obj == s.init
      if not current: garbage.add s.init

proc advance*(v: var Variant, dvrSeconds: float, force: bool,
              garbage: var seq[string]): Advance =
  ## Publish the newest playlist if every file it adds has been stored. With
  ## `force`, publish what there is and give up on the rest. `garbage` gets the
  ## objects that left the timeline.
  if not v.offered: return Unchanged
  let p = v.offer
  let last = p.sequence + p.segments.high
  # A new run of the publisher: its numbers went back, or it sent a segment again.
  var newEpoch = p.segments.len > 0 and last < v.lastSequence
  for i, s in p.segments:
    if p.sequence + i <= v.lastSequence and s.name in v.uploads: newEpoch = true

  var fresh: seq[int]                       # indexes of the segments to add
  for i in 0 .. p.segments.high:
    if newEpoch or p.sequence + i > v.lastSequence: fresh.add i
  if not force:
    for i in fresh:
      let s = p.segments[i]
      if not v.stored(s): return Blocked
  v.offered = false

  let changed = v.ended != p.ended
  var added = 0
  var epoch = int64.high
  var previous = if newEpoch: p.sequence - 1 else: v.lastSequence
  for i in fresh:
    let src = p.segments[i]
    if not v.stored(src):
      v.forget(src.name, garbage)           # given up: too late from now on
      continue
    let init = if src.init.len > 0: v.uploads[src.init].obj else: ""
    var s = Segment(msn: v.nextMsn, obj: v.uploads[src.name].obj, init: init,
                    duration: src.duration, programDate: src.programDate)
    if v.segments.len > 0:
      if (v.segments[^1].init.len == 0) != (init.len == 0):
        # Other container format: no playlist can hold both. Start over.
        v.trim(0, garbage)
        s.discontinuity = true
      else:
        s.discontinuity = src.discontinuity or v.segments[^1].init != init or
          (newEpoch and added == 0) or p.sequence + i != previous + 1 or v.gap
    v.gap = false
    previous = p.sequence + i
    epoch = min(epoch, v.uploads[src.name].start)
    v.uploads.del(src.name)
    v.segments.add s
    inc v.nextMsn
    inc added
  if fresh.len > 0:
    v.lastSequence = last
    if previous != last: v.gap = true
  if newEpoch and added > 0:
    # Leftovers of the former run could otherwise pass for this one's when it
    # gets to their numbers.
    var stale: seq[string]
    for name, u in v.uploads:
      if u.start < epoch and name != p.segments[^1].init: stale.add name
    for name in stale: v.forget(name, garbage)

  v.ended = p.ended
  v.independent = p.independent
  v.targetDuration = max(v.targetDuration, p.targetDuration)
  var total = 0.0
  var keep = 0
  while keep < v.segments.len and (keep == 0 or total < dvrSeconds):
    total += v.segments[v.segments.high - keep].duration
    inc keep
  v.trim(keep, garbage)
  if added > 0 or changed: Published else: Unchanged

func live*(v: Variant, window: int): tuple[first, discontinuities: int] =
  ## Where the live window starts, and the discontinuities before it.
  result = (max(0, v.segments.len - window), v.discontinuities)
  for i in 0 ..< result.first:
    if v.segments[i].discontinuity: inc result.discontinuities

# --- the persisted form ------------------------------------------------------

proc toJson*(v: Variant): JsonNode =
  let segments = newJArray()
  for s in v.segments:
    let n = %*{"msn": s.msn, "object": s.obj, "duration": s.duration}
    if s.init.len > 0: n["init"] = %s.init
    if s.discontinuity: n["discontinuity"] = %true
    if s.programDate.len > 0: n["programDate"] = %s.programDate
    segments.add n
  result = %*{"name": v.name, "targetDuration": v.targetDuration,
    "independent": v.independent, "ended": v.ended, "nextMsn": v.nextMsn,
    "discontinuities": v.discontinuities, "lastSequence": v.lastSequence,
    "segments": segments}
  # The publisher sends its init file once. It must still be known after a restart.
  if v.segments.len > 0 and v.segments[^1].init.len > 0:
    for name, u in v.uploads:
      if u.obj == v.segments[^1].init: result["init"] = %name

proc parseVariant*(n: JsonNode): Variant =
  result = Variant(
    name: n["name"].getStr, targetDuration: n["targetDuration"].getInt,
    independent: n["independent"].getBool, ended: n["ended"].getBool,
    nextMsn: n["nextMsn"].getInt, discontinuities: n["discontinuities"].getInt,
    lastSequence: n["lastSequence"].getInt)
  if not result.name.isSafeName: raise newException(ValueError, "bad variant name")
  for s in n["segments"]:
    let segment = Segment(msn: s["msn"].getInt, obj: s["object"].getStr,
      init: s{"init"}.getStr, duration: s["duration"].getFloat,
      discontinuity: s{"discontinuity"}.getBool,
      programDate: s{"programDate"}.getStr)
    if not segment.obj.isSafeName or
        (segment.init.len > 0 and not segment.init.isSafeName):
      raise newException(ValueError, "bad object name")
    result.segments.add segment
  if n.hasKey("init"):
    result.uploads[n["init"].getStr] = Upload(obj: result.segments[^1].init)

func objects*(v: Variant): seq[string] =
  ## Every object the timeline needs, init files repeated.
  for s in v.segments:
    result.add s.obj
    if s.init.len > 0: result.add s.init
