import std/[json, sequtils, strutils, unittest]
import ../src/m3u8, ../src/timeline

const dvr = 1000.0

type Publisher = object       ## what ffmpeg does, one step at a time
  v: Variant
  puts: int64
  garbage: seq[string]

proc begin(p: var Publisher, name: string): int64 =
  inc p.puts
  p.garbage.add p.v.begin(name, p.puts)
  p.puts

proc put(p: var Publisher, name, obj: string) =
  let id = p.begin(name)
  check p.v.finish(name, id, obj)

proc list(p: var Publisher, first, last: int, init = "init.mp4", ext = ".m4s",
          ended = false) =
  var text = "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXT-X-MEDIA-SEQUENCE:" & $first & "\n"
  if init.len > 0: text.add "#EXT-X-MAP:URI=\"" & init & "\"\n"
  for i in first .. last: text.add "#EXTINF:2,\n" & $i & ext & "\n"
  if ended: text.add "#EXT-X-ENDLIST\n"
  p.v.propose parsePlaylist(text)

proc advance(p: var Publisher, force = false, window = dvr): Advance =
  p.v.advance(window, force, p.garbage)

proc started(segments: int): Publisher =
  ## `segments` published by a first run, as objects a0, a1, ...
  result.v = initVariant("v0")
  result.put("init.mp4", "ainit.mp4")
  for i in 0 ..< segments:
    result.put($i & ".m4s", "a" & $i & ".m4s")
    result.list(max(0, i - 5), i)
    check result.advance == Published

func objs(p: Publisher): seq[string] =
  p.v.segments.mapIt(it.obj.split('.')[0])
func breaks(p: Publisher): seq[int] =
  for s in p.v.segments:
    if s.discontinuity: result.add s.msn

suite "timeline":
  test "segments are published in order, once each":
    var p = started(8)
    check p.objs == @["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    check p.v.segments.mapIt(it.msn) == toSeq(0 .. 7)
    check p.breaks.len == 0 and p.garbage.len == 0
    p.list(2, 7)
    check p.advance == Unchanged

  test "a playlist waits for its segment, and for its init file":
    var p = Publisher(v: initVariant("v0"))
    let init = p.begin("init.mp4")
    p.list(0, 0)
    check p.advance == Blocked
    let segment = p.begin("0.m4s")
    check p.advance == Blocked
    check p.v.finish("0.m4s", segment, "a0.m4s")
    check p.advance == Blocked
    check p.v.finish("init.mp4", init, "ainit.mp4")
    check p.advance == Published
    check not p.v.waiting

  test "a cut upload does not count":
    var p = started(2)
    let id = p.begin("2.m4s")
    p.list(0, 2)
    p.v.abort("2.m4s", id)
    check p.advance == Blocked
    p.put("2.m4s", "again.m4s")
    check p.advance == Published
    check p.objs == @["a0", "a1", "again"]

  test "a restarted publisher makes one discontinuity":
    for before in [1, 2, 5, 9]:
      checkpoint $before
      var p = started(before)
      discard p.begin($before & ".m4s")        # killed during this one
      p.put("init.mp4", "binit.mp4")
      for i in 0 .. 11:
        p.put($i & ".m4s", "b" & $i & ".m4s")
        p.list(max(0, i - 5), i)
        check p.advance == Published
      check p.v.segments.len == before + 12
      check p.v.segments.mapIt(it.msn) == toSeq(0 ..< before + 12)
      check p.breaks == @[before]
      check p.v.segments[before].init == "binit.mp4"
      check p.v.segments[before - 1].init == "ainit.mp4"

  test "a restart whose playlist overtakes its segment":
    var p = started(1)
    p.put("init.mp4", "binit.mp4")
    p.list(0, 0)                               # looks like the old one
    discard p.advance
    p.put("0.m4s", "b0.m4s")
    p.put("1.m4s", "b1.m4s")
    p.list(0, 1)
    check p.advance == Published
    check p.objs == @["a0", "b0", "b1"]
    check p.breaks == @[1]

  test "a leftover of the former run is not taken for a new segment":
    var p = started(3)
    p.put("3.m4s", "stale.m4s")                # stored, its playlist never came
    p.put("init.mp4", "binit.mp4")
    p.put("0.m4s", "b0.m4s")
    p.list(0, 0)
    check p.advance == Published
    check "stale.m4s" in p.garbage
    for i in 1 .. 2:
      p.put($i & ".m4s", "b" & $i & ".m4s")
      p.list(0, i)
      check p.advance == Published
    p.list(0, 3)
    check p.advance == Blocked                 # its own 3.m4s is still to come

  test "a segment that never arrives costs one discontinuity":
    var p = started(2)
    p.put("3.m4s", "a3.m4s")
    p.list(0, 3)
    check p.advance == Blocked
    check p.advance(force = true) == Published
    check p.objs == @["a0", "a1", "a3"]
    check p.breaks == @[2]
    p.put("4.m4s", "a4.m4s")
    p.list(0, 4)
    check p.advance == Published
    check p.breaks == @[2]

  test "a missing last segment is a gap before the next one":
    var p = started(2)
    let late = p.begin("2.m4s")
    p.list(0, 2)
    check p.advance == Blocked
    discard p.advance(force = true)
    check not p.v.finish("2.m4s", late, "late.m4s")
    p.put("3.m4s", "a3.m4s")
    p.list(0, 3)
    check p.advance == Published
    check p.objs == @["a0", "a1", "a3"] and p.breaks == @[2]

  test "segments leave the DVR window, their discontinuities are counted":
    var p = started(3)
    p.put("init.mp4", "binit.mp4")
    for i in 0 .. 5:
      p.put($i & ".m4s", "b" & $i & ".m4s")
      p.list(0, i)
      check p.advance(window = 8.0) == Published
    check p.objs == @["b2", "b3", "b4", "b5"]
    check p.v.discontinuities == 1
    check "ainit.mp4" in p.garbage and "binit.mp4" notin p.garbage
    check p.garbage.count("ainit.mp4") == 1
    check p.v.live(2) == (2, 1)

  test "the live window counts the discontinuities before it":
    var p = started(3)
    p.put("init.mp4", "binit.mp4")
    for i in 0 .. 3:
      p.put($i & ".m4s", "b" & $i & ".m4s")
      p.list(0, i)
      discard p.advance
    check p.v.live(4) == (3, 0)                # the tag is on the first one
    check p.v.live(3) == (4, 1)

  test "the end of the stream, and a publisher that comes back":
    var p = started(2)
    p.list(0, 1, ended = true)
    check p.advance == Published
    check p.v.ended
    p.put("init.mp4", "binit.mp4")
    p.put("0.m4s", "b0.m4s")
    p.list(0, 0)
    check p.advance == Published
    check not p.v.ended and p.breaks == @[2]

  test "another container format starts the window over":
    var p = started(2)
    p.put("0.ts", "b0.ts")
    p.list(0, 0, init = "", ext = ".ts")
    check p.advance == Published
    check p.objs == @["b0"] and p.v.segments[0].msn == 2
    check "a0.m4s" in p.garbage and "a1.m4s" in p.garbage

  test "it survives being saved, and a publisher that carried on meanwhile":
    var p = started(3)
    p.v = parseVariant(parseJson($p.v.toJson))
    p.puts = 0
    check p.objs == @["a0", "a1", "a2"]
    p.put("3.m4s", "a3.m4s")                   # no init file this time
    p.list(0, 3)
    check p.advance == Published
    check p.objs == @["a0", "a1", "a2", "a3"] and p.breaks.len == 0
    check p.v.segments[3].init == "ainit.mp4"

  test "uploads no playlist names do not pile up":
    var p = started(1)
    for i in 0 ..< 200: p.put("x" & $i & ".m4s", "x" & $i & ".m4s")
    check p.garbage.len >= 130
    check "ainit.mp4" notin p.garbage
