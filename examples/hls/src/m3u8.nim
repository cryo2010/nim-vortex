## HLS playlists (RFC 8216): reading what the publisher sends, writing what the
## viewers get. Only what an encoder's HLS muxer produces is understood; a playlist
## that uses anything else is refused rather than republished without it.

import std/[strutils, math, tables]

type
  SrcSegment* = object
    ## One entry of the publisher's media playlist.
    name*: string             ## file name, relative to the playlist
    init*: string             ## file name of its EXT-X-MAP, "" for MPEG-TS
    duration*: float
    discontinuity*: bool
    programDate*: string      ## EXT-X-PROGRAM-DATE-TIME, as sent

  Rendition* = object
    ## One EXT-X-STREAM-INF of the publisher's master playlist.
    variant*: string          ## first path segment of its URI
    bandwidth*, averageBandwidth*: int
    resolution*, codecs*, frameRate*: string

  Playlist* = object
    case isMaster*: bool
    of true:
      renditions*: seq[Rendition]
    of false:
      sequence*: int          ## EXT-X-MEDIA-SEQUENCE
      targetDuration*: int
      independent*: bool      ## EXT-X-INDEPENDENT-SEGMENTS
      ended*: bool
      segments*: seq[SrcSegment]

  Segment* = object
    ## One published segment, as the viewers see it.
    msn*: int                 ## media sequence number, ours
    obj*, init*: string       ## object names, ours
    duration*: float
    discontinuity*: bool
    programDate*: string

const
  mediaExts = [".m4s", ".mp4", ".ts"]
  maxSegmentSeconds = 60.0

proc bad(msg: string) {.noreturn.} = raise newException(ValueError, msg)

func isSafeName*(s: string): bool =
  ## One path segment of plain characters. Everything the server puts in a path or
  ## a playlist passed this, so neither "..", "/" nor a quote can get there.
  s.len in 1 .. 64 and s[0] notin {'.', '-'} and
    s.allCharsInSet({'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '-'})

func mediaExt*(name: string): string =
  ## The extension of a segment or init file, "" if it is not one.
  for ext in mediaExts:
    if name.endsWith(ext): return ext
  ""

proc attributes(list: string): Table[string, string] =
  ## An attribute list: NAME=value,NAME="quoted, value",...
  var i = 0
  while i < list.len:
    let eq = list.find('=', i)
    if eq < 0: bad("attribute without a value")
    let name = list[i ..< eq].strip()
    var stop: int
    if eq + 1 < list.len and list[eq + 1] == '"':
      let close = list.find('"', eq + 2)
      if close < 0: bad("unterminated quoted string")
      result[name] = list[eq + 2 ..< close]
      stop = close + 1
      if stop < list.len and list[stop] != ',': bad("text after a quoted string")
    else:
      stop = list.find(',', eq)
      if stop < 0: stop = list.len
      result[name] = list[eq + 1 ..< stop].strip()
    i = stop + 1

proc number(s: string, what: string): int =
  if s.len notin 1 .. 15 or not s.allCharsInSet(Digits): bad("bad " & what)
  parseInt(s)

proc plain(s: string, allowed: set[char], what: string): string =
  if s.len > 128 or not s.allCharsInSet(allowed): bad("bad " & what)
  s

proc mediaName(uri: string): string =
  ## A segment's or init file's URI: a file next to the playlist.
  if not uri.isSafeName or uri.mediaExt.len == 0:
    bad("not a media file next to the playlist: " & uri.escape)
  uri

proc parseRendition(attrs, uri: string): Rendition =
  let a = attributes(attrs)
  let parts = uri.split('/')
  if parts.len != 2 or not parts[0].isSafeName: bad("bad variant URI")
  result = Rendition(
    variant: parts[0],
    bandwidth: number(a.getOrDefault("BANDWIDTH"), "BANDWIDTH"),
    resolution: plain(a.getOrDefault("RESOLUTION"), Digits + {'x'}, "RESOLUTION"),
    codecs: plain(a.getOrDefault("CODECS"),
                  Letters + Digits + {'.', ',', ' ', '-'}, "CODECS"),
    frameRate: plain(a.getOrDefault("FRAME-RATE"), Digits + {'.'}, "FRAME-RATE"))
  if "AVERAGE-BANDWIDTH" in a:
    result.averageBandwidth = number(a["AVERAGE-BANDWIDTH"], "AVERAGE-BANDWIDTH")

proc parsePlaylist*(text: string): Playlist =
  ## Raises ValueError for anything that is not a usable playlist.
  let lines = text.splitLines()
  if lines.len == 0 or lines[0].strip() != "#EXTM3U": bad("no #EXTM3U")
  result = Playlist(isMaster: "#EXT-X-STREAM-INF:" in text)
  var next = SrcSegment(duration: -1)
  var streamInf, map = ""
  for raw in lines:
    let line = raw.strip()
    if line.len == 0: continue
    let colon = line.find(':')
    let value = if colon < 0: "" else: line[colon + 1 .. ^1]
    if line[0] == '#':
      let tag = if colon < 0: line else: line[0 ..< colon]
      if result.isMaster:
        case tag
        of "#EXT-X-STREAM-INF": streamInf = value
        of "#EXT-X-MEDIA", "#EXT-X-SESSION-KEY": bad(tag & " is not supported")
        else: discard
        continue
      case tag
      of "#EXT-X-TARGETDURATION":
        result.targetDuration = number(value, "target duration")
        # Viewers wait for a multiple of it, so it must not be just any number.
        if result.targetDuration.float > maxSegmentSeconds: bad("bad target duration")
      of "#EXT-X-MEDIA-SEQUENCE": result.sequence = number(value, "media sequence")
      of "#EXT-X-INDEPENDENT-SEGMENTS": result.independent = true
      of "#EXT-X-ENDLIST": result.ended = true
      of "#EXT-X-DISCONTINUITY": next.discontinuity = true
      of "#EXT-X-PROGRAM-DATE-TIME":
        next.programDate = plain(value, Digits + {'-', '+', ':', '.', 'T', 'Z'},
                                 "date")
      of "#EXTINF":
        next.duration = parseFloat(value.split(',')[0])
        if classify(next.duration) in {fcNan, fcInf, fcNegInf} or
            next.duration <= 0 or next.duration > maxSegmentSeconds:
          bad("bad segment duration")
      of "#EXT-X-MAP":
        let a = attributes(value)
        if "BYTERANGE" in a: bad("byte ranges are not supported")
        map = mediaName(a.getOrDefault("URI"))
      of "#EXT-X-KEY", "#EXT-X-BYTERANGE", "#EXT-X-PART", "#EXT-X-SKIP":
        bad(tag & " is not supported")
      else: discard
    elif result.isMaster:
      if streamInf.len == 0: bad("variant without #EXT-X-STREAM-INF")
      result.renditions.add parseRendition(streamInf, line)
      streamInf = ""
    else:
      if next.duration < 0: bad("segment without #EXTINF")
      next.name = mediaName(line)
      next.init = map
      result.segments.add next
      next = SrcSegment(duration: -1)
  if not result.isMaster and result.targetDuration == 0:
    bad("no target duration")

func renderMaster*(renditions: openArray[Rendition], query: string): string =
  ## `query` ("" or "?dvr=1") is handed on to the media playlists.
  result = "#EXTM3U\n#EXT-X-VERSION:7\n"
  for r in renditions:
    result.add "#EXT-X-STREAM-INF:BANDWIDTH=" & $r.bandwidth
    if r.averageBandwidth > 0:
      result.add ",AVERAGE-BANDWIDTH=" & $r.averageBandwidth
    if r.resolution.len > 0: result.add ",RESOLUTION=" & r.resolution
    if r.frameRate.len > 0: result.add ",FRAME-RATE=" & r.frameRate
    if r.codecs.len > 0: result.add ",CODECS=\"" & r.codecs & "\""
    result.add "\n" & r.variant & "/index.m3u8" & query & "\n"

func renderMedia*(segments: openArray[Segment], targetDuration: int,
                  discontinuitySequence: int, independent, ended: bool): string =
  ## `discontinuitySequence` counts the discontinuities before the first segment.
  result = "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:" & $targetDuration &
    "\n"
  if independent: result.add "#EXT-X-INDEPENDENT-SEGMENTS\n"
  if not ended:
    result.add "#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES\n"
  if segments.len > 0:
    result.add "#EXT-X-MEDIA-SEQUENCE:" & $segments[0].msn & "\n"
  if discontinuitySequence > 0:
    result.add "#EXT-X-DISCONTINUITY-SEQUENCE:" & $discontinuitySequence & "\n"
  var init = ""
  for s in segments:
    if s.discontinuity: result.add "#EXT-X-DISCONTINUITY\n"
    if s.init.len > 0 and s.init != init:
      result.add "#EXT-X-MAP:URI=\"" & s.init & "\"\n"
    init = s.init
    if s.programDate.len > 0:
      result.add "#EXT-X-PROGRAM-DATE-TIME:" & s.programDate & "\n"
    result.add "#EXTINF:" & formatFloat(s.duration, ffDecimal, 6) & ",\n" &
      s.obj & "\n"
  if ended: result.add "#EXT-X-ENDLIST\n"
