## Shared HTTP conditional-request + byte-range logic (RFC 9110 13 preconditions,
## RFC 9110 8.8 validators, RFC 9110 14 ranges). Pure and allocation-light so it
## is unit-testable and reusable: `request.serveContent` (in-memory bodies) uses
## all of it; `staticfiles` uses the date/etag/precondition parts.

import std/[strutils, times, options]

const httpDateFmt* = "ddd, dd MMM yyyy HH:mm:ss 'GMT'"
  ## RFC 9110 5.6.7 IMF-fixdate; the only format we emit and the primary one we parse.
  ## http1/codec.httpDate renders the same format std/times-free; keep in sync.

proc httpDate*(t: Time): string = t.utc.format(httpDateFmt)

proc parseHttpDate*(s: string, now = getTime()): Option[Time] =
  ## Parse an HTTP date in any of the three forms of RFC 9110 5.6.7: IMF-fixdate
  ## (`Sun, 06 Nov 1994 08:49:37 GMT`, which clients echo back from our Last-Modified),
  ## and the obsolete RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`) and asctime
  ## (`Sun Nov  6 08:49:37 1994`) ones. Returns none on anything unparseable.
  ## `now` tells which century a year of two digits is in.
  let date = s.strip()
  let comma = date.find(',')
  try:
    if comma == 3: return some(date.parse(httpDateFmt, utc()).toTime)
    if comma < 0:
      # A day below 10 has a space in front.
      if date.len != 24: return none(Time)
      return some(date.parse(if date[8] == ' ': "ddd MMM  d HH:mm:ss yyyy"
                             else: "ddd MMM dd HH:mm:ss yyyy", utc()).toTime)
    # The year in full, so that a 29 February is judged by the right one. More than 50
    # years ahead means the last such year that has passed.
    const yearAt = len(", dd-MMM-")
    if date.len != comma + len(", dd-MMM-yy HH:mm:ss GMT"): return none(Time)
    let digits = date[comma + yearAt .. comma + yearAt + 1]
    if not digits.allCharsInSet({'0' .. '9'}): return none(Time)
    let today = now.utc
    var year = today.year div 100 * 100 + parseInt(digits)
    template inYear(y: int): Time =
      (date[0 ..< comma + yearAt] & intToStr(y, 4) & date[comma + yearAt + 2 .. ^1]).parse(
        "dddd, dd-MMM-yyyy HH:mm:ss 'GMT'", utc()).toTime
    if year > today.year + 50: year -= 100
    elif year == today.year + 50 and year.inYear > now + 50.years: year -= 100
    some(year.inYear)
  except CatchableError: none(Time)

proc etagIn*(headerVal, etag: string, strong: bool): bool =
  ## True if `etag` matches any entry in a comma-separated If-Match /
  ## If-None-Match list (or the list is "*"). `strong` selects the comparison
  ## (RFC 9110 8.8.3.2): strong forbids a weak validator on either side (used by
  ## If-Match and If-Range); weak compares opaque-tag values (If-None-Match).
  let oursWeak = etag.startsWith("W/")
  let oursTag = if oursWeak: etag[2..^1].strip() else: etag
  var i = 0
  while i < headerVal.len:
    if headerVal[i] in {' ', '\t', ','}:
      inc i
      continue
    let theirsWeak = headerVal.continuesWith("W/", i)
    if theirsWeak: i += 2
    # A quoted tag runs to its closing quote and may hold commas; anything else
    # ("*", or a tag sent without its quotes) to the next comma.
    let start = i
    if i < headerVal.len and headerVal[i] == '"':
      i = headerVal.find('"', i + 1)
      i = if i < 0: headerVal.len else: i + 1
    else:
      while i < headerVal.len and headerVal[i] != ',': inc i
    let t = headerVal[start ..< i].strip()
    if t == "*" and not theirsWeak: return true
    if strong and (theirsWeak or oursWeak): continue   # strong: no weak tag
    if t.len > 0 and t == oursTag: return true
  false

type Precondition* = enum
  pcProceed       ## no precondition blocks the request; serve normally
  pcNotModified   ## respond 304 (keep validators, no body)
  pcFailed        ## respond 412 Precondition Failed

proc evalPreconditions*(ifMatch, ifNoneMatch, ifModSince, ifUnmodSince, etag: string,
                        lastMod: Option[Time], isGetHead: bool): Precondition =
  ## Evaluate conditional-request headers in RFC 9110 13.2.2 precedence:
  ## If-Match, then If-Unmodified-Since, then If-None-Match, then
  ## If-Modified-Since. `etag`/`lastMod` are the resource's current validators
  ## ("" / none when absent). `isGetHead` gates the not-modified (304) outcomes;
  ## a failing If-None-Match on a non-GET/HEAD is 412, not 304.
  if ifMatch.len > 0:
    if not (etag.len > 0 and etagIn(ifMatch, etag, strong = true)):
      return pcFailed
  elif ifUnmodSince.len > 0 and lastMod.isSome:
    let t = parseHttpDate(ifUnmodSince)
    if t.isSome and lastMod.get.toUnix > t.get.toUnix:
      return pcFailed
  if ifNoneMatch.len > 0:
    if etag.len > 0 and etagIn(ifNoneMatch, etag, strong = false):
      return (if isGetHead: pcNotModified else: pcFailed)
  elif isGetHead and ifModSince.len > 0 and lastMod.isSome:
    let t = parseHttpDate(ifModSince)
    if t.isSome and lastMod.get.toUnix <= t.get.toUnix:
      return pcNotModified
  pcProceed

proc ifRangeApplies*(ifRange, etag: string, lastMod: Option[Time]): bool =
  ## RFC 9110 13.1.5: honor Range only if the If-Range validator still matches.
  ## An entity-tag If-Range uses a *strong* comparison; a date uses exact
  ## equality against Last-Modified. Empty If-Range -> always apply.
  if ifRange.len == 0: return true
  if ifRange[0] == '"' or ifRange.startsWith("W/"):
    return etag.len > 0 and etagIn(ifRange, etag, strong = true)
  let t = parseHttpDate(ifRange)
  t.isSome and lastMod.isSome and t.get.toUnix == lastMod.get.toUnix

type ByteRange* = tuple[start, finish: int64]   ## inclusive [start, finish]

const maxRanges = 64
  ## Cap on the number of ranges honored (a huge range set is a small-DoS
  ## amplifier: many 206 parts from one request). Beyond this, serve the whole.

func bytePos(s: string): int64 =
  ## `1*DIGIT` (RFC 9110 14.1.1), -1 for anything else: parseBiggestInt takes `+1` and
  ## `1_0` too. A number too large for an int64 is past the end of any file all the same.
  if s.len == 0: return -1
  for ch in s:
    if ch notin '0'..'9': return -1
    let digit = int64(ord(ch) - ord('0'))
    result = if result > (int64.high - digit) div 10: int64.high
             else: result * 10 + digit

proc parseRanges*(hdr: string, size: int64): (bool, seq[ByteRange]) =
  ## Parse a `bytes=` Range header against a known `size`. Returns
  ## (satisfiable, ranges):
  ##  - satisfiable=false, empty  -> 416 (every range was out of bounds)
  ##  - satisfiable=true, empty   -> ignore Range, serve the whole 200
  ##  - satisfiable=true, ranges  -> 206 (one range) or multipart (several)
  ## Unsupported/oversized/other-unit specs fall back to the whole (200).
  if not hdr.startsWith("bytes=") or size <= 0: return (true, @[])
  let spec = hdr[6..^1]
  var ranges: seq[ByteRange]
  var sawUnsatisfiable = false
  var n = 0
  for part in spec.split(','):
    let p = part.strip()
    if p.len == 0: continue
    inc n
    if n > maxRanges: return (true, @[])          # too many: serve whole
    let dash = p.find('-')
    if dash < 0: return (true, @[])               # malformed: serve whole
    let startS = p[0..<dash].strip()
    let endS = p[dash+1..^1].strip()
    var s, e: int64
    if startS.len == 0:                            # -N : final N bytes
      let nlast = bytePos(endS)
      if nlast < 0: return (true, @[])             # malformed: serve whole
      if nlast == 0: sawUnsatisfiable = true; continue
      s = max(0'i64, size - nlast); e = size - 1
    else:
      s = bytePos(startS)
      e = if endS.len == 0: size - 1 else: bytePos(endS)
      if s < 0 or e < 0: return (true, @[])
    if s > e or s >= size: sawUnsatisfiable = true; continue  # this one 416s
    if e >= size: e = size - 1
    ranges.add (s, e)
  if ranges.len == 0:
    return (if sawUnsatisfiable: (false, @[]) else: (true, @[]))
  # A single range covering the whole body is just a 200.
  if ranges.len == 1 and ranges[0].start == 0 and ranges[0].finish == size - 1:
    return (true, @[])
  (true, ranges)
