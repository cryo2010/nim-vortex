## Fuzz target: the rules for field values that HTTP/1.1, HTTP/2 and HTTP/3 share: names,
## authorities, lengths, request heads, ranges, dates, entity tags, cookies, quoted strings
## and `Forwarded`. The first byte says which one, the rest is the value.
##
## Each is compared with a plain second implementation here, or with what has to hold.
import std/[options, strutils, times]
import vortex/[fieldrules, conditional]
import vortex/request {.all.}
from vortex/http1/codec import nil
include ./fuzzlib

proc hasControl(s: string, tabs = true): bool =
  for c in s:
    if c < ' ' and not (c == '\t' and tabs) or c == '\x7f': return true

proc allDigits(s: string): bool =
  result = s.len > 0
  for c in s:
    if c notin '0' .. '9': return false

proc ranges(c: var Cursor) =
  let size = int64(c.nextByte * 256 + c.nextByte)
  let value = "bytes=" & c.nextBytes(high(int))
  let (satisfiable, got) = parseRanges(value, size)
  for r in got: doAssert r.start in 0'i64 .. r.finish and r.finish < size, "outside the file"
  doAssert got.len <= 64
  doAssert satisfiable or got.len == 0
  # RFC 9110 14.1.1, with the numbers as they may be.
  var want: seq[ByteRange]
  var parts = 0
  for part in value.substr(6).split(','):
    let p = part.strip
    if p.len == 0: continue
    inc parts
    let dash = p.find('-')
    let (a, b) = if dash < 0: ("x", "x") else: (p[0 ..< dash].strip, p.substr(dash + 1).strip)
    if not (a.allDigits or a.len == 0) or not (b.allDigits or b.len == 0) or
        a.len + b.len == 0:
      doAssert satisfiable and got.len == 0, "took a malformed range: " & value
      return
    proc number(s: string): int64 =
      let digits = s.strip(trailing = false, chars = {'0'})
      if digits.len == 0: 0'i64 elif digits.len > 18: int64.high else: parseBiggestInt(digits)
    if a.len == 0:
      let n = number(b)
      if n > 0 and size > 0: want.add (max(0'i64, size - n), size - 1)
    else:
      let first = number(a)
      let last = if b.len == 0: size - 1 else: min(number(b), size - 1)
      if first <= last: want.add (first, last)
  if parts == 0 or parts > 64 or size == 0 or want == @[(0'i64, size - 1)]: want.setLen 0
  doAssert got == want, $got & " of " & value & "/" & $size & " instead of " & $want

proc dates(c: var Cursor) =
  var n = 0'i64
  for _ in 0 .. 4: n = n * 256 + c.nextByte
  let t = fromUnix(n mod 253402300800)          # up to the year 9999
  doAssert parseHttpDate(conditional.httpDate(t)) == some(t)
  doAssert codec.httpDate(t.toUnix) == conditional.httpDate(t), "two notions of a date"
  let text = c.nextBytes(high(int))
  let got = parseHttpDate(text, t)
  if got.isSome and ',' in text and text.strip.find(',') == 3 and ":60 " notin text:
    # The name of the day says nothing that the date does not.
    doAssert cmpIgnoreCase(conditional.httpDate(got.get).substr(3), text.strip.substr(3)) == 0,
      "another date than was written"

proc writtenDates(c: var Cursor) =
  ## Of any numbers, in each of the three forms: a time if there is one, and else none.
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                  "Dec", "Foo"]
  let form = c.nextByte mod 3
  let month = c.nextByte mod 13
  let (day, hour, minute, second) = (c.nextByte mod 40, c.nextByte mod 30, c.nextByte mod 70,
                                     c.nextByte mod 70)
  let year = if form == 1: 1970 + c.nextByte mod 100 else: (c.nextByte * 256 + c.nextByte) mod 10000
  let clock = intToStr(hour, 2) & ":" & intToStr(minute, 2) & ":" & intToStr(second, 2)
  let text = case form
    of 0: "Sun, " & intToStr(day, 2) & " " & months[month] & " " & intToStr(year, 4) & " " &
          clock & " GMT"
    of 1: "Wednesday, " & intToStr(day, 2) & "-" & months[month] & "-" &
          intToStr(year mod 100, 2) & " " & clock & " GMT"
    else: "Sun " & months[month] & " " & align($day, 2) & " " & clock & " " & intToStr(year, 4)
  let leap = year mod 4 == 0 and (year mod 100 != 0 or year mod 400 == 0)
  let days = [31, if leap: 29 else: 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 0][month]
  let good = year > 0 and day in 1 .. days and hour < 24 and minute < 60 and second <= 60
  # The last second of 2019: two digits stand for the years from 1970 to 2069.
  let now = fromUnix(1_577_836_799)
  let got = parseHttpDate(text, now)
  doAssert got.isSome == good, text & " is " & $got
  if good and second < 60:
    doAssert cmpIgnoreCase(conditional.httpDate(got.get).substr(5), intToStr(day, 2) & " " &
      months[month] & " " & intToStr(year, 4) & " " & clock & " GMT") == 0, text & " is " & $got
  # Cut, or with another byte in it: no more than that it gets through.
  var other = text
  other[c.nextByte mod other.len] = char(c.nextByte)
  discard parseHttpDate(other, now)
  doAssert parseHttpDate(text[0 ..< c.nextByte mod text.len], now).isNone

proc tags(c: var Cursor) =
  let weak = c.chance(2)
  let opaque = c.nextBytes(c.nextByte mod 8).multiReplace(("\"", ""), (" ", ""), ("\t", ""))
  let etag = (if weak: "W/" else: "") & '"' & opaque & '"'
  let list = c.nextBytes(high(int))
  for strong in [false, true]:
    let found = etagIn(list, etag, strong)
    doAssert not found or '*' in list or ('"' & opaque & '"') in list
    if strong and weak and '*' notin list: doAssert not found, "a weak tag matched strongly"
    # Behind a list that is well formed it is found.
    if '"' notin list: doAssert etagIn(list & ", " & etag, etag, strong) or
      (strong and weak)
  let now = some(fromUnix(1_700_000_000))
  for get in [false, true]:
    let verdict = evalPreconditions("", list, "", "", etag, now, get)
    if list.len > 0:
      let hit = etagIn(list, etag, strong = false)
      doAssert verdict == (if not hit: pcProceed elif get: pcNotModified else: pcFailed)
    doAssert evalPreconditions(list, "", "", "", etag, now, get) ==
      (if list.len == 0 or etagIn(list, etag, true): pcProceed else: pcFailed)
  doAssert ifRangeApplies("", etag, now)
  if list.len > 0 and (list[0] == '"' or list.startsWith("W/")):
    doAssert ifRangeApplies(list, etag, now) == etagIn(list, etag, strong = true)
  else: discard ifRangeApplies(list, etag, now)

proc since(c: var Cursor) =
  ## The preconditions with a date, and how an entity tag goes before them.
  let changed = 1_700_000_000'i64 + c.nextByte
  let at = 1_700_000_000'i64 + c.nextByte
  let date = conditional.httpDate(fromUnix(at))
  let last = some(fromUnix(changed))
  const etag = "\"a\""
  let other = c.pick(["", "", "\"a\"", "\"b\"", "*"])     # the tag that goes before the date
  let hit = other in ["\"a\"", "*"]
  for get in [false, true]:
    doAssert evalPreconditions(other, "", "", date, etag, last, get) ==
      (if other.len > 0: (if hit: pcProceed else: pcFailed)
       elif changed > at: pcFailed else: pcProceed)
    doAssert evalPreconditions("", other, date, "", etag, last, get) ==
      (if other.len > 0: (if not hit: pcProceed elif get: pcNotModified else: pcFailed)
       elif get and changed <= at: pcNotModified else: pcProceed)
    # No time to compare with, or no date: as if it had not been sent.
    doAssert evalPreconditions("", "", date, date, etag, none(Time), get) == pcProceed
    doAssert evalPreconditions("", "", "x" & date, "x" & date, etag, last, get) == pcProceed
  doAssert ifRangeApplies(date, etag, last) == (changed == at)
  doAssert not ifRangeApplies(date, etag, none(Time))

proc lengths(c: var Cursor) =
  let before = c.nextByte - 1
  let text = c.nextBytes(high(int))
  var value = -7'i64
  let verdict = parseContentLength(text, int64(before), value)
  if not text.allDigits: doAssert verdict in {clMalformed, clOverflow}
  else:
    let digits = text.strip(trailing = false, chars = {'0'})
    if digits.len > 19: doAssert verdict == clOverflow
    elif digits.len < 19:
      let n = if digits.len == 0: 0'i64 else: parseBiggestInt(digits)
      doAssert verdict == (if before >= 0 and before != n: clConflict else: clOk)
      if verdict == clOk: doAssert value == n
  if verdict != clOk: doAssert value == -7, "a value from a refused length"

proc cookiesJoined(fields: seq[(string, string)]) =
  ## All cookies in one, where the first one was.
  var joined = fields
  joinCookies(joined)
  var want: seq[(string, string)]
  var at = -1
  for (name, value) in fields:
    if name != "cookie": want.add (name, value)
    elif at < 0:
      at = want.len
      want.add (name, value)
    else: want[at][1].add "; " & value
  doAssert joined == want

proc heads(c: var Cursor) =
  var fields: seq[(string, string)]
  for line in c.nextBytes(high(int)).split('\n'):
    let at = line.find('=')
    if at >= 0: fields.add (line[0 ..< at], line.substr(at + 1))
  cookiesJoined(fields)
  var meth, path, scheme, authority, protocol: string
  var cookies = 0
  let verdict = classifyRequestHead(fields, meth, path, scheme, authority, protocol, cookies)
  if verdict == rhInvalid: return
  doAssert path.len > 0 and (path[0] == '/' or path == "*" and meth == "OPTIONS")
  doAssert not path.hasControl(tabs = false) and ' ' notin path
  doAssert scheme.len > 0 and meth.len > 0 and not meth.hasControl(false) and ' ' notin meth
  var pseudo, hosts, crumbs = 0
  var plain = false
  for (name, value) in fields:
    doAssert name.len > 0 and name == name.toLowerAscii and ' ' notin name and
      not name.hasControl(false), "a bad name: " & name
    doAssert not value.hasControl, "a control character in a value"
    doAssert value == value.strip(chars = {' ', '\t'})
    if name[0] == ':':
      doAssert not plain, "a pseudo-header after a field"
      inc pseudo
    else:
      plain = true
      doAssert ':' notin name
      doAssert name notin ["connection", "transfer-encoding", "upgrade", "keep-alive",
                           "proxy-connection"]
      if name == "host":
        inc hosts
        if authority.len > 0:
          doAssert value.split(':')[0].toLowerAscii == authority.split(':')[0].toLowerAscii,
            "two targets"
      if name == "cookie": inc crumbs
      if name == "te": doAssert value == "trailers"
  doAssert pseudo in 3 .. 5 and hosts <= 1 and crumbs == cookies
  doAssert authority.len > 0 or hosts == 1, "no target"
  doAssert (verdict in {rhWebSocket, rhProtocol}) == (protocol.len > 0 or meth == "CONNECT")
  doAssert '@' notin authority and '/' notin authority

proc names(c: var Cursor) =
  let text = c.nextBytes(high(int))
  let value = wireValue(text)
  doAssert validFieldValue(value), "wireValue gives a bad value"
  doAssert not value.hasControl and value == wireValue(value)
  let good = not text.hasControl and text == text.strip(chars = {' ', '\t'})
  doAssert validFieldValue(text) == good, "validFieldValue is wrong"
  if good: doAssert value == text
  if sendableField(text):
    for ch in text: doAssert ch in Letters + Digits + {'!', '#', '$', '%', '&', '\'', '*',
                                                       '+', '-', '.', '^', '_', '`', '|', '~'}
    doAssert text.toLowerAscii notin ["content-length", "transfer-encoding", "connection"]
  if validTrailerField(text, "x"): doAssert sendableField(text) and text != "host"
  if validAuthority(text):
    for ch in text: doAssert ch > ' ' and ch < '\x7f' and ch notin {'/', '@', '?', '#', '\\', '"'}
    let colon = text.rfind(':')
    if text[0] != '[' and colon >= 0: doAssert text.substr(colon + 1).allCharsInSet(Digits)

proc quotes(c: var Cursor) =
  let text = c.nextBytes(high(int))
  for sep in [',', ';']:
    var parts: seq[string]
    for p in splitOutsideQuotes(text, sep): parts.add p
    doAssert parts.join($sep) == text, "splitting loses something"
    doAssert splitFromEnd(text, sep).join($sep) == text
    if '"' notin text: doAssert parts == text.split(sep) and splitFromEnd(text, sep) == parts
  let quoted = '"' & text.multiReplace(("\\", "\\\\"), ("\"", "\\\"")) & '"'
  doAssert unquoted(quoted) == text, "a quoted string is not what it was"
  var found = 0
  for (k, v) in fieldParams("form-data; a=" & quoted & "; b=2"):
    if k == "a":
      doAssert v == text
      inc found
    elif k == "b":
      doAssert v == "2"
      inc found
  doAssert found == 2, "a parameter got lost"

proc forwarded(c: var Cursor) =
  ## Whatever a client writes, the element that the proxy put behind it is read as it is.
  let text = c.nextBytes(high(int))
  for proxy in ["for=192.0.2.7;proto=https;host=a.example", "for=\"192.0.2.7:99\"",
                "for=\"[2001:db8::7]:99\";proto=http"]:
    let elems = parseForwarded(text & ", " & proxy)
    doAssert elems.len > 0
    let last = elems[^1]
    if proxy[5] == '1':
      doAssert fwdIp(last.forr) == "192.0.2.7" and last.proto == "" and last.host == ""
    elif proxy[4] == '1':
      doAssert last == ("192.0.2.7", "https", "a.example"), "a client hides the proxy's element"
    else:
      doAssert fwdIp(last.forr) == "2001:db8::7" and last.proto == "http" and last.host == ""
  doAssert lastElement(text & ", https") == "https"

fuzzMain:
  if input.len == 0: return
  var c = Cursor(data: input)
  let what = c.nextByte
  if what >= 250:                                # the others keep their numbers
    since(c)
    return
  case what mod 10
  of 0: ranges(c)
  of 1: dates(c)
  of 2: tags(c)
  of 3: lengths(c)
  of 4, 5: heads(c)
  of 6: names(c)
  of 7: quotes(c)
  of 8: writtenDates(c)
  else: forwarded(c)
