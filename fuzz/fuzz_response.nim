## Fuzz target: HTTP/1.1 responses made from what an application passes on, which may be user
## input. Whatever it is, a strict client reads one response, with that body, and with no
## field that the application did not set.
import std/[httpcore, strutils]
import vortex/http1/codec
include ./fuzzlib

type Head = object
  status: int
  fields: seq[(string, string)]
  rest: string

proc readHead(wire: string): Head =
  let stop = wire.find("\r\n\r\n")
  doAssert stop > 0, "no end of the head"
  let lines = wire[0 ..< stop].split("\r\n")
  doAssert lines[0].startsWith("HTTP/1.1 ") and lines[0].len >= 12
  result.status = parseInt(lines[0].split(' ')[1])
  for l in lines[1 .. ^1]:
    for ch in l: doAssert ch == '\t' or (ch >= ' ' and ch != '\x7f'), "a control character"
    let colon = l.find(": ")
    doAssert colon > 0 and ' ' notin l[0 ..< colon], "no field: " & l
    result.fields.add (l[0 ..< colon], l.substr(colon + 2))
  result.rest = wire.substr(stop + 4)

proc cleaned(value: string): string =
  for ch in value: result.add(if ch < ' ' and ch != '\t' or ch == '\x7f': ' ' else: ch)
  result = result.strip(chars = {' ', '\t'})

proc expected(extra: seq[(string, string)]): seq[(string, string)] =
  for (name, value) in extra:
    var token = name.len > 0
    for ch in name:
      if ch notin Letters + Digits + {'!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^',
                                      '_', '`', '|', '~'}: token = false
    if token and name.toLowerAscii notin ["connection", "proxy-connection", "keep-alive",
                                          "transfer-encoding", "upgrade", "te",
                                          "content-length"]:
      result.add (name, cleaned(value))

fuzzMain:
  var c = Cursor(data: input)
  let opts = c.nextByte
  let code = c.pick([200, 204, 304, 404, 500, 206, 299, 599])
  let contentType = c.nextBytes(c.nextByte mod 40)
  var extra: seq[(string, string)]
  for _ in 0 ..< c.nextByte mod 6:
    extra.add (c.nextBytes(c.nextByte mod 24), c.nextBytes(c.nextByte mod 80))
  let body = c.nextBytes(high(int))
  let (keepAlive, head) = ((opts and 1) != 0, (opts and 2) != 0)
  let altSvc = if (opts and 16) != 0: "h3=\":443\"; ma=86400" else: ""
  const date = "Thu, 01 Jan 1970 00:00:00 GMT"
  let want = expected(extra)
  proc count(fields: seq[(string, string)], name: string): int =
    for (n, _) in fields:
      if cmpIgnoreCase(n, name) == 0: inc result

  # A whole response, with another behind it.
  var wire = ""
  wire.appendResponse(HttpCode(code), date, "vortex", contentType, body, extra, keepAlive, head,
                      (opts and 4) != 0, altSvc, [("X-Frame-Options", "DENY")])
  const next = "HTTP/1.1 200 OK"
  wire.add next
  let r = readHead(wire)
  doAssert r.status == code
  let bodiless = code in [204, 304]
  doAssert r.rest == (if head or bodiless: "" else: body) & next, "not the body"
  # All of its fields and no other, one that was smuggled in by a value included.
  var all: seq[(string, string)]
  if want.count("server") == 0: all.add ("Server", "vortex")
  if want.count("date") == 0: all.add ("Date", date)
  let common = all
  if contentType.len > 0 and not bodiless: all.add ("Content-Type", cleaned(contentType))
  if not bodiless: all.add ("Content-Length", $body.len)
  if not keepAlive: all.add ("Connection", "close")
  elif (opts and 4) != 0: all.add ("Connection", "keep-alive")
  if altSvc.len > 0: all.add ("Alt-Svc", altSvc)
  all.add want
  if want.count("x-frame-options") == 0: all.add ("X-Frame-Options", "DENY")
  doAssert r.fields == all, "other fields: " & $r.fields & " instead of " & $all

  # The same in chunks, with the fields as trailers.
  wire = ""
  wire.appendStreamHead(HttpCode(200), date, "vortex", contentType, extra, chunked = true,
                        keepAlive = keepAlive, altSvc = altSvc)
  for piece in body.slices(opts): wire.appendChunk(piece)
  wire.appendLastChunk(extra)
  wire.add next
  let s = readHead(wire)
  all = common
  if contentType.len > 0: all.add ("Content-Type", cleaned(contentType))
  all.add ("Transfer-Encoding", "chunked")
  if not keepAlive: all.add ("Connection", "close")
  if altSvc.len > 0: all.add ("Alt-Svc", altSvc)
  doAssert s.fields == all & want, "other fields: " & $s.fields & " instead of " & $(all & want)
  var at = 0
  var got = ""
  while true:
    let e = s.rest.find("\r\n", at)
    let size = parseHexInt(s.rest[at ..< e])
    at = e + 2
    if size == 0: break
    got.add s.rest[at ..< at + size]
    doAssert s.rest[at + size ..< at + size + 2] == "\r\n"
    at += size + 2
  doAssert got == body
  let trailers = readHead("HTTP/1.1 200 OK\r\n" & s.rest.substr(at))
  doAssert trailers.fields == want, "the trailers are others"
  doAssert trailers.rest == next

  # A streamed one without chunks: of a known length, or up to the end of the connection.
  let length = if (opts and 8) != 0: body.len else: -1
  wire = ""
  wire.appendStreamHead(HttpCode(code), date, "vortex", contentType, extra, chunked = false,
                        keepAlive = keepAlive, announceKeepAlive = (opts and 4) != 0,
                        altSvc = altSvc, contentLength = length)
  let t = readHead(wire)
  all = common
  if contentType.len > 0: all.add ("Content-Type", cleaned(contentType))
  if length >= 0: all.add ("Content-Length", $length)
  if not keepAlive or length < 0: all.add ("Connection", "close")
  elif (opts and 4) != 0: all.add ("Connection", "keep-alive")
  if altSvc.len > 0: all.add ("Alt-Svc", altSvc)
  doAssert t.status == code and t.rest == ""
  doAssert t.fields == all & want, "other fields: " & $t.fields & " instead of " & $(all & want)
