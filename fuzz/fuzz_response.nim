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
  const date = "Thu, 01 Jan 1970 00:00:00 GMT"
  let want = expected(extra)
  var ours = 0
  proc count(fields: seq[(string, string)], name: string): int =
    for (n, _) in fields:
      if cmpIgnoreCase(n, name) == 0: inc result
  proc value(fields: seq[(string, string)], name: string): string =
    for (n, v) in fields:
      if cmpIgnoreCase(n, name) == 0: return v

  # A whole response, with another behind it.
  var wire = ""
  wire.appendResponse(HttpCode(code), date, "vortex", contentType, body, extra, keepAlive, head,
                      (opts and 4) != 0, "", [("X-Frame-Options", "DENY")])
  const next = "HTTP/1.1 200 OK"
  wire.add next
  let r = readHead(wire)
  doAssert r.status == code
  let bodiless = code in [204, 304]
  doAssert r.rest == (if head or bodiless: "" else: body) & next, "not the body"
  if bodiless: doAssert r.fields.count("content-length") == 0 or code == 304
  else:
    doAssert r.fields.count("content-length") == 1
    doAssert parseInt(r.fields.value("content-length")) == body.len
  doAssert r.fields.count("transfer-encoding") == 0
  doAssert r.fields.count("connection") == ord(not keepAlive or (opts and 4) != 0)
  if r.fields.count("x-frame-options") != max(1, want.count("x-frame-options")):
    doAssert false, "the security headers are there twice or not at all"
  # The application's, in order, as the last but for the security header.
  for f in r.fields:
    if ours < want.len and f == want[ours]: inc ours
  doAssert ours == want.len, "fields got lost: " & $r.fields & " for " & $want
  var own = 0
  for name in ["server", "date", "x-frame-options"]:
    own += ord(want.count(name) == 0)
  own += ord(not bodiless) + ord(contentType.len > 0 and not bodiless) +
         r.fields.count("connection")
  doAssert r.fields.len <= want.len + own + 1, "fields that nobody set: " & $r.fields

  # The same in chunks, with the fields as trailers.
  wire = ""
  wire.appendStreamHead(HttpCode(200), date, "vortex", contentType, extra, chunked = true,
                        keepAlive = keepAlive)
  for piece in body.slices(opts): wire.appendChunk(piece)
  wire.appendLastChunk(extra)
  wire.add next
  let s = readHead(wire)
  doAssert s.fields.value("transfer-encoding") == "chunked"
  doAssert s.fields.count("transfer-encoding") == 1 and s.fields.count("content-length") == 0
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
