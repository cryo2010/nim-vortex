## Fuzz target: the HTTP/1.1 request parser, over a whole pipelined connection.
##
## The first byte picks the limits, the rest is what the client sends. Whatever that is:
##
## - how the bytes are cut into reads changes nothing: the requests, where each ends (or
##   one client's bytes would be another's request), and the error
## - what was parsed is within the buffer and the limits, and is clean (no CR, LF or NUL)
## - a request written out again from what was parsed is read as the same request
import std/[httpcore, strutils]
import vortex/http1/parser
include ./fuzzlib

const notInTrailers = ["transfer-encoding", "content-length", "host", "trailer", "te",
  "connection", "keep-alive", "upgrade", "content-encoding", "content-type", "content-range",
  "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate",
  "set-cookie", "cache-control", "expect", "pragma", "range", "max-forwards"]
  ## RFC 9110 6.5.1. Not the parser's own list, or a name that it lost would go unseen.

type Parsed = object
  meth: HttpMethod
  path, body: string
  headers, trailers: seq[(string, string)]
  minor: int8
  keepAlive, chunked, expects: bool
  size: int                     ## bytes of the connection it took

type Outcome = object
  requests: seq[Parsed]
  error: int                    ## 0 if the input just ends

proc clean(s: string) =
  for c in s: doAssert c notin {'\r', '\n', '\0'}, "a control character got through"

proc read(p: RequestParser, buf: string, body: string, start: int): Parsed =
  template slice(first, len: int32): string =
    doAssert first >= 0 and len >= 0 and int(first) + int(len) <= p.pos, "slice past the request"
    buf[first ..< first + len]
  template fields(list: seq[HeaderSlice]): seq[(string, string)] =
    var all: seq[(string, string)]
    for h in list: all.add (slice(h.nameStart, h.nameLen), slice(h.valStart, h.valLen))
    all
  result = Parsed(meth: p.httpMethod, path: slice(p.pathStart, p.pathLen),
    headers: fields(p.headers), trailers: fields(p.trailers), minor: p.minor,
    keepAlive: p.keepAlive, chunked: p.chunked, expects: p.expectContinue,
    size: p.pos - start,
    body: if p.chunked: body else: slice(int32(p.bodyStart), int32(p.bodyLen)))
  clean result.path
  # One way of framing, and the body is that. With two a proxy may go by the other one.
  var lengths, codings = 0
  for (name, value) in result.headers:
    case name.toLowerAscii
    of "content-length":
      inc lengths
      doAssert value.len > 0 and value.allCharsInSet(Digits) and
        value.strip(trailing = false, chars = {'0'}) ==
        (if result.body.len == 0: "" else: $result.body.len), "not the length of the body"
    of "transfer-encoding":
      inc codings
      # Empty elements of a list say nothing (RFC 9110 5.6.1.2).
      let final = value.strip(chars = {',', ' ', '\t'}).split(',')[^1].strip
      doAssert cmpIgnoreCase(final, "chunked") == 0 and p.minor == 1, "not chunked: " & value
    else: discard
  doAssert lengths + codings <= 1, "a request with two framings"
  doAssert p.chunked == (codings == 1)
  if lengths + codings == 0: doAssert result.body.len == 0, "a body that nobody announced"
  for (name, value) in result.headers & result.trailers:
    doAssert name.len > 0
    for c in name: doAssert c in Letters + Digits + {'!', '#', '$', '%', '&', '\'', '*', '+',
                                                     '-', '.', '^', '_', '`', '|', '~'}
    clean value
  for (name, _) in result.trailers:
    doAssert name.toLowerAscii notin notInTrailers, "a trailer that may not be one: " & name

proc parseAll(buf: string, limits: ParserLimits, cuts: seq[int], atHead: bool,
              routeLimit = -1): Outcome =
  ## Parse `buf` as it arrives: up to each of `cuts`, then all of it. `routeLimit` is the one
  ## for bodies that a request only gets once its head is there.
  let bodyLimit = if routeLimit >= 0: routeLimit else: limits.maxBodySize
  var limits = limits
  limits.stopAtHead = atHead
  var p: RequestParser
  var body = ""
  var start = 0
  p.reset(0)
  for dataEnd in cuts & buf.len:
    while true:
      let was = p.pos
      case p.parse(buf, dataEnd, limits, body)
      of prNeedMore:
        doAssert p.pos >= was and p.pos <= dataEnd
        break
      of prHead:
        doAssert atHead and p.headDone
        p.limitBody(bodyLimit)
      of prError:
        result.error = p.errorStatus.int
        doAssert result.error in 400 .. 599
        return
      of prComplete:
        doAssert p.pos <= dataEnd, "read past what has arrived"
        let r = p.read(buf, body, start)
        doAssert r.body.len <= bodyLimit, "body over the limit"
        doAssert r.headers.len <= limits.maxHeaderCount
        doAssert r.size > 0, "a request of no bytes"
        result.requests.add r
        start = p.pos
        p.reset(p.pos)
        body.setLen(0)

proc writeOut(r: Parsed): string =
  # The path of `http://a?q` starts with the `?`, see RequestParser.pathStart.
  let slash = if r.path.startsWith("?"): "/" else: ""
  result = $r.meth & " " & slash & r.path & " HTTP/1." & $r.minor & "\r\n"
  for (name, value) in r.headers:
    if cmpIgnoreCase(name, "content-length") != 0 and
        cmpIgnoreCase(name, "transfer-encoding") != 0:
      result.add name & ": " & value & "\r\n"
  if r.body.len > 0: result.add "content-length: " & $r.body.len & "\r\n"
  result.add "\r\n" & r.body

fuzzMain:
  if input.len < 1: return
  let pick = ord(input[0])
  let limits = ParserLimits(maxHeaderSize: [64, 256, 1024, 16384][pick and 3],
                            maxHeaderCount: [3, 100][(pick shr 2) and 1],
                            maxBodySize: [0, 10, 300, 1 shl 20][(pick shr 3) and 3])
  let wire = input.substr(1)
  let whole = parseAll(wire, limits, @[], false)

  var cuts: seq[int]
  var at = 0
  for piece in wire.slices(splitSeed(wire)):
    at += piece.len
    cuts.add at
  let pieces = parseAll(wire, limits, cuts, false)
  doAssert pieces == whole, "the cuts change what is read: " & $whole & " / " & $pieces
  let stopping = parseAll(wire, limits, cuts, true)
  doAssert stopping == whole, "a stop at the head changes what is read: " & $whole &
    " / " & $stopping

  # A route's own limit is as good as the server's.
  var other = limits
  other.maxBodySize = [5, 200][(pick shr 5) and 1]
  let routed = parseAll(wire, limits, cuts, true, routeLimit = other.maxBodySize)
  let plain = parseAll(wire, other, @[], false)
  doAssert routed == plain, "a route's limit does something else: " & $plain & " / " & $routed

  let roomy = ParserLimits(maxHeaderSize: 1 shl 20, maxHeaderCount: 1000,
                           maxBodySize: 1 shl 20)
  for r in whole.requests:
    if r.path == "*" or r.meth == HttpConnect: continue
    let again = parseAll(r.writeOut, roomy, @[], false)
    doAssert again.error == 0 and again.requests.len == 1, "what was read is no request: " & $r
    doAssert again.requests[0].path.endsWith(r.path) and again.requests[0].body == r.body and
      again.requests[0].meth == r.meth, "read differently the second time: " & $r
