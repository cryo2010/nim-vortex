## Incremental, zero-copy HTTP/1.1 request parser.
##
## The parser scans a connection's receive buffer in place and records
## index/length slices for the request line and headers; nothing is copied
## on the fast path. Bodies with Content-Length are exposed as a slice of
## the receive buffer once fully buffered; chunked bodies are decoded into
## a caller-supplied buffer (reused across requests).
##
## `parse` is resumable: call it again with the same buffer after more
## bytes arrive. On `prError`, `errorStatus` holds the HTTP status to send.

import std/httpcore
from ../fieldrules import tokenDelims, ContentLengthResult, parseContentLength,
  clOk, clOverflow, clMalformed, clConflict, validAuthority
  # RFC 9110 5.6.2 token separators (shared with the h2 codec and h3 backend
  # so the parsers cannot drift apart on what a field name may contain).

const disallowedTrailers = ["transfer-encoding", "content-length", "host",
  "trailer", "te", "connection", "keep-alive", "upgrade", "content-encoding",
  "content-type", "content-range", "authorization", "proxy-authorization",
  "www-authenticate", "proxy-authenticate", "set-cookie", "cache-control",
  "expect", "pragma", "range", "max-forwards"]
  ## Field names that must not appear in a trailer section (RFC 9110 6.5.1:
  ## framing, routing, request modifiers, authentication, and response control
  ## data). A recipient must drop them from the trailers so they can never be
  ## merged back into the header set (a smuggling / metadata-injection guard).

type
  ParseResult* = enum
    prNeedMore   ## incomplete input, read more bytes and call again
    prHead       ## the head is in, none of the body parsed (only with
                 ## ParserLimits.stopAtHead); call again to go on
    prComplete   ## a full request (incl. body) is available
    prError      ## protocol error; respond with errorStatus and close

  ParsePhase = enum
    ppReqLine, ppHeaders, ppHead, ppBody,
    ppChunkSize, ppChunkData, ppChunkCRLF, ppTrailers,
    ppComplete, ppError

  HeaderSlice* = object
    nameStart*, nameLen*: int32
    valStart*, valLen*: int32

  ParserLimits* = object
    maxHeaderSize*: int
    maxHeaderCount*: int
    maxBodySize*: int
    stopAtHead*: bool         ## return prHead once per request, so that the
                              ## caller can limitBody it

  RequestParser* = object
    phase: ParsePhase
    reqStart*: int            ## buffer offset where this request begins
    pos*: int                 ## scan position (end of consumed input)
    httpMethod*: HttpMethod
    pathStart*, pathLen*: int32
                              ## the target from its path on. It starts with `?`
                              ## for an absolute-form one with a query and no path
    authStart, authLen: int32 ## the authority of an absolute-form target
    httpsTarget*: bool        ## and its scheme is https
    minor*: int8              ## HTTP/1.<minor>
    headers*: seq[HeaderSlice]
    trailers*: seq[HeaderSlice] ## chunked trailer fields (req.trailers)
    contentLength*: int64     ## -1 when absent
    chunked*: bool
    keepAlive*: bool
    expectContinue*: bool
    bodyStart*: int           ## valid when not chunked
    bodyLen*: int             ## non-chunked body length
    maxBody*: int64           ## the body limit of this request, once its head is
                              ## in: limits.maxBodySize or what limitBody set
    limitTotal: bool          ## maxBody bounds the whole chunked body, not only
                              ## the part of it still in `chunkBody`
    chunkTotal: int64         ## decoded size of the chunks announced so far
    chunkRemaining: int64
    trailerCount: int         ## trailer fields seen (bounded like headers)
    trailerBytes: int         ## and the size of their lines
    trailersStart*: int       ## where their section begins, once the last chunk is in
    seenContentLength: bool
    seenTE: bool              ## a Transfer-Encoding field line was already seen
    seenHost: bool
    errorStatus*: HttpCode

proc c_memchr(s: pointer, c: cint, n: csize_t): pointer
  {.importc: "memchr", header: "<string.h>".}

proc findByte(buf: openArray[char], start, endPos: int, ch: char): int =
  ## Index of `ch` in buf[start ..< endPos], or -1.
  if start >= endPos: return -1
  let p = c_memchr(unsafeAddr buf[start], cint(ch), csize_t(endPos - start))
  if p == nil: -1
  else: cast[int](p) -% cast[int](unsafeAddr buf[0])

proc toLowerA(c: char): char {.inline.} =
  if c in 'A'..'Z': char(uint8(c) or 0x20'u8) else: c

proc eqLit(buf: openArray[char], start, len: int, lit: static string): bool =
  ## Exact (case-SENSITIVE) equality against a literal, no allocation.
  if len != lit.len: return false
  for i in 0 ..< lit.len:
    if buf[start + i] != lit[i]: return false
  true

proc ieqLit(buf: openArray[char], start, len: int, lit: static string): bool =
  ## Case-insensitive equality against a lowercase literal, no allocation.
  if len != lit.len: return false
  for i in 0 ..< lit.len:
    if toLowerA(buf[start + i]) != lit[i]: return false
  true

proc hasToken(buf: openArray[char], start, len: int, token: static string): bool =
  ## True if a comma-separated list value contains `token` (lowercase literal).
  var i = start
  let last = start + len
  while i < last:
    while i < last and buf[i] in {' ', '\t', ','}: inc i
    var j = i
    while j < last and buf[j] notin {' ', '\t', ','}: inc j
    if ieqLit(buf, i, j - i, token): return true
    i = j
  false

proc inBody*(p: RequestParser): bool {.inline.} =
  ## True once the request head is parsed and body bytes are pending.
  p.phase in {ppBody, ppChunkSize, ppChunkData, ppChunkCRLF, ppTrailers}

proc headDone*(p: RequestParser): bool {.inline.} =
  ## True once the whole request head is parsed, until the next reset.
  p.phase notin {ppReqLine, ppHeaders, ppError}

proc addedHost*(p: RequestParser): tuple[start, len: int32] {.inline.} =
  ## The authority of an absolute-form target if there is no Host field that it could
  ## replace, as HTTP/1.0 allows; otherwise empty. With it, the request has a Host.
  if not p.seenHost: (p.authStart, p.authLen) else: (0'i32, 0'i32)

proc started*(p: RequestParser): bool {.inline.} =
  ## True if any bytes of the current request have been consumed.
  p.phase != ppReqLine or p.pos != p.reqStart

proc reset*(p: var RequestParser, reqStart: int) =
  ## Prepare for the next request starting at `reqStart` in the buffer.
  p.phase = ppReqLine
  p.reqStart = reqStart
  p.pos = reqStart
  p.pathStart = 0
  p.pathLen = 0
  p.authLen = 0
  p.httpsTarget = false
  p.minor = 1
  p.headers.setLen(0)
  p.trailers.setLen(0)
  p.contentLength = -1
  p.chunked = false
  p.keepAlive = true
  p.expectContinue = false
  p.bodyStart = 0
  p.bodyLen = 0
  p.chunkRemaining = 0
  p.maxBody = 0
  p.limitTotal = false
  p.chunkTotal = 0
  p.trailerCount = 0
  p.trailerBytes = 0
  p.trailersStart = 0
  p.seenContentLength = false
  p.seenTE = false
  p.seenHost = false

proc limitBody*(p: var RequestParser, size: int) =
  ## Replace this request's body limit (on prHead). It counts the whole body,
  ## chunked or not, whether or not the caller takes chunks out of `chunkBody`.
  p.maxBody = size
  p.limitTotal = true

proc fail(p: var RequestParser, status: HttpCode): ParseResult =
  p.phase = ppError
  p.errorStatus = status
  prError

proc parseMethod(p: var RequestParser, buf: openArray[char],
                 start, len: int): bool =
  # Methods are case-SENSITIVE (RFC 9110 9.1): compare exact uppercase literals so
  # a mis-cased method (e.g. `delete`) is unknown -> 501, matching h2/h3's
  # isKnownMethod. Case-insensitive matching here let `delete`/`put`/... dispatch
  # the handler while h2/h3 rejected them -- a method-filter differential (#245).
  case len
  of 3:
    if eqLit(buf, start, len, "GET"): p.httpMethod = HttpGet; return true
    if eqLit(buf, start, len, "PUT"): p.httpMethod = HttpPut; return true
  of 4:
    if eqLit(buf, start, len, "POST"): p.httpMethod = HttpPost; return true
    if eqLit(buf, start, len, "HEAD"): p.httpMethod = HttpHead; return true
  of 5:
    if eqLit(buf, start, len, "PATCH"): p.httpMethod = HttpPatch; return true
    if eqLit(buf, start, len, "TRACE"): p.httpMethod = HttpTrace; return true
  of 6:
    if eqLit(buf, start, len, "DELETE"): p.httpMethod = HttpDelete; return true
  of 7:
    if eqLit(buf, start, len, "OPTIONS"): p.httpMethod = HttpOptions; return true
    if eqLit(buf, start, len, "CONNECT"): p.httpMethod = HttpConnect; return true
  else: discard
  false

proc parseOtherTarget(p: var RequestParser, buf: openArray[char],
                      start, last: int): bool =
  ## A request target buf[start ..< last] that does not start with `/`. False if it is
  ## none of those RFC 9112 3.2 has. The router skips empty segments, so `GET admin`
  ## would otherwise reach the route `/admin`, past a check of the path for that.
  template slice(first, stop: int): untyped = buf.toOpenArray(first, stop - 1)
  if p.httpMethod == HttpConnect: return validAuthority(slice(start, last))
  if p.httpMethod == HttpOptions and eqLit(buf, start, last - start, "*"): return true
  # Absolute-form (3.2.2). Its scheme is what the client says, so the application is
  # not told: req.scheme and req.isSecure tell of the connection.
  let auth = if ieqLit(buf, start, min(last - start, 7), "http://"): start + 7
             elif ieqLit(buf, start, min(last - start, 8), "https://"): start + 8
             else: return false
  var stop = auth
  while stop < last and buf[stop] notin {'/', '?', '#'}: inc stop
  # An http URI has a host (RFC 9110 4.2.1), and a request target no fragment.
  if not validAuthority(slice(auth, stop)) or buf[auth] == ':': return false
  if stop == last:                          # no path: the slash before the authority
    p.pathStart = int32(auth - 1)
    p.pathLen = 1
  elif buf[stop] == '#': return false
  else:
    p.pathStart = int32(stop)
    p.pathLen = int32(last - stop)
  p.authStart = int32(auth)
  p.authLen = int32(stop - auth)
  p.httpsTarget = auth - start == 8
  true

proc parseReqLine(p: var RequestParser, buf: openArray[char],
                  lineEnd: int): ParseResult =
  # buf[p.pos ..< lineEnd] is the request line without CRLF.
  let sp1 = findByte(buf, p.pos, lineEnd, ' ')
  if sp1 < 0: return p.fail(Http400)
  if not p.parseMethod(buf, p.pos, sp1 - p.pos): return p.fail(Http501)
  let sp2 = findByte(buf, sp1 + 1, lineEnd, ' ')
  if sp2 < 0 or sp2 == sp1 + 1: return p.fail(Http400)
  # Reject C0 controls / DEL in the request target (RFC 9112 3.2): a bare CR,
  # NUL, or other control byte that later reaches a log line, a Location header,
  # or a routing table is an injection / poisoning surface.
  for i in sp1 + 1 ..< sp2:
    let b = uint8(buf[i])
    if b < 0x21'u8 or b == 0x7f'u8: return p.fail(Http400)
  p.pathStart = int32(sp1 + 1)
  p.pathLen = int32(sp2 - sp1 - 1)
  if buf[sp1 + 1] != '/' and not p.parseOtherTarget(buf, sp1 + 1, sp2):
    return p.fail(Http400)
  # Version: exactly "HTTP/1.0" or "HTTP/1.1"
  let vs = sp2 + 1
  if lineEnd - vs != 8 or not (buf[vs] == 'H' and buf[vs+1] == 'T' and
      buf[vs+2] == 'T' and buf[vs+3] == 'P' and buf[vs+4] == '/' and
      buf[vs+6] == '.'):
    return p.fail(Http400)
  if buf[vs+5] != '1': return p.fail(Http505)
  case buf[vs+7]
  of '0':
    p.minor = 0
    p.keepAlive = false
  of '1':
    p.minor = 1
    p.keepAlive = true
  else:
    return p.fail(Http505)
  p.phase = ppHeaders
  prNeedMore

proc processHeader(p: var RequestParser, buf: openArray[char],
                   h: HeaderSlice): ParseResult =
  ## Extract connection-management headers as they are parsed.
  if ieqLit(buf, h.nameStart, h.nameLen, "content-length"):
    if p.seenContentLength or p.chunked: return p.fail(Http400)
    var v: int64 = 0
    case parseContentLength(
        buf.toOpenArray(int(h.valStart), int(h.valStart + h.valLen) - 1), -1, v)
    of clOk: p.contentLength = v; p.seenContentLength = true
    of clOverflow: return p.fail(Http413)
    else: return p.fail(Http400)               # clMalformed (empty or non-digit)
  elif ieqLit(buf, h.nameStart, h.nameLen, "transfer-encoding"):
    if p.seenContentLength: return p.fail(Http400)
    # More than one Transfer-Encoding field line is faulty framing: the fields
    # combine into one coding list (RFC 9110 5.3), so a second line always
    # leaves `chunked` non-final. Matching Go net/http ("too many transfer
    # encodings") closes the TE-desync where a front-end folds two
    # `Transfer-Encoding: chunked` lines into one list and rejects while a
    # per-line parser would accept both (smuggling guard).
    if p.seenTE: return p.fail(Http400)
    p.seenTE = true
    # Transfer-Encoding is an HTTP/1.1 feature; an HTTP/1.0 request carrying
    # it is treated as faulty framing (RFC 9112 6.1), a smuggling guard.
    if p.minor == 0: return p.fail(Http400)
    # Walk the comma-separated transfer-coding list. chunked (the only coding
    # we decode) must be the final one; a non-final chunked leaves the body
    # length unreliable -> 400 (RFC 9112 6.1). Any other coding we do not
    # understand -> 501.
    var i = h.valStart
    let last = h.valStart + h.valLen
    var codings = 0
    var prevChunked = false
    var lastChunked = false
    var chunkedNonFinal = false
    while i < last:
      while i < last and buf[i] in {' ', '\t', ','}: inc i     # skip OWS/commas
      if i >= last: break
      let ns = i
      while i < last and buf[i] notin {' ', '\t', ',', ';'}: inc i
      let isChunked = ieqLit(buf, ns, i - ns, "chunked")
      if prevChunked: chunkedNonFinal = true    # a coding follows a chunked
      prevChunked = isChunked
      lastChunked = isChunked
      inc codings
      # Skip parameters to the next comma. chunked has none, and an error is what
      # RFC 9112 7.1 wants of one that does; a quoted string may hide a comma. Both
      # are read differently by a proxy that sees another coding there.
      while i < last and buf[i] != ',':
        if buf[i] == '"' or isChunked and buf[i] notin {' ', '\t'}:
          return p.fail(Http400)
        inc i
    if codings == 0 or chunkedNonFinal: return p.fail(Http400)
    # `chunked` as the final coding makes the message well-framed regardless of
    # any preceding codings (RFC 9112 6.1): e.g. `gzip, chunked` frames as
    # chunked (the inner coding is simply not decoded), matching Go net/http and
    # llhttp. Only a list without a final `chunked` is unsupported -> 501.
    if lastChunked:
      p.chunked = true
    else:
      return p.fail(Http501)                     # unknown / unsupported coding
  elif ieqLit(buf, h.nameStart, h.nameLen, "connection"):
    if hasToken(buf, h.valStart, h.valLen, "close"):
      p.keepAlive = false
    elif hasToken(buf, h.valStart, h.valLen, "keep-alive"):
      p.keepAlive = true
  elif ieqLit(buf, h.nameStart, h.nameLen, "expect"):
    # RFC 9110 10.1.1: a server MUST ignore a 100-continue expectation from an
    # HTTP/1.0 request (it has no concept of 1xx). minor is set in parseReqLine
    # before headers, so this gate is reliable (#247).
    if p.minor >= 1 and ieqLit(buf, h.valStart, h.valLen, "100-continue"):
      p.expectContinue = true
  elif ieqLit(buf, h.nameStart, h.nameLen, "host"):
    # RFC 9112 3.2: reject more than one Host field (smuggling guard).
    if p.seenHost: return p.fail(Http400)
    p.seenHost = true
    # Empty is what a client sends that has no authority (RFC 9112 3.2).
    if h.valLen > 0 and not validAuthority(
        buf.toOpenArray(int(h.valStart), int(h.valStart + h.valLen) - 1)):
      return p.fail(Http400)
  prNeedMore

proc parseHeaderLine(p: var RequestParser, buf: openArray[char],
                     lineEnd: int, limits: ParserLimits): ParseResult =
  if p.headers.len >= limits.maxHeaderCount: return p.fail(Http431)
  let colon = findByte(buf, p.pos, lineEnd, ':')
  if colon < 0 or colon == p.pos: return p.fail(Http400)
  # Field name must be a token (RFC 9110 5.1 / 5.6.2). Rejecting everything
  # outside the token set closes smuggling via a bare CR, TAB, NUL, or space
  # embedded in the name (a downstream proxy may re-split such a "name").
  for i in p.pos ..< colon:
    let b = uint8(buf[i])
    if b <= 0x20'u8 or b >= 0x7f'u8 or char(b) in tokenDelims:
      return p.fail(Http400)
  var vs = colon + 1
  while vs < lineEnd and buf[vs] in {' ', '\t'}: inc vs
  var ve = lineEnd
  while ve > vs and buf[ve-1] in {' ', '\t'}: dec ve
  # Field values must not contain control characters (RFC 9110 5.5): a NUL,
  # a bare CR, or other C0 control is a request-smuggling / header-injection
  # vector. HTAB is allowed; obs-text (0x80+) is opaque and permitted.
  for i in vs ..< ve:
    let b = uint8(buf[i])
    if (b < 0x20'u8 and b != 0x09'u8) or b == 0x7f'u8:
      return p.fail(Http400)
  let h = HeaderSlice(
    nameStart: int32(p.pos), nameLen: int32(colon - p.pos),
    valStart: int32(vs), valLen: int32(ve - vs))
  p.headers.add h
  p.processHeader(buf, h)

proc dropParsedBody*(p: var RequestParser): tuple[start, size: int] =
  ## For a chunked body that is still arriving: the bytes of the buffer behind the head
  ## that are not needed any more, as the chunks in them were decoded. The caller removes
  ## them, and the parser goes on as if they had never been there. Trailer fields stay,
  ## whose slices point into the buffer.
  let until = if p.trailers.len > 0: p.trailersStart else: p.pos
  result = (p.bodyStart, max(0, until - p.bodyStart))
  p.pos -= result.size
  p.trailersStart = p.bodyStart
  for t in p.trailers.mitems:
    t.nameStart -= int32(result.size)
    t.valStart -= int32(result.size)

proc parse*(p: var RequestParser, buf: openArray[char], dataEnd: int,
            limits: ParserLimits, chunkBody: var string): ParseResult =
  ## Advance the parser over buf[p.pos ..< dataEnd]. Chunked body bytes are
  ## appended to `chunkBody`; caller must clear it between requests.
  while true:
    case p.phase
    of ppReqLine, ppHeaders:
      let nl = findByte(buf, p.pos, dataEnd, '\n')
      if nl < 0:
        if dataEnd - p.reqStart > limits.maxHeaderSize:
          return p.fail(if p.phase == ppReqLine: Http414 else: Http431)
        return prNeedMore
      # Before anything else, so that a line over the limit gets the same answer
      # whether it arrives whole or, as above, in pieces.
      if nl - p.reqStart > limits.maxHeaderSize:
        return p.fail(if p.phase == ppReqLine: Http414 else: Http431)
      if nl == p.pos or buf[nl-1] != '\r': return p.fail(Http400)
      let lineEnd = nl - 1   # exclusive end, before CR
      if p.phase == ppReqLine:
        if lineEnd == p.pos:
          # Tolerate a stray CRLF before the request line (RFC 9112 2.2).
          p.pos = nl + 1
          p.reqStart = p.pos
          continue
        let res = p.parseReqLine(buf, lineEnd)
        if res == prError: return res
      else:
        if lineEnd == p.pos:
          # Blank line: headers finished.
          # RFC 9112 3.2: an HTTP/1.1 request MUST carry a Host field.
          if p.minor == 1 and not p.seenHost:
            return p.fail(Http400)
          if p.authLen > 0:
            # The target's authority replaces what Host says (RFC 9112 3.2.2), in the
            # headers too, so that nothing can go by the other.
            for h in p.headers.mitems:
              if ieqLit(buf, h.nameStart, h.nameLen, "host"):
                h.valStart = p.authStart
                h.valLen = p.authLen
          p.pos = nl + 1
          p.bodyStart = p.pos
          p.maxBody = limits.maxBodySize
          p.phase = ppHead
          if limits.stopAtHead: return prHead
          continue
        let res = p.parseHeaderLine(buf, lineEnd, limits)
        if res == prError: return res
      p.pos = nl + 1

    of ppHead:
      # bodyStart also matters for a chunked body: it is where the head ends, so
      # consumed chunk framing can be dropped from the receive buffer with the
      # head intact (see eventloop dropRawChunks).
      if p.chunked:
        p.phase = ppChunkSize
      elif p.contentLength > 0:
        if p.contentLength > p.maxBody: return p.fail(Http413)
        p.bodyLen = int(p.contentLength)
        p.phase = ppBody
      else:
        p.bodyLen = 0
        p.phase = ppComplete
        return prComplete

    of ppBody:
      let have = dataEnd - p.bodyStart
      if have < p.bodyLen: return prNeedMore
      p.pos = p.bodyStart + p.bodyLen
      p.phase = ppComplete
      return prComplete

    of ppChunkSize:
      let nl = findByte(buf, p.pos, dataEnd, '\n')
      if nl < 0:
        if dataEnd - p.pos > 128: return p.fail(Http400)
        return prNeedMore
      # Bound the whole size line, including chunk extensions, even once the
      # terminating LF is present (otherwise a megabyte of extension between ';'
      # and CRLF is accepted, bounded only by the receive cap).
      if nl - p.pos > 128: return p.fail(Http400)
      if nl == p.pos or buf[nl-1] != '\r': return p.fail(Http400)
      var size: int64 = 0
      var i = p.pos
      var digits = 0
      while i < nl - 1:
        let c = buf[i]
        var d: int64
        if c in '0'..'9': d = int64(uint8(c) - uint8('0'))
        elif c in 'a'..'f': d = int64(uint8(c) - uint8('a') + 10)
        elif c in 'A'..'F': d = int64(uint8(c) - uint8('A') + 10)
        elif c == ';':
          # chunk-ext (RFC 9112 7.1.1): we do not act on extensions, but reject
          # a chunk-ext carrying C0 control bytes / a bare CR (llhttp does the
          # same) so control bytes can't hide desync content between parsers.
          # The whole line length is already bounded above.
          for j in i + 1 ..< nl - 1:           # up to (not incl.) the CR at nl-1
            let e = uint8(buf[j])
            if (e < 0x20'u8 and e != 0x09'u8) or e == 0x7f'u8:
              return p.fail(Http400)
          break
        else: return p.fail(Http400)
        if size > (int64.high - 15) shr 4: return p.fail(Http413)
        size = size shl 4 or d
        inc digits
        inc i
      if digits == 0: return p.fail(Http400)
      # Compared by subtraction: `size` can be close to int64.high.
      let taken = if p.limitTotal: p.chunkTotal else: int64(chunkBody.len)
      if size > p.maxBody - taken: return p.fail(Http413)
      if p.limitTotal: p.chunkTotal += size
      p.pos = nl + 1
      p.chunkRemaining = size
      p.trailersStart = p.pos
      p.phase = if size == 0: ppTrailers else: ppChunkData

    of ppChunkData:
      let avail = dataEnd - p.pos
      if avail <= 0: return prNeedMore
      let take = int(min(int64(avail), p.chunkRemaining))
      let oldLen = chunkBody.len
      chunkBody.setLen(oldLen + take)
      copyMem(addr chunkBody[oldLen], unsafeAddr buf[p.pos], take)
      p.pos += take
      p.chunkRemaining -= int64(take)
      if p.chunkRemaining == 0:
        p.phase = ppChunkCRLF
      else:
        return prNeedMore

    of ppChunkCRLF:
      if dataEnd - p.pos < 2: return prNeedMore
      if buf[p.pos] != '\r' or buf[p.pos+1] != '\n': return p.fail(Http400)
      p.pos += 2
      p.phase = ppChunkSize

    of ppTrailers:
      let nl = findByte(buf, p.pos, dataEnd, '\n')
      if nl < 0:
        if p.trailerBytes + dataEnd - p.pos > limits.maxHeaderSize: return p.fail(Http431)
        return prNeedMore
      # The section as a whole, as for the head: see there.
      if p.trailerBytes + nl - p.pos > limits.maxHeaderSize: return p.fail(Http431)
      if nl == p.pos or buf[nl-1] != '\r': return p.fail(Http400)
      let lineEnd = nl - 1        # exclusive end, before CR
      if lineEnd == p.pos:
        # Blank line: the trailer section (and the request) is finished.
        p.pos = nl + 1
        p.phase = ppComplete
        return prComplete
      # A trailer field: bound the count like headers so a peer can't stream
      # unbounded trailer lines, then capture the name/value slice for
      # req.trailers. Validated exactly like a header line (token name, no
      # control chars in the value) so a trailer can't smuggle a bad field.
      inc p.trailerCount
      if p.trailerCount > limits.maxHeaderCount: return p.fail(Http431)
      let colon = findByte(buf, p.pos, lineEnd, ':')
      if colon < 0 or colon == p.pos: return p.fail(Http400)
      for i in p.pos ..< colon:
        let b = uint8(buf[i])
        if b <= 0x20'u8 or b >= 0x7f'u8 or char(b) in tokenDelims:
          return p.fail(Http400)
      var vs = colon + 1
      while vs < lineEnd and buf[vs] in {' ', '\t'}: inc vs
      var ve = lineEnd
      while ve > vs and buf[ve-1] in {' ', '\t'}: dec ve
      for i in vs ..< ve:
        let b = uint8(buf[i])
        if (b < 0x20'u8 and b != 0x09'u8) or b == 0x7f'u8:
          return p.fail(Http400)
      # Drop framing/routing/control field names from the trailer section (RFC
      # 9110 6.5.1) so they can never reach req.trailers and be merged into the
      # headers downstream. The line is still consumed; only the field is skipped.
      var lname = newStringOfCap(colon - p.pos)   # lowercased trailer name
      for i in p.pos ..< colon:
        let ch = buf[i]
        lname.add(if ch in 'A'..'Z': char(uint8(ch) + 32'u8) else: ch)
      var disallowed = false
      for dn in disallowedTrailers:
        if lname == dn: disallowed = true; break
      if not disallowed:
        p.trailers.add HeaderSlice(
          nameStart: int32(p.pos), nameLen: int32(colon - p.pos),
          valStart: int32(vs), valLen: int32(ve - vs))
      p.trailerBytes += nl + 1 - p.pos
      p.pos = nl + 1

    of ppComplete:
      return prComplete
    of ppError:
      return prError
