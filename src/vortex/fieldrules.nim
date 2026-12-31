## Shared header-field validation rules for the h1, h2, and h3 request paths.
## A leaf module (no vortex imports) so the h1 parser, the h2 codec, and the
## h3 backend all share one token-delimiter set and one pseudo-header state
## machine instead of drifting mirrors (a divergence here is a smuggling
## vector: bytes one protocol accepts that another would reject).

from std/strutils import strip, find, toLowerAscii, removeSuffix, HexDigits, cmpIgnoreCase

const tokenDelims* = {'"', '(', ')', ',', '/', ':', ';', '<', '=', '>',
                      '?', '@', '[', '\\', ']', '{', '}'}
  ## RFC 9110 5.6.2 token separators: bytes that may not appear in a field
  ## name (VCHARs outside this set are valid token characters).

func eqIgnoreAsciiCase*(s: string, lit: static string): bool =
  ## Case-insensitive ASCII equality against a lowercase literal, allocating
  ## nothing (unlike `s.toLowerAscii == lit`). The length guard short-circuits
  ## the common non-match on the response header hot path. `lit` must already be
  ## lowercase (a compile-time literal).
  if s.len != lit.len: return false
  for i in 0 ..< lit.len:
    var c = s[i]
    if c in 'A'..'Z': c = char(uint8(c) or 0x20'u8)
    if c != lit[i]: return false
  true

func hasField*(headers: openArray[(string, string)], lit: static string): bool =
  ## Whether `headers` has a field with this (lowercase) name. Allocation-free.
  for i in 0 ..< headers.len:
    if eqIgnoreAsciiCase(headers[i][0], lit): return true
  false

func isLowerAscii*(s: string): bool =
  ## True when `s` contains no ASCII uppercase letter, i.e. it is already in
  ## HTTP/2 lowercase wire form and needs no `toLowerAscii` copy.
  for c in s:
    if c in 'A'..'Z': return false
  true

const
  badValueBytes = {'\x00' .. '\x08', '\x0a' .. '\x1f', '\x7f'}
  ones = 0x0101010101010101'u64
  tops = 0x8080808080808080'u64

func validFieldValue*(val: string): bool =
  ## RFC 9110 5.5: no field (pseudo or regular) may carry a control byte other
  ## than HTAB in its value -- CR, LF and NUL are a header-injection / smuggling
  ## vector if reflected or proxied to h1, whose parser rejects them all too.
  ## Bytes from 0x80 are fine (UTF-8, obs-text). A value that starts or ends with
  ## SP or HTAB is also malformed (RFC 9113 8.2.1 / RFC 9114 4.1.2).
  # Eight bytes at a time: is one of them below 0x20, or 0x7f? Only then is there one
  # to look for. A HTAB counts too, and a good byte next to a bad one may (#478).
  var i = 0
  while i + 8 <= val.len:
    var w {.noinit.}: uint64
    copyMem(addr w, unsafeAddr val[i], 8)
    let del = w xor (0x7f'u64 * ones)
    if ((((w - 0x20'u64 * ones) and not w) or ((del - ones) and not del)) and
        tops) != 0:
      for k in i ..< i + 8:
        if val[k] in badValueBytes: return false
    i += 8
  for k in i ..< val.len:
    if val[k] in badValueBytes: return false
  val.len == 0 or
    (val[0] notin {' ', '\t'} and val[^1] notin {' ', '\t'})     # (#240.7)

func isKnownMethod*(m: string): bool =
  ## An exact-match check against the HTTP methods this server can route
  ## (std/httpcore's HttpMethod set). Unknown or mis-cased methods get a 501: they
  ## have no handler and must NOT silently fall back to GET: that lets `PURGE` (or a
  ## method carrying a space) execute the GET handler, a method-ACL-bypass
  ## differential with the h1 parser, which 501s them (#240.4).
  case m
  of "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE",
     "CONNECT": true
  else: false

func isToken(s: string): bool =
  ## RFC 9110 5.6.2.
  for ch in s:
    if ch <= ' ' or ch >= '\x7f' or ch in tokenDelims: return false
  s.len > 0

func validFieldName*(name: string): bool =
  ## RFC 9113 8.2.1 / RFC 9114 4.2: a regular field name must be a valid
  ## lowercase token; uppercase, controls, or separators make it malformed
  ## (mirrors the h1 parser's token check so h2/h3 cannot smuggle a name h1
  ## would reject).
  for ch in name:
    let b = uint8(ch)
    if ch in 'A'..'Z' or b <= 0x20'u8 or b >= 0x7f'u8 or ch in tokenDelims:
      return false
  true

type ContentLengthResult* = enum
  clOk          ## parsed into the out-param
  clMalformed   ## empty, or not 1*DIGIT (-> 400 / stream error)
  clOverflow    ## in-grammar but exceeds int64 (h1 maps this to 413)
  clConflict    ## valid but differs from a previously-seen content-length

func parseContentLength*(val: openArray[char], prev: int64,
                         value: var int64): ContentLengthResult =
  ## RFC 9110 8.6: Content-Length is `1*DIGIT`. Rejects an empty value and any
  ## non-ASCII-digit byte, so a leading '+'/'-' or a Nim-style underscore (which
  ## `parseBiggestInt` would accept, 1_0 -> 10) cannot parse to a value a
  ## re-serializing proxy would read differently (parser-differential smuggling).
  ## `prev` is the previously-seen content-length (-1 when none); a valid value
  ## that differs from a non-negative `prev` is clConflict (RFC 9113 8.1.1 /
  ## RFC 9114 duplicate rule). digits-only makes the result non-negative. Takes
  ## an openArray so the h1 parser can validate a read-buffer slice without
  ## allocating a string. Shared by the h1, h2 and h3 parsers so the
  ## smuggling-sensitive grammar lives in one place.
  if val.len == 0: return clMalformed
  var v: int64 = 0
  for ch in val:
    if ch notin '0'..'9': return clMalformed
    if v > (int64.high - 9) div 10: return clOverflow
    v = v * 10 + int64(uint8(ch) - uint8('0'))
  if prev >= 0 and prev != v: return clConflict
  value = v
  clOk

func isConnectionField(name: string): bool =
  ## The connection-specific field names (RFC 9113 8.2.2 / RFC 9114 4.2). `te` is
  ## one too, but a request may carry it with the value `trailers`.
  eqIgnoreAsciiCase(name, "connection") or
  eqIgnoreAsciiCase(name, "proxy-connection") or
  eqIgnoreAsciiCase(name, "keep-alive") or
  eqIgnoreAsciiCase(name, "transfer-encoding") or
  eqIgnoreAsciiCase(name, "upgrade")

func isFramingField(name: string): bool =
  ## The fields that say how a message is framed or the connection is used. A
  ## response carries only those the server itself generates: a second, different
  ## one is a smuggling primitive, and over HTTP/2 and HTTP/3 a client treats a
  ## response with a connection-specific one as malformed. No trailer section may
  ## have any of them (RFC 9110 6.5.1).
  isConnectionField(name) or eqIgnoreAsciiCase(name, "te") or
    eqIgnoreAsciiCase(name, "content-length")

# --- the fields an application sends ---------------------------------------
#
# One rule for every place that takes header fields from the application (send,
# sendHead, res.headers, trailers, informational responses, a content type), on
# every protocol (#467). What a handler passes may be user input or an upstream's
# answer, so it can neither end the field it is in nor stand for another:
#
# - A field whose name is not a token (RFC 9110 5.6.2) is left out, as is a
#   pseudo-header and one that frames the message. There is no name to mend it to
#   that the application meant.
# - In a value, each control byte becomes a space and spaces and tabs at the ends
#   go, as RFC 9110 5.5 has it for CR, LF and NUL. So a value written over several
#   lines, such as a long Content-Security-Policy, means what it did. Tabs inside
#   and all bytes from 0x80 (UTF-8) stay.

func sendableField*(name: string): bool =
  ## May a response, or its trailer section, have a field of this name from the
  ## application? Case-insensitive and allocation-free.
  isToken(name) and not isFramingField(name)

func wireValue*(val: string): string =
  ## `val` as it may go out. To save the copy, a caller on the hot path first asks
  ## validFieldValue, which holds for nearly all.
  if validFieldValue(val): return val
  result = val
  for ch in result.mitems:
    if ch in badValueBytes: ch = ' '
  result = result.strip(chars = {' ', '\t'})

func validTrailerField*(name, val: string): bool =
  ## Whether a decoded h2/h3 request trailer field may be stored in req.trailers.
  ## RFC 9113 8.1 / RFC 9114 4.1-4.2: a trailer is a field, so it must be a valid
  ## lowercase-token name (never a pseudo-header) with a clean value, and must not
  ## be a connection-specific / hop-by-hop field. HPACK/QPACK do no byte
  ## validation, so without this a trailer could smuggle a CR/LF/NUL value or a
  ## non-token name into req.trailers (#238 / #257). h2 and h3 reset the stream
  ## when this returns false. The h1 parser deliberately does NOT use this: it
  ## drops a wider RFC 9110 6.5.1 superset (framing / routing / auth / control
  ## fields) from the trailer section rather than rejecting the message, a
  ## stricter but lenient model, so it keeps its own list.
  ##
  ## The forbidden set is the one the outbound trailer writers share
  ## (sendableField), so content-length is rejected here too: storing it
  ## would let a handler that logs or relays req.trailers emit a second
  ## Content-Length for the same message (#238). So is Host, which would name a
  ## second target (and which nghttp3 may refuse, see classifyRequestHead).
  name.len > 0 and name != "host" and
    validFieldName(name) and validFieldValue(val) and
    not isFramingField(name)

const
  regNameChars = {'0'..'9', 'A'..'Z', 'a'..'z', '-', '.', '_', '~', '%', '!',
                  '$', '&', '\'', '(', ')', '*', '+', ',', ';', '='}
  schemeChars = {'0'..'9', 'A'..'Z', 'a'..'z', '+', '-', '.'}

func validAuthority*(s: openArray[char]): bool =
  ## Is `s` a host with an optional port (RFC 3986 3.2.2 and 3.2.3), with no userinfo?
  ## The one rule for `Host` (RFC 9112 3.2), `:authority` (RFC 9113 8.3.1 / RFC 9114
  ## 4.3.1) and the authority of an absolute-form target. What is in the brackets of an
  ## IP literal is checked for its characters only.
  var i = 0
  if s.len > 0 and s[0] == '[':
    inc i
    while i < s.len and (s[i] in regNameChars or s[i] == ':'): inc i
    if i == 1 or i == s.len or s[i] != ']': return false
    inc i
  else:
    while i < s.len and s[i] in regNameChars:
      if s[i] == '%' and not (i + 2 < s.len and s[i + 1] in HexDigits and
                              s[i + 2] in HexDigits): return false
      inc i
  if i < s.len:
    if s[i] != ':': return false
    inc i
    while i < s.len and s[i] in {'0'..'9'}: inc i
  i == s.len and i > 0

func sameAuthority(a, b, scheme: string): bool =
  ## Do two valid authorities name one origin? In any case, and with the default port
  ## of the scheme or without it (RFC 9110 4.2.3).
  func bare(s, scheme: string): string =
    result = s.toLowerAscii
    if eqIgnoreAsciiCase(scheme, "https"): result.removeSuffix(":443")
    elif eqIgnoreAsciiCase(scheme, "http"): result.removeSuffix(":80")
    result.removeSuffix(':')
  a == b or bare(a, scheme) == bare(b, scheme)

func validScheme(s: string): bool =
  for ch in s:
    if ch notin schemeChars: return false
  s.len > 0 and s[0] in {'A'..'Z', 'a'..'z'}

func validPath(path, meth: string): bool =
  ## RFC 9113 8.3.1 / RFC 9114 4.3.1: the path starts with `/`, or is `*` for
  ## OPTIONS. Control bytes are caught by validFieldValue, but for the tab, which a
  ## field value may have.
  if path == "*": return meth == "OPTIONS"
  path.len > 0 and path[0] == '/' and ' ' notin path and '\t' notin path

func countCookies*(fields: openArray[(string, string)]): int =
  ## For joinCookies, in a trailer section.
  for (name, _) in fields:
    if name == "cookie": inc result

func joinCookies*(fields: var seq[(string, string)]) =
  ## Make one field, where the first is, of all `cookie` fields: a client may send one
  ## for each cookie, as browsers do, and an application is to see them as over
  ## HTTP/1.1 (RFC 9113 8.2.3, RFC 9114 4.2.1). In a new list, as the old one stays as
  ## large as it was.
  var size, count = 0
  for i in 0 ..< fields.len:
    if fields[i][0] == "cookie":
      inc count
      size += fields[i][1].len + 2
  if count < 2: return
  var rest = newSeqOfCap[(string, string)](fields.len - count + 1)
  var at = -1
  var joined = newStringOfCap(size)
  for field in fields.mitems:
    if field[0] != "cookie": rest.add move field
    elif at < 0:
      at = rest.len
      joined.add field[1]
      rest.add (move field[0], "")
    else:
      joined.add "; "
      joined.add field[1]
  rest[at][1] = move joined
  fields = move rest

type RequestHeadClass* = enum
  rhInvalid    ## malformed: reject the request / reset the stream
  rhRequest    ## a normal request (:method/:path/:scheme present, authority ok)
  rhWebSocket  ## RFC 8441/9220 Extended CONNECT with :protocol == "websocket"
  rhProtocol   ## an Extended CONNECT for another protocol: well-formed, answer 501
  rhMethod     ## a method that this server does not have: likewise

proc classifyRequestHead*(headers: openArray[(string, string)];
                          meth, path, scheme, authority, protocol: var string;
                          cookies: var int): RequestHeadClass =
  ## Validate a decoded h2/h3 request field list (RFC 9113 8.3 / RFC 9114
  ## 4.3): pseudo-header dedup and ordering (none after a regular field),
  ## unknown pseudo names, field name/value byte validation, the
  ## authority-or-Host rule (RFC 9113 8.3.1), a Host that differs from the
  ## `:authority` (two targets, of which an application may check one and a proxy
  ## in front have checked the other), connection-specific fields, and
  ## Extended CONNECT classification. Extracts the pseudo-header values into
  ## the out-params, and counts the `cookie` fields (joinCookies). Pure (no live
  ## connection), so it is unit-testable.
  ##
  ## On HTTP/3 this runs ahead of nghttp3, to which a malformed request is an
  ## error of the whole connection. So it must refuse all that nghttp3 refuses
  ## (nghttp3_http.c), or one bad request ends its neighbours again (#465).
  var seenMethod, seenPath, seenScheme, seenAuthority, seenProtocol = false
  var host = -1
  var pseudoDone = false
  for i, (name, val) in headers:
    if name.len == 0: return rhInvalid
    if not validFieldValue(val): return rhInvalid
    if name[0] == ':':
      if pseudoDone: return rhInvalid          # pseudo after regular
      case name
      of ":method":
        if seenMethod: return rhInvalid
        seenMethod = true; meth = val
      of ":path":
        if seenPath: return rhInvalid
        seenPath = true; path = val
      of ":scheme":
        if seenScheme: return rhInvalid
        seenScheme = true; scheme = val
      of ":authority":
        if seenAuthority: return rhInvalid
        if not validAuthority(val): return rhInvalid
        seenAuthority = true; authority = val
      of ":protocol":                          # RFC 8441 Extended CONNECT
        if seenProtocol: return rhInvalid
        seenProtocol = true; protocol = val
      else: return rhInvalid                   # unknown/response pseudo
    else:
      pseudoDone = true
      if not validFieldName(name): return rhInvalid
      if name == "host":
        if host >= 0 or not validAuthority(val): return rhInvalid
        host = i
      elif name == "cookie": inc cookies
      # RFC 9113 8.2.2 / RFC 9114 4.2: connection-specific fields.
      if isConnectionField(name) or name == "te" and val != "trailers":
        return rhInvalid
  if seenAuthority and host >= 0 and
      not sameAuthority(authority, headers[host][1], scheme): return rhInvalid
  # An Extended CONNECT websocket carries :protocol plus a full
  # :scheme/:path/:authority (unlike a plain CONNECT, which omits them and
  # we do not support).
  if meth == "CONNECT" and seenProtocol:
    if not validPath(path, meth) or not validScheme(scheme) or
        not seenAuthority: return rhInvalid
    # RFC 9220 3 wants a 501 for a protocol the server does not know, so that the
    # client can tell that from a request it got wrong (#488).
    return if protocol == "websocket": rhWebSocket else: rhProtocol
  if seenProtocol: return rhInvalid            # :protocol only for a ws-connect
  if meth == "CONNECT":
    # RFC 9113 8.5: a plain (non-Extended) CONNECT carries :authority and MUST
    # omit :scheme and :path. This server does not tunnel, so a well-formed plain
    # CONNECT is unsupported; and a malformed one (carrying :scheme/:path, which
    # 8.5 forbids) must NOT be dispatched as a normal request. Reject both -- the
    # old generic check rejected the legal form and let the malformed one through
    # (#240.5).
    return rhInvalid
  let known = isKnownMethod(meth)               # no silent GET fallback (#240.4)
  if not known and not isToken(meth): return rhInvalid
  if not validPath(path, meth) or not validScheme(scheme): return rhInvalid
  # RFC 9113 8.3.1 / RFC 9110 7.2: a request needs a target authority, from
  # :authority or a Host field.
  if not seenAuthority and host < 0: return rhInvalid
  if known: rhRequest else: rhMethod

# --- values with quoted strings (RFC 9110 5.6.4) -----------------------------

func closingQuote(s: string, open: int): int =
  ## Where the quoted string that opens at `open` ends, or -1. A backslash takes the
  ## character behind it along.
  result = open + 1
  while result < s.len:
    case s[result]
    of '"': return result
    of '\\': result += 2
    else: inc result
  result = -1

iterator splitOutsideQuotes*(s: string, sep: char): string =
  ## Like `split`, but a `sep` in a quoted string is part of it. A quote that opens
  ## behind something else than `=`, or that is never closed, is an ordinary character.
  var first = 0
  var i = 0
  var closed = true               # once one is not, no later one is: look only once
  var before = '\0'               # the last character that is not a space
  while i < s.len:
    let c = s[i]
    if c == '"' and before == '=' and closed:
      let e = closingQuote(s, i)
      if e >= 0: i = e
      else: closed = false
    elif c == sep:
      yield s[first ..< i]
      first = i + 1
    if c notin {' ', '\t'}: before = c
    inc i
  yield s[first ..< s.len]

func splitFromEnd*(s: string, sep: char): seq[string] =
  ## `splitOutsideQuotes`, in the same order, but the quotes are paired from the end.
  ## For a list that each proxy adds to: with a quote that it leaves open, a client can
  ## then spoil only what it sent itself, not what the proxies put behind it.
  var last = s.high
  var i = s.high
  var opened = true
  while i >= 0:
    if s[i] == '"' and opened:
      var o = i - 1
      while o >= 0:
        if s[o] == '"':
          var slash = o - 1
          while slash >= 0 and s[slash] == '\\': dec slash
          if (o - slash) mod 2 == 1: break       # not escaped
          o = slash
        else: dec o
      if o >= 0: i = o
      else: opened = false
    elif s[i] == sep:
      result.add s[i + 1 .. last]
      last = i - 1
    dec i
  result.add s[0 .. last]
  for k in 0 ..< result.len div 2: swap result[k], result[^(k + 1)]

func unquoted*(v: string): string =
  ## A parameter's value without the quotes around it. Of the backslashes in them only
  ## those in front of a quote or a backslash are escapes: clients send
  ## `filename="C:\dir\a.txt"` too.
  if v.len < 2 or v[0] != '"' or v[^1] != '"': return v
  if v.find('\\') < 0: return v[1 ..< v.high]
  var i = 1
  while i < v.high:
    if v[i] == '\\' and i + 1 < v.high and v[i + 1] in {'"', '\\'}: inc i
    result.add v[i]
    inc i

iterator fieldParams*(hv: string): (string, string) =
  ## The parameters of `form-data; name="a"; filename="b;c"`, names in lower case and
  ## values unquoted.
  for part in splitOutsideQuotes(hv, ';'):
    let eq = part.find('=')
    if eq > 0: yield (part[0 ..< eq].strip.toLowerAscii, part[eq + 1 .. ^1].strip.unquoted)

proc isEventStream*(contentType: string,
                    extraHeaders: openArray[(string, string)]): bool =
  ## Is a response with this head a stream of server-sent events? Both schedulers
  ## have it take turns with the other responses of its urgency, like a WebSocket:
  ## its events are small and are wanted when they happen, and by RFC 9218 alone they
  ## would wait until a download that came before, or one that is not incremental, is
  ## over.
  const kind = "text/event-stream"
  template names(value: string): bool =
    value.len >= kind.len and cmpIgnoreCase(value[0 ..< kind.len], kind) == 0 and
      (value.len == kind.len or value[kind.len] in {';', ' ', '\t'})
  if names(contentType): return true
  if contentType.len == 0:
    for (name, value) in extraHeaders:
      if cmpIgnoreCase(name, "content-type") == 0: return names(value)
