## Shared header-field validation rules for the h1, h2, and h3 request paths.
## A leaf module (no vortex imports) so the h1 parser, the h2 codec, and the
## h3 backend all share one token-delimiter set and one pseudo-header state
## machine instead of drifting mirrors (a divergence here is a smuggling
## vector: bytes one protocol accepts that another would reject).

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

const badValueBytes = {'\x00' .. '\x08', '\x0a' .. '\x1f', '\x7f'}

func validFieldValue*(val: string): bool =
  ## RFC 9110 5.5: no field (pseudo or regular) may carry a control byte other
  ## than HTAB in its value -- CR, LF and NUL are a header-injection / smuggling
  ## vector if reflected or proxied to h1, whose parser rejects them all too.
  ## Bytes from 0x80 are fine (UTF-8, obs-text). A value that starts or ends with
  ## SP or HTAB is also malformed (RFC 9113 8.2.1 / RFC 9114 4.1.2).
  for ch in val:
    if ch in badValueBytes: return false
  val.len == 0 or
    (val[0] notin {' ', '\t'} and val[^1] notin {' ', '\t'})     # (#240.7)

func isKnownMethod*(m: string): bool =
  ## An exact-match check against the HTTP methods this server can route
  ## (std/httpcore's HttpMethod set). Unknown or mis-cased methods have no
  ## handler and must NOT silently fall back to GET: that lets `PURGE` (or a
  ## method carrying a space) execute the GET handler, a method-ACL-bypass
  ## differential with the h1 parser, which 501s them (#240.4).
  case m
  of "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE",
     "CONNECT": true
  else: false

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

func isForbiddenResponseField*(name: string, trailer = false): bool =
  ## The connection-specific / hop-by-hop field names an h2 or h3 endpoint MUST
  ## NOT generate on a response (RFC 9113 8.2.2 / RFC 9114 4.2): a strict client
  ## treats a response carrying one as malformed and cancels the stream, so
  ## h1-portable handler code would break on h2/h3. In a trailer section `te` is
  ## additionally forbidden. Case-insensitive and allocation-free, so callers may
  ## pass an original- or lower-cased name. Deliberately excludes content-length:
  ## the h1 codec forbids that separately as a framing concern, because h1
  ## (unlike h2/h3) generates Content-Length itself. Shared by the h1/h2/h3
  ## codecs so this smuggling-relevant set cannot drift between them.
  eqIgnoreAsciiCase(name, "connection") or
  eqIgnoreAsciiCase(name, "proxy-connection") or
  eqIgnoreAsciiCase(name, "keep-alive") or
  eqIgnoreAsciiCase(name, "transfer-encoding") or
  eqIgnoreAsciiCase(name, "upgrade") or
  (trailer and eqIgnoreAsciiCase(name, "te"))

func forbiddenResponseTrailerField*(name: string): bool =
  ## The field names a RESPONSE trailer section must never carry, on any
  ## protocol: the connection-specific / hop-by-hop set (which in a trailer
  ## section includes `te`, forbidden on a response outright by RFC 9113 8.2.2 /
  ## RFC 9114 4.2) plus content-length, which RFC 9110 6.5.1 forbids generating
  ## in a trailer section -- it is framing the recipient has already acted on, so
  ## a second, later value is a smuggling primitive for an intermediary deciding
  ## which of the two to believe. Case-insensitive and allocation-free.
  ##
  ## isForbiddenResponseField deliberately excludes content-length (see there)
  ## because on the response head h1 generates it and the h1 codec forbids it
  ## separately as a framing concern. A trailer section is neither case, which is
  ## why this is its own predicate; it is also the one the h1 chunked trailer
  ## writer, the h2 trailing HEADERS and the h3 trailer submission all share, so
  ## the three cannot drop different sets (#238).
  isForbiddenResponseField(name, trailer = true) or
    eqIgnoreAsciiCase(name, "content-length")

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
  ## The forbidden set is forbiddenResponseTrailerField's, the one the outbound
  ## trailer writers share, so content-length is rejected here too: storing it
  ## would let a handler that logs or relays req.trailers emit a second
  ## Content-Length for the same message (#238). So is Host, which would name a
  ## second target (and which nghttp3 may refuse, see classifyRequestHead).
  name.len > 0 and name != "host" and
    validFieldName(name) and validFieldValue(val) and
    not forbiddenResponseTrailerField(name)

const
  authorityChars = {'0'..'9', 'A'..'Z', 'a'..'z', '-', '.', '_', '~', '%', '!',
                    '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '[', ']'}
    ## RFC 3986 3.2.2 and 3.2.3: a host and port, with no userinfo (RFC 9113
    ## 8.3.1 / RFC 9114 4.3.1).
  schemeChars = {'0'..'9', 'A'..'Z', 'a'..'z', '+', '-', '.'}

func validAuthority(s: string): bool =
  for ch in s:
    if ch notin authorityChars: return false
  s.len > 0

func validScheme(s: string): bool =
  for ch in s:
    if ch notin schemeChars: return false
  s.len > 0 and s[0] in {'A'..'Z', 'a'..'z'}

func validPath(path, meth: string): bool =
  ## RFC 9113 8.3.1 / RFC 9114 4.3.1: the path starts with `/`, or is `*` for
  ## OPTIONS. Control bytes are caught by validFieldValue.
  if path == "*": return meth == "OPTIONS"
  path.len > 0 and path[0] == '/' and ' ' notin path

type RequestHeadClass* = enum
  rhInvalid    ## malformed: reject the request / reset the stream
  rhRequest    ## a normal request (:method/:path/:scheme present, authority ok)
  rhWebSocket  ## RFC 8441/9220 Extended CONNECT with :protocol == "websocket"

proc classifyRequestHead*(headers: openArray[(string, string)];
                          meth, path, scheme, authority,
                          protocol: var string): RequestHeadClass =
  ## Validate a decoded h2/h3 request field list (RFC 9113 8.3 / RFC 9114
  ## 4.3): pseudo-header dedup and ordering (none after a regular field),
  ## unknown pseudo names, field name/value byte validation, the
  ## authority-or-Host rule (RFC 9113 8.3.1), connection-specific fields, and
  ## Extended CONNECT classification. Extracts the pseudo-header values into
  ## the out-params. Pure (no live connection), so it is unit-testable.
  ##
  ## On HTTP/3 this runs ahead of nghttp3, to which a malformed request is an
  ## error of the whole connection. So it must refuse all that nghttp3 refuses
  ## (nghttp3_http.c), or one bad request ends its neighbours again (#465).
  var seenMethod, seenPath, seenScheme, seenAuthority, seenProtocol = false
  var hasHost = false
  var pseudoDone = false
  for (name, val) in headers:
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
        if hasHost or not validAuthority(val): return rhInvalid
        hasHost = true
      # RFC 9113 8.2.2 / RFC 9114 4.2: connection-specific fields.
      if isForbiddenResponseField(name) or name == "te" and val != "trailers":
        return rhInvalid
  # An Extended CONNECT websocket carries :protocol plus a full
  # :scheme/:path/:authority (unlike a plain CONNECT, which omits them and
  # we do not support).
  if meth == "CONNECT" and protocol == "websocket":
    if not validPath(path, meth) or not validScheme(scheme) or
        not seenAuthority: return rhInvalid
    return rhWebSocket
  if seenProtocol: return rhInvalid            # :protocol only for a ws-connect
  if meth == "CONNECT":
    # RFC 9113 8.5: a plain (non-Extended) CONNECT carries :authority and MUST
    # omit :scheme and :path. This server does not tunnel, so a well-formed plain
    # CONNECT is unsupported; and a malformed one (carrying :scheme/:path, which
    # 8.5 forbids) must NOT be dispatched as a normal request. Reject both -- the
    # old generic check rejected the legal form and let the malformed one through
    # (#240.5).
    return rhInvalid
  if not isKnownMethod(meth): return rhInvalid  # no silent GET fallback (#240.4)
  if not validPath(path, meth) or not validScheme(scheme): return rhInvalid
  # RFC 9113 8.3.1 / RFC 9110 7.2: a request needs a target authority, from
  # :authority or a Host field.
  if not seenAuthority and not hasHost: return rhInvalid
  rhRequest
