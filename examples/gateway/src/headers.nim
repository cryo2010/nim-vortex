## What the gateway changes in a request and a response. Pure functions; the README
## lists the rules.

import std/[net, strutils]

type Fields* = seq[(string, string)]

const
  hopByHop = ["connection", "keep-alive", "proxy-connection", "proxy-authenticate",
              "proxy-authorization", "te", "transfer-encoding", "upgrade", "http2-settings"]
    ## RFC 9110 7.6.1: about one connection, not about the message.
  replaced = ["forwarded", "x-real-ip", "via", "host", "content-length", "expect"]
    ## The gateway, or its HTTP client, writes its own.
  identity = "x-client-cert-"
    ## Prefix of what the gateway asserts about the client's certificate.

func eq(a, b: string): bool = cmpIgnoreCase(a, b) == 0

func hasPrefix(name, prefix: string): bool =
  name.len >= prefix.len and eq(name[0 ..< prefix.len], prefix)

func get*(fields: Fields, name: string): string =
  for (n, v) in fields:
    if eq(n, name): return v

iterator tokens(fields: Fields, name: string): string =
  for (n, v) in fields:
    if eq(n, name):
      for t in v.split(','):
        let token = t.strip
        if token.len > 0: yield token

func nominated(fields: Fields): seq[string] =
  ## The fields that `Connection` declares to be hop-by-hop.
  for t in fields.tokens("connection"): result.add t

func oneOf(name: string, list: openArray[string]): bool =
  for x in list:
    if eq(name, x): return true

func looped*(fields: Fields, pseudonym: string): bool =
  ## This gateway already handled the request: its name is in `Via`.
  for hop in fields.tokens("via"):
    let words = hop.splitWhitespace
    if words.len >= 2 and eq(words[1], pseudonym): return true

func quoted(s: string): string =
  result = "\""
  for c in s:
    if c in {'"', '\\'}: result.add '\\'
    result.add c
  result.add '"'

func forwardedFor(ip: string): string =
  ## RFC 7239 6: an IPv6 address is bracketed and quoted.
  if ':' in ip: "\"[" & ip & "]\"" else: ip

func reserved(name: string): bool =
  ## Only the gateway may say this. An origin that hands fields to CGI sees `_` and `-`
  ## as the same.
  let n = if '_' in name: name.replace('_', '-') else: name
  n.oneOf(replaced) or n.hasPrefix("x-forwarded-") or n.hasPrefix(identity)

func printable(s: string): string =
  for c in s: result.add (if c in {' ' .. '~'}: c else: '?')

type Client* = object
  ## What the gateway knows first hand, as opposed to what the client says.
  ip*, host*: string
  version*: int              ## 1, 2 or 3
  subject*, fingerprint*: string   ## of its verified certificate; "" without one

func via(fields: Fields, version: int, pseudonym: string): string =
  for hop in fields.tokens("via"): result.add hop & ", "
  result.add (if version == 1: "1.1" else: $version) & " " & pseudonym

func requestFields*(fields: Fields, client: Client, pseudonym: string,
                    websocket = false): Fields =
  ## The fields to send to the origin. Nothing the client says about forwarding or
  ## about its own identity gets through.
  let extra = fields.nominated
  var trailersWanted = false
  var cookies = ""                    # HTTP/2 splits the field, HTTP/1.1 may not
  for t in fields.tokens("te"):
    if eq(t, "trailers"): trailersWanted = true
  for (n, v) in fields:
    if n.oneOf(hopByHop) or n.oneOf(extra) or n.reserved: continue
    if websocket and n.hasPrefix("sec-websocket-") and
        not eq(n, "sec-websocket-protocol"): continue        # negotiated per hop
    if eq(n, "cookie"):
      if cookies.len > 0: cookies.add "; "
      cookies.add v
    else: result.add (n, v)
  if cookies.len > 0: result.add ("cookie", cookies)
  if trailersWanted: result.add ("te", "trailers")
  result.add ("x-forwarded-for", client.ip)
  result.add ("x-forwarded-host", client.host)
  result.add ("x-forwarded-proto", "https")
  result.add ("forwarded", "for=" & forwardedFor(client.ip) & ";host=" &
              quoted(client.host) & ";proto=https")
  result.add ("via", via(fields, client.version, pseudonym))
  if client.fingerprint.len > 0:
    result.add ("x-client-cert-subject", client.subject.printable)
    result.add ("x-client-cert-fingerprint", client.fingerprint)

func tooLarge*(fields: Fields, target: string, limit: int): bool =
  ## More than the origin would take, going by the size that HTTP/2 gives a list of
  ## fields (RFC 9113 6.5.2). An origin may answer that by closing the connection, which
  ## others share. The fixed parts are for what the HTTP client adds.
  var size = target.len + 256
  for (n, v) in fields: size += n.len + v.len + 32
  size > limit or fields.len > 90

func wellFormed(name, value: string): bool =
  name.len > 0 and name.allCharsInSet(Letters + Digits + {'!', '#' .. '\'', '*', '+',
    '-', '.', '^', '_', '`', '|', '~'}) and
    not value.contains({'\0' .. '\x08', '\x0a' .. '\x1f', '\x7f'})

func responseFields*(fields: Fields, pseudonym: string, version = 1): Fields =
  ## The fields to send to the client. The length goes to `sendHead` instead, and
  ## `Alt-Svc` is about the origin's own ports. A malformed field stays behind, or an
  ## HTTP/2 client would refuse the whole response.
  let extra = fields.nominated
  for (n, v) in fields:
    if n.oneOf(hopByHop) or n.oneOf(extra) or n.oneOf(["content-length", "alt-svc", "via"]) or
        not wellFormed(n, v): continue
    result.add (n, v)
  result.add ("via", via(fields, version, pseudonym))

func trailerFields*(fields: Fields): Fields =
  ## Trailers, either way: not what frames, routes or authorises a message
  ## (RFC 9110 6.5.1), nor what would pass for a statement of the gateway.
  for (n, v) in fields:
    if n.oneOf(hopByHop) or n.reserved or not wellFormed(n, v) or
        n.oneOf(["trailer", "content-encoding", "content-type", "content-range",
          "authorization", "cookie", "set-cookie"]): continue
    result.add (n, v)

func declaredLength*(fields: Fields): int =
  ## The response's `Content-Length`, -1 without a usable one.
  result = -1
  let v = fields.get("content-length")
  if v.len in 1 .. 18 and v.allCharsInSet(Digits): result = parseInt(v)

func bareHost*(authority: string): string =
  ## Lowercase and without the port or the final dot of a full name, to match routes by.
  result = authority.toLowerAscii
  let close = result.rfind(']')
  let colon = result.rfind(':')
  if colon > close: result.setLen(colon)
  if result.len > 1 and result[^1] == '.': result.setLen(result.len - 1)

func pathOf*(target: string): string =
  let q = target.find('?')
  if q < 0: target else: target[0 ..< q]

func unescaped(path: string, only: set[char]): string =
  ## `path` with the escapes of these characters undone.
  var i = 0
  while i < path.len:
    if path[i] == '%' and i + 2 < path.len and path[i+1] in HexDigits and path[i+2] in HexDigits:
      let c = char(fromHex[int](path[i+1 .. i+2]))
      if c in only:
        result.add c
        i += 3
        continue
    result.add path[i]
    inc i

func routePath*(target: string): string =
  ## The path to match prefixes with: `/%61dmin` and `//admin` must not get around the
  ## route for what the origin may take them for. The origin gets the target as it came.
  for c in target.pathOf.unescaped(Letters + Digits + {'-', '.', '_', '~', '/'}):
    if c != '/' or result.len == 0 or result[^1] != '/': result.add c

func validTarget*(target: string): bool =
  ## Origin form, without what routing here and routing at the origin could read
  ## differently: dot segments (escaped, between escaped slashes and with parameters
  ## too), whitespace, `#` and backslashes.
  if not target.startsWith("/"): return false
  for c in target:
    if c <= ' ' or c == '\x7f' or c == '#': return false
  if '\\' in target.pathOf: return false
  for segment in target.pathOf.unescaped({'.', '/', '\\'}).split({'/', '\\'}):
    if segment.split(';')[0] in [".", ".."]: return false
  true

func clientKey*(address: string): string =
  ## What a rate limit is counted by: the address, of IPv6 the first 64 bits. A client
  ## has all of such a network to itself, and could change its address for every request.
  if ':' notin address: return address
  try:
    for i, b in parseIpAddress(address).address_v6:
      if i < 8: result.add b.toHex
  except ValueError: result = address
