## Channel tokens: `<scope>.<channel>.<expires>.<member>.<hmac>`.
##
## A token grants one right, to publish or to subscribe, on one channel until a
## Unix time, to one named member. The HMAC-SHA256 tag covers all of that. The
## parts are limited to characters that need no escaping, so the token can go in a
## URL: a browser can set no header on an EventSource or a WebSocket.

import std/[strutils, times]
import nimcrypto/[hmac, sha2]

type
  Scope* = enum
    Publish = "pub", Subscribe = "sub"
  Grant* = object
    scope*: Scope
    channel*, member*: string
    expires*: int64
  Verdict* = enum
    Accepted, Missing, Invalid, Expired, WrongScope, WrongChannel

const nameChars = {'a'..'z', 'A'..'Z', '0'..'9', '_', '-'}

proc validName*(s: string): bool =
  ## Channel, member and event names, and idempotency keys.
  s.len in 1..64 and s.allCharsInSet(nameChars)

proc tag(secret, body: string): string =
  toLowerAscii($hmac(sha256, secret, body))

proc equalTime(a, b: string): bool =
  if a.len != b.len: return false
  var diff = 0
  for i in 0 ..< a.len: diff = diff or (ord(a[i]) xor ord(b[i]))
  diff == 0

proc issue*(secret: string, g: Grant): string =
  doAssert g.channel.validName and g.member.validName
  let body = $g.scope & "." & g.channel & "." & $g.expires & "." & g.member
  body & "." & tag(secret, body)

proc check*(secret, token: string, scope: Scope, channel: string,
            now = getTime().toUnix): tuple[verdict: Verdict, grant: Grant] =
  if token.len == 0: return (Missing, Grant())
  if token.len > 256: return (Invalid, Grant())
  let cut = token.rfind('.')
  if cut < 0 or not equalTime(token[cut + 1 .. ^1], tag(secret, token[0 ..< cut])):
    return (Invalid, Grant())
  # Only what `issue` signed gets this far.
  let parts = token.split('.')
  if parts.len != 5: return (Invalid, Grant())
  try:
    result.grant = Grant(scope: parseEnum[Scope](parts[0]), channel: parts[1],
                         expires: parseBiggestInt(parts[2]), member: parts[3])
  except ValueError: return (Invalid, Grant())
  result.verdict =
    if result.grant.expires <= now: Expired
    elif result.grant.scope != scope: WrongScope
    elif result.grant.channel != channel: WrongChannel
    else: Accepted
