## The two credentials: a publish key per stream, and signed playback tokens.

import std/[base64, strutils, sysrand, times]
import nimcrypto/[hmac, sha2]

proc randomHex*(bytes: int): string =
  for b in urandom(bytes): result.add toHex(b).toLowerAscii

func sameSecret*(a, b: string): bool =
  ## Compares in a time that depends on the lengths only.
  if a.len != b.len: return false
  var diff = 0'u8
  for i in 0 ..< a.len: diff = diff or (uint8(a[i]) xor uint8(b[i]))
  diff == 0

proc signature(secret, stream, expiry: string): string =
  encode(sha256.hmac(secret, stream & "\n" & expiry).data, safe = true).strip(
    leading = false, chars = {'='})

proc playToken*(secret, stream: string, seconds: int): string =
  ## Good for `stream` alone, for `seconds`: "<expiry>.<signature>".
  let expiry = $(getTime().toUnix + seconds)
  expiry & "." & signature(secret, stream, expiry)

proc mayPlay*(secret, stream, token: string): bool =
  let dot = token.find('.')
  if dot notin 1 .. 15 or not token[0 ..< dot].allCharsInSet(Digits): return false
  let expiry = token[0 ..< dot]
  sameSecret(token[dot + 1 .. ^1], signature(secret, stream, expiry)) and
    getTime().toUnix < parseBiggestInt(expiry)
