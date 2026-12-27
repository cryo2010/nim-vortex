## Repository names, tags and digests: the only client input that ever becomes
## part of a file path, so everything here accepts exactly what the OCI
## distribution spec allows and nothing else. Also the resumable content hash.

import std/[strutils, base64]
import pkg/nimcrypto/sha2

type
  HashAlg* = enum
    sha256Alg = "sha256", sha512Alg = "sha512"

  Digest* = object
    ## `alg:hex`, already validated.
    alg*: HashAlg
    hex*: string

  HashState* = object
    ## A SHA-2 computation in progress as plain data, so that it can cross to a
    ## worker thread and be stored with an upload session. nimcrypto's own
    ## context holds a function pointer and can do neither.
    alg*: HashAlg
    length: uint64
    words: array[8, uint64]
    pending: array[128, byte]      ## the unfinished block

const
  maxNameLen* = 255
  maxTagLen* = 128

# --- names -------------------------------------------------------------------

proc validComponent(s: string): bool =
  ## `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`
  const alnum = {'a'..'z', '0'..'9'}
  if s.len == 0 or s[0] notin alnum or s[^1] notin alnum: return false
  var i = 0
  while i < s.len:
    if s[i] in alnum:
      inc i
      continue
    let sep = s[i]
    let start = i
    while i < s.len and s[i] == sep: inc i
    let allowed = case sep
      of '.': 1
      of '_': 2
      of '-': high(int)
      else: 0
    if i - start > allowed or s[i] notin alnum: return false
  true

proc validName*(s: string): bool =
  if s.len notin 1 .. maxNameLen: return false
  for part in s.split('/'):
    if not part.validComponent: return false
  true

proc validTag*(s: string): bool =
  const word = {'a'..'z', 'A'..'Z', '0'..'9', '_'}
  if s.len notin 1 .. maxTagLen or s[0] notin word: return false
  for c in s:
    if c notin word + {'.', '-'}: return false
  true

# --- digests -----------------------------------------------------------------

proc `$`*(d: Digest): string = $d.alg & ":" & d.hex

proc parseDigest*(s: string, digest: var Digest): bool =
  ## False for anything but a well-formed sha256 or sha512 digest.
  for alg in HashAlg:
    let prefix = $alg & ":"
    if not s.startsWith(prefix): continue
    let hex = s.substr(prefix.len)
    if hex.len != (if alg == sha256Alg: 64 else: 128): return false
    for c in hex:
      if c notin {'0'..'9', 'a'..'f'}: return false
    digest = Digest(alg: alg, hex: hex)
    return true
  false

proc parseAlg*(s: string, alg: var HashAlg): bool =
  for a in HashAlg:
    if $a == s:
      alg = a
      return true
  false

# --- hashing -----------------------------------------------------------------

template withContext(h: HashState, ctx, body: untyped) =
  ## Run `body` with `ctx` set up as the nimcrypto context `h` stands for.
  template load(Context: typedesc) =
    var ctx {.inject, noinit.}: Context
    ctx.init()
    for i in 0 .. 7: ctx.state[i] = typeof(ctx.state[i])(h.words[i])
    ctx.length = h.length
    ctx.reminder = int(h.length mod uint64(ctx.sizeBlock))
    for i in 0 ..< ctx.reminder: ctx.buffer[i] = h.pending[i]
    body
  case h.alg
  of sha256Alg: load(sha256)
  of sha512Alg: load(sha512)

proc save(h: var HashState, ctx: sha256 | sha512) =
  for i in 0 .. 7: h.words[i] = uint64(ctx.state[i])
  h.length = ctx.length
  for i in 0 ..< ctx.reminder: h.pending[i] = ctx.buffer[i]

proc initHash*(alg: HashAlg): HashState =
  result.alg = alg
  case alg
  of sha256Alg:
    var ctx: sha256
    ctx.init()
    result.save(ctx)
  of sha512Alg:
    var ctx: sha512
    ctx.init()
    result.save(ctx)

proc update*(h: var HashState, data: openArray[char]) =
  if data.len == 0: return
  h.withContext(ctx):
    ctx.update(data)
    h.save(ctx)

proc digest*(h: HashState): Digest =
  h.withContext(ctx):
    result = Digest(alg: h.alg, hex: toLowerAscii($ctx.finish()))

proc digestOf*(data: openArray[char], alg = sha256Alg): Digest =
  var h = initHash(alg)
  h.update(data)
  h.digest

proc serialize*(h: HashState): string =
  ## Text form for the session file: algorithm, length, words, pending block.
  var pending = newString(h.pending.len)
  for i, b in h.pending: pending[i] = char(b)
  result = $h.alg & " " & $h.length
  for w in h.words: result.add " " & toHex(w)
  result.add " " & encode(pending)

proc deserializeHash*(s: string): HashState =
  ## Raises ValueError on anything `serialize` did not write.
  let parts = s.split(' ')
  if parts.len != 11 or not parseAlg(parts[0], result.alg):
    raise newException(ValueError, "bad hash state")
  result.length = parseBiggestUInt(parts[1])
  for i in 0 .. 7: result.words[i] = fromHex[uint64](parts[2 + i])
  let pending = decode(parts[10])
  if pending.len != result.pending.len:
    raise newException(ValueError, "bad hash state")
  for i, c in pending: result.pending[i] = byte(c)
