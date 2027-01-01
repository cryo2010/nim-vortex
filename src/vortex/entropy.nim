## Random bytes that nobody can guess, and a hash made with them.

import std/[bitops, hashes]

when defined(vortexFuzz):
  # See clock.nim.
  {.warning: "-d:vortexFuzz is for fuzzing only: nothing in this program is random".}
  proc urandom*(size: Natural): seq[byte] =
    result = newSeq[byte](size)
    for i in 0 ..< size: result[i] = byte(i * 37 + 1)
elif defined(macosx):
  # std/sysrand links Security.framework, and with it Apple's own libssl gets
  # loaded into every program that uses vortex.
  import std/oserrors
  proc getentropy(buf: pointer, len: csize_t): cint
    {.importc, header: "<sys/random.h>".}
  proc urandom*(size: Natural): seq[byte] =
    result = newSeq[byte](size)
    if size > 0 and getentropy(addr result[0], csize_t(size)) != 0:
      raiseOSError(osLastError())
else:
  import std/sysrand
  export urandom

proc newSecret(): array[2, uint64] =
  let bytes = urandom(sizeof(result))
  copyMem(addr result[0], unsafeAddr bytes[0], sizeof(result))

let secret = newSecret()                # one for the process, never changed

proc secretHash*(s: string): Hash =
  ## SipHash-1-3 of `s` under a secret of this process, for tables whose keys a client
  ## picks. The hash of std/hashes is the same everywhere, so that keys which all hash
  ## alike can be worked out in advance; to seed it does not help, as the keys that
  ## collide do so under every seed (#522).
  var v0 = secret[0] xor 0x736f6d6570736575'u64
  var v1 = secret[1] xor 0x646f72616e646f6d'u64
  var v2 = secret[0] xor 0x6c7967656e657261'u64
  var v3 = secret[1] xor 0x7465646279746573'u64
  template round() =
    v0 += v1; v1 = rotateLeftBits(v1, 13); v1 = v1 xor v0; v0 = rotateLeftBits(v0, 32)
    v2 += v3; v3 = rotateLeftBits(v3, 16); v3 = v3 xor v2
    v0 += v3; v3 = rotateLeftBits(v3, 21); v3 = v3 xor v0
    v2 += v1; v1 = rotateLeftBits(v1, 17); v1 = v1 xor v2; v2 = rotateLeftBits(v2, 32)
  template take(word: uint64) =
    v3 = v3 xor word
    round()
    v0 = v0 xor word
  var at = 0
  while at + 8 <= s.len:
    var word: uint64
    copyMem(addr word, unsafeAddr s[at], 8)
    take word
    at += 8
  var last = uint64(s.len and 255) shl 56
  for i in at ..< s.len: last = last or uint64(ord(s[i])) shl (8 * (i - at))
  take last
  v2 = v2 xor 0xff
  round(); round(); round()
  cast[Hash](v0 xor v1 xor v2 xor v3)
