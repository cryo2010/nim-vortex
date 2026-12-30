## Keys that std/hashes gives one and the same hash, which is what somebody would send
## to make a hash table slow (#522). For a string of 32 bytes it sums up two halves
## that can be solved for: pick two of the four words, work out the others.

import std/[hashes, random]

proc collidingKeys*(n: int): seq[string] =
  ## `n` keys of 32 bytes that need no escape in a JSON string.
  const
    k1 = 0xb492b66fbe98f273'u64
    k2 = 0x9ae16a3b2f90404f'u64
    mul = k2 + 64
  proc rotR(v: uint64, bits: int): uint64 = (v shr bits) or (v shl (64 - bits))
  proc inverse(v: uint64): uint64 =
    result = v
    for i in 0 ..< 6: result *= 2'u64 - v * result
  proc plain(word: uint64): bool =
    for i in 0 .. 7:
      let c = char((word shr (8 * i)) and 255)
      if c < ' ' or c in {'"', '\\'}: return false
    true
  let (byK1, byK2) = (inverse(k1), inverse(k2))
  var rng = initRand(1)
  while result.len < n:
    let (second, fourth) = (rng.next(), rng.next())
    if not (second.plain and fourth.plain): continue
    let c = fourth * mul
    let a = 1234567'u64 - rotR(second + k2, 18) - c
    let d = 7654321'u64 - rotR(a + second, 43) - rotR(c, 30)
    let words = [a * byK1, second, d * byK2, fourth]
    if not (words[0].plain and words[2].plain): continue
    var key = newString(32)
    copyMem(addr key[0], unsafeAddr words[0], 32)
    doAssert result.len == 0 or hash(key) == hash(result[0])
    result.add key
