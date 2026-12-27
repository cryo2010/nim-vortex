## Test bodies that need no storage: the content is a function of the position, so
## that a chunk which is lost, repeated or moved changes the digest.

import std/strutils
import pkg/nimcrypto/sha2

const chunkSize* = 64 * 1024

proc noise(): string =
  var x = 2463534242'u32
  result = newString(chunkSize)
  for c in result.mitems:
    x = x xor (x shl 13)
    x = x xor (x shr 17)
    x = x xor (x shl 5)
    c = char(x and 0xff)

let noiseText = noise()

proc pattern*(at, size: int): string =
  ## The `size` bytes at `at`, a multiple of chunkSize; at most one chunk.
  doAssert at mod chunkSize == 0 and size <= chunkSize
  result = newString(size)
  {.cast(gcsafe).}:                         # written once, before any thread
    if size > 0: copyMem(addr result[0], unsafeAddr noiseText[0], size)
  let index = at div chunkSize
  for i in 0 ..< min(8, size): result[i] = char((index shr (8 * i)) and 0xff)

type Digest* = object
  ctx: sha256

proc newDigest*(): Digest = result.ctx.init()

proc update*(d: var Digest, data: string) =
  if data.len > 0: d.ctx.update(data.toOpenArrayByte(0, data.high))

proc finish*(d: var Digest): string = ($d.ctx.finish()).toLowerAscii

proc patternDigest*(total: int): string =
  var d = newDigest()
  var at = 0
  while at < total:
    d.update pattern(at, min(chunkSize, total - at))
    at += chunkSize
  d.finish
