## Fuzz target: the bounded decoders of request bodies, gzip, brotli and zstd.
##
## The first byte picks the decoder, the limit, and whether the rest is a compressed body or
## the plain text of one. No output is over the limit, and compressed text comes back.
from std/strutils import repeat
import vortex/[gzip, brotli, zstd, compresscodec, boundedinflate]
include ./fuzzlib

fuzzMain:
  if input.len < 1: return
  let options = ord(input[0])
  let data = input.substr(1)
  let maxOut = [1, 1000, 65536, 1 shl 20][(options shr 2) and 3]
  template decode(what: string, limit: int): DecodeResult =
    (case options and 3
     of 0, 3: gunzip(what, limit)
     of 1: brotliDecode(what, limit)
     else: zstdDecode(what, limit))
  if (options and 16) == 0:
    let r = decode(data, maxOut)
    doAssert r.data.len <= maxOut, "over the limit"
    doAssert r.ok or r.data.len == 0
    doAssert not (r.ok and r.tooLarge)
    if r.ok:                                     # a tighter limit has to hold as well
      # It allows fewer parts too (`maxParts`). The smallest part has 8 bytes, so that only
      # a long body can be refused for that.
      template tooManyParts(r: DecodeResult): bool =
        data.len > 8 * maxParts(1) and not r.ok and not r.tooLarge
      if r.data.len > 1:
        let less = decode(data, r.data.len - 1)
        doAssert not less.ok and (less.tooLarge or less.tooManyParts),
          "a body over the limit was let through"
      let same = decode(data, max(1, r.data.len))
      doAssert same == r or same.tooManyParts, "a body at the limit was refused"
  elif data.len == 1 and (options and 3) != 1:
    # As many parts as there may be, or one or two more. brotli has none.
    let parts = maxParts(maxOut) + ord(data[0]) mod 3
    let part = if (options and 3) == 2: (if (options and 32) == 0: zstd("")
                                         else: "\x50\x2A\x4D\x18\0\0\0\0")   # one to skip
               else: gzip("")
    let r = decode(part.repeat(parts), maxOut)
    doAssert r.ok == (parts == maxParts(maxOut)) and not r.tooLarge and r.data == "",
      "the limit of the parts is elsewhere"
  else:
    var data = data
    if (options and 64) != 0:                    # more than the encoders put out at once
      var x = uint32(data.len) * 2654435761'u32 or 1
      for _ in 0 ..< 20_000:
        x = x xor (x shl 13)
        x = x xor (x shr 17)
        x = x xor (x shl 5)
        data.add char(x and 255)
    var packed: string
    if (options and 32) == 0:
      packed = (case options and 3
                of 0, 3: gzip(data)
                of 1: brotli(data)
                else: zstd(data))
    else:
      let s = (case options and 3
               of 0, 3: CompressStream(newGzipStream())
               of 1: CompressStream(newBrotliStream())
               else: CompressStream(newZstdStream()))
      for piece in data.slices(splitSeed(data)): packed.add s.compress(piece, false)
      packed.add s.compress("", true)
    let r = decode(packed, max(1, data.len))
    doAssert r.ok and r.data == data, "a body came back changed"
