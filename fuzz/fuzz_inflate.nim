## Fuzz target: the bounded decoders of request bodies, gzip, brotli and zstd.
##
## The first byte picks the decoder, the limit, and whether the rest is a compressed body or
## the plain text of one. No output is over the limit, and compressed text comes back.
import vortex/[gzip, brotli, zstd, compresscodec]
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
      if r.data.len > 1:
        let less = decode(data, r.data.len - 1)
        doAssert not less.ok and less.tooLarge, "a body over the limit was let through"
      doAssert decode(data, max(1, r.data.len)) == r, "a body at the limit was refused"
  else:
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
