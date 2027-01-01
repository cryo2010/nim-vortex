## Fuzz target: permessage-deflate (RFC 7692).
##
## The input is a series of messages, each behind two bytes with its length. They are
## inflated by one inflator, as on a connection with context takeover. What comes out is
## within the limit, and a message that vortex compresses comes back as it was.
import vortex/websocket/deflate
include ./fuzzlib

fuzzMain:
  var cur = Cursor(data: input)
  let options = cur.nextByte
  let noTakeover = (options and 1) != 0
  let maxOut = [0, 100, 5000, 1 shl 20][(options shr 1) and 3]
  var hostile = initInflator(noTakeover)
  var back = initInflator(noTakeover)
  var packer = initDeflator(8 + (options shr 3) and 7, noTakeover)
  doAssert hostile.inited and back.inited and packer.inited
  var broken = false
  while not cur.done:
    let n = cur.nextByte shl 8 or cur.nextByte
    let data = cur.nextBytes(n)
    if not broken:
      let (status, text) = hostile.decompress(data, maxOut)
      doAssert text.len <= maxOut, "over the limit"
      doAssert status == dsOk or text.len == 0
      broken = status != dsOk                    # the connection ends with it
    if data.len > 0:
      let (status, text) = back.decompress(packer.compress(data), data.len)
      doAssert status == dsOk and text == data, "a message came back changed"
  hostile.close()
  back.close()
  packer.close()
