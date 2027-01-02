## Fuzz target: permessage-deflate (RFC 7692).
##
## The input is a series of messages, each behind two bytes with its length. They are
## inflated by one inflator, as on a connection with context takeover. What comes out is
## within the limit, and a message that vortex compresses comes back as it was.
from std/strutils import repeat
import vortex/websocket/deflate
include ./fuzzlib

fuzzMain:
  var cur = Cursor(data: input)
  let options = cur.nextByte
  let noTakeover = (options and 1) != 0
  let maxOut = [0, 100, 5000, 1 shl 20][(options shr 1) and 3]
  var hostile = initInflator(noTakeover)
  var back = initInflator(noTakeover)
  var packer = initDeflator(8 + ((options shr 3) and 7), noTakeover)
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
  # Blocks as other encoders make them, final ones too (RFC 7692 7.2.3). Each says "Hello".
  const
    hello = "\xF2\x48\xCD\xC9\xC9\x07\0"
    final = "\xF3\x48\xCD\xC9\xC9\x07\0"
    again = "\xF2\0\x11\0\0"                  # what the message before has said
    inTwo = "\xF2\x48\x05\0\0\0\xFF\xFF\xCA\xC9\xC9\x07\0"
  var others = initInflator(noTakeover)
  var first = true
  for ch in input.substr(0, 40):
    let (wire, times) = case ord(ch) mod 8
      of 0: (hello, 1)
      of 1: (final & "\0", 1)
      of 2: (final, 1)                             # without its last octet
      of 3: (final & hello, 2)
      of 4: (final & final & inTwo, 3)
      of 5: (inTwo, 1)
      of 6: (final & again, 2)
      else: (if first or noTakeover: (hello, 1) else: (again, 1))
    first = false
    let (status, text) = others.decompress(wire, 100)
    doAssert status == dsOk and text == repeat("Hello", times), "not Hello: " & text
  others.close()
  hostile.close()
  back.close()
  packer.close()
