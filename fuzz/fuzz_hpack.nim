## Fuzz target: the HPACK decoder.
##
## The input is a series of header blocks, each behind two bytes with its length, that one
## decoder reads, as on a connection, so that its dynamic table carries over. Each block
## decodes or raises HpackError, the table and the list stay within their limits, and what
## was decoded survives vortex's own encoder.
import std/[deques, importutils]
import vortex/http2/hpack
include ./fuzzlib

privateAccess(HpackDecoder)

proc check(d: HpackDecoder) =
  var size = 0
  for e in d.entries:
    privateAccess(typeof(e))
    size += e.name.len + e.value.len + 32
  doAssert size == d.size, "the table's size is wrong"
  doAssert d.size <= d.maxSize and d.maxSize <= d.settingsMax, "the table is too large"

fuzzMain:
  var cur = Cursor(data: input)
  const maxDecoded = 2000
  var d = initHpackDecoder(settingsMax = cur.pick([0, 64, 200, 4096]), maxDecoded = maxDecoded)
  while not cur.done:
    let n = cur.nextByte shl 8 or cur.nextByte
    let data = cur.nextBytes(n)
    var headers: seq[(string, string)]
    var fits = false
    try: fits = d.decodeHeaderBlock(data, 0, data.len, headers)
    except HpackError: break                     # the connection ends with it
    d.check()
    var size = 0
    for (name, value) in headers: size += name.len + value.len + 32
    doAssert size <= maxDecoded, "more was decoded than allowed"
    doAssert fits == (d.listSize <= maxDecoded)
    var wire = ""
    for (name, value) in headers: wire.encodeHeader(name, value)
    var again: seq[(string, string)]
    var fresh = initHpackDecoder(maxDecoded = maxDecoded)
    doAssert fresh.decodeHeaderBlock(wire, 0, wire.len, again)
    doAssert again == headers, "encoded differently"
