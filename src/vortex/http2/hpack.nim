## HPACK (RFC 7541). Decoder is complete: static + dynamic tables and
## Huffman-coded strings (clients Huffman-encode by default). The encoder
## uses only the static table and raw literals: spec-legal, interoperable,
## and keeps response serialization allocation-light; dynamic-table
## encoding is a post-1.0 optimization.

import std/deques
import ./hpack_tables

type
  HpackError* = object of CatchableError

  DynEntry = object
    name, value: string

  HpackDecoder* = object
    entries: Deque[DynEntry]  ## newest first; bounded by maxSize/32
    size: int                 ## RFC size: sum(name+value+32)
    maxSize*: int             ## current limit (after size-update instr.)
    settingsMax*: int         ## cap we advertised via SETTINGS
    maxDecoded*: int          ## cap on total decoded field-list size (bomb guard)
    listSize*: int            ## that size, for the last block (RFC 9113 6.5.2)

proc initHpackDecoder*(settingsMax = 4096, maxDecoded = 64 * 1024): HpackDecoder =
  HpackDecoder(maxSize: settingsMax, settingsMax: settingsMax,
               maxDecoded: maxDecoded)

# --- Huffman decode tree, built at compile time --------------------------

type HuffNode = object
  sym: int16                  ## -1 for internal nodes
  zero, one: int16            ## child indices, -1 absent

const huffTree = block:
  var nodes = @[HuffNode(sym: -1, zero: -1, one: -1)]
  for sym in 0 .. 256:
    let (code, bits) = huffmanCodes[sym]
    var cur = 0
    for i in countdown(int(bits) - 1, 0):
      let bit = (code shr i) and 1
      var next = if bit == 0: int(nodes[cur].zero) else: int(nodes[cur].one)
      if next < 0:
        nodes.add HuffNode(sym: -1, zero: -1, one: -1)
        next = nodes.len - 1
        if bit == 0: nodes[cur].zero = int16(next)
        else: nodes[cur].one = int16(next)
      cur = next
    nodes[cur].sym = int16(sym)
  nodes

proc huffmanDecode(input: openArray[char], start, len: int,
                   output: var string) =
  var node = 0
  var padOnes = true          # unfinished path must be all 1s (EOS prefix)
  var depth = 0
  for i in start ..< start + len:
    let b = uint8(input[i])
    for bitPos in countdown(7, 0):
      let bit = (b shr bitPos) and 1
      node = if bit == 0: int(huffTree[node].zero) else: int(huffTree[node].one)
      if node < 0:
        raise newException(HpackError, "invalid huffman code")
      if bit == 0: padOnes = false
      inc depth
      if huffTree[node].sym >= 0:
        if huffTree[node].sym == 256:
          raise newException(HpackError, "EOS in huffman string")
        output.add char(huffTree[node].sym)
        node = 0
        padOnes = true
        depth = 0
  if depth > 7 or not padOnes:
    raise newException(HpackError, "bad huffman padding")

# --- primitive decoders ---------------------------------------------------

proc decodeInt*(buf: openArray[char], pos: var int, endPos: int,
                prefixBits: int): int =
  if pos >= endPos:
    raise newException(HpackError, "truncated integer")
  let mask = (1 shl prefixBits) - 1
  result = int(uint8(buf[pos])) and mask
  inc pos
  if result < mask:
    return
  var shift = 0
  while true:
    if pos >= endPos:
      raise newException(HpackError, "truncated integer")
    if shift > 28:
      raise newException(HpackError, "integer overflow")
    let b = uint8(buf[pos])
    inc pos
    result += (int(b) and 0x7f) shl shift
    if result < 0 or result > 1 shl 24:
      raise newException(HpackError, "integer too large")
    if (b and 0x80) == 0:
      break
    shift += 7

proc decodeStr*(buf: openArray[char], pos: var int, endPos: int,
                prefixBits: int, output: var string) =
  ## Length-prefixed string with the Huffman bit just above the length
  ## prefix. HPACK always uses prefixBits=7; QPACK varies (shared here).
  if pos >= endPos:
    raise newException(HpackError, "truncated string")
  let huffman = (uint8(buf[pos]) and uint8(1 shl prefixBits)) != 0
  let len = decodeInt(buf, pos, endPos, prefixBits)
  if pos + len > endPos:
    raise newException(HpackError, "truncated string data")
  if huffman:
    huffmanDecode(buf, pos, len, output)
  elif len > 0:
    # Literal (non-Huffman) octets: bulk-copy instead of appending byte-by-byte.
    let old = output.len
    output.setLen(old + len)
    copyMem(addr output[old], unsafeAddr buf[pos], len)
  pos += len

proc decodeString(buf: openArray[char], pos: var int, endPos: int,
                  output: var string) =
  decodeStr(buf, pos, endPos, 7, output)

# --- dynamic table --------------------------------------------------------

proc evict(d: var HpackDecoder) =
  while d.size > d.maxSize and d.entries.len > 0:
    let last = d.entries.popLast()
    d.size -= last.name.len + last.value.len + 32

proc addEntry(d: var HpackDecoder, name, value: string) =
  let esz = name.len + value.len + 32
  d.size += esz
  d.entries.addFirst DynEntry(name: name, value: value)
  d.evict()

proc lookup(d: HpackDecoder, idx: int): (string, string) =
  if idx >= 1 and idx <= 61:
    (hpackStaticTable[idx][0], hpackStaticTable[idx][1])
  elif idx >= 62 and idx - 62 < d.entries.len:
    (d.entries[idx - 62].name, d.entries[idx - 62].value)
  else:
    raise newException(HpackError, "invalid table index " & $idx)

# --- header block decoding ------------------------------------------------

proc decodeHeaderBlock*(d: var HpackDecoder, buf: openArray[char],
                        start, endPos: int,
                        headers: var seq[(string, string)]): bool {.discardable.} =
  ## Decode a complete header block (caller assembles CONTINUATIONs first). False
  ## if its fields are larger than maxDecoded together: those past it are left out,
  ## but the block is read to its end, so that the dynamic table stays in step with
  ## the client's and only this request has to be refused (#466). At four times
  ## maxDecoded it raises instead, or a few bytes could cost a lot of work.
  var pos = start
  var seenHeader = false
  var decoded = 0                # accumulated field-list size (bomb guard)
  result = true
  template keep(n, v: string) =
    decoded += n.len + v.len + 32
    if d.maxDecoded <= 0 or decoded <= d.maxDecoded: headers.add (n, v)
    elif decoded div 4 > d.maxDecoded:
      raise newException(HpackError, "decoded header list too large")
    else: result = false
  while pos < endPos:
    let b = uint8(buf[pos])
    if (b and 0x80) != 0:
      # Indexed header field.
      let idx = decodeInt(buf, pos, endPos, 7)
      if idx == 0: raise newException(HpackError, "index 0")
      let (n, v) = d.lookup(idx)
      keep(n, v)
      seenHeader = true
    elif (b and 0xc0) == 0x40:
      # Literal with incremental indexing.
      let nameIdx = decodeInt(buf, pos, endPos, 6)
      var name, value: string
      if nameIdx == 0:
        decodeString(buf, pos, endPos, name)
      else:
        name = d.lookup(nameIdx)[0]
      decodeString(buf, pos, endPos, value)
      d.addEntry(name, value)      # first, so that `keep` need not copy (#478)
      keep(name, value)
      seenHeader = true
    elif (b and 0xe0) == 0x20:
      # Dynamic table size update; must precede header fields.
      if seenHeader:
        raise newException(HpackError, "size update after header field")
      let newMax = decodeInt(buf, pos, endPos, 5)
      if newMax > d.settingsMax:
        raise newException(HpackError, "table size above SETTINGS limit")
      d.maxSize = newMax
      d.evict()
    else:
      # Literal without indexing (0000) or never-indexed (0001).
      let nameIdx = decodeInt(buf, pos, endPos, 4)
      var name, value: string
      if nameIdx == 0:
        decodeString(buf, pos, endPos, name)
      else:
        name = d.lookup(nameIdx)[0]
      decodeString(buf, pos, endPos, value)
      keep(name, value)
      seenHeader = true
  d.listSize = decoded

# --- encoding (static table + raw literals only) --------------------------

proc encodeInt*(buf: var string, value, prefixBits: int, firstByte: uint8) =
  let mask = (1 shl prefixBits) - 1
  if value < mask:
    buf.add char(firstByte or uint8(value))
  else:
    buf.add char(firstByte or uint8(mask))
    var v = value - mask
    while v >= 128:
      buf.add char(uint8(v and 0x7f) or 0x80)
      v = v shr 7
    buf.add char(uint8(v))

proc encodeRawString(buf: var string, s: string) =
  encodeInt(buf, s.len, 7, 0x00)      # H=0: raw
  buf.add s

proc staticIndexOf(name: string): int =
  ## First static entry with this (lowercase) name, 0 if none. A string
  ## `case` compiles to hash-based dispatch, so this is O(1) per header
  ## (vs scanning hpackStaticTable); verified against the table below.
  case name
  of ":authority": 1
  of ":method": 2
  of ":path": 4
  of ":scheme": 6
  of ":status": 8
  of "accept-charset": 15
  of "accept-encoding": 16
  of "accept-language": 17
  of "accept-ranges": 18
  of "accept": 19
  of "access-control-allow-origin": 20
  of "age": 21
  of "allow": 22
  of "authorization": 23
  of "cache-control": 24
  of "content-disposition": 25
  of "content-encoding": 26
  of "content-language": 27
  of "content-length": 28
  of "content-location": 29
  of "content-range": 30
  of "content-type": 31
  of "cookie": 32
  of "date": 33
  of "etag": 34
  of "expect": 35
  of "expires": 36
  of "from": 37
  of "host": 38
  of "if-match": 39
  of "if-modified-since": 40
  of "if-none-match": 41
  of "if-range": 42
  of "if-unmodified-since": 43
  of "last-modified": 44
  of "link": 45
  of "location": 46
  of "max-forwards": 47
  of "proxy-authenticate": 48
  of "proxy-authorization": 49
  of "range": 50
  of "referer": 51
  of "refresh": 52
  of "retry-after": 53
  of "server": 54
  of "set-cookie": 55
  of "strict-transport-security": 56
  of "transfer-encoding": 57
  of "user-agent": 58
  of "vary": 59
  of "via": 60
  of "www-authenticate": 61
  else: 0

static:
  # Prove the case statement matches a first-match linear scan of the table.
  for i in 1 .. 61:
    var first = 0
    for j in 1 .. i:
      if hpackStaticTable[j][0] == hpackStaticTable[i][0]:
        first = j
        break
    doAssert staticIndexOf(hpackStaticTable[i][0]) == first,
      "staticIndexOf mismatch for " & hpackStaticTable[i][0]

proc encodeStatus*(buf: var string, status: int) =
  ## :status via full static index when possible.
  let idx =
    case status
    of 200: 8
    of 204: 9
    of 206: 10
    of 304: 11
    of 400: 12
    of 404: 13
    of 500: 14
    else: 0
  if idx > 0:
    encodeInt(buf, idx, 7, 0x80)      # indexed representation
  else:
    encodeInt(buf, 8, 4, 0x00)        # literal w/o indexing, name = :status
    encodeRawString(buf, $status)

proc encodeHeader*(buf: var string, name, value: string) =
  ## Literal without indexing; name must already be lowercase.
  let idx = staticIndexOf(name)
  if idx > 0:
    encodeInt(buf, idx, 4, 0x00)
  else:
    encodeInt(buf, 0, 4, 0x00)
    encodeRawString(buf, name)
  encodeRawString(buf, value)
