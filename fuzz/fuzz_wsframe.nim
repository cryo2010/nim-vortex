## Fuzz target: WebSocket frames (RFC 6455 5.2).
##
## The input is what a client sends. Frames come out the same however it arrives, a payload
## is never over the limit, a broken or too large frame ends it, and both directions of
## vortex's framing agree with a second, simple implementation here.
from std/strutils import repeat
import vortex/websocket/frames
include ./fuzzlib

type Outcome = object
  frames: seq[WsFrame]
  last: WsParse
  pos: int

proc parseAll(wire: string, cuts: seq[int], maxPayload: int): Outcome =
  var frame: WsFrame                             # reused, as the pump does
  for avail in cuts & wire.len:
    while true:
      let before = result.pos
      result.last = parseFrame(wire, avail, result.pos, maxPayload, frame)
      if result.last != wpFrame:
        doAssert result.pos == before, "moved on without a frame"
        if result.last != wpNeedMore: return
        break
      doAssert result.pos > before and result.pos <= avail
      doAssert frame.payload.len <= (if frame.opcode.isControl: 125 else: maxPayload)
      result.frames.add frame

proc masked(f: WsFrame, key: array[4, uint8]): string =
  ## As a client sends it.
  result.add char(ord(f.fin) shl 7 or ord(f.rsv1) shl 6 or ord(f.opcode))
  let n = f.payload.len
  if n < 126: result.add char(0x80 or n)
  elif n < 65536: result.add char(0xFE) & char(n shr 8) & char(n and 255)
  else:
    result.add char(0xFF)
    for i in countdown(7, 0): result.add char((n shr (8 * i)) and 255)
  for k in key: result.add char(k)
  for i, c in f.payload: result.add char(uint8(c) xor key[i mod 4])

proc readServer(wire: string): WsFrame =
  ## The one frame that a client reads from `wire`.
  result.fin = (ord(wire[0]) and 0x80) != 0
  result.rsv1 = (ord(wire[0]) and 0x40) != 0
  result.opcode = cast[WsOpcode](uint8(ord(wire[0]) and 15))
  doAssert (ord(wire[1]) and 0x80) == 0, "the server masked a frame"
  var n = ord(wire[1])
  var at = 2
  if n >= 126:
    let size = if n == 126: 2 else: 8
    n = 0
    for _ in 0 ..< size:
      n = n shl 8 or ord(wire[at])
      inc at
    doAssert n >= (if size == 2: 126 else: 65536), "not the shortest length"
  result.payload = wire.substr(at)
  doAssert result.payload.len == n, "the length is wrong"

fuzzMain:
  if input.len < 1: return
  let maxPayload = [0, 10, 200, 70_000][ord(input[0]) and 3]
  let wire = input.substr(1)
  let whole = parseAll(wire, @[], maxPayload)
  var cuts: seq[int]
  var at = 0
  for piece in wire.slices(splitSeed(wire)):
    at += piece.len
    cuts.add at
  doAssert parseAll(wire, cuts, maxPayload) == whole, "the cuts change what is read"

  var again = ""
  for i, f in whole.frames:
    again.add f.masked([uint8(i), 0xA5, uint8(f.payload.len and 255), 0])
    var sent = ""
    sent.appendFrame(f.opcode, f.payload, f.fin, f.rsv1)
    doAssert readServer(sent) == f, "sent differently"
  doAssert parseAll(again, @[], maxPayload).frames == whole.frames, "read differently"

  # A frame with the whole input as its payload, for the long lengths. No input is so long
  # that it needs 64 bits for that: now and then it is repeated up to 65534 bytes or more.
  var payload = wire
  if (ord(input[0]) and 0x3C) == 0x3C and wire.len > 0:
    payload = wire.repeat(65535 div wire.len + 1)
    payload.setLen 65534 + ord(input[0]) shr 6
  let big = WsFrame(fin: true, opcode: opBinary, payload: payload)
  let parsed = parseAll(big.masked([1'u8, 2, 3, 4]), @[], payload.len)
  doAssert parsed.frames == @[big], "a masked payload is read wrongly"
  doAssert parseAll(big.masked([1'u8, 2, 3, 4]), @[], payload.len - 1).last == wpTooBig or
    payload.len == 0, "a payload over the limit"
  var sent = ""
  sent.appendFrame(opBinary, payload)
  doAssert readServer(sent) == big, "a long frame is sent differently"
  var close = ""
  close.appendClose(1000, wire)
  doAssert readServer(close).payload.len <= 125
  close.setLen 0
  close.appendClose(closeNoStatus, wire)
  doAssert close == "\x88\0", "a close frame with no status has a payload"
