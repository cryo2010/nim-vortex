## The client's side of an HTTP/2 connection, for the targets that run a server.
##
## It sees every byte that the client sends, valid or not, and everything the server
## answers, and checks the latter against RFC 9113: states of streams, flow control, sizes,
## the form of responses. What it cannot read is a finding.

import vortex/http2/[frames, hpack]
import std/[strutils, tables]

type
  PeerStream = ref object
    window: int64               ## what the server may still send
    fields: seq[(string, string)]
    body: string
    trailers: seq[(string, string)]
    status: int
    ended: bool                 ## the server sent END_STREAM
    resetBy: int64              ## the server's error code, -1: none
    dropped: bool               ## the client reset it
    sentEnd: bool               ## the client sent END_STREAM
    meth, path: string
    sent, declared: int         ## of its body
    expect: int                 ## the status that the server has to answer with, 0: any
    upload: int64               ## what the client may still send
    pausedBody: bool            ## never given more credit

  Peer = ref object
    streams: OrderedTable[uint32, PeerStream]
    decoder: HpackDecoder
    sent: string                ## not yet looked at as frames
    greeted: bool               ## the preface is behind it
    at: int                     ## so far of the server's bytes
    nextId: uint32
    started: bool               ## the server's SETTINGS are there
    window: int64               ## for the connection, as PeerStream.window
    initial: int64              ## SETTINGS_INITIAL_WINDOW_SIZE of the client's, see setInitial
    confirmed: int64            ## its value in the last SETTINGS that the server acknowledged
    pending: seq[int64]         ## and in each that it did not yet, -1: not in there
    maxFrame: int
    upload: int64               ## the server's window for the connection
    uploadInitial: int64
    controls, resets: int       ## such frames that the client has sent
    pings: seq[string]
    goaway: int64               ## error code of the last GOAWAY, -1: none
    goawayLast: uint32
    fair: bool                  ## the client has kept to the rules
    grants: bool                ## it gives back the credit for what it gets
    owed: string                ## what it has to send because of what it got

proc newPeer(grants: bool): Peer =
  Peer(decoder: initHpackDecoder(), nextId: 1, window: 65535, initial: 65535, confirmed: 65535,
       maxFrame: 16384, upload: 65535, uploadInitial: 65535, goaway: -1, fair: true,
       grants: grants)

proc frame(typ: int, flags: int, stream: uint32, payload: string): string =
  result.add24 payload.len
  result.add char(typ and 255)
  result.add char(flags and 255)
  result.add32 stream
  result.add payload

proc open(p: Peer, id: uint32): PeerStream =
  ## The client's HEADERS.
  result = p.streams.getOrDefault(id)
  if result == nil:
    result = PeerStream(window: p.initial, resetBy: -1, upload: p.uploadInitial)
    p.streams[id] = result

proc setInitial(p: Peer) =
  ## The server may go by any of the values that are under way, or by the last confirmed.
  var size = p.confirmed
  for n in p.pending: size = max(size, n)
  for s in p.streams.values:
    s.window += size - p.initial
    if s.window > 0x7fffffff: p.fair = false
  p.initial = size

proc noteSent(p: Peer, data: string) =
  ## Follow what the client sends, whoever made it up.
  p.sent.add data
  var at = 0
  if not p.greeted:
    if p.sent.len < connectionPreface.len: return
    p.greeted = true
    at = connectionPreface.len
  while p.sent.len - at >= 9:
    let h = parseFrameHeader(p.sent, at)
    if p.sent.len - at - 9 < h.length: break
    let payload = p.sent.substr(at + 9, at + 8 + h.length)
    at += 9 + h.length
    when defined(fuzzTrace): echo "pass ", passes, " client: ", h
    # vortex ends a connection for a flood of these (maxControlFrames, maxResetStreams).
    if h.typ notin {0'u8, 1, 9}: inc p.controls
    if h.typ == 3: inc p.resets
    if p.controls > 400 or p.resets > 200: p.fair = false
    case h.typ
    of 1:
      let s = p.open(h.streamId)
      if (h.flags and flagEndStream) != 0: s.sentEnd = true
    of 3:
      let s = p.streams.getOrDefault(h.streamId)
      if s != nil: s.dropped = true
    of 4:
      if (h.flags and 1) == 0 and payload.len mod 6 == 0:
        var size = -1'i64
        for i in countup(0, payload.len - 6, 6):
          let (id, value) = (get16(payload, i), int64(get32(payload, i + 2)))
          if id == setInitialWindowSize: size = value
          if id == setMaxFrameSize and value <= 0xffffff: p.maxFrame = max(p.maxFrame, int(value))
        p.pending.add size
        p.setInitial()
    of 6:
      if (h.flags and 1) == 0: p.pings.add payload
    of 8:
      if payload.len == 4:
        let n = int64(get32(payload, 0) and 0x7fffffff'u32)
        if h.streamId == 0:
          p.window += n
          if p.window > 0x7fffffff: p.fair = false
        elif h.streamId in p.streams:
          p.streams[h.streamId].window += n
          if p.streams[h.streamId].window > 0x7fffffff: p.fair = false
    else: discard
  p.sent = p.sent.substr(at)

const hopByHop = ["connection", "transfer-encoding", "keep-alive", "upgrade",
                  "proxy-connection"]

proc checkFields(fields: seq[(string, string)], trailers: bool) =
  for i, (name, value) in fields:
    doAssert name.len > 0
    if name[0] == ':': doAssert name == ":status" and i == 0 and not trailers
    for c in name: doAssert c notin {'A' .. 'Z', '\0' .. ' ', '\x7f' .. '\xff'}, "name " & name
    for c in value: doAssert c notin {'\r', '\n', '\0'}, "value of " & name
    doAssert name notin hopByHop, "a field of HTTP/1.1: " & name
  if not trailers: doAssert fields.len > 0 and fields[0][0] == ":status"

proc get(fields: seq[(string, string)], name: string): string =
  for (n, v) in fields:
    if n == name: return v

proc endStream(p: Peer, s: PeerStream) =
  s.ended = true
  let length = s.fields.get("content-length")
  if length.len > 0 and s.meth != "HEAD" and s.status notin [204, 304]:
    doAssert parseInt(length) == s.body.len, "not as long as content-length says"

proc read(p: Peer, got: string) =
  ## Take in what the server sent since the last time.
  template credit(id: uint32, n: int) =
    let text = block:
      var t = ""
      t.addWindowUpdate(id, n)
      t
    p.owed.add text
  while got.len - p.at >= 9:
    let h = parseFrameHeader(got, p.at)
    if got.len - p.at - 9 < h.length: break
    let payload = got.substr(p.at + 9, p.at + 8 + h.length)
    p.at += 9 + h.length
    when defined(fuzzTrace):
      echo "pass ", passes, " server: ", h, " ", payload.substr(0, 30).escape
    doAssert h.length <= p.maxFrame, "a frame over SETTINGS_MAX_FRAME_SIZE"
    if not p.started:
      doAssert h.typ == 4 and (h.flags and 1) == 0, "the server has to begin with SETTINGS"
      p.started = true
    let s = p.streams.getOrDefault(h.streamId)
    if h.typ in [0'u8, 1]:
      doAssert s != nil, "a response on a stream that the client did not open"
      doAssert not s.ended, "a frame after END_STREAM"
      doAssert s.resetBy < 0, "a frame after RST_STREAM"
    case h.typ
    of 0:                                            # DATA
      doAssert s.status >= 200, "DATA before the response"
      doAssert (h.flags and flagPadded) == 0
      if h.length > 0:
        doAssert h.length <= s.window, "more than the window of the stream allows"
        doAssert h.length <= p.window, "more than the window of the connection allows"
      s.window -= h.length
      p.window -= h.length
      s.body.add payload
      if (h.flags and flagEndStream) != 0: p.endStream(s)
      if p.grants and h.length > 0:
        credit(0, h.length)
        if not s.ended: credit(h.streamId, h.length)
    of 1:                                            # HEADERS
      doAssert (h.flags and flagPadded) == 0 and (h.flags and flagPriority) == 0
      var fields: seq[(string, string)]
      var start = 0
      var whole = payload
      var flags = h.flags
      while (flags and flagEndHeaders) == 0:
        # CONTINUATIONs follow at once, and the server writes them together.
        doAssert got.len - p.at >= 9, "HEADERS without the rest"
        let c = parseFrameHeader(got, p.at)
        doAssert c.typ == 9 and c.streamId == h.streamId and c.length <= p.maxFrame
        if got.len - p.at - 9 < c.length:            # it is not all here yet
          p.at -= 9 + h.length
          return
        whole.add got.substr(p.at + 9, p.at + 8 + c.length)
        p.at += 9 + c.length
        flags = c.flags
      doAssert p.decoder.decodeHeaderBlock(whole, start, whole.len, fields)
      if s.status >= 200:
        doAssert (h.flags and flagEndStream) != 0, "trailers without END_STREAM"
        fields.checkFields(trailers = true)
        s.trailers = fields
      else:
        fields.checkFields(trailers = false)
        s.status = parseInt(fields[0][1])
        doAssert s.status in 100 .. 999 and s.status != 101
        if s.status >= 200: s.fields = fields
        else: doAssert (h.flags and flagEndStream) == 0
      if (h.flags and flagEndStream) != 0: p.endStream(s)
    of 3:
      doAssert h.length == 4
      doAssert p.streams.len > 0, "RST_STREAM for an idle stream"
      if s != nil:
        # What is on its way to a stream that the server has reset is to be ignored.
        doAssert s.resetBy < 0 or not p.fair, "a second RST_STREAM"
        s.resetBy = int64(get32(payload, 0))
    of 4:
      if (h.flags and 1) != 0:
        doAssert h.length == 0
        doAssert p.pending.len > 0, "a SETTINGS acknowledged that was not sent"
        if p.pending[0] >= 0: p.confirmed = p.pending[0]
        p.pending.delete 0
        p.setInitial()
      else:
        doAssert h.length mod 6 == 0
        for i in countup(0, h.length - 6, 6):
          if get16(payload, i) == setInitialWindowSize:
            let value = int64(get32(payload, i + 2))
            for s in p.streams.values: s.upload += value - p.uploadInitial
            p.uploadInitial = value
        p.owed.add frame(4, 1, 0, "")
    of 6:
      doAssert h.length == 8
      if (h.flags and 1) != 0:
        doAssert p.pings.len > 0 and payload == p.pings[0], "not the PING that was sent"
        p.pings.delete 0
    of 7:
      doAssert h.length >= 8
      let last = get32(payload, 0)
      doAssert p.goaway < 0 or last <= p.goawayLast, "GOAWAY with a higher last stream"
      p.goawayLast = last
      p.goaway = int64(get32(payload, 4))
    of 8:
      doAssert h.length == 4
      let n = int64(get32(payload, 0))
      doAssert n > 0 and n <= 0x7fffffff
      if h.streamId == 0:
        p.upload += n
        doAssert p.upload <= 0x7fffffff, "the window of the connection overflows"
      elif s != nil:
        s.upload += n
        doAssert s.upload <= 0x7fffffff, "the window of a stream overflows"
    else: doAssert false, "a frame of type " & $h.typ & " from the server"

proc request(p: Peer, meth, path: string, fields: openArray[(string, string)],
             last: bool, parts = 1): string =
  ## A valid one, its block in so many frames.
  let id = p.nextId
  p.nextId += 2
  var hpack = ""
  hpack.encodeHeader(":method", meth)
  hpack.encodeHeader(":scheme", "http")
  hpack.encodeHeader(":authority", "a.example")
  hpack.encodeHeader(":path", path)
  for (n, v) in fields: hpack.encodeHeader(n, v)
  let size = (hpack.len + parts - 1) div parts
  for i in 0 ..< parts:
    let piece = hpack.substr(i * size, min((i + 1) * size, hpack.len) - 1)
    let flags = (if i == 0 and last: 1 else: 0) or (if i == parts - 1: 4 else: 0)
    result.add frame(if i == 0: 1 else: 9, flags, id, piece)
  let s = p.open(id)
  s.meth = meth
  s.path = path
