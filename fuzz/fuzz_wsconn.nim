## Fuzz target: a WebSocket connection through the real event loop, over HTTP/1.1 or HTTP/2
## (RFC 8441), with or without permessage-deflate.
##
## The input is a script of what the client does: messages whole and in fragments, pings,
## closes, broken frames. What the client sent is known here without vortex's help. So for a
## client that keeps to RFC 6455 the application must get exactly those messages, and the
## client exactly what the application sends. For any other: text is UTF-8, nothing comes
## after a close, and the application is told of the end once. What the handshake offers may
## be odd or wrong too, and it is known here what the server has to make of it.
include ./loopharness
include ./h2peer
import vortex/websocket/deflate
import std/strutils

type
  Message = tuple[kind: WsKind, data: string]

  Ws = ref object                     ## the client's side
    sent: seq[Message]
    got: seq[Message]
    pings: seq[string]
    asked: seq[string]                ## the server's pings that wait for an answer
    wasAsked: bool                    ## there was one
    fair: bool                        ## has kept to the rules, and read everything
    closed: int                       ## the code it closed with, -1: it did not
    over: bool                        ## the server's close frame was read
    overCode: int
    at: int
    part: string                      ## fragments so far
    partOf: int                       ## their opcode, 0: none
    partRsv: bool
    inflator: Inflator
    deflator: Deflator
    packed: bool                      ## permessage-deflate is on

  App = ref object                    ## what the application saw
    got, sent: seq[Message]
    closes: int
    code: int
    ended: bool                       ## it closed by itself
    aborted: bool
    raised: bool                      ## in a callback
    owedDrain, drained: bool          ## bufferedAmount said that onDrain will come

var
  application: App
  acceptLate, listenLate: bool        ## of this run
  neverListens: bool                  ## the handler ends without an onMessage
  lateBy: int                         ## passes
  beside: seq[(string, seq[Message])] ## of the other WebSockets: the path, what came
  maxMessage: int

proc isUtf8(s: string): bool =
  ## As RFC 3629 has it. std's validateUtf8 takes surrogates, some forms that are too long and
  ## what is above U+10FFFF.
  var i = 0
  while i < s.len:
    let first = ord(s[i])
    let more = if first < 0x80: 0 elif first shr 5 == 6: 1 elif first shr 4 == 14: 2
               elif first shr 3 == 30: 3 else: return false
    if i + more >= s.len: return false
    var code = if more == 0: first else: first and (0x3F shr more)
    for k in 1 .. more:
      if ord(s[i + k]) shr 6 != 2: return false
      code = code shl 6 or (ord(s[i + k]) and 0x3F)
    if code < [0, 0x80, 0x800, 0x10000][more] or code > 0x10FFFF or code in 0xD800 .. 0xDFFF:
      return false
    i += more + 1
  true

proc acceptBeside(req: Request) {.gcsafe.} =
  ## One of several, which echo.
  {.cast(gcsafe).}:
    let ws = req.acceptWebSocket()
    let i = beside.len
    beside.add (req.path, @[])
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      {.cast(gcsafe).}:
        beside[i][1].add (kind, data)
        ws.send(data, kind)

proc acceptNow(req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}:
    if not req.isWebSocketUpgrade:
      if req.isWebSocketIntent: res.send(HttpCode(426), "")
      else: res.send(Http200, "ok")
      return
    if req.path.startsWith("/beside"):
      acceptBeside(req)
      return
    let a = App()
    application = a
    let ws = req.acceptWebSocket(["chat"])
    proc reply(data: string, kind: WsKind) =
      if a.ended or a.closes > 0: return
      a.sent.add (kind, data)
      ws.send(data, kind)
    let onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      {.cast(gcsafe).}:
        doAssert a.closes == 0, "a message after onClose"
        doAssert data.len <= maxMessage, "a message over maxWsMessageSize"
        doAssert kind != WsKind.Text or isUtf8(data), "text that is not UTF-8"
        a.got.add (kind, data)
        if data.len == 0: reply(data, kind)
        else:
          case data[0]
          of 'C':
            if not a.ended:
              a.ended = true
              ws.close(4000, "enough")
          of 'A':
            a.ended = true
            a.aborted = true
            ws.abort()
          of 'R':
            a.ended = true
            a.raised = true
            raise newException(ValueError, "as asked")
          of 'P':
            ws.pauseReading()
            after(5, proc () {.gcsafe.} = ws.resumeReading())
            reply(data, kind)
          of 'L': reply(repeat("0123456789", 3000), WsKind.Binary)
          of 'S':                            # a lot, and more when that has gone
            reply(repeat("0123456789", 6000), WsKind.Binary)
            if ws.bufferedAmount > 0: a.owedDrain = true
            let raises = data == "S!"
            ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
              {.cast(gcsafe).}:
                if a.drained: return
                a.drained = true
                if raises and not a.ended:
                  a.ended = true
                  a.raised = true
                  raise newException(ValueError, "as asked")
                reply("drained", WsKind.Text)
          of 'D':
            let copy = data
            after(3, proc () {.gcsafe.} =
              {.cast(gcsafe).}: reply(copy, kind))
          of 'G':
            ws.ping("from the server")
            reply(data, kind)
          else: reply(data, kind)
    # What comes before an async handler has set this has to wait for it.
    if neverListens: req.awaits(lateBy, proc () {.gcsafe.} = discard)
    elif listenLate: req.awaits(lateBy, proc () {.gcsafe.} = ws.onMessage = onMessage)
    else: ws.onMessage = onMessage
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      {.cast(gcsafe).}:
        inc a.closes
        a.code = int(code)
        doAssert isUtf8(reason), "a reason that is not UTF-8"

proc accept(req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}:
    if acceptLate and req.isWebSocketUpgrade:
      req.awaits(6, proc () {.gcsafe.} = acceptNow(req, res))
    else: acceptNow(req, res)

proc wsFrame(op, flags: int, payload: string, key: int): string =
  ## As a client sends it: `flags` are FIN and RSV1 to 3.
  result.add char((flags and 0xF0) or (op and 15))
  let n = payload.len
  if n < 126: result.add char(0x80 or n)
  elif n < 65536: result.add char(0xFE) & char(n shr 8) & char(n and 255)
  else:
    result.add char(0xFF)
    for i in countdown(7, 0): result.add char((n shr (8 * i)) and 255)
  let mask = [key, 0x5A, 255 - key, 7]
  for k in mask: result.add char(k)
  for i, c in payload: result.add char(ord(c) xor mask[i mod 4])

proc readFrames(w: Ws, got: string) =
  ## What the server sent, strictly.
  while got.len - w.at >= 2:
    let (b0, b1) = (ord(got[w.at]), ord(got[w.at + 1]))
    var p = w.at + 2
    var n = b1 and 127
    doAssert (b1 and 128) == 0, "a masked frame from the server"
    if n >= 126:
      let size = if n == 126: 2 else: 8
      if got.len - p < size: return
      n = 0
      for _ in 0 ..< size:
        n = n shl 8 or ord(got[p])
        inc p
      doAssert n >= (if size == 2: 126 else: 65536)
    if got.len - p < n: return
    var payload = got.substr(p, p + n - 1)
    w.at = p + n
    let (op, fin, rsv) = (b0 and 15, (b0 and 128) != 0, b0 and 0x70)
    when defined(fuzzTrace): echo "server ws: op ", op, " fin ", fin, " len ", n
    doAssert not w.over, "a frame after the close frame"
    if op >= 8:
      doAssert fin and rsv == 0 and n <= 125, "a bad control frame"
    case op
    of 0, 1, 2:
      doAssert (op == 0) == (w.partOf != 0), "fragments out of order"
      if op != 0:
        w.partOf = op
        w.partRsv = rsv == 0x40
      doAssert rsv == 0 or (rsv == 0x40 and w.packed and op != 0), "reserved bits"
      w.part.add payload
      if fin:
        if w.partRsv:
          let (status, text) = w.inflator.decompress(w.part, 1_000_000)
          doAssert status == dsOk, "the client cannot decompress a message"
          w.part = text
        doAssert w.partOf == 2 or isUtf8(w.part)
        w.got.add ((if w.partOf == 1: WsKind.Text else: WsKind.Binary), move w.part)
        w.partOf = 0
    of 8:
      w.over = true
      doAssert n != 1
      w.overCode = if n == 0: 1005 else: ord(payload[0]) shl 8 or ord(payload[1])
      doAssert w.overCode in 1000 .. 1014 or w.overCode in 3000 .. 4999,
        "a close code that must not be sent: " & $w.overCode
      if n > 2: doAssert isUtf8(payload.substr(2))
    of 9:
      w.asked.add payload
      w.wasAsked = true
    of 10:
      if w.fair: doAssert payload in w.pings, "a pong for no ping"
    else: doAssert false, "opcode " & $op

const backlogLimit = 50_000          ## of the clients that are dropped for it

const texts = ["hello", "", "Close", "Abort", "Pause", "Large", "Defer", "Gping", "héllo wörld",
               "\xF0\x9F\x98\x80 smile \xE2\x82\xAC", "a longer text that goes on for a while"]

proc oddOffer(c: var Cursor): tuple[offer, want: string] =
  ## Extensions from a few parts, and the answer that RFC 7692 and vortex's documentation
  ## have for them: the first offer that is valid, of 16 at the most.
  const params = [("server_no_context_takeover", true), ("client_no_context_takeover", true),
                  ("server_max_window_bits=10", true), ("server_max_window_bits=\"12\"", true),
                  ("server_max_window_bits=15", true), ("client_max_window_bits", true),
                  ("client_max_window_bits=8", true), ("Client_No_Context_Takeover", true),
                  ("server_max_window_bits=8", false), ("server_max_window_bits", false),
                  ("server_max_window_bits=09", false), ("client_max_window_bits=16", false),
                  ("server_no_context_takeover=1", false), ("unknown", false)]
  for i in 0 .. c.nextByte mod 20:
    let name = c.pick(["permessage-deflate", "Permessage-Deflate", "x-webkit-deflate-frame"])
    if i > 0: result.offer.add ", "
    result.offer.add name
    var good = name[0] != 'x' and i < 16
    var seen: seq[string]
    var window = ""
    for _ in 1 .. c.nextByte mod 5:
      let (param, valid) = c.pick(params)
      result.offer.add "; " & param
      let key = param.split('=')[0].toLowerAscii
      if not valid or key in seen: good = false
      seen.add key
      if key == "server_max_window_bits" and valid:
        let bits = param.split('=')[1].strip(chars = {'"'})
        if bits != "15": window = "; server_max_window_bits=" & bits
    if good and result.want.len == 0:
      result.want = "permessage-deflate"
      for key in ["server_no_context_takeover", "client_no_context_takeover"]:
        if key in seen: result.want.add "; " & key
      result.want.add window

const wrongHandshakes = [                # what is wrong, and whether it still asks for a WebSocket
  ("Sec-WebSocket-Version: 8", true), ("Sec-WebSocket-Version: ", true),
  ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=", true), ("Sec-WebSocket-Key: ", true),
  ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", true),
  ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25j!Q==", true),
  ("Connection: keep-alive", true), ("Upgrade: websockets", false)]

proc wrongHandshake(which: int) =
  ## It gets an answer like any other request, and no WebSocket.
  let (line, asks) = wrongHandshakes[which mod wrongHandshakes.len]
  let old = which >= 128                 # HTTP/1.0, where no upgrade is
  var head = "GET / HTTP/1." & (if old: "0" else: "1") & "\r\nHost: a\r\n"
  for l in ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]:
    head.add (if l.split(':')[0] == line.split(':')[0]: line else: l) & "\r\n"
  var client: Client
  var quiet = 0
  application = nil
  serve(initVortexConfig(numThreads = 1, shutdownGrace = 1, http3 = false), accept, nil,
        proc (): bool =
    if passes == 1:
      client = newClient()
      client.toSend = @[head & "\r\n"]
      return true
    client.pass()
    if client.moved or working(): quiet = 0
    else: inc quiet
    quiet < quietPasses)
  doAssert application == nil, "a WebSocket from a wrong handshake: " & line
  doAssert client.got.startsWith(if asks and not old: "HTTP/1.1 426 " else: "HTTP/1.1 200 "),
    "another answer for " & line & ": " & client.got
  client.close()

fuzzMain:
  if input.len < 3: return
  var c = Cursor(data: input)
  let opts = c.nextByte or c.nextByte shl 8
  let overH2 = (opts and 1) != 0
  let small = (opts and 2) != 0
  let cuts = (opts and 4) != 0
  fuzzStep = [0, 0, 60_000, 3_000_000][opts shr 3 and 3]
  listenLate = (opts and 16384) != 0
  acceptLate = (opts and 32768) != 0
  neverListens = listenLate and acceptLate and (opts and 2048) != 0
  lateBy = if small: 60 else: 6
  beside.setLen 0
  maxMessage = if (opts and 32) != 0: 200 else: 100_000
  if (opts and 4096) != 0:
    wrongHandshake(c.nextByte)
    return
  let early = (opts and 512) != 0              # a message comes with the handshake
  let protocols = ["chat", "", "x, chat ,y", "Chat, chat2"][opts shr 10 and 3]
  let limited = (opts and 8192) != 0
  var (offer, want) = (["", "permessage-deflate",
               "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
               "permessage-deflate; server_max_window_bits=9"][opts shr 6 and 3], "")
  let odd = (opts and 256) != 0
  if odd: (offer, want) = oddOffer(c)
  let config = initVortexConfig(
    numThreads = 1, shutdownGrace = 1, http3 = false, wsCompression = true,
    maxWsMessageSize = maxMessage, h2StreamWindow = 1_000_000,
    maxWsSendBacklog = if limited: backlogLimit else: 64 * 1024 * 1024,
    # So few that the client is held up while nobody listens.
    maxWsReceiveQueue = if listenLate and maxMessage == 200: 300 else: 1024 * 1024)
  application = nil

  let w = Ws(fair: true, closed: -1)
  let p = newPeer(grants = true)
  var client, other: Client
  var quiet, waits = 0
  var waiting = ""                       # for the HTTP/2 window, from `waitingAt` on
  var waitingAt = 0
  var id = 0'u32
  var accepted = false
  # Of a message that the client has begun.
  var open = 0
  var goodUntil = -1                     # messages before a frame that breaks the rules
  var cutOff = false                     # the client has broken off, or let time go by
  var finished = false                   # it has ended its side of the HTTP/2 stream

  var others: seq[(uint32, ref seq[Message])]   # more WebSockets on the connection

  proc sendRaw(data: string) =
    if cuts and data.len < 2000:
      for piece in data.slices(splitSeed(data)): client.toSend.add piece
    else: client.toSend.add data

  proc sendFrames(data: string) =
    if finished: return
    if overH2: waiting.add data
    else: sendRaw(data)

  proc message(kind: WsKind, data: string, parts: int, pinged: bool) =
    if open != 0 or w.closed >= 0: return
    if data.len > maxMessage: w.fair = false
    w.sent.add (kind, data)
    var wire = data
    var rsv = 0
    if w.packed and data.len > 0 and parts mod 2 == 1:
      wire = w.deflator.compress(data)
      rsv = 0x40
    let size = max(1, (wire.len + parts - 1) div parts)
    for i in 0 ..< parts:
      let piece = wire.substr(i * size, min((i + 1) * size, wire.len) - 1)
      var flags = if i == parts - 1: 0x80 else: 0
      if i == 0: flags = flags or rsv
      sendFrames wsFrame(if i > 0: 0 elif kind == WsKind.Text: 1 else: 2, flags, piece, i)
      if pinged and i < parts - 1:
        w.pings.add "between"
        sendFrames wsFrame(9, 0x80, "between", 1)

  proc step() =
    let op = c.nextByte
    case op mod 15
    of 0, 1, 2: message(WsKind.Text, c.pick(texts), 1 + c.nextByte mod 4, (op and 128) != 0)
    of 3: message(WsKind.Binary, c.nextBytes(c.nextByte), 1 + c.nextByte mod 6, (op and 128) != 0)
    of 4: message(WsKind.Binary, repeat(char(c.nextByte), c.nextByte * 400), 1 + c.nextByte mod 3,
                  (op and 128) != 0)
    of 5:
      if w.closed < 0:
        let data = c.nextBytes(c.nextByte mod 126)
        w.pings.add data
        sendFrames wsFrame(9, 0x80, data, 3)
    of 6:
      if w.closed < 0: sendFrames wsFrame(10, 0x80, c.nextBytes(c.nextByte mod 126), 3)
    of 7:                                          # close, with a code that is allowed
      if w.closed < 0:
        let code = c.pick([1000, 1001, 1005, 3000, 4999, 1011])
        w.closed = code
        sendFrames wsFrame(8, 0x80, if code == 1005: "" else: char(code shr 8) &
                           char(code and 255) & "bye", 9)
    of 8: waits = 1 + c.nextByte mod 20
    of 9:                                          # text from the input
      let data = c.nextBytes(c.nextByte)
      if not isUtf8(data): w.fair = false
      message(WsKind.Text, data, 1 + c.nextByte mod 5, false)
    of 10:                                         # any frame
      w.fair = false
      sendFrames wsFrame(c.nextByte, c.nextByte, c.nextBytes(c.nextByte), 0)
    of 11:                                         # bytes
      w.fair = false
      sendFrames c.nextBytes(c.nextByte)
    of 12:                                         # a break in the connection, or time
      w.fair = false
      cutOff = true
      case c.nextByte mod 4
      of 0: client.halfClose()
      of 1:
        if overH2 and (op and 128) != 0:
          if not finished: sendRaw frame(0, 1, id, "")
          finished = true
          waiting.setLen 0
          waitingAt = 0
        else: client.close()
      of 2: seconds += 1 + c.nextByte mod 90
      else:
        if overH2:
          p.fair = false                           # it may go on to send on that stream
          sendRaw frame(3, 0, id, "\0\0\0\8")
    of 14:                                         # against RFC 6455 in a known way
      if not w.fair or w.closed >= 0: return
      w.fair = false
      goodUntil = w.sent.len
      let which = c.nextByte
      if which >= 240:                             # a continuation that says it is compressed
        sendFrames wsFrame(1, 0, "a", 0) & wsFrame(0, 0xC0, "x", 1)
        return
      sendFrames(case which mod 15
        of 0: wsFrame(1, 0, "ab", 0) & wsFrame(1, 0x80, "x", 1)     # inside another message
        of 1: wsFrame(0, 0x80, "x", 1)                               # continues nothing
        of 2: wsFrame(3, 0x80, "x", 1)
        of 3: wsFrame(11, 0x80, "x", 1)
        of 4: wsFrame(1, 0xA0, "x", 1)
        of 5: wsFrame(9, 0x80, repeat('p', 126), 1)
        of 6: wsFrame(9, 0, "x", 1)
        of 7: wsFrame(1, 0x80, "a\xFFb", 1)
        of 8: wsFrame(1, 0x80, "\xED\xA0\x80", 1)                   # a surrogate
        of 9: wsFrame(1, 0, "\xC0", 1) & wsFrame(0, 0x80, "\xAF", 1) # too long a form
        of 10: wsFrame(8, 0x80, "\x03\xED", 1)                      # 1005
        of 11: wsFrame(8, 0x80, "\x03", 1)
        of 12: wsFrame(8, 0x80, "\x03\xE8\xFF", 1)
        of 13: "\x81\x02hi"                                         # not masked
        else: (if w.packed: wsFrame(0xC, 0x80, "", 1) else: wsFrame(1, 0xC0, "x", 1)))
    else:                                          # another request, next to it
      if overH2 and (op and 128) != 0:             # or another WebSocket, or a message on one
        let which = c.nextByte
        if which >= 128 and others.len > 0:
          let (id, sent) = others[which mod others.len]
          let text = char(ord('0') + which mod others.len) & c.nextBytes(c.nextByte mod 20)
          let data = wsFrame(2, 0x80, text, which)
          let s = p.streams[id]
          if s.upload < data.len or p.upload < data.len or s.resetBy >= 0 or s.ended: return
          s.upload -= data.len
          p.upload -= data.len
          sent[].add (WsKind.Binary, text)
          sendRaw frame(0, 0, id, data)
        elif others.len < 8 and p.goaway < 0:
          let id = p.nextId
          p.nextId += 2
          var hpack = ""
          for (n, v) in {":method": "CONNECT", ":protocol": "websocket", ":scheme": "http",
                         ":authority": "a", ":path": "/beside" & $id,
                         "sec-websocket-version": "13"}: hpack.encodeHeader(n, v)
          let head = frame(1, 4, id, hpack)
          p.noteSent(head)
          p.streams[id].meth = "CONNECT"
          var sent: ref seq[Message]
          new sent
          others.add (id, sent)
          sendRaw head
      elif overH2: sendRaw p.request("GET", "/ok", [], last = true)

  serve(config, accept, nil, proc (): bool =
    if passes == 1:
      client = newClient(if small: 3000 else: high(int))
      other = newClient()
      other.toSend = @["GET /canary HTTP/1.1\r\nHost: canary\r\n\r\n"]
      var first = ""
      if early:
        w.sent.add (WsKind.Text, "early")
        first = wsFrame(1, 0x80, "early", 1)
      if overH2:
        client.toSend.add connectionPreface & frame(4, 0, 0, "")
        p.noteSent(client.toSend[0])
        id = p.nextId
        p.nextId += 2
        var hpack = ""
        for (n, v) in {":method": "CONNECT", ":protocol": "websocket", ":scheme": "http",
                       ":authority": "a", ":path": "/", "sec-websocket-version": "13"}:
          hpack.encodeHeader(n, v)
        if offer.len > 0: hpack.encodeHeader("sec-websocket-extensions", offer)
        if protocols.len > 0: hpack.encodeHeader("sec-websocket-protocol", protocols)
        let head = frame(1, 4, id, hpack)
        p.noteSent(head)
        let s = p.streams[id]
        s.meth = "CONNECT"
        if early:
          s.upload -= first.len
          p.upload -= first.len
          first = frame(0, 0, id, first)
        client.toSend.add head & first
      else:
        client.toSend.add "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n" &
          "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" &
          (if protocols.len > 0: "Sec-WebSocket-Protocol: " & protocols & "\r\n" else: "") &
          (if offer.len > 0: "Sec-WebSocket-Extensions: " & offer & "\r\n" else: "") & "\r\n" &
          first
      return true
    if passes == 2 and small: smallBuffers()
    client.pass()
    other.pass()

    var extensions, protocol = ""
    let before = accepted
    if overH2:
      p.read(client.got)
      if p.owed.len > 0:
        let owed = move p.owed
        p.noteSent(owed)
        client.toSend.add owed
      let s = p.streams[id]
      if s.status == 200 and not accepted:
        accepted = true
        extensions = s.fields.get("sec-websocket-extensions")
        protocol = s.fields.get("sec-websocket-protocol")
      if s.ended or s.resetBy >= 0 or p.goaway >= 0:
        waiting.setLen 0
        waitingAt = 0
      let n = int(max(0, min(min(s.upload, p.upload), int64(min(waiting.len - waitingAt, 16384)))))
      if n > 0:
        s.upload -= n
        p.upload -= n
        sendRaw frame(0, 0, id, waiting.substr(waitingAt, waitingAt + n - 1))
        waitingAt += n
        if waitingAt == waiting.len:
          waiting.setLen 0
          waitingAt = 0
    else:
      if not accepted and "\r\n\r\n" in client.got:
        accepted = true
        w.at = client.got.find("\r\n\r\n") + 4
        let head = client.got.substr(0, w.at - 1)
        doAssert head.startsWith("HTTP/1.1 101 ")
        doAssert "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head, "the accept key is wrong"
        for l in head.splitLines:
          let at = l.find(':')
          if at < 0: continue
          case l[0 ..< at].toLowerAscii
          of "sec-websocket-extensions": extensions = l.substr(at + 1).strip
          of "sec-websocket-protocol": protocol = l.substr(at + 1).strip
          else: discard
    if accepted and not before:
      doAssert protocol == (if "chat" in protocols.split({',', ' '}): "chat" else: ""),
        "subprotocol " & protocol & " for " & protocols
      if odd: doAssert extensions == want, "extensions " & extensions & " for " & offer
    if extensions.len > 0:
      doAssert offer.len > 0, "an extension that nobody offered"
      w.packed = true
      w.inflator = initInflator("server_no_context_takeover" in extensions)
      w.deflator = initDeflator(15, "client_no_context_takeover" in extensions)
    # Nothing here copies what has come so far: there may be megabytes of it, in every pass.
    if accepted:
      if overH2: w.readFrames(p.streams[id].body)
      else: w.readFrames(client.got)
    # A client answers pings, else it is closed after wsPongTimeout. One that has broken the
    # rules does not, and the WebSockets next to it do not either.
    for data in move w.asked:
      if w.fair and w.closed < 0: sendFrames wsFrame(10, 0x80, data, 1)
    # A client answers a close.
    if w.over and w.closed < 0:
      w.closed = w.overCode
      if w.fair: sendFrames wsFrame(8, 0x80, "\x03\xE8", 1)

    if client.moved or other.moved or working() or waiting.len > 0: quiet = 0
    else: inc quiet
    if passes > 4000:
      w.fair = false
      return false
    if not accepted: return quiet < quietPasses
    if client.toSend.len > 0 or waiting.len > 0: return true
    if waits > 0:
      dec waits
      return true
    if not c.done:
      step()
      return true
    quiet < quietPasses)

  if overH2:
    p.read(client.got)
    w.readFrames(p.streams[id].body)
  elif accepted: w.readFrames(client.got)
  doAssert other.got.startsWith("HTTP/1.1 200") and other.got.endsWith("ok"),
    "the other client was not served"
  doAssert accepted and application != nil, "the handshake failed"
  let a = application
  doAssert a.closes == 1, "onClose was called " & $a.closes & " times"
  if limited:
    # Dropped, as it has read too slowly. If it had closed first, onClose has its own code;
    # then there is no close frame, and more was sent to it than the limit.
    var unread = 0
    for (_, data) in a.sent: unread += data.len + 64         # with what goes around it
    for (_, data) in w.got: unread -= data.len
    if a.code == 1006 or (w.closed >= 0 and not w.over and unread > backlogLimit):
      w.fair = false
      cutOff = true
  if w.overCode == 1011 and w.wasAsked and not a.raised:
    w.fair = false                               # its answer to a ping was held up too long
  if w.fair and not limited:
    doAssert beside.len == others.len, "a WebSocket that never reached the application"
  for (path, got) in beside:
    for (id, sent) in others:
      if path != "/beside" & $id: continue
      doAssert got.len <= sent[].len and got == sent[][0 ..< got.len],
        "a WebSocket got what was sent to another"
      let echo = Ws(fair: true, closed: -1)        # it pings nobody
      echo.readFrames(p.streams[id].body)
      if w.fair and not limited and got.len < sent[].len:
        doAssert echo.overCode == 1011 and echo.wasAsked, "messages to another got lost"
      doAssert echo.got.len <= got.len and echo.got == got[0 ..< echo.got.len],
        "another answer than its own"
  if goodUntil >= 0:
    doAssert a.got.len <= goodUntil and a.got == w.sent[0 ..< a.got.len],
      "a message from a frame that breaks the rules, or after it"
    # Cut off while the application paused, the server has not seen the broken frame.
    if not a.ended and not cutOff and passes <= 4000:
      doAssert a.code in [1002, 1007], "onClose says " & $a.code & " for broken frames"
  if w.fair:
    doAssert a.got.len <= w.sent.len and a.got == w.sent[0 ..< a.got.len],
      "the application got other messages than were sent"
    if neverListens: doAssert a.got.len == 0
    elif not a.ended: doAssert a.got.len == w.sent.len, "messages got lost on the way in"
    doAssert w.got.len <= a.sent.len and w.got == a.sent[0 ..< w.got.len],
      "the client got other messages than were sent"
    if a.owedDrain and w.closed < 0 and not a.ended:
      doAssert a.drained, "onDrain was not called"
    if not a.aborted:
      # What a client may not see: answers after it has closed.
      if w.closed < 0 or a.ended: doAssert w.got.len == a.sent.len, "messages got lost on the way out"
      doAssert w.over, "no close frame"
      if a.raised: doAssert w.overCode == 1011, "close code " & $w.overCode & " for a raise"
      elif a.ended: doAssert w.overCode == 4000 or w.closed != 4000
    if w.closed >= 0 and not a.ended and w.overCode notin [1001, 1006]:
      doAssert a.code == w.closed, "onClose says " & $a.code & " for " & $w.closed
  if w.packed:
    w.inflator.close()
    w.deflator.close()
  client.close()
  other.close()
