## Fuzz target: HTTP/3 over a real QUIC connection, through the real event loop.
##
## The input is a script of what the client does on its streams: requests, uploads, resets,
## WebSockets, and any bytes instead. A client that has kept to the rules gets every answer,
## complete, and its connection still works at the end. Another client, over TCP, is served
## whatever this one does. What happens to the datagrams is fuzz_quic's business.
include ./loopharness
include ./app
include ./h3harness
import vortex/gzip

const
  paths = ["/ok", "/echo", "/defer", "/large", "/stream", "/S22", "/S1", "/b", "/B", "/pre",
           "/raise", "/abort", "/none", "/k", "/i", "/h%0d%0aX:", "/j?a=1", "/x%0a",
           "/stream11"]
  methods = ["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"]
  someFields = [("cookie", "a=1"), ("cookie", "b=2"), ("accept-encoding", "gzip"),
                ("expect", "100-continue"), ("te", "trailers"), ("priority", "u=1, i"),
                ("x-long", "0123456789012345678901234567890123456789"),
                ("content-type", "application/x-www-form-urlencoded")]
  badFields = [("connection", "close"), ("Upper", "x"), ("te", "gzip"), ("x-nl", "a\nb"),
               (":path", "/again"), ("transfer-encoding", "chunked"), ("", "x"),
               ("content-length", "7"), ("x-sp ", "1"), (":unknown", "x"), ("host", "b"),
               ("content-length", "-1")]
  tableFields = [("x-a", "1"), ("cookie", "a=1"), ("accept-encoding", "gzip"),
                 ("x-long", "0123456789012345678901234567890123456789"), ("x-empty", "")]
  limited = ["/m", "/M", "/up", "/Up", "/M-begins", "/U-begins", "/U!", "/U-begins!"]      ## with a limit of their own, see routeLimit
  refused = [("PROPFIND", 501), ("CONNECT", 501), ("POST", 413)]
    ## Requests that the application never sees, and the answer.

type Sent = ref object
  id: int64
  meth: string
  path: string
  size, declared: int           ## of its body
  done: bool                    ## the client has ended its side
  dropped: bool                 ## or reset the stream
  ws: bool
  echoes: string                ## the WebSocket frames that the server is to send
  status: int                   ## that the server has to answer with, 0: any
  field: (string, string)       ## that the application has to see

proc checkFrames(raw: string, ended: bool) =
  ## The frames of a response: heads, then data, then trailers, and nothing else.
  var at = 0
  var heads = 0
  var data, trailers = false
  proc num(at: var int): int =
    if at >= raw.len: return -1
    let n = 1 shl (ord(raw[at]) shr 6)
    if at + n > raw.len: return -1
    result = ord(raw[at]) and 63
    for i in 1 ..< n: result = result shl 8 or ord(raw[at + i])
    at += n
  while at < raw.len:
    var p = at
    let kind = num(p)
    let size = if kind >= 0: num(p) else: -1
    if size < 0 or p + size > raw.len: break
    case kind
    of 0:
      doAssert heads > 0 and not trailers, "DATA before the head or after the trailers"
      data = true
    of 1:                                        # early hints, the head, the trailers
      doAssert not trailers, "a field section after the trailers"
      inc heads
      trailers = data
    else: doAssert false, "a frame of type " & $kind & " in a response"
    at = p + size
  if ended: doAssert at == raw.len, "a response that ends inside a frame"

fuzzMain:
  if input.len < 3: return
  var c = Cursor(data: input)
  let opts = c.nextByte or c.nextByte shl 8
  fuzzStep = [0, 0, 0, 60_000][opts and 3]
  let maxStreams = if (opts and 4) != 0: 4 else: 100
  var config = quicConfig()
  # The second with a small window of the connection: bodies wait for each other then.
  config.maxBodySize = if (opts and 8) == 0: 1_000_000 elif (opts and 16384) == 0: 100 else: 20_000
  let atOnce = if (opts and 32768) != 0: 8 else: 1      # steps in one pass
  config.maxHeaderSize = if (opts and 16) != 0: 300 else: 16384
  config.maxConcurrentStreams = maxStreams
  config.maxResetStreams = if (opts and 32) != 0: 3 else: 512
  if (opts and 64) != 0: config.h3StreamWindow = 2000
  # Bodies for so much wait for each other's handlers, or the client for credit.
  if (opts and 16384) != 0: config.h3ConnWindow = 65536
  config.compress = (opts and 128) != 0
  let window = if (opts and 256) != 0: 3000 else: 0     # all that it takes on a stream
  let grows = (opts and 512) != 0                       # but for more, little by little
  seedRandom(uint64(opts) + 7)

  let files = (opts and 1024) != 0          # one that is streamed, for /none

  newRun()
  tracks = (opts and 2048) != 0
  holds = (opts and 4096) != 0
  config.responseTimeout = if (opts and 8192) != 0: 30 else: 0
  if files: serveAFile()
  var fair = true
  var refusable = false                 # a body or a head over the limit
  var uploaded = 0                      # DATA, on all streams
  var client: H3Raw
  var other: Client
  var sent: seq[Sent]
  var ready, asked, left, moved, spoken = false
  var quiet, waits, seen, resets = 0
  var last: Sent

  proc pickSent(c: var Cursor): Sent =
    if sent.len == 0: Sent(id: -1, done: true) else: sent[c.nextByte mod sent.len]

  proc open(meth: string): Sent =
    ## nil: the server allows no more streams now.
    result = Sent(id: client.tryOpen(), meth: meth)
    if result.id < 0: return nil
    sent.add result

  var encoder = -1'i64                  # our QPACK encoder stream
  var table: seq[(string, string)]      # what we have put into the server's dynamic table

  proc inserted(): int =
    ## Of those, the ones that the server says it has (RFC 9204 4.4).
    for id in [7'i64, 11]:
      let raw = client.received(id)
      if raw.len == 0 or raw[0] != '\3': continue
      var at = 1
      while at < raw.len:
        let first = ord(raw[at])
        let mask = if first >= 128: 127 else: 63
        var n = first and mask
        inc at
        if n == mask:
          var shift = 0
          while true:
            if at >= raw.len: return
            n += (ord(raw[at]) and 127) shl shift
            shift += 7
            inc at
            if ord(raw[at - 1]) < 128: break
        if first < 64: result += n
        doAssert result <= table.len or not fair, "more entries than were sent"

  proc fromTable() =
    ## A request with a field that is an entry of the dynamic table. The server lets no
    ## request wait for one, so only for what it has.
    let count = if table.len > 0: inserted() else: 0
    let which = c.nextByte
    let path = c.pick(paths)
    if count == 0 or which >= 200:                 # one more entry
      if table.len >= 20: return
      if encoder < 0:
        encoder = client.openUni()
        if encoder < 0: return
        client.send(encoder, "\2" & prefixed(0x20, 5, 4096))
      let (name, value) = tableFields[which mod tableFields.len]
      table.add (name, value)
      client.send(encoder, prefixed(0x40, 5, name.len) & name & prefixed(0, 7, value.len) & value)
      waits = 5
      return
    let s = open("GET")
    if s == nil: return
    if config.maxHeaderSize == 300: refusable = true
    let at = which mod count
    s.field = table[at]
    s.done = true
    # Required Insert Count, and the Base is the same: the entry is the last before it.
    let head = prefixed(0, 8, at + 2) & "\0" & h3.section(h3.request("GET", path)).substr(2) &
               "\x80"
    client.send(s.id, h3.frame(1, head), true)

  proc refusedRequest() =
    let (meth, status) = c.pick(refused)
    if config.maxHeaderSize == 300: return
    let s = open(meth)
    if s == nil: return
    s.status = status
    s.done = status == 501
    client.send(s.id, h3.headers(
      if meth == "CONNECT": @[(":method", meth), (":protocol", "connect-udp"),
                              (":scheme", "https"), (":authority", "localhost"), (":path", "/ok")]
      else: h3.request(meth, "/ok", if status == 413: @[("content-length", "2000000")]
                                    else: @[])), s.done)

  proc toLimited() =
    ## A body for a route with a limit of its own, which may say how long it is.
    let path = c.pick(limited)
    let flags = c.nextByte
    let size = c.nextByte * (if (flags and 4) != 0: 20 else: 1)
    let s = open("POST")
    if s == nil: return
    if size > routeLimit(path): refusable = true
    s.path = path
    s.size = size
    s.done = (flags and 2) != 0
    uploaded += size
    if uploaded > max(config.maxBodySize, config.h3ConnWindow): refusable = true
    var fields: h3.Fields
    if (flags and 1) != 0:
      s.declared = size
      fields.add ("content-length", $size)
      if not s.done: fair = false                  # it may end with another length
    client.send(s.id, h3.headers(h3.request("POST", path, fields)))
    if (flags and 8) != 0:                         # in two frames
      client.send(s.id, h3.data(pattern(size div 2)))
      client.send(s.id, h3.data(pattern(size - size div 2)), s.done)
    else: client.send(s.id, h3.data(pattern(size)), s.done)

  proc badTrailers() =
    let s = pickSent(c)
    let field = c.pick(badFields)
    if s.done or s.dropped or s.ws: return
    fair = false
    s.done = true
    client.send(s.id, h3.headers([("x-trailer", "1"), field]), true)

  proc step() =
    when defined(fuzzTrace):
      echo "pass ", passes, " step ", ord(c.data[c.pos]) mod 18, " at ", c.pos, " streams ",
        sent.len, " fair ", fair
    let what = c.nextByte
    case what                                      # the others keep their numbers
    of 252, 253: fromTable(); return
    of 251: toLimited(); return
    of 254: refusedRequest(); return
    of 255: badTrailers(); return
    else: discard
    case what mod 18
    of 0, 1, 2:                                    # a request
      var path = c.pick(paths)
      if files and path == "/none": path = "/file"
      let flags = c.nextByte
      let meth = methods[(flags and 7) mod methods.len]
      var fields: h3.Fields
      if (flags and 32) != 0: fields.add c.pick(someFields)
      if (flags and 64) != 0: fields.add c.pick(someFields)
      if config.maxHeaderSize == 300 or ("expect", "100-continue") in fields: refusable = true
      let s = open(meth)
      if s == nil: return
      s.path = path
      s.done = (flags and 16) != 0
      client.send(s.id, h3.headers(h3.request(meth, path, fields)), s.done)
    of 3, 4:                                       # some of its body
      let s = pickSent(c)
      let size = c.nextByte * 70
      let fin = c.chance(2)
      if s.done or s.dropped or s.ws: return
      uploaded += size
      s.size += size
      if config.maxBodySize < 1_000_000 or (routeLimit(s.path) >= 0 and s.size > routeLimit(s.path)) or
          uploaded > max(config.maxBodySize, config.h3ConnWindow): refusable = true
      let text = h3.data(pattern(size))
      if (size and 8) != 0:                        # cut inside the frame
        for piece in text.slices(size): client.send(s.id, piece)
        if fin: client.send(s.id, "", true)
      else: client.send(s.id, text, fin)
      s.done = fin
    of 5:
      let s = pickSent(c)
      if s.id < 0 or s.dropped: return
      if config.maxResetStreams == 3: fair = false
      s.dropped = true
      inc resets
      if resets > 200: fair = false                # a flood, see maxResetStreams
      if c.chance(2): client.abandon(s.id)
      else: client.resetOurs(s.id)
    of 6:                                          # trailers
      let s = pickSent(c)
      if s.done or s.dropped or s.ws: return
      s.done = true
      client.send(s.id, h3.headers([("x-trailer", "1")]), true)
    of 7:                                          # a WebSocket, or a message on it
      let s = if c.chance(3): nil else: pickSent(c)
      if s == nil:
        let fresh = open("CONNECT")
        if fresh == nil: return
        fresh.ws = true
        if config.maxHeaderSize == 300: refusable = true
        client.send(fresh.id, h3.headers(h3.connectWs("/ws")))
      elif s.ws and not s.done and not s.dropped:
        let n = c.nextByte mod 100
        let text = pattern(n)
        client.send(s.id, h3.data("\x81" & char(0x80 or n) & "\0\0\0\0" & text))
        s.echoes.add "\x81" & char(n) & text
    of 8:                                          # a frame that says nothing, allowed
      let s = pickSent(c)
      if s.done or s.dropped: return
      client.send(s.id, h3.frame(0x21 + 0x1f * uint64(c.nextByte), c.nextBytes(c.nextByte)))
    of 9:                                          # PRIORITY_UPDATE
      let id = if c.chance(2): uint64(c.nextByte) * 4 else: uint64(max(0, pickSent(c).id))
      if id >= uint64(maxStreams) * 4: fair = false
      client.send(client.control, h3.frame(0xF0700, h3.varint(id) & "u=" & $(c.nextByte mod 8)))
    of 10:                                         # a request that is wrong
      let s = open("POST")
      if s == nil: return
      fair = false
      s.done = c.chance(2)
      client.send(s.id, h3.headers(h3.request("POST", c.pick(paths), [c.pick(badFields),
                                              c.pick(someFields)])), s.done)
    of 11:                                         # any frame on a request stream
      let s = if c.chance(2): open("") else: pickSent(c)
      if s == nil or s.id < 0 or s.done or s.dropped: return
      fair = false
      client.send(s.id, h3.frame(uint64(c.nextByte), c.nextBytes(c.nextByte)), c.chance(3))
    of 12:                                         # any bytes on one
      let s = if c.chance(2): open("") else: pickSent(c)
      if s == nil or s.id < 0 or s.done or s.dropped: return
      fair = false
      client.send(s.id, c.nextBytes(c.nextByte), c.chance(3))
    of 13:                                         # any on the control stream, or a second
      fair = false
      if c.chance(3): client.send(client.openUni(), "\0" & h3.frame(4, ""))
      elif c.chance(2): client.send(client.control, h3.frame(uint64(c.nextByte),
                                                             c.nextBytes(c.nextByte)))
      else: client.send(client.control, c.nextBytes(c.nextByte), c.chance(4))
    of 14:                                         # a stream of another type, QPACK's too
      fair = false
      let id = client.openUni()
      if id >= 0: client.send(id, c.nextBytes(1 + c.nextByte), c.chance(3))
    of 15: waits = 1 + c.nextByte mod 20
    of 16:
      if c.chance(3):                              # time goes by
        fair = false
        seconds += 1 + c.nextByte mod 90
      else:
        moved = true
        if c.chance(2): client.rebind()
        else: discard client.migrate()
      waits = 20
    else:
      if c.chance(3) and not left:
        fair = false
        left = true
        client.leave()

  proc drive(): bool =
    ## Did anything arrive, or go out? An upload through a small window takes many passes in
    ## which the server has nothing to say but that it may go on.
    if grows and window > 0 and passes mod 3 == 0 and client.closed == -1:
      for s in sent:
        if not s.dropped and not client.ended(s.id): client.grow(s.id, 5000)
    client.poll(0)
    var n = int(client.closed != -1) + client.serverControl + client.sentLen
    for s in sent: n += client.receivedLen(s.id) + int(client.ended(s.id)) + int(client.resetCode(s.id))
    result = n != seen
    seen = n

  atStop = proc () = discard drive()
  serve(config, app, bodyAsItComes, proc (): bool =
    if passes == 1:
      client = h3Begin(udpPort, window)
      other = newClient()
      other.toSend = @["GET /canary HTTP/1.1\r\nHost: canary\r\n\r\n"]
      return true
    other.pass()
    if drive() or other.moved or working(): quiet = 0
    else: inc quiet
    if not ready:
      if client.handshaked:
        ready = true
        client.control = client.openUni()
        client.send(client.control, "\0" & h3.frame(4, ""))
      else: doAssert passes < 2000 and client.closed == -1, "no handshake"
      return true
    if passes > 6000:
      fair = false
      return false
    if waits > 0:
      dec waits
      return true
    if not c.done and client.closed == -1:
      for _ in 1 .. atOnce:
        if not c.done and waits == 0: step()
      quiet = 0                                    # what it sent has yet to be answered
      return true
    if moved and not spoken and fair and client.closed == -1:
      # The server finds out where the client is now when that says something.
      spoken = true
      quiet = 0
      client.send(client.control, h3.frame(0x21, ""))
    if quiet < (if moved: quietMoved else: quietQuic): return true
    if not asked and fair and client.closed == -1:
      asked = true
      quiet = 0
      var busy = 0
      for s in sent: busy += ord(s.dropped or not (s.done and client.ended(s.id)))
      last = open("GET")
      doAssert last != nil or busy >= maxStreams, "no more streams, with " & $busy & " in use"
      if last != nil:
        last.done = true
        client.send(last.id, h3.headers(h3.request("GET", "/ok")), true)
        return true
    false, quic = true)

  checkCompleted(config.compress, sent.len + 1)
  doAssert other.got.startsWith("HTTP/1.1 200") and other.got.endsWith("ok"),
    "the other client was not served"
  var arrived: Table[int, bool]                    # answers, and whether all of them came
  for s in sent:
    checkFrames(client.received(s.id), client.ended(s.id))
    let r = client.answer(s.id)
    let tag = r.fields.get("x-seq")
    if s.ws:
      if fair and r.status == 200 and not s.dropped and (window == 0 or grows):
        doAssert r.body.startsWith(s.echoes), "the WebSocket does not echo"
      continue
    if s.status > 0:
      doAssert tag.len == 0, "the application was asked for what the server has to refuse"
      if fair and not s.dropped and (window == 0 or grows):
        doAssert r.status == s.status, $r.status & " for " & s.meth
    if tag.len == 0: continue
    let a = answers[parseInt(tag)]
    if s.field[0].len > 0:
      doAssert s.field in a.fields, "a field of the dynamic table got lost: " & $s.field
    doAssert s.meth.len == 0 or s.meth == $a.meth
    arrived[parseInt(tag)] = r.ended or s.dropped
    if r.ended:
      doAssert a.whole or a.refused or a.meth == HttpHead,
        "a response that the application did not finish: " & a.target
      if a.whole and a.meth != HttpHead:
        let body = if r.fields.get("content-encoding") == "gzip": gunzip(r.body, 1_000_000).data
                   else: r.body
        doAssert body == a.body, "a body that the application did not send: " & a.target
  # What the server has to refuse counts as if the client had reset it.
  if refusable and sent.len > (if config.maxResetStreams == 3: 3 else: 200): fair = false
  if fair:
    doAssert inserted() == table.len, "the server does not tell what it has in its table"
    doAssert client.closed in [-1'i64, 0x100], "closed with " & $client.closed & " on a fair client"
    for s in sent:
      if s.path.len > 0:
        let r = client.answer(s.id)
        let limit = if routeLimit(s.path) >= 0: routeLimit(s.path) else: config.maxBodySize
        if r.status == 413:
          doAssert max(s.size, s.declared) > limit, "413 for " & $s.size & " bytes to " & s.path
        elif s.path in limited and not s.path.endsWith("!") and s.size <= limit and s.done and
            not s.dropped and not refusable and (window == 0 or grows):
          doAssert r.status == 200, $r.status & " for a body within the limit of " & s.path
        let tag = r.fields.get("x-seq")
        if tag.len > 0 and s.done and not s.dropped and answers[parseInt(tag)].inputEnded:
          doAssert answers[parseInt(tag)].input.len == s.size, "a body was cut: " & s.path
      let code = client.resetCode(s.id)
      if code >= 0 and not refusable and not s.dropped:
        # H3_NO_ERROR, H3_REQUEST_CANCELLED or H3_INTERNAL_ERROR.
        # H3_REQUEST_REJECTED is for uploads that are too much, one or all together.
        doAssert code in [0x100'i64, 0x10c, 0x102] or
          (code == 0x10b and uploaded > max(config.maxBodySize, config.h3ConnWindow)), "a stream reset with " & $code
    if window == 0 or grows:
      for i, a in answers:
        if a.whole and i in arrived:
          doAssert arrived[i], "an answer got lost: " & $a.meth & " " & a.target
  if asked and fair and last != nil:
    let r = client.answer(last.id)
    doAssert r.status == 200 or refusable,
      "the connection does not work any more: " & $r & ", closed " & $client.closed
  client.close()
  other.close()
