## Fuzz target: a whole HTTP/2 connection, through the real event loop.
##
## The input is a script of what the client does: requests, uploads, resets, windows,
## settings, and broken frames. h2peer.nim checks all that the server sends. A client that has
## kept to the rules gets every answer, complete, and its connection still works at the end.
## Another client is served whatever this one does.
include ./loopharness
include ./app
include ./h2peer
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
  limited = ["/m", "/M", "/up", "/Up"]      ## with a limit of their own, see routeLimit
  sizes = [0'u32, 1, 100, 1000, 65535, 1_000_000, 0x7fffffff, 0xffffffff'u32]

proc pickStream(c: var Cursor, p: Peer): uint32 =
  ## Mostly one that exists.
  let n = c.nextByte
  if n < 250 and p.streams.len > 0:
    var i = n mod p.streams.len
    for id in p.streams.keys:
      if i == 0: return id
      dec i
  uint32(n)

fuzzMain:
  if input.len < 3: return
  var c = Cursor(data: input)
  let opts = c.nextByte or c.nextByte shl 8
  let small = (opts and 1) != 0
  let p = newPeer(grants = (opts and 2) != 0)
  fuzzStep = [0, 0, 60_000, 3_000_000][opts shr 2 and 3]
  let maxStreams = if (opts and 16) != 0: 4 else: 100
  let config = initVortexConfig(
    numThreads = 1, shutdownGrace = 1, http3 = false,
    maxBodySize = if (opts and 32) != 0: 100 else: 1_000_000,
    maxHeaderSize = if (opts and 64) != 0: 300 else: 16384,
    maxConcurrentStreams = maxStreams,
    maxResetStreams = if (opts and 128) != 0: 3 else: 512,
    h2StreamWindow = if (opts and 256) != 0: 2000 else: 1_000_000,
    h2ConnWindow = if (opts and 512) != 0: 65535 else: 1_000_000,
    compress = (opts and 1024) != 0,
    responseTimeout = if (opts and 32768) != 0: 30 else: 0)
  let cuts = (opts and 2048) != 0

  let files = (opts and 4096) != 0          # one that is streamed, for /none

  newRun()
  tracks = (opts and 8192) != 0
  holds = (opts and 16384) != 0
  if files: serveAFile()
  var client, other: Client
  var quiet, waits = 0
  var asked = false                     # the last request, which shows that it still works
  var last = 0'u32
  var endedEarly = false                # not with the shutdown
  var refusable = false                 # more streams than allowed, a body too large, ...
  var uploaded = 0                      # DATA, on all streams

  proc send(data: string) =
    if data.len == 0: return
    p.noteSent(data)
    if cuts and data.len < 2000:
      for piece in data.slices(splitSeed(data)): client.toSend.add piece
    else: client.toSend.add data

  proc upload(id: uint32, size: int, last: bool) =
    ## DATA, as much as the server allows. All of it in vain if it has ended the stream.
    let s = p.streams.getOrDefault(id)
    if s == nil or s.sentEnd or s.dropped or s.resetBy >= 0 or p.goaway >= 0: return
    let n = int(max(0, min(int64(min(size, 16384)), min(s.upload, p.upload))))
    s.upload -= n
    p.upload -= n
    s.sent += n
    if last: s.sentEnd = true
    send frame(0, if last: 1 else: 0, id, pattern(n))
    uploaded += n
    if config.maxBodySize == 100: refusable = true

  proc toLimited() =
    ## A body for a route with a limit of its own, which may say how long it is.
    let path = c.pick(limited)
    let flags = c.nextByte
    let size = c.nextByte * (if (flags and 4) != 0: 20 else: 1)
    let declares = (flags and 1) != 0
    let last = (flags and 2) != 0
    var open = 0
    for s in p.streams.values:
      if not (s.ended and s.sentEnd) and not s.dropped and s.resetBy < 0: inc open
    if open >= maxStreams or p.goaway >= 0: return
    refusable = true
    let id = p.nextId
    send p.request("POST", path, if declares: @[("content-length", $size)] else: @[],
                   last = false)
    if (flags and 8) != 0:                         # in two frames
      upload(id, size div 2, false)
      upload(id, size - size div 2, last)
    else: upload(id, size, last)
    let s = p.streams[id]
    if declares:
      s.declared = size
      if s.sent != size or not last: p.fair = false     # it may end with another length

  proc step() =
    let what = c.nextByte
    if what == 255:                                # the others keep their numbers
      toLimited()
      return
    case what mod 18
    of 0, 1, 2:                                    # a request
      var open = 0
      for s in p.streams.values:
        if not (s.ended and s.sentEnd) and not s.dropped and s.resetBy < 0: inc open
      if open >= maxStreams: refusable = true
      var path = c.pick(paths)
      if files and path == "/none": path = "/file"
      let flags = c.nextByte
      let meth = methods[(flags and 7) mod methods.len]
      var fields: seq[(string, string)]
      if (flags and 32) != 0: fields.add c.pick(someFields)
      if (flags and 64) != 0: fields.add c.pick(someFields)
      if config.maxHeaderSize == 300: refusable = true
      if fields.len > 0 and ("expect", "100-continue") in fields: refusable = true
      send p.request(meth, path, fields, last = (flags and 16) != 0,
                     parts = if (flags and 128) != 0: 1 + c.nextByte mod 5 else: 1)
    of 3, 4: upload(c.pickStream(p), c.nextByte * 70, last = c.chance(2))
    of 5:
      let id = c.pickStream(p)
      if id notin p.streams: p.fair = false
      if (opts and 128) != 0: p.fair = false         # only three are allowed
      send frame(3, 0, id, "\0\0\0" & char(c.nextByte))
    of 6:                                          # more credit
      let id = if c.chance(2): 0'u32 else: c.pickStream(p)
      let n = c.pick(sizes)
      if n == 0 or n > 1_000_000 or (id != 0 and id notin p.streams): p.fair = false
      var t = ""
      t.add32 n
      send frame(8, 0, id, t)
    of 7:
      var t = ""
      for _ in 0 ..< c.nextByte mod 4:
        let id = uint16(c.nextByte mod 10)
        let value = c.pick(sizes)
        t.addSetting(id, value)
        if id == setEnablePush and value > 1: p.fair = false
        if id == setInitialWindowSize and value > 0x7fffffff'u32: p.fair = false
        if id == setMaxFrameSize and (value < 16384 or value > 0xffffff): p.fair = false
        # So little at a time is what vortex takes for a flood (isWindowDribble).
        if id == setInitialWindowSize and value < 1000: p.fair = false
        if id == setEnableConnectProtocol or id == setNoRfc7540Priorities: p.fair = false
      send frame(4, 0, 0, t)
    of 8: send frame(6, 0, 0, pattern(8))
    of 9:                                          # trailers
      let id = c.pickStream(p)
      let s = p.streams.getOrDefault(id)
      if s == nil or s.sentEnd or s.dropped or s.resetBy >= 0: return
      var t = ""
      t.encodeHeader("x-trailer", "1")
      s.sentEnd = true
      send frame(1, 5, id, t)
    of 10:                                         # anything
      p.fair = false
      let typ = c.nextByte
      let flags = c.nextByte
      let id = if c.chance(3): uint32(c.nextByte) else: c.pickStream(p)
      send frame(typ, flags, id, c.nextBytes(c.nextByte))
    of 11:                                         # a request that is wrong
      p.fair = false
      send p.request("POST", c.pick(paths), [c.pick(badFields), c.pick(someFields)],
                     last = c.chance(2))
    of 12: waits = 1 + c.nextByte mod 20
    of 13:                                         # DATA whatever the windows are
      p.fair = false
      let id = c.pickStream(p)
      send frame(0, c.nextByte and 9, id, pattern(c.nextByte * 64))
    of 14:                                         # a header block from the input
      p.fair = false
      let id = p.nextId
      p.nextId += 2
      discard p.open(id)
      send frame(1, c.nextByte or 4, id, c.nextBytes(c.nextByte))
    of 15:                                         # PRIORITY, PRIORITY_UPDATE
      if c.chance(2): send frame(2, 0, c.pickStream(p) or 1, "\0\0\0\0" & char(c.nextByte))
      else: send frame(16, 0, 0, "\0\0\0\1u=" & $(c.nextByte mod 9))
      p.fair = false
    of 16:                                         # time goes by
      p.fair = false
      fuzzNs += int64(1 + c.nextByte mod 90) * 1_000_000_000
      waits = 2
    else:                                          # no frames any more
      p.fair = false
      if c.chance(3): client.halfClose()
      elif c.chance(2): send c.nextBytes(c.nextByte)
      else: send frame(7, 0, 0, "\0\0\0\0\0\0\0\0")

  serve(config, app, bodyAsItComes, proc (): bool =
    if passes == 1:
      client = newClient(if small: 3000 else: high(int))
      other = newClient()
      other.toSend = @["GET /canary HTTP/1.1\r\nHost: canary\r\n\r\n"]
      send connectionPreface & frame(4, 0, 0, "")
      return true
    if passes == 2 and small: smallBuffers()
    client.pass()
    other.pass()
    p.read(client.got)
    if client.ended: endedEarly = true
    if p.owed.len > 0:
      let owed = move p.owed
      send owed
    if client.moved or other.moved or working(): quiet = 0
    else: inc quiet
    if passes > 3000:                 # a byte at a time, as the client's windows are so small
      p.fair = false
      return false
    if client.toSend.len > 0: return true
    if waits > 0:
      dec waits
      return true
    if not c.done:
      step()
      return true
    if quiet < quietPasses: return true
    if not asked and p.fair and not client.ended and p.goaway < 0:
      # Streams that nobody will end still count.
      var open = 0
      for s in p.streams.values:
        if not ((s.ended and s.sentEnd) or s.dropped or s.resetBy >= 0): inc open
      if open < maxStreams:
        asked = true
        last = p.nextId
        quiet = 0
        send p.request("GET", "/ok", [], last = true)
        return true
    false)

  p.read(client.got)
  checkCompleted(config.compress)
  doAssert other.got.startsWith("HTTP/1.1 200") and other.got.endsWith("ok"),
    "the other client was not served"
  var ofStream: Table[int, PeerStream]
  for id, s in p.streams:
    let tag = s.fields.get("x-seq")
    if tag.len == 0: continue
    let a = answers[parseInt(tag)]
    ofStream[parseInt(tag)] = s
    doAssert s.meth.len == 0 or s.meth == $a.meth
    if s.ended:
      doAssert a.whole or a.refused or a.meth == HttpHead,
        "a response that the application did not finish: " & a.target
      if a.whole and a.meth != HttpHead:
        let body = if s.fields.get("content-encoding") == "gzip": gunzip(s.body, 1_000_000).data
                   else: s.body
        doAssert body == a.body, "a body that the application did not send: " & a.target
  # What the server has to refuse counts as if the client had reset it.
  if refusable and p.streams.len > (if (opts and 128) != 0: 3 else: 200): p.fair = false
  if p.fair:
    doAssert p.goaway <= 0, "GOAWAY with error " & $p.goaway & " for a fair client"
    doAssert not endedEarly, "the connection was closed on a fair client"
    for id, s in p.streams:
      let limit = if routeLimit(s.path) >= 0: routeLimit(s.path) else: config.maxBodySize
      if s.status == 413:
        doAssert max(s.sent, s.declared) > limit, "413 for " & $s.sent & " bytes to " & s.path
      let tag = s.fields.get("x-seq")
      if tag.len > 0 and s.sentEnd and answers[parseInt(tag)].inputEnded:
        doAssert answers[parseInt(tag)].input.len == s.sent, "a body was cut: " & s.path
      if s.resetBy > 0 and not refusable and not s.dropped:
        # CANCEL or INTERNAL_ERROR for what the application gave up; STREAM_CLOSED and
        # the like would say that the client did something wrong.
        # REFUSED_STREAM is for uploads beside each other that are too much together.
        doAssert s.resetBy in [int64(errCancel), int64(errInternal)] or
            (s.resetBy == int64(errRefusedStream) and
             uploaded > max(config.maxBodySize, config.h2ConnWindow)),
          "RST_STREAM " & $s.resetBy & " for a fair client"
    if p.grants:
      for i, a in answers:
        if not a.whole or ("Host", "canary") in a.fields: continue
        let s = ofStream.getOrDefault(i)
        if s == nil: continue                          # the client reset it, see below
        doAssert s.dropped or s.ended, "an answer got lost: " & $a.meth & " " & a.target
  if asked:
    let s = p.streams[last]
    doAssert s.status == 200 or refusable, "the connection does not work any more: status " & $s.status &
      ", RST_STREAM " & $s.resetBy & ", GOAWAY " & $p.goaway & ", ended " & $client.ended
  client.close()
  other.close()
