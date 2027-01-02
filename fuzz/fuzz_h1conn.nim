## Fuzz target: a whole HTTP/1.1 connection, through the real event loop.
##
## The input is a few option bytes and what the client then sends. However it is cut up, the
## application must see the same requests and the client get the same answers, in order, each
## complete and as the application sent it. A second client is served all the while.
include ./loopharness
import vortex/gzip
include ./app

type Reply = object
  status: int
  fields: seq[(string, string)]
  body: string
  whole: bool                   ## its end was seen
  byClose: bool                 ## which was the end of the connection (HTTP/1.0)

proc get(r: Reply, name: string): string =
  for (n, v) in r.fields:
    if cmpIgnoreCase(n, name) == 0: return v

proc readReplies(wire: string, ended: bool, heads = false): tuple[replies: seq[Reply], rest: string] =
  ## A strict client: what it cannot read is a finding. `heads`: it has sent a HEAD.
  var at = 0
  proc line(at: var int): string =
    let e = wire.find("\r\n", at)
    if e < 0:
      at = -1
      return
    result = wire.substr(at, e - 1)
    doAssert '\n' notin result and '\r' notin result and '\0' notin result,
      "a bare CR, LF or a NUL in a response head"
    at = e + 2
  while at < wire.len:
    var r: Reply
    var p = at
    let status = line(p)
    if p < 0: break
    doAssert status.startsWith("HTTP/1.1 ") and status.len >= 13, "no status line: " & status
    r.status = parseInt(status[9 .. 11])
    while true:
      let l = line(p)
      if p < 0 or l.len == 0: break
      let colon = l.find(':')
      doAssert colon > 0 and l[colon - 1] notin {' ', '\t'}, "no field: " & l
      r.fields.add (l[0 ..< colon], l[colon + 1 .. ^1].strip(chars = {' ', '\t'}))
    if p < 0: break
    if r.status div 100 == 1 and r.status != 101:
      at = p
      continue
    let seqText = r.get("x-seq")
    # Of a request that vortex refuses there is no record. No error text begins like this.
    let headOnly = if seqText.len > 0: answers[parseInt(seqText)].meth == HttpHead
                   else: heads and wire.continuesWith("HTTP/1.1 ", p)
    if headOnly or r.status in [204, 304, 101]: r.whole = true
    elif r.get("transfer-encoding") == "chunked":
      doAssert r.get("content-length") == "", "both framings"
      while true:
        let l = line(p)
        if p < 0: break
        let size = parseHexInt(l)
        if size == 0:
          while true:                                  # trailers
            let t = line(p)
            if p < 0: break
            if t.len == 0:
              r.whole = true
              break
            let colon = t.find(':')
            doAssert colon > 0, "no trailer: " & t
            if t[0 ..< colon] == "x-sum" and r.get("content-encoding") == "":
              doAssert parseInt(t[colon + 1 .. ^1].strip) == r.body.len
          break
        r.body.add wire.substr(p, p + size - 1)
        if p + size + 2 > wire.len:
          p = -1
          break
        doAssert wire.substr(p + size, p + size + 1) == "\r\n", "a chunk without its end"
        p += size + 2
    elif r.get("content-length").len > 0:
      let size = parseInt(r.get("content-length"))
      r.body = wire.substr(p, p + size - 1)
      r.whole = r.body.len == size
      p += size
    else:                                              # to the end of the connection
      r.body = wire.substr(p)
      r.whole = ended
      r.byClose = true
      p = wire.len
    result.replies.add r
    if not r.whole: return
    at = p
  result.rest = wire.substr(at)

type Seen = object
  ## Up to the first request whose body the application took as it came and did not get to
  ## the end (`limited`): with all of the input at hand, a broken body is refused before.
  asked: seq[(HttpMethod, string, seq[(string, string)], string)]
  got: seq[(int, string)]
  limited: bool

const canary = "GET /canary HTTP/1.1\r\nHost: canary\r\n\r\n"

proc converse(config: VortexConfig, pieces: seq[string], options: int): Seen =
  newRun()
  tracks = (options and 16384) != 0
  holds = (options and 32768) != 0
  var client, other: Client
  var quiet = 0
  let small = (options and 1) != 0
  let leaves = (options and 2) != 0             # half closes when it has sent all
  let breaksOff = leaves and small and (options and 8192) != 0     # or is gone then
  let idles = tracks and holds                  # says nothing for a long time at the end
  var leaps = 0
  var closed = false                            # before the shutdown
  serve(config, app, bodyAsItComes, proc (): bool =
    if passes == 1:
      client = newClient(if small: 3000 else: high(int))
      client.toSend = pieces
      other = newClient()
      other.toSend = @[canary]
      return true
    if passes == 2 and small: smallBuffers()
    client.pass()
    other.pass()
    if client.toSend.len == 0:
      if breaksOff: client.close()
      elif leaves: client.halfClose()
    if client.moved or other.moved or working(): quiet = 0
    else: inc quiet
    if quiet < quietPasses: return true
    closed = client.ended
    if not idles or leaps == 2: return false
    inc leaps
    seconds = 14                                # longer than any of the timeouts
    quiet = 0
    true)
  checkCompleted(config.compress)
  let (canaries, _) = readReplies(other.got, other.ended)
  doAssert canaries.len == 1 and canaries[0].status == 200 and canaries[0].body == "ok",
    "the other client was not served"
  if breaksOff:
    other.close()
    return Seen(limited: true)
  let (replies, rest) = readReplies(client.got, client.ended, "HEAD " in pieces.join)
  if idles:
    var talks = false                           # a WebSocket gets pings
    for r in replies: talks = talks or r.status == 101
    doAssert closed or talks, "a connection that nothing happens on is never closed"
  var last = -1
  for r in replies:
    let tag = r.get("x-seq")
    if tag.len > 0:
      let n = parseInt(tag)
      doAssert n > last, "answers out of order, or one twice"
      last = n
      let a = answers[n]
      if r.whole:
        doAssert a.whole or a.refused or r.byClose or a.meth == HttpHead, "a response that the application did not finish"
        if a.meth != HttpHead and a.whole:
          let body = if r.get("content-encoding") == "gzip": gunzip(r.body, 1_000_000).data
                     else: r.body
          doAssert body == a.body, "a body that the application did not send: " & a.target
  # Nobody answers later than now, so what is finished must have arrived.
  if not client.ended and replies.len == 0 and rest.len > 0:
    doAssert false, "half a response head: " & rest
  for i, a in answers:
    if ("Host", "canary") in a.fields: continue
    if not a.inputEnded: result.limited = true
    if not result.limited: result.asked.add (a.meth, a.target, a.fields, a.input)
    if a.whole:
      var found = false
      for r in replies:
        if r.get("x-seq") == $i: found = r.whole
      doAssert found, "an answer got lost: " & $a.meth & " " & a.target
  for i, r in replies:
    # Of one that the application broke off, more or less may have gone out before. Over
    # HTTP/1.0 it may look whole.
    let tag = r.get("x-seq")
    let broken = not r.whole or (r.byClose and tag.len > 0 and not answers[parseInt(tag)].whole)
    if not broken and (not result.limited or i < result.asked.len):
      result.got.add (r.status, r.body)
  client.close()
  other.close()

fuzzMain:
  if input.len < 2: return
  let opts = ord(input[0]) or ord(input[1]) shl 8
  let wire = input.substr(2)
  fuzzStep = [0, 0, 60_000, 3_000_000][opts shr 2 and 3]
  var config = initVortexConfig(
    numThreads = 1, shutdownGrace = 1, http3 = false,
    maxBodySize = if (opts and 16) != 0: 100 else: 100_000,
    maxHeaderSize = if (opts and 32) != 0: 200 else: 16384,
    initialBufferSize = if (opts and 64) != 0: 256 else: 8192,
    maxRequestsPerSocket = if (opts and 128) != 0: 3 else: 0,
    securityHeaders = (opts and 256) != 0,
    proxyProtocol = if (opts and 512) != 0: ProxyProtocol.Optional
                    else: ProxyProtocol.Disabled,
    decompressRequest = (opts and 1024) != 0,
    compress = (opts and 2048) != 0,
    # The client is a proxy then, and says who is behind it.
    trustedProxies = if (opts and 4096) != 0: @["127.0.0.0/8", "10.0.0.0/8", "2001:db8::/32"]
                     else: @[],
    forwardedHeaders = if (opts and 8192) != 0: ForwardedHeaders.Forwarded
                       else: ForwardedHeaders.XForwarded)
  if (opts and 49152) == 49152:
    for t in [addr config.responseTimeout, addr config.headerTimeout, addr config.bodyTimeout,
              addr config.keepAliveTimeout, addr config.writeTimeout]: t[] = 10
  let whole = converse(config, @[wire], opts)
  var pieces: seq[string]
  for piece in wire.slices(splitSeed(wire)): pieces.add piece
  # Byte by byte a large input takes too many passes.
  if pieces.len < 2000:
    let cut = converse(config, pieces, opts)
    var (a, b) = (cut, whole)
    if a.limited or b.limited:
      let n = min(a.asked.len, b.asked.len)
      for x in [addr a, addr b]:
        x.asked.setLen n
        x.got.setLen min(n, x.got.len)
    doAssert a.asked == b.asked, "the cuts change the requests:\n" & $a.asked & "\n" & $b.asked
    doAssert a.got == b.got, "the cuts change the answers:\n" & $a.got & "\n" & $b.got
