## The callbacks that a request, a response or a WebSocket gets at its end, and those
## that tell of a drained one, when they end or write to others: each is made once,
## for a request that is still there, and not nested without limit.

import std/[unittest, asyncdispatch, atomics, httpcore, net, os, posix, strutils]
import vortex
import vortex/[server, connection]
import vortex/http2/frames
import ./helper, ./h2client

const n = 2 * maxCallDepth       ## callbacks, each making the next

type
  Act = ref object
    call: proc () {.gcsafe.}
  Bomb = object                  ## its end makes the call
    act: Act
  BombRef = ref Bomb

proc `=destroy`(b: Bomb) =
  if b.act != nil:
    try: {.cast(raises: []), cast(gcsafe).}: b.act.call()
    finally: `=destroy`(b.act)

var
  acts {.threadvar.}: seq[proc () {.gcsafe.}]     ## `next` runs the first
  kept {.threadvar.}: seq[(Request, Response)]
  rooms {.threadvar.}: seq[WebSocket]
  lines {.threadvar.}: seq[string]
  depth {.threadvar.}: int
  deepest, arrived, calls, errors: Atomic[int]
  gate, got, busy: Atomic[bool]

proc waitFor(v: var Atomic[int], want: int): bool =
  for _ in 1 .. 1500:
    if v.load >= want: return true
    sleep 10
  v.load >= want

proc waitFor(v: var Atomic[bool]): bool =
  for _ in 1 .. 1500:
    if v.load: return true
    sleep 10

proc next() {.gcsafe.} =
  calls.atomicInc
  inc depth
  deepest.store max(deepest.load, depth)
  if acts.len > 0:
    let act = acts[0]
    acts.delete 0
    act()
  dec depth

proc bang() {.gcsafe.} =
  let none = newSeq[int](1)
  discard none[none.len + 2]

# Procs that make one closure each, as the closures of a proc share what they
# captured, which then lives as long as the last of them.

proc sends(ws: WebSocket, data: string): proc () {.gcsafe.} =
  result = proc () {.gcsafe.} = ws.send(data)

proc sinkWith(act, last: proc () {.gcsafe.}): BodyCb =
  let b = BombRef(act: Act(call: act))
  result = proc (d: openArray[char], isLast: bool) {.gcsafe.} =
    if b != nil and isLast and last != nil: last()

proc goneWith(act: proc () {.gcsafe.}): proc (r: Request) {.gcsafe.} =
  let b = BombRef(act: Act(call: act))
  result = proc (r: Request) {.gcsafe.} = discard b != nil

proc drainWith(act: proc () {.gcsafe.},
               call: proc (r: Response) {.gcsafe.}): proc (r: Response) {.gcsafe.} =
  let b = BombRef(act: Act(call: act))
  result = proc (r: Response) {.gcsafe.} =
    if b != nil: call(r)

proc logs(line: string): proc () {.gcsafe.} =
  result = proc () {.gcsafe.} = lines.add line

proc raises() {.gcsafe.} =
  raise newException(ValueError, "")

proc answers(res: Response, body: string): proc () {.gcsafe.} =
  result = proc () {.gcsafe.} = res.send(Http200, body)

proc limitBuffer(fd: int32) =
  ## Linux may buffer megabytes for a peer that does not read, unless told not to.
  var size = cint(8192)
  doAssert setsockopt(SocketHandle(fd), SOL_SOCKET, SO_SNDBUF, addr size,
                      SockLen(sizeof size)) == 0

proc fill(res: Response) =
  ## More than a peer that does not read will take.
  res.fd.limitBuffer()
  res.sendHead(Http200, "text/plain")
  discard res.write('f'.repeat(2_000_000))

proc hold(req: Request, res: Response, how, id: string) {.gcsafe.} =
  ## Leave the request to `next`.
  let mark = how & " " & id
  proc saw(req: Request) {.gcsafe.} =
    lines.add mark & " path=" & req.path & " x-id=" & req.header("x-id")
    next()
  case how
  of "sink", "lost":
    req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      if last: saw(req)
    acts.add proc () {.gcsafe.} =
      if how == "sink": res.send(Http200, "x")
      else: res.sendHead(Http200, "text/plain")
  of "send", "finish":
    if how == "finish": res.fill()
    res.onDrain proc (r: Response) {.gcsafe.} = saw(req)
    acts.add proc () {.gcsafe.} =
      if how == "finish": res.finish() else: res.send(Http200, "x")
  of "bang":
    req.onBody sinkWith(bang, next)
    acts.add res.answers("")
  of "answers":
    req.onBody sinkWith(next, nil)
    acts.add res.answers("")
  of "drained":
    res.sendHead(Http200, "text/plain")
    acts.add proc () {.gcsafe.} = discard res.write("x")
  of "early":
    # The deepest callback answers it, and waits for its client to say so.
    req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      if not last: return
      if not req.core.deep: next()
      else:
        let (first, answer) = kept[0]
        if first.path == "/keep/up":
          first.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
            lines.add "upload ended"
        answer.send(Http200, "early")
        for _ in 1 .. 1000:
          if got.load: break
          sleep 5
        lines.add "read meanwhile: " & $got.load
        # Many writes, one pending call of its onDrain.
        let other = kept[1][1]
        other.sendHead(Http200, "text/plain")
        other.onDrain proc (r: Response) {.gcsafe.} = calls.atomicInc
        let waiting = req.core.laters.len
        for _ in 1 .. 50: discard other.write("x")
        lines.add "queued: " & $(req.core.laters.len - waiting)
    acts.add proc () {.gcsafe.} = res.send(Http200, "x")
  else: discard
  kept.add (req, res)

proc chat(req: Request) =
  let ws = req.acceptWebSocket()
  rooms.add ws
  ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    calls.atomicInc
    inc depth
    deepest.store max(deepest.load, depth)
    rooms.delete rooms.find(ws)
    let others = rooms
    for o in others: o.send("one left")
    dec depth

proc swapsMessage(ws: WebSocket) =
  let b = BombRef(act: Act(call: logs("message freed")))
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.onMessage = nil
    lines.add "message returns " & $(b != nil)
    calls.atomicInc

proc swapsDrain(ws: WebSocket) =
  let b = BombRef(act: Act(call: logs("drain freed")))
  ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
    ws.onDrain = nil
    lines.add "drain returns " & $(b != nil)
    calls.atomicInc

proc swapsClose(ws: WebSocket) =
  let b = BombRef(act: Act(call: logs("close freed")))
  ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    ws.onClose = nil
    lines.add "close returns " & $(b != nil)
    calls.atomicInc

proc swapsSink(req: Request) =
  let b = BombRef(act: Act(call: logs("sink freed")))
  req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
    req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      if last: calls.atomicInc
    lines.add "sink returns " & $(b != nil)

proc answersLate(res: Response): proc () {.gcsafe.} =
  result = proc () {.gcsafe.} =
    lines.add "ended " & $res.ended
    res.send(Http200, "")

proc bangs(ws: WebSocket) =
  ## Callbacks whose captures raise when they are freed.
  let (a, b, c) = (BombRef(act: Act(call: bang)), BombRef(act: Act(call: bang)),
                   BombRef(act: Act(call: bang)))
  proc message(b: BombRef): WsMessageCb =
    result = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if data == "swap": ws.onMessage = nil
      if b != nil: calls.atomicInc
  proc close(b: BombRef): WsCloseCb =
    result = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      if code != 1006: ws.onClose = nil
      if b != nil: calls.atomicInc
  proc drain(b: BombRef): WsDrainCb =
    result = proc (ws: WebSocket) {.gcsafe.} =
      ws.onDrain = nil
      if b != nil: calls.atomicInc
  ws.onMessage = message(a)
  ws.onClose = close(b)
  ws.onDrain = drain(c)

proc countsDrain(res: Response) =
  res.onDrain drainWith(bang, proc (r: Response) {.gcsafe.} = calls.atomicInc)

proc onClosing(req: Request, res: Response, how: string) =
  ## Streams of an HTTP/2 connection that is about to close.
  case how
  of "parked": res.fill()                  # 1: another callback's to act on
  of "drain":                              # registers from a drain callback
    res.fill()
    let other = kept[0][1]
    res.onDrain proc (r: Response) {.gcsafe.} =
      other.onDrain proc (r: Response) {.gcsafe.} = calls.atomicInc
  of "finish", "abort":                    # from a sink, and ends that response
    let other = kept[0][1]
    req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      other.onDrain proc (r: Response) {.gcsafe.} = calls.atomicInc
      if how == "finish": other.finish() else: other.abort()
  of "again", "bang":                      # for ever, with a capture that acts
    res.fill()
    let act = if how == "bang": bang else: kept[0][1].answersLate
    proc again(r: Response) {.gcsafe.} =
      calls.atomicInc
      r.onDrain drainWith(act, again)
    res.onDrain again
  else: discard
  kept.add (req, res)

proc go(how: string) =
  ## Runs the chain once the clients are ready for it.
  busy.store true
  while not gate.load: sleep 1
  case how
  of "drained":
    for (req, res) in kept:
      res.onDrain proc (r: Response) {.gcsafe.} = next()
  of "ws":
    for ws in rooms:
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} = next()
      acts.add ws.sends("x")
  else: discard
  next()

proc handler(req: Request, res: Response) {.gcsafe.} =
  let part = req.path.split('/')
  case part[1]
  of "hold": hold(req, res, part[2], part[3])
  of "keep": kept.add (req, res)
  of "closing": onClosing(req, res, part[2])
  of "chat": chat(req)
  of "swaps":
    let ws = req.acceptWebSocket()
    swapsMessage(ws)
    swapsDrain(ws)
    swapsClose(ws)
    rooms.add ws
  of "sink": swapsSink(req)
  of "room": rooms.add req.acceptWebSocket()
  of "fill":
    for ws in rooms:
      if ws.stream == 0:
        ws.fd.limitBuffer()
        ws.send('f'.repeat(2_000_000))
      else: ws.send('f'.repeat(100_000))        # HTTP/2: more than its window
    res.send(Http200, "full")
  of "after":
    lines.add "after " & part[2]
    res.send(Http200, "after")
  of "go":
    go(part[2])
    res.send(Http200, "gone")
  of "reset":
    # Out of the way first: what they captured may add to them at its end.
    for s in [move acts]: discard
    for s in [move kept]: discard
    rooms.setLen 0; lines.setLen 0
    depth = 0
    res.send(Http200, "ok")
  of "lines": res.send(Http200, lines.join("\n"))
  of "twice":
    # The first sink's capture answers this very request when it is freed.
    req.onBody sinkWith(res.answers("from its end"), nil)
    kept.add (req, res)
  of "replace":
    try:
      kept[0][0].onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
        if last: calls.atomicInc
      res.send(Http200, "replaced")
    except Exception as e: res.send(Http200, "raised " & $e.name)
  of "bomb":
    case part[2]
    of "drain":
      # The second is registered with nothing to send, so the loop makes it by
      # itself, and not as something was sent.
      res.sendHead(Http200, "text/plain")
      res.onDrain drainWith(bang, proc (r: Response) {.gcsafe.} =
        r.onDrain drainWith(bang, proc (r: Response) {.gcsafe.} =
          r.onDrain proc (r: Response) {.gcsafe.} = r.finish()))
    of "finish":
      res.fill()
      res.countsDrain()
      try: res.finish()
      except Defect: lines.add "raised"
    of "up": req.onBody sinkWith(bang, res.answers("got it"))
    of "up-raises": req.onBody sinkWith(bang, raises)
    of "up-answers":                       # another one, whose onDrain raises
      let other = kept[0][1]
      other.onDrain proc (r: Response) {.gcsafe.} = raises()
      req.onBody sinkWith(other.answers("x"), raises)
    of "ws":
      let ws = req.acceptWebSocket()
      ws.bangs()
      rooms.add ws
    else:
      req.onDisconnect goneWith(bang)
      if part[2] == "send": res.send(Http200, "ok")
  of "polls":
    # Its last call waits for the last call of another request.
    let done = newFuture[void]("polls")
    kept[0][0].onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      if last: done.complete()
    let other = kept[0][1]
    req.onBody proc (d: openArray[char], last: bool) {.gcsafe.} =
      if not last: return
      other.send(Http200, "x")
      {.gcsafe.}: lines.add "in time: " & $waitFor(done.withTimeout(2000))
      calls.atomicInc
    acts.add proc () {.gcsafe.} = res.send(Http200, "x")
  else: res.send(Http404, "")
  arrived.atomicInc

const streaming = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                        stream: uint32): bool {.gcsafe.} =
  let c = conn(core, fd, gen)
  let path = Request(core: core, fd: fd, gen: gen, stream: stream,
                     serial: c.reqSerial).path
  for p in ["/hold/sink", "/hold/lost", "/hold/bang", "/hold/answers", "/hold/early",
            "/sink", "/closing/finish", "/closing/abort", "/twice", "/keep/up", "/polls",
            "/bomb/up"]:
    if path.startsWith(p): return true

proc serve(): Vortex =
  newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1,
      maxConcurrentStreams = 1000, shutdownGrace = 1,
      onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
        errors.atomicInc),
    streamRoute = streaming).start(0)

let srv = serve()

proc h1(path: string, body = false, extra = ""): string =
  (if body: "POST " else: "GET ") & path & " HTTP/1.1\r\nHost: x\r\n" & extra &
    (if body: "Content-Length: 10\r\n" else: "") & "\r\n"

proc ask(path: string): string =
  rawExchange(srv.port, h1(path, extra = "Connection: close\r\n"), 20_000).
    split("\r\n\r\n", 1)[^1]

proc start() =
  check ask("/reset") == "ok"
  for v in [addr deepest, addr arrived, addr calls, addr errors]: v[].store 0
  gate.store false
  got.store false
  busy.store false

proc open(data: string, port = srv.port): Socket =
  ## Its handler has run on return. A small buffer: some of them do not read.
  result = newSocket(buffered = false)
  result.setSockOpt(OptReuseAddr, false)
  var size = cint(8192)
  discard setsockopt(result.getFd, SOL_SOCKET, SO_RCVBUF, addr size,
                     SockLen(sizeof size))
  result.connect("127.0.0.1", port)
  let before = arrived.load
  result.send(data)
  check waitFor(arrived, before + 1)

proc hog(how: string): Socket =
  ## The loop is in `go` on return, until `gate`, and sees nothing else happen.
  result = newSocket(buffered = false)
  result.connect("127.0.0.1", srv.port)
  result.send(h1("/go/" & how))
  check waitFor(busy)

proc upgrade(path: string): string =
  h1(path, extra = "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")

proc reset(s: Socket) =
  ## Close with a RST, so that the server's next write fails.
  var l = TLinger(l_onoff: 1, l_linger: 0)
  discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l, SockLen(sizeof l))
  s.close()

proc takeAll(s: Socket, ms = 100) =
  ## Read what the server's kernel has, but not wait for more than that.
  s.setRecvTimeout(ms)
  var buf = newString(65536)
  while recv(s.getFd, addr buf[0], buf.len, cint(0)) > 0: discard

proc fields(path: string, meth = "POST"): seq[(string, string)] =
  @[(":method", meth), (":scheme", "http"), (":path", path), (":authority", "x")]

proc ask(c: var H2TestConn, sid: uint32, path: string, wait = true,
         endStream = false) =
  let before = arrived.load
  var f = ""
  f.addRequest(sid, fields(path), endStream)
  c.sendAll f
  if wait: check waitFor(arrived, before + 1)

proc openWs(c: var H2TestConn, sid: uint32, path: string) =
  let before = arrived.load
  var f = ""
  f.addExtendedConnect(sid, {":method": "CONNECT", ":protocol": "websocket",
    ":scheme": "http", ":path": path, ":authority": "x",
    "sec-websocket-version": "13"})
  c.sendAll f
  check waitFor(arrived, before + 1)

proc chain(how: string): int =
  ## `n` requests of one HTTP/2 connection, each ended by the one before it.
  start()
  var c = newH2TestConn(srv.port)
  for i in 0 ..< n: c.ask(uint32(2 * i + 1), "/hold/" & how & "/" & $i)
  gate.store true
  c.ask(2 * n + 1, "/go/x", endStream = true)
  discard waitFor(calls, n + 1)
  result = calls.load
  c.close()

suite "last callbacks that end other requests":
  test "h1: each finds its request, and the next one of the connection waits":
    start()
    const kinds = ["send", "sink", "finish", "lost"]
    var clients, lost: seq[Socket]
    for i in 0 ..< n:
      let how = kinds[i mod kinds.len]
      let s = open(h1("/hold/" & how & "/" & $i, how in ["sink", "lost"],
                      "X-Id: " & $i & "\r\n") &
                   (if how in ["send", "finish"]: h1("/after/" & $i) else: ""))
      if how == "lost": lost.add s else: clients.add s
    let g = hog("x")
    for s in lost: s.reset()
    gate.store true
    check waitFor(calls, n + 1)
    check "gone" in g.recvAvailable(15_000)
    # A finished response is a large one. The request behind it has its turn once
    # the client has read it (#453).
    for i, s in clients:
      if i mod 3 != 2: continue            # clients: send, sink, finish, send, ..
      var tail = ""
      while "after" notin tail:
        let more = s.recvAvailable(15_000)
        if more.len == 0: break
        tail = tail[max(0, tail.len - 5) .. ^1] & more
      check "after" in tail
    let log = ask("/lines").splitLines
    for i in 0 ..< n:
      let how = kinds[i mod kinds.len]
      checkpoint how & " " & $i
      let at = log.find(how & " " & $i & " path=/hold/" & how & "/" & $i &
                        " x-id=" & $i)
      check at >= 0
      if how in ["send", "finish"]: check log.find("after " & $i) > at
    check log.len == n + n div 2
    check deepest.load <= maxCallDepth + 1       # one in /go
    for s in clients & g: s.close()

  test "h1: what the deepest one answers does not wait for it":
    # Also for an upload that is still arriving, whose connection closes after it.
    for upload in [false, true]:
      start()
      var s = @[open(if upload: h1("/keep/up", true, "Connection: close\r\n")
                     else: h1("/keep/x")),
                open(h1("/keep/x"))]
      for i in 0 ..< maxCallDepth: s.add open(h1("/hold/early/x", body = true))
      gate.store true
      let g = hog("x")
      check "early" in s[0].recvAvailable(15_000)
      got.store true
      check "gone" in g.recvAvailable(15_000)
      check ask("/lines").splitLines == @["read meanwhile: true", "queued: 1"] &
        (if upload: @["upload ended"] else: @[])
      if upload:
        var b: char
        s[0].setRecvTimeout(15_000)
        check recv(s[0].getFd, addr b, 1, cint(0)) == 0
      for s in s & g: s.close()

  test "one may poll the async dispatcher until another was made":
    start()
    let s = @[open(h1("/keep/up", body = true)), open(h1("/polls", body = true))]
    gate.store true
    check ask("/go/x") == "gone"
    check calls.load == 2
    check ask("/lines") == "in time: true"
    for s in s: s.close()

  test "destructors of what they captured do not nest either":
    check chain("answers") == n + 1
    check deepest.load <= maxCallDepth + 1

  test "a Defect in such a destructor is reported, and the others are made":
    for _ in 1 .. 2:
      check chain("bang") == n + 1
      check deepest.load <= maxCallDepth + 1
      check errors.load == n

  test "a Defect in the destructor of an onDisconnect callback is, too":
    start()
    let s = open(h1("/bomb/send"))
    check "ok" in s.recvAvailable
    check waitFor(errors, 1)
    let left = open(h1("/bomb/leave"))
    left.close()
    check waitFor(errors, 2)
    s.close()

  test "nor does one end the response, or the connection, of its callback":
    for path in ["/bomb/drain", "/bomb/up"]:
      checkpoint path
      start()
      let up = path == "/bomb/up"
      let each = if up: 1 else: 2
      let s = open(h1(path, body = up))
      if up: s.send("0123456789")
      var got = ""
      while (if up: "got it" else: "0\r\n\r\n") notin got:
        let more = s.recvAvailable
        if more.len == 0: break
        got.add more
      check got.endsWith(if up: "got it" else: "0\r\n\r\n")
      check waitFor(errors, each)
      s.send(h1("/after/1"))
      check "after" in s.recvAvailable
      s.close()
      var c = newH2TestConn(srv.port)
      c.ask(1, path, endStream = not up)
      if up:
        var f = ""
        f.addData(1, "0123456789", endStream = true)
        c.sendAll f
      check waitFor(errors, 2 * each)
      c.ask(3, "/after/2", endStream = true)
      let fr = c.readFrames(until = proc (fr: seq[Frame]): bool =
        fr.hasResponse(3))
      check fr.hasResponse(1)
      check fr.hasResponse(3)
      check fr.rstError(1) == -1
      check errors.load == 2 * each
      c.close()

  test "nor reach a finish() that makes the callback":
    start()
    let s = open(h1("/bomb/finish"))
    var c = newH2TestConn(srv.port)
    c.ask(1, "/bomb/finish", endStream = true)
    check calls.load == 2
    check errors.load == 2
    check ask("/lines") == ""
    s.close()
    c.close()

  test "nor lose what waits its turn":
    var core: LoopCore
    var made = 0
    proc addBomb() =
      let b = BombRef(act: Act(call: bang))
      core.addr.later proc () {.gcsafe, raises: [].} = discard b != nil
    core.callDepth = maxCallDepth
    addBomb()
    core.addr.later proc () {.gcsafe, raises: [].} = inc made
    core.addr.runLaters()
    check made == 1
    check not core.inLaters
    check core.callDepth == maxCallDepth

suite "connections and responses that act on each other":
  test "a room of WebSockets whose clients all leave at once":
    for h2 in [false, true]:
      start()
      var s: seq[Socket]
      var cs: seq[H2TestConn]
      for i in 0 ..< n:
        if h2:
          var c = newH2TestConn(srv.port)
          c.openWs(1, "/chat")
          cs.add c
          s.add c.sock
        else: s.add open(upgrade("/chat"))
      let g = hog("x")                        # the loop does not see them leave
      for s in s: s.reset()
      gate.store true
      check waitFor(calls, n + 1)
      check deepest.load <= maxCallDepth
      check calls.load == n + 1
      g.close()

  test "an onDrain that writes to the next response":
    for h2 in [false, true]:
      start()
      var s: seq[Socket]
      var cs: seq[H2TestConn]
      for i in 0 ..< n:
        if h2:
          var c = newH2TestConn(srv.port)
          c.ask(1, "/hold/drained/x", endStream = true)
          cs.add c
          s.add c.sock
        else: s.add open(h1("/hold/drained/x"))
      gate.store true
      check ask("/go/drained") == "gone"
      check waitFor(calls, n + 1)
      check calls.load == n + 1
      check deepest.load <= maxCallDepth + 1
      for s in s: s.close()

  test "a WebSocket's onDrain that sends on the next one":
    start()
    var s: seq[Socket]
    for i in 0 ..< n: s.add open(upgrade("/room"))
    check ask("/fill") == "full"
    let g = hog("ws")
    for s in s: s.takeAll()
    gate.store true
    # What takeAll left in the server's kernel may hold a send up: read on.
    for _ in 1 .. 100:
      if calls.load > n: break
      for s in s: s.takeAll(5)
    check calls.load == n + 1
    check deepest.load <= maxCallDepth + 1
    for s in s & g: s.close()

  test "a WebSocket callback may replace itself":
    start()
    let s = open(upgrade("/swaps"))
    s.send("\x81\x80\0\0\0\0")
    check waitFor(calls, 1)
    check ask("/fill") == "full"
    for _ in 1 .. 100:
      if calls.load > 1: break
      s.takeAll()
    s.send("\x88\x80\0\0\0\0")
    check waitFor(calls, 3)
    check ask("/lines").splitLines == @["message returns true", "message freed",
      "drain returns true", "drain freed", "close returns true", "close freed"]
    s.close()

  test "and one that raises when it is freed costs nobody else":
    start()
    var c = newH2TestConn(srv.port)
    for sid in [1'u32, 3]: c.openWs(sid, "/bomb/ws")
    var f = ""
    f.addData(1, "\x81\x84\0\0\0\0swap")
    c.sendAll f
    check waitFor(errors, 1)                 # onMessage
    check ask("/fill") == "full"
    f = ""
    f.addWindowUpdate(0, 10_000_000)
    for sid in [1'u32, 3]: f.addWindowUpdate(sid, 10_000_000)
    c.sendAll f
    check waitFor(errors, 3)                 # both onDrain
    f = ""
    f.addData(1, "\x88\x82\0\0\0\0\x03\xe8")
    c.sendAll f
    check waitFor(errors, 4)                 # onClose
    f = ""
    f.addData(3, "\x81\x81\0\0\0\0x")
    c.sendAll f
    check waitFor(calls, 5)                  # the other one goes on
    c.close()
    check waitFor(calls, 6)
    check waitFor(errors, 6)                 # its onMessage and onClose
    let s = open(upgrade("/bomb/ws"))        # none was called when it closes
    s.reset()
    check waitFor(errors, 9)
    check ask("/after/1") == "after"
    check errors.load == 9

  test "and so may a body sink":
    for h2 in [false, true]:
      start()
      if h2:
        var c = newH2TestConn(srv.port)
        c.ask(1, "/sink")
        var f = ""
        f.addData(1, "abc", endStream = false)
        f.addData(1, "d", endStream = true)
        c.sendAll f
        check waitFor(calls, 1)
        c.close()
      else:
        let s = open(h1("/sink", body = true))
        s.send("0123456789")
        check waitFor(calls, 1)
        s.close()
      check ask("/lines").splitLines[0 .. 1] == @["sink returns true", "sink freed"]

  test "a sink may be replaced whose destructor answers the request":
    start()
    let s = open(h1("/twice", body = true))
    check ask("/replace") == "replaced"
    check "from its end" in s.recvAvailable
    check waitFor(calls, 1)
    s.close()
    start()
    var c = newH2TestConn(srv.port)
    c.ask(1, "/twice")
    check ask("/replace") == "replaced"
    check waitFor(calls, 1)
    check c.readFrames(until = proc (fr: seq[Frame]): bool =
      fr.hasResponse(1)).hasResponse(1)
    c.close()

  test "a sink's own error is reported once, whatever its destructor does":
    for how in ["up-raises", "up-answers"]:
      for body in ["Content-Length: 4\r\n\r\nabcd",
                   "Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n", "h2"]:
        checkpoint how & " " & body
        start()
        let other = open(h1("/keep/x"))
        if body == "h2":
          var c = newH2TestConn(srv.port)
          c.ask(1, "/bomb/" & how)
          var f = ""
          f.addData(1, "abcd", endStream = true)
          c.sendAll f
          check waitFor(errors, 2)
          c.close()
        else:
          let s = open("POST /bomb/" & how & " HTTP/1.1\r\nHost: x\r\n" & body)
          check waitFor(errors, 2)
          s.close()
        check ask("/after/1") == "after"
        check errors.load == 2
        other.close()

suite "onDrain registered while the connection closes":
  test "h2: is called, whoever registers it and whatever ends the response":
    for how in ["drain", "finish", "abort"]:
      checkpoint how
      start()
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addSettingFrame(setInitialWindowSize, 0)
      c.sendAll f
      c.ask(1, "/closing/parked", endStream = true)
      c.ask(3, "/closing/" & how, endStream = how == "drain")
      c.close()
      check waitFor(calls, 1)
      check calls.load == 1

  test "h2: but once per response, and what is left is let go of":
    start()
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 0)
    c.sendAll f
    c.ask(1, "/keep/x", endStream = true)
    c.ask(3, "/closing/again", endStream = true)
    c.close()
    check waitFor(calls, 1)
    check ask("/lines") == "ended true"      # not half of the connection freed
    check calls.load == 1

  test "h1: is let go of, before the next connection comes":
    start()
    let other = open(h1("/keep/x"))
    let s = open(h1("/closing/again"))
    s.reset()
    check "200 OK" in other.recvAvailable(15_000)
    check calls.load == 1
    other.close()

  test "a Defect in the destructor of one that is left is reported":
    for h2 in [false, true]:
      start()
      if h2:
        var c = newH2TestConn(srv.port)
        c.ask(1, "/closing/bang", endStream = true)
        c.close()
      else: open(h1("/closing/bang")).reset()
      check waitFor(errors, 1)
      check ask("/after/1") == "after"
      check errors.load == 1
      check calls.load == 1

  test "and at a shutdown, for every connection":
    start()
    let other = serve()
    var cs: seq[H2TestConn]
    for i in 1 .. 3:
      cs.add newH2TestConn(other.port)
      cs[^1].ask(1, "/closing/bang", endStream = true)
    var ss: seq[Socket]
    for i in 1 .. 3: ss.add open(h1("/closing/bang"), other.port)
    other.stop()
    check calls.load == 6
    check errors.load == 6
    for c in cs.mitems: c.close()
    for s in ss: s.close()

srv.stop()
