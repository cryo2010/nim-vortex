## How a WebSocket ends, and what a client can make one hold, the same over HTTP/1.1,
## HTTP/2 and HTTP/3: the client that never reads (#483, #484), that is still
## sending when the server closes (#468), that sends more than the application keeps
## up with (#469), that ends its side in ways it may or may not (#470, #487), or
## whose message is too big (#486); the handshakes that are refused (#488); and what
## a callback may do to its own socket; and what arrives before the handler accepts
## (#493); and the keepalive of a client that cannot answer, or not yet (#507, #509).
## The conforming paths are in test_websocket_*.nim and test_http2_websocket.nim.

import std/[unittest, net, httpcore, strutils, atomics, os, monotimes, times, tables,
            posix]
import vortex
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client
import ./wsclient
when not defined(plainHttp):
  import ./h3client except frame, data, request
  import ./tlsclient

type Kind = enum h1, h2, h3

const
  message = 64 * 1024            ## maxWsMessageSize
  limit = 16 * 1024 * 1024       ## maxWsSendBacklog
  download = 2_500_000           ## what "download" is answered with
  opText = 0x1
  opClose = 0x8
  opPing = 0x9
  opPong = 0xA
  kinds = when defined(plainHttp): {h1, h2} else: {h1, h2, h3}

var
  opens, closes, handled, code: Atomic[int]
  live: Atomic[int]              ## accepted, onClose not delivered
  release: Atomic[bool]          ## lets the "hold" bodies go
  errors: Atomic[int]
  backlog: Atomic[int]           ## what "backlog" found waiting, or "/onDrain" once it
                                 ## had sent; -1 before
  drains: Atomic[int]            ## onDrain ran, after "drain"

proc act(ws: WebSocket, what: string) {.gcsafe.} =
  ## What the application does to its own socket from a callback.
  case what
  of "close": ws.close(4001, "bye")
  of "abort": ws.abort()
  of "close, abort":
    ws.close(4001)
    ws.abort()
  of "send": ws.send("from the callback")
  of "raise": raise newException(ValueError, "the callback raised")
  else: discard
  if what in ["close", "abort", "close, abort"]:
    ws.send("after the end")
    ws.close(4002)

var
  late {.threadvar.}: seq[Request]    ## "/late" requests, not accepted yet
  waiting: Atomic[int]                ## how many
  paused {.threadvar.}: seq[WebSocket]

proc serve(req: Request) {.gcsafe.}

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path == "/late":
    late.add req
    waiting.atomicInc
    return
  if req.path in ["/accept", "/accept/busy", "/accept/gone"]:
    if req.path == "/accept/gone":
      release.store(false)
      while not release.load: sleep 1
      sleep 100                                  # the reset arrives, unnoticed
    for r in late: serve(r)
    late.setLen 0
    waiting.store(0)
    if req.path == "/accept/busy": sleep 600     # the loop goes on after that
  if not req.isWebSocketUpgrade:
    res.send(if req.isWebSocketIntent: Http426 else: Http200, "no websocket")
    return
  serve(req)

proc serve(req: Request) =
  let parts = req.path.strip(chars = {'/'}).split('/')     # /onDrain/abort
  let where = parts[0]
  let what = if parts.len > 1: parts[1].replace("+", " ") else: ""
  live.atomicInc                 # first: the client can leave with the answer
  let ws = req.acceptWebSocket()
  opens.atomicInc
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    handled.atomicInc
    if data == "big": ws.send(repeat('b', 200_000))
    elif data == "download": ws.send(repeat('d', download))
    elif data == "pause":
      ws.pauseReading()
      paused.add ws
    elif data == "resume":
      for p in paused: p.resumeReading()
      paused.setLen 0
    elif data == "hold":
      ws.blocking(data):
        while not release.load: sleep 2
        ws.send("held")
    elif data == "backlog": backlog.store(ws.bufferedAmount)
    elif data == "drain":
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} = drains.atomicInc
      ws.send(repeat('d', 200_000))
    elif where == "onMessage": act(ws, what)
    elif where == "onDrain":
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
        ws.onDrain = nil
        act(ws, what)
      # More than its window takes, or on HTTP/1.1 the socket buffers.
      ws.send(repeat('d', if req.httpVersion == 1: 8_000_000 else: 300_000))
      ws.loop.post(ws, proc (ws: WebSocket) {.nimcall, gcsafe.} =
        backlog.store(ws.bufferedAmount))
    elif data.startsWith("number "):
      for i in 0 ..< parseInt(data[7 .. ^1]):
        ws.send($i & " " & repeat('n', if i mod 7 == 0: 5000 else: i mod 200))
    elif not data.startsWith("quiet"): ws.send(data, kind)
  ws.onClose = proc (ws: WebSocket, c: uint16, reason: string) {.gcsafe.} =
    code.store(int(c))
    closes.atomicInc
    live.atomicDec
    if where == "onClose": act(ws, what)

let certs = when defined(plainHttp): (cert: "", key: "")
            else: makeCertPair("vortex_ws_ends_")

proc config(tls: bool, ping = 30, pong = 10): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 4,
    maxWsMessageSize = message, maxWsSendBacklog = limit,
    # So that no other timeout can stand in for the keepalive.
    wsPingInterval = ping, wsPongTimeout = pong, writeTimeout = 0,
    certFile = if tls: certs.cert else: "", keyFile = if tls: certs.key else: "")
  result.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
    errors.atomicInc

# HTTP/1.1 and HTTP/2 in the clear, HTTP/3 beside TLS; and with a short keepalive.
const ping = 1
const pong = 3
var plain = newVortex(RequestHandler(handler), config(false)).start(0)
var plainQuick = newVortex(RequestHandler(handler), config(false, ping, pong)).start(0)
when not defined(plainHttp):
  var secure = newVortex(RequestHandler(handler), config(true)).start(0)
  var secureQuick = newVortex(RequestHandler(handler), config(true, ping, pong)).start(0)

# --- one client for the three protocols -------------------------------------

type Peer = object
  kind: Kind
  s: Socket
  c: H2TestConn
  room, connRoom: int             ## what h2 may send, on the stream and in all
  granted: int                    ## stream credit the server returned
  owed: int                       ## h2 output taken without a new window for it
  buf: string                     ## WebSocket bytes received
  ended: bool                     ## a clean end of the stream, or the FIN
  reset: int                      ## the code of a reset, -1 without
  when not defined(plainHttp):
    q: H3Raw
    id: int64

const connectFields = {":method": "CONNECT", ":protocol": "websocket",
  ":scheme": "https", ":path": "", ":authority": "localhost",
  "sec-websocket-version": "13"}

proc connect(path: string): seq[(string, string)] =
  for (n, v) in connectFields: result.add (n, if n == ":path": path else: v)

proc take(p: var Peer, ms: int, grant = false) =
  ## Read what arrives for `ms`, all of it. An HTTP/2 client grants no more window
  ## than the 64 KiB it starts with, unless told to.
  let until = getMonoTime() + initDuration(milliseconds = ms)
  template left: int = int((until - getMonoTime()).inMilliseconds)
  while not p.ended and p.reset < 0 and left > 0:
    if grant and p.owed > 0:
      var w = ""
      w.addWindowUpdate(0, p.owed)
      w.addWindowUpdate(1, p.owed)
      p.owed = 0
      discard p.c.rawSend(w)
    case p.kind
    of h1:
      var pfd = TPollfd(fd: p.s.getFd.cint, events: POLLIN)
      if poll(addr pfd, 1, cint(left)) <= 0: return
      var b: array[65536, char]
      let n = recv(p.s.getFd, addr b[0], b.len, cint(0))
      if n > 0:
        let at = p.buf.len
        p.buf.setLen at + n
        copyMem(addr p.buf[at], addr b[0], n)
      elif n == 0: p.ended = true
      else: p.reset = int(osLastError())
    of h2:
      let fr = p.c.readFrames(left, until = proc (f: seq[Frame]): bool = f.len > 0)
      if fr.len == 0: return
      for f in fr:
        if f.typ == uint8(ftWindowUpdate):
          let n = int(get32(f.payload, 0))
          if f.streamId == 0: p.connRoom += n
          else:
            p.room += n
            p.granted += n
        elif f.typ == uint8(ftSettings) and (f.flags and 1) == 0:
          for i in countup(0, f.payload.len - 6, 6):
            if f.payload[i + 1] == '\4': p.room += int(get32(f.payload, i + 2)) - 65535
        elif f.typ == uint8(ftGoaway): p.reset = 1000 + int(get32(f.payload, 4))
        elif f.streamId == 1:
          if f.typ == uint8(ftRstStream): p.reset = int(get32(f.payload, 0))
          elif f.typ == uint8(ftData):
            p.buf.add f.payload
            p.owed += f.payload.len
          if (f.flags and flagEndStream) != 0 and
              f.typ in {uint8(ftData), uint8(ftHeaders)}: p.ended = true
    of h3:
      when not defined(plainHttp):
        p.q.poll(min(left, 20))
        let a = p.q.answer(p.id)
        p.buf = a.body
        p.ended = a.ended
        p.reset = if p.q.closed != -1: 1000 + int(p.q.closed) else: int(a.reset)

template sees(p: var Peer, cond: untyped, within = 15): bool =
  let until = getMonoTime() + initDuration(seconds = within)
  while not (cond) and not p.ended and p.reset < 0 and getMonoTime() < until:
    p.take(20, grant = true)
  cond

proc frames(p: Peer): seq[WsFrame] = parseFrames(p.buf)[0]
proc texts(p: Peer): seq[string] =
  for f in p.frames:
    if f.op == opText: result.add f.payload
proc closeCode(p: Peer): int =
  ## Of the close frame, which has to be the last one. 0 without.
  let f = p.frames
  if f.len == 0 or f[^1].op != opClose: return 0
  if f[^1].payload.len < 2: 1005
  else: ord(f[^1].payload[0]) * 256 + ord(f[^1].payload[1])

proc send(p: var Peer, bytes: string, fin = false) =
  ## As much as the server lets in; it fails the test if that is not all in 15 s.
  case p.kind
  of h1:
    if bytes.len > 0:
      check posix.send(p.s.getFd, unsafeAddr bytes[0], bytes.len, 0) == bytes.len
    if fin: check shutdown(p.s.getFd, SHUT_WR) == 0
  of h2:
    var at = 0
    let until = getMonoTime() + initDuration(seconds = 15)
    while at < bytes.len and p.reset < 0 and not p.ended:
      var f = ""
      while at < bytes.len and f.len < 256 * 1024:
        let n = min(min(bytes.len - at, 16384), min(p.room, p.connRoom))
        if n <= 0: break
        f.addData(1, bytes[at ..< at + n], endStream = fin and at + n == bytes.len)
        at += n
        p.room -= n
        p.connRoom -= n
      if f.len > 0:
        if not p.c.rawSend(f, 15): break
      else: p.take(20)
      if getMonoTime() > until: break
    if fin and bytes.len == 0:
      var f = ""
      f.addData(1, "", endStream = true)
      p.c.sendRaw(f)
  of h3:
    when not defined(plainHttp):
      p.q.send(p.id, (if bytes.len > 0: h3client.data(bytes) else: ""), fin)
      p.q.poll(0)

proc open(kind: Kind, path = "/", quick = false, window = 0): Peer =
  ## With a `window` (HTTP/3 only) the server may send that much, and no more.
  let port = if kind != h3: (if quick: plainQuick.port else: plain.port)
             else:
               when defined(plainHttp): Port(0)
               else: (if quick: secureQuick.port else: secure.port)
  result = Peer(kind: kind, reset: -1, room: 65535, connRoom: 65535)
  let before = opens.load
  let isLate = path == "/late"
  case kind
  of h1:
    if isLate:
      result.s = connectTimeout(port, 15_000)
      result.s.send("GET /late HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" &
        "Connection: Upgrade\r\nSec-WebSocket-Key: " & wsTestKey &
        "\r\nSec-WebSocket-Version: 13\r\n\r\n")
    else:
      result.s = openWs(port, path.replace(" ", "+"), timeoutMs = 15_000).sock
  of h2:
    result.c = newH2TestConn(port)
    var f = ""
    f.addExtendedConnect(1, connect(path.replace(" ", "+")))
    result.c.sendRaw(f)
  of h3:
    when not defined(plainHttp):
      result.q = h3Connect(int(port), window)
      result.id = result.q.start(headers(connect(path.replace(" ", "+"))), fin = false)
  let p = addr result
  check p[].sees(if isLate: waiting.load == 1 else: opens.load > before)
  p[].take(100)                    # h2: the server's SETTINGS and its window

proc close(p: var Peer) =
  case p.kind
  of h1: p.s.close()
  of h2: p.c.close()
  of h3:
    when not defined(plainHttp):
      if not p.ended and p.reset < 0:     # it goes without a word otherwise
        p.q.send(p.id, "", fin = true)
        discard p.sees(p.ended)
      p.q.close()

proc text(s: string): string = buildFrame(opText, s)

proc start() =
  check until(proc (): bool = live.load == 0)     # what the last test left open
  release.store(false)
  for a in [addr closes, addr handled, addr code, addr errors, addr drains]: a[].store(0)
  backlog.store(-1)

proc closedOnce(): bool =
  ## onClose ran, once.
  if not until(proc (): bool = closes.load == 1): return false
  sleep 100
  closes.load == 1

for kind in Kind:
  if kind notin kinds: continue
  suite "a client that does not read, " & $kind:
    test "past maxWsSendBacklog it is gone, and nothing it sends counts (#483)":
      start()
      var p = open(kind)
      p.send text("big")                       # more than its window takes, if any
      if kind == h2: check p.sees(handled.load == 1)
      # In one piece: the server finds the limit passed with most of it still to be
      # looked at, more than it buffers for one message.
      var burst = ""
      for i in 0 ..< 400: burst.add text("big")
      for i in 0 ..< 300: burst.add text(repeat('x', 1000))
      if kind == h1:
        discard posix.send(p.s.getFd, addr burst[0], burst.len, 0)
      else: p.send burst
      check closedOnce()
      check code.load == 1006
      let n = handled.load
      check n < 700
      if kind != h1:
        # Without a reset it could go on sending, to a socket nobody has.
        check p.sees(p.reset >= 0)
        check p.reset == (if kind == h2: int(errCancel) else: 0x010c)
        let granted = p.granted
        if kind == h2:
          p.reset = -1
          for i in 0 ..< 30: p.c.sendData(1, repeat('x', 16000))
          p.take(500)
          check p.granted == granted
          check p.reset < 1000                 # the connection is still there
      check handled.load == n
      check closes.load == 1
      p.close()

    test "pings are answered, but not kept for it one by one (#484)":
      start()
      var p = open(kind)
      const pings = 120_000
      p.send text("big") & text("big") & text("big")   # it is behind
      check p.sees(handled.load == 3) or kind == h3
      var burst = ""
      if kind == h1:
        var small = 65536.cint
        discard setsockopt(p.s.getFd, SOL_SOCKET, SO_RCVBUF, addr small, 4)
      # 16 MB: more than the socket buffers in between take.
      for i in 1 .. pings: burst.add buildFrame(opPing, align($i, 125))
      p.send burst
      if kind == h1:                         # the server has read them all by then
        p.send text("quiet")
        check until(proc (): bool = handled.load == 4, 40_000)
      p.send text("done")
      check p.sees("done" in p.texts, 40)
      var pongs: seq[int]
      for f in p.frames:
        if f.op == opPong: pongs.add parseInt(f.payload.strip)
      for i in 1 ..< pongs.len: check pongs[i] > pongs[i - 1]
      if kind == h2: check pongs.len < 1000  # its window was shut all the while
      elif kind == h1: check pongs.len < pings div 2
      # The latest is answered in any case (RFC 6455 5.5.3).
      # It may come after "done", and then even be the only one.
      check (pongs.len > 0 and pongs[^1] == pings) or p.sees(
        p.frames[^1].op == opPong and p.frames[^1].payload.strip == $pings)
      p.close()

    if kind == h3:
      test "nor when its window is shut for good (#484)":
        # The client above takes everything, so it is hardly behind.
        start()
        var p = open(kind, window = 100_000)
        p.send text("big") & text("big")
        check p.sees(handled.load == 2)
        const pings = 40_000                   # 5 MB
        for i in 0 ..< pings div 1000:
          var burst = ""
          for j in 1 .. 1000: burst.add buildFrame(opPing, align($(1000 * i + j), 125))
          p.send burst
          p.take(5)
        p.send text("backlog")
        check p.sees(backlog.load >= 0, 40)
        check backlog.load in 300_000 .. 310_000    # all but its window, few pongs
        check closes.load == 0
        p.send("", fin = true)                 # it is not answered: the window is shut
        check p.sees(closes.load == 1)
        when not defined(plainHttp): p.q.close()

      test "what it has not taken is all counted (#517)":
        # HTTP/3 only, where a message is handed to nghttp3 in one piece.
        start()
        var p = open(kind, window = 100_000)
        p.send text("drain")
        check p.sees(handled.load == 1)
        p.take(500)                            # it has acknowledged its 100 KB
        check drains.load == 0
        p.send text("backlog")
        check p.sees(backlog.load >= 0)
        check backlog.load in 100_000 .. 100_100
        # Each message on its own is far below maxWsSendBacklog.
        for _ in 0 .. limit div download:
          p.send text("download")
          p.take(100)
        check closedOnce()
        check code.load == 1006
        when not defined(plainHttp): p.q.close()

  suite "messages, " & $kind:
    test "a backlog of all sizes arrives in order":
      start()
      var p = open(kind)
      p.send text("number 1000")
      check p.sees(p.texts.len == 1000)
      for i, t in p.texts:
        if t != $i & " " & repeat('n', if i mod 7 == 0: 5000 else: i mod 200):
          check "message " & $i == t
          break
      check closes.load == 0
      p.close()

    test "small ones behind a ws.blocking body wait for it (#469)":
      start()
      var p = open(kind)
      p.send text("hold")
      # Twice maxWsMessageSize and more, which together were taken for one message.
      for i in 0 ..< 45: p.send text(align($i, 4000))
      check handled.load <= 1
      p.take(300)
      check not p.ended and p.reset < 0
      release.store(true)
      check p.sees(p.texts.len == 46, 15)
      check p.texts[0] == "held"
      for i in 1 ..< p.texts.len: check p.texts[i] == align($(i - 1), 4000)
      check closes.load == 0
      p.close()

    if kind == h2:
      test "and the client may send no more than its window meanwhile (#469)":
        # wsHoldsCredit, which HTTP/3 has in common.
        start()
        var p = open(kind)
        p.send text("hold")
        check p.sees(handled.load == 1)
        let window = p.room
        let one = text(repeat('w', 4000))
        var count, idle = 0
        while idle < 25 and count * one.len < 32 * 1024 * 1024:
          if min(p.room, p.connRoom) >= one.len:
            p.send one
            inc count
            idle = 0
          else:
            p.take(20)
            inc idle
        check count * one.len <= window + 2 * message
        check closes.load == 0
        release.store(true)
        check p.sees(p.texts.len == count + 1, 30)
        p.close()

    test "those behind one that aborts do not reach the application":
      start()
      var p = open(kind, "/onMessage/abort")
      p.send repeat(text("a"), 20)             # one read has them all
      check closedOnce()
      check code.load == 1006
      check handled.load == 1
      p.close()

    test "one that is too big gets a 1009 (#486)":
      for how in ["one frame", "fragments", "the limit"]:
        checkpoint how
        start()
        var p = open(kind)
        case how
        of "one frame": p.send text(repeat('m', message + 1))
        of "fragments":
          p.send buildFrame(opText, repeat('m', message), fin = false)
          p.send buildFrame(0, "m")
        else: p.send text(repeat('m', message))
        if how == "the limit":
          check p.sees(p.texts.len == 1)
          check closes.load == 0
        else:
          check p.sees(p.ended)
          check p.closeCode == 1009
          check closedOnce()
          check code.load == 1009
        p.close()

  suite "before the handler accepts, " & $kind:
    proc accept() =
      ## By a request on another connection, so nothing arrives on the first one.
      if kind == h3:
        when not defined(plainHttp):
          let q = h3Connect(int(secure.port))
          check q.get("/accept").status == 200
          q.close()
      else:
        check rawExchange(plain.port, "GET /accept HTTP/1.1\r\nHost: x\r\n" &
          "Connection: close\r\n\r\n").startsWith("HTTP/1.1 200")

    test "what the client sent is handled without more from it (#493)":
      for how in ["messages", "close frame", "end"]:
        checkpoint how
        start()
        var p = open(kind, "/late")
        p.send(text("one") & text("two") &
               (if how == "close frame": buildFrame(opClose, "\x03\xe8") else: ""),
               fin = how == "end")
        p.take(300)
        check handled.load == 0
        accept()
        check p.sees(if how == "messages": handled.load == 2 else: p.ended)
        p.take(100)
        if kind == h1:                       # the response head is in front
          p.buf = p.buf[p.buf.find("\r\n\r\n") + 4 .. ^1]
        check p.texts == @["one", "two"]
        if how != "messages":
          check p.closeCode == 1000
          check closedOnce()
        p.close()

    if kind != h3:
      test "one that has gone, unnoticed so far, gets an onClose (#526)":
        start()
        let before = opens.load
        var p = open(kind, "/late")
        release.store(true)
        let other = connectTimeout(plain.port, 10_000)
        other.send("GET /accept/gone HTTP/1.1\r\nHost: x\r\n\r\n")
        check until(proc (): bool = not release.load)
        var hard = TLinger(l_onoff: 1, l_linger: 0)
        let s = if kind == h1: p.s else: p.c.sock
        discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                           SockLen(sizeof(hard)))
        p.close()
        release.store(true)
        check "200" in other.readHttpResponse(10_000).head
        check opens.load == before + 1
        check closedOnce()
        other.close()

    test "its end may come before the loop has got to that (#508)":
      start()
      var p = open(kind, "/late")
      p.send text("one") & text("two")
      p.take(300)
      let before = opens.load
      if kind == h3:
        when not defined(plainHttp):
          let q = h3Connect(int(secure.port))
          let id = q.start(headers({":method": "GET", ":scheme": "https",
            ":authority": "localhost", ":path": "/accept/busy"}))
          check h3client.waitFor(q, 10, opens.load > before)
          p.send("", fin = true)             # the handler is not back yet
          check h3client.waitFor(q, 10, q.answer(id).status == 200)
          q.close()
      else:
        let s = connectTimeout(plain.port, 15_000)
        s.send("GET /accept/busy HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        check until(proc (): bool = opens.load > before)
        p.send("", fin = true)
        check s.recvUntilClose(15_000).startsWith("HTTP/1.1 200")
        s.close()
      check p.sees(p.ended)
      if kind == h1: p.buf = p.buf[p.buf.find("\r\n\r\n") + 4 .. ^1]
      check p.texts == @["one", "two"]
      check p.closeCode == 1000
      check closedOnce()
      p.close()

    test "it is bounded, and the client held up (#493)":
      start()
      var p = open(kind, "/late")
      const count = 60                       # 3 MB, past any window and message
      if kind == h2:
        check p.room > 0
        var f = ""
        for i in 0 ..< p.room div 1000:
          f.addData(1, text("quiet" & repeat('q', 1000 - 13)))
          p.room -= 1000
          p.connRoom -= 1000
        p.c.sendAll(f)
        p.take(500)
        check p.granted == 0
        check p.reset < 0
      elif kind == h3:
        for i in 0 ..< count: p.send text("quiet" & repeat('q', 50_000))
        p.take(500)
        check p.reset < 0
      check handled.load == 0
      accept()
      if kind == h3: check p.sees(handled.load == count)
      elif kind == h2: check p.sees(p.granted > 0)
      p.send text("done")
      check p.sees("done" in p.texts or kind == h1 and "done" in p.buf)
      check closes.load == 0
      p.close()

  suite "the end, " & $kind:
    test "a client that is still sending gets the close frame (#468)":
      for i in 0 ..< 5:
        start()
        var p = open(kind, "/onMessage/close")
        # The first message closes it, the rest is on its way.
        p.send text("x")
        for i in 0 ..< 60: p.send text(repeat('y', 60_000))
        check p.sees(p.ended or p.reset >= 0)
        check p.closeCode == 4001
        if kind != h2: check p.reset < 0
        check closedOnce()
        check handled.load == 1
        p.close()

    test "what came before the client's end is handled first (#487)":
      for how in ["close frame", "end only", "close frame alone"]:
        checkpoint how
        start()
        var p = open(kind)
        p.send text("hold")
        check p.sees(handled.load == 1)
        var rest = text("one") & text("two")
        if how != "end only": rest.add buildFrame(opClose, "\x03\xe8")
        p.send(rest, fin = how != "close frame alone")
        p.take(300)
        check closes.load == 0
        release.store(true)
        check p.sees(p.ended)
        check p.texts == @["held", "one", "two"]
        check p.closeCode == 1000
        check closedOnce()
        check code.load == (if how == "end only": 1006 else: 1000)
        p.close()

    test "a client that has ended its side is not pinged while it waits (#507)":
      start()
      var p = open(kind, quick = true)
      p.send(text("hold") & text("one"), fin = true)
      p.take((ping + pong + 4) * 1000)
      check closes.load == 0
      check p.frames.len == 0
      release.store(true)
      check p.sees(p.ended)
      check p.texts == @["held", "one"]
      check p.closeCode == 1000
      check closedOnce()
      p.close()

    test "a client is not closed while it sends one large message (#510)":
      start()
      var p = open(kind, quick = true)
      let body = repeat('m', 60_000)
      let frame = text(body)
      for i in 0 ..< 14:                 # a part each second, for 14 seconds
        p.send frame[i * frame.len div 14 ..< (i + 1) * frame.len div 14]
        p.take(1000)
      check p.sees(p.texts.len == 1)
      check p.texts == @[body]
      check closes.load == 0
      p.close()

    if kind != h3:                   # there the client's acknowledgements tell
      proc askSlowly(p: var Peer): Socket =
        ## Have a download sent into small socket buffers and an open window.
        result = if kind == h1: p.s else: p.c.sock
        var small = 65536.cint
        discard setsockopt(result.getFd, SOL_SOCKET, SO_RCVBUF, addr small, 4)
        if kind == h2:
          var f = ""
          f.addWindowUpdate(0, 2 * download)
          f.addWindowUpdate(1, 2 * download)
          p.c.sendRaw(f)
        p.send text("download")
        result.setRecvTimeout(15_000)

      test "a slow client is not closed for a ping it has not got to (#509)":
        start()
        var p = open(kind, quick = true)
        let s = p.askSlowly()
        var buf = newString(16384)
        var got = 0
        let t0 = getMonoTime()
        while got < download:
          let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
          if n <= 0: break
          got += buf[0 ..< n].count('d')
          sleep 60                         # some 250 KB a second, without a pause
        check got == download
        check (getMonoTime() - t0).inSeconds > ping + pong + 2
        check closes.load == 0
        # The ping is right behind it, and is answered in time.
        p.buf = ""
        p.send buildFrame(opPong, "")
        p.send text("still here")
        check p.sees("still here" in p.buf)
        check closes.load == 0
        p.close()

      test "one that takes nothing is closed, with writeTimeout off too (#509)":
        start()
        var p = open(kind, quick = true)
        discard p.askSlowly()
        check until(proc (): bool = closes.load == 1, 30_000)
        check code.load in [1006, 1011]
        p.close()

    if kind == h2:
      test "a TCP half-close gets the answers and a close frame (#481)":
        for late in [false, true]:
          checkpoint(if late: "after the answers" else: "behind the messages")
          start()
          var p = open(kind)
          p.send text("one") & text("two")
          if late: check p.sees(p.texts.len == 2)
          check shutdown(p.c.sock.getFd, SHUT_WR) == 0
          check p.sees(p.ended)
          check p.texts == @["one", "two"]
          check p.closeCode == 1000
          check closedOnce()
          p.close()

    when not defined(plainHttp):
      if kind == h2:
        test "a close_notify behind a message that resumes another one (#508)":
          # All in one read: the end is there before the loop gets to the frames
          # that were held back.
          start()
          let before = opens.load
          let s = connectTls(secure.port, h2 = true, timeoutMs = 15_000)
          var f = connectionPreface
          f.addSettingsFrame()
          for sid in [1'u32, 3]: f.addExtendedConnect(sid, connect("/"))
          s.send(f)
          check until(proc (): bool = opens.load == before + 2)
          f = ""
          f.addData(1, text("pause") & text("one") & text("two"))
          f.addData(3, text("resume"))
          s.send(f)
          s.closeNotify()
          let raw = s.recvUntilClose()
          s.close()
          var p = Peer(kind: h2)
          var at = 0
          while at + frameHeaderLen <= raw.len:
            let h = parseFrameHeader(raw, at)
            at += frameHeaderLen
            if h.typ == uint8(ftData) and h.streamId == 1:
              p.buf.add raw[at ..< at + h.length]
            at += h.length
          check p.texts == @["one", "two"]
          check p.closeCode == 1000

    if kind != h1:
      test "trailers are an error (#470)":
        # Of the stream over HTTP/2 (RFC 9113 8.5), of the connection over HTTP/3
        # (RFC 9114 4.4), where nghttp3 sees to it.
        for accepted in [true, false]:
          if kind == h3 and not accepted: continue
          start()
          var p = open(kind)
          if not accepted:                  # it was, and has closed since
            p.send buildFrame(opClose, "\x03\xe8")
            check closedOnce()
            p.take(200)
          if kind == h2:
            var f = ""
            f.addRequest(1, {"x-t": "1"})
            p.c.sendRaw(f)
          else:
            when not defined(plainHttp):
              p.q.send(p.id, headers({"x-t": "1"}), true)
          if accepted:
            check p.sees(p.reset >= 0, 5)
            check p.reset == (if kind == h2: int(errProtocol) else: 1000 + 0x0105)
            check closedOnce()
            check code.load == 1006
          else:
            p.take(300)
            check p.reset < 1000              # the connection goes on
          p.close()

      test "a protocol the server does not know gets a 501 (#488)":
        proc status(fields: seq[(string, string)]): int =
          if kind == h2:
            var c = newH2TestConn(plain.port)
            var f = ""
            f.addExtendedConnect(1, fields)
            c.sendRaw(f)
            let fr = c.readFrames(10_000, until = proc (fr: seq[Frame]): bool =
              fr.hasResponse(1) or fr.rstError(1) >= 0)
            if fr.hasResponse(1):
              for (n, v) in decodeHeaders(fr.headerPayload(1)):
                if n == ":status": result = parseInt(v)
            c.close()
          else:
            when not defined(plainHttp):
              let q = h3Connect(int(secure.port))
              let id = q.start(headers(fields))
              discard h3client.waitFor(q, 10, q.answer(id).status != 0 or q.answer(id).reset != -1)
              result = q.answer(id).status
              q.close()
        proc asking(protocol: string, verb = "CONNECT"): seq[(string, string)] =
          for (n, v) in connect("/"):
            result.add (n, if n == ":protocol": protocol
                           elif n == ":method": verb else: v)
        start()
        let before = opens.load
        check status(asking("connect-udp")) == 501
        check status(asking("xwebsocket")) == 501
        check status(asking("")) == 501
        check opens.load == before
        check status(asking("websocket", "GET")) == 0    # malformed: a reset
        check status(asking("websocket")) == 200
        # The client may have its answer before the handler goes on to count the
        # WebSocket, whose end would then be counted in the next test.
        check closedOnce()

  suite "a callback acts on its own socket, " & $kind:
    for where in ["onMessage", "onDrain", "onClose"]:
      for what in ["close", "abort", "close, abort", "send", "raise"]:
        test where & ": " & what:
          start()
          var p = open(kind, "/" & where & "/" & what)
          var other = open(kind)               # a sibling is not touched
          if where == "onClose": p.send buildFrame(opClose, "\x03\xe8")
          else: p.send text("go")
          if where == "onDrain":               # a client that keeps up has no backlog
            check until(proc (): bool = backlog.load >= 0)
            if kind == h1: check backlog.load > 0
          if what == "send" and where != "onClose":
            check p.sees("from the callback" in p.texts)
            check closes.load == 0
          else:
            check p.sees(p.ended or p.reset >= 0)
            let want = if where == "onClose": 1000
                       elif what == "raise": 1011
                       elif "abort" in what: 0
                       else: 4001
            if what == "close, abort":        # the frame may have left already
              check p.closeCode in [want, 4001]
            else: check p.closeCode == want
            check closedOnce()
            # Nor does this client answer a close.
            check code.load == (if want in [1000, 1011]: want else: 1006)
            for t in p.texts: check t != "after the end"
          check errors.load == (if what == "raise": 1 else: 0)
          other.send text("still here")
          check other.sees(other.texts == @["still here"])
          p.close()
          other.close()

suite "the HTTP/1.1 handshake (#488)":
  proc answer(lines: openArray[string], version = "1.1", verb = "GET"): string =
    let s = connectTimeout(plain.port, 10_000)
    defer: s.close()
    s.send(verb & " / HTTP/" & version & "\r\nHost: x\r\n" & lines.join("\r\n") &
           "\r\n\r\n")
    while "\r\n\r\n" notin result:
      let b = s.recv(1)
      if b.len == 0: break
      result.add b
    result = result.split(' ')[1]

  const
    key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="
    other = "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA=="
    v13 = "Sec-WebSocket-Version: 13"
    up = "Upgrade: websocket"
    conn = "Connection: Upgrade"

  test "a list may come in several lines, or with other entries":
    check answer([up, conn, key, v13]) == "101"
    check answer([up, "Connection: keep-alive", conn, key, v13]) == "101"
    check answer([up, conn, "Connection: keep-alive", key, v13]) == "101"
    check answer([up, "Connection: keep-alive, UPGRADE", key, v13]) == "101"
    check answer(["Upgrade: h2c, WebSocket", conn, key, v13]) == "101"
    check answer(["Upgrade: h2c", up, conn, key, v13]) == "101"

  test "another protocol is no WebSocket":
    for u in ["xwebsocket", "websocketx", "websocket/13", "web, socket"]:
      check answer(["Upgrade: " & u, conn, key, v13]) == "200"
    check answer([up, "Connection: xupgrade", key, v13]) == "426"

  test "HTTP/1.0 has no upgrade":
    check answer([up, conn, key, v13], version = "1.0") == "200"

  test "the key is one, of 16 bytes":
    for k in ["", "x", "dGhlIHNhbXBsZSBub25jZQ", "dGhlIHNhbXBsZSBub25jZ===",
              "dGhlIHNhbXBsZSBub25j", "dGhlIHNhbXBsZSBub25jZSE=",
              "!Ghl!HNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZQ==AAAA"]:
      checkpoint k
      check answer([up, conn, "Sec-WebSocket-Key: " & k, v13]) == "426"
    check answer([up, conn, key, other, v13]) == "426"
    check answer([up, conn, v13]) == "426"

when not defined(plainHttp):
  suite "reloadTls":
    test "sockets that are open go on, over new certificates too":
      start()
      var p = open(h3)
      p.send text("before")
      check p.sees(p.texts == @["before"])
      for i in 0 ..< 3: check secure.reloadTls()
      p.send text("after")
      check p.sees(p.texts == @["before", "after"])
      var q = open(h3)
      q.send text("new")
      check q.sees(q.texts == @["new"])
      check closes.load == 0
      p.close()
      q.close()

when not defined(plainHttp):
  secure.close()
  secureQuick.close()
plain.close()
plainQuick.close()
