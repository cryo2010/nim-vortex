## One WebSocket client for HTTP/1.1, HTTP/2 and HTTP/3, on top of wsclient, h2client and
## h3client: a suite opens a `Peer` its own way and then does not ask which it is.

import std/[unittest, net, posix, monotimes, times, os]
import vortex/http2/frames
import ./h2client
import ./wsclient
when not defined(plainHttp):
  import ./h3client except frame, data, request

type Kind* = enum h1, h2, h3

const
  opText* = 0x1
  opClose* = 0x8
  opPing* = 0x9
  opPong* = 0xA
  kinds* = when defined(plainHttp): {h1, h2} else: {h1, h2, h3}

type Peer* = object
  kind*: Kind
  s*: Socket
  c*: H2TestConn
  room*, connRoom*: int             ## what h2 may send, on the stream and in all
  granted*: int                    ## stream credit the server returned
  owed*: int                       ## h2 output taken without a new window for it
  buf*: string                     ## WebSocket bytes received
  ended*: bool                     ## a clean end of the stream, or the FIN
  reset*: int                      ## the code of a reset, -1 without
  when not defined(plainHttp):
    q*: H3Raw
    id*: int64

const connectFields = {":method": "CONNECT", ":protocol": "websocket",
  ":scheme": "https", ":path": "", ":authority": "localhost",
  "sec-websocket-version": "13"}

proc connectHead*(path: string): seq[(string, string)] =
  for (n, v) in connectFields: result.add (n, if n == ":path": path else: v)

proc take*(p: var Peer, ms: int, grant = false) =
  ## Read what arrives for `ms`, all of it. An HTTP/2 client grants no more window
  ## than the 64 KiB it starts with, unless told to.
  let until = getMonoTime() + initDuration(milliseconds = ms)
  while not p.ended and p.reset < 0:
    # Once for each turn: a timeout of 0, a moment later, would be none at all.
    let left = int((until - getMonoTime()).inMilliseconds)
    if left <= 0: return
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
        elif f.typ == uint8(ftGoaway):
          # Without an error it is about new streams: this one goes on.
          let code = int(get32(f.payload, 4))
          if code != 0: p.reset = 1000 + code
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

template sees*(p: var Peer, cond: untyped, within = 15): bool =
  let until = getMonoTime() + initDuration(seconds = within)
  while not (cond) and not p.ended and p.reset < 0 and getMonoTime() < until:
    p.take(20, grant = true)
  cond

proc frames*(p: Peer): seq[WsFrame] = parseFrames(p.buf)[0]
proc texts*(p: Peer): seq[string] =
  for f in p.frames:
    if f.op == opText: result.add f.payload
proc closeCode*(p: Peer): int =
  ## Of the close frame, which has to be the last one. 0 without.
  let f = p.frames
  if f.len == 0 or f[^1].op != opClose: return 0
  if f[^1].payload.len < 2: 1005
  else: ord(f[^1].payload[0]) * 256 + ord(f[^1].payload[1])

proc send*(p: var Peer, bytes: string, fin = false) =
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

proc close*(p: var Peer) =
  case p.kind
  of h1: p.s.close()
  of h2: p.c.close()
  of h3:
    when not defined(plainHttp):
      if not p.ended and p.reset < 0:     # it goes without a word otherwise
        p.q.send(p.id, "", fin = true)
        discard p.sees(p.ended)
      p.q.close()

proc dial*(kind: Kind, port: Port, path = "/", window = 0): Peer =
  ## Open a WebSocket: over HTTP/1.1 up to the 101, over the others the answer may
  ## still be on its way. With a `window` (HTTP/3 only) the server may send that much,
  ## and no more.
  result = Peer(kind: kind, reset: -1, room: 65535, connRoom: 65535)
  case kind
  of h1: result.s = openWs(port, path, timeoutMs = 15_000).sock
  of h2:
    result.c = newH2TestConn(port)
    var f = ""
    f.addExtendedConnect(1, connectHead(path))
    result.c.sendRaw(f)
  of h3:
    when not defined(plainHttp):
      result.q = h3Connect(int(port), window)
      result.id = result.q.start(headers(connectHead(path)), fin = false)

proc text*(s: string): string = buildFrame(opText, s)
