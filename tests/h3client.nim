## An HTTP/3 client that sends what it is told, malformed or not, over a real QUIC
## connection (tests/vq_h3_client.cpp). For what curl cannot send: broken frames,
## field sections and priority updates.

import std/[monotimes, times, os, strutils]
import vortex/transport/ossl_link   # OpenSSL, ngtcp2 and nghttp3 flags
{.compile: "vq_h3_client.cpp".}

type
  H3Raw* = ref object
    p: pointer
    control*: int64              ## its control stream
  Fields* = seq[(string, string)]
  Answer* = object
    status*: int                 ## 0 without a response head
    fields*: Fields              ## of the head, `:status` included
    body*: string
    trailers*: Fields
    ended*: bool                 ## the response is complete
    reset*: int64                ## the code of a RESET_STREAM, -1 without one

proc cConnect(port: cint, window, uniWindow: uint64, alpn: cint): pointer {.importc: "h3c_connect", cdecl.}
proc cBegin(port: cint, window, uniWindow: uint64, alpn, idle: cint): pointer
  {.importc: "h3c_begin", cdecl.}
proc cCopies(p: pointer, n: cint) {.importc: "h3c_copies", cdecl.}
proc cPathLimit(p: pointer, n: csize_t): csize_t {.importc: "h3c_path_limit", cdecl.}
proc cStateless(p: pointer): cint {.importc: "h3c_stateless", cdecl.}
proc cGrow(p: pointer, id: clonglong, n: uint64) {.importc: "h3c_grow", cdecl.}
proc cAim(p: pointer, port: cint) {.importc: "h3c_aim", cdecl.}
proc cHandshaked(p: pointer): cint {.importc: "h3c_handshaked", cdecl.}
proc cMove(p: pointer, newCid: cint): cint {.importc: "h3c_move", cdecl.}
proc cDeaf(p: pointer, on: cint) {.importc: "h3c_deaf", cdecl.}
proc cDropped(p: pointer): clonglong {.importc: "h3c_dropped", cdecl.}
proc cFree(p: pointer) {.importc: "h3c_free", cdecl.}
proc cPoll(p: pointer, ms: cint): cint {.importc: "h3c_poll", cdecl.}
proc cOpen(p: pointer, uni: cint): clonglong {.importc: "h3c_open", cdecl.}
proc cSend(p: pointer, id: clonglong, data: cstring, n: csize_t, fin: cint)
  {.importc: "h3c_send", cdecl.}
proc cAbandon(p: pointer, id: clonglong, code: culonglong) {.importc: "h3c_abandon", cdecl.}
proc cResetOurs(p: pointer, id: clonglong, code: culonglong) {.importc: "h3c_reset_ours", cdecl.}
proc cLeave(p: pointer, code: culonglong) {.importc: "h3c_leave", cdecl.}
proc cSent(p: pointer): uint64 {.importc: "h3c_sent", cdecl.}
proc cInLen(p: pointer, id: clonglong): csize_t {.importc: "h3c_in_len", cdecl.}
proc cIn(p: pointer, id: clonglong): pointer {.importc: "h3c_in", cdecl.}
proc cFin(p: pointer, id: clonglong): cint {.importc: "h3c_fin", cdecl.}
proc cReset(p: pointer, id: clonglong): clonglong {.importc: "h3c_reset", cdecl.}
proc cClosed(p: pointer): clonglong {.importc: "h3c_closed", cdecl.}
proc cHole(p: pointer, id: clonglong, at: culonglong) {.importc: "h3c_hole", cdecl.}
proc cFlushReversed(p: pointer) {.importc: "h3c_flush_reversed", cdecl.}
type FieldCb = proc (u, n: pointer, nl: csize_t, v: pointer, vl: csize_t) {.cdecl.}
proc cDecode(src: pointer, n: csize_t, cb: FieldCb, u: pointer): cint
  {.importc: "h3c_decode", cdecl.}

# --- bytes ------------------------------------------------------------------

proc varint*(v: uint64): string =
  let (n, tag) = if v < 64: (1, 0'u64) elif v < 16384: (2, 1'u64)
                 elif v < 1073741824: (4, 2'u64) else: (8, 3'u64)
  let x = v or (tag shl (n * 8 - 2))
  for i in countdown(n - 1, 0): result.add char((x shr (i * 8)) and 0xff)

proc frame*(kind: uint64, payload: string): string =
  varint(kind) & varint(uint64(payload.len)) & payload

proc prefixed*(first: uint8, bits, v: int): string =
  ## An integer of QPACK's (RFC 9204 4.1.1), with what is before it in the first byte.
  let mask = (1 shl bits) - 1
  if v < mask: return $char(first or uint8(v))
  result.add char(first or uint8(mask))
  var left = v - mask
  while left >= 128:
    result.add char((left and 127) or 128)
    left = left shr 7
  result.add char(left)

proc section*(fields: openArray[(string, string)]): string =
  ## A QPACK field section of literals: any bytes in names and values.
  result = "\0\0"
  for (n, v) in fields:
    result.add prefixed(0x20, 3, n.len) & n & prefixed(0, 7, v.len) & v

proc headers*(fields: openArray[(string, string)]): string =
  frame(1, section(fields))
proc data*(body: string): string = frame(0, body)

proc request*(verb, path: string,
              more: openArray[(string, string)] = []): Fields =
  @[(":method", verb), (":scheme", "https"), (":authority", "localhost"),
    (":path", path)] & @more

# --- the connection ---------------------------------------------------------

proc send*(c: H3Raw, id: int64, bytes: string, fin = false) =
  cSend(c.p, id, bytes.cstring, csize_t(bytes.len), cint(fin))

proc h3Connect*(port: int, window = 0, uniWindow = 1 shl 20): H3Raw =
  ## Connected, with an empty SETTINGS frame sent. With a `window`, the server
  ## may send that many bytes on a request stream and no more, as to a client that
  ## does not read. `uniWindow` is the same for each of its unidirectional streams,
  ## which carry its SETTINGS and QPACK instructions.
  result = H3Raw(p: cConnect(cint(port), uint64(window), uint64(uniWindow), 1))
  doAssert result.p != nil and cHandshaked(result.p) != 0, "no HTTP/3 connection"
  result.control = cOpen(result.p, 1)
  result.send(result.control, "\0" & frame(4, ""))

proc openUni*(c: H3Raw): int64 = cOpen(c.p, 1)

proc closed*(c: H3Raw): int64 = cClosed(c.p)
  ## The code the server closed the connection with, -1 while it is open.

proc h3Begin*(port: int, window = 0, uniWindow = 1 shl 20, alpn = 1, idle = 60): H3Raw =
  ## Like h3Connect, but nothing is sent yet. `poll` does the handshake; the control
  ## stream is the caller's business. `alpn`: 0 offers no protocol, 2 another than h3.
  ## `idle`: its max_idle_timeout, in seconds.
  result = H3Raw(p: cBegin(cint(port), uint64(window), uint64(uniWindow), cint(alpn),
                           cint(idle)), control: -1)
  doAssert result.p != nil

proc poll*(c: H3Raw, ms = 10) = discard cPoll(c.p, cint(ms))

proc tryOpen*(c: H3Raw): int64 = cOpen(c.p, 0)
  ## A request stream, -1 while the server allows none.

proc open*(c: H3Raw): int64 =
  ## Waits for the server to allow another stream.
  result = cOpen(c.p, 0)
  for _ in 1 .. 500:
    if result >= 0 or c.closed != -1: break
    c.poll()
    result = cOpen(c.p, 0)
  doAssert result >= 0, "no stream left"

proc start*(c: H3Raw, bytes: string, fin = true): int64 =
  ## A new request stream with these bytes on it.
  result = c.open()
  c.send(result, bytes, fin)

proc close*(c: H3Raw) = cFree(c.p)
  ## Without a word to the server.

proc leave*(c: H3Raw) = cLeave(c.p, 0x100)
  ## Close the connection as a client does that is done. `close` is still to come.

proc abandon*(c: H3Raw, id: int64, code = 0x10c) =
  ## Give up on the stream, in both directions.
  cAbandon(c.p, id, culonglong(code))

proc h3Knock*(port: int, copies = 1): H3Raw =
  ## A client that sends its first packet, `copies` of it. It goes on with the
  ## handshake if it is driven.
  result = H3Raw(p: cBegin(cint(port), 0, 1 shl 20, 1, 60))
  doAssert result.p != nil
  cCopies(result.p, cint(copies))
  discard cPoll(result.p, 0)
  cCopies(result.p, 1)

proc handshaked*(c: H3Raw): bool = cHandshaked(c.p) != 0

proc pathLimit*(c: H3Raw, n = 65536): int {.discardable.} =
  ## Datagrams of more than `n` bytes get lost from now on. The largest that has
  ## arrived since the last call.
  int(cPathLimit(c.p, csize_t(n)))

proc stateless*(c: H3Raw): bool = cStateless(c.p) != 0
  ## Did a stateless reset (RFC 9000 10.3) end the connection?

proc aim*(c: H3Raw, port: int) = cAim(c.p, cint(port))
  ## Send the connection's packets to another port from now on, from the same one.

proc resetOurs*(c: H3Raw, id: int64, code = 0x10c) =
  ## Give up sending on the stream, and go on reading it.
  cResetOurs(c.p, id, culonglong(code))

proc connectWithoutAlpn*(port: int): int64 =
  ## The code a client that offers no ALPN protocol is refused with, -1 if it is
  ## let in.
  let p = cConnect(cint(port), 0, 1 shl 20, 0)
  doAssert p != nil
  defer: cFree(p)
  if cHandshaked(p) != 0: -1'i64 else: cClosed(p)

proc rebind*(c: H3Raw) = doAssert cMove(c.p, 0) == 0
  ## Go on from another port without knowing it, as behind a NAT.

proc migrate*(c: H3Raw): bool = cMove(c.p, 1) == 0
  ## Go on from another port with another connection id; false while the server has
  ## given out none to spare.

proc `deaf=`*(c: H3Raw, on: bool) = cDeaf(c.p, cint(on))
  ## Lose every datagram that arrives, or stop losing them.
proc dropped*(c: H3Raw): int = int(cDropped(c.p))
  ## Datagrams lost while deaf.

proc flushReversed*(c: H3Raw) = cFlushReversed(c.p)
  ## Send what is due now with the last datagram first, as a network may.

proc neverTake*(c: H3Raw, id: int64, at: int) =
  ## Neither take nor acknowledge a packet with byte `at` of what the server sends
  ## on stream `id`.
  cHole(c.p, id, culonglong(at))

proc addPair(u, n: pointer, nl: csize_t, v: pointer, vl: csize_t) {.cdecl.} =
  var a = newString(int(nl))
  var b = newString(int(vl))
  if nl > 0: copyMem(addr a[0], n, nl)
  if vl > 0: copyMem(addr b[0], v, vl)
  cast[ptr Fields](u)[].add (a, b)

proc received*(c: H3Raw, id: int64): string =
  ## The bytes that have arrived on the stream.
  result = newString(int(cInLen(c.p, id)))
  if result.len > 0: copyMem(addr result[0], cIn(c.p, id), result.len)

proc receivedLen*(c: H3Raw, id: int64): int = int(cInLen(c.p, id))
proc sentLen*(c: H3Raw): int = int(cSent(c.p))
  ## Bytes that went out on all streams. What waits for the server's window is not in it.
proc ended*(c: H3Raw, id: int64): bool = cFin(c.p, id) != 0
  ## Has the server ended the stream?
proc grow*(c: H3Raw, id: int64, n: int) = cGrow(c.p, id, uint64(n))
  ## Take `n` more bytes on the stream, of a client with a `window`.
proc resetCode*(c: H3Raw, id: int64): int64 = cReset(c.p, id)
  ## The code of its RESET_STREAM, -1 without one.

proc answer*(c: H3Raw, id: int64): Answer =
  ## What has arrived on the stream.
  result.reset = cReset(c.p, id)
  result.ended = cFin(c.p, id) != 0
  let raw = c.received(id)
  var pos = 0
  proc num(v: var uint64): bool =
    if pos >= raw.len: return false
    let n = 1 shl (ord(raw[pos]) shr 6)
    if pos + n > raw.len: return false
    v = uint64(ord(raw[pos]) and 63)
    for i in 1 ..< n: v = v shl 8 or uint64(ord(raw[pos + i]))
    pos += n
    true
  var kind, size: uint64
  while num(kind) and num(size) and pos + int(size) <= raw.len:
    if kind == 0: result.body.add raw[pos ..< pos + int(size)]
    elif kind == 1:
      var got: Fields
      doAssert cDecode(addr raw[pos], csize_t(size), addPair, addr got) == 0
      if result.status >= 200: result.trailers = got
      else:                            # an informational one is superseded
        result.fields = got
        result.status = parseInt(got[0][1])
    pos += int(size)

proc serverControl*(c: H3Raw): int = int(cInLen(c.p, 3))
  ## Bytes received on the server's control stream, its first: SETTINGS, GOAWAY.

template waitFor*(c: H3Raw, limit: int, cond: untyped): bool =
  ## Drive the connection until `cond` holds; false if it does not in `limit`
  ## seconds.
  let until = getMonoTime() + initDuration(seconds = limit)
  while not (cond) and getMonoTime() < until:
    if c.closed == -1: c.poll() else: sleep 10
  cond

proc finish*(c: H3Raw, id: int64, seconds = 10): Answer =
  ## Wait until the stream or the connection is over.
  discard c.waitFor(seconds, c.closed != -1 or cFin(c.p, id) != 0 or
                             cReset(c.p, id) != -1)
  c.answer(id)

proc connectWs*(path: string): Fields =
  @[(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
    (":authority", "localhost"), (":path", path), ("sec-websocket-version", "13")]

proc get*(c: H3Raw, path: string): Answer =
  c.finish(c.start(headers(request("GET", path))))

proc settle*(c: H3Raw, ms: int) =
  ## Drive the connection for `ms`, whatever arrives.
  let until = getMonoTime() + initDuration(milliseconds = ms)
  while getMonoTime() < until and c.closed == -1: c.poll()
