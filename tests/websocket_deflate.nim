## permessage-deflate (RFC 7692) over a live server. Built with
## -d:wsDeflate; the client side compresses/decompresses with the same
## deflate module the server uses.

import std/[unittest, net, httpcore, strutils, importutils]
import vortex/[settings, request, server]
import vortex/connection            # LoopCore/LoopConfig for the unit-level teardown
import vortex/websocket/deflate
import ./helper
import ./wsclient

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.isWebSocketUpgrade:
    let ws = req.acceptWebSocket()
    ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.send(data, kind)                     # echo (server compresses it back)
  else:
    res.send(Http200, "http")

# --- teardown (unit level, no server needed) --------------------------------

suite "permessage-deflate teardown":
  test "a second wsStreamClosed on the same WsConn is a no-op":
    # Two teardown paths can reach one WsConn (an h2/h3 stream reset and then
    # the connection dying), so the zlib free must be idempotent instead of
    # relying on the caller nil-ing its reference in between (#264).
    var core = LoopCore(config: LoopConfig(wsCompression: true), nowSec: 1)
    let setup = wsSetup(addr core, 3, 0, 4096, 7, "permessage-deflate", "", [])
    check "permessage-deflate" in setup.extensions   # the contexts were created
    wsStreamClosed(addr core, nil, setup.w)
    check setup.w.closeNotified
    wsStreamClosed(addr core, nil, setup.w)          # must not re-enter zlib
    check setup.w.closeNotified

privateAccess(AllocStats)

suite "permessage-deflate negotiation":
  proc allocations(offer: string): int =
    ## A measure of the work. Counted (websocket_deflate.nims), as time is not steady.
    var core = LoopCore(config: LoopConfig(wsCompression: true), nowSec: 1)
    let before = getAllocStats().allocCount
    let setup = wsSetup(addr core, 3, 0, 4096, 7, offer, "", [])
    result = getAllocStats().allocCount - before
    check setup.extensions.len == 0

  test "a bad offer is left at its first bad parameter (#521)":
    var many = "permessage-deflate"
    for i in 0 ..< 4000: many.add "; p" & $i
    check allocations("permessage-deflate; p0") > 0         # it does count
    check allocations(many) <= allocations("permessage-deflate; p0") + 8

  test "an offer inside a quoted string is none (#573)":
    var core = LoopCore(config: LoopConfig(wsCompression: true), nowSec: 1)
    let setup = wsSetup(addr core, 3, 0, 4096, 7,
                        "other; x=\"a, permessage-deflate, b\"", "", [])
    check setup.extensions.len == 0

  test "nor does a ; in one end a parameter":
    # Split there, this is an offer with two good parameters.
    var core = LoopCore(config: LoopConfig(wsCompression: true), nowSec: 1)
    let setup = wsSetup(addr core, 3, 0, 4096, 7, "permessage-deflate; " &
      "server_max_window_bits=\"10; client_max_window_bits=10\"", "", [])
    check setup.extensions.len == 0

  test "only so many offers are looked at (#521)":
    let bad = repeat("permessage-deflate; p, ", 16)
    check allocations(repeat(bad, 100) & "permessage-deflate") <=
          allocations(bad & "permessage-deflate") + 8

type Client = object
  s: Socket
  cdef: Deflator
  cinf: Inflator

# Small message cap so a bomb hits the limit quickly.
withServer(RequestHandler(handler),
           initVortexConfig(numThreads = 1, maxWsMessageSize = 8 * 1024), srv):
  let port = srv.port

  proc open(): Client =
    let (sock, hdr) = openWs(port, timeoutMs = 3000,
      extraHeaders = "Sec-WebSocket-Extensions: permessage-deflate\r\n")
    doAssert "permessage-deflate" in hdr.toLowerAscii, "no extension: " & hdr
    result.s = sock
    result.cdef = initDeflator(15, false)       # context takeover, like the server
    result.cinf = initInflator(false)

  proc sendText(c: var Client, msg: string) =
    c.s.sendFrame(0x1, c.cdef.compress(msg), rsv1 = true)

  proc recvText(c: var Client): string =
    let f = c.s.recvFrame()
    doAssert f.op == 0x1
    if f.rsv1:
      let r = c.cinf.decompress(f.payload, 1 shl 20)
      doAssert r.status == dsOk
      return r.data
    f.payload

  suite "permessage-deflate":
    test "handshake negotiates the extension":
      var c = open()                   # open asserts the response header
      defer: c.s.close()
      check c.cdef.inited and c.cinf.inited

    test "compressed text message round-trips (echo is compressed)":
      var c = open()
      defer: c.s.close()
      let msg = "the quick brown fox " & repeat("jumps ", 20)
      c.sendText(msg)
      let f = c.s.recvFrame()
      check f.op == 0x1
      check f.rsv1                     # server compressed the echo
      let r = c.cinf.decompress(f.payload, 1 shl 20)
      check r.status == dsOk
      check r.data == msg

    test "context takeover across two messages":
      var c = open()
      defer: c.s.close()
      c.sendText("hello hello hello hello")
      check c.recvText() == "hello hello hello hello"
      c.sendText("hello hello hello world")
      check c.recvText() == "hello hello hello world"

    test "messages after one that a final block ends (RFC 7692 7.2.3.4)":
      var c = open()
      defer: c.s.close()
      const
        hello = "\xF2\x48\xCD\xC9\xC9\x07\0"
        final = "\xF3\x48\xCD\xC9\xC9\x07\0"
        again = "\xF2\0\x11\0\0"                # from the window: 5 bytes, 5 back
      for (wire, text) in [(final & "\0", "Hello"), (hello, "Hello"), (final & "\0", "Hello"),
                           (again, "Hello"), (final & again, "HelloHello"),
                           (final, "Hello"), (again, "Hello")]:
        c.s.sendFrame(0x1, wire, rsv1 = true)
        check c.recvText() == text
      c.s.sendFrame(0x1, "\xFF\xFF\xFF\xFF", rsv1 = true)
      let f = c.s.recvFrame()
      check f.op == 0x8 and f.payload[0 .. 1] == "\x03\xEA"      # 1002, and no message

    test "final blocks without end are refused":
      var inf = initInflator(false)
      defer: inf.close()
      check inf.decompress(repeat("\x03\0", 900), 1000).status == dsOk
      check inf.decompress(repeat("\x03\0", 1100), 1000).status == dsError

    test "a message at the limit that does not compress (#486)":
      var c = open()
      defer: c.s.close()
      const size = 8 * 1024                  # maxWsMessageSize
      let msg = repeat('m', size)
      # A stored block (RFC 1951 3.2.4), as an encoder has for what gets no smaller,
      # and the header of the empty one that ends a message (RFC 7692 7.2.1).
      let wire = "\0" & char(size and 255) & char(size shr 8) &
                 char(not size and 255) & char((not size shr 8) and 255) & msg & "\0"
      c.s.sendFrame(0x1, wire, rsv1 = true)
      check c.recvText() == msg
      c.s.sendFrame(0x1, wire[0 ..< 5000], rsv1 = true, fin = false)
      c.s.sendFrame(0x0, wire[5000 .. ^1])
      check c.recvText() == msg
      # The allowance is for compressed ones only.
      c.s.sendFrame(0x1, msg & "x")
      check c.s.recvFrame().payload == "\x03\xf1"          # 1009

    test "an offer with a parameter that is not valid is declined (#488)":
      for (offer, taken) in {
          "permessage-deflate; client_max_window_bits": true,
          "permessage-deflate; server_max_window_bits=\"10\"": true,
          "permessage-deflate; server_no_context_takeover; server_no_context_takeover": false,
          "permessage-deflate; server_max_window_bits=9; server_max_window_bits=9": false,
          "permessage-deflate; server_max_window_bits=09": false,
          "permessage-deflate; server_max_window_bits": false,
          "permessage-deflate; client_max_window_bits=": false,
          "permessage-deflate; client_no_context_takeover=1": false,
          "permessage-deflate; foo, permessage-deflate": true,
          "x-other, ;, , permessage-deflate;": true,
          "x-permessage-deflate; permessage-deflate": false,
          repeat("permessage-deflate; foo, ", 15) & "permessage-deflate": true,
          repeat("permessage-deflate; foo, ", 16) & "permessage-deflate": false}:
        checkpoint offer
        let (s, head) = openWs(port, timeoutMs = 3000,
          extraHeaders = "Sec-WebSocket-Extensions: " & offer & "\r\n")
        check ("permessage-deflate" in head) == taken
        s.sendText("either way")
        check s.recvFrame().op == 0x1
        s.close()

    test "an uncompressed frame is still accepted":
      var c = open()
      defer: c.s.close()
      c.s.sendFrame(0x1, "plain text", rsv1 = false)   # RSV1 = 0
      check c.recvText() == "plain text"

    test "decompression bomb is bounded (close 1009)":
      var c = open()
      defer: c.s.close()
      # ~1 MiB of one byte compresses tiny but inflates past the 8 KiB cap.
      c.s.sendFrame(0x1, c.cdef.compress(repeat('z', 1_000_000)), rsv1 = true)
      let f = c.s.recvFrame()
      check f.op == 0x8                # close
      let code = (uint16(uint8(f.payload[0])) shl 8) or uint16(uint8(f.payload[1]))
      check code == 1009

echo "server shut down cleanly"
