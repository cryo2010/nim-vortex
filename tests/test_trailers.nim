## Request trailers (req.trailers): the header fields a client may send after a
## chunked/streamed body, and the filtering a RESPONSE trailer section
## (res.trailers) takes on its way out. Covers HTTP/1.1 (raw chunked framing with
## a trailer section) and HTTP/2 (a trailing HEADERS frame with END_STREAM); the
## h3 twin of the outbound half is in test_http3.nim, and test_streaming.nim
## covers the ordinary res.trailers delivery.

import std/[unittest, net, os, strutils, httpcore]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./h2client

proc echoTrailers(req: Request, res: Response) {.gcsafe.} =
  ## Reflect req.trailers so the client can assert on it:
  ##   <x-checksum value>|<present?>|<count>|<names joined by ,>
  var names: seq[string]
  for (n, _) in req.trailers: names.add n
  res.send(Http200,
    req.trailers["x-checksum"] & "|" &
    $("x-checksum" in req.trailers) & "|" &
    $req.trailers.len & "|" & names.join(","))

proc respTrailers(req: Request, res: Response) {.gcsafe.} =
  ## A streamed response whose handler puts framing fields in the trailer
  ## section, the shape of a route relaying an upstream's trailers verbatim.
  res.sendHead(Http200, "text/plain")
  res.write("body")
  res.trailers["Content-Length"] = "999"
  res.trailers["TE"] = "trailers"
  res.trailers["Transfer-Encoding"] = "chunked"
  res.trailers["X-Checksum"] = "abc"
  res.finish()

let rt = newRouter()
rt.post("/echo", echoTrailers)
rt.get("/rtrailer", respTrailers)
var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let port = srv.port

proc bodyOf(resp: string): string =
  let i = resp.find("\r\n\r\n")
  if i < 0: "" else: resp[i + 4 .. ^1]

suite "req.trailers over HTTP/1.1 (chunked)":
  proc chunkedPost(trailerSection: string): string =
    ## POST /echo with a 4-byte "body" chunk, then `trailerSection` (which
    ## already includes the terminating CRLF of each trailer line) plus the
    ## blank line that ends the trailer section.
    let s = newSocket()
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" &
           "Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n" &
           "4\r\nbody\r\n0\r\n" & trailerSection & "\r\n")
    var chunk = s.recv(65536, timeout = 2000)
    while chunk.len > 0:
      result.add chunk
      chunk = s.recv(65536, timeout = 2000)

  test "a trailer after the last chunk is exposed via req.trailers":
    # h1 preserves the sent field-name case (X-Checksum).
    check bodyOf(chunkedPost("X-Checksum: abc123\r\n")) ==
      "abc123|true|1|X-Checksum"

  test "no trailer section: req.trailers is empty":
    check bodyOf(chunkedPost("")) == "|false|0|"

  test "a disallowed trailer field (Content-Length) is dropped, not exposed":
    # RFC 9110 6.5.1: framing/routing/control fields must not appear in trailers.
    # The request still parses; only the disallowed field is skipped, so
    # req.trailers holds just X-Checksum (count 1) and never Content-Length.
    check bodyOf(chunkedPost("X-Checksum: ok\r\nContent-Length: 99\r\n")) ==
      "ok|true|1|X-Checksum"

suite "a large trailer section over HTTP/1.1":
  # Small limits, so that the receive buffer is full before the request is complete: once
  # with what the trailers may take, and once with the framing of the chunks, which has to
  # go for the rest to fit.
  const layouts = [(buffer: 1200, chunk: "1\r\nb\r\n"),
                   (buffer: 8192, chunk: "1;" & repeat('e', 60) & "\r\nb\r\n")]

  proc post(port: Port, chunk: string, trailerBytes, piece: int): string =
    ## A head of 900 bytes, a body of 100 such chunks, and trailers of that size.
    var data = "POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" &
               "Transfer-Encoding: chunked\r\nX-Pad: "
    data.add repeat('p', 896 - data.len) & "\r\n\r\n" & chunk.repeat(100) & "0\r\n"
    data.add "X-Checksum: ok\r\n"
    for i in 1 ..< (trailerBytes - 16) div 50: data.add "X-T: " & repeat('v', 43) & "\r\n"
    data.add "\r\n"
    let s = newSocket()
    defer: s.close()
    s.connect("127.0.0.1", port)
    for i in countup(0, data.len - 1, piece):
      s.sendAll data.substr(i, i + piece - 1)
      if piece < data.len: sleep 2
    while true:
      let got = s.recv(65536, timeout = 5000)
      if got.len == 0: break
      result.add got

  for (buffer, chunk) in layouts:
    var small = newVortex(rt.toHandler, initVortexConfig(
      numThreads = 1, maxHeaderSize = 1000, maxBodySize = 100,
      initialBufferSize = buffer)).start(0)

    test "one within maxHeaderSize arrives, however it is cut (buffer " & $buffer & ")":
      for piece in [100_000, 500, 97]:
        let got = post(small.port, chunk, 900, piece)
        check got.startsWith("HTTP/1.1 200")
        check bodyOf(got).startsWith("ok|true|17|X-Checksum")

    test "one over it gets a 431 (buffer " & $buffer & ")":
      for piece in [100_000, 500]:
        check post(small.port, chunk, 1200, piece).startsWith("HTTP/1.1 431")

    small.close()

suite "req.trailers over HTTP/2 (trailing HEADERS)":
  test "a trailer HEADERS frame after DATA reaches req.trailers":
    var c = newH2TestConn(port)
    discard c.readFrames(300)                          # drain server SETTINGS
    var f = ""
    f.addRequest(1, [(":method", "POST"), (":path", "/echo"),
                     (":scheme", "http"), (":authority", "x")],
                 endStream = false)                    # head, body follows
    f.addData(1, "body", endStream = false)            # DATA, trailers follow
    f.addRequest(1, [("x-checksum", "abc123")], endStream = true)  # trailers
    c.sendRaw(f)
    let frames = c.readFrames(1500,
      until = proc(fr: seq[Frame]): bool =
        for x in fr:
          if x.typ == uint8(ftData) and x.streamId == 1 and x.payload.len > 0:
            return true
        false)
    var body: string
    for x in frames:
      if x.typ == uint8(ftData) and x.streamId == 1: body.add x.payload
    check body == "abc123|true|1|x-checksum"           # h2 names are lowercase
    c.close()

  test "a pseudo-header in the trailer section is rejected (RST_STREAM)":
    var c = newH2TestConn(port)
    discard c.readFrames(300)
    var f = ""
    f.addRequest(3, [(":method", "POST"), (":path", "/echo"),
                     (":scheme", "http"), (":authority", "x")],
                 endStream = false)
    f.addData(3, "body", endStream = false)
    f.addRequest(3, [(":method", "GET")], endStream = true)   # illegal in trailers
    c.sendRaw(f)
    let frames = c.readFrames(1000)
    check rstError(frames, 3) != 0                      # stream reset, not 200
    c.close()

suite "res.trailers: the framing fields a trailer section must not carry (#238)":
  ## RFC 9110 6.5.1 forbids generating Content-Length in a trailer section (the
  ## recipient has already framed the message, so a second value is a smuggling
  ## primitive for an intermediary that believes the later one), and RFC 9113
  ## 8.2.2 / RFC 9114 4.2 forbid `te` on a response at all. h1 dropped
  ## content-length but not te; h2 emitted both; h3 dropped te but not
  ## content-length. All three now share one predicate, so the same set goes
  ## nowhere and only x-checksum survives.
  test "HTTP/1.1: only x-checksum reaches the chunked trailer section":
    let s = newSocket()
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("GET /rtrailer HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    var resp: string
    var chunk = s.recv(65536, timeout = 2000)
    while chunk.len > 0:
      resp.add chunk
      chunk = s.recv(65536, timeout = 2000)
    let i = resp.find("\r\n0\r\n")        # the last chunk opens the trailer section
    check i >= 0
    let section = resp[i + 5 .. ^1].toLowerAscii
    check "x-checksum: abc" in section
    check "content-length" notin section
    check "te:" notin section
    check "transfer-encoding" notin section

  test "HTTP/2: only x-checksum reaches the trailing HEADERS frame":
    var c = newH2TestConn(port)
    discard c.readFrames(300)
    var f = ""
    f.addRequest(1, [(":method", "GET"), (":path", "/rtrailer"),
                     (":scheme", "http"), (":authority", "x")],
                 endStream = true)
    c.sendRaw(f)
    # The trailing HEADERS carries END_STREAM, so wait for the second block.
    let frames = c.readFrames(1500,
      until = proc(fr: seq[Frame]): bool =
        var heads = 0
        for x in fr:
          if x.typ == uint8(ftHeaders) and x.streamId == 1: inc heads
        heads >= 2)
    var blocks: seq[seq[(string, string)]]
    for x in frames:
      if x.typ == uint8(ftHeaders) and x.streamId == 1:
        blocks.add decodeHeaders(x.payload)
    check blocks.len == 2
    if blocks.len == 2:
      check blocks[1] == @[("x-checksum", "abc")]
    c.close()

srv.close()
echo "trailers ok"
