## What an application may put into a header field, on every protocol and in every
## place that takes one (#467, fieldrules.sendableField): a value cannot end its
## field, a name that is none is left out, and the framing stays the server's.

import std/[unittest, httpcore, net, os, strutils, sequtils]
import vortex
import vortex/fieldrules
import ./helper
import ./h2client except request
import vortex/http2/frames

type Pairs = seq[(string, string)]

const
  nasty = {
    "X-Line": "a\r\nSet-Cookie: x=1",
    "X-Control": "a\0b\x01c\x7fd",
    "X-Edge": "\r\n a\t\n",
    "X-Text": "caf\xc3\xa9\tb\x80",
    "X-Csp": "default-src 'self';\n  img-src *",
    "": "v", "X Bad": "v", "X-A\r\nX-B": "v", "X-Nul\0": "v", "X-\xc3\xa9": "v",
    "X:Y": "v", ":status": "500", ":x": "v",
    "Content-Length": "999", "Connection": "x", "Keep-Alive": "x",
    "Proxy-Connection": "x", "Transfer-Encoding": "chunked", "Upgrade": "x",
    "TE": "x", "X-Last": "ok"}
  wanted = @{
    "x-line": "a  Set-Cookie: x=1",
    "x-control": "a b c d",
    "x-edge": "a",
    "x-text": "caf\xc3\xa9\tb\x80",
    "x-csp": "default-src 'self';   img-src *",
    "x-last": "ok"}
  badType = "text/plain\r\nx-injected: 1"
  goodType = "text/plain  x-injected: 1"

let app = newVortex()
app.get("/send", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "hello", @{"Content-Type": badType} & @nasty))
app.get("/pending", proc (req: Request, res: Response) {.gcsafe.} =
  for (n, v) in nasty: res.headers.add(n, v)
  res.send(Http200, "hello", {"Content-Type": badType}))
app.get("/none", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http204, "", nasty))
app.get("/worker", proc (req: Request, res: Response) {.gcsafe.} =
  req.blocking: res.send(Http200, "hello", @{"Content-Type": badType} & @nasty))
app.get("/head", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, badType, nasty, contentLength = 5)
  res.write("hello")
  res.finish())
app.get("/open", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, badType, nasty)
  res.write("hello")
  for (n, v) in nasty: res.trailers.add(n, v)
  res.finish())
app.get("/hints", proc (req: Request, res: Response) {.gcsafe.} =
  res.earlyHints(["</a>\r\nx-injected: 1"], nasty)
  res.send(Http200, "hello", {"Content-Type": badType}))
app.get("/sse", proc (req: Request, res: Response) {.gcsafe.} =
  let s = res.sse(nasty)
  s.close())
app.get("/redirect", proc (req: Request, res: Response) {.gcsafe.} =
  res.redirect("/a\r\nx-injected: 1", extraHeaders = nasty))
app.get("/content", proc (req: Request, res: Response) {.gcsafe.} =
  serveContent(req, res, "hello", badType, etag = "\"a\"\r\nx-injected: 1",
               cacheControl = "no-store\r\nx-injected: 1"))
app.get("/cookie", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "hello", [("Set-Cookie", "a=b\r\nx-injected: 1")]))

app.get("/ws", proc (req: Request, res: Response) {.gcsafe.} =
  discard req.acceptWebSocket())

proc cfg(tls = false): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 1,
                            serverHeader = "me\r\nx-injected: 1")
  if tls:
    let certs = makeCertPair("vortex_fields_")
    result.certFile = certs.cert
    result.keyFile = certs.key

proc values(got: Pairs, name: string): seq[string] =
  got.filterIt(it[0] == name).mapIt(it[1])

proc fromNasty(got: Pairs): Pairs =
  ## The ones the application added, in order.
  got.filterIt(it[0].startsWith("x-") and it[0] != "x-accel-buffering")

type Got = tuple[head, trailers, hints: Pairs, body: string]

template sameOnAll(ask: untyped) =
  ## `ask(path)` gets a response over the protocol under test.
  let length = @["5"]
  for path in ["/send", "/pending", "/worker", "/head"]:
    checkpoint path
    let got = ask(path)
    check got.head.fromNasty == wanted
    check got.head.values("content-type") == @[goodType]
    check got.head.values("content-length") == length
    check got.head.values("server") == @["me  x-injected: 1"]
    check got.body == "hello"
  block:
    let got = ask("/none")
    check got.head.fromNasty == wanted
    check got.head.values("content-length").len == 0
  block:
    let got = ask("/open")
    check got.head.fromNasty == wanted
    check got.head.values("content-length").len == 0
    check got.body == "hello"
    check got.trailers == wanted
  block:
    let got = ask("/sse")
    check got.head.fromNasty == wanted
    check got.head.values("content-type") == @["text/event-stream"]
  block:
    let got = ask("/redirect")
    check got.head.fromNasty == wanted
    check got.head.values("location") == @["/a  x-injected: 1"]
  block:
    let got = ask("/content")
    check got.head.fromNasty.len == 0
    check got.head.values("cache-control") == @["no-store  x-injected: 1"]
    check got.head.values("content-type") == @[goodType]
  block:
    let got = ask("/cookie")
    check got.head.values("set-cookie").len == 1
    check got.head.values("set-cookie")[0].startsWith("a=b  x-injected: 1")

suite "header fields from the application":
  test "the rule":
    for n in ["X-A", "a", "!#$%&'*+-.^_`|~09azAZ", "Content-Type", "Trailer"]:
      check sendableField(n)
    for (n, _) in nasty:
      check sendableField(n) == (n.startsWith("X-") and n.toLowerAscii in
                                 wanted.mapIt(it[0]))
    var all = ""
    for b in 0x20 .. 0xff:
      if b != 0x7f: all.add char(b)
    all = "x" & all & "x"
    check wireValue(all) == all
    for b in 0 .. 0x1f:
      if b != 9: check wireValue("a" & char(b) & "b") == "a b"
    check wireValue("\r\n") == ""
    check wireValue("") == ""

  var srv = app.start(0, config = cfg())

  test "a value is judged by each of its bytes, wherever that is (#478)":
    proc slow(val: string): bool =
      for ch in val:
        if ch < ' ' and ch != '\t' or ch == '\x7f': return false
      val.len == 0 or (val[0] notin {' ', '\t'} and val[^1] notin {' ', '\t'})
    var wrong = 0
    for len in 0 .. 26:
      for filler in ['a', '\xff', '\t', ' ', '\x80', '~', '!']:
        for at in 0 ..< max(1, len):
          for b in 0 .. 255:
            var val = repeat(filler, len)
            if len > 0: val[at] = char(b)
            if len > 2 and filler in {' ', '\t'}:       # or its edges decide
              if at != 0: val[0] = 'x'
              if at != len - 1: val[^1] = 'x'
            if validFieldValue(val) != slow(val): inc wrong
    check wrong == 0

  test "over HTTP/1.1":
    proc pairs(text: string): Pairs =
      for line in text.split("\r\n"):
        if line.startsWith("HTTP/") or line.len == 0: continue
        check '\n' notin line and '\r' notin line and '\0' notin line
        let i = line.find(':')
        check i > 0
        result.add (line[0 ..< i].toLowerAscii, line[i + 2 .. ^1])
    proc ask(path: string): Got =
      let s = connectTimeout(srv.port)
      s.send("GET " & path & " HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
      var raw = s.recvUntilClose(5000)
      s.close()
      if raw.startsWith("HTTP/1.1 103"):
        let i = raw.find("\r\n\r\n")
        result.hints = pairs(raw[0 ..< i])
        raw = raw[i + 4 .. ^1]
      let i = raw.find("\r\n\r\n")
      check i > 0
      result.head = pairs(raw[0 ..< i])
      result.body = raw[i + 4 .. ^1]
      if result.head.values("transfer-encoding") == @["chunked"]:
        let e = result.body.find("0\r\n")
        result.trailers = pairs(result.body[e + 3 .. ^1])
        result.body = if e == 0: "" else: result.body[3 ..< e - 2]
    sameOnAll(ask)
    let got = ask("/hints")
    check got.hints.fromNasty == wanted
    check got.hints.values("link") == @["</a>  x-injected: 1"]
    check got.hints.values("content-length").len == 0
    check got.head.values("content-type") == @[goodType]

  test "over HTTP/2":
    proc ask(path: string): Got =
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, [(":method", "GET"), (":scheme", "http"), (":path", path),
                       (":authority", "a")], endStream = true)
      c.sendRaw(f)
      let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.anyIt(it.streamId == 1 and it.typ in {uint8(ftHeaders), uint8(ftData)} and
                 (it.flags and flagEndStream) != 0))
      c.close()
      var final = false
      for fr in fs:
        if fr.streamId != 1: continue
        if fr.typ == uint8(ftData): result.body.add fr.payload
        elif fr.typ == uint8(ftHeaders):
          let got = decodeHeaders(fr.payload)
          if final: result.trailers = got
          elif got[0] == (":status", "103"): result.hints = got
          else:
            final = true
            result.head = got
      check result.head.values(":status").len == 1
    sameOnAll(ask)
    let got = ask("/hints")
    check got.hints.fromNasty == wanted
    check got.hints.values(":status") == @["103"]

  test "in a part of a multipart answer":
    let s = connectTimeout(srv.port)
    s.send("GET /content HTTP/1.1\r\nHost: a\r\nConnection: close\r\n" &
           "Range: bytes=0-0,2-2\r\n\r\n")
    let raw = s.recvUntilClose(5000)
    s.close()
    check raw.count("Content-Type: " & goodType & "\r\n") == 2
    check "\r\nx-injected" notin raw

  test "in the answer to a WebSocket upgrade":
    let s = connectTimeout(srv.port)
    s.send("GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\n" &
           "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n" &
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    let raw = s.recvAvailable(5000)
    s.close()
    check raw.startsWith("HTTP/1.1 101")
    check "\r\nServer: me  x-injected: 1\r\n" in raw

  srv.close()

when not defined(plainHttp):
  import ./h3client

  suite "header fields from the application, over HTTP/3":
    test "the same":
      var srv = app.start(0, config = cfg(tls = true))
      proc ask(path: string): Got =
        let c = h3Connect(int(srv.port))
        let a = c.get(path)
        c.close()
        check a.ended
        check a.fields.values(":status").len == 1
        (a.fields, a.trailers, @[], a.body)
      sameOnAll(ask)
      srv.close()
