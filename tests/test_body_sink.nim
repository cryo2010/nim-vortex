## `req.onBody` where the body does not simply stream into it: a handler
## dispatched as buffered (a `streaming = true` route on a server built without
## the router's predicate, a HEAD served by a GET route), a sink registered after
## the handler returned, a second sink, a WebSocket handshake, and
## Expect: 100-continue. In every case the sink ends exactly once, and
## `req.bodyComplete` is true there only if it was given every byte. The async
## half (`req.read`, `req.stream`) is in test_adapter.nim, on both backends.

import std/[unittest, net, httpcore, strutils, atomics, os, osproc]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client

type Sink = object
  bytes, ends, whole: Atomic[int]

var a, b: Sink                 # the first and second sink of a request
var opened, dispatched: Atomic[int]
var stash: Request             # loop-thread only (numThreads = 1)

proc reset() =
  for s in [addr a, addr b]:
    s.bytes.store(0); s.ends.store(0); s.whole.store(0)
  opened.store(0)
  dispatched.store(0)

proc attach(req: Request, s: ptr Sink, manualAck = false,
            then: proc() {.gcsafe.} = nil) =
  req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    s.bytes.atomicInc(chunk.len)
    if last:
      if req.bodyComplete: s.whole.atomicInc
      s.ends.atomicInc
      if then != nil: then(), manualAck)

proc count(req: Request, res: Response) {.gcsafe.} =
  dispatched.atomicInc
  req.attach(addr a, then = proc() {.gcsafe.} =
    res.send(Http200, $a.bytes.load & "," & $req.bodyComplete))

proc hTwice(req: Request, res: Response) {.gcsafe.} =
  ## Buffered: the first sink gets the body, so the second cannot.
  req.attach(addr a)
  req.attach(addr b)
  res.send(Http200, req.body)

proc hAnswerThenSink(req: Request, res: Response) {.gcsafe.} =
  res.send(Http403, "denied")
  req.attach(addr a)

proc hAnswerThenStash(req: Request, res: Response) {.gcsafe.} =
  ## Answered, but too large to leave until the client reads it.
  {.gcsafe.}: stash = req
  res.send(Http403, "d".repeat(20 * 1024 * 1024))
  opened.atomicInc

proc hHandOver(req: Request, res: Response) {.gcsafe.} =
  ## The first sink reads a piece, then hands over to the second.
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    a.bytes.atomicInc(chunk.len)
    if last: a.ends.atomicInc
    req.attach(addr b, then = proc() {.gcsafe.} =
      res.send(Http200, $req.bodyComplete))
  opened.atomicInc

proc hStash(req: Request, res: Response) {.gcsafe.} =
  ## Keeps the request open with no sink yet.
  {.gcsafe.}: stash = req
  opened.atomicInc

proc hRegister(req: Request, res: Response) {.gcsafe.} =
  ## The late registration, as a continuation or timer would make it.
  {.gcsafe.}:
    let r = stash
    r.attach(addr a, then = proc() {.gcsafe.} =
      if r.bodyComplete: response(r).send(Http200, "stored"))
  res.send(Http200, "registered")

proc hReject(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  res.send(Http403, $req.bodyComplete)

proc hBuffered(req: Request, res: Response) {.gcsafe.} =
  dispatched.atomicInc
  res.send(Http200, req.body & "," & $req.bodyComplete)

proc hConnect(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc(w: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    w.send(data)

proc hConnectSink(req: Request, res: Response) {.gcsafe.} =
  ## A sink on a WebSocket handshake: there is no body, only frames.
  req.attach(addr a)
  hConnect(req, res)

proc hChain(req: Request, res: Response) {.gcsafe.} =
  ## The body goes to the first sink. Each of the others is registered in the last
  ## call of the one before, the fifth twice, and the last of them answers.
  let order = new string
  var depth = new int
  proc add(name: string, then: proc() {.gcsafe.}) {.gcsafe.} =
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      inc depth[]
      order[].add name & $chunk.len & $last & $req.bodyComplete & $depth[] & " "
      if last: then()
      dec depth[]
  add("a") do ():
    add("b") do ():
      add("c") do ():
        add("d") do ():
          add("e", proc() {.gcsafe.} = discard)
          add("f", proc() {.gcsafe.} = res.send(Http200, order[]))

var rt = newRouter()
rt.post("/chain", hChain)
rt.post("/chain-stream", hChain, streaming = true)
rt.post("/count", count, streaming = true)
rt.get("/count", count, streaming = true)
rt.post("/twice", hTwice)
rt.post("/answer-then-sink", hAnswerThenSink, streaming = true)
rt.post("/answer-then-stash", hAnswerThenStash, streaming = true)
rt.post("/hand-over", hHandOver, streaming = true)
rt.post("/stash", hStash, streaming = true)
rt.get("/register", hRegister)
rt.post("/reject", hReject, streaming = true)
rt.post("/buffered", hBuffered)
rt.addRoute(HttpConnect, "/ws", hConnectSink)
rt.addRoute(HttpConnect, "/ws-stream", hConnectSink, streaming = true)

proc waitFor(v: var Atomic[int], n: int, ms = 10_000): bool =
  for _ in 0 ..< ms div 10:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

const chunked = "Transfer-Encoding: chunked"
const expect = "Expect: 100-continue\r\n"

proc head(meth, path, framing: string): string =
  meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & framing & "\r\n\r\n"

proc open(port: Port, data: string): Socket =
  result = connectTimeout(port, 5000)
  result.send(data)

proc get(port: Port, path: string): string =
  let s = open(port, head("GET", path, "X: y"))
  defer: s.close()
  s.readHttpResponse(5000).body

proc h2req(path: string, meth = "POST"): seq[(string, string)] =
  @[(":method", meth), (":scheme", "http"), (":path", path), (":authority", "x")]

proc credited(frames: seq[Frame], sid: uint32): int =
  for f in frames:
    if f.typ == uint8(ord(ftWindowUpdate)) and f.streamId == sid:
      result += (ord(f.payload[0]) shl 24) or (ord(f.payload[1]) shl 16) or
                (ord(f.payload[2]) shl 8) or ord(f.payload[3])

template checkSink(s: Sink, size: int, isWhole: bool) =
  ## Ended once, given `size` bytes, and told so.
  check waitFor(s.ends, 1)
  check s.ends.load == 1
  check s.bytes.load == size
  check s.whole.load == ord(isWhole)

proc uploadH2(port: Port, path, body: string): tuple[data: string, connCredit: int] =
  ## One upload in 16 KiB frames; the reply and the connection window returned.
  var c = newH2TestConn(port)
  defer: c.close()
  var f = ""
  f.addRequest(1, h2req(path), endStream = false)
  var off = 0
  while off < body.len:
    let n = min(16384, body.len - off)
    f.addData(1, body[off ..< off + n], endStream = off + n == body.len)
    off += n
  f.addPing()
  c.sendAll(f)
  let fs = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
    fs.hasResponse(1) and fs.count(ftPing) > 0 and fs.count(ftData) > 0)
  for x in fs:
    if x.typ == uint8(ord(ftData)): result.data.add x.payload
  # What the delivery credited follows the response: one more round trip.
  f = ""
  f.addPing()
  c.sendAll(f)
  let rest = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
    fs.count(ftPing) > 0)
  result.connCredit = fs.credited(0) + rest.credited(0)

# The smallest connection window, so every upload shows in its WINDOW_UPDATEs.
let cfg = initVortexConfig(numThreads = 1, h2ConnWindow = 65535)

withServer(rt.toHandler, cfg, srv):                 # no predicate: all buffered
  suite "req.onBody in a handler dispatched as buffered":
    test "h1: the sink gets the whole body at once, and keep-alive goes on":
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      for (framing, body) in [("Content-Length: 5", "hello"),
                              (chunked, "2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n")]:
        reset()
        s.send(head("POST", "/count", framing) & body)
        check s.readHttpResponse(5000).body == "5,true"
        checkSink(a, 5, true)
      reset()
      s.send(head("POST", "/count", "Content-Length: 0"))
      check s.readHttpResponse(5000).body == "0,true"
      checkSink(a, 0, true)

    test "a second sink is ended without the body, and told it is not whole":
      reset()
      let s = open(srv.port, head("POST", "/twice", "Content-Length: 5") & "hello")
      check s.readHttpResponse(5000).body == "hello"    # req.body is untouched
      s.close()
      checkSink(a, 5, true)
      checkSink(b, 0, false)
      reset()
      check srv.port.uploadH2("/twice", "hello").data == "hello"   # as above (#500)
      checkSink(a, 5, true)
      checkSink(b, 0, false)

    test "each registered in the last call of another gets its own (#580)":
      const wanted = "a5truetrue1 b0truefalse2 c0truefalse2 d0truefalse2 " &
                     "e0truefalse2 f0truefalse2 "
      for path in ["/chain", "/chain-stream"]:
        let s = connectTimeout(srv.port, 5000)
        for _ in 0 ..< 2:
          s.send(head("POST", path, "Content-Length: 5") & "hello")
          check s.readHttpResponse(5000).body == wanted
        s.close()
        check srv.port.uploadH2(path, "hello").data == wanted

    test "h2: the sink gets the body, with no window credited twice":
      let big = "x".repeat(48 * 1024)
      let plain = srv.port.uploadH2("/buffered", big)
      reset()
      let sunk = srv.port.uploadH2("/count", big)
      check sunk.data == $big.len & ",true"
      checkSink(a, big.len, true)
      check plain.connCredit in 1 .. big.len + 64
      check sunk.connCredit == plain.connCredit

withServer(rt.toHandler, cfg, rt.streamPredicate, srv):
  suite "HEAD served by a streaming GET route":
    test "it is dispatched as streaming, over HTTP/1.1 and HTTP/2":
      reset()
      # Dispatched at headers-complete: before the rest of the body is sent.
      let s = open(srv.port, head("HEAD", "/count", "Content-Length: 5") & "he")
      check waitFor(dispatched, 1)
      s.send("llo")
      check s.recvAvailable(5000).startsWith("HTTP/1.1 200")
      s.close()
      checkSink(a, 5, true)
      reset()
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.addRequest(1, h2req("/count", "HEAD"), endStream = false)
      c.sendAll(f)
      check waitFor(dispatched, 1)
      f = ""
      f.addData(1, "hello", endStream = true)
      c.sendAll(f)
      check c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.hasResponse(1)).hasResponse(1)
      checkSink(a, 5, true)

  suite "req.onBody after the handler returned":
    test "h1: everything already here, now and at the end":
      for (framing, first, rest) in [
          ("Content-Length: 5", "he", "llo"),
          (chunked, "2\r\nhe\r\n", "3\r\nllo\r\n0\r\n\r\n")]:
        reset()
        let s = open(srv.port, head("POST", "/stash", framing) & first)
        check waitFor(opened, 1)
        check srv.port.get("/register") == "registered"
        check waitFor(a.bytes, 2)          # not held for the client's next bytes
        check a.bytes.load == 2 and a.ends.load == 0
        s.send(rest)
        check s.readHttpResponse(5000).body == "stored"
        checkSink(a, 5, true)
        s.close()

    test "h1: a body that had already ended, then the next request":
      for (framing, body) in [("Content-Length: 5", "hello"),
                              (chunked, "5\r\nhello\r\n0\r\n\r\n")]:
        reset()
        let s = open(srv.port, head("POST", "/stash", framing) & body)
        check waitFor(opened, 1)
        check srv.port.get("/register") == "registered"
        check s.readHttpResponse(5000).body == "stored"
        checkSink(a, 5, true)
        s.send(head("POST", "/buffered", "Content-Length: 2") & "ok")
        check s.readHttpResponse(5000).body == "ok,true"
        s.close()

    test "h2: a body that had already ended":
      reset()
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.addRequest(1, h2req("/stash"), endStream = false)
      f.addData(1, "hello", endStream = true)
      c.sendAll(f)
      check waitFor(opened, 1)
      check srv.port.get("/register") == "registered"
      checkSink(a, 5, true)

    test "h1: a sink after an early answer ends at once, as truncated":
      reset()
      let s = open(srv.port,
                   head("POST", "/answer-then-sink", "Content-Length: 9") & "he")
      defer: s.close()
      check s.recvUntilClose(5000).startsWith("HTTP/1.1 403")
      check waitFor(a.ends, 1, 2000)
      check a.whole.load == 0 and a.ends.load == 1

    test "h1: a sink while an early answer is still going out ends at once":
      reset()
      let s = open(srv.port,
                   head("POST", "/answer-then-stash", "Content-Length: 9") & "he")
      defer: s.close()
      check waitFor(opened, 1)
      check srv.port.get("/register") == "registered"
      check waitFor(a.ends, 1, 2000)       # not at the close, a timeout away
      checkSink(a, 0, false)

  suite "a sink that hands over partway":
    test "the second gets the rest, and neither is told it has it all":
      reset()
      let s = open(srv.port, head("POST", "/hand-over", "Content-Length: 5") & "he")
      defer: s.close()
      check waitFor(a.bytes, 2)
      s.send("llo")
      check s.readHttpResponse(5000).body == "false"
      check a.bytes.load == 2 and a.ends.load == 0
      checkSink(b, 3, false)
      # The next request on the connection is judged on its own.
      s.send(head("POST", "/count", "Content-Length: 5") & "hello")
      check s.readHttpResponse(5000).body.endsWith(",true")

  suite "a sink on a WebSocket handshake":
    test "h2: one empty end, and no frames in it":
      for path in ["/ws", "/ws-stream"]:
        reset()
        var c = newH2TestConn(srv.port)
        # A masked text frame "hi" in the same batch as the handshake.
        const frame = "\x81\x82\x00\x00\x00\x00hi"
        var f = ""
        f.addExtendedConnect(1, [(":method", "CONNECT"), (":protocol", "websocket"),
          (":scheme", "http"), (":path", path), (":authority", "x"),
          ("sec-websocket-version", "13")])
        f.addData(1, frame, endStream = false)
        c.sendAll(f)
        let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
          fs.count(ftData) > 0)
        var echoed = ""
        for x in fs:
          if x.typ == uint8(ord(ftData)): echoed.add x.payload
        check echoed == "\x81\x02hi"          # the frame reached the WebSocket
        checkSink(a, 0, true)
        c.close()
        sleep(100)
        check a.ends.load == 1

  suite "Expect: 100-continue and req.bodyComplete":
    const go = "HTTP/1.1 100 Continue\r\n\r\n"

    test "streaming: the client sends the whole body after the prompt":
      reset()
      let s = open(srv.port, head("POST", "/count", expect & "Content-Length: 5"))
      defer: s.close()
      check s.recvAvailable(5000) == go
      s.send("hello")
      check s.readHttpResponse(5000).body == "5,true"
      checkSink(a, 5, true)

    test "streaming: the client never sends it, or sends part of it":
      for part in ["", "he"]:
        reset()
        let s = open(srv.port, head("POST", "/count", expect & "Content-Length: 5"))
        check s.recvAvailable(5000) == go
        if part.len > 0:
          s.send(part)
          check waitFor(a.bytes, part.len)
        s.close()
        checkSink(a, part.len, false)

    test "streaming: refused without reading, so no prompt and no body":
      reset()
      let s = open(srv.port, head("POST", "/reject", expect & "Content-Length: 5"))
      defer: s.close()
      let raw = s.recvUntilClose(5000)
      check raw.startsWith("HTTP/1.1 403") and raw.endsWith("false")
      check "100 Continue" notin raw

    test "streaming: a sink after the handler returned prompts then":
      reset()
      let s = open(srv.port, head("POST", "/stash", expect & "Content-Length: 5"))
      defer: s.close()
      check waitFor(opened, 1)
      check srv.port.get("/register") == "registered"
      check s.recvAvailable(5000) == go
      s.send("hello")
      check s.readHttpResponse(5000).body == "stored"
      checkSink(a, 5, true)

    test "buffered: prompted, and the handler runs only for a whole body":
      reset()
      let s = open(srv.port, head("POST", "/buffered", expect & "Content-Length: 5"))
      check s.recvAvailable(5000) == go
      s.send("hello")
      check s.readHttpResponse(5000).body == "hello,true"
      s.close()
      for part in ["", "he"]:
        reset()
        let p = open(srv.port, head("POST", "/buffered", expect & "Content-Length: 5"))
        check p.recvAvailable(5000) == go
        if part.len > 0: p.send(part)
        p.close()
        discard srv.port.get("/count")          # the loop has moved on
        sleep(100)
        check dispatched.load == 1              # /count's own

when not defined(plainHttp):
  let bin = findH3Curl()
  let (certFile, keyFile) = makeCertPair("vortex_sink_tls_")
  let up = certFile.parentDir / "upload.bin"
  let size = 6 * 1024 * 1024        # several times the stream window
  writeFile(up, "u".repeat(size))
  let tls = initVortexConfig(numThreads = 1, certFile = certFile, keyFile = keyFile)
  suite "req.onBody over HTTP/3":
    for predicate in [false, true]:
      test (if predicate: "streaming" else: "dispatched as buffered") &
          ": the sink gets the whole body, uploads and HEAD":
        if bin.len == 0: skip()
        else:
          let pred = if predicate: rt.streamPredicate else: nil
          withServer(rt.toHandler, tls, pred, srv3):
            for meth in ["POST", "HEAD"]:
              reset()
              let (output, rc) = execCmdEx(bin & " -sk --http3-only -m 30 " &
                (if meth == "HEAD": "-X HEAD -I " else: "") &
                (if meth == "HEAD": "-H 'content-length: 0' " else: "--data-binary @" & up) &
                " https://localhost:" & $srv3.port & "/count")
              check rc == 0
              if meth == "POST":
                check output.strip == $size & ",true"
                checkSink(a, size, true)
              else: checkSink(a, 0, true)
            if not predicate:              # req.body is untouched here too (#500)
              reset()
              check h3curl(bin, "-d hello https://localhost:" & $srv3.port &
                           "/twice") == ("hello", 0)
              checkSink(a, 5, true)
              checkSink(b, 0, false)
  removeDir(certFile.parentDir)

echo "server shut down cleanly"
