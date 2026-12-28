## `req.bodyComplete` in sync handlers (#434): true only when the request body
## really ended. A teardown delivers the same `last = true` as a complete upload
## (so a waiting handler is released), and until #434 nothing told them apart, so
## a truncated upload was stored or acknowledged as a whole one.
##
## Every way a body can be cut short is driven over a real socket on HTTP/1.1,
## HTTP/2 and (with an HTTP/3-capable curl) HTTP/3. The async half (`req.read`,
## the pull-loop `req.stream`) lives in test_adapter.nim, on both backends.

import std/[unittest, net, posix, httpcore, strutils, atomics, os, osproc]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client
when not defined(plainHttp):
  import std/tables
  from vortex/connection import LoopCore
  import vortex/http3/ngtcp2/backend {.all.}

var opened: Atomic[int]         # /up and /defer handlers dispatched
var bytes: Atomic[int]          # body bytes their sinks were given
var completeEnds: Atomic[int]   # last=true calls that read bodyComplete true
var cutEnds: Atomic[int]        # last=true calls that read it false
var earlyTrue: Atomic[int]      # a call before the last one that read it true
var stash: Request              # loop-thread only (numThreads = 1)

proc noteEnd(req: Request) =
  if req.bodyComplete: completeEnds.atomicInc
  else: cutEnds.atomicInc

template sink(req: Request, onLast: untyped) =
  req.stream(chunk, last):
    bytes.atomicInc(chunk.len)
    if last:
      noteEnd(req)
      onLast
    elif req.bodyComplete: earlyTrue.atomicInc
  opened.atomicInc

proc hUp(req: Request, res: Response) {.gcsafe.} =
  sink(req):
    if req.bodyComplete: res.send(Http200, "stored")

proc hDefer(req: Request, res: Response) {.gcsafe.} =
  ## Never answers: the connection dies with the request open, after its body.
  {.gcsafe.}: stash = req
  sink(req): discard

proc hEcho(req: Request, res: Response) {.gcsafe.} =
  ## Answers while it reads, and leaves a truncated response open.
  res.sendHead(Http200, "application/octet-stream")
  sink(req):
    if req.bodyComplete: res.finish()

proc hAtStart(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $req.bodyComplete)

proc hBlockingAtStart(req: Request, res: Response) {.gcsafe.} =
  req.blocking: res.send(Http200, $req.bodyComplete)

proc hBlockingAtEnd(req: Request, res: Response) {.gcsafe.} =
  let r = req
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    if last:
      r.blocking: res.send(Http200, $req.bodyComplete)

proc hStash(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: stash = req
  opened.atomicInc
  if req.path == "/stash-answer": res.send(Http200, $req.bodyComplete)

proc hProbe(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}:
    if stash.core == nil: res.send(Http200, "nothing stashed")
    else: res.send(Http200, $stash.isAlive & "," & $stash.bodyComplete)

proc hRegister(req: Request, res: Response) {.gcsafe.} =
  ## Register a sink on the stashed request, whose body already ended.
  {.gcsafe.}:
    let r = stash
    sink(r): discard
  res.send(Http200, "registered")

var rt = newRouter()
rt.post("/up", hUp, streaming = true)
rt.post("/defer", hDefer, streaming = true)
rt.post("/echo", hEcho, streaming = true)
rt.post("/start", hAtStart, streaming = true)
rt.post("/blocking-start", hBlockingAtStart, streaming = true)
rt.post("/blocking-end", hBlockingAtEnd, streaming = true)
rt.post("/stash-stream", hStash, streaming = true)
rt.post("/buffered", hAtStart)
rt.get("/buffered", hAtStart)
rt.get("/start", hAtStart, streaming = true)
rt.post("/buffered-blocking", hBlockingAtStart)
rt.post("/stash", hStash)
rt.post("/stash-answer", hStash)
rt.get("/probe", hProbe)
rt.get("/register", hRegister)

proc waitFor(v: var Atomic[int], n: int, ms = 15_000): bool =
  for _ in 0 ..< ms div 10:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

proc reset() =
  for v in [addr opened, addr bytes, addr completeEnds, addr cutEnds,
            addr earlyTrue]: v[].store(0)

template checkCut() =
  ## Exactly one end was delivered, and it read as truncated.
  check waitFor(cutEnds, 1)
  check cutEnds.load == 1
  check completeEnds.load == 0
  check earlyTrue.load == 0

template checkWhole() =
  check waitFor(completeEnds, 1)
  check completeEnds.load == 1
  check cutEnds.load == 0
  check earlyTrue.load == 0

proc post(path: string, framing: string): string =
  "POST " & path & " HTTP/1.1\r\nHost: x\r\n" & framing & "\r\n\r\n"

const chunked = "Transfer-Encoding: chunked"

proc partial(port: Port, path, framing, body: string, got: int): Socket =
  ## Open an upload and wait until `got` of its body bytes reached the sink.
  reset()
  result = connectTimeout(port)
  result.send(post(path, framing))
  result.send(body)
  check waitFor(bytes, got)

proc resetClose(s: Socket) =
  ## Close with a RST. After a whole request a plain close reads as a half-close
  ## (the client may still want its answer), so the server keeps the connection.
  var l = TLinger(l_onoff: 1, l_linger: 0)
  check setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l,
                   SockLen(sizeof(l))) == 0
  s.close()

proc get(port: Port, path: string): string =
  let s = connectTimeout(port, 5000)
  defer: s.close()
  s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
  s.readHttpResponse(5000).body

proc probeDead(port: Port): string =
  ## "<alive>,<bodyComplete>" of the stashed handle once its connection is gone.
  for _ in 0 ..< 500:
    result = port.get("/probe")
    if result.startsWith("false"): return
    sleep(10)

proc h2head(path: string, extra: seq[(string, string)] = @[],
            meth = "POST"): seq[(string, string)] =
  @[(":method", meth), (":scheme", "http"), (":path", path),
    (":authority", "localhost")] & extra

proc h2Partial(port: Port, path: string,
               extra: seq[(string, string)] = @[]): H2TestConn =
  reset()
  result = newH2TestConn(port)
  var f = ""
  f.addRequest(1, h2head(path, extra), endStream = false)
  f.addData(1, "hello", endStream = false)
  result.sendAll(f)
  check waitFor(bytes, 5)

proc h2Body(c: var H2TestConn, sid: uint32): string =
  for f in c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.len > 0 and fs[^1].streamId == sid and
        (fs[^1].flags and flagEndStream) != 0):
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

let cfg = initVortexConfig(numThreads = 1, workerThreads = 1)

withServer(rt.toHandler, cfg, rt.streamPredicate, srv):
  suite "req.bodyComplete over HTTP/1.1 (#434)":
    test "a whole upload is complete, chunked and Content-Length":
      for (framing, body) in [("Content-Length: 5", "hello"),
                              (chunked, "5\r\nhello\r\n0\r\n\r\n"),
                              ("Content-Length: 0", "")]:
        reset()
        let s = connectTimeout(srv.port, 5000)
        s.send(post("/up", framing) & body)
        check s.readHttpResponse(5000).body == "stored"
        s.close()
        checkWhole()

    test "a disconnect partway through a Content-Length body":
      partial(srv.port, "/up", "Content-Length: 10", "hello", 5).close()
      checkCut()

    test "a disconnect before the chunked terminator":
      # Every chunk is whole; only the terminating one is missing.
      partial(srv.port, "/up", chunked, "5\r\nhello\r\n", 5).close()
      checkCut()

    test "malformed chunk framing":
      let s = partial(srv.port, "/up", chunked, "5\r\nhello\r\n", 5)
      s.send("zz\r\n")
      check s.recvUntilClose(5000).startsWith("HTTP/1.1 400")
      s.close()
      checkCut()

    test "a body cut by a half-close, with the response already streaming":
      # The open response used to keep the connection waiting for a body that
      # could no longer come.
      let s = partial(srv.port, "/echo", chunked, "5\r\nhello\r\n", 5)
      check shutdown(s.getFd, SHUT_WR) == 0
      checkCut()
      s.close()

    test "a body that ended before the disconnect stays complete":
      # One end of body, the real one: the close must not deliver a second.
      let s = partial(srv.port, "/defer", "Content-Length: 5", "hello", 5)
      checkWhole()
      s.resetClose()
      check srv.port.probeDead == "false,false"   # stashed by /defer
      checkWhole()

    test "buffered requests, with and without a body, always read true":
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      for req in [post("/buffered", "Content-Length: 5") & "hello",
                  post("/buffered", chunked) & "5\r\nhello\r\n0\r\n\r\n",
                  post("/buffered-blocking", "Content-Length: 5") & "hello",
                  "GET /buffered HTTP/1.1\r\nHost: x\r\n\r\n",
                  "GET /start HTTP/1.1\r\nHost: x\r\n\r\n"]:
        s.send(req)
        check s.readHttpResponse(5000).body == "true"

    test "a kept buffered handle still reads true after the connection died":
      reset()
      let s = connectTimeout(srv.port)
      s.send(post("/stash", "Content-Length: 5") & "hello")
      check waitFor(opened, 1)
      s.resetClose()
      check srv.port.probeDead == "false,true"

    test "a kept streaming handle is unknown, so false, once it is gone":
      reset()
      let s = connectTimeout(srv.port)
      s.send(post("/stash-stream", "Content-Length: 5") & "hello")
      check waitFor(opened, 1)
      s.resetClose()
      check srv.port.probeDead == "false,false"

    test "keep-alive: a complete body never vouches for the next request":
      reset()
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      s.send(post("/up", "Content-Length: 5") & "hello")
      check s.readHttpResponse(5000).body == "stored"
      # Headers plus part of the body: the handler runs with the rest to come.
      s.send(post("/start", "Content-Length: 5") & "he")
      check s.readHttpResponse(5000).body == "false"

    test "blocking: bodies read the value at dispatch":
      for (path, want) in [("/blocking-start", "false"),
                           ("/blocking-end", "true")]:
        let s = connectTimeout(srv.port, 5000)
        s.send(post(path, "Content-Length: 5") & "he")
        if want == "true": s.send("llo")
        check s.readHttpResponse(5000).body == want
        s.close()

    test "a sink registered after the body ended gets all of it":
      reset()
      let s = connectTimeout(srv.port)
      s.send(post("/stash-stream", "Content-Length: 5") & "hello")
      check waitFor(opened, 1)
      check srv.port.get("/register") == "registered"
      checkWhole()
      check bytes.load == 5
      s.resetClose()
      checkWhole()                   # and the disconnect ends it no second time

    test "a sink registered after the request is gone is ended, as truncated":
      # Even on a buffered handle, whose own answer stays true: this sink got
      # nothing, so it must not commit an empty upload.
      for path in ["/stash-stream", "/stash"]:
        reset()
        let s = connectTimeout(srv.port)
        s.send(post(path, "Content-Length: 5") & "hello")
        check waitFor(opened, 1)
        s.resetClose()
        discard srv.port.probeDead
        check srv.port.get("/register") == "registered"
        checkCut()
        check bytes.load == 0

  suite "req.bodyComplete over HTTP/2 (#434)":
    test "a whole upload is complete, ended by DATA, an empty DATA or trailers":
      for how in 0 .. 2:
        reset()
        var c = newH2TestConn(srv.port)
        var f = ""
        f.addRequest(1, h2head("/up"), endStream = false)
        f.addData(1, "hello", endStream = how == 0)
        if how == 1: f.addData(1, "", endStream = true)
        if how == 2: f.addRequest(1, @[("x-sum", "1")], endStream = true)
        c.sendAll(f)
        check c.h2Body(1) == "stored"
        c.close()
        checkWhole()

    test "a disconnect partway":
      var c = h2Partial(srv.port, "/up")
      c.close()
      checkCut()

    test "RST_STREAM partway":
      var c = h2Partial(srv.port, "/up")
      c.sendRst(1)
      checkCut()
      c.close()

    test "END_STREAM short of the declared content-length":
      var c = h2Partial(srv.port, "/up", @[("content-length", "10")])
      c.sendData(1, "")
      var f = ""
      f.addData(1, "", endStream = true)
      c.sendAll(f)
      checkCut()
      c.close()

    test "a malformed trailer section":
      var c = h2Partial(srv.port, "/up")
      var f = ""
      f.addRequest(1, @[("Bad", "1")], endStream = true)
      c.sendAll(f)
      checkCut()
      c.close()

    test "a connection error":
      var c = h2Partial(srv.port, "/up")
      var f = ""
      f.addData(0, "x", endStream = false)     # DATA on stream 0: GOAWAY
      c.sendAll(f)
      checkCut()
      c.close()

    test "a body that ended before RST_STREAM or a disconnect stays complete":
      for rst in [true, false]:
        var c = h2Partial(srv.port, "/defer")
        var f = ""
        f.addData(1, "", endStream = true)
        c.sendAll(f)
        checkWhole()
        if rst:
          c.sendRst(1)
          var g = ""
          g.addRequest(3, h2head("/buffered", meth = "GET"))
          c.sendAll(g)
          check c.h2Body(3) == "true"          # the reset has been processed
        c.close()
        check srv.port.probeDead == "false,false"
        checkWhole()

    test "buffered requests read true, a streaming one false until it ends":
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.addRequest(1, h2head("/buffered"), endStream = false)
      f.addData(1, "hello", endStream = true)
      c.sendAll(f)
      check c.h2Body(1) == "true"
      f = ""
      f.addRequest(3, h2head("/start"), endStream = false)
      c.sendAll(f)
      check c.h2Body(3) == "false"

# Not 1: deadlines count whole seconds, so that one can be up in no time at all,
# before the five bytes that follow the head.
withServer(rt.toHandler, initVortexConfig(numThreads = 1, bodyTimeout = 3),
           rt.streamPredicate, srvT):
  suite "req.bodyComplete on a body timeout (#434)":
    test "h1":
      let s = partial(srvT.port, "/up", "Content-Length: 10", "hello", 5)
      checkCut()
      s.close()
    test "h2":
      var c = h2Partial(srvT.port, "/up")
      checkCut()
      c.close()

suite "req.bodyComplete at server shutdown (#434)":
  test "h1 and h2 uploads still arriving are truncated":
    let s = newVortex(rt.toHandler,
                      initVortexConfig(numThreads = 1, shutdownGrace = 1),
                      rt.streamPredicate).start(0)
    let a = partial(s.port, "/up", chunked, "5\r\nhello\r\n", 5)
    var c = newH2TestConn(s.port)
    var f = ""
    f.addRequest(1, h2head("/up"), endStream = false)
    f.addData(1, "hello", endStream = false)
    c.sendAll(f)
    check waitFor(bytes, 10)
    s.close()
    check waitFor(cutEnds, 2)
    check cutEnds.load == 2
    check completeEnds.load == 0
    a.close()
    c.close()

let h3bin = findH3Curl()
if h3bin.len == 0:
  echo "SKIP: req.bodyComplete over HTTP/3 (no HTTP/3-capable curl found)"
else:
  let (certFile, keyFile) = makeCertPair("vortex_body_complete_")
  let bodyFile = certFile.parentDir / "body.bin"
  writeFile(bodyFile, "u".repeat(256 * 1024))
  let h3cfg = initVortexConfig(numThreads = 1, certFile = certFile,
                               keyFile = keyFile, shutdownGrace = 1)

  proc h3Upload(port: Port, args: seq[string]): Process =
    startProcess(h3bin, args = @["-sk", "--http3-only", "-o", "/dev/null"] &
      args & @["https://localhost:" & $port & "/up"],
      options = {poStdErrToStdOut})

  suite "req.bodyComplete over HTTP/3 (#434)":
    test "whole uploads are complete, cut ones are not":
      withServer(rt.toHandler, h3cfg, rt.streamPredicate, srv3):
        reset()
        let whole = srv3.port.h3Upload(@["-m", "20", "--data-binary",
                                         "@" & bodyFile])
        check whole.waitForExit(30_000) == 0
        whole.close()
        checkWhole()
        check bytes.load == 256 * 1024

        # curl gives up partway: it resets the stream and closes the connection.
        reset()
        let cut = srv3.port.h3Upload(@["-m", "3", "--limit-rate", "8K",
                                       "--data-binary", "@" & bodyFile])
        check cut.waitForExit(30_000) != 0
        cut.close()
        check bytes.load < 256 * 1024
        checkCut()

        # A FIN short of the declared length.
        reset()
        let short = srv3.port.h3Upload(@["-m", "20", "-H",
          "content-length: 300000", "--data-binary", "@" & bodyFile])
        check short.waitForExit(30_000) != 0
        short.close()
        check completeEnds.load == 0

    test "server shutdown cuts an upload still arriving":
      let s = newVortex(rt.toHandler, h3cfg, rt.streamPredicate).start(0)
      reset()
      let p = s.port.h3Upload(@["-m", "20", "--limit-rate", "8K",
                                "--data-binary", "@" & bodyFile])
      check waitFor(bytes, 1)
      s.close()
      discard p.waitForExit(30_000)
      p.close()
      checkCut()
  removeDir(certFile.parentDir)

when not defined(plainHttp):
  # A malformed h3 trailer section, which curl cannot send and no in-process
  # QUIC client is here to: replayed into the backend's own shim callbacks.
  type RawHeader = tuple[name: cstring, nameLen: csize_t,
                         value: cstring, valueLen: csize_t]
    ## VqHeader's layout (vq_ngtcp2.h), whose fields the backend keeps private.

  proc replayBadTrailer(): tuple[rejected: bool, atFin: int, ends: seq[bool],
                                 streamsLeft: int] =
    let core = create(LoopCore)
    defer: dealloc(core)
    let h3c = H3Conn(core: core)
    let ends = new(seq[bool])
    h3c.streams[0] = H3Stream(headersDone: true)
    h3c.streams[0].rs.reqStreaming = true
    h3c.streams[0].rs.onBodyCb = proc(chunk: openArray[char], last: bool)
        {.gcsafe.} =
      let st = h3StreamPtr(h3c, 0)
      if last: ends[].add(st != nil and st.rs.bodyEnded)
    let ud = cast[pointer](h3c)
    var bad: RawHeader = (cstring"Bad", csize_t(3), cstring"1", csize_t(1))
    cbHeaders(nil, ud, 0, cast[ptr VqHeader](addr bad), 1)
    result.rejected = h3StreamRejected(h3c, 0)
    let told = ends[].len
    cbStreamEnd(nil, ud, 0)               # the FIN behind it completes nothing
    result.atFin = ends[].len - told
    cbStreamClose(nil, ud, 0, 0x0105)
    result.ends = ends[]
    result.streamsLeft = h3c.streams.len

  suite "HTTP/3 malformed trailers on a streaming upload (#434)":
    test "the sink gets one truncated end instead of being dropped":
      let r = replayBadTrailer()
      check r.rejected
      check r.atFin == 0
      check r.ends == @[false]
      check r.streamsLeft == 0

echo "server shut down cleanly"
