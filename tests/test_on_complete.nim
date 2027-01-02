## config.onComplete (#430): one report for every request, whoever answered it
## and however it ended, over HTTP/1.1, HTTP/2 and (with an h3 curl) HTTP/3.

import std/[unittest, net, os, posix, tables, sequtils, algorithm, strutils, times, atomics, httpcore, osproc]
import vortex
import vortex/http2/frames
import ./helper, ./h2client, ./wsclient, ./hooklog

const
  bigLen = 8 * 1024 * 1024           # more than the socket buffers hold
  fileLen = 3 * 1024 * 1024
let dir = getTempDir() / ("vortex_hooks_" & $getCurrentProcessId())
createDir dir
let filePath = dir / "big.bin"
let cutBegun = dir / "begun"          ## there once the handler of /cut runs
writeFile(filePath, repeat('f', fileLen))
proc servedFile(): string =
  getTempDir() / ("vortex_hooks_" & $getCurrentProcessId()) / "big.bin"

var release: Atomic[bool]            # lets the worker bodies go on
var cutClient: Atomic[int]           # a process to stop once /cut is reported
var cutReq {.threadvar.}: Request

proc recordCut(info: RequestInfo) {.gcsafe.} =
  let pid = cutClient.exchange(0)
  if pid > 0: discard posix.kill(Pid(pid), SIGSTOP)
  record(info)

proc app(): Router =
  result = newVortex()
  let r = result
  r.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "hello"))
  r.post("/echo", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http201, req.body))
  r.get("/none", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http204, ""))
  r.get("/stream", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    res.write("abc")
    res.write("defg")
    res.finish())
  r.get("/sse", proc (req: Request, res: Response) {.gcsafe.} =
    res.withSse(s): s.send("x"))                 # "data: x\n\n"
  r.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendFile(servedFile()))
  r.get("/worker", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking: res.send(Http200, "from a worker"))
  r.get("/hold", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      while not release.load: sleep 1
      res.send(Http200, "held"))
  r.get("/never", proc (req: Request, res: Response) {.gcsafe.} = discard)
  r.get("/raise", proc (req: Request, res: Response) {.gcsafe.} =
    raise newException(ValueError, "secret"))
  r.get("/raise-late", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    res.write("abc")
    raise newException(ValueError, "secret"))
  r.get("/abort", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    res.write("abc")
    res.abort())
  r.get("/short", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain", contentLength = 10)
    res.write("abc")
    res.finish())
  r.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, repeat('b', bigLen)))
  r.get("/bigger", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, repeat('b', bigLen + 1000)))
  r.get("/most", proc (req: Request, res: Response) {.gcsafe.} =
    # Written in steps, so that it can end: more than the socket takes.
    res.sendHead(Http200, "text/plain")
    while res.bufferedAmount < 64 * 1024: res.write(repeat('b', 10_000))
    res.finish())
  r.post("/up", proc (req: Request, res: Response) {.gcsafe.} =
    req.stream(chunk, last):
      if last and req.bodyComplete: res.send(Http200, "stored"),
    streaming = true)
  proc cut(req: Request, res: Response) {.gcsafe.} =
    cutReq = req
    if req.query.hasKey("head"): res.sendHead(Http200, "text/plain")
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} = discard)
    {.cast(gcsafe).}: writeFile(cutBegun, "")
  r.post("/cut", cut, streaming = true)
  r.post("/cut-limited", cut, streaming = true, maxBodySize = 100_000)
  r.get("/cut-hook", proc (req: Request, res: Response) {.gcsafe.} =
    cutReq.onDisconnect(proc (req: Request) {.gcsafe.} = discard)
    res.send(Http200, "ok"))
  r.get("/ws", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.send(data))
  r.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.send(data))
  let users = newRouter()
  users.get("/:id", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, req.param("id")))
  r.use("/users", users)

proc config(): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 1,
    maxBlockingQueue = 1, maxBodySize = 1000, maxHeaderSize = 2000,
    responseTimeout = 3, shutdownGrace = 1, onComplete = record)

proc get(path: string, meth = "GET", extra = ""): string =
  meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n"

proc fields(meth, path: string,
            extra: openArray[(string, string)] = []): seq[(string, string)] =
  result = @[(":method", meth), (":scheme", "http"), (":path", path),
             (":authority", "x")]
  for e in extra: result.add e

template withApp(srv, body: untyped) =
  release.store false
  let srv = app().start(0, config = config())
  try: body
  finally:
    release.store true
    srv.close()
  check reported() == 0              # and nothing more came at shutdown

suite "onComplete over HTTP/1.1":
  test "every field of a plain request":
    withApp srv:
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/users/42?a=b&c", extra = "X-Trace: t1\r\n"))
      check s.readHttpResponse.body == "42"
      let i = take1()
      check i.line == "GET /users/42 /users/:id 200 2 HTTP/1.1 completed"
      check i.query == "a=b&c"
      check i.header("x-trace") == "t1"
      check i.header("absent") == ""
      check i.remoteAddress == "127.0.0.1"
      check i.duration > DurationZero and i.duration < initDuration(seconds = 5)

  test "keep-alive and pipelined requests report one by one, in order":
    withApp srv:
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/ok") & get("/users/1") & get("/worker") & get("/stream") &
             get("/none"))
      let got = take(5)
      check got.len == 5
      check got[0].line == "GET /ok /ok 200 5 HTTP/1.1 completed"
      check got[1].line == "GET /users/1 /users/:id 200 1 HTTP/1.1 completed"
      check got[2].line == "GET /worker /worker 200 13 HTTP/1.1 completed"
      check got[3].line == "GET /stream /stream 200 7 HTTP/1.1 completed"
      check got[4].line == "GET /none /none 204 0 HTTP/1.1 completed"

  test "HEAD, SSE, a streamed file and HTTP/1.0":
    withApp srv:
      discard rawExchange(srv.port, get("/ok", "HEAD", "Connection: close\r\n"))
      check take1().line == "HEAD /ok /ok 200 0 HTTP/1.1 completed"
      discard rawExchange(srv.port, get("/stream", "HEAD", "Connection: close\r\n"))
      check take1().line == "HEAD /stream /stream 200 0 HTTP/1.1 completed"
      discard rawExchange(srv.port, get("/sse", extra = "Connection: close\r\n"))
      check take1().line == "GET /sse /sse 200 9 HTTP/1.1 completed"
      discard rawExchange(srv.port, get("/file", extra = "Connection: close\r\n"))
      check take1().line ==
        "GET /file /file 200 " & $fileLen & " HTTP/1.1 completed"
      discard rawExchange(srv.port, "GET /stream HTTP/1.0\r\n\r\n")
      check take1().line == "GET /stream /stream 200 7 HTTP/1.0 completed"

  test "answers of the router's own: 404, 405 and OPTIONS":
    withApp srv:
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/users") & get("/users/7", "DELETE") & get("/ok", "OPTIONS"))
      let got = take(3)
      check got.len == 3
      check got[0].line == "GET /users  404 13 HTTP/1.1 completed"
      check got[1].line ==
        "DELETE /users/7 /users/:id 405 22 HTTP/1.1 completed"
      check got[2].line == "OPTIONS /ok /ok 204 0 HTTP/1.1 completed"

  test "answers of the parser's: 400, 501, 431 and 413":
    withApp srv:
      discard rawExchange(srv.port, "garbage\r\n\r\n")
      check take1().line == "   400 15 HTTP/1.1 completed"
      discard rawExchange(srv.port, "BREW /pot HTTP/1.1\r\nHost: x\r\n\r\n")
      check take1().status == 501
      discard rawExchange(srv.port, get("/ok", extra = "Bad Name: 1\r\n"))
      block:
        let i = take1()
        check (i.httpMethod, i.path, i.status) == ("GET", "/ok", 400)
      discard rawExchange(srv.port, get("/ok", extra = "X: " &
                                        repeat('x', 5000) & "\r\n"))
      check take1().status == 431
      discard rawExchange(srv.port, get("/echo", "POST",
                                        "Content-Length: 5000\r\n"))
      block:
        let i = take1()
        check (i.httpMethod, i.path, i.status, i.route) ==
              ("POST", "/echo", 413, "")

  test "a shed 503 and a response timeout":
    withApp srv:
      var held: seq[Socket]
      defer: (for s in held: s.close())
      for i in 0 .. 1:                       # one running, one queued
        held.add connectTimeout(srv.port)
        held[^1].send(get("/hold"))
        sleep 200
      discard rawExchange(srv.port, get("/worker", extra = "Connection: close\r\n"))
      check take1().line == "GET /worker /worker 503 23 HTTP/1.1 completed"
      check "503" in rawExchange(srv.port, get("/never"), 8000)
      let late = take1()
      check late.line == "GET /never /never 503 23 HTTP/1.1 completed"
      check late.duration > initDuration(milliseconds = 1500)
      release.store true
      check take(2).len == 2

  test "cut responses: a raise, an abort, a short body":
    withApp srv:
      for (path, status, bytes, outcome) in [("/raise", 500, 25, "completed"),
          ("/raise-late", 200, 3, "aborted"), ("/abort", 200, 3, "aborted"),
          ("/short", 200, 3, "aborted")]:
        discard rawExchange(srv.port, get(path))
        check take1().line == "GET " & path & " " & path & " " & $status & " " &
          $bytes & " HTTP/1.1 " & outcome

  test "the client leaves: before the answer, during it, during its upload":
    withApp srv:
      block:
        let s = connectTimeout(srv.port)
        s.send(get("/big"))
        discard s.recvAvailable()
        s.close()                            # with megabytes unread: a reset
        let i = take1()
        check i.line.endsWith("client gone") and i.status == 200
        check i.bytesSent < bigLen
      block:
        let s = connectTimeout(srv.port)
        s.send(get("/up", "POST", "Content-Length: 500\r\n") & "abc")
        sleep 100
        s.close()
        check take1().line == "POST /up /up 0 0 HTTP/1.1 client gone"
      block:
        let s = connectTimeout(srv.port)     # never dispatched
        s.send(get("/echo", "POST", "Content-Length: 500\r\n") & "abc")
        sleep 100
        s.close()
        check take1().line == "POST /echo  0 0 HTTP/1.1 client gone"
      block:                                 # no request at all
        let s = connectTimeout(srv.port)
        s.send("GET /ok HT")
        sleep 100
        s.close()
        sleep 200
        check reported() == 0

  test "an upload cut off by bodyTimeout is aborted, once":
    release.store true
    var cfg = config()
    cfg.bodyTimeout = 3
    let srv = app().start(0, config = cfg)
    defer: srv.close()
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send(get("/up", "POST", "Content-Length: 500\r\n") & "abc")
    check take1().line == "POST /up /up 0 0 HTTP/1.1 aborted"

  test "a WebSocket is complete with its handshake":
    withApp srv:
      let (s, _) = openWs(srv.port, "/ws")
      check take1().line == "GET /ws /ws 101 0 HTTP/1.1 completed"
      s.sendText("hi")
      check s.recvFrame().payload == "hi"
      s.close()
      sleep 200
      check reported() == 0

  test "a request still open when the shutdown grace ends is aborted":
    release.store true
    var cfg = config()
    cfg.responseTimeout = 0
    let srv = app().start(0, config = cfg)
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send(get("/never"))
    sleep 200
    srv.close()                              # reported before close() returns
    check reported() == 1
    check take1().line == "GET /never /never 0 0 HTTP/1.1 aborted"

  test "a hook that raises costs nothing but its line":
    release.store true
    var calls {.global.}: Atomic[int]
    var cfg = config()
    cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
      calls.atomicInc
      if info.path == "/ok": raise newException(ValueError, "hook")
      else: raiseAssert "hook"
    let srv = app().start(0, config = cfg)
    defer: srv.close()
    let s = connectTimeout(srv.port)
    defer: s.close()
    for path in ["/ok", "/users/1", "/ok"]:
      s.send(get(path))
      check s.readHttpResponse.ok
    sleep 100
    check calls.load == 3

suite "onComplete over HTTP/2":
  template one(c: var H2TestConn, sid: uint32, meth, path: string): string =
    var f = ""
    f.addRequest(sid, fields(meth, path))
    c.sendRaw f
    take1().line

  test "handlers, files, workers and the router's own answers":
    withApp srv:
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.addSettingFrame(setInitialWindowSize, 16 * 1024 * 1024)
      f.addWindowUpdate(0, 16 * 1024 * 1024)
      c.sendRaw f
      check c.one(1, "GET", "/users/9?q=1") ==
        "GET /users/9 /users/:id 200 1 HTTP/2 completed"
      check c.one(3, "HEAD", "/ok") == "HEAD /ok /ok 200 0 HTTP/2 completed"
      check c.one(5, "GET", "/stream") ==
        "GET /stream /stream 200 7 HTTP/2 completed"
      check c.one(7, "HEAD", "/stream") ==
        "HEAD /stream /stream 200 0 HTTP/2 completed"
      check c.one(9, "GET", "/sse") == "GET /sse /sse 200 9 HTTP/2 completed"
      check c.one(11, "GET", "/worker") ==
        "GET /worker /worker 200 13 HTTP/2 completed"
      check c.one(13, "GET", "/nope") == "GET /nope  404 13 HTTP/2 completed"
      check c.one(15, "PUT", "/ok") == "PUT /ok /ok 405 22 HTTP/2 completed"
      check c.one(17, "GET", "/raise") ==
        "GET /raise /raise 500 25 HTTP/2 completed"
      check c.one(19, "GET", "/abort") ==
        "GET /abort /abort 200 3 HTTP/2 aborted"
      check c.one(21, "GET", "/short") ==
        "GET /short /short 200 3 HTTP/2 aborted"
      f = ""
      f.addRequest(23, fields("GET", "/file"))
      c.sendRaw f
      var got = 0
      while got < fileLen:
        let frames = c.readFrames(3000, maxFrames = 1)
        if frames.len == 0: break
        if frames[0].typ == uint8(ftData): got += frames[0].payload.len
      check take1().line ==
        "GET /file /file 200 " & $fileLen & " HTTP/2 completed"

  test "requests vortex refuses, and the client that resets or leaves":
    withApp srv:
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, fields("GET", "/ok", {"Bad": "1"}))
      c.sendRaw f
      check take1().line == "GET /ok  0 0 HTTP/2 aborted"
      f = ""
      f.addRequest(3, fields("POST", "/echo", {"content-length": "5000"}),
                   endStream = false)
      c.sendRaw f
      check take1().line == "POST /echo  413 28 HTTP/2 completed"
      f = ""
      f.addRequest(5, fields("GET", "/never"))
      f.addRstStream(5, errCancel)
      c.sendRaw f
      block:
        let i = take1()
        check i.path == "/never" and i.outcome == RequestOutcome.ClientGone
      f = ""
      f.addRequest(7, fields("GET", "/big"))       # past the initial window
      c.sendRaw f
      var arrived = 0
      while arrived < 65507:
        let frames = c.readFrames(5000, maxFrames = 1)
        if frames.len == 0: break
        if frames[0].typ == uint8(ftData): arrived += frames[0].payload.len
      check reported() == 0
      c.close()
      let i = take1()
      # The connection window, less the 28 bytes the 413 above took from it.
      check i.line == "GET /big /big 200 65507 HTTP/2 client gone"

  test "an Extended CONNECT is complete with its 200":
    withApp srv:
      var c = newH2TestConn(srv.port)
      check c.extendedConnect(1, "/ws") == "200"
      check take1().line == "CONNECT /ws /ws 200 0 HTTP/2 completed"
      c.close()
      sleep 200
      check reported() == 0

suite "bytesSent over HTTP/2 when the connection goes away":
  template settled(streams: openArray[string]) =
    ## Fills the socket with the responses to `streams`, lets the shutdown grace
    ## cut them, and reads what the kernel had: that, and no more, was sent.
    let srv = app().start(0, config = config())
    var c = newH2TestConn(srv.port)
    defer: c.close()
    var f = ""
    f.addSettingFrame(setInitialWindowSize, 32 * 1024 * 1024)
    f.addWindowUpdate(0, 64 * 1024 * 1024)
    for i, path in streams:
      f.addRequest(uint32(1 + 2 * i), fields("GET", path,
                                                  {"priority": "u=3, i"}))
    c.sendRaw f
    sleep 500
    check reported() == 0                # nothing is out in full
    srv.close()
    let got = take(streams.len)
    # By hand: the last frame is cut, and its part counts.
    var raw = ""
    while true:
      let part = c.sock.recvAvailable(1000)
      if part.len == 0: break
      raw.add part
    var data: Table[uint32, int64]
    var whole = 0                        # responses that arrived to their end
    var pos = 0
    while pos + frameHeaderLen <= raw.len:
      let fh = parseFrameHeader(raw, pos)
      pos += frameHeaderLen
      if fh.typ == uint8(ftData):
        data.mgetOrPut(fh.streamId, 0) += int64(min(fh.length, raw.len - pos))
        if (fh.flags and flagEndStream) != 0 and pos + fh.length <= raw.len:
          inc whole
      pos += fh.length
    check got.len == streams.len
    # The last write may find room for the rest, and then that one is complete.
    check got.countIt(it.outcome == RequestOutcome.Completed) == whole
    check got.countIt(it.outcome == RequestOutcome.Aborted) == streams.len - whole
    var sent = toSeq(data.values)
    while sent.len < streams.len: sent.add 0      # one that never had its turn
    check sorted(got.mapIt(it.bytesSent)) == sorted(sent)

  test "a response still being written":
    settled(["/big"])                    # never whole: more than a socket holds

  test "several, whose frames share the write buffer":
    settled(["/big", "/bigger", "/big"])

  test "one that is all in the write buffer":
    settled(["/most"])

let h3 = findH3Curl()
if h3.len == 0 or defined(plainHttp):
  echo "SKIP: no HTTP/3-capable curl or no TLS (h3 half of the suite)"
else:
  suite "onComplete over HTTP/3":
    let (cert, key) = makeCertPair("vortex_hooks_h3_")
    template withH3(srv, u, body: untyped) =
      release.store true
      var cfg = config()
      cfg.certFile = cert
      cfg.keyFile = key
      cfg.onComplete = recordCut
      let srv = app().start(0, config = cfg)
      let u = "https://127.0.0.1:" & $srv.port
      try: body
      finally: srv.close()
      check reported() == 0

    test "handlers, files, workers and the router's own answers":
      withH3 srv, u:
        discard h3curl(h3, "'" & u & "/users/9?q=1'")
        let i = take1()
        check i.line == "GET /users/9 /users/:id 200 1 HTTP/3 completed"
        check i.query == "q=1" and i.remoteAddress.endsWith("127.0.0.1")
        for (args, want) in [
            ("-I " & u & "/ok", "HEAD /ok /ok 200 0 HTTP/3 completed"),
            (u & "/stream", "GET /stream /stream 200 7 HTTP/3 completed"),
            (u & "/sse", "GET /sse /sse 200 9 HTTP/3 completed"),
            (u & "/worker", "GET /worker /worker 200 13 HTTP/3 completed"),
            (u & "/nope", "GET /nope  404 13 HTTP/3 completed"),
            ("-X PUT " & u & "/ok", "PUT /ok /ok 405 22 HTTP/3 completed"),
            (u & "/raise", "GET /raise /raise 500 25 HTTP/3 completed"),
            ("-o /dev/null " & u & "/file", "GET /file /file 200 " & $fileLen &
              " HTTP/3 completed"),
            (u & "/abort", "GET /abort /abort 200 0 HTTP/3 aborted"),
            (u & "/short", "GET /short /short 200 0 HTTP/3 aborted")]:
              # reset before the pass that would have sent the 3 bytes
          discard h3curl(h3, args)
          check take1().line == want

    test "an over-size upload, and the client that leaves":
      withH3 srv, u:
        discard h3curl(h3, "--data-binary @" & filePath & " " & u & "/echo")
        block:
          let i = take1()
          check i.path == "/echo" and i.outcome != RequestOutcome.ClientGone
        discard h3curl(h3, "-m 1 " & u & "/never")
        check take1().line == "GET /never /never 0 0 HTTP/3 client gone"
        discard h3curl(h3, "--limit-rate 100k -m 1 -o /dev/null " & u & "/big")
        block:
          let i = take1()
          check i.line.endsWith("HTTP/3 client gone")
          check i.bytesSent in 1'i64 ..< int64(bigLen)

    test "a request the server resets":
      withH3 srv, u:
        # More than was declared is an error of the stream: the server's doing. The
        # excess comes once the handler has the request, as one refused before it
        # is dispatched has no route to report.
        removeFile(cutBegun)
        discard execCmdEx("(printf 12345; n=0; while [ ! -e " & cutBegun &
          " ] && [ $n -lt 200 ]; do sleep 0.1; n=$((n+1)); done; cat " & filePath & ") | " & h3 &
          " -sk --http3-only -m 20 -H 'Content-Length: 5' -X POST -T - '" & u &
          "/cut'")
        check take1().line == "POST /cut /cut 0 0 HTTP/3 aborted"

    test "a stream that outlives its request is not reported again":
      withH3 srv, u:
        # The client is stopped before it can acknowledge the reset, so the
        # stream is still there when the handler asks to hear of its end.
        let p = startProcess("/bin/sh", args = ["-c", "exec " & h3 &
          " -sk --http3-only -m 20 -X POST -T - -o /dev/null '" & u &
          "/cut-limited?head' < " & filePath])
        cutClient.store(p.processID)
        check take1().line ==
          "POST /cut-limited /cut-limited 200 0 HTTP/3 aborted"
        check execCmdEx(h3 & " -sk --http1.1 " & u & "/cut-hook").output.strip ==
          "ok"
        check take1().path == "/cut-hook"
        discard posix.kill(Pid(p.processID), SIGKILL)
        p.close()

    removeDir(cert.parentDir)

removeDir dir
