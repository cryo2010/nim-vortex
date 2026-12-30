## config.onError (#430) for sync code: handlers, `blocking:` bodies, body sinks
## and callbacks, over HTTP/1.1, HTTP/2 and (with an h3 curl) HTTP/3; and what is
## logged without one. The async handlers are in test_adapter.nim, on both
## backends.

import std/[unittest, net, os, strutils, httpcore, times, sugar]
import vortex
import vortex/http2/frames
import ./helper, ./wsclient, ./h2client, ./hooklog

const plain500 = "500 Internal Server Error"

proc boom(req: Request, res: Response) {.gcsafe.} =
  raise newException(ValueError, "secret in " & req.param("id"))

proc app(): Router =
  result = newVortex()
  let r = result
  r.get("/items/:id", boom)
  r.get("/defect", proc (req: Request, res: Response) {.gcsafe.} =
    raise newException(IndexDefect, "secret"))
  r.get("/late", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    res.write("abc")
    raise newException(ValueError, "secret"))
  r.get("/worker/:id", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking: raise newException(ValueError, "secret on a worker"))
  r.get("/worker-args", proc (req: Request, res: Response) {.gcsafe.} =
    let what = "secret"
    req.blocking(what): raise newException(IOError, what & " with args"))
  r.post("/sink", proc (req: Request, res: Response) {.gcsafe.} =
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      raise newException(ValueError, "secret in a sink")),
    streaming = true)
  r.post("/sugar", proc (req: Request, res: Response) {.gcsafe.} =
    req.stream(chunk, last): raise newException(ValueError, "secret in a stream"),
    streaming = true)
  r.get("/drain", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    res.onDrain(proc (res: Response) {.gcsafe.} =
      raise newException(ValueError, "secret in onDrain")))
  for (path, writes) in [("/drain-sent", 10), ("/drain-later", 100)]:
    capture path, writes:
      r.get(path, proc (req: Request, res: Response) {.gcsafe.} =
        res.sendHead(Http200, "text/plain")
        for i in 1 .. writes: res.write(repeat('d', 30_000))
        res.onDrain(proc (res: Response) {.gcsafe.} =
          raise newException(ValueError, "secret in onDrain")))
  r.get("/sse-drain", proc (req: Request, res: Response) {.gcsafe.} =
    let s = res.sse()
    for i in 1 .. 100: discard s.send(repeat('d', 30_000))
    s.onDrain(proc (s: SseStream) {.gcsafe.} =
      raise newException(ValueError, "secret in onDrain")))
  r.get("/ws", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if data == "worker":
        ws.blocking(data): raise newException(ValueError, "secret in ws.blocking")
      elif data == "work":
        ws.blocking(data): sleep(300)
      elif data == "pause":
        ws.pauseReading()
        ws.loop.post(ws, proc (ws: WebSocket) {.nimcall, gcsafe.} = ws.resumeReading())
      else: raise newException(ValueError, "secret in onMessage")
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      raise newException(ValueError, "secret in onClose"))
  r.get("/ws-drain", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
      raise newException(ValueError, "secret in ws.onDrain")
    for i in 1 .. 50: ws.send(repeat('d', 60_000))
    ws.loop.post(ws, proc (ws: WebSocket) {.nimcall, gcsafe.} =
      for i in 1 .. 1000:                        # one of these empties the backlog
        ws.send("x")
        sleep 1))
  # One raise each, with nothing else to fail after it (#455).
  r.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      sleep 700
      res.send(Http200, "slow"))
  r.post("/sink-later", proc (req: Request, res: Response) {.gcsafe.} =
    var calls = 0
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      inc calls
      if chunk == "b": raise newException(IndexDefect, "secret, call " & $calls)),
    streaming = true)
  r.post("/sugar-later", proc (req: Request, res: Response) {.gcsafe.} =
    var calls = 0
    req.stream(chunk, last):
      inc calls
      if chunk == "b": raise newException(IndexDefect, "secret, call " & $calls),
    streaming = true)
  r.post("/stream-defect", proc (req: Request, res: Response) {.gcsafe.} =
    raise newException(IndexDefect, "secret"), streaming = true)
  for meth in [HttpGet, HttpConnect]:
    r.addRoute(meth, "/ws-defect", proc (req: Request, res: Response) {.gcsafe.} =
      let ws = req.acceptWebSocket()
      if req.header("x-raise") == "accept": raise newException(IndexDefect, "secret")
      ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
        raise newException(IndexDefect, "secret"))
    r.addRoute(meth, "/ws-drain-defect", proc (req: Request, res: Response) {.gcsafe.} =
      let ws = req.acceptWebSocket()
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
        raise newException(IndexDefect, "secret")
      ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
        for i in 1 .. 400: ws.send(repeat('d', 60_000), WsKind.Binary))
  r.get("/posted", proc (req: Request, res: Response) {.gcsafe.} =
    req.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} =
      res.send(Http200, "posted")))
  r.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))

proc config(onError: ErrorHook): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 1, onError = onError)

proc get(path: string, meth = "GET", extra = ""): string =
  meth & " " & path & " HTTP/1.1\r\nHost: x\r\nX-Trace: t1\r\n" & extra & "\r\n"

template one(): untyped =
  let got = takeErrors(1)
  check got.len == 1
  doAssert got.len > 0
  got[0]

suite "onError over HTTP/1.1":
  setup:
    let srv = app().start(0, config = config(recordError))
  teardown:
    srv.close()
    check takeErrors(0).len == 0

  test "a sync handler's exception, with its request, and a 500 without a cause":
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send(get("/items/7?q=1"))
    let r = s.readHttpResponse
    check "500" in r.head and r.body == plain500
    let e = one()
    check (e.name, e.msg) == ("ValueError", "secret in 7")
    check (e.info.httpMethod, e.info.path, e.info.query, e.info.route) ==
          ("GET", "/items/7", "q=1", "/items/:id")
    check e.info.protocol == HttpProtocol.Http11
    check e.info.remoteAddress == "127.0.0.1"
    check e.info.header("x-trace") == "t1"
    s.send(get("/ok"))                       # the connection lives on, or a new
    check "500" notin s.readHttpResponse.head

  test "a Defect, and a raise after sendHead, are reported once":
    for path in ["/defect", "/late"]:
      check "secret" notin rawExchange(srv.port, get(path))
      let e = one()
      check (e.msg, e.info.path) == ("secret", path)
    check "200" in rawExchange(srv.port, get("/ok", extra = "Connection: close\r\n"))

  test "a `blocking:` body, with and without arguments":
    for (path, route, name, msg) in [
        ("/worker/7", "/worker/:id", "ValueError", "secret on a worker"),
        ("/worker-args", "/worker-args", "IOError", "secret with args")]:
      let r = rawExchange(srv.port, get(path, extra = "Connection: close\r\n"))
      check r.startsWith("HTTP/1.1 500") and r.endsWith(plain500)
      let e = one()
      check (e.name, e.msg) == (name, msg)
      check (e.info.path, e.info.route) == (path, route)
      check e.info.header("x-trace") == "t1"
      check e.info.remoteAddress == "127.0.0.1"

  test "body sinks and onDrain callbacks":
    for (req, msg) in [
        (get("/sink", "POST", "Content-Length: 3\r\n") & "abc", "secret in a sink"),
        (get("/sugar", "POST", "Content-Length: 3\r\n") & "abc", "secret in a stream"),
        (get("/drain"), "secret in onDrain"),
        (get("/drain-sent"), "secret in onDrain")]:
      checkpoint req.splitLines[0]
      let s = connectTimeout(srv.port)
      s.send(req)
      let e = one()
      check e.msg == msg
      check e.info.httpMethod.len > 0
      let began = epochTime()
      let r = s.recvUntilClose(4000)
      if "POST" in req: check r.startsWith("HTTP/1.1 500")
      else:
        check epochTime() - began < 3           # closed, not left waiting for more
        check not r.endsWith("0\r\n\r\n")        # nor ended as if complete
      s.close()

  test "an onDrain callback that a slow client leads to":
    for path in ["/drain-later", "/sse-drain"]:
      let r = rawExchange(srv.port, get(path))
      check r.len > 3_000_000
      check not r.endsWith("0\r\n\r\n")          # cut, not ended as if complete
      check one().msg == "secret in onDrain"

  test "a pipelined Defect that the answer before it leads to":
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send(get("/posted") & get("/defect"))
    check one().msg == "secret"
    s.send(get("/ok"))                # used to start the handler once more
    let r = s.recvUntilClose(4000)
    check r.count("HTTP/1.1 ") == 3 and "posted" in r and r.endsWith("ok")
    check r.count("HTTP/1.1 500") == 1 and r.count("HTTP/1.1 200") == 2
    check takeErrors(1, 300).len == 0

  test "WebSocket callbacks":
    block:
      let (s, _) = openWs(srv.port, "/ws")
      s.sendText("worker")
      check one().msg == "secret in ws.blocking"
      s.close()
      check one().msg == "secret in onClose"
    block:
      let (s, _) = openWs(srv.port, "/ws")
      s.sendText("x")
      let got = takeErrors(2)
      check got.len == 2
      check got[0].msg == "secret in onMessage"
      check got[1].msg == "secret in onClose"
      s.close()

  test "a WebSocket callback run later: after a ws.blocking, after resumeReading":
    for first in ["work", "pause"]:
      let (s, _) = openWs(srv.port, "/ws")
      s.send(buildFrame(0x1, first) & buildFrame(0x1, "x"))
      let got = takeErrors(2)
      check got.len == 2
      if got.len == 2:
        check got[0].msg == "secret in onMessage"
        check got[1].msg == "secret in onClose"
      s.close()

  test "a WebSocket onDrain that a ws.send comes to call":
    let (s, _) = openWs(srv.port, "/ws-drain")
    sleep 300                                    # until the socket is full
    let began = epochTime()
    check s.recvUntilClose(6000).len > 3_000_000
    check epochTime() - began < 5                # ended, not left open
    check one().msg == "secret in ws.onDrain"
    s.close()

suite "onError: the rest":
  test "one line on stderr per exception without a hook, one line whatever it says":
    let srv = app().start(0, config = config(nil))
    defer: srv.close()
    let log = stderrOf:
      discard rawExchange(srv.port, get("/items/a?token=t0", extra = "Connection: close\r\n"))
      discard rawExchange(srv.port, get("/worker/1", extra = "Connection: close\r\n"))
      sleep 50
    check log == "vortex: GET /items/a failed: ValueError: secret in a\n" &
                 "vortex: GET /worker/1 failed: ValueError: secret on a worker\n"
    # What a client sends cannot start a line of its own.
    let forged = stderrOf:
      discard rawExchange(srv.port, get("/items/%0Avortex:%1B", extra = "Connection: close\r\n"))
      sleep 50
    check forged.count('\n') == 1 and '\x1b' notin forged

  test "a hook that raises, on the loop and on a worker":
    let srv = app().start(0, config = config(
      proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
        if info.path == "/items/1": raise newException(ValueError, "hook")
        else: raiseAssert "hook"))
    defer: srv.close()
    let log = stderrOf:
      for path in ["/items/1", "/items/2", "/worker/1"]:
        let r = rawExchange(srv.port, get(path, extra = "Connection: close\r\n"))
        check r.startsWith("HTTP/1.1 500") and r.endsWith(plain500)
      check "200" in rawExchange(srv.port, get("/ok", extra = "Connection: close\r\n"))
    check log.count("vortex: onError raised ") == 3
    check log.count('\n') == 3

  test "the same exception object raised by two requests is reported twice":
    var shared {.global.}: ref ValueError
    shared = newException(ValueError, "cached")
    let r = newVortex()
    r.get("/", proc (req: Request, res: Response) {.gcsafe.} =
      {.gcsafe.}: raise shared)
    let srv = r.start(0, config = config(recordError))
    for i in 1 .. 2:
      discard rawExchange(srv.port, get("/", extra = "Connection: close\r\n"))
    check takeErrors(2).len == 2
    srv.close()

  test "HTTP/2":
    let srv = app().start(0, config = config(recordError))
    defer: srv.close()
    let u = "http://127.0.0.1:" & $srv.port
    for (path, route) in [("/items/7", "/items/:id"), ("/worker/7", "/worker/:id")]:
      check h2curl(u & path)[0] == plain500
      let e = one()
      check (e.info.httpMethod, e.info.path, e.info.route, e.info.protocol) ==
            ("GET", path, route, HttpProtocol.Http2)
      check e.info.header(":authority").startsWith("127.0.0.1")
    for args in ["/drain", "/drain-sent", "/drain-later", "/sse-drain"]:
      check h2curl("-m 5 " & u & args)[1] notin [0, 28]        # 28: timed out
      check one().msg == "secret in onDrain"

const wsClose1011 = "\x03\xF3"

suite "a raise costs one request, not its connection (#455)":
  setup:
    var cfg = config(recordError)
    cfg.onComplete = record
    let srv = app().start(0, config = cfg)
  teardown:
    srv.close()
    check takeErrors(0).len == 0
    discard take(0)

  proc req(meth, path: string): seq[(string, string)] =
    @[(":method", meth), (":scheme", "http"), (":path", path), (":authority", "x")]

  proc status(fs: seq[Frame], sid: uint32): string =
    for (n, v) in decodeHeaders(fs.headerPayload(sid)):
      if n == ":status": return v

  test "HTTP/1.1: a Defect in a sync handler is a 500":
    for head in [get("/defect"),
                 get("/stream-defect", "POST", "Content-Length: 9\r\n")]:
      let r = rawExchange(srv.port, head)
      check r.startsWith("HTTP/1.1 500") and r.endsWith(plain500)
      check one().msg == "secret"
      check take1().status == 500

  test "HTTP/1.1: a sink or a req.stream block, on a later chunk":
    for path in ["/sink-later", "/sugar-later"]:
      let s = connectTimeout(srv.port)
      s.send(get(path, "POST", "Transfer-Encoding: chunked\r\n") & "1\r\na\r\n")
      sleep 100
      s.send("1\r\nb\r\n")
      let r = s.recvUntilClose(4000)
      check r.startsWith("HTTP/1.1 500") and r.count("HTTP/1.1 ") == 1
      s.close()
      check one().msg == "secret, call 2"
      check take1().status == 500

  test "HTTP/2: the other streams go on":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, req("GET", "/slow"))
    f.addRequest(3, req("GET", "/defect"))
    f.addRequest(5, req("POST", "/sink-later"), endStream = false)
    f.addRequest(7, req("POST", "/sugar-later"), endStream = false)
    for sid in [5'u32, 7]: f.addData(sid, "a")
    c.sendAll(f)
    sleep 100
    f = ""
    for sid in [5'u32, 7]:
      f.addData(sid, "b")
      f.addData(sid, "c", endStream = true)
    c.sendAll(f)
    let fs = c.readFrames(8000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(1) or fs.goawayError >= 0)
    check fs.goawayError == -1
    check fs.status(1) == "200"
    for sid in [3'u32, 5, 7]: check fs.status(sid) == "500"
    c.close()
    check takeErrors(3).len == 3
    check take(4).len == 4

  test "HTTP/2: a raise after sendHead resets the stream (#456)":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, req("GET", "/late"))
    c.sendAll(f)
    let fs = c.readFrames(8000, until = proc (fs: seq[Frame]): bool =
      fs.rstError(1) >= 0 or fs.goawayError >= 0)
    check fs.status(1) == "200"
    check fs.rstError(1) == int(errInternal)
    check one().msg == "secret"
    check $take1().outcome == "aborted"
    f = ""
    f.addRequest(3, req("GET", "/ok"))
    c.sendAll(f)
    check c.readFrames(8000, until = proc (fs: seq[Frame]): bool =
      fs.hasResponse(3)).status(3) == "200"
    c.close()

  test "WebSocket callbacks over HTTP/1.1: closed with 1011":
    for (path, extra) in [("/ws-defect", ""), ("/ws-defect", "X-Raise: accept\r\n"),
                          ("/ws-drain-defect", "")]:
      checkpoint path & " " & extra
      let (s, _) = openWs(srv.port, path, extra, timeoutMs = 8000)
      if extra == "": s.sendText("x")
      if path == "/ws-drain-defect": sleep 300     # until the socket is full
      var last: WsFrame
      while last.op != 8: last = s.recvFrame
      check last.payload == wsClose1011
      s.close()
      check one().msg == "secret"

  test "WebSocket callbacks over HTTP/2: closed with 1011, the other streams go on":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, req("GET", "/slow"))
    c.sendAll(f)
    check c.extendedConnect(3, "/ws-defect") == "200"
    c.sendData(3, buildFrame(1, "x"))
    check c.extendedConnect(5, "/ws-defect", [("x-raise", "accept")]) == "200"
    for sid in [3'u32, 5]:
      let frames = parseFrames(c.streamData(sid, firstWsFrame))[0]
      check frames.len == 1 and frames[0].op == 8 and
            frames[0].payload == wsClose1011
    check c.streamData(1, proc (acc: string): bool = acc.len > 0) == "slow"
    c.close()
    check takeErrors(2).len == 2

  test "a streamRoute predicate: the request is served as a buffered one":
    let odd = newVortex(proc (req: Request, res: Response) {.gcsafe.} =
      res.send(Http200, "got " & req.body), config(recordError),
      streamWhen(proc (req: Request): bool {.gcsafe.} =
        if req.path == "/odd": raise newException(IndexDefect, "secret"))).start(0)
    defer: odd.close()
    check h2curl("http://127.0.0.1:" & $odd.port & "/odd -d abc")[0] == "got abc"
    check one().msg == "secret"
    check rawExchange(odd.port, get("/odd", "POST", "Content-Length: 3\r\n" &
      "Connection: close\r\n") & "abc").endsWith("got abc")
    check one().msg == "secret"

let h3 = findH3Curl()
if h3.len == 0 or defined(plainHttp):
  echo "SKIP: no HTTP/3-capable curl or no TLS (h3 half of the suite)"
else:
  suite "onError over HTTP/3":
    test "a handler and a worker":
      let (cert, key) = makeCertPair("vortex_onerror_h3_")
      defer: removeDir(cert.parentDir)
      var cfg = config(recordError)
      cfg.certFile = cert
      cfg.keyFile = key
      let srv = app().start(0, config = cfg)
      defer: srv.close()
      let u = "https://127.0.0.1:" & $srv.port
      for (path, route) in [("/items/7", "/items/:id"), ("/worker/7", "/worker/:id")]:
        check h3curl(h3, u & path)[0] == plain500
        let e = one()
        check (e.info.httpMethod, e.info.path, e.info.route, e.info.protocol) ==
              ("GET", path, route, HttpProtocol.Http3)

    test "the other requests of the connection go on (#455)":
      let (cert, key) = makeCertPair("vortex_onerror_h3_")
      defer: removeDir(cert.parentDir)
      var cfg = config(recordError)
      cfg.certFile = cert
      cfg.keyFile = key
      let srv = app().start(0, config = cfg)
      defer: srv.close()
      let u = "https://127.0.0.1:" & $srv.port
      # /ok opens the connection the two at once then share.
      let (o, rc) = h3curl(h3, "-w ' %{num_connects};' " & u & "/ok --next -sk " &
        "--http3-only -Z -w ' %{num_connects};' " & u & "/slow " & u & "/defect")
      check rc == 0
      checkpoint o
      # One transfer's text may come between another's body and its count.
      check "ok" in o and "slow" in o and plain500 in o
      check o.count(" 1;") == 1 and o.count(" 0;") == 2
      check one().msg == "secret"

    test "a raise leaves no request without an answer":
      let (cert, key) = makeCertPair("vortex_onerror_h3_")
      defer: removeDir(cert.parentDir)
      var cfg = config(recordError)
      cfg.certFile = cert
      cfg.keyFile = key
      let srv = app().start(0, config = cfg)
      defer: srv.close()
      let u = "https://127.0.0.1:" & $srv.port
      for (args, msg) in [("/defect", "secret"), ("/late", "secret"), ("/drain", "secret in onDrain"),
                          ("/drain-later", "secret in onDrain"),
                          ("/sse-drain", "secret in onDrain"),
                          ("/sink -d abc", "secret in a sink")]:
        checkpoint args
        let (outp, rc) = h3curl(h3, u & args)
        if "rain" in args or args == "/late": check rc notin [0, 28]    # cut; 28: timed out
        else: check outp == plain500
        check one().msg == msg
        check h3curl(h3, u & "/ok")[0] == "ok"
