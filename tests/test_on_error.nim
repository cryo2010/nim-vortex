## config.onError (#430) for sync code: handlers, `blocking:` bodies, body sinks
## and callbacks, over HTTP/1.1, HTTP/2 and (with an h3 curl) HTTP/3; and what is
## logged without one. The async handlers are in test_adapter.nim, on both
## backends.

import std/[unittest, net, os, strutils, httpcore, times, sugar]
import vortex
import ./helper, ./wsclient, ./hooklog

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
      for i in 1 .. 3000:                        # one of these empties the backlog
        ws.send("x")
        if ws.bufferedAmount == 0: break
        sleep 1))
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
      if "/sugar" in req: check r.startsWith("HTTP/1.1 500")
      else:
        check epochTime() - began < 3           # closed, not left waiting for more
        check not r.endsWith("0\r\n\r\n")        # nor ended as if complete
      s.close()
      discard takeErrors(1, 100)             # a sink hears of its end too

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
    try: s.send(get("/ok"))                # used to start the handler once more
    except OSError: discard
    let r = s.recvUntilClose(4000)
    check r.count("HTTP/1.1 ") == 1 and r.endsWith("posted")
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

    test "a raise leaves no request without an answer":
      let (cert, key) = makeCertPair("vortex_onerror_h3_")
      defer: removeDir(cert.parentDir)
      var cfg = config(recordError)
      cfg.certFile = cert
      cfg.keyFile = key
      let srv = app().start(0, config = cfg)
      defer: srv.close()
      let u = "https://127.0.0.1:" & $srv.port
      for (args, msg) in [("/defect", "secret"), ("/drain", "secret in onDrain"),
                          ("/drain-later", "secret in onDrain"),
                          ("/sse-drain", "secret in onDrain"),
                          ("/sink -d abc", "secret in a sink")]:
        checkpoint args
        let (outp, rc) = h3curl(h3, u & args)
        if "/sink" in args and rc == 0:              # the body came with the head,
          check outp == plain500                     # so the handler raised
        else: check rc notin [0, 28]                 # 28: timed out
        let got = takeErrors(1)
        check got.len > 0 and got[0].msg == msg      # a sink hears of its end too
        discard takeErrors(1, 100)
        check h3curl(h3, u & "/ok")[0] == "ok"
