## req.onDisconnect and SseStream.onDisconnect (#431) in sync code, over
## HTTP/1.1, HTTP/2 and (with an h3 curl) HTTP/3. The async half is in
## test_adapter.nim, on both backends.

import std/[unittest, net, os, posix, strutils, httpcore, atomics, locks,
            monotimes, times]
import vortex
import ./helper, ./h2client, ./wsclient, ./hooklog, ./drainhelper

var
  lock: Lock
  seen {.guard: lock.}: seq[string]     # what ran, in order, on any thread
  loopThread, hookThread: Atomic[int]
  release: Atomic[bool]                 # lets worker bodies go on
initLock lock

proc note(s: string) {.gcsafe.} =
  {.gcsafe.}:
    withLock lock: seen.add s

proc took(n: int, ms = 8_000): seq[string] =
  ## The next `n` notes, and any that follow at once.
  proc enough(): bool =
    withLock lock: result = seen.len >= n
  discard until(enough, ms)
  sleep 50
  withLock lock:
    result = seen
    seen.setLen(0)

proc watch(req: Request, tag = "gone") =
  req.onDisconnect(proc (req: Request) {.gcsafe.} =
    hookThread.store getThreadId()
    note tag)

var kept {.threadvar.}: Request         # of the loop thread

proc app(): Router =
  result = newVortex()
  let r = result
  r.get("/pending", proc (req: Request, res: Response) {.gcsafe.} =
    loopThread.store getThreadId()
    req.watch("first")
    req.watch("second")
    note "in")
  r.get("/sse", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("before the head")
    let s = res.sse()
    s.send("hello")
    s.onDisconnect(proc (s: SseStream) {.gcsafe.} =
      note "sse " & $s.send("too late"))
    note "in")
  r.get("/sse-closed", proc (req: Request, res: Response) {.gcsafe.} =
    let s = res.sse()
    s.onDisconnect(proc (s: SseStream) {.gcsafe.} = note "never")
    s.close()
    req.watch("never"))                 # already answered
  r.get("/send", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("never")
    res.send(Http200, "ok"))
  r.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("never")
    res.send(Http200, repeat('b', 8 * 1024 * 1024)))
  r.get("/abort", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("never")
    res.sendHead(Http200, "text/plain")
    res.abort())
  r.get("/raise", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("never")
    raise newException(ValueError, "x"))
  r.get("/worker", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch()
    note "in"
    req.blocking:
      while not release.load: sleep 1
      res.send(Http200, "ok"))
  r.get("/from-worker", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking: req.onDisconnect(proc (req: Request) {.gcsafe.} = note "never"))
  r.get("/keep", proc (req: Request, res: Response) {.gcsafe.} =
    kept = req
    req.watch()
    note "in")
  r.get("/late", proc (req: Request, res: Response) {.gcsafe.} =
    kept.watch("late")                  # its client has left
    note "registered"                   # before "late": never inside the call
    res.send(Http200, "ok"))
  r.get("/bad-hook", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      raise newException(ValueError, "hook"))
    req.watch()
    note "in")
  r.get("/half", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      note "gone"
      response(req).send(Http200, "still here"))
    note "in")
  r.get("/ends-sse", proc (req: Request, res: Response) {.gcsafe.} =
    let s = res.sse()
    s.onDisconnect(proc (s: SseStream) {.gcsafe.} =
      s.close()
      note "gone")
    note "in")
  r.get("/ends", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      response(req).send(Http503)
      note "gone")
    note "in")
  r.post("/up", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch()
    req.stream(chunk, last): (if not last: note "in"),
    streaming = true)
  r.post("/limited", proc (req: Request, res: Response) {.gcsafe.} =
    kept = req
    req.watch()
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      note if last: "last" else: "in"),
    streaming = true, maxBodySize = 1000)
  r.get("/ws", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch("never")
    let ws = req.acceptWebSocket()
    req.watch("never")
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      note "closed")

proc get(path: string, meth = "GET", extra = ""): string =
  meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n"

proc fields(path: string): seq[(string, string)] =
  @[(":method", "GET"), (":scheme", "http"), (":path", path),
    (":authority", "x")]

template withApp(srv, cfg, body: untyped) =
  block:
    release.store false
    let srv = app().start(0, config = cfg)
    try: body
    finally:
      release.store true
      srv.close()
  check took(0) == newSeq[string]()

proc config(): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 1, shutdownGrace = 1)

suite "onDisconnect over HTTP/1.1":
  test "fires once per registration, in order, on the loop thread":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      s.send(get("/pending"))
      check took(1) == @["in"]
      s.close()
      check took(2) == @["first", "second"]
      check hookThread.load == loopThread.load

  test "an SSE client that leaves, with nothing being written":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      s.send(get("/sse"))
      check took(1) == @["in"]
      s.close()
      let got = took(2)
      check got[0] == "before the head" and got[1].startsWith("sse")

  test "nothing after the application's own end of the request":
    var cfg = config()
    cfg.onError = recordError
    withApp srv, cfg:
      for path in ["/send", "/sse-closed", "/abort", "/raise"]:
        discard rawExchange(srv.port, get(path, extra = "Connection: close\r\n"))
      let s = connectTimeout(srv.port)
      s.send(get("/big"))
      discard s.recvAvailable()
      s.close()                         # with most of the answer unread
      let (w, _) = openWs(srv.port, "/ws")
      w.close()
      check took(1) == @["closed"]
      check takeErrors(1).len == 1      # /raise

  test "while a worker holds the connection, not after it":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      s.send(get("/worker"))
      check took(1) == @["in"]
      s.close()
      check took(1) == @["gone"]
      release.store true

  test "registered from a worker it fails, and the client gets a 500":
    var cfg = config()
    cfg.onError = recordError
    withApp srv, cfg:
      check "500" in rawExchange(srv.port, get("/from-worker",
                                 extra = "Connection: close\r\n"))
      let got = takeErrors(1)
      check got.len == 1 and got[0].name == "AssertionDefect" and
            "loop-thread only" in got[0].msg

  test "registered after the client left it still fires, not inside the call":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      s.send(get("/keep"))
      check took(1) == @["in"]
      s.close()
      check took(1) == @["gone"]
      discard rawExchange(srv.port, get("/late", extra = "Connection: close\r\n"))
      check took(2) == @["registered", "late"]

  test "a callback that raises goes to onError, and the next one runs":
    var cfg = config()
    cfg.onError = recordError
    withApp srv, cfg:
      let s = connectTimeout(srv.port)
      s.send(get("/bad-hook"))
      check took(1) == @["in"]
      s.close()
      check took(1) == @["gone"]
      let got = takeErrors(1)
      check got.len == 1 and got[0].msg == "hook"

  test "a half-closed client counts as gone, and can still be answered":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/half"))
      check took(1) == @["in"]
      discard s.getFd.shutdown(SHUT_WR)
      check s.readHttpResponse.body == "still here"
      check took(1) == @["gone"]

  test "ending the request in the callback gives the connection back":
    # Over HTTP/1.1 nothing else does while the application writes nothing.
    # The shutdown would wait for it until the grace is over.
    for path in ["/ends-sse", "/ends"]:
      var cfg = config()
      cfg.shutdownGrace = 20
      let srv = app().start(0, config = cfg)
      let s = connectTimeout(srv.port)
      s.send(get(path))
      check took(1) == @["in"]
      if path == "/ends-sse": check "200" in s.recvAvailable()
      s.close()                         # with nothing unread: a FIN, not a RST
      check took(1) == @["gone"]
      let t0 = getMonoTime()
      srv.close()
      check (getMonoTime() - t0).inSeconds < 10

  test "a cut upload, a response timeout and the shutdown grace":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      s.send(get("/up", "POST", "Content-Length: 100\r\n") & "abc")
      check took(1) == @["in"]
      s.close()
      check took(1) == @["gone"]
    var cfg = config()
    cfg.responseTimeout = 3
    withApp srv, cfg:
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/pending"))
      check took(1) == @["in"]
      check took(2) == @["first", "second"]
      check "503" in s.recvAvailable()
    let srv = app().start(0, config = config())
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send(get("/pending"))
    check took(1) == @["in"]
    srv.close()
    check took(2) == @["first", "second"]

  test "it runs before onComplete reports the request":
    var cfg = config()
    cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} = note $info.outcome
    withApp srv, cfg:
      let s = connectTimeout(srv.port)
      s.send(get("/up", "POST", "Content-Length: 100\r\n") & "abc")
      check took(1) == @["in"]
      s.close()
      check took(2) == @["gone", "client gone"]

  test "nothing carries over to the next keep-alive request":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      for i in 1 .. 3:
        s.send(get("/send"))
        check s.readHttpResponse.body == "ok"
      s.send(get("/pending"))
      check took(1) == @["in"]
      s.close()
      check took(2) == @["first", "second"]

  test "an upload over the limit, which vortex answers itself":
    withApp srv, config():
      let s = connectTimeout(srv.port)
      defer: s.close()
      s.send(get("/limited", "POST", "Transfer-Encoding: chunked\r\n") &
             "3\r\nabc\r\n")
      check took(1) == @["in"]
      s.send("fa0\r\n" & repeat('x', 4000) & "\r\n")
      check took(2) == @["last", "gone"]
      discard rawExchange(srv.port, get("/late", extra = "Connection: close\r\n"))
      check took(2) == @["registered", "late"]

suite "onDisconnect over HTTP/2":
  test "an upload over the limit, which vortex answers itself":
    withApp srv, config():
      var c = newH2TestConn(srv.port)
      defer: c.close()
      var f = ""
      f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
                        (":path", "/limited"), (":authority", "x")],
                   endStream = false)
      f.addData(1, "abc")
      c.sendRaw f
      check took(1) == @["in"]
      f = ""
      f.addData(1, repeat('x', 4000))
      f.addRequest(3, fields("/late"))
      c.sendRaw f
      check took(4) == @["last", "registered", "gone", "late"]

  test "a reset stream, then a closed connection":
    withApp srv, config():
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, fields("/pending"))
      f.addRequest(3, fields("/sse"))
      for sid, path in ["/send", "/abort", "/sse-closed", "/big"]:
        f.addRequest(uint32(5 + 2 * sid), fields(path))
      c.sendRaw f
      check took(2) == @["in", "in"]
      c.sendRst(1)
      check took(2) == @["first", "second"]
      c.close()
      check took(2) == @["before the head", "sse false"]

  test "registered after its stream was reset":
    withApp srv, config():
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, fields("/keep"))
      c.sendRaw f
      check took(1) == @["in"]
      c.sendRst(1)
      check took(1) == @["gone"]
      f = ""
      f.addRequest(3, fields("/late"))
      c.sendRaw f
      check took(2) == @["registered", "late"]
      c.close()

let h3 = findH3Curl()
if h3.len == 0 or defined(plainHttp):
  echo "SKIP: no HTTP/3-capable curl or no TLS (h3 half of the suite)"
else:
  suite "onDisconnect over HTTP/3":
    test "a client that gives up, and one that is served":
      let (cert, key) = makeCertPair("vortex_ondisc_h3_")
      defer: removeDir(cert.parentDir)
      var cfg = config()
      cfg.certFile = cert
      cfg.keyFile = key
      withApp srv, cfg:
        let u = "https://127.0.0.1:" & $srv.port
        for path in ["/send", "/abort", "/sse-closed"]:
          discard h3curl(h3, u & path)
        check took(0) == newSeq[string]()
        discard h3curl(h3, "-m 1 " & u & "/pending")
        check took(3) == @["in", "first", "second"]
        let big = cert.parentDir / "big"
        writeFile(big, repeat('x', 200_000))
        # A body over the limit that arrives with the head is refused before the
        # handler runs, and then there is nobody to tell. curl sends its first
        # 64 KiB that way, also from a pipe that pauses.
        var limited: seq[string]
        for _ in 1 .. 5:
          discard h3curl(h3, "-X POST -T - " & u & "/limited < " & big)
          limited = took(2, 2_000)
          if limited.len > 0: break
        check limited.len >= 2 and limited[^2 .. ^1] == @["last", "gone"]
        discard h3curl(h3, "-m 1 " & u & "/sse")
        check took(3) == @["in", "before the head", "sse false"]
