# Included by test_adapter.nim, so it runs on both async backends: which async
# handlers get a request body to `req.read()`, what the others are told, and when
# the client is asked for the body.

import vortex/streaming

var lateReads: Atomic[int]         # reads made after the handler returned
var lateWhole: Atomic[int]         # of those, the ones told the body was whole

proc readAll(req: Request): Future[int] {.async.} =
  while true:
    let chunk = await req.read()
    if chunk.len == 0: break
    result += chunk.len

proc readOutcome(req: Request): Future[string] {.async.} =
  ## What one more read says: "end", "data", or the error's name.
  try:
    let chunk = await req.read()
    return if chunk.len == 0: "end" else: "data"
  except CatchableError as e: return $e.name

proc hDirect(req: Request, res: Response) {.async.} =
  ## One handler for every path: the server's predicate picks what streams.
  upOpened.atomicInc
  case req.path
  of "/upload":
    let n = await req.readAll()
    res.send(Http200, "read " & $n & "," & $req.bodyComplete & "," &
                      (await req.readOutcome()))
  of "/upload-block":
    var n = 0
    req.stream(chunk): n += chunk.len
    upBytes.atomicInc(n)
  of "/upload-sink":
    # A sink of its own, after the body had time to reach the reader.
    await sleepMs(100)
    countSink(req, proc(n: int) {.gcsafe.} =
      res.send(Http200, "sink " & $n & "," & $req.bodyComplete))
  of "/upload-sink-now":
    countSink(req, proc(n: int) {.gcsafe.} =
      res.send(Http200, "sink " & $n & "," & $req.bodyComplete))
    await sleepMs(1)
  of "/buffered-read":
    res.send(Http200, req.body & "," & (await req.readOutcome()))
  of "/buffered-raise":
    req.stream(chunk): discard chunk.len
  else:
    res.send(Http200, "buffered " & req.body)

proc lateReader(req: Request) {.async.} =
  await sleepMs(100)
  if (await req.readOutcome()) == "end": lateReads.atomicInc
  if req.bodyComplete: lateWhole.atomicInc
  response(req).send(Http200, "late")

proc hLeavesEarly(req: Request, res: Response) {.async.} =
  ## Returns with a task still reading; reads to the end itself on /whole.
  upOpened.atomicInc
  if req.path == "/whole": discard await req.readAll()
  detach lateReader(req)

var guardOpen: Atomic[bool]        # lets hGuard go on
var guardSmuggled: Atomic[int]     # requests parsed out of a refused body

proc hGuard(req: Request, res: Response) {.async.} =
  ## Checks the credentials, over an await, before it asks for the upload.
  if req.path == "/smuggled": guardSmuggled.atomicInc
  upOpened.atomicInc
  while not guardOpen.load: await sleepMs(5)
  if req.headers["authorization"].len == 0:
    res.send(Http401, "who are you")
  elif req.path == "/sink":
    countSink(req, proc(n: int) {.gcsafe.} = res.send(Http200, "sink " & $n))
  else:
    let n = await req.readAll()
    if req.bodyComplete: res.send(Http200, "read " & $n)
    else: upCut.atomicInc

proc hAwaitWorker(req: Request, res: Response) {.async.} =
  ## Awaits a worker held at the gate, on /work; answers at once elsewhere.
  if req.path == "/work":
    upOpened.atomicInc
    let n = req.blocking:
      while not guardOpen.load: sleep(2)
      req.body.len
    res.send(Http200, "worked " & $n)
  else: res.send(Http200, "healthy")

const directPaths = ["/upload", "/upload-block", "/upload-sink",
                     "/upload-sink-now"]

proc h2Post(port: Port, path, body: string): string =
  ## One h2c POST with HEADERS and the body in one write; the response body.
  var c = newH2TestConn(port)
  defer: c.close()
  var f = ""
  f.addRequest(1, @[(":method", "POST"), (":scheme", "http"), (":path", path),
    (":authority", "localhost")], endStream = false)
  f.addData(1, body, endStream = true)
  c.sendAll(f)
  for x in c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftData) > 0):
    if x.typ == uint8(ord(ftData)): result.add x.payload

suite suiteName & ": newVortex(handler, streamRoute) (#439)":
  withServer(hDirect, initVortexConfig(numThreads = 1),
             streamPaths(directPaths), srvD):
    proc post(path, headers, first: string, rest = ""): HttpResp =
      ## `rest` follows once the handler runs, so before the whole body is in.
      upOpened.store(0)
      let s = connectTimeout(srvD.port, 5000)
      defer: s.close()
      s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" & headers &
             "\r\n\r\n" & first)
      if rest.len > 0:
        check waitCount(upOpened, 1, 5000)     # dispatched without the rest
        s.send(rest)
      s.readHttpResponse(5000)

    test "the body reaches req.read(), over HTTP/1.1 and HTTP/2":
      check post("/upload", "Content-Length: 5", "he", "llo").body ==
        "read 5,true,end"
      check post("/upload", "Content-Length: 5", "hello").body ==
        "read 5,true,end"
      check post("/upload", "Transfer-Encoding: chunked", "2\r\nhe\r\n",
                 "3\r\nllo\r\n0\r\n\r\n").body == "read 5,true,end"
      check post("/upload", "Content-Length: 0", "").body == "read 0,true,end"
      check srvD.port.h2Post("/upload", "hello") == "read 5,true,end"

    test "the block form reads every byte before its 200":
      upBytes.store(0)
      check post("/upload-block", "Content-Length: 5", "he", "llo").head
        .startsWith("HTTP/1.1 200")
      # The block's 200 leaves before the handler goes on to count.
      check waitCount(upBytes, 5)
      check upBytes.load == 5

    test "a request the predicate does not pick keeps req.body":
      check post("/other", "Content-Length: 5", "hello").body == "buffered hello"
      check srvD.port.h2Post("/other", "hello") == "buffered hello"

    test "a sink of the handler's own still gets the whole body":
      for path in ["/upload-sink", "/upload-sink-now"]:
        check post(path, "Content-Length: 5", "hello").body == "sink 5,true"
        check post(path, "Content-Length: 5", "he", "llo").body == "sink 5,true"
        check srvD.port.h2Post(path, "hello") == "sink 5,true"

    test "a read with no body stream fails instead of passing for the end":
      check post("/buffered-read", "Content-Length: 5", "hello").body ==
        "hello,ValueError"
      check srvD.port.h2Post("/buffered-read", "hello") == "hello,ValueError"
      check post("/buffered-raise", "Content-Length: 5", "hello").head
        .startsWith("HTTP/1.1 500")

  test "a read after the handler returned is the end, whole only if it was read":
    withServer(hLeavesEarly, initVortexConfig(numThreads = 1), streamAll(), srvL):
      for (path, body, whole) in [("/whole", "hello", 1), ("/cut", "hello", 0),
                                  ("/cut", "he", 0)]:
        lateReads.store(0); lateWhole.store(0)
        let s = connectTimeout(srvL.port, 5000)
        s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" &
               "Content-Length: 5\r\n\r\n" & body)
        check s.readHttpResponse(5000).body == "late"
        check waitCount(lateReads, 1, 5000)
        check lateWhole.load == whole
        s.close()

var overWhy: Atomic[int]           # 1: RequestGoneError, not answered; 2: answered
var overErrors: Atomic[int]

proc hOver(req: Request, res: Response) {.async.} =
  ## Between two steps when vortex answers its upload 413.
  upOpened.atomicInc
  while not guardOpen.load: await sleepMs(5)
  let n = 1
  try:
    discard req.blocking(n): n
  except RequestGoneError as e:
    overWhy.store(if e.answered: 2 else: 1)
    raise e

block:
  let r = newRouter()
  r.post("/over", hOver, true, maxBodySize = 1000)
  var cfg = initVortexConfig(numThreads = 1)
  cfg.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
    overErrors.atomicInc

  suite suiteName & ": an upload over the route's limit (#429, #433)":
    withServer(r.toHandler, cfg, r.streamPredicate, srvO):
      test "the handler's next blocking step is dropped, and nothing is logged":
        proc begin() =
          guardOpen.store(false); upOpened.store(0)
          overWhy.store(0); overErrors.store(0)
        proc finish() =
          guardOpen.store(true)
          check waitCount(overWhy, 1, 5000)
          sleep(100)
          check overWhy.load == 1
          check overErrors.load == 0
        begin()
        let s = connectTimeout(srvO.port, 5000)
        s.send("POST /over HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: " &
               "chunked\r\n\r\n3\r\nabc\r\n")
        check waitCount(upOpened, 1, 5000)
        s.send("fa0\r\n" & 'x'.repeat(4000) & "\r\n")
        check s.readHttpResponse(5000).head.startsWith("HTTP/1.1 413")
        finish()
        s.close()
        begin()
        var c = newH2TestConn(srvO.port)
        defer: c.close()
        var f = ""
        f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
          (":path", "/over"), (":authority", "x")], endStream = false)
        c.sendAll(f)
        check waitCount(upOpened, 1, 5000)
        f = ""
        f.addData(1, 'x'.repeat(4000))
        c.sendAll(f)
        let fr = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
          fs.count(ftData) > 0)
        check decodeHeaders(fr.headerPayload(1))[0] == (":status", "413")
        finish()

suite suiteName & ": HTTP/2 beside an awaited blocking body (#430)":
  withServer(hAwaitWorker, initVortexConfig(numThreads = 1, workerThreads = 1),
             srvW):
    test "a health check on the same connection does not wait for the worker":
      guardOpen.store(false); upOpened.store(0)
      var c = newH2TestConn(srvW.port)
      defer: c.close()
      proc get(sid: uint32, path: string) =
        var f = ""
        f.addRequest(sid, @[(":method", "GET"), (":scheme", "http"),
          (":path", path), (":authority", "x")])
        c.sendAll(f)
      proc answer(sid: uint32): string =
        for x in c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
            fs.count(ftData) > 0):
          if x.typ == uint8(ftData) and x.streamId == sid: result.add x.payload
      get(1, "/work")
      check waitCount(upOpened, 1, 5000)
      get(3, "/healthz")
      check answer(3) == "healthy"
      guardOpen.store(true)
      check answer(1) == "worked 0"

proc hHeadFirst(req: Request, res: Response) {.async.} =
  ## Its response has begun when it asks for the body: /ok/* or /no/*.
  res.sendHead(if req.path.startsWith("/ok"): Http200 else: Http403, "text/plain")
  if req.path.endsWith("/sink"):
    countSink(req, proc(n: int) {.gcsafe.} =
      syncreq.write(response(req), "sink " & $n & "," & $req.bodyComplete)
      response(req).finish())
  else:
    let n = await req.readAll()
    await res.write("read " & $n & "," & $req.bodyComplete)
    res.finish()

suite suiteName & ": Expect: 100-continue and a response that streams (#428)":
  const prompt = "HTTP/1.1 100 Continue\r\n\r\n"

  proc ask(port: Port, path, framing: string, body = ""): Socket =
    result = connectTimeout(port, 10_000)
    result.send("POST " & path & " HTTP/1.1\r\nHost: x\r\nExpect: " &
                "100-continue\r\n" & framing & "\r\n\r\n" & body)

  const framings = [("Content-Length: 5", "hello"),
                    ("Transfer-Encoding: chunked", "5\r\nhello\r\n0\r\n\r\n")]

  proc recvUntilEnd(s: Socket): string =
    while not result.endsWith("\r\n0\r\n\r\n"):
      let part = s.recvAvailable(5000)
      if part.len == 0: break
      result.add part

  withServer(hHeadFirst, initVortexConfig(numThreads = 1), streamAll(), srvE):
    test "a 2xx head is preceded by the 100, and the body is read":
      for (framing, body) in framings:
        for (path, word) in [("/ok/read", "read"), ("/ok/sink", "sink")]:
          let s = srvE.port.ask(path, framing)
          let first = s.recvAvailable(5000)
          check first.startsWith(prompt & "HTTP/1.1 200")
          check first.count("100 Continue") == 1
          s.send(body)                  # now, as a strict client would
          check word & " 5,true" in s.recvUntilEnd
          s.close()

    test "after any other head the body ends at once, as cut short":
      for (framing, _) in framings:
        for (path, word) in [("/no/read", "read"), ("/no/sink", "sink")]:
          let s = srvE.port.ask(path, framing)
          let raw = s.recvUntilClose(5000)      # and nothing is ever sent
          check raw.startsWith("HTTP/1.1 403")
          check "100 Continue" notin raw
          check word & " 0,false" in raw
          s.close()

    test "a body sent without waiting is read whatever the head":
      for (framing, body) in framings:
        for path in ["/ok/read", "/no/read", "/no/sink"]:
          let s = srvE.port.ask(path, framing, body)
          check " 5,true" in s.recvUntilEnd
          s.close()

suite suiteName & ": 100 Continue waits for the first read (#428)":
  const prompt = "HTTP/1.1 100 Continue\r\n\r\n"

  proc open(port: Port, headers: string, path = "/up"): Socket =
    ## An `Expect` upload whose handler has started and is held at its check.
    guardOpen.store(false); upOpened.store(0); upCut.store(0)
    result = connectTimeout(port, 10_000)
    result.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" &
                "Expect: 100-continue\r\n" & headers & "\r\n\r\n")
    check waitCount(upOpened, 1, 5000)

  const framings = [("Content-Length: 5", "hello"),
                    ("Transfer-Encoding: chunked", "5\r\nhello\r\n0\r\n\r\n")]

  withServer(hGuard, initVortexConfig(numThreads = 1), streamAll(), srvG):
    test "a handler that refuses first sends its status and no 100":
      const inner = "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
      for (framing, chunkHead) in [("Content-Length: 999", ""),
                                   ("Transfer-Encoding: chunked", "3e7\r\n")]:
        for sendAnyway in [false, true]:
          guardSmuggled.store(0)
          let s = srvG.port.open(framing)
          # Some clients do not wait. What they send is a body, not a request.
          if sendAnyway: s.send(chunkHead & inner)
          guardOpen.store(true)
          let raw = s.recvUntilClose(5000)
          check raw.startsWith("HTTP/1.1 401")
          check raw.count("HTTP/1.1 ") == 1
          check raw.endsWith("who are you")
          s.close()
          check guardSmuggled.load == 0

    test "a handler that reads gets one 100, at the read":
      for path in ["/up", "/sink"]:
        for (framing, body) in framings:
          let s = srvG.port.open("Authorization: me\r\n" & framing, path)
          check s.recvAvailable(300) == ""       # not before the check is done
          guardOpen.store(true)
          check s.recvAvailable(5000) == prompt
          s.send(body)
          let r = s.readHttpResponse(5000)
          check r.head.startsWith("HTTP/1.1 200")
          check r.body == (if path == "/up": "read 5" else: "sink 5")
          # The connection goes on to serve the next request.
          s.send("POST /up HTTP/1.1\r\nHost: x\r\nAuthorization: me\r\n" &
                 "Content-Length: 2\r\n\r\nhi")
          check s.readHttpResponse(5000).body == "read 2"
          s.close()

    test "a client that did not wait gets no 100 for a body already here":
      let s = srvG.port.open("Authorization: me\r\nContent-Length: 5")
      s.send("hello")
      sleep(300)
      guardOpen.store(true)
      let r = s.readHttpResponse(5000)
      check r.head.startsWith("HTTP/1.1 200") and r.body == "read 5"
      s.close()

    test "HTTP/2: a refused upload costs only its stream":
      var c = newH2TestConn(srvG.port)
      defer: c.close()
      guardOpen.store(true)
      var f = ""
      f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
        (":path", "/up"), (":authority", "x"), ("expect", "100-continue")],
        endStream = false)
      c.sendAll(f)
      let fr = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftData) > 0)
      check decodeHeaders(fr.headerPayload(1))[0] == (":status", "401")
      f = ""
      f.addData(1, "hello", endStream = true)     # late, and ignored
      f.addRequest(3, @[(":method", "POST"), (":scheme", "http"),
        (":path", "/up"), (":authority", "x"), ("authorization", "me")],
        endStream = false)
      f.addData(3, "abc", endStream = true)
      c.sendAll(f)
      let next = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftData) > 0)
      var got = ""
      for x in next:
        if x.typ == uint8(ftData) and x.streamId == 3: got.add x.payload
      check got == "read 3"

  test "bodyTimeout starts at the 100, not while the handler decides":
    withServer(hGuard, initVortexConfig(numThreads = 1, bodyTimeout = 3),
               streamAll(), srvT):
      let s = srvT.port.open("Authorization: me\r\nContent-Length: 5")
      check s.recvAvailable(6000) == ""          # twice the timeout: still open
      guardOpen.store(true)
      check s.recvAvailable(5000) == prompt
      check upCut.load == 0
      # Prompted, and silent: now it is late.
      discard s.recvUntilClose(9000)
      check waitCount(upCut, 1, 5000)
      s.close()

when not defined(plainHttp):
  suite suiteName & ": refusing an upload over HTTP/3 (#428)":
    test "h3: refused without reading, and the connection serves the next":
      let bin = findH3Curl()
      if bin.len == 0: skip()
      else:
        let (certFile, keyFile) = makeCertPair("vortex_refuse_h3_")
        guardOpen.store(true)
        withServer(hGuard, initVortexConfig(numThreads = 1,
                     certFile = certFile, keyFile = keyFile),
                   streamAll(), srvG3):
          let url = "https://localhost:" & $srvG3.port & "/up"
          check h3curl(bin, "-H 'Expect: 100-continue' -d hello " & url &
            " --next -s -k --http3-only -H 'Authorization: me' -d abc " &
            url) == ("who are youread 3", 0)
        removeDir(certFile.parentDir)

  suite suiteName & ": newVortex(handler, streamRoute) over HTTP/3 (#439)":
    test "h3: streamed and buffered":
      let bin = findH3Curl()
      if bin.len == 0: skip()
      else:
        let (certFile, keyFile) = makeCertPair("vortex_direct_h3_")
        withServer(hDirect, initVortexConfig(numThreads = 1,
                     certFile = certFile, keyFile = keyFile),
                   streamPaths(directPaths), srvD3):
          for (path, want) in [("/upload", "read 5,true,end"),
                               ("/upload-sink", "sink 5,true"),
                               ("/other", "buffered hello"),
                               ("/buffered-read", "hello,ValueError")]:
            check h3curl(bin, "-d hello https://localhost:" & $srvD3.port &
                         path) == (want, 0)
        removeDir(certFile.parentDir)
