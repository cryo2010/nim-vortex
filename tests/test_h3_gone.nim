## An HTTP/3 connection that is gone while the server still works for it, and one
## that fails while the application is being called (tests/h3client.nim).

import std/[unittest, httpcore, os, strutils, atomics, posix, monotimes, times]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client

  # A use of freed memory by nghttp3 is to end the program: have glibc, or macOS's
  # guard malloc, unmap what is freed. They read this as a program starts.
  const guards =
    when defined(macosx): @[("DYLD_INSERT_LIBRARIES", "/usr/lib/libgmalloc.dylib")]
    elif defined(linux): @[("MALLOC_MMAP_THRESHOLD_", "512"),
                           ("MALLOC_MMAP_MAX_", "60000")]
    else: newSeq[(string, string)]()
  if guards.len > 0 and getEnv("NIM_SANITIZE") == "" and
      getEnv(guards[0][0]) == "":
    for (name, value) in guards: putEnv(name, value)
    let args = allocCStringArray(@[getAppFilename()] & commandLineParams())
    discard execv(args[0], args)

  let certs = makeCertPair("vortex_h3_gone_")
  const limit = 64 * 1024

  var kept {.threadvar.}: seq[(Request, Response)]    # the loop's
  var parked, gone, freed, handled, bodyEnds: Atomic[int]
  var release: Atomic[bool]

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.post("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/block", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} = gone.atomicInc)
    req.blocking:
      while not release.load: sleep 5
      res.send(Http200, "done"))
  app.get("/work", proc (req: Request, res: Response) {.gcsafe.} =
    let began = getMonoTime()
    while getMonoTime() - began < initDuration(milliseconds = 100): discard
    res.send(Http200, "ok"))
  proc park(req: Request, res: Response) {.gcsafe.} =
    kept.add (req, res)
    parked.atomicInc
  app.addRoute(HttpConnect, "/late", park)
  app.get("/late", park)
  app.get("/open", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    park(req, res))
  app.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    handled.atomicInc
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.blocking(data):
        for _ in 1 .. 5: ws.send(repeat('x', 100_000))    # more than its window
        parked.atomicInc
        while ws.bufferedAmount > 0: sleep 5
        freed.atomicInc)
  app.get("/use", proc (req: Request, res: Response) {.gcsafe.} =
    ## All that an application may still do with a request whose client is gone.
    var report = ""
    for (r, s) in kept:
      report.add r.path & " write=" & $s.write("more") &
        " queued=" & $s.bufferedAmount & "\n"
      discard r.acceptWebSocket().isAlive
      r.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        if last: bodyEnds.atomicInc)
      r.ackBody(10)
      s.earlyHints(["</a.css>; rel=preload"])
      s.setPriority(1)
      s.onDrain(proc (res: Response) {.gcsafe.} = discard)
      s.sendHead(Http200, "text/plain")
      discard s.write("more")
      s.finish()
      s.send(Http200, "late")
      s.sendFile(getAppFilename())
      s.abort()
    kept.setLen 0
    res.send(Http200, report))

  proc early(req: Request, res: Response) {.gcsafe.} =
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      if chunk.len > 0: res.send(Http200, "early"))
  app.post("/early", early, streaming = true)
  proc earlyLater(req: Request, res: Response) {.gcsafe.} =
    ## Answers in the second packet of the body or later.
    var got = 0
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      got += chunk.len
      if got >= 2000 and not res.ended: res.send(Http200, "early"))
  app.post("/early/later", earlyLater, streaming = true)
  proc onAck(req: Request, res: Response) {.gcsafe.} =
    ## Ends its response when the first part was acknowledged.
    res.sendHead(Http200, "text/plain")
    for _ in 1 .. 4: discard res.write(repeat('a', 100_000))
    res.onDrain(proc (res: Response) {.gcsafe.} = res.finish())
  app.post("/onack", onAck, streaming = true)

  template eventually(cond: untyped): bool =
    for _ in 1 .. 1000:
      if cond: break
      sleep 10
    cond

  proc start(): auto =
    for v in [addr parked, addr gone, addr freed, addr handled, addr bodyEnds]:
      v[].store 0
    release.store false
    app.start(0, config = initVortexConfig(numThreads = 1, workerThreads = 4,
      certFile = certs.cert, keyFile = certs.key, maxBodySize = limit))

  suite "an HTTP/3 connection that is gone under a blocking body (#511)":
    test "its requests can still be used, to no effect":
      var srv = start()
      let c = h3Connect(int(srv.port))
      discard c.start(headers(request("GET", "/block")))
      discard c.start(headers(connectWs("/late")), fin = false)
      discard c.start(headers(request("GET", "/late")))
      discard c.start(headers(request("GET", "/open")))
      check c.waitFor(10, parked.load == 3)
      c.leave()
      check eventually(gone.load == 1)
      let d = h3Connect(int(srv.port))
      check d.get("/use").body ==
                      "/late write=false queued=0\n" &
                      "/late write=false queued=0\n" &
                      "/open write=false queued=0\n"
      release.store true
      check d.get("/").body == "ok"
      c.close()
      d.close()
      srv.close()

    test "a request that still waited for its turn is dropped":
      # Each of the three takes the loop's turn. The close is read ahead of the
      # second, and the connection is gone before the third.
      var srv = start()
      let c = h3Connect(int(srv.port))
      discard c.start(headers(request("GET", "/block")))
      c.settle 200
      for _ in 1 .. 3: discard c.start(headers(request("GET", "/work")))
      discard c.start(headers(connectWs("/ws")), fin = false)
      c.poll 1
      c.leave()
      check eventually(gone.load == 1)
      let d = h3Connect(int(srv.port))
      check d.get("/").body == "ok"
      check handled.load == 0
      release.store true
      c.close()
      d.close()
      srv.close()

    test "nor does a ws.blocking body wait for what will not be sent (#515)":
      var srv = start()
      let c = h3Connect(int(srv.port), window = 20_000)
      discard c.start(headers(request("GET", "/block")))
      let ws = c.start(headers(connectWs("/ws")), fin = false)
      check c.waitFor(10, c.answer(ws).status == 200)
      c.send(ws, data("\x82\x81\0\0\0\0x"))
      check c.waitFor(10, parked.load == 1)
      c.settle 200
      check freed.load == 0
      c.leave()
      check eventually(freed.load == 1)
      release.store true
      c.close()
      srv.close()

  suite "an HTTP/3 connection that fails inside a callback (#512)":
    # The client takes nothing on the server's QPACK decoder stream, where each
    # request that the server stops reading adds a few bytes. That is bounded: at
    # 2000 by nghttp3 1.18, which failed the connection from inside a callback when
    # the next request was stopped there, and a little later by the server.
    proc fill(c: H3Raw) =
      var size = 0
      while size <= 2000:
        let id = c.start(headers(request("POST", "/",
          {"content-length": "99999999"})), fin = false)
        if c.finish(id).status != 413: break
        size += (if id < 63: 1 elif id < 191: 2 else: 3)

    template failsBy(what: untyped) =
      var srv = start()
      for _ in 1 .. 3:
        let c {.inject.} = h3Connect(int(srv.port), uniWindow = 0)
        c.fill()
        check c.closed == -1
        what
        c.settle 100
        c.fill()
        check c.waitFor(10, c.closed != -1)
        check c.closed == 0x107                  # H3_EXCESSIVE_LOAD
        c.close()
        let d = h3Connect(int(srv.port))
        check d.get("/").body == "ok"
        d.close()
      srv.close()

    test "a body over its limit":
      failsBy: discard c.start(headers(request("POST", "/")) &
                               data(repeat('x', limit + 5000)) & data("y"), fin = false)

    test "a body sink that answers early":
      failsBy:
        let id = c.start(headers(request("POST", "/early")), fin = false)
        c.settle 100                             # its handler has run
        c.send(id, data("x") & data("y"))

    test "an onDrain that ends the response":
      failsBy: discard c.start(headers(request("POST", "/onack")), fin = false)

    test "a client that takes them is not bounded":
      var srv = start()
      let c = h3Connect(int(srv.port))
      c.fill()
      c.fill()
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()
      srv.close()

  suite "HTTP/3 packets out of order (#531)":
    test "a body sink that answers while ngtcp2 delivers what it had put aside":
      # Stopping the request there made ngtcp2 before 1.27 free the buffer that the rest of
      # the body was still being read from.
      var srv = start()
      let c = h3Connect(int(srv.port))
      for _ in 1 .. 20:
        let id = c.start(headers(request("POST", "/early/later")), fin = false)
        c.settle 20                              # its handler has run
        c.send(id, repeat(data("0123456789"), 500))
        c.flushReversed()
        let answer = c.finish(id)
        check answer.status == 200
        check answer.body == "early"
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()
      srv.close()

  suite "HTTP/3 streams that last as long as the connection (#516)":
    test "a client that resets its control stream has the connection closed":
      var srv = start()
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.abandon(c.control)
      check c.waitFor(10, c.closed != -1)
      check c.closed == 0x104                    # H3_CLOSED_CRITICAL_STREAM
      c.close()
      srv.close()

    test "one that resets a request, or a stream of no known type, does not":
      var srv = start()
      let c = h3Connect(int(srv.port))
      let other = c.openUni()
      c.send(other, "\x21abc")
      let open = c.start(headers(request("POST", "/")), fin = false)
      c.settle 100
      c.abandon(other)
      c.abandon(open)
      c.settle 200
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()
      srv.close()
