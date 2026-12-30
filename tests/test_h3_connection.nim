## What an HTTP/3 connection does over its life, driven by a client that chooses
## its own window, moves to another port and loses packets (tests/h3client.nim).

import std/[unittest, httpcore, os, strutils, sequtils, monotimes, times,
            atomics, posix]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  from vortex/http3/ngtcp2/backend import h3ConnOf, h3StreamBacklog, h3StreamPtr

  let certs = makeCertPair("vortex_h3_conn_")
  let bigFile = getTempDir() / "vortex_h3_big_" & $getCurrentProcessId()
  writeFile(bigFile, "0123456789abcdef".repeat(4 * 65536))   # 4 MiB

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.post("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      sleep 9000
      res.send(Http200, "slow"))
  app.get("/quiet", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/event-stream"))
  app.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    discard req.acceptWebSocket())
  app.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendFile(getTempDir() / "vortex_h3_big_" & $getCurrentProcessId()))
  app.get("/unsent/:sid", proc (req: Request, res: Response) {.gcsafe.} =
    ## Bytes the server holds for another stream of this connection.
    let conn = h3ConnOf(res.core, res.fd, res.gen)
    res.send(Http200, $h3StreamBacklog(conn, uint64(parseInt(req.param("sid"))))))

  var pushing {.threadvar.}: Response                        # the loop's
  var drained {.threadvar.}: int
  app.get("/push", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    discard res.write(repeat('p', 300_000))
    drained = 0
    pushing = res
    res.onDrain(proc (res: Response) {.gcsafe.} =
      drained.inc
      res.finish()))
  app.get("/push/state", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, $drained & " " & $pushing.bufferedAmount))

  var fed, feedEnd: Atomic[int]
  app.addRoute(HttpConnect, "/feed", proc (req: Request, res: Response) {.gcsafe.} =
    ## Sends 256 KiB for each message, unless some of the last are unsent.
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if ws.bufferedAmount == 0:
        ws.send(repeat('f', 256 * 1024))
        discard fed.fetchAdd(256 * 1024)
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      feedEnd.store(int(code)))

  type RandMethod {.importc: "RAND_METHOD", header: "<openssl/rand.h>".} = object
    bytes: proc (buf: ptr uint8, n: cint): cint {.cdecl, gcsafe.}
  proc RAND_get_rand_method(): ptr RandMethod
    {.importc, header: "<openssl/rand.h>".}
  proc RAND_set_rand_method(m: ptr RandMethod): cint
    {.importc, header: "<openssl/rand.h>".}
  var realBytes: proc (buf: ptr uint8, n: cint): cint {.cdecl, gcsafe.}
  var noIds {.threadvar.}: bool                              # the loop's
  app.get("/no-ids", proc (req: Request, res: Response) {.gcsafe.} =
    noIds = true
    res.send(Http200, "ok"))

  var heaped {.threadvar.}: Response                         # the loop's
  app.post("/heap", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    # An allocation too large to be kept for later once it is freed.
    discard res.write(repeat('h', 64 shl 20))
    heaped = res, streaming = true)
  app.get("/heap/abort", proc (req: Request, res: Response) {.gcsafe.} =
    heaped.abort()
    res.send(Http200, "ok"))
  when defined(linux):
    proc resident(): int =
      ## Bytes of memory this process has.
      parseInt(readFile("/proc/self/statm").splitWhitespace[1]) *
        sysconf(SC_PAGESIZE).int

  app.get("/generation", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, $req.gen))

  var waiting {.threadvar.}: seq[Request]                    # the loop's
  app.addRoute(HttpConnect, "/late", proc (req: Request, res: Response) {.gcsafe.} =
    waiting.add req)
  app.get("/late/held", proc (req: Request, res: Response) {.gcsafe.} =
    ## Bytes that wait on them.
    var n = 0
    for r in waiting:
      let conn = h3ConnOf(r.core, r.fd, r.gen)
      if conn != nil and h3StreamPtr(conn, r.stream) != nil:
        n += h3StreamPtr(conn, r.stream).body.len
    res.send(Http200, $n))
  app.get("/late/accept", proc (req: Request, res: Response) {.gcsafe.} =
    for r in waiting:
      let ws = r.acceptWebSocket()
      ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
        ws.send($data.len)
    waiting.setLen 0
    res.send(Http200, "ok"))
  app.get("/late/forget", proc (req: Request, res: Response) {.gcsafe.} =
    waiting.setLen 0
    res.send(Http200, "ok"))

  suite "HTTP/3 generations":
    test "start where a client cannot know (#522)":
      var seen: seq[string]
      for i in 0 ..< 3:
        var srv = app.start(0, config = initVortexConfig(
          numThreads = 1, certFile = certs.cert, keyFile = certs.key))
        let c = h3Connect(int(srv.port))
        seen.add c.get("/generation").body
        c.close()
        srv.close()
      check seen.deduplicate.len == 3

  suite "HTTP/3 downloads":
    test "sendFile holds two 64 KiB chunks for a client that does not read (#477)":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port), window = 16 * 1024)
      let sid = c.open()
      c.send(sid, headers(request("GET", "/file")), fin = true)
      check c.waitFor(10, c.answer(sid).status == 200)
      c.settle 1000                          # more than any read takes
      let held = parseInt(c.get("/unsent/" & $sid).body)
      check held > 0
      check held <= 128 * 1024
      c.close()
      srv.close()

    test "res.bufferedAmount and onDrain count all that has not left (#517)":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port), window = 100_000)
      discard c.start(headers(request("GET", "/push")))
      c.settle 500                           # it has acknowledged its 100 KB
      let state = c.get("/push/state").body.split(' ')
      check state[0] == "0"
      check parseInt(state[1]) in 200_000 .. 200_100
      let d = h3Connect(int(srv.port))       # one that takes it all
      check d.get("/push").body.len == 300_000
      check d.get("/push/state").body == "1 0"
      c.close()
      d.close()
      srv.close()

    test "onDrain fires below the mark, not only once all has left (#517)":
      # Else the client waits for the producer after each write.
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port), window = 270_000)
      discard c.start(headers(request("GET", "/push")))
      check c.waitFor(5, c.get("/push/state").body.startsWith("1 "))
      check parseInt(c.get("/push/state").body[2 .. ^1]) in 30_000 .. 30_100
      c.close()
      srv.close()

    when defined(linux):                     # where a program can see its memory
      test "res.abort frees what the client did not take (#530)":
        var srv = app.start(0, config = initVortexConfig(
          numThreads = 1, certFile = certs.cert, keyFile = certs.key))
        let c = h3Connect(int(srv.port), window = 16 * 1024)
        # Neither will it end the request, so the stream stays.
        let sid = c.start(headers(request("POST", "/heap")), fin = false)
        check c.waitFor(5, c.answer(sid).status == 200)
        let before = resident()
        check c.get("/heap/abort").body == "ok"
        check c.waitFor(5, c.answer(sid).reset == 0x102)
        # AddressSanitizer keeps for a while what is freed.
        check before - resident() > 40 shl 20 or getEnv("NIM_SANITIZE") != ""
        c.close()
        srv.close()

  suite "HTTP/3 client that moves":
    test "five times in a row, each time with a new connection id (#474)":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      for i in 1 .. 5:
        var moved = false
        check c.waitFor(5, (moved = moved or c.migrate(); moved))
        let answer = c.get("/")
        checkpoint "move " & $i
        check answer.body == "ok"
        check c.closed == -1
      c.close()
      srv.close()

    test "to a port that the kernel gives to another loop (#472)":
      # Which it does on Linux, by a hash of the address: eight ports all have the
      # loop of the first once in 65,000 runs. macOS has one socket get it all.
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 4, certFile = certs.cert, keyFile = certs.key))
      for aware in [false, true]:
        let c = h3Connect(int(srv.port))
        check c.get("/").body == "ok"
        for i in 1 .. 8:
          checkpoint "aware " & $aware & ", move " & $i
          if aware:
            var moved = false
            check c.waitFor(5, (moved = moved or c.migrate(); moved))
          else: c.rebind()
          require c.get("/").body == "ok"
          check c.closed == -1
          # Moves in quicker succession than ngtcp2 retires connection ids for end
          # one connection in fifteen, with CONNECTION_ID_LIMIT_ERROR.
          c.settle 50
        let big = c.finish(c.start(headers(request("GET", "/file"))), 60)
        check big.body.len == 4 shl 20
        c.close()
      srv.close()

  suite "HTTP/3 WebSockets that are not accepted yet (#514)":
    const
      window = 128 * 1024
      each = 60_000                      # one message, below the stream's window
      frame = "\x82\xfe" & char(each shr 8) & char(each and 255) & "\0\0\0\0"
    let cfg = initVortexConfig(numThreads = 1, certFile = certs.cert,
      keyFile = certs.key, h3StreamWindow = 64 * 1024, h3ConnWindow = window)

    proc connect8(c: H3Raw): seq[int64] =
      for _ in 1 .. 8:
        result.add c.start(headers(connectWs("/late")) &
                           data(frame & repeat('x', each)), fin = false)

    test "have one connection's window between them, and get all of it handled":
      var srv = app.start(0, config = cfg)
      let c = h3Connect(int(srv.port))
      let d = h3Connect(int(srv.port))
      let socks = c.connect8()
      c.settle 1000
      let held = parseInt(d.get("/late/held").body)
      check held > each
      check held <= window
      # The rest of them arrive once those are accepted and their bytes consumed.
      proc answered(): int =
        discard d.get("/late/accept")
        for id in socks:
          if c.answer(id).body.endsWith($each): inc result
      check c.waitFor(20, answered() == 8)
      check c.closed == -1
      c.close()
      d.close()
      srv.close()

    test "give it back when the client gives up on them":
      var srv = app.start(0, config = cfg)
      let c = h3Connect(int(srv.port))
      for _ in 1 .. 3:
        let socks = c.connect8()
        c.settle 300
        for id in socks: c.abandon(id)
        check c.finish(c.start(headers(request("POST", "/")) &
                               data(repeat('y', 200_000)))).body == "ok"
      check c.get("/late/forget").body == "ok"
      c.close()
      srv.close()

  suite "HTTP/3 WebSocket whose client does not acknowledge everything (#528)":
    const limit = 1024 * 1024
    let cfg = initVortexConfig(numThreads = 1, certFile = certs.cert,
      keyFile = certs.key, maxWsSendBacklog = limit)

    proc feed(c: H3Raw, id: int64, enough: proc (): bool): bool =
      ## Asks for more all the time.
      c.waitFor(60, (c.send(id, data("\x81\x81\0\0\0\0x")); enough()))

    test "is dropped once the server holds too much for it":
      fed.store(0)
      feedEnd.store(0)
      var srv = app.start(0, config = cfg)
      let c = h3Connect(int(srv.port), window = 1 shl 28)
      let id = c.start(headers(connectWs("/feed")), fin = false)
      c.neverTake(id, 100_000)
      check c.feed(id, proc (): bool = feedEnd.load != 0 or fed.load > 60 * limit)
      check feedEnd.load == 1006
      check fed.load in 17 * limit .. 18 * limit
      check c.get("/").body == "ok"
      c.close()
      srv.close()

    test "and one that does may have as much as it likes":
      fed.store(0)
      feedEnd.store(0)
      var srv = app.start(0, config = cfg)
      let c = h3Connect(int(srv.port))
      let id = c.start(headers(connectWs("/feed")), fin = false)
      check c.feed(id, proc (): bool = feedEnd.load != 0 or fed.load > 40 * limit)
      check feedEnd.load == 0
      c.close()
      srv.close()

  suite "HTTP/3 keepAliveTimeout (#473)":
    const idle = 3
    let cfg = initVortexConfig(numThreads = 1, certFile = certs.cert,
      keyFile = certs.key, keepAliveTimeout = idle, wsPingInterval = 0)

    proc seconds(since: MonoTime): float =
      (getMonoTime() - since).inMilliseconds.float / 1000

    proc closesInTime(c: H3Raw, since: MonoTime): bool =
      ## Is it closed, without an error, once idle for that time and not before?
      discard c.waitFor(4 * idle, c.closed != -1)
      let took = seconds(since)
      checkpoint "closed with " & $c.closed & " after " & $took & " s"
      c.closed == 0x100 and took >= idle.float and took < 3 * idle.float

    test "ends an idle connection, with or without a request before":
      var srv = app.start(0, config = cfg)
      var since = getMonoTime()
      let silent = h3Connect(int(srv.port))
      check silent.closesInTime(since)
      silent.close()
      let c = h3Connect(int(srv.port))
      for pause in [0, 2500, 2500]:            # requests start it again
        c.settle pause
        since = getMonoTime()
        check c.get("/").body == "ok"
      check c.closesInTime(since)
      c.close()
      srv.close()

    test "leaves a connection with work under way alone":
      var srv = app.start(0, config = cfg)
      let slow = h3Connect(int(srv.port))      # its handler works
      let quiet = h3Connect(int(srv.port))     # a stream with nothing to say
      let upload = h3Connect(int(srv.port))    # sends its body bit by bit
      let ws = h3Connect(int(srv.port))
      let answer = slow.start(headers(request("GET", "/slow")))
      let events = quiet.start(headers(request("GET", "/quiet")))
      let up = upload.start(headers(request("POST", "/")), fin = false)
      let sock = ws.start(headers(@[(":method", "CONNECT"), (":protocol", "websocket"),
        (":scheme", "https"), (":authority", "localhost"), (":path", "/ws"),
        ("sec-websocket-version", "13")]), fin = false)
      let began = getMonoTime()
      while seconds(began) < 8:                # /slow takes 9
        upload.send(up, data("x"))
        for c in [slow, quiet, upload, ws]: c.settle 20
      for c in [slow, quiet, upload, ws]: check c.closed == -1
      check quiet.answer(events).status == 200
      check ws.answer(sock).status == 200
      upload.send(up, "", fin = true)
      check upload.finish(up).body == "ok"
      let since = getMonoTime()
      check slow.finish(answer).body == "slow"
      check slow.closesInTime(since)
      for c in [slow, quiet, upload, ws]: c.close()
      srv.close()

    test "0 turns it off":
      var off = cfg
      off.keepAliveTimeout = 0
      var srv = app.start(0, config = off)
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.settle 5000
      check c.closed == -1
      c.close()
      srv.close()

  suite "HTTP/3 close":
    # The first packet with the CONNECTION_CLOSE is lost. The client sends again
    # what was not acknowledged, and has to hear of the close then (#485).
    proc loseTheClose(c: H3Raw) =
      c.deaf = true
      discard c.start(headers(request("GET", "/")))      # to be acknowledged

    test "is repeated after an error":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 4, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.loseTheClose()
      c.send(c.control, frame(4, ""))                    # a second SETTINGS
      check c.waitFor(5, c.dropped >= 1)
      c.settle 5
      c.deaf = false
      check c.waitFor(5, c.closed != -1)
      check c.closed == 0x105                            # H3_FRAME_UNEXPECTED
      c.close()
      srv.close()

    test "is repeated less and less":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.deaf = true
      c.send(c.control, frame(4, ""))
      check c.waitFor(5, c.dropped >= 1)
      let sid = c.open()
      let before = c.dropped
      for i in 0 ..< 60:                                 # a packet each
        c.send(sid, "x")
        c.poll(1)
      check c.dropped - before in 1 .. 8
      c.close()
      srv.close()

    test "reaches a client that lost packets while the server shuts down":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.loseTheClose()
      check c.waitFor(5, c.dropped >= 1)                 # the answer
      srv.requestShutdown()
      let answered = c.dropped
      check c.waitFor(5, c.dropped > answered)
      c.deaf = false
      check c.waitFor(5, c.closed != -1)
      check c.closed == 0x100                            # H3_NO_ERROR
      c.close()
      srv.close()

    test "tells the client when the server cannot go on (#527)":
      # Out of random bytes for a new connection id, as an example of an error that
      # ngtcp2 reports for a packet it was to build.
      let real = RAND_get_rand_method()
      var failing = real[]
      realBytes = real.bytes
      failing.bytes = proc (buf: ptr uint8, n: cint): cint {.cdecl.} =
        if noIds and n == 18: 0 else: realBytes(buf, n)
      discard RAND_set_rand_method(addr failing)
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      check c.get("/no-ids").body == "ok"
      var moved = false
      check c.waitFor(5, (moved = moved or c.migrate(); moved))   # asks for one
      check c.waitFor(5, c.closed != -1)
      check c.closed == 1                                # INTERNAL_ERROR
      c.close()
      srv.close()
      discard RAND_set_rand_method(real)

  suite "HTTP/3 graceful shutdown":
    test "a request past the last GOAWAY is rejected, the connection goes on":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, shutdownGrace = 4, certFile = certs.cert, keyFile = certs.key))
      let c = h3Connect(int(srv.port))
      let under = c.start(headers(request("GET", "/quiet")))
      check c.waitFor(5, c.answer(under).status == 200)
      let controls = c.serverControl
      srv.requestShutdown()
      check c.waitFor(5, c.serverControl > controls)
      c.settle 300                                       # and the second GOAWAY
      # H3_REQUEST_REJECTED: the client may send it again elsewhere (RFC 9114 5.2).
      check c.finish(c.start(headers(request("GET", "/"))), 2).reset == 0x010b
      check c.answer(under).reset == -1
      check c.closed == -1
      c.close()
      srv.close()

  suite "HTTP/3 handshake":
    test "a client that offers no ALPN protocol is refused (#475)":
      var srv = app.start(0, config = initVortexConfig(
        numThreads = 1, certFile = certs.cert, keyFile = certs.key))
      check connectWithoutAlpn(int(srv.port)) == 0x100 + 120
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.close()
      srv.close()

  removeFile(bigFile)
