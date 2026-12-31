## A client that resets its side of an HTTP/3 request before the end of it, and what
## the server lets go of. The client is tests/h3client.nim.

import std/[unittest, httpcore, strutils, atomics]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_reset_")
  const incomplete = 0x010d    # H3_REQUEST_INCOMPLETE
  const decoderStream = 11     # the server's third one, for QPACK acknowledgements

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.post("/upload", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "whole"))

  var started, left, cutShort, closedWs: Atomic[int]
  var kept {.threadvar.}: seq[(Request, Response)]    # the loop's
  proc keep(req: Request, res: Response) {.gcsafe.} =
    kept.add (req, res)
    started.atomicInc
  proc watch(req: Request) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} = left.atomicInc)
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      if last and not req.bodyComplete: cutShort.atomicInc, manualAck = true)
  app.post("/park", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch()
    keep(req, res), streaming = true)
  app.post("/open", proc (req: Request, res: Response) {.gcsafe.} =
    req.watch()
    res.sendHead(Http200, "text/plain")
    discard res.write("early ")
    keep(req, res), streaming = true)
  app.post("/unread", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    discard res.write("early ")
    keep(req, res), streaming = true)
  app.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
      closedWs.store(int(code))
    started.atomicInc)

  var config = initVortexConfig(numThreads = 1, certFile = certs.cert,
                                keyFile = certs.key, maxConcurrentStreams = 4,
                                bodyTimeout = 2)
  config.h3ConnWindow = 100_000
  config.h3StreamWindow = 100_000
  var srv = app.start(0, config = config)
  let port = int(srv.port)

  proc cancelled(c: H3Raw, id: int64): bool =
    ## Has the server said that it reads no more field sections of the stream?
    let told = c.received(decoderStream)
    told.len > 1 and char(0x40 or id) in told[1 .. ^1]

  suite "a request that the client resets":
    test "releases the QPACK entries of field sections that are not read":
      # RFC 9204 2.2.2.2. One without a dynamic table reference is not acknowledged
      # otherwise, so all there is on the stream are the cancellations.
      let head = headers(request("POST", "/upload"))
      let c = h3Connect(port)
      for cut in [0, 1, 30, head.len - 1, head.len]:
        let id = c.start(head[0 ..< cut], fin = false)
        c.settle 20
        check not c.cancelled(id)
        c.resetOurs(id)
        checkpoint "after " & $cut & " bytes"
        check c.waitFor(2, c.cancelled(id))
      check c.get("/").body == "ok"
      c.close()

    test "ends it, and gives back its stream and its flow control credit":
      # Three times the streams that one connection may have open, and the bytes.
      let c = h3Connect(port)
      let gone = left.load
      let ends = cutShort.load
      for i in 1 .. 12:
        let before = started.load
        let id = c.start(headers(request("POST", "/park")) & data(repeat('x', 25_000)),
                         fin = false)
        check c.waitFor(5, started.load > before)
        c.settle 20                             # for the body
        c.resetOurs(id)
        check c.finish(id, 5).reset == incomplete
        check c.waitFor(5, left.load == gone + i)
        check cutShort.load == ends + i
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()

    test "ends one that has no handler yet":
      let c = h3Connect(port)
      let head = headers(request("POST", "/upload"))
      for bytes in ["", head[0 ..< 20], head, head & data(repeat('x', 25_000))]:
        for _ in 1 .. 5:
          let id = c.start(bytes, fin = false)
          c.settle 10
          c.resetOurs(id)
          check c.finish(id, 5).reset == incomplete
      check c.get("/").body == "ok"
      c.close()

    test "ends a WebSocket":
      let c = h3Connect(port)
      let before = started.load
      let id = c.start(headers(connectWs("/ws")), fin = false)
      check c.waitFor(5, started.load > before)
      c.resetOurs(id)
      check c.waitFor(5, closedWs.load == 1006)
      check c.finish(id, 5).reset == incomplete
      c.close()

    test "leaves the answer alone that has begun, for longer than bodyTimeout":
      let c = h3Connect(port)
      let gone = left.load
      let ends = cutShort.load
      let before = started.load
      let id = c.start(headers(request("POST", "/open")) & data("part"), fin = false)
      check c.waitFor(5, started.load > before)
      c.resetOurs(id)
      check c.waitFor(5, cutShort.load == ends + 1)
      check c.waitFor(2, c.cancelled(id))         # not only once the answer is over
      c.settle 5_000
      check left.load == gone
      discard srv.loops[0].post("", proc (_: string) {.gcsafe.} =
        let res = kept[^1][1]
        discard res.write("late")
        res.finish())
      let got = c.finish(id, 5)
      check (got.body, got.ended, got.reset) == ("early late", true, -1'i64)
      c.close()

    test "ends the body for a sink that is registered after it":
      let c = h3Connect(port)
      let before = started.load
      let ends = cutShort.load
      let id = c.start(headers(request("POST", "/unread")) & data("part"), fin = false)
      check c.waitFor(5, started.load > before)
      c.resetOurs(id)
      check c.waitFor(2, c.cancelled(id))
      discard srv.loops[0].post("", proc (_: string) {.gcsafe.} =
        let (req, res) = kept[^1]
        req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
          if last and not req.bodyComplete:
            cutShort.atomicInc
            res.finish()))
      check c.waitFor(2, cutShort.load == ends + 1)
      check c.finish(id, 5).body == "early "
      c.close()

    test "says nothing of a request that was read to its end":
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/")))
      check c.finish(id).body == "ok"
      c.settle 50
      check not c.cancelled(id)
      c.close()

  srv.close()
