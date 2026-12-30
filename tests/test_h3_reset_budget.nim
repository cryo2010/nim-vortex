## What counts towards `maxResetStreams` over HTTP/3: each request that the client
## gives up, or has the server give up, once (CVE-2023-44487, CVE-2025-8671). What
## the server ends for reasons of its own does not. The client is tests/h3client.nim.

import std/[unittest, httpcore, os, strutils, atomics]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_budget_")
  const
    budget = 3
    excessiveLoad = 0x0107
    messageError = 0x010e
  var started: Atomic[int]
  var kept {.threadvar.}: seq[(Request, Response)]    # the loop's

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  proc park(req: Request, res: Response) {.gcsafe.} =
    kept.add (req, res)                      # it runs on, whatever happens
    started.atomicInc
  proc open(req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    park(req, res)
  app.get("/park", park)
  app.post("/park", park, streaming = true)
  app.post("/buffered", park)
  app.post("/limited", park, streaming = true, maxBodySize = 10)
  app.post("/limited/open", open, streaming = true, maxBodySize = 10)
  proc early(req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "early")
    started.atomicInc
  app.post("/early", early, streaming = true, maxBodySize = 10)
  let bigFile = getTempDir() / "vortex_h3_budget_file"
  writeFile(bigFile, repeat('f', 4 shl 20))
  app.post("/file", proc (req: Request, res: Response) {.gcsafe.} =
    {.gcsafe.}: res.sendFile(bigFile), streaming = true, maxBodySize = 10)
  app.post("/buffered", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  proc aborts(req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    discard res.write("part")
    res.abort()
  app.get("/abort", aborts)
  app.post("/abort", aborts, streaming = true)
  app.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    let ws = req.acceptWebSocket()
    ws.abort())

  var config = initVortexConfig(numThreads = 1, certFile = certs.cert,
                                keyFile = certs.key, maxResetStreams = budget)
  var srv = app.start(0, config = config)
  let port = int(srv.port)
  config.responseTimeout = 1
  config.maxBodySize = 100_000
  config.h3ConnWindow = 100_000
  config.h3StreamWindow = 100_000
  var hasty = app.start(0, config = config)
  let hastyPort = int(hasty.port)
  config.responseTimeout = 0
  config.maxResetStreams = 0
  var unlimited = app.start(0, config = config)
  let unlimitedPort = int(unlimited.port)
  config.maxResetStreams = budget
  config.bodyTimeout = 1
  var strict = app.start(0, config = config)
  let strictPort = int(strict.port)

  proc startHandler(c: H3Raw, verb, path: string,
                    more: openArray[(string, string)] = [], fin = false): int64 =
    ## A request whose handler has started.
    let before = started.load
    result = c.start(headers(request(verb, path, more)), fin)
    doAssert c.waitFor(5, started.load > before), "no handler"

  template counts(act: untyped) =
    ## Does what `act` does with a connection `c` count, and no more than once?
    block:
      let c {.inject.} = h3Connect(port)
      for n in 1 .. budget:
        act
        c.settle(50)
        checkpoint "after " & $n
        check c.closed == -1
      check c.get("/").body == "ok"
      act
      check c.waitFor(5, c.closed != -1)
      check c.closed == excessiveLoad
      c.close()

  template free(act: untyped) =
    ## `act` does not count.
    block:
      let c {.inject.} = h3Connect(port)
      for _ in 1 .. budget * 3: act
      c.settle(50)
      check c.closed == -1
      check c.get("/").body == "ok"
      c.close()

  suite "the HTTP/3 reset budget":
    test "a client that gives up its request":
      counts: c.abandon(c.startHandler("GET", "/park", fin = true))
      counts: c.abandon(c.startHandler("POST", "/park"))

    test "an upload refused while its handler runs":
      counts:
        let id = c.startHandler("POST", "/limited")
        c.send(id, data("eleven byte"))
        let got = c.finish(id)
        check got.status == 413 or c.closed != -1

    test "the client's reset after a 413 is not another one":
      counts:
        let id = c.startHandler("POST", "/limited")
        c.send(id, data("eleven byte"))
        c.poll(0)                            # sent; the answer is not read yet
        c.abandon(id)

    test "an upload over its limit while the response is under way":
      counts:
        let id = c.startHandler("POST", "/limited/open")
        c.send(id, data("eleven byte"))
        check c.finish(id).reset == 0x010c or c.closed != -1

    test "a body that does not match its content-length":
      for (bytes, fin) in {data("123456"): false, data("1234"): true}:
        counts:
          let id = c.startHandler("POST", "/park", {"content-length": "5"})
          c.send(id, bytes, fin)
          check c.finish(id).reset == messageError or c.closed != -1

    test "malformed trailers, and trailers over maxHeaderSize":
      for (fields, code) in {@[("te", "gzip")]: messageError,
                             @[("a", repeat('a', 100_000))]: excessiveLoad}:
        counts:
          let id = c.startHandler("POST", "/park")
          c.send(id, data("abc") & headers(fields), fin = true)
          check c.finish(id).reset == code or c.closed != -1

    test "a malformed request counts though its handler never starts":
      counts:
        let id = c.start(headers({":method": "GET"}))
        check c.finish(id).reset == messageError or c.closed != -1
      counts:
        let id = c.start(headers(request("POST", "/buffered")) & data("abc") &
          headers({"te": "gzip"}))
        check c.finish(id).reset == messageError or c.closed != -1

    test "maxResetStreams = 0 sets no limit":
      let c = h3Connect(unlimitedPort)
      for _ in 1 .. budget * 3:
        c.abandon(c.startHandler("GET", "/park", fin = true))
      c.settle(50)
      check c.closed == -1
      check c.get("/").body == "ok"
      c.close()

    test "an upload refused before its handler started does not count":
      free:
        let got = c.finish(c.start(headers(request("POST", "/limited",
          {"content-length": "11"})) & data("eleven byte")))
        check got.status == 413
      free:                                  # nor if it was queued already
        let got = c.finish(c.start(headers(request("POST", "/limited")) &
          data("eleven byte"), fin = false))
        check got.status == 413

    test "nor does one that was answered before it went over":
      free:
        let id = c.startHandler("POST", "/early")
        c.send(id, data("eleven byte"))
        check c.finish(id).body == "early"

    test "nor while a file, the whole answer, goes out":
      let c = h3Connect(port, window = 20_000)
      for _ in 1 .. budget * 3:
        let id = c.start(headers(request("POST", "/file")), fin = false)
        check c.waitFor(5, c.answer(id).status == 200)
        c.send(id, data("eleven byte"))
        check c.waitFor(5, c.answer(id).reset == 0x010c)
      c.settle(50)
      check c.closed == -1
      c.close()

    test "nor an upload for which the connection has no memory left":
      let c = h3Connect(hastyPort)
      var ids: seq[int64]
      for _ in 1 .. budget * 3:
        ids.add c.start(headers(request("POST", "/buffered")) & varint(0) &
          varint(60_000) & repeat('x', 30_000), fin = false)
        c.settle(20)
      c.settle(100)
      var refused = 0
      for id in ids:
        if c.answer(id).reset == 0x010b: inc refused
      check refused > budget
      check c.closed == -1
      c.close()

    test "nor a request that came after the final GOAWAY":
      var stopping = app.start(0, config = initVortexConfig(numThreads = 1,
        certFile = certs.cert, keyFile = certs.key, maxResetStreams = budget,
        shutdownGrace = 8))
      let c = h3Connect(int(stopping.port))
      let live = c.startHandler("POST", "/park")       # keeps the connection
      c.deaf = true                                    # it has not seen the GOAWAY
      stopping.requestShutdown()
      c.settle(700)
      var ids: seq[int64]
      for _ in 1 .. budget + 2: ids.add c.start(headers(request("GET", "/")))
      c.poll(0)
      c.deaf = false
      for id in ids: check c.waitFor(5, c.answer(id).reset == 0x010b)
      c.settle(100)
      check c.closed == -1
      check not c.answer(live).ended
      c.close()
      stopping.close()

    test "nor a response that the application aborts":
      free: check c.get("/abort").reset == 0x0102
      free:
        let id = c.start(headers(request("POST", "/abort")), fin = false)
        check c.finish(id).reset == 0x0102

    test "nor a WebSocket that it aborts":
      free:
        let id = c.start(headers(connectWs("/ws")), fin = false)
        check c.finish(id).reset == 0x010c

    test "nor a 503 for a handler that takes too long":
      let c = h3Connect(hastyPort)
      var ids: seq[int64]
      for n in 1 .. budget * 3:
        ids.add c.startHandler("POST", "/park", fin = true)
        ids.add c.startHandler("GET", "/park", fin = true)
      for id in ids: check c.finish(id).status == 503
      c.settle(50)
      check c.closed == -1
      check c.get("/").body == "ok"
      c.close()

    test "nor an upload that is cut because it stands still":
      let c = h3Connect(strictPort)
      var ids: seq[int64]
      for n in 1 .. budget * 3: ids.add c.startHandler("POST", "/park")
      for id in ids: check c.finish(id).reset == 0x010c
      c.settle(50)
      check c.closed == -1
      check c.get("/").body == "ok"
      c.close()

  srv.close()
  hasty.close()
  unlimited.close()
  strict.close()
