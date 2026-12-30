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
  app.post("/limited", park, streaming = true, maxBodySize = 10)
  app.post("/limited/open", open, streaming = true, maxBodySize = 10)
  proc early(req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "early")
    started.atomicInc
  app.post("/early", early, streaming = true, maxBodySize = 10)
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
  var hasty = app.start(0, config = config)
  let hastyPort = int(hasty.port)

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

  srv.close()
  hasty.close()
