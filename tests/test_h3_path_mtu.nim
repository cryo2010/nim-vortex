## Paths that take smaller packets than HTTP/3 connections send. The client is
## tests/h3client.nim, which can lose the big ones.

import std/[unittest, httpcore, strutils, monotimes, times]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_mtu_")
  const size = 3_000_000

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, repeat('x', size)))
  var srv = app.start(0, config = initVortexConfig(numThreads = 1,
    certFile = certs.cert, keyFile = certs.key))
  let port = int(srv.port)

  suite "the path MTU of an HTTP/3 connection":
    test "a path that takes less than before gets smaller packets":
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/big")))
      check c.waitFor(10, c.received(id).len > size div 4)
      check c.pathLimit(1250) > 1250              # else nothing would get lost
      let began = getMonoTime()
      let got = c.finish(id, 20)
      checkpoint $(getMonoTime() - began).inMilliseconds & " ms"
      check got.ended
      check got.body.len == size
      check got.body.count('x') == size
      # And the next response has no wait.
      let again = getMonoTime()
      check c.get("/big").body.len == size
      check getMonoTime() - again < initDuration(milliseconds = 900)
      # On another path big ones are tried again.
      c.pathLimit()
      check c.migrate()
      check c.get("/big").body.len == size
      check c.waitFor(10, c.get("/big").body.len == size and c.pathLimit() > 1250)
      c.close()

    test "a client that is silent for a while loses nothing":
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/big")))
      check c.waitFor(10, c.received(id).len > size div 4)
      c.deaf = true
      c.settle 2500
      c.deaf = false
      let got = c.finish(id, 20)
      check got.body.len == size and got.ended
      check c.get("/").body == "ok"
      c.close()

  srv.close()
