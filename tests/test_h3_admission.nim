## Which HTTP/3 connections the server takes, and for how long it waits for a client
## that does not complete the handshake. The client is tests/h3client.nim.

import std/[unittest, httpcore, monotimes, times, os]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_admission_")
  const cap = 4
  const headerTimeout = 2

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  var srv = app.start(0, config = initVortexConfig(numThreads = 1,
    certFile = certs.cert, keyFile = certs.key, maxConnections = cap,
    headerTimeout = headerTimeout, keepAliveTimeout = 30))
  let port = int(srv.port)

  proc served(c: H3Raw): bool =
    discard c.waitFor(5, c.handshaked or c.closed != -1)
    c.handshaked

  suite "HTTP/3 connections at maxConnections":
    test "handshakes that are not completed make room after headerTimeout":
      let began = getMonoTime()
      var stuck: seq[H3Raw]
      for _ in 1 .. cap: stuck.add h3Knock(port)
      while true:                 # well before keepAliveTimeout, not before headerTimeout
        let c = h3Knock(port)
        let ok = c.served
        c.close()
        if ok: break
        if getMonoTime() - began > initDuration(seconds = 15): break
        sleep 200
      let took = (getMonoTime() - began).inMilliseconds
      checkpoint $took & " ms"
      check took >= headerTimeout * 1000 - 100
      check took < 10_000
      for c in stuck: c.close()

    test "a connection that completed it stays":
      let c = h3Connect(port)
      c.settle(headerTimeout * 1000 + 1500)
      check c.get("/").body == "ok"
      c.close()

  srv.close()
