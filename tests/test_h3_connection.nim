## What an HTTP/3 connection does over its life, driven by a client that chooses
## its own window, moves to another port and loses packets (tests/h3client.nim).

import std/[unittest, httpcore, os, strutils]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  from vortex/http3/ngtcp2/backend import h3ConnOf, h3StreamUnsent

  let certs = makeCertPair("vortex_h3_conn_")
  let bigFile = getTempDir() / "vortex_h3_big_" & $getCurrentProcessId()
  writeFile(bigFile, "0123456789abcdef".repeat(4 * 65536))   # 4 MiB

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendFile(getTempDir() / "vortex_h3_big_" & $getCurrentProcessId()))
  app.get("/unsent/:sid", proc (req: Request, res: Response) {.gcsafe.} =
    ## Bytes the server holds for another stream of this connection.
    let conn = h3ConnOf(res.core, res.fd, res.gen)
    res.send(Http200, $h3StreamUnsent(conn, uint64(parseInt(req.param("sid"))))))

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
        let big = c.finish(c.start(headers(request("GET", "/file"))))
        check big.body.len == 4 shl 20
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
