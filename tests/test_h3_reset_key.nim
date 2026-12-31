## Two servers with the same h3ResetKey, as when a new process takes over the port of
## the old one: a client whose packets reach the wrong one is told at once. The client
## is tests/h3client.nim; it switches the server's port under the connection, which
## to the server is the same as the kernel's choice of another socket.

import std/[unittest, httpcore, strutils]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_reset_key_")
  proc handler(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "ok")

  proc serve(key: string, loops = 1): Vortex =
    newVortex(RequestHandler(handler), initVortexConfig(numThreads = loops,
      certFile = certs.cert, keyFile = certs.key, h3ResetKey = key)).start(0)

  const key = repeat('k', 32)
  let old = serve(key)

  proc wasReset(c: H3Raw): bool =
    ## The client got a stateless reset within a second or two of a request.
    discard c.start(headers(request("GET", "/")))
    c.waitFor(2, c.stateless)

  template takeOver(server: Vortex, expected: bool) =
    let c = h3Connect(int(old.port))
    check c.get("/").body == "ok"
    c.settle 100
    c.aim(int(server.port))
    check c.wasReset == expected
    c.close()
    server.close()

  suite "h3ResetKey":
    test "the server that takes over resets the connections of the one before":
      for loops in [1, 3]:
        takeOver(serve(key, loops), expected = true)

    test "and one with fewer loops":
      var before = serve(key, loops = 4)
      var next = serve(key)
      for _ in 1 .. 8:                  # by a hash, so some are with a later loop
        let c = h3Connect(int(before.port))
        check c.get("/").body == "ok"
        c.settle 50
        c.aim(int(next.port))
        check c.wasReset
        c.close()
      next.close()
      before.close()

    test "nothing without a key, or with another one":
      for other in ["", repeat('x', 32)]:
        takeOver(serve(other), expected = false)

    test "nothing to somebody at another address":
      # Who has seen a packet of a client must not get a reset for it.
      var next = serve(key)
      let c = h3Connect(int(old.port))
      check c.get("/").body == "ok"
      c.settle 100
      c.aim(int(next.port))
      c.rebind()                      # another port of its own, the same ids
      check not c.wasReset
      c.close()
      next.close()

    test "a client of the server itself is not reset":
      let c = h3Connect(int(old.port))
      for _ in 1 .. 3: check c.get("/").body == "ok"
      check c.migrate()
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()

    test "a key that is too short is refused":
      expect CatchableError: discard serve("short")

  old.close()
