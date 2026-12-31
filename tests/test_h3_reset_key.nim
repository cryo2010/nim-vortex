## Two servers with the same h3ResetKey, as when a new process takes over the port of
## the old one: a client whose packets reach the wrong one is told at once. One server
## is on all interfaces; the other, on 127.0.0.1 and the same port, gets all that its
## clients send from then on, as if the kernel had chosen another socket for them.

import std/[unittest, httpcore, strutils, atomics, os]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_reset_key_")
  var held, release: Atomic[bool]
  proc handler(req: Request, res: Response) {.gcsafe.} =
    if req.path == "/hold":
      req.blocking:
        held.store true
        while not release.load: sleep 5
    res.send(Http200, "ok")

  proc serve(key: string, loops = 1, address = "", port = 0): Vortex =
    newVortex(RequestHandler(handler), initVortexConfig(numThreads = loops,
      address = address, certFile = certs.cert, keyFile = certs.key,
      h3ResetKey = key)).start(port)

  const key = repeat('k', 32)
  let old = serve(key)

  proc beside(server: Vortex, key: string, loops = 1): Vortex =
    serve(key, loops, "127.0.0.1", int(server.port))

  proc wasReset(c: H3Raw): bool =
    ## The client got a stateless reset within a second or two of a request.
    discard c.start(headers(request("GET", "/")))
    c.waitFor(2, c.stateless)

  proc takeOver(newKey: string, loops = 1): bool =
    ## Is a client of `old` reset by a server that starts beside it?
    let c = h3Connect(int(old.port))
    check c.get("/").body == "ok"
    c.settle 100
    let server = old.beside(newKey, loops)
    result = c.wasReset
    c.close()
    server.close()

  suite "h3ResetKey":
    test "the server that takes over resets the connections of the one before":
      for loops in [1, 3]:
        check takeOver(key, loops)

    test "and one with fewer loops":
      let before = serve(key, loops = 4)
      var clients: seq[H3Raw]
      for _ in 1 .. 8:                  # by a hash, so some are with a later loop
        let c = h3Connect(int(before.port))
        check c.get("/").body == "ok"
        c.settle 50
        clients.add c
      let next = before.beside(key)
      for c in clients:
        check c.wasReset
        c.close()
      next.close()
      before.close()

    test "nothing without a key, or with another one":
      for other in ["", repeat('x', 32)]:
        check not takeOver(other)

    test "nothing from a server that is about to leave":
      # The sockets of its loops close one after the other, and each time the kernel may
      # give it a packet of a client that the server beside it has.
      let c = h3Connect(int(old.port))
      check c.get("/").body == "ok"
      c.settle 100
      var leaving = old.beside(key, loops = 3)
      let busy = h3Connect(int(leaving.port))
      let request = busy.start(headers(request("GET", "/hold")))
      check busy.waitFor(10, held.load)
      leaving.requestShutdown()
      busy.settle 1500                  # until each loop has seen it
      check not c.wasReset
      release.store true
      check busy.finish(request).body == "ok"
      busy.close()
      leaving.close()
      check c.get("/").body == "ok"     # as if nothing had been
      c.close()

    test "nothing from a server on another port":
      let other = serve(key)
      let c = h3Connect(int(old.port))
      check c.get("/").body == "ok"
      c.settle 100
      c.aim(int(other.port))
      check not c.wasReset
      c.close()
      other.close()

    test "nothing to somebody at another address":
      # Who has seen a packet of a client must not get a reset for it.
      let c = h3Connect(int(old.port))
      check c.get("/").body == "ok"
      c.settle 100
      let next = old.beside(key)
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
