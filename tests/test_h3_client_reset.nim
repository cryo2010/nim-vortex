## A client that resets its side of an HTTP/3 request before the end of it, and what
## the server lets go of. The client is tests/h3client.nim.

import std/[unittest, httpcore, strutils]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_reset_")
  const decoderStream = 11     # the server's third one, for QPACK acknowledgements

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.post("/upload", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "whole"))

  var config = initVortexConfig(numThreads = 1, certFile = certs.cert,
                                keyFile = certs.key)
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

    test "says nothing of a request that was read to its end":
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/")))
      check c.finish(id).body == "ok"
      c.settle 50
      check not c.cancelled(id)
      c.close()

  srv.close()
