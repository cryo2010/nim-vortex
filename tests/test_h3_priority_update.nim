## PRIORITY_UPDATE over HTTP/3 (RFC 9218 7.2, #464). Browsers send one when a page
## changes what it needs first, so for streams that are open or already over. The
## server closed the connection with H3_ID_ERROR.

import std/[unittest, httpcore, os]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_prio_")

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      sleep 400
      res.send(Http200, "slow"))
  var srv = app.start(0, config = initVortexConfig(numThreads = 1, certFile = certs.cert,
                                          keyFile = certs.key,
                                          maxConcurrentStreams = 4))

  proc priority(id: int64, value = "u=1,i"): string =
    frame(0xF0700, varint(uint64(id)) & value)

  suite "PRIORITY_UPDATE over HTTP/3":
    test "for a stream that is open, over or not there yet":
      let c = h3Connect(int(srv.port))
      let done = c.start(headers(request("GET", "/")))
      check c.finish(done).body == "ok"
      let slow = c.start(headers(request("GET", "/slow")))
      let other = c.start(headers(request("GET", "/slow")))
      c.settle 100
      c.send(c.control, priority(slow))
      c.send(c.control, priority(done))
      c.send(c.control, priority(other + 4))
      check c.finish(slow).body == "slow"
      check c.finish(other).body == "slow"
      check c.closed == -1
      check c.get("/").body == "ok"
      c.close()

    test "the streams allowed grow as requests finish":
      let c = h3Connect(int(srv.port))
      var last: int64
      for i in 0 ..< 12:                 # three times what one may have open
        last = c.start(headers(request("GET", "/")))
        check c.finish(last).body == "ok"
        c.settle 20                      # the grant for the next one
        c.send(c.control, priority(last))
        c.send(c.control, priority(last + 4))
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()

    test "for a stream the client may not open, it is still an error":
      let c = h3Connect(int(srv.port))
      check c.get("/").body == "ok"
      c.send(c.control, priority(4 * 1000))
      check c.waitFor(5, c.closed != -1)
      check c.closed == 0x0108           # H3_ID_ERROR
      c.close()

  srv.close()
