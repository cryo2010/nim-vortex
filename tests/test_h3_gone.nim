## An HTTP/3 connection that is gone while the server still works for it, and one
## that fails while the application is being called (tests/h3client.nim).

import std/[unittest, httpcore, os, strutils, atomics, posix, monotimes, times]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client

  let certs = makeCertPair("vortex_h3_gone_")
  const limit = 64 * 1024

  var kept {.threadvar.}: seq[(Request, Response)]    # the loop's
  var parked, gone, handled, bodyEnds: Atomic[int]
  var release: Atomic[bool]

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.post("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/block", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} = gone.atomicInc)
    req.blocking:
      while not release.load: sleep 5
      res.send(Http200, "done"))
  app.get("/work", proc (req: Request, res: Response) {.gcsafe.} =
    let began = getMonoTime()
    while getMonoTime() - began < initDuration(milliseconds = 100): discard
    res.send(Http200, "ok"))
  proc park(req: Request, res: Response) {.gcsafe.} =
    kept.add (req, res)
    parked.atomicInc
  app.addRoute(HttpConnect, "/late", park)
  app.get("/late", park)
  app.get("/open", proc (req: Request, res: Response) {.gcsafe.} =
    res.sendHead(Http200, "text/plain")
    park(req, res))
  app.addRoute(HttpConnect, "/ws", proc (req: Request, res: Response) {.gcsafe.} =
    handled.atomicInc
    let ws = req.acceptWebSocket()
    discard ws.isAlive)
  app.get("/use", proc (req: Request, res: Response) {.gcsafe.} =
    ## All that an application may still do with a request whose client is gone.
    var report = ""
    for (r, s) in kept:
      report.add r.path & " write=" & $s.write("more") &
        " queued=" & $s.bufferedAmount & "\n"
      discard r.acceptWebSocket().isAlive
      r.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        if last: bodyEnds.atomicInc)
      r.ackBody(10)
      s.earlyHints(["</a.css>; rel=preload"])
      s.setPriority(1)
      s.onDrain(proc (res: Response) {.gcsafe.} = discard)
      s.sendHead(Http200, "text/plain")
      discard s.write("more")
      s.finish()
      s.send(Http200, "late")
      s.sendFile(getAppFilename())
      s.abort()
    kept.setLen 0
    res.send(Http200, report))

  template eventually(cond: untyped): bool =
    for _ in 1 .. 1000:
      if cond: break
      sleep 10
    cond

  proc start(): auto =
    for v in [addr parked, addr gone, addr handled, addr bodyEnds]:
      v[].store 0
    release.store false
    app.start(0, config = initVortexConfig(numThreads = 1, workerThreads = 4,
      certFile = certs.cert, keyFile = certs.key, maxBodySize = limit))

  suite "an HTTP/3 connection that is gone under a blocking body (#511)":
    test "its requests can still be used, to no effect":
      var srv = start()
      let c = h3Connect(int(srv.port))
      discard c.start(headers(request("GET", "/block")))
      discard c.start(headers(connectWs("/late")), fin = false)
      discard c.start(headers(request("GET", "/late")))
      discard c.start(headers(request("GET", "/open")))
      check c.waitFor(10, parked.load == 3)
      c.leave()
      check eventually(gone.load == 1)
      let d = h3Connect(int(srv.port))
      check d.get("/use").body ==
                      "/late write=false queued=0\n" &
                      "/late write=false queued=0\n" &
                      "/open write=false queued=0\n"
      release.store true
      check d.get("/").body == "ok"
      c.close()
      d.close()
      srv.close()

    test "a request that still waited for its turn is dropped":
      # Each of the three takes the loop's turn. The close is read ahead of the
      # second, and the connection is gone before the third.
      var srv = start()
      let c = h3Connect(int(srv.port))
      discard c.start(headers(request("GET", "/block")))
      c.settle 200
      for _ in 1 .. 3: discard c.start(headers(request("GET", "/work")))
      discard c.start(headers(connectWs("/ws")), fin = false)
      c.poll 1
      c.leave()
      check eventually(gone.load == 1)
      let d = h3Connect(int(srv.port))
      check d.get("/").body == "ok"
      check handled.load == 0
      release.store true
      c.close()
      d.close()
      srv.close()
