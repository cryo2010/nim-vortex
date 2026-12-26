## The readiness phase of a graceful shutdown (#430): after a stop request the
## server goes on serving for `drainDelay`, new connections included, with
## `isDraining` already true, so a load balancer can see the readiness check fail
## before the listener closes. Also `isDraining` itself, from every kind of
## thread, before, during and after.

import std/[unittest, net, monotimes, os, strutils, atomics, httpcore]
from std/times import inMilliseconds
import vortex/[settings, request, server]
import vortex/http2/frames
import ./helper
import ./drainhelper
import ./h2client

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/readyz":
    if req.isDraining: res.send(Http503, "draining")
    else: res.send(Http200, "ready")
  of "/worker":
    req.blocking: res.send(Http200, $req.isDraining)
  else: res.send(Http200, "ok")

proc get(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

proc body(r: string): string =
  let at = r.find("\r\n\r\n")
  if at < 0: "" else: r[at + 4 .. ^1]

proc ms(since: MonoTime): int = int((getMonoTime() - since).inMilliseconds)

var watching: Atomic[bool]
var seen: Atomic[int]
var asker: Thread[pointer]
proc ask(v: pointer) {.thread.} =
  {.gcsafe.}:
    while watching.load:
      if cast[Vortex](v).isDraining: discard seen.fetchAdd(1)
      sleep(1)

suite "drainDelay and isDraining (#430)":
  test "new connections are served, and told, until the delay is over":
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 2, drainDelay = 4, shutdownGrace = 5)).start(0)
    let kept = connectTimeout(srv.port, 5000)     # a keep-alive connection
    kept.send("GET /readyz HTTP/1.1\r\nHost: x\r\n\r\n")
    check kept.readHttpResponse.body == "ready"
    check not srv.isDraining
    let t0 = getMonoTime()
    srv.requestShutdown()
    check srv.isDraining                           # at once
    kept.send("GET /readyz HTTP/1.1\r\nHost: x\r\n\r\n")
    let r = kept.readHttpResponse
    check "503" in r.head
    check r.body == "draining"
    check "connection: close" notin r.head.toLowerAscii
    for i in 0 ..< 8:                              # both loops, very likely
      check rawExchange(srv.port, get("/readyz")).body == "draining"
      check rawExchange(srv.port, get("/worker")).body == "true"
    var c = newH2TestConn(srv.port)
    c.sendHeaders(1)
    check c.readFrames(3000, until = proc(fr: seq[Frame]): bool =
      fr.hasResponse(1)).goaways.len == 0          # not told to leave yet
    check t0.ms < 3000
    check kept.waitForClose(tries = 20)            # the drain proper
    check t0.ms >= 3900
    kept.close()
    c.close()
    srv.close()
    check t0.ms < 9000                             # nothing left: no grace wait
    check srv.isDraining

  test "it comes on top of the hard timeout, which would detach the loops":
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1, drainDelay = 3, shutdownGrace = 1,
                       shutdownHardTimeout = 1)).start(0)
    let t0 = getMonoTime()
    srv.close()
    check t0.ms in 2900 .. 3800

  test "without a delay the drain begins at once":
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1)).start(0)
    let t0 = getMonoTime()
    srv.close()
    check t0.ms < 900

  test "isDraining: false before a start, true after the close, and per server":
    let srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1))
    check not srv.isDraining
    let other = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1)).start(0)
    srv.start(0)
    srv.close()
    check srv.isDraining
    check not other.isDraining
    srv.start(0)                                   # and once more
    check not srv.isDraining
    srv.close()
    other.close()

  test "isDraining from another thread while the server closes":
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 2)).start(0)
    watching.store(true)
    createThread(asker, ask, cast[pointer](srv))
    sleep(20)
    check seen.load == 0
    srv.close()
    check until(proc(): bool = seen.load > 0)
    watching.store(false)
    joinThread asker

  test "a negative delay is refused":
    expect CatchableError:
      discard newVortex(RequestHandler(handler),
        initVortexConfig(drainDelay = -1)).start(0)
