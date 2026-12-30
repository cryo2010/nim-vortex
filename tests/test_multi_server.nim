## Multiple Server instances in one process must be independent: stopping or
## starting one must not stop the other or make a waitFor hang (regression for
## the former single process-global stop flag).

import std/[unittest, net, nativesockets, httpcore, strutils]
from std/posix import Sockaddr_in6, SO_REUSEPORT, bindSocket, setsockopt, SockLen
import std/httpclient except Response
import vortex/[settings, request, server]

proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok")

proc get(port: Port, host = "127.0.0.1"): string =
  var c = newHttpClient()
  defer: c.close()
  try: c.getContent("http://" & host & ":" & $port & "/")
  except CatchableError: "ERR"

suite "multiple servers are independent":
  test "closing one server leaves the other serving":
    let a = newVortex(RequestHandler(handler),
                      initVortexConfig(numThreads = 1)).start(0)
    let b = newVortex(RequestHandler(handler),
                      initVortexConfig(numThreads = 1)).start(0)
    check get(a.port) == "ok"
    check get(b.port) == "ok"
    a.close()                      # must stop only a
    check get(b.port) == "ok"      # b keeps serving
    b.close()

  test "starting a new server does not prevent stopping an old one":
    let a = newVortex(RequestHandler(handler),
                      initVortexConfig(numThreads = 1)).start(0)
    check get(a.port) == "ok"
    # A second start (which resets its own flag) used to clear the shared flag
    # and could make a.close() block forever. It must not.
    let b = newVortex(RequestHandler(handler),
                      initVortexConfig(numThreads = 1)).start(0)
    a.close()                      # returns promptly
    check get(b.port) == "ok"
    b.close()

suite "two servers on one port (#501)":
  proc other(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "other")
  proc config(address = "", threads = 2): VortexConfig =
    initVortexConfig(numThreads = threads, address = address)

  test "the second start fails, and costs the first no connection":
    let a = newVortex(RequestHandler(handler), config()).start(0)
    for address in ["", "0.0.0.0", "::"]:
      for _ in 0 ..< 3:
        var message = ""
        try:
          let b = newVortex(RequestHandler(other), config(address)).start(int(a.port))
          b.close()
        except OSError as e: message = e.msg
        check "port " & $a.port & " is served by another server" in message
        for _ in 0 ..< 10: check get(a.port) == "ok"
    a.close()
    let b = newVortex(RequestHandler(other), config()).start(int(a.port))
    check get(b.port) == "other"
    b.close()

  test "one that was asked to stop has a successor, still serving or not":
    var conf = config()
    conf.drainDelay = 3
    let a = newVortex(RequestHandler(handler), conf).start(0)
    a.requestShutdown()
    let b = newVortex(RequestHandler(other), config()).start(int(a.port))
    a.waitFor()
    for _ in 0 ..< 10: check get(b.port) == "other"
    b.close()

  test "another address on the same port is another matter":
    let a = newVortex(RequestHandler(handler), config("127.0.0.1")).start(0)
    var b: Vortex
    try: b = newVortex(RequestHandler(other), config("::1")).start(int(a.port))
    except OSError as e: checkpoint e.msg      # a host without IPv6
    if b != nil:
      check get(a.port) == "ok"
      b.close()
    a.close()

  test "a specific address beside the wildcard gets all of its connections (#501)":
    for wild in ["", "0.0.0.0"]:
      for wildFirst in [true, false]:
        let first = newVortex(RequestHandler(if wildFirst: handler else: other),
                              config(if wildFirst: wild else: "127.0.0.1")).start(0)
        let second = newVortex(RequestHandler(if wildFirst: other else: handler),
                               config(if wildFirst: "127.0.0.1" else: wild))
                       .start(int(first.port))
        for _ in 0 ..< 20: check get(first.port) == "other"
        if wild == "":
          # The other addresses remain the wildcard's; "ERR": a host without IPv6.
          for _ in 0 ..< 5: check get(first.port, "[::1]") in ["ok", "ERR"]
        second.close()
        # Nothing was taken from the first by the second coming and going.
        check get(first.port) == (if wildFirst: "ok" else: "other")
        first.close()

  test "another process may share the port, for a restart without a gap":
    let a = newVortex(RequestHandler(handler), config()).start(0)
    # What a second process has is a socket this one does not know.
    let s = createNativeSocket(posix.AF_INET6, posix.SOCK_STREAM, 0)
    var one = cint(1)
    discard setsockopt(s, SOL_SOCKET, SO_REUSEPORT, addr one, SockLen(sizeof(one)))
    discard setsockopt(s, SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one)))
    var sa: Sockaddr_in6
    sa.sin6_family = typeof(sa.sin6_family)(posix.AF_INET6)
    sa.sin6_port = nativesockets.htons(uint16(a.port))
    let shared = bindSocket(s, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa)))
    if shared == 0:
      let b = newVortex(RequestHandler(other), config())
      expect OSError: discard b.start(int(a.port))
      a.close()
      let c = newVortex(RequestHandler(other), config()).start(int(a.port))
      s.close()             # it does not listen, but macOS sends it connections
      check get(c.port) == "other"
      c.close()
    else: s.close()

suite "config validation":
  test "keyFile without certFile is rejected (would serve plaintext)":
    expect CatchableError:
      let s = newVortex(RequestHandler(handler),
                        initVortexConfig(keyFile = "/x/key.pem")).start(0)
      s.close()

  test "negative limits are rejected":
    expect CatchableError:
      let s = newVortex(RequestHandler(handler),
                        initVortexConfig(maxBodySize = -1)).start(0)
      s.close()

echo "multi-server ok"
