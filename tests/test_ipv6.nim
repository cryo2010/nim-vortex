## The default bind is dual-stack ("::"), so one server accepts both IPv4
## (via IPv4-mapped addresses) and IPv6 clients on the same port. IPv4 is
## always asserted; the IPv6 leg asserts a 200 when IPv6 loopback is usable
## and otherwise notes a skip (a host without IPv6 falls back to IPv4-only).

import std/[unittest, net, strutils, httpcore]
import vortex/[settings, request, server]
when defined(macosx):
  import std/nativesockets
  import vortex/eventloop

proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok")

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1)).start(0)
let port = srv.port

proc getStatus(family: Domain, host: string): string =
  ## Connect with the given address family and return the response status line.
  let s = newSocket(domain = family)
  defer: s.close()
  s.connect(host, port)
  s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
  s.recvLine(timeout = 2000)

proc ipv6LoopbackUsable(): bool =
  ## True if we can create and connect an IPv6 loopback socket at all.
  try:
    let s = newSocket(domain = AF_INET6)
    defer: s.close()
    s.connect("::1", port)
    true
  except OSError, TimeoutError:
    false

suite "dual-stack IPv4/IPv6 binding":
  test "an IPv4 client is served (IPv4-mapped on the dual-stack socket)":
    check "200" in getStatus(AF_INET, "127.0.0.1")

  test "an IPv6 client is served on the same port":
    if not ipv6LoopbackUsable():
      echo "SKIP: no usable IPv6 loopback (server fell back to IPv4-only)"
      skip()
    else:
      check "200" in getStatus(AF_INET6, "::1")

  when defined(macosx):
    test "port 0 never picks a port that is taken on 127.0.0.1 (#432)":
      # macOS offered such a port on "::", and the other socket then got the
      # IPv4 connections. It hands ports out in turn, so go all the way round.
      var held: set[uint16]
      var holders: seq[Socket]
      for _ in 0 ..< 50:
        let s = newSocket()
        s.bindAddr(Port(0), "127.0.0.1")
        s.listen()
        held.incl uint16(s.getLocalAddr()[1])
        holders.add s
      var cfg = initVortexConfig()
      cfg.port = Port(0)
      var taken = 0
      for _ in 0 ..< 17_000:
        let fd = newListenSocket(cfg)
        if uint16(boundPort(fd)) in held: inc taken
        fd.close()
      for s in holders: s.close()
      check taken == 0

srv.close()
echo "server shut down cleanly"
