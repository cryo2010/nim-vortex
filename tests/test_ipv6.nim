## The default bind is dual-stack ("::"), so one server accepts both IPv4
## (via IPv4-mapped addresses) and IPv6 clients on the same port. IPv4 is
## always asserted; the IPv6 leg asserts a 200 when IPv6 loopback is usable
## and otherwise notes a skip (a host without IPv6 falls back to IPv4-only).

import std/[unittest, net, nativesockets, strutils, httpcore]
import vortex/[settings, request, server, eventloop]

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
    test "port 0 never picks a port that is taken on a loopback address (#432)":
      # macOS offered such a port on "::", and the other socket then got the
      # connections to that address. It hands ports out in turn, so go all the way
      # round.
      var held: set[uint16]
      var holders: seq[Socket]
      let usable = ipv6LoopbackUsable()
      for i in 0 ..< 100:
        let v6 = i mod 2 == 1 and usable
        let s = newSocket(if v6: AF_INET6 else: AF_INET)
        s.bindAddr(Port(0), if v6: "::1" else: "127.0.0.1")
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

  proc udpHolder(host: string, port = Port(0)): Socket =
    ## A UDP socket of "another program", or nil when it cannot be bound.
    result = newSocket(if ':' in host: AF_INET6 else: AF_INET, SOCK_DGRAM,
                       IPPROTO_UDP)
    try: result.bindAddr(port, host)
    except OSError:
      result.close()
      result = nil

  proc openAndClose(cfg: VortexConfig): Port =
    ## The port openListeners settles on; checks that every socket has it.
    var tcp = [osInvalidSocket, osInvalidSocket]
    var udp = tcp
    result = openListeners(cfg, quic = true, tcp, udp)
    for fd in [tcp[0], tcp[1], udp[0], udp[1]]:
      if boundPort(fd) != result: checkpoint "sockets on different ports"; fail()
      fd.close()

  test "port 0 picks again when HTTP/3 cannot have the port for UDP":
    # start(0) failed with "Address already in use" when another program had the
    # UDP port of the same number, or shared it and lost the datagrams.
    var held, held4: set[uint16]
    var holders: seq[Socket]
    for host in ["127.0.0.1", "0.0.0.0", "::1"]:
      for _ in 0 ..< 50:
        let s = udpHolder(host)
        if s == nil: continue          # no IPv6 here
        held.incl uint16(s.getLocalAddr()[1])
        if ':' notin host: held4.incl uint16(s.getLocalAddr()[1])
        holders.add s
    for address in ["", "::", "0.0.0.0"]:
      if address == "::" and not ipv6LoopbackUsable(): continue
      var cfg = initVortexConfig(address = address)
      cfg.port = Port(0)
      var taken = 0
      for _ in 0 ..< 17_000:           # all the way round on macOS, see above
        let port = uint16(openAndClose(cfg))
        if port in (if address == "0.0.0.0": held4 else: held): inc taken
      checkpoint "address: " & address
      check taken == 0
    for s in holders: s.close()

  test "port 0 gets past a range of taken UDP ports":
    # macOS hands TCP ports out in sequence, so each new pick is the next one.
    var cfg = initVortexConfig()
    cfg.port = Port(0)
    let last = int(openAndClose(cfg))
    var held: set[uint16]
    var holders: seq[Socket]
    for p in last + 1 .. min(last + 60, 65535):
      let s = udpHolder("0.0.0.0", Port(p))
      if s != nil:
        held.incl uint16(p)
        holders.add s
    check uint16(openAndClose(cfg)) notin held
    for s in holders: s.close()

  test "a fixed port that is taken for UDP is an error, with nothing left open":
    proc tcpFree(port: Port): bool =
      let s = newSocket()
      defer: s.close()
      try: s.bindAddr(port, "0.0.0.0"); true
      except OSError: false            # in use, or in TIME_WAIT
    var holder = udpHolder("0.0.0.0")
    while not tcpFree(holder.getLocalAddr()[1]):
      holder.close()
      holder = udpHolder("0.0.0.0")
    defer: holder.close()
    var cfg = initVortexConfig(address = "0.0.0.0")
    cfg.port = holder.getLocalAddr()[1]
    var tcp = [osInvalidSocket, osInvalidSocket]
    var udp = tcp
    expect OSError: discard openListeners(cfg, quic = true, tcp, udp)
    check tcp == [osInvalidSocket, osInvalidSocket]
    check udp == [osInvalidSocket, osInvalidSocket]
    let again = newSocket()            # refused if a listener is still open
    defer: again.close()
    again.bindAddr(cfg.port, "0.0.0.0")

srv.close()
echo "server shut down cleanly"
