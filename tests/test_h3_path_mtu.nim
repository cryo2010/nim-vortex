## Paths that take smaller packets than HTTP/3 connections send. The client is
## tests/h3client.nim, which can lose the big ones.

import std/[unittest, httpcore, strutils, monotimes, times, posix, nativesockets, os,
            atomics]
import vortex
from vortex/eventloop import boundPort
import ./helper
when not defined(plainHttp):
  import vortex/http3/ngtcp2/backend {.all.}

when not defined(plainHttp):
  import ./[h3client, tlsclient]
  let certs = makeCertPair("vortex_h3_mtu_")
  const size = 3_000_000

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, repeat('x', size)))
  app.post("/upload", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "whole"))
  # These hold up the loop.
  proc holds(path: string, ms: int) =
    app.get(path, proc (req: Request, res: Response) {.gcsafe.} =
      sleep ms
      res.send(Http200, "ok"))
  app.get("/late", proc (req: Request, res: Response) {.gcsafe.} =
    sleep 700
    res.send(Http200, repeat('x', 6000)))
  holds("/busy", 2500)
  holds("/held", 1300)
  holds("/half", 600)
  holds("/short", 150)
  var srv = app.start(0, config = initVortexConfig(numThreads = 1,
    certFile = certs.cert, keyFile = certs.key))
  let port = int(srv.port)

  when defined(linux):
    var ipOpt {.importc: "IP_MTU_DISCOVER", header: "<netinet/in.h>".}: cint
    var ip6Opt {.importc: "IPV6_MTU_DISCOVER", header: "<netinet/in.h>".}: cint
    const (want, want6) = (3.cint, 3.cint)      # IP_PMTUDISC_PROBE, and IPv6's
  else:
    var ipOpt {.importc: "IP_DONTFRAG", header: "<netinet/in.h>".}: cint
    const ip6Opt = 62.cint     # IPV6_DONTFRAG, which macOS' header hides
    const (want, want6) = (1.cint, 1.cint)

  proc quicSocket(port: Port): SocketHandle =
    ## The server's own, found among the descriptors of this process.
    for fd in 3 ..< 200:
      var kind: cint
      var n = SockLen(sizeof kind)
      if getsockopt(SocketHandle(fd), SOL_SOCKET, SO_TYPE, addr kind, addr n) == 0 and
          kind == posix.SOCK_DGRAM:
        try:
          if boundPort(SocketHandle(fd)) == port: return SocketHandle(fd)
        except OSError: discard
    osInvalidSocket

  proc option(fd: SocketHandle, level, name: cint): cint =
    var n = SockLen(sizeof result)
    if getsockopt(fd, level, name, addr result, addr n) != 0: result = -1

  suite "the path MTU of an HTTP/3 connection":
    test "a path that takes less than before gets smaller packets":
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/big")))
      check c.waitFor(10, c.received(id).len > size div 4)
      check c.pathLimit(1250) > 1250              # else nothing would get lost
      let began = getMonoTime()
      let got = c.finish(id, 20)
      checkpoint $(getMonoTime() - began).inMilliseconds & " ms"
      check got.ended
      check got.body.len == size
      check got.body.count('x') == size
      # And the next response has no wait.
      let again = getMonoTime()
      check c.get("/big").body.len == size
      check getMonoTime() - again < initDuration(milliseconds = 900)
      # On another path big ones are tried again.
      c.pathLimit()
      check c.migrate()
      check c.get("/big").body.len == size
      check c.waitFor(10, c.get("/big").body.len == size and c.pathLimit() > 1250)
      c.close()

    test "also beside other traffic of the connection":
      # Which has timers and acknowledgements of its own.
      for beside in ["an upload", "requests"]:
        for _ in 1 .. 4:
          let c = h3Connect(port)
          let up = c.start(headers(request("POST", "/upload")), fin = false)
          let id = c.start(headers(request("GET", "/big")))
          check c.waitFor(10, c.received(id).len > size div 4)
          c.pathLimit(1250)
          let began = getMonoTime()
          while c.received(id).len < size and
              getMonoTime() - began < initDuration(seconds = 25):
            if beside == "requests": discard c.start(headers(request("GET", "/")))
            else: c.send(up, data(repeat('u', 500)))
            c.settle(if beside == "requests": 200 else: 60)
          checkpoint beside & ": " & $(getMonoTime() - began).inMilliseconds & " ms, " &
            $c.dropped & " packets lost"
          check getMonoTime() - began < initDuration(seconds = 4)
          c.close()

    proc bigAfter(pause: proc (c: H3Raw)): bool =
      ## Whether big packets are sent after `pause` in the middle of a download.
      let c = h3Connect(port)
      let id = c.start(headers(request("GET", "/big")))
      check c.waitFor(10, c.received(id).len > size div 8)
      c.pause()
      let got = c.finish(id, 20)
      check got.body.len == size and got.ended
      c.pathLimit()
      check c.get("/big").body.len == size
      result = c.pathLimit() > 1250
      c.close()

    template mostly(pause: proc (c: H3Raw)): bool =
      # One that ends just when small packets are tried looks like such a path.
      bigAfter(pause) or bigAfter(pause) or bigAfter(pause)

    test "a pause of the client is no such path":
      check mostly(proc (c: H3Raw) = sleep 3000)
      check mostly(proc (c: H3Raw) =
        c.deaf = true
        c.settle 3000
        c.deaf = false)

    test "nor is one of the server":
      for _ in 1 .. 4:
        check bigAfter(proc (c: H3Raw) = check c.get("/busy").body == "ok")

    proc turns(conns: seq[(H3Raw, int64)], ms: int) =
      let until = getMonoTime() + initDuration(milliseconds = ms)
      while getMonoTime() < until:
        for (c, _) in conns: c.settle 2

    test "also not if some packets got lost just before":
      # Nothing could be repeated while the loop did not run: that time does not count.
      # It took one connection in three for such a path, so there are several.
      for (path, tcp) in {"/busy": false, "/held": false, "/held": true}:
        checkpoint path & (if tcp: " over TCP" else: "")
        var conns: seq[(H3Raw, int64)]
        for _ in 1 .. 8:
          let c = h3Connect(port)
          let id = c.start(headers(request("GET", "/big")))
          check c.waitFor(10, c.received(id).len > size div 8)
          conns.add (c, id)
        for (c, _) in conns: c.pathLimit(1250)        # all at once, and not for long
        var s: TlsClient
        var busy = -1'i64
        if tcp:
          s = connectTls(Port(port))
          s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        else: busy = conns[0][0].start(headers(request("GET", path)))
        conns.turns 400                               # the loop is held up by now
        for (c, _) in conns: c.pathLimit()
        conns.turns 3000
        if tcp: s.close()
        else: check conns[0][0].finish(busy, 20).body == "ok"
        for (c, id) in conns:
          check c.finish(id, 20).body.len == size
          c.pathLimit()
          check c.get("/big").body.len == size
          check c.pathLimit() > 1250
          c.close()

    test "nor if its own handler had held up the loop before that":
      # That pause was over before there was anything to lose. It took one connection in
      # four for such a path, so there are several, each with a loop of its own.
      proc one(at: tuple[port: int, good: ptr Atomic[int]]) {.thread.} =
        {.cast(gcsafe).}:
          for _ in 1 .. 2:
            let c = h3Connect(at.port)
            discard c.get("/big")
            let other = h3Connect(at.port)
            c.pathLimit(1250)
            let id = c.start(headers(request("GET", "/late")))
            c.settle 20
            # Has the loop from 700 ms on, for 1300.
            let busy = other.start(headers(request("GET", "/held")))
            other.settle 5
            c.settle 1150
            c.pathLimit()
            for _ in 1 .. 180:
              c.settle 5
              other.settle 5
            let whole = c.finish(id, 20).body.len == 6000 and
              other.finish(busy, 20).body == "ok"
            c.pathLimit()
            if whole and c.get("/big").body.len == size and c.pathLimit() > 1250:
              at.good[].atomicInc
            c.close()
            other.close()
      var good: Atomic[int]
      var servers: array[8, typeof(srv)]
      var threads: array[8, Thread[tuple[port: int, good: ptr Atomic[int]]]]
      for i in 0 ..< 8:
        servers[i] = app.start(0, config = initVortexConfig(numThreads = 1,
          certFile = certs.cert, keyFile = certs.key))
        threads[i].createThread(one, (int(servers[i].port), addr good))
      joinThreads(threads)
      check good.load == 16
      for s in servers: s.close()

    test "such a path is found beside handlers that hold up the loop":
      for path in ["/short", "/half"]:
        let c = h3Connect(port)
        let id = c.start(headers(request("GET", "/big")))
        check c.waitFor(10, c.received(id).len > size div 4)
        c.pathLimit(1250)
        let beside = h3Connect(port)
        var busy = -1'i64
        let began = getMonoTime()
        while c.received(id).len < size and
            getMonoTime() - began < initDuration(seconds = 20):
          if busy < 0 or beside.answer(busy).ended:
            busy = beside.start(headers(request("GET", path)))
          c.settle 5
          beside.settle 5
        checkpoint path & ": " & $(getMonoTime() - began).inMilliseconds & " ms"
        check c.received(id).len >= size
        c.close()
        beside.close()

    test "its packets are never fragmented by IP":
      let both = quicSocket(srv.port)              # for IPv6, and IPv4 clients
      check both != osInvalidSocket
      check both.option(IPPROTO_IPV6, ip6Opt) == want6
      when defined(linux):
        check both.option(IPPROTO_IP, ipOpt) == want
      proc other(req: Request, res: Response) {.gcsafe.} = discard
      let srv4 = newVortex(RequestHandler(other), initVortexConfig(numThreads = 1,
        address = "127.0.0.1", certFile = certs.cert, keyFile = certs.key)).start(0)
      check quicSocket(srv4.port).option(IPPROTO_IP, ipOpt) == want
      srv4.close()

    test "one that sendto refuses for its size does not hold up the next":
      let s = createNativeSocket(posix.AF_INET, posix.SOCK_DGRAM, 0)
      var to: Sockaddr_in
      to.sin_family = typeof(to.sin_family)(posix.AF_INET)
      to.sin_port = nativesockets.htons(uint16(port))
      to.sin_addr.s_addr = inet_addr("127.0.0.1")
      proc send(size: int): cint =
        var packet = newSeq[uint8](size)
        cbSend(nil, nil, addr packet[0], csize_t(size), addr to, csize_t(sizeof to))
      gUdpFd = cint(s)                             # this thread's, which has no loop
      check send(100) == 0
      check send(70_000) == 0
      s.close()
      check send(100) < 0                          # nothing goes out: stop

    test "a packet too big for the interface is a lost one":
      # A send buffer that small makes sendto fail the same way, on macOS.
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      var room: cint = 1300
      discard setsockopt(quicSocket(srv.port), SOL_SOCKET, SO_SNDBUF, addr room,
                         SockLen(sizeof room))
      let got = c.finish(c.start(headers(request("GET", "/big"))), 20)
      check got.body.len == size and got.ended
      c.close()

  srv.close()
