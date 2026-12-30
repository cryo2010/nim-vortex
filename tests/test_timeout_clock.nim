## Timeouts against the clock (#458, #454). The loop counts whole seconds, which
## is no excuse for ending anything early: with `responseTimeout = 1` a handler that
## answers after 300 ms used to get a 503 now and then. Nor is a connection idle
## while a response is still being written to a client that takes its time.

import std/[unittest, net, nativesockets, posix, httpcore, strutils, sequtils,
            monotimes, times, os]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client

const
  bigLen = 6 * 1024 * 1024
  h1Head = "GET $1 HTTP/1.1\r\nHost: x\r\n$2\r\n"
let bigBody = "b".repeat(bigLen)

proc hOk(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "ok")
proc hNever(req: Request, res: Response) {.gcsafe.} = discard
proc hBig(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.send(Http200, bigBody)
proc hWs(req: Request, res: Response) {.gcsafe.} =
  discard req.acceptWebSocket()

let r = newRouter()
r.get("/", hOk)
r.post("/", hOk)
r.get("/never", hNever)
r.get("/big", hBig)
r.get("/ws", hWs)

type
  Kind = enum kResponse, kIdle, kHeader, kBody, kWsPing, kH2Header
  Probe = object
    kind: Kind
    s: Socket
    start: MonoTime
    took: float            ## seconds until it timed out, 0 = still waiting

proc since(t: MonoTime): float = inMicroseconds(getMonoTime() - t).float / 1e6

proc open(kind: Kind, port: Port): Probe =
  ## A connection on which that timeout starts running at `start` or later.
  result = Probe(kind: kind, start: getMonoTime())
  result.s = connectTimeout(port, 10_000)
  let s = result.s
  case kind
  of kResponse: s.send(h1Head % ["/never", ""])
  of kIdle:
    s.send(h1Head % ["/", ""])
    result.start = getMonoTime()           # the answer cannot have left before
    doAssert s.readHttpResponse(10_000).ok
  of kHeader: s.send("GET / HT")
  of kBody: s.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
  of kWsPing:
    s.send(h1Head % ["/ws", "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
      "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"])
    doAssert "101" in s.recvAvailable(10_000)
  of kH2Header:
    var f = connectionPreface
    f.addFrameHeader(0, ftSettings, 0, 0)
    f.addFrameHeader(50, ftHeaders, flagEndStream, 1)
    s.send(f & "abc")
  s.getFd.setBlocking(false)

proc ended(p: Probe): bool =
  ## Has it timed out? For two of them that shows as bytes, for the rest as the end.
  var buf: array[4096, char]
  while true:
    let n = recv(p.s.getFd, addr buf[0], buf.len, cint(0))
    if n > 0:
      if p.kind in {kResponse, kWsPing}: return true
    else:
      return n == 0 or errno == ECONNRESET

suite "no timeout is early (#458)":
  test "each of them, begun at any point of a second":
    var srv = newVortex(r.toHandler, initVortexConfig(numThreads = 1,
      headerTimeout = 1, bodyTimeout = 1, keepAliveTimeout = 1,
      responseTimeout = 1, wsPingInterval = 1)).start(0)
    var probes: seq[Probe]
    let began = getMonoTime()
    var round = 0
    while (round < 10 or probes.len > 0) and began.since < 30:
      if round < 10 and began.since > round.float * 0.13:
        for kind in Kind: probes.add open(kind, srv.port)
        inc round
      var i = 0
      while i < probes.len:
        if probes[i].ended:
          let took = probes[i].start.since
          checkpoint($probes[i].kind & " after " & $took & " s")
          check took >= 1.0
          check took < 8.0                 # and there it is, on a loaded machine
          probes[i].s.close()
          probes.del i
        else: inc i
      sleep(5)
    check probes.len == 0                  # all of them timed out
    srv.close()

  test "shutdownGrace, begun at any point of a second (#458)":
    # HTTP/1.1 and HTTP/2 requests that never get an answer keep their connections
    # until the grace period is over.
    type Case = object
      srv: Vortex
      socks: array[2, Socket]
      start: MonoTime
      open: int
    var cases: seq[Case]
    for i in 0 ..< 8:
      var c = Case(open: 2, srv: newVortex(r.toHandler, initVortexConfig(
        numThreads = 1, shutdownGrace = 1 + i mod 2)).start(0))
      for s in c.socks.mitems: s = connectTimeout(c.srv.port, 10_000)
      c.socks[0].send(h1Head % ["/never", ""])
      var f = connectionPreface
      f.addFrameHeader(0, ftSettings, 0, 0)
      f.addRequest(1, @[(":method", "GET"), (":scheme", "http"),
                        (":path", "/never"), (":authority", "x")], endStream = true)
      c.socks[1].send(f)
      for s in c.socks: s.getFd.setBlocking(false)
      cases.add c
    sleep(300)                             # the requests are with their handlers
    for c in cases.mitems:
      c.start = getMonoTime()
      c.srv.requestShutdown()
      sleep(130)
    let began = getMonoTime()
    while cases.anyIt(it.open > 0) and began.since < 20:
      for i, c in cases.mpairs:
        for s in c.socks.mitems:
          if s == nil: continue
          var buf: array[4096, char]
          let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
          if n > 0 or (n < 0 and errno != ECONNRESET): continue   # a GOAWAY, or nothing
          let took = c.start.since
          checkpoint("grace " & $(1 + i mod 2) & ": " & $took & " s")
          check took >= float(1 + i mod 2)
          check took < 10.0
          s.close()
          s = nil
          dec c.open
      sleep(5)
    for c in cases:
      check c.open == 0
      c.srv.waitFor()

suite "a response on its way is not an idle connection (#454)":
  proc smallWindow(port: Port): Socket =
    ## The kernels between them must not take the response in one go.
    result = newSocket(buffered = false)
    var size = cint(64 * 1024)
    discard setsockopt(result.getFd, SOL_SOCKET, SO_RCVBUF, addr size,
                       SockLen(sizeof(size)))
    result.connect("127.0.0.1", port)
    result.setRecvTimeout(20_000)

  test "read steadily for longer than keepAliveTimeout, and the idle time counts from its end":
    var srv = newVortex(r.toHandler,
      initVortexConfig(numThreads = 1, keepAliveTimeout = 2)).start(0)
    let s = smallWindow(srv.port)
    s.send(h1Head % ["/big", ""])
    let start = getMonoTime()
    var got, headLen = 0
    var last = start
    var buf = newString(64 * 1024)
    while true:
      let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
      if n <= 0: break
      if got == 0: headLen = buf.find("\r\n\r\n") + 4
      got += n
      last = getMonoTime()
      sleep(60)
    let total = start.since
    check got == headLen + bigLen
    check total > 5.0                      # else it proves nothing
    check last.since < 8.0                 # and is closed in the end
    s.close()
    srv.close()

  test "read in pieces, each a little before writeTimeout":
    # 2 s, begun at any point of a second, used to be over after 1 to 2.
    var srv = newVortex(r.toHandler,
      initVortexConfig(numThreads = 1, writeTimeout = 2)).start(0)
    var socks: array[5, Socket]            # at different points of a second
    var got: array[5, int]
    for s in socks.mitems:
      s = smallWindow(srv.port)
      s.send(h1Head % ["/big", ""])
      sleep(200)
    var buf = newString(64 * 1024)
    for round in 0 ..< 4:
      let start = getMonoTime()
      for i, s in socks:
        # As much as makes the server's kernel take more, on any system.
        let until = got[i] + 1024 * 1024
        while got[i] < until:
          let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
          if n <= 0: break
          got[i] += n
      sleep(max(0, 1700 - int(start.since * 1000)))
    for i, s in socks:
      while true:
        let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
        if n <= 0: break
        got[i] += n
        if got[i] > bigLen: break          # the rest is the head, not awaited
      check got[i] > bigLen
      s.close()
    srv.close()
