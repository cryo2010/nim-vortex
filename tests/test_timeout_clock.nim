## Timeouts against the clock (#458, #454). The loop counts whole seconds, which
## is no excuse for ending anything early: with `responseTimeout = 1` a handler that
## answers after 300 ms used to get a 503 now and then. Nor is a connection idle
## while a response is still being written to a client that takes its time.

import std/[unittest, net, nativesockets, posix, httpcore, strutils, monotimes, times, os]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper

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
