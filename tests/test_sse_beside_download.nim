## Server-sent events on a connection that also carries a long download of the same
## urgency: they are not to wait until that is over, over HTTP/2 and HTTP/3.

import std/[unittest, httpcore, net, strutils]
import vortex
import vortex/http2/frames
import ./helper
import ./h2client
when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_sse_download_")

const
  size = 3_000_000
  longer = 8 * size              ## so that the events have time: a megabyte more may well
                                 ## have come before the server answers them

let app = newVortex()
app.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, repeat('x', size)))
app.get("/longer", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, repeat('x', longer)))
app.get("/events", proc (req: Request, res: Response) {.gcsafe.} =
  let s = res.sse()
  s.send("first")
  s.send(repeat('e', 20_000)))
app.get("/text", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("data: first\n\n"))

proc h2Req(path, priority: string, sid: uint32): string =
  var hs = @[(":method", "GET"), (":path", path), (":scheme", "http"),
             (":authority", "x")]
  if priority.len > 0: hs.add ("priority", priority)
  result.addRequest(sid, hs)

proc windowUpdate(sid: uint32, n: int): string =
  result.addFrameHeader(4, ftWindowUpdate, 0, sid)
  for shift in [24, 16, 8, 0]: result.add char((n shr shift) and 0xff)

suite "events beside a download":
  test "HTTP/2":
    var srv = app.start(0, config = initVortexConfig(numThreads = 1))
    for priority in ["", "u=3, i"]:
      checkpoint "priority of the events: " & priority
      var c = newH2TestConn(srv.port)
      # The download takes the whole of the connection's first window.
      c.sendRaw(h2Req("/big", "", 1) & windowUpdate(1, 5_000_000))
      discard c.readFrames(300)
      c.sendRaw(h2Req("/events", priority, 3))
      check c.readFrames(300).hasResponse(3)
      c.sendRaw(windowUpdate(0, 60_000))
      var events, download = 0
      for f in c.readFrames(500):
        if f.typ == uint8(ftData):
          if f.streamId == 3: events += f.payload.len
          else: download += f.payload.len
      check events > 20_000                  # all of them
      check download > 20_000                # and the download goes on
      c.close()
    srv.close()

  when not defined(plainHttp):
    var tls = app.start(0, config = initVortexConfig(numThreads = 1,
      certFile = certs.cert, keyFile = certs.key))

    proc race(path, events, download: string, size = size): bool =
      ## Did anything arrive of `path` before the download was over?
      let c = h3Connect(int(tls.port))
      proc req(path, priority: string): string =
        headers(request("GET", path,
          if priority.len > 0: @[("priority", priority)] else: @[]))
      let big = c.start(req(if size == longer: "/longer" else: "/big", download))
      check c.waitFor(10, c.received(big).len > 375_000)
      let id = c.start(req(path, events))
      check c.waitFor(10, c.received(id).len > 0 or c.received(big).len >= size)
      result = c.received(big).len < size div 2
      check c.finish(big, 20).body.len == size
      if events != "u=5": check "first" in c.answer(id).body
      c.close()

    test "HTTP/3":
      check race("/events", "", "", longer)
      check race("/events", "u=3, i", "", longer)
      check race("/events", "u=3, i", "u=3, i", longer)
      check race("/events", "u=1", "", longer)

    test "HTTP/3: what the client says of their urgency still counts":
      check not race("/events", "u=5", "")

    test "HTTP/3: other responses wait their turn, as before":
      check not race("/text", "", "")
    tls.close()
