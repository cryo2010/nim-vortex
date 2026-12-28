## A buffered HTTP/2 response (`res.send`) goes straight into the write buffer
## when it fits and nothing else waits, and through the write scheduler when not.
## Which way a response took must not show on the wire: frame sizes and END_STREAM,
## both flow-control windows, the order behind responses that already wait, and the
## bound on what is buffered.

import std/[unittest, httpcore, strutils, atomics]
import vortex/[settings, request, server]
import vortex/connection
import vortex/http2/frames
import ./h2client

const wide = 1'u32 shl 24          # a window that never binds here

proc pattern(n: int): string =
  ## Bytes that show a piece that is missing, repeated or misplaced.
  result = newString(n)
  for i in 0 ..< n: result[i] = char(i mod 251)

proc same(a, b: string): bool = a == b
  ## `check a == b` would print both, and they are large.

var held {.threadvar.}: Response   # the stream `/hold` left open
var bufferedPeak: Atomic[int]

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path == "/hold":
    held = res
  elif req.path == "/echo":
    res.send(Http200, req.body)
  elif req.path == "/early":
    # Answered before the request has ended, so the end of the response ends the
    # sink as well, from inside the scheduler pass that sends it.
    req.onBody(proc (data: openArray[char], last: bool) {.gcsafe.} =
      if last: held.send(Http200, "held"))
    res.send(Http200, pattern(100))
  else:
    res.send(Http200, pattern(parseInt(req.path.strip(chars = {'/'}))))
    let c = conn(res.core, res.fd, res.gen)
    if c != nil: bufferedPeak.store(max(bufferedPeak.load, c.pendingOut))

const streaming = proc (core: ptr LoopCore, fd: int32, gen: uint32,
                        stream: uint32): bool {.gcsafe.} =
  Request(core: core, fd: fd, gen: gen, stream: stream).path == "/early"

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1),
                    streamRoute = streaming).start(0)

proc addGet(buf: var string, sid: uint32, path: string, priority = "u=3",
            endStream = true) =
  buf.addRequest(sid, {":method": "GET", ":path": path, ":scheme": "http",
                       ":authority": "x", "priority": priority}, endStream)

proc connect(streamWindow: uint32, connGrant = 0): H2TestConn =
  result = newH2TestConn(srv.port)
  var f = ""
  f.addSettingFrame(setInitialWindowSize, streamWindow)
  if connGrant > 0: f.addWindowUpdate(0, connGrant)
  result.sendRaw(f)

proc ended(n: int): proc (fr: seq[Frame]): bool =
  ## `n` responses have ended.
  result = proc (fr: seq[Frame]): bool =
    var got = 0
    for f in fr:
      if f.typ == uint8(ftData) and (f.flags and flagEndStream) != 0: inc got
    got >= n

proc arrived(bytes: int): proc (fr: seq[Frame]): bool =
  ## `bytes` of DATA are here.
  result = proc (fr: seq[Frame]): bool =
    var got = 0
    for f in fr:
      if f.typ == uint8(ftData): got += f.payload.len
    got >= bytes

proc body(frames: seq[Frame], sid: uint32): string =
  for f in frames:
    if f.typ == uint8(ftData) and f.streamId == sid: result.add f.payload

proc dataFrames(frames: seq[Frame]): seq[(uint32, int, bool)] =
  ## Stream, length and END_STREAM of every DATA frame, in wire order.
  for f in frames:
    if f.typ == uint8(ftData):
      result.add (f.streamId, f.payload.len, (f.flags and flagEndStream) != 0)

suite "HTTP/2 buffered responses":
  test "only the last frame of a body carries END_STREAM":
    var c = connect(wide, int(wide))
    var sid = 1'u32
    for (size, lens) in {1: @[1], 16383: @[16383], 16384: @[16384],
                         16385: @[16384, 1], 32768: @[16384, 16384],
                         200_000: @[16384, 16384, 16384, 16384, 16384, 16384,
                                    16384, 16384, 16384, 16384, 16384, 16384,
                                    3392]}:
      var f = ""
      f.addGet(sid, "/" & $size)
      c.sendRaw(f)
      let fr = c.readFrames(until = ended(1))
      var want: seq[(uint32, int, bool)]
      for i, n in lens: want.add (sid, n, i == lens.high)
      check fr.dataFrames == want
      check same(fr.body(sid), pattern(size))
      sid += 2
    c.close()

  test "what the stream window holds back follows when it opens":
    var c = connect(20_000)
    var f = ""
    f.addGet(1, "/50000")
    c.sendRaw(f)
    let first = c.readFrames(until = arrived(20_000))
    check first.dataFrames == @[(1'u32, 16384, false), (1'u32, 3616, false)]
    f = ""
    f.addWindowUpdate(1, 40_000)
    c.sendRaw(f)
    let rest = c.readFrames(until = ended(1))
    check rest.dataFrames == @[(1'u32, 16384, false), (1'u32, 13616, true)]
    check same(first.body(1) & rest.body(1), pattern(50_000))
    c.close()

  test "a response does not overtake one the connection window holds back":
    var c = connect(wide)                        # the connection keeps its 65535
    var f = ""
    f.addGet(1, "/70000")
    f.addGet(3, "/10")
    c.sendRaw(f)
    let first = c.readFrames(until = arrived(65535))
    check first.body(1).len == 65535
    check first.body(3) == ""
    f = ""
    f.addWindowUpdate(0, 4000)                   # not enough for the first
    c.sendRaw(f)
    let second = c.readFrames(until = arrived(4000))
    check second.dataFrames == @[(1'u32, 4000, false)]
    f = ""
    f.addWindowUpdate(0, 100_000)
    f.addGet(5, "/20")
    c.sendRaw(f)
    let rest = c.readFrames(until = ended(3))
    check rest.dataFrames == @[(1'u32, 465, true), (3'u32, 10, true),
                               (5'u32, 20, true)]
    check same(first.body(1) & second.body(1) & rest.body(1), pattern(70_000))
    c.close()

  test "nor, sent from inside a scheduler pass, the responses of that pass":
    var c = connect(0)
    var f = ""
    f.addGet(1, "/hold")
    f.addGet(3, "/early", "u=1", endStream = false)
    f.addGet(5, "/20000")
    f.addGet(7, "/20000")
    c.sendRaw(f)
    check c.readFrames(300).count(ftData) == 0
    f = ""
    f.addSettingFrame(setInitialWindowSize, wide)
    c.sendRaw(f)
    let fr = c.readFrames(until = ended(4))
    check fr.dataFrames.len == 6
    check fr.dataFrames[0] == (3'u32, 100, true)
    check fr.dataFrames[^1] == (1'u32, 4, true)
    c.close()

  test "a large response is not buffered past respHighWater":
    bufferedPeak.store(0)
    var c = connect(wide, int(wide))
    var f = ""
    f.addGet(1, "/2000000")
    c.sendRaw(f)
    let fr = c.readFrames(until = ended(1))
    check same(fr.body(1), pattern(2_000_000))
    check bufferedPeak.load >= respHighWater
    check bufferedPeak.load < respHighWater + 16384 + 1024
    c.close()

  test "a request body sent back":
    var c = connect(wide, int(wide))
    var f = ""
    f.addRequest(1, {":method": "POST", ":path": "/echo", ":scheme": "http",
                     ":authority": "x"}, endStream = false)
    for i in 0 ..< 3: f.addData(1, pattern(10_000), endStream = i == 2)
    c.sendAll(f)
    check same(c.readFrames(until = ended(1)).body(1), pattern(10_000).repeat(3))
    c.close()

srv.close()
