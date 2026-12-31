## A field section larger than maxHeaderSize refuses its own request, at once, on
## HTTP/2 and HTTP/3; the connection and its other requests go on (#466). So does the
## request with which a connection has more header fields open than headsMax allows,
## which a client can come to with little (#569).

import std/[unittest, httpcore, os, strutils]
import vortex
import ./helper
import ./h2client except request
import vortex/http2/[frames, hpack]

let certs = makeCertPair("vortex_section_size_")

let app = newVortex()
app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))
app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    sleep 300
    res.send(Http200, "slow"))
app.post("/echo", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.body & $req.trailers.len))
app.post("/fields", proc (req: Request, res: Response) {.gcsafe.} =
  proc told(fields: openArray[(string, string)]): string =
    for (n, v) in fields:
      if n[0] in {'c', 'z'}: result.add n & "=" & v & "|"
  var head, trailers: seq[(string, string)]
  for (n, v) in req.headers: head.add (n, v)
  for (n, v) in req.trailers: trailers.add (n, v)
  var ids = ""
  for v in req.cookies.all("id"): ids.add v
  res.send(Http200, told(head) & told(trailers) & req.header("cookie") & "|" &
           req.cookies["last"] & "|" & ids))
app.get("/mem", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $getOccupiedMem()))           # of the loop thread

proc cfg(tls: bool): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 1)
  if tls:
    result.certFile = certs.cert
    result.keyFile = certs.key

const
  streams = 256              # maxConcurrentStreams
  entry = 3900               # one field in the client's table
  admitted = 12 * 1024 * streams div (4 * (entry + 97) + 440)
    ## Of the requests that name it four times, at most so many are open.

proc big(n: int): (string, string) = ("a", repeat('x', n))

let
  split = @[("cookie", "id=1"), ("z", "9"), ("cookie", "id=2"), ("cookie", "last=3")]
  splitTold = "cookie=id=1; id=2; last=3|z=9|".repeat(2) & "id=1; id=2; last=3|3|12"
var jar: seq[(string, string)]             ## a hundred of 80 bytes, as browsers send
for i in 100 .. 199: jar.add ("cookie", "c" & $i & "=" & repeat('v', 75))

suite "maxHeaderSize on HTTP/2":
  var srv = app.start(0, config = cfg(false))

  proc head(meth, path: string): seq[(string, string)] =
    @[(":method", meth), (":scheme", "http"), (":authority", "localhost"),
      (":path", path)]

  test "a head over it":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, head("GET", "/slow"), endStream = true)
    f.addRequest(3, head("GET", "/") & big(16_300), endStream = true)
    # The table the refused request changed is the one the next is read with.
    var bomb = ""
    bomb.addIndexedLiteral("a", repeat('x', 3000))
    for _ in 1 .. 10: bomb.addDynamicIndex()
    f.addRawHeaders(5, bomb, flagEndHeaders or flagEndStream)
    f.addRequest(7, head("GET", "/"), endStream = true)
    c.sendAll(f)
    let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(1) and fs.hasResponse(7))
    check fs.rstError(3) == int(errEnhanceYourCalm)
    check fs.rstError(5) == int(errEnhanceYourCalm)
    check fs.hasResponse(1)
    check fs.hasResponse(7)
    check fs.goawayError() < 0
    c.close()

  proc naming(path: string, times: int): string =
    for (n, v) in head("POST", path): result.encodeHeader(n, v)
    for _ in 1 .. times: result.addDynamicIndex()

  proc filled(srv: Vortex): H2TestConn =
    ## Its table on the server has the entry.
    result = newH2TestConn(srv.port)
    var f, hb = ""
    for (n, v) in head("GET", "/"): hb.encodeHeader(n, v)
    hb.addIndexedLiteral("a", repeat('x', entry))
    f.addRawHeaders(1, hb, flagEndHeaders or flagEndStream)
    result.sendAll(f)
    check result.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(1)).hasResponse(1)

  test "many heads that take little to send (#569)":
    var c = filled(srv)
    for round in 1 .. 3:                   # each finds the room of the last
      let first = uint32(1 + 2 * streams * round)
      var f = ""
      for i in 0'u32 ..< streams - 1:
        f.addRawHeaders(first + 2 * i, naming("/echo", 4), flagEndHeaders)
      f.addPing()
      c.sendAll(f)
      var fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftPing) > 0)
      let refused = fs.count(ftRstStream)
      check streams - 1 - refused in admitted - 2 .. admitted + 2
      for x in fs:
        if x.typ == uint8(ftRstStream):
          check get32(x.payload, 0) == errRefusedStream
      f = ""
      for i in 0'u32 ..< uint32(streams - 1 - refused): f.addData(first + 2 * i, "", true)
      c.sendAll(f)
      fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftHeaders) == streams - 1 - refused or fs.goawayError() >= 0)
      check fs.count(ftHeaders) == streams - 1 - refused
      check fs.goawayError() < 0
    c.close()

  test "8 KB of cookies in each of 250 requests":
    var c = filled(srv)
    var f = ""
    for i in 1'u32 .. 250: f.addRawHeaders(1 + 2 * i, naming("/echo", 2), flagEndHeaders)
    for i in 1'u32 .. 250: f.addData(1 + 2 * i, "", true)
    c.sendAll(f)
    let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftHeaders) == 250 or fs.goawayError() >= 0)
    check fs.count(ftHeaders) == 250
    check fs.count(ftRstStream) == 0
    c.close()

  test "a field for each cookie, as browsers send them (#569)":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, head("POST", "/fields") & split, endStream = false)
    f.addRequest(1, split, endStream = true)
    for i in 1'u32 .. 250:
      f.addRequest(1 + 2 * i, head("POST", "/echo") & jar, endStream = false)
    for i in 1'u32 .. 250: f.addData(1 + 2 * i, "", true)
    c.sendAll(f)
    let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.count(ftHeaders) == 251 or fs.goawayError() >= 0)
    check fs.count(ftHeaders) == 251
    check fs.count(ftRstStream) == 0
    var told = ""
    for x in fs:
      if x.typ == uint8(ftData) and x.streamId == 1: told.add x.payload
    check told == splitTold
    c.close()

  when not defined(useMalloc):             # or there is no telling
    test "an open request holds its head once, with an onComplete too":
      var config = cfg(false)
      config.onComplete = proc (info: RequestInfo) {.gcsafe.} =
        doAssert info.header(":path").len > 0
      var told = app.start(0, config = config)
      var c = filled(told)
      proc mem(c: var H2TestConn, sid: uint32): int =
        var f = ""
        f.addRequest(sid, head("GET", "/mem"), endStream = true)
        c.sendAll(f)
        let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
          for x in fs:
            if x.typ == uint8(ftData) and x.payload.len > 0: return true)
        for x in fs:
          if x.typ == uint8(ftData): result = parseInt(x.payload)
      let before = c.mem(3)
      var f = ""
      for i in 0'u32 ..< 100: f.addRawHeaders(5 + 2 * i, naming("/echo", 4), flagEndHeaders)
      c.sendAll(f)
      let held = c.mem(501) - before
      checkpoint $held
      check held in 100 * 4 * entry .. 150 * 4 * entry
      c.close()
      told.close()

  srv.close()

when not defined(plainHttp):
  import ./h3client

  suite "maxHeaderSize on HTTP/3":
    const excessive = 0x0107
    var srv = app.start(0, config = cfg(true))
    let port = int(srv.port)

    template refused(bytes: string) =
      block:
        let c = h3Connect(port)
        let slow = c.start(headers(request("GET", "/slow")))
        let id = c.start(bytes)
        # At once: before the slow one is done.
        check c.finish(id).reset == excessive
        check not c.answer(slow).ended
        check c.finish(slow).body == "slow"
        check c.get("/").body == "ok"
        check c.closed == -1
        c.close()

    test "a head over it":
      for n in [16_300, 20_000, 60_000, 70_000, 200_000]:
        checkpoint $n
        refused(headers(request("GET", "/", {"a": repeat('x', n)})))

    test "a head just within it":
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      check c.finish(c.start(headers(request("GET", "/",
        {"a": repeat('x', 16_000)})))).body == "ok"
      c.close()

    test "trailers over it":
      for n in [16_384, 20_000, 70_000]:
        refused(headers(request("POST", "/echo")) & data("abc") &
                headers({"a": repeat('x', n)}))

    test "it does not wait for the rest":
      let c = h3Connect(port)
      let id = c.start("\x01\x80\x00\x80\x00", fin = false)    # 32 KiB to come
      check c.waitFor(3, c.answer(id).reset == excessive)
      check c.get("/").body == "ok"
      c.close()

    test "a name that nghttp3 will not decode":
      for f in [repeat('n', 257), repeat('n', 5000)]:
        refused(headers(request("GET", "/", {f: "v"})))
      # Huffman coded, 200 bytes that may stand for 320.
      refused(frame(1, section(request("GET", "/")) & "\x2f\xc1\x01" &
                    repeat('\x18', 200) & "\x01v"))
      let c = h3Connect(port)
      check c.finish(c.start(headers(request("GET", "/",
        {repeat('n', 256): "v"})))).body == "ok"
      c.close()

    test "a small section that stands for a large one":
      # One entry of the dynamic table, named a thousand times.
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      let value = repeat('x', 3000)
      c.send(c.openUni(), "\x02" & "\x3f\xe1\x1f" &                 # capacity 4096
                "\x41a" & "\x7f\xb9\x16" & value)
      c.settle(200)
      let one = "\x02\x00" & "\x80"        # insert count 1, base 1, entry 0
      check c.finish(c.start(frame(1, "\x02\x00" &
        section(request("GET", "/"))[2 .. ^1] & "\x80"))).body == "ok"
      let id = c.start(frame(1, one & repeat('\x80', 1000)))
      check c.finish(id).reset == excessive
      # Both decoders still have the entry.
      check c.finish(c.start(frame(1, "\x02\x00" &
        section(request("GET", "/"))[2 .. ^1] & "\x80"))).body == "ok"
      check c.closed == -1
      c.close()

    test "many heads that take little to send (#569)":
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      c.send(c.openUni(), "\x02" & "\x3f\xe1\x1f" &                 # capacity 4096
                "\x41a" & "\x7f\xbd\x1d" & repeat('x', entry))
      c.settle(200)
      proc naming(times: int): string =
        frame(1, "\x02\x00" & section(request("POST", "/echo"))[2 .. ^1] &
                 repeat('\x80', times))
      for (times, all) in {4: false, 2: true, 4: false}:
        var ids: seq[int64]
        for _ in 1 .. 250: ids.add c.start(naming(times), fin = false)
        c.settle(500)
        var open: seq[int64]
        for id in ids:
          let got = c.answer(id)
          if got.reset == -1: open.add id
          else: check got.reset == 0x010b        # H3_REQUEST_REJECTED
        if all: check open.len == 250
        else: check open.len in admitted - 2 .. admitted + 2
        for id in open: c.send(id, "", fin = true)
        for id in open: check c.finish(id).body == "0"
        c.settle(100)
        check c.closed == -1
      c.close()

    test "a field for each cookie, as browsers send them (#569)":
      let c = h3Connect(port)
      check c.finish(c.start(headers(request("POST", "/fields", split)) &
                             headers(split))).body == splitTold
      var ids: seq[int64]
      for _ in 1 .. 250:
        ids.add c.start(headers(request("POST", "/echo", jar)), fin = false)
        c.poll(0)
      c.settle(300)
      for id in ids: c.send(id, "", fin = true)
      for id in ids: check c.finish(id).body == "0"
      c.close()

    srv.close()

  test "a larger maxHeaderSize admits larger heads on HTTP/3":
    var config = cfg(true)
    config.maxHeaderSize = 100_000
    var wide = app.start(0, config = config)
    let c = h3Connect(int(wide.port))
    for n in [20_000, 60_000]:
      check c.finish(c.start(headers(request("GET", "/",
        {"a": repeat('x', n)})))).body == "ok"
    # Longer than nghttp3 decodes, so refused below the limit.
    check c.finish(c.start(headers(request("GET", "/",
      {"a": repeat('x', 70_000)})))).reset == 0x0107
    check c.get("/").body == "ok"
    c.close()
    wide.close()
