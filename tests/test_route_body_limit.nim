## A route's own `maxBodySize` (#429): 413 for a body over it, declared or
## chunked, buffered or streaming, over HTTP/1.1, HTTP/2 and HTTP/3, and the same
## answers for the server's setting. A curl that speaks all three is the client.

import std/[unittest, httpcore, os, osproc, net, strutils, atomics, monotimes, times]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper, ./h2client

let curlBin = requireH3Curl()
let certs = makeCertPair("vortex_body_limit_cert_")
let base = getTempDir() / "vortex_body_limit_" & $getCurrentProcessId()

const
  serverMax = 64 * 1024
  raised = 3 * 1024 * 1024
  lowered = 1000
for n in [0, 1, lowered, lowered + 1, serverMax, serverMax + 1, 200_000,
          raised, raised + 1]:
  writeFile(base & "." & $n, "x".repeat(n))

var bufferedRuns, streamRuns, streamEnds, truncatedEnds: Atomic[int]

proc hBuffered(req: Request, res: Response) {.gcsafe.} =
  discard bufferedRuns.fetchAdd(1)
  res.send(Http200, "got " & $req.body.len)

proc hStream(req: Request, res: Response) {.gcsafe.} =
  discard streamRuns.fetchAdd(1)
  let total = new(int)
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    total[] += chunk.len
    if last:
      discard streamEnds.fetchAdd(1)
      if not req.bodyComplete: discard truncatedEnds.fetchAdd(1)
      res.send(Http200, "got " & $total[])

let rt = newRouter()
rt.post("/buf", hBuffered)
rt.post("/buf/raised", hBuffered, maxBodySize = raised)
rt.post("/buf/lowered", hBuffered, maxBodySize = lowered)
rt.post("/buf/none", hBuffered, maxBodySize = 0)
rt.post("/str", hStream, streaming = true)
rt.post("/str/raised", hStream, streaming = true, maxBodySize = raised)
rt.post("/str/lowered", hStream, streaming = true, maxBodySize = lowered)
rt.post("/str/any", hStream, streaming = true, maxBodySize = high(int))
var held {.threadvar.}: proc () {.gcsafe.}
proc hHold(req: Request, res: Response) {.gcsafe.} =
  ## Asks for the body only when another request (/go) says so.
  held = proc () {.gcsafe.} = hStream(req, res)
proc hGo(req: Request, res: Response) {.gcsafe.} =
  let run = held
  held = nil
  run()
  res.send(Http200, "went")
proc hHoldStream(req: Request, res: Response) {.gcsafe.} =
  ## Never asks for the body, and answers in two steps when told to.
  held = proc () {.gcsafe.} =
    res.sendHead(Http403, "text/plain")
    discard res.write("no ")
    held = proc () {.gcsafe.} =
      discard res.write("thanks")
      res.finish()
rt.post("/hold/stream", hHoldStream, streaming = true, maxBodySize = raised)
rt.post("/hold", hHold, streaming = true, maxBodySize = raised)
rt.post("/hold/any", hHold, streaming = true)
rt.post("/lost", hHold, streaming = true, maxBodySize = lowered)
rt.get("/go", hGo)
let child = newRouter()
child.post("/:id", hBuffered, maxBodySize = raised)
rt.use("/mounted", child)
# The path's other method has the small limit; this one keeps the server's.
rt.put("/buf/lowered", hBuffered)

proc hAnswering(req: Request, res: Response) {.gcsafe.} =
  ## Its answer is under way while the body arrives, and ends with the body.
  res.sendHead(Http200, "text/plain")
  discard res.write("begun ")
  req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    if last:
      discard res.write("ended")
      res.finish()
rt.post("/answering", hAnswering, streaming = true, maxBodySize = lowered)

type Framing = enum withLength = "declared", chunked
const protos = ["--http1.1", "--http2", "--http3-only"]

proc post(port: Port, proto, path: string, size: int, framing: Framing,
          args = ""): string =
  ## "<status> <body>"; "failed" when curl got no response.
  let upload = case framing
    of withLength: "--data-binary @" & base & "." & $size
    of chunked: "-X POST -T -"           # stdin: no length known
  let (outp, rc) = execCmdEx(curlBin & " -sk -m 20 " & proto & " " & upload &
    " -H 'Expect:' " & args & " -w ' %{http_code}' https://localhost:" & $port &
    path & " < " & base & "." & $size)
  if '\n' in outp: checkpoint outp
  let sp = outp.rfind(' ')
  # A server that answers early may cut the upload short: curl then reports the
  # response it has and may still say that sending failed.
  if sp < 0 or outp[sp + 1 .. ^1] == "000": return "failed rc=" & $rc
  outp[sp + 1 .. ^1].strip & " " & outp[0 ..< sp]

let cfg = initVortexConfig(numThreads = 1, maxBodySize = serverMax,
                           certFile = certs.cert, keyFile = certs.key)

template waitFor(cond: untyped) =
  let t0 = getMonoTime()
  while not cond and (getMonoTime() - t0).inSeconds < 5: sleep 10
  check cond

suite "per-route maxBodySize (#429)":
  withServer(rt.toHandler, cfg, rt.streamPredicate, srv):
    for proto in protos:
      for framing in Framing:
        let how = " " & proto & " " & $framing

        test "buffered route" & how:
          template ask(path: string, size: int): string =
            post(srv.port, proto, path, size, framing)
          let before = bufferedRuns.load
          check ask("/buf", serverMax) == "200 got " & $serverMax
          check ask("/buf/raised", raised) == "200 got " & $raised
          check ask("/mounted/7", 200_000) == "200 got 200000"
          check ask("/buf/lowered", lowered) == "200 got " & $lowered
          check ask("/buf/none", 0) == "200 got 0"
          check bufferedRuns.load == before + 5
          check ask("/buf", serverMax + 1).startsWith("413")
          check ask("/buf/raised", raised + 1).startsWith("413")
          check ask("/buf/lowered", lowered + 1).startsWith("413")
          check ask("/buf/lowered", 200_000).startsWith("413")
          check ask("/buf/none", 1).startsWith("413")
          check bufferedRuns.load == before + 5      # none reached a handler

        test "streaming route" & how:
          template ask(path: string, size: int): string =
            post(srv.port, proto, path, size, framing)
          check ask("/str/raised", raised) == "200 got " & $raised
          check ask("/str/lowered", lowered) == "200 got " & $lowered
          check ask("/str/any", raised + 1) == "200 got " & $(raised + 1)
          let (runs, ends, cut) =
            (streamRuns.load, streamEnds.load, truncatedEnds.load)
          check ask("/str/raised", raised + 1).startsWith("413")
          check ask("/str/lowered", lowered + 1).startsWith("413")
          check ask("/str/lowered", 200_000).startsWith("413")
          # A handler that did start is told that the body was cut, once.
          let started = streamRuns.load - runs
          if framing == withLength: check started == 0
          waitFor streamEnds.load - ends == started
          waitFor truncatedEnds.load - cut == started
          # Without a limit of its own: over h1 and h2 the server's applies to a
          # declared length; otherwise the body is taken as it comes.
          if framing == withLength and proto != "--http3-only":
            check ask("/str", serverMax + 1).startsWith("413")
          else:
            check ask("/str", raised) == "200 got " & $raised

      test "a streamed answer to a body over the limit is cut " & proto:
        # The head first: a body over the limit that arrives with it gets a 413.
        let (outp, rc) = execCmdEx("(printf x; sleep 1; cat " & base &
          ".200000) | " & curlBin & " -sk -m 20 " & proto &
          " -X POST -T . https://localhost:" & $srv.port & "/answering")
        check rc != 0                    # not a complete response
        check "ended" notin outp

      test "a method without a route has no limit of its own " & proto:
        check post(srv.port, proto, "/str/lowered", 200_000, chunked,
                   "-X PATCH").split(' ')[0] in ["405", "413"]
        let put = post(srv.port, proto, "/buf/lowered", serverMax, withLength,
                       "-X PUT")
        check put == "200 got " & $serverMax

suite "maxBodySize on the wire":
  let plain = initVortexConfig(numThreads = 1, maxBodySize = serverMax)

  test "h1: 413 before any body byte, and no 100 Continue":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      for path in ["/buf/lowered", "/str/lowered"]:
        let s = connectTimeout(srv.port, 5000)
        s.send("POST " & path & " HTTP/1.1\r\nHost: h\r\nExpect: 100-continue" &
               "\r\nContent-Length: 1001\r\n\r\n")
        let r = s.readHttpResponse(5000)
        check r.head.startsWith("HTTP/1.1 413")
        s.close()

  test "h1: a huge chunk size is over the limit, not an overflow":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      for path in ["/buf", "/buf/raised", "/str", "/str/any"]:
        let s = connectTimeout(srv.port, 5000)
        s.send("POST " & path & " HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: " &
               "chunked\r\n\r\n5\r\nhello\r\n7fffffffffffffff\r\n")
        let r = s.readHttpResponse(5000)
        check r.head.startsWith("HTTP/1.1 4")
        s.close()
      # and the server is still there
      let s = connectTimeout(srv.port, 5000)
      s.send("POST /buf HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nhi")
      check s.readHttpResponse(5000).body == "got 2"
      s.close()

  test "h1: a body waits, unread, for a handler that asks for it late":
    const n = 2_000_000                       # far more than the server holds
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      for (path, chunk) in {"/hold": false, "/hold/any": true}:
        let s = connectTimeout(srv.port, 5000)
        var thr: Thread[(Socket, bool)]
        s.send("POST " & path & " HTTP/1.1\r\nHost: h\r\n" &
               (if chunk: "Transfer-Encoding: chunked"
                else: "Content-Length: " & $n) & "\r\n\r\n")
        createThread(thr, proc (a: (Socket, bool)) {.thread.} =
          {.gcsafe.}:
            let piece = "x".repeat(10_000)
            for _ in 0 ..< n div piece.len:
              a[0].send(if a[1]: "2710\r\n" & piece & "\r\n" else: piece)
            if a[1]: a[0].send("0\r\n\r\n"), (s, chunk))
        sleep 1500                              # the loop's audits run each second
        let go = connectTimeout(srv.port, 5000)
        go.send("GET /go HTTP/1.1\r\nHost: h\r\n\r\n")
        check go.readHttpResponse(5000).body == "went"
        go.close()
        check s.readHttpResponse(8000).body == "got " & $n
        joinThread(thr)
        s.close()

  test "h1: a streamed answer to a body nobody asks for":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      let s = connectTimeout(srv.port, 8000)
      defer: s.close()
      s.send("POST /hold/stream HTTP/1.1\r\nHost: h\r\nContent-Length: " &
             "2000000\r\n\r\n" & "x".repeat(200_000))
      for _ in 0 ..< 2:
        sleep 2200                       # past two passes of the loop's audits
        let go = connectTimeout(srv.port, 5000)
        go.send("GET /go HTTP/1.1\r\nHost: h\r\n\r\n")
        check go.readHttpResponse(5000).body == "went"
        go.close()
      var got = ""
      while (let part = s.recv(4096); part.len > 0): got.add part
      check got.startsWith("HTTP/1.1 403")
      check "no " in got and "thanks" in got

  test "h1: the connection's next request has its own limit":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      s.send("POST /buf/raised HTTP/1.1\r\nHost: h\r\nContent-Length: 200000" &
             "\r\n\r\n" & "x".repeat(200_000))
      check s.readHttpResponse(5000).body == "got 200000"
      s.send("POST /buf HTTP/1.1\r\nHost: h\r\nContent-Length: 200000\r\n\r\n")
      check s.readHttpResponse(5000).head.startsWith("HTTP/1.1 413")

  test "h2: a refused body costs its stream only":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      proc head(path: string, length = -1): seq[(string, string)] =
        result = @{":method": "POST", ":scheme": "http", ":path": path,
                   ":authority": "h"}
        if length >= 0: result.add ("content-length", $length)
      proc status(frames: seq[Frame], sid: uint32): string =
        for (n, v) in decodeHeaders(frames.headerPayload(sid)):
          if n == ":status": return v
      # Many refused bodies, each sent past the refusal: 100 x 60 KB is six
      # connection windows' worth unless their credit comes back.
      var sid = 1'u32
      for i in 0 ..< 100:
        var f = ""
        f.addRequest(sid, head("/buf/lowered"), endStream = false)
        for _ in 0 ..< 4: f.addData(sid, "x".repeat(15_000))
        c.sendRaw(f)
        let me = sid
        let frames = c.readFrames(4000, until = proc(fs: seq[Frame]): bool =
          fs.rstError(me) >= 0 or fs.goawayError >= 0)
        check frames.status(sid) == "413"
        check frames.rstError(sid) == int(errNoError)
        check frames.goawayError == -1
        if frames.status(sid) != "413": break
        inc sid, 2
      var f = ""
      f.addRequest(sid, head("/buf", 5), endStream = false)
      f.addData(sid, "hello", endStream = true)
      c.sendRaw(f)
      let me = sid
      let frames = c.readFrames(4000, until = proc(fs: seq[Frame]): bool =
        fs.hasResponse(me))
      check frames.status(sid) == "200"

  test "h2: without a limit of its own a streaming route takes any body":
    const n = 200_000
    let small = initVortexConfig(numThreads = 1, maxBodySize = 2000)
    withServer(rt.toHandler, small, rt.streamPredicate, srv):
      for path in ["/str", "/hold/any"]:       # read as it comes, and late
        var c = newH2TestConn(srv.port)
        defer: c.close()
        var f = ""
        f.addRequest(1, @{":method": "POST", ":scheme": "http", ":path": path,
                          ":authority": "h"}, endStream = false)
        for i in 1 .. n div 10_000:
          f.addData(1, "x".repeat(10_000), endStream = i == n div 10_000)
        c.sendRaw(f)
        if path == "/hold/any":
          sleep 300
          let go = connectTimeout(srv.port, 5000)
          go.send("GET /go HTTP/1.1\r\nHost: h\r\n\r\n")
          check go.readHttpResponse(5000).body == "went"
          go.close()
        let frames = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
          fs.hasResponse(1) or fs.goawayError >= 0)
        check decodeHeaders(frames.headerPayload(1))[0] == (":status", "200")

  test "h2: trailers do not make a refused body complete":
    withServer(rt.toHandler, plain, rt.streamPredicate, srv):
      var c = newH2TestConn(srv.port)
      defer: c.close()
      # No window for the 413, so the stream is still there for the trailers.
      var f = ""
      f.addSettingFrame(setInitialWindowSize, 0)
      f.addRequest(1, @{":method": "POST", ":scheme": "http", ":path": "/lost",
                        ":authority": "h"}, endStream = false)
      c.sendRaw(f)
      sleep 200
      f = ""
      f.addData(1, "x".repeat(lowered + 1))
      f.addRequest(1, @{"x-checksum": "1"}, endStream = true)
      c.sendRaw(f)
      sleep 200
      let (ends, cut) = (streamEnds.load, truncatedEnds.load)
      let go = connectTimeout(srv.port, 5000)
      defer: go.close()
      go.send("GET /go HTTP/1.1\r\nHost: h\r\n\r\n")
      check go.readHttpResponse(5000).body == "went"
      waitFor streamEnds.load == ends + 1
      check truncatedEnds.load == cut + 1

for f in walkFiles(base & ".*"): removeFile(f)
echo "route body limit ok"
