## A sync `req.stream(chunk, last)` block that raises (#440), over HTTP/1.1,
## HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped): the request is answered
## 500, or a streamed response in progress is cut, and the block never runs again
## for that request, whatever else of the body arrives and however it ends.

import std/[unittest, net, httpcore, strutils, atomics, os]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client

var runs: Atomic[int]              # times a block ran for the current request

proc hFirst(req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last):
    runs.atomicInc
    raise newException(ValueError, "disk full")

proc hLast(req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last):
    if last:
      runs.atomicInc
      raise newException(ValueError, "commit failed")

proc hMid(req: Request, res: Response) {.gcsafe.} =
  ## Raises with a streamed response open.
  res.sendHead(Http200, "text/plain")
  req.stream(chunk, last):
    runs.atomicInc
    res.write("part")
    raise newException(ValueError, "disk full")

proc hAnswered(req: Request, res: Response) {.gcsafe.} =
  ## Raises once the response is complete: it stands.
  req.stream(chunk, last):
    if last:
      runs.atomicInc
      res.send(Http201, "stored")
      raise newException(ValueError, "too late to matter")

proc hDefect(req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last):
    runs.atomicInc
    raise newException(IndexDefect, "a bug")

proc hPing(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "pong")

var rt = newRouter()
rt.post("/first", hFirst, streaming = true)
rt.post("/last", hLast, streaming = true)
rt.post("/mid", hMid, streaming = true)
rt.post("/answered", hAnswered, streaming = true)
rt.post("/defect", hDefect, streaming = true)
rt.get("/ping", hPing)

proc waitRuns(n: int): bool =
  for _ in 0 ..< 500:
    if runs.load >= n: return true
    sleep(10)
  false

withServer(rt.toHandler, initVortexConfig(numThreads = 1),
           rt.streamPredicate, srv):
  proc post(path, framing, first: string): Socket =
    runs.store(0)
    result = connectTimeout(srv.port, 5000)
    result.send("POST " & path & " HTTP/1.1\r\nHost: x\r\n" & framing &
                "\r\n\r\n" & first)

  proc finish(s: Socket, rest: string): string =
    ## Everything the server says, to EOF; the rest of the body follows the raise.
    check waitRuns(1)
    try: s.send(rest)
    except OSError: discard          # already closed
    result = s.recvUntilClose(5000)
    s.close()

  proc pong(): bool =
    let s = connectTimeout(srv.port, 5000)
    defer: s.close()
    s.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
    s.readHttpResponse(5000).body == "pong"

  const framings = [("Content-Length: 6", "abc", "def"),
                    ("Transfer-Encoding: chunked", "3\r\nabc\r\n",
                     "3\r\ndef\r\n0\r\n\r\n")]

  suite "a raise in a sync req.stream block over HTTP/1.1 (#440)":
    test "before a response: 500, the block does not run again":
      for (framing, first, rest) in framings:
        let raw = post("/first", framing, first).finish(rest)
        check raw.startsWith("HTTP/1.1 500")
        check raw.count("HTTP/1.1 ") == 1
        check runs.load == 1
        # The client leaves with the body unfinished: no `last` call either.
        let s = post("/first", framing, first)
        check waitRuns(1)
        s.close()
        check pong()
        sleep(100)
        check runs.load == 1

    test "on the last chunk: 500, and the connection serves the next request":
      for (framing, first, rest) in framings:
        let s = post("/last", framing, first & rest)
        defer: s.close()
        check s.readHttpResponse(5000).head.startsWith("HTTP/1.1 500")
        s.send("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
        check s.readHttpResponse(5000).body == "pong"
        check runs.load == 1

    test "with a streamed response open: cut without a terminator":
      for (framing, first, rest) in framings:
        let raw = post("/mid", framing, first).finish(rest)
        check raw.startsWith("HTTP/1.1 200")
        check raw.endsWith("4\r\npart\r\n")
        check runs.load == 1

    test "with the response complete: it stands":
      let s = post("/answered", "Content-Length: 6", "abcdef")
      defer: s.close()
      let r = s.readHttpResponse(5000)
      check r.head.startsWith("HTTP/1.1 201") and r.body == "stored"
      check runs.load == 1

    test "a Defect: 500 as well, the block does not run again":
      let raw = post("/defect", "Content-Length: 6", "abc").finish("def")
      check raw.startsWith("HTTP/1.1 500")
      check raw.count("HTTP/1.1 ") == 1
      check pong()
      check runs.load == 1

  proc h2Upload(path: string, split: bool): seq[Frame] =
    ## Two DATA frames, the second after the block ran if `split`.
    runs.store(0)
    var c = newH2TestConn(srv.port)
    defer: c.close()
    var f = ""
    f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
      (":path", path), (":authority", "x")], endStream = false)
    f.addData(1, "abc")
    if split:
      c.sendAll(f)
      check waitRuns(1)
      f = ""
    f.addData(1, "def", endStream = true)
    f.addRequest(3, @[(":method", "GET"), (":scheme", "http"),
      (":path", "/ping"), (":authority", "x")])
    c.sendAll(f)
    # The rest of the connection goes on: stream 3 is answered.
    result = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(3) and (fs.rstError(1) >= 0 or fs.hasResponse(1)))

  proc status(frames: seq[Frame], sid: uint32): string =
    for (n, v) in decodeHeaders(frames.headerPayload(sid)):
      if n == ":status": return v

  suite "a raise in a sync req.stream block over HTTP/2 (#440)":
    test "before a response: 500, the block does not run again":
      for (path, split) in [("/first", true), ("/first", false),
                            ("/defect", true), ("/defect", false)]:
        let fs = h2Upload(path, split)
        check fs.status(1) == "500"
        check fs.status(3) == "200"
        check runs.load == 1
      check h2Upload("/last", false).status(1) == "500"
      check runs.load == 1

    test "with a streamed response open: the stream is reset":
      for split in [true, false]:
        let fs = h2Upload("/mid", split)
        check fs.status(1) == "200"
        check fs.rstError(1) == int(errInternal)
        check fs.status(3) == "200"
        check runs.load == 1

    test "with the response complete: it stands":
      let fs = h2Upload("/answered", false)
      check fs.status(1) == "201"
      check fs.rstError(1) == -1

when not defined(plainHttp):
  suite "a raise in a sync req.stream block over HTTP/3 (#440)":
    test "h3: 500, or a reset with a streamed response open":
      let bin = findH3Curl()
      if bin.len == 0: skip()
      else:
        let (certFile, keyFile) = makeCertPair("vortex_block_raise_")
        # Several times the stream window, so the raise comes mid-body.
        let up = certFile.parentDir / "upload.bin"
        writeFile(up, "u".repeat(4 * 1024 * 1024))
        withServer(rt.toHandler, initVortexConfig(numThreads = 1,
                     certFile = certFile, keyFile = keyFile),
                   rt.streamPredicate, srv3):
          let base = "https://localhost:" & $srv3.port
          for path in ["/first", "/last", "/defect"]:
            for body in ["-d abc", "--data-binary @" & up]:
              runs.store(0)
              let (output, _) = h3curl(bin,
                "-o /dev/null -w '%{http_code}' " & body & " " & base & path)
              check output == "500"
              check runs.load == 1
          runs.store(0)
          let (_, rc) = h3curl(bin, "-o /dev/null -d abc " & base & "/mid")
          check rc != 0
          check runs.load == 1
          check h3curl(bin, base & "/ping") == ("pong", 0)
        removeDir(certFile.parentDir)

echo "server shut down cleanly"
