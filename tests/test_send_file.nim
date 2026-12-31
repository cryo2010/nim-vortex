## `res.sendFile` over HTTP/1.1, HTTP/2 and HTTP/3 (one TLS server, a curl that
## speaks all three): the content type of small and streamed files (#428), one
## descriptor per response, closed however it ends, and one consistent file when
## it is replaced mid-download (#429), and calls from off the loop thread (#424).
## From the call on the response is the file's: later calls on it do nothing.

import std/[unittest, sugar, os, osproc, net, httpcore, strutils, sequtils, monotimes,
            times, atomics]
from std/posix import nil
import vortex/[settings, request, server, routing, staticfiles, lifecycle]
import ./helper
import ./drainhelper

let curlBin = requireH3Curl()
let certs = makeCertPair("vortex_send_file_cert_")
let (certFile, keyFile) = when defined(plainHttp): ("", "")
                          else: (certs.cert, certs.key)
let dir = getTempDir() / "vortex_send_file_" & $getCurrentProcessId()
removeDir(dir)
createDir(dir)

const
  small = "0123456789"
  bigLen = 3 * 1024 * 1024          # streamed: many chunk reads
let big = "0123456789ABCDEF".repeat(bigLen div 16)

for ext in ["m3u8", "ts", "m4s"]: writeFile(dir / "small." & ext, small)
writeFile(dir / "blob", small)
writeFile(dir / "bigblob", big)
writeFile(dir / "big.ts", big)

proc serveOne(path: string, opts: StaticOptions): RequestHandler =
  proc (req: Request, res: Response) {.gcsafe.} = res.sendFile(path, opts)

let rt = newRouter()
rt.get("/files/*", staticHandler(dir))
let manifest = staticOptions(contentType = "application/vnd.test.v1+json")
rt.get("/typed/small", serveOne(dir / "blob", manifest))
rt.get("/typed/big", serveOne(dir / "bigblob", manifest))
rt.get("/typed/dir/*", staticHandler(dir, manifest))

type Got = tuple[status: int, headers: seq[(string, string)], body: string]

when defined(plainHttp):
  const protos = ["--http1.1", "--http2-prior-knowledge"]
  const scheme = "http"
else:
  const protos = ["--http1.1", "--http2", "--http3-only"]
  const scheme = "https"

proc fetch(port: Port, proto, path: string, args = ""): Got =
  ## One request; `status` 0 when curl failed. The final response's headers.
  let hf = dir / ".." / "vortex_sf_h_" & $getCurrentProcessId()
  let bf = dir / ".." / "vortex_sf_b_" & $getCurrentProcessId()
  removeFile(bf)
  let (outp, rc) = execCmdEx(curlBin & " -sk -m 20 " & proto & " -D " & hf &
    " -o " & bf & " -w '%{http_code}' " & args & " " & scheme & "://localhost:" &
    $port & path)
  if rc != 0: return
  result.status = parseInt(outp.strip)
  for line in readFile(hf).splitLines:
    let c = line.find(':', 1)
    if c > 0: result.headers.add (line[0 ..< c].toLowerAscii, line[c+1 .. ^1].strip)
  if fileExists(bf): result.body = readFile(bf)
  removeFile(hf); removeFile(bf)

proc header(g: Got, name: string): string =
  let hits = g.headers.filterIt(it[0] == name)
  if hits.len == 1: hits[0][1] else: "<" & $hits.len & " values>"

let cfg = initVortexConfig(numThreads = 1, workerThreads = 2,
                           certFile = certFile, keyFile = keyFile)

var outcomes: array[RequestOutcome, Atomic[int]]
let aborting = newRouter()
for (file, path) in {"blob": dir / "blob", "bigblob": dir / "bigblob"}:
  capture file, path:
    aborting.get("/now/" & file, proc (req: Request, res: Response) {.gcsafe.} =
      res.sendFile(path)
      res.abort()
      res.abort()
      res.send(Http200, "too late"))
    aborting.get("/posted/" & file, proc (req: Request, res: Response) {.gcsafe.} =
      proc abortSoon() =
        res.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} = res.abort())
      # A worker reads a small file whole, and may be done before the handler goes
      # on: posted after that, the abort would find the response complete.
      if file == "blob": abortSoon()
      res.sendFile(path)
      if file != "blob": abortSoon()
      sleep 20)                             # so the head is on its way
aborting.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))
aborting.post("/never", proc (req: Request, res: Response) {.gcsafe.} =
  res.abort()                               # nothing was started: no effect
  res.send(Http200, "ok"))

suite "abort of a sendFile (#431)":
  setup:
    for o in outcomes.mitems: o.store(0)
    var acfg = cfg
    acfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
      discard outcomes[info.outcome].fetchAdd(1)
    let srv = aborting.toHandler.newVortex(acfg).start(0)
  teardown: srv.close()
  for proto in protos:
    test "cuts it, whether the head has left or not " & proto:
      for path in ["/now/blob", "/now/bigblob", "/posted/blob", "/posted/bigblob"]:
        checkpoint path
        let t0 = getMonoTime()
        let u = " " & scheme & "://localhost:" & $srv.port
        # The second request shares the connection where the protocol lets it.
        let (outp, _) = execCmdEx(curlBin & " -sk -m 20 " & proto &
          " -w '%{http_code}/%{exitcode};'" & " -o /dev/null" & u & path &
          " --next -sk -m 20 " & proto & " -w '%{http_code}'" & u & "/ok")
        let first = outp[0 ..< max(0, outp.find(';'))]
        check first.len > 0 and not first.endsWith("/0")
        checkpoint outp
        check outp.strip.endsWith("ok200")
        check (getMonoTime() - t0).inSeconds < 5
      check until(proc (): bool = outcomes[RequestOutcome.Completed].load == 4)
      check outcomes[RequestOutcome.Aborted].load == 4
    test "is not one of a response that was not started " & proto:
      check fetch(srv.port, proto, "/never", "-d x").body == "ok"

suite "sendFile content type (#428)":
  withServer(rt.toHandler, cfg, srv):
    for proto in protos:
      test "HLS files have their media types " & proto:
        for (ext, mime) in {"m3u8": "application/vnd.apple.mpegurl",
                            "ts": "video/mp2t", "m4s": "video/iso.segment"}:
          let g = fetch(srv.port, proto, "/files/small." & ext)
          check g.status == 200
          check g.header("content-type") == mime
          check g.body == small
        let g = fetch(srv.port, proto, "/files/big.ts")
        check g.header("content-type") == "video/mp2t"
        check g.body == big

      test "StaticOptions.contentType, small, streamed, range and HEAD " & proto:
        const want = "application/vnd.test.v1+json"
        for path in ["/typed/small", "/typed/big", "/typed/dir/small.ts"]:
          let g = fetch(srv.port, proto, path)
          check g.status == 200
          check g.header("content-type") == want
          check g.body == (if path == "/typed/big": big else: small)
          let head = fetch(srv.port, proto, path, "-I")
          check head.status == 200
          check head.header("content-type") == want
          let part = fetch(srv.port, proto, path, "-r 2-5")
          check part.status == 206
          check part.header("content-type") == want
          check part.body == "2345"
        let bigPart = fetch(srv.port, proto, "/typed/big", "-r 1-")
        check bigPart.status == 206
        check bigPart.header("content-type") == want
        check bigPart.body == big[1 .. ^1]

# --- one descriptor per response ----------------------------------------------

const hugeLen = 24 * 1024 * 1024
let hugeDir = dir / "huge"
createDir(hugeDir)
let huge = hugeDir / "file"
let hugeReal = expandFilename(hugeDir)
proc writeHuge(to: string, c: char) = writeFile(to, c.repeat(hugeLen))
writeHuge(huge, 'a')
writeFile(hugeDir / "tiny", small)
rt.get("/huge/*", staticHandler(hugeDir))

proc openFiles(): int =
  ## Descriptors this process, the server's, holds on files in `hugeDir`.
  for fd in 0 ..< 512:
    when defined(macosx):
      var buf: array[1025, char]
      if posix.fcntl(cint(fd), cint(50), addr buf) != 0: continue  # F_GETPATH
      let path = $cast[cstring](addr buf)
    else:
      var path: string
      try: path = expandSymlink("/proc/self/fd/" & $fd)
      except OSError: continue
    if path.startsWith(hugeReal): inc result

proc waitOpen(want: int, seconds = 8): bool =
  let t0 = getMonoTime()
  while (getMonoTime() - t0).inSeconds < seconds:
    if openFiles() == want: return true
    sleep 10

proc download(port: Port, proto, rate: string, outFile: string): Process =
  ## A client that takes the file at `rate` bytes per second.
  startProcess(curlBin, args = ["-sk", "-m", "60", proto, "--limit-rate", rate,
    "-o", outFile, scheme & "://localhost:" & $port & "/huge/file"])

suite "sendFile holds one descriptor (#429)":
  let outFile = dir / "download"
  # Writing over a stalled socket must not end the download first.
  let slowCfg = initVortexConfig(numThreads = 1, workerThreads = 2,
                                 certFile = certFile, keyFile = keyFile,
                                 shutdownGrace = 1, keepAliveTimeout = 4)
  withServer(rt.toHandler, slowCfg, srv):
    for proto in protos:
      test "closed after every kind of answer " & proto:
        let whole = fetch(srv.port, proto, "/huge/file")
        check whole.body.len == hugeLen
        let etag = whole.header("etag")
        check waitOpen(0)
        for (args, status, length) in {
            "-I": (200, 0), "-r 10-19": (206, 10),
            "-r 1000000-9999999": (206, 9_000_000),
            "-r 999999999-": (416, 0),
            "-H 'If-None-Match: " & etag & "'": (304, 0),
            "-H 'If-Match: \"other\"'": (412, 0)}.mapIt((it[0], it[1][0], it[1][1])):
          let g = fetch(srv.port, proto, "/huge/file", args)
          checkpoint args
          check g.status == status
          if status == 206: check g.body.len == length
          check waitOpen(0)
        check fetch(srv.port, proto, "/huge/tiny").body == small
        check fetch(srv.port, proto, "/huge/none").status == 404
        check waitOpen(0)

      test "closed when the client goes away " & proto:
        let p = download(srv.port, proto, "200k", outFile)
        check waitOpen(1)
        sleep 300
        check openFiles() == 1                 # one, however many chunks went out
        p.kill()
        discard p.waitForExit()
        p.close()
        check waitOpen(0, 40)

      test "closed when the file is truncated under it, and the body cut " & proto:
        let p = download(srv.port, proto, "2M", outFile)
        check waitOpen(1)
        discard posix.truncate(cstring(huge), posix.Off(1000))
        check p.waitForExit() != 0
        p.close()
        check waitOpen(0)
        writeHuge(huge, 'a')

      test "a file replaced mid-download arrives as it was " & proto:
        writeHuge(huge & ".new", 'b')          # first: the download takes 2 s
        let p = download(srv.port, proto, "12M", outFile)
        check waitOpen(1)
        moveFile(huge & ".new", huge)
        check p.peekExitCode() == -1           # replaced under the transfer
        check p.waitForExit() == 0
        p.close()
        let got = readFile(outFile)
        check got.len == hugeLen
        check got.count('a') == hugeLen
        check fetch(srv.port, proto, "/huge/file").body == 'b'.repeat(hugeLen)
        writeHuge(huge, 'a')

  for proto in protos:
    test "closed when the server shuts down " & proto:
      var srv = newVortex(rt.toHandler, slowCfg).start(0)
      let p = download(srv.port, proto, "200k", outFile)
      check waitOpen(1)
      srv.close()
      check waitOpen(0)
      p.kill()
      discard p.waitForExit()
      p.close()

  test "a FIFO is no file, and does not hang the worker":
    check posix.mkfifo(cstring(hugeDir / "fifo"), 0o600) == 0
    withServer(rt.toHandler, slowCfg, srv):
      check fetch(srv.port, "--http1.1", "/huge/fifo").status == 404

# --- validators ---------------------------------------------------------------

let tagged = dir / "tagged"
writeFile(tagged, small)
const digest = "sha256:0123abcd"
for (name, tag) in {"digest": digest, "quoted": "\"a,b\"", "weak": "W/\"w1\"",
                    "bad": "a\"b", "nul": "a\0b", "space": "a b"}:
  rt.get("/tag/" & name, serveOne(tagged, staticOptions(entityTag = tag)))
rt.get("/tag/big", serveOne(dir / "bigblob", staticOptions(entityTag = digest)))
rt.get("/tag/off", serveOne(tagged, staticOptions(etag = false,
                                                  entityTag = digest)))
rt.get("/tag/default", serveOne(tagged, staticOptions(lastModified = false)))

suite "sendFile validators (#429)":
  withServer(rt.toHandler, cfg, srv):
    for proto in protos:
      proc ask(path: string, args = ""): Got = fetch(srv.port, proto, path, args)
      test "the caller's entity tag " & proto:
        for path in ["/tag/digest", "/tag/big"]:
          check ask(path).header("etag") == "\"" & digest & "\""
          check ask(path, "-I").header("etag") == "\"" & digest & "\""
          let hit = ask(path, "-H 'If-None-Match: \"x\", \"" & digest & "\"'")
          check hit.status == 304
          check hit.header("etag") == "\"" & digest & "\""
          check ask(path, "-H 'If-None-Match: \"other\"'").status == 200
          check ask(path, "-H 'If-Match: \"other\"'").status == 412
          check ask(path, "-r 0-1 -H 'If-Range: \"" & digest & "\"'").status == 206
          check ask(path, "-r 0-1 -H 'If-Range: \"other\"'").status == 200
        check ask("/tag/quoted").header("etag") == "\"a,b\""
        check ask("/tag/quoted", "-H 'If-None-Match: \"x\", \"a,b\"'").status == 304
        check ask("/tag/quoted", "-H 'If-None-Match: \"a\", \"b\"'").status == 200
        check ask("/tag/weak").header("etag") == "W/\"w1\""
        check ask("/tag/weak", "-H 'If-None-Match: \"w1\"'").status == 304
        check ask("/tag/weak", "-H 'If-Match: W/\"w1\"'").status == 412
        check ask("/tag/off").header("etag") == "<0 values>"
        for bad in ["bad", "nul", "space"]:
          check ask("/tag/" & bad).status == 500

      test "a file rewritten within the second gets another tag " & proto:
        let at = getTime().toUnix
        setLastModificationTime(tagged, initTime(at, 100_000_000))
        let old = ask("/tag/default").header("etag")
        check old.startsWith("\"")
        writeFile(tagged, small.replace('0', 'X'))   # the same size
        setLastModificationTime(tagged, initTime(at, 200_000_000))
        let g = ask("/tag/default", "-H 'If-None-Match: " & old & "'")
        check g.status == 200
        check g.header("etag") != old
        check g.body[0] == 'X'
        writeFile(tagged, small)

  test "a directory has no entity tag":
    expect ValueError: discard staticHandler(dir, staticOptions(entityTag = "x"))

# --- off the loop thread (#424) -----------------------------------------------

let smallFile = dir / "blob"
let bigFile = dir / "bigblob"
proc fileFor(req: Request): string {.gcsafe.} =
  {.cast(gcsafe).}:
    if req.path.endsWith("big"): bigFile
    elif req.path.endsWith("none"): dir / "none"
    else: smallFile

rt.get("/off/body/:f", proc (req: Request, res: Response) {.gcsafe.} =
  let path = fileFor(req)
  req.blocking(path):
    res.sendFile(path))
rt.get("/off/twice/:f", proc (req: Request, res: Response) {.gcsafe.} =
  let path = fileFor(req)
  req.blocking(path):
    res.sendFile(path)
    res.sendFile(path)                 # dropped, like a second send
    res.send(Http200, "again")
    raise newException(ValueError, "after the answer"))
rt.get("/off/late/:f", proc (req: Request, res: Response) {.gcsafe.} =
  let path = fileFor(req)
  req.blocking(path):
    res.send(Http200, "first")
    res.sendFile(path))
var keptRes: Response
var kept: Atomic[bool]
rt.get("/off/keep", proc (req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}: keptRes = res
  kept.store(true))
rt.get("/off/answer-kept/:f", proc (req: Request, res: Response) {.gcsafe.} =
  let path = fileFor(req)
  req.blocking(path):
    {.cast(gcsafe).}: keptRes.sendFile(path)
    res.send(Http200, "own"))

var appThread: Thread[string]
proc answerKept(path: string) {.thread.} =
  {.cast(gcsafe).}:
    keptRes.sendFile(path)
    keptRes.sendFile(path)             # the loop drops the second

suite "sendFile off the loop thread (#424)":
  withServer(rt.toHandler, cfg, srv):
    for proto in protos:
      proc ask(path: string, args = ""): Got = fetch(srv.port, proto, path, args)
      test "from a blocking: body " & proto:
        check ask("/off/body/small").body == small
        check ask("/off/body/big").body == big
        check ask("/off/body/none").status == 404
        check ask("/off/body/big", "-I").header("content-length") == $bigLen
        check ask("/off/body/big", "-r 5-9").body == big[5 .. 9]   # its headers
        let tag = ask("/off/body/small").header("etag")
        check ask("/off/body/small", "-H 'If-None-Match: " & tag & "'").status == 304

      test "a blocking: body answers once " & proto:
        for f in ["small", "big"]:
          check ask("/off/twice/" & f).body == (if f == "big": big else: small)
          check ask("/off/late/" & f).body == "first"
        # The task's pin was released exactly once: the same connection goes on.
        let bf = dir / "both"
        let url = scheme & "://localhost:" & $srv.port & "/off/twice/"
        let (outp, rc) = execCmdEx(curlBin & " -sk -m 20 " & proto &
          " -w '%{num_connects},' -o " & bf & " " & url & "big -o " & bf & " " &
          url & "small -o " & bf & " " & url & "small")
        check rc == 0
        check outp.strip == "1,0,0,"

      test "a kept handle, from a worker and from a thread of the app's " & proto:
        for fromWorker in [true, false]:
          for f in ["small", "big"]:
            kept.store(false)
            let bf = dir / "kept"
            let p = startProcess(curlBin, args = ["-sk", "-m", "20", proto, "-o",
              bf, scheme & "://localhost:" & $srv.port & "/off/keep"])
            for _ in 0 ..< 500:
              if kept.load: break
              sleep 10
            check kept.load
            if fromWorker: check ask("/off/answer-kept/" & f).body == "own"
            else:
              createThread(appThread, answerKept,
                           if f == "big": bigFile else: smallFile)
              joinThread(appThread)
            check p.waitForExit() == 0
            p.close()
            check readFile(bf) == (if f == "big": big else: small)

type Later = proc (req: Request, res: Response) {.nimcall, gcsafe.}
var endings: Atomic[int]           ## onDrain callbacks that saw the response ended
var strays: Atomic[int]            ## calls that said they had an effect

let laters: seq[(string, Later)] = @[
  ("write", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    if res.write("STRAY"): strays.atomicInc),
  ("finish", proc (req: Request, res: Response) {.nimcall, gcsafe.} = res.finish()),
  ("stream", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    res.stream(Http201, "text/plain"): res.write("STRAY")),
  ("sse", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    let s = res.sse()
    if s.send("STRAY"): strays.atomicInc
    s.close()),
  ("drain", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    res.onDrain(proc (res: Response) {.gcsafe.} =
      strays.atomicInc
      res.write("STRAY"))),
  ("send", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    res.send(Http201, "STRAY")),
  ("fields", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    res.headers["X-Mine"] = "STRAY"
    res.headers.add("X-Stray", "1")
    res.trailers["X-Stray"] = "1"
    res.informational(Http103, {"X-Stray": "1"})),
  ("empty", proc (req: Request, res: Response) {.nimcall, gcsafe.} = res.send(Http204)),
  ("other", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    {.cast(gcsafe).}: res.sendFile(dir / "small.ts")),
  ("worker", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    req.blocking: res.send(Http201, "STRAY")),
  ("workerfile", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    var path = ""
    {.cast(gcsafe).}: path = dir / "small.ts"
    req.blocking(path): res.sendFile(path)),
  ("workerfails", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    req.blocking: raise newException(ValueError, "as a test")),
  ("raise", proc (req: Request, res: Response) {.nimcall, gcsafe.} =
    raise newException(ValueError, "as a test"))]

proc whenOut(res: Response, which: int) {.gcsafe.} =
  ## Make call `which` once the file's head is out.
  res.loop.post((res, which), proc (at: (Response, int)) {.nimcall, gcsafe.} =
    if not at[0].responded: whenOut(at[0], at[1])
    else:
      {.cast(gcsafe).}: laters[at[1]][1](Request(), at[0]))

let closed = newRouter()
for i, (name, call) in laters:
  capture i, call:
    closed.get("/now/" & name & "/:f", proc (req: Request, res: Response) {.gcsafe.} =
      res.headers["X-Mine"] = "kept"
      res.sendFile(fileFor(req))
      if not res.ended: strays.atomicInc
      call(req, res))
    if not name.startsWith("worker") and name != "raise":
      closed.get("/late/" & name & "/:f", proc (req: Request, res: Response) {.gcsafe.} =
        res.sendFile(fileFor(req))
        whenOut(res, i))
closed.get("/before/:f", proc (req: Request, res: Response) {.gcsafe.} =
  res.onDrain(proc (res: Response) {.gcsafe.} =
    if res.ended and not res.write("STRAY"): endings.atomicInc)
  res.sendFile(fileFor(req)))

suite "calls after sendFile do nothing (#578)":
  withServer(closed.toHandler, cfg, srv):
    for proto in protos:
      setup: strays.store(0)
      template checkFile(path: string) =
        for f in ["small", "big"]:
          checkpoint path & f
          let g = fetch(srv.port, proto, path & f)
          check g.status == 200
          let whole = g.body == (if f == "big": big else: small)
          check whole                      # without 3 MB of it in the log
          if path.startsWith("/now"): check g.header("x-mine") == "kept"
          check g.header("x-stray") == "<0 values>"      # nor a trailer, nor a 103
      test "made at once " & proto:
        for (name, _) in laters: checkFile("/now/" & name & "/")
        check fetch(srv.port, proto, "/now/send/none").status == 404
        check strays.load == 0
      test "made with the file on its way " & proto:
        for (name, _) in laters:
          if not name.startsWith("worker") and name != "raise":
            checkFile("/late/" & name & "/")
        check strays.load == 0
      test "an onDrain from before is told of the end " & proto:
        endings.store(0)
        checkFile("/before/")
        check endings.load == 2
      test "the connection goes on after it " & proto:
        let url = scheme & "://localhost:" & $srv.port
        for name in ["write", "send", "worker", "workerfile", "finish"]:
          checkpoint name
          let (outp, rc) = execCmdEx(curlBin & " -sk -m 20 " & proto &
            " -w '%{num_connects},' -o " & (dir / "one") & " " & url & "/now/" & name &
            "/big -o " & (dir / "two") & " " & url & "/now/" & name & "/small")
          check rc == 0
          check outp.strip == "1,0,"
          let whole = readFile(dir / "one") == big and readFile(dir / "two") == small
          check whole

removeDir(dir)
removeDir(certs.cert.parentDir)
echo "send file ok"
