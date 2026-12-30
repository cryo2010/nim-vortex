## A whole response sent while a streamed one is open (#498): the open one is cut,
## so that the client is not left waiting for its end, and onError is told. From the
## handler, from a task that runs later, from a worker, and with a file, over
## HTTP/1.1, HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped).

import std/[unittest, net, httpcore, strutils, atomics, os, osproc]
import vortex/[settings, lifecycle, request, server, routing, streaming, staticfiles, loops]
import ./helper

var told: Atomic[int]
var tolds: Atomic[int]             # errors that name something else

proc onError(info: RequestInfo, e: ref Exception) {.gcsafe, raises: [].} =
  if "sent after res.sendHead" in e.msg: told.atomicInc
  else: tolds.atomicInc

let file = getTempDir() / ("vortex_after_head_" & $getCurrentProcessId())
writeFile(file, repeat('f', 2_000_000))

proc open(res: Response) =
  res.sendHead(Http200, "text/plain")
  res.write("part")

var rt = newRouter()
rt.get("/send", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  res.send(Http200, "whole")
  res.send(Http200, "again"))
rt.get("/empty", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  res.send(Http204))
rt.get("/length", proc (req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain", contentLength = 5)
  res.send(Http200, "whole"))
rt.get("/sse", proc (req: Request, res: Response) {.gcsafe.} =
  discard res.sse().send("one")
  res.send(Http200, "whole"))
rt.get("/later", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  req.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} =
    res.send(Http200, "whole")))
rt.get("/worker", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  req.blocking: res.send(Http200, "whole"))
rt.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  {.gcsafe.}: res.sendFile(file))
rt.get("/worker-raises", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  req.blocking: raise newException(ValueError, "boom"))
rt.get("/after-finish", proc (req: Request, res: Response) {.gcsafe.} =
  res.open()
  res.finish()
  res.send(Http200, "whole"))
rt.get("/send-in-file", proc (req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(file)
  req.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} =
    for _ in 0 ..< 1000:                   # until the file's head is out
      if res.responded: break
      sleep 1
    if res.responded: res.send(Http200, "whole")))
rt.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))

proc run(proto, curl, origin: string) =
  proc get(path: string): tuple[body: string, rc: int] =
    let bodyf = file & ".out"
    writeFile(bodyf, "")
    result.rc = execCmdEx(curl & " -s -k -m 8 -o " & bodyf & " " & origin & path)[1]
    result.body = readFile(bodyf)

  suite "a response sent while another is streamed, " & proto & " (#498)":
    setup:
      told.store(0)
      tolds.store(0)
    test "cuts the open one and tells the application, once":
      for path in ["/send", "/empty", "/length", "/sse", "/later", "/worker", "/file"]:
        let before = told.load
        let r = get(path)
        checkpoint path & ": " & $r
        check r.rc notin [0, 28]             # an incomplete transfer, no timeout
        check "whole" notin r.body
        check told.load == before + 1
        check get("/ok") == ("ok", 0)
      check tolds.load == 0
    test "a worker that raises cuts it as well, and is reported as such":
      let r = get("/worker-raises")
      check r.rc notin [0, 28]
      check tolds.load == 1
      check told.load == 0
    test "a finished response stands, and so does a file under way":
      check get("/after-finish") == ("part", 0)
      check get("/send-in-file").body.len == 2_000_000
      check told.load + tolds.load == 0

let curl = requireCurl()
let config = initVortexConfig(numThreads = 1, workerThreads = 1, onError = onError)
withServer(rt.toHandler, config, srv):
  run("HTTP/1.1", curl, "http://127.0.0.1:" & $srv.port)
  run("HTTP/2", curl & " --http2-prior-knowledge", "http://127.0.0.1:" & $srv.port)

let curl3 = findH3Curl()
if curl3.len == 0: echo "SKIP: HTTP/3 (no HTTP/3-capable curl found)"
else:
  let (cert, key) = makeCertPair("vortex_after_head_h3_")
  var tls = config
  tls.certFile = cert
  tls.keyFile = key
  withServer(rt.toHandler, tls, srv):
    run("HTTP/3", curl3 & " --http3-only", "https://localhost:" & $srv.port)
  removeDir(cert.parentDir)
removeFile(file)
removeFile(file & ".out")
echo "send after sendHead ok"
