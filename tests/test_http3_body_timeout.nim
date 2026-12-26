## bodyTimeout over HTTP/3 (#439): a request whose client could send its body and
## does not is ended, alone. curl is the client.

import std/[unittest, httpcore, os, osproc, strutils, atomics, streams, net]
import vortex
import vortex/[server, connection]
import ./helper, ./drainhelper

let curlBin = requireH3Curl()
let certs = makeCertPair("vortex_h3_bodytimeout_")
let bodyFile = certs.cert.parentDir / "body"
writeFile(bodyFile, repeat('x', 100_000))
const
  timeout = 3
  window = 64 * 1024

var
  arrived, begun, ended, cut, received, completed, aborted: Atomic[int]
  readNow, gate: Atomic[bool]
  uploadFd, slowFd: Atomic[int]

proc sink(req: Request) =
  let n = new int
  req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    n[] += chunk.len
    received.store n[]
    if last:
      ended.atomicInc
      if req.bodyComplete: response(req).send(Http200, "got " & $n[])
      else: cut.atomicInc)

let app = newVortex()
proc hUp(req: Request, res: Response) {.gcsafe.} =
  uploadFd.store int(req.fd)
  begun.atomicInc
  sink(req)
app.post("/up", hUp, streaming = true)

var late {.threadvar.}: seq[Request]
proc hLate(req: Request, res: Response) {.gcsafe.} =
  ## Does not read before /go says so.
  begun.atomicInc
  late.add req
app.post("/late", hLate, streaming = true)
app.get("/go", proc (req: Request, res: Response) {.gcsafe.} =
  for r in late: sink(r)
  late.setLen 0
  res.send(Http200, "went"))
app.post("/buffered", proc (req: Request, res: Response) {.gcsafe.} =
  begun.atomicInc
  res.send(Http200, "got " & $req.body.len))
app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
  ## Keeps a worker, and with it a pin on the connection, for the whole test.
  slowFd.store int(req.fd)
  req.blocking:
    while not gate.load: sleep 5
    res.send(Http200, "slow done"))

proc config(connWindow = 1024 * 1024): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 1,
    bodyTimeout = timeout, h3StreamWindow = window, h3ConnWindow = connWindow,
    certFile = certs.cert, keyFile = certs.key)
  result.onComplete = proc (info: RequestInfo) {.gcsafe.} =
    if info.httpMethod == "POST":
      if info.outcome == RequestOutcome.Completed: completed.atomicInc
      else: (if info.outcome == RequestOutcome.Aborted: aborted.atomicInc)

proc upload(port: Port, path: string, more: openArray[string],
            first = ""): Process =
  ## `more` are curl's arguments for the body. `first` is requested ahead of it, on the same connection.
  for v in [addr arrived, addr begun, addr ended, addr cut, addr received, addr completed,
            addr aborted, addr uploadFd, addr slowFd]: v[].store 0
  gate.store false
  let base = "https://localhost:" & $port
  const common = @["-sk", "--http3-only", "-m", "40"]
  var args: seq[string]
  if first.len > 0: args = @["-Z"] & common & @[base & first, "--next"]
  args.add common & @["-X", "POST"] & @more & @[base & path]
  startProcess(curlBin, args = args, options = {poStdErrToStdOut})

const stdinPipe = ["-T", "."]    # `.` is stdin read without blocking, so that
                                 # curl's QUIC stack goes on answering
let trickle = ["-T", bodyFile, "--limit-rate", "50"]       # some every second

proc put(p: Process, n: int) =
  p.inputStream.write repeat('x', n)
  p.inputStream.flush

proc finish(p: Process): string =
  p.inputStream.close
  result = p.outputStream.readAll
  discard p.waitForExit
  p.close

suite "bodyTimeout over HTTP/3 (#439)":
  let isStream = app.streamPredicate
  let predicate: StreamRouteCb = proc (core: ptr LoopCore, fd: int32,
                                       gen, stream: uint32): bool {.closure, gcsafe.} =
    ## Asked when a request's head has arrived.
    arrived.atomicInc
    {.cast(gcsafe).}: result = isStream(core, fd, gen, stream)

  template serve(cfg, srv, body: untyped) =
    withServer(app.toHandler, cfg, predicate, srv, body)

  template checkCut() =
    ## Told once that the body is cut short, reported once as aborted.
    check until(proc (): bool = ended.load == 1, (timeout + 4) * 1000)
    check until(proc (): bool = aborted.load == 1)
    check cut.load == 1
    sleep 1500
    check ended.load == 1
    check aborted.load == 1
    check completed.load == 0

  test "a client that stays connected and sends nothing more is cut":
    serve(config(), srv):
      let p = srv.port.upload("/up", stdinPipe)
      # curl may wait for more before it sends what it has.
      check until(proc (): bool =
        if begun.load == 0:
          p.put 1000
          sleep 100
        begun.load == 1)
      sleep((timeout - 2) * 1000)
      check ended.load == 0                    # not before its time
      checkCut()
      discard p.finish

  test "a client that vanished is cut":
    serve(config(), srv):
      let p = srv.port.upload("/up", trickle)
      check until(proc (): bool = received.load > 0)
      p.kill                                   # says nothing to the server
      checkCut()
      discard p.finish

  test "a buffered upload that stands still is cut, without a handler":
    serve(config(), srv):
      let p = srv.port.upload("/buffered", trickle)
      check until(proc (): bool = arrived.load == 1)
      p.suspend
      check until(proc (): bool = aborted.load == 1, (timeout + 5) * 1000)
      check begun.load == 0
      p.resume
      discard p.finish

  test "a slow but steady client is not":
    serve(config(), srv):
      let p = srv.port.upload("/up", stdinPipe)
      for _ in 1 .. timeout * 2 + 2:
        p.put 100
        sleep 1000
      check "got 800" in p.finish
      check cut.load == 0
      check until(proc (): bool = completed.load == 1)

  test "nor is one that waits for the handler to read":
    # First its own window is used up, then the connection's.
    for connWindow in [1024 * 1024, window]:
      serve(config(connWindow), srv):
        let p = srv.port.upload("/late", ["-T", bodyFile])
        check until(proc (): bool = begun.load == 1)
        sleep((timeout * 2 + 1) * 1000)
        check aborted.load == 0
        check h3curl(curlBin, "https://localhost:" & $srv.port & "/go") ==
          ("went", 0)
        check until(proc (): bool = received.load == 100_000)
        check "got 100000" in p.finish
        check cut.load == 0

  test "only that stream is cut, and a busy worker does not suspend it":
    serve(config(), srv):
      let p = srv.port.upload("/up", trickle, first = "/slow")
      check until(proc (): bool = slowFd.load != 0 and begun.load == 1)
      check slowFd.load == uploadFd.load       # one connection
      sleep((timeout + 2) * 1000)
      check ended.load == 0
      p.suspend
      checkCut()
      p.resume
      gate.store true
      check "slow done" in p.finish

removeDir(certs.cert.parentDir)
echo "http3 body timeout ok"
