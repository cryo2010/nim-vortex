## What the `blocking:` work of one HTTP/3 connection may hold (#430): at the
## bound its client gets no more credit, and all of it back afterwards. The h3
## half of test_http2_blocking_input.nim. curl multiplexes the requests.

import std/[unittest, httpcore, os, osproc, strutils, atomics, streams, net]
import vortex
import ./helper, ./drainhelper

let curlBin = requireH3Curl()
let certs = makeCertPair("vortex_h3_held_")
const size = 300_000
let bodyFile = certs.cert.parentDir / "body"
writeFile(bodyFile, "x".repeat(size))

var
  gate: Atomic[bool]             # lets the worker go on
  tasks, ran: Atomic[int]
  perConn: array[64, Atomic[int]]     # tasks by connection

proc accepted(req: Request) =
  tasks.atomicInc
  perConn[-req.fd].atomicInc

proc most(): int =
  for n in perConn.mitems: result = max(result, n.load)

let app = newVortex()

proc leave(req: Request, res: Response) {.gcsafe.} =
  # The stream is over while its task is still queued, as after a reset.
  accepted(req)
  req.blocking:
    while not gate.load: sleep 2
    if req.body.len in [0, size]: ran.atomicInc
  res.send(Http200, "left\n")

app.get("/leave", leave)
app.post("/leave", leave)
app.get("/ok", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok\n"))

proc begin(port: Port, args: string, n: int): Process =
  ## `n` requests, three at a time. curl opens another connection when one gives
  ## it no more streams, so the bounds are checked by connection.
  gate.store(false); tasks.store(0); ran.store(0)
  for n in perConn.mitems: n.store(0)
  let url = "'https://localhost:" & $port
  startProcess("/bin/sh", args = ["-c", "exec " & curlBin &
    " -sk --http3-only -m 60 -Z --parallel-max 3 " &
    args.replace("URL", url).replace("[N]", "?[1-" & $n & "]'")],
    options = {poStdErrToStdOut})

proc settle(v: var Atomic[int]): int =
  ## `v` once it has stopped moving.
  result = -1
  while result != v.load:
    result = v.load
    sleep 700

proc config(streams: int): VortexConfig =
  initVortexConfig(numThreads = 1, workerThreads = 1, maxBodySize = 1_000_000,
    h3ConnWindow = 1_000_000, maxConcurrentStreams = streams,
    certFile = certs.cert, keyFile = certs.key)

suite "HTTP/3 input and blocking work (#430)":
  test "bodies held for the workers are bounded, and none is refused":
    withServer(app.toHandler, config(100), srv):
      let p = srv.port.begin("-T " & bodyFile & " -X POST URL/leave[N]", 30)
      check until(proc (): bool = tasks.load >= 4)
      # Four reach the bound. Two more may be nearly here by then, and the client
      # still has a window of 1 MB: five.
      discard settle(tasks)
      check most() in 4 .. 9
      gate.store(true)
      let output = p.outputStream.readAll
      check p.waitForExit == 0
      p.close()
      check output.count("left") == 30
      check until(proc (): bool = ran.load == 30)
      check most() == 30                     # it was one connection all along

  test "so are tasks without one":
    withServer(app.toHandler, config(8), srv):
      let p = srv.port.begin("URL/leave[N]", 60)
      check until(proc (): bool = tasks.load >= 8)
      discard settle(tasks)
      check most() in 8 .. 16                # those whose streams were open too
      gate.store(true)
      let output = p.outputStream.readAll
      check p.waitForExit == 0
      p.close()
      check output.count("left") == 60
      check until(proc (): bool = ran.load == 60)

  test "a request on another connection is served meanwhile":
    withServer(app.toHandler, config(8), srv):
      let p = srv.port.begin("URL/leave[N]", 60)
      check until(proc (): bool = tasks.load >= 8)
      check h3curl(curlBin, "https://localhost:" & $srv.port & "/ok") == ("ok", 0)
      gate.store(true)
      discard p.waitForExit
      p.close()

removeDir(certs.cert.parentDir)
echo "http3 blocking input ok"
