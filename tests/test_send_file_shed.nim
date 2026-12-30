## `res.sendFile` with the worker pool saturated (#461), over HTTP/1.1 and HTTP/2:
## `maxBlockingQueue` refuses new work, never the further reads of a file whose head
## the client already has.

import std/[unittest, net, os, atomics, strutils, httpcore]
from std/posix import nil
import vortex
import vortex/http2/frames
import ./helper, ./h2client, ./drainhelper

const size = 20_000_000                     # past any socket buffer

var gate: Atomic[bool]
let path = getTempDir() / ("vortex_shed_" & $getCurrentProcessId() & ".bin")
writeFile(path, repeat('f', size))

let r = newVortex()
r.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(path))
r.get("/hold", proc (req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    while not gate.load: sleep(5)
    res.send(Http200, "held"))

proc get(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"

template saturated(srv: Vortex, run: untyped) =
  ## `run` with the one worker busy and the queue full.
  gate.store(false)
  var held: seq[Socket]
  for i in 1 .. 2:
    held.add connectTimeout(srv.port, 20_000)
    held[^1].send(get("/hold"))
    check until(proc(): bool = srv.workerStats.busy == 1 and
                               srv.workerStats.queued == i - 1)
  try: run
  finally: gate.store(true)
  for s in held:
    check s.readHttpResponse(20_000).body == "held"
    s.close()

suite "sendFile and maxBlockingQueue (#461)":
  setup:
    let srv = r.start(0, config = initVortexConfig(numThreads = 1,
      workerThreads = 1, maxBlockingQueue = 1))
  teardown:
    srv.close()

  test "HTTP/1.1: a download goes on, new work is refused":
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/file"))
    var got = s.recv(1000)
    check got.startsWith("HTTP/1.1 200")
    let headLen = got.find("\r\n\r\n") + 4
    sleep(300)                              # until the reads wait for the client
    var n = got.len - headLen
    saturated(srv):
      check rawExchange(srv.port, get("/hold")).startsWith("HTTP/1.1 503")
      check rawExchange(srv.port, get("/file")).startsWith("HTTP/1.1 503")
      # Read on, up to where the next read has to be queued.
      s.setRecvTimeout(1500)
      var buf = newString(65536)
      while true:
        let k = posix.recv(s.getFd, addr buf[0], buf.len, cint(0))
        if k <= 0: break
        n += k
      check n < size
    s.setRecvTimeout(20_000)
    while n < size:
      let more = s.recv(min(65536, size - n))
      if more.len == 0: break
      n += more.len
    check n == size
    s.close()

  test "HTTP/2":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, [(":method", "GET"), (":scheme", "http"),
                     (":path", "/file"), (":authority", "x")])
    c.sendAll(f)
    var n = 0
    proc read(ms: int, whole = false) =
      let fs = c.readFrames(ms, until = proc (fs: seq[Frame]): bool =
        var have = n
        for f in fs:
          if f.typ == uint8(ftData): have += f.payload.len
        fs.rstError(1) >= 0 or (whole and have == size))
      check fs.rstError(1) == -1
      for f in fs:
        if f.typ == uint8(ftData): n += f.payload.len
    read(500)                               # the first window
    check n == 65535
    saturated(srv):
      f = ""
      for sid in [0'u32, 1]: f.addWindowUpdate(sid, size)
      c.sendAll(f)
      read(1500)
      check n < size
    read(20_000, whole = true)
    check n == size
    c.close()

removeFile(path)
