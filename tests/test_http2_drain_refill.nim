## An HTTP/2 producer resumed by a flush that found the socket full, while the client
## reads on: a write past the mark flushes at once and may send all there is, and what
## the producer writes after that has to leave too, without a word from the client
## (#556). The producer here waits until the client has read everything,
## which makes certain what is otherwise a race.

import std/[unittest, net, os, httpcore, atomics, strutils]
from std/posix import nil
import vortex/[settings, request, server]
import vortex/http2/frames
from vortex/connection import respHighWater, conn, pendingOut
import ./helper
import ./h2client
when not defined(plainHttp):
  import ./tlsclient

const ending = "the end of it"

var stalled, quiet, emptied: Atomic[bool]

proc handler(req: Request, res: Response) {.gcsafe.} =
  let chunk = "x".repeat(50_000)
  proc pump(res: Response) {.gcsafe.} =
    let c = conn(res.core, res.fd, res.gen)
    if c.writeArmed and not stalled.load:         # by a flush that found it full
      stalled.store true
      discard waitUntil(quiet.load, 10_000)
      # The one that reaches the mark sends it all, and leaves nothing to refill with.
      for _ in 1 .. 2 * respHighWater div 500:
        discard res.write("y".repeat(500))
        if c.pendingOut == 0: break
      emptied.store c.pendingOut == 0
      discard res.write(ending)
      res.finish()
      return
    while res.write(chunk): discard
    res.onDrain(pump)
  res.sendHead(Http200, "application/octet-stream")
  pump(res)

proc hello(): string =
  result = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  result.addSettingFrame(setInitialWindowSize, 0x7fff_ffff)
  result.addFrameHeader(4, ftWindowUpdate, 0, 0)
  result.add "\x7f\x00\x00\x00"
  result.addRequest(1, {":method": "GET", ":scheme": "http", ":path": "/",
                        ":authority": "x"})

proc drive(recvSome: proc(most: int): string): string =
  ## Reads slowly until the producer runs with a full socket, then all there is.
  for i in 1 .. 60_000:
    if stalled.load: break
    result.add recvSome(1 + i * 7919 mod (32 * 1024))
    if i mod 3 == 0: sleep 1
  while true:
    let some = recvSome(16 * 1024)
    if some.len > 0: result.add some
    elif quiet.load: break
    else: quiet.store true
    if result.len > 1 shl 20: result = result[^200 .. ^1]
  result = result[max(0, result.len - 200) .. ^1]

template check1(cfg: VortexConfig, port, body: untyped) =
  stalled.store false
  quiet.store false
  emptied.store false
  let srv = newVortex(handler, cfg).start(0)
  let port = srv.port
  let tail = body
  check stalled.load
  check emptied.load                          # or this proves nothing
  check ending in tail
  srv.close()

suite "what a resumed HTTP/2 producer adds after all has left (#556)":
  for round in 1 .. 3:
    test "plaintext, " & $round:
      check1(initVortexConfig(numThreads = 1), port):
        let s = connectTimeout(port, 500)
        defer: s.close()
        s.send(hello())
        drive(proc(most: int): string =
          result = newString(most)
          result.setLen max(posix.recv(s.getFd, addr result[0], result.len, 0), 0))

    when not defined(plainHttp):
      test "TLS, " & $round:
        let (cert, key) = makeCertPair("vortex_refill_")
        check1(initVortexConfig(numThreads = 1, certFile = cert, keyFile = key), port):
          let c = connectTls(port, h2 = true, timeoutMs = 500)
          defer: c.close()
          c.send(hello())
          drive(proc(most: int): string = c.recvSome())
        removeDir(cert.parentDir)

echo "refill ok"
