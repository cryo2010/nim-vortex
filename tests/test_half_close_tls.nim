## A TLS client that ends its sending side with a close_notify, right behind a
## request or while the answer is on its way, and goes on reading (#432). What
## test_half_close.nim checks for a plaintext FIN holds here too: every whole
## request is answered in full, waiting costs no CPU, a client that left is let
## go. A request the close_notify cuts short is a truncated one, and it ends a
## connection that owes nothing at once, also when the socket stays open.
## Over TLS 1.2 and 1.3. The async handlers' side is in test_adapter.nim.

import std/[unittest, net, os, posix, strutils, httpcore, atomics, monotimes]
from std/times import inMilliseconds
import vortex
import vortex/http2/frames
from vortex/connection import slots, ConnState
import ./helper
import ./h2client except close
import ./tlsclient

const
  bigLen = 24 * 1024 * 1024    ## more than the loopback socket buffers take
  h2Whole = 30_000             ## within the initial flow control window
let bigBody = block:
  var s = newString(bigLen)
  for i in 0 ..< bigLen: s[i] = char(ord('a') + i mod 23)
  s
let (cert, key) = makeCertPair("vortex_half_tls_")
let filePath = cert.parentDir / "big.bin"
writeFile(filePath, bigBody)

var
  begun, held, gone, wholeEnds, cutEnds, bodyBytes: Atomic[int]
  outcomes: array[RequestOutcome, Atomic[int]]
  gate, stall, stalled: Atomic[bool]

proc until(cond: proc(): bool, ms = 20_000): bool =
  let t0 = getMonoTime()
  while not cond():
    if (getMonoTime() - t0).inMilliseconds > ms: return false
    sleep(5)
  true

proc reset() =
  for v in [addr begun, addr held, addr gone, addr wholeEnds, addr cutEnds,
            addr bodyBytes]: v[].store(0)
  for o in outcomes.mitems: o.store(0)
  gate.store(false)

proc watch(req: Request) =
  req.onDisconnect(proc (req: Request) {.gcsafe.} = gone.atomicInc)

let app = newVortex()
app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))
app.get("/big", proc (req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.send(Http200, bigBody)
  begun.atomicInc)
app.get("/file", proc (req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: res.sendFile(filePath))
app.get("/worker", proc (req: Request, res: Response) {.gcsafe.} =
  req.watch()
  req.blocking:
    held.atomicInc
    while not gate.load: sleep(2)
    {.gcsafe.}: res.send(Http200, bigBody))
app.get("/pending", proc (req: Request, res: Response) {.gcsafe.} =
  req.watch()
  begun.atomicInc)
app.get("/sse", proc (req: Request, res: Response) {.gcsafe.} =
  let s = res.sse()
  s.send("hi")
  begun.atomicInc)
app.get("/h2", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, repeat('h', h2Whole)))
app.get("/stall", proc (req: Request, res: Response) {.gcsafe.} =
  ## Holds the loop, so that what other clients send arrives as one piece.
  stalled.store(true)
  while stall.load: sleep(1)
  res.send(Http200, "ok"))
app.get("/conns", proc (req: Request, res: Response) {.gcsafe.} =
  ## Connections the server holds, apart from the one asking.
  var n = -1
  for c in req.core.conns.slots:
    if c.state != csFree: inc n
  res.send(Http200, $n))
app.post("/buffered", proc (req: Request, res: Response) {.gcsafe.} =
  begun.atomicInc
  res.send(Http200, $req.body.len))
app.post("/early", proc (req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last): discard
  {.gcsafe.}: res.send(Http200, bigBody)
  begun.atomicInc, streaming = true)
app.post("/up", proc (req: Request, res: Response) {.gcsafe.} =
  req.watch()
  begun.atomicInc
  req.stream(chunk, last):
    bodyBytes.atomicInc(chunk.len)
    if last:
      if req.bodyComplete:
        wholeEnds.atomicInc
        res.send(Http200, "stored")
      else: cutEnds.atomicInc,
  streaming = true)

proc serve(): Vortex =
  var cfg = initVortexConfig(numThreads = 1, workerThreads = 2, shutdownGrace = 1,
                             keepAliveTimeout = 600,
                             certFile = cert,
                             keyFile = key,
                             maxBodySize = 64 * 1024 * 1024)
  cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
    outcomes[info.outcome].atomicInc
  app.start(0, config = cfg)

var srv = serve()
let port = srv.port
let admin = connectTls(port)             # stays open; asks what the server holds

proc ask(c: TlsClient, path: string): string =
  c.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
  var raw = c.recvSome()
  while "\r\n\r\n" notin raw or raw.endsWith("\r\n\r\n"):
    let more = c.recvSome()
    if more.len == 0: break
    raw.add more
  raw[raw.find("\r\n\r\n") + 4 .. ^1]

proc heldConns(): int = parseInt(admin.ask("/conns"))

template inOnePiece(body: untyped) =
  ## The loop reads all that `body` sends in one go.
  let other = connectTls(port)
  stall.store(true)
  stalled.store(false)
  other.send("GET /stall HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
  check until(proc(): bool = stalled.load)
  body
  sleep(50)
  stall.store(false)
  discard other.recvUntilClose()
  other.close()

proc get(path: string): string = "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"
proc post(path, framing: string): string =
  "POST " & path & " HTTP/1.1\r\nHost: x\r\n" & framing & "\r\n\r\n"

template checkBig(raw: string) =
  # Not `check a == b`: a failure would print megabytes.
  let resp = raw
  let at = resp.find("\r\n\r\n") + 4
  checkpoint("body bytes: " & $(resp.len - at))
  check resp.startsWith("HTTP/1.1 200")
  let whole = resp.len - at == bigLen and resp.endsWith(bigBody)
  check whole

template checkReleased(ms = 3000) =
  ## Nothing but the asking connection is left, well before the 5 s for which a
  ## closing one may be drained.
  check until(proc(): bool = heldConns() == 0, ms)

proc cpuMs(): int =
  var ru: Rusage
  discard getrusage(RUSAGE_SELF, addr ru)
  (int(ru.ru_utime.tv_sec) + int(ru.ru_stime.tv_sec)) * 1000 +
    (int(ru.ru_utime.tv_usec) + int(ru.ru_stime.tv_usec)) div 1000

template checkIdle() =
  sleep(300)
  let c0 = cpuMs()
  sleep(1000)
  let used = cpuMs() - c0
  checkpoint("CPU ms in one idle second: " & $used)
  check used < 300

for (name, version) in [("TLSv1.3", 0), ("TLSv1.2", tls12)]:
  suite "a close_notify behind an HTTP/1.1 request, " & name & " (#432)":
    setup: reset()

    test "requests that arrive with it are answered in full":
      for (sent, answers) in [
          (get("/"), 1),
          (get("/").repeat(3), 3),
          (post("/buffered", "Content-Length: 5") & "hello", 1),
          (post("/buffered", "Transfer-Encoding: chunked") &
             "5\r\nhello\r\n0\r\n\r\n", 1),
          (post("/up", "Content-Length: 5") & "hello", 1),
          (post("/up", "Transfer-Encoding: chunked") &
             "5\r\nhello\r\n0\r\n\r\n" & get("/"), 2),
          (get("/") & post("/buffered", "Content-Length: 100000") &
             repeat('b', 100_000), 2)]:
        let c = connectTls(port, version)
        check c.version == name
        inOnePiece:
          c.send(sent)
          c.closeNotify()
        let raw = c.recvUntilClose()
        check raw.count("HTTP/1.1 200") == answers
        check c.serverClosed
        c.close()
      check wholeEnds.load == 2
      check cutEnds.load == 0

    test "and so is a large answer, a file and one a worker sends later":
      for path in ["/big", "/file", "/worker"]:
        let c = connectTls(port, version)
        inOnePiece:
          c.send(get(path))
          c.closeNotify()
        if path == "/worker":
          check until(proc(): bool = held.load == 1)
          check until(proc(): bool = gone.load == 1)   # as after a FIN
          gate.store(true)
        checkBig(c.recvUntilClose())
        check c.serverClosed
        c.close()

    test "requests behind one that is answered later are answered too (#462)":
      for path in ["/file", "/worker"]:
        gate.store(true)
        let c = connectTls(port, version)
        inOnePiece:
          c.send(get(path) & get("/") & get("/h2"))
          c.closeNotify()
        let raw = c.recvUntilClose()
        check raw.count("HTTP/1.1 200") == 3
        check raw.endsWith(repeat('h', h2Whole))
        check c.serverClosed
        c.close()

    test "it arrives while the answer is owed":
      let c = connectTls(port, version)
      c.send(get("/worker"))
      check until(proc(): bool = held.load == 1)
      c.closeNotify()
      check until(proc(): bool = gone.load == 1)
      checkIdle()
      gate.store(true)
      checkBig(c.recvUntilClose())
      c.close()

    test "it arrives while an answer to a request still sending is on its way":
      let c = connectTls(port, version)
      c.send(post("/early", "Content-Length: 1000000") & "d")
      check until(proc(): bool = begun.load == 1)
      c.closeNotify()
      sleep(100)
      checkBig(c.recvUntilClose())
      c.close()

    test "a request it cuts short is truncated, and over at once":
      # The client keeps its socket open: nothing but the close_notify tells.
      for (sent, got) in [
          (post("/up", "Content-Length: 10") & "hello", 5),
          (post("/up", "Transfer-Encoding: chunked") & "5\r\nhello\r\n", 5),
          (post("/up", "Transfer-Encoding: chunked") & "5\r\nhello\r\n0\r\n", 5)]:
        for together in [true, false]:
          reset()
          let c = connectTls(port, version)
          if together:
            inOnePiece:
              c.send(sent)
              c.closeNotify()
          else:
            c.send(sent)
            check until(proc(): bool = bodyBytes.load == got)
            c.closeNotify()
          check until(proc(): bool = cutEnds.load == 1, 3000)
          check until(proc(): bool = gone.load == 1, 3000)
          check bodyBytes.load == got
          check wholeEnds.load == 0
          checkReleased()
          check until(proc(): bool = outcomes[RequestOutcome.ClientGone].load == 1)
          c.close()
      reset()
      for sent in ["GET / HTTP/1.1\r\nHost:", "G",
                   post("/buffered", "Content-Length: 10") & "hello"]:
        let c = connectTls(port, version)
        inOnePiece:
          c.send(sent)
          c.closeNotify()
        check c.recvUntilClose() == ""
        checkReleased()
        c.close()
      check begun.load == 0

    test "one on an idle connection ends it at once":
      let fresh = connectTls(port, version)
      fresh.closeNotify()
      checkReleased()
      let used = connectTls(port, version)
      check used.ask("/") == "ok"
      used.closeNotify()
      checkReleased()
      fresh.close()
      used.close()

    test "a client that left is noticed, without a busy loop":
      let c = connectTls(port, version)
      c.send(get("/sse"))
      check until(proc(): bool = begun.load == 1)
      c.closeNotify()
      checkIdle()
      check heldConns() == 1             # it may still read, as after a FIN
      c.reset()
      checkReleased()
      let d = connectTls(port, version)
      d.send(get("/big"))
      check until(proc(): bool = begun.load == 2)
      d.closeNotify()
      d.close()                          # with an answer on its way: a reset
      checkReleased()

suite "a close_notify behind an HTTP/2 request (#432)":
  setup: reset()

  proc framesOf(data: string): seq[Frame] =
    var pos = 0
    while data.len - pos >= frameHeaderLen:
      let fh = parseFrameHeader(data, pos)
      if data.len - pos < frameHeaderLen + fh.length: break
      pos += frameHeaderLen
      result.add (fh.typ, fh.flags, fh.streamId, data[pos ..< pos + fh.length])
      pos += fh.length

  proc h2Get(path: string, sid = 1'u32): string =
    result.addRequest(sid, @{":method": "GET", ":scheme": "https", ":path": path,
                             ":authority": "x"})

  test "what the handler answers right away is delivered":
    let c = connectTls(port, h2 = true)
    var hello = connectionPreface
    hello.addSettingsFrame()
    inOnePiece:
      c.send(hello & h2Get("/", 1) & h2Get("/h2", 3))
      c.closeNotify()
    let got = framesOf(c.recvUntilClose())
    check got.hasResponse(1)
    check got.hasResponse(3)
    var body = 0
    for f in got:
      if f.typ == uint8(ftData) and f.streamId == 3: body += f.payload.len
    check body == h2Whole
    c.close()

  test "a request still running is answered, and then the connection closed (#481)":
    let c = connectTls(port, h2 = true)
    var hello = connectionPreface
    hello.addSettingFrame(setInitialWindowSize, 0x7fffffff'u32)
    hello.addWindowUpdate(0, 0x7fffffff - 65535)
    c.send(hello & h2Get("/worker", 1))
    check until(proc(): bool = held.load == 1)
    c.closeNotify()
    checkIdle()
    check gone.load == 0
    gate.store(true)
    var body = 0
    let got = framesOf(c.recvUntilClose())
    check got.hasResponse(1)
    for f in got:
      if f.typ == uint8(ftData) and f.streamId == 1: body += f.payload.len
    check body == bigLen
    check c.serverClosed
    c.close()
    checkReleased()

  test "but not one that the client has not finished":
    let c = connectTls(port, h2 = true)
    var hello = connectionPreface
    hello.addSettingsFrame()
    hello.addRequest(1, @{":method": "POST", ":scheme": "https", ":path": "/up",
                          ":authority": "x"}, endStream = false)
    c.send(hello)
    check until(proc(): bool = begun.load == 1)
    c.closeNotify()
    check until(proc(): bool = gone.load == 1 and cutEnds.load == 1, 3000)
    checkReleased()
    check outcomes[RequestOutcome.ClientGone].load == 1
    c.close()

  test "and a client that has gone altogether is noticed":
    let c = connectTls(port, h2 = true)
    var hello = connectionPreface
    hello.addSettingsFrame()
    c.send(hello & h2Get("/pending", 1))
    check until(proc(): bool = begun.load == 1)
    c.closeNotify()
    c.close()
    check until(proc(): bool = gone.load == 1, 3000)
    checkReleased()

admin.close()
srv.close()
removeDir(cert.parentDir)
echo "half-close over TLS ok"
