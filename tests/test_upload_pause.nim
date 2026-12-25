## An upload whose `req.onBody` sink acknowledges by hand (`manualAck`) and falls
## behind: the server stops reading at the read-ahead mark, and must start again
## when the debt is paid, when another sink takes over (its bytes will never be
## acknowledged), and never while neither happened. No deadline runs in between,
## so a missed restart is a connection that hangs for good. HTTP/1.1 plaintext
## and TLS, HTTP/2 windows, HTTP/3 windows (HTTP/3-capable curl, else skipped).
## The async half, with a worker in between, is in test_adapter.nim.

import std/[unittest, net, httpcore, strutils, atomics, os, osproc, posix,
            streams]
import vortex/[settings, request, server, routing]
import vortex/http2/frames
import ./helper
import ./h2client

const MiB = 1024 * 1024

var got, rest, ends, whole, opened: Atomic[int]
var autoAck: Atomic[bool]
var stash: Request                 # loop-thread only (numThreads = 1)

proc reset() =
  for v in [addr got, addr rest, addr ends, addr whole, addr opened]: v[].store(0)
  autoAck.store(false)

proc hPause(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: stash = req
  req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    got.atomicInc(chunk.len)
    if autoAck.load: req.ackBody(chunk.len)
    if last:
      if req.bodyComplete: whole.atomicInc
      ends.atomicInc
      res.send(Http200, $got.load), manualAck = true)
  opened.atomicInc

proc hAck(req: Request, res: Response) {.gcsafe.} =
  ## Pay the whole debt, and from now on as it comes.
  autoAck.store(true)
  {.gcsafe.}: stash.ackBody(got.load)
  res.send(Http200, "acked")

proc hAckPart(req: Request, res: Response) {.gcsafe.} =
  ## Pay enough to be read again, not enough to be called caught up.
  autoAck.store(true)
  {.gcsafe.}: stash.ackBody(got.load - 600_000)
  res.send(Http200, "acked")

proc hHold(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  sleep(400)                       # the loop
  res.send(Http200, "held")

proc hTakeOver(req: Request, res: Response) {.gcsafe.} =
  ## Another sink for the rest, acknowledging by hand or not.
  let manual = req.path == "/take-over/manual"
  {.gcsafe.}:
    let r = stash
    r.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      rest.atomicInc(chunk.len)
      if manual: r.ackBody(chunk.len)
      if last: response(r).send(Http200, $(got.load + rest.load)),
      manualAck = manual)
  res.send(Http200, "taken")

proc hLateAck(req: Request, res: Response) {.gcsafe.} =
  ## The sink that was taken over acknowledges after all.
  {.gcsafe.}: stash.ackBody(got.load)
  res.send(Http200, "acked")

proc hInside(req: Request, res: Response) {.gcsafe.} =
  ## The first sink hands over from inside its own call: at the mark, or for
  ## HTTP/3 (/inside/h3) just inside the stream window, which counts framing.
  let mark = if req.path == "/inside/h3": 900_000 else: MiB
  let manual = req.path == "/inside/manual"
  req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    got.atomicInc(chunk.len)
    if got.load >= mark:
      req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
        rest.atomicInc(chunk.len)
        if manual: req.ackBody(chunk.len)
        if last: res.send(Http200, $(got.load + rest.load)),
        manualAck = manual),
    manualAck = true)

var rt = newRouter()
rt.post("/pause", hPause, streaming = true)
rt.post("/inside", hInside, streaming = true)
rt.post("/inside/manual", hInside, streaming = true)
rt.post("/inside/h3", hInside, streaming = true)
rt.get("/ack", hAck)
rt.get("/ack-part", hAckPart)
rt.get("/hold", hHold)
rt.get("/late-ack", hLateAck)
rt.get("/take-over/{how}", hTakeOver)

proc waitFor(v: var Atomic[int], n: int, ms = 10_000): bool =
  for _ in 0 ..< ms div 10:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

proc settled(v: var Atomic[int]): int =
  ## The value once it has stopped moving: the server has stopped reading.
  while true:
    result = v.load
    sleep(300)
    if v.load == result: return

proc client(port: Port, tls: bool): Socket =
  result = connectTimeout(port, 15_000)
  var tv = Timeval(tv_sec: posix.Time(10))   # a stalled upload fails, not hangs
  discard setsockopt(result.getFd, SOL_SOCKET, SO_SNDTIMEO, addr tv,
                     SockLen(sizeof(tv)))
  when not defined(plainHttp):
    if tls:
      newContext(verifyMode = CVerifyNone).wrapConnectedSocket(
        result, handshakeAsClient, "localhost")

proc put(s: Socket, data: string): bool =
  ## Every byte, or false once the server stops taking them.
  if s.isSsl:
    try: s.send(data)
    except CatchableError: return false
    return true
  let flags = when defined(linux): cint(MSG_NOSIGNAL) else: cint(0)
  var off = 0
  while off < data.len:
    let n = posix.send(s.getFd, unsafeAddr data[off], data.len - off, flags)
    if n <= 0: return false
    off += n
  true

proc answer(s: Socket): string =
  ## The body of one Content-Length response; "" when none came.
  var buf, all = ""
  buf.setLen(4096)
  while true:
    let he = all.find("\r\n\r\n")
    if he >= 0:
      let at = all.toLowerAscii.find("content-length: ") + 16
      let n = parseInt(all[at ..< all.find("\r\n", at)])
      if all.len >= he + 4 + n: return all[he + 4 .. ^1]
    var n = 0
    try: n = s.recv(addr buf[0], buf.len)
    except CatchableError: return ""
    if n <= 0: return ""
    all.add buf[0 ..< n]

proc ctl(port: Port, path: string, tls = false): string =
  let s = client(port, tls)
  defer: s.close()
  if not s.put("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n"): return "unsent"
  s.answer

proc head(path: string, n: int): string =
  "POST " & path & " HTTP/1.1\r\nHost: x\r\nContent-Length: " & $n & "\r\n\r\n"

type Push = tuple[s: Socket, n: int]
proc push(a: Push) {.thread.} =
  {.gcsafe.}: discard a.s.put("u".repeat(a.n))

template uploads(srv: untyped, tls: bool) =
  # Past the mark with most of it in the kernel, and by less than a TLS record.
  for size in [8 * MiB, MiB + 5000]:
    for (what, how) in [("the debt is paid", "/ack"),
                        ("another sink takes over", "/take-over/auto"),
                        ("another manual one takes over", "/take-over/manual"),
                        ("taken over from inside the sink", "/inside"),
                        ("a manual one does from inside", "/inside/manual")]:
      test $size & " bytes: reading goes on when " & what:
        reset()
        let s = client(srv.port, tls)
        let inside = how.startsWith("/inside")
        check s.put(head(if inside: how else: "/pause", size))
        var th: Thread[Push]
        if not inside: check waitFor(opened, 1)
        createThread(th, push, (s, size))
        if not inside:
          check waitFor(got, MiB)
          let stopped = got.settled
          if size > 2 * MiB: check stopped < size   # the short one may fit
          check ctl(srv.port, how, tls) in ["acked", "taken"]
        joinThread(th)
        check s.answer == $size
        check rest.load == (if how == "/ack": 0 else: size - got.load)
        s.close()

let cfg = initVortexConfig(numThreads = 1, maxBodySize = 64 * MiB,
                           h2StreamWindow = 128 * 1024, h2ConnWindow = 128 * 1024)

withServer(rt.toHandler, cfg, rt.streamPredicate, srv):
  suite "a paused HTTP/1.1 upload":
    uploads(srv, false)

  suite "a paused HTTP/2 upload":
    proc credited(frames: seq[Frame], sid: uint32): int =
      for f in frames:
        if f.typ == uint8(ord(ftWindowUpdate)) and f.streamId == sid:
          for i in 0 .. 3: result += ord(f.payload[i]) shl (24 - 8 * i)

    for how in ["/take-over/auto", "/take-over/manual"]:
      test how & " returns the first sink's windows, and only once":
        reset()
        const size = 1_000_000
        var c = newH2TestConn(srv.port)
        defer: c.close()
        var f = ""
        f.addRequest(1, @[(":method", "POST"), (":scheme", "http"),
                          (":path", "/pause"), (":authority", "x")],
                     endStream = false)
        c.sendAll(f)
        # The initial windows, plus the grants the server opens with.
        let hello = c.readFrames(1000, until = proc(fs: seq[Frame]): bool =
          fs.count(ftWindowUpdate) > 0)
        var conn = 65535 + hello.credited(0)
        var stream = 128 * 1024               # SETTINGS_INITIAL_WINDOW_SIZE
        var sent, granted = 0
        proc fill() =
          while sent < size and min(conn, stream) > 0:
            let n = min([size - sent, conn, stream, 16384])
            f = ""
            f.addData(1, "u".repeat(n), endStream = sent + n == size)
            c.sendAll(f)
            sent += n; conn -= n; stream -= n
        fill()
        check sent < size                     # out of window: nothing acked
        check waitFor(got, sent)
        check ctl(srv.port, how) == "taken"
        if how.endsWith("manual"):       # not in the other: an ack flushes
          check ctl(srv.port, "/late-ack") == "acked"
        var done = false
        while not done:
          let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
            fs.count(ftWindowUpdate) > 0 or fs.count(ftData) > 0)
          if fs.len == 0: break               # stalled
          conn += fs.credited(0); stream += fs.credited(1)
          granted += fs.credited(0)
          done = fs.count(ftData) > 0
          fill()
        check done
        check sent == size and got.load + rest.load == size
        check granted <= size

# Not 1: deadlines count whole seconds, so that one can be up in no time at all.
withServer(rt.toHandler,
           initVortexConfig(numThreads = 1, maxBodySize = 64 * MiB,
                            bodyTimeout = 2), rt.streamPredicate, srvD):
  suite "bodyTimeout and a paused upload":
    test "it does not run while the server is the one not reading":
      reset()
      let s = client(srvD.port, false)
      check s.put(head("/pause", 8 * MiB))
      var th: Thread[Push]
      createThread(th, push, (s, 8 * MiB))
      check waitFor(got, MiB)
      sleep(3500)
      check ends.load == 0
      let acked = ctl(srvD.port, "/ack")
      check acked == "acked"
      joinThread(th)
      let answered = s.answer
      check answered == $(8 * MiB)
      check whole.load == 1
      s.close()

    test "it runs again from the restart, though nothing more arrives":
      reset()
      let s = client(srvD.port, false)
      check s.put(head("/pause", 2 * MiB))
      check s.put("u".repeat(MiB))            # exactly the mark, none waiting
      check waitFor(got, MiB)
      sleep(300)
      let acked = ctl(srvD.port, "/ack")
      check acked == "acked"
      check waitFor(ends, 1)                  # cut off, with the client still there
      check whole.load == 0
      s.close()

when not defined(plainHttp):
  let (certFile, keyFile) = makeCertPair("vortex_pause_tls_")
  withServer(rt.toHandler,
             initVortexConfig(numThreads = 1, maxBodySize = 64 * MiB,
                              certFile = certFile, keyFile = keyFile),
             rt.streamPredicate, srvT):
    suite "a paused HTTP/1.1 upload over TLS":
      uploads(srvT, true)

      # The loop finds more than a full receive buffer waiting, with records
      # that do not line up with it: the sink falls behind with the last bytes
      # decrypted inside OpenSSL, and no readable event will announce those.
      for how in ["/ack", "/ack-part", "/take-over/auto"]:
        test "the tail left inside OpenSSL arrives after " & how:
          reset()
          const size = MiB + 100
          let s = client(srvT.port, true)
          var room = cint(4 * MiB)
          discard setsockopt(s.getFd, SOL_SOCKET, SO_SNDBUF, addr room,
                             SockLen(sizeof(room)))
          check s.put(head("/pause", size) & "u".repeat(100))
          check waitFor(got, 100)
          let hold = client(srvT.port, true)
          check hold.put("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
          check waitFor(opened, 2)
          var th: Thread[Push]
          createThread(th, push, (s, size - 100))
          check waitFor(got, MiB)
          joinThread(th)
          discard ctl(srvT.port, how, tls = true)
          s.setRecvTimeout(10_000)
          let answered = s.answer
          check answered == $size
          hold.close()
          s.close()

    suite "a paused HTTP/3 upload":
      let bin = findH3Curl()
      let up = certFile.parentDir / "upload.bin"
      const size = 12 * MiB                   # past the connection window too
      writeFile(up, "u".repeat(size))
      for (path, how) in [("/pause", "/take-over/auto"),
                          ("/pause", "/take-over/manual"), ("/inside/h3", "")]:
        test path & how & ": the rest of the body arrives":
          if bin.len == 0: skip()
          else:
            reset()
            let p = startProcess(bin, args = ["-sk", "--http3-only", "-m", "20",
              "--data-binary", "@" & up, "https://localhost:" & $srvT.port & path],
              options = {})
            if how.len > 0:
              check waitFor(opened, 1)
              check got.settled < size
              check ctl(srvT.port, how, true) == "taken"
              if how.endsWith("manual"):       # not in the other: an ack flushes
                check ctl(srvT.port, "/late-ack", true) == "acked"
            let rc = p.waitForExit
            let output = p.outputStream.readStr(64)
            p.close()
            check rc == 0
            check output == $size
            check got.load + rest.load == size
  removeDir(certFile.parentDir)

echo "server shut down cleanly"
