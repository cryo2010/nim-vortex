## HTTP/1.1 pipelining against what it can cost the server (#453). A pipelined
## request is some 40 bytes, its response may be megabytes, and the server used to
## answer all it had received before it looked at whether the client reads: 76 KB of
## requests took it down. Now a connection's next request waits while its output
## does, its further input stays in the kernel, and it takes turns with the other
## connections. None of that may lose a request, or the turn of one.

import std/[unittest, net, nativesockets, posix, httpcore, strutils, os, atomics,
            monotimes, tables]
from std/times import inMilliseconds
import vortex
from vortex/connection import slots, ConnState, pendingOut
import ./helper
import ./tlsclient
import ./wsclient except parseFrames

const
  bigLen = 256 * 1024
  depth = 400                  ## times bigLen: 100 MB
let bigBody = block:
  var s = newString(bigLen)
  for i in 0 ..< bigLen: s[i] = char(ord('a') + i mod 23)
  s
let (cert, key) = makeCertPair("vortex_pipe_")
let filePath = cert.parentDir / "big.bin"
writeFile(filePath, bigBody)

var
  calls: Atomic[int]           ## requests that reached one of the handlers below
  reports: Atomic[int]         ## onComplete calls

type Later = ref object
  req: Request
  res: Response
var later {.threadvar.}: Later ## a request answered from another one's handler

let app = newVortex()
template counted(path: string, body: untyped) =
  app.get(path, proc (req {.inject.}: Request, res {.inject.}: Response) {.gcsafe.} =
    calls.atomicInc
    {.gcsafe.}: body)

counted("/", res.send(Http200, "ok"))
counted("/none", res.send(Http204, ""))
counted("/none-worker"):
  req.blocking: res.send(Http204, "")
app.get("/narrow", proc (req: Request, res: Response) {.gcsafe.} =
  ## Have the kernel take little of what this connection is sent from now on.
  var size = cint(16 * 1024)
  doAssert setsockopt(SocketHandle(req.fd), SOL_SOCKET, SO_SNDBUF, addr size,
                      SockLen(sizeof(size))) == 0
  res.send(Http200, "ok"))
counted("/nap"):
  sleep(300)
  res.send(Http200, "nap")
counted("/big", res.send(Http200, bigBody))
counted("/file", res.sendFile(filePath))
counted("/slow"):
  sleep(10)
  res.send(Http200, "slow")
counted("/pass", res.send(Http200, "pass=" & $req.core.pass & "."))
counted("/slowpass"):
  sleep(5)
  res.send(Http200, "slow=" & $req.core.pass & ".")
counted("/chunks"):
  res.sendHead(Http200, "text/plain")
  res.write(bigBody)
  res.finish()
counted("/worker"):
  req.blocking:
    {.gcsafe.}: res.send(Http200, bigBody)
counted("/later"):
  later = Later(req: req, res: res)
counted("/ws"):
  let ws = req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.send("echo " & data)
app.get("/answer", proc (req: Request, res: Response) {.gcsafe.} =
  later.res.send(Http200, "later")
  res.send(Http200, "ok"))
app.get("/accept", proc (req: Request, res: Response) {.gcsafe.} =
  let ws = later.req.acceptWebSocket()
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    ws.send("echo " & data)
  res.send(Http200, "ok"))
app.post("/early", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http403, "no"), streaming = true)
app.post("/count", proc (req: Request, res: Response) {.gcsafe.} =
  calls.atomicInc
  res.send(Http200, "got " & $req.body.len))
app.get("/size/:n", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, repeat('w', parseInt(req.param("n")))))
app.get("/cut/:how/:n", proc (req: Request, res: Response) {.gcsafe.} =
  ## A response that is begun, and cut.
  if req.param("how") == "file":
    {.gcsafe.}: res.sendFile(filePath)
  else:
    res.sendHead(Http200, "text/plain")
    res.write(repeat('c', parseInt(req.param("n"))))
    if req.param("how") == "raise": raise newException(ValueError, "as a test")
    if req.param("how") == "later":
      req.loop.post(res, proc (res: Response) {.nimcall, gcsafe.} = res.abort())
      return
  res.abort())
app.get("/held", proc (req: Request, res: Response) {.gcsafe.} =
  ## What the server holds in memory for the largest other connection: the bytes of
  ## its responses, of its requests, and the reports it still owes.
  var output, input, reports, conns = 0
  for c in req.core.conns.slots:
    if c.state == csFree or c.fd == req.fd: continue
    inc conns
    output = max(output, c.wbuf.len)
    input = max(input, c.rbuf.len)
    reports = max(reports, c.ending.len)
  res.send(Http200, $output & " " & $input & " " & $reports & " " & $conns))

proc get(path: string, extra = ""): string =
  "GET " & path & " HTTP/1.1\r\nHost: x\r\n" & extra & "\r\n"
const upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
  "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"

proc serve(tls = false, writeTimeout = 30, hook = false, grace = 1,
           maxBody = 1024 * 1024): Vortex =
  var cfg = initVortexConfig(numThreads = 1, workerThreads = 2,
                             writeTimeout = writeTimeout, shutdownGrace = grace,
                             maxBodySize = maxBody)
  if tls:
    cfg.certFile = cert
    cfg.keyFile = key
  if hook:
    cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} = reports.atomicInc
  calls.store(0)
  reports.store(0)
  app.start(0, config = cfg)

proc ask(port: Port, path: string, tls = false): string =
  if tls:
    let c = connectTls(port)
    c.send(get(path, "Connection: close\r\n"))
    result = c.recvUntilClose()
    c.close()
    result = result[result.find("\r\n\r\n") + 4 .. ^1]
  else:
    let s = connectTimeout(port, 20_000)
    s.send(get(path))
    result = s.readHttpResponse(20_000).body
    s.close()

type Held = tuple[output, input, reports, conns: int]
proc held(port: Port, tls = false): Held =
  let f = ask(port, "/held", tls).splitWhitespace
  (parseInt(f[0]), parseInt(f[1]), parseInt(f[2]), parseInt(f[3]))

proc settled(port: Port, tls = false): Held =
  ## Once no more requests are taken.
  var last = -1
  for _ in 0 ..< 200:
    result = held(port, tls)
    if last == calls.load and last > 0: return
    last = calls.load
    sleep(100)

proc smallWindow(port: Port, window = 64 * 1024): Socket =
  result = newSocket(buffered = false)
  var size = cint(window)
  discard setsockopt(result.getFd, SOL_SOCKET, SO_RCVBUF, addr size,
                     SockLen(sizeof(size)))
  result.connect("127.0.0.1", port)
  result.setRecvTimeout(20_000)

proc flood(s: Socket, piece: string, most: int): int =
  ## Send `piece` again and again until the server takes no more for a while, or
  ## `most` bytes are out; the bytes sent.
  s.getFd.setBlocking(false)
  var idle = 0
  while result < most and idle < 100:
    let at = result mod piece.len
    let n = posix.send(s.getFd, unsafeAddr piece[at], piece.len - at, cint(0))
    if n > 0:
      result += n
      idle = 0
    else:
      doAssert errno == EAGAIN or errno == EWOULDBLOCK
      sleep(10)
      inc idle
  s.getFd.setBlocking(true)

template checkAnswers(readSome: untyped) =
  ## `depth` big responses, whole and in order.
  var bodies, chunk = 0
  var buf = ""
  let t0 = getMonoTime()
  while bodies < depth and (getMonoTime() - t0).inMilliseconds < 120_000:
    chunk = 0
    let more: string = readSome
    if more.len == 0: break
    buf.add more
    while true:
      let at = buf.find(bigBody)
      if at < 0: break
      check buf.startsWith("HTTP/1.1 200") or buf.startsWith("0\r\n\r\nHTTP/1.1 200") or
            buf.startsWith("\r\n0\r\n\r\nHTTP/1.1 200")
      check at < 1000
      buf = buf[at + bigLen .. ^1]
      inc bodies
  check bodies == depth

suite "a response that is cut leaves the ones before it whole (#544)":
  # They wait in the server: the client's window and the kernel's buffer are small.
  # The last request is never read by the server, which must not make its close a reset.
  for tls in (when defined(plainHttp): @[false] else: @[false, true]):
    for size in [6_000, 30_000, 60_000]:
      test $size & " bytes before it" & (if tls: ", over TLS" else: ""):
        var srv = serve(tls)
        for path in ["/cut/abort/10", "/cut/abort/300000", "/cut/raise/40000",
                     "/cut/later/90000", "/cut/file/0"]:
          checkpoint path
          let requests = get("/narrow") & get("/size/" & $size) & get(path) &
                         get("/big").repeat(40)
          var got = ""
          let t0 = getMonoTime()
          if tls:
            let c = connectTls(srv.port)
            c.send(requests)
            sleep(150)
            got = c.recvUntilClose()
            c.close()
          else:
            let s = smallWindow(srv.port)
            s.send(requests)
            sleep(150)
            got = s.recvUntilClose(10_000)
            s.close()
          let whole = "\r\n\r\n" & repeat('w', size) in got
          check whole
          check bigBody[0 ..< 100] notin got or path == "/cut/file/0"
          check not got.endsWith("\r\n0\r\n\r\n")
          check (getMonoTime() - t0).inMilliseconds < 4000
        srv.close()

  test "what a client that does not read holds of the cut one is given back":
    var srv = serve()
    # Some of the response before it has to wait in the server, or that has nothing
    # to hold. Linux doubles both sizes.
    var h: Held
    for _ in 0 ..< 10:
      let s = smallWindow(srv.port, 8 * 1024)
      s.send(get("/narrow") & get("/size/60000") & get("/cut/abort/4000000"))
      for _ in 0 ..< 50:
        h = held(srv.port)
        if h.output in 1 .. 70_000: break
        sleep(20)
      let got = s.recvUntilClose(10_000)
      let whole = "\r\n\r\n" & repeat('w', 60_000) in got
      check whole
      s.close()
      if h.output > 0: break               # macOS now and then takes all of it at once
    checkpoint $h
    check h.output in 1 .. 70_000
    srv.close()

suite "a client that pipelines and does not read costs one response (#453)":
  for path in ["/big", "/chunks", "/file", "/worker"]:
    test path & " over HTTP":
      var srv = serve()
      let s = smallWindow(srv.port)
      s.send(get(path).repeat(depth))
      let h = settled(srv.port)
      checkpoint($h & ", requests taken: " & $calls.load)
      check h.output < 3 * bigLen
      check calls.load < depth div 4       # some fit into the kernels' buffers
      checkAnswers(s.recvAvailable(20_000))
      check calls.load == depth
      s.close()
      srv.close()

    when not defined(plainHttp):
      test path & " over TLS":
        var srv = serve(tls = true)
        let c = connectTls(srv.port)
        c.send(get(path).repeat(depth))
        let h = settled(srv.port, tls = true)
        checkpoint($h & ", requests taken: " & $calls.load)
        check h.output < 3 * bigLen
        check calls.load < depth div 4
        checkAnswers(c.recvSome())
        check calls.load == depth
        c.close()
        srv.close()

  test "short responses, requests without end, a report due for each":
    var srv = serve(hook = true)
    let s = smallWindow(srv.port)
    let req = get("/none")
    let sent = s.flood(req.repeat(1000), 64 * 1024 * 1024)
    check sent < 64 * 1024 * 1024          # the server stopped reading
    let h = settled(srv.port)
    checkpoint($h & ", requests taken: " & $calls.load)
    check h.output < 128 * 1024
    check h.input <= 16 * 1024
    check h.reports <= 64
    # And all of it is answered once the client reads.
    let whole = sent div req.len
    var n = 0
    var tail = ""
    while n < whole:
      let more = s.recvAvailable(20_000)
      if more.len == 0: break
      tail.add more
      n += tail.count("HTTP/1.1 204")
      tail = tail[max(tail.rfind("HTTP/1.1 204") + 12, tail.len - 11) .. ^1]
    check n == whole
    s.close()
    srv.close()

  test "a report due for each, when a worker answers them one by one":
    # Each has a pass of the loop to itself, so no batch ends.
    var srv = serve(hook = true)
    let s = smallWindow(srv.port)
    # Few requests fill it then. With many, Linux waits for seconds before it sends
    # more to a server that was slow, and nothing is due in the meantime.
    s.send(get("/narrow"))
    check s.readHttpResponse(20_000).body == "ok"
    discard s.flood(get("/none-worker").repeat(1000), 64 * 1024 * 1024)
    for _ in 0 ..< 200:                    # the worker may be slow
      if held(srv.port).reports > 0: break
      sleep(100)
    let h = settled(srv.port)
    checkpoint($h & ", requests taken: " & $calls.load)
    check h.reports in 1 .. 64
    s.close()
    srv.close()

  test "one that is not answered yet, in one piece with more than the buffer takes":
    # It is found when the buffer is full, which may not grow then: a worker could be
    # reading the request in it.
    var srv = serve()
    let other = connectTimeout(srv.port, 20_000)
    other.send(get("/nap"))
    check waitUntil(calls.load > 0)
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/later") & get("/").repeat(1500))      # all there when the nap ends
    check waitUntil(calls.load >= 2)
    check held(srv.port).input <= 16 * 1024
    check ask(srv.port, "/answer") == "ok"
    check waitUntil(calls.load >= 1502)
    s.close()
    other.close()
    srv.close()

  test "requests without end behind one that is not answered yet":
    var srv = serve()
    let s = smallWindow(srv.port)
    s.send(get("/later"))
    check waitUntil(calls.load > 0)
    let sent = s.flood(get("/").repeat(1000), 64 * 1024 * 1024)
    check sent < 64 * 1024 * 1024
    check held(srv.port).input <= 16 * 1024
    check ask(srv.port, "/answer") == "ok"
    check "later" in s.recvAvailable(20_000) & s.recvAvailable(500)
    check waitUntil(calls.load >= 1000)      # and the ones behind it have their turn
    s.close()
    srv.close()

  test "writeTimeout ends it":
    var srv = serve(writeTimeout = 3)
    let s = smallWindow(srv.port)
    discard s.flood(get("/big").repeat(100), 1024 * 1024)
    check held(srv.port).conns == 1
    var gone = false
    for _ in 0 ..< 200:
      gone = held(srv.port).conns == 0
      if gone: break
      sleep(100)
    check gone
    s.close()
    srv.close()

suite "pipelined requests that had to wait (#453)":
  test "other connections get their turn":
    var srv = serve()
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/slow").repeat(300))
    check waitUntil(calls.load > 0)
    check ask(srv.port, "/") == "ok"
    check calls.load < 150
    s.close()
    srv.close()

  proc perPass(port: Port, path, mark: string, ahead, n: int): CountTable[string] =
    ## How many of `n` requests, sent in one go, each pass of the loop answered.
    let s = connectTimeout(port, 20_000)
    s.send(get("/pass").repeat(ahead) & get(path).repeat(n - 1) &
           get(path, "Connection: close\r\n"))
    for part in s.recvUntilClose(20_000).split(mark)[1 .. ^1]:
      result.inc part[0 ..< part.find('.')]
    s.close()

  test "small ones are answered together, not a few per pass of the loop (#478)":
    var srv = serve()
    var most = 0
    for _ in 0 ..< 50:                     # it takes a moment without other load
      most = max(most, srv.port.perPass("/pass", "pass=", 0, 40).largest.val)
      if most == 40: break
      sleep(20)
    check most == 40
    srv.close()

  test "slow ones behind quick ones hold the loop for a few of them at most (#478)":
    var srv = serve()
    for ahead in 1 .. 20:
      let passes = srv.port.perPass("/slowpass", "slow=", ahead, 20)
      check passes.largest.val <= 9        # and one in the next turn, the same pass
      check passes.len >= 3
    srv.close()

  test "all are answered, though no more input comes, and before a half-close":
    var srv = serve()
    for half in [false, true]:
      let s = connectTimeout(srv.port, 20_000)
      s.send(get("/").repeat(200) & get("/none", "Connection: close\r\n"))
      if half: discard shutdown(s.getFd, SHUT_WR)
      let got = s.recvUntilClose(20_000)
      check got.count("HTTP/1.1 200") == 200
      check got.count("HTTP/1.1 204") == 1
      s.close()
    srv.close()

  test "a half-closed client gets the last one too":
    var srv = serve()
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/").repeat(100) & get("/big").repeat(3) & get("/").repeat(100))
    discard shutdown(s.getFd, SHUT_WR)
    check s.recvUntilClose(20_000).count("HTTP/1.1 200") == 203
    s.close()
    srv.close()

  test "a WebSocket upgrade, with a frame right behind it":
    var srv = serve()
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/").repeat(50) & get("/ws", upgrade) & buildFrame(0x1, "hi"))
    var got = ""
    while "echo hi" notin got:
      let more = s.recvAvailable(20_000)
      if more.len == 0: break
      got.add more
    check got.count("HTTP/1.1 200") == 50
    check "101 Switching" in got
    check got.endsWith("echo hi")
    s.close()
    srv.close()

  test "a WebSocket accepted later, with more behind it than the buffer takes":
    var srv = serve()
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/later", upgrade) & buildFrame(0x1, "a".repeat(100)).repeat(1000))
    check waitUntil(calls.load > 0)
    sleep(200)
    check ask(srv.port, "/accept") == "ok"
    var n = 0
    var got = ""
    while n < 1000:
      let more = s.recvAvailable(20_000)
      if more.len == 0: break
      got.add more
      n = got.count("echo aaa")
    check n == 1000
    s.close()
    srv.close()

  test "one answered before its body arrived":
    var srv = serve()
    let s = connectTimeout(srv.port, 20_000)
    s.send(get("/").repeat(50) & "POST /early HTTP/1.1\r\nHost: x\r\n" &
           "Content-Length: 1000\r\n\r\n" & get("/"))
    let got = s.recvAvailable(20_000) & s.recvUntilClose(1000)
    check got.endsWith("no")               # the rest is that body, not a request
    check calls.load == 50
    s.close()
    srv.close()

  test "requests behind a body that comes in pieces, more than one may be long":
    # With all that it had received over maxHeaderSize + maxBodySize, the server took
    # them for one request that is too large, and reset the connection.
    for tls in [false, true]:
      var srv = serve(tls, maxBody = 20_000)
      let post = "POST /count HTTP/1.1\r\nHost: x\r\nContent-Length: 20000\r\n\r\n" &
                 repeat('b', 20_000)
      let (first, rest) = (post[0 ..< 1000], post[1000 .. ^1] & post.repeat(9) &
                           get("/", "Connection: close\r\n"))
      proc converse[T](s: T) =
        s.send(first)
        sleep(100)                         # the server has the head, and waits
        s.send(rest)
        let got = s.recvUntilClose()
        check got.count("got 20000") == 10
        check got.endsWith("ok")
        check calls.load == 11
        s.close()
      if tls: converse(connectTls(srv.port))
      else: converse(connectTimeout(srv.port, 20_000))
      srv.close()

  test "a body over the limit gets its answer, whatever follows it":
    var srv = serve(maxBody = 1000)
    let s = connectTimeout(srv.port, 20_000)
    s.send("POST /count HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n")
    sleep(100)
    s.send("aaaaa\r\n" & ("400\r\n" & repeat('b', 1024) & "\r\n").repeat(100))
    check s.recvUntilClose(5000).startsWith("HTTP/1.1 413")
    check calls.load == 0
    s.close()
    srv.close()

  test "a graceful shutdown answers one more, and says that it is the last":
    var srv = serve(grace = 20)
    let s = smallWindow(srv.port)
    s.send(get("/big").repeat(depth))
    discard settled(srv.port)
    let taken = calls.load
    var reader: Thread[tuple[s: Socket, got: ptr string]]
    var got = ""
    proc readAll(a: tuple[s: Socket, got: ptr string]) {.thread.} =
      sleep(500)                           # the shutdown finds it waiting
      a.got[] = a.s.recvUntilClose(20_000)
    createThread(reader, readAll, (s, addr got))
    let t0 = getMonoTime()
    srv.close()
    check (getMonoTime() - t0).inMilliseconds < 15_000
    joinThread(reader)
    check calls.load == taken + 1
    check got.count("HTTP/1.1 200") == taken + 1
    check got.count("Connection: close") == 1
    check got.endsWith(bigBody)
    s.close()

removeDir(cert.parentDir)
echo "pipelining ok"
