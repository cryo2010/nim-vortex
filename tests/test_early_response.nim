## HTTP/1.1: a response that completes while its request body is still arriving
## (a streaming route answering early) ends the connection's input. Nothing the
## peer sends after that is parsed as a request, given to the handler, or allowed
## to cost it the response: the rest of the body is drained and thrown away, then
## the connection closes. A body that arrived whole keeps the connection.
##
## Each case puts a request to /canary inside the body and asserts it is never
## dispatched. The async half is in test_adapter.nim, on both backends.

import std/[unittest, net, posix, httpcore, strutils, atomics, os, osproc,
            monotimes]
from std/times import inSeconds
import vortex/[settings, request, server, connection, routing, staticfiles]
import vortex/http2/frames
import ./helper
import ./h2client

var canary: Atomic[int]        # /canary dispatches: must stay 0
var opened: Atomic[int]        # early-answering handlers entered
var handled: Atomic[int]       # handler runs in the closed-under-it cases
var passes: Atomic[int]        # loop passes (hCountPasses)
var go: Atomic[int]            # lets a worker body answer
var fed: Atomic[int]           # body bytes given to a sink
var cutEnds: Atomic[int]       # last=true with bodyComplete false
var wholeEnds: Atomic[int]     # last=true with bodyComplete true

const bigLen = 8 * 1024 * 1024
let filesDir = getTempDir() / ("vortex_early_" & $getCurrentProcessId())
createDir(filesDir)
writeFile(filesDir / "small.txt", "small file")
writeFile(filesDir / "large.bin", "L".repeat(1024 * 1024))
var smallPath, largePath: string
smallPath = filesDir / "small.txt"
largePath = filesDir / "large.bin"

template watchBody(req: Request) =
  req.stream(chunk, last):
    fed.atomicInc(chunk.len)
    if last:
      if req.bodyComplete: wholeEnds.atomicInc
      else: cutEnds.atomicInc

proc waitGo() =
  for _ in 0 ..< 2000:
    if go.load > 0: return
    sleep(5)

proc hInline(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  res.send(Http403, "denied")

proc hOnChunk(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  req.stream(chunk, last):
    fed.atomicInc(chunk.len)
    if last:
      if req.bodyComplete: wholeEnds.atomicInc
      else: cutEnds.atomicInc
    elif chunk.len > 0: res.send(Http403, "denied")

proc hStreamed(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  res.sendHead(Http403, "text/plain")
  discard res.write("denied")
  res.finish()

proc hRaise(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  raise newException(ValueError, "handler failed")

proc hWorker(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  req.blocking:
    waitGo()
    res.send(Http403, "denied")

proc hWorkerRaise(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  req.blocking:
    waitGo()
    raise newException(ValueError, "worker failed")

proc hWorkerBig(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  req.blocking:
    waitGo()
    res.send(Http200, "B".repeat(bigLen))

proc hSmallFile(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  {.gcsafe.}: res.sendFile(smallPath)

proc hLargeFile(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  {.gcsafe.}: res.sendFile(largePath)

proc hServe(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  req.serveContent(res, "denied", "text/plain", etag = "\"v1\"")

proc hShed(req: Request, res: Response) {.gcsafe.} =
  ## Three tasks into one worker with a queue of one: at least one is refused,
  ## and the refusal answers 503 from the dispatch, before the body arrived.
  watchBody(req)
  for _ in 0 ..< 3:
    req.blocking:
      waitGo()
  opened.atomicInc

proc hCutWorker(req: Request, res: Response) {.gcsafe.} =
  ## The head goes out from the dispatch, then the worker fails.
  watchBody(req)
  res.sendHead(Http200, "text/plain")
  opened.atomicInc
  req.blocking:
    waitGo()
    raise newException(ValueError, "worker failed with the response open")

proc hRedirect(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  res.redirect("/elsewhere", preserveMethod = true)

proc hSse(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  opened.atomicInc
  let s = res.sse()
  s.send("denied")
  s.close()

var appThreads: array[8, Thread[Response]]     # threads the app owns
var appThreadsUsed = 0                         # loop thread only
proc answerFromThread(res: Response) {.thread.} =
  waitGo()
  res.send(Http403, "denied")

proc hAppThread(req: Request, res: Response) {.gcsafe.} =
  watchBody(req)
  {.gcsafe.}:
    createThread(appThreads[appThreadsUsed], answerFromThread, res)
    inc appThreadsUsed
  opened.atomicInc

proc hAnswerAtEnd(req: Request, res: Response) {.gcsafe.} =
  ## The documented upload shape, a sink that answers at the end of the body,
  ## next to a worker that answers first.
  req.stream(chunk, last):
    if last:
      if req.bodyComplete: wholeEnds.atomicInc
      else: cutEnds.atomicInc
      res.send(Http200, "stored")
  opened.atomicInc
  req.blocking:
    waitGo()
    res.send(Http403, "denied")

proc hHoldLoop(req: Request, res: Response) {.gcsafe.} =
  ## Let the workers answer into the outbox while the loop cannot apply it, and
  ## give the test time to reset those clients.
  go.store(1)
  sleep(700)
  res.send(Http200, "held")

proc hAnsweredThenWorker(req: Request, res: Response) {.gcsafe.} =
  ## The answer goes out from the dispatch; a worker task outlives it.
  watchBody(req)
  req.blocking:
    waitGo()
  res.send(Http403, "denied")
  opened.atomicInc

proc hOpenThenFail(req: Request, res: Response) {.gcsafe.} =
  ## Buffered route: the head from the dispatch, then a failing worker.
  res.sendHead(Http200, "text/plain")
  discard res.write("part")
  req.blocking:
    raise newException(ValueError, "worker failed with the response open")

var inSink, nested: Atomic[int]
proc hSinkAnswers(req: Request, res: Response) {.gcsafe.} =
  ## Answers from the sink, on the first piece. The sink's end comes after that
  ## call, never inside it.
  req.stream(chunk, last):
    if inSink.fetchAdd(1) > 0: nested.atomicInc
    if last:
      if req.bodyComplete: wholeEnds.atomicInc
      else: cutEnds.atomicInc
    else: res.send(Http403, "denied")
    inSink.atomicDec
  opened.atomicInc

proc writeToTheDead(res: Response) =
  ## The client resets while this handler holds the loop, so the write is what
  ## finds out, and it closes the connection under the running handler.
  opened.atomicInc
  waitGo()
  sleep(100)
  res.sendHead(Http200, "text/plain")
  for _ in 0 ..< 3: discard res.write("d".repeat(100_000))

proc hDeadSink(req: Request, res: Response) {.gcsafe.} =
  req.stream(chunk, last):
    if chunk.len > 0: writeToTheDead(res)

proc hDeadHandler(req: Request, res: Response) {.gcsafe.} =
  handled.atomicInc
  writeToTheDead(res)

proc hDeadRaise(req: Request, res: Response) {.gcsafe.} =
  handled.atomicInc
  writeToTheDead(res)
  raise newException(ValueError, "failed after the client was gone")

proc passHook(): int {.nimcall, gcsafe.} =
  passes.atomicInc
  -1

proc hCountPasses(req: Request, res: Response) {.gcsafe.} =
  ## Count loop passes from now on, through the async adapters' pump hook.
  req.core.hooks.pumpHook = passHook
  res.send(Http200, "counting")

proc hHead(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  res.sendHead(Http200, "text/plain")      # the whole answer to a HEAD
  res.finish()

proc hStall(req: Request, res: Response) {.gcsafe.} =
  ## A sink that never acks: the socket read pauses, and the answer lands with
  ## the pause in force.
  req.onBody(proc(chunk: openArray[char], last: bool) {.gcsafe.} =
    fed.atomicInc(chunk.len)
    if last and not req.bodyComplete: cutEnds.atomicInc, manualAck = true)
  opened.atomicInc
  req.blocking:
    waitGo()
    res.send(Http403, "denied")

proc hRaiseMid(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  res.sendHead(Http200, "text/plain")
  discard res.write("part")
  raise newException(ValueError, "failed with the response open")

proc hEcho(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  opened.atomicInc
  req.stream(chunk, last):
    discard res.write(chunk)
    if last and req.bodyComplete: res.finish()

proc hWs(req: Request, res: Response) {.gcsafe.} =
  opened.atomicInc
  if req.isWebSocketUpgrade: discard req.acceptWebSocket()
  else: res.send(Http426, "no")

proc hCanary(req: Request, res: Response) {.gcsafe.} =
  canary.atomicInc
  res.send(Http200, "canary")

proc hPing(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "pong")

var rt = newRouter()
for (path, h) in {"/inline": RequestHandler(hInline), "/chunk": hOnChunk,
                  "/streamed": hStreamed, "/raise": hRaise, "/worker": hWorker,
                  "/worker-raise": hWorkerRaise, "/worker-big": hWorkerBig,
                  "/small-file": hSmallFile, "/large-file": hLargeFile,
                  "/serve": hServe, "/cut-worker": hCutWorker,
                  "/shed": hShed, "/stall": hStall, "/raise-mid": hRaiseMid,
                  "/redirect": hRedirect, "/sse": hSse, "/app-thread": hAppThread,
                  "/answer-at-end": hAnswerAtEnd, "/echo": hEcho,
                  "/sink-answers": hSinkAnswers,
                  "/answered-worker": hAnsweredThenWorker,
                  "/dead-sink": hDeadSink, "/dead-handler": hDeadHandler,
                  "/dead-raise": hDeadRaise}:
  rt.post(path, h, streaming = true)
rt.addRoute(HttpHead, "/head", hHead, streaming = true)
rt.addRoute(HttpHead, "/head-file", hLargeFile, streaming = true)
rt.get("/ws", hWs, streaming = true)
rt.post("/buffered/dead-handler", hDeadHandler)
rt.post("/buffered/dead-raise", hDeadRaise)
rt.get("/hold-loop", hHoldLoop)
rt.get("/open-then-fail", hOpenThenFail)
rt.get("/open-then-raise", hRaiseMid)
rt.get("/count-passes", hCountPasses)
rt.get("/canary", hCanary)
rt.get("/ping", hPing)

proc reset() =
  for v in [addr canary, addr opened, addr go, addr fed, addr cutEnds,
            addr wholeEnds, addr handled]: v[].store(0)

proc waitFor(v: var Atomic[int], n: int, ms = 15_000): bool =
  for _ in 0 ..< ms div 10:
    if v.load >= n: return true
    sleep(10)
  v.load >= n

var waiting {.threadvar.}: seq[Response]
var depth {.threadvar.}: int
var deepest: Atomic[int]       # how deep `answerNext` was inside itself
var answers: Atomic[int]

proc answerNext() {.gcsafe.} =
  ## Answers the request that has waited longest, whose end calls this again.
  answers.atomicInc
  inc depth
  deepest.store max(deepest.load, depth)
  if waiting.len > 0:
    let next = waiting[0]
    waiting.delete 0
    next.send(Http200, "next")
  dec depth

proc hNextUpload(req: Request, res: Response) {.gcsafe.} =
  waiting.add res
  req.stream(chunk, last):
    if last: answerNext()
  opened.atomicInc
rt.post("/next-upload", hNextUpload, streaming = true)
rt.get("/next", proc (req: Request, res: Response) {.gcsafe.} =
  waiting.add res
  opened.atomicInc)
rt.get("/answer-next", proc (req: Request, res: Response) {.gcsafe.} =
  answerNext()
  res.send(Http200, "done"))

const inner = "GET /canary HTTP/1.1\r\nHost: x\r\n\r\n"

proc trySend(s: Socket, data: string): int =
  ## Send until done or the peer is gone; the server may close mid-write.
  let flags = when defined(linux): cint(MSG_NOSIGNAL) else: cint(0)
  while result < data.len:
    let n = posix.send(s.getFd, unsafeAddr data[result], data.len - result, flags)
    if n <= 0: break
    result += n

proc open(port: Port, first: string): Socket =
  result = connectTimeout(port, 15_000)
  when declared(SO_NOSIGPIPE):
    var one = cint(1)
    discard setsockopt(result.getFd, SOL_SOCKET, SO_NOSIGPIPE, addr one,
                       SockLen(sizeof(one)))
  # A server that stops reading must fail the test, not hang it.
  var tv = Timeval(tv_sec: posix.Time(10))
  discard setsockopt(result.getFd, SOL_SOCKET, SO_SNDTIMEO, addr tv,
                     SockLen(sizeof(tv)))
  result.send(first)

proc readToEof(s: Socket): tuple[data: string, eof: bool] =
  var buf = newString(65536)
  while true:
    let n = recv(s.getFd, addr buf[0], buf.len, cint(0))
    if n > 0: result.data.add buf[0 ..< n]
    else: return (result.data, n == 0)

proc rstClose(s: Socket) =
  ## Close with a RST instead of a FIN.
  var l = TLinger(l_onoff: 1, l_linger: 0)
  discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr l, SockLen(sizeof(l)))
  s.close()

proc pong(port: Port): bool =
  ## Whether the (single) loop thread still serves.
  try:
    let s = open(port, "GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    defer: s.close()
    s.readToEof.data.endsWith("pong")
  except OSError: false

proc head(path, framing: string, meth = "POST"): string =
  meth & " " & path & " HTTP/1.1\r\nHost: x\r\n" & framing & "\r\n\r\n"

let cfg = initVortexConfig(numThreads = 1, workerThreads = 2)

withServer(rt.toHandler, cfg, rt.streamPredicate, srv):
  template early(path, status, body: string, chunked, bodyFirst: bool,
                 meth = "POST", announced = true, sink = true) =
    ## One early answer. The body is `inner` plus bytes that never come, so it is
    ## never complete; `inner` goes out before the answer or after it.
    block:
      checkpoint path & (if chunked: " chunked" else: " content-length") &
        (if bodyFirst: ", body first" else: ", answer first")
      reset()
      let framing = if chunked: "Transfer-Encoding: chunked"
                    else: "Content-Length: " & $(inner.len + 11)
      let lead = if chunked: "1\r\nz\r\n" & toHex(inner.len, 2) & "\r\n" else: "z"
      let s = open(srv.port, head(path, framing, meth) & lead)
      defer: s.close()
      check waitFor(opened, 1)
      if bodyFirst:
        discard s.trySend(inner)
        sleep(30)                          # let it be buffered; either order holds
        go.store(1)
      else:
        go.store(1)
        var one = newString(1)
        check recv(s.getFd, addr one[0], 1, MSG_PEEK) == 1
        discard s.trySend(inner)
      let (raw, eof) = s.readToEof
      check eof                            # closed, not left waiting
      check raw.startsWith("HTTP/1.1 " & status)
      check raw.count("HTTP/1.1 ") == 1
      if announced: check "\r\nConnection: close\r\n" in raw
      check raw.endsWith(body)
      if sink:
        check waitFor(cutEnds, 1, 3000)    # at the answer, not the final close
        check cutEnds.load == 1 and wholeEnds.load == 0
      # A large file goes out in several passes: its first byte does not end the
      # response, and until the last one the handler still gets the body.
      check fed.load <= 1 + (if bodyFirst or path == "/large-file": inner.len
                             else: 0)
      check canary.load == 0

  suite "HTTP/1.1 response completed before the request body":
    for (path, status, body, announced) in [
        ("/inline", "403", "denied", true),
        ("/chunk", "403", "denied", true),
        ("/streamed", "403", "denied\r\n0\r\n\r\n", false),
        ("/raise", "500", "500 Internal Server Error", true),
        ("/worker", "403", "denied", true),
        ("/worker-raise", "500", "500 Internal Server Error", true),
        ("/serve", "200", "denied", true),
        ("/redirect", "307", "", true),
        ("/sse", "200", "data: denied\n\n\r\n0\r\n\r\n", false),
        ("/app-thread", "403", "denied", true),
        ("/answer-at-end", "403", "denied", true),
        ("/small-file", "200", "small file", false),
        ("/large-file", "200", "LLLL", false)]:
      test path & " answers, closes, and parses nothing after it":
        for chunked in [false, true]:
          for bodyFirst in [false, true]:
            early(path, status, body, chunked, bodyFirst, announced = announced)

    test "a HEAD answered with its head alone":
      for chunked in [false, true]:
        early("/head", "200", "\r\n\r\n", chunked, false, meth = "HEAD",
              sink = false)
        early("/head-file", "200", "\r\n\r\n", chunked, false, meth = "HEAD",
              announced = false)

    test "a worker failing behind an open response cuts it and closes":
      early("/cut-worker", "200", "\r\n\r\n", false, true,
            announced = false)

    test "a handler failing with its response open cuts it and closes":
      reset()
      let s = open(srv.port, head("/raise-mid", "Content-Length: 99") & "z")
      defer: s.close()
      let (raw, eof) = s.readToEof
      check eof
      check raw.endsWith("part\r\n")     # no terminating chunk
      check canary.load == 0

    test "Expect: 100-continue answered without asking for the body":
      for path in ["/inline", "/worker"]:
        reset()
        go.store(1)
        # /inline and /worker register a sink, which prompts; the answer follows.
        let s = open(srv.port, head(path, "Content-Length: 50\r\n" &
                                          "Expect: 100-continue"))
        defer: s.close()
        let (raw, eof) = s.readToEof
        check eof
        check raw.count("HTTP/1.1 403") == 1
        check raw.endsWith("denied")

    test "a paused manual-ack reader is released and nothing it held is parsed":
      reset()
      let pad = "p".repeat(2 * 1024 * 1024)
      let s = open(srv.port, head("/stall", "Content-Length: 8000000"))
      defer: s.close()
      check waitFor(opened, 1)
      var th: Thread[tuple[fd: SocketHandle, data: string]]
      proc push(a: tuple[fd: SocketHandle, data: string]) {.thread.} =
        let flags = when defined(linux): cint(MSG_NOSIGNAL) else: cint(0)
        var off = 0
        while off < a.data.len:
          let n = posix.send(a.fd, unsafeAddr a.data[off], a.data.len - off, flags)
          if n <= 0: break
          off += n
      createThread(th, push, (s.getFd, pad & inner))
      check waitFor(fed, 1024 * 1024)
      go.store(1)
      let (raw, eof) = s.readToEof
      joinThread(th)
      check eof
      check raw.startsWith("HTTP/1.1 403") and raw.endsWith("denied")
      check waitFor(cutEnds, 1)
      check canary.load == 0

    test "a client that writes its whole body first still gets the response":
      # A small answer (drained after the half-close) and one larger than the
      # socket buffers (drained while it is still being flushed). The upload is
      # past maxBodySize: discarded bytes must not pile up in the receive buffer.
      for (path, size) in [("/worker", 6), ("/worker-big", bigLen)]:
        reset()
        let upload = "u".repeat(16 * 1024 * 1024)
        let s = open(srv.port, head(path, "Transfer-Encoding: chunked"))
        defer: s.close()
        check waitFor(opened, 1)
        go.store(1)
        check waitFor(cutEnds, 1)
        check s.trySend(upload) == upload.len
        let (raw, eof) = s.readToEof
        check eof
        check raw.len - raw.find("\r\n\r\n") - 4 == size
        check fed.load <= 1

    test "the drain is bounded, and the server keeps serving through it":
      reset()
      go.store(1)
      let s = open(srv.port, head("/worker", "Transfer-Encoding: chunked"))
      defer: s.close()
      check waitFor(cutEnds, 1)
      let blob = "d".repeat(1024 * 1024)
      var sent = 0
      for i in 0 ..< 256:
        let n = s.trySend(blob)
        sent += n
        if i == 8:
          let p = open(srv.port, "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
          check p.readHttpResponse(10_000).body == "pong"
          p.close()
        if n < blob.len: break
      check sent < 128 * 1024 * 1024       # the 64 MiB cap plus socket buffers

    test "a client that never stops sending is cut off at the drain deadline":
      reset()
      go.store(1)
      let s = open(srv.port, head("/worker", "Transfer-Encoding: chunked"))
      defer: s.close()
      check waitFor(cutEnds, 1)
      var cut = false
      for _ in 0 ..< 300:                # 5 s deadline, 30 s of patience
        if s.trySend("d") == 0:
          cut = true
          break
        sleep(100)
      check cut

    test "a worker ending after the answer does not restart the deadlines":
      # Its task still counts when the drain begins; its end re-runs the input.
      reset()
      let s = open(srv.port, head("/answered-worker", "Content-Length: 99") & "z")
      defer: s.close()
      check waitFor(cutEnds, 1)
      go.store(1)
      var cut = false
      for _ in 0 ..< 150:                # 5 s to the cut; bodyTimeout is 30 s
        if s.trySend("d") == 0:
          cut = true
          break
        sleep(100)
      check cut

    test "a sink that answers at the end, with the client gone, is harmless":
      reset()
      var gone: seq[Socket]
      for _ in 0 ..< 20:
        gone.add open(srv.port, head("/answer-at-end", "Content-Length: 99") & "z")
      check waitFor(opened, 20)
      let hold = open(srv.port, "GET /hold-loop HTTP/1.1\r\nHost: x\r\n\r\n")
      defer: hold.close()
      check waitFor(go, 1)
      for s in gone: s.rstClose()
      check waitFor(cutEnds, 20)
      check cutEnds.load == 20
      # Connections that reuse the freed slots and descriptors live undisturbed
      # past the drain deadline a stale one could still carry.
      var fresh: seq[Socket]
      for _ in 0 ..< 30: fresh.add open(srv.port, "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
      for s in fresh: check s.readHttpResponse(5000).body == "pong"
      sleep(7000)
      for s in fresh:
        check s.trySend("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n") > 0
        check s.readHttpResponse(5000).body == "pong"
        s.close()

    test "a handler or sink whose own write finds the client gone":
      for (path, runs) in [("/dead-sink", 0), ("/dead-handler", 1),
                           ("/dead-raise", 1), ("/buffered/dead-handler", 1),
                           ("/buffered/dead-raise", 1)]:
        for whole in [false, true]:
          if not whole and path.startsWith("/buffered"): continue
          checkpoint path & (if whole: " whole body" else: " part of the body")
          reset()
          let s = open(srv.port,
            head(path, "Content-Length: " & (if whole: "5" else: "9")) & "hello")
          check waitFor(opened, 1)
          s.rstClose()
          go.store(1)
          check srv.port.pong
          check handled.load == runs           # never dispatched a second time

    test "a client that uploads without reading is bounded too":
      # The answer is stuck in the write buffer, so this is not the drain yet.
      reset()
      let s = open(srv.port, head("/worker-big", "Transfer-Encoding: chunked"))
      defer: s.close()
      check waitFor(opened, 1)
      go.store(1)
      check waitFor(cutEnds, 1)
      let blob = "d".repeat(1024 * 1024)
      var sent = 0
      for _ in 0 ..< 256:
        let n = s.trySend(blob)
        sent += n
        if n < blob.len: break
      check sent < 128 * 1024 * 1024
      check srv.port.pong

    test "a half-closed client still reads a large early answer to the end":
      reset()
      let s = open(srv.port, head("/worker-big", "Content-Length: 99") & "z")
      defer: s.close()
      check waitFor(opened, 1)
      go.store(1)
      check waitFor(cutEnds, 1)
      check shutdown(s.getFd, SHUT_WR) == 0
      sleep(300)
      let (raw, eof) = s.readToEof
      check eof
      check raw.len - raw.find("\r\n\r\n") - 4 == bigLen

    test "a response left open after a whole body is cut and closed":
      for path in ["/open-then-fail", "/open-then-raise"]:
        let s = open(srv.port, "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n" &
                               "GET /canary HTTP/1.1\r\nHost: x\r\n\r\n")
        let (raw, eof) = s.readToEof
        s.close()
        check eof
        check raw.endsWith("part\r\n")

    test "a sink that answers is not called again from inside that answer":
      reset()
      let s = open(srv.port, head("/sink-answers", "Content-Length: 99") & "z")
      defer: s.close()
      let (raw, eof) = s.readToEof
      check eof
      check raw.startsWith("HTTP/1.1 403") and raw.endsWith("denied")
      check waitFor(cutEnds, 1)
      check nested.load == 0 and cutEnds.load == 1 and wholeEnds.load == 0

    test "a body that arrived whole keeps the connection and its pipeline":
      for path in ["/inline", "/streamed", "/worker", "/serve", "/small-file",
                   "/large-file"]:
        reset()
        let s = open(srv.port, head(path, "Content-Length: 5") & "hello" &
          "GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        go.store(1)
        let (raw, eof) = s.readToEof
        check eof
        check raw.count("HTTP/1.1 ") == 2 and raw.endsWith("pong")
        check wholeEnds.load == 1 and cutEnds.load == 0
        s.close()

    test "a response opened early but finished after the body keeps it too":
      reset()
      let s = open(srv.port, head("/echo", "Content-Length: 5") & "he")
      defer: s.close()
      check waitFor(opened, 1)
      s.send("llo" &
             "GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
      let (raw, eof) = s.readToEof
      check eof
      check raw.count("HTTP/1.1 ") == 2 and raw.endsWith("pong")

    test "malformed chunks under an open response cut it, with no second head":
      reset()
      let s = open(srv.port, head("/echo", "Transfer-Encoding: chunked") &
                             "2\r\nhe\r\n")
      defer: s.close()
      check waitFor(opened, 1)
      s.send("zz\r\n")
      let (raw, eof) = s.readToEof
      check eof
      check raw.count("HTTP/1.1 ") == 1
      check "0\r\n\r\n" notin raw

    test "a WebSocket upgrade waits for no body: refused while one is arriving":
      const hs = "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="
      reset()
      let a = open(srv.port, head("/ws", hs, "GET"))
      check a.recvAvailable(5000).startsWith("HTTP/1.1 101")
      a.close()
      let b = open(srv.port, head("/ws", hs & "\r\nContent-Length: 9", "GET") & "z")
      check b.readToEof.data.startsWith("HTTP/1.1 426")
      b.close()

    test "responses that end each other, across connections, nest only so deep":
      # The end of one is the last call of its sink, or starts the request
      # pipelined behind it.
      const n = 2 * maxCallDepth
      for first in [head("/next-upload", "Content-Length: 9"),
                    head("/next", "A: b", "GET") &
                    head("/answer-next", "Connection: close", "GET")]:
        reset()
        deepest.store 0
        answers.store 0
        var clients: seq[Socket]
        for i in 1 .. n:
          clients.add open(srv.port, first)
          check waitFor(opened, i)
        let s = open(srv.port, head("/answer-next", "Connection: close", "GET"))
        for c in clients: check "next" in c.readToEof.data
        check s.readToEof.data.endsWith("done")
        check answers.load == n + 1
        check deepest.load <= maxCallDepth + 1       # one in the first /answer-next
        for c in clients & s: c.close()

  suite "HTTP/2 and HTTP/3 response completed before the request body":
    test "h2: the client is told to stop, and the connection goes on":
      reset()
      go.store(1)
      var c = newH2TestConn(srv.port)
      defer: c.close()
      let req = @[(":method", "POST"), (":scheme", "http"),
                  (":path", "/worker"), (":authority", "x")]
      var f = ""
      f.addRequest(1, req, endStream = false)
      c.sendAll(f)
      let got = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
        fs.rstError(1) >= 0)
      check got.rstError(1) == int(errNoError)
      check waitFor(cutEnds, 1)
      f = ""
      f.addData(1, inner, endStream = true)
      f.addRequest(3, @[(":method", "GET"), (":scheme", "http"),
                        (":path", "/ping"), (":authority", "x")])
      c.sendAll(f)
      let after = c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
        fs.count(ftData) > 0)
      check after.hasResponse(3)
      check canary.load == 0

withServer(rt.toHandler,
           initVortexConfig(numThreads = 1, workerThreads = 1,
                            maxBlockingQueue = 1), rt.streamPredicate, srvQ):
  suite "HTTP/1.1 load shedding before the request body":
    test "a refused blocking task answers 503, closes, and parses nothing more":
      reset()
      let s = open(srvQ.port, head("/shed", "Content-Length: 99") & "z")
      defer: s.close()
      check waitFor(opened, 1)
      discard s.trySend(inner)
      go.store(1)
      let (raw, eof) = s.readToEof
      check eof
      check raw.startsWith("HTTP/1.1 503") and raw.count("HTTP/1.1 ") == 1
      check "\r\nConnection: close\r\n" in raw
      check waitFor(cutEnds, 1)
      check canary.load == 0

withServer(rt.toHandler,
           initVortexConfig(numThreads = 1, workerThreads = 2, bodyTimeout = 3),
           rt.streamPredicate, srvD):
  # Three seconds: the loop's clock is coarse, and one could be over at once.
  suite "HTTP/1.1 early response still being written":
    test "the body timeout no longer applies to it":
      reset()
      let s = open(srvD.port, head("/worker-big", "Content-Length: 99") & "z")
      defer: s.close()
      check waitFor(opened, 1)
      go.store(1)
      check waitFor(cutEnds, 1)
      sleep(5500)
      let (raw, eof) = s.readToEof
      check eof
      check raw.len - raw.find("\r\n\r\n") - 4 == bigLen

    test "a paused reader does not leave the loop polling":
      # The pause caps the selector wait at 2 ms; the answer ends it.
      reset()
      let p = open(srvD.port, "GET /count-passes HTTP/1.1\r\nHost: x\r\n\r\n")
      check p.readHttpResponse(5000).body == "counting"
      p.close()
      let s = open(srvD.port, head("/stall", "Content-Length: 8000000"))
      defer: s.close()
      check waitFor(opened, 1)
      discard s.trySend("p".repeat(1024 * 1024))
      check waitFor(fed, 256 * 1024)
      go.store(1)
      check waitFor(cutEnds, 1)
      sleep(300)
      let before = passes.load
      sleep(2000)
      check passes.load - before < 200       # polling would make about 1000

block:
  let hi = high(int)
  let unlimited = initVortexConfig(numThreads = 1, workerThreads = 2,
    maxBodySize = hi, maxHeaderSize = hi, maxWsMessageSize = hi,
    headerTimeout = hi, bodyTimeout = hi, keepAliveTimeout = hi,
    responseTimeout = hi, writeTimeout = hi, wsPingInterval = hi,
    wsPongTimeout = hi)
  withServer(rt.toHandler, unlimited, rt.streamPredicate, srvU):
    suite "limits and timeouts set to high(int)":
      test "a refused request, an early answer and a large one are served":
        let bad = open(srvU.port, "BAD\r\n\r\n" & "x".repeat(100))
        discard bad.trySend("more")
        check bad.readToEof.data.startsWith("HTTP/1.1 400")
        bad.close()
        check srvU.port.pong
        reset()
        let s = open(srvU.port, head("/worker-big", "Content-Length: 99") & "z")
        check waitFor(opened, 1)
        go.store(1)
        check s.readToEof.data.len > bigLen
        s.close()
        let u = open(srvU.port, head("/echo", "Content-Length: 5") & "he")
        discard u.trySend("llo")
        check u.readHttpResponse(5000).body == "hello"
        u.close()
        check srvU.port.pong

      test "HTTP/2 and WebSocket":
        var c = newH2TestConn(srvU.port)
        var f = ""
        f.addRequest(1, @[(":method", "GET"), (":scheme", "http"),
                          (":path", "/ping"), (":authority", "x")])
        c.sendAll(f)
        check c.readFrames(10_000, until = proc(fs: seq[Frame]): bool =
          fs.count(ftData) > 0).hasResponse(1)
        c.close()
        let ws = open(srvU.port, head("/ws", "Upgrade: websocket\r\n" &
          "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "GET"))
        check ws.recvAvailable(5000).startsWith("HTTP/1.1 101")
        ws.close()
        check srvU.port.pong

      test "a client sending flat out cannot hold the loop past the deadline":
        # No byte cap here, so only the read limit per loop pass gets the loop
        # back to its other connections and to the tick that enforces it.
        reset()
        go.store(1)
        let s = open(srvU.port, head("/worker", "Transfer-Encoding: chunked"))
        defer: s.close()
        check waitFor(cutEnds, 1)
        proc blast(fd: SocketHandle) {.thread.} =
          ## Several of these on one socket keep its receive queue from emptying.
          let flags = when defined(linux): cint(MSG_NOSIGNAL) else: cint(0)
          let blob = newString(1024 * 1024)
          let t0 = getMonoTime()
          while (getMonoTime() - t0).inSeconds < 30:
            if posix.send(fd, unsafeAddr blob[0], blob.len, flags) <= 0: break
        var senders: array[4, Thread[SocketHandle]]
        let t0 = getMonoTime()
        for t in senders.mitems: createThread(t, blast, s.getFd)
        sleep(500)
        check srvU.port.pong               # served meanwhile
        check (getMonoTime() - t0).inSeconds < 4
        joinThreads(senders)
        check (getMonoTime() - t0).inSeconds < 15
        check srvU.port.pong

when not defined(plainHttp):
  let (certFile, keyFile) = makeCertPair("vortex_early_tls_")
  withServer(rt.toHandler,
             initVortexConfig(numThreads = 1, workerThreads = 2,
                              certFile = certFile, keyFile = keyFile),
             rt.streamPredicate, srvT):
    suite "early responses over TLS and HTTP/3":
      test "TLS: a client that writes its whole body first gets the response":
        for (path, size) in [("/worker", 6), ("/worker-big", bigLen)]:
          reset()
          let ctx = newContext(verifyMode = CVerifyNone)
          let s = newSocket(buffered = false)
          ctx.wrapSocket(s)
          s.connect("127.0.0.1", srvT.port)
          s.setRecvTimeout(15_000)
          let upload = "u".repeat(4 * 1024 * 1024)
          s.send(head(path, "Content-Length: " & $(upload.len + 1)) & "z")
          check waitFor(opened, 1)
          go.store(1)
          check waitFor(cutEnds, 1)
          # No SafeDisconn: with it std/net retries a TLS write to a reset
          # connection forever.
          s.send(upload, flags = {})
          var raw = ""
          var buf = newString(65536)
          while true:
            let n = s.recv(addr buf[0], buf.len)
            if n <= 0: break
            raw.add buf[0 ..< n]
          check raw.len - raw.find("\r\n\r\n") - 4 == size
          check fed.load <= 1
          s.close()

      test "TLS: a sink that answers at the end, client still there or gone":
        proc tlsOpen(data: string): Socket =
          result = newSocket(buffered = false)
          newContext(verifyMode = CVerifyNone).wrapSocket(result)
          result.connect("127.0.0.1", srvT.port)
          result.setRecvTimeout(15_000)
          result.send(data)
        reset()
        go.store(1)
        let s = tlsOpen(head("/answer-at-end", "Content-Length: 99") & "z")
        var buf = newString(4096)
        let n = s.recv(addr buf[0], buf.len)
        check n > 0 and buf[0 ..< n].endsWith("denied")
        check waitFor(cutEnds, 1)
        s.close()
        reset()
        var gone: seq[Socket]
        for _ in 0 ..< 20:
          gone.add tlsOpen(head("/answer-at-end", "Content-Length: 99") & "z")
        check waitFor(opened, 20)
        let hold = tlsOpen("GET /hold-loop HTTP/1.1\r\nHost: x\r\n\r\n")
        check waitFor(go, 1)
        for g in gone:
          var l = TLinger(l_onoff: 1, l_linger: 0)
          discard setsockopt(g.getFd, SOL_SOCKET, SO_LINGER, addr l,
                             SockLen(sizeof(l)))
          discard posix.close(cint(g.getFd))    # no close_notify: just gone
        check waitFor(cutEnds, 20)
        check cutEnds.load == 20
        hold.close()
        let p = tlsOpen("GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
        check p.recv(addr buf[0], buf.len) > 0
        p.close()

      test "h3: curl gets an early answer to an upload still arriving":
        let bin = findH3Curl()
        if bin.len == 0: skip()
        else:
          let up = filesDir / "upload.bin"
          writeFile(up, "u".repeat(4 * 1024 * 1024))
          reset()
          go.store(1)
          let (output, rc) = execCmdEx(bin & " -sk --http3-only -m 20 " &
            "-w '|%{http_code}' --data-binary @" & up &
            " https://localhost:" & $srvT.port & "/worker")
          check rc == 0
          check output.strip == "denied|403"
          check waitFor(cutEnds, 1)
  block:
    let hi = high(int)
    withServer(rt.toHandler,
               initVortexConfig(numThreads = 1, workerThreads = 2,
                 maxBodySize = hi, maxHeaderSize = hi, maxWsMessageSize = hi,
                 headerTimeout = hi, bodyTimeout = hi, keepAliveTimeout = hi,
                 certFile = certFile, keyFile = keyFile),
               rt.streamPredicate, srvTU):
      suite "limits and timeouts set to high(int), over HTTP/3":
        test "h3: served":
          let bin = findH3Curl()
          if bin.len == 0: skip()
          else:
            let (output, rc) = execCmdEx(bin & " -sk --http3-only -m 20 " &
              "https://localhost:" & $srvTU.port & "/ping")
            check rc == 0 and output.strip == "pong"
  removeDir(certFile.parentDir)

removeDir(filesDir)
for i in 0 ..< appThreadsUsed: joinThread(appThreads[i])
echo "server shut down cleanly"
