## `blocking:` work beside other streams of the same HTTP/2 connection (#430).
## Workers read a copy of their request, so the connection goes on being read: a
## health check is answered while an upload is being processed. What stays is a
## bound per connection, on the tasks (maxConcurrentStreams) and on the body bytes
## they hold; at it, input pauses until one is done, and nobody is cut off for it.
##
## The awaited form is in adapter_bodystream.nim. `nimble testrace` runs this one.

import std/[unittest, net, httpcore, strutils, atomics, os]
when not defined(plainHttp): import std/openssl
import vortex/[settings, request, server]
import vortex/connection as conns
import vortex/http2/frames
import ./helper
import ./h2client
import ./drainhelper

var
  entered: Atomic[int]             ## gated bodies that started
  finished: Atomic[int]            ## and that ended
  gate: Atomic[bool]               ## lets them

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/gated":
    req.blocking:
      let before = req.body
      discard entered.fetchAdd(1)
      while not gate.load: sleep(2)
      # Read again: whatever happened on the connection, this is still the request.
      let same = req.body == before and req.header("x-id").len > 0
      discard finished.fetchAdd(1)
      res.send(Http200, $before.len & "," & $same)
  of "/sum":
    req.blocking:
      var n = 0
      for ch in req.body: n += ord(ch)
      discard finished.fetchAdd(1)
      res.send(Http200, req.header("x-id") & ":" & $n)
  of "/size": res.send(Http200, $req.body.len)
  else: res.send(Http200, "healthy")

proc reset() =
  entered.store(0); finished.store(0); gate.store(false)

proc openLater(ms: int) {.thread.} =
  ## Opens the gate some time after a body reached it. With an argument, as
  ## joinThread copies a Thread[void], which races its last writes under TSan.
  while entered.load == 0: sleep(5)
  sleep(ms)
  gate.store(true)

proc request(path: string, body = ""): seq[(string, string)] =
  @[(":method", if body.len > 0: "POST" else: "GET"), (":scheme", "http"),
    (":path", path), (":authority", "x"), ("x-id", "7")]

proc addFull(f: var string, sid: uint32, path: string, body = "") =
  f.addRequest(sid, request(path, body), endStream = body.len == 0)
  var off = 0
  while off < body.len:
    let n = min(16_384, body.len - off)
    f.addData(sid, body[off ..< off + n], endStream = off + n == body.len)
    off += n

proc ask(c: var H2TestConn, sid: uint32, path: string, body = "") =
  var f = ""
  f.addFull(sid, path, body)
  c.sendAll(f)

proc bodyOf(fr: seq[Frame], sid: uint32): string =
  for x in fr:
    if x.typ == uint8(ftData) and x.streamId == sid: result.add x.payload

proc answer(c: var H2TestConn, sid: uint32, ms = 10_000): string =
  c.readFrames(ms, until = proc(fr: seq[Frame]): bool =
    fr.bodyOf(sid).len > 0).bodyOf(sid)

suite "HTTP/2: other streams go on beside blocking work (#430)":
  test "a health check and an upload are answered while a body runs":
    reset()
    withServer(handler, initVortexConfig(numThreads = 1, workerThreads = 1), srv):
      var c = newH2TestConn(srv.port)
      c.ask(1, "/gated", "abc")
      check until(proc(): bool = entered.load == 1)
      c.ask(3, "/healthz")
      check c.answer(3) == "healthy"
      c.ask(5, "/size", repeat('u', 200_000))
      check c.answer(5) == "200000"
      check finished.load == 0           # all that under the running body
      gate.store(true)
      check c.answer(1) == "3,true"
      c.close()

  test "a stream reset under its worker costs the others nothing":
    reset()
    withServer(handler, initVortexConfig(numThreads = 1, workerThreads = 1), srv):
      var c = newH2TestConn(srv.port)
      c.ask(1, "/gated", "abc")
      check until(proc(): bool = entered.load == 1)
      c.sendRst(1)
      c.ask(3, "/healthz")
      check c.answer(3) == "healthy"
      gate.store(true)
      c.ask(5, "/sum", "\1\2")
      check c.answer(5) == "7:3"
      check finished.load == 2
      c.close()

  test "no more tasks than maxConcurrentStreams, however many streams are reset":
    reset()
    withServer(handler, initVortexConfig(numThreads = 1, workerThreads = 4,
                                         maxConcurrentStreams = 2), srv):
      var c = newH2TestConn(srv.port)
      for sid in [1'u32, 3]:
        c.ask(sid, "/gated")
      check until(proc(): bool = entered.load == 2)
      for sid in [1'u32, 3]: c.sendRst(sid)
      c.ask(5, "/gated")
      c.ask(7, "/healthz")
      check c.answer(7, 1000) == ""      # not read yet
      check entered.load == 2
      gate.store(true)
      check c.answer(7) == "healthy"
      check until(proc(): bool = finished.load == 3)
      c.close()

  const mib = 1024 * 1024
  proc big(bodyTimeout = 30): VortexConfig =
    ## A 4 MiB upload is all the workers may hold for one connection.
    initVortexConfig(numThreads = 1, workerThreads = 4, maxBodySize = 4 * mib,
                     h2ConnWindow = 4 * mib, h2StreamWindow = 4 * mib,
                     bodyTimeout = bodyTimeout)

  test "at the bound on held bodies input waits, and the client is not cut off":
    reset()
    withServer(handler, big(), srv):
      var c = newH2TestConn(srv.port)
      c.ask(1, "/gated", repeat('a', 4 * mib))
      check until(proc(): bool = entered.load == 1)
      # More than the server reads ahead (1 MiB): the rest stays in the kernel.
      var f = ""
      f.addFull(3, "/size", repeat('b', 3 * mib))
      f.addFull(5, "/healthz")
      var opener: Thread[int]
      createThread(opener, openLater, 1500)
      check c.rawSend(f, 15.0)           # blocks until the gate opens
      joinThread(opener)
      let fr = c.readFrames(15_000, until = proc(fr: seq[Frame]): bool =
        fr.bodyOf(5).len > 0 and fr.bodyOf(3).len > 0 and fr.bodyOf(1).len > 0)
      check fr.bodyOf(1) == $(4 * mib) & ",true"
      check fr.bodyOf(3) == $(3 * mib)
      check fr.bodyOf(5) == "healthy"
      check fr.count(ftGoaway) == 0
      c.close()

  test "work the pool refuses does not count against the bound":
    reset()
    var conf = big()
    conf.workerThreads = 1
    conf.maxBlockingQueue = 1
    withServer(handler, conf, srv):
      var c = newH2TestConn(srv.port)
      c.ask(1, "/gated")
      check until(proc(): bool = entered.load == 1)
      c.ask(3, "/gated")                 # fills the queue
      for sid in [5'u32, 7, 9]:
        c.ask(sid, "/gated", repeat('r', 2 * mib))
        check "503" in c.answer(sid)
      c.ask(11, "/healthz")
      check c.answer(11) == "healthy"
      gate.store(true)
      check c.answer(3) == "0,true"
      c.close()

  test "bodyTimeout does not run while input waits":
    reset()
    withServer(handler, big(bodyTimeout = 3), srv):
      var c = newH2TestConn(srv.port)
      var f = ""
      f.addRequest(1, request("/size", "x"), endStream = false)   # body to come
      f.addFull(3, "/gated", repeat('a', 4 * mib))
      c.sendAll(f)
      check until(proc(): bool = entered.load == 1)
      f = ""
      f.addData(1, "late", endStream = true)
      c.sendAll(f)
      let early = c.readFrames(7000, until = proc(fr: seq[Frame]): bool =
        fr.count(ftGoaway) > 0 or fr.bodyOf(1).len > 0)
      check early.count(ftGoaway) == 0 and early.bodyOf(1) == ""
      gate.store(true)
      check c.answer(1) == "4"
      c.close()

  test "a drain tells the client at once, not once its worker is done":
    reset()
    let srv = newVortex(RequestHandler(handler), initVortexConfig(
      numThreads = 1, workerThreads = 1, shutdownGrace = 20)).start(0)
    var c = newH2TestConn(srv.port)
    c.ask(1, "/gated")
    check until(proc(): bool = entered.load == 1)
    var k: Closer
    k.beginClose(srv)
    let notice = c.readFrames(5000, until = proc(fr: seq[Frame]): bool =
      fr.count(ftGoaway) > 0)
    check notice.goaways == @[(lastId: 0x7fffffff, err: 0)]
    check finished.load == 0
    gate.store(true)
    let rest = c.readFrames(10_000)
    check rest.bodyOf(1) == "0,true"
    check rest.goaways == @[(lastId: 1, err: 0)]
    check k.finishClose() < 15_000
    c.close()

  when not defined(plainHttp):
    test "at the bound over TLS, what OpenSSL holds decrypted is read too":
      let (certFile, keyFile) = makeCertPair("vortex_h2_held_")
      var conf = big()
      conf.certFile = certFile
      conf.keyFile = keyFile
      withServer(handler, conf, srv):
        for extra in [0, 100, 9000]:       # where the last record ends
          reset()
          let s = connectTimeout(srv.port, 15_000)
          let ctx = newContext(verifyMode = CVerifyNone)
          check ctx.context.SSL_CTX_set_alpn_protos("\x02h2", 3) == 0
          ctx.wrapConnectedSocket(s, handshakeAsClient, "localhost")
          var f = connectionPreface
          f.addSettingsFrame()
          f.addFull(1, "/gated", repeat('a', 4 * mib))
          s.send(f)
          check until(proc(): bool = entered.load == 1)
          var opener: Thread[int]
          createThread(opener, openLater, 1500)
          f = ""
          f.addFull(3, "/size", repeat('b', mib + extra))
          f.addFull(5, "/healthz")
          # A short record first: the later ones then do not line up with the
          # server's buffer, and the last is left half read, with no readable
          # event to come for the rest of it.
          s.send(f[0 ..< 100])
          s.send(f[100 .. ^1])
          var got = ""
          try:
            while "healthy" notin got or $(mib + extra) notin got or
                ($(4 * mib) & ",true") notin got:
              let part = s.recv(1, 10_000)
              if part.len == 0: break
              got.add part
          except CatchableError: discard
          joinThread(opener)
          check ($(4 * mib) & ",true") in got
          check $(mib + extra) in got
          check "healthy" in got
          s.close()
      removeDir(certFile.parentDir)

const
  clients = 4
  rounds = 12
var good: Atomic[int]

proc mixedClient(port: Port) {.thread.} =
  ## Every round on one connection: workers reading their bodies while the loop
  ## takes further streams, uploads and resets on it.
  {.cast(gcsafe).}:
    var c = newH2TestConn(port)
    var sid = 1'u32
    for r in 0 ..< rounds:
      var f = ""
      for i in 0'u32 ..< 4: f.addFull(sid + 2 * i, "/sum", repeat(char(1), 5000))
      c.sendAll(f)
      c.sendRst(sid + 2)               # its worker may be running, queued or done
      f = ""
      f.addFull(sid + 8, "/healthz")
      f.addFull(sid + 10, "/size", repeat('s', 40_000))
      c.sendAll(f)
      let first = sid
      let fr = c.readFrames(10_000, until = proc(fr: seq[Frame]): bool =
        for i in [0'u32, 4, 6, 8, 10]:
          if fr.bodyOf(first + i).len == 0: return false
        true)
      if fr.bodyOf(sid) == "7:5000" and fr.bodyOf(sid + 4) == "7:5000" and
          fr.bodyOf(sid + 6) == "7:5000" and fr.bodyOf(sid + 8) == "healthy" and
          fr.bodyOf(sid + 10) == "40000":
        discard good.fetchAdd(1)
      sid += 12
    c.close()

suite "what blocking work holds for a client (#430)":
  test "a task without a body lets go of its own entry only":
    var held = conns.HeldWork(maxTasks: 8, maxBytes: 100)
    held.hold(1, 0)
    held.hold(1, 100)
    held.drop 1
    check held.bytes == 100 and held.full(1)
    held.drop 1
    check held.bytes == 0 and held.bodies.len == 0

suite "HTTP/2: workers and input on one connection at once (#430)":
  test "bodies, resets and uploads interleave without a race":
    reset()
    withServer(handler, initVortexConfig(numThreads = 2, workerThreads = 4), srv):
      var threads: array[clients, Thread[Port]]
      for t in threads.mitems: createThread(t, mixedClient, srv.port)
      joinThreads(threads)
      check good.load == clients * rounds

echo "http2 blocking input ok"
