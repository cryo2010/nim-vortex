## Which thread closes the server, and what outlives it. close() may run on a
## thread the application then ends; a loop detached by the hard timeout, or a
## worker whose loop died, goes on after close() has returned; and the calls the
## README allows from any thread (ws.send, res.send, ...) may be made at any
## moment, including after the server is gone. Nor does a server have to be
## closed at all. None of it may touch freed memory.
##
## Built with the system allocator (see the .nims), so memory freed too early is
## really gone. A mistake here is a crash at best and silence at worst; the
## sanitizer job (tests/run.sh with NIM_SANITIZE=1) and the ThreadSanitizer job
## in CI run this suite too, and there it is always a failure.

import std/[unittest, net, os, posix, atomics, httpcore, monotimes, strutils]
from std/times import inMilliseconds
from vortex/connection import Outbox, OutMsg, newOutbox, push, drain,
  closeOutbox, closeOutboxFds
import vortex/[settings, request, server]
import vortex/serverstate
import vortex/http2/frames
import ./helper
import ./h2client
import ./wsclient

type Node = ref object          ## a cycle, for the collector to trace
  next: Node
  name: string

var
  entered, finished: Atomic[int]
  gate: Atomic[bool]
  stopApp: Atomic[bool]
  sends: Atomic[int]
  appWs: WebSocket               ## plain handles, written before appReady is set
  appReq: Request
  appRes: Response
  wrongIp: Atomic[int]
  appReady: Atomic[int]

proc until(cond: proc(): bool, ms = 20_000): bool =
  let t0 = getMonoTime()
  while not cond():
    if (getMonoTime() - t0).inMilliseconds > ms: return false
    sleep(5)
  true

proc boom(): int {.nimcall, gcsafe.} =
  raise newException(ValueError, "pump failed")

proc makeHandler(name: string): RequestHandler =
  ## Its environment holds a cycle and is owned by the closure alone.
  let node = Node(name: name)
  node.next = node
  result = proc(req: Request, res: Response) {.closure, gcsafe.} =
    case req.path
    of "/gated":
      req.blocking:
        discard entered.fetchAdd(1)
        while not gate.load: sleep(2)
        res.send(Http200, "gated")
        res.send(Http200, "again")          # dropped, by a loop or without one
        discard finished.fetchAdd(1)
    of "/ip":
      # What a body reads besides its own snapshot of the request: the server's
      # trustedProxies, on every call.
      req.blocking:
        discard entered.fetchAdd(1)
        while not gate.load:
          if req.clientIp != "9.9.9.9" or req.scheme != "https" or
              req.host != "app.example" or not req.isSecure:
            discard wrongIp.fetchAdd(1)
        res.send(Http200, "ip")
        discard finished.fetchAdd(1)
    of "/boom":
      req.core.hooks.pumpHook = boom        # the loop dies on its next pass
      res.send(Http200, "bye")
    of "/ws":
      {.gcsafe.}: appWs = req.acceptWebSocket()
      discard appReady.fetchAdd(1)
    of "/kept":
      {.gcsafe.}:                            # used from the app's thread
        appReq = req
        appRes = res
      discard appReady.fetchAdd(1)
    else: res.send(Http200, node.next.name)

proc server(name: string, grace = 1, hard = 20): Vortex =
  entered.store(0)
  finished.store(0)
  gate.store(false)
  stopApp.store(false)
  sends.store(0)
  appReady.store(0)
  wrongIp.store(0)
  newVortex(makeHandler(name), initVortexConfig(
    numThreads = 1, workerThreads = 2, shutdownGrace = grace,
    trustedProxies = @["10.0.0.0/8", "192.168.0.0/16", "127.0.0.1"],
    shutdownHardTimeout = hard, securityHeaders = true)).start(0)

proc get(port: Port, path: string): Socket =
  result = connectTimeout(port, 20_000)
  result.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n" &
              "X-Forwarded-For: 9.9.9.9\r\nX-Forwarded-Proto: https\r\n" &
              "X-Forwarded-Host: app.example\r\n\r\n")

proc closeOn(p: pointer) {.thread.} =
  {.gcsafe.}: cast[Vortex](p).close()

proc closeElsewhere(srv: Vortex) =
  ## close() on a thread that ends right after.
  var t: Thread[pointer]
  createThread(t, closeOn, cast[pointer](srv))
  joinThread t

proc h2get(c: var H2TestConn, sid: uint32, path: string) =
  var f = ""
  f.addRequest(sid, {":method": "GET", ":scheme": "http",
                     ":authority": "x", ":path": path})
  c.sendRaw(f)

suite "close() on a thread of its own":
  test "the caller's objects survive the closing thread":
    # Dropping the handler there registered it with that thread's cycle
    # collector: gone with the thread, but the object still named its place in
    # it, so the next collection or decref here read freed memory.
    for collectFirst in [false, true]:
      for i in 0 ..< 3:
        let srv = server("n" & $i)
        let s = get(srv.port, "/")
        check s.readHttpResponse(20_000).body == "n" & $i
        s.close()
        if collectFirst: GC_fullCollect()
        closeElsewhere(srv)
        GC_fullCollect()
    GC_fullCollect()

  test "a start that failed leaves nothing behind either":
    let busy = server("busy")
    for i in 0 ..< 3:
      let h = makeHandler("never")
      expect CatchableError:
        discard newVortex(h, initVortexConfig(numThreads = 1,
                                              reusePort = false)).start(
          int(busy.port))
      GC_fullCollect()
    closeElsewhere(busy)
    GC_fullCollect()

suite "several threads, or the server's own, end one server":
  # Each took the server down, all of it: the threads were joined twice and what
  # one had freed was used by the other.
  proc closeWhen(p: pointer) {.thread.} =
    while not gate.load: discard
    {.gcsafe.}: cast[Vortex](p).close()
    discard finished.fetchAdd(1)

  proc serveIt(p: pointer) {.thread.} =
    {.gcsafe.}: cast[Vortex](p).waitFor()
    discard finished.fetchAdd(1)

  test "close() on four threads at once, with one in waitFor":
    for i in 0 ..< 25:
      let srv = server("many")
      let port = srv.port
      let s = get(port, "/")
      check s.readHttpResponse(20_000).body == "many"
      var ts: array[4, Thread[pointer]]
      var owner: Thread[pointer]
      createThread(owner, serveIt, cast[pointer](srv))
      for t in ts.mitems: createThread(t, closeWhen, cast[pointer](srv))
      gate.store(true)
      srv.close()
      # Down for whoever returns: a new server gets the port.
      expect OSError: connectTimeout(port, 1000).close()
      joinThreads ts
      joinThread owner
      check finished.load == 5
      s.close()
      srv.close()                              # and once more is nothing

  test "the second waits for the first, stuck worker or not":
    let srv = server("slow", grace = 1, hard = 2)
    let held = get(srv.port, "/gated")
    check until(proc(): bool = entered.load == 1)
    var t: Thread[pointer]
    createThread(t, serveIt, cast[pointer](srv))
    let t0 = getMonoTime()
    srv.close()
    check (getMonoTime() - t0).inMilliseconds in 1000 .. 15_000
    joinThread t
    gate.store(true)                           # the detached worker ends
    check until(proc(): bool = finished.load == 2)
    held.close()

  test "close() in a handler, a blocking: body and a hook does not wait":
    var hooked {.global.}: Atomic[int]
    var closing {.global.}: pointer
    proc onStop(worker: int) {.nimcall, gcsafe.} =
      {.gcsafe.}: cast[Vortex](closing).close()
      discard hooked.fetchAdd(1)
    proc onLoopEnd(loop: LoopHandle) {.nimcall, gcsafe.} =
      {.gcsafe.}: cast[Vortex](closing).waitFor()
      discard hooked.fetchAdd(1)
    proc h(req: Request, res: Response) {.gcsafe.} =
      if req.path == "/worker":
        req.blocking:
          {.gcsafe.}: cast[Vortex](closing).close()
          res.send(Http200, "closing")
      else:
        {.gcsafe.}: cast[Vortex](closing).close()
        res.send(Http200, "closing")
    for path in ["/loop", "/worker"]:
      hooked.store(0)
      let srv = newVortex(h, initVortexConfig(numThreads = 1, workerThreads = 2,
        shutdownGrace = 10, onWorkerStop = onStop, onLoopStop = onLoopEnd)).start(0)
      closing = cast[pointer](srv)
      let t0 = getMonoTime()
      let s = get(srv.port, path)
      check s.readHttpResponse(20_000).body == "closing"
      check s.recvUntilClose(20_000) == ""
      s.close()
      srv.waitFor()
      check (getMonoTime() - t0).inMilliseconds < 9000   # not shutdownHardTimeout
      check hooked.load == 3

  test "a signal handler closes what the thread below it is closing":
    var closing {.global.}: pointer
    var signals {.global.}: Atomic[int]
    proc onSignal(sig: cint) {.noconv.} =
      {.gcsafe.}: cast[Vortex](closing).close()
      discard signals.fetchAdd(1)
    let before = signal(SIGUSR1, onSignal)
    var below {.global.}: Pthread
    proc interrupt(n: int) {.thread.} =
      for i in 0 ..< n:
        sleep(300)
        discard pthread_kill(below, SIGUSR1)
    let srv = server("signal", grace = 2, hard = 2)
    closing = cast[pointer](srv)
    let held = get(srv.port, "/gated")         # so that closing takes a while
    check until(proc(): bool = entered.load == 1)
    below = pthread_self()
    var t: Thread[int]
    createThread(t, interrupt, 3)
    srv.close()
    joinThread t
    check until(proc(): bool = signals.load == 3)
    gate.store(true)
    check until(proc(): bool = finished.load == 1)
    held.close()
    signal(SIGUSR1, before)

when not defined(plainHttp):
  suite "TLS reloads while the server closes":
    var reloaded, rejected, reasons: Atomic[int]
    proc reload(p: pointer) {.thread.} =
      {.gcsafe.}:
        while not stopApp.load:
          if cast[Vortex](p).reloadTls(): discard reloaded.fetchAdd(1)
          else: discard rejected.fetchAdd(1)
    proc readReason(p: pointer) {.thread.} =
      {.gcsafe.}:
        while not stopApp.load:
          if cast[Vortex](p).lastTlsReloadError.len > 0:
            discard reasons.fetchAdd(1)

    test "neither uses what close() has freed":
      let (certFile, keyFile) = makeCertPair("vortex_shutdown_tls_")
      for i in 0 ..< 25:
        stopApp.store(false)
        for n in [addr reloaded, addr rejected, addr reasons]: n[].store(0)
        let srv = newVortex(makeHandler("tls"), initVortexConfig(numThreads = 1,
          shutdownGrace = 1, certFile = certFile, keyFile = keyFile)).start(0)
        var ts: array[3, Thread[pointer]]
        for t in 0 .. 1: createThread(ts[t], reload, cast[pointer](srv))
        createThread(ts[2], readReason, cast[pointer](srv))
        check until(proc(): bool = reloaded.load > 0)
        srv.close()
        let n = reloaded.load
        check until(proc(): bool = rejected.load > 10 and reasons.load > 10)
        stopApp.store(true)
        joinThreads ts
        check reloaded.load == n
        check not srv.reloadTls()
        check srv.lastTlsReloadError == "the server is closed"
      removeDir(certFile.parentDir)

    test "a signal handler closes the server at any step of a reload":
      # Neither may wait for the reload, which goes on only when the handler is done.
      var closing {.global.}: pointer
      var step {.global.}, at {.global.}: Atomic[int]
      proc onSignal(sig: cint) {.noconv.} =
        {.gcsafe.}: cast[Vortex](closing).close()
      proc interrupted(p: pointer) {.thread.} =
        {.gcsafe.}:
          discard cast[Vortex](p).reloadTls()
          doAssert not holdsTls()
        discard finished.fetchAdd(1)
      let before = signal(SIGUSR1, onSignal)
      let (certFile, keyFile) = makeCertPair("vortex_shutdown_tls_")
      serverstate.tlsStep = proc () {.nimcall, gcsafe.} =
        if step.fetchAdd(1) == at.load: discard posix.`raise`(SIGUSR1)
      for closed in [false, true]:               # it enters, or finds it closed
        for n in 0 .. 1:
          checkpoint "closed: " & $closed & ", step " & $n
          finished.store(0)
          at.store(high(int))
          let srv = newVortex(makeHandler("tls"), initVortexConfig(numThreads = 1,
            shutdownGrace = 1, certFile = certFile, keyFile = keyFile)).start(0)
          closing = cast[pointer](srv)
          if closed: srv.close()
          step.store(0)
          at.store(n)
          var t: Thread[pointer]
          createThread(t, interrupted, closing)
          let ended = until(proc(): bool = finished.load == 1, ms = 5000)
          check ended
          if not ended: quit("a close() in a signal handler waits for ever", 1)
          joinThread t
          check step.load == 2
          check srv.isDraining
          srv.close()
          check srv.lastTlsReloadError == "the server is closed"
      at.store(high(int))
      signal(SIGUSR1, before)
      removeDir(certFile.parentDir)

    test "a server that gave up on a worker takes no reload either":
      let (certFile, keyFile) = makeCertPair("vortex_shutdown_tls_")
      gate.store(false)
      finished.store(0)
      let srv = newVortex(makeHandler("tls"), initVortexConfig(numThreads = 1,
        workerThreads = 1, shutdownGrace = 1, shutdownHardTimeout = 1,
        certFile = certFile, keyFile = keyFile,
        onWorkerStop = proc (worker: int) {.nimcall, gcsafe.} =
          while not gate.load: sleep(2)
          discard finished.fetchAdd(1))).start(0)
      check srv.reloadTls()
      srv.close()
      check finished.load == 0
      check not srv.reloadTls()
      check srv.lastTlsReloadError == "the server is closed"
      gate.store(true)
      check until(proc(): bool = finished.load == 1)
      removeDir(certFile.parentDir)

suite "a loop or worker that outlives close()":
  test "a detached loop goes on serving what it holds":
    var srv = server("detached", grace = 60, hard = 1)
    var c = newH2TestConn(srv.port)
    c.h2get(1, "/gated")
    check until(proc(): bool = entered.load == 1)
    srv.close()                              # gives up on the loop after 1 s
    srv = nil                                # and the application drops it all
    GC_fullCollect()
    # Read once stream 1 is done, so the detached loop calls the handler for it.
    c.h2get(3, "/")
    c.waitArrived()
    gate.store(true)
    check c.streamData(1, proc(acc: string): bool = acc == "gated") == "gated"
    check c.streamData(3, proc(acc: string): bool = acc == "detached") ==
      "detached"
    check until(proc(): bool = finished.load == 1)
    c.close()
    sleep(500)                               # let it run to its end

  test "a worker answers after its loop died":
    let srv = server("abort")
    let held = get(srv.port, "/gated")
    check until(proc(): bool = entered.load == 1)
    let b = get(srv.port, "/boom")
    check held.recvUntilClose(20_000) == ""  # the dying loop closes them all
    sleep(300)                               # and is gone
    gate.store(true)
    check until(proc(): bool = finished.load == 1)
    srv.close()
    held.close()
    b.close()

  test "a worker goes on telling the client from the proxy after its loop died":
    let srv = server("ip")
    let held = get(srv.port, "/ip")
    check until(proc(): bool = entered.load == 1)
    let b = get(srv.port, "/boom")
    check held.recvUntilClose(20_000) == ""
    sleep(500)                               # reading all along
    gate.store(true)
    check until(proc(): bool = finished.load == 1)
    check wrongIp.load == 0
    srv.close()
    held.close()
    b.close()

suite "a server that is never closed":
  # Its loops go on; what they use must not go with the application's reference.
  # The no-argument requestShutdown still reaches them.
  proc serves(port: Port, name: string) =
    for i in 0 ..< 3:
      let s = get(port, "/")
      check s.readHttpResponse(20_000).body == name
      s.close()

  proc gone(port: Port): bool =
    ## Its listeners refuse once the loops have ended.
    until(proc(): bool =
      try:
        connectTimeout(port, 1000).close()
        false
      except OSError, TimeoutError: true)

  test "one that is dropped goes on serving":
    var srv = server("dropped")
    let port = srv.port
    srv = nil
    GC_fullCollect()
    serves(port, "dropped")
    requestShutdown()
    check gone(port)

  test "so does one its own handler refers to":
    # A cycle, which the collector takes apart before it runs destructors.
    proc cyclic(): Port =
      var srv: Vortex
      let name = "cy" & "clic"
      srv = newVortex(proc(req: Request, res: Response) {.closure, gcsafe.} =
        res.send(Http200, (if srv != nil: name else: "torn")),
        initVortexConfig(numThreads = 1, shutdownGrace = 1)).start(0)
      srv.port
    let port = cyclic()
    GC_fullCollect()
    GC_fullCollect()
    serves(port, "cyclic")
    requestShutdown()
    check gone(port)

  test "and one that is started again":
    let srv = server("twice")
    let first = srv.port
    srv.start(0)
    serves(first, "twice")
    serves(srv.port, "twice")
    requestShutdown()
    check gone(first)
    srv.close()

suite "handles used from the application's own thread":
  proc app(id: int) {.thread.} =   # not Thread[void]: joinThread copies one that small
    {.gcsafe.}:
      let ws = appWs
      let res = appRes
      let req = appReq
      while not stopApp.load:
        # No snapshot here: empty answers, but out of the server's config.
        if req.clientIp != "" or req.scheme != "http" or req.host != "" or
            req.isSecure:
          discard wrongIp.fetchAdd(1)
        req.blocking: discard entered.fetchAdd(1)      # refused off the loop
        ws.send("tick")
        ws.ping()
        discard res.write("dropped off the loop")
        res.send(Http200, "answer")
        discard sends.fetchAdd(1)
      ws.close()
      res.send(Http200, "late")

  test "during the shutdown and after close() has returned":
    for i in 0 ..< 3:
      let srv = server("app")
      let kept = get(srv.port, "/kept")
      let (s, _) = openWs(srv.port, "/ws", timeoutMs = 20_000)
      check until(proc(): bool = appReady.load == 2)
      var t: Thread[int]
      createThread(t, app, 0)
      check kept.readHttpResponse(20_000).body == "answer"
      check s.recvFrame().payload == "tick"
      srv.close()
      let n = sends.load
      check until(proc(): bool = sends.load > n + 1000)
      stopApp.store(true)
      joinThread t
      appWs.send("from the main thread")
      check not appWs.isAlive
      check wrongIp.load == 0
      check entered.load == 0
      kept.close()
      s.close()

  test "a late send does not write into someone else's descriptor":
    # The loop's wakeup descriptor is closed with the server and its number is
    # handed out again.
    let srv = server("late")
    let (s, _) = openWs(srv.port, "/ws", timeoutMs = 20_000)
    check until(proc(): bool = appReady.load == 1)
    srv.close()
    s.close()
    var p: array[2, cint]
    check pipe(p) == 0
    var dups: array[64, cint]                # take every number just freed
    for d in dups.mitems: d = dup(p[1])
    appWs.send("late")
    appWs.close()
    var r = TPollfd(fd: p[0], events: POLLIN)
    check poll(addr r, 1, 0) == 0
    for d in dups: discard close(d)
    discard close(p[0])
    discard close(p[1])

  type Pusher = tuple[ob: ptr Outbox, stop: ptr Atomic[bool]]
  proc pusher(a: Pusher) {.thread.} =
    while not a.stop[].load: push(a.ob, OutMsg())

  test "nor does one caught between queueing its message and the wakeup":
    # The descriptor may only be closed once no push is still to write to it.
    # Every drain makes the next push write, so some are always about to. Without
    # the wait a few in a hundred rounds go wrong, hence the many rounds.
    var stray = 0
    for i in 0 ..< 2000:
      let ob = newOutbox()
      var stop: Atomic[bool]
      var ts: array[4, Thread[Pusher]]
      for t in ts.mitems: createThread(t, pusher, (ob, addr stop))
      var got: seq[OutMsg]
      for j in 0 ..< 50:
        got.setLen(0)
        ob.drain(got)
      closeOutbox ob
      closeOutboxFds ob
      var p: array[2, cint]
      check pipe(p) == 0
      var dups: array[4, cint]
      for d in dups.mitems: d = dup(p[1])
      stop.store(true)
      joinThreads ts
      var r = TPollfd(fd: p[0], events: POLLIN)
      if poll(addr r, 1, 0) != 0: inc stray
      for d in dups: discard close(d)
      discard close(p[0])
      discard close(p[1])
    check stray == 0

echo "shutdown threads ok"
