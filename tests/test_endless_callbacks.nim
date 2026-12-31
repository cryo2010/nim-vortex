## Handlers that never end by mistake: a body sink that registers itself again in each
## empty last call, an onDrain that does so before there is a head, a loop that reads
## the end of the body again and again. They cost their own request, and not the other
## connections of the event loop, nor its shutdown. Built for asyncdispatch, and with
## -d:vortexChronos for chronos.

import std/[unittest, net, os, osproc, strutils, httpcore, atomics, monotimes, times]
import vortex/[settings, server, routing]
when defined(vortexChronos):
  import vortex/chronos
  template detach(f: untyped) = asyncSpawn cast[Future[void].Raising([])](f)
  template pause(ms: int): untyped = sleepAsync(chronos.milliseconds(ms))
else:
  import vortex/asyncdispatch
  template detach(f: untyped) = asyncCheck f
  template pause(ms: int): untyped = sleepAsync(ms)
import ./helper
import ./wsclient
from std/posix import nil

var calls, bombs: Atomic[int]

type Bomb = object
  armed: bool

proc `=destroy`(b: Bomb) =
  if b.armed:
    bombs.atomicInc
    {.cast(raises: []).}: raise newException(AssertionDefect, "from a destructor")

proc again(req: Request, sinks: int) {.gcsafe.} =
  for _ in 1 .. sinks:
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      calls.atomicInc
      if last: req.again(sinks)

proc hSink(req: Request, res: Response) {.gcsafe.} = req.again(1)
proc hSinks(req: Request, res: Response) {.gcsafe.} = req.again(2)

proc hAnswered(req: Request, res: Response) {.gcsafe.} =
  ## Its own request is over, which ends it.
  res.send(Http200, "answered")
  req.again(1)

proc hDrain(req: Request, res: Response) {.gcsafe.} =
  proc drained(res: Response) {.gcsafe.} =
    calls.atomicInc
    res.onDrain(drained)
  res.onDrain(drained)

proc hRead(req: Request, res: Response) {.async.} =
  while true:
    discard await req.read()
    calls.atomicInc

proc hReceive(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  ws.installWsReader()
  while true:
    discard await ws.receive()
    calls.atomicInc

proc hMem(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $getOccupiedMem())

proc hBomb(req: Request, res: Response) {.gcsafe.} =
  ## Each sink registers the next, and freeing one raises.
  var left = 30
  proc next() {.gcsafe.} =
    let bomb = (ref Bomb)(armed: left < 5)          # freed by the loop
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      doAssert bomb != nil
      dec left
      if left > 0: next()
      else: res.send(Http200, "survived")
  next()

proc hLater(req: Request, res: Response) {.gcsafe.} =
  ## Answered by a task that the server knows nothing of. In ten steps, as a single
  ## timer would be due right after a stall of the loop.
  let ms = if req.path == "/later/6s": 600 else: 300
  proc later() {.async.} =
    try:
      for _ in 1 .. 10: await pause(ms)
      res.send(Http200, "later")
    except CatchableError: doAssert false
  detach later()

proc hStall(req: Request, res: Response) {.gcsafe.} =
  sleep 4000
  res.send(Http200, "stalled")

proc hForgets(req: Request, res: Response) {.gcsafe.} = discard

proc hDrains(req: Request, res: Response) {.gcsafe.} =
  ## The first of hCount with onDrain.
  var left = 50
  proc drained(res: Response) {.gcsafe.} =
    dec left
    if left > 0: res.onDrain(drained)
    else: res.send(Http200, "all")
  res.onDrain(drained)

proc hCount(req: Request, res: Response) {.gcsafe.} =
  ## A chain that ends gets every call, however long it is.
  var left = 50
  proc next() {.gcsafe.} =
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      doAssert last and (left == 50 or not req.bodyComplete)
      dec left
      if left > 0: next()
      else: res.send(Http200, "all")
  next()

var rt = newRouter()
rt.post("/sink", hSink)
rt.post("/sinks", hSinks)
rt.post("/answered", hAnswered)
rt.post("/drain", hDrain)
rt.post("/read", hRead, streaming = true)
rt.post("/count", hCount)
rt.post("/drains", hDrains)
rt.post("/bomb", hBomb)
rt.post("/forgets", hForgets)
rt.post("/later/3s", hLater)
rt.post("/later/6s", hLater)
rt.post("/stall", hStall)
rt.get("/mem", hMem)
rt.ws("/receive", hReceive)

# The hard limit is far from the time that an orderly end takes: at most 6 s, for a
# coroutine that never ends (asyncDrained).
var cfg = initVortexConfig(numThreads = 1, shutdownGrace = 1, shutdownHardTimeout = 20,
                           writeTimeout = 2)
var protocols = @[("HTTP/1.1", requireCurl() & " --http1.1", "http"),
                  ("HTTP/2", requireCurl() & " --http2-prior-knowledge", "http")]
when not defined(plainHttp):
  let (cert, key) = makeCertPair("vortex_endless_")
  let h3 = findH3Curl()
  if h3.len > 0: protocols.add ("HTTP/3", h3 & " --http3-only", "https")

for (name, curl, scheme) in protocols:
  when not defined(plainHttp):
    cfg.certFile = if scheme == "https": cert else: ""
    cfg.keyFile = if scheme == "https": key else: ""
  suite "a callback that goes on for ever, " & name & " (#580)":
    setup:
      let srv = newVortex(rt.toHandler, cfg, rt.streamPredicate).start(0)
      proc command(path, args: string): string =
        curl & " -sk " & args & " " & scheme & "://127.0.0.1:" & $srv.port & path
      proc other(path: string, args = ""): string =
        ## On a connection of its own.
        execCmdEx(command(path, "-m 5 " & args)).output.strip
      proc moving(): bool =
        let before = calls.load
        waitUntil(calls.load > before + 200, 5000)
    teardown:
      srv.close()

    for path in ["/sink", "/sinks", "/drain", "/read"]:
      test path & ": others are answered, and no memory is lost":
        let client = startProcess("/bin/sh", args = ["-c", "exec " &
          command(path, "-m 3 -d hello")], options = {})
        defer: client.close()
        check moving()
        let before = other("/mem").parseInt
        sleep 800
        check moving()
        let after = other("/mem").parseInt
        checkpoint $before & " bytes, then " & $after
        check after < before + 200_000
        check client.waitForExit(10_000) == 28        # curl had no answer
        if path != "/read":                           # nobody can end that loop
          check waitUntil((let n = calls.load; sleep 100; calls.load == n), 8000)
        check other("/count", "-d hello") == "all"

      test path & ": the server shuts down":
        let client = startProcess("/bin/sh", args = ["-c", "exec " &
          command(path, "-m 30 -d hello")], options = {})
        defer: client.close()
        check moving()
        let t0 = getMonoTime()
        srv.close()
        check (getMonoTime() - t0).inSeconds < 10
        check client.waitForExit(10_000) != 0

    test "it ends with its request":
      check other("/answered", "-d hello") == "answered"
      check waitUntil((let n = calls.load; sleep 100; calls.load == n), 8000)
      check other("/count", "-d hello") == "all"

    test "a sink whose destructor raises takes nothing along":
      bombs.store 0
      check other("/bomb", "-d hello") == "survived"
      check waitUntil(bombs.load > 0, 5000)
      check other("/count", "-d hello") == "all"

suite "HTTP/1.1 clients that close their side (#574)":
  proc ask(port: Port, path: string): Socket =
    result = connectTimeout(port, 10_000)
    result.send("POST " & path & " HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
  proc halfClose(s: Socket) =
    discard posix.shutdown(posix.SocketHandle(s.getFd), posix.SHUT_WR)
  setup:
    cfg.certFile = ""
    cfg.keyFile = ""

  test "a chain of callbacks goes on to its answer":
    let srv = newVortex(rt.toHandler, cfg, rt.streamPredicate).start(0)
    for path in ["/count", "/drains"]:
      checkpoint path
      let s = srv.port.ask(path)
      s.halfClose()
      check s.readHttpResponse(10_000).body == "all"
      s.close()
    srv.close()

  test "one without end is ended, after writeTimeout":
    let srv = newVortex(rt.toHandler, cfg, rt.streamPredicate).start(0)
    for path in ["/sink", "/drain", "/forgets"]:
      checkpoint path
      let waits = srv.port.ask(path)
      let s = srv.port.ask(path)
      s.halfClose()
      let t0 = getMonoTime()
      check "503" in s.recvAvailable(10_000)
      check (getMonoTime() - t0).inMilliseconds in 1500 .. 6000
      check waits.recvAvailable(200) == ""               # it has not closed
      s.close()
      waits.close()
    srv.close()

  test "a longer responseTimeout counts until there is an answer (#582)":
    var patient = cfg
    patient.writeTimeout = 2
    patient.responseTimeout = 20
    let srv = newVortex(rt.toHandler, patient, rt.streamPredicate).start(0)
    let s = srv.port.ask("/later/6s")
    s.halfClose()
    check s.readHttpResponse(10_000).body == "later"
    s.close()
    srv.close()

  test "a stall of the loop is not the client's (#582)":
    let srv = newVortex(rt.toHandler, cfg, rt.streamPredicate).start(0)
    let s = srv.port.ask("/later/3s")
    s.halfClose()
    sleep 1200
    let other = srv.port.ask("/stall")
    check s.readHttpResponse(15_000).body == "later"
    s.close()
    other.close()
    srv.close()

  test "its calls are few, and stop at once with a reset":
    var patient = cfg
    patient.writeTimeout = 60
    let srv = newVortex(rt.toHandler, patient, rt.streamPredicate).start(0)
    for path in ["/sink", "/drain"]:
      checkpoint path
      let s = srv.port.ask(path)
      s.halfClose()
      sleep 300
      let before = calls.load
      sleep 1000
      check calls.load - before in 5 .. 110
      var linger = posix.TLinger(l_onoff: 1, l_linger: 0)
      discard posix.setsockopt(posix.SocketHandle(s.getFd), posix.SOL_SOCKET,
        posix.SO_LINGER, addr linger, posix.SockLen(sizeof(linger)))
      s.close()
      sleep 300
      let after = calls.load
      sleep 300
      check calls.load == after
    srv.close()

suite "a loop that receives from a closed WebSocket (#580)":
  test "others are answered, and the server shuts down":
    cfg.certFile = ""
    cfg.keyFile = ""
    let srv = newVortex(rt.toHandler, cfg).start(0)
    let ws = openWs(srv.port, "/receive").sock
    ws.sendFrame(0x8, "\x03\xe8")
    let before = calls.load
    check waitUntil(calls.load > before + 200, 5000)
    ws.close()
    let (body, _) = execCmdEx(requireCurl() & " -s -m 5 http://127.0.0.1:" &
                              $srv.port & "/mem")
    check body.len > 0
    let t0 = getMonoTime()
    srv.close()
    check (getMonoTime() - t0).inSeconds < 10

when not defined(plainHttp): removeDir(cert.parentDir)
echo "endless callbacks ok"
