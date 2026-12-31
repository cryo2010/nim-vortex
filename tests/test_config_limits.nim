## Numeric settings at their ends (#553). THREAT_MODEL.md promises that
## high(int) for a limit or timeout means unlimited: the server starts, serves over
## every protocol and stops, for each setting by itself, whatever is added to it or
## however few bits it gets on the wire. A negative value is refused at start.
## The settings are taken from VortexConfig, so a new one is covered as it comes.

import std/[unittest, net, os, httpcore, monotimes, strutils]
from std/times import inMilliseconds
import vortex/[settings, request, server]
import ./helper
import ./h2client
import ./wsclient

const counts = ["numThreads", "workerThreads", "initialBufferSize"]
  ## How many, or how much memory, to have from the start: not limits.

let (certFile, keyFile) = when defined(plainHttp): ("", "")
                          else: makeCertPair("vortex_config_limits_")
let h3 = when defined(plainHttp): "" else: findH3Curl()

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/ws":
    let ws = req.acceptWebSocket()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.send(data)
  of "/stall":                     # the loop misses some ticks, see creditStall
    sleep(3500)
    res.send(Http200, "stalled")
  of "/stall8":
    sleep(8000)
    res.send(Http200, "stalled")
  else: res.send(Http200, "got " & $req.body.len)

proc checkServes(port: Port) =
  ## Raises, as `check` outside of a test fails none.
  let s = connectTimeout(port, 10_000)
  defer: s.close()
  for i in 0 ..< 2:
    s.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
    doAssert s.readHttpResponse(10_000).body == "got 5"
  var c = newH2TestConn(port)
  var f = ""
  f.addPing()
  f.addRequest(1, {":method": "POST", ":scheme": "http", ":authority": "x",
                   ":path": "/"}, endStream = false)
  f.addData(1, repeat('x', 16_000), endStream = false)
  f.addData(1, repeat('x', 16_000), endStream = true)
  c.sendAll(f)
  doAssert c.streamData(1, proc (acc: string): bool = acc == "got 32000") == "got 32000"
  c.close()
  let (ws, _) = openWs(port, "/ws", timeoutMs = 10_000)
  ws.sendText("hi")
  doAssert ws.recvFrame().payload == "hi"
  ws.close()

proc checkServesTls(port: Port, body: string) =
  if h3.len == 0: return
  let (output, rc) = h3curl(h3, "-sk -m 20 --http3-only --data-binary @" & body &
                                " https://localhost:" & $port & "/")
  doAssert rc == 0
  doAssert output.strip == "got 300000"
  let (output2, rc2) = h2curl("-sk -m 20 --http2 --data-binary @" & body &
                              " https://localhost:" & $port & "/")
  doAssert rc2 == 0
  doAssert output2.strip == "got 300000"

template eachNumber(cfg: untyped, body: untyped) =
  ## `body` for every int setting, as `name`, with a config of its own. What goes wrong
  ## in it it has to raise, so that the setting is named and the others are tried too.
  block:
    let names = block:
      var ns: seq[string]
      for n, v in fieldPairs(initVortexConfig()):
        when v is int: ns.add n
      ns
    for name {.inject.} in names:
      var cfg {.inject.} = initVortexConfig(numThreads = 1, workerThreads = 1,
                                            shutdownGrace = 1)
      try: body
      except Exception as e:
        checkpoint name & ": " & $e.name & ": " & e.msg
        fail()

proc set(cfg: var VortexConfig, name: string, val: int) =
  for n, v in fieldPairs(cfg):
    when v is int:
      if n == name: v = val

suite "a setting at high(int)":
  test "each is served with, over HTTP/1.1, HTTP/2 and WebSocket":
    eachNumber(cfg):
      if name notin counts:
        cfg.set(name, high(int))
        let srv = newVortex(RequestHandler(handler), cfg).start(0)
        checkServes(srv.port)
        srv.requestShutdown()
        doAssert srv.isDraining
        # An endless drainDelay goes on serving, which is what it is for.
        if name == "drainDelay": checkServes(srv.port)
        else: srv.close()

  when not defined(plainHttp):
    test "and over TLS and HTTP/3":
      let body = getTempDir() / "vortex_config_limits_" & $getCurrentProcessId() & ".bin"
      writeFile(body, repeat('x', 300_000))
      eachNumber(cfg):
        if name notin counts and name != "drainDelay":
          cfg.set(name, high(int))
          cfg.certFile = certFile
          cfg.keyFile = keyFile
          let srv = newVortex(RequestHandler(handler), cfg).start(0)
          checkServesTls(srv.port, body)
          srv.close()
      removeFile(body)

  test "all timeouts, on a loop that missed some seconds":
    let hi = high(int)
    let srv = newVortex(RequestHandler(handler), initVortexConfig(
      numThreads = 1, workerThreads = 1,
      headerTimeout = hi, bodyTimeout = hi, keepAliveTimeout = hi, responseTimeout = hi,
      writeTimeout = hi, wsPingInterval = hi, wsPongTimeout = hi, shutdownGrace = hi,
      shutdownHardTimeout = hi)).start(0)
    let idle = connectTimeout(srv.port, 10_000)
    idle.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check idle.readHttpResponse(10_000).body == "got 0"
    let (ws, _) = openWs(srv.port, "/ws", timeoutMs = 10_000)
    let s = connectTimeout(srv.port, 10_000)
    s.send("GET /stall HTTP/1.1\r\nHost: x\r\n\r\n")
    check s.readHttpResponse(20_000).body == "stalled"
    sleep(1500)                              # the tick that credits the stall
    checkServes(srv.port)
    idle.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check idle.readHttpResponse(10_000).body == "got 0"
    ws.sendText("still there")
    check ws.recvFrame().payload == "still there"
    for c in [idle, s, ws]: c.close()
    let t0 = getMonoTime()
    srv.close()
    check (getMonoTime() - t0).inMilliseconds < 15_000

  test "one of them does not keep the others from being credited for a stall":
    # An overflow in creditStall is caught, and ends that second's sweep unnoticed.
    let srv = newVortex(RequestHandler(handler), initVortexConfig(
      numThreads = 1, workerThreads = 1, shutdownGrace = 1,
      headerTimeout = 5, keepAliveTimeout = high(int))).start(0)
    let idle = connectTimeout(srv.port, 10_000)
    idle.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check idle.readHttpResponse(10_000).body == "got 0"
    let slow = connectTimeout(srv.port, 10_000)
    slow.send("GET / HTTP/1.1\r\nHost: x\r\n")        # over in 5 to 6 s, or 11 with credit
    sleep(100)
    let s = connectTimeout(srv.port, 20_000)
    s.send("GET /stall8 HTTP/1.1\r\nHost: x\r\n\r\n")
    check s.readHttpResponse(20_000).body == "stalled"
    sleep(1800)                              # two ticks later
    slow.send("\r\n")
    check slow.readHttpResponse(10_000).body == "got 0"
    for c in [idle, slow, s]: c.close()
    srv.close()

suite "a setting below zero":
  test "each is refused, by name":
    eachNumber(cfg):
      cfg.set(name, -1)
      try:
        newVortex(RequestHandler(handler), cfg).start(0).close()
        doAssert false, "accepted"
      except CatchableError as e:
        doAssert "'" & name & "'" in e.msg, e.msg

when not defined(plainHttp): removeDir(certFile.parentDir)
echo "config limits ok"
