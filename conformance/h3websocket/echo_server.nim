## HTTP/3 (RFC 9220) WebSocket echo server under test for the aioquic
## conformance client. It advertises SETTINGS_ENABLE_CONNECT_PROTOCOL, accepts
## an Extended CONNECT WebSocket on a QUIC stream, and echoes each message
## back with the same kind. A "proto?" text message reports the negotiated
## subprotocol so the client can verify negotiation, and a "later" message
## replies from an async continuation (a loop-thread send outside the inbound
## path, which has to drive QUIC egress by itself).
##
## The route is registered with `router.ws`, so the harness covers the router
## path over h3 and not just a bare handler: `ws` registers the Extended CONNECT
## leg itself and screens it, which is what answers the version-less handshake
## the client checks with a 426 (#400).
##
## A "shutdown" message starts a graceful shutdown, for the drain case (#437), so
## it is the client's last. "work" answers from a `ws.blocking:` body, "/late"
## accepts its handshake after a pause, "/soon" after a short one, and "/slow" is an
## ordinary request that takes as long as "/late": each is in flight when the drain begins. The onClose of a
## "/raise" WebSocket raises. "big bye" sends more than a small window holds and
## closes, "flood" sends far more than a round trip carries, and "closes?" reports
## how many onClose callbacks have run. A "/gone" handler starts a `req.blocking:`
## half a second after its handshake, and "gone?" reports how the last one was
## refused; "bye" has the server close.
##
## "/queue" reads with `ws.messages` and stops after its first message until another
## WebSocket says "go"; "sum" answers how many came before it and how many of those
## out of order, as does "sum?" elsewhere once the loop has ended. "drown" sends without end, whatever the client takes, and "why?"
## reports the last onClose reason (#431). "cut" sends more than a small window holds
## and aborts a moment later, "bye cut" closes in between.
##
## "pause" stops reading and has a posted task resume it. "nap" holds the loop, so that what arrives meanwhile is one batch; "boom" raises,
## as do a "/defect" handler and the streaming predicate for "/predicate", with an exception that is not a CatchableError; and
## "booms?" reports how many "boom" there were.
##
## Another server, on UDP 4435, has eight loops. "stop many" shuts it down.
##
## `maxResetStreams` is 1: the stalled responses the server cuts, two on one
## connection, must not count toward it, nor must the requests it ends because
## they stand still. Uploads to "/limited" that go over its limit must.

import std/[os, strutils]
import vortex/[settings, server, routing]
import vortex/asyncdispatch
from vortex/connection import LoopCore, StreamRouteCb

var app, many: Vortex
var closes {.threadvar.}: int                 # one loop thread
var gone {.threadvar.}: string
var booms {.threadvar.}: int
var why {.threadvar.}: string
var go {.threadvar.}: bool
var sum {.threadvar.}: string

proc drown(ws: WebSocket) {.gcsafe.} =
  if not ws.isAlive: return
  ws.send(repeat('d', 64 * 1024))
  ws.loop.post(ws, drown)

proc queued(req: Request, res: Response) {.async.} =
  let ws = req.acceptWebSocket()
  var n, bad = 0
  ws.messages(msg):
    if msg == "sum": ws.send($n & " " & $bad)
    else:
      if parseInt(msg.strip) != n: inc bad
      inc n
      if n == 1:
        go = false
        while not go: await sleepAsync(10)
  sum = $n & " " & $bad

proc blockLate(req: Request) {.async.} =
  await sleepAsync(500)
  try:
    gone = req.blocking(): "ran"
  except RequestGoneError as e:
    gone = if e.answered: "answered" else: "left"

proc late(req: Request) {.async.} =
  await sleepAsync(1500)

proc handler(req: Request, res: Response) {.async.} =
  if req.path == "/late": await late(req)
  if req.path == "/soon": await sleepAsync(200)
  let path = req.path
  let ws = req.acceptWebSocket(["chat", "superchat"])
  ws.onClose = proc(ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    inc closes
    why = reason
    if path == "/raise": raise newException(ValueError, "onClose raised")
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    if data == "proto?": ws.send(ws.subprotocol)
    elif data == "shutdown": {.gcsafe.}: app.requestShutdown()
    elif data == "stop many": {.gcsafe.}: many.requestShutdown()
    elif data == "closes?": ws.send($closes)
    elif data == "gone?": ws.send(gone)
    elif data == "why?": ws.send(why)
    elif data == "booms?": ws.send($booms)
    elif data == "boom":
      inc booms
      raise newException(ValueError, "onMessage raised")
    elif data == "nap": sleep(700)
    elif data == "pause":
      ws.pauseReading()
      ws.loop.post(ws, proc(ws: WebSocket) {.nimcall, gcsafe.} = ws.resumeReading())
    elif data == "sum?": ws.send(sum)
    elif data == "go": go = true
    elif data == "drown": drown(ws)
    elif data == "bye": ws.close(1000)
    elif data == "flood": ws.send(repeat('f', 3_900_000))
    elif data == "drip":
      ws.onDrain = proc(ws: WebSocket) {.gcsafe.} =
        raise newException(ValueError, "onDrain raised")
      ws.send(repeat('d', 200_000))
    elif data == "big bye":
      ws.send(repeat('x', 200_000))
      ws.close(1000)
    elif data == "cut" or data == "bye cut":
      ws.send(repeat('x', 200_000))
      if data == "bye cut": ws.close(1000)
      ws.doAsync:
        await sleepAsync(200)
        ws.abort()
    elif data == "work":
      ws.blocking(data):
        sleep(1500)
        ws.send("worked")
    elif data == "later":
      # The reply leaves from a timer continuation on the loop thread, long
      # after the packet that carried "later" was processed: nothing else is
      # driving this connection, so the send itself must (#262).
      ws.doAsync:
        await sleepAsync(200)
        ws.send("later")
    else: ws.send(data, kind)                 # echo, preserving the kind
  if path == "/gone": await blockLate(req)

proc slow(req: Request, res: Response) {.async.} =
  await sleepAsync(1500)
  res.send(Http200, "slow done")

proc defect(req: Request, res: Response) =
  raise newException(IndexDefect, "handler raised")

proc idle(req: Request, res: Response) {.async.} =
  res.sendHead(Http200)                       # an event stream with no events yet
  await sleepAsync(60_000)

proc work(req: Request, res: Response) {.async.} =
  req.blocking():                             # outlasts bodyTimeout
    sleep(4500)
  await sleepAsync(60_000)

proc big(req: Request, res: Response) {.async.} =
  res.send(Http200, repeat('b', if req.path == "/huge": 8_000_000 else: 200_000))

proc upload(req: Request, res: Response) {.async.} =
  while (await req.read()).len > 0: discard
  res.send(Http200, "whole " & $req.bodyComplete)

proc hog(req: Request, res: Response) =
  sleep(5_000)                     # on the loop thread: nobody is served meanwhile
  res.send(Http200, "hog")

proc hold(req: Request, res: Response) {.async.} =
  req.blocking:
    sleep(7_000)
    res.send(Http200, "held")

proc picky(pred: StreamRouteCb): StreamRouteCb =
  result = proc (core: ptr LoopCore, fd: int32, gen, stream: uint32): bool {.gcsafe.} =
    if Request(core: core, fd: fd, gen: gen, stream: stream).path == "/predicate":
      raise newException(ValueError, "predicate raised")
    pred(core, fd, gen, stream)

proc never(req: Request, res: Response) {.async.} =
  await sleepAsync(60_000)

when isMainModule:
  var rt = newRouter()
  rt.ws("/", handler)                         # h1 GET upgrade + Extended CONNECT
  rt.ws("/queue", queued)
  rt.ws("/late", handler)
  rt.ws("/never", never)
  rt.ws("/soon", handler)
  rt.ws("/raise", handler)
  rt.ws("/gone", handler)
  rt.get("/slow", slow)
  rt.get("/defect", defect)
  rt.get("/idle", idle)
  rt.get("/work", work)
  rt.get("/big", big)
  rt.post("/big", big, streaming = true)
  rt.post("/upload", upload, streaming = true)
  rt.post("/limited", never, streaming = true, maxBodySize = 10)
  rt.get("/huge", big)
  rt.get("/hog", hog)
  # HTTP/3 over QUIC on UDP 4433; a throwaway self-signed cert (the client
  # runs without verification). start() binds before returning, so the
  # "listening" log line is the readiness signal for run.sh.
  app = newVortex(rt.toHandler, initVortexConfig(numThreads = 1, certFile = "/vortex/cert.pem", keyFile = "/vortex/key.pem", http3 = true, maxWsMessageSize = 4 * 1024 * 1024, maxWsSendBacklog = 5_000_000, maxWsReceiveQueue = 64 * 1024, headerTimeout = 3, bodyTimeout = 3, wsPongTimeout = 1, shutdownGrace = 60, maxResetStreams = 1), picky(rt.streamPredicate)).start(4433)
  # With little room, to reach the bound on what its workers hold of a client.
  var small = newRouter()
  small.post("/hold", hold)
  discard newVortex(small.toHandler, initVortexConfig(numThreads = 1, workerThreads = 2, certFile = "/vortex/cert.pem", keyFile = "/vortex/key.pem", http3 = true, headerTimeout = 3, maxBodySize = 60_000, h3ConnWindow = 65_536)).start(4434)
  many = newVortex(rt.toHandler, initVortexConfig(numThreads = 8, certFile = "/vortex/cert.pem", keyFile = "/vortex/key.pem", http3 = true, shutdownGrace = 60)).start(4435)
  echo "listening on ", int(app.port)
  app.waitFor()
  many.close()
