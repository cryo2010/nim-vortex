## Streamed responses of async handlers. One whose handler returns while something
## else still writes it goes on over HTTP/1.1 as over HTTP/2: a detached task, an
## onDrain callback, an SSE subscriber, or an ordinary async handler behind an async
## middleware. Built for asyncdispatch, and with -d:vortexChronos for chronos.

import std/[unittest, net, os, osproc, strutils, httpcore, atomics]
from std/posix import nil
import vortex/[settings, server, routing, loops, lifecycle]
when defined(vortexChronos):
  import vortex/chronos
  proc nap(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))
  template detach(fut: untyped) =
    asyncSpawn cast[Future[void].Raising([])](fut)
  const backend = "chronos"
else:
  import vortex/asyncdispatch
  proc nap(ms: int): Future[void] = sleepAsync(ms)
  template detach(fut: untyped) = asyncCheck fut
  const backend = "asyncdispatch"
from vortex/request as syncreq import nil
import ./helper

proc produce(res: Response) {.async.} =
  await nap(30)
  await res.write("more")
  await nap(30)
  await res.write("last")
  res.finish()

proc opened(req: Request, res: Response) {.async.} =
  ## Returns with its response open, having suspended before.
  await nap(5)
  res.sendHead(Http200, "text/plain")
  await res.write("head ")
  detach produce(res)

proc pumped(req: Request, res: Response) {.async.} =
  await nap(5)
  res.sendHead(Http200, "text/plain")
  var left = 60
  proc pump(res: Response) {.gcsafe.} =
    while left > 0:
      dec left
      if not syncreq.write(res, repeat('p', 50_000)):
        res.onDrain(pump)
        return
    res.finish()
  pump(res)

var subscribers {.threadvar.}: seq[SseStream]

proc subscribed(req: Request, res: Response) {.async.} =
  await nap(5)
  let s = res.sse()
  s.send("first")
  {.gcsafe.}: subscribers.add s

proc broadcast(req: Request, res: Response) {.async.} =
  {.gcsafe.}:
    res.send(Http200, $subscribers.len)
    for s in subscribers:
      s.send("second")
      s.close()
    subscribers.setLen(0)

proc afterWorker(req: Request, res: Response) {.async.} =
  let n = req.blocking: 7
  res.sendHead(Http200, "text/plain")
  await res.write($n & " ")
  detach produce(res)

proc raises(req: Request, res: Response) {.async.} =
  await nap(5)
  res.sendHead(Http200, "text/plain")
  await res.write("part")
  raise newException(ValueError, "as a test")

proc behind(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  await res.write("head ")
  await nap(30)
  await res.write("more")
  await nap(30)
  await res.write("last")
  res.finish()

proc abandoned(req: Request, res: Response) {.async.} =
  ## Forgets to finish.
  await nap(5)
  res.sendHead(Http200, "text/plain")
  await res.write("head")

proc thinks(req: Request, res: Response) {.async.} =
  ## Runs on, with nothing to write for longer than writeTimeout.
  res.sendHead(Http200, "text/plain")
  await res.write("head ")
  await nap(3500)
  await res.write("last")
  res.finish()

proc trickle(res: Response) {.async.} =
  for i in 1 .. 8:
    await nap(500)
    await res.write($i)
  res.finish()

proc trickles(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  await res.write("head ")
  detach trickle(res)

let plain = toHandler(behind)

proc late(req: Request, res: Response) {.async.} =
  await nap(5)
  try: {.gcsafe.}: plain(req, res)
  except CatchableError as e: raise e
  except Exception: discard            # chronos wants it said

var rt = newRouter()
rt.get("/opened", opened)
rt.get("/pumped", pumped)
rt.get("/subscribed", subscribed)
rt.get("/broadcast", broadcast)
rt.get("/worker", afterWorker)
rt.get("/raises", raises)
rt.get("/abandoned", abandoned)
rt.get("/thinks", thinks)
rt.get("/trickles", trickles)
rt.get("/behind", late)

let curl = requireCurl()

withServer(rt.toHandler, initVortexConfig(numThreads = 1, workerThreads = 1), srv):
  proc get(proto, path: string): tuple[body: string, rc: int] =
    let (o, rc) = execCmdEx(curl & " -s -m 10 " & proto & " http://127.0.0.1:" &
                            $srv.port & path)
    (o.strip, rc)          # execCmdEx ends it with a newline

  for (name, proto) in {"HTTP/1.1": "--http1.1", "HTTP/2": "--http2-prior-knowledge"}:
    suite "a stream that outlives its handler, " & name & ", " & backend:
      test "a detached task writes on (#581)":
        check get(proto, "/opened") == ("head morelast", 0)
      test "so it does after an awaited worker (#581)":
        check get(proto, "/worker") == ("7 morelast", 0)
      test "so does an onDrain callback (#581)":
        let r = get(proto, "/pumped")
        check r.rc == 0
        check r.body.len == 60 * 50_000
      test "an async middleware in front of an async handler (#581)":
        check get(proto, "/behind") == ("head morelast", 0)
      test "one whose handler raised is cut":
        check get(proto, "/raises").rc notin [0, 28]

  suite "HTTP/1.1 connections with such a stream, " & backend:
    test "an event stream stays open until it is closed (#581)":
      let s = connectTimeout(srv.port, 5000)
      defer: s.close()
      s.send("GET /subscribed HTTP/1.1\r\nHost: x\r\n\r\n")
      var got = ""
      while "first" notin got:
        let part = s.recvAvailable(5000)
        if part.len == 0: break
        got.add part
      sleep(50)
      check get("--http1.1", "/broadcast") == ("1", 0)
      while "0\r\n\r\n" notin got:
        let part = s.recvAvailable(5000)
        if part.len == 0: break
        got.add part
      check "first" in got and "second" in got
      check got.endsWith("0\r\n\r\n")

    test "the next request of the pipeline waits for the end (#581)":
      let raw = rawExchange(srv.port,
        "GET /opened HTTP/1.1\r\nHost: x\r\n\r\n" &
        "GET /behind HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 5000)
      check raw.count("HTTP/1.1 200") == 2
      check raw.count("0\r\n\r\n") == 2
      check raw.endsWith("last\r\n0\r\n\r\n")

var gone: Atomic[int]
proc onEnd(info: RequestInfo) {.gcsafe.} =
  if info.path == "/abandoned" and info.outcome == RequestOutcome.ClientGone:
    gone.atomicInc

withServer(rt.toHandler, initVortexConfig(numThreads = 1, writeTimeout = 1,
                                          onComplete = onEnd), srv):
  proc ask(path: string, halfClose: bool): Socket =
    result = connectTimeout(srv.port, 8000)
    result.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
    if halfClose:
      discard posix.shutdown(posix.SocketHandle(result.getFd), posix.SHUT_WR)
  proc readTo(s: Socket, ending: string): string =
    while ending notin result:
      let part = s.recvAvailable(8000)
      if part.len == 0: break
      result.add part

  suite "HTTP/1.1 clients that close before the end, " & backend & " (#582)":
    test "a response nobody ends goes with its client":
      let s = ask("/abandoned", halfClose = false)
      check "head" in s.readTo("head")
      sleep(3500)
      check gone.load == 0                      # it is still there
      s.close()
      check waitUntil(gone.load == 1, 6000)

    test "one that closed its sending side alone gets what is still written":
      for (path, last) in {"/thinks": "last", "/trickles": "8"}:
        checkpoint path
        let s = ask(path, halfClose = true)
        check s.readTo("\r\n0\r\n\r\n").endsWith(last & "\r\n0\r\n\r\n")
        s.close()

    test "and events, however long they take":
      let s = ask("/subscribed", halfClose = true)
      check "first" in s.readTo("first")
      sleep(3500)
      let t = ask("/broadcast", halfClose = false)
      check "second" in s.readTo("second")
      t.close()
      s.close()

echo "adapter streams ok"
