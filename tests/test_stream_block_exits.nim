## How `res.stream`, `res.withSse` and the async `req.stream` end when their block is
## left by a `return`, `break` or `continue`: as at its end. Only an exception that
## leaves it cuts the response, whatever is handled in the block or around it. Built
## for asyncdispatch, and with -d:vortexChronos for chronos.

import std/[unittest, net, osproc, strutils, httpcore]
import vortex/[settings, server, routing]
when defined(vortexChronos):
  import vortex/chronos
  proc nap(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))
  const backend = "chronos"
else:
  import vortex/asyncdispatch
  proc nap(ms: int): Future[void] = sleepAsync(ms)
  const backend = "asyncdispatch"
from vortex/request as syncreq import nil
import ./helper

type Oops = object of CatchableError

proc failNow() = raise newException(Oops, "as a test")

template exits(how: string, put: untyped, pause: untyped) =
  ## The ways out of a block. Those from "raise" on are failures.
  case how
  of "end": discard
  of "return": return
  of "break":
    for i in 0 ..< 3:
      if i == 1: break
  of "handled":
    try: failNow()
    except Oops: discard
    pause
    return
  of "in-try":
    try: return
    finally: pause
  of "raise": failNow()
  of "raise-later":
    pause
    failNow()
  of "raise-finally":
    try: failNow()
    finally: pause
  of "defect": raise newException(IndexDefect, "as a test")
  of "raise-in-except":
    try: failNow()
    except Oops: raise newException(ValueError, "as a test")
  of "raise-saved":
    # Handled when the loop was left, and raised only then.
    var saved: ref Oops
    for i in 0 ..< 3:
      try: failNow()
      except Oops as e:
        saved = e
        break
    pause
    raise saved
  else: doAssert false
  put

const clean = ["end", "return", "break", "handled", "in-try"]
const failing = ["raise", "raise-later", "raise-finally", "defect", "raise-in-except",
                 "raise-saved"]

proc syncBlocks(kind, how: string, res: Response) {.gcsafe.} =
  case kind
  of "stream":
    res.stream(Http200, "text/plain"):
      discard syncreq.write(res, "part ")
      exits(how):
        discard syncreq.write(res, "rest")
      do: discard
  else:
    res.withSse(s):
      s.send "part"
      exits(how):
        discard s.send("rest")
      do: discard

proc hSync(req: Request, res: Response) {.gcsafe.} =
  syncBlocks(req.param("kind"), req.param("how"), res)

proc hAround(req: Request, res: Response) {.gcsafe.} =
  ## The whole of it inside an `except`.
  try: failNow()
  except Oops: syncBlocks(req.param("kind"), req.param("how"), res)

proc hLoop(req: Request, res: Response) {.gcsafe.} =
  ## The block is left into the handler, which goes on.
  for i in 0 ..< 2:
    res.stream(Http200, "text/plain"):
      discard syncreq.write(res, "loop")
      if req.param("how") == "break": break
      else: continue
    doAssert false
  doAssert res.ended

# Not `s.send` alone behind an `await`: Nim 2.2.10 fails on the value of the `case`.
proc hStream(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  res.stream(Http200, "text/plain"):
    await res.write("part ")
    exits(how):
      await res.write("rest")
    do: await nap(2)

proc hSse(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  res.withSse(s):
    s.send "part"
    exits(how):
      discard s.send("rest")
    do: await nap(2)

proc hAsyncAround(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  try: failNow()
  except Oops:
    res.stream(Http200, "text/plain"):
      await res.write("part ")
      exits(how):
        await res.write("rest")
      do: await nap(2)

proc hBody(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  req.stream(chunk):
    exits(how): discard
    do: await nap(2)

proc hExceptSync(req: Request, res: Response) {.gcsafe.} =
  ## The blocks left from an `except` in them, by each statement that can.
  for i in 0 ..< 2:
    res.withSse(s):
      s.send "part"
      try: failNow()
      except Oops:
        case req.param("how")
        of "return": return
        of "break": break
        else: continue
    doAssert false

proc hExceptStream(req: Request, res: Response) {.async.} =
  block outer:
    res.stream(Http200, "text/plain"):
      for i in 0 ..< 3:
        try:
          await res.write("part ")
          await nap(2)
          failNow()
        except Oops:
          if req.param("how") == "return": return
          else: break outer
    doAssert false

proc hExceptSse(req: Request, res: Response) {.async.} =
  res.withSse(s):
    for i in 0 ..< 3:
      s.send "part"
      try:
        await nap(2)
        failNow()
      except Oops:
        if i == 1: return

proc hExceptBody(req: Request, res: Response) {.async.} =
  req.stream(chunk):
    try:
      await nap(2)
      failNow()
    except Oops:
      if req.param("how") == "return": return
      else: break

when defined(vortexChronos):
  proc strict(res: Response) {.async: (raises: [CancelledError]).} =
    ## The blocks add nothing to what the caller may raise.
    res.withSse(s):
      s.send "part"
      await sleepAsync(chronos.milliseconds(1))
      return

  proc hStrict(req: Request, res: Response) {.async.} = await strict(res)

var rt = newRouter()
when defined(vortexChronos): rt.get("/strict", hStrict)
rt.get("/sync/:kind/:how", hSync)
rt.get("/around/:kind/:how", hAround)
rt.get("/loop/:how", hLoop)
rt.get("/except/sync/:how", hExceptSync)
rt.get("/except/stream/:how", hExceptStream)
rt.get("/except/sse/:how", hExceptSse)
rt.post("/except/body/:how", hExceptBody, streaming = true)
rt.get("/async/stream/:how", hStream)
rt.get("/async/sse/:how", hSse)
rt.get("/async/around/:how", hAsyncAround)
rt.post("/async/body/:how", hBody, streaming = true)

let curl = requireCurl()

withServer(rt.toHandler, initVortexConfig(numThreads = 1), rt.streamPredicate, srv):
  proc ask(proto, path: string, args = ""): tuple[body: string, rc: int] =
    let (o, rc) = execCmdEx(curl & " -s -m 5 " & proto & " " & args &
                            " -w '%{http_code}' http://127.0.0.1:" & $srv.port & path)
    (o.strip, rc)

  for (name, proto) in {"HTTP/1.1": "--http1.1", "HTTP/2": "--http2-prior-knowledge"}:
    suite "leaving a block, " & name & ", " & backend & " (#577)":
      for path in ["/sync/stream/", "/sync/sse/", "/around/stream/", "/around/sse/",
                   "/async/stream/", "/async/sse/", "/async/around/"]:
        test path:
          for how in clean:
            checkpoint how
            let r = ask(proto, path & how)
            check r.rc == 0
            check r.body.endsWith("200")
            check "part" in r.body
            check ("rest" in r.body) == (how in ["end", "break"])
          for how in failing:
            checkpoint how
            check ask(proto, path & how).rc notin [0, 28]

      test "into a loop around it":
        for how in ["break", "continue"]:
          check ask(proto, "/loop/" & how) == ("loop200", 0)

      test "from an except in it":
        for path in ["sync/return", "sync/break", "sync/continue", "stream/return",
                     "stream/break", "sse/return"]:
          checkpoint path
          let r = ask(proto, "/except/" & path)
          check r.rc == 0
          check "part" in r.body
        for how in ["return", "break"]:
          check ask(proto, "/except/body/" & how, "-d hello") == ("200", 0)

      test "req.stream":
        for how in clean: check ask(proto, "/async/body/" & how, "-d hello") == ("200", 0)
        for how in failing:
          check ask(proto, "/async/body/" & how, "-d hello").body.endsWith("500")

      when defined(vortexChronos):
        test "in a proc that raises only CancelledError":
          let r = ask(proto, "/strict")
          check r.rc == 0
          check "part" in r.body

echo "stream block exits ok"
