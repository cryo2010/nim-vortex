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

proc failWith(e: ref Oops): int = raise e

template exits(how, open, put, pause: untyped) =
  ## The ways out of the block that `open` puts around its argument, which are in
  ## plain sight of it. Those from "raise" on are failures.
  open:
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
    of "handled-return":
      try: failNow()
      except Oops: return
    of "in-try":
      try: return
      finally: pause
    of "in-except-try":
      try: failNow()
      except Oops:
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
    of "raise-saved-block":
      var saved: ref Oops
      try: failNow()
      except Oops as e:
        saved = e
        block: break
      pause
      raise saved
    of "raise-after-return":
      try: failNow()
      except Oops as e:
        try: return
        finally: discard failWith(e)
    else: doAssert false
    put

const clean = ["end", "return", "break", "handled", "handled-return", "in-try",
               "in-except-try"]
const failing = ["raise", "raise-later", "raise-finally", "defect", "raise-in-except",
                 "raise-saved", "raise-saved-block", "raise-after-return"]

template syncStream(b: untyped) =
  res.stream(Http200, "text/plain"):
    discard syncreq.write(res, "part ")
    b

template syncSse(b: untyped) =
  res.withSse(s):
    s.send "part"
    b

proc syncBlocks(kind, how: string, res: Response) {.gcsafe.} =
  if kind == "stream":
    exits(how, syncStream): discard syncreq.write(res, "rest")
    do: discard
  else:
    exits(how, syncSse): discard syncreq.write(res, "data: rest\n\n")
    do: discard

proc hSync(req: Request, res: Response) {.gcsafe.} =
  syncBlocks(req.param("kind"), req.param("how"), res)

proc hAround(req: Request, res: Response) {.gcsafe.} =
  ## The whole of it inside an `except`.
  try: failNow()
  except Oops: syncBlocks(req.param("kind"), req.param("how"), res)

proc hReraise(req: Request, res: Response) {.gcsafe.} =
  ## Raises, from inside the block, the exception that is handled around it.
  proc serve(how: string): int =
    try: failNow()
    except Oops as e:
      res.stream(Http200, "text/plain"):
        discard syncreq.write(res, "part ")
        case how
        of "again": raise e
        of "bare": raise
        of "called": discard failWith(e)
        of "value": return failWith(e)
        else: return parseInt("7")
  if serve(req.param("how")) == 7: doAssert res.ended

proc hLoop(req: Request, res: Response) {.gcsafe.} =
  ## The block is left into the handler, which goes on.
  for i in 0 ..< 2:
    res.stream(Http200, "text/plain"):
      discard syncreq.write(res, "loop")
      if req.param("how") == "break": break
      else: continue
    doAssert false
  doAssert res.ended

template asyncStream(b: untyped) =
  res.stream(Http200, "text/plain"):
    await res.write("part ")
    b

template bodyBlock(b: untyped) =
  req.stream(chunk):
    b

proc hStream(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  exits(how, asyncStream): await res.write("rest")
  do: await nap(2)

# Not `s.send` alone behind an `await`: Nim 2.2.10 fails on the value of the `case`.
proc hSse(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  exits(how, syncSse): discard syncreq.write(res, "data: rest\n\n")
  do: await nap(2)

proc hAsyncAround(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  try: failNow()
  except Oops:
    exits(how, asyncStream): await res.write("rest")
    do: await nap(2)

proc hBody(req: Request, res: Response) {.async.} =
  let how = req.param("how")
  exits(how, bodyBlock): discard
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
rt.get("/reraise/:how", hReraise)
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

      test "by the exception that is handled around it":
        check ask(proto, "/reraise/good-value") == ("part 200", 0)
        for how in ["again", "bare", "called", "value"]:
          checkpoint how
          check ask(proto, "/reraise/" & how).rc notin [0, 28]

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
