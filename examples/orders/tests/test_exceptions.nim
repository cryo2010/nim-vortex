## An exception on each kind of handler: one log line with the cause, one access
## log line, and a 500 that says nothing. The service has sync and `blocking:`
## handlers only; the async one shows that its hooks cover both adapters too.

import std/[json, os, strutils, tables]
from std/httpclient import newHttpClient, get, code, body
when defined(vortexChronos): import vortex/chronos
else: import vortex/asyncdispatch
import ../src/[jsonlog, observe]
import blocking_handler

proc inline(req: Request, res: Response) = raise newException(ValueError, "cause-sync")
proc later(req: Request, res: Response) {.async.} =
  when defined(vortexChronos): await sleepAsync(1.milliseconds)
  else: await sleepAsync(1)
  raise newException(ValueError, "cause-async")

let path = getTempDir() / "exceptions-" & $getCurrentProcessId() & ".log"
doAssert stdout.reopen(path, fmWrite)
startLog()
var app = newVortex()
app.get("/sync/:id", inline)
app.get("/blocking/:id", worker)
app.get("/async/:id", later)
let server = app.start(0, "127.0.0.1", config = initVortexConfig(
  numThreads = 1, onComplete = onComplete, onError = onError))
let client = newHttpClient(timeout = 5000)
for kind in ["sync", "blocking", "async"]:
  let r = client.get("http://127.0.0.1:" & $server.port.int & "/" & kind & "/7")
  doAssert r.code == Http500
  doAssert r.body == "500 Internal Server Error", r.body
server.close()
stopLog()

var causes, answers: CountTable[string]
for line in lines(path):
  let j = parseJson(line)
  let route = j["route"].getStr
  if j["event"].getStr == "exception":
    causes.inc route & " " & j["message"].getStr.splitLines()[0]
    doAssert j["error"].getStr == "ValueError"
  else: answers.inc route & " " & $j["status"].getInt
removeFile path
for kind in ["sync", "blocking", "async"]:
  doAssert causes["/" & kind & "/:id cause-" & kind] == 1, $causes
  doAssert answers["/" & kind & "/:id 500"] == 1, $answers
doAssert causes.len == 3 and answers.len == 3
stderr.writeLine "exceptions: ok"
