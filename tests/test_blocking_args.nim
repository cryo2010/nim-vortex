## req.blocking(a, b, ...): values named in the call are moved into the worker
## and usable by name inside the block (sync form: the block sends the response).

import std/[unittest, net, monotimes, times]
import std/httpclient except Response
import vortex

proc one(req: Request, res: Response) {.gcsafe.} =
  let id = req.param("id")
  req.blocking(id):                          # single value moved in
    res.send(Http200, "id=" & id)

proc multi(req: Request, res: Response) {.gcsafe.} =
  let id = req.param("id")
  let n = 3
  let flag = true
  req.blocking(id, n, flag):                  # several values, mixed types
    res.send(Http200, id & "|" & $(n * 2) & "|" & $flag)

proc none(req: Request, res: Response) {.gcsafe.} =
  req.blocking:                               # no values: still runs on a worker
    res.send(Http200, "plain")

proc own(req: Request, res: Response) {.gcsafe.} =
  let id = req.param("id")
  req.blocking(id, res):                      # the block has a `res` already
    res.send(Http200, "own=" & id)

var app = newVortex()
app.get("/own/:id", own)
app.get("/one/:id", one)
app.get("/multi/:id", multi)
app.get("/none", none)

var srv = app.start(0, config = initVortexConfig(numThreads = 1))
let base = "http://127.0.0.1:" & $srv.port

suite "req.blocking variadic args (sync)":
  test "single value moved in, usable by name":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/one/42") == "id=42"

  test "several values of mixed types moved in":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/multi/abc") == "abc|6|true"

  test "no values still dispatches to a worker":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/none") == "plain"

  test "the handler's own `res` answers too, and lets the connection go on":
    var c = newHttpClient(timeout = 5000); defer: c.close()
    for id in ["1", "2", "3"]:
      check c.getContent(base & "/own/" & id) == "own=" & id

  test "and leaves nothing for a shutdown to wait for":
    let began = getMonoTime()
    srv.close()
    check (getMonoTime() - began).inSeconds < 5

echo "blocking args ok"
