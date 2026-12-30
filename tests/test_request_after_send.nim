## The request stays readable for as long as its handler runs (#492): in
## middleware after the handler answered, after an `await`, and in `onError` when
## the handler raises behind its response. On HTTP/2 the stream, and the request
## with it, was gone once the response was sent. Run with `-d:vortexChronos` too.

import std/[unittest, net, httpcore, strutils, locks, os, tables, atomics]
import vortex/[settings, server, routing, lifecycle]
import vortex/request except blocking
from vortex/connection import keptLeftMax, keptAnsweredMax
from std/posix import TLinger, SOL_SOCKET, SO_LINGER, setsockopt, SockLen
when defined(vortexChronos):
  import vortex/adapters/chronos
else:
  import vortex/adapters/asyncdispatch
import ./helper
import ./drainhelper
import ./h2client
import ./wsclient
import vortex/http2/frames
when not defined(plainHttp):
  import ./h3client

var
  lock: Lock
  lines: seq[string]
initLock lock

proc note(line: string) {.gcsafe.} =
  {.gcsafe.}:
    withLock lock: lines.add line
proc noted(): seq[string] =
  withLock lock: result = lines
proc forget() =
  withLock lock: lines.setLen 0

proc describe(req: Request): string {.gcsafe.} =
  ## All that a log line may want.
  var fields = 0
  for (n, v) in req.headers:
    if n.toLowerAscii in ["x-a", "x-b"]: inc fields
  $req.method & " " & req.path & " id=" & req.param("id") & " q=" &
    req.query.getOrDefault("q") & " a=" & req.header("X-A") &
    " b=" & req.headers["x-b"] & " " & $("x-a" in req.headers) & " " & $fields &
    " body=" & req.body & " from=" & $(req.remoteAddress.len > 0)

proc expected(verb, route, body: string): string =
  verb & " /" & route & "/7?q=1 id=7 q=1 a=1 b=2 true 2 body=" & body & " from=true"

proc logging(next: RequestHandler): RequestHandler =
  proc (req: Request, res: Response) {.gcsafe.} =
    next(req, res)
    if req.path.startsWith("/plain") or req.path.startsWith("/parts"): note "after " & req.describe

let app = newRouter()
app.use(logging)
proc plain(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "ok")
proc parts(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("ok")
  res.finish()
proc socket(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  note "accepted " & req.describe
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    note data.strip(chars = {'.'}) & " " & req.describe
  ws.onClose = proc (ws: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    note "closed " & req.describe
proc raising(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok")
  raise newException(ValueError, "behind the answer")
proc late(req: Request, res: Response) {.async.} =
  res.send(Http200, "ok")
  await sleepAsync(300)
  note "after " & req.describe
proc fields(req: Request, res: Response) {.gcsafe.} =
  var got = ""
  for (n, v) in req.headers:
    if got.len == 0: res.send(Http200, "ok")
    if n.toLowerAscii.startsWith("x-"): got.add v
  note "fields " & got
proc lateFields(req: Request, res: Response) {.async.} =
  var got = ""
  for (n, v) in req.headers:
    if n.toLowerAscii.startsWith("x-"): got.add v
    if req.param("id") == "7": await sleepAsync(20)
    elif req.param("id") == "8" and got.len == 2: await sleepAsync(200)
  if req.param("id") in ["7", "8"]: note "fields " & got
  else: await sleepAsync(500)
  res.send(Http200, "ok")
proc lateRaising(req: Request, res: Response) {.async.} =
  res.send(Http200, "ok")
  await sleepAsync(300)
  raise newException(ValueError, "behind the answer")
var stored: Request                  # by /store, for /stored on the same loop
proc store(req: Request, res: Response) {.gcsafe.} =
  {.gcsafe.}: stored = req
  res.send(Http200, "ok")
proc readStored(req: Request, res: Response) {.gcsafe.} =
  note "stored '" & (block:
    {.gcsafe.}: stored.path & stored.body & stored.param("id")) & "'"
  res.send(Http200, "ok")
proc sink(req: Request, res: Response) {.gcsafe.} =
  req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
    if last:
      res.send(Http200, "ok")
      note "sink " & req.param("id") & " " & req.path & " " & $req.bodyComplete
      raise newException(ValueError, "behind the answer")
proc left(req: Request, res: Response) {.async.} =
  note "here"
  while req.isAlive: await sleepAsync(20)
  note "left " & $req.method & " " & req.path & " id=" & req.param("id") &
    " body=" & req.body
proc half(req: Request, res: Response) {.async.} =
  res.sendHead(Http200, "text/plain")
  discard res.write("ok")
  while req.isAlive: await sleepAsync(20)
  note "left " & $req.method & " " & req.path & " id=" & req.param("id") &
    " body=" & req.body
var
  gate: Atomic[bool]                        # /gated and /answered wait for it
  waiting, readable, unread: Atomic[int]    # how many wait, and what they then find
proc gated(req: Request) {.async.} =
  waiting.atomicInc
  while not gate.load: await sleepAsync(20)
  if req.path.len > 0 and (req.body.len > 0 or req.header("x-big").len > 0):
    readable.atomicInc
  elif req.path.len == 0 and req.body.len == 0 and req.header("x-big").len == 0:
    unread.atomicInc
  waiting.atomicDec
proc answerThenWait(req: Request, res: Response) {.async.} =
  res.send(Http200, "ok")
  await req.gated
proc onlyWait(req: Request, res: Response) {.async.} =
  await req.gated
  res.send(Http200, "ok")
proc tellKept(req: Request, res: Response) {.gcsafe.} =
  let core = req.core
  res.send(Http200, $core.kept.len & " " & $core.keptLeft & " " & $core.keptAnswered)
app.post("/half/{id}", half)
app.post("/gated", onlyWait)
app.post("/answered", answerThenWait)
app.get("/kept", tellKept)
app.post("/store/{id}", store)
app.post("/stored/{id}", readStored)
app.post("/sink/{id}", sink, streaming = true)
app.post("/late/left/{id}", left)
app.get("/plain/{id}", plain)
app.post("/plain/{id}", plain)
app.post("/parts/{id}", parts)
app.get("/socket/{id}", socket)
app.addRoute(HttpConnect, "/socket/{id}", socket)
app.post("/raising/{id}", raising)
app.get("/fields/{id}", fields)
app.get("/late-fields/{id}", lateFields)
app.post("/late/{id}", late)
app.post("/late-raising/{id}", lateRaising)

var config = initVortexConfig(numThreads = 1, workerThreads = 1,
                              maxBodySize = 32 * 1024 * 1024)
config.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
  var a = ""
  for (n, v) in info.headers:
    if n.toLowerAscii == "x-a": a = v
  note "error " & info.httpMethod & " " & info.path & " route=" & info.route &
    " a=" & a & " from=" & $(info.remoteAddress.len > 0)
when not defined(plainHttp):
  let certs = makeCertPair("vortex_after_send_")
  config.certFile = certs.cert
  config.keyFile = certs.key
  var tls = newVortex(app.toHandler, config, app.streamPredicate).start(0)
  config.certFile = ""
  config.keyFile = ""
var srv = newVortex(app.toHandler, config, app.streamPredicate).start(0)

type Exchange = proc (verb, path, body: string, holding: proc ())
  ## Send the request, check for a 200, then call `holding` with the connection
  ## still open, as that of a client that has more to ask.

proc h1(verb, path, body: string, holding: proc ()) =
  let s = connectTimeout(srv.port, 5000)
  defer: s.close()
  s.send(verb & " " & path & " HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nX-B: 2\r\n" &
         "Content-Length: " & $body.len & "\r\n\r\n" & body)
  check "200" in s.readHttpResponse().head
  holding()

proc h2(verb, path, body: string, holding: proc ()) =
  var c = newH2TestConn(srv.port)
  defer: c.close()
  var f = ""
  f.addRequest(1, {":method": verb, ":scheme": "http", ":authority": "x",
                   ":path": path, "x-a": "1", "x-b": "2"}, endStream = body.len == 0)
  if body.len > 0: f.addData(1, body, endStream = true)
  c.sendRaw(f)
  let frames = c.readFrames(until = proc (fs: seq[Frame]): bool =
    fs.hasResponse(1) and fs.count(ftData) > 0)
  check frames.hasResponse(1)
  holding()

when not defined(plainHttp):
  proc h3(verb, path, body: string, holding: proc ()) =
    let c = h3Connect(int(tls.port))
    defer: c.close()
    let id = c.start(headers(request(verb, path, {"x-a": "1", "x-b": "2"})) &
                     (if body.len > 0: data(body) else: ""))
    check c.finish(id).status == 200
    c.settle 100               # its acknowledgements end the stream on the server
    holding()

proc expect(exchange: Exchange, verb, path, body: string, want: seq[string]) =
  forget()
  exchange(verb, path, body, proc () =
    discard until(proc (): bool = noted().len >= want.len, 5000)
    check noted() == want)

proc afterwards(verb, route, body: string): string =
  "after " & expected(verb, route, body)
proc failed(route: string): string =
  "error POST /" & route & "/7 route=/" & route & "/{id} a=1 from=true"

var exchanges = @{"h1": Exchange(h1), "h2": Exchange(h2)}
when not defined(plainHttp): exchanges.add ("h3", Exchange(h3))
for (name, exchange) in exchanges:
  suite "a request after its response, " & name & " (#492)":
    test "middleware, after the handler answered":
      exchange.expect("GET", "/plain/7?q=1", "", @[afterwards("GET", "plain", "")])
      exchange.expect("POST", "/plain/7?q=1", "abc",
                      @[afterwards("POST", "plain", "abc")])
      exchange.expect("POST", "/parts/7?q=1", "abc",
                      @[afterwards("POST", "parts", "abc")])
    test "a handler that raises after it answered":
      exchange.expect("POST", "/raising/7?q=1", "abc", @[failed("raising")])
    test "an async handler, after an await":
      exchange.expect("POST", "/late/7?q=1", "abc", @[afterwards("POST", "late", "abc")])
      exchange.expect("POST", "/late-raising/7?q=1", "abc", @[failed("late-raising")])
    test "a body sink that raises after it answered":
      exchange.expect("POST", "/sink/7?q=1", "abc",
                      @["sink 7 /sink/7?q=1 true", failed("sink")])
    test "a loop over its header fields goes on (#524)":
      exchange.expect("GET", "/fields/7", "", @["fields 12"])
      exchange.expect("GET", "/late-fields/7", "", @["fields 12"])
    test "nothing is left once the handler is done":
      exchange.expect("POST", "/store/7", "abc", @[])
      exchange.expect("POST", "/stored/8", "abc", @["stored ''"])

suite "the request of a WebSocket (#525)":
  proc wants(verb: string): seq[string] =
    for (what, n) in {"accepted": 1, "m": 2, "closed": 1}:
      for _ in 1 .. n: result.add what & " " & expected(verb, "socket", "")
  # So long that they lie over the request's own bytes, if in one buffer.
  let message = buildFrame(0x1, "m" & repeat('.', 2000))

  test "h1":
    forget()
    let s = connectTimeout(srv.port, 5000)
    s.send("GET /socket/7?q=1 HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nX-B: 2\r\n" &
           "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
           "Sec-WebSocket-Key: " & wsTestKey & "\r\nSec-WebSocket-Version: 13\r\n" &
           "\r\n" & message)
    check until(proc (): bool = noted().len == 2)
    s.send(message)
    check until(proc (): bool = noted().len == 3)
    s.close()
    check until(proc (): bool = noted().len == 4)
    check noted() == wants("GET")

  test "h2":
    forget()
    var c = newH2TestConn(srv.port)
    check c.extendedConnect(1, "/socket/7?q=1", {"x-a": "1", "x-b": "2"}) == "200"
    c.sendData(1, message)
    c.sendData(1, message)
    check until(proc (): bool = noted().len == 3)
    c.close()
    check until(proc (): bool = noted().len == 4)
    check noted()[0 .. 2] == wants("CONNECT")[0 .. 2]    # its stream is gone by then

proc reset(s: Socket) =
  ## End the connection at once: a FIN alone may be from a client that waits.
  var hard = TLinger(l_onoff: 1, l_linger: 0)
  discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,
                     SockLen(sizeof(hard)))
  s.close()

suite "a request whose client left (#492)":
  test "it stays readable, but for its body":
    forget()
    let s = connectTimeout(srv.port, 5000)
    s.send("POST /late/left/7 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
    check until(proc (): bool = noted().len == 1)
    s.reset()
    check until(proc (): bool = noted().len == 2)
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, {":method": "POST", ":scheme": "http", ":authority": "x",
                     ":path": "/late/left/7"}, endStream = false)
    f.addData(1, "abc", endStream = true)
    c.sendRaw(f)
    check until(proc (): bool = noted().len == 3)
    c.sendRst(1)
    check until(proc (): bool = noted().len == 4)
    c.close()
    let want = "left POST /late/left/7 id=7 body="
    check noted() == @["here", want, "here", want]

  test "it stays readable when the whole connection ends":
    let want = @["here", "left POST /late/left/7 id=7 body="]
    forget()
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, {":method": "POST", ":scheme": "http", ":authority": "x",
                     ":path": "/late/left/7"}, endStream = false)
    f.addData(1, "abc", endStream = true)
    c.sendRaw(f)
    check until(proc (): bool = noted().len == 1)
    c.close()
    check until(proc (): bool = noted().len == 2)
    check noted() == want
    when not defined(plainHttp):
      forget()
      let q = h3Connect(int(tls.port))
      discard q.start(headers(request("POST", "/late/left/7")) & data("abc"))
      check q.waitFor(10, noted().len == 1)
      q.send(q.control, frame(4, ""))        # a second SETTINGS: the server closes it
      check q.waitFor(10, noted().len == 2)
      q.close()
      check noted() == want

  test "nor is its body kept if it leaves in the middle of the response (#492)":
    let want = @["left POST /half/7 id=7 body="]
    template left(name: string, response: untyped) =
      checkpoint name
      forget()
      response
      check until(proc (): bool = noted().len == 1)
      check noted() == want
    left "h1":
      let s = connectTimeout(srv.port, 5000)
      s.send("POST /half/7 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
      check s.recv(12, 5000) == "HTTP/1.1 200"
      s.reset()
    left "h2":
      h2("POST", "/half/7", "abc", proc () = discard)
    when not defined(plainHttp):
      left "h3":
        let c = h3Connect(int(tls.port))
        let id = c.start(headers(request("POST", "/half/7")) & data("abc"))
        check c.waitFor(10, c.answer(id).body == "ok")
        c.send(c.control, data("not here"))     # an error that ends the connection
        check c.waitFor(10, c.closed != -1)
        c.close()

proc kept(): tuple[entries, left, answered: int] =
  let s = connectTimeout(srv.port, 5000)
  defer: s.close()
  s.send("GET /kept HTTP/1.1\r\nHost: x\r\n\r\n")
  let n = s.readHttpResponse().body.splitWhitespace
  (parseInt(n[0]), parseInt(n[1]), parseInt(n[2]))

proc post(path, body: string) =
  let s = connectTimeout(srv.port, 5000)
  defer: s.close()
  s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\nContent-Length: " &
         $body.len & "\r\n\r\n" & body)
  check "200" in s.readHttpResponse().head

proc release() =
  ## Let every handler that waits go on; nothing is left of their requests.
  gate.store true
  check until(proc (): bool = waiting.load == 0, 20_000)
  check until(proc (): bool = kept() == (0, 0, 0))
  gate.store false

suite "a loop over the header fields with an await in it (#524)":
  proc ask(c: var H2TestConn, sid: uint32, id, a, b: string) =
    var f = ""
    f.addRequest(sid, {":method": "GET", ":scheme": "http", ":authority": "x",
                       ":path": "/late-fields/" & id, "x-a": a, "x-b": b})
    c.sendRaw(f)

  test "while the client opens more streams":
    forget()
    var c = newH2TestConn(srv.port)
    c.ask(1, "8", "o", "k")
    for i in 1 .. 60: c.ask(uint32(1 + 2 * i), "9", "-", "-")
    check until(proc (): bool = noted().len == 1)
    check noted() == @["fields ok"]
    c.close()
    check until(proc (): bool = kept() == (0, 0, 0))

  test "while the client resets this one and opens others":
    forget()
    var c = newH2TestConn(srv.port)
    c.ask(1, "8", "o", "k")
    sleep(50)
    c.sendRst(1)
    for i in 1 .. 60: c.ask(uint32(1 + 2 * i), "9", "-", "-")
    check until(proc (): bool = noted().len == 1)
    check noted() == @["fields ok"]
    c.close()
    check until(proc (): bool = kept() == (0, 0, 0))

suite "what is kept of requests that are over is bounded (#492)":
  const
    clients = 3
    streams = 200
    requests = clients * streams              # their fields: 7 MB
  proc leaveOpen() =
    ## Many requests to a slow handler, by clients that then leave.
    waiting.store 0; readable.store 0; unread.store 0
    for _ in 1 .. clients:
      let before = waiting.load
      var c = newH2TestConn(srv.port)
      var f = ""
      for i in 0 ..< streams:
        f.addRequest(uint32(2 * i + 1), {":method": "POST", ":scheme": "http",
          ":authority": "x", ":path": "/gated", "x-big": repeat('b', 12_000)},
          endStream = true)
      c.sendRaw(f)
      check until(proc (): bool = waiting.load == before + streams, 20_000)
      c.close()

  test "the fields of requests whose client left":
    leaveOpen()
    check until(proc (): bool = kept().entries * 12_000 > keptLeftMax div 2, 20_000)
    let now = kept()
    check now.left <= keptLeftMax
    check now.left > now.entries * 12_000
    check now.answered == 0
    # They do not take the room of a request that was answered.
    forget()
    post("/late/7?q=1", "abc")
    check until(proc (): bool = noted().len == 1)
    check "body=abc" in noted()[0]
    release()
    check readable.load == now.entries
    check unread.load == requests - now.entries      # and none reads in part

  test "answered requests, the body included":
    waiting.store 0; readable.store 0; unread.store 0
    let body = repeat('a', 1024 * 1024)
    for _ in 1 .. 24: post("/answered", body)
    check until(proc (): bool = waiting.load == 24)
    let now = kept()
    check now.answered in keptAnsweredMax div 2 .. keptAnsweredMax
    check now.answered > now.entries * body.len
    # Middleware on the stack finds its request all the same.
    forget()
    let long = repeat('m', 2 * body.len)
    post("/plain/7?q=1", long)
    check until(proc (): bool = noted().len == 1)
    check ("body=" & long) in noted()[0]
    check kept() == now
    release()
    check readable.load == now.entries
    check unread.load == 24 - now.entries

  test "one alone is kept whatever its size":
    waiting.store 0; readable.store 0; unread.store 0
    post("/answered", repeat('a', keptAnsweredMax + 1))
    check until(proc (): bool = waiting.load == 1)
    check kept().entries == 1
    release()
    check readable.load == 1

  test "a server that closes does not wait for them":
    leaveOpen()                    # these handlers never end

srv.close()
when not defined(plainHttp):
  tls.close()
  removeDir(certs.cert.parentDir)
echo "request after send ok"
