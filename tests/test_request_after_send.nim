## The request stays readable for as long as its handler runs (#492): in
## middleware after the handler answered, after an `await`, and in `onError` when
## the handler raises behind its response. On HTTP/2 the stream, and the request
## with it, was gone once the response was sent. Run with `-d:vortexChronos` too.

import std/[unittest, net, httpcore, strutils, locks, os, tables]
import vortex/[settings, server, routing, lifecycle]
import vortex/request except blocking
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
proc raising(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok")
  raise newException(ValueError, "behind the answer")
proc late(req: Request, res: Response) {.async.} =
  res.send(Http200, "ok")
  await sleepAsync(300)
  note "after " & req.describe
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
app.post("/store/{id}", store)
app.post("/stored/{id}", readStored)
app.post("/sink/{id}", sink, streaming = true)
app.post("/late/left/{id}", left)
app.get("/plain/{id}", plain)
app.post("/plain/{id}", plain)
app.post("/parts/{id}", parts)
app.post("/raising/{id}", raising)
app.post("/late/{id}", late)
app.post("/late-raising/{id}", lateRaising)

var config = initVortexConfig(numThreads = 1, workerThreads = 1)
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
    test "nothing is left once the handler is done":
      exchange.expect("POST", "/store/7", "abc", @[])
      exchange.expect("POST", "/stored/8", "abc", @["stored ''"])

suite "a request whose client left (#492)":
  test "it stays readable, but for its body":
    forget()
    let s = connectTimeout(srv.port, 5000)
    s.send("POST /late/left/7 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
    check until(proc (): bool = noted().len == 1)
    var hard = TLinger(l_onoff: 1, l_linger: 0)     # a reset, as a FIN alone may
    discard setsockopt(s.getFd, SOL_SOCKET, SO_LINGER, addr hard,   # be a client
                       SockLen(sizeof(hard)))                       # that waits
    s.close()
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

srv.close()
when not defined(plainHttp):
  tls.close()
  removeDir(certs.cert.parentDir)
echo "request after send ok"
