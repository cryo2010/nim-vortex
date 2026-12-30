## res.headers: pending response headers set from middleware or a handler,
## merged into the eventual send (the send call's headers win per name).

import std/[unittest, net, strutils, os, osproc, tables]
import std/httpclient except Response
import vortex/[settings, lifecycle, request, server, routing]
import ./helper

proc poweredBy(next: RequestHandler): RequestHandler =
  # middleware sets a header before the handler runs (the primary use case)
  let inner = next
  proc(req: Request, res: Response) {.gcsafe.} =
    res.headers["X-Powered-By"] = "vortex"
    inner(req, res)

proc plain(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "hi")                       # keeps text/plain + X-Powered-By

proc html(req: Request, res: Response) {.gcsafe.} =
  res.headers["Content-Type"] = "text/html"     # overrides the auto text/plain
  res.send(Http200, "<p>hi</p>")

proc override(req: Request, res: Response) {.gcsafe.} =
  # handler's send arg wins over the middleware's pending value
  res.send(Http200, "hi", @[("X-Powered-By", "handler")])

proc cookies(req: Request, res: Response) {.gcsafe.} =
  res.headers.add("Set-Cookie", "a=1")          # duplicates preserved
  res.headers.add("Set-Cookie", "b=2")
  res.send(Http200, "ok")

proc echoReq(req: Request, res: Response) {.gcsafe.} =
  # req.headers[name] matches the res.headers[name] shape (read-only,
  # case-insensitive); "has" via `in`.
  let present = if "x-custom" in req.headers: "yes" else: "no"
  res.send(Http200, req.headers["X-Custom"] & "|" & present)

proc r301(req: Request, res: Response) {.gcsafe.} = res.redirect("/dest", permanent = true)
proc r302(req: Request, res: Response) {.gcsafe.} = res.redirect("/dest")
proc r307(req: Request, res: Response) {.gcsafe.} = res.redirect("/dest", preserveMethod = true)
proc r308(req: Request, res: Response) {.gcsafe.} =
  res.redirect("/dest", permanent = true, preserveMethod = true)

const own = @[("Date", "Thu, 01 Jan 1970 00:00:00 GMT"), ("Server", "origin")]

proc ownDate(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "x", own)
proc ownDateStream(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http200, headers = own)
  res.write("x")
  res.finish()
proc streamed204(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http204, headers = @[("X-A", "1")])
  res.write("never sent")
  res.finish()
proc streamed304(req: Request, res: Response) {.gcsafe.} =
  res.sendHead(Http304, "text/plain", @[("ETag", "\"v\"")], contentLength = 100)
  res.finish()

proc notFinal(req: Request, res: Response) {.gcsafe.} =
  let code = parseInt(req.query["code"])
  case req.query["how"]
  of "send": res.send(code, "x")
  of "empty": res.send(code)
  of "head":
    res.sendHead(HttpCode(code), "text/plain")
    res.write("x")
    res.finish()
  else:
    req.blocking(code): res.send(code, "x")

proc raising(req: Request, res: Response) {.gcsafe.} =
  res.headers["X-Request-Id"] = "r1"
  res.headers["Vary"] = "Origin"
  raise newException(ValueError, "boom")

var rt = newRouter()
rt.get("/raising", raising)
rt.post("/raising", raising, streaming = true)
rt.get("/not-final", notFinal)
rt.use(poweredBy)
rt.get("/plain", plain)
rt.get("/html", html)
rt.get("/override", override)
rt.get("/cookies", cookies)
rt.get("/echo-req", echoReq)
rt.get("/own-date", ownDate)
rt.get("/own-date-stream", ownDateStream)
rt.get("/s204", streamed204)
rt.get("/s304", streamed304)
rt.get("/r301", r301)
rt.get("/r302", r302)
rt.get("/r307", r307)
rt.get("/r308", r308)

let config = initVortexConfig(numThreads = 1, securityHeaders = true,
                              onError = proc (info: RequestInfo, e: ref Exception)
                                {.gcsafe, raises: [].} = discard)
var srv = newVortex(rt.toHandler, config, rt.streamPredicate).start(0)
let base = "http://127.0.0.1:" & $srv.port

suite "res.headers":
  test "middleware-set header rides along with the response":
    var c = newHttpClient()
    defer: c.close()
    let r = c.get(base & "/plain")
    check r.headers["x-powered-by"] == "vortex"
    check "text/plain" in r.headers["content-type"]   # auto CT still applied

  test "res.headers Content-Type overrides the auto default (no duplicate)":
    var c = newHttpClient()
    defer: c.close()
    let r = c.get(base & "/html")
    check "text/html" in r.headers["content-type"]
    check "text/plain" notin r.headers["content-type"]
    check r.headers.table["content-type"].len == 1    # exactly one CT header

  test "send-call headers override pending res.headers per name":
    var c = newHttpClient()
    defer: c.close()
    check c.get(base & "/override").headers["x-powered-by"] == "handler"

  test "add keeps duplicate headers (two Set-Cookie)":
    var c = newHttpClient()
    defer: c.close()
    check c.get(base & "/cookies").headers.table["set-cookie"].len == 2

  test "req.headers[name] reads request headers, case-insensitively":
    var c = newHttpClient()
    defer: c.close()
    c.headers = newHttpHeaders({"X-Custom": "hello"})
    check c.getContent(base & "/echo-req") == "hello|yes"

  test "req.headers[name] is '' and not-present when the header is absent":
    var c = newHttpClient()
    defer: c.close()
    check c.getContent(base & "/echo-req") == "|no"

  test "res.headers works over HTTP/2 (h2c)":
    let (output, rc) = execCmdEx(
      "curl -s -D - -o /dev/null --http2-prior-knowledge " & base & "/plain")
    check rc == 0
    check "x-powered-by: vortex" in output.toLowerAscii

# The heads of two responses on one HTTP/1.1 connection: the second proves that
# the first ended where the client thinks it did.
proc h1Head(path: string): string =
  let raw = rawExchange(srv.port,
    "GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n" &
    "GET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 3000)
  check raw.endsWith("\r\n\r\nhi")
  let second = raw.rfind("HTTP/1.1 200")
  raw[0 ..< second].toLowerAscii
proc h2Head(path: string): string =
  let (o, rc) = h2curl("-m 10 -D - -o /dev/null " & base & path)
  check rc == 0
  o.toLowerAscii

suite "what a proxy passes on (#432)":
  test "the application's Date and Server replace the automatic ones":
    for path in ["/own-date", "/own-date-stream"]:
      for head in [h1Head(path), h2Head(path)]:
        check head.count("\ndate:") == 1
        check "date: thu, 01 jan 1970" in head
        check head.count("\nserver:") == 1
        check "server: origin" in head
    check h1Head("/plain").count("\ndate:") == 1

  test "a streamed 204 or 304 has no body and no body framing":
    let r204 = h1Head("/s204")
    check r204.startsWith("http/1.1 204")
    check "x-a: 1" in r204
    check r204.endsWith("\r\n\r\n")
    let r304 = h1Head("/s304")
    check r304.startsWith("http/1.1 304")
    check "etag: \"v\"" in r304
    check r304.endsWith("\r\n\r\n")
    for head in [r204, r304, h2Head("/s204"), h2Head("/s304")]:
      check "transfer-encoding" notin head
      check "content-length" notin head
      check "\ncontent-type" notin head
    check " 204" in h2Head("/s204")

suite "the 500 for a handler that raises (#497)":
  proc checkHead(head: string) =
    checkpoint head
    check " 500" in head.splitLines[0]
    check "\nx-request-id: r1" in head
    check "\nx-powered-by: vortex" in head     # from a middleware
    check "\nvary: origin" in head
    check "\nx-content-type-options: nosniff" in head
  test "has what is in res.headers, and HTTP/1.1 goes on with the connection":
    checkHead h1Head("/raising")              # and the next request is answered
    checkHead h2Head("/raising")
    checkHead h2Head("/raising -d body")
  test "is sent before the body of a streaming route is in":
    let s = connectTimeout(srv.port)
    defer: s.close()
    s.send("POST /raising HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nabc")
    let r = s.readHttpResponse()
    checkHead r.head.toLowerAscii
    check "connection: close" in r.head.toLowerAscii
    check s.waitForClose()
  test "over HTTP/3":
    let curl = findH3Curl()
    if curl.len == 0: skip()
    else:
      let (cert, key) = makeCertPair("vortex_raise_h3_")
      var c3 = config
      c3.certFile = cert
      c3.keyFile = key
      withServer(rt.toHandler, c3, srv3):
        let (o, rc) = h3curl(curl, "-D - -o /dev/null https://localhost:" &
                             $srv3.port & "/raising")
        check rc == 0
        checkHead o.toLowerAscii
      removeDir(cert.parentDir)

suite "a status that ends no request (#495)":
  test "is answered 500, on HTTP/1.1 and HTTP/2":
    for code in ["100", "103", "101", "0", "99"]:
      for how in ["send", "empty", "head", "blocking"]:
        let path = "/not-final?how=" & how & "&code=" & code
        checkpoint path
        check h1Head(path).startsWith("http/1.1 500")
        check " 500" in h2Head(path).splitLines[0]

suite "redirect status codes":
  test "302 default (temporary, may downgrade to GET)":
    var c = newHttpClient(maxRedirects = 0)
    defer: c.close()
    let r = c.get(base & "/r302")
    check r.status.startsWith("302")
    check r.headers["location"] == "/dest"
  test "301 with permanent":
    var c = newHttpClient(maxRedirects = 0)
    defer: c.close()
    check c.get(base & "/r301").status.startsWith("301")
  test "307 with preserveMethod (keeps method + body)":
    var c = newHttpClient(maxRedirects = 0)
    defer: c.close()
    check c.get(base & "/r307").status.startsWith("307")
  test "308 with permanent + preserveMethod":
    var c = newHttpClient(maxRedirects = 0)
    defer: c.close()
    check c.get(base & "/r308").status.startsWith("308")

srv.close()
echo "res.headers ok"
