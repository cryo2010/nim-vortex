import std/[unittest, net, httpcore, strutils, tables, os, posix]
import std/httpclient except Response
import vortex/[settings, request, server]
import ./helper

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.url.path
  of "/":
    res.send(Http200, "Hello, World!")
  of "/echo":
    res.send(Http200, req.body, @[("Content-Type", req.header("Content-Type"))])
  of "/headers":
    res.send(Http200, req.header("X-Probe"))
  of "/qs":
    var parts: seq[string]
    parts.add "path=" & req.url.path
    for key in ["a", "b", "sp"]:
      if key in req.query:
        parts.add key & "=" & req.query[key]
    res.send(Http200, parts.join("|"))
  of "/nm":
    # Bodiless status: must go out with no Content-Length/Content-Type
    # and no body, but keep the validator (RFC 9110 8.6).
    res.send(Http304, "", @{"ETag": "\"v1\""})
  of "/slow":
    # Deferred (worker) response: the reply is produced off the loop thread.
    req.blocking:
      sleep(120)
      res.send(Http200, "slow done")
  of "/double":
    # Regression (R3): a worker body that sends twice must be idempotent. The
    # second send must not push another response (pipeline corruption + pin
    # double-decrement). First send wins; the duplicate is dropped.
    req.blocking:
      res.send(Http200, "first")
      res.send(Http200, "second")
  of "/boom":
    raise newException(ValueError, "handler exploded")
  of "/never": discard
  of "/streamhead":
    # Streamed route with no declared length (chunked on a GET). A HEAD to it
    # must still get its head (#410); write is a no-op and finish harmless.
    res.sendHead(Http200, "text/plain")
    res.write("streamed body")
    res.finish()
  else:
    res.send(Http404, "not found")

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 2, headerTimeout = 2, keepAliveTimeout = 2, responseTimeout = 2, maxBodySize = 64 * 1024)).start(0)

let port = srv.port
let base = "http://127.0.0.1:" & $port

suite "http/1.1 integration":
  test "basic GET":
    var client = newHttpClient()
    defer: client.close()
    let resp = client.get(base & "/")
    check resp.code == Http200
    check resp.body == "Hello, World!"
    check resp.headers["content-length"] == "13"
    check resp.headers.hasKey("date")

  test "404":
    var client = newHttpClient()
    defer: client.close()
    check client.get(base & "/nope").code == Http404

  test "POST echo":
    var client = newHttpClient()
    defer: client.close()
    client.headers = newHttpHeaders({"Content-Type": "application/json"})
    let resp = client.post(base & "/echo", body = """{"a":1}""")
    check resp.code == Http200
    check resp.body == """{"a":1}"""
    check resp.headers["content-type"] == "application/json"

  test "query string parsing (lazy, cached)":
    var client = newHttpClient()
    defer: client.close()
    check client.getContent(base & "/qs?a=1&b=two&sp=hello%20world+x") ==
      "path=/qs|a=1|b=two|sp=hello world x"
    # repeated access + no query at all
    check client.getContent(base & "/qs") == "path=/qs"
    # duplicate keys: last wins
    check client.getContent(base & "/qs?a=first&a=second") ==
      "path=/qs|a=second"
    # root with query still routes (url.path strips it)
    check client.getContent(base & "/?x=1") == "Hello, World!"

  test "request header readable":
    var client = newHttpClient()
    defer: client.close()
    client.headers = newHttpHeaders({"X-Probe": "zap"})
    check client.get(base & "/headers").body == "zap"

  test "keep-alive reuses connection":
    var client = newHttpClient()
    defer: client.close()
    for i in 0 ..< 5:
      check client.get(base & "/").body == "Hello, World!"

  test "HEAD has no body but correct length":
    let resp = rawExchange(port,
      "HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check "200" in resp
    check "Content-Length: 13" in resp
    check not resp.endsWith("Hello, World!")

  test "a HEAD that the loop answers with an error has no body (#463)":
    for (target, fields, status) in [("/boom", "", "500"), ("/never", "", "503"),
                                     ("/", "Content-Length: 99999999\r\n", "413")]:
      let resp = rawExchange(port, "HEAD " & target & " HTTP/1.1\r\nHost: x\r\n" &
                             fields & "\r\n", timeoutMs = 10_000)
      check resp.startsWith("HTTP/1.1 " & status)
      check "Content-Length: " in resp
      check resp.endsWith("\r\n\r\n")
    # A broken request right behind a HEAD is not one itself.
    let resp = rawExchange(port, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTQ\r\n\r\n",
                           timeoutMs = 10_000)
    check resp.endsWith("\r\n\r\n400 Bad Request")

  test "HEAD on a streamed route without contentLength gets its head (#410)":
    # sendHead with no length used to mark the request answered before its
    # HEAD fallback ran, so the fallback was a no-op and nothing reached the
    # wire. A GET on the same keep-alive connection checks framing stays sane.
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("HEAD /streamhead HTTP/1.1\r\nHost: x\r\n\r\n")
    let head = s.recvAvailable(1000)
    check head.startsWith("HTTP/1.1 200")
    check "Content-Type: text/plain" in head
    # The head a GET gets: chunked, and no Content-Length (RFC 9110 8.6 forbids
    # one that differs from the GET's; it used to say 0).
    check "Transfer-Encoding: chunked" in head
    check "Content-Length" notin head
    check "streamed body" notin head
    check head.endsWith("\r\n\r\n")         # headers only, no body
    s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    let next = s.recvUntilClose(1000)
    check next.startsWith("HTTP/1.1 200")
    check next.endsWith("Hello, World!")
    check "streamed body" notin next

  test "HTTP/1.0 HEAD on a streamed route without contentLength (#410)":
    let resp = rawExchange(port, "HEAD /streamhead HTTP/1.0\r\nHost: x\r\n\r\n",
                           timeoutMs = 1000)
    check resp.startsWith("HTTP/1.1 200")
    check "Connection: close" in resp
    check "Content-Length" notin resp          # close-delimited, like the GET
    check "Transfer-Encoding" notin resp
    check "streamed body" notin resp
    check resp.endsWith("\r\n\r\n")

  test "pipelined requests answered in order":
    let resp = rawExchange(port,
      "GET / HTTP/1.1\r\nHost: x\r\n\r\n" &
      "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n" &
      "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check resp.count("HTTP/1.1 200") == 2
    check resp.count("HTTP/1.1 404") == 1
    check resp.find("404") > resp.find("200")

  test "chunked upload":
    let resp = rawExchange(port,
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\n" &
      "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" &
      "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    check "200" in resp
    check resp.endsWith("hello world")

  test "expect 100-continue":
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n" &
           "Expect: 100-continue\r\nConnection: close\r\n\r\n")
    const interim = "HTTP/1.1 100 Continue\r\n\r\n"
    check s.recvAvailable(1000) == interim
    s.send("hello")
    let rest = s.recvUntilClose(1000)
    check "200" in rest
    check rest.endsWith("hello")

  test "malformed request gets 400 and close":
    let resp = rawExchange(port, "NOT A REQUEST\r\n\r\n")
    check "HTTP/1.1 4" in resp or "HTTP/1.1 501" in resp
    check "Connection: close" in resp

  test "oversized body gets 413":
    let resp = rawExchange(port,
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n")
    check "413" in resp

  test "oversized header delivers 431 before close (lingering close)":
    # The header exceeds the limit while its bytes are still unread; the
    # lingering close drains the peer so the 431 reaches the client
    # instead of being RST-truncated. (No competing load here, so the
    # delivery is deterministic.)
    let resp = rawExchange(port,
      "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " & repeat('a', 20000) & "\r\n\r\n")
    check "431" in resp

  test "304 has no Content-Length/Content-Type/body but keeps validator":
    let resp = rawExchange(port,
      "GET /nm HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check "HTTP/1.1 304" in resp
    check "Content-Length" notin resp
    check "Content-Type" notin resp
    check "ETag: \"v1\"" in resp
    check resp.endsWith("\r\n\r\n")         # nothing after the headers

  test "304 on a keep-alive connection does not desync the stream":
    # No Content-Length must not mean "read body until close": a second
    # request on the same socket must still get its own answer.
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("GET /nm HTTP/1.1\r\nHost: x\r\n\r\n")
    check "304" in s.recvAvailable(1000)
    s.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check s.recvUntilClose(1000).endsWith("Hello, World!")

  test "handler exception gives 500":
    let resp = rawExchange(port, "GET /boom HTTP/1.1\r\nHost: x\r\n\r\n")
    check "HTTP/1.1 500" in resp

  test "worker double-send is idempotent (R3: no duplicate response)":
    # Keep-alive (no Connection: close) so a duplicate response has somewhere to
    # land: with the bug the second send lands as a second response on the open
    # connection; the fix drops it, so exactly one response goes out.
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("GET /double HTTP/1.1\r\nHost: x\r\n\r\n")
    let resp = s.recvUntilClose(700)         # quiet gap, then the keep-alive idle
    check "first" in resp
    check "second" notin resp                # the duplicate send is dropped
    check resp.count("HTTP/1.1 200") == 1    # exactly one response, not two

  test "half-closed client still gets a deferred (worker) response":
    # Regression: after the client half-closes its write side (SHUT_WR) while a
    # worker response is in flight, the loop unregisters the fd rather than
    # busy-spinning on the persistent EOF; it must still deliver the response and
    # then close (re-arming the fd only to flush).
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    s.send("GET /slow HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
    check posix.shutdown(s.getFd, SHUT_WR) == 0    # request done; only read now
    var resp = ""
    var chunk = s.recv(4096, timeout = 3000)
    while chunk.len > 0:
      resp.add chunk
      chunk = s.recv(4096, timeout = 3000)
    check "HTTP/1.1 200" in resp
    check "slow done" in resp

  test "idle connection times out":
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", port)
    check s.waitForClose()

var capSrv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, maxRequestsPerSocket = 3)).start(0)

suite "maxRequestsPerSocket":
  test "connection is closed after the request cap":
    # Five pipelined keep-alive requests, but only three are served; the
    # third carries Connection: close and the socket closes after it.
    var req = ""
    for i in 0 ..< 5:
      req.add "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    let resp = rawExchange(capSrv.port, req)
    check resp.count("HTTP/1.1 200") == 3
    check "Connection: close" in resp

  test "requests below the cap keep the connection alive":
    let s = newSocket(buffered = false)
    defer: s.close()
    s.connect("127.0.0.1", capSrv.port)
    for i in 0 ..< 2:                 # under the cap of 3
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
      check "200" in s.recvAvailable(1000)
    # Connection is still open (not closed by the cap).
    check not s.waitForClose(tries = 2, stepMs = 200)

capSrv.close()
srv.close()
echo "server shut down cleanly"
