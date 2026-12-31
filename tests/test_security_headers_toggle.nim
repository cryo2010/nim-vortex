## settings.securityHeaders: auto-inject the OWASP baseline on every response,
## skipping any header the handler already set. Raw sockets so header reads are
## exact.

import std/[unittest, net, httpcore, strutils]
import vortex/[settings, request, server]

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/plain":
    res.send(Http200, "ok")
  of "/override":                       # handler sets its own X-Frame-Options
    res.send(Http200, "ok", @[("X-Frame-Options", "SAMEORIGIN")])
  of "/stream":
    res.sendHead(Http200, "text/plain")
    discard res.write("chunk")
    res.finish()
  else:
    res.send(Http404)

var onSrv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, securityHeaders = true)).start(0)
var offSrv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1)).start(0)

proc exchange(port: Port, request: string): string =
  let s = newSocket()
  defer: s.close()
  s.connect("127.0.0.1", port)
  s.send(request)
  var chunk = s.recv(65536, timeout = 2000)
  while chunk.len > 0:
    result.add chunk
    chunk = s.recv(65536, timeout = 2000)

proc raw(port: Port, path: string): string =
  port.exchange("GET " & path & " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")

suite "security headers toggle":
  test "baseline is injected when the toggle is on":
    let r = raw(onSrv.port, "/plain")
    check r.find("X-Content-Type-Options: nosniff") >= 0
    check r.find("X-Frame-Options: DENY") >= 0
    check r.find("Referrer-Policy: no-referrer") >= 0
    check r.find("Strict-Transport-Security") < 0   # plaintext server: no HSTS

  test "nothing injected when the toggle is off":
    let r = raw(offSrv.port, "/plain")
    check r.find("X-Content-Type-Options") < 0
    check r.find("X-Frame-Options") < 0

  test "a handler-set header overrides the baseline (no duplicate)":
    let r = raw(onSrv.port, "/override")
    check r.find("X-Frame-Options: SAMEORIGIN") >= 0
    check r.find("X-Frame-Options: DENY") < 0

  test "streaming responses get the baseline too":
    let r = raw(onSrv.port, "/stream")
    check r.find("X-Content-Type-Options: nosniff") >= 0

  test "so do the answers that no handler makes (#554)":
    const get = "GET / HTTP/1.1\r\nHost: h\r\n"
    for (code, request) in {
        "400": "GET / HTTP/1.1\r\n\r\n",
        "413": "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999\r\n\r\n",
        "414": "GET /" & repeat('a', 100_000),
        "431": get & "X: " & repeat('a', 100_000),
        "501": "BREW / HTTP/1.1\r\nHost: h\r\n\r\n",
        "505": "GET / HTTP/3.0\r\nHost: h\r\n\r\n"}:
      checkpoint code
      let r = onSrv.port.exchange(request)
      check r.startsWith("HTTP/1.1 " & code)
      check r.count("X-Content-Type-Options: nosniff\r\n") == 1
      check r.count("X-Frame-Options: DENY\r\n") == 1
      check r.count("Referrer-Policy: no-referrer\r\n") == 1
      check "X-Content-Type-Options" notin offSrv.port.exchange(request)

onSrv.close()
offSrv.close()
echo "security headers toggle ok"
