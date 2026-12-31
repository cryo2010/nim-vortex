## Forwarded-header resolution (X-Forwarded-Proto/-Host/-For, or RFC 7239
## Forwarded): believed only from a peer in settings.trustedProxies, ignored
## otherwise (fail-safe), and only the family settings.forwardedHeaders names.
## Raw sockets so arbitrary headers reach the server. The test client is the
## trusted proxy: it sends what a proxy makes of a client's forged headers.

import std/[unittest, net, strutils, httpcore, tables, os]
import vortex/[settings, request, server, routing]
import ./h2client
when not defined(plainHttp): import ./helper

proc info(req: Request, res: Response) {.gcsafe.} =
  # scheme | host | clientIp | isSecure
  res.send(Http200, req.scheme & "|" & req.host & "|" & req.clientIp &
                    "|" & $req.isSecure)

let rt = newRouter()
rt.get("/i", info)

proc chain(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.forwardedFor.join("|"))

rt.get("/chain", chain)

proc onWorker(req: Request, res: Response) {.gcsafe.} =
  req.blocking: info(req, res)

rt.get("/worker", onWorker)

# Trusts the loopback the test client connects from -> forwarded headers honored.
var trustSrv = newVortex(rt.toHandler,
  initVortexConfig(numThreads = 1, trustedProxies = @["127.0.0.1"])).start(0)
# The same, for a proxy that writes RFC 7239 Forwarded.
var rfcSrv = newVortex(rt.toHandler,
  initVortexConfig(numThreads = 1, trustedProxies = @["127.0.0.1", "10.0.0.0/8"],
                   forwardedHeaders = ForwardedHeaders.Forwarded)).start(0)
# No trustedProxies -> forwarded headers ignored (default, fail-safe).
var openSrv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)

proc raw(port: Port, extra: string, path = "/i"): string =
  let s = newSocket()
  defer: s.close()
  s.connect("127.0.0.1", port)
  s.send("GET " & path & " HTTP/1.1\r\nHost: direct.example\r\nConnection: close\r\n" &
         extra & "\r\n")
  var chunk = s.recv(65536, timeout = 2000)
  while chunk.len > 0:
    result.add chunk
    chunk = s.recv(65536, timeout = 2000)

proc body(resp: string): string =
  let i = resp.find("\r\n\r\n")
  if i >= 0: resp[i+4 .. ^1] else: ""

suite "forwarded headers from a trusted proxy":
  test "X-Forwarded-Proto/-Host/-For are honored":
    let b = raw(trustSrv.port,
      "X-Forwarded-Proto: https\r\nX-Forwarded-Host: app.example\r\n" &
      "X-Forwarded-For: 203.0.113.5\r\n").body
    check b == "https|app.example|203.0.113.5|true"

  test "X-Forwarded-For peels trusted hops (rightmost-untrusted wins)":
    # client -> proxy(203.0.113.9) -> us; last hop 127.0.0.1 is trusted, peeled.
    let b = raw(trustSrv.port,
      "X-Forwarded-For: 203.0.113.5, 203.0.113.9, 127.0.0.1\r\n").body
    check b.split("|")[2] == "203.0.113.9"   # first untrusted from the right

  test "X-Forwarded-For with a port or brackets yields the bare IP":
    for (chain, ip) in {
        "203.0.113.5:5001": "203.0.113.5",
        "6.6.6.6, 203.0.113.5:5001, 127.0.0.1:77": "203.0.113.5",
        "6.6.6.6, 127.0.0.1:77": "6.6.6.6",
        "[2001:db8::1]:77": "2001:db8::1",
        "[2001:db8::1], 127.0.0.1": "2001:db8::1",
        "2001:db8::1": "2001:db8::1",
        "unknown, 127.0.0.1": "unknown"}:
      checkpoint chain
      check raw(trustSrv.port, "X-Forwarded-For: " & chain & "\r\n").body.split("|")[2] == ip
    # The list itself is as it was sent.
    check raw(trustSrv.port, "X-Forwarded-For: 6.6.6.6:1, [::1]:2\r\n", "/chain").body ==
      "6.6.6.6:1|[::1]:2"

  test "the proxy's own X-Forwarded-For line counts, after the client's":
    # What HAProxy's `option forwardfor` makes of a client that sends the header.
    let forged = "X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-For: 203.0.113.5\r\n"
    check raw(trustSrv.port, forged).body.split("|")[2] == "203.0.113.5"
    check raw(trustSrv.port, forged, "/worker").body.split("|")[2] == "203.0.113.5"
    check raw(trustSrv.port, "X-Forwarded-For: 6.6.6.6, 7.7.7.7\r\n" &
      "x-forwarded-for: 203.0.113.5,127.0.0.1\r\n", "/chain").body ==
      "6.6.6.6|7.7.7.7|203.0.113.5|127.0.0.1"

  test "so does what it appended to X-Forwarded-Proto and X-Forwarded-Host":
    for sep in [", ", "\r\nX-Forwarded-Proto: "]:
      check raw(trustSrv.port, "X-Forwarded-Proto: https" & sep & "http\r\n")
        .body.split("|")[0] == "http"
    for sep in [", ", "\r\nX-Forwarded-Host: "]:
      check raw(trustSrv.port, "X-Forwarded-Host: evil.example" & sep &
        "app.example\r\n").body.split("|")[1] == "app.example"
    # An empty one too: what comes before it is still the client's.
    check raw(trustSrv.port, "X-Forwarded-Host: evil.example\r\n" &
      "X-Forwarded-Host:\r\n").body.split("|")[1] == "direct.example"

  test "a client's Forwarded, which the proxy passed on, is not read":
    let forged = "Forwarded: for=6.6.6.6;host=evil.example;proto=https\r\n"
    check raw(trustSrv.port, forged & "X-Forwarded-For: 203.0.113.5\r\n" &
      "X-Forwarded-Proto: http\r\nX-Forwarded-Host: app.example\r\n").body ==
      "http|app.example|203.0.113.5|false"
    check raw(trustSrv.port, forged).body == "http|direct.example|127.0.0.1|false"

suite "forwardedHeaders = Forwarded":
  template fwd(lines: varargs[string]): string =
    var head = ""
    for l in lines: head.add "Forwarded: " & l & "\r\n"
    raw(rfcSrv.port, head).body

  test "for, proto and host are read":
    check fwd("for=203.0.113.5;proto=https;host=fwd.example") ==
      "https|fwd.example|203.0.113.5|true"
    check fwd("For=\"[2001:db8::1]:4711\" ; Proto=HTTPS;host=\"h:8443\"") ==
      "https|h:8443|2001:db8::1|true"

  test "for= with a port yields the bare IP":
    check fwd("for=\"203.0.113.5:4711\"").split("|")[2] == "203.0.113.5"

  test "a client's element in front of the proxy's does not count":
    const
      forged = "for=6.6.6.6;host=evil.example;proto=https"
      honest = "for=203.0.113.5;host=app.example;proto=http"
      want = "http|app.example|203.0.113.5|false"
    check fwd(forged, honest) == want
    check fwd(forged & ", " & honest) == want
    # Nor is it asked for what the proxy left out.
    check fwd(forged, "for=203.0.113.5") == "http|direct.example|203.0.113.5|false"
    check fwd(forged, "proto=http") == "http|direct.example|127.0.0.1|false"
    check fwd(forged, "by=127.0.0.1") == "http|direct.example|127.0.0.1|false"

  test "Forwarded: a quoted string is one value, whatever is in it (#573)":
    # A client picks its Host, which a proxy passes on in quotes.
    check raw(rfcSrv.port,
      "Forwarded: for=203.0.113.5;host=\"a,for=6.6.6.6;b\";proto=https\r\n").body ==
      "https|a,for=6.6.6.6;b|203.0.113.5|true"
    check raw(rfcSrv.port,
      "Forwarded: for=203.0.113.5;host=\"a;for=6.6.6.6\"\r\n").body.split("|")[2] ==
      "203.0.113.5"

  test "Forwarded: a quote that the client left open hides no proxy's part":
    # On the client's own line too, with the proxy's on the next: the lines are read as
    # one list, but the quote must not reach across.
    for forged in ["for=\"", "for=6.6.6.6;host=\"", "for=\"6.6.6.6\\", "\"", "\\\"",
                   "for=6.6.6.6, for=\"x\\\"", "for=\"a\", for=6.6.6.6;host=\""]:
      for sep in [", ", ",", "\r\nForwarded: "]:
        for (added, want) in [
            ("for=203.0.113.5", "http|direct.example|203.0.113.5|false"),
            ("for=203.0.113.5;host=\"h:1\";proto=https", "https|h:1|203.0.113.5|true"),
            ("for=\"[2001:db8::1]:4711\";host=\"h\"", "http|h|2001:db8::1|false")]:
          checkpoint forged & sep & added
          check raw(rfcSrv.port, "Forwarded: " & forged & sep & added & "\r\n").body == want
    # Several of the client's lines, and two proxies'.
    check fwd("for=\"6.6.6.6", "host=\"evil", "for=203.0.113.5;proto=https",
              "for=\"10.0.0.7:80\"") == "https|direct.example|203.0.113.5|true"

  test "nor does an escaped quote end the string":
    check fwd("for=203.0.113.5;proto=http;host=\"a\\\",for=6.6.6.6;x=\\\"\"") ==
      "http|a\",for=6.6.6.6;x=\"|203.0.113.5|false"

  test "of a chain of trusted proxies, the outermost says it":
    check fwd("for=6.6.6.6;host=evil.example;proto=http",
              "for=203.0.113.5;host=app.example;proto=https",
              "for=10.0.0.7;host=inner;proto=http") ==
      "https|app.example|203.0.113.5|true"
    check fwd("for=203.0.113.5", "for=10.0.0.7;host=app.example;proto=https") ==
      "https|app.example|203.0.113.5|true"

  test "X-Forwarded-* are not read, but for req.forwardedFor":
    let x = "X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: https\r\n" &
            "X-Forwarded-Host: evil.example\r\n"
    check raw(rfcSrv.port, x).body == "http|direct.example|127.0.0.1|false"
    check raw(rfcSrv.port, x, "/chain").body == "6.6.6.6"
    check raw(rfcSrv.port, x & "Forwarded: for=203.0.113.5\r\n", "/worker").body ==
      "http|direct.example|203.0.113.5|false"

suite "over HTTP/2":
  test "every line counts there too":
    var c = newH2TestConn(trustSrv.port)
    var f = ""
    f.addRequest(1, @[(":method", "GET"), (":scheme", "http"), (":path", "/i"),
      (":authority", "x"), ("x-forwarded-for", "6.6.6.6"),
      ("x-forwarded-for", "203.0.113.5"), ("x-forwarded-proto", "https"),
      ("x-forwarded-proto", "http")])
    c.sendRaw(f)
    check c.streamData(1, proc(acc: string): bool = acc.endsWith("false")) ==
      "http|x|203.0.113.5|false"
    c.close()

when not defined(plainHttp):
  suite "over HTTP/3":
    test "every line counts there too":
      let h3 = findH3Curl()
      if h3.len == 0: skip()
      else:
        let (cert, key) = makeCertPair("vortex_forwarded_")
        let srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1,
          trustedProxies = @["127.0.0.1"], certFile = cert, keyFile = key)).start(0)
        for path in ["/i", "/worker"]:
          let (got, rc) = h3curl(h3, "-H 'X-Forwarded-For: 6.6.6.6' " &
            "-H 'X-Forwarded-For: 203.0.113.5' -H 'X-Forwarded-Proto: http' " &
            "-H 'X-Forwarded-Host: a.test' https://127.0.0.1:" & $srv.port & path)
          check rc == 0
          check got == "http|a.test|203.0.113.5|false"
        srv.close()
        removeDir(cert.parentDir)

suite "forwarded headers without a trusted-proxy policy (ignored)":
  test "a direct client cannot forge scheme/host/for":
    let b = raw(openSrv.port,
      "X-Forwarded-Proto: https\r\nX-Forwarded-Host: evil.example\r\n" &
      "X-Forwarded-For: 203.0.113.5\r\n").body
    check b == "http|direct.example|127.0.0.1|false"   # connection facts only
    let any = newVortex(rt.toHandler, initVortexConfig(numThreads = 1,
      forwardedHeaders = ForwardedHeaders.Forwarded)).start(0)
    check raw(any.port, "Forwarded: for=6.6.6.6;proto=https;host=evil\r\n").body ==
      "http|direct.example|127.0.0.1|false"
    any.close()

trustSrv.close()
rfcSrv.close()
openSrv.close()
echo "forwarded ok"
