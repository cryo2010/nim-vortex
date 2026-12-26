## Unit tests of the parts without I/O: header rules, routing, configuration and
## balancing.

import std/[os, strutils, unittest]
import config, headers, pool

const
  client = Client(ip: "192.0.2.7", host: "shop.example:8443", version: 2)
  added: Fields = @[("x-forwarded-for", "192.0.2.7"), ("x-forwarded-host", "shop.example:8443"),
    ("x-forwarded-proto", "https"),
    ("forwarded", "for=192.0.2.7;host=\"shop.example:8443\";proto=https"), ("via", "2 gw")]

suite "request headers":
  test "end-to-end fields pass, in order and with duplicates":
    let f: Fields = @[("Accept", "a"), ("X-A", "1"), ("x-a", "2"), ("X-Empty", "")]
    check requestFields(f, client, "gw") == f & added

  test "hop-by-hop fields and those Connection names stay behind":
    let f: Fields = @[("Connection", "close, X-Private"), ("x-private", "1"), ("Keep-Alive", "1"),
      ("Transfer-Encoding", "chunked"), ("Upgrade", "h2c"), ("HTTP2-Settings", "x"),
      ("Proxy-Authorization", "x"), ("Content-Length", "3"), ("Expect", "100-continue"),
      ("Host", "x"), ("X-Kept", "1")]
    check requestFields(f, client, "gw") == @[("X-Kept", "1")] & added

  test "TE passes only as trailers":
    check requestFields(@[("TE", "gzip, trailers;q=1, trailers")], client, "gw") ==
      @[("te", "trailers")] & added
    check requestFields(@[("te", "gzip")], client, "gw") == added

  test "what the client says about forwarding and identity is dropped":
    var f: Fields
    for name in ["X-Forwarded-For", "x-forwarded-host", "X-Forwarded-Anything", "Forwarded", "X-Real-IP",
                 "X_Forwarded_For", "X_Real_IP", "X-Client-Cert-Subject", "x_client-cert_fingerprint"]:
      f.add (name, "6.6.6.6")
    check requestFields(f, client, "gw") == added

  test "a verified certificate is passed on":
    var c = client
    c.subject = "CN=a\nb"
    c.fingerprint = "ab"
    check requestFields(@[], c, "gw") == added &
      @[("x-client-cert-subject", "CN=a?b"), ("x-client-cert-fingerprint", "ab")]

  test "cookies that HTTP/2 split are joined":
    check requestFields(@[("cookie", "a=1"), ("x", "y"), ("cookie", "b=2")], client, "gw")[0 .. 1] ==
      @[("x", "y"), ("cookie", "a=1; b=2")]

  test "an IPv6 address and a hostile host are quoted":
    let c = Client(ip: "2001:db8::1", host: "a\";for=6.6.6.6", version: 1)
    check requestFields(@[], c, "gw").get("forwarded") ==
      "for=\"[2001:db8::1]\";host=\"a\\\";for=6.6.6.6\";proto=https"

  test "what an origin would not take is found out here":
    check not @[("a", "b")].tooLarge("/", 1024)
    check @[("a", "b".repeat(1000))].tooLarge("/", 1024)
    check @[("a", "b")].tooLarge("/" & "p".repeat(1000), 1024)
    var many: Fields
    for i in 0 ..< 90: many.add ("a", "")
    check not many.tooLarge("/", 16384)
    check (many & many).tooLarge("/", 16384)
    check many.tooLarge("/", 2000)            # HTTP/2 counts 32 bytes a field besides

  test "a WebSocket handshake keeps its subprotocols only":
    let f: Fields = @[("Sec-WebSocket-Key", "x"), ("Sec-WebSocket-Version", "13"),
      ("Sec-WebSocket-Extensions", "x"), ("Sec-WebSocket-Protocol", "chat")]
    check requestFields(f, client, "gw", websocket = true) == @[("Sec-WebSocket-Protocol", "chat")] & added

  test "Via grows, and shows a loop":
    check requestFields(@[("via", "1.1 a"), ("Via", "2 b (c)")], client, "gw").get("via") ==
      "1.1 a, 2 b (c), 2 gw"
    check @[("via", "1.1 a, 1.1 GW (x)")].looped("gw")
    check not @[("via", "1.1 gw2, 1.1 agw")].looped("gw")

suite "response headers and trailers":
  test "the origin's fields pass, except its length, connection and Alt-Svc":
    let f: Fields = @[("Set-Cookie", "a"), ("Set-Cookie", "b"), ("Date", "x"), ("Server", "y"),
      ("Content-Length", "3"), ("Alt-Svc", "h3"), ("Connection", "x-a"), ("X-A", "1")]
    check responseFields(f, "gw", 2) == @[("Set-Cookie", "a"), ("Set-Cookie", "b"), ("Date", "x"),
      ("Server", "y"), ("via", "2 gw")]

  test "a malformed field does not get to the client":
    let bad: Fields = @[("X A", "1"), ("", "1"), ("X-Nul", "a\0b"), ("X-Lf", "a\nb")]
    check responseFields(bad & @[("X-Ok", "caf\xe9\tb")], "gw") == @[("X-Ok", "caf\xe9\tb"), ("via", "1.1 gw")]

  test "trailers cannot frame, authorise or impersonate":
    check trailerFields(@[("X-Sum", "1"), ("Content-Length", "1"), ("Transfer-Encoding", "x"),
      ("Host", "x"), ("Authorization", "x"), ("X-Forwarded-For", "x"), ("X-Client-Cert-Subject", "x"),
      ("X_Forwarded_For", "x"), ("X_Real_IP", "x"), ("x_client-cert_subject", "x"), ("X A", "x"),
      ("Set-Cookie", "x"), ("Trailer", "x")]) == @[("X-Sum", "1")]

  test "only a plain number is a length":
    check declaredLength(@[("Content-Length", "12")]) == 12
    for v in ["", "-1", "+1", "1, 1", "1_0", "99999999999999999999"]:
      check declaredLength(@[("content-length", v)]) == -1

suite "targets and routes":
  test "targets that two servers could read differently are refused":
    for t in ["/", "/a//b/", "/a?x=../y", "/.a/..b/...", "/a%2fb", "/a;b/c", "/%zz", "/%2"]: check t.validTarget
    for t in ["", "*", "a", "http://x/", "/a/../b", "/a/.", "/%2e%2E/b", "/.%2e", "/a b", "/a\tb",
              "/a#b", "/a\\..\\b", "/a/..%2fb", "/a%2F%2e%2E%2fb", "/a/..%5cb", "/a/..;/b", "/a/%2e;x"]: check not t.validTarget

  test "hosts are matched without case and port":
    check "Shop.Example:8443".bareHost == "shop.example"
    check "[2001:DB8::1]:443".bareHost == "[2001:db8::1]"
    check "[2001:db8::1]".bareHost == "[2001:db8::1]"
    check "shop.example.".bareHost == "shop.example"
    check "shop.example.:8443".bareHost == "shop.example"

  test "a path has one route, however it is written":
    for t in ["/admin/x", "/%61dmin/x?q", "//admin//x", "/admin%2Fx", "/%2f%61%64min/x"]:
      check t.routePath == "/admin/x"
    check "/a%20b/%C3".routePath == "/a%20b/%C3"

  test "a rate limit counts an IPv6 network as one client":
    check "192.0.2.7".clientKey == "192.0.2.7"
    check "2001:db8:1:2::1".clientKey == "2001:db8:1:2:ffff::9".clientKey
    check "2001:db8:1:2::1".clientKey != "2001:db8:1:3::1".clientKey
    check "?:".clientKey == "?:"

  let dir = getTempDir() / "gateway-units"
  createDir dir
  for f in ["c", "k"]: writeFile(dir / f, "")
  proc text(routes: string, more = ""): string =
    ("""{"tls": {"cert": "DIR/c", "key": "DIR/k"}, "origins": {"a": {"url": "https://a:1"},
        "b": {"url": "https://b", "http": "h1"}}, "routes": [""" & routes & "]" & more & "}")
      .replace("DIR", dir)

  test "the most specific host wins, then the longest prefix":
    let c = parseConfig(text("""{"origins": ["a"]}, {"prefix": "/api", "origins": ["b"]},
      {"host": "*.example", "origins": ["a", "b"]}, {"host": "shop.example", "prefix": "/x",
      "origins": ["a"]}, {"prefix": "/dir/", "origins": ["a"]}"""))
    for (host, path, want) in [("x", "/", 0), ("x", "/api", 1), ("x", "/api/1", 1), ("x", "/apix", 0),
        ("a.example", "/api", 2), ("example", "/", 0), ("shop.example", "/x/y", 3),
        ("shop.example", "/", 2), ("x", "/dir", 0), ("x", "/dir/a", 4)]:
      check c.findRoute(host, path) == want
    check c.routes[2].origins == @[0, 1]

  test "without a route for it there is none":
    check parseConfig(text("""{"host": "x", "origins": ["a"]}""")).findRoute("y", "/") == -1

  test "mistakes are named":
    template error(t: string): string =
      block:
        var msg = ""
        try: discard parseConfig(t)
        except ConfigError as e: msg = e.msg
        msg
    check "no origin 'c'" in error(text("""{"origins": ["c"]}"""))
    check "unknown key 'prefx'" in error(text("""{"prefx": "/", "origins": ["a"]}"""))
    check "'routes' is missing" in error(text(""))
    check "'name' may have" in error(text("""{"origins": ["a"]}""", """, "name": "a b" """))
    check "'threads' must be 2" in error(text("""{"origins": ["a"]}""", """, "listen": {"threads": 1}"""))
    check "does not exist" in error("""{"tls": {"cert": "/nowhere"}}""")
    check "'maxHeader' must be" in error(text("""{"origins": ["a"]}""", """, "listen": {"maxHeader": 1}"""))
    check "'window' must be" in error(text("""{"origins": ["a"]}""").replace("https://a:1\"", "https://a:1\", \"window\": 1"))
    check "https://host" in error(text("""{"origins": ["a"]}""").replace("https://a:1", "http://a"))
    check "config" in error("{")

suite "balancing":
  test "the least busy available origin is picked":
    var p: Pool
    p.init(3, maxFailures = 2, ejectSeconds = 0.2)
    let first = p.acquire([0, 1, 2])
    let second = p.acquire([0, 1, 2])
    let third = p.acquire([0, 1, 2])
    check first != second and second != third and first != third
    p.release second
    check p.acquire([0, 1, 2]) == second
    check p.acquire([second], avoid = second) == -1

  test "failures in a row eject, for a while; a success in between does not":
    var p: Pool
    p.init(2, maxFailures = 2, ejectSeconds = 0.2)
    p.failed(0, nowNs())
    p.succeeded 0
    p.failed(0, nowNs())
    check p.available(0)
    p.failed(0, nowNs())
    check not p.available(0)
    for _ in 0 ..< 4: check p.acquire([0, 1]) == 1
    sleep 250
    check p.available(0)
    p.failed(0, nowNs())
    check not p.available(0)

  test "requests that fail together are one failure":
    var p: Pool
    p.init(1, maxFailures = 2, ejectSeconds = 0.2)
    let began = nowNs()
    sleep 1
    for _ in 0 ..< 5: p.failed(0, began)
    check p.available(0)
    p.failed(0, nowNs())
    check not p.available(0)
    check p.stats(0).errors == 6

  test "a failed health check takes an origin out until one succeeds":
    var p: Pool
    p.init(1, 2, 0.2)
    check p.checked(0, false)
    check not p.checked(0, false)
    check p.acquire([0]) == -1
    check p.checked(0, true)
    check p.acquire([0]) == 0
