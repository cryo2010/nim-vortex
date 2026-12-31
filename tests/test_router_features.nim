## Router features: automatic OPTIONS (Allow header), duplicate-route detection
## (fail hard at registration), and that an explicit OPTIONS handler wins.

import std/[unittest, net, httpcore, strutils, tables, uri, os, osproc]
import std/httpclient except Response
import vortex/[settings, request, server, routing, cors, lifecycle]
import ./helper, ./h2client
when not defined(plainHttp): import ./tlsclient

proc hRoot(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "root")
proc hCreate(req: Request, res: Response) {.gcsafe.} = res.send(Http201, "made")

var rt = newRouter()
rt.get("/thing", hRoot)
rt.post("/thing", hCreate)

var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

suite "router: automatic OPTIONS":
  test "OPTIONS on a known path is 204 with Allow listing the methods":
    var c = newHttpClient(); defer: c.close()
    let r = c.request(base & "/thing", HttpOptions)
    check r.code == Http204
    let allow = $r.headers["allow"]       # joined form; [] returns a seq view
    check "GET" in allow
    check "POST" in allow
    check "OPTIONS" in allow
    check "HEAD" in allow                 # HEAD is served wherever GET is

  test "405 on a known path lists OPTIONS in Allow":
    var c = newHttpClient(); defer: c.close()
    let r = c.request(base & "/thing", HttpDelete)
    check r.code == Http405
    check "OPTIONS" in $r.headers["allow"]

  test "OPTIONS on an unknown path is 404":
    var c = newHttpClient(); defer: c.close()
    check c.request(base & "/nope", HttpOptions).code == Http404

srv.close()

proc hWhere(req: Request, res: Response) {.gcsafe.} =
  proc told(req: Request): string =
    for (n, v) in req.headers:
      if n.toLowerAscii == "host": result.add " " & v
    doAssert ("Host" in req.headers) == (result.len > 0)
    [req.path, $req.url, req.host, req.scheme, $req.isSecure, req.header("host"),
     req.headers["Host"], req.query.getOrDefault("q")].join("|") & "|" & result
  if req.param("how") == "worker":
    req.blocking: res.send(Http200, req.told)
  else: res.send(Http200, req.told)

var seen: Channel[(string, string, string)]
seen.open()

suite "router: targets that are not a plain path":
  setup:
    var r5 = newRouter()
    r5.use(cors(initCorsOptions(origins = @["https://a.test"])))
    r5.get("/where/:how", hWhere)
    r5.get("/", proc(req: Request, res: Response) {.gcsafe.} = res.send(Http200, req.path))
    r5.get("/:id", hRoot)
    r5.options("/files/*", hRoot)
    var cfg = initVortexConfig(numThreads = 1)
    cfg.onComplete = proc(info: RequestInfo) {.gcsafe.} =
      {.cast(gcsafe).}: seen.send((info.path, info.query, info.header("host")))
    var s5 = newVortex(r5.toHandler, cfg).start(0)
    template ask(head: string): string =
      rawExchange(s5.port, head & "\r\nHost: b.test\r\nConnection: close\r\n\r\n")
  teardown: s5.close()

  test "absolute-form reaches the route, with the host of the target":
    for how in ["loop", "worker"]:
      let r = ask("GET http://a.test:81/where/" & how & "?q=1 HTTP/1.1")
      checkpoint r
      check " 200 " in r.splitLines[0]
      let path = "/where/" & how & "?q=1"
      check r.endsWith([path, path, "a.test:81", "http", "false", "a.test:81",
                        "a.test:81", "1", " a.test:81"].join("|"))
      check seen.recv == ("/where/" & how, "q=1", "a.test:81")

  test "an https target needs TLS, or a trusted proxy that had it (#570)":
    proc answers(port: Port, body: string): string =
      ## With a pipelined request behind it, which is lost.
      rawExchange(port, "GET / HTTP/1.1\r\nHost: a\r\n\r\n" &
        "GET HTTPS://a.test/where/loop HTTP/1.1\r\nHost: a.test\r\n" & body &
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    for body in ["\r\n", "Content-Length: 5\r\n\r\nhello", "Content-Length: 500\r\n\r\n"]:
      let r = s5.port.answers(body)
      checkpoint r
      check r.count("HTTP/1.1 ") == 2
      check "HTTP/1.1 200" in r
      check "HTTP/1.1 421 Misdirected Request" in r
      check seen.recv[0] == "/"
      check seen.recv[0] == "/where/loop"
    cfg.trustedProxies = @["127.0.0.1"]
    var proxied = newVortex(r5.toHandler, cfg).start(0)
    defer: proxied.close()
    let r = proxied.port.answers("X-Forwarded-Proto: https\r\n\r\n")
    checkpoint r
    check r.count("HTTP/1.1 200") == 3
    check "|https|true|" in r
    for path in ["/", "/where/loop", "/"]: check seen.recv[0] == path
    # With the PROXY protocol the address of the connection is the client's.
    cfg.proxyProtocol = ProxyProtocol.Require
    var announced = newVortex(r5.toHandler, cfg).start(0)
    defer: announced.close()
    let q = rawExchange(announced.port, "PROXY TCP4 203.0.113.9 127.0.0.1 4000 80\r\n" &
      "GET https://a.test/where/loop HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
    checkpoint q
    check "HTTP/1.1 200" in q
    check seen.recv[0] == "/where/loop"

  test "an https :scheme over plaintext HTTP/2 is served, and told to nobody (#570)":
    # Every HTTP/2 request has a scheme, and a gateway that ends TLS passes on the
    # client's (Envoy does by default), so a 421 would refuse all that it sends.
    var c = newH2TestConn(s5.port); defer: c.close()
    var f = ""
    f.addRequest(1, {":method": "GET", ":scheme": "https", ":path": "/where/loop",
                     ":authority": "a.test"})
    c.sendAll(f)
    let frames = c.readFrames()
    check (":status", "200") in decodeHeaders(frames.headerPayload(1))
    var body = ""
    for f in frames:
      if f.typ == 0: body.add f.payload        # DATA
    checkpoint body
    check "|http|false|" in body
    check seen.recv == ("/where/loop", "", "")      # its host is in :authority

  test "absolute-form over HTTP/1.0 gives a request the Host that it lacks":
    for how in ["loop", "worker"]:
      for (fields, host) in {"": "a.test:81", "Host: b.test\r\n": "a.test:81"}:
        let r = rawExchange(s5.port, "GET http://a.test:81/where/" & how &
                                     " HTTP/1.0\r\nX: y\r\n" & fields & "\r\n")
        checkpoint r
        check r.endsWith(["", host, "http", "false", host, host, "", " " & host].join("|"))
        check seen.recv == ("/where/" & how, "", host)
      let r = rawExchange(s5.port, "GET /where/" & how & " HTTP/1.0\r\nX: y\r\n\r\n")
      checkpoint r
      check r.endsWith("||http|false||||")          # none, and none left over
      check seen.recv == ("/where/" & how, "", "")

  when not defined(plainHttp):
    test "an https target over TLS (#570)":
      let (cert, key) = makeCertPair("vortex_target_")
      cfg.certFile = cert
      cfg.keyFile = key
      var secure = newVortex(r5.toHandler, cfg).start(0)
      defer: secure.close()
      let c = connectTls(secure.port)
      defer: c.close()
      c.send("GET https://a.test/where/loop HTTP/1.1\r\nHost: a.test\r\n" &
             "Connection: close\r\n\r\n")
      let r = c.recvUntilClose()
      checkpoint r
      check "HTTP/1.1 200" in r
      check "|https|true|" in r
      check seen.recv[0] == "/where/loop"
      removeDir(cert.parentDir)

  test "absolute-form without a path is /":
    check ask("GET http://a.test HTTP/1.1").endsWith("\r\n\r\n/")
    check seen.recv == ("/", "", "a.test")
    check ask("GET http://a.test?q=1 HTTP/1.1").endsWith("\r\n\r\n/?q=1")
    check seen.recv == ("/", "q=1", "a.test")

  test "a target without its slash does not reach the route":
    check " 400 " in ask("GET where/loop HTTP/1.1").splitLines[0]

  test "OPTIONS * is answered for the server, on HTTP/2 too":
    let r = ask("OPTIONS * HTTP/1.1\r\nOrigin: https://a.test").toLowerAscii
    checkpoint r
    check " 204 " in r.splitLines[0]
    check "allow:" notin r                 # not that of `/:id`
    check "access-control-allow-origin: https://a.test" in r
    check "vary: origin" in r
    var c = newH2TestConn(s5.port); defer: c.close()
    var f = ""
    f.addRequest(1, {":method": "OPTIONS", ":scheme": "http", ":path": "*",
                     ":authority": "a.test"})
    f.addRequest(3, {":method": "GET", ":scheme": "http", ":path": "/",
                     ":authority": "a:b"})
    c.sendAll(f)
    let frames = c.readFrames()
    check (":status", "204") in decodeHeaders(frames.headerPayload(1))
    check frames.rstError(3) == 1            # the same rule for the authority

proc hSaw(req: Request, res: Response) {.gcsafe.} =
  proc told(req: Request): string =
    [req.path, req.url.path, req.url.hostname, req.url.query, req.url.anchor,
     req.routePath, req.query.getOrDefault("q")].join("|")
  if req.header("x-worker").len > 0:
    req.blocking: res.send(Http200, req.told)
  else: res.send(Http200, req.told)

proc guard(next: RequestHandler): RequestHandler =
  proc (req: Request, res: Response) {.gcsafe.} =
    let p = req.routePath
    if p == "/admin" or p.startsWith("/admin/"): res.send(Http403, "guarded")
    else: next(req, res)

const
  sameAsAdmin = ["/admin/x", "//admin/x", "/admin//x/", "/%61dmin/x", "//%61dmin/%78?q=1",
                 "///admin/x", "/admin/x?q=/../", "/admin/x/"]
  notAdmin = ["/./admin/x", "/admin%2Fx", "/a/../admin/x", "/%2Fadmin/x", "/admin;/x",
              "/%2561dmin/x", "/administrator/x", "/Admin/x", "/admin#/x"]

template pathSuite(proto, exe, origin: string) =
  suite "router: the path a middleware sees, " & proto:
    proc ask(target: string, worker = false): string =
      execCmdEx(exe & " -sk -m 10 --path-as-is" &
                (if worker: " -H 'x-worker: 1'" else: "") & " -w ' %{http_code}'" &
                " --request-target '" & target & "' " & origin & "/")[0].strip

    test "url.path is that of the target, and no part of it a host":
      for worker in [false, true]:
        for (target, url, routePath, q) in [
            ("//see/x?q=1", "//see/x||q=1|", "/see/x", "1"),
            ("//see:80/x", "//see:80/x|||", "", ""),
            ("//see", "//see|||", "/see", ""),
            ("/see//u@h:80/x", "/see//u@h:80/x|||", "/see/u@h:80/x", ""),
            ("/see/c//%2e%2e/", "/see/c//%2e%2e/|||", "/see/c/..", ""),
            ("/see/a%2Fb/%25%zz", "/see/a%2Fb/%25%zz|||", "/see/a%2Fb/%25%25zz", ""),
            ("/see/x#y?q=1#z", "/see/x#y||q=1#z|", "/see/x#y", "1#z")]:
          let got = ask(target, worker)
          checkpoint target & " -> " & got
          if routePath.len == 0: check got == "404 Not Found 404"
          else: check got == [target, url, routePath, q].join("|") & " 200"

    test "what a guard by routePath lets through never reaches the guarded route":
      for t in sameAsAdmin:
        checkpoint t
        check ask(t) == "guarded 403"
      for t in notAdmin:
        checkpoint t
        check ask(t) == "404 Not Found 404"

    test "the middleware of a mounted router runs for its routes however they are written":
      for t in sameAsAdmin:
        checkpoint t
        check ask(t.replace("admin", "inner").replace("%61dmin", "%69nner")) == "guarded 403"

block:
  let r6 = newRouter()
  r6.use(guard)
  r6.get("/see/*", hSaw)
  r6.get("/see", hSaw)
  r6.get("/admin/x", hRoot)
  let inner = newRouter()
  inner.use(proc(next: RequestHandler): RequestHandler =
    result = proc(req: Request, res: Response) {.gcsafe.} = res.send(Http403, "guarded"))
  inner.get("/x", hRoot)
  r6.use("/inner", inner)
  let curl = requireCurl()
  withServer(r6.toHandler, initVortexConfig(numThreads = 1), s6):
    let origin = "http://127.0.0.1:" & $s6.port
    pathSuite("HTTP/1.1", curl, origin)
    pathSuite("HTTP/2", curl & " --http2-prior-knowledge", origin)
  when not defined(plainHttp):
    let h3 = findH3Curl()
    if h3.len == 0: echo "SKIP: the path over HTTP/3 (no HTTP/3-capable curl found)"
    else:
      let (cert, key) = makeCertPair("vortex_router_path_")
      withServer(r6.toHandler, initVortexConfig(numThreads = 1, certFile = cert,
                                                keyFile = key), s7):
        pathSuite("HTTP/3", h3 & " --http3-only", "https://localhost:" & $s7.port)
      removeDir(cert.parentDir)

suite "router: explicit OPTIONS wins over automatic":
  test "a registered OPTIONS handler is used instead of the auto 204":
    var r2 = newRouter()
    r2.get("/x", hRoot)
    r2.options("/x", proc(req: Request, res: Response) {.gcsafe.} =
      res.send(Http200, "custom-options"))
    var s2 = newVortex(r2.toHandler, initVortexConfig(numThreads = 1)).start(0)
    defer: s2.close()
    var c = newHttpClient(); defer: c.close()
    let r = c.request("http://127.0.0.1:" & $s2.port & "/x", HttpOptions)
    check r.code == Http200
    check r.body == "custom-options"

suite "router: duplicate-route detection":
  test "same method+path registered twice raises RouteConflictError":
    var r3 = newRouter()
    r3.get("/dup", hRoot)
    expect RouteConflictError:
      r3.get("/dup", hRoot)

  test "the same path with different methods is allowed":
    var r4 = newRouter()
    r4.get("/multi", hRoot)
    r4.post("/multi", hCreate)            # must not raise
    check true

  test "a mounted route colliding with a parent route fails hard":
    var child = newRouter()
    child.get("/", hRoot)
    var parent = newRouter()
    parent.get("/users", hRoot)           # collides with child "/" at /users
    expect RouteConflictError:
      parent.use("/users", child)

echo "router features ok"
