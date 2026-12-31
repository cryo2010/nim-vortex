## Router features: automatic OPTIONS (Allow header), duplicate-route detection
## (fail hard at registration), and that an explicit OPTIONS handler wins.

import std/[unittest, net, httpcore, strutils, tables, uri]
import std/httpclient except Response
import vortex/[settings, request, server, routing, cors, lifecycle]
import ./helper, ./h2client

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

  test "absolute-form reaches the route, with the host of the target and no word of its scheme":
    for how in ["loop", "worker"]:
      for scheme in ["http", "https"]:
        let r = ask("GET " & scheme & "://a.test:81/where/" & how & "?q=1 HTTP/1.1")
        checkpoint r
        check " 200 " in r.splitLines[0]
        let path = "/where/" & how & "?q=1"
        check r.endsWith([path, path, "a.test:81", "http", "false", "a.test:81",
                          "a.test:81", "1", " a.test:81"].join("|"))
        check seen.recv == ("/where/" & how, "q=1", "a.test:81")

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
