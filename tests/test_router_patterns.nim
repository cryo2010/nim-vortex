## Router patterns (#429): multi-segment captures anywhere in a path, which
## route wins when several match, patterns refused at registration, and matching
## that stays cheap whatever the patterns and the path.

import std/[unittest, httpcore, net, monotimes, times, strutils]
import vortex/[settings, request, server, routing]
import ./helper

proc show(tag: string): RequestHandler =
  ## Answers with the route's tag and every captured parameter.
  proc (req: Request, res: Response) {.gcsafe.} =
    var s = tag
    for (n, v) in req.params: s.add "|" & n & "=" & v
    res.send(Http200, s)

template serving(rt: Router, body: untyped) =
  withServer(rt.toHandler, initVortexConfig(numThreads = 1), srv):
    let sock {.inject.} = connectTimeout(srv.port, 5000)
    defer: sock.close()
    body

template ask(path: string, meth = "GET"): string =
  sock.send(meth & " " & path & " HTTP/1.1\r\nHost: h\r\n\r\n")
  let r = sock.readHttpResponse(8000)
  let code = if r.ok: r.head.split(' ')[1] else: "no answer"
  if code == "200": r.body else: code

suite "multi-segment captures":
  test "literals and parameters may follow a named capture":
    let rt = newRouter()
    rt.get("/v2/*name/blobs/:digest", show("blob"))
    rt.get("/v2/{*repo}/tags/list", show("tags"))
    rt.put("/v2/*n/manifests/:ref", show("manifest"))
    rt.post("/v2/*name/blobs/uploads", show("start"))
    rt.get("/v2/*name/blobs/uploads/:id", show("upload"))
    rt.get("/v2", show("root"))
    serving(rt):
      check ask("/v2/") == "root"
      check ask("/v2/app/blobs/sha256:ab") == "blob|name=app|digest=sha256:ab"
      check ask("/v2/a/b/c/blobs/sha256:ab") == "blob|name=a/b/c|digest=sha256:ab"
      check ask("/v2/a/b/tags/list?n=2") == "tags|repo=a/b"
      check ask("/v2/a/b/manifests/v1", "PUT") == "manifest|n=a/b|ref=v1"
      check ask("/v2/a/b/blobs/uploads", "POST") == "start|name=a/b"
      check ask("/v2/a/b/blobs/uploads/7") == "upload|name=a/b|id=7"
      # The name may hold the words that follow it.
      check ask("/v2/blobs/blobs/x") == "blob|name=blobs|digest=x"
      check ask("/v2/tags/list/tags/list") == "tags|repo=tags/list"
      # One segment at least, and nothing may be left over.
      check ask("/v2/blobs/x") == "404"
      check ask("/v2/a/blobs/x/y") == "404"
      check ask("/v2/a/b") == "404"
      check ask("/v2/a/manifests/v1") == "405"

  test "a multi-segment capture is raw, a one-segment one decoded":
    let rt = newRouter()
    rt.get("/f/*path/raw/:x", show("f"))
    rt.get("/t/*", show("t"))
    rt.get("/n/*rest", show("n"))
    serving(rt):
      check ask("/f/a%2Fb/%2e%2e/r%61w/c%2Fd") == "f|path=a%2Fb/%2e%2e|x=c/d"
      check ask("/t/a%2Fb/c/") == "t|*=a%2Fb/c/"
      check ask("/n/a%2Fb/c/") == "n|rest=a%2Fb/c/"
      check ask("/n/") == "404"

  test "several captures in one pattern":
    let rt = newRouter()
    rt.get("/*a/x/*b/y/*c", show("r"))
    serving(rt):
      check ask("/1/x/2/y/3") == "r|a=1|b=2|c=3"
      check ask("/1/2/x/3/y/x/4/y/5/6") == "r|a=1/2|b=3|c=x/4/y/5/6"
      check ask("/x/x/x/y/y/y") == "r|a=x|b=x|c=y/y"
      check ask("/1/y/2/x/3") == "404"

suite "precedence":
  test "literal, one-segment, multi-segment, trailing":
    let rt = newRouter()                  # most general first: order is no factor
    rt.get("/r/*", show("any"))
    rt.get("/r/*name/end", show("multi"))
    rt.get("/r/:id/end", show("one"))
    rt.get("/r/me/end", show("literal"))
    rt.get("/r/me/deep/er", show("deep"))
    serving(rt):
      check ask("/r/me/end") == "literal"
      check ask("/r/you/end") == "one|id=you"
      check ask("/r/you/all/end") == "multi|name=you/all"
      check ask("/r/you/all") == "any|*=you/all"
      check ask("/r/end") == "any|*=end"
      # A longer literal pattern is no match by itself, so it does not hide
      # the general one.
      check ask("/r/me/deep") == "any|*=me/deep"
      check ask("/r/me") == "any|*=me"

  test "the shortest capture that matches wins":
    let rt = newRouter()
    rt.get("/*n/uploads/:id", show("short"))
    rt.get("/*n/blobs/uploads/:id", show("long"))
    serving(rt):
      check ask("/a/blobs/uploads/7") == "long|n=a|id=7"
      check ask("/a/b/uploads/7") == "short|n=a/b|id=7"

  test "routes sharing a position keep their own capture names":
    let rt = newRouter()
    rt.get("/u/:id", show("get"))
    rt.post("/u/:user", show("post"))
    rt.get("/u/:owner/repos", show("repos"))
    serving(rt):
      check ask("/u/1") == "get|id=1"
      check ask("/u/1", "POST") == "post|user=1"
      check ask("/u/1/repos") == "repos|owner=1"

  test "the path decides before the method does":
    let rt = newRouter()
    rt.post("/a/b", show("post"))
    rt.get("/a/:x", show("get"))
    serving(rt):
      check ask("/a/b") == "405"
      check ask("/a/c") == "get|x=c"

suite "registration":
  test "a pattern that cannot be matched as written is refused":
    let rt = newRouter()
    for bad in ["/files/*/meta", "/*/x", "/a/:", "/a/{}", "/a/{*}", "/a/{*}/b",
                "/a/x*", "/a/*.js", "/a/{id}.json", "/a/file-{id}", "/a/{id",
                "/a/id}", "/a/**", "/a/:id*", "/a/:id.json", "/a/:id?"]:
      checkpoint bad
      expect RoutePatternError: rt.get(bad, show("bad"))
    # A refused pattern leaves nothing behind.
    rt.get("/files/:x", show("ok"))
    serving(rt):
      check ask("/files/1") == "ok|x=1"
      check ask("/files/1/meta") == "404"

  test "the same path under other names is a duplicate":
    let rt = newRouter()
    rt.get("/a/:id", show("1"))
    rt.get("/b/*", show("2"))
    rt.get("/c/*x/d", show("3"))
    expect RouteConflictError: rt.get("/a/{name}", show("x"))
    expect RouteConflictError: rt.get("/b/*rest", show("x"))
    expect RouteConflictError: rt.get("/c/{*y}/d", show("x"))

  test "mounting carries captures over":
    let child = newRouter()
    child.get("/*path/raw", show("raw"))
    child.get("/:id", show("one"))
    child.get("/", show("index"))
    let rt = newRouter()
    rt.use("/repos/*name/-", child)
    serving(rt):
      check ask("/repos/a/b/-") == "index|name=a/b"
      check ask("/repos/a/b/-/7") == "one|name=a/b|id=7"
      check ask("/repos/a/b/-/c/d/raw") == "raw|name=a/b|path=c/d"
    let tail = newRouter()
    tail.get("/*", show("t"))
    expect RoutePatternError: rt.use("/x/*", tail)

suite "matching cost":
  test "a path built to backtrack is answered at once":
    let rt = newRouter()
    # Every capture can end at every "a", so trying all the splits of a path of
    # n segments among 8 captures would take on the order of n^8 steps.
    rt.get("/" & "*p1/a/*p2/a/*p3/a/*p4/a/*p5/a/*p6/a/*p7/a/*p8/end", show("no"))
    rt.get("/:a/:b/:c/*q/a/*r/a/*s/stop", show("no"))
    serving(rt):
      let path = "/a".repeat(6000)
      let t0 = getMonoTime()
      check ask(path) == "404"
      check ask(path & "/end") != "no answer"
      check (getMonoTime() - t0).inMilliseconds < 2000

echo "router patterns ok"
