## Fuzz target: a router behind the event loop, for what fuzz_router's tree does not have:
## methods, the answers that the router gives by itself, query strings, and the decision that
## is made before the body is there, whether the route takes it as it comes and how large it
## may be. The routes are always the same, and a plain table here says what has to happen.
include ./loopharness
import vortex/routing
import std/[httpcore, strutils]

type
  Params = seq[(string, string)]
  Route = object
    meth: HttpMethod
    pattern: string
    streaming: bool
    limit: int                           ## maxBodySize, -1 for the server's
    mounted: bool                        ## in a router of its own, which is under /m

const
  serverLimit = 100
  routes = [
    Route(meth: HttpGet, pattern: "/a", limit: -1),
    Route(meth: HttpPost, pattern: "/a", streaming: true, limit: -1),
    Route(meth: HttpPut, pattern: "/a", limit: 10),
    Route(meth: HttpGet, pattern: "/a/:id", streaming: true, limit: 30),
    Route(meth: HttpPost, pattern: "/a/:id", streaming: true, limit: 20),
    Route(meth: HttpDelete, pattern: "/a/:id/b", limit: 120),
    Route(meth: HttpGet, pattern: "/r/*", limit: -1),
    Route(meth: HttpPost, pattern: "/r/*", limit: 5),
    Route(meth: HttpOptions, pattern: "/o", limit: -1),
    Route(meth: HttpHead, pattern: "/h", limit: 7),
    Route(meth: HttpGet, pattern: "/h", streaming: true, limit: -1),
    Route(meth: HttpGet, pattern: "/:x/z/:y", limit: -1),
    Route(meth: HttpPost, pattern: "/m", limit: 15, mounted: true),
    Route(meth: HttpGet, pattern: "/m/:k", streaming: true, limit: -1, mounted: true)]
  methods = [HttpGet, HttpPost, HttpPut, HttpDelete, HttpHead, HttpOptions, HttpPatch]

proc seen(pattern: string, params: Params, size: int, streaming: bool): string =
  toHex(pattern & "|" & $params & "|" & $size & "|" & $streaming)

proc handlerFor(r: Route): RequestHandler =
  let r = r
  proc (req: Request, res: Response) {.gcsafe.} =
    var params: Params
    for raw in r.pattern.split('/'):
      if raw.startsWith(":"): params.add (raw.substr(1), req.param(raw.substr(1)))
      elif raw == "*": params.add ("*", req.param("*"))
    if r.streaming:
      let size = new(int)
      req.onBody proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        size[] += chunk.len
        if last and req.bodyComplete:
          res.send(Http200, "", {"X-Seen": seen(r.pattern, params, size[], true)})
    else:
      doAssert req.bodyComplete, "a handler before its body"
      res.send(Http200, "", {"X-Seen": seen(r.pattern, params, req.body.len, false)})

var router: Router

proc marks(name: string): Middleware =
  ## It notes that it ran, and how often.
  proc (next: RequestHandler): RequestHandler =
    proc (req: Request, res: Response) {.gcsafe.} =
      res.headers[name] = res.headers[name] & "+"
      next(req, res)

proc decoded(s: string): string =
  ## Percent-decoded, or as it is if an escape is broken.
  var i = 0
  while i < s.len:
    if s[i] == '%' and i + 2 < s.len and s[i + 1] in HexDigits and s[i + 2] in HexDigits:
      result.add char(parseHexInt(s[i + 1 .. i + 2]))
      i += 3
    else:
      result.add s[i]
      inc i

proc find(path: string): tuple[pattern: string, params: Params] =
  ## The resource that `path`, without its query, means.
  var raw: seq[string]
  var second = path.len                  # where the second segment begins
  var at = 0
  for part in path.split('/'):
    if part.len > 0:
      raw.add part
      if raw.len == 2: second = at
    at += part.len + 1
  if raw.len == 0: return
  let first = decoded(raw[0])
  if first == "a" and raw.len == 1: return ("/a", @[])
  if first == "a" and raw.len == 2: return ("/a/:id", @[("id", decoded(raw[1]))])
  if first == "a" and raw.len == 3 and decoded(raw[2]) == "b":
    return ("/a/:id/b", @[("id", decoded(raw[1]))])
  if first == "r" and raw.len > 1: return ("/r/*", @[("*", path.substr(second))])
  if first in ["o", "h"] and raw.len == 1: return ("/" & first, @[])
  if first == "m" and raw.len == 1: return ("/m", @[])
  if first == "m" and raw.len == 2: return ("/m/:k", @[("k", decoded(raw[1]))])
  if raw.len == 3 and decoded(raw[1]) == "z":
    return ("/:x/z/:y", @[("x", first), ("y", decoded(raw[2]))])

type Asked = object
  meth: HttpMethod
  target: string
  size: int
  client: Client

fuzzMain:
  if router == nil:
    router = newRouter()
    let child = newRouter()
    for r in routes:
      if r.mounted: child.addRoute(r.meth, r.pattern.substr(2), handlerFor(r), r.streaming, r.limit)
      else: router.addRoute(r.meth, r.pattern, handlerFor(r), r.streaming, r.limit)
    child.use marks("X-Inner")
    router.use("/m", child)
    router.use marks("X-Outer")
  var c = Cursor(data: input)
  var asked: seq[Asked]
  while not c.done and asked.len < 6:
    var a = Asked(meth: c.pick(methods))
    for _ in 0 .. c.nextByte mod 5:
      a.target.add '/'
      if c.chance(6):
        for ch in c.nextBytes(c.nextByte mod 12):
          if ch > ' ' and ch < '\x7f' and ch != '#': a.target.add ch
      else:
        a.target.add c.pick(["a", "b", "r", "o", "h", "z", "", "%61", "%2F", "%7a", "*", ":id",
                             "%", "m", "..", "a?b", "?", "%3F", "A", "%00", "%4"])
    if a.meth == HttpOptions and c.chance(8): a.target = "*"
    a.size = c.nextByte mod 130
    asked.add a
  var quiet = 0
  serve(initVortexConfig(numThreads = 1, shutdownGrace = 1, http3 = false,
                         maxBodySize = serverLimit), router.toHandler, router.streamPredicate,
        proc (): bool =
    if passes == 1:
      for a in asked.mitems:
        a.client = newClient()
        a.client.toSend.add $a.meth & " " & a.target & " HTTP/1.1\r\nHost: a\r\nContent-Length: " &
                            $a.size & "\r\n\r\n" & repeat('x', a.size div 2)
        if a.size > 0: a.client.toSend.add repeat('x', a.size - a.size div 2)
      return true
    var moved = false
    for a in asked:
      a.client.pass()
      moved = moved or a.client.moved
    if moved or working(): quiet = 0
    else: inc quiet
    quiet < quietPasses)

  for a in asked:
    let what = $a.meth & " " & a.target & " with " & $a.size & " bytes: "
    let got = a.client.got
    a.client.close()
    doAssert got.startsWith("HTTP/1.1 ") and "\r\n\r\n" in got, what & "no answer"
    let status = parseInt(got[9 .. 11])
    var allow, tag, inner, outer = ""
    for l in got.splitLines:
      if l.startsWith("Allow: "): allow = l.substr(7)
      if l.startsWith("X-Seen: "): tag = l.substr(8)
      if l.startsWith("X-Inner: "): inner = l.substr(9)
      if l.startsWith("X-Outer: "): outer = l.substr(9)
    let (pattern, params) = find(a.target.split('?')[0])
    var route, get = -1
    var names: seq[string]
    for i, r in routes:
      if pattern.len == 0 or r.pattern != pattern: continue
      names.add $r.meth
      if r.meth == a.meth: route = i
      if r.meth == HttpGet: get = i
    if route < 0 and a.meth == HttpHead: route = get
    let limit = if route >= 0 and routes[route].limit >= 0: routes[route].limit else: serverLimit
    # Each once: the router's around all that it answers, the child's around its routes.
    if status != 413:
      doAssert outer == "+", what & "middleware " & outer
      doAssert inner == (if route >= 0 and routes[route].mounted: "+" else: ""),
        what & "middleware of the child " & inner
    if a.size > limit: doAssert status == 413, what & $status
    elif a.target == "*": doAssert status == 204 and tag == "" and allow == "", what & $status
    elif pattern.len == 0: doAssert status == 404 and tag == "", what & $status
    elif route >= 0:
      doAssert status == 200, what & $status
      doAssert tag == seen(pattern, params, a.size, routes[route].streaming),
        what & parseHexStr(tag) & " instead of " & pattern & " " & $params
    else:
      doAssert status == (if a.meth == HttpOptions: 204 else: 405), what & $status
      doAssert tag == ""
      if get >= 0 and "HEAD" notin names: names.add "HEAD"
      if "OPTIONS" notin names: names.add "OPTIONS"
      let said = allow.split(", ")
      doAssert said.len == names.len, what & "Allow: " & allow
      for n in names: doAssert n in said, what & "Allow: " & allow
