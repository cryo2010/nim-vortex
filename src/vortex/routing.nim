## Optional path router: a segment tree matching literal segments, `:param` /
## `{param}` (one segment), `*name` / `{*name}` (one or more segments, anywhere
## in the path) and a trailing unnamed `*`. Handlers run on the loop threads,
## so the router is built once before `start` and never mutated after.

import std/[strutils, httpcore, rlocks, uri]
import ./request
import ./connection
import ./sharedrefs

proc decodeSegment(s: string): string =
  ## Percent-decode one path segment for matching and param capture (RFC 3986):
  ## `/users/j%6Fhn` matches a literal `john` and `req.param` returns decoded
  ## text. `+` is left as-is (it is form encoding, not path). A multi-segment
  ## capture (`*`, `*name`) is handed over raw instead: decoding it would silently
  ## turn an encoded `%2F`/`%2e%2e` into path structure, a traversal footgun the
  ## app must resolve deliberately.
  if '%' notin s: return s          # fast path: nothing to decode
  try: decodeUrl(s, decodePlus = false)
  except CatchableError: s

proc routePath*(req: Request): string =
  ## The path of the request as the router reads it, for a middleware that decides by
  ## path: no query, no empty segments and none at the end, and percent-escapes decoded.
  ## `//%61dmin/x/` is `/admin/x`. Only an escaped `/` or `%` in a segment stays one
  ## (`%2F`, `%25`), as it does not separate segments. Dot segments stay too: they match
  ## no route but a capture, and `staticHandler` refuses them.
  ##
  ## Compare whole segments: `p == "/admin" or p.startsWith("/admin/")`. Guarding a
  ## mounted router with a middleware of its own needs no such check.
  for raw in req.url.path.split('/'):
    if raw.len == 0: continue
    result.add '/'
    if '%' notin raw: result.add raw
    else: result.add decodeSegment(raw).multiReplace(("%", "%25"), ("/", "%2F"))
  if result.len == 0: result = "/"

type
  Route = object
    handler: RequestHandler
    streaming: bool           ## registered with streaming = true
    maxBodySize: int          ## largest request body, -1 = the server's limit
    params: seq[string]       ## the capture names of this route's own pattern,
                              ## in path order. Not on the nodes: routes sharing
                              ## a node may name the capture differently
    pattern: string           ## as registered, for the request hooks (#430)

  RouteNodeObj = object
    segment: string           ## the literal; "" for a capture
    exact: seq[RouteNode]
    param: RouteNode          ## child matching any one segment, or nil
    rest: RouteNode           ## child matching one or more segments, or nil
    failSlot: int             ## a `rest` node below another one: its index in
                              ## Matcher.failed, plus one. 0 for any other node
    hasRoute: bool            ## some method has a handler here
    routes: array[HttpMethod, Route]
    pattern: string           ## of the first route added here, reported for a
                              ## method no route serves (405, OPTIONS)
  RouteNode = ref RouteNodeObj
    ## The trie is built once, then shared read-only across loop threads while a
    ## server runs. Serving-time traversal returns `ptr RouteNodeObj` and uses
    ## `{.cursor.}` locals so it touches no ORC refcount: that keeps the threads
    ## off one another's cache lines, and is what keeps `--mm:arc` right here
    ## (with ORC, `share` in sharedrefs.nim makes such a count safe).

  RouteEntry = object
    ## A registration as it was made, for mounting this router into another.
    meth: HttpMethod
    path: string
    handler: RequestHandler
    streaming: bool
    maxBodySize: int

  Middleware* = proc(next: RequestHandler): RequestHandler {.gcsafe.}
    ## Wraps a handler: run code before/after `next(req, res)`, or skip `next`
    ## to short-circuit (e.g. auth sending 401). Registered with `router.use`.

  Router* = ref object
    root: RouteNode
    entries: seq[RouteEntry]  ## every route, in registration order
    failSlots: int            ## how many nodes have a failSlot
    notFound: RequestHandler  ## default: plain 404
    middleware: seq[Middleware]
    made: RequestHandler      ## `toHandler`'s last result, with so many middleware
    madeOf: int
    predicate: StreamRouteCb  ## and that of `streamPredicate`

  RouteConflictError* = object of CatchableError
    ## Raised at registration when the same (method, path) is registered twice
    ## (directly or via a sub-router mount). A route table is built once at
    ## startup, so a duplicate is a programming error worth failing hard on
    ## rather than silently letting the last registration win. Patterns that
    ## differ only in capture names (`/a/:id` and `/a/:name`) are the same path.

  RoutePatternError* = object of ValueError
    ## Raised at registration for a path pattern the router cannot match as
    ## written: an unnamed `*` that is not the last segment, a capture without a
    ## name, or a segment that mixes a capture with other text (`{id}.json`,
    ## `:id.json`, `*.js`).

proc defaultNotFound(req: Request, res: Response) {.gcsafe.} =
  res.send(Http404, "404 Not Found")

proc newRouter*(): Router =
  Router(root: RouteNode(), notFound: defaultNotFound)

walkThrough(newRouter())
walkThrough(RouteNode())

proc notFound*(router: Router): RequestHandler = router.notFound
  ## What answers a request that no route matches. Default: a plain 404.

proc `notFound=`*(router: Router, handler: RequestHandler) =
  router.notFound = handler
  shareAdded(router)

type SegmentKind = enum skExact, skParam, skRest

proc parseSegment(path, seg: string): tuple[kind: SegmentKind, name: string] =
  ## Classify one pattern segment; `name` is the capture's name or the literal.
  template bad(why: string) =
    raise newException(RoutePatternError,
      "unsupported route pattern '" & path & "': " & why)
  if seg == "*": return (skRest, "*")
  var inner = seg
  if seg[0] == '{' and seg[^1] == '}' and seg.len > 1:
    inner = seg[1 ..< ^1]
    result = if inner.startsWith("*"): (skRest, inner.substr(1))
             else: (skParam, inner)
  elif seg[0] == ':': result = (skParam, seg.substr(1))
  elif seg[0] == '*': result = (skRest, seg.substr(1))
  else: result = (skExact, seg)
  if result.name.len == 0: bad("'" & seg & "' names no parameter")
  for c in result.name:
    if (if result.kind == skExact: c in {'*', '{', '}'}
        else: c notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '-', '\x80'..'\xFF'}):
      bad("'" & seg & "' mixes a capture with other text; a capture is a " &
          "whole segment (:name, {name}, *name or {*name}) and its name is " &
          "letters, digits, '_' and '-'")

proc addRouteNode(router: Router, path: string, names: var seq[string]): RouteNode =
  ## The node for `path`, created as needed. The whole pattern is checked before
  ## the first node is, so a refused one leaves the router as it was.
  var segs: seq[tuple[kind: SegmentKind, name: string]]
  for raw in path.split('/'):
    if raw.len == 0: continue
    if segs.len > 0 and segs[^1] == (skRest, "*"):
      raise newException(RoutePatternError, "unsupported route pattern '" &
        path & "': '*' must be the last segment; name the capture (*name) to " &
        "match segments after it")
    segs.add parseSegment(path, raw)
  var node = router.root
  var belowRest = false
  for (kind, name) in segs:
    var next: RouteNode
    case kind
    of skExact:
      for child in node.exact:
        if child.segment == name: next = child
      if next == nil:
        next = RouteNode(segment: name)
        node.exact.add next
    of skParam:
      if node.param == nil: node.param = RouteNode()
      next = node.param
    of skRest:
      if node.rest == nil:
        node.rest = RouteNode()
        if belowRest:
          inc router.failSlots
          node.rest.failSlot = router.failSlots
      next = node.rest
      belowRest = true
    if kind != skExact: names.add name
    node = next
  node

proc canonical(path: string): string =
  ## `path` as the request hooks report it: matching ignores empty segments, and
  ## a mount leaves one between its prefix and the route.
  for seg in path.split('/'):
    if seg.len > 0: result.add '/' & seg
  if result.len == 0: result = "/"

proc addRoute*(router: Router, meth: HttpMethod, path: string,
               handler: RequestHandler, streaming = false, maxBodySize = -1) =
  ## Register `handler` for `meth path`. With `streaming = true` the handler is
  ## dispatched at headers-complete (before the body) so it can `req.onBody(...)`
  ## to consume the body incrementally instead of it being buffered into
  ## `req.body`; only meaningful for body-bearing methods (POST/PUT/PATCH).
  ##
  ## `maxBodySize` is the largest request body this route takes, in place of the
  ## server's `maxBodySize` setting: a larger or a smaller one, or 0 for none.
  ## Anything over it is answered 413, on every protocol and whether or not the
  ## client declared a Content-Length: before the handler runs if the length was
  ## declared or the route is buffered, otherwise once the limit is passed. On a
  ## streaming route it bounds the whole body, which the server's setting does
  ## only for a declared length. -1 (the default) keeps the server's setting. Like
  ## `streaming`, it needs the router's `streamPredicate`, which `serve` and
  ## `start` on a Router wire up.
  ##
  ## A segment of `path` is a literal, `:name` or `{name}` (any one segment,
  ## percent-decoded), or `*name` or `{*name}` (one or more segments, raw, `/`
  ## included). The unnamed `*`, read as `req.param("*")`, may only come last. A
  ## pattern that cannot be matched as written raises `RoutePatternError`.
  ##
  ## When several patterns match a path, segments are compared from the left and
  ## a literal beats a one-segment capture, which beats a multi-segment one. Of
  ## the ways to split a path at a multi-segment capture the shortest capture
  ## that leads to a match wins, so `/x/*name/tags` is chosen over `/x/*name`.
  var names: seq[string]
  let node = router.addRouteNode(path, names)
  if node.routes[meth].handler != nil:
    raise newException(RouteConflictError,
      "duplicate route: " & $meth & " " & path & " is already registered")
  node.routes[meth] = Route(handler: handler, streaming: streaming,
                            maxBodySize: maxBodySize, params: names,
                            pattern: canonical(path))
  if not node.hasRoute: node.pattern = canonical(path)
  node.hasRoute = true
  router.entries.add RouteEntry(meth: meth, path: path, handler: handler,
                                streaming: streaming, maxBodySize: maxBodySize)
  shareAdded(router)

proc use*(r: Router, mw: Middleware) =
  ## Register a middleware. Middleware run in registration order (the first
  ## `use`d is outermost, so it runs first on the way in and last on the way
  ## out) and wrap every route, including the 404/405 responses. Call before
  ## `toHandler`; order relative to route registration does not matter. A
  ## middleware that reads `req.body` is only meaningful for buffered routes
  ## (a `stream` route has no body yet when it is dispatched).
  r.middleware.add mw
  shareAdded(r)

proc use*(parent: Router, prefix: string, child: Router) =
  ## Mount `child`'s routes under `prefix`: `parent.use("/users", userRouter)`
  ## makes the child's `/:id` reachable at `/users/:id`. Routes are merged into
  ## `parent`'s tree at registration time (no per-request delegation, and the
  ## child's `:param`/`*` carry over). The child's own `use` middleware wraps
  ## just its routes; `parent`'s middleware still wraps everything. This is a
  ## snapshot: fully configure `child` before mounting, and mount before
  ## `toHandler`.
  proc wrap(h: RequestHandler): RequestHandler =
    result = h                                   # no child middleware -> unchanged
    for i in countdown(child.middleware.high, 0):
      result = child.middleware[i](result)
  let entries = child.entries
  for e in entries:
    parent.addRoute(e.meth, prefix & "/" & e.path, wrap(e.handler), e.streaming,
                    e.maxBodySize)

proc get*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpGet, path, h, streaming, maxBodySize)
proc post*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpPost, path, h, streaming, maxBodySize)
proc put*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpPut, path, h, streaming, maxBodySize)
proc delete*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpDelete, path, h, streaming, maxBodySize)
proc patch*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpPatch, path, h, streaming, maxBodySize)
proc head*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpHead, path, h, streaming, maxBodySize)
proc options*(r: Router, path: string, h: RequestHandler, streaming = false,
           maxBodySize = -1) =
  r.addRoute(HttpOptions, path, h, streaming, maxBodySize)

proc segEq(path: string, i, j: int, s: string): bool {.inline.} =
  ## Byte-compare path[i ..< j] to `s` without allocating a substring. Valid only
  ## when the slice has no percent-encoding (the caller decodes otherwise).
  if j - i != s.len: return false
  for k in 0 ..< s.len:
    if path[i + k] != s[k]: return false
  true

type
  Capture = object
    first, last: int          ## path[first ..< last]
    decode: bool              ## a one-segment capture (see decodeSegment)
  Matcher = object
    path: string              ## request path without its query
    captures: seq[Capture]
    failed: seq[bool]         ## by failSlot - 1: this node cannot match

proc match(node: RouteNode, m: var Matcher, start: int): ptr RouteNodeObj
     {.gcsafe.}

proc matchRest(node: RouteNode, m: var Matcher, start: int): ptr RouteNodeObj =
  ## Match `node`, a multi-segment capture beginning at `start` (a segment's
  ## first byte): try what follows it after one segment, then two, and take the
  ## whole remainder last.
  ##
  ## Only a node below another multi-segment capture can be tried from more than
  ## one start, and those starts only grow, because the capture above grows. The
  ## first attempt has then tried every end a later one could, so once it fails
  ## the node is done for (`failed`). Each node thus scans the path once, and a
  ## lookup costs at most the number of nodes times the path's length however
  ## many captures the patterns hold.
  if node.failSlot > 0:
    if m.failed.len < node.failSlot: m.failed.setLen(node.failSlot)
    if m.failed[node.failSlot - 1]: return nil
  let depth = m.captures.len
  m.captures.add Capture(first: start, last: m.path.len)
  if node.exact.len > 0 or node.param != nil or node.rest != nil:
    var i = start
    while true:
      while i < m.path.len and m.path[i] != '/': inc i
      let stop = i
      while i < m.path.len and m.path[i] == '/': inc i
      if i >= m.path.len: break
      m.captures[depth].last = stop
      let found = match(node, m, i)
      if found != nil: return found
    m.captures[depth].last = m.path.len
  if node.hasRoute: return cast[ptr RouteNodeObj](node)
  m.captures.setLen(depth)
  if node.failSlot > 0: m.failed[node.failSlot - 1] = true
  nil

proc match(node: RouteNode, m: var Matcher, start: int): ptr RouteNodeObj =
  ## Match the path from `start` against `node`'s children: literals, then the
  ## one-segment capture, then the multi-segment one. A node no route ends at is
  ## no match, so a longer pattern passing through it cannot hide a more general
  ## one. Returns a raw `ptr` into the shared trie -- see RouteNode -- so no
  ## shared ORC refcount is touched during a concurrent lookup.
  var i = start
  while i < m.path.len and m.path[i] == '/': inc i
  if i >= m.path.len:
    return if node.hasRoute: cast[ptr RouteNodeObj](node) else: nil
  var j = i
  var hasPct = false
  while j < m.path.len and m.path[j] != '/':
    if m.path[j] == '%': hasPct = true
    inc j
  if node.exact.len > 0:
    # Decode only a percent-encoded segment (rare); otherwise byte-compare the
    # raw slice (segEq), so a literal route allocates nothing here.
    let decoded = if hasPct: decodeSegment(m.path.substr(i, j - 1)) else: ""
    for k in 0 ..< node.exact.len:
      let child {.cursor.} = node.exact[k]
      if (if hasPct: child.segment == decoded
          else: segEq(m.path, i, j, child.segment)):
        let found = match(child, m, j)
        if found != nil: return found
  if node.param != nil:
    let child {.cursor.} = node.param
    m.captures.add Capture(first: i, last: j, decode: hasPct)
    let found = match(child, m, j)
    if found != nil: return found
    m.captures.setLen(m.captures.len - 1)
  if node.rest != nil:
    let child {.cursor.} = node.rest
    return matchRest(child, m, i)
  nil

proc matchPath(router: Router, req: Request, m: var Matcher): ptr RouteNodeObj =
  ## Strip the query string off the request path and match it against the trie,
  ## filling `m`. Shared by `route` and `streamPredicate` so their path
  ## normalization cannot drift apart. Returns a ptr into the shared trie, or nil.
  m.path = req.path
  let q = m.path.find('?')
  if q >= 0: m.path.setLen(q)
  router.root.match(m, 0)

proc slotFor(node: ptr RouteNodeObj, meth: HttpMethod): HttpMethod {.inline.} =
  ## The method slot that serves `meth` here: its own, but HEAD falls back to GET
  ## (the codec drops the body). Dispatch and `streamPredicate` both use it, or a
  ## HEAD for a streaming GET route would run a streaming handler as buffered.
  if meth == HttpHead and node.routes[HttpHead].handler == nil: HttpGet else: meth

proc route*(router: Router, req: Request, res: Response) {.gcsafe.} =
  ## Look up and invoke the handler for a request; captured route
  ## parameters become req.params.
  var m: Matcher
  let node = router.matchPath(req, m)        # ptr into the shared trie
  if m.path == "*" and req.method == HttpOptions:
    # The server as a whole, not a path (RFC 9110 9.3.7): a ping. A route like `/*` or
    # `/:id` may have matched, which would take it for one.
    res.send(HttpCode(204), "")
    return
  if node == nil:
    router.notFound(req, res)
    return
  let slot = node.slotFor(req.method)
  if node.routes[slot].handler != nil: req.noteRoute(node.routes[slot].pattern)
  else: req.noteRoute(node.pattern)
  let h {.cursor.} = node.routes[slot].handler
  if h == nil:
    # Path exists but not for this method. Build the Allow header (RFC 9110
    # 10.2.1 / 15.5.6): the methods this resource supports, plus HEAD wherever
    # GET is and OPTIONS (which the router answers automatically).
    var allow: seq[string]
    for meth in HttpMethod:
      if node.routes[meth].handler != nil: allow.add $meth
    if node.routes[HttpGet].handler != nil and "HEAD" notin allow:
      allow.add "HEAD"                          # HEAD is served wherever GET is
    if "OPTIONS" notin allow:
      allow.add "OPTIONS"                        # answered automatically below
    if req.method == HttpOptions:
      # Automatic OPTIONS: a bodiless 204 advertising the allowed methods. An
      # explicitly registered OPTIONS handler wins (h would be non-nil above).
      res.send(HttpCode(204), "", @{"Allow": allow.join(", ")})
    else:
      res.send(HttpCode(405), "405 Method Not Allowed",
               @{"Allow": allow.join(", ")})
    return
  if m.captures.len > 0:
    var params = newSeqOfCap[(string, string)](m.captures.len)
    for i, c in m.captures:
      let raw = m.path.substr(c.first, c.last - 1)
      params.add (node.routes[slot].params[i],
                  if c.decode: decodeSegment(raw) else: raw)
    req.setParams(move params)
  h(req, res)

var making: RLock      ## for `made` and `predicate`: a handler may be the first to call
initRLock making       ## these for a router that it captured, on all loops at once (#489)

proc toHandler*(router: Router): RequestHandler =
  ## Adapt a router into the server's RequestHandler, which keeps the router
  ## alive. It is shared read-only across loop threads while a server runs. Any
  ## middleware registered with `use` is folded around the route dispatch here
  ## (first registered = outermost), once: a later call returns the same handler,
  ## unless middleware was added.
  withRLock making:
    if router.made != nil and router.madeOf == router.middleware.len: return router.made
    let r = router
    var h: RequestHandler = proc (req: Request, res: Response) {.gcsafe.} =
      {.gcsafe.}:
        r.route(req, res)
    for i in countdown(r.middleware.high, 0):
      h = r.middleware[i](h)
    r.made = h                 # kept, since what a server used is never freed
    r.madeOf = r.middleware.len
    shareAdded(r)
    result = h

proc hasStreamRoutes*(router: Router): bool =
  ## True if any route was registered with `streaming = true`.
  for e in router.entries:
    if e.streaming: return true

proc streamPredicate*(router: Router): StreamRouteCb =
  ## The `LoopCore.streamRoute` predicate for this router: matches the request
  ## path/method and reports whether that route is streaming, and gives the
  ## request the route's `maxBodySize`. Returns nil if no route is streaming or
  ## has a limit of its own, so the server keeps the buffered fast path at zero
  ## cost. Pass to `start(handler, settings, streamRoute = ...)`.
  block needed:
    for e in router.entries:
      if e.streaming or e.maxBodySize >= 0: break needed
    return nil
  withRLock making:
    if router.predicate != nil: return router.predicate
    let r = router
    r.predicate = proc (core: ptr LoopCore, fd: int32, gen: uint32,
          stream: uint32): bool {.gcsafe.} =
      {.gcsafe.}:
        let req = requestFor(core, fd, gen, stream)   # live serial (#407)
        var m: Matcher
        let node = r.matchPath(req, m)        # ptr into the shared trie
        if node == nil: return false
        let route {.cursor.} = node.routes[node.slotFor(req.method)]
        if route.handler == nil: return false # a 405 or an automatic OPTIONS
        if route.maxBodySize >= 0: setBodyLimit(req, route.maxBodySize)
        route.streaming
    shareAdded(r)
    result = r.predicate
