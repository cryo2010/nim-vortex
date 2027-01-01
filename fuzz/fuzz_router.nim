## Fuzz target: routing. The input is a few patterns and paths. The router, a tree with a
## shortcut for captures below captures, has to find what a plain search finds: of all ways to
## match a path the first by the documented order.
include vortex/routing
include ./fuzzlib

type
  Way = object
    key: seq[int]                 ## the smallest one wins
    pattern: int
    params: seq[(string, string)]
  Segment = tuple[raw: string, first, last: int]

proc cmp(a, b: seq[int]): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]: return a[i] - b[i]
  a.len - b.len

proc segments(path: string): seq[Segment] =
  var at = 0
  for raw in path.split('/'):
    if raw.len > 0: result.add (raw, at, at + raw.len)
    at += raw.len + 1

proc decoded(s: string): string =
  ## Percent-decoded, or as it is if an escape is broken.
  var i = 0
  while i < s.len:
    if s[i] == '%':
      if i + 2 < s.len and s[i + 1] in HexDigits and s[i + 2] in HexDigits:
        result.add char(parseHexInt(s[i + 1 .. i + 2]))
        i += 3
        continue
    result.add s[i]
    inc i

proc search(path: string, segs: seq[Segment], pat: seq[string], at, p, index: int, way: Way,
            best: var Way) =
  if p == pat.len:
    if at == segs.len and (best.pattern < 0 or cmp(way.key, best.key) < 0): best = way
    return
  if at == segs.len: return
  let (kind, name) = parseSegment("", pat[p])
  var next = way
  next.pattern = index
  case kind
  of skExact:
    if decoded(segs[at].raw) == name:
      next.key.add 0
      search(path, segs, pat, at + 1, p + 1, index, next, best)
  of skParam:
    next.key.add 1
    next.params.add (name, decoded(segs[at].raw))
    search(path, segs, pat, at + 1, p + 1, index, next, best)
  of skRest:
    for stop in at + 1 .. segs.len:
      var n = next
      n.key.add [2, stop]
      # Raw, and at the end of the path with the slashes that are there.
      n.params.add (name, path.substr(segs[at].first,
                    (if stop == segs.len: path.len else: segs[stop - 1].last) - 1))
      search(path, segs, pat, stop, p + 1, index, n, best)

fuzzMain:
  let lines = input.split('\n')
  let router = newRouter()
  var patterns: seq[seq[string]]
  for i, line in lines:
    if i >= 8: break
    if line.len > 60 or '?' in line: continue
    var refused = false
    try: router.get(line, proc (req: Request, res: Response) {.gcsafe.} = discard)
    except RoutePatternError, RouteConflictError: refused = true
    if refused: continue
    var pat: seq[string]
    for raw in line.split('/'):
      if raw.len > 0: pat.add raw
    patterns.add pat
  for i, path in lines:
    if path.len > 60 or '?' in path: continue
    let segs = segments(path)
    if segs.len > 10: continue
    var best = Way(pattern: -1)
    for p, pat in patterns: search(path, segs, pat, 0, 0, p, Way(pattern: p), best)
    var m = Matcher(path: path)
    let node = router.root.match(m, 0)
    doAssert (node != nil) == (best.pattern >= 0), "found: " & $(node != nil) & " for " & path
    if node == nil: continue
    let route = node.routes[HttpGet]
    doAssert route.pattern == canonical(patterns[best.pattern].join("/")),
      route.pattern & " for " & path & " instead of " & patterns[best.pattern].join("/")
    var params: seq[(string, string)]
    for k, c in m.captures:
      let raw = path.substr(c.first, c.last - 1)
      params.add (route.params[k], if c.decode: decodeSegment(raw) else: raw)
    doAssert params == best.params, $params & " instead of " & $best.params
