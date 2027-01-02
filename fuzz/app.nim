## The application behind the connection targets. The path of a request says what becomes of
## it, so that the fuzzer can choose. Included after loopharness.
##
## Every answer is noted here with the number that it carries in `x-seq`. The client's side
## compares: what the application sent is what arrives, all of it or visibly cut.

from vortex/routing import routePath
from vortex/staticfiles import sendFile
from std/os import createDir
import std/[tables, uri, json, strutils]

type
  Answer = ref object
    meth: HttpMethod
    target: string                ## the request as the handler saw it
    fields: seq[(string, string)]
    input: string                 ## its body
    status: int
    body: string                  ## of the response
    whole: bool                   ## the application finished it
    refused: bool                 ## it did not get to an answer: aborted, or none
    inputEnded: bool              ## the handler was given all of the body

var
  answers: seq[Answer]
  serveFiles: RequestHandler
  withFiles: bool                       ## of this run, see serveAFile
  holds: bool                           ## of this run: /defer is an async handler

proc makePattern(): string =
  result = newString(150_000)
  for i in 0 ..< result.len: result[i] = char(ord('a') + (i * 7 + i div 251) mod 26)

let patternText = makePattern()

proc pattern(n: int): string = patternText.substr(0, n - 1)

proc streamed(req: Request): bool =
  let p = req.path
  p.len > 1 and p[1] in {'b', 'B', 'p', 'M', 'U'}

proc routeLimit(path: string): int =
  ## The `maxBodySize` of a route, -1 for the server's: one below it and one that may be above.
  if path.len < 2: return -1
  case path[1]
  of 'm', 'M': 50
  of 'u', 'U': 3000
  else: -1

proc bodyAsItComes(core: ptr LoopCore, fd: int32, gen: uint32,
                   stream: uint32): bool {.gcsafe.} =
  let req = requestFor(core, fd, gen, stream)
  let limit = routeLimit(req.path)
  if limit >= 0: req.setBodyLimit(limit)
  streamed(req)

proc noInjection(s: string): bool =
  for c in s:
    if c in {'\r', '\n', '\0'}: return false
  true

proc lookAtAll(req: Request): string {.gcsafe.} =
  ## Every accessor of a request, and what must hold for each.
  template tried(body: untyped) =
    try: body
    except ValueError: discard               # what they document for bad input
  for (name, value) in req.headers:
    doAssert name.noInjection and value.noInjection, "a field with CR, LF or NUL"
    doAssert req.header(name).len >= 0 and name in req.headers
  for (name, value) in req.trailers:
    doAssert name.noInjection and value.noInjection, "a trailer with CR, LF or NUL"
  for name in ["cookie", "host", "origin", "x-none"]: result.add req.header(name)
  for c in req.cookies.all("a"): result.add c
  result.add req.cookies["a"]
  tried: result.add req.cookies.signed("a", "0123456789abcdef0123456789abcdef").get("")
  for hop in req.forwardedFor: result.add hop
  result.add req.forwardedProto & req.forwardedHost & req.clientIp & req.scheme
  doAssert req.scheme in ["http", "https"]
  let hops = req.forwardedFor
  if not req.fromTrustedProxy:
    doAssert req.clientIp == req.remoteAddress and req.forwardedProto == "" and
      req.forwardedHost == "", "believes a client what only a proxy may say"
  elif "forwarded" notin req.headers and hops.len > 0 and req.clientIp != req.remoteAddress:
    # Nothing that is left of the first hop that no proxy of ours is.
    var known = false
    for hop in hops: known = known or req.clientIp in hop
    doAssert known, "a client that nobody named: " & req.clientIp
  result.add req.host & req.origin & $req.originAllowed(["https://a.example", "null"])
  tried: result.add $req.url
  tried:
    for k, v in req.query: result.add k & v
  tried: result.add $req.json
  tried:
    for (k, v) in req.form: result.add k & v
  tried:
    for f in req.files: result.add f.name & f.filename
  # A middleware that guards by routePath has to see the path that the router matches.
  var routed = ""
  for raw in req.path.split('?')[0].split('/'):
    if raw.len == 0: continue
    let name = try: decodeUrl(raw, decodePlus = false)
               except ValueError: raw
    routed.add '/' & name.multiReplace(("%", "%25"), ("/", "%2F"))
  # Without an escape a segment is as it was sent.
  if '%' in req.path:
    doAssert req.routePath == (if routed.len == 0: "/" else: routed), "routePath is another path"
  else:
    doAssert req.routePath.split('/').join == req.path.split('?')[0].split('/').join
  result.add req.mediaType & req.routePath & $req.contentLength
  let offered = ["text/html", "application/json"]
  for choice in [req.accepts(offered), req.acceptsLanguage("en", "de-AT"),
                 req.acceptsCharset("utf-8", "latin1")]:
    doAssert choice == "" or choice in ["text/html", "application/json", "en", "de-AT",
                                        "utf-8", "latin1"]
    result.add choice

proc app(req: Request, res: Response) {.gcsafe.} =
  {.cast(gcsafe).}:
    let n = answers.len
    let a = Answer(meth: req.method, target: req.path, status: 200)
    var framings = 0
    for (name, value) in req.headers:
      a.fields.add (name, value)
      if name.toLowerAscii in ["content-length", "transfer-encoding"]: inc framings
    doAssert framings <= 1, "a request with two framings"
    if not req.isStreamed:
      a.input = req.body
      a.inputEnded = true
    let limit = routeLimit(a.target)
    doAssert limit < 0 or a.input.len <= limit, "a body over the limit of its route"
    answers.add a
    res.headers["x-seq"] = $n
    template answer(text: string) =
      a.body = text
      a.whole = true
      res.send(Http200, a.body)
    let kind = if a.target.len > 1: a.target[1] else: '/'
    case kind
    of 'e', 'm', 'u': answer(a.input)
    of 'd':
      if holds: req.awaits(20, proc () {.gcsafe.} =
        {.cast(gcsafe).}:
          if not a.inputEnded: return
          # Without its body only if the client has left (docs/guide/middleware.md).
          doAssert req.path == a.target, "the request changed while its handler waited"
          doAssert req.body == a.input or (req.body.len == 0 and not req.isAlive),
            "the body changed while its handler waited"
          answer("late " & a.input))
      else: after(3, proc () {.gcsafe.} =
        {.cast(gcsafe).}: answer("late " & a.input))
    of 'l': answer(pattern(150_000))
    of 's', 'S':                                     # streamed, S: with a length
      let pieces = 1 + a.target.len mod 9
      let size = if a.target.len mod 2 == 0: 11 else: 20_000
      a.body = ""
      res.sendHead(Http200, "text/plain", [],
                   if kind == 'S': pieces * size else: -1)
      proc go(left: int) {.gcsafe.} =
        {.cast(gcsafe).}:
          if res.ended: return
          if left == 0:
            a.whole = true
            if a.target.len mod 3 != 0: res.trailers["x-sum"] = $a.body.len
            res.finish()
            return
          let piece = pattern(size)
          a.body.add piece
          if res.write(piece): after(1, proc () {.gcsafe.} = go(left - 1))
          else:
            res.onDrain(proc (res: Response) {.gcsafe.} = go(left - 1))
      go(pieces)
    of 'b', 'B', 'M', 'U':                           # the body as it comes
      a.input = ""
      let begins = limit >= 0 and a.target.len > 3   # answers before it has the whole body
      if begins: res.sendHead(Http200, "text/plain")
      req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
        {.cast(gcsafe).}:
          let at = a.input.len
          a.input.setLen at + chunk.len
          for i, c in chunk: a.input[at + i] = c
          doAssert limit < 0 or a.input.len <= limit, "more of a body than its route takes"
          if a.target.endsWith("!") and a.input.len >= 10:
            a.refused = true
            raise newException(ValueError, "as asked")
          if kind == 'B' and chunk.len > 0:
            let size = chunk.len
            after(2, proc () {.gcsafe.} = req.ackBody(size))
          if begins and not res.ended:
            a.body.add a.input.substr(at)
            if chunk.len > 0: res.write(a.input.substr(at))
          if last:
            a.inputEnded = req.bodyComplete
            if begins:
              if a.inputEnded and not res.ended:
                a.whole = true
                res.finish()
              else: a.refused = true
            elif a.inputEnded: answer(a.input),
        manualAck = kind == 'B')
    of 'p': answer("before the body")
    of 'r':
      a.refused = true
      raise newException(ValueError, "as asked")
    of 'a':
      a.refused = true
      res.sendHead(Http200, "text/plain")
      res.write("the beginning")
      if a.target.len mod 2 == 0: res.abort()
      else: after(2, proc () {.gcsafe.} = res.abort())
    of 'n': a.refused = true                         # no answer at all
    of 'k':
      a.body = a.input
      a.whole = true
      req.dispatchBlocking(proc (req: Request, res: Response) {.nimcall, gcsafe.} =
        res.send(Http200, req.body))
    of 'i':
      res.earlyHints(["</x.css>; rel=preload"])
      answer("after the hints")
    of 'h':                                          # what a client sent, sent back
      let value = a.target.decodeUrl
      try:
        res.headers["x-back"] = value
        res.headers.add("set-cookie", setCookie("a", value.substr(0, 40))[1])
      except ValueError: discard                     # refused, as documented
      answer("fields")
    of 'j': answer($lookAtAll(req).len)
    of 'f':                                          # a file, see serveAFile
      if not withFiles: answer("no files")
      else:
        # Some of it, or none, if that is what was asked for: fuzz_static looks at those.
        for (name, _) in req.headers:
          if name == "range" or name.startsWith("if-"): a.refused = true
        if not a.refused:
          a.body = patternText
          a.whole = true
        serveFiles(req, res)
    of 'w':                                          # a WebSocket that echoes
      a.refused = true
      if req.isWebSocketUpgrade:
        let ws = req.acceptWebSocket()
        ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
          ws.send(data, kind)
      else: res.send(Http404, "")
    of 'x':
      res.redirect(a.target.decodeUrl)
      a.refused = true
    else: answer("ok")

proc serveAFile() =
  ## For `/file`: one with the text of `patternText`, which HTTP/2 and HTTP/3 stream.
  withFiles = true
  if serveFiles != nil: return
  let dir = getTempDir() & "vortex-fuzz-file-" & $getCurrentProcessId()
  createDir dir
  writeFile(dir & "/file", patternText)
  serveFiles = proc (req: Request, res: Response) {.gcsafe.} = res.sendFile(dir & "/file")

proc newRun() =
  answers.setLen 0
  withFiles = false
  holds = false
  tracks = false

proc checkCompleted(compressed: bool, most = high(int)) =
  ## onComplete was told of every request that the application had, once.
  if not tracks: return
  doAssert completed.len <= most, $completed.len & " requests are over, of " & $most
  type Seen = tuple[asked, over, fine: int, sizes: seq[int]]
  var all: Table[string, Seen]
  for a in answers:
    let q = a.target.find('?')
    let path = if q < 0: a.target elif q == 0: "/" else: a.target.substr(0, q - 1)
    let query = if q < 0: "" else: a.target.substr(q + 1)
    let s = addr all.mgetOrPut($a.meth & " " & path & "?" & query, (0, 0, 0, @[]))
    inc s.asked
    s.sizes.add(if a.whole: a.body.len else: -1)
  for info in completed:
    doAssert info.bytesSent >= 0 and info.status in 0 .. 599
    let key = info.httpMethod & " " & info.path & "?" & info.query
    if key notin all: continue                       # answered by the server itself
    let s = addr all[key]
    inc s.over
    if info.status == 200: inc s.fine
    if info.outcome == RequestOutcome.Completed and info.status == 200 and -1 notin s.sizes and
        not compressed:
      doAssert int(info.bytesSent) in (if info.httpMethod == "HEAD": @[0] else: s.sizes),
        $info.bytesSent & " bytes for " & key
  for key, s in all:
    doAssert s.over >= s.asked, key & " came " & $s.asked & " times and ended " & $s.over
    # The server itself may have refused more of them, but only a handler says 200.
    doAssert s.fine <= s.asked, key & " came " & $s.asked & " times and ended well " &
      $s.fine
