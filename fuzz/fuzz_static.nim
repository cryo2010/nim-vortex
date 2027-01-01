## Fuzz target: static files, through the event loop and the worker. The input is a few
## requests: a path made of names that matter, or any, and a Range or a precondition.
##
## Next to the directory served lies a secret, and links in it lead there. Nothing that is
## sent may have it, and what is in the directory comes as it is there.
include ./loopharness
import vortex/[routing, staticfiles]
import std/strutils
from std/os import createDir, createSymlink, symlinkExists, `/`

const secret = "THE SECRET"

var
  root: string
  files: seq[(string, string)]           ## path below the root, content
  handler: RequestHandler

proc makeFiles() =
  if root.len > 0: return
  let top = getTempDir() / ("vortex-fuzz-static-" & $getCurrentProcessId())
  root = top / "public"
  createDir root / "sub" / "deep"
  createDir root / "empty"
  createDir root / "linked"                 # whose index leads out
  createDir top / "public-not"
  createDir top / "private"
  writeFile(top / "secret.txt", secret)
  writeFile(top / "private" / "index.html", secret)
  writeFile(top / "public-not" / "secret.txt", secret)
  var large = newString(200_000)
  for i in 0 ..< large.len: large[i] = char(32 + (i * 7 + i div 97) mod 95)
  files = @{"index.html": "<p>index</p>", "a.txt": "0123456789", "..x": "two dots",
            "sub/b c.css": "b {}", "sub/index.html": "sub index", "%41": "percent",
            "sub/deep/z": "", "large.bin": large}
  for (name, content) in files: writeFile(root / name, content)
  for (link, target) in {"out": top / "secret.txt", "outdir": top / "private",
                         "beside": top / "public-not", "up": "../secret.txt",
                         "inside": "a.txt", "linked/index.html": "../../secret.txt"}:
    if not symlinkExists(root / link): createSymlink(target, root / link)
  let router = newRouter()
  let serveRoot = staticHandler(root)
  router.get("/f", serveRoot)
  router.get("/f/*", serveRoot)
  handler = router.toHandler()

proc contentAt(path: string): string =
  ## What the directory has for the decoded `path`; "\0" for nothing.
  var name = path
  if name == "inside": name = "a.txt"
  if name == "": name = "index.html"
  if name == "sub": name = "sub/index.html"
  for (n, content) in files:
    if n == name: return content
  "\0"

const names = ["a.txt", "sub", "..", ".", "out", "outdir", "beside", "up", "inside", "%2e%2e",
               "secret.txt", "index.html", "b c.css", "b%20c.css", "large.bin", "..x", "deep",
               "z", "%2541", "%41", "private", "..%2fsecret.txt", "%2F", "%00", "empty", "",
               "public-not", "a.txt%00", "A.TXT", "..%5csecret.txt", "linked"]

proc percentDecoded(s: string): string =
  var i = 0
  while i < s.len:
    if s[i] == '%' and i + 2 < s.len and s[i + 1] in HexDigits and s[i + 2] in HexDigits:
      result.add char(parseHexInt(s[i + 1 .. i + 2]))
      i += 3
    else:
      result.add s[i]
      inc i

fuzzMain:
  makeFiles()
  var c = Cursor(data: input)
  var asked: seq[tuple[meth, path, range, match: string, first, last: int]]
  while not c.done and asked.len < 6:
    var path = ""
    for _ in 0 .. c.nextByte mod 5:
      path.add '/'
      if c.chance(6):
        for ch in c.nextBytes(c.nextByte mod 24):
          if ch > ' ' and ch < '\x7f' and ch notin {'?', '#'}: path.add ch
      else: path.add c.pick(names).replace(" ", "%20")
    var range, match = ""
    var first, last = -1                         # of a range that is well formed
    case c.nextByte mod 5
    of 0:
      first = c.nextByte
      last = c.nextByte * 900
      range = "bytes=" & $first & "-" & $last
    of 1:
      range = "bytes="
      for ch in c.nextBytes(c.nextByte mod 20):
        if ch > ' ' and ch < '\x7f': range.add ch
    of 2: match = "*"
    else: discard
    asked.add (c.pick(["GET", "GET", "GET", "HEAD"]), path, range, match, first, last)
  var wire = ""
  for r in asked:
    wire.add r.meth & " /f" & r.path & " HTTP/1.1\r\nHost: a\r\n"
    if r.range.len > 0: wire.add "Range: " & r.range & "\r\n"
    if r.match.len > 0: wire.add "If-None-Match: " & r.match & "\r\n"
    wire.add "\r\n"
  var client: Client
  var quiet = 0
  serve(initVortexConfig(numThreads = 1, shutdownGrace = 1, http3 = false), handler, nil,
        proc (): bool =
    if passes == 1:
      client = newClient()
      client.toSend = @[wire]
      return true
    client.pass()
    if client.moved or working(): quiet = 0
    else: inc quiet
    quiet < quietPasses)
  doAssert secret notin client.got, "a file outside the directory was served"

  var at = 0
  for r in asked:
    let stop = client.got.find("\r\n\r\n", at)
    doAssert stop > 0, "no answer for " & r.path
    let head = client.got[at ..< stop].split("\r\n")
    at = stop + 4
    let status = parseInt(head[0][9 .. 11])
    var length = 0
    var contentRange = ""
    for l in head:
      if l.startsWith("Content-Length: "): length = parseInt(l.substr(16))
      if l.startsWith("Content-Range: "): contentRange = l.substr(15)
    var body = ""
    if r.meth == "GET" and status != 304:
      body = client.got.substr(at, at + length - 1)
      doAssert body.len == length, "a body cut short"
      at += length
    # What the path means, if it is a plain one.
    var parts: seq[string]
    var plain = true
    for raw in r.path.split('/'):
      if raw.len == 0: continue
      let name = percentDecoded(raw)
      if name in [".", ".."] or '/' in name or '\0' in name: plain = false
      parts.add name
    let content = if plain: contentAt(parts.join("/")) else: "\0"
    if content == "\0":
      doAssert status == 404, $status & " for " & r.path
      continue
    if r.first >= 0 and content.len > 0:
      let stop = min(r.last, content.len - 1)
      doAssert status == (if r.first > stop: 416
                          elif r.first == 0 and stop == content.len - 1: 200 else: 206),
        $status & " for " & r.range & " of " & $content.len & " bytes"
      if status == 206:
        doAssert contentRange == "bytes " & $r.first & "-" & $stop & "/" & $content.len,
          contentRange & " for " & r.range
    case status
    of 200:
      doAssert r.match == ""
      doAssert length == content.len
      if r.meth == "GET": doAssert body == content, "another content for " & r.path
    of 206:
      let (span, total) = (contentRange.split({' ', '/'})[1], contentRange.split('/')[1])
      let (first, last) = (parseInt(span.split('-')[0]), parseInt(span.split('-')[1]))
      doAssert parseInt(total) == content.len and r.range.len > 0
      doAssert length == last - first + 1
      if r.meth == "GET": doAssert body == content[first .. last], "another range"
    of 304: doAssert r.match == "*"
    of 416: doAssert r.range.len > 0 and contentRange == "bytes */" & $content.len
    else: doAssert false, $status & " for " & r.path
  doAssert at == client.got.len, "more than the answers"
  client.close()
