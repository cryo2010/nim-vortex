## Fuzz target: static files, through the event loop and the worker. The input is a few
## requests: a path made of names that matter, or any, and a Range or a precondition. An
## option byte at the end says how the client reads, which matters for a file that is
## streamed.
##
## Next to the directory served lies a secret, and links in it lead there. Nothing that is
## sent may have it, and what is in the directory comes as it is there.
include ./loopharness
import vortex/[routing, staticfiles]
import vortex/gzip
import std/strutils
from std/os import createDir, createSymlink, symlinkExists, setLastModificationTime, `/`
from std/times import fromUnix
from std/posix import mkfifo, Mode, errno, EEXIST

const
  secret = "THE SECRET"
  written = 784111777                    ## when all of the files were, as in RFC 9110
  writtenDate = "Sun, 06 Nov 1994 08:49:37 GMT"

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
  var large = newString(600_000)        # over twice fileChunkCap: this one is streamed
  for i in 0 ..< large.len: large[i] = char(32 + (i * 7 + i div 97) mod 95)
  files = @{"index.html": repeat("<p>index</p>", 500), "a.txt": "0123456789", "..x": "two dots",
            "sub/b c.css": "b {}", "sub/index.html": "sub index", "%41": "percent",
            "sub/deep/z": "", "large.bin": large}
  for (name, content) in files:
    writeFile(root / name, content)
    setLastModificationTime(root / name, fromUnix(written))
  # Nobody writes to it. It is there if another process had this number.
  doAssert mkfifo(cstring(root / "pipe"), Mode(0o600)) == 0 or errno == EEXIST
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
               "public-not", "a.txt%00", "A.TXT", "..%5csecret.txt", "linked", "pipe"]

proc matching(which: int, content: string): tuple[fields: string, status: int] =
  ## Preconditions with the validators that the file has, and what has to come of them.
  let tag = "\"" & $content.len & "-" & $written & "-0\""
  let part = if content.len > 2: 206 else: 200         # an empty file has no ranges
  const second = "Sun, 06 Nov 1994 08:49:36 GMT"
  const range = "\r\nRange: bytes=1-2"
  [("If-None-Match: " & tag, 304), ("If-None-Match: \"x\", W/" & tag, 304),
   ("If-Match: " & tag, 200), ("If-Match: W/" & tag, 412),
   ("If-Range: " & tag & range, part), ("If-Range: W/" & tag & range, 200),
   ("If-Range: " & writtenDate & range, part), ("If-Range: " & second & range, 200),
   ("If-Modified-Since: " & writtenDate, 304), ("If-Unmodified-Since: " & second, 412)][which]

proc percentDecoded(s: string): string =
  var i = 0
  while i < s.len:
    if s[i] == '%' and i + 2 < s.len and s[i + 1] in HexDigits and s[i + 2] in HexDigits:
      result.add char(parseHexInt(s[i + 1 .. i + 2]))
      i += 3
    else:
      result.add s[i]
      inc i

proc meant(path: string): string =
  ## What the directory has for `path`, if that is a plain one.
  var parts: seq[string]
  for raw in path.split('/'):
    if raw.len == 0: continue
    let name = percentDecoded(raw)
    if name in [".", ".."] or '/' in name or '\0' in name: return "\0"
    parts.add name
  contentAt(parts.join("/"))

fuzzMain:
  makeFiles()
  var c = Cursor(data: input)
  var asked: seq[tuple[meth, path, range, match: string, first, last, status: int]]
  let opts = if input.len > 0: ord(input[^1]) else: 0
  let slow = (opts and 1) != 0                   # reads a little at a time
  let leaves = (opts and 6) == 6                 # and is gone halfway
  let packs = (opts and 24) == 24                # takes gzip
  while not c.done and asked.len < 6:
    var path = ""
    for _ in 0 .. c.nextByte mod 5:
      path.add '/'
      if c.chance(6):
        for ch in c.nextBytes(c.nextByte mod 24):
          if ch > ' ' and ch < '\x7f' and ch notin {'?', '#'}: path.add ch
      else: path.add c.pick(names).replace(" ", "%20")
    var range, match = ""
    var status = 0                               # that has to come, 0: see below
    var first, last = -1                         # of a range that is well formed
    let kind = c.nextByte
    case kind mod 5
    of 0:
      first = c.nextByte
      last = c.nextByte * 2500
      range = "bytes=" & $first & "-" & $last
    of 1:
      range = "bytes="
      for ch in c.nextBytes(c.nextByte mod 20):
        if ch > ' ' and ch < '\x7f': range.add ch
    of 2:                                        # preconditions, and what comes of them
      match = ["If-None-Match: *", "If-Match: \"other\"", "If-Match: *",
               "If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT",
               "If-Unmodified-Since: Sat, 01 Jan 2000 00:00:00 GMT",
               "If-Range: \"other\"\r\nRange: bytes=1-2",
               "If-Range: Sat, 01 Jan 2000 00:00:00 GMT\r\nRange: bytes=1-2"][kind div 5 mod 7]
      if kind div 5 >= 40: (match, status) = matching((kind div 5 - 40) mod 10, meant(path))
    else: discard
    asked.add (c.pick(["GET", "GET", "GET", "HEAD"]), path, range, match, first, last, status)
  var wire = ""
  for r in asked:
    wire.add r.meth & " /f" & r.path & " HTTP/1.1\r\nHost: a\r\n"
    if r.range.len > 0: wire.add "Range: " & r.range & "\r\n"
    if r.match.len > 0: wire.add r.match & "\r\n"
    if packs: wire.add "Accept-Encoding: gzip\r\n"
    wire.add "\r\n"
  var client: Client
  var quiet = 0
  serve(initVortexConfig(numThreads = 1, shutdownGrace = 1, http3 = false, compress = packs),
        handler, nil,
        proc (): bool =
    if passes == 1:
      client = newClient(if slow: 20_000 else: high(int))
      client.toSend = @[wire]
      return true
    if passes == 2 and slow: smallBuffers()
    client.pass()
    if leaves and client.got.len > 100_000: client.close()
    if client.moved or working(): quiet = 0
    else: inc quiet
    quiet < quietPasses)
  doAssert secret notin client.got, "a file outside the directory was served"

  if client.fd < 0: return                       # it has left
  var at = 0
  for r in asked:
    let stop = client.got.find("\r\n\r\n", at)
    doAssert stop > 0, "no answer for " & r.path
    let head = client.got[at ..< stop].split("\r\n")
    at = stop + 4
    let status = parseInt(head[0][9 .. 11])
    var length = 0
    var contentRange = ""
    var packed = false
    for l in head:
      if l.startsWith("Content-Length: "): length = parseInt(l.substr(16))
      if l.startsWith("Content-Range: "): contentRange = l.substr(15)
      if l == "content-encoding: gzip": packed = true
    var body = ""
    if r.meth == "GET" and status notin [304, 412]:
      body = client.got.substr(at, at + length - 1)
      doAssert body.len == length, "a body cut short"
      at += length
      if packed:
        doAssert packs and status == 200
        body = gunzip(body, 1_000_000).data
    let content = meant(r.path)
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
    if r.status > 0 and not packs:               # packed, it has another tag
      doAssert status == r.status, $status & " for " & r.match
    case status
    of 200:
      doAssert r.status > 0 or r.match == "" or r.match == "If-Match: *" or
        r.match.startsWith("If-Range") or r.match.startsWith("If-Unmodified")
      doAssert packed or length == content.len
      if r.meth == "GET": doAssert body == content, "another content for " & r.path
    of 206:
      let (span, total) = (contentRange.split({' ', '/'})[1], contentRange.split('/')[1])
      let (first, last) = (parseInt(span.split('-')[0]), parseInt(span.split('-')[1]))
      doAssert parseInt(total) == content.len and (r.range.len > 0 or r.status == 206)
      doAssert length == last - first + 1
      if r.meth == "GET": doAssert body == content[first .. last], "another range"
    of 304: doAssert r.match.startsWith("If-None-Match") or r.match.startsWith("If-Modified")
    of 412: doAssert r.status == 412 or r.match == "If-Match: \"other\""
    of 416: doAssert r.range.len > 0 and contentRange == "bytes */" & $content.len
    else: doAssert false, $status & " for " & r.path
  doAssert at == client.got.len, "more than the answers"
  client.close()
