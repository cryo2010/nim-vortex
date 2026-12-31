## Static file serving over HTTP/1.1: raw sockets so status line, headers and
## body are checked exactly.

import std/[unittest, net, os, strutils, osproc]
import vortex/[settings, request, server, routing, staticfiles]
from ./helper import rawExchange

let dir = getTempDir() / "vortex_static_" & $getCurrentProcessId()
removeDir(dir)
createDir(dir)
createDir(dir / "sub")
writeFile(dir / "hello.txt", "hello static world")   # 18 bytes
writeFile(dir / "app.css", "body{color:red}")
writeFile(dir / "index.html", "<h1>root index</h1>")
writeFile(dir / "sub" / "index.html", "<h1>sub index</h1>")
writeFile(dir / "data.bin", "0123456789")            # 10 bytes
const bigPattern = "0123456789ABCDEF"
writeFile(dir / "big.dat", bigPattern.repeat(64 * 1024))   # 1 MiB, > stream threshold
# a secret outside the served root, for the traversal test
let secret = dir.parentDir / ("vortex_secret_" & $getCurrentProcessId())
writeFile(secret, "TOPSECRET")
# a directory whose index is a symlink pointing at the secret outside the root
createDir(dir / "trap")
createSymlink(secret, dir / "trap" / "index.html")

proc oneFile(path: string, opts = staticOptions()): RequestHandler =
  proc (req: Request, res: Response) {.gcsafe.} =
    res.sendFile(path, opts)      # res.sendFile: a specific trusted file

let r = newRouter()
let sh = staticHandler(dir)
r.get("/assets", sh)         # /assets and /assets/ -> directory index
r.get("/assets/*", sh)       # /assets/<path>
r.get("/one", oneFile(dir / "hello.txt"))   # res.sendFile
r.post("/one", oneFile(dir / "hello.txt"))
writeFile(dir / "..dots", "dotted")
createSymlink(secret, dir / "link")
let startDir = getCurrentDir()
setCurrentDir(dir)
r.get("/cwd/*", staticHandler(""))
setCurrentDir(startDir)
r.get("/cached", oneFile(dir / "data.bin", staticOptions(cacheControl = "max-age=60")))
var srv = newVortex(r.toHandler(), initVortexConfig(numThreads = 1, workerThreads = 2)).start(0)

proc raw(path: string, extra = ""): string =
  let s = newSocket()
  defer: s.close()
  s.connect("127.0.0.1", srv.port)
  s.send("GET " & path & " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n" &
         extra & "\r\n")
  var chunk = s.recv(65536, timeout = 2000)
  while chunk.len > 0:
    result.add chunk
    chunk = s.recv(65536, timeout = 2000)

proc rawHead(path: string): string =
  let s = newSocket()
  defer: s.close()
  s.connect("127.0.0.1", srv.port)
  s.send("HEAD " & path & " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
  var chunk = s.recv(65536, timeout = 2000)
  while chunk.len > 0:
    result.add chunk
    chunk = s.recv(65536, timeout = 2000)

proc status(resp: string): string =
  resp.splitLines()[0]

proc headerVal(resp, name: string): string =
  for ln in resp.splitLines():
    if ln.len == 0: break
    let c = ln.find(':')
    if c > 0 and cmpIgnoreCase(ln[0..<c].strip, name) == 0:
      return ln[c+1..^1].strip
  ""

proc bodyOf(resp: string): string =
  let i = resp.find("\r\n\r\n")
  if i >= 0: resp[i+4..^1] else: ""

suite "static file serving":
  test "serves a file with the right type, length and body":
    let resp = raw("/assets/hello.txt")
    check "200" in resp.status
    check resp.headerVal("Content-Type") == "text/plain; charset=utf-8"
    check resp.headerVal("Content-Length") == "18"
    check resp.headerVal("Accept-Ranges") == "bytes"
    check resp.headerVal("ETag").len > 0
    check resp.bodyOf == "hello static world"

  test "MIME from extension":
    check raw("/assets/app.css").headerVal("Content-Type") == "text/css; charset=utf-8"

  test "res.sendFile serves a specific file":
    let resp = raw("/one")
    check "200" in resp.status
    check resp.headerVal("Content-Type") == "text/plain; charset=utf-8"
    check resp.bodyOf == "hello static world"

  test "missing file is 404":
    check "404" in raw("/assets/nope.txt").status

  test "directory serves the index":
    check raw("/assets/").bodyOf == "<h1>root index</h1>"
    check raw("/assets/sub/").bodyOf == "<h1>sub index</h1>"

  test "path traversal is refused":
    let resp = raw("/assets/../vortex_secret_" & $getCurrentProcessId())
    check "404" in resp.status
    check "TOPSECRET" notin resp
    # encoded traversal too
    check "404" in raw("/assets/%2e%2e/etc/passwd").status

  test "one file has one path, but for empty segments and escaped letters":
    # A middleware that compares req.routePath must see the path of the file served.
    for path in ["/assets/sub/index.html", "/assets//sub/index.html", "/assets/s%75b/index%2ehtml"]:
      checkpoint path
      check raw(path).bodyOf == "<h1>sub index</h1>"
    for path in ["/assets/./sub/index.html", "/assets/x/../sub/index.html",
                 "/assets/sub/../sub/index.html", "/assets/%2e/sub/index.html",
                 "/assets/x/%2E./sub/index.html", "/assets/sub%2Findex.html",
                 "/assets/x%2f..%2fsub%2findex.html", "/assets/sub/..", "/assets/sub%00/index.html"]:
      checkpoint path
      check "404" in raw(path).status

  test "a name in another case or Unicode form is another name":
    # A case-insensitive volume (macOS) finds the file, past a guard that compares names.
    createDir(dir / "private")
    writeFile(dir / "private" / "caf\u00e9.txt", "composed")
    writeFile(dir / "private" / "e\u0301.txt", "decomposed")
    createSymlink("private", dir / "inside")
    for (path, body) in {"/assets/private/caf%C3%A9.txt": "composed",
                         "/assets/private/e%CC%81.txt": "decomposed",
                         "/assets/inside/caf%C3%A9.txt": "composed",
                         "/assets//inside//e%CC%81.txt": "decomposed"}:
      checkpoint path
      check raw(path).bodyOf == body
    for path in ["/assets/PRIVATE/caf%C3%A9.txt", "/assets/private/Caf%C3%A9.txt",
                 "/assets/private/cafe%CC%81.txt", "/assets/private/%C3%A9.txt",
                 "/assets/Inside/caf%C3%A9.txt", "/assets/inside/CAF%C3%A9.txt",
                 "/assets/SUB/", "/assets/SUB"]:
      checkpoint path
      check "404" in raw(path).status

  test "a directory index that is a symlink out of the root is refused (R8)":
    # Requesting the directory appends the index (index.html), which is a symlink
    # to a secret outside the root. Containment must be re-checked after the
    # append, or getFileInfo follows the link and serves the secret.
    let resp = raw("/assets/trap/")
    check "404" in resp.status
    check "TOPSECRET" notin resp

  test "a symlink out of the root is refused, for the root \"\" too":
    for path in ["/assets/link", "/cwd/link"]:
      check "404" in raw(path).status
    check raw("/cwd/hello.txt").bodyOf == "hello static world"

  test "a file whose name starts with two dots is in the root":
    check raw("/assets/..dots").bodyOf == "dotted"

  test "Range counts for GET and HEAD only":
    let resp = rawExchange(srv.port, "POST /one HTTP/1.1\r\nHost: h\r\n" &
      "Content-Length: 0\r\nRange: bytes=0-1\r\nConnection: close\r\n\r\n")
    check "200" in resp.status
    check resp.bodyOf == "hello static world"

  test "conditional GET returns 304 for a matching ETag":
    let etag = raw("/assets/hello.txt").headerVal("ETag")
    let resp = raw("/assets/hello.txt", "If-None-Match: " & etag & "\r\n")
    check "304" in resp.status
    check resp.bodyOf.len == 0

  test "If-Match with a non-matching tag returns 412":
    let resp = raw("/assets/hello.txt", "If-Match: \"nope\"\r\n")
    check "412" in resp.status

  test "If-Match with the current tag proceeds (200)":
    let etag = raw("/assets/hello.txt").headerVal("ETag")
    let resp = raw("/assets/hello.txt", "If-Match: " & etag & "\r\n")
    check "200" in resp.status

  test "If-Unmodified-Since in the past returns 412":
    let resp = raw("/assets/hello.txt",
                   "If-Unmodified-Since: Mon, 01 Jan 1990 00:00:00 GMT\r\n")
    check "412" in resp.status

  test "byte range returns 206 with the slice":
    let resp = raw("/assets/data.bin", "Range: bytes=2-5\r\n")
    check "206" in resp.status
    check resp.headerVal("Content-Range") == "bytes 2-5/10"
    check resp.headerVal("Content-Length") == "4"
    check resp.bodyOf == "2345"

  test "suffix range (last N bytes)":
    let resp = raw("/assets/data.bin", "Range: bytes=-3\r\n")
    check "206" in resp.status
    check resp.bodyOf == "789"

  test "unsatisfiable range is 416":
    let resp = raw("/assets/data.bin", "Range: bytes=50-60\r\n")
    check "416" in resp.status
    check resp.headerVal("Content-Range") == "bytes */10"

  test "Cache-Control goes with the file, not with a 412 or 416":
    let etag = raw("/cached").headerVal("ETag")
    for (extra, code, cached) in [("", "200", true), ("Range: bytes=2-5\r\n", "206", true),
        ("If-None-Match: " & etag & "\r\n", "304", true),
        ("If-Match: \"nope\"\r\n", "412", false),
        ("Range: bytes=100-200\r\n", "416", false)]:
      checkpoint code
      let resp = raw("/cached", extra)
      check code in resp.status
      check resp.headerVal("Cache-Control") == (if cached: "max-age=60" else: "")

  test "HEAD has the length but no body":
    let resp = rawHead("/assets/hello.txt")
    check "200" in resp.status
    check resp.headerVal("Content-Length") == "18"
    check resp.bodyOf.len == 0

  test "large file streams with Content-Length, body intact, not chunked":
    let resp = raw("/assets/big.dat")
    check "200" in resp.status
    check resp.headerVal("Content-Length") == "1048576"
    check "chunked" notin resp.toLowerAscii            # length-delimited, not chunked
    let body = resp.bodyOf
    check body.len == 1048576
    check body == bigPattern.repeat(64 * 1024)         # every byte correct

  test "small range on a large file stays buffered and correct":
    let resp = raw("/assets/big.dat", "Range: bytes=1048570-1048575\r\n")
    check "206" in resp.status
    check resp.bodyOf == "ABCDEF"                       # the last 6 bytes

  test "large range on a large file streams the slice (not buffered)":
    # Regression: a partial range used to bypass the streaming path and load the
    # whole requested slice into memory. `Range: bytes=1-` spans ~1 MiB (> the
    # stream threshold), so it must stream a length-delimited 206 with exact bytes.
    let resp = raw("/assets/big.dat", "Range: bytes=1-\r\n")
    check "206" in resp.status
    check resp.headerVal("Content-Length") == "1048575"
    check resp.headerVal("Content-Range") == "bytes 1-1048575/1048576"
    check "chunked" notin resp.toLowerAscii             # length-delimited, streamed
    check resp.bodyOf == bigPattern.repeat(64 * 1024)[1..^1]

  test "HEAD on a large file: Content-Length, no body":
    let resp = rawHead("/assets/big.dat")
    check resp.headerVal("Content-Length") == "1048576"
    check resp.bodyOf.len == 0

  test "keep-alive survives a streamed file (curl, one connection reused)":
    # In-process raw-socket reads race the server threads for CPU under a tight
    # timeout, so use curl (a separate process) for the reuse check. --next on
    # the same host reuses the connection; num_connects tallies new TCP opens.
    let curlBin = findExe("curl")
    if curlBin.len == 0:
      skip()
    else:
      let base = "http://127.0.0.1:" & $srv.port
      let (outp, rc) = execCmdEx(curlBin & " -s --http1.1 " &
        "-o /dev/null -w 'r1=%{size_download}|' " & base & "/assets/big.dat " &
        "--next -o /dev/null -w 'r2=%{size_download}|conn=%{num_connects}' " &
        base & "/assets/hello.txt")
      check rc == 0
      check "r1=1048576" in outp        # full streamed body
      check "r2=18" in outp             # second request served on the same conn
      check "conn=0" in outp            # no new TCP connection: the first was reused

  test "POST to a static path is 405 with Allow":
    let s = newSocket()
    defer: s.close()
    s.connect("127.0.0.1", srv.port)
    s.send("POST /assets/hello.txt HTTP/1.1\r\nHost: h\r\nConnection: close\r\n" &
           "Content-Length: 0\r\n\r\n")
    var resp = ""
    var chunk = s.recv(65536, timeout = 2000)
    while chunk.len > 0:
      resp.add chunk
      chunk = s.recv(65536, timeout = 2000)
    check "405" in resp.status
    check "GET" in resp.headerVal("Allow")

srv.close()
removeDir(dir)
removeFile(dir.parentDir / ("vortex_secret_" & $getCurrentProcessId()))
echo "static files ok"
