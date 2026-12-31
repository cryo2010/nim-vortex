## Static file serving. File I/O blocks, so a request is served on the worker
## pool (`req.blocking:` path) and the bytes go out through `res.send`, which is
## thread-safe and protocol-neutral (identical over HTTP/1.1, /2 and /3, plain
## or TLS). Supports conditional requests (ETag / Last-Modified -> 304), byte
## ranges (206 / 416), a MIME table, and traversal-safe path resolution.
##
## ```nim
## let r = newRouter()
## let assets = staticHandler("public")      # serve ./public
## r.get("/assets", assets)                  # /assets, /assets/ -> index
## r.get("/assets/*", assets)                # /assets/<path>
## # or serve one file from any handler (router-free):
## r.get("/favicon.ico", proc(req: Request, res: Response) {.gcsafe.} =
##   res.sendFile("public/favicon.ico"))
## ```
##
## Large full-file GETs are streamed from the worker pool in bounded chunks
## (memory stays flat regardless of file size) with Content-Length preserved;
## small files, ranges, and HEAD are read in one shot. sendfile(2) is
## intentionally not used -- it does not compose with TLS or the readiness loop.

import std/[os, times, strutils, uri, httpcore, options]
from std/posix import nil          # qualified: its open/close would shadow File's
from std/oserrors import osLastError
import ./filesource
import ./request
from ./connection import fileChunkLen
from ./conditional import evalPreconditions, ifRangeApplies,
                          pcProceed, pcNotModified, pcFailed, httpDate,
                          parseRanges

type
  StaticOptions* = object
    index*: string          ## directory index file ("" disables; default index.html)
    cacheControl*: string   ## Cache-Control value ("" omits the header). Sent
                            ## with the file and a 304, not with an error
    etag*: bool             ## emit ETag and honor If-None-Match
    entityTag*: string      ## the ETag of the one file `sendFile` serves, such
                            ## as the digest it is stored under ("" makes one
                            ## from size and modification time). Bare, or as in
                            ## the header: `"abc"`, or `W/"abc"` for a weak one
    lastModified*: bool     ## emit Last-Modified and honor If-Modified-Since
    contentType*: string    ## Content-Type for every file served with these
                            ## options ("" picks it from the file extension)

proc staticOptions*(index = "index.html", cacheControl = "",
                    etag = true, lastModified = true,
                    contentType = "", entityTag = ""): StaticOptions =
  StaticOptions(index: index, cacheControl: cacheControl,
                etag: etag, lastModified: lastModified,
                contentType: contentType, entityTag: entityTag)

# --- MIME ------------------------------------------------------------------

proc mimeType(path: string): string =
  ## Content-Type from the file extension; text types carry a charset.
  ## Unknown extensions fall back to application/octet-stream.
  let (_, _, extDot) = path.splitFile()
  let ext = (if extDot.len > 0 and extDot[0] == '.': extDot[1..^1] else: extDot).toLowerAscii
  case ext
  of "html", "htm": "text/html; charset=utf-8"
  of "css": "text/css; charset=utf-8"
  of "js", "mjs": "text/javascript; charset=utf-8"
  of "json": "application/json"
  of "map": "application/json"
  of "xml": "application/xml"
  of "txt", "text", "md": "text/plain; charset=utf-8"
  of "csv": "text/csv; charset=utf-8"
  of "svg": "image/svg+xml"
  of "png": "image/png"
  of "jpg", "jpeg": "image/jpeg"
  of "gif": "image/gif"
  of "webp": "image/webp"
  of "avif": "image/avif"
  of "ico": "image/x-icon"
  of "bmp": "image/bmp"
  of "woff": "font/woff"
  of "woff2": "font/woff2"
  of "ttf": "font/ttf"
  of "otf": "font/otf"
  of "eot": "application/vnd.ms-fontobject"
  of "wasm": "application/wasm"
  of "pdf": "application/pdf"
  of "mp4": "video/mp4"
  of "webm": "video/webm"
  of "m3u8": "application/vnd.apple.mpegurl"      # HLS playlist (RFC 8216 4)
  of "ts": "video/mp2t"                           # HLS MPEG-TS segment
  of "m4s": "video/iso.segment"                   # HLS/DASH fMP4 segment
  of "ogg", "ogv": "video/ogg"
  of "mp3": "audio/mpeg"
  of "wav": "audio/wav"
  of "zip": "application/zip"
  of "gz", "gzip": "application/gzip"
  of "wasmmap": "application/json"
  else: "application/octet-stream"

# --- HTTP-date + validators ------------------------------------------------

proc makeEtag(size, sec, nsec: int64): string =
  ## Validator from size + mtime, opaque to the client. Down to the nanosecond,
  ## as far as the file system keeps them, so that a file rewritten within the
  ## second is not taken for the old one.
  "\"" & $size & "-" & $sec & "-" & $nsec & "\""

const badTag = "!"            ## what headerTag makes of a tag it cannot send

proc headerTag(tag: string): string =
  ## `StaticOptions.entityTag` as an ETag field value (RFC 9110 8.8.3).
  if tag.len == 0: return ""
  var first = if tag.startsWith("W/\""): 2 else: 0
  let quoted = tag.len >= first + 2 and tag[first] == '"' and tag[^1] == '"'
  if quoted: inc first
  for i in first ..< tag.len - ord(quoted):
    if tag[i] <= ' ' or tag[i] in {'"', '\x7F'}: return badTag
  if quoted: tag else: "\"" & tag & "\""

# Conditional-request evaluation (If-Match / If-None-Match / If-(Un)Modified-
# Since / If-Range) is shared with request.serveContent -- see conditional.nim.

# --- path safety -----------------------------------------------------------

proc resolveTail(raw: string): (bool, string) =
  ## Decode the wildcard tail, which the router captures raw, into a relative path.
  ## Returns (false, "") for a segment that is `.` or `..`, or has a `/` or NUL in it,
  ## however they are written. Clients resolve dot segments themselves (RFC 3986
  ## 5.2.4). Followed here, `x/../private/f` and `private%2Ff` would get a file past a
  ## middleware that guards `private/`: see `routePath`.
  var parts: seq[string]
  for seg in raw.split('/'):
    if seg.len == 0: continue
    let name = try: decodeUrl(seg, decodePlus = false)
               except CatchableError: return (false, "")
    if name in [".", ".."] or '/' in name or '\0' in name: return (false, "")
    parts.add name
  (true, parts.join("/"))

proc within(real, root: string): bool =
  ## Whether `real` is `root` or below it, both as expandFilename gives them. Not
  ## isRelativeTo, which takes a file named `..x` in the root for one outside.
  real == root or root == "/" or
    (real.len > root.len and real[root.len] == '/' and real.startsWith(root))

when defined(macosx):
  type AttrList {.importc: "struct attrlist", header: "<sys/attr.h>".} = object
    bitmapcount: cushort
    commonattr: uint32
  let
    attrBitMapCount {.importc: "ATTR_BIT_MAP_COUNT", header: "<sys/attr.h>".}: cushort
    attrCmnName {.importc: "ATTR_CMN_NAME", header: "<sys/attr.h>".}: uint32
    fsoptNofollow {.importc: "FSOPT_NOFOLLOW", header: "<sys/attr.h>".}: cuint
  proc getattrlist(path: cstring, list: ptr AttrList, buf: pointer, size: csize_t,
                   options: cuint): cint {.importc, header: "<unistd.h>".}

  proc entryName(path: string): string =
    ## The name of the last component of `path` as its directory has it, of a symlink
    ## the link's own; "" on an error.
    type Answer = object       # length, attrreference_t, and the name with a NUL
      size: uint32
      offset: int32            # from this field
      length: uint32
      text: array[1024, char]  # 255 characters of up to 3 bytes at most
    var list {.noinit.}: AttrList
    zeroMem(addr list, sizeof(list))
    list.bitmapcount = attrBitMapCount
    list.commonattr = attrCmnName
    var answer: Answer
    if getattrlist(cstring(path), addr list, addr answer, csize_t(sizeof(answer)),
                   fsoptNofollow) != 0 or answer.length < 2 or answer.offset < 8 or
        int(answer.offset) + int(answer.length) > sizeof(answer) - 4: return
    result = newString(int(answer.length) - 1)
    copyMem(addr result[0], cast[pointer](cast[int](addr answer.offset) + answer.offset),
            result.len)

proc namedExactly(candidate, real, root: string): bool =
  ## Whether every component of `candidate` below `root` is spelt as in the file system.
  ## A macOS volume finds `private` as `PRIVATE` too, and `é` in either Unicode form: a
  ## middleware that guards `private/` would not see it. `real` is what candidate
  ## resolves to, which macOS gives in the names on disk. So only a symlink, or a wrong
  ## name, costs more than the comparison.
  ##
  ## Not known elsewhere: Linux has such directories as well (vfat, SMB, casefold), but
  ## resolves a path to the names in it.
  when defined(macosx):
    if candidate == real: return true
    var at = if root == "/": 0 else: root.len
    while at < candidate.len:
      let stop = (let e = candidate.find('/', at + 1); if e < 0: candidate.len else: e)
      if entryName(candidate[0 ..< stop]) != candidate[at + 1 ..< stop]: return false
      at = stop
  true

# --- worker: stat, validate, range, read, send -----------------------------

proc notFound(res: Response) = res.send(Http404, "404 Not Found")

proc serverError(res: Response) = res.send(Http500, "500 Internal Server Error")

proc readWindow(file: FileSource, length: int, buf: var string): bool =
  buf = newString(length)
  length == 0 or file.readNext(addr buf[0], length)

proc serveResolved(req: Request, res: Response, data: string)
                  {.nimcall, gcsafe.} =
  ## Worker body: `data` packs
  ## candidate\0rootReal\0index\0cacheControl\0contentType\0entityTag\0flags
  ## (flags = <etag><lastModified> as '0'/'1'). rootReal "" = trusted path
  ## (sendFile), skip the containment check.
  let f = data.split('\0')
  if f.len != 7: notFound(res); return
  let candidate = f[0]
  let rootReal = f[1]
  let index = f[2]
  let cacheControl = f[3]
  let contentType = f[4]
  let entityTag = f[5]
  let useEtag = f[6].len >= 1 and f[6][0] == '1'
  let useLastMod = f[6].len >= 2 and f[6][1] == '1'
  if entityTag == badTag: serverError(res); return

  # Resolve symlinks + normalize; missing path -> 404. Containment closes any
  # symlink that points outside the root.
  var real: string
  try: real = expandFilename(candidate)
  except CatchableError: notFound(res); return
  if rootReal.len > 0 and
      not (real.within(rootReal) and candidate.namedExactly(real, rootReal)):
    notFound(res); return

  # From here on everything is said of, and read from, this one open file. It is
  # closed when the last holder lets go of it (see FileSource).
  var st: posix.Stat
  var file = openFileSource(real, st)
  if not file.isNil and posix.S_ISDIR(st.st_mode):
    if index.len == 0: notFound(res); return
    real = real / index
    # Re-resolve + re-check containment (R8): the index entry may itself be a
    # symlink pointing outside the root. Without this, opening it would follow
    # it and serve a file outside the served directory.
    if rootReal.len > 0:
      try: real = expandFilename(real)
      except CatchableError: notFound(res); return
      if not real.within(rootReal): notFound(res); return
    file = openFileSource(real, st)
    if not file.isNil and posix.S_ISDIR(st.st_mode): notFound(res); return
  if file.isNil:
    # Out of descriptors or memory is the server's trouble, not a missing file.
    let err = cint(osLastError())
    if err in [posix.EMFILE, posix.ENFILE, posix.ENOMEM, posix.EIO]:
      serverError(res)
    else: notFound(res)
    return

  let size = int64(st.st_size)
  let mtime = initTime(int64(st.st_mtim.tv_sec), int(st.st_mtim.tv_nsec))
  let etag = if entityTag.len > 0: entityTag
             else: makeEtag(size, int64(st.st_mtim.tv_sec),
                            int64(st.st_mtim.tv_nsec))
  let lastMod = httpDate(mtime)

  var hdrs: seq[(string, string)]
  hdrs.add ("Accept-Ranges", "bytes")
  if useEtag: hdrs.add ("ETag", etag)
  if useLastMod: hdrs.add ("Last-Modified", lastMod)
  # Cache-Control is about the file: not on a 412 or 416, which a cache would then
  # keep and answer later requests with.
  let caching = if cacheControl.len > 0: @[("Cache-Control", cacheControl)]
                else: @[]

  # Preconditions (RFC 9110 13.2.2): If-Match / If-Unmodified-Since -> 412, then
  # If-None-Match / If-Modified-Since -> 304. Shared with request.serveContent.
  let condEtag = if useEtag: etag else: ""
  let condLastMod = if useLastMod: some(mtime) else: none(Time)
  let mime = if contentType.len > 0: contentType else: mimeType(real)
  # Whether the whole file would go out compressed, see serveContent (#490).
  let (varies, coding) = res.codingFor(200, mime, size, res.withPending(hdrs))
  let coded = coding.len > 0
  if varies: hdrs = varyByCoding(hdrs)          # a 304 and a 206 too
  case evalPreconditions(req.header("if-match"), req.header("if-none-match"),
      req.header("if-modified-since"), req.header("if-unmodified-since"),
      condEtag, condLastMod, req.method in {HttpGet, HttpHead})
  of pcNotModified:
    res.send(Http304, "", (if coded: codedHeaders(hdrs, "") else: hdrs) & caching)
    return
  of pcFailed:      res.send(HttpCode(412), "", hdrs); return
  of pcProceed:     discard

  # Range (single). If-Range gates it: only apply when the validator still
  # matches, else serve the full 200. (Multiple ranges are served as full 200
  # here; request.serveContent emits multipart/byteranges for in-memory bodies.)
  var s = 0'i64
  var e = size - 1
  var partial = false
  let rangeHdr = if req.method in {HttpGet, HttpHead}: req.header("range")
                 else: ""             # RFC 9110 14.2: no other method has ranges
  if rangeHdr.len > 0 and size > 0:
    if ifRangeApplies(req.header("if-range"), condEtag,
                      if coded: none(Time) else: condLastMod):
      let (satisfiable, ranges) = parseRanges(rangeHdr, size)
      if not satisfiable:
        hdrs.add ("Content-Range", "bytes */" & $size)
        res.send(HttpCode(416), "", hdrs); return
      # parseRanges already collapses a whole-body single range to `@[]` (200);
      # a genuine multi-range set is served as a full 200 here (streaming emits
      # one window -- request.serveContent handles multipart/byteranges).
      if ranges.len == 1:
        s = ranges[0].start; e = ranges[0].finish; partial = true
  hdrs.add caching

  # The byte window to serve: the requested range, or the whole file.
  let startOff = if partial: s else: 0'i64
  let respLen  = if partial: e - s + 1 else: size
  let status   = if partial: 206 else: 200
  if partial:
    hdrs.add ("Content-Range", "bytes " & $s & "-" & $e & "/" & $size)

  # Stream any large window -- full file OR a large range -- so the whole thing
  # never sits in memory at once (a partial range is NOT inherently small: e.g.
  # `Range: bytes=1-` on a multi-GB file). Only small responses are buffered.
  # Small is what a streamed one leaves behind at most when its client stops reading
  # (#477).
  let chunk = fileChunkLen(res.fd, res.stream)
  let streamed = respLen > 2 * chunk
  if streamed and req.method == HttpHead:
    # The headers of the GET, and no need to read the file. A smaller one is read
    # like for the GET: whether that is compressed, and to what length, depends on
    # the content (#476). The body is dropped further on.
    emitFileStart(res, status, mime, hdrs, respLen, "", FileSource())
    return
  file.window(startOff, respLen)
  var body: string
  if not file.readWindow(if streamed: chunk else: int(respLen), body):
    # The file cannot supply the bytes its size promised, so the Content-Length
    # about to be declared would be a lie. Nothing has been sent yet: answer with
    # a status code rather than opening a body that can only end short.
    serverError(res); return
  if streamed:
    emitFileStart(res, status, mime, hdrs, respLen, body, move file)
    return
  hdrs.add ("Content-Type", mime)
  res.send(HttpCode(status), body, hdrs)

proc pack(candidate, rootReal: string, opts: StaticOptions): string =
  candidate & '\0' & rootReal & '\0' & opts.index & '\0' & opts.cacheControl &
    '\0' & opts.contentType & '\0' & headerTag(opts.entityTag) &
    '\0' & (if opts.etag: "1" else: "0") & (if opts.lastModified: "1" else: "0")

# --- public API ------------------------------------------------------------

proc sendFile*(res: Response, path: string, opts = staticOptions()) =
  ## Serve one specific file (a trusted path -- no traversal resolution) on the
  ## worker pool. Honors conditional requests and ranges. Call from a handler
  ## (router-free): `res.sendFile("public/index.html")`. Request and Response
  ## are the same handle; the worker rebuilds both from it.
  ##
  ## From the call on the response is the file's: later calls on it do nothing, but
  ## for `res.abort()`, `res.ended` is true, and an exception leaves it as it is.
  ##
  ## In a `blocking:` body (or on any other thread) it may be called too: the
  ## body's own request is answered by its worker, once, like a `send` there.
  ##
  ## `opts.entityTag` names the content, for a file whose digest is known. A tag
  ## with whitespace, a control character or a quote inside is answered 500.
  dispatchBlockingData(
    Request(core: res.core, fd: res.fd, gen: res.gen, stream: res.stream,
            serial: res.serial),
    serveResolved, pack(path, "", opts))

proc staticHandler*(rootDir: string, opts = staticOptions()): RequestHandler =
  ## A handler serving files under `rootDir`, keyed off the route's trailing
  ## `*` wildcard (`req.param("*")`). Register it on a `/prefix/*` route (and,
  ## for the directory index, the bare `/prefix`):
  ##
  ## ```nim
  ## let h = staticHandler("public")
  ## r.get("/assets", h)       # /assets and /assets/ -> index
  ## r.get("/assets/*", h)     # /assets/<path>
  ## ```
  ##
  ## `rootDir` is resolved once here (at setup), and the resolved path bounds
  ## every request (symlinks included), so traversal cannot escape it. On macOS a
  ## name in another case than on the disk is a 404, see `namedExactly`. "" is the
  ## current directory, like ".". Raises
  ## ValueError for `opts.entityTag`, which one file has and a directory has not.
  if opts.entityTag.len > 0:
    raise newException(ValueError,
      "staticHandler serves many files: they cannot share one entityTag")
  let rootReal =
    try: expandFilename(if rootDir.len > 0: rootDir else: ".")
    except CatchableError: rootDir
  proc (req: Request, res: Response) {.gcsafe.} =
    let (ok, rel) = resolveTail(req.param("*"))
    if not ok:
      res.send(Http404, "404 Not Found")
      return
    let candidate = if rel.len == 0: rootReal else: rootReal / rel
    dispatchBlockingData(req, serveResolved, pack(candidate, rootReal, opts))
