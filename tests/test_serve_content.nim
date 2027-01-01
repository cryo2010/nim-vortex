## conditional.nim (preconditions + range parsing) as pure units, and
## request.serveContent end-to-end: conditional GET (304), write preconditions
## (412), single + multiple byte ranges (206 / multipart/byteranges), and 416.

import std/[unittest, net, strutils, tables, times, options, osproc]
import std/httpclient except Response
import vortex/[settings, request, server, routing]
import vortex/conditional

suite "conditional (pure)":
  test "etagIn: weak comparison matches W/ on either side; strong does not":
    check etagIn("\"a\", \"b\"", "\"b\"", strong = false)
    check etagIn("W/\"b\"", "\"b\"", strong = false)     # weak cmp ignores W/
    check not etagIn("W/\"b\"", "\"b\"", strong = true)  # strong: weak excluded
    check etagIn("*", "\"anything\"", strong = true)

  test "evalPreconditions precedence (RFC 9110 13.2.2)":
    let lm = some(fromUnix(1000))
    # If-Match miss -> 412
    check evalPreconditions("\"x\"", "", "", "", "\"y\"", lm, true) == pcFailed
    # If-None-Match hit on GET -> 304, on non-GET -> 412
    check evalPreconditions("", "\"y\"", "", "", "\"y\"", lm, true) == pcNotModified
    check evalPreconditions("", "\"y\"", "", "", "\"y\"", lm, false) == pcFailed
    # If-Unmodified-Since in the past (resource newer) -> 412
    check evalPreconditions("", "", "", httpDate(fromUnix(500)), "", lm, true) == pcFailed
    # nothing blocks -> proceed
    check evalPreconditions("", "", "", "", "\"y\"", lm, true) == pcProceed

  test "parseHttpDate takes the three forms of RFC 9110 5.6.7 (#549)":
    let t = some(fromUnix(784111777))
    for date in ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT",
                 "Sun Nov  6 08:49:37 1994", " Sun Nov  6 08:49:37 1994 "]:
      checkpoint date
      check parseHttpDate(date) == t
    check parseHttpDate("Tue Nov 14 22:13:20 2023") == some(fromUnix(1700000000))
    for bad in ["", ",", "Sunday, 06-Nov-1994 08:49:37 GMT", "Sun, 06-Nov-94 08:49:37 GMT",
                "Sunday, 06-Nov-+4 08:49:37 GMT", "Sunday, 6-Nov-94 08:49:37 GMT",
                "Sunday, 31-Feb-94 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 PST",
                "Sun Nov 6 08:49:37 1994", "Sun Nov  6 08:49:37 1994 GMT", "Sun Nov  6 1994"]:
      checkpoint bad
      check parseHttpDate(bad).isNone

  test "a date that is cut, or has another character in it, is no error":
    for date in ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT",
                 "Sun Nov  6 08:49:37 1994", "Wed Nov 16 08:49:37 1994"]:
      for n in 0 ..< date.len:
        checkpoint date[0 ..< n]
        check parseHttpDate(date[0 ..< n]).isNone
        for c in ' ' .. '~':
          var other = date
          other[n] = c
          discard parseHttpDate(other)
          discard parseHttpDate(other[0 ..< n + 1])
          discard parseHttpDate(other & c)

  test "a year of two digits is at most 50 years ahead":
    proc year(date: string): int =
      parseHttpDate(date, now = fromUnix(1798632000)).get.utc.year   # 2026-12-30 12:00
    check year("Sunday, 06-Nov-27 08:49:37 GMT") == 2027
    check year("Sunday, 06-Nov-76 08:49:37 GMT") == 2076
    check year("Wednesday, 30-Dec-76 11:59:59 GMT") == 2076
    check year("Wednesday, 30-Dec-76 12:00:01 GMT") == 1976
    check year("Sunday, 06-Nov-77 08:49:37 GMT") == 1977
    check year("Tuesday, 29-Feb-00 08:49:37 GMT") == 2000

  test "parseRanges: single, multiple, suffix, unsatisfiable, whole":
    check parseRanges("bytes=0-3", 16) == (true, @[(0'i64, 3'i64)])
    check parseRanges("bytes=0-3,8-11", 16) == (true, @[(0'i64, 3'i64), (8'i64, 11'i64)])
    check parseRanges("bytes=-4", 16) == (true, @[(12'i64, 15'i64)])   # last 4
    check parseRanges("bytes=100-200", 16) == (false, newSeq[ByteRange]())  # 416
    check parseRanges("bytes=0-15", 16) == (true, newSeq[ByteRange]())  # whole -> 200

  test "parseRanges takes digits only, as many as there are":
    let whole = (true, newSeq[ByteRange]())
    for bad in ["1_0-12", "+1-3", "1-+3", "1--3", "--3", "-+3", "-", "a-b", "0-1,2_0-"]:
      check parseRanges("bytes=" & bad, 16) == whole
    let huge = "99999999999999999999999"
    check parseRanges("bytes=4-" & huge, 16) == (true, @[(4'i64, 15'i64)])
    check parseRanges("bytes=" & huge & "-", 16) == (false, newSeq[ByteRange]())
    check parseRanges("bytes=-" & huge, 16) == whole

const bodyStr = "0123456789ABCDEF"          # 16 bytes
const etag = "\"v1\""
const lmUnix = 1700000000                   # Tue, 14 Nov 2023 22:13:20 GMT

proc content(req: Request, res: Response) {.gcsafe.} =
  req.serveContent(res, bodyStr, "application/x-test",
                   etag = etag, lastModified = some(fromUnix(lmUnix)),
                   cacheControl = "max-age=60")

var rt = newRouter()
rt.get("/c", content)
var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

proc req(headers: seq[(string, string)] = @[]): auto =
  var c = newHttpClient(maxRedirects = 0)
  if headers.len > 0: c.headers = newHttpHeaders(headers)
  let r = c.get(base & "/c")
  c.close()
  r

suite "serveContent end-to-end":
  test "plain GET: 200 with validators, Accept-Ranges, single Content-Type":
    let r = req()
    check r.status.startsWith("200")
    check r.body == bodyStr
    check r.headers["etag"] == etag
    # httpclient splits comma-bearing header values; rejoin the IMF-fixdate.
    check "GMT" in r.headers.table["last-modified"].join(", ")
    check r.headers["accept-ranges"] == "bytes"
    check r.headers["cache-control"] == "max-age=60"
    check r.headers.table["content-type"].len == 1          # no duplicate
    check r.headers["content-type"] == "application/x-test"

  test "If-None-Match hit -> 304, no body":
    # httpclient reads a 304 up to the end of the connection.
    let r = req(@[("If-None-Match", etag), ("Connection", "close")])
    check r.status.startsWith("304")
    check r.body.len == 0
    check r.headers["cache-control"] == "max-age=60"

  test "If-Match miss -> 412":
    check req(@[("If-Match", "\"other\"")]).status.startsWith("412")

  test "If-Unmodified-Since before mtime -> 412":
    check req(@[("If-Unmodified-Since", httpDate(fromUnix(1000)))]).status.startsWith("412")

  test "a date in an obsolete form counts in every condition":
    for date in ["Tuesday, 14-Nov-23 22:13:20 GMT", "Tue Nov 14 22:13:20 2023"]:
      checkpoint date
      check req(@[("If-Modified-Since", date), ("Connection", "close")]).code == Http304
      check req(@[("If-Unmodified-Since", date)]).code == Http200
      check req(@[("Range", "bytes=0-3"), ("If-Range", date)]).code == Http206
    for date in ["Tuesday, 14-Nov-23 22:13:19 GMT", "Tue Nov 14 22:13:19 2023"]:
      checkpoint date
      check req(@[("If-Modified-Since", date)]).code == Http200
      check req(@[("If-Unmodified-Since", date)]).code == Http412
      check req(@[("Range", "bytes=0-3"), ("If-Range", date)]).code == Http200

  test "single Range -> 206 with the slice + Content-Range":
    let r = req(@[("Range", "bytes=0-3")])
    check r.status.startsWith("206")
    check r.body == "0123"
    check r.headers["content-range"] == "bytes 0-3/16"

  test "multiple Range -> 206 multipart/byteranges with both parts":
    # curl sends the multi-range header verbatim (Nim's httpclient splits the
    # comma into two Range fields, so the server would see only the first).
    let (output, rc) = execCmdEx("curl -s -i -H 'Range: bytes=0-3,8-11' " & base & "/c")
    check rc == 0
    check "206" in output
    check "multipart/byteranges" in output.toLowerAscii
    check "bytes 0-3/16" in output
    check "bytes 8-11/16" in output
    check "0123" in output
    check "89AB" in output

  test "unsatisfiable Range -> 416 with Content-Range */size":
    let r = req(@[("Range", "bytes=100-200")])
    check r.status.startsWith("416")
    check r.headers["content-range"] == "bytes */16"

  test "Cache-Control goes with the content, not with a 412 or 416":
    for (header, code, cached) in [(("Range", "bytes=0-3"), "206", true),
        (("If-Match", "\"nope\""), "412", false),
        (("Range", "bytes=100-200"), "416", false)]:
      let r = req(@[header])
      check r.status.startsWith(code)
      check r.headers.hasKey("cache-control") == cached

  test "If-Range with a stale validator ignores Range -> full 200":
    let r = req(@[("Range", "bytes=0-3"), ("If-Range", "\"stale\"")])
    check r.status.startsWith("200")
    check r.body == bodyStr

srv.close()
echo "serveContent ok"
