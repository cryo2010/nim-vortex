import std/[unittest, httpcore, strutils]
import vortex/http1/parser

proc limits(maxHeaderSize = 16384, maxHeaderCount = 100,
            maxBodySize = 1024 * 1024): ParserLimits =
  ParserLimits(maxHeaderSize: maxHeaderSize, maxHeaderCount: maxHeaderCount,
               maxBodySize: maxBodySize)

proc parseAll(data: string, lim = limits()):
    tuple[res: ParseResult, p: RequestParser, body: string] =
  var p: RequestParser
  p.reset(0)
  var body = ""
  let res = p.parse(data, data.len, lim, body)
  (res, p, body)

proc parseByByte(data: string, lim = limits()):
    tuple[res: ParseResult, p: RequestParser, body: string] =
  ## Feed the buffer one byte at a time to exercise resumability.
  var p: RequestParser
  p.reset(0)
  var body = ""
  for i in 1 .. data.len:
    let res = p.parse(data, i, lim, body)
    if res != prNeedMore:
      return (res, p, body)
  (prNeedMore, p, body)

proc pathOf(p: RequestParser, data: string): string =
  data.substr(int(p.pathStart), int(p.pathStart + p.pathLen) - 1)

proc headerOf(p: RequestParser, data: string, i: int): (string, string) =
  let h = p.headers[i]
  (data.substr(int(h.nameStart), int(h.nameStart + h.nameLen) - 1),
   data.substr(int(h.valStart), int(h.valStart + h.valLen) - 1))

suite "request line":
  test "simple GET":
    let (res, p, _) = parseAll("GET /foo/bar?q=1 HTTP/1.1\r\nHost: x\r\n\r\n")
    check res == prComplete
    check p.httpMethod == HttpGet
    check p.pathOf("GET /foo/bar?q=1 HTTP/1.1\r\n\r\n") == "/foo/bar?q=1"
    check p.minor == 1
    check p.keepAlive

  test "HTTP/1.0 defaults to close":
    let (res, p, _) = parseAll("GET / HTTP/1.0\r\n\r\n")
    check res == prComplete
    check not p.keepAlive

  test "leading CRLF tolerated":
    let (res, p, _) = parseAll("\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
    check res == prComplete
    check p.httpMethod == HttpGet

  test "all methods":
    for (m, e) in [("GET", HttpGet), ("HEAD", HttpHead), ("POST", HttpPost),
                   ("PUT", HttpPut), ("DELETE", HttpDelete),
                   ("OPTIONS", HttpOptions), ("PATCH", HttpPatch),
                   ("TRACE", HttpTrace), ("CONNECT", HttpConnect)]:
      let (res, p, _) = parseAll(m & " / HTTP/1.1\r\nHost: x\r\n\r\n")
      check res == prComplete
      check p.httpMethod == e

  test "unknown method rejected":
    let (res, p, _) = parseAll("BREW / HTTP/1.1\r\nHost: x\r\n\r\n")
    check res == prError
    check p.errorStatus == Http501

  test "bad version":
    let (res, p, _) = parseAll("GET / HTTP/2.0\r\n\r\n")
    check res == prError
    check p.errorStatus == Http505

  test "garbage rejected":
    let (res, p, _) = parseAll("hello world\r\n\r\n")
    check res == prError
    check p.errorStatus in [Http400, Http501]

  test "bare LF rejected":
    let (res, _, _) = parseAll("GET / HTTP/1.1\n\n")
    check res == prError

suite "headers":
  test "header slices and OWS trimming":
    let data = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad:   spaced   \r\n\r\n"
    let (res, p, _) = parseAll(data)
    check res == prComplete
    check p.headers.len == 2
    check p.headerOf(data, 0) == ("Host", "example.com")
    check p.headerOf(data, 1) == ("X-Pad", "spaced")

  test "connection close":
    let (res, p, _) = parseAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check res == prComplete
    check not p.keepAlive

  test "1.0 keep-alive":
    let (res, p, _) = parseAll(
      "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
    check res == prComplete
    check p.keepAlive

  test "expect 100-continue":
    let (res, p, _) = parseByByte(
      "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello")
    check res == prComplete
    check p.expectContinue

  test "a HTAB in a field value is allowed":
    let (res, _, _) = parseAll("GET / HTTP/1.1\r\nHost: x\r\nX-Foo:\ta\tb\r\n\r\n")
    check res == prComplete

  test "a control character in a field value is rejected (RFC 9110 5.5)":
    for bad in ["\x00", "\r", "\x01", "\x1f", "\x7f"]:
      let (res, p, _) = parseAll(
        "GET / HTTP/1.1\r\nHost: x\r\nX-Foo: a" & bad & "b\r\n\r\n")
      check res == prError
      check p.errorStatus == Http400

proc hostOf(p: RequestParser, data: string): string =
  for i in 0 ..< p.headers.len:
    let (n, v) = p.headerOf(data, i)
    if cmpIgnoreCase(n, "host") == 0: return v

const
  goodHosts = ["localhost", "a.test:8080", "a.test:", "127.0.0.1:80", "[::1]", "[::1]:8443",
               "[fe80::1%25en0]", "[v1.a:b]", "my_host", "xn--bcher-kva.example",
               "a.test.", "a%20b", "a!$&'()*+,;=~", "A.Test"]
  badHosts = ["u@h", "u:p@h", "a/b", "http://a", "a:b", "a:80:80", "::1", "[::1", "[]",
              "[::1]x", "[::1]:x", "[a/b]", "a]", "a?b", "a#b", "a\\b", "a%2", "a%zz",
              "<a>", "a\"b", "b\xc3\xbccher"]

suite "the request target (RFC 9112 3.2)":
  test "absolute-form: the path is what follows the authority, which replaces Host":
    for (target, path) in {"http://a.test:81/x?q=1": "/x?q=1", "http://a.test:81/": "/",
                           "HTTPS://a.test:81//x": "//x", "http://a.test:81": "/",
                           "http://a.test:81?q=http://b/": "?q=http://b/"}:
      for host in ["b.test", "", "a.test:81"]:
        let data = "GET " & target & " HTTP/1.1\r\nX: y\r\nhOsT: " & host & "\r\nZ: z\r\n\r\n"
        for (res, p, _) in [parseAll(data), parseByByte(data)]:
          checkpoint data
          check res == prComplete
          check p.pathOf(data) == path
          check p.hostOf(data) == "a.test:81"
          check p.headers.len == 3
          check p.headerOf(data, 2) == ("Z", "z")

  test "absolute-form still needs one good Host, and does not outlive its request":
    for (host, ok) in {"": false, "Host: a\r\nHost: a\r\n": false,
                       "Host: u@a\r\n": false, "Host: a\r\n": true}:
      let (res, p, _) = parseAll("GET http://a/ HTTP/1.1\r\n" & host & "\r\n")
      check (res == prComplete) == ok
      if not ok: check p.errorStatus == Http400
    let data = "GET http://a/1 HTTP/1.1\r\nHost: b\r\n\r\nGET /2 HTTP/1.1\r\nHost: c\r\n\r\n"
    var p: RequestParser
    p.reset(0)
    var body = ""
    check p.parse(data, data.len, limits(), body) == prComplete
    check p.hostOf(data) == "a"
    p.reset(p.pos)
    check p.parse(data, data.len, limits(), body) == prComplete
    check p.hostOf(data) == "c"

  test "absolute-form takes an authority by the rule for Host":
    for h in goodHosts:
      let data = "GET http://" & h & "/p HTTP/1.1\r\nHost: x\r\n\r\n"
      let (res, p, _) = parseAll(data)
      checkpoint h
      check res == prComplete
      check p.hostOf(data) == h
    for h in badHosts:
      if '/' in h or '?' in h: continue          # end the authority here
      let (res, p, _) = parseAll("GET http://" & h & "/p HTTP/1.1\r\nHost: x\r\n\r\n")
      checkpoint h
      check res == prError
      check p.errorStatus == Http400

  test "a target of no known form is rejected":
    for line in ["GET x", "GET admin", "GET ?q", "GET *", "GET http:/a/x", "GET http:///x",
                 "GET http://:80/x", "GET http://", "GET http://a#f", "GET http:a", "GET http",
                 "GET ftp://a/x", "GET //a/x http://b", "GET a.test:80", "OPTIONS **",
                 "OPTIONS *?q", "CONNECT http://a:1/", "CONNECT u@a:1"]:
      let (res, p, _) = parseAll(line & " HTTP/1.1\r\nHost: x\r\n\r\n")
      checkpoint line
      check res == prError
      check p.errorStatus == Http400

  test "asterisk-form for OPTIONS and authority-form for CONNECT stay as they are":
    for (line, target) in {"OPTIONS *": "*", "CONNECT a.test:443": "a.test:443",
                           "CONNECT [::1]:443": "[::1]:443"}:
      let data = line & " HTTP/1.1\r\nHost: x\r\n\r\n"
      let (res, p, _) = parseAll(data)
      check res == prComplete
      check p.pathOf(data) == target
      check p.hostOf(data) == "x"

suite "Host header (RFC 9112 3.2)":
  test "a Host that is no host and port is rejected, also over HTTP/1.0":
    for h in badHosts:
      for minor in ["0", "1"]:
        let (res, p, _) = parseAll("GET / HTTP/1." & minor & "\r\nHost: " & h & "\r\n\r\n")
        checkpoint h
        check res == prError
        check p.errorStatus == Http400

  test "IP literals, ports, an empty Host and unusual names are accepted":
    for h in @goodHosts & @["", ":8080"]:
      let data = "GET / HTTP/1.1\r\nHost: " & h & "\r\n\r\n"
      let (res, p, _) = parseAll(data)
      checkpoint h
      check res == prComplete
      check p.hostOf(data) == h

  test "HTTP/1.1 without Host is rejected":
    let (res, p, _) = parseAll("GET / HTTP/1.1\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "HTTP/1.1 with Host is accepted":
    let (res, _, _) = parseAll("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    check res == prComplete

  test "HTTP/1.1 with duplicate Host is rejected":
    let (res, p, _) = parseAll(
      "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "a Host value with whitespace is rejected":
    let (res, p, _) = parseAll("GET / HTTP/1.1\r\nHost: a b\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "a bracketed IPv6 Host with a port is accepted":
    let (res, _, _) = parseAll("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n")
    check res == prComplete

  test "HTTP/1.0 without Host is accepted":
    let (res, _, _) = parseAll("GET / HTTP/1.0\r\n\r\n")
    check res == prComplete

  test "space in field name rejected":
    let (res, _, _) = parseAll("GET / HTTP/1.1\r\nHost: x\r\nBad Header: x\r\n\r\n")
    check res == prError

  test "too many headers":
    var data = "GET / HTTP/1.1\r\nHost: x\r\n"
    for i in 0 ..< 6: data.add "H" & $i & ": v\r\n"
    data.add "\r\n"
    let (res, p, _) = parseAll(data, limits(maxHeaderCount = 5))
    check res == prError
    check p.errorStatus == Http431

  test "oversized headers":
    var data = "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " & repeat('a', 300) & "\r\n\r\n"
    let (res, p, _) = parseAll(data, limits(maxHeaderSize = 128))
    check res == prError
    check p.errorStatus == Http431

  test "an oversized line gets the same answer whole and in pieces":
    let big = repeat('a', 300)
    for (data, status) in {
        "GET /" & big & "\n": Http414,
        "GET / HTTP/1.1\r\nX: " & big & "\n": Http431,
        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: " &
          big & "\r\n\r\n": Http431}:
      for (res, p, _) in [parseAll(data, limits(maxHeaderSize = 128)),
                          parseByByte(data, limits(maxHeaderSize = 128))]:
        check res == prError
        check p.errorStatus == status

suite "bodies":
  test "content-length body":
    let data = "POST /e HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello world"
    let (res, p, _) = parseAll(data)
    check res == prComplete
    check p.contentLength == 11
    check data.substr(p.bodyStart, p.bodyStart + p.bodyLen - 1) == "hello world"

  test "content-length body split across reads":
    let data = "POST /e HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello world"
    let (res, p, _) = parseByByte(data)
    check res == prComplete
    check data.substr(p.bodyStart, p.bodyStart + p.bodyLen - 1) == "hello world"

  test "invalid content-length":
    let (res, p, _) = parseAll("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1x\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "duplicate content-length":
    let (res, _, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab")
    check res == prError

  test "content-length plus transfer-encoding rejected":
    let (res, _, _) = parseAll("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n" &
      "Transfer-Encoding: chunked\r\n\r\n")
    check res == prError

  test "transfer-encoding on an HTTP/1.0 request rejected (RFC 9112 6.1)":
    let (res, p, _) = parseAll(
      "POST / HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "body over limit":
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n")
    check res == prError
    check p.errorStatus == Http413

  test "unknown transfer-encoding":
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n")
    check res == prError
    check p.errorStatus == Http501

  test "chunked as a non-final transfer-coding rejected (RFC 9112 6.1)":
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "chunked as the final coding among others frames as chunked (RFC 9112 6.1)":
    # `gzip, chunked` is well-framed (chunked is final); the message is chunked
    # and the inner coding is simply not decoded -- matches Go net/http / llhttp.
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n")
    check res == prComplete
    check p.chunked

  test "a parameter of chunked, or a quoted one of another coding, is rejected":
    for te in ["chunked;a=b", "chunked;", "chunked ;a", "chunked x", "chunked;q=1, chunked",
               "gzip;a=\"b, chunked", "gzip;a=\", chunked\""]:
      let (res, p, _) = parseAll("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: " &
                                 te & "\r\n\r\n0\r\n\r\n")
      checkpoint te
      check res == prError
      check p.errorStatus == Http400
    for te in ["chunked ,", ", Chunked", "gzip;q=1 , chunked"]:
      let (res, _, _) = parseAll("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: " &
                                 te & "\r\n\r\n0\r\n\r\n")
      checkpoint te
      check res == prComplete

  test "duplicate Transfer-Encoding header lines rejected (400)":
    # Two TE field lines combine into one coding list, leaving chunked non-final
    # (Go net/http rejects "too many transfer encodings"); a TE-desync guard.
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n" &
      "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    check res == prError
    check p.errorStatus == Http400

  test "a lone chunked coding is accepted":
    let (res, p, _) = parseAll(
      "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    check res == prComplete
    check p.chunked

suite "chunked":
  const chunked = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
                  "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n"

  test "chunked body decoded":
    let (res, p, body) = parseAll(chunked)
    check res == prComplete
    check p.chunked
    check body == "hello world"

  test "chunked split across reads":
    let (res, _, body) = parseByByte(chunked)
    check res == prComplete
    check body == "hello world"

  test "chunked with trailers":
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "3\r\nabc\r\n0\r\nX-Trailer: v\r\n\r\n"
    let (res, _, body) = parseAll(data)
    check res == prComplete
    check body == "abc"

  test "a trailer section over maxHeaderSize is a 431, whole and in pieces":
    const head = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
    const line = "X-T: " & repeat('v', 43) & "\r\n"        # 50 bytes
    for (lines, want) in [(3, prComplete), (4, prComplete), (5, prError)]:
      # The last one has a name that is dropped, which counts all the same.
      let data = head & "3\r\nabc\r\n0\r\n" & line.repeat(lines - 1) &
                 "Trailer: " & repeat('v', 39) & "\r\n\r\n"
      for (res, p, _) in [parseAll(data, limits(maxHeaderSize = 201)),
                          parseByByte(data, limits(maxHeaderSize = 201))]:
        check res == want
        if res == prError: check p.errorStatus == Http431
        else: check p.trailers.len == lines - 1

  test "the trailers stay right when the chunks before them are dropped":
    var data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "3\r\nabc\r\n0\r\nX-A: one\r\n"
    var p: RequestParser
    var body = ""
    p.reset(0)
    check p.parse(data, data.len, limits(), body) == prNeedMore
    for more in ["X-B: two\r\n", "\r\n"]:
      let (start, size) = p.dropParsedBody()
      data.delete(start ..< start + size)
      data.add more
      discard p.parse(data, data.len, limits(), body)
    check p.parse(data, data.len, limits(), body) == prComplete
    check p.pos == data.len
    check "abc" notin data
    var got: seq[string]
    for t in p.trailers:
      got.add data.substr(t.nameStart, t.nameStart + t.nameLen - 1) & "=" &
              data.substr(t.valStart, t.valStart + t.valLen - 1)
    check got == @["X-A=one", "X-B=two"]

  test "chunked over limit":
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "FFFFF\r\n"
    let (res, p, _) = parseAll(data, limits(maxBodySize = 1024))
    check res == prError
    check p.errorStatus == Http413

  test "chunk extension with control bytes rejected (400)":
    # A benign chunk-ext is ignored, but C0 control bytes in it are rejected
    # (llhttp does the same) so they can't hide desync content between parsers.
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "3;a\x00b\r\nabc\r\n0\r\n\r\n"
    let (res, p, _) = parseAll(data)
    check res == prError
    check p.errorStatus == Http400

  test "benign chunk extension is ignored":
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "3;name=value\r\nabc\r\n0\r\n\r\n"
    let (res, _, body) = parseAll(data)
    check res == prComplete
    check body == "abc"

  test "bad chunk size":
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
    let (res, _, _) = parseAll(data)
    check res == prError

  test "missing chunk CRLF":
    let data = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "3\r\nabcXX"
    let (res, _, _) = parseAll(data)
    check res == prError

suite "pipelining":
  test "two requests back to back":
    let data = "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n"
    var p: RequestParser
    p.reset(0)
    var body = ""
    check p.parse(data, data.len, limits(), body) == prComplete
    check p.pathOf(data) == "/a"
    let next = p.pos
    p.reset(next)
    check p.parse(data, data.len, limits(), body) == prComplete
    check p.pathOf(data) == "/b"
