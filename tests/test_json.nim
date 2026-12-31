## JSON helpers: req.json (lazy-parsed + cached, empty body -> {}, raises on
## malformed) and res.send(json) (stringified, Content-Type application/json).

import std/[unittest, hashes, json, tables, strutils, osproc, os, net]
import std/httpclient except Response
import vortex/[settings, request, server, routing, clientjson]
import ./helper

proc echoJson(req: Request, res: Response) {.gcsafe.} =
  # Repeated req.json access exercises the per-request cache (one parse).
  let name = req.json{"name"}.getStr("")
  let age = req.json{"age"}.getInt(0)
  res.send(Http200, %*{"hello": name, "age": age})

proc emptyOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, $req.json)          # empty body -> {}

proc tableOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, %{"a": "1", "b": "2"}.toTable)     # % converts a Table

type
  Widget = object
    id: int
    tags: seq[string]
  Level = enum lLow, lHigh

proc objOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, Widget(id: 7, tags: @["a", "b"]))  # object -> JSON directly

proc tupleOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, (ok: true, count: 3))              # named tuple -> JSON object

proc seqOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, @[1, 2, 3])                        # seq -> JSON array

proc enumOut(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, lHigh)                             # enum -> JSON string

proc ctOverride(req: Request, res: Response) {.gcsafe.} =
  # a Content-Type in headers overrides the application/json default
  res.send(Http200, Widget(id: 1, tags: @[]),
           %*{"Content-Type": "application/vnd.api+json"})

proc keysIn(req: Request, res: Response) {.gcsafe.} =
  try: res.send(Http200, $req.json.len)
  except JsonParsingError as e: res.send(Http400, e.msg)

proc keysInWorker(req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    try: res.send(Http200, $req.json.len)
    except JsonParsingError as e: res.send(Http400, e.msg)

var rt = newRouter()
rt.post("/keys", keysIn)
rt.post("/keys/worker", keysInWorker)
rt.post("/echo", echoJson)
rt.get("/empty", emptyOut)
rt.get("/table", tableOut)
rt.get("/obj", objOut)
rt.get("/tuple", tupleOut)
rt.get("/seq", seqOut)
rt.get("/enum", enumOut)
rt.get("/ct", ctOverride)

var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

suite "json helpers":
  test "req.json parses body; res.send(json) sets application/json":
    var c = newHttpClient()
    defer: c.close()
    let r = c.post(base & "/echo", $ %*{"name": "ada", "age": 36})
    check r.code == Http200
    check "application/json" in r.headers["content-type"]
    check r.body == """{"hello":"ada","age":36}"""

  test "empty body parses as {}":
    var c = newHttpClient()
    defer: c.close()
    check c.getContent(base & "/empty") == "{}"

  test "res.send accepts a Table via %":
    var c = newHttpClient()
    defer: c.close()
    check c.getContent(base & "/table") == """{"a":"1","b":"2"}"""

  test "res.send serializes object/seq/enum, defaulting to application/json":
    var c = newHttpClient()
    defer: c.close()
    let r = c.get(base & "/obj")
    check "application/json" in r.headers["content-type"]
    check r.body == """{"id":7,"tags":["a","b"]}"""
    check c.getContent(base & "/seq") == "[1,2,3]"
    check c.getContent(base & "/enum") == "\"lHigh\""

  test "res.send accepts a named tuple as a JSON object":
    var c = newHttpClient()
    defer: c.close()
    check c.getContent(base & "/tuple") == """{"ok":true,"count":3}"""

  test "a Content-Type in headers overrides the application/json default":
    var c = newHttpClient()
    defer: c.close()
    check "application/vnd.api+json" in c.get(base & "/ct").headers["content-type"]

  test "malformed body: req.json raises -> 500 (not auto-400)":
    var c = newHttpClient()
    defer: c.close()
    check c.post(base & "/echo", "{not json").code == Http500

  test "req.json + res.send(json) over HTTP/2 (h2c)":
    let (output, rc) = execCmdEx(
      "curl -s --http2-prior-knowledge -w '|%{http_code}|%{http_version}' " &
      "-d '{\"name\":\"grace\",\"age\":45}' " & base & "/echo")
    check rc == 0
    check output.strip() == """{"hello":"grace","age":45}|200|2"""

proc members(keys: seq[string]): string =
  result = "{"
  for i, key in keys:
    if i > 0: result.add ','
    result.add '"' & key & "\":" & $i
  result.add '}'

proc sameSlotKeys(n: int): seq[string] =
  ## Keys that belong in one slot of a table of up to 8192. The hashes need no more in
  ## common, so plain text will do, where the keys of collide.nim are not UTF-8.
  var i = 0
  while result.len < n:
    let key = "k" & $i
    if (hash(key) and 8191) == 1234: result.add key
    inc i

suite "keys that a client made to collide (#522)":
  # The refusal is what shows that the work is bounded: it comes after some hundred
  # keys, whatever the number that follows.
  let crafted = sameSlotKeys(1000)

  test "req.json refuses them, on the loop and in blocking:":
    var c = newHttpClient()
    defer: c.close()
    for path in ["/keys", "/keys/worker"]:
      let ordinary = c.post(base & path, members(crafted[0 ..< 100]))
      check ordinary.code == Http200         # too few to be slow
      check ordinary.body == "100"
      let refused = c.post(base & path, members(crafted))
      check refused.code == Http400
      check "too many keys with the same hash" in refused.body

  test "wherever in the document they are":
    var plain: seq[string]
    for i in 0 ..< 2000: plain.add "plain" & $i
    for text in [members(plain & crafted), "[1,{\"a\":" & members(crafted) & "}]",
                 # one key, far from its slot, over and over
                 members(crafted[0 ..< 200] & crafted[199].repeat(20_000))]:
      try:
        discard parseClientJson(text)
        check false
      except JsonParsingError as e: check "too many keys with the same hash" in e.msg

  test "no object with keys of another making is refused":
    const n = 300_000
    proc shape(kind, i: int): string =
      case kind
      of 0: "id" & $i
      of 1: $i
      of 2: $(i * 1024)
      of 3: $(1_700_000_000_000 + i * 60_000)
      of 4: $(1970 + i div 372) & "-" & align($(i div 31 mod 12 + 1), 2, '0') & "-" &
            align($(i mod 31 + 1), 2, '0')
      of 5: toHex(i * 2654435761, 8).toLowerAscii & "-0000-4000-8000-" & toHex(i, 12)
      of 6: "00000000-0000-4000-8000-" & toHex(i, 12)
      of 7: "user" & $i & "@example.com"
      of 8: "/var/lib/some/quite/long/path/that/all/of/them/share/entry-" & $i & "/x"
      of 9: "a".repeat(100) & $i
      of 10: toHex(i, 5)
      else: $(i div 1000) & "." & $(i mod 1000)
    for kind in 0 .. 11:
      checkpoint "like " & shape(kind, 12345)
      var keys = newSeqOfCap[string](n)
      for i in 0 ..< n: keys.add shape(kind, i)
      check parseClientJson(members(keys)).len == n
    # one key that comes again and again is not a collision either
    check parseClientJson(members("same".repeat(1000).splitLines)).len == 1

suite "parseClientJson":
  test "reads JSON as parseJson does":
    for text in ["{}", "[]", " [ ] ", "null", "true", "false", "\"\"", "0", "-1", "-0", "0.5",
                 "1.5e3", "0e0", "-1.25E-3", "1E+2", "9223372036854775807",
                 "9223372036854775808", "-9223372036854775809",
                 "123456789012345678901234567890", "1e999", "-0.0", "{\"a\":1,\"a\":2}",
                 "\t{\"a\" : 1,\r\n\"b\":{\"c\":[1,[2,{}],null]} }\n",
                 "\"\\u00e9\\n\\/\\\"\\\\\\b\\f\\r\\t\\u0000\"", "\"\\uD83d\\ude00\"",
                 "\"h\xc3\xa9 \xe6\x97\xa5 \xf0\x9f\x98\x80 \x7f\"", "{\"\":0}", "\xef\xbb\xbf[1]",
                 "[".repeat(1001) & "]".repeat(1001)]:
      checkpoint text[0 ..< min(text.len, 60)]
      let node = parseClientJson(text)
      check node.kind == parseJson(text).kind
      check $node == $parseJson(text)

  test "a number of any length is the double next to it":
    proc num(text: string): float =
      let node = parseClientJson(text)
      check node.kind == JFloat
      node.getFloat
    let zeros = repeat('0', 500)
    check num("1." & zeros & "1") == 1.0
    check num("-1." & zeros & "1") == -1.0
    check num(repeat('1', 300) & ".5") == 1.1111111111111112e299
    check num(repeat('1', 600) & ".5") == Inf
    check num(repeat('1', 600) & ".5e-599") == 1.1111111111111112
    check num("0." & zeros & "123e501") == 1.23
    check num("1" & zeros & "e-500") == 1.0
    check num("0." & zeros & "e9") == 0.0
    # 2^53 + 1 lies in the middle of two: only the last digit tells which is next.
    check num("9007199254740993." & zeros) == 9007199254740992.0
    check num("9007199254740993." & zeros & "1") == 9007199254740994.0
    check num("9007199254740993." & zeros & zeros & "1") == 9007199254740994.0
    for e in ["99999999999999999999", "9223372036854775808", zeros & "400"]:
      check num("1e" & e) == Inf
      check num("-1E+" & e) == -Inf
      check num("1e-" & e) == 0.0
      check num("0e" & e) == 0.0
    check num("1e" & zeros & "2") == 100.0
    check num("18446744073709551616e1000") == Inf        # 2^64
    check $num("-0.0e99999999999999999999") == "-0.0"

  test "half a surrogate pair is within the grammar":
    check parseClientJson("\"a\\ud800b\\udc00\"").getStr == "a\uFFFDb\uFFFD"
    check parseClientJson("\"\\ud800\\ud83d\\ude00\"").getStr == "\uFFFD\u{1F600}"

  test "refuses all that is not (#571)":
    for text in ["", " ", "{\"a\":1}\0{\"a\":2} anything", "1\0", "\0", "[1\0]", "-", ".", "-.5",
                 ".5", "1.", "1.e2", "1e", "1e+", "01", "-01", "00", "+1", "0x10", "1_000",
                 "NaN", "Infinity", "-Infinity", "nul", "nulll", "True", "truefalse",
                 "[1,2,]", "[,]", "[1,,2]", "[1 2]", "{\"b\":1,\"a\":2,}", "{,}", "{\"a\"}",
                 "{\"a\" 1}", "{1:2}", "{a:1}", "{\"a\":}", "{\"a\":1 \"b\":2}", "{\"a\":1", "{\"a\"",
                 "[1", "[1,", "[", "{", "}", "]", ":", ",", "{} {}", "[] x", "[1}", "{\"a\":1]",
                 "/*c*/1", "1//", "// note\n[1]", "[1 /* two */, 2]",
                 "\"abc", "\"abc\\", "\"abc\\\"", "'a'", "\"\\x\"", "\"\\'\"", "\"\\v\"", "\"\\u12\"",
                 "\"\\u12g4\"", "\"\\ud800\\u12\"", "\"a\tb\"", "\"a\nb\"", "\"\0\"", "\"\x1f\"",
                 "\"\xff\"", "\"\xc3\"", "\"\xc0\x80\"", "\"\xed\xa0\x80\"", "\"\xf4\x90\x80\x80\"",
                 "\x0b1", "\xc2\xa01", "[1]\xef\xbb\xbf",
                 "[".repeat(1002) & "]".repeat(1002),
                 "{\"a\":".repeat(1002) & "1" & "}".repeat(1002)]:
      checkpoint escape(text[0 ..< min(text.len, 60)])
      expect JsonParsingError: discard parseClientJson(text)

  test "says where":
    try:
      discard parseClientJson("[1,\n 01]")
      check false
    except JsonParsingError as e: check e.msg == "input(2, 3) Error: ] expected"

srv.close()
echo "json helpers ok"
