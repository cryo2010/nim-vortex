## Request-side helpers: req.form (application/x-www-form-urlencoded parsing) and
## content negotiation (req.accepts / acceptsLanguage over Accept headers).

import std/[unittest, net, strutils, tables]
import std/httpclient except Response
import vortex/[settings, request, server, routing]

proc hForm(req: Request, res: Response) {.gcsafe.} =
  let f = req.form                 # req.headers-shaped: [] is "" when absent
  res.send(Http200, f["name"] & "|" & f["q"])

proc hFields(req: Request, res: Response) {.gcsafe.} =
  try:
    var all: seq[string]
    for (k, v) in req.form: all.add k & "=" & v
    res.send(Http200, $all.len & ":" & all[0 ..< min(all.len, 8)].join("|"))
  except FormLimitError as e: res.send(Http413, e.msg)

proc hQuery(req: Request, res: Response) {.gcsafe.} =
  let onLoop = req.query.len
  req.blocking(onLoop):
    res.send(Http200, $onLoop & "," & $req.query.len & "," & $("" in req.query))

proc hAccept(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.accepts("application/json", "text/html"))

proc hLang(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.acceptsLanguage("en-US", "fr"))

var rt = newRouter()
rt.post("/form", hForm)
rt.post("/fields", hFields)
rt.get("/query", hQuery)
rt.get("/accept", hAccept)
rt.get("/lang", hLang)

var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

proc postForm(path, body: string): string =
  var c = newHttpClient(); defer: c.close()
  c.headers = newHttpHeaders({"Content-Type": "application/x-www-form-urlencoded"})
  c.postContent(base & path, body)

proc getWith(path, header, value: string): string =
  var c = newHttpClient(); defer: c.close()
  c.headers = newHttpHeaders({header: value})
  c.getContent(base & path)

suite "req.form (x-www-form-urlencoded)":
  test "fields are decoded, + is a space":
    check postForm("/form", "name=alice&q=hello+world") == "alice|hello world"

  test "percent-encoding is decoded":
    check postForm("/form", "name=a%20b&q=%40") == "a b|@"

  test "a non-form content type yields no fields":
    var c = newHttpClient(); defer: c.close()
    c.headers = newHttpHeaders({"Content-Type": "application/json"})
    check c.postContent(base & "/form", "name=alice") == "|"

  test "nothing between two & is no field":
    check postForm("/fields", "a=1&&&b=2&") == "2:a=1|b=2"
    check postForm("/fields", "&".repeat(1_000_000)) == "0:"
    check postForm("/fields", "=&a&=b&c=&%zz=+%4") == "5:=|a=|=b|c=|%zz= %4"

  test "nor is it a query parameter, on the loop and in blocking:":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/query?a=1&&&b=2&") == "2,2,false"
    check c.getContent(base & "/query?&&") == "0,0,false"

  test "how it is parsed is not part of the public API":
    check declared(FormFields)
    check not declared(parseUrlEncoded)
    check not declared(urlEncodedPairs)

  test "far more fields than a body of its size has are refused, not dropped":
    check postForm("/fields", "a&".repeat(10_000)).startsWith("10000:a=|")
    check postForm("/fields", "name=0123456789&".repeat(100_000)).startsWith("100000:")
    var c = newHttpClient(); defer: c.close()
    c.headers = newHttpHeaders({"Content-Type": "application/x-www-form-urlencoded"})
    let r = c.post(base & "/fields", "a&".repeat(1_000_000))
    check r.code == Http413
    check "too many form fields: 1000000" in r.body

suite "content negotiation (Accept)":
  test "highest q wins":
    check getWith("/accept", "Accept",
                  "text/html;q=0.8, application/json;q=0.9") == "application/json"

  test "type/* wildcard matches an offered subtype":
    check getWith("/accept", "Accept", "text/*") == "text/html"

  test "a quoted parameter may hold a comma or a semicolon (#573)":
    check getWith("/accept", "Accept",
                  "text/html;x=\"a, application/json;q=1\";q=0.5") == "text/html"
    check getWith("/accept", "Accept",
                  "text/html;x=\"a;q=0\", application/json;q=0.5") == "text/html"

  test "*/* falls to server preference (first offered)":
    check getWith("/accept", "Accept", "*/*") == "application/json"

  test "nothing acceptable returns empty":
    check getWith("/accept", "Accept", "image/png") == ""

suite "content negotiation (Accept-Language)":
  test "exact tag is chosen":
    check getWith("/lang", "Accept-Language", "fr, en-US;q=0.5") == "fr"

  test "a range matches a more specific offered tag":
    check getWith("/lang", "Accept-Language", "en") == "en-US"  # en matches en-US

srv.close()
echo "content ok"
