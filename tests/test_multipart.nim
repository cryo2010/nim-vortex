## multipart/form-data: the pure parser (RFC 7578) and the req.form / req.files
## accessors (req.headers-shaped) end to end with a real curl -F upload.

import std/[unittest, net, strutils, os, osproc, httpcore]
import vortex/[settings, request, server, routing]
import vortex/multipart

suite "multipart parser (pure)":
  const bnd = "X-BOUNDARY"
  const body =
    "preamble to ignore\r\n" &
    "--X-BOUNDARY\r\n" &
    "Content-Disposition: form-data; name=\"title\"\r\n\r\n" &
    "Hello World\r\n" &
    "--X-BOUNDARY\r\n" &
    "Content-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n" &
    "Content-Type: text/plain\r\n\r\n" &
    "file\r\ncontents\r\n" &                    # body may contain CRLF
    "--X-BOUNDARY--\r\n"

  test "boundary extraction (bare + quoted)":
    check multipartBoundary("multipart/form-data; boundary=X-BOUNDARY") == "X-BOUNDARY"
    check multipartBoundary("multipart/form-data; boundary=\"a b\"") == "a b"
    check multipartBoundary("application/json") == ""

    check multipartBoundary("multipart/form-data; x=\"; boundary=no\"; boundary=yes") == "yes"
    check multipartBoundary("multipart/form-data; Boundary = \"a;b\"; boundary=c") == "a;b"

  proc disposition(params: string): MultipartForm =
    parseMultipart("--b\r\nContent-Disposition: form-data; " & params &
                   "\r\n\r\nv\r\n--b--", "b")

  test "quoted strings in the name and filename (#573)":
    for (params, name, filename) in [
        ("name=\"up\"; filename=\"report;v2.pdf\"", "up", "report;v2.pdf"),
        ("name=\"up\"; filename=\"cat.png; filename=shell.php; x\"", "up",
         "cat.png; filename=shell.php; x"),
        ("filename=\"a; name=role\"; name=\"up\"", "up", "a; name=role"),
        ("name=up; filename=a.txt", "up", "a.txt"),                      # no quotes
        ("NAME = \"up\" ; FileName = \"a\"", "up", "a"),
        # curl escapes a quote and a backslash, or like browsers sends %22
        ("name=\"up\"; filename=\"a\\\"b\\\\c; d.txt\"", "up", "a\"b\\c; d.txt"),
        ("name=\"up\"; filename=\"a%22b.txt\"", "up", "a%22b.txt"),
        # and browsers do not escape a backslash
        ("name=\"up\"; filename=\"C:\\dir\\a.txt\"", "up", "C:\\dir\\a.txt"),
        ("name=\"up\"; filename=\"C:\\dir\\\"", "up", "C:\\dir\\"),
        ("name=\"up\"; filename=\"open; x=1", "up", "\"open"),           # never closed
        ("name=\"up\"; filename=it's \"it\"; x=1", "up", "it's \"it\""),
        ("name=\"up\"; filename=\"\"", "up", ""),
        # the first of two counts
        ("name=\"up\"; name=\"role\"; filename=\"a\"; filename=\"b\"", "up", "a"),
        # `filename*` only where there is nothing else
        ("name=\"up\"; filename*=UTF-8''na%C3%AFve+1.txt", "up", "na\xc3\xafve+1.txt"),
        ("name=\"up\"; filename*=utf-8''b.php; filename=\"a.png\"", "up", "a.png"),
        ("name=\"up\"; filename*=latin9''a%A4", "up", "latin9''a%A4")]:
      checkpoint params
      let m = disposition(params)
      check m.fields.len == 0
      check m.files.len == 1
      if m.files.len == 1:
        check m.files[0].name == name
        check m.files[0].filename == filename
        check m.files[0].content == "v"
    check disposition("name=\"note; name=role; x\"").fields == @[("note; name=role; x", "v")]

  test "the first of two headers with one name counts":
    let m = parseMultipart("--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.png\"\r\n" &
      "Content-Type: image/png\r\n" &
      "content-disposition: form-data; name=\"role\"; filename=\"b.php\"\r\n" &
      "content-type: text/html\r\n\r\nv\r\n--b--", "b")
    check m.fields.len == 0
    check m.files == @[UploadedFile(name: "up", filename: "a.png",
                                    contentType: "image/png", content: "v")]
    # Nor does the second add what the first has not.
    check parseMultipart("--b\r\nContent-Disposition: form-data; name=\"note\"\r\n" &
      "Content-Disposition: form-data; filename=\"b.php\"\r\n\r\nv\r\n--b--", "b").fields ==
      @[("note", "v")]

  test "the head of a part ends at its first empty line":
    # after LF alone too, and one without a head does not take it from the content
    check parseMultipart("--b\nContent-Disposition: form-data; name=\"n\"\n\nv\r\n\r\nw\r\n--b--",
                         "b").fields == @[("n", "v\r\n\r\nw")]
    check parseMultipart("--b\r\n\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--b--",
                         "b").fields.len == 0

  test "fields and files are separated with the right metadata":
    let m = parseMultipart(body, bnd)
    check m.fields == @[("title", "Hello World")]
    check m.files.len == 1
    check m.files[0].name == "doc"
    check m.files[0].filename == "a.txt"
    check m.files[0].contentType == "text/plain"
    check m.files[0].content == "file\r\ncontents"   # interior CRLF preserved

  test "empty body / wrong boundary yields nothing":
    check parseMultipart("", bnd).files.len == 0
    check parseMultipart(body, "OTHER").fields.len == 0

  test "parts behind a bare LF":
    let m = parseMultipart(body.replace("\r\n--", "\n--"), bnd)
    check m.fields == @[("title", "Hello World\n")]
    check m.files.len == 1

  test "many of them take linear time (#521)":
    # The rest of the body was read again for each part: this took hours.
    const parts = 200_000
    let m = parseMultipart(repeat(
      "--b\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\n", parts) & "--b--", "b")
    check m.fields.len == parts
    check m.fields[^1] == ("n", "v\n")

suite "FormFields / UploadedFiles accessors (req.headers-shaped)":
  test "form: [] is first-or-empty, `in`, iterate":
    let f = FormFields(s: @[("a", "1"), ("a", "2"), ("b", "3")])
    check f["a"] == "1"                          # first wins
    check f["missing"] == ""                     # "" when absent (like headers)
    check "b" in f
    check "z" notin f
    check f.len == 3
    var seen: seq[string]
    for (k, v) in f: seen.add k & "=" & v
    check seen == @["a=1", "a=2", "b=3"]

  test "files: [] raises when absent, `in`, iterate":
    let u = UploadedFiles(s: @[UploadedFile(name: "doc", filename: "a.txt")])
    check "doc" in u
    check "nope" notin u
    check u["doc"].filename == "a.txt"
    expect KeyError: discard u["nope"]

proc handleUpload(req: Request, res: Response) {.gcsafe.} =
  let form = req.form
  let files = req.files
  let present = "doc" in files
  let doc = if present: files["doc"] else: UploadedFile()
  res.send(Http200, form["title"] & "|" & $present & "|" &
    doc.filename & ":" & doc.contentType & ":" & doc.content)

let rt = newRouter()
rt.post("/upload", handleUpload)
var srv = newVortex(rt.toHandler, initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

suite "req.form / req.files end to end (curl -F)":
  let curlBin = findExe("curl")
  let tmp = getTempDir() / ("vortex_mp_" & $getCurrentProcessId() & ".txt")
  writeFile(tmp, "the file body")

  test "text field via req.form + file via req.files reach the handler":
    if curlBin.len == 0: skip()
    else:
      let (output, rc) = execCmdEx(curlBin & " -s " &
        "-F title=Greetings " &
        "-F \"doc=@" & tmp & ";type=text/plain\" " & base & "/upload")
      check rc == 0
      check output.strip == "Greetings|true|" & tmp.extractFilename &
                            ":text/plain:the file body"

  test "a missing file key is absent (checked with `in`, no exception)":
    if curlBin.len == 0: skip()
    else:
      let (output, rc) = execCmdEx(curlBin & " -s -F title=NoFile " & base & "/upload")
      check rc == 0
      check output.strip == "NoFile|false|::"     # empty UploadedFile() fields

  removeFile(tmp)

srv.close()
echo "multipart ok"
