## Fuzz target: form bodies, multipart/form-data and urlencoded.
##
## In one half of the inputs the bytes are the body. In the other they are a script for a
## valid form, which has to come back as it was. Time matters too: a parser that is
## quadratic in the body is a way to hold the loop, and shows as a slow input.
import std/[strutils, uri]
import vortex/multipart
include ./fuzzlib

proc quoted(s: string): string =
  for c in s:
    if c in {'"', '\\'}: result.add '\\'
    result.add c

proc nameFrom(c: var Cursor): string =
  for ch in c.nextBytes(c.nextByte and 15):
    if ch notin {'\r', '\n', '\0'}: result.add ch

fuzzMain:
  if input.len < 1: return
  var cur = Cursor(data: input)
  let options = cur.nextByte
  if input.len == 2:
    # As many fields of one byte as there may be, or one more. No input has the length.
    const most = 11428                        # 10,000, and one per 16 bytes of the body
    let n = most + cur.nextByte mod 2
    var count = 0
    try: count = parseUrlEncoded("a&".repeat(n)[0 .. ^2]).len
    except FormLimitError: discard
    doAssert count == (if n > most: 0 else: n), $n & " fields: " & $count
    return
  if (options and 1) == 0:
    let stop = input.find('\n', 1)
    if stop < 0: return
    let contentType = input[1 ..< stop]
    let body = input.substr(stop + 1)
    let boundary = multipartBoundary(contentType)
    doAssert boundary.len <= contentType.len
    for b in [boundary, "b"]:
      let form = parseMultipart(body, b)
      var size = 0
      for (name, value) in form.fields: size += value.len
      for f in form.files: size += f.content.len
      doAssert size <= body.len, "more content than body"
    try:
      var size = 0
      for (name, value) in parseUrlEncoded(body): size += name.len + value.len
      doAssert size <= body.len
    except FormLimitError: discard
  else:
    const boundary = "----b0undary"
    var want: MultipartForm
    var body, encoded = ""
    var pairs: seq[(string, string)]
    while not cur.done:
      let kind = cur.nextByte
      var name = cur.nameFrom
      let content = cur.nextBytes(cur.nextByte).replace(boundary, "")
      let isFile = (kind and 1) != 0
      if encoded.len > 0: encoded.add '&'
      encoded.add encodeUrl(name) & "=" & encodeUrl(content)
      pairs.add (name, content)
      if name.len == 0: name = "n"
      body.add "--" & boundary & "\r\n"
      if (kind and 2) != 0: body.add "X-Other: a; name=\"wrong\"\r\n"
      body.add "Content-Disposition: form-data; name=\"" & name.quoted & "\""
      if (kind and 4) != 0: body.add "; name=second"        # the first of each counts
      if isFile:
        let filename = cur.nameFrom
        body.add "; filename=\"" & filename.quoted & "\""
        if (kind and 8) != 0: body.add "; filename=second; filename*=utf-8''third"
        body.add "\r\nContent-Type: text/x"
        want.files.add UploadedFile(name: name, filename: filename, contentType: "text/x",
                                    content: content)
      else: want.fields.add (name, content)
      body.add "\r\n\r\n" & content & "\r\n"
    body.add "--" & boundary & "--\r\n"
    let form = parseMultipart(body, multipartBoundary("multipart/form-data; boundary=" & boundary))
    doAssert form.fields == want.fields, "fields: " & $form.fields & " / " & $want.fields
    doAssert form.files == want.files, "files: " & $form.files & " / " & $want.files
    doAssert parseUrlEncoded(encoded) == pairs, "not the pairs of " & encoded
