## multipart/form-data parsing (RFC 7578) plus the shared shape behind req.form /
## req.files. Pure and buffered (works on a whole body string), so it is
## unit-testable and suits forms / modest uploads; large uploads should stream
## via req.onBody / req.read and parse incrementally.
##
## req.form and req.files mirror req.headers: `[]` looks a key up, `in` tests
## presence, and you can iterate. A missing form field is "" (like a header); a
## missing file raises KeyError (there is no empty file), so check
## `"x" in req.files` first or handle the exception.

import std/strutils
import ./fieldrules

type
  FormLimitError* = object of ValueError
    ## `req.form` raises it for an urlencoded body with far more fields than one
    ## of its size has (see `parseUrlEncoded`).

  UploadedFile* = object
    name*: string          ## the form field name (the <input name>)
    filename*: string      ## as the client sent it. Browsers send `"` as %22, which
                           ## stays so. Never use it as a path
    contentType*: string   ## the part's Content-Type
    content*: string       ## the raw file bytes

  MultipartForm* = object  ## raw parse result behind req.form / req.files
    fields*: seq[(string, string)]
    files*: seq[UploadedFile]

  MultiMap*[T] = object
    ## Insertion-ordered, first-match multi-map backed by a flat seq. `FormFields`
    ## and `UploadedFiles` are instantiations; each element's key is derived by the
    ## `keyOf` overload for `T`, so `contains`/`items`/`len` are shared and only the
    ## `[]` return type / missing-key policy differ per instantiation below.
    s*: seq[T]

  FormFields* = MultiMap[(string, string)]
    ## Submitted form fields (application/x-www-form-urlencoded, or the text
    ## parts of multipart/form-data). Same shape as req.headers:
    ## `req.form["name"]` is the first value ("" if absent), `"name" in req.form`
    ## tests presence, `for (k, v) in req.form` iterates all. Field names are
    ## case-sensitive (unlike headers).

  UploadedFiles* = MultiMap[UploadedFile]
    ## Uploaded files of a multipart/form-data body, keyed by the form field
    ## name (the <input name>, not the filename). `req.files["avatar"]` is the
    ## first file for that field and RAISES KeyError if absent (check
    ## `"avatar" in req.files` or catch); `for f in req.files` iterates all.

# --- req.form / req.files accessors (req.headers-shaped) ---------------------

func keyOf(e: (string, string)): string {.inline.} = e[0]
func keyOf(e: UploadedFile): string {.inline.} = e.name

proc contains*[T](m: MultiMap[T], name: string): bool =
  for e in m.s:
    if keyOf(e) == name: return true

iterator items*[T](m: MultiMap[T]): T =
  for e in m.s: yield e

proc len*[T](m: MultiMap[T]): int {.inline.} = m.s.len

proc `[]`*(f: FormFields, name: string): string =
  ## First value for `name`, or "" if absent (like req.headers[name]).
  for (n, v) in f.s:
    if n == name: return v

proc `[]`*(u: UploadedFiles, name: string): UploadedFile =
  ## First uploaded file for form field `name`. Raises KeyError if there is
  ## none -- test `name in req.files` first, or handle the exception.
  for f in u.s:
    if f.name == name: return f
  raise newException(KeyError, "no uploaded file for form field: " & name)

# --- application/x-www-form-urlencoded ----------------------------------------

const
  freeFields = 10_000     ## fields that a body of any size may have
  bytesPerField = 16      ## and one more for each so many bytes of it. The smallest
                          ## part of a multipart body is over twice as long

func hexValue(c: char): int {.inline.} =
  case c
  of '0' .. '9': ord(c) - ord('0')
  of 'a' .. 'f': ord(c) - ord('a') + 10
  of 'A' .. 'F': ord(c) - ord('A') + 10
  else: -1

func percentDecoded(data: string, first, last: int, plusIsSpace: bool): string =
  ## `data[first .. last]` with `%xx` decoded, and `+` if asked. A `%` without two hex
  ## digits stays as it is.
  if first > last: return                    # no memory for an empty one
  result = newStringOfCap(last - first + 1)
  var i = first
  while i <= last:
    var c = data[i]
    if c == '+' and plusIsSpace: c = ' '
    elif c == '%' and i + 2 <= last:
      let hi = hexValue(data[i + 1])
      let lo = hexValue(data[i + 2])
      if hi >= 0 and lo >= 0:
        c = chr(hi shl 4 or lo)
        i += 2
    result.add c
    inc i

iterator urlEncodedPairs*(data: string): (string, string) =
  ## The pairs of `a=1&b=2`, decoded. As in WHATWG URL 5.1, and other than with
  ## `decodeQuery` of std/uri, nothing between two `&` is no pair; `=` alone is one
  ## with an empty name and value.
  var first = 0
  while first < data.len:
    if data[first] == '&':
      inc first
      continue
    var stop = data.find('&', first)
    if stop < 0: stop = data.len
    var eq = data.find('=', first, stop - 1)
    if eq < 0: eq = stop
    yield (percentDecoded(data, first, eq - 1, plusIsSpace = true),
           percentDecoded(data, eq + 1, stop - 1, plusIsSpace = true))
    first = stop + 1

proc parseUrlEncoded*(body: string): seq[(string, string)] =
  ## The fields of an `application/x-www-form-urlencoded` body. Each takes 50 bytes of
  ## memory or more, so a body with fields of two bytes would take many times its size.
  ## `FormLimitError` for one with over 10,000 fields and one more for every 16 bytes.
  var count = 0
  for i in 0 ..< body.len:
    if body[i] != '&' and (i == 0 or body[i - 1] == '&'): inc count
  if count > freeFields + body.len div bytesPerField:
    raise newException(FormLimitError, "too many form fields: " & $count &
      " in a body of " & $body.len & " bytes")
  result = newSeqOfCap[(string, string)](count)
  for pair in urlEncodedPairs(body): result.add pair

# --- multipart/form-data -----------------------------------------------------

proc multipartBoundary*(contentType: string): string =
  ## The `boundary` parameter of a multipart Content-Type (quotes stripped);
  ## "" if absent.
  for (k, v) in fieldParams(contentType):
    if k == "boundary": return v

proc extendedValue(v: string): string =
  ## `utf-8''na%C3%AFve.txt` decoded (RFC 8187), or as it is in another charset.
  let lang = v.find('\'')
  let text = if lang < 0: -1 else: v.find('\'', lang + 1)
  if text < 0 or v[0 ..< lang].toLowerAscii != "utf-8": return v
  percentDecoded(v, text + 1, v.high, plusIsSpace = false)

proc parsePart(form: var MultipartForm, part: string) =
  var name, filename, extended, ctype: string
  var hasName, hasFilename, hasExtended, hasDisposition = false
  var at = 0
  while true:                                 # its header lines, to the empty one
    var stop = part.find('\n', at)
    if stop < 0: return                       # no header/body separator
    var line = part[at ..< stop]
    if line.endsWith('\r'): line.setLen(line.len - 1)
    at = stop + 1
    if line.len == 0: break
    let c = line.find(':')
    if c < 0: continue
    let hn = line[0 ..< c].strip.toLowerAscii
    let hv = line[c+1 .. ^1].strip
    if hn == "content-disposition" and not hasDisposition:
      hasDisposition = true
      # The first of each counts, as in req.form and req.cookies.
      for (k, v) in fieldParams(hv):
        case k
        of "name":
          if not hasName: (name = v; hasName = true)
        of "filename":
          if not hasFilename: (filename = v; hasFilename = true)
        of "filename*":
          if not hasExtended: (extended = v; hasExtended = true)
        else: discard
    elif hn == "content-type" and ctype.len == 0:
      ctype = hv
  # RFC 7578 4.2 forbids `filename*` here, but some clients send it, and nothing else,
  # for a name that is not ASCII.
  if hasExtended and not hasFilename: (filename = extendedValue(extended); hasFilename = true)
  if name.len == 0 and not hasFilename: return   # not a form-data part
  let content = part[at .. ^1]
  if hasFilename:
    form.files.add UploadedFile(name: name, filename: filename,
      contentType: (if ctype.len > 0: ctype else: "application/octet-stream"),
      content: content)
  else:
    form.fields.add (name, content)

proc parseMultipart*(body, boundary: string): MultipartForm =
  ## Parse a multipart/form-data `body` given its `boundary` into fields + files.
  ## Lenient: a missing preamble/epilogue or LF-only line endings are tolerated;
  ## a part without a form-data Content-Disposition name is skipped.
  if boundary.len == 0 or body.len == 0: return
  let delim = "--" & boundary
  var idx = body.find(delim)
  if idx < 0: return
  idx += delim.len
  var crlf = true          # a delimiter behind CRLF is still ahead, for all we know
  while idx <= body.len:
    if idx + 1 < body.len and body[idx] == '-' and body[idx+1] == '-':
      break                                    # closing delimiter "--boundary--"
    if idx + 1 < body.len and body[idx] == '\r' and body[idx+1] == '\n':
      idx += 2
    elif idx < body.len and body[idx] == '\n':
      idx += 1
    # Not looked for again once there is none: that reads the rest of the body, and
    # one of LF-only parts took most of a minute for a megabyte (#521).
    let nextRaw = if crlf: body.find("\r\n" & delim, idx) else: -1
    crlf = nextRaw >= 0
    var partEnd, afterDelim: int
    if nextRaw >= 0:
      partEnd = nextRaw
      afterDelim = nextRaw + 2 + delim.len
    else:
      let nb = body.find(delim, idx)
      if nb < 0: break
      partEnd = nb
      afterDelim = nb + delim.len
    if partEnd > idx:
      result.parsePart(body[idx ..< partEnd])
    idx = afterDelim
