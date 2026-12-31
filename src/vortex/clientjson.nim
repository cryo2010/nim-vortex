## JSON that a client made. `std/json` keeps the members of an object in a hash
## table, and its hash has no secret: anybody can work out keys that all belong in one
## slot, and then each is compared with all before it. 200 KB of such keys held an event
## loop for a quarter of a second, and twice as many take four times as long (#522).

import std/[hashes, importutils, json, parseutils, strutils, tables, unicode]

const
  maxDepth = 1000       ## arrays and objects in each other, as in std/json
  uncountedKeys = 128   ## an object of so few is never slow, and nearly all are
  maxStepsPerKey = 32   ## on average. It is below 2 for keys not made for this,
                        ## whatever they look like: the hash scatters them

proc slotsPassed(t: OrderedTable[string, JsonNode], key: string): int =
  ## How many slots of the table are looked at to find the place of `key`.
  privateAccess(OrderedTable[string, JsonNode])
  let mask = t.data.high
  var at = hash(key)
  if at == 0: at = 314159265            # std/tables does so, 0 marks a free slot
  at = at and mask
  while t.data[at].hcode != 0:
    inc result
    at = (at + 1) and mask

type Reader = object
  text: ptr UncheckedArray[char]   ## of the caller's string, which outlives it
  len: int
  at: int                          ## what is read next

proc fail(r: Reader, what: string) {.noreturn, noinline.} =
  var line = 1
  var start = 0
  for i in 0 ..< min(r.at, r.len):
    if r.text[i] == '\n': (inc line; start = i + 1)
  raise newException(JsonParsingError, "input(" & $line & ", " & $(r.at - start + 1) &
    ") Error: " & what)

proc peek(r: Reader): char {.inline.} =
  ## The next character. NUL at the end: nowhere is a NUL in the text allowed.
  if r.at < r.len: r.text[r.at] else: '\0'

proc skipSpace(r: var Reader) {.inline.} =
  while r.at < r.len and r.text[r.at] in {' ', '\t', '\n', '\r'}: inc r.at

proc utf8Len(r: Reader): int =
  ## The length of the UTF-8 sequence that comes next, or 0 if it is not valid (RFC 3629).
  template follows(k: int, low = '\x80', high = '\xBF'): bool =
    r.at + k < r.len and r.text[r.at + k] in low .. high
  case r.text[r.at]
  of '\x00' .. '\x7F': 1
  of '\xC2' .. '\xDF': (if follows(1): 2 else: 0)
  of '\xE0': (if follows(1, low = '\xA0') and follows(2): 3 else: 0)
  of '\xED': (if follows(1, high = '\x9F') and follows(2): 3 else: 0)   # no surrogate
  of '\xE1' .. '\xEC', '\xEE', '\xEF': (if follows(1) and follows(2): 3 else: 0)
  of '\xF0': (if follows(1, low = '\x90') and follows(2) and follows(3): 4 else: 0)
  of '\xF1' .. '\xF3': (if follows(1) and follows(2) and follows(3): 4 else: 0)
  of '\xF4': (if follows(1, high = '\x8F') and follows(2) and follows(3): 4 else: 0)
  else: 0

proc readHex4(r: var Reader): int =
  ## The four digits of a `\u`.
  for _ in 0 .. 3:
    let c = r.peek
    result = result shl 4 or (case c
      of '0' .. '9': ord(c) - ord('0')
      of 'a' .. 'f': ord(c) - ord('a') + 10
      of 'A' .. 'F': ord(c) - ord('A') + 10
      else: r.fail("four hex digits expected"))
    inc r.at

proc readEscape(r: var Reader, into: var string) =
  inc r.at                                  # the backslash
  let c = r.peek
  if c != 'u':
    into.add(case c
      of '"', '\\', '/': c
      of 'b': '\b'
      of 'f': '\f'
      of 'n': '\n'
      of 'r': '\r'
      of 't': '\t'
      else: r.fail("invalid escape"))
    inc r.at
    return
  inc r.at
  var code = r.readHex4()
  if code in 0xD800 .. 0xDBFF and r.at + 1 < r.len and r.text[r.at] == '\\' and
      r.text[r.at + 1] == 'u':
    let afterHigh = r.at
    r.at += 2
    let low = r.readHex4()
    if low in 0xDC00 .. 0xDFFF: code = 0x10000 + ((code - 0xD800) shl 10 or (low - 0xDC00))
    else: r.at = afterHigh
  # Half a pair is within the grammar, but stands for no character (RFC 8259 8.2).
  if code in 0xD800 .. 0xDFFF: code = 0xFFFD
  into.add toUTF8(Rune(code))

proc readString(r: var Reader): string =
  const plain = {' ' .. '\x7F'} - {'"', '\\'}
  inc r.at                                  # the quote
  var start = r.at                          # of what is not in `result` yet
  template take() =
    if r.at > start:
      let had = result.len
      result.setLen(had + r.at - start)
      copyMem(addr result[had], addr r.text[start], r.at - start)
  while true:
    while r.at < r.len and r.text[r.at] in plain: inc r.at
    if r.at >= r.len: r.fail("\" expected")
    case r.text[r.at]
    of '"':
      take()
      inc r.at
      return
    of '\\':
      take()
      r.readEscape(result)
      start = r.at
    of '\x80' .. '\xFF':
      let n = r.utf8Len
      if n == 0: r.fail("invalid UTF-8")
      r.at += n
    else: r.fail("control character in a string")

proc strtod(s: cstring, rest: ptr cstring): cdouble {.importc, header: "<stdlib.h>".}

proc longFloat(text: openArray[char]): float =
  ## The number in `text`, which is one by the grammar, whatever its length.
  ## `parseBiggestFloat` drops all but the first 494 digits, also those in front of the
  ## point, takes some that are over 2^64 for zero, and its exponent overflows. Like it,
  ## this gives strtod digits and an exponent but no point, as the locale may have
  ## another one.
  const
    enough = 800             ## no double, nor the middle of two, has more digits
    unbounded = 1_000_000_000_000_000        ## a text is never as long
  var digits = if text[0] == '-': "-" else: ""
  var exponent = 0           # of the last one in `digits`
  var i = digits.len
  let first = i
  var fraction, more = false
  while i < text.len and text[i] notin {'e', 'E'}:
    let c = text[i]
    inc i
    if c == '.':
      fraction = true
      continue
    if fraction: dec exponent
    if digits.len == first and c == '0': continue
    if digits.len - first < enough: digits.add c
    else:
      inc exponent
      if c != '0': more = true
  if digits.len == first: digits.add '0'
  if more:                   # decides only if the value is just at the middle of two
    digits.add '1'
    dec exponent
  if i < text.len:
    inc i
    let negative = text[i] == '-'
    if text[i] in {'+', '-'}: inc i
    var said = 0
    while i < text.len and said < unbounded:
      said = said * 10 + ord(text[i]) - ord('0')
      inc i
    exponent += (if negative: -said else: said)
  digits.add 'e'
  digits.addInt clamp(exponent, -100_000, 100_000)
  strtod(cstring(digits), nil)

proc readNumber(r: var Reader): JsonNode =
  const long = 24            # -1.2345678901234567e-300: no double needs more
  let start = r.at
  var exponent = high(int)   # where it starts
  var isInt = true
  template digits() =
    if r.peek notin {'0' .. '9'}: r.fail("digit expected")
    while r.peek in {'0' .. '9'}: inc r.at
  if r.peek == '-': inc r.at
  if r.peek == '0': inc r.at                # nothing but a fraction or an exponent
  else: digits()                            # follows a leading zero
  if r.peek == '.':
    isInt = false
    inc r.at
    digits()
  if r.peek in {'e', 'E'}:
    isInt = false
    inc r.at
    if r.peek in {'+', '-'}: inc r.at
    exponent = r.at
    digits()
  template number: untyped = r.text.toOpenArray(start, r.at - 1)
  if isInt:
    var value: BiggestInt
    try:
      discard parseBiggestInt(number, value)
      result = newJInt(value)
    except ValueError:                      # too large: std/json keeps its digits
      result = json.parseJson(number.join)
  else:
    var value: BiggestFloat
    if r.at - start > long or r.at - exponent > 9: value = longFloat(number)
    else: discard parseBiggestFloat(number, value)
    result = newJFloat(value)

proc readWord(r: var Reader, word: static string) =
  for c in word:
    if r.peek != c: r.fail("value expected")
    inc r.at

proc readValue(r: var Reader, depth: int): JsonNode =
  ## A value, and the white space around it.
  r.skipSpace()
  case r.peek
  of '"': result = newJString(r.readString())
  of '-', '0' .. '9': result = r.readNumber()
  of 't':
    r.readWord("true")
    result = newJBool(true)
  of 'f':
    r.readWord("false")
    result = newJBool(false)
  of 'n':
    r.readWord("null")
    result = newJNull()
  of '{':
    if depth > maxDepth: r.fail("too deep")
    result = newJObject()
    var keys, steps = 0
    inc r.at
    r.skipSpace()
    if r.peek != '}':
      while true:
        if r.peek != '"': r.fail("string literal as key expected")
        let key = r.readString()
        r.skipSpace()
        if r.peek != ':': r.fail(": expected")
        inc r.at
        let val = r.readValue(depth + 1)
        inc keys
        if result.fields.len >= uncountedKeys:
          steps += slotsPassed(result.fields, key)
          if steps > maxStepsPerKey * keys: r.fail("too many keys with the same hash")
        result.fields[key] = val
        if r.peek != ',': break
        inc r.at
        r.skipSpace()
      if r.peek != '}': r.fail("} expected")
    inc r.at
  of '[':
    if depth > maxDepth: r.fail("too deep")
    result = newJArray()
    inc r.at
    r.skipSpace()
    if r.peek != ']':
      while true:
        result.add r.readValue(depth + 1)
        if r.peek != ',': break
        inc r.at
      if r.peek != ']': r.fail("] expected")
    inc r.at
  else: r.fail("value expected")
  r.skipSpace()

proc parseClientJson*(text: string): JsonNode =
  ## `parseJson` for text that a client sent, such as a WebSocket message or a body you
  ## collected yourself (`req.json` uses it already). It raises `JsonParsingError` for
  ## all that is not JSON as RFC 8259 has it. `parseJson` lets through comments, a comma
  ## behind the last element, numbers like `01`, and anything behind a NUL character.
  ##
  ## It also raises for an object whose keys were picked to collide in a hash table, so
  ## that reading them takes time that grows with the square of their number.
  var r = Reader(len: text.len)
  if text.len > 0: r.text = cast[ptr UncheckedArray[char]](unsafeAddr text[0])
  if text.startsWith("\xEF\xBB\xBF"): r.at = 3    # RFC 8259 8.1 lets us ignore a BOM
  result = r.readValue(0)
  if r.at < r.len: r.fail("end of the text expected")
