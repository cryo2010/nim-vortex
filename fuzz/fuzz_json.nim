## Fuzz target: JSON of clients (`req.json`, `parseClientJson`).
##
## It raises JsonParsingError or returns what the text says. All it takes `std/json` takes
## too, with the same value, and its own output reads back the same.
import std/[json, math, strutils]
import vortex/clientjson
include ./fuzzlib

proc same(a, b: JsonNode): bool =
  if a.kind != b.kind: return false
  case a.kind
  of JFloat: a.getFloat == b.getFloat or abs(a.getFloat - b.getFloat) <=
               1e-12 * max(abs(a.getFloat), abs(b.getFloat))
  of JArray:
    if a.len != b.len: return false
    for i in 0 ..< a.len:
      if not same(a[i], b[i]): return false
    true
  of JObject:
    if a.len != b.len: return false
    for k, v in a:
      if k notin b or not same(v, b[k]): return false
    true
  else: a == b

proc ordinary(n: JsonNode): bool =
  ## Without what std/json is known to read wrongly, see clientjson.longFloat.
  case n.kind
  of JFloat: n.getFloat.classify in {fcNormal, fcZero} and abs(n.getFloat) < 1e15
  of JArray:
    for e in n:
      if not e.ordinary: return false
    true
  of JObject:
    for k, e in n:
      if not e.ordinary: return false
    true
  else: true

proc depth(text: string): int =
  ## The deepest nesting of arrays and objects, by their brackets outside of strings.
  var open = 0
  var i = 0
  var quoted = false
  while i < text.len:
    case text[i]
    of '"': quoted = not quoted
    of '\\': (if quoted: inc i)
    of '[', '{':
      if not quoted:
        inc open
        result = max(result, open)
    of ']', '}': (if not quoted: dec open)
    else: discard
    inc i

fuzzMain:
  var node: JsonNode
  try: node = parseClientJson(input)
  except JsonParsingError: return
  # Or a few bytes each could use up the stack.
  doAssert input.depth <= 1001, "nested too deeply"
  let text = $node
  var again: JsonNode
  try: again = parseClientJson(text)
  except JsonParsingError as e:
    # $ writes an infinity (1e999) as no JSON has it.
    doAssert not node.ordinary, "its own output is no JSON: " & text & ": " & e.msg
    return
  doAssert same(node, again) or not node.ordinary, "changed: " & text & " / " & $again
  # Nor does it take half a surrogate pair, which is within the grammar.
  if node.ordinary and input.len < 400 and "\\ud" notin input.toLowerAscii:
    doAssert same(node, parseJson(input)), "std/json reads something else: " & input
