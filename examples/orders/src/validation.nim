## Turns request text into checked values. Malformed input is a 400, well-formed
## input that breaks a rule a 422 that names each field.

import std/[base64, json, strutils, unicode]
import apierror
from vortex/clientjson import parseClientJson

const
  maxItems* = 100
  maxQuantity* = 10_000
  maxPrice* = 100_000_000
  visible = {'!' .. '~'}

type
  Item* = object
    sku*: string
    quantity*, unitPriceCents*: int
  NewOrder* = object
    currency*, reference*: string
    items*: seq[Item]
  Login* = object
    tenant*, email*, password*: string

proc parseBody*(mediaType, body: string): JsonNode =
  ## The body as a JSON object.
  if cmpIgnoreCase(mediaType, "application/json") != 0:
    raise newApiError(415, "unsupported_media_type", "send application/json")
  if validateUtf8(body) >= 0:
    raise newApiError(400, "malformed_json", "the body is not UTF-8")
  try: result = parseClientJson(body)
  except ValueError, OverflowDefect:    # JsonParsingError is a ValueError
    raise newApiError(400, "malformed_json", "the body is not valid JSON")
  if result.kind != JObject:
    raise newApiError(422, "validation_failed", "the body must be a JSON object")

type Checker = object
  errors: seq[FieldProblem]

proc text(c: var Checker, node: JsonNode, name, path: string, maxLen: int,
          allowed: set[char], required = true): string =
  let v = node{name}
  if v == nil or v.kind == JNull:
    if required: c.errors.add (path, "is required")
  elif v.kind != JString or ($v)[0] != '"':
    # The parser keeps an integer too large for an int as a string without quotes.
    c.errors.add (path, "must be a string")
  elif v.str.len == 0: c.errors.add (path, "must not be empty")
  elif v.str.len > maxLen: c.errors.add (path, "must be at most " & $maxLen & " bytes")
  elif not v.str.allCharsInSet(allowed): c.errors.add (path, "has a character that is not allowed")
  else: return v.str

proc number(c: var Checker, node: JsonNode, name, path: string, low, high: int): int =
  let v = node{name}
  if v == nil or v.kind == JNull: c.errors.add (path, "is required")
  elif v.kind != JInt: c.errors.add (path, "must be an integer")
  elif v.num < low or v.num > high:
    c.errors.add (path, "must be between " & $low & " and " & $high)
  else: return int(v.num)

proc onlyFields(c: var Checker, node: JsonNode, prefix: string, known: openArray[string]) =
  for name, _ in node:
    if name notin known:
      # The name comes from the client: keep what is echoed short, and end it where
      # a character ends.
      var shown = name[0 ..< min(name.len, 64)]
      while validateUtf8(shown) >= 0: shown.setLen(shown.len - 1)
      c.errors.add (prefix & shown, "is not a known field")

proc check(c: Checker) =
  if c.errors.len > 0:
    raise newApiError(422, "validation_failed", "the request is not valid",
                      c.errors[0 ..< min(c.errors.len, 20)])

proc parseNewOrder*(body: JsonNode): NewOrder =
  var c: Checker
  c.onlyFields(body, "", ["currency", "reference", "items"])
  result.currency = c.text(body, "currency", "currency", 3, {'A' .. 'Z'})
  if result.currency.len in 1 .. 2: c.errors.add ("currency", "must have 3 letters")
  result.reference = c.text(body, "reference", "reference", 100, visible + {' '},
                            required = false)
  let items = body{"items"}
  if items == nil or items.kind != JArray: c.errors.add ("items", "must be an array")
  elif items.len notin 1 .. maxItems:
    c.errors.add ("items", "must have between 1 and " & $maxItems & " entries")
  else:
    for i in 0 ..< items.len:
      let at = "items[" & $i & "]"
      if items[i].kind != JObject:
        c.errors.add (at, "must be an object")
        continue
      c.onlyFields(items[i], at & ".", ["sku", "quantity", "unitPriceCents"])
      result.items.add Item(
        sku: c.text(items[i], "sku", at & ".sku", 64, Letters + Digits + {'.', '_', '-'}),
        quantity: c.number(items[i], "quantity", at & ".quantity", 1, maxQuantity),
        unitPriceCents: c.number(items[i], "unitPriceCents", at & ".unitPriceCents",
                                 0, maxPrice))
  c.check()

proc total*(order: NewOrder): int =
  for item in order.items: result += item.quantity * item.unitPriceCents

proc parseLogin*(body: JsonNode): Login =
  var c: Checker
  c.onlyFields(body, "", ["tenant", "email", "password"])
  result.tenant = c.text(body, "tenant", "tenant", 64, visible)
  result.email = c.text(body, "email", "email", 254, visible)
  result.password = c.text(body, "password", "password", 256, AllChars - {'\0'})
  c.check()

proc parseIdempotencyKey*(header: string): string =
  if header.len == 0:
    raise newApiError(400, "idempotency_key_required", "send an Idempotency-Key header")
  if header.len > 128 or not header.allCharsInSet(visible):
    raise newApiError(400, "invalid_idempotency_key",
      "Idempotency-Key must be 1 to 128 visible ASCII characters")
  header

proc isOrderId*(id: string): bool =
  id.len == 28 and id.startsWith("ord_") and
    id[4 .. ^1].allCharsInSet({'0' .. '9', 'a' .. 'f'})

proc encodeCursor*(position: int64): string =
  encode("1:" & $position, safe = true).strip(leading = false, chars = {'='})

proc parseCursor*(cursor: string): int64 =
  ## The position a page starts below. Every query is bound to the caller's tenant,
  ## so a made-up cursor shows nobody else's orders.
  if cursor.len == 0: return high(int64)
  try:
    var padded = cursor
    while padded.len mod 4 != 0: padded.add '='
    let text = decode(padded)
    if text.startsWith("1:"):
      result = parseBiggestInt(text[2 .. ^1])
      if result > 0 and encodeCursor(result) == cursor: return
  except ValueError: discard
  raise newApiError(400, "invalid_cursor", "cursor is not one this API returned")

proc parseLimit*(limit: string): int =
  if limit.len == 0: return 20
  if limit.len <= 3 and limit.allCharsInSet(Digits):
    result = parseInt(limit)
  if result notin 1 .. 100:
    raise newApiError(400, "invalid_limit", "limit must be between 1 and 100")
