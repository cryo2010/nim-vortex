## JSON that a client made. `std/json` keeps the members of an object in a hash
## table, and its hash has no secret: anybody can work out keys that all belong in one
## slot, and then each is compared with all before it. 200 KB of such keys held an event
## loop for a quarter of a second, and twice as many take four times as long (#522).

import std/[hashes, importutils, json, parsejson, streams, strutils, tables]

const
  maxDepth = 1000       ## what std/json allows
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

proc parseValue(p: var JsonParser, depth: int): JsonNode =
  # As in std/json, but for the count.
  case p.tok
  of tkString:
    result = newJString(move p.a)
    discard getTok(p)
  of tkInt:
    result = try: newJInt(parseBiggestInt(p.a))
             except ValueError: json.parseJson(p.a)   # too large: keeps its digits
    discard getTok(p)
  of tkFloat:
    result = try: newJFloat(parseFloat(p.a))
             except ValueError: json.parseJson(p.a)
    discard getTok(p)
  of tkTrue:
    result = newJBool(true)
    discard getTok(p)
  of tkFalse:
    result = newJBool(false)
    discard getTok(p)
  of tkNull:
    result = newJNull()
    discard getTok(p)
  of tkCurlyLe:
    if depth > maxDepth: raiseParseErr(p, "}")
    result = newJObject()
    var keys, steps = 0
    discard getTok(p)
    while p.tok != tkCurlyRi:
      if p.tok != tkString: raiseParseErr(p, "string literal as key")
      let key = p.a
      discard getTok(p)
      eat(p, tkColon)
      let val = parseValue(p, depth + 1)
      inc keys
      if result.fields.len >= uncountedKeys:
        steps += slotsPassed(result.fields, key)
        if steps > maxStepsPerKey * keys:
          raise newException(JsonParsingError, p.getFilename & "(" & $p.getLine &
            ", " & $p.getColumn & ") Error: too many keys with the same hash")
      result.fields[key] = val
      if p.tok != tkComma: break
      discard getTok(p)
    eat(p, tkCurlyRi)
  of tkBracketLe:
    if depth > maxDepth: raiseParseErr(p, "]")
    result = newJArray()
    discard getTok(p)
    while p.tok != tkBracketRi:
      result.add parseValue(p, depth + 1)
      if p.tok != tkComma: break
      discard getTok(p)
    eat(p, tkBracketRi)
  of tkError, tkCurlyRi, tkBracketRi, tkColon, tkComma, tkEof:
    raiseParseErr(p, "{")

proc parseClientJson*(text: string): JsonNode =
  ## `parseJson` for text that a client sent, such as a WebSocket message or a body you
  ## collected yourself (`req.json` uses it already). It differs in one thing: an
  ## object whose keys were picked to collide in a hash table, so that reading them
  ## takes time that grows with the square of their number, raises `JsonParsingError`.
  var p: JsonParser
  p.open(newStringStream(text), "input")
  try:
    discard getTok(p)
    result = parseValue(p, 0)
    eat(p, tkEof)
  finally:
    p.close()
