## What a publisher may send. Every client has to be able to parse it: a browser closes
## a WebSocket that brings text which is not UTF-8, and would get the same event again
## after every reconnect. std/json is more tolerant than that: it takes invalid UTF-8,
## and numbers such as `-` and `1e999`, which it writes back as they are.

import std/[json, strutils, unicode]

proc isUtf8(s: string): bool =
  ## Strictly: std's check lets surrogates, some long forms and what is above U+10FFFF
  ## pass.
  if validateUtf8(s) >= 0: return false
  for i, c in s:               # the first bytes; no continuation byte looks like one
    case c
    of '\xE0': (if s[i + 1] < '\xA0': return false)
    of '\xED': (if s[i + 1] > '\x9F': return false)
    of '\xF0': (if s[i + 1] < '\x90': return false)
    of '\xF4': (if s[i + 1] > '\x8F': return false)
    of '\xF5' .. '\xFF': return false
    else: discard
  true

proc isNumber(s: string): bool =
  ## By JSON's grammar.
  var i = 0
  template digits() =
    if i >= s.len or s[i] notin Digits: return false
    while i < s.len and s[i] in Digits: inc i
  if s[0] == '-': inc i
  if i < s.len and s[i] == '0': inc i
  else: digits()
  if i < s.len and s[i] == '.':
    inc i
    digits()
  if i < s.len and s[i] in {'e', 'E'}:
    inc i
    if i < s.len and s[i] in {'+', '-'}: inc i
    digits()
  i == s.len

proc payload*(data: JsonNode): string =
  ## `data` as JSON text on one line. Raises ValueError if a client could not parse it.
  result = $data
  if not result.isUtf8: raise newException(ValueError, "not UTF-8")
  var i = 0
  while i < result.len:
    case result[i]
    of '"':
      inc i
      while result[i] != '"': inc i, (if result[i] == '\\': 2 else: 1)
      inc i
    of '-', '+', '.', Digits, Letters:
      let start = i
      while i < result.len and result[i] in {'-', '+', '.'} + Digits + Letters: inc i
      let word = result[start ..< i]
      if word notin ["true", "false", "null"] and not word.isNumber:
        raise newException(ValueError, "not a JSON number: " & word)
    else: inc i
