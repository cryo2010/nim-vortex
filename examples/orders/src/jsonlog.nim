## JSON log lines on stdout. Loop and worker threads only append to a buffer; a
## thread of its own writes it, so a slow stdout never stalls an event loop.

import std/[atomics, locks, monotimes, strutils, times, unicode]

const maxPending = 16 * 1024 * 1024

var
  lock: Lock
  ready: Cond
  pending {.guard: lock.}: string
  stopping {.guard: lock.}: bool
  dropped: Atomic[int]
  writer: Thread[void]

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

proc addJson*(dst: var string, value: string) =
  ## `value` as a JSON string. Request data may hold any bytes: what is not UTF-8
  ## is written byte by byte as \u00XX, so a line is always valid JSON.
  let utf8 = value.isUtf8
  dst.add '"'
  for c in value:
    case c
    of '"': dst.add "\\\""
    of '\\': dst.add "\\\\"
    of '\0' .. '\x1f', '\x7f': dst.add "\\u00" & toHex(ord(c), 2)
    of '\x80' .. '\xff':
      if utf8: dst.add c
      else: dst.add "\\u00" & toHex(ord(c), 2)
    else: dst.add c
  dst.add '"'

type Fields* = object
  text: string

proc add*(f: var Fields, name, value: string) =
  f.text.add ",\"" & name & "\":"
  f.text.addJson value

proc add*(f: var Fields, name: string, value: SomeInteger) =
  f.text.add ",\"" & name & "\":" & $value

proc log*(event: string, fields = Fields()) {.gcsafe.} =
  var line = "{\"time\":\"" &
    now().utc.format("yyyy-MM-dd'T'HH:mm:ss'.'fff'Z'") & "\",\"event\":"
  line.addJson event
  line.add fields.text
  line.add "}\n"
  {.cast(gcsafe).}:
    withLock lock:
      if pending.len + line.len > maxPending: dropped.atomicInc()
      else:
        pending.add line
        signal(ready)

proc droppedLines*(): int = dropped.load()

proc writeLoop() {.thread.} =
  var batch = ""
  while true:
    var last = false
    {.cast(gcsafe).}:
      withLock lock:
        while pending.len == 0 and not stopping: wait(ready, lock)
        swap(batch, pending)
        last = stopping
    if batch.len > 0:
      try:
        stdout.write batch
        stdout.flushFile()
      except IOError: discard       # stdout is gone; there is nowhere to say so
      batch.setLen(0)
    elif last: break

proc startLog*() =
  initLock lock
  initCond ready
  createThread(writer, writeLoop)

proc stopLog*() =
  ## Write what is pending and end the writer.
  {.cast(gcsafe).}:
    withLock lock:
      stopping = true
      signal(ready)
  joinThread writer
