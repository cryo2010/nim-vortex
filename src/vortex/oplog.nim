## vortex's operator-facing log (a leaf module, so every layer can write to it),
## and how an error is put on one line of it.

import std/strutils

proc opLog*(msg: string) =
  ## The one sink for vortex's operator-facing messages. Internal: there is
  ## deliberately no logging API and no pluggable hook, and this is not exported
  ## from `vortex.nim`. It carries the handful of lines the server emits about
  ## its own health (accept-path drops, fd exhaustion, a shutdown blocked by a
  ## worker, a loop thread that died) and the exceptions of an application that
  ## sets no `onError` hook (#430), to stderr with a `vortex:` prefix. Having
  ## one sink is the point: the bare `stderr.writeLine` calls scattered through
  ## the loop were impossible to find and impossible to keep consistent, which
  ## is how the accept-path drops stayed invisible in a soak log (#388, #387).
  ##
  ## The line is built first and written with a single `stderr.write`.
  ## `writeLine` is two `fwrite` calls (payload, then newline), and every loop
  ## thread writes here, so a concurrent line could land between the two and
  ## split a message across the log.
  ##
  ## Never raises: a server must not die because stderr is closed or full.
  try: stderr.write("vortex: " & msg & "\n")
  except IOError, OSError: discard

const maxSummary = 500
  ## Characters of the error message kept in the log line: a runtime's message
  ## can carry a whole formatted traceback or a payload, and the line is meant
  ## to be read in a log.

proc failureSummary*(e: ref Exception): string =
  ## The error on one line: its message up to the traceback the runtimes append
  ## (asyncdispatch's "Async traceback:", chronos's and a raised Defect's
  ## "Stack trace:" header), at most maxSummary characters. Exported for the
  ## adapter suite only.
  for line in e.msg.splitLines:
    let l = line.strip
    if l.startsWith("Async traceback") or l.startsWith("Stack trace"): break
    if l.len > 0:
      if result.len > 0: result.add ' '
      result.add l
    if result.len > maxSummary:
      result.setLen(maxSummary)
      result.add "..."
      break
  if result.len == 0: result = $e.name

proc printable*(s: string): string =
  ## `s` with control characters escaped: what a client sent, or an error that
  ## quotes it, must not forge a log line or drive a terminal.
  result = newStringOfCap(s.len)
  for ch in s:
    if ch < ' ' or ch == '\x7f': result.add "\\x" & toHex(ord(ch), 2)
    else: result.add ch
