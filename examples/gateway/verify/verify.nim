## The test program: `verify CHECK...` runs checks against a gateway, over HTTP/1.1,
## HTTP/2 and HTTP/3 and against both origins, and exits 1 if one fails.

import std/[os]
from std/times import epochTime
import navi/chronos
import ./[client, exchanges, load, transfers]

type Check = proc(p: Proto, host: string): Future[string] {.async.}

var failed = 0

proc report(name: string, work: Future[string]) {.async.} =
  let start = epochTime()
  var line: string
  try: line = "ok    " & name & ": " & await work
  except CatchableError as e:
    {.cast(gcsafe).}: inc failed
    line = "FAIL  " & name & ": " & e.msg
  echo line, " (", formatFloat(epochTime() - start, ffDecimal, 1), " s)"
  flushFile stdout

proc each(name: string, check: Check, atOnce = true) {.async.} =
  var running: seq[Future[void]]
  for p in Proto:
    for (origin, host) in {"h2 origin": "a.test", "mTLS h1 origin": "b.test"}:
      let work = report(name & ", " & $p & " to the " & origin, check(p, host))
      if atOnce: running.add work
      else: await work
  await allFutures(running)

proc answersOf(p: Proto, host: string): Future[string] {.async.} =
  if host == "b.test": return "covered by the other origin"
  return await answers(p)

proc run(args: seq[string]) {.async.} =
  let protocol = proc(s: string): Proto = parseEnum[Proto](s)
  case args[0]
  of "hold": await hold(protocol(args[1]), args[2], args[3])
  of "half-upload": await halfUpload(protocol(args[1]), args[2], args[3])
  of "exchanges":
    await each("round trip", roundtrip)
    await each("full duplex", duplex)
    await each("forged headers", forged)
    await each("server-sent events", sse)
    await each("WebSocket", sockets, atOnce = false)
    await each("own answers", answersOf)
  of "neighbours":
    for p in Proto: await report("retries, " & $p, retries(p))
    for p in Proto: await report("header sizes, " & $p, headerSizes(p))
    for p in Proto: await report("cookies, " & $p, cookies(p))
    await report("neighbours", neighbours())
  of "endings":
    await each("cancellation", cancellation)
    await each("uploads cut short", truncation)
    await each("responses cut short", cutShort, atOnce = false)
  of "backpressure":
    await each("stalled client", stalledDownload, atOnce = false)
    await each("stalled origin", stalledUpload, atOnce = false)
  of "crowd":
    await report("stalled clients, h2 origin", stalledCrowd("a.test"))
    await report("stalled clients, mTLS h1 origin", stalledCrowd("b.test"))
  of "ratelimit": await report("rate limit", rateLimit(parseInt(args[1]), parseInt(args[2])))
  of "rotation": await report("certificates", rotation(parseInt(args[1])))
  of "failover": await report("failover", failover(args[1]))
  of "drain": await report("shutdown", drain(args[1], args[2]))
  of "grace": await report("grace", grace(args[1]))
  else: quit "unknown check " & args[0], 2

if paramCount() == 0: quit "usage: verify CHECK [ARGS]", 2
waitFor run(commandLineParams())
quit(if failed > 0: 1 else: 0)
