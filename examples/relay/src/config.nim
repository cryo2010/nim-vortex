## Settings from the environment. Everything is read once, before any thread
## starts, into a value that the threads only read.

import std/[os, strutils, sysrand]

type
  Config* = object
    port*: int
    loops*, workers*: int
    replica*: string           ## unique per process start
    certFile*, keyFile*: string
    secret*: string            ## HMAC key of the channel tokens
    origins*: seq[string]      ## allowed WebSocket origins
    demo*: bool                ## serve the browser demo and hand out tokens
    redisHost*, redisPassword*: string
    redisPort*: int
    history*: int              ## events kept per channel, for resume
    batchMs*: int              ## least time between two hand-offs to the loops
    maxBacklog*: int           ## unsent bytes one subscriber may have
    maxEventBytes*: int
    heartbeatSec*: int         ## comment on a quiet SSE stream
    presenceTtlSec*: int
    noticeSec*, spreadSec*: int  ## SIGTERM: wait for the balancer, then send the
                                 ## subscribers away over this long
    graceSec*: int

proc fail(msg: string) {.noreturn.} =
  quit("relay: " & msg, 2)

proc envInt(name: string, default, low: int): int =
  let s = getEnv(name)
  if s.len == 0: return default
  try: result = parseInt(s)
  except ValueError: fail(name & " is not a number: " & s)
  if result < low: fail(name & " must be at least " & $low)

proc secretEnv(name: string): string =
  ## The value of `name`, or the content of the file `name_FILE` points to.
  let path = getEnv(name & "_FILE")
  if path.len == 0: return getEnv(name)
  try: result = readFile(path).strip()
  except IOError: fail("cannot read " & name & "_FILE")

proc randomHex(bytes: int): string =
  for b in urandom(bytes): result.add b.toHex.toLowerAscii

proc loadConfig*(): Config =
  result = Config(
    port: envInt("RELAY_PORT", 8443, 1),
    loops: envInt("RELAY_LOOPS", 4, 1),
    workers: envInt("RELAY_WORKERS", 8, 1),
    replica: getEnv("RELAY_NAME", "relay") & "-" & randomHex(4),
    certFile: getEnv("RELAY_CERT"),
    keyFile: getEnv("RELAY_KEY"),
    secret: secretEnv("RELAY_SECRET"),
    demo: getEnv("RELAY_DEMO") == "1",
    redisHost: getEnv("REDIS_HOST", "localhost"),
    redisPort: envInt("REDIS_PORT", 6379, 1),
    redisPassword: secretEnv("REDIS_PASSWORD"),
    history: envInt("RELAY_HISTORY", 100_000, 100),
    batchMs: envInt("RELAY_BATCH_MS", 20, 0),
    maxBacklog: envInt("RELAY_MAX_BACKLOG", 1024 * 1024, 768 * 1024),
    maxEventBytes: envInt("RELAY_MAX_EVENT", 16 * 1024, 1),
    heartbeatSec: envInt("RELAY_HEARTBEAT", 15, 1),
    presenceTtlSec: envInt("RELAY_PRESENCE_TTL", 10, 3),
    noticeSec: envInt("RELAY_DRAIN_NOTICE", 2, 0),
    spreadSec: envInt("RELAY_DRAIN_SPREAD", 5, 0),
    graceSec: envInt("RELAY_GRACE", 5, 1))
  # One subscriber may be sent a page and the events held meanwhile, on top of what it
  # still has to take. If that is over the limit, no reader is fast enough.
  if result.maxEventBytes > result.maxBacklog - 640 * 1024:
    fail("RELAY_MAX_EVENT must be at least 640 KiB below RELAY_MAX_BACKLOG")
  for o in getEnv("RELAY_ORIGINS").split(','):
    if o.strip.len > 0: result.origins.add o.strip
  if result.certFile.len == 0 or result.keyFile.len == 0:
    fail("RELAY_CERT and RELAY_KEY are required")
  if result.secret.len < 32:
    if result.demo and result.secret.len == 0: result.secret = randomHex(32)
    else: fail("RELAY_SECRET (or RELAY_SECRET_FILE) needs at least 32 characters")
