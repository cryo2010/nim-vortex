## Configuration, from the environment. Every secret can be given as `NAME` or as
## `NAME_FILE`, a path to read it from.

import std/[os, strutils, sysrand]

type
  Settings* = object
    port*, adminPort*: int
    certFile*, keyFile*: string
    databaseUrl*: string
    sessionSecrets*: seq[string] ## sign with the first, accept any
    sessionHours*: int
    trustedProxies*: seq[string] ## peers that must send a PROXY header; empty:
                                 ## clients connect directly
    loops*, workers*, queue*: int
    dbTimeoutMs*: int            ## for one statement
    queueTimeoutMs*: int         ## a request older than this is not started
    drainDelay*, shutdownGrace*, metricsLinger*: int  ## seconds
    demo*: bool

  SettingsError* = object of CatchableError

proc fail(msg: string) {.noreturn.} = raise newException(SettingsError, msg)

proc secret*(name: string): string =
  let path = getEnv(name & "_FILE")
  if path.len > 0:
    try: readFile(path).strip()
    except IOError as e: fail(name & "_FILE: " & e.msg)
  else: getEnv(name)

proc number(name: string, default, low, high: int): int =
  let v = getEnv(name)
  if v.len == 0: return default
  try: result = parseInt(v)
  except ValueError: fail(name & " is not a number: " & v)
  if result notin low .. high: fail(name & " must be in " & $low & ".." & $high)

proc list(value: string): seq[string] =
  for part in value.split(','):
    let s = part.strip()
    if s.len > 0: result.add s

proc databaseUrl*(): string =
  result = secret("ORDERS_DATABASE_URL")
  if result.len == 0: fail("ORDERS_DATABASE_URL is not set")

proc loadSettings*(): Settings =
  result = Settings(
    port: number("ORDERS_PORT", 8443, 0, 65535),
    adminPort: number("ORDERS_ADMIN_PORT", 9000, 0, 65535),
    certFile: getEnv("ORDERS_TLS_CERT"),
    keyFile: getEnv("ORDERS_TLS_KEY"),
    databaseUrl: databaseUrl(),
    sessionSecrets: list(secret("ORDERS_SESSION_SECRETS")),
    sessionHours: number("ORDERS_SESSION_HOURS", 12, 1, 24 * 30),
    trustedProxies: list(getEnv("ORDERS_TRUSTED_PROXIES")),
    loops: number("ORDERS_LOOPS", 2, 1, 256),
    workers: number("ORDERS_WORKERS", 16, 1, 1024),
    queue: number("ORDERS_QUEUE", 256, 1, 100_000),
    dbTimeoutMs: number("ORDERS_DB_TIMEOUT_MS", 2000, 10, 600_000),
    queueTimeoutMs: number("ORDERS_QUEUE_TIMEOUT_MS", 5000, 10, 600_000),
    drainDelay: number("ORDERS_DRAIN_DELAY", 3, 0, 600),
    shutdownGrace: number("ORDERS_SHUTDOWN_GRACE", 15, 1, 600),
    metricsLinger: number("ORDERS_METRICS_LINGER", 2, 0, 600),
    demo: getEnv("ORDERS_DEMO") == "1")
  if result.certFile.len == 0 or result.keyFile.len == 0:
    fail("ORDERS_TLS_CERT and ORDERS_TLS_KEY are not set")
  if result.sessionSecrets.len == 0:
    if not result.demo:
      fail("ORDERS_SESSION_SECRETS is not set (ORDERS_DEMO=1 makes one up)")
    var s = ""
    for b in urandom(32): s.add toHex(b)
    result.sessionSecrets = @[s]
  for s in result.sessionSecrets:
    if s.len < 32: fail("ORDERS_SESSION_SECRETS: each secret needs 32 characters or more")
