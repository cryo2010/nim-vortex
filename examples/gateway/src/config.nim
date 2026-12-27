## The configuration file: listeners, certificates, origins and the routes to
## them. Read once at startup; the loops share the result read-only.

import std/[json, os, strutils, sequtils]

type
  SniCert* = object
    host*, cert*, key*: string
  OriginConfig* = object
    name*: string              ## in logs and metrics
    url*: string               ## https://host:port, no path
    http*: string              ## "h2" (one shared connection per loop) or "h1"
    ca*: string                ## what its certificate must chain to
    cert*, key*: string        ## the gateway's own certificate, for mTLS
    window*: int               ## bytes of a response it may send ahead of the client
  Route* = object
    host*: string              ## exact, "*.example.com" or "*"
    prefix*: string            ## whole path segments
    origins*: seq[int]         ## indexes into Config.origins
    maxBody*: int              ## bytes; over it 413
    idleTimeout*: int          ## seconds a response may pause; 0 = no limit
    ratePerSecond*: float      ## per client address, over all loops; 0 = none
    burst*: int
  Config* = object
    name*: string              ## the pseudonym in Via, unique in a chain of proxies
    port*, adminPort*, threads*: int
    maxHeader*: int            ## bytes of a request's fields as the origin gets them
    cert*, key*, clientCa*: string
    sni*: seq[SniCert]
    watchSeconds*: float
    connectTimeout*, responseTimeout*: int
    drainDelay*, shutdownGrace*: int
    healthPath*: string
    healthInterval*, healthTimeout*: float
    failures*: int             ## consecutive ones that take an origin out
    ejectSeconds*: float
    accessLog*: bool
    origins*: seq[OriginConfig]
    routes*: seq[Route]

  ConfigError* = object of CatchableError

proc fail(where, msg: string) {.noreturn.} =
  raise newException(ConfigError, where & ": " & msg)

proc check(n: JsonNode, where: string, known: openArray[string]) =
  if n.kind != JObject: fail(where, "an object is expected")
  for k in n.keys:
    if k notin known: fail(where, "unknown key '" & k & "'")

proc str(n: JsonNode, where, key: string, default = "", required = false): string =
  if key notin n:
    if required: fail(where, "'" & key & "' is missing")
    return default
  if n[key].kind != JString: fail(where, "'" & key & "' must be a string")
  n[key].getStr

proc num(n: JsonNode, where, key: string, default: float): float =
  if key notin n: return default
  if n[key].kind notin {JInt, JFloat} or n[key].getFloat < 0:
    fail(where, "'" & key & "' must be a number, 0 or more")
  n[key].getFloat

proc file(n: JsonNode, where, key: string, required = false): string =
  result = n.str(where, key, required = required)
  if result.len > 0 and not fileExists(result):
    fail(where, "'" & key & "' does not exist: " & result)

proc list(n: JsonNode, where, key: string): seq[JsonNode] =
  if key notin n: return
  if n[key].kind != JArray: fail(where, "'" & key & "' must be a list")
  n[key].getElems

proc parseConfig*(text: string): Config =
  var root: JsonNode
  try: root = parseJson(text)
  except CatchableError as e: fail("config", e.msg)
  root.check("config", ["name", "listen", "tls", "timeouts", "health", "shutdown",
                        "accessLog", "origins", "routes"])
  result.name = root.str("config", "name", "gateway")
  if result.name.len == 0 or not result.name.allCharsInSet(Letters + Digits + {'-', '_', '.'}):
    fail("config", "'name' may have letters, digits, '-', '_' and '.' only")
  if "accessLog" in root: result.accessLog = root["accessLog"].getBool

  template section(key: string, known: openArray[string]): JsonNode =
    let n = if key in root: root[key] else: newJObject()
    n.check(key, known)
    n
  let listen = section("listen", ["port", "adminPort", "threads", "maxHeader"])
  result.port = int listen.num("listen", "port", 8443)
  result.adminPort = int listen.num("listen", "adminPort", 9090)
  result.threads = int listen.num("listen", "threads", 0)
  result.maxHeader = int listen.num("listen", "maxHeader", 16 * 1024)
  if result.maxHeader < 1024: fail("listen", "'maxHeader' must be 1024 or more")
  if result.threads == 1: fail("listen", "'threads' must be 2 or more, or 0 for one per core")

  let tls = section("tls", ["cert", "key", "clientCa", "sni", "watchSeconds"])
  result.cert = tls.file("tls", "cert", required = true)
  result.key = tls.file("tls", "key", required = true)
  result.clientCa = tls.file("tls", "clientCa")
  result.watchSeconds = tls.num("tls", "watchSeconds", 2)
  for n in tls.list("tls", "sni"):
    n.check("tls.sni", ["host", "cert", "key"])
    result.sni.add SniCert(host: n.str("tls.sni", "host", required = true),
      cert: n.file("tls.sni", "cert", required = true),
      key: n.file("tls.sni", "key", required = true))

  let timeouts = section("timeouts", ["connect", "response"])
  result.connectTimeout = int timeouts.num("timeouts", "connect", 3)
  result.responseTimeout = int timeouts.num("timeouts", "response", 30)

  let health = section("health", ["path", "interval", "timeout", "failures", "ejectSeconds"])
  result.healthPath = health.str("health", "path", "/healthz")
  result.healthInterval = max(0.1, health.num("health", "interval", 2))
  result.healthTimeout = max(0.1, health.num("health", "timeout", 2))
  result.failures = max(1, int health.num("health", "failures", 3))
  result.ejectSeconds = health.num("health", "ejectSeconds", 10)

  let shutdown = section("shutdown", ["delay", "grace"])
  result.drainDelay = int shutdown.num("shutdown", "delay", 0)
  result.shutdownGrace = max(1, int shutdown.num("shutdown", "grace", 20))

  if "origins" notin root: fail("config", "'origins' is missing")
  root["origins"].check("origins", toSeq(root["origins"].keys))
  for name, n in root["origins"]:
    let where = "origins." & name
    n.check(where, ["url", "http", "ca", "cert", "key", "window"])
    let o = OriginConfig(name: name, url: n.str(where, "url", required = true),
                         http: n.str(where, "http", "h2"), ca: n.file(where, "ca"),
                         cert: n.file(where, "cert"), key: n.file(where, "key"),
                         window: int n.num(where, "window", 1024 * 1024))
    let authority = o.url[min(o.url.len, 8) .. ^1]
    if not o.url.startsWith("https://") or authority.len == 0 or
        not authority.allCharsInSet(Letters + Digits + {'-', '.', ':', '[', ']'}):
      fail(where, "'url' must be https://host[:port]: " & o.url)
    if o.http notin ["h1", "h2"]: fail(where, "'http' must be h1 or h2")
    if o.window notin 16_384 .. high(int32): fail(where, "'window' must be 16384 to 2147483647")
    if (o.cert.len > 0) != (o.key.len > 0): fail(where, "'cert' and 'key' go together")
    result.origins.add o

  for n in root.list("config", "routes"):
    const where = "routes"
    n.check(where, ["host", "prefix", "origins", "maxBody", "idleTimeout", "rate"])
    var r = Route(host: n.str(where, "host", "*").toLowerAscii,
                  prefix: n.str(where, "prefix", "/"),
                  maxBody: int n.num(where, "maxBody", 8 * 1024 * 1024),
                  idleTimeout: int n.num(where, "idleTimeout", 60))
    if not r.prefix.startsWith("/"): fail(where, "'prefix' must start with a slash")
    for o in n.list(where, "origins"):
      let i = result.origins.mapIt(it.name).find(o.getStr)
      if i < 0: fail(where, "no origin '" & o.getStr & "'")
      r.origins.add i
    if r.origins.len == 0: fail(where, "'origins' is missing")
    if "rate" in n:
      n["rate"].check("routes.rate", ["perSecond", "burst"])
      r.ratePerSecond = n["rate"].num("routes.rate", "perSecond", 0)
      r.burst = max(1, int n["rate"].num("routes.rate", "burst", r.ratePerSecond))
    result.routes.add r
  if result.routes.len == 0: fail("config", "'routes' is missing")

proc hostMatches(pattern, host: string): bool =
  pattern == "*" or pattern == host or
    (pattern.startsWith("*.") and host.endsWith(pattern[1 .. ^1]) and
     host.len >= pattern.len)

proc prefixMatches(prefix, path: string): bool =
  path.startsWith(prefix) and
    (prefix.endsWith("/") or path.len == prefix.len or path[prefix.len] == '/')

proc findRoute*(c: Config, host, path: string): int =
  ## The route for a request: the most specific host, then the longest prefix. `host`
  ## is lowercase and without a port, `path` without a query. -1 when there is none.
  result = -1
  var best = (-1, -1)
  for i, r in c.routes:
    if hostMatches(r.host, host) and prefixMatches(r.prefix, path):
      let exactness = if r.host == "*": 0
                      elif r.host[0] == '*': r.host.len
                      else: 1000 + r.host.len
      let score = (exactness, r.prefix.len)
      if score > best:
        best = score
        result = i
