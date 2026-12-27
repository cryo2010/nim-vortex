## What the threads share, and what each loop has of its own.

import std/[atomics, strutils]
import vortex/chronos
import navi/chronos except Request, Response
import ./[config, pool]

type Counters = object
  requests*, retries*: Atomic[int]
  failed*: Atomic[int]                ## answered 502, 503 or 504
  aborted*: Atomic[int]               ## responses cut short after their head
  cancelled*: Atomic[int]             ## the client left first
  limited*, websockets*: Atomic[int]

var
  theConfig: Config                   ## written once, before the loops start
  origins*: Pool
  limiters: seq[RateLimiter]          ## one per route, each shared by every loop
  counters*: Counters

proc cfg*(): ptr Config =
  {.cast(gcsafe).}: result = addr theConfig

proc setup*(c: Config) =
  theConfig = c
  origins.init(c.origins.len, c.failures, c.ejectSeconds)
  for r in c.routes:
    limiters.add newRateLimiter(r.ratePerSecond, r.burst)

proc allowed*(route: int, key: string): bool =
  if cfg().routes[route].ratePerSecond <= 0: return true
  {.cast(gcsafe).}: result = limiters[route].allow(key)
  if not result: counters.limited.atomicInc

# A navi client belongs to one thread, so every loop has its own. They are separate per
# origin, for each has its own certificates and protocol. Several per origin, because a
# client keeps to one HTTP/2 connection, and what one request does to that is felt by all
# others on it.

const
  maxShared = 100     ## requests at a time per HTTP/2 connection: what RFC 9113 6.5.2
                      ## recommends every server to allow. More would wait for a turn.
  maxCut = 100        ## requests broken off, before it is replaced: servers take many for
                      ## an attack, and end the connection with all that is on it.
  maxSpare = 4        ## clients without a request that are kept

type
  Link* = ref object
    ## A navi client: one HTTP/2 connection, or a pool of HTTP/1.1 ones.
    api*: Navi
    origin, inUse, cut: int
    alone: bool                       ## a streamed upload has it to itself
  Ending* = enum Whole, Cut, Failed   ## how a request ended

var
  links {.threadvar.}: seq[seq[Link]]
  dialers {.threadvar.}: seq[Navi]    ## for WebSockets, which get a connection each

proc newClient*(o: OriginConfig): Navi =
  var c = initNaviConfig()
  c.http = if o.http == "h1": {H1} else: {H2}
  c.tls.caFile = o.ca
  c.tls.certFile = o.cert
  c.tls.keyFile = o.key
  # A gateway passes on what it gets: nothing is decoded, followed, retried or raised.
  c.decompress = false
  c.throwHttpErrors = false
  c.maxRedirects = 0
  c.retry.limit = 0
  c.retry.noReplay = true             # nor sent again when a pooled connection was stale
  c.timeouts.connect = cfg().connectTimeout * 1000
  # No read timeout: on HTTP/2 it would bound the whole connection. proxy.nim has its
  # own, per exchange; a dead peer is found by navi's HTTP/2 pings.
  c.maxIdleConnsPerHost = 64
  c.idleConnTimeout = 30_000          # below the origins' keep-alive timeout
  c.h2StreamWindow = o.window
  result = newNavi(c)
  result.jar = nil                    # or one user's cookies would wait for the next user

proc closeQuietly*(api: Navi) {.async: (raises: []).} =
  try: await noCancel api.close()
  except CatchableError: discard

proc openClients*() =
  links.setLen(cfg().origins.len)
  for o in cfg().origins: dialers.add newClient(o)

proc dialer*(origin: int): Navi = dialers[origin]

proc take*(origin: int, uploading: bool): Link =
  ## A client for one request; pair it with `giveBack`. An upload that is passed on as it
  ## comes gets an HTTP/2 connection to itself: if the origin stops reading it, it uses up
  ## the connection's window, and every other request with a body would wait with it.
  let alone = uploading and cfg().origins[origin].http == "h2"
  for l in links[origin]:
    if l.cut < maxCut and not l.alone and l.inUse < (if alone: 1 else: maxShared):
      result = l
      break
  if result == nil:
    result = Link(api: newClient(cfg().origins[origin]), origin: origin)
    links[origin].add result
  result.alone = alone
  inc result.inUse

proc giveBack*(l: Link, ending: Ending) =
  dec l.inUse
  l.alone = false
  case ending
  of Whole: discard
  of Cut: inc l.cut
  of Failed: l.cut = maxCut           # what else is in its pool may be as stale
  if l.inUse > 0 or links.len == 0: return    # (0: this loop has stopped)
  var spare = 0
  for other in links[l.origin]: spare += ord(other.inUse == 0)
  if l.cut >= maxCut or spare > maxSpare:
    links[l.origin].del links[l.origin].find(l)
    asyncSpawn l.api.closeQuietly()

proc closeClients*() {.async.} =
  for ofOrigin in links:
    for l in ofOrigin: await l.api.closeQuietly()
  for api in dialers: await api.closeQuietly()
  links.setLen(0)
  dialers.setLen(0)

proc logLine*(parts: varargs[string, `$`]) =
  ## One write per line, so that threads do not mix theirs.
  let line = "gateway: " & parts.join("") & "\n"
  discard stderr.writeBuffer(unsafeAddr line[0], line.len)
