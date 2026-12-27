## What the checks share: settings, clients, and one subscription over SSE or
## WebSocket on a pinned protocol.

import std/[json, math, monotimes, options, os, strutils, tables]
from std/times import getTime, toUnix
import navi/chronos
import ../src/tokens

export chronos, options

type
  Kind* = enum sse, ws
  Proto* = enum h1, h2, h3
  Message* = object
    id*, event*, data*: string   ## `data` is JSON text
    closed*: bool                ## the end of the connection, not a message
    clean*: bool                 ## an end of stream, or a close frame
    code*: int                   ## of a WebSocket's end
    error*: string
  Subscription* = ref object
    kind*: Kind
    proto*: Proto
    api: Navi
    es: SseStream
    ws: WebSocket
    idleMs: int
  CheckFailed* = object of CatchableError

const
  versions: array[Proto, string] = ["HTTP/1.1", "HTTP/2", "HTTP/3"]
  protos*: array[Proto, set[HttpVersion]] = [{H1}, {H2}, {H3}]

  hub* = "https://hub:8443"          ## through HAProxy
  replicas* = @["https://relay-a:8443", "https://relay-b:8443"]
  caFile* = "/certs/ca.pem"
  silence* = "nothing received for too long"
  ctl* = "/ctl"                      ## files shared with run.sh

proc secret*(): string = readFile("/certs/secret").strip

proc envInt*(name: string, default: int): int = parseInt(getEnv(name, $default))

proc now*(): float = getMonoTime().ticks.float / 1e9
  ## The containers share a kernel, and with it this clock.

proc check*(ok: bool, what: string) {.raises: [CheckFailed].} =
  if not ok: raise newException(CheckFailed, what)

proc say*(s: string) =
  stdout.writeLine s
  stdout.flushFile

proc pause*(ms: int): Future[void] {.async.} = await sleepAsync(ms.milliseconds)

# --- control files ------------------------------------------------------------

type Phase* = enum             ## of the check with stalled readers, each a file
  warmup, before, stalled, after

proc signalled*(name: string): bool = fileExists(ctl / name)
proc signal*(name: string, content = "") {.raises: [IOError].} =
  ## In one step, so that a reader never sees half a file.
  writeFile(ctl / (name & ".tmp"), content)
  try: moveFile(ctl / (name & ".tmp"), ctl / name)
  except Exception as e: raise newException(IOError, e.msg)  # what std/os declares

# --- clients ------------------------------------------------------------------

proc token*(scope: Scope, channel: string, member = "verify", ttl = 3600): string =
  issue(secret(), Grant(scope: scope, channel: channel, member: member,
                        expires: getTime().toUnix + ttl))

proc newClient*(proto: Proto, totalMs = 15_000): Navi =
  var c = initNaviConfig()
  c.http = protos[proto]
  c.tls.caFile = caFile
  c.throwHttpErrors = false
  c.retry.limit = 0
  c.timeouts.connect = 5000
  c.timeouts.total = totalMs
  newNavi(c)

proc warm*(api: Navi, proto: Proto, base: string) {.async.} =
  ## HTTP/3 is learned from the Alt-Svc header of a first answer over TCP.
  if proto != h3: return
  for _ in 0 ..< 3:
    if (await api.get(base & "/healthz")).httpVersion == versions[h3]: return
  raise newException(CheckFailed, base & " never answered over HTTP/3")

proc baseFor*(proto: Proto, n = 0): string =
  ## HAProxy forwards TCP, so HTTP/3 clients know the replicas themselves.
  if proto == h3: replicas[n mod replicas.len] else: hub

proc bearer*(t: string): Headers =
  result = initHeaders()
  if t.len > 0: result.add("authorization", "Bearer " & t)

proc subscribe*(kind: Kind, proto: Proto, base, channel, tok: string, lastId = "",
                idleMs = 20_000, origin = ""): Future[Subscription] {.async.} =
  ## Raises when the connection or the subscription is refused.
  let api = newClient(proto)
  let s = Subscription(kind: kind, proto: proto, api: api, idleMs: idleMs)
  let path = "/channels/" & channel & "/" & $kind
  try:
    case kind
    of sse:
      await api.warm(proto, base)
      s.es = await api.sse(base & path, headers = bearer(tok), lastEventId = lastId,
                           reconnect = false, idleTimeoutMs = idleMs)
      let got = s.es.httpVersion
      check(got == versions[proto], "sse over " & got & ", not " & versions[proto])
    of ws:
      var h = initHeaders()
      if origin.len > 0: h.add("origin", origin)
      s.ws = await api.websocket(base.replace("https://", "wss://") & path & "?token=" &
        tok & (if lastId.len > 0: "&last_event_id=" & lastId else: ""),
        h, keepAlive = idleMs div 2)
  except CatchableError as e:
    try: await api.close()
    except CatchableError: discard
    raise e
  return s

proc parseWs(text: string): Message =
  ## {"id":"..","event":"..","data":..}, as the relay writes it: a full JSON parse
  ## per message would make the client the bottleneck.
  const a = "{\"id\":\""
  const b = "\",\"event\":\""
  const c = "\",\"data\":"
  let i = text.find(b)
  let j = text.find(c, max(i, 0))
  check(text.startsWith(a) and i > 0 and j > 0 and text[^1] == '}',
        "bad message: " & text)
  Message(id: text[a.len ..< i], event: text[i + b.len ..< j],
          data: text[j + c.len ..< text.len - 1])

proc next*(s: Subscription): Future[Message] {.async.} =
  try:
    case s.kind
    of sse:
      let began = now()
      let ev = await s.es.next()
      if ev.isNone:
        # nim-navi ends a stream it gave up on just like one the server ended. Its
        # clock may have started a little before this one.
        if (now() - began) * 1000 >= 0.9 * float(s.idleMs):
          return Message(closed: true, code: 1006, error: silence)
        return Message(closed: true, clean: true)
      return Message(id: ev.get.id, event: ev.get.event, data: ev.get.data)
    of ws:
      let m = await s.ws.receive()
      if m.kind == wmClose:
        return Message(closed: true, clean: m.closeCode != closeAbnormal,
                       code: int(m.closeCode))
      return parseWs(m.data)
  except CheckFailed as e: raise e
  except CancelledError as e: raise e
  except CatchableError as e:
    return Message(closed: true, code: 1006, error: $e.name & ": " & e.msg)

proc nextWithin*(s: Subscription, ms: int): Future[Message] {.async.} =
  let f = s.next()
  if not await f.withTimeout(ms.milliseconds):
    raise newException(CheckFailed, "nothing received within " & $ms & " ms")
  return await f

proc close*(s: Subscription) {.async.} =
  try:
    case s.kind
    of sse: await s.es.close()
    of ws: await s.ws.close()
  except CatchableError: discard
  try: await s.api.close()
  except CatchableError: discard

proc publish*(api: Navi, base, channel, tok, body: string, key = ""):
    Future[Response] {.async.} =
  var h = bearer(tok)
  h.add("content-type", "application/json")
  if key.len > 0: h.add("idempotency-key", key)
  return await api.post(base & "/channels/" & channel & "/events", headers = h,
                        body = body)

proc metric*(api: Navi, base, name: string): Future[float] {.async.} =
  let text = (await api.get(base & "/metrics")).body
  for l in text.splitLines:
    if l.startsWith(name & " "): return parseFloat(l[name.len + 1 .. ^1])
  raise newException(CheckFailed, "no metric " & name)

# --- latency ------------------------------------------------------------------

type Histogram* = CountTable[int]   ## buckets 2% apart, from 0.01 ms

proc note*(h: var Histogram, seconds: float) =
  h.inc int(ln(max(seconds, 1e-5) / 1e-5) / ln(1.02))

proc percentile*(h: Histogram, p: float): float =
  ## In milliseconds; 0 when empty.
  var total = 0
  var top = 0
  for b, n in h:
    total += n
    top = max(top, b)
  var left = int(ceil(float(total) * p))
  if total == 0: return 0
  for b in 0 .. top:
    left -= h.getOrDefault(b)
    if left <= 0: return 1e-2 * pow(1.02, float(b + 1))

proc toJson*[T](t: CountTable[T]): JsonNode =
  result = newJObject()
  for k, n in t: result[$k] = %n

proc merge*(h: var Histogram, j: JsonNode) =
  for b, n in j: h.inc(parseInt(b), n.getInt)
