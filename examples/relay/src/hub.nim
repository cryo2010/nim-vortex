## Subscribers and fan-out. Every event loop has its own table of the subscribers
## whose connections it owns, and only that loop's thread touches it. Events arrive
## as posted batches of plain values.
##
## A subscriber starts by catching up: it is in the table first, so live events are
## held for it from then on, and is then sent what the log has after its last id.
## When the log has no more, the held events follow, without the ids already sent,
## and it is live. An event is thus in the log read, or held, or both.

import std/[math, random, strutils, tables]
from std/times import epochTime
import vortex/chronos
import ./[config, eventlog, metrics, presence, resp]

type
  Kind = enum Sse, Ws
  Sub = ref object
    id: int                    ## unique on its loop
    channel, member: string
    expires: int64             ## of its token
    last: EventId              ## newest event sent
    live, gone: bool
    late: bool                 ## came while others were being sent away
    held: seq[Event]           ## live events while catching up
    heldBytes: int
    dropped: bool              ## too many to hold: the log has them, read on
    quietSince: float          ## last write, for the SSE heartbeat
    cutAt: float               ## over, but behind: how long it may still read
    case kind: Kind
    of Sse:
      req: Request
      sse: SseStream
    of Ws:
      ws: WebSocket
  Fetched = object
    sub: int
    page: Page
  Frames = object
    ## One channel's part of a batch, each form encoded once.
    ids: seq[EventId]
    sse, ws: seq[string]
    allSse: string

const
  tickMs = 250
  heldLimit = pageBytes
  lowWater = 64 * 1024         ## catching up goes on below this backlog
  lastReadSec = 5
  retryMinMs = 250
  retryMaxMs = 1500

var settings: Config           ## set before the loops start, only read after

var                            # each loop's own
  channels {.threadvar.}: Table[string, seq[Sub]]
  ending {.threadvar.}: seq[Sub]  # see `finish`
  fetching {.threadvar.}: Table[int, Future[Page]]
  nextId {.threadvar.}: int
  drainFrom {.threadvar.}: float
  leaving {.threadvar.}: bool  # the server takes no more connections
  stopped {.threadvar.}: bool
  shownBacklog {.threadvar.}: int
  rng {.threadvar.}: Rand      # std/random's own is shared by all threads
  redis {.threadvar.}: Redis   # each worker's own

proc setupHub*(c: Config) = settings = c

proc cfg(): ptr Config {.inline, gcsafe.} =
  {.cast(gcsafe).}: addr settings

# --- encoding -----------------------------------------------------------------

proc sseFrame*(id: EventId, name, data: string): string =
  ## `data` is JSON text on one line.
  result = "id: " & $id & "\n"
  if name.len > 0: result.add "event: " & name & "\n"
  result.add "data: " & data & "\n\n"

proc wsText*(id: EventId, name, data: string): string =
  "{\"id\":\"" & $id & "\",\"event\":\"" & (if name.len > 0: name else: "message") &
    "\",\"data\":" & data & "}"

proc encode(events: openArray[Event]): Frames =
  for e in events:
    result.ids.add e.id
    result.sse.add sseFrame(e.id, e.name, e.data)
    result.ws.add wsText(e.id, e.name, e.data)
  result.allSse = result.sse.join

# --- subscribers --------------------------------------------------------------

proc backlog(s: Sub): int {.raises: [].} =
  ## Unsent bytes.
  case s.kind
  of Sse:
    try: s.sse.bufferedAmount
    except KeyError: 0
  of Ws: s.ws.bufferedAmount

proc forget(s: Sub) =
  ## The subscriber is over. The next tick takes it out of the table.
  if s.gone: return
  s.gone = true
  s.held.setLen 0
  (if s.kind == Sse: SseSubscribers else: WsSubscribers).add -1
  left(s.channel, s.member)
  var fut: Future[Page]
  if fetching.pop(s.id, fut) and not fut.finished: fut.complete(Page(status: Failed))

proc finish(s: Sub, code: uint16, reason: string) =
  ## End it cleanly: an end of stream, or a close frame. A client that has yet to read
  ## up to there gets `lastReadSec` for it, and is then cut off (`settle`).
  if s.gone: return
  s.forget()
  case s.kind
  of Sse:
    if s.backlog == 0: s.sse.close()
  of Ws: s.ws.close(code, reason)
  if s.backlog > 0:
    s.cutAt = epochTime() + lastReadSec
    ending.add s

proc settle(now: float): int =
  ## Those that `finish` left behind. Returns the bytes they still have to take.
  var kept = 0
  for i in 0 ..< ending.len:
    let s = ending[i]
    let left = s.backlog                 # 0 too if the client is gone
    if left == 0:
      if s.kind == Sse: s.sse.close()
    elif now >= s.cutAt:
      Evicted.add
      if s.kind == Sse: s.sse.abort()
      else: s.ws.abort()
    else:
      result += left
      ending[kept] = s
      inc kept
  ending.setLen kept

proc writeSse(s: Sub, data: string) =
  ## Evicts the subscriber rather than let its backlog pass the limit. vortex does
  ## the same for a WebSocket, at `maxWsSendBacklog`.
  if data.len > cfg().maxBacklog - s.backlog:
    Evicted.add
    s.forget()
    s.sse.abort()
  else: discard s.sse.response.write(data)

proc notify(s: Sub, name, data: string) =
  ## A message of the relay's own. It carries the id to resume from.
  case s.kind
  of Sse: s.writeSse(sseFrame(s.last, name, data))
  of Ws: s.ws.send(wsText(s.last, name, data))
  s.quietSince = epochTime()

proc push(s: Sub, f: Frames) =
  ## Send the events that `s` has not had yet.
  var first = 0
  while first < f.ids.len and f.ids[first] <= s.last: inc first
  if first == f.ids.len: return
  case s.kind
  of Sse:
    if first == 0: s.writeSse(f.allSse)
    else: s.writeSse(f.sse[first .. ^1].join)
    if s.gone: return
  of Ws:
    for i in first ..< f.ws.len: s.ws.send(f.ws[i])
  s.last = f.ids[^1]
  s.quietSince = epochTime()
  Delivered.add f.ids.len - first
  BacklogPeak.raiseTo s.backlog

proc hold(s: Sub, events: openArray[Event]) =
  if s.dropped: return
  for e in events: s.heldBytes += e.data.len + 64
  if s.heldBytes > heldLimit:
    s.dropped = true
    s.held.setLen 0
    s.heldBytes = 0
  else: s.held.add events

# --- catching up --------------------------------------------------------------

proc readPage(channel, after: string): Page {.gcsafe.} =
  ## On a worker.
  try:
    if not redis.connected: redis.open(cfg()[])
    result = redis.replay(channel, after)
  except CatchableError as e:
    if not (e of RedisReplyError): redis.close()
    RedisErrors.add
    result = Page(status: Failed)

proc fetched(f: Fetched) {.gcsafe.} =
  var fut: Future[Page]
  if fetching.pop(f.sub, fut) and not fut.finished: fut.complete(f.page)

proc fetch(s: Sub, after: string): Future[Page] {.async: (raises: [CancelledError]).} =
  ## A page of the log, read on a worker.
  let channel = s.channel
  case s.kind
  of Sse:
    let req = s.req
    try:
      result = req.blocking(channel, after): readPage(channel, after)
    except RequestGoneError: s.forget()
    except CancelledError as e: raise e
    except CatchableError: discard       # the worker queue is full
  of Ws:
    # A WebSocket's request is over, so there is no awaitable `blocking` for it.
    # The worker posts the page back to the loop instead.
    let fut = newFuture[Page]("relay.fetch")
    fetching[s.id] = fut
    s.ws.blocking($s.id & " " & channel & " " & after):
      let part = msg.split(' ')
      ws.loop.post(Fetched(sub: parseInt(part[0]),
                           page: readPage(part[1], part[2])), fetched)
    try: result = await fut
    except CancelledError as e: raise e
    except CatchableError: discard

proc flushed(s: Sub) {.async: (raises: [CancelledError]).} =
  ## Wait for a slow client, so that catching up holds one page at a time.
  try:
    while not s.gone and s.backlog > lowWater:
      if s.kind == Sse: await s.sse.drained()
      else: await sleepAsync(20.milliseconds)
  except CancelledError as e: raise e
  except CatchableError: discard

proc catchUp(s: Sub, fresh: bool) {.async: (raises: []).} =
  ## `fresh`: there is no last id, so start at the log's end.
  s.live = false
  var opened = not fresh
  try:
    while not s.gone:
      s.dropped = false
      let page = await s.fetch(if opened: $s.last else: "")
      if s.gone: return
      case page.status
      of Failed:                 # Redis is away; heartbeats keep the client
        await sleepAsync((200 + rng.rand(200)).milliseconds)
        continue
      of Trimmed:
        Resets.add
        s.last = page.last
        s.notify("reset", "{\"reason\":\"trimmed\"}")
      of Ok:
        if not opened:
          s.last = page.last
          opened = true
          s.notify("open", "{}")
        else:
          Replayed.add page.events.len
          s.push(encode(page.events))
      if page.more:
        await s.flushed()
        continue
      if s.dropped: continue
      # Nothing is awaited from here on, so no event can come in between.
      s.push(encode(s.held))
      s.held.setLen 0
      s.heldBytes = 0
      s.live = true
      return
  except CancelledError: discard

proc add(s: Sub) =
  inc nextId
  s.id = nextId
  s.late = drainFrom > 0 and epochTime() >= drainFrom
  s.quietSince = epochTime() - rng.rand(float(cfg().heartbeatSec))   # spread them out
  channels.mgetOrPut(s.channel, @[]).add s
  (if s.kind == Sse: SseSubscribers else: WsSubscribers).add
  joined(s.channel, s.member)

proc subscribeSse*(req: Request, res: Response, channel, member: string,
                   expires: int64, last: EventId, fresh: bool) =
  # Clients that lose the same server come back spread out.
  let stream = res.sse(retry = retryMinMs + rng.rand(retryMaxMs - retryMinMs))
  if leaving:                  # not a 503: an EventSource would never try again
    stream.close()
    return
  let s = Sub(kind: Sse, req: req, sse: stream, channel: channel, member: member,
              expires: expires, last: last)
  s.add()
  stream.onDisconnect(proc (stream: SseStream) {.gcsafe.} =
    s.forget()
    stream.close())            # the client may have closed only its sending side
  if not fresh: s.notify("open", "{}")
  asyncSpawn s.catchUp(fresh)

proc subscribeWs*(ws: WebSocket, channel, member: string, expires: int64,
                  last: EventId, fresh: bool) =
  if leaving:
    ws.close(1001, "going away")
    return
  let s = Sub(kind: Ws, ws: ws, channel: channel, member: member,
              expires: expires, last: last)
  s.add()
  ws.onClose = proc (_: WebSocket, code: uint16, reason: string) {.gcsafe.} =
    if reason.contains("maxWsSendBacklog"): Evicted.add
    s.forget()
  ws.onMessage = proc (_: WebSocket, _: string, _: WsKind) {.gcsafe.} =
    s.finish(1008, "publish with POST")
  if not fresh: s.notify("open", "{}")
  asyncSpawn s.catchUp(fresh)

# --- tasks posted by the tail thread ------------------------------------------

proc deliver*(batch: seq[Event]) {.gcsafe.} =
  var byChannel: OrderedTable[string, seq[Event]]
  for e in batch:
    if e.channel in channels: byChannel.mgetOrPut(e.channel, @[]).add e
  for channel, events in byChannel:
    let frames = encode(events)
    # A subscriber that ends meanwhile stays in the list, marked `gone`.
    for s in channels[channel]:
      if s.gone: continue
      if not s.live: s.hold(events)
      elif frames.allSse.len <= heldLimit: s.push(frames)
      # Too much for one write, which could evict readers that are not behind.
      # They read it from the log, a page at a time.
      else: asyncSpawn s.catchUp(fresh = false)

proc resync*() {.gcsafe.} =
  ## Batches were lost on the way here. The log still has them.
  Resyncs.add
  for subs in channels.values:
    for s in subs:
      if s.gone: continue
      if s.live: asyncSpawn s.catchUp(fresh = false)
      else: s.dropped = true

# --- the loop's own clock, and the end ----------------------------------------

proc sendAway(share: float, late = false) =
  ## End `share` of the subscribers there are. Those who are `late` were most likely
  ## sent away before, and came back on the HTTP/2 connection they still have. They
  ## may stay until that closes.
  var subs: seq[Sub]
  for list in channels.values:
    for s in list:
      if not s.gone and (late or not s.late): subs.add s
  for i in 0 ..< int(ceil(share * float(subs.len))):
    Drained.add
    subs[i].finish(1001, "going away")

proc tick(loop: LoopHandle) =
  var empty: seq[string]
  let now = epochTime()
  var backlog = settle(now)
  for channel, subs in channels.mpairs:
    var kept = 0
    for i in 0 ..< subs.len:
      let s = subs[i]
      if s.gone: continue
      if float(s.expires) <= now:
        s.finish(1008, "token expired")
        continue
      if s.kind == Sse and now - s.quietSince >= float(cfg().heartbeatSec):
        discard s.sse.comment()
        s.quietSince = now
      backlog += s.backlog
      subs[kept] = s
      inc kept
    subs.setLen kept
    if kept == 0: empty.add channel
  for c in empty: channels.del c
  BacklogBytes.add backlog - shownBacklog
  shownBacklog = backlog
  if loop.isDraining:
    # Until `drainDelay` is over the server still accepts, so a client sent away
    # now finds another replica, once the balancer has seen the failed check.
    if drainFrom == 0: drainFrom = now + float(cfg().noticeSec)
    if now >= drainFrom:
      let left = drainFrom + float(cfg().spreadSec) - now
      sendAway(if left <= tickMs / 1000: 1.0 else: tickMs / 1000 / left)

proc ticker(loop: LoopHandle) {.async: (raises: []).} =
  try:
    while not stopped:
      await sleepAsync(tickMs.milliseconds)
      try: tick(loop)
      except KeyError: discard
  except CancelledError: discard

proc startLoop*(loop: LoopHandle) {.gcsafe.} =
  rng = initRand()
  asyncSpawn ticker(loop)

proc drainLoop*(loop: LoopHandle) {.gcsafe.} =
  ## The listeners are closed now: whoever is left has to go.
  leaving = true
  sendAway(1.0, late = true)

proc stopLoop*(loop: LoopHandle) {.gcsafe.} = stopped = true
