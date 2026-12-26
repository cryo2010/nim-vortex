## Subscribers that stay for the whole of a run, through whatever happens to the
## servers, and must end up with the complete chain.
##
## Each one is a client of its own with its own connection. It reconnects with the
## id of the last event it took, discards ids it has seen, and is done when every
## lane has had its event named "end".

import std/[json, os, random, strutils, tables]
import ./[chain, common]
import ../src/tokens
from ../src/eventlog import EventId, parseEventId, `<=`, `<`

type
  Swarm = ref object
    name, channel: string
    ready, done: int
    opens, refused, resets, repeats, delivered: int
    ends: CountTable[string]    ## how connections ended
    errors: CountTable[string]
    phase: string
    latency: Table[string, Histogram]   ## by phase
    gap: float                  ## longest wait for an event, any subscriber
    flowing: float              ## since when there have been events to wait for
    tick: Future[void]          ## completes every half second, and is replaced
    failure: string
  Member = object
    chains: Chains
    ended: int                  ## lanes
    moves: int
    doing: string               ## for the report on one that hangs

let silenceLimit = float(envInt("SILENCE", 8))
  ## Seconds without an event before a subscriber gives up.

const lanes = 32              ## holds 200 events/s while a publish takes up to 160 ms

proc nextEvent(sw: Swarm, s: Subscription, heard: float): Future[Message] {.async.} =
  ## The next message. A connection that brings nothing although there are events is
  ## given up, the first one too. `heard` is when the last event came.
  let f = s.next()
  while not f.finished:
    discard await race(f, sw.tick)
    if not f.finished and sw.flowing > 0 and
       now() - max(heard, sw.flowing) > silenceLimit:
      await f.cancelAndWait()
      return Message(closed: true, code: 1006, error: silence)
  return await f

proc run(sw: Swarm, kind: Kind, proto: Proto, index: int,
         members: ptr seq[Member]) {.async.} =
  let tok = token(Subscribe, sw.channel, sw.name & "-" & $index)
  var
    last = ""
    lastId: EventId
    counted = false
    opened = 0
    eventAt = 0.0
  template me: Member = members[][index]
  me.chains.setLen lanes
  # With DIRECT the subscribers are split evenly over the replicas, and stay apart in
  # the latencies.
  let direct = getEnv("DIRECT") == "1"
  let at = if direct: "@" & $(index mod 2) else: ""
  while sw.failure.len == 0:
    var s: Subscription
    me.doing = "connecting"
    try:
      let base = if direct: replicas[index mod 2]
                 else: baseFor(proto, index + opened + sw.refused)
      s = await subscribe(kind, proto, base, sw.channel, tok, last, idleMs = 60_000)
    except CatchableError as e:
      # A replica that is going away, or gone.
      inc sw.refused
      sw.errors.inc e.msg[0 ..< min(e.msg.len, 90)]
      await pause(200 + rand(400))
      continue
    inc opened
    inc sw.opens
    me.doing = "reading"
    let connectedAt = now()
    while sw.failure.len == 0:
      let m = await sw.nextEvent(s, max(connectedAt, eventAt))
      if m.closed:
        sw.ends.inc(
          if m.error.len > 0: (if m.error == silence: $proto & " " else: "") & $kind & " " & m.error[0 ..< min(m.error.len, 90)]
          elif kind == ws: "ws " & $m.code
          else: "sse end")
        break
      let id = parseEventId(m.id)
      if m.event in ["open", "reset"]:
        if m.event == "reset": inc sw.resets
        if last.len == 0: lastId = id
        last = m.id
        if not counted:
          counted = true
          inc sw.ready
        continue
      if id <= lastId:
        inc sw.repeats
        continue
      let (error, sent) = me.chains.follow(m.data)
      if error.len > 0:
        sw.failure = $kind & "/" & $proto & " subscriber " & $index & ", id " & m.id &
          " after " & last & ": " & error
        break
      lastId = id
      last = m.id
      inc sw.delivered
      let arrived = now()
      # The first one is waited for from when it was sent.
      sw.gap = max(sw.gap, arrived - (if eventAt > 0: eventAt else: parseFloat(sent)))
      eventAt = arrived
      sw.latency.mgetOrPut(sw.phase & at, Histogram()).note(arrived - parseFloat(sent))
      if m.event == "end":
        inc me.ended
        if me.ended == lanes: break
    me.doing = "closing"
    await s.close()
    if me.ended == lanes:
      inc sw.done
      return
    inc me.moves
    await pause(100 + rand(900))

proc swarm*() {.async.} =
  randomize()
  let
    kind = parseEnum[Kind](getEnv("KIND"))
    proto = parseEnum[Proto](getEnv("PROTO"))
    count = envInt("COUNT", 10)
    limit = envInt("LIMIT", 600)
    sw = Swarm(name: getEnv("NAME"), channel: getEnv("CHANNEL"), phase: "all",
               tick: newFuture[void]("swarm.tick"))
  var members = newSeq[Member](count)
  var all: seq[Future[void]]
  for i in 0 ..< count:
    all.add sw.run(kind, proto, i, addr members)
    if i mod 10 == 9: await pause(20)
  let started = now()
  var announced = false
  var ticked = 0.0
  while sw.done < count and sw.failure.len == 0:
    await pause(100)
    if now() - ticked >= 0.5:
      ticked = now()
      let old = sw.tick
      sw.tick = newFuture[void]("swarm.tick")
      old.complete()
    if sw.flowing == 0 and signalled("publishing"): sw.flowing = now()
    if not announced and sw.ready == count:
      announced = true
      signal(sw.name & ".ready")
    for p in Phase:
      if signalled($p): sw.phase = $p
    if now() - started > float(limit):
      sw.failure = $(count - sw.done) & " of " & $count & " subscribers not done after " &
        $limit & " s:"
      for i, m in members:
        if m.ended < lanes:
          sw.failure.add " " & $i & " is " & m.doing & " after " & $m.moves & " moves,"
    for f in all:
      if f.failed and sw.failure.len == 0: sw.failure = f.error.msg
  var fewest = high(int)
  var links = initCountTable[string]()
  for m in members:
    fewest = min(fewest, m.moves)
    links.inc($m.chains)
  var latency = newJObject()
  for phase, h in sw.latency: latency[phase] = h.toJson
  signal(sw.name & ".json", $(%*{
    "name": sw.name, "count": count, "done": sw.done, "failure": sw.failure,
    "opens": sw.opens, "refused": sw.refused, "resets": sw.resets,
    "repeats": sw.repeats, "delivered": sw.delivered, "fewestMoves": fewest,
    "gap": sw.gap, "ends": sw.ends.toJson, "errors": sw.errors.toJson,
    "chains": links.toJson,
    "latency": latency}))
  if sw.failure.len > 0:
    say sw.name & ": " & sw.failure
    quit 1

type Publishing = ref object
  chains: Chains
  started: float
  next: int                     ## events begun
  retries, duplicates: int
  slowest: float

proc publishLane(p: Publishing, lane: int) {.async.} =
  let
    channel = getEnv("CHANNEL")
    rate = envInt("RATE", 200)
    padding = repeat('x', envInt("SIZE", 100))
    tok = token(Publish, channel)
  var
    api = newClient(h2, 5000)
    newest: EventId
    stopping = false
  while not stopping:
    # The lanes share one schedule.
    let due = p.started + float(p.next) / float(rate)
    inc p.next
    while not stopping and due - now() > 0.001:
      await pause(int(min(due - now(), 0.1) * 1000))
      stopping = signalled("stop")
    stopping = stopping or signalled("stop")
    let data = p.chains[lane].extend(lane, $now(), padding)
    let body = "{" & (if stopping: "\"event\":\"end\"," else: "") & "\"data\":" & data & "}"
    let sentAt = now()
    # An event without an answer is sent again under its key, and the next one of
    # the lane only after its answer: that is what puts them in order.
    while true:
      var status = 0
      var answer = ""
      try:
        let res = await api.publish(hub, channel, tok, body,
          channel & "-" & $lane & "-" & $p.chains[lane].n)
        status = res.status
        answer = res.body
      except CatchableError as e: answer = e.msg
      if status == 200:
        let j = parseJson(answer)
        if j["duplicate"].getBool: inc p.duplicates
        let id = parseEventId(j["id"].getStr)
        check(newest < id, "ids went back")
        newest = id
        break
      check(status in [0, 503], "publish: " & $status & " " & answer)
      check(now() - sentAt < 60, "publish: no success within 60 s: " & answer)
      inc p.retries
      if status == 0:
        try: await api.close()
        except CatchableError: discard
        api = newClient(h2, 5000)
      await pause(50)
    p.slowest = max(p.slowest, now() - sentAt)

proc publisher*() {.async.} =
  ## Publish the chains at RATE a second until run.sh says stop.
  let p = Publishing(chains: newSeq[Link](lanes), started: now())
  signal("publishing")
  var all: seq[Future[void]]
  for i in 0 ..< lanes: all.add p.publishLane(i)
  for f in all: await f
  var n = 0
  for l in p.chains: n += l.n
  signal("publisher.json", $(%*{
    "n": n, "chains": $p.chains, "seconds": now() - p.started, "rate": envInt("RATE", 200),
    "retries": p.retries, "duplicates": p.duplicates, "slowest": p.slowest}))

proc report*() =
  ## Judge a run from the files its processes left. ENDS says how connections may have
  ## ended: "clean", or "none" but by the subscriber.
  let
    expected = envInt("COUNT", 0)
    mayEnd = getEnv("ENDS")
    moved = envInt("MOVES", 0)
    p = parseFile(ctl / "publisher.json")
    chains = p["chains"].getStr
  var
    count, done, opens, refused, repeats, resets, delivered: int
    gap = 0.0
    ends, errors: CountTable[string]
    latency: Table[string, Histogram]
    bad: seq[string]
  for path in walkFiles(ctl / "swarm-*.json"):
    let j = parseFile(path)
    let name = j["name"].getStr
    count += j["count"].getInt
    done += j["done"].getInt
    opens += j["opens"].getInt
    refused += j["refused"].getInt
    repeats += j["repeats"].getInt
    resets += j["resets"].getInt
    delivered += j["delivered"].getInt
    gap = max(gap, j["gap"].getFloat)
    if j["failure"].getStr.len > 0: bad.add name & ": " & j["failure"].getStr
    for c, n in j["chains"]:
      if c != chains: bad.add name & ": " & $n.getInt & " ended with chains " & c
    if j["fewestMoves"].getInt < moved:
      bad.add name & ": a subscriber was never moved"
    for e, n in j["ends"]: ends.inc(e, n.getInt)
    for e, n in j["errors"]: errors.inc(e, n.getInt)
    for phase, h in j["latency"]:
      latency.mgetOrPut(phase, Histogram()).merge(h)
  if count != expected or done != expected:
    bad.add $done & " of " & $expected & " subscribers completed the chains"
  if resets > 0: bad.add $resets & " resets"
  if repeats > 0: bad.add $repeats & " events were sent twice"
  if delivered != p["n"].getInt * expected: bad.add "deliveries do not add up"
  let maxGap = envInt("MAX_GAP", 0)
  if maxGap > 0 and gap > float(maxGap):
    bad.add "a subscriber waited longer than " & $maxGap & " s"
  for e, n in ends:
    # Only HTTP/3 cannot tell a replica that was killed from a quiet one.
    if mayEnd == "none" or (mayEnd == "clean" and e notin ["sse end", "ws 1001"]) or
       (silence in e and not e.startsWith("h3 ")):
      bad.add $n & " connections ended with: " & e
  let seconds = p["seconds"].getFloat
  say "  published " & $p["n"].getInt & " events in " & seconds.formatFloat(ffDecimal, 1) &
    " s (" & (p["n"].getFloat / seconds).formatFloat(ffDecimal, 0) & "/s), slowest " &
    p["slowest"].getFloat.formatFloat(ffDecimal, 2) & " s, " & $p["retries"].getInt &
    " retries of which " & $p["duplicates"].getInt & " had been stored"
  if p["n"].getFloat / seconds < 0.9 * p["rate"].getFloat:
    say "  NOTE: that is below the " & $p["rate"].getInt & "/s asked for"
    if moved > 0 and p["n"].getFloat / seconds < 0.8 * p["rate"].getFloat:
      bad.add "the events were published too slowly for this check"
  say "  " & $done & "/" & $expected & " subscribers have every event once and in order, " &
    $delivered & " deliveries, " & $repeats & " repeated on the wire"
  say "  " & $opens & " connections, " & $refused & " refused; longest wait for an event " &
    gap.formatFloat(ffDecimal, 1) & " s"
  for e, n in ends: say "  ended: " & $n & " x " & e
  for e, n in errors: say "  refused: " & $n & " x " & e
  for phase, h in latency:
    say "  latency (" & phase & "): p50 " & h.percentile(0.5).formatFloat(ffDecimal, 1) &
      " ms, p99 " & h.percentile(0.99).formatFloat(ffDecimal, 1) & " ms"
  if getEnv("COMPARE") == "1":
    # All stalled readers are on replica 0. Its subscribers are compared with
    # themselves in the quieter of the phases before and after. When something outside
    # slows the machine down, it does so for replica 1 at the same time, and only that
    # excuses more.
    proc p99(key: string): float =
      if key notin latency: 0.0 else: latency[key].percentile(0.99)
    let
      quiet = min(p99($before & "@0"), p99($after & "@0"))
      beside = p99($stalled & "@1")
      with = p99($stalled & "@0")
    say "  p99 beside stalled readers " & with.formatFloat(ffDecimal, 1) &
      " ms, without them " & quiet.formatFloat(ffDecimal, 1) &
      " ms, on the other replica meanwhile " & beside.formatFloat(ffDecimal, 1) & " ms"
    if quiet == 0 or beside == 0 or with > 2 * max(quiet, beside):
      bad.add "stalled readers more than doubled the p99 of the others"
  for b in bad: say "  FAILED " & b
  if bad.len > 0: quit 1
