## The checks that need no load: rights, resume, reset, expiry, presence, idle and
## slow connections.

import std/[json, net, os, sequtils, strutils, tables]
from std/nativesockets import setSockOptInt
from std/posix import SOL_SOCKET, SO_RCVBUF
import ./common
import ../src/[resp, tokens]

template expect[T](what: string, got, want: T) =
  let g = got
  check(g == want, what & ": got '" & $g & "', not '" & $want & "'")

proc unique(name: string): string = name & "-" & $(int(now() * 1000) mod 10_000_000)

proc refusal(kind: Kind, proto: Proto, channel, tok: string, origin = "",
             lastId = ""): Future[string] {.async.} =
  ## The status that a subscription was refused with, "" if it was accepted.
  try:
    let s = await subscribe(kind, proto, baseFor(proto), channel, tok, lastId,
                            origin = origin)
    await s.close()
    return ""
  except CheckFailed as e: raise e
  except CatchableError as e:
    for code in ["400", "401", "403", "426", "503"]:
      if (" " & code) in e.msg: return code
    return e.msg

proc rights() {.async.} =
  let ch = unique("rights")
  let expired = issue(secret(), Grant(scope: Subscribe, channel: ch, member: "m",
                                      expires: 1_700_000_000))
  var forged = token(Subscribe, ch)
  forged[^1] = if forged[^1] == '0': '1' else: '0'
  let widened = token(Subscribe, ch).replace("sub.", "pub.")
  for proto in Proto:
    for kind in Kind:
      let at = " (" & $kind & ", " & $proto & ")"
      expect "no token" & at, await(refusal(kind, proto, ch, "")), "401"
      expect "garbage token" & at, await(refusal(kind, proto, ch, "a.b.c.d.e")), "401"
      expect "forged token" & at, await(refusal(kind, proto, ch, forged)), "401"
      expect "expired token" & at, await(refusal(kind, proto, ch, expired)), "401"
      expect "publish token" & at,
        await(refusal(kind, proto, ch, token(Publish, ch))), "403"
      expect "token of another channel" & at,
        await(refusal(kind, proto, ch, token(Subscribe, "other"))), "403"
      expect "bad event id" & at,
        await(refusal(kind, proto, ch, token(Subscribe, ch), lastId = "7")), "400"
      expect "good token" & at,
        await(refusal(kind, proto, ch, token(Subscribe, ch))), ""
    let good = token(Subscribe, ch)
    expect "foreign origin, " & $proto,
      await(refusal(ws, proto, ch, good, "https://evil.example")), "403"
    expect "null origin, " & $proto,
      await(refusal(ws, proto, ch, good, "null")), "403"
    expect "allowed origin, " & $proto,
      await(refusal(ws, proto, ch, good, "https://localhost:8443")), ""

    let api = newClient(proto)
    let base = baseFor(proto)
    await api.warm(proto, base)
    proc status(tok, body: string, channel = ch): Future[int] {.async.} =
      return (await api.publish(base, channel, tok, body)).status
    let pub = token(Publish, ch)
    expect "publish with a subscribe token", await(status(good, "{\"data\":1}")), 403
    expect "publish with a widened token", await(status(widened, "{\"data\":1}")), 401
    expect "publish to another channel", await(status(pub, "{\"data\":1}", "other")), 403
    expect "publish without a token", await(status("", "{\"data\":1}")), 401
    expect "publish no JSON", await(status(pub, "data")), 400
    expect "publish without data", await(status(pub, "{}")), 400
    expect "publish a reserved event",
      await(status(pub, "{\"event\":\"reset\",\"data\":1}")), 400
    expect "publish an event that looks like a lost connection",
      await(status(pub, "{\"event\":\"error\",\"data\":1}")), 400
    for bad in ["\"\xFF\"", "\"\\udc00x\"", "-", "1e999"]:
      expect "publish what no client can parse", await(status(pub, "{\"data\":" & bad & "}")), 400
    expect "publish too much",
      await(status(pub, "{\"data\":\"" & repeat('x', 17_000) & "\"}")), 413
    expect "publish", await(status(pub, "{\"data\":1}")), 200
    expect "presence with a publish token",
      (await api.get(base & "/channels/" & ch & "/presence",
                     headers = bearer(pub))).status, 403
    await api.close()
  say "ok: rights, origins and refusals on h1, h2 and h3"

proc publishAll(channel: string, first, last: int): Future[seq[string]] {.async.} =
  let api = newClient(h2)
  var ids: seq[string]
  for n in first .. last:
    let res = await api.publish(hub, channel, token(Publish, channel),
                                "{\"event\":\"tick\",\"data\":{\"n\":" & $n & "}}")
    check(res.status == 200, "publish: " & $res.status)
    ids.add parseJson(res.body)["id"].getStr
  await api.close()
  return ids

proc expectEvents(s: Subscription, ids: seq[string], first: int) {.async.} =
  for i, id in ids:
    let m = await s.nextWithin(10_000)
    check(not m.closed and m.id == id and m.event == "tick" and
          m.data == "{\"n\":" & $(first + i) & "}", "wanted " & id & ", got " & $m)

proc resume() {.async.} =
  for kind in Kind:
    for proto in Proto:
      let ch = unique("resume")
      let tok = token(Subscribe, ch)
      let base = baseFor(proto)
      # A new subscriber starts at the end, but has an id from the first message on.
      let s = await subscribe(kind, proto, base, ch, tok)
      let open = await s.nextWithin(5000)
      check(open.event == "open" and open.id == "0-0", "no open message: " & $open)
      var ids = await publishAll(ch, 1, 5)
      await s.expectEvents(ids, 1)
      await s.close()
      for (last, first) in [(open.id, 1), (ids[1], 3), (ids[4], 6)]:
        # Event 6 comes live in the first round, and from the log in the others.
        let again = await subscribe(kind, proto, base, ch, tok, last)
        check((await again.nextWithin(5000)).event == "open", "no open message")
        await again.expectEvents(ids[first - 1 .. ^1], first)
        let more = await publishAll(ch, ids.len + 1, ids.len + 1)
        await again.expectEvents(more, ids.len + 1)
        ids.add more
        await again.close()
  say "ok: resume from any id, over SSE and WebSocket on h1, h2 and h3"

proc idempotency() {.async.} =
  let ch = unique("once")
  let api = newClient(h2)
  let s = await subscribe(sse, h2, hub, ch, token(Subscribe, ch))
  discard await s.nextWithin(5000)
  var ids: seq[string]
  for i in 0 ..< 3:
    let res = await api.publish(hub, ch, token(Publish, ch), "{\"data\":\"a\"}", "key-1")
    let j = parseJson(res.body)
    check(j["duplicate"].getBool == (i > 0), "duplicate flag")
    ids.add j["id"].getStr
  check(ids.deduplicate.len == 1, "one key, several ids")
  let last = await api.publish(hub, ch, token(Publish, ch), "{\"data\":\"b\"}", "key-2")
  check((await s.nextWithin(5000)).id == ids[0], "first event")
  check((await s.nextWithin(5000)).id == parseJson(last.body)["id"].getStr,
        "a repeated publish was delivered twice")
  await s.close()
  await api.close()
  say "ok: a repeated publish with the same Idempotency-Key is stored once"

proc reset() {.async.} =
  var r: Redis
  r.connect("redis", 6379, readFile("/certs/redis").strip)
  for kind in Kind:
    let ch = unique("reset")
    let tok = token(Subscribe, ch)
    let ids = await publishAll(ch, 1, 6)
    discard r.call("XTRIM", "relay:ch:" & ch, "MAXLEN", "3")
    # 4 to 6 are left. Who had 4 has missed nothing, who had 2 has.
    let fine = await subscribe(kind, h2, hub, ch, tok, ids[3])
    check((await fine.nextWithin(5000)).event == "open", "no open message")
    await fine.expectEvents(ids[4 .. 5], 5)
    await fine.close()
    let late = await subscribe(kind, h2, hub, ch, tok, ids[1])
    check((await late.nextWithin(5000)).event == "open", "no open message")
    let m = await late.nextWithin(5000)
    check(m.event == "reset" and m.id == ids[5], "no reset: " & $m)
    let more = await publishAll(ch, 7, 7)
    await late.expectEvents(more, 7)
    await late.close()
    # An id from the future: this is not the log it came from.
    let odd = await subscribe(kind, h2, hub, ch, tok, "99999999999999-0")
    discard await odd.nextWithin(5000)
    check((await odd.nextWithin(5000)).event == "reset", "no reset for an unknown id")
    await odd.close()
  r.close()
  say "ok: a client whose id was trimmed gets a reset, then live events"

proc burst() {.async.} =
  ## Far more than a backlog may hold, in the log all at once: no reader that keeps
  ## reading is evicted for it.
  const count = 350
  let ch = unique("burst")
  let api = newClient(h2)
  proc evictions(): Future[float] {.async.} =
    for r in replicas: result += await api.metric(r, "relay_evicted_total")
  let before = await evictions()
  var subs: seq[Subscription]
  for kind in Kind:
    for proto in Proto:
      let s = await subscribe(kind, proto, baseFor(proto), ch, token(Subscribe, ch))
      check((await s.nextWithin(5000)).event == "open", "no open message")
      subs.add s
  var r: Redis
  r.connect("redis", 6379, readFile("/certs/redis").strip)
  let ids = r.call("EVAL", """
    local ids = {}
    for i = 1, tonumber(ARGV[2]) do
      local data = '"' .. i .. string.rep('x', 15000) .. '"'
      ids[i] = redis.call('XADD', KEYS[1], '*', 'c', ARGV[1], 'e', '', 'd', data)
      redis.call('XADD', KEYS[2], ids[i], 'e', '', 'd', data)
    end
    return ids""", "2", "relay:log", "relay:ch:" & ch, ch, $count)
  r.close()
  proc take(s: Subscription) {.async.} =
    for i in 0 ..< count:
      let m = await s.nextWithin(20_000)
      check(not m.closed and m.id == ids.items[i].str and
            m.data.startsWith("\"" & $(i + 1) & "x"),
            "burst, " & $s.kind & "/" & $s.proto & ": event " & $(i + 1) & " is " &
            m.id & " " & m.error)
    await s.close()
  var takes: seq[Future[void]]
  for s in subs: takes.add s.take()
  for t in takes: await t
  expect "evictions by a burst", await(evictions()), before
  await api.close()
  say "ok: a burst of 5 MB reached all readers and evicted none"

proc expiry() {.async.} =
  for kind in Kind:
    let ch = unique("expiry")
    let s = await subscribe(kind, h2, hub, ch, token(Subscribe, ch, ttl = 3))
    discard await s.nextWithin(5000)
    let m = await s.nextWithin(6000)
    check(m.closed and m.clean and (kind == sse or m.code == 1008),
          "expired token: " & $m)
    await s.close()
  say "ok: a subscription ends when its token expires"

# --- presence -----------------------------------------------------------------

proc members(api: Navi, base, ch: string): Future[seq[string]] {.async.} =
  let res = await api.get(base & "/channels/" & ch & "/presence",
                          headers = bearer(token(Subscribe, ch)))
  check(res.status == 200, "presence: " & $res.status)
  var names: seq[string]
  for k, n in parseJson(res.body)["members"]:
    names.add k & (if n.getInt > 1: "*" & $n.getInt else: "")
  return names

proc converge(api: Navi, ch: string, bases: seq[string], want: seq[string],
              limit: float): Future[float] {.async.} =
  ## Seconds until all of `bases` report exactly `want`.
  let from0 = now()
  while true:
    var got: seq[string]
    var same = true
    for b in bases:
      got = await api.members(b, ch)
      if got.len != want.len or not want.allIt(it in got): same = false
    if same: return now() - from0
    check(now() - from0 < limit, "presence is " & $got & " after " & $limit &
          " s, not " & $want)
    await pause(100)

proc presence() {.async.} =
  let api = newClient(h2)
  for proto in Proto:
    for kind in Kind:
      let ch = unique("here")
      let a = await subscribe(kind, proto, replicas[0], ch, token(Subscribe, ch, "ann"))
      let b = await subscribe(kind, proto, replicas[1], ch, token(Subscribe, ch, "bob"))
      let b2 = await subscribe(kind, proto, replicas[0], ch, token(Subscribe, ch, "bob"))
      discard await api.converge(ch, replicas, @["ann", "bob*2"], 5)
      await b2.close()
      let t = await api.converge(ch, replicas, @["ann", "bob"], 5)
      await a.close()
      let u = await api.converge(ch, replicas, @["bob"], 5)
      await b.close()
      let v = await api.converge(ch, replicas, @[], 5)
      say "ok: presence over " & $kind & "/" & $proto & " converged in " &
        max([t, u, v]).formatFloat(ffDecimal, 2) & " s"
  # A replica that has had no subscribers for a while.
  var slowest = 0.0
  for _ in 0 ..< 5:
    await pause(2700)
    let ch = unique("first")
    let s = await subscribe(sse, h2, replicas[0], ch, token(Subscribe, ch, "ann"))
    slowest = max(slowest, await api.converge(ch, @[replicas[1]], @["ann"], 1))
    await s.close()
  say "ok: the first subscriber of a replica was present after " &
    slowest.formatFloat(ffDecimal, 2) & " s"
  await api.close()

proc crash*() {.async.} =
  ## run.sh kills relay-a once "crash.ready" is there.
  let ch = getEnv("CHANNEL")
  let ttl = float(envInt("RELAY_PRESENCE_TTL", 10))
  let api = newClient(h2)
  var held: seq[Subscription]
  var stay: seq[string]
  for kind in Kind:
    for proto in Proto:
      for r in 0 .. 1:
        let name = $kind & "-" & $proto & "-" & $r
        held.add await subscribe(kind, proto, replicas[r], ch, token(Subscribe, ch, name))
        if r == 1: stay.add name
  let first = await api.members(replicas[1], ch)
  discard first
  while (await api.members(replicas[1], ch)).len < 12: await pause(100)
  signal("crash.ready")
  while not signalled("crash.killed"): await pause(20)
  let t = await api.converge(ch, @[replicas[1]], stay, ttl + 0.5)
  say "ok: presence was right " & t.formatFloat(ffDecimal, 1) &
    " s after a crash (TTL " & $int(ttl) & " s)"

proc drain*() {.async.} =
  ## run.sh stops relay-a once "drain.ready" is there: how it sends away subscribers
  ## of many channels, and what it answers to those who come meanwhile.
  const count = 60
  let ch = unique("drain")
  let base = replicas[0]
  var ends: seq[float]
  proc stay(n: int) {.async.} =
    let own = ch & "-" & $n
    let s = await subscribe(Kind(n mod 2), Proto(n div 2 mod 3), base, own,
                            token(Subscribe, own), idleMs = 40_000)
    check((await s.nextWithin(5000)).event == "open", "no open message")
    let m = await s.next()
    check(m.closed and m.clean and m.code in [0, 1001], "not a clean end: " & $m)
    ends.add now()
    await s.close()
  # A browser comes back on the HTTP/2 connection it has, whatever the balancer says,
  # and an EventSource that is once refused never tries again.
  let api = newClient(h2)
  proc comeBack(what: string) {.async.} =
    let r = await api.get(base & "/channels/" & ch & "/sse",
                          headers = bearer(token(Subscribe, ch)))
    check(r.status == 200 and "event: open" in r.body, "subscribing " & what & ": " &
          $r.status & " " & r.body)
  expect "healthz", (await api.get(base & "/healthz")).status, 200
  var all: seq[Future[void]]
  for n in 0 ..< count: all.add stay(n)
  while (await api.metric(base, "relay_subscribers{transport=\"sse\"}")) +
        (await api.metric(base, "relay_subscribers{transport=\"ws\"}")) < count:
    await pause(100)
  await pause(1000)
  signal("drain.ready")
  while not signalled("drain.sent"): await pause(20)
  let from0 = now()
  await pause(500)
  all.add comeBack("before the balancer knows")
  await pause(3500)
  all.add comeBack("while others are sent away")
  for f in all: await f
  var most = 0
  for a in ends: most = max(most, ends.countIt(it >= a and it < a + 1))
  check(most <= count div 2, $most & " of " & $count & " were sent away within one second")
  say "ok: " & $count & " subscribers of as many channels were sent away from " &
    (min(ends) - from0).formatFloat(ffDecimal, 1) & " to " &
    (max(ends) - from0).formatFloat(ffDecimal, 1) & " s after SIGTERM, at most " & $most &
    " in a second; nobody was refused"
  await api.close()

# --- idle and slow connections ------------------------------------------------

proc idle*() {.async.} =
  let seconds = envInt("SECONDS", 90)
  let ch = unique("idle")
  var subs: seq[Subscription]
  for kind in Kind:
    for proto in Proto:
      # No keepalive of the client's own: the server's has to do. An SSE client gives
      # up after two of the relay's 15 s heartbeats have failed to come.
      let s = await subscribe(kind, proto, baseFor(proto), ch, token(Subscribe, ch),
                              idleMs = if kind == sse: 40_000 else: 10 * seconds * 1000)
      check((await s.nextWithin(5000)).event == "open", "no open message")
      subs.add s
  var reads = subs.mapIt(it.next())
  let from0 = now()
  while now() - from0 < float(seconds):
    await pause(500)
    for i, f in reads:
      check(not f.finished, $subs[i].kind & "/" & $subs[i].proto & " ended or got " &
            "something after " & $int(now() - from0) & " idle seconds")
  let ids = await publishAll(ch, 1, 1)
  for i, f in reads:
    check(await f.withTimeout(5.seconds), "nothing received after the idle time")
    check((await f).id == ids[0], "wrong event after the idle time")
    await subs[i].close()
  say "ok: SSE and WebSocket on h1, h2 and h3 stayed up for " & $seconds & " idle seconds"

proc functional*() {.async.} =
  await rights()
  await resume()
  await idempotency()
  await reset()
  await burst()
  await expiry()
  await presence()

proc total(api: Navi, name: string): Future[float] {.async.} =
  for r in replicas: result += await api.metric(r, name)

proc stalled*() {.async.} =
  ## Subscribers that stop reading, beside a swarm that does not. The phase
  ## `stalled` is from the moment they connect until all are evicted.
  let
    ch = getEnv("CHANNEL")
    count = envInt("STALLED", 50)
    rssCap = float(envInt("RSS_CAP_MB", 400))
    api = newClient(h2)
    before = await api.total("relay_evicted_total")
  signal($Phase.warmup)
  await pause(4000)
  signal($Phase.before)
  await pause(10_000)
  signal($Phase.stalled)
  var held: seq[Subscription]
  for i in 0 ..< count:
    # All on one replica: the other shows how fast the machine is at the time.
    held.add await subscribe(Kind(i mod 2), Proto(i div 2 mod 3), replicas[0], ch,
                             token(Subscribe, ch, "stalled-" & $i), idleMs = 600_000)
  let from0 = now()
  var evicted, rss = 0.0
  while evicted < float(count):
    await pause(250)
    evicted = await(api.total("relay_evicted_total")) - before
    for r in replicas:
      rss = max(rss, await(api.metric(r, "process_resident_memory_bytes")) / 1e6)
    check(now() - from0 < 120, $int(evicted) & " of " & $count & " evicted after 120 s")
  let took = now() - from0
  await pause(max(0, int((10 - took) * 1000)))
  signal($Phase.after)
  check(evicted == float(count), $int(evicted) & " evictions for " & $count &
        " stalled readers: others were evicted too")
  check(rss < rssCap, "RSS reached " & $int(rss) & " MB")
  say "ok: " & $count & " stalled readers evicted within " &
    took.formatFloat(ffDecimal, 1) & " s; largest RSS of a replica " & $int(rss) & " MB"
  await pause(10_000)
  signal("stop")

proc bothSlow(ch, member: string, ttl = 3600): seq[Socket] =
  ## An SSE and a WebSocket subscriber on the first replica, for the caller to read
  ## as slowly as it likes.
  let host = replicas[0].split("//")[1].split(':')
  let ctx = newContext(verifyMode = CVerifyPeer, caFile = caFile)
  for kind in Kind:
    let s = newSocket(buffered = false)
    s.setSockOpt(OptNoDelay, true, level = 6)
    s.getFd.setSockOptInt(int(SOL_SOCKET), int(SO_RCVBUF), 4096)
    s.connect(host[0], Port(parseInt(host[1])))
    ctx.wrapConnectedSocket(s, handshakeAsClient, host[0])
    s.send("GET /channels/" & ch & "/" & $kind & "?token=" &
      token(Subscribe, ch, member & "-" & $kind, ttl) & " HTTP/1.1\r\nHost: " &
      host[0] & "\r\n" &
      (if kind == sse: "\r\n" else: "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"))
    result.add s

proc sip(socks: seq[Socket]): int =
  ## One byte of each, and a second's wait.
  for s in socks:
    try: result += s.recv(1, timeout = 1000).len
    except CatchableError: discard
  os.sleep 1000

proc slowAtTheEnd() =
  ## The token of a slow client expires while the relay still has bytes for it.
  const ttl = 15
  let ch = unique("slow")
  let api = newClient(h2)
  proc read(name: string): float = waitFor api.metric(replicas[0], name)
  let evictedAt = read("relay_evicted_total")
  let from0 = now()
  let socks = bothSlow(ch, "expiring", ttl)
  while read("relay_subscribers{transport=\"sse\"}") +
        read("relay_subscribers{transport=\"ws\"}") < 2:
    os.sleep 50
  let pub = token(Publish, ch)
  for n in 0 ..< 45:                    # below the limit, above a socket's buffers
    let r = waitFor api.post(replicas[0] & "/channels/" & ch & "/events",
                             headers = bearer(pub),
                             body = "{\"data\":\"" & repeat('x', 16_000) & "\"}")
    check(r.status in [200, 201], "publishing: " & $r.status)
  while now() - from0 < ttl - 2: discard socks.sip()
  let owed = read("relay_backlog_bytes")
  check(owed > 0, "the readers are not behind")
  expect "evictions of readers whose token holds", read("relay_evicted_total"), evictedAt
  while read("relay_evicted_total") - evictedAt < 2:
    discard socks.sip()
    check(now() - from0 < ttl + 15, "slow readers are kept after their token expired")
  let took = now() - from0
  expect "bytes for subscribers that are gone", read("relay_backlog_bytes"), 0.0
  for s in socks:                       # only a closed connection answers with a reset
    var cut = false
    try:
      for i in 0 ..< 20:
        s.send("x")
        os.sleep 100
    except CatchableError: cut = true
    check(cut, "the connection of a slow reader is still open")
  say "ok: two slow readers, " & $int(owed) & " bytes behind, were cut " &
    $int(took - ttl) & " s after their tokens expired"

proc slow*() =
  ## A client that reads one byte a second, over SSE and over WebSocket, while the
  ## channel is busy.
  slowAtTheEnd()
  let
    ch = getEnv("CHANNEL")
    cap = envInt("RELAY_MAX_BACKLOG", 1024 * 1024)
  let socks = bothSlow(ch, "slow")
  let api = newClient(h2)
  proc read(name: string): float = waitFor api.metric(replicas[0], name)
  proc subscribers(): float =
    read("relay_subscribers{transport=\"sse\"}") + read("relay_subscribers{transport=\"ws\"}")
  for s in socks: check(s.recv(1, timeout = 20_000).len == 1, "no answer")
  let rssAt = read("process_resident_memory_bytes")
  let from0 = now()
  var rss, peak = 0.0
  var got = 0
  # Not `relay_evicted_total`: a replica that was held up for a moment sends them the log
  # instead, a page at a time, and there vortex's writeTimeout (30 s) ends them.
  while subscribers() > 0:
    got += socks.sip()
    rss = max(rss, read("process_resident_memory_bytes") - rssAt)
    peak = max(peak, read("relay_backlog_peak_bytes"))
    check(now() - from0 < 180, "slow readers were not cut off")
  check(peak <= float(cap), "backlog reached " & $int(peak))
  check(rss < 32e6, "RSS grew by " & $int(rss / 1e6) & " MB")
  say "ok: two readers of 1 byte/s cut off after " & $int(now() - from0) &
    " s and " & $got & " bytes; largest backlog of any subscriber " & $int(peak) &
    " bytes (limit " & $cap & "), RSS grew by " & $int(rss / 1e6) & " MB"
