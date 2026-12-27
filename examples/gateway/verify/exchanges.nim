## Single exchanges: what arrives at the origin and what comes back, headers the
## gateway must not trust, its own answers, server-sent events and WebSockets.

import std/[algorithm, os]
from std/times import epochTime
import navi/chronos
from navi/proto/ws import WsMessage, WsMessageKind
import ./client

type Pairs = seq[(string, string)]

proc pairsOf(n: JsonNode): Pairs =
  for x in n: result.add (x[0].getStr.toLowerAscii, x[1].getStr)

proc without(all: Pairs, names: openArray[string]): Pairs =
  for x in all:
    if x[0] notin names: result.add x

proc pick(all: Pairs, name: string): seq[string] =
  for x in all:
    if x[0] == name: result.add x[1]

proc missingIn(all, other: Pairs): Pairs =
  var rest = other
  for x in all:
    let i = rest.find(x)
    if i < 0: result.add (x[0], x[1][0 ..< min(80, x[1].len)])
    else: rest.delete(i)

const added = ["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "via"]
  ## What the gateway adds to a request. Of the rest, `host` and `content-length` are
  ## about the hop, and navi names itself in a request without a `user-agent`.

proc roundtrip*(p: Proto, host: string): Future[string] {.async.} =
  let api = newClient(p)
  await api.ready(p, host)
  var exchanges = 0

  # Methods, headers and request trailers, as the origin saw them.
  let sent: Pairs = @[("user-agent", "check"), ("accept", "a/b, c/d;q=0.5"),
    ("x-twice", "one"), ("x-twice", "two"), ("x-empty", ""), ("x-long", "v".repeat(8000)),
    ("x-punctuation", "!#$%&'*+-.^_`|~ \"quoted\" (c); =,"), ("cookie", "a=1; b=2"),
    ("authorization", "Bearer abc"), ("content-type", "text/plain"),
    ("accept-encoding", "gzip"), ("if-none-match", "\"x\""), ("range", "bytes=0-1")]
  for verb in [GET, POST, PUT, PATCH, DELETE, OPTIONS]:
    for size in (if verb in {POST, PUT, PATCH}: @[0, 1, 70_000, 3_000_000] else: @[0]):
      for chunked in (if size == 0: @[false] else: @[false, true]):
        let body = pattern(0, min(size, chunkSize)).repeat(size div chunkSize + 1)[0 ..< size]
        let target = "/reflect/a%20b//c;d=1/@:!$&'()*+,?q=%2F&q=&r=a+b"
        let trailers = if chunked: @[("x-sum", "123"), ("x-more", "a, b")] else: @[]
        let r = await api.send(p, verb, host, target, sent, body, chunked, trailers)
        expect r.status == 200, $verb & " was answered " & $r.status & " " & r.body
        let seen = parseJson(r.body)
        var digest = newDigest()
        digest.update body
        expect seen["method"].getStr == $verb, $verb & " arrived as " & $seen["method"]
        expect seen["target"].getStr == target, "the target arrived as " & $seen["target"]
        expect seen["size"].getInt == size, $verb & " with " & $size & " arrived as " & $seen["size"]
        expect seen["sha256"].getStr == digest.finish, "the body changed"
        let got = seen["headers"].pairsOf.without(added).without(
          ["host", "content-length", "transfer-encoding", "trailer"])
        expect got.sorted == sent.sorted, "headers sent but not received: " &
          $sent.missingIn(got) & ", received but not sent: " & $got.missingIn(sent)
        expect seen["trailers"].pairsOf == trailers, "trailers arrived as " & $seen["trailers"]
        inc exchanges

  # Statuses and response headers.
  for code in [200, 201, 202, 203, 204, 206, 301, 302, 303, 304, 307, 308, 400, 401, 403,
               404, 409, 410, 412, 416, 418, 422, 429, 451, 500, 501, 503]:
    for verb in [GET, HEAD]:
      let r = await api.send(p, verb, host, "/status?code=" & $code)
      expect r.status == code, $code & " arrived as " & $r.status
      let bodiless = verb == HEAD or code in [204, 304]
      expect r.body == (if bodiless: "" else: "status " & $code),
        $verb & " " & $code & " has the body '" & r.body & "'"
      var h: Pairs
      for n, v in r.headers.pairs: h.add (n.toLowerAscii, v)
      for (name, want) in {"x-origin": @["yes"], "server": @["demo"],
          "date": @["Thu, 01 Jan 1970 00:00:00 GMT"], "set-cookie": @["a=1", "b=2; Path=/"],
          "content-length": (if code in [204, 304]: @[] else: @[$("status " & $code).len]),
          "location": (if code in 300 .. 399: @["/elsewhere"] else: @[])}:
        expect h.pick(name) == want, $verb & " " & $code & ": " & name & " is " & $h.pick(name)
      expect h.pick("via").len == 1, "Via is " & $h.pick("via")
      let known = ["x-origin", "x-private", "server", "date", "set-cookie", "content-length", "location",
                   "via", "alt-svc", "content-type"]
      expect h.without(known).len == 0, "unexpected headers: " & $h.without(known)
      inc exchanges

  # Bodies and trailers both ways at once.
  for size in [1, chunkSize, 5_000_000]:
    let r = await api.send(p, POST, host, "/mirror?status=203", @[("x-echo-a", "1"), ("x-echo-a", "2")],
      pattern(0, min(size, chunkSize)).repeat(size div chunkSize + 1)[0 ..< size],
      trailers = @[("x-sum", "9")])
    expect r.status == 203 and r.body.len == size, "the mirror sent " & $r.status & ", " & $r.body.len
    expect r.headers.getAll("x-echo-a") == @["1", "2"], "x-echo-a: " & $r.headers.getAll("x-echo-a")
    expect r.trailers.get("x-sum") == "9" and r.trailers.get("x-end") == "1",
      "response trailers: " & $r.trailers
    inc exchanges
  await api.close()
  result = $exchanges & " exchanges unchanged"

proc forged*(p: Proto, host: string): Future[string] {.async.} =
  let lies: Pairs = @[("x-forwarded-for", "6.6.6.6"), ("X-Forwarded-For", "7.7.7.7, 8.8.8.8"),
    ("x-forwarded-host", "evil"), ("x-forwarded-proto", "http"), ("x-forwarded-port", "1"),
    ("x-forwarded-user", "root"), ("forwarded", "for=6.6.6.6;proto=http"), ("x-real-ip", "6.6.6.6"),
    ("x_forwarded_for", "6.6.6.6"), ("x_real_ip", "6.6.6.6"), ("x-client-cert-subject", "CN=admin"),
    ("x-client-cert-fingerprint", "00"), ("x_client_cert_subject", "CN=admin"),
    ("proxy-authorization", "Basic x"), ("via", "1.0 elsewhere")]
  let api = newClient(p)
  await api.ready(p, host)
  let seen = parseJson((await api.send(p, GET, host, "/reflect", lies)).body)
  let h = seen["headers"].pairsOf
  let ip = h.pick("x-forwarded-for")
  expect ip.len == 1 and '6' & ".6" notin ip[0] and "8.8" notin ip[0], "X-Forwarded-For: " & $ip
  expect h.pick("forwarded").len == 1 and ("for=" in h.pick("forwarded")[0]) and
    ip[0] in h.pick("forwarded")[0], "Forwarded: " & $h.pick("forwarded")
  expect h.pick("x-forwarded-proto") == @["https"], "X-Forwarded-Proto"
  expect host in h.pick("x-forwarded-host")[0], "X-Forwarded-Host"
  for name in ["x-forwarded-port", "x-forwarded-user", "x-real-ip", "x_real_ip", "x_forwarded_for",
               "x-client-cert-subject", "x-client-cert-fingerprint", "x_client_cert_subject",
               "proxy-authorization"]:
    expect h.pick(name).len == 0, name & " got through: " & $h.pick(name)
  for (_, v) in h:
    expect "6.6.6.6" notin v and "7.7.7.7" notin v and "evil" != v, "forged value got through: " & v
  expect h.pick("via") == @["1.0 elsewhere, " & (if p == h1: "1.1" elif p == h2: "2" else: "3") &
                            " gateway"], "Via: " & $h.pick("via")
  # The same field as a trailer.
  let t = parseJson((await api.send(p, POST, host, "/reflect", body = "x", trailers = @[
    ("x-forwarded-for", "6.6.6.6"), ("x_forwarded_for", "6.6.6.6"), ("x_real_ip", "6.6.6.6"),
    ("x-ok", "1")])).body)
  expect t["trailers"].pairsOf == @[("x-ok", "1")], "trailers: " & $t["trailers"]
  # Who the client is, when it has a certificate.
  let known = newClient(p, cert = "client")
  await known.ready(p, host)
  let who = parseJson((await known.send(p, GET, host, "/reflect", lies)).body)["headers"].pairsOf
  expect who.pick("x-client-cert-subject") == @["CN=client"] and
    who.pick("x-client-cert-fingerprint").len == 1 and
    who.pick("x-client-cert-fingerprint")[0].len == 64,
    "identity: " & $who.pick("x-client-cert-subject") & $who.pick("x-client-cert-fingerprint")
  # A request that has been here before.
  let looped = await api.send(p, GET, host, "/reflect", @[("via", "1.1 x, 2 gateway")])
  expect looped.status == 508, "a loop was answered " & $looped.status
  await api.close()
  await known.close()
  result = $lies.len & " forged fields, none at the origin"

proc answers*(p: Proto): Future[string] {.async.} =
  ## What the gateway answers itself.
  let api = newClient(p)
  for host in ["a.test", "small.test", "dead.test"]: await api.ready(p, host)
  proc status(host, path: string, verb = GET, size = 0, chunked = false): Future[int] {.async.} =
    return (await api.send(p, verb, host, path, body = 'x'.repeat(size), chunked = chunked)).status
  expect (await status("small.test", "/upload", POST, 200_000)) == 413, "too long is not a 413"
  expect (await status("small.test", "/upload", POST, 200_000, true)) == 413, "too long, chunked, is not a 413"
  expect (await status("small.test", "/upload", POST, 100_000, true)) == 200, "a small one is refused"
  expect (await status("a.test", "/a/../b")) == 400, "dot segments are not a 400"
  expect (await status("a.test", "/a/%2E%2e/b")) == 400, "encoded dot segments are not a 400"
  for path in ["/a/..%2fb", "/a/..;x/b"]:
    expect (await status("a.test", path)) == 400, path & " is not a 400"
  for path in ["/guarded/upload", "/%67uarded/upload", "//guarded/upload", "/guarded%2fupload"]:
    expect (await status("a.test", path, POST, 100)) == 413, path & " got around the route"
  # The first failures take the dead origin out; then there is none to ask.
  var codes: seq[int]
  for i in 0 ..< 6: codes.add await status("dead.test", "/")
  expect 503 in codes and codes[^1] == 503, "a dead origin was answered " & $codes
  let start = epochTime()
  expect (await status("a.test", "/silent")) == 504, "a silent origin is not a 504"
  let took = epochTime() - start
  expect took > 9.9 and took < 12, "the 504 took " & $took & " s"
  # Three silent answers in a row take the origin out: let the ejection pass.
  await sleepAsync(2500.milliseconds)
  await api.close()
  result = "504 after " & formatFloat(took, ffDecimal, 1) & " s, 413, 400, 503"

type Repeat = tuple[verb: HttpVerb, size: int, chunked, key, repeated: bool]
const repeats: array[10, Repeat] = [
  (GET, 0, false, false, true), (DELETE, 0, false, false, true),
  (PUT, 1000, false, false, true), (PUT, 1000, true, false, true),
  (PUT, 65536, true, false, true), (PUT, 3_000_000, true, false, false),
  (POST, 1000, false, false, false), (POST, 1000, true, false, false),
  (POST, 1000, true, true, false), (PATCH, 0, false, false, false)]

proc retries*(p: Proto): Future[string] {.async.} =
  ## An origin breaks off without an answer. What may be sent again reaches the other one
  ## whole; the rest is a 502, and no origin sees it twice.
  let api = newClient(p)
  await api.ready(p, "both.test")
  var again, once = 0
  for c in repeats:
    let (verb, size, chunked, key, repeated) = c
    let what = $verb & " of " & $size & (if chunked: ", chunked" else: "")
    let body = pattern(0, chunkSize).repeat(size div chunkSize + 1)[0 ..< size]
    var digest = newDigest()
    digest.update body
    let sum = digest.finish
    for failing in ["a", "b"]:
      var met = false
      for attempt in 1 .. 20:
        await bothAvailable()
        let id = freshId("flaky")
        var headers = @[("x-id", id)]
        if key: headers.add ("idempotency-key", id)
        let r = await api.send(p, verb, "both.test", "/flaky?fail=" & failing, headers, body, chunked)
        let runs = events(id)
        if runs.len == 0 or runs[0]["origin"].getStr != failing and runs.len == 1:
          expect r.status == 200, what & " without a failure was answered " & $r.status
          continue                           # it went to the other one at once
        met = true
        if repeated:
          expect r.status == 200 and r.body.splitWhitespace[1 .. 2] == @[$size, sum],
            what & " was answered " & $r.status & " " & r.body
          expect runs.len == 2 and runs[0]["origin"] != runs[1]["origin"], what & " ran " & $runs
          inc again
        else:
          expect r.status == 502, what & " was answered " & $r.status
          expect runs.len == 1, what & " ran " & $runs.len & " times"
          inc once
        break
      expect met, what & " never met origin " & failing
  await api.close()
  result = $again & " repeated whole, " & $once & " not repeated"

const sizes = [("15 KB", 15_000, 0, 200), ("16.2 KB", 16_200, 0, 431),
               ("80 fields", 1, 80, 200), ("95 fields", 1, 95, 431)]

proc headerSizes*(p: Proto): Future[string] {.async.} =
  ## A header that an origin would not take is refused here. An origin may answer it by
  ## closing the connection, which the gateway would take for a failing origin.
  let api = newClient(p)
  for host in ["a.test", "b.test"]: await api.ready(p, host)
  proc errors(): Future[float] {.async.} =
    let m = await metrics()
    return m["gateway_origin_errors_total{origin=\"a\"}"] + m["gateway_origin_errors_total{origin=\"b\"}"]
  await bothAvailable()
  let before = await errors()
  for host in ["a.test", "b.test"]:
    for (what, size, count, want) in sizes:
      var headers: Pairs = @[("x-big", "v".repeat(size))]
      for i in 0 ..< count: headers.add ("x-" & $i, "v")
      for _ in 1 .. 4:
        let r = await api.send(p, GET, host, "/reflect", headers)
        expect r.status == want, what & " to " & host & " was answered " & $r.status
    var trailers: Pairs
    for i in 0 ..< 60: trailers.add ("x-" & $i, "v".repeat(240))
    for (count, want) in {40: 200, 60: 413}:
      let r = await api.send(p, POST, host, "/reflect", body = "x", trailers = trailers[0 ..< count])
      expect r.status == want, $count & " trailers to " & host & " were answered " & $r.status
  expect (await errors()) == before, "an origin was blamed"
  await api.close()
  result = "431 where the origin would close the connection"

proc cookies*(p: Proto): Future[string] {.async.} =
  ## Origins set cookies for one user, on every kind of request, while others ask too. A
  ## request has the cookies its own client sent, and no others.
  let secret = freshId("secret")
  await bothAvailable()
  var set = 0
  var stop, breaking = false
  proc alice() {.async.} =
    let api = newClient(p)
    for host in ["a.test", "b.test"]: await api.ready(p, host)
    for round in 1 .. 6:
      for host in ["a.test", "b.test"]:
        for path in ["/status?code=200", "/status?code=404", "/download?bytes=100000", "/events?n=2&ms=10"]:
          let r = await api.send(p, GET, host, path & "&cookie=" & secret)
          for v in r.headers.getAll("set-cookie"): set += ord(secret in v)
        try: await (await api.websocket(url(host, "/socket?refuse=1&cookie=" & secret))).close()
        except CatchableError: discard
    await api.close()
  proc repeated() {.async.} =
    ## The same with requests that one origin breaks off and the other then answers.
    let api = newClient(p)
    await api.ready(p, "both.test")
    for round in 1 .. 6:
      await bothAvailable()
      let failing = if round mod 2 == 0: "a" else: "b"
      let r = await api.send(p, PUT, "both.test", "/flaky?fail=" & failing & "&cookie=" & secret,
                             @[("cookie", "alice=1")], "x")
      for v in r.headers.getAll("set-cookie"): set += ord(secret in v)
    await api.close()
  proc bob(own: string): Future[int] {.async.} =
    while not stop:
      # A new connection each time, so that every loop has a turn.
      let api = newClient(p)
      for host in ["a.test", "b.test", "both.test"]:
        await api.ready(p, host)
        let r = await api.send(p, GET, host, "/reflect", if own.len > 0: @[("cookie", own)] else: @[])
        if breaking and r.status in [502, 503]: continue
        let got = parseJson(r.body)["headers"].pairsOf.pick("cookie")
        expect got == (if own.len > 0: @[own] else: @[]), "the cookies '" & own & "' arrived as " & $got
        inc result
      await api.close()
  let others = [bob(""), bob("bob=1"), bob("")]
  let work = [alice(), alice()]
  await allFutures(work)
  for f in work: await f
  breaking = true
  await repeated()
  stop = true
  await allFutures(others)
  var asked = 0
  for f in others: asked += await f
  expect set >= 2 * 6 * 8 + 6, "only " & $set & " answers set a cookie"
  # Nobody ever sent it, so no request may have it: also not a health check or a
  # handshake.
  for path in walkFiles(logs() / "origin-*.jsonl"):
    for line in lines(path):
      if secret in line:
        expect secret notin parseJson(line)["cookie"].getStr, "a request got a cookie: " & line
  result = $set & " answers set a cookie, and none of " & $asked & " requests beside them had it"

proc neighbours*(): Future[string] {.async.} =
  ## One client keeps many requests open at an origin, and breaks them off, again and
  ## again. The requests of others go on, and the origin stays in rotation.
  var stop = false
  var answered = 0
  var slowest = 0.0
  var problems: seq[string]
  proc other(p: Proto) {.async.} =
    let api = newClient(p, readMs = 8000)
    try:
      await api.ready(p, "a.test")
      while not stop:
        for chunked in [false, true]:
          let start = epochTime()
          let r = await api.send(p, POST, "a.test", "/effect?ms=20", body = "x", chunked = chunked)
          slowest = max(slowest, epochTime() - start)
          if r.status != 200: problems.add $p & " was answered " & $r.status
          inc answered
    except CatchableError as e: problems.add $p & ": " & e.msg
    await api.close()
  var others: seq[Future[void]]
  for i in 0 ..< 12: others.add other(Proto(i mod 3))
  proc hasty() {.async.} =
    ## Few at a time and soon broken off, on new connections, for the gateway puts a limit
    ## to that too. All of them together are more than an origin takes on one connection.
    for connection in 1 .. 6:
      let api = newClient(h2)
      for round in 1 .. 10:
        var open: seq[Future[StreamResponse]]
        for _ in 0 ..< 40: open.add api.stream(GET, url("a.test", "/silent?head=1"))
        for f in open: await (await f).close()
      await api.close()
  const clients = 12
  const each = 100
  var held = 0
  proc crowd() {.async.} =
    let api = newClient(h2)
    for round in 1 .. 4:
      var open: seq[Future[StreamResponse]]
      for _ in 0 ..< each: open.add api.stream(GET, url("a.test", "/silent?head=1"))
      for f in open:
        let sr = await f
        if sr.status == 200: inc held
      await sleepAsync(1500.milliseconds)        # long enough for two health checks
      for f in open: await f.value.close()
    await api.close()
  # And uploads that the origin does not read for as long.
  proc stuck() {.async.} =
    let api = newClient(h1)
    let sr = await api.stream(POST, url("a.test", "/upload?at=1&stall=6"),
                              body = patternBody(8 * 1024 * 1024))
    discard await sr.collect()
    await api.close()
  var crowds: seq[Future[void]]
  for _ in 0 ..< clients: crowds.add crowd()
  for _ in 0 ..< 8: crowds.add stuck()
  for _ in 0 ..< 4: crowds.add hasty()
  await allFutures(crowds)
  stop = true
  await allFutures(others)
  for f in crowds: await f
  expect problems.len == 0, $problems.len & " problems, such as " & problems[0]
  expect held == clients * each * 4, "only " & $held & " requests were held open"
  expect slowest < 3, "a request took " & $slowest & " s"
  expect await available("a"), "the origin is out"
  result = $answered & " requests beside " & $(clients * each) & " held open and " & $held &
    " broken off, slowest " & formatFloat(slowest * 1000, ffDecimal, 0) & " ms"

proc sse*(p: Proto, host: string): Future[string] {.async.} =
  let api = newClient(p)
  await api.ready(p, host)
  let sr = await api.stream(GET, url(host, "/events?n=5&ms=300"))
  sr.checkProto p
  expect sr.headers.get("content-type").startsWith("text/event-stream"), "not an event stream"
  var text = ""
  var arrivals: seq[float]
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0: break
    for _ in 0 ..< chunk.count("data: event"): arrivals.add epochTime()
    text.add chunk
  expect arrivals.len == 5, "got " & $arrivals.len & " events"
  for i in 1 .. 4:
    expect arrivals[i] - arrivals[i-1] > 0.15, "events were held back: " & $arrivals
    expect "id: " & $i in text, "an id is missing"
  await api.close()
  result = "5 events, each as it was sent"

proc receiveClose(ws: WebSocket): Future[(int, string)] {.async.} =
  while true:
    let m = await ws.receive()
    if m.kind == wmClose: return (int(m.closeCode), m.data)

proc sockets*(p: Proto, host: string): Future[string] {.async.} =
  let api = newClient(p)
  await api.ready(p, host)
  # One protocol only, or navi would upgrade an HTTP/1.1 connection.
  api.config.http = case p
    of h1: {H1}
    of h2: {H2}
    of h3: {H3}
  proc open(id: string, more: seq[(string, string)] = @[]): Future[WebSocket] =
    api.websocket(url(host, "/socket"), initHeaders(@[("x-id", id)] & more))

  # Messages, small and large, text and binary.
  var id = freshId("ws")
  var ws = await open(id, @[("sec-websocket-protocol", "soap, chat"), ("x-forwarded-for", "6.6.6.6")])
  let opened = await waitFor(id, "open")
  expect opened["protocol"].getStr == "chat", "the origin selected " & $opened["protocol"]
  expect "6.6" notin opened["for"].getStr, "the forged address got through"
  expect ws.protocol == "chat", "the client was told '" & ws.protocol & "'"
  for data in ["hello", "", "h\xc3\xa9", 'x'.repeat(3_000_000)]:
    await ws.send(data)
    let m = await ws.receive()
    expect m.kind == wmText and m.data == data, "text of " & $data.len & " came back differently"
  let bytes = pattern(0, chunkSize)
  await ws.send(bytes, binary = true)
  let m = await ws.receive()
  expect m.kind == wmBinary and m.data == bytes, "binary came back differently"

  # Close codes, from the client, from the origin, and without a close.
  await ws.close(4001, "client says bye")
  var closed = await waitFor(id, "closed")
  expect closed["code"].getInt == 4001 and closed["reason"].getStr == "client says bye",
    "the origin got " & $closed
  for (code, reason) in [(1000, ""), (1001, "away"), (1011, "broken"), (1012, "restart"), (4321, "mine")]:
    id = freshId("ws")
    ws = await open(id)
    await ws.close(uint16(code), reason)
    closed = await waitFor(id, "closed")
    expect closed["code"].getInt == code and closed["reason"].getStr == reason,
      "the origin got " & $closed & " for " & $code
    ws = await open(freshId("ws"))
    await ws.send("close " & $code & " " & reason)
    let got = await ws.receiveClose()
    expect got == (code, reason), "the client got " & $got & " for " & $code
  ws = await open(freshId("ws"))
  await ws.send("close 1005")
  let bare = await ws.receiveClose()
  expect bare == (1005, ""), "a close without a code arrived as " & $bare
  id = freshId("ws")
  ws = await open(id)
  await ws.abort()
  closed = await waitFor(id, "closed", 3)
  expect closed["code"].getInt == 1006, "a client that broke off arrived as " & $closed

  # A refusal is the origin's answer. As failures, this many would take it out.
  for _ in 1 .. 4:
    try:
      ws = await api.websocket(url(host, "/socket?refuse=1"))
      fail("a refused WebSocket was accepted")
    except WsHandshakeError as e:
      expect e.status == 403 and e.headers.get("x-why") == "refused", "refused with: " & e.msg

  # A client that does not read stops the origin, not the gateway's memory.
  id = freshId("ws")
  ws = await open(id)
  let before = await resident()
  await ws.send("many 800 65536")
  await sleepAsync(3.seconds)
  let grown = (await resident()) - before
  expect not events(id).has("many-sent"), "the origin was not held back"
  let sent = parseInt((await api.send(p, GET, host, "/counter?id=" & id)).body)
  expect sent < 24 * 1024 * 1024, "the origin had sent " & mib(sent)
  expect grown < 32 * 1024 * 1024, "the gateway grew by " & mib(grown)
  for i in 0 ..< 800:
    let m = await ws.receive()
    expect m.data == pattern(i * chunkSize, chunkSize), "message " & $i & " is wrong"
  await ws.close()
  await api.close()
  result = "echo, subprotocol, close codes both ways, refusal, backpressure (+" & mib(grown) & ")"
