## Checks that need load or a change under it: the shared rate limit, certificate
## rotation, failover and shutdown.

import std/[base64, os, osproc]
from std/times import epochTime
import navi/chronos
from navi/proto/ws import WsMessage, WsMessageKind
import pkg/nimcrypto/sha2
import ./client

# --- the rate limit -------------------------------------------------------------

proc rateLimit*(rate, seconds: int): Future[string] {.async.} =
  ## 30 clients, so that the kernel spreads their connections over all loops.
  var allowed, refused: int
  # Two seconds to connect and to use up the burst.
  let start = epochTime() + 2
  let until = start + seconds.float
  proc hammer(p: Proto) {.async.} =
    let api = newClient(p)
    await api.ready(p, "limited.test")
    while epochTime() < until:
      let r = await api.send(p, GET, "limited.test", "/healthz")
      if epochTime() < start: discard
      elif r.status == 200: inc allowed
      elif r.status == 429: inc refused
      else: fail("answered " & $r.status)
    await api.close()
  var all: seq[Future[void]]
  for i in 0 ..< 30: all.add hammer(Proto(i mod 3))
  await allFutures(all)
  for f in all: await f
  let got = allowed / seconds
  expect abs(got - rate.float) <= rate / 10, $rate & "/s allowed " & $got & "/s"
  expect refused > allowed, "too little load: " & $refused & " refused"
  result = $rate & "/s configured, " & formatFloat(got, ffDecimal, 1) & "/s allowed (" &
    $(allowed + refused) & " requests)"

# --- certificates ----------------------------------------------------------------

proc sh(command: string) =
  let (output, code) = execCmdEx(command)
  expect code == 0, command & "\n" & output

proc ca(): string = getEnv("CA", "/ca")
const newKey = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"

proc rename(old, new: cstring): cint {.importc, header: "<stdio.h>".}

proc publish(name: string) =
  ## A rename replaces a file at once; a reader never finds half of one.
  let draft = certs() / ("new-" & name)
  copyFile("/tmp" / name, draft)
  setFilePermissions(draft, {fpUserRead, fpUserWrite, fpGroupRead, fpOthersRead})
  expect rename(cstring(draft), cstring(certs() / name)) == 0, "cannot replace " & name

proc mintLeaf(name, cn, san, issuer: string, serial: int) =
  sh "cd /tmp && openssl req " & newKey & " -keyout " & name & ".key -out " & name &
    ".csr -subj /CN=" & cn
  writeFile("/tmp" / name & ".ext", "subjectAltName=" & san & 
    "\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
  sh "cd /tmp && openssl x509 -req -in " & name & ".csr -CA " & issuer & ".pem -CAkey " &
    issuer & ".key -set_serial " & $serial & " -days 30 -extfile " & name & ".ext -out " &
    name & ".pem"

proc fingerprint(pem: string): string =
  var der = ""
  for line in pem.splitLines:
    if not line.startsWith("-----"): der.add line
  ($sha256.digest(base64.decode(der))).toLowerAscii

type Seen = ref object
  leaf: string

proc presented(p: Proto, host, cert: string): Future[tuple[leaf, identity: string]] {.async.} =
  ## The certificate a new handshake gets, and who the gateway takes us for.
  let seen = Seen()
  let api = newClient(p, cert, verify = proc(leafDer: string): bool {.gcsafe.} =
    seen.leaf = ($sha256.digest(leafDer)).toLowerAscii
    true)
  try:
    await api.ready(p, host)
    seen.leaf = if p == h3: "" else: seen.leaf
    let r = await api.send(p, GET, host, "/reflect")
    expect r.status == 200, host & " answered " & $r.status
    result.leaf = seen.leaf
    for h in parseJson(r.body)["headers"]:
      if h[0].getStr.toLowerAscii == "x-client-cert-fingerprint": result.identity = h[1].getStr
  finally: await api.close()

proc rotation*(rounds: int): Future[string] {.async.} =
  var stop = false
  var requests, handshakes: int
  var failures: seq[string]
  proc loaded(p: Proto, reconnect: bool, host: string) {.async.} =
    var api = newClient(p)
    try:
      await api.ready(p, host)
      while not stop:
        if reconnect:
          await api.close()
          api = newClient(p)
          await api.ready(p, host)
          inc handshakes
        let r = await api.send(p, POST, host, "/effect?ms=2", body = "x")
        if r.status != 200: failures.add $p & " " & $r.status
        inc requests
        await sleepAsync(2.milliseconds)
    except CatchableError as e: failures.add $p & ": " & e.msg
    await api.close()
  var load: seq[Future[void]]
  for p in Proto:
    for reconnect in [false, true]:
      for host in ["a.test", "api.test"]: load.add loaded(p, reconnect, host)

  var slowest = 0.0
  for round in 1 .. rounds:
    let serial = 1000 + round
    # A new certificate for each name, and a new CA for clients beside the lasting one.
    sh "cd /tmp && openssl req -x509 " & newKey & " -keyout rolling.key -out rolling.pem " &
      "-days 30 -set_serial " & $serial & " -subj /CN=rolling-" & $round &
      " -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign"
    mintLeaf("rolled", "rolled-" & $round, "DNS:rolled", "rolling", serial)
    mintLeaf("gateway", "gateway", readFile(ca() / "gateway.san"), ca() / "ca", serial)
    mintLeaf("api", "api", "DNS:api.test", ca() / "ca", serial)
    copyFile("/tmp/rolled.pem", certs() / "rolled-" & $round & ".pem")
    copyFile("/tmp/rolled.key", certs() / "rolled-" & $round & ".key")
    writeFile("/tmp/client-ca.pem", readFile(ca() / "client-ca.pem") & readFile("/tmp/rolling.pem"))
    for name in ["gateway.key", "gateway.pem", "api.key", "api.pem", "client-ca.pem"]: publish(name)
    let published = epochTime()
    let want = [fingerprint(readFile("/tmp/gateway.pem")), fingerprint(readFile("/tmp/api.pem"))]
    let me = fingerprint(readFile("/tmp/rolled.pem"))
    for p in Proto:
      for i, host in ["a.test", "api.test"]:
        while true:
          var got: tuple[leaf, identity: string]
          var why = ""
          try: got = await presented(p, host, "rolled-" & $round)
          except CatchableError as e: why = e.msg        # the new CA is not in use yet
          if got.leaf == want[i] and got.identity == me: break
          expect epochTime() - published < 10, "round " & $round & ": " & $p & " to " & host &
            " presents " & got.leaf & " and takes us for '" & got.identity & "' " & why
          await sleepAsync(30.milliseconds)
    slowest = max(slowest, epochTime() - published)
    # The CA of the round before is out, so its client is a stranger again.
    if round > 1:
      for p in Proto:
        var accepted = false
        try: accepted = (await presented(p, "a.test", "rolled-" & $(round - 1))).identity.len > 0
        except CatchableError: discard
        expect not accepted, $p & " still accepts a client of the CA before"
    expect failures.len == 0, "round " & $round & ": " & $failures
  stop = true
  await allFutures(load)
  expect failures.len == 0, $failures
  expect requests > 50 * rounds and handshakes > 5 * rounds,
    "too little load: " & $requests & " requests, " & $handshakes & " new connections"
  result = $rounds & " rotations, " & $requests & " requests and " & $handshakes &
    " new connections without a failure; new serials on h1, h2 and h3 within " &
    formatFloat(slowest, ffDecimal, 1) & " s"

# --- failover --------------------------------------------------------------------

proc failover*(stopFile: string): Future[string] {.async.} =
  ## Load on both origins until `stopFile` appears, while the caller kills one and
  ## starts it again.
  var gets, posts, refused: int
  var problems, ids, succeeded: seq[string]
  proc reader(p: Proto, verb: HttpVerb, chunked = false) {.async.} =
    let api = newClient(p)
    await api.ready(p, "both.test")
    while not fileExists(stopFile):
      try:
        let r = await api.send(p, verb, "both.test", "/effect?ms=5",
                               body = if verb == PUT: "x".repeat(1000) else: "",
                               chunked = chunked)
        if r.status != 200: problems.add $verb & " over " & $p & " was answered " & $r.status
        elif not r.body.endsWith(if verb == PUT: " 1000" else: " 0"):
          problems.add $verb & " over " & $p & " reached the origin as " & r.body
      except CatchableError as e: problems.add $verb & " over " & $p & ": " & e.msg
      inc gets
    await api.close()
  proc writer(p: Proto, chunked, keyed: bool) {.async.} =
    let api = newClient(p)
    await api.ready(p, "both.test")
    while not fileExists(stopFile):
      let id = freshId("post")
      ids.add id
      var headers = @[("x-id", id)]
      if keyed: headers.add ("idempotency-key", id)      # must not make navi repeat it
      try:
        let r = await api.send(p, POST, "both.test", "/effect?ms=5", headers, "x", chunked)
        if r.status == 200: succeeded.add id
        elif r.status == 502: inc refused     # 503 would be: no origin, and there is one
        else: problems.add "POST over " & $p & " was answered " & $r.status
      except CatchableError as e: problems.add "POST over " & $p & ": " & e.msg
      inc posts
    await api.close()
  var load: seq[Future[void]]
  for p in Proto:
    for _ in 0 ..< 3:
      load.add reader(p, GET)
      load.add reader(p, PUT)
      load.add reader(p, PUT, chunked = true)
    for chunked in [false, true]:
      for keyed in [false, true]: load.add writer(p, chunked, keyed)
  await allFutures(load)
  for f in load: await f
  expect problems.len == 0, $problems.len & " problems, such as " & problems[0]
  await sleepAsync(300.milliseconds)

  var runs: Table[string, int]
  var perOrigin: Table[string, int]
  var lastRun: Table[string, float]
  for path in walkFiles(logs() / "origin-*.jsonl"):
    for line in lines(path):
      if "\"run\"" notin line: continue
      let n = parseJson(line)
      let origin = n["origin"].getStr
      perOrigin.mgetOrPut(origin, 0).inc
      lastRun[origin] = n["ms"].getBiggestInt.float / 1000
      if n["id"].getStr.len > 0: runs.mgetOrPut(n["id"].getStr, 0).inc
  for id in ids: expect runs.getOrDefault(id) <= 1, id & " ran " & $runs[id] & " times"
  for id in succeeded: expect runs.getOrDefault(id) == 1, id & " succeeded without a run"
  expect refused > 0, "no POST met the dead origin, so nothing was proven"
  # Each of the writers may have one under way at each kill, and meet the dead origin
  # until it is out: three failures in a row, on any loop.
  expect refused <= 2 * (12 + 12), $refused & " POSTs failed, long after the origin had"
  for origin in ["a", "b"]:
    expect epochTime() - lastRun.getOrDefault(origin) < 5, origin & " did not rejoin"
  let m = await metrics()
  result = $gets & " idempotent requests all succeeded (" & $int(m["gateway_retries_total"]) &
    " elsewhere); of " & $posts & " POSTs " & $refused & " failed and none ran twice; origins ran " &
    $perOrigin["a"] & " and " & $perOrigin["b"]

# --- shutdown --------------------------------------------------------------------

proc drain*(readyFile, goneFile: string): Future[string] {.async.} =
  ## Requests in flight when the caller sends SIGTERM (after `readyFile` appears).
  var done = 0
  var work: seq[Future[void]]
  proc slow(p: Proto, chunked: bool) {.async.} =
    let api = newClient(p)
    await api.ready(p, "both.test")
    let r = await api.send(p, POST, "both.test", "/effect?ms=4000", body = "x", chunked = chunked)
    expect r.status == 200, $p & " was answered " & $r.status
    inc done
    await api.close()
  proc transfer(p: Proto) {.async.} =
    # A download that is read slowly enough to take about 4 s.
    const size = 24 * 1024 * 1024
    let api = newClient(p)
    await api.ready(p, "both.test")
    let sr = await api.stream(GET, url("both.test", "/download?bytes=" & $size))
    var digest = newDigest()
    let start = epochTime()
    var got = 0
    while true:
      let chunk = await sr.readChunk()
      if chunk.len == 0: break
      digest.update chunk
      got += chunk.len
      let ahead = got / size * 4 - (epochTime() - start)
      if ahead > 0.01: await sleepAsync(milliseconds(int(ahead * 1000)))
    expect digest.finish == patternDigest(size), $p & ": the download is damaged"
    inc done
    await api.close()
  proc socket(p: Proto) {.async.} =
    let api = newClient(p)
    api.config.http = case p
      of h1: {H1}
      of h2: {H2}
      of h3: {H3}
    let id = freshId("ws")
    let ws = await api.websocket(url("both.test", "/socket"), initHeaders({"x-id": id}))
    let m = await ws.receive()
    expect m.kind == wmClose and m.closeCode == 1001, $p & ": the socket ended with " & $m
    let closed = await waitFor(id, "closed")
    expect closed["code"].getInt == 1001, "the origin's socket ended with " & $closed
    inc done
    await api.close()
  let begun = epochTime()
  proc named(what: string, f: Future[void]) {.async.} =
    try: await f
    except CatchableError as e:
      fail(what & " after " & formatFloat(epochTime() - begun, ffDecimal, 1) & " s: " & e.msg)
  for p in Proto:
    work.add named("request, " & $p, slow(p, false))
    work.add named("streamed request, " & $p, slow(p, true))
    work.add named("download, " & $p, transfer(p))
    work.add named("WebSocket, " & $p, socket(p))
  await sleepAsync(1500.milliseconds)
  writeFile(readyFile, "")
  await allFutures(work)
  var problems: seq[string]
  for f in work:
    if f.failed: problems.add f.error.msg
  expect problems.len == 0, problems.join("; ")
  while not fileExists(goneFile): await sleepAsync(100.milliseconds)
  # Nobody listens any more.
  try:
    discard await newClient(h1).send(h1, GET, "both.test", "/healthz")
    fail("the gateway still accepts requests")
  except Failed as e: raise e
  except CatchableError: discard
  result = $done & " exchanges in flight ended properly, sockets with 1001"

proc grace*(readyFile: string): Future[string] {.async.} =
  ## SIGTERM comes once `readyFile` is there, with a drain delay and a grace period of 3 s
  ## each. For the delay the gateway serves on, but calls itself not ready; and a request
  ## that never ends is cut off at the end of the grace period.
  let api = newClient(h2)
  let endless = await api.stream(GET, url("a.test", "/silent?head=1"))
  expect (await endless.readChunk()) == "first", "no first chunk"
  expect (await ready()) == 200, "not ready before the signal"
  writeFile(readyFile, "")
  let start = epochTime()
  while (await ready()) == 200:
    expect epochTime() - start < 2, "still ready"
    await sleepAsync(20.milliseconds)
  expect (await ready()) == 503, "/readyz answered " & $(await ready())
  for p in Proto:
    let late = newClient(p)
    await late.ready(p, "a.test")
    let r = await late.send(p, GET, "a.test", "/reflect")
    expect r.status == 200, $p & " was answered " & $r.status & " during the delay"
    await late.close()
  let served = epochTime() - start
  try:
    let more = await endless.readChunk().wait(10.seconds)
    fail("the endless response ended with '" & more & "'")
  except Failed as e: raise e
  except CatchableError: discard
  let cut = epochTime() - start
  expect cut > 4 and cut < 9, "the endless response was cut off after " & $cut & " s"
  await api.close()
  result = "served on after " & formatFloat(served, ffDecimal, 1) &
    " s, not ready; the endless response cut off after " & formatFloat(cut, ffDecimal, 1) & " s"
