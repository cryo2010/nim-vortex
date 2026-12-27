## Bodies: backpressure, full duplex, cancellation, truncation.

import std/[os, osproc]
from std/times import epochTime
import navi/chronos
import ./client

let
  bigBytes = parseInt(getEnv("BACKPRESSURE_BYTES", $(1024 * 1024 * 1024)))
  stallSeconds = parseInt(getEnv("STALL_SECONDS", "6"))
const
  allowedGrowth = 32 * 1024 * 1024
  readFirst = 8 * 1024 * 1024            ## what the receiver takes before it stalls
  underWay = 40 * 1024 * 1024
    ## What may be between the two ends then: the buffers and windows of two connections
    ## and three processes. The memory of a gateway that has been busy says little, for
    ## it may hold back a lot in what it had already; this does not depend on it.

type Watch = ref object
  baseline, peak: int
  done: bool

proc sample(w: Watch) {.async.} =
  while not w.done:
    w.peak = max(w.peak, await resident())
    await sleepAsync(100.milliseconds)

proc originCounter(api: Navi, p: Proto, host, id: string): Future[int] {.async.} =
  parseInt((await api.send(p, GET, host, "/counter?id=" & id)).body)

proc plateau(name: string, read: proc(): Future[int] {.async.}): Future[int] {.async.} =
  ## Wait out the stall and see that the sender's counter stands still in its second
  ## half. Returns where it stood.
  await sleepAsync(milliseconds(stallSeconds * 500))
  let before = await read()
  await sleepAsync(milliseconds(stallSeconds * 350))
  let after = await read()
  expect before == after, name & " went on sending during the stall: " & $before & " to " & $after
  expect after < readFirst + underWay, name & " had sent " & mib(after) & " by then"
  after

proc stalledDownload*(p: Proto, host: string): Future[string] {.async.} =
  expect bigBytes > readFirst + underWay, "BACKPRESSURE_BYTES is too small to tell"
  let id = freshId("down")
  let api = newClient(p)
  let other = newClient(h2)
  await api.ready(p, host)
  discard await other.send(h2, GET, host, "/download?bytes=" & $(32 * 1024 * 1024))
  let w = Watch(baseline: await resident())
  let sampling = w.sample()
  let sr = await api.stream(GET, url(host, "/download?bytes=" & $bigBytes),
                            initHeaders({"x-id": id}))
  sr.checkProto p
  var digest = newDigest()
  var got, stood = 0
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0: break
    digest.update chunk
    got += chunk.len
    if stood == 0 and got > readFirst:
      stood = await plateau("the origin", proc(): Future[int] {.async.} =
        return await originCounter(other, h2, host, id))
  w.done = true
  await sampling
  expect got == bigBytes, "got " & $got & " bytes"
  let sum = digest.finish
  expect sum == patternDigest(bigBytes), "the digest differs"
  # HTTP/1.1 has no trailers beside a Content-Length.
  if p != h1 and host == "a.test":
    expect sr.trailers.get("x-sha256") == sum, "the origin's digest differs"
  expect w.peak - w.baseline < allowedGrowth,
    "the gateway grew by " & mib(w.peak - w.baseline)
  await api.close()
  await other.close()
  result = "origin stood at " & mib(stood) & ", client had " & mib(readFirst) &
    ", gateway +" & mib(w.peak - w.baseline)

proc stalledUpload*(p: Proto, host: string): Future[string] {.async.} =
  let id = freshId("up")
  let api = newClient(p)
  await api.ready(p, host)
  discard await api.send(p, POST, host, "/upload", body = pattern(0, chunkSize).repeat(256))
  let w = Watch(baseline: await resident())
  let sampling = w.sample()
  let sent = new int
  let work = api.stream(POST, url(host, "/upload?at=" & $readFirst & "&stall=" & $stallSeconds),
    initHeaders({"x-id": id}), body = patternBody(bigBytes, sent))
  discard await waitFor(id, "stalled", 30)
  let stood = await plateau("the client", proc(): Future[int] {.async.} = return sent[])
  let sr = await work
  sr.checkProto p
  let answer = parseJson(await sr.collect())
  w.done = true
  await sampling
  expect sr.bodySent, "the upload was not finished"
  expect answer["size"].getInt == bigBytes, "the origin got " & $answer["size"]
  expect answer["sha256"].getStr == patternDigest(bigBytes), "the digest differs"
  expect w.peak - w.baseline < allowedGrowth,
    "the gateway grew by " & mib(w.peak - w.baseline)
  await api.close()
  result = "client stood at " & mib(stood) & ", origin had 8.0 MiB, gateway +" &
    mib(w.peak - w.baseline)

proc stalledCrowd*(host: string): Future[string] {.async.} =
  ## Many clients that take nothing of their responses. What the gateway holds for each is
  ## bounded, and others are served meanwhile.
  const clients = 200
  const perClient = 2 * 1024 * 1024
  let other = newClient(h2)
  discard await other.send(h2, GET, host, "/download?bytes=" & $(32 * 1024 * 1024))
  let w = Watch(baseline: await resident())
  let sampling = w.sample()
  var ids: seq[string]
  var apis: seq[Navi]
  var open: seq[StreamResponse]
  for i in 0 ..< clients:
    # A small window, or the responses would pile up here instead of at the gateway.
    apis.add newClient(h2, window = 65536)
    ids.add freshId("crowd")
    open.add await apis[^1].stream(GET, url(host, "/download?bytes=" & $(64 * 1024 * 1024)),
                                   initHeaders({"x-id": ids[^1]}))
  proc sentByOrigin(): Future[int] {.async.} =
    for id in ids: result += await originCounter(other, h2, host, id)
  await sleepAsync(3.seconds)
  let before = await sentByOrigin()
  let start = epochTime()
  let r = await other.send(h2, GET, host, "/download?bytes=1000000")
  let took = epochTime() - start
  expect r.status == 200 and r.body.len == 1_000_000 and took < 1,
    "another client's download took " & $took & " s"
  await sleepAsync(2.seconds)
  expect (await sentByOrigin()) == before, "the origin went on sending"
  w.done = true
  await sampling
  let grown = w.peak - w.baseline
  expect grown < clients * perClient, "the gateway grew by " & mib(grown)
  for sr in open: await sr.close()
  for api in apis: await api.close()
  await other.close()
  result = $clients & " clients stalled, gateway +" & mib(grown) & ", " &
    mib(grown div clients) & " each; the origin had sent " & mib(before div clients) & " each"

proc duplex*(p: Proto, host: string): Future[string] {.async.} =
  ## The upload ends only after its first byte has come back.
  let api = newClient(p)
  await api.ready(p, host)
  let firstBack = newFuture[void]("first")
  var at = 0
  proc produce(): Future[string] {.async.} =
    inc at
    case at
    of 1: return "first;"
    of 2:
      await firstBack
      return "second;"
    else: return ""
  let sr = await api.stream(POST, url(host, "/mirror"), body = AsyncBodyProducer(produce)).wait(10.seconds)
  sr.checkProto p
  let first = await sr.readChunk().wait(10.seconds)
  expect first == "first;", "the first chunk is '" & first & "'"
  expect not sr.bodySent, "the upload had already ended"
  firstBack.complete()
  let rest = await sr.collect()
  expect rest == "second;", "the rest is '" & rest & "'"
  await api.close()
  result = "echo received before the upload ended"

proc cancellation*(p: Proto, host: string): Future[string] {.async.} =
  var slowest = 0.0
  # A killed HTTP/3 client says nothing at all, so the server has to wait for QUIC's idle
  # timeout; killing it is for the other two.
  for how in ["silent", "silent with a head", "uploading", "killed"][0 .. (if p == h3: 2 else: 3)]:
    let id = freshId("cancel")
    let api = newClient(p)
    await api.ready(p, host)
    let headers = initHeaders({"x-id": id})
    var at: float
    case how
    of "silent":
      let work = api.stream(GET, url(host, "/silent"), headers)
      discard await waitFor(id, "silent")
      at = epochTime()
      await work.cancelAndWait()
    of "silent with a head":
      let sr = await api.stream(GET, url(host, "/silent?head=1"), headers)
      expect (await sr.readChunk()) == "first", "no first chunk"
      at = epochTime()
      await sr.close()
    of "uploading":
      var n = 0
      proc trickle(): Future[string] {.async.} =
        if n > 0: await sleepAsync(50.milliseconds)
        inc n
        return "x"
      let work = api.stream(POST, url(host, "/silent"), headers, body = AsyncBodyProducer(trickle))
      discard await waitFor(id, "silent")
      at = epochTime()
      await work.cancelAndWait()
    else:
      let child = startProcess(getAppFilename(), args = ["hold", $p, host, id],
                               options = {poParentStreams})
      discard await waitFor(id, "silent", 10)
      at = epochTime()
      child.kill()
      discard child.waitForExit()
      child.close()
    let gone = await waitFor(id, "cancelled", 5)
    let took = gone["ms"].getBiggestInt.float / 1000 - at
    expect took < 2.0, how & ": the origin saw it after " & $took & " s"
    slowest = max(slowest, took)
    await api.close()
  result = "slowest seen by the origin after " & formatFloat(max(0, slowest) * 1000, ffDecimal, 0) & " ms"

proc hold*(p: Proto, host, id: string) {.async.} =
  ## For `cancellation`: to be killed.
  let api = newClient(p)
  await api.ready(p, host)
  discard await api.stream(GET, url(host, "/silent"), initHeaders({"x-id": id}))

proc halfUpload*(p: Proto, host, id: string) {.async.} =
  ## For `truncation`: half an upload, and then nothing until it is killed.
  let api = newClient(p)
  await api.ready(p, host)
  var at = 0
  proc half(): Future[string] {.async.} =
    if at >= 4 * 1024 * 1024: await sleepAsync(60.seconds)
    result = pattern(at, chunkSize)
    at += chunkSize
  discard await api.stream(POST, url(host, "/upload"),
    initHeaders({"x-id": id, "content-length": $(8 * 1024 * 1024)}),
    body = AsyncBodyProducer(half))

proc truncation*(p: Proto, host: string): Future[string] {.async.} =
  const total = 8 * 1024 * 1024
  for how in ["broken off", "killed"]:
    let id = freshId("cut")
    if how == "broken off":
      let api = newClient(p)
      await api.ready(p, host)
      try:
        let sr = await api.stream(POST, url(host, "/upload"), initHeaders({"x-id": id}),
                                  body = patternBody(total, stopAt = total div 2))
        fail("an upload that broke off was answered with " & $sr.status)
      except IOError: discard
      await sleepAsync(200.milliseconds)    # over UDP a lost goodbye is sent again
      await api.close()
    else:
      let child = startProcess(getAppFilename(), args = ["half-upload", $p, host, id],
                               options = {poParentStreams})
      discard await waitFor(id, "half", 10)
      child.kill()
      discard child.waitForExit()
      child.close()
    # A killed HTTP/3 client says nothing, which takes QUIC's idle timeout to notice.
    let record = await waitFor(id, "incomplete", if p == h3 and how == "killed": 35.0 else: 2.0)
    expect not events(id).has("complete"), how & ": the origin took it for complete"
    expect record["size"].getInt <= total div 2, "the origin got " & $record["size"]
  result = "2 uploads never complete at the origin"

proc cutShort*(p: Proto, host: string): Future[string] {.async.} =
  ## One at a time: the origin fails here, and is taken out for it, which would end what
  ## others have under way.
  const total = 8 * 1024 * 1024
  for query in ["length=1", "length=0"]:
    let api = newClient(p)
    await api.ready(p, host)
    let id = freshId("short")
    await bothAvailable()
    let sr = await api.stream(GET, url(host, "/download?" & query & "&bytes=" & $total &
                                       "&cut=" & $(total div 2)), initHeaders({"x-id": id}))
    expect sr.status == 200, "it was answered " & $sr.status
    var got = 0
    try:
      while true:
        let chunk = await sr.readChunk()
        if chunk.len == 0: break
        got += chunk.len
      fail("a response that was cut short after " & $got & " bytes ended like a complete one")
    except Failed as e: raise e
    except CatchableError: discard
    expect got <= total div 2, "got " & $got
    expect events(id).len == 1, "a request was repeated though its response had begun"
    await sr.close()
    await api.close()
  await bothAvailable()
  result = "2 responses never complete at the client"
