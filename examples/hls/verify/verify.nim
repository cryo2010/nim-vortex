## Judges a running HLS origin from outside. One command per check, see `usage`; each
## exits 0 or prints what is wrong and exits 1. run.sh strings them together.

import std/[net, osproc, sequtils, sets, strtabs, tables, uri]
import ./client

const protos = ["h1", "h2", "h3"]

proc readObject(name, uri: string): string = readFile(dataDir / name / "obj" / uri)

proc filesOf(name: string): seq[string] =
  ## Everything on disk of a stream but its timeline.
  for dir in ["obj", "tmp"]:
    for _, path in walkDir(dataDir / name / dir): result.add path

proc checkObject(api: Navi, proto, variant, uri: string, name = target,
                 onDisk = false): Future[string] {.async.} =
  ## Fetch a segment or init file; the body must be what its ETag says, and what
  ## is stored. Returns the ETag.
  let r = await api.fetch(proto, play(variant & "/" & uri, name = name))
  must r.status == 200, uri & ": status " & $r.status
  let digest = sha256(r.body)
  must r.headers.get("etag") == "\"" & digest & "\"", uri & ": SHA-256 mismatch"
  if onDisk: must sha256(readObject(name, uri)) == digest, uri & ": not what is stored"
  return digest

# --- walk: everything the playlists name ---------------------------------------

proc checkSemantics(api: Navi, proto, variant, uri: string) {.async.} =
  ## Methods, ranges, conditional requests, CORS and caching of one object.
  let url = play(variant & "/" & uri)
  let body = readObject(target, uri)
  let mime = if uri.endsWith(".mp4"): "video/mp4"
             elif uri.endsWith(".ts"): "video/mp2t" else: "video/iso.segment"
  template ask(want: int, headers: openArray[(string, string)] = [],
               verb = GET): Response =
    let r = await api.fetch(proto, url, initHeaders(headers), verb)
    must r.status == want, $verb & " " & uri & " " & $(@headers) & ": " & $r.status
    r
  let whole = ask(200, {"Origin": "https://player.example"})
  let tag = whole.headers.get("etag")
  must whole.headers.get("content-type") == mime, "type " & whole.headers.get("content-type")
  must whole.headers.get("cache-control") == "public, max-age=31536000, immutable",
    "cache-control of an object"
  must whole.headers.get("access-control-allow-origin") == "*", "no CORS header"
  must "Origin" in whole.headers.getAll("vary").join(","), "no Vary: Origin"

  let head = ask(200, verb = HEAD)
  must head.body.len == 0 and head.headers.get("content-length") == $body.len, "HEAD"
  must head.headers.get("etag") == tag, "HEAD and GET differ in ETag"

  let part = ask(206, {"Range": "bytes=10-99"})
  must part.body == body[10 .. 99], "wrong range"
  must part.headers.get("content-range") == "bytes 10-99/" & $body.len, "Content-Range"
  must ask(206, {"Range": "bytes=-7"}).body == body[^7 .. ^1], "wrong suffix range"
  must ask(200, {"Range": "bytes=0-9", "If-Range": "\"other\""}).body == body, "If-Range"
  let beyond = ask(416, {"Range": "bytes=" & $body.len & "-"})
  must beyond.headers.get("content-range") == "bytes */" & $body.len, "416 without size"
  must "immutable" notin beyond.headers.get("cache-control"), "a cacheable 416"
  must ask(304, {"If-None-Match": tag}).body.len == 0, "304 with a body"

  let preflight = ask(204, {"Origin": "https://player.example",
    "Access-Control-Request-Method": "GET",
    "Access-Control-Request-Headers": "range"}, OPTIONS)
  must "GET" in preflight.headers.get("access-control-allow-methods") and
    preflight.headers.get("access-control-allow-headers") == "range", "preflight"

proc walk() {.async.} =
  for proto in protos:
    let api = await connect(proto)
    var objects = 0
    for query in ["", "?dvr=1"]:
      let master = await api.fetch(proto, play("master.m3u8" & query))
      must master.status == 200, "master playlist: " & $master.status
      must master.headers.get("content-type") == "application/vnd.apple.mpegurl", "type"
      must master.headers.get("cache-control") == "max-age=1", "cache-control"
      let variants = variantsOf(master.body)
      must variants.len == 3, "variants: " & $variants
      for v in variants:
        must v.endsWith("index.m3u8" & query), "variant URI " & v
        let variant = v.split('/')[0]
        let r = await api.fetch(proto, play(v))
        must r.status == 200, v & ": " & $r.status
        must r.headers.get("content-type") == "application/vnd.apple.mpegurl", "type"
        must r.headers.get("cache-control") == "max-age=1", "cache-control"
        let m = parseMedia(r.body)
        if query.len == 0: must m.entries.len <= 6, "the live window is too long"
        for i, e in m.entries: must e.msn == m.entries[0].msn + i, "sequence"
        let again = await api.fetch(proto, play(v),
          initHeaders({"If-None-Match": r.headers.get("etag")}))
        # A segment may have been published in between.
        must again.status == 304 or
          again.headers.get("etag") != r.headers.get("etag"), "playlist 304"
        let head = await api.fetch(proto, play(v), verb = HEAD)
        must head.status == 200 and head.body.len == 0, "playlist HEAD"
        var uris = m.entries.mapIt(it.uri).toHashSet
        for e in m.entries:
          if e.init.len > 0: uris.incl e.init
        for uri in uris:
          discard await api.checkObject(proto, variant, uri, onDisk = true)
          inc objects
        if query.len == 0:
          await api.checkSemantics(proto, variant, m.last.uri)
          if m.last.init.len > 0:
            await api.checkSemantics(proto, variant, m.last.init)
    let missing = await api.fetch(proto, play("v0/nothing.m4s"))
    must missing.status == 404 and
      missing.headers.get("cache-control") == "no-store", "a cacheable 404"
    await api.close()
    echo "  ", proto, ": ", objects, " objects verified"

# --- access: who may do what ---------------------------------------------------

proc tlsConnect(): Future[AsyncSocket] {.async.} =
  let s = newAsyncSocket(buffered = false)
  let host = edge.split("://")[1].split(':')
  await s.connect(host[0], Port(parseInt(host[1])))
  let ctx = newContext(verifyMode = CVerifyPeer, caFile = getEnv("CA", "/certs/ca.pem"))
  wrapConnectedSocket(ctx, s, handshakeAsClient, host[0])
  return s

proc tlsRaw(path: string): Future[int] {.async.} =
  ## A request target exactly as given: a client library would clean it up.
  let s = await tlsConnect()
  defer: s.close()
  await s.send("GET " & path & " HTTP/1.1\r\nHost: hls\r\nConnection: close\r\n\r\n")
  let (status, _) = await s.readResponse()
  return status

proc access() {.async.} =
  let expired = getEnv("EXPIRED_TOKEN")
  let foreign = getEnv("OTHER_TOKEN")
  let limit = parseInt(getEnv("MAX_SEGMENT_BYTES"))
  let media = "/ingest/" & target & "/v0/0.m4s"

  for (what, path, k) in [("a wrong key", media, "wrong"), ("no key", media, ""),
      ("another stream's key", media, getEnv("OTHER_KEY")),
      ("an unknown stream", "/ingest/nobody/v0/0.m4s", key)]:
    let status = await put(path, "x", k)
    must status == 401, what & ": " & $status
  echo "  publishing without the right key: 401"

  let dot = token.find('.')
  for (what, tok) in [("expired", expired), ("another stream's", foreign),
      ("tampered signature", token[0 .. ^2] & (if token[^1] == 'A': "B" else: "A")),
      ("tampered expiry", "9" & token), ("no signature", token[0 .. dot]),
      ("garbage", "x")]:
    for proto in protos:
      let api = await connect(proto)
      for path in ["master.m3u8", "v0/index.m3u8", "v0/x.m4s"]:
        let r = await api.fetch(proto, play(path, tok))
        must r.status == 403, what & " token, " & path & ": " & $r.status
        must r.headers.get("cache-control") == "no-store", "a cacheable 403"
      await api.close()
  echo "  expired, tampered and foreign tokens: 403 over h1, h2 and h3"

  let before = filesOf(target)
  for path in ["/../../etc/x.ts", "/v0/../../x.ts", "/%2e%2e/x.ts", "/v0/%2e%2e%2fx.ts",
               "/v0/..%5cx.ts", "/v0/.x.ts", "/v0/x%00.ts", "/a/b/c.ts", "/v0/x.sh"]:
    let status = await put("/ingest/" & target & path, "x")
    must status == 404, "PUT " & path & ": " & $status
  for path in ["/play/$t/$s/v0/../../../timeline.json", "/play/$t/$s/v0/..%2f..%2ftimeline.json",
               "/play/$t/$s/%2e%2e/%2e%2e/etc/passwd", "/play/$t/$s/../timeline.json",
               "/assets/../src/hls.nim", "/assets/%2e%2e/%2e%2e/etc/passwd",
               "/assets/..%2f..%2fetc%2fpasswd"]:
    let status = await tlsRaw(path.replace("$t", token).replace("$s", target))
    must status == 404, "GET " & path & ": " & $status
  echo "  path traversal: 404"

  # Too large, chunked: no Content-Length gives it away.
  let big = await rawConnect()
  await big.send(putHead(media, key))
  let block1 = chunk('x'.repeat(65536))
  try:
    for _ in 0 .. limit div 65536: await big.send(block1)
  except OSError: discard                       # the server stopped reading
  let (status, _) = await big.readResponse()
  big.close()
  must status == 413, "an oversized PUT: " & $status

  let cut = await metric("hls_ingest_truncated_total")
  let half = await rawConnect()
  await half.send(putHead(media, key) & block1)
  half.close()
  for _ in 0 ..< 50:
    if await(metric("hls_ingest_truncated_total")) > cut: break
    await sleepAsync(100)
  must await(metric("hls_ingest_truncated_total")) > cut, "a truncated PUT went unnoticed"
  await sleepAsync(500)
  must filesOf(target) == before, "files left behind: " & $filesOf(target)
  echo "  oversized (413) and truncated uploads leave nothing on disk"

  must await(put("/ingest/" & target & "/v0/index.m3u8", "junk")) == 400, "a bad playlist"

# --- gate: a playlist that overtakes its segment --------------------------------

proc sourcePlaylist(last, seconds: int): string =
  result = "#EXTM3U\n#EXT-X-TARGETDURATION:" & $seconds & "\n#EXT-X-MEDIA-SEQUENCE:0\n" &
    "#EXT-X-MAP:URI=\"init.mp4\"\n"
  for i in 0 .. last: result.add "#EXTINF:" & $seconds & ",\n" & $i & ".m4s\n"

proc gate() {.async.} =
  let base = "/ingest/" & target & "/v0/"
  let api = await connect("h2")
  proc visible(): Future[int] {.async.} =
    let r = await api.get(play("v0/index.m3u8"))
    return if r.status == 200: parseMedia(r.body).entries.len else: 0

  must await(put(base & "init.mp4", "the init file")) == 201, "init"
  let early = put(base & "index.m3u8", sourcePlaylist(0, 2))
  await sleepAsync(1500)
  must not early.finished, "the playlist was accepted without its segment"
  must await(visible()) == 0, "published a segment that does not exist"

  # The segment itself, slowly: half of it is not enough either.
  let s = await rawConnect()
  await s.send(putHead(base & "0.m4s", key) & chunk("first half, "))
  await sleepAsync(1000)
  must not early.finished and await(visible()) == 0, "published half a segment"
  await s.send(chunk("second half") & "0\r\n\r\n")
  let (status, _) = await s.readResponse()
  s.close()
  must status == 201, "segment: " & $status
  must await(early.within(3000, "the playlist's answer")) == 204, "playlist"
  let m = await api.media("h2", "v0")
  must m.entries.len == 1, "not published after the segment arrived"
  must readObject(target, m.last.uri) == "first half, second half", "wrong content"
  echo "  a playlist waited 2.5 s for its segment, then both appeared"

  # Nothing follows: reloads for the next segment run out after 3 target durations.
  proc expire(proto: string) {.async.} =
    let api = await connect(proto)
    let began = getMonoTime()
    let r = await api.fetch(proto, play("v0/index.m3u8?_HLS_msn=1"))
    let took = began.seconds
    must r.status == 503 and took in 5.5 .. 8.0,
      proto & ": status " & $r.status & " after " & $took & " s"
    must r.headers.get("cache-control") == "no-store", "a cacheable 503"
    for (query, want) in [("0", 200), ("3", 400), ("99", 400), ("x", 400), ("-1", 400)]:
      let r = await api.fetch(proto, play("v0/index.m3u8?_HLS_msn=" & query))
      must r.status == want, "_HLS_msn=" & query & ": " & $r.status
    await api.close()
  await all(protos.mapIt(expire(it)))
  echo "  reloads for a segment that never came: 503 after 6 s over h1, h2 and h3"

  # A viewer who leaves gives up its place at once.
  let quitter = await tlsConnect()
  await quitter.send("GET /play/" & token & "/" & target &
    "/v0/index.m3u8?_HLS_msn=1 HTTP/1.1\r\nHost: hls\r\n\r\n")
  await sleepAsync(300)
  must await(metric("hls_waiters")) == 1, "not parked"
  let left = await metric("hls_waiters_left_total")
  quitter.close()
  await sleepAsync(1000)
  must await(metric("hls_waiters")) == 0 and
    await(metric("hls_waiters_left_total")) == left + 1, "a viewer that left is still parked"

  # So does its connection. These end theirs properly, with a close_notify, which over
  # HTTP/1.1 is also what a client does that still wants its answer.
  const leavers = 20
  let ctx = newContext(verifyMode = CVerifyPeer, caFile = getEnv("CA", "/certs/ca.pem"))
  let url = parseUri(edge)
  let playlist = "/play/" & token & "/" & target & "/v0/index.m3u8"
  let before = await metric("process_open_fds")
  var viewers: seq[Socket]
  for _ in 0 ..< leavers:
    let s = newSocket()
    s.connect(url.hostname, Port(parseInt(url.port)))
    ctx.wrapConnectedSocket(s, handshakeAsClient, url.hostname)
    # An answer first: a socket closed with something unread, the server's TLS session
    # tickets, resets the connection, and that is no goodbye.
    s.send("HEAD " & playlist & " HTTP/1.1\r\nHost: hls\r\n\r\n")
    var line = ""
    while line != "\r\n":
      line = s.recvLine(timeout = 5000)
      must line.len > 0, "closed without an answer"
    viewers.add s
  for s in viewers: s.send("GET " & playlist & "?_HLS_msn=1 HTTP/1.1\r\nHost: hls\r\n\r\n")
  let parking = getMonoTime()
  while await(metric("hls_waiters")) < leavers:
    must parking.seconds < 5, "not all parked"
    await sleepAsync(50)
  for s in viewers: s.close()
  let closing = getMonoTime()
  while await(metric("process_open_fds")) > before + leavers div 4:
    must closing.seconds < 5, $leavers & " viewers left, but their connections did not: " &
      $await(metric("process_open_fds")) & " descriptors, " & $before & " before"
    await sleepAsync(100)
  echo "  ", leavers, " viewers left while they waited, and so did their connections"
  await api.close()

# --- a disk that does not take what it is given ------------------------------------

proc seed() {.async.} =
  ## A stream with one segment, saved.
  let base = "/ingest/" & target & "/"
  must await(put(base & "v0/0.ts", "segment 0")) == 201, "segment"
  must await(put(base & "v0/index.m3u8", "#EXTM3U\n#EXT-X-TARGETDURATION:2\n" &
    "#EXTINF:2,\n0.ts\n")) == 204, "playlist"
  must await(put(base & "master.m3u8", "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000\n" &
    "v0/index.m3u8\n")) == 204, "master playlist"

proc unsaved(why: string) {.async.} =
  ## Every upload is answered, a segment that cannot be stored with 507, and what was
  ## saved before stays as it was.
  let base = "/ingest/" & target & "/"
  let path = dataDir / target / "timeline.json"
  let saved = readFile(path)
  discard parseJson(saved)
  let stored = filesOf(target).len
  # The stream goes on in memory. First, as a refused segment may leave room.
  let master = await put(base & "master.m3u8", "#EXTM3U\n#EXT-X-STREAM-INF:" &
    "BANDWIDTH=2000\nv0/index.m3u8\n")
  must master == 204, "master playlist: " & $master
  must readFile(path) == saved, "the timeline was " & $saved.len & " bytes, now " &
    $readFile(path).len
  for size in [3000, 600_000]:         # less than a File buffers, and several batches
    let status = await put(base & "v0/1.ts", 'x'.repeat(size))
    must status == 507, $size & " bytes: " & $status
  let began = getMonoTime()             # the part file goes right after the answer
  while filesOf(target).len != stored:
    must began.seconds < 5, "left behind: " & $filesOf(target)
    await sleepAsync(50)
  echo "  the disk ", why, ": segments got 507, the timeline stayed as it was"

# --- retention: what a stream may keep, and for how long --------------------------

proc retention() {.async.} =
  ## Against a server with a DVR of 10 s, 2 s of grace for its files, streams that
  ## expire after 8 s, and room for 5 waiting viewers.
  let base = "/ingest/" & target & "/"
  let api = await connect("h2")
  proc publish(i: int) {.async.} =
    must await(put(base & "v0/" & $i & ".m4s", "segment " & $i)) == 201, "segment"
    must await(put(base & "v0/index.m3u8", sourcePlaylist(i, 10))) == 204, "playlist"
  proc gone(what: string, within: float, there: proc (): bool) {.async.} =
    let began = getMonoTime()
    while there():
      must began.seconds < within, what & ": " & $filesOf(target)
      await sleepAsync(200)
  must await(put(base & "v0/init.mp4", "init")) == 201, "init"
  await publish(0)
  let first = (await api.media("h2", "v0", "?dvr=1")).last.uri
  await publish(1)
  let m = await api.media("h2", "v0", "?dvr=1")
  must m.entries.len == 1 and m.last.msn == 1, "the DVR keeps more than its window"
  discard await api.checkObject("h2", "v0", first, onDisk = true)    # not at once
  let old = dataDir / target / "obj" / first
  await gone("a segment outside the DVR stays", 6, proc (): bool = fileExists(old))
  let r = await api.fetch("h2", play("v0/" & first))
  must r.status == 404, "a deleted segment: " & $r.status

  must await(put(base & "v1/0.m4s", "still in use")) == 201, "another variant"
  var waiting: seq[Future[Media]]
  for _ in 0 ..< 5: waiting.add api.media("h2", "v0", "?_HLS_msn=2")
  while await(metric("hls_waiters")) < 5: await sleepAsync(50)
  let extra = await api.fetch("h2", play("v0/index.m3u8?_HLS_msn=2"))
  must extra.status == 503 and "too many" in extra.body, "a sixth waiter: " & $extra.status
  await publish(2)
  for m in await(all(waiting)): must m.last.msn == 2, "a waiter got an old playlist"
  echo "  a segment outside the DVR was deleted; the sixth waiting viewer got 503"

  # Uploads that no playlist names, in more variants than a stream may have.
  var refused = 0
  for i in 0 ..< 40:
    let status = await put(base & "w" & $i & "/9.m4s", "never listed")
    must status in [201, 409], "an unlisted upload: " & $status
    if status == 409: inc refused
  must refused == 10, "variants: " & $refused & " of 42 refused"
  must filesOf(target).len >= 31, "the uploads are not stored"
  let held = put(base & "v0/index.m3u8", sourcePlaylist(3, 10))     # 3.m4s never comes
  await gone("an expired stream stays", 20, proc (): bool =
    filesOf(target).len > 0 or fileExists(dataDir / target / "timeline.json"))
  must await(held.within(1000, "a playlist held when its stream expired")) == 409, "held"
  must await(api.fetch("h2", play("v0/index.m3u8"))).status == 404, "an expired stream"
  must await(put(base & "v0/init.mp4", "init")) == 201, "init"
  await publish(0)
  must await(api.media("h2", "v0")).entries.len == 1, "publishing after the expiry"
  await api.close()
  echo "  the stream expired with everything it had stored, listed or not"

# --- reload: blocking playlist reload on a live stream --------------------------

proc reload() {.async.} =
  var waits: seq[float]
  proc viewer(proto, variant: string, ahead: int) {.async.} =
    let api = await connect(proto)
    let m = await api.media(proto, variant)
    let want = m.last.msn + ahead
    let began = getMonoTime()
    let got = await api.media(proto, variant, "?_HLS_msn=" & $want)
    waits.add began.seconds
    must got.last.msn >= want, "answered before segment " & $want & " exists"
    discard await api.checkObject(proto, variant, got.last.uri, onDisk = true)
    await api.close()
  # Each on a connection of its own, so they spread over the edge's event loops;
  # what answers them is the publisher's thread.
  var all: seq[Future[void]]
  for round in 0 ..< 4:
    for proto in protos:
      for i in 0 ..< 3: all.add viewer(proto, "v" & $i, 1 + round mod 2)
  await all(all)
  must waits.max > 0.2, "nobody had to wait"
  echo "  ", waits.len, " reloads answered with their segment, after ",
    formatFloat(waits.min, ffDecimal, 2), " to ", formatFloat(waits.max, ffDecimal, 2), " s"

# --- load ----------------------------------------------------------------------

proc nextMedia(api: Navi, proto, variant: string, msn: int): Future[Media] {.async.} =
  ## Blocking reload, asking again when the server says "not yet".
  while true:
    let r = await api.fetch(proto, play(variant & "/index.m3u8?_HLS_msn=" & $msn))
    if r.status == 200: return parseMedia(r.body)
    must r.status == 503, "reload: " & $r.status
    await sleepAsync(500)

proc loadWorker(viewers, first, secs: int) {.async.} =
  let stop = getMonoTime() + initDuration(seconds = secs)
  var segments, slow, cut = 0
  template running(): bool = getMonoTime() < stop

  proc plain(proto, variant: string) {.async.} =
    let api = await connect(proto)
    var msn = (await api.media(proto, variant)).last.msn
    while running():
      let m = await api.nextMedia(proto, variant, msn + 1)
      for e in m.entries:
        if e.msn > msn:
          discard await api.checkObject(proto, variant, e.uri)
          inc segments
      msn = m.last.msn
    await api.close()

  proc sluggish(proto, variant: string) {.async.} =
    ## Takes several segments' time for one.
    let api = await connect(proto, 60_000)
    while running():
      let e = (await api.media(proto, variant)).last
      let r = await api.stream.get(play(variant & "/" & e.uri))
      must r.status == 200 and r.httpVersion == version(proto), "slow reader"
      let size = parseInt(r.headers.get("content-length"))
      var body = ""
      while true:
        let part = await r.readChunk()
        if part.len == 0: break
        body.add part
        await sleepAsync(max(1, 5000 * part.len div size))
      must "\"" & sha256(body) & "\"" == r.headers.get("etag"), "slow reader: mismatch"
      inc slow
    await api.close()

  proc fickle(proto, variant: string) {.async.} =
    ## Leaves in the middle of every segment, with its connection.
    while running():
      let api = await connect(proto)
      let e = (await api.media(proto, variant)).last
      let r = await api.stream.get(play(variant & "/" & e.uri))
      discard await r.readChunk()
      await r.close()
      await api.close()
      inc cut
      await sleepAsync(500)

  var all: seq[Future[void]]
  for i in first ..< first + viewers:
    let proto = protos[i mod 3]
    let variant = "v" & $(i div 3 mod 3)
    all.add case i mod 10
      of 8: sluggish(proto, variant)
      of 9: fickle(proto, variant)
      else: plain(proto, variant)
    if i mod 5 == 0: await sleepAsync(20)
  while not all.allIt(it.finished):              # the first failure ends the run
    for f in all:
      if f.finished and f.failed: raise f.error
    await sleepAsync(50)
  for f in all: await f
  echo "  worker: ", segments, " segments, ", slow, " slow, ", cut, " left midway"

proc load() {.async.} =
  let viewers = parseInt(getEnv("VIEWERS", "200"))
  let secs = parseInt(getEnv("SECONDS", "60"))
  let workers = max(1, min(4, viewers div 25))
  let fds = await metric("process_open_fds")
  var children: seq[Process]
  for w in 0 ..< workers:
    let first = viewers * w div workers
    children.add startProcess(getAppFilename(), args = ["load-worker",
      $(viewers * (w + 1) div workers - first), $first, $secs], options = {poParentStreams})

  # How far the newest segment is behind the picture, from its arrival here. The
  # stream's own clock is the sum of the durations.
  let api = await connect("h2")
  var m = await api.media("h2", "v0")
  m = await api.nextMedia("h2", "v0", m.last.msn + 1)
  let began = getMonoTime()
  var clock, worst = 0.0
  var peakFds, peakWaiters = 0
  while began.seconds < secs.float - 3:
    let msn = m.last.msn
    m = await api.nextMedia("h2", "v0", msn + 1)
    for e in m.entries:
      if e.msn > msn: clock += e.duration
    worst = max(worst, began.seconds - clock)
    peakFds = max(peakFds, await metric("process_open_fds"))
    peakWaiters = max(peakWaiters, await metric("hls_waiters"))
  await api.close()
  must worst < 2.0, "the publisher fell " & $worst & " s behind, more than a segment"

  var failed = false
  for c in children:
    if c.waitForExit() != 0: failed = true
  must not failed, "a viewer failed"
  must await(metric("hls_edge_5xx_total")) == 0, "the edge answered with 5xx"
  let done = getMonoTime()
  var now = await metric("process_open_fds")
  # The publishers' part files come and go: allow for one per upload connection.
  while now > fds + 3 and done.seconds < 20:
    await sleepAsync(500)
    now = await metric("process_open_fds")
  must now <= fds + 3, "open fds: " & $fds & " before, " & $now & " after"
  echo "  ", viewers, " viewers for ", secs, " s: newest segment at most ",
    formatFloat(worst, ffDecimal, 2), " s late; fds ", fds, " before, ", peakFds,
    " at the peak, ", now, " after; up to ", peakWaiters, " parked"

# --- hold: what is under way when the server is told to stop ---------------------

proc hold() {.async.} =
  let base = "/ingest/" & target & "/v0/"
  let limit = parseInt(getEnv("MAX_SEGMENT_BYTES"))
  var big = newString(limit - 1000)
  for i in 0 ..< big.len: big[i] = char(i * 31 mod 251)
  must await(put(base & "init.mp4", "init")) == 201, "init"
  must await(put(base & "0.m4s", big)) == 201, "segment"
  must await(put(base & "index.m3u8", sourcePlaylist(0, 10))) == 204, "playlist"
  must await(put("/ingest/" & target & "/master.m3u8",
    "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=6400000\nv0/index.m3u8\n")) == 204, "master"
  let first = await connect("h1")
  let uri = (await first.media("h1", "v0")).last.uri
  await first.close()

  var refused = 0
  proc parked(proto: string, n: int) {.async.} =
    let api = await connect(proto, 60_000)
    proc one() {.async.} =
      let r = await api.fetch(proto, play("v0/index.m3u8?_HLS_msn=1"))
      must r.status == 503 and "shutting down" in r.body,
        proto & " waiter: " & $r.status & " " & r.body
      inc refused
    var waiting: seq[Future[void]]
    for _ in 0 ..< n: waiting.add one()
    await all(waiting)
    await api.close()

  var hurry = false
  proc download(readable: int): Future[int] {.async.} =
    ## Raw, `readable` bytes per second until `hurry`.
    let s = await tlsConnect()
    await s.send("GET /play/" & token & "/" & target & "/v0/" & uri &
                 " HTTP/1.1\r\nHost: hls\r\n\r\n")
    var got = ""
    while true:
      let begun = getMonoTime()
      let next = s.recv(65536)
      while not next.finished:
        await (next or sleepAsync(2000))
        # The end of the connection may never arrive: the container's network went
        # with it.
        if hurry and not next.finished: break
      let part = if next.finished and not next.failed: next.read else: ""
      if part.len == 0: break
      got.add part
      let body = got.len - (got.find("\r\n\r\n") + 4)
      if body >= big.len: break
      let pause = part.len * 1000 div readable - int(begun.seconds * 1000)
      if pause > 0 and not hurry: await sleepAsync(pause)
    let split = got.find("\r\n\r\n")
    must ("content-length: " & $big.len) in got[0 ..< split].toLowerAscii, "length"
    let body = got[split + 4 .. ^1]
    must big.startsWith(body), "the download is damaged"
    return body.len

  var stopping: MonoTime
  proc upload(): Future[string] {.async.} =
    ## A PUT that never ends. Reports what happens around it.
    let s = await rawConnect()
    await s.send(putHead(base & "1.m4s", key))
    # A failed send is not reported by asyncnet, the end of the connection is.
    let closed = s.recv(1)
    while not closed.finished:
      await s.send(chunk('y'.repeat(1000)))
      await sleepAsync(50)
    if closed.failed: discard closed.error       # reset or closed: both are a cut
    s.close()
    return "cut after " & formatFloat(stopping.seconds, ffDecimal, 1) & " s"

  proc finishing(): Future[int] {.async.} =
    ## A PUT that is half done at the signal and ends 2 s later.
    let s = await rawConnect()
    await s.send(putHead(base & "3.m4s", key) & chunk("first half, "))
    while stopping == MonoTime() or stopping.seconds < 2: await sleepAsync(50)
    await s.send(chunk("second half") & "0\r\n\r\n")
    let (status, _) = await s.readResponse()
    s.close()
    return status

  let waiters = @[parked("h1", 1), parked("h1", 1), parked("h2", 49), parked("h3", 49)]
  let endless = upload()
  let nearly = finishing()
  await sleepAsync(500)
  must await(metric("hls_waiters")) == 100, "waiters: " & $await(metric("hls_waiters"))
  let steady = download(big.len div 4)           # done in about 4 s
  let crawling = download(big.len div 60)        # would take a minute
  await sleepAsync(500)
  for f in waiters: must not f.finished, "a waiter was answered early"
  echo "  holding"
  flushFile(stdout)

  proc ready(): Future[int] {.async.} =
    let c = newClient("h1")
    let r = await c.get("http://" & ingestHost & ":" & $ingestPort.int & "/readyz")
    await c.close()
    return r.status
  let patience = getMonoTime()
  while await(ready()) == 200:
    must patience.seconds < 30, "nobody stopped the server"
    await sleepAsync(50)
  stopping = getMonoTime()
  let late = await put(base & "2.m4s", "too late")
  must late == 503, "a new PUT while stopping: " & $late
  let completed = await nearly.within(15_000, "the PUT that ends in time")
  must completed == 201, "a PUT that ended 2 s after the signal: " & $completed
  await all(waiters).within(15_000, "the parked reloads")
  must refused == 100, "answered: " & $refused
  echo "  100 parked reloads answered 503, ", formatFloat(stopping.seconds, ffDecimal, 1),
    " s after the signal; the endless PUT was ", await endless.within(15_000, "the PUT")
  let size = await steady.within(20_000, "the steady download")
  must size == big.len, "the steady download ended at " & $size
  # The server gives up 14 s after the signal at the latest: 5 s for uploads and the two
  # shutdownGrace of 1 and 4 s, each up to 2 s late. Then what is left in the socket
  # buffers need not be read at a crawl.
  await sleepAsync(max(0, 15_000 - int(stopping.seconds * 1000)))
  hurry = true
  let part = await crawling.within(20_000, "the crawling download")
  must part < big.len, "the crawling download cannot have finished"
  echo "  a 4 s download finished whole; one of a minute was cut at ", part, " of ",
    big.len, " bytes, visibly short"

# --- timelines across restarts ---------------------------------------------------

proc dump() {.async.} =
  ## The DVR playlists as JSON, for `compare`.
  let api = await connect("h2")
  var all = newJObject()
  let master = await api.fetch("h2", play("master.m3u8?dvr=1"))
  must master.status == 200, "master playlist: " & $master.status
  for v in variantsOf(master.body):
    let variant = v.split('/')[0]
    all[variant] = %(await api.media("h2", variant, "?dvr=1"))
  await api.close()
  echo all

proc compare(file: string, discontinuities, more: int) {.async.} =
  ## Every segment in `file` must still be there, unchanged, with `discontinuities`
  ## new ones (-1: any number) after them and at least `more` new segments. Waits for
  ## those.
  let old = parseFile(file)
  let api = await connect("h2", 60_000)
  for variant, before in old:
    let was = before.to(Media)
    let began = getMonoTime()
    var now: Media
    while true:
      now = await api.media("h2", variant, "?dvr=1")
      if now.last.msn >= was.last.msn + more: break
      must began.seconds < 40, variant & " does not go on"
      await sleepAsync(500)
    must now.entries.len >= was.entries.len, "segments are gone"
    for i, e in was.entries:
      must now.entries[i] == e, variant & ": segment " & $e.msn & " changed"
    var fresh = 0
    for i, e in now.entries:
      must e.msn == now.entries[0].msn + i, "sequence"
      if i >= was.entries.len:
        discard await api.checkObject("h2", variant, e.uri, onDisk = true)
        if e.discontinuity: inc fresh
    for e in was.entries:
      discard await api.checkObject("h2", variant, e.uri, onDisk = true)
    must discontinuities < 0 or fresh == discontinuities, variant & ": " & $fresh & " new discontinuities"
    echo "  ", variant, ": ", was.entries.len, " segments kept, ",
      now.entries.len - was.entries.len, " new, ", fresh, " new discontinuities"
  await api.close()

proc follow() {.async.} =
  ## Viewers that stay through a publisher's restart: every segment once, in order.
  proc viewer(proto: string): Future[string] {.async.} =
    let api = await connect(proto)
    var msn = (await api.media(proto, "v0")).last.msn
    let first = msn
    let began = getMonoTime()
    var after = -1
    while after < 3:
      must began.seconds < 90, proto & ": no new run of the publisher"
      let m = await api.nextMedia(proto, "v0", msn + 1)
      for e in m.entries:
        if e.msn <= msn: continue
        must e.msn == msn + 1, proto & ": missed segment " & $(msn + 1)
        discard await api.checkObject(proto, "v0", e.uri)
        msn = e.msn
        if e.discontinuity:
          must after < 0, proto & ": a second discontinuity"
          after = 0
        elif after >= 0: inc after
    await api.close()
    return proto & " " & $(msn - first)
  let done = await all(protos.mapIt(viewer(it)))
  echo "  viewers carried on across the restart, segments seen: ", done.join(", ")

# --- helpers for the scripts -----------------------------------------------------

var stallFor = ""             ## relay: the stream whose next upload to stop half-way
var stalled = newFuture[void]("stalled")

proc relay(rate: int) {.async.} =
  ## A slow road to the ingest port, `rate` bytes per second and connection, that can
  ## leave an upload stuck in the middle. See `cut`.
  proc forward(a, b: AsyncSocket) {.async.} =
    var stream = ""
    var passed = 0
    while true:
      let part = await a.recv(8192)
      if part.len == 0: return
      await b.send(part)
      await sleepAsync(max(1, part.len * 1000 div rate))
      if part.startsWith("PUT /ingest/"):
        # Only the largest rendition: half-way through one of its segments there is
        # plenty left to lose.
        let path = part.split({' ', '/'})
        stream = if path[4] == "v0": path[3] else: ""
        passed = 0
      passed += part.len
      if stream.len > 0 and stream == stallFor and passed > 100_000:
        stallFor = ""
        stalled.complete()
        await sleepAsync(2000)          # by now the publisher is dead
        return
  proc back(b, a: AsyncSocket) {.async.} =
    while true:
      let part = await b.recv(8192)
      if part.len == 0: return
      await a.send(part)
  proc serve(client: AsyncSocket) {.async.} =
    # Both directions end together, and nobody listening means nobody answers, as
    # without a relay.
    try:
      let server = await rawConnect()
      defer: server.close()
      await (forward(client, server) or back(server, client))
    except CatchableError: discard
    client.close()
  proc control(client: AsyncSocket) {.async.} =
    stallFor = await client.recvLine()
    stalled = newFuture[void]("stalled")
    await stalled
    await client.send("stalled\n")
    client.close()
  proc accepting(port: int, handler: proc (s: AsyncSocket): Future[void]) {.async.} =
    let listener = newAsyncSocket(buffered = false)
    listener.setSockOpt(OptReuseAddr, true)
    listener.bindAddr(Port(port))
    listener.listen()
    while true: asyncCheck handler(await listener.accept())
  await accepting(8080, serve) or accepting(8081, control)

proc cut(host: string) {.async.} =
  ## Returns once the relay has an upload of our stream stuck in the middle.
  let s = await rawConnect(host, Port(8081))
  await s.send(target & "\n")
  let answer = await s.recvLine().within(20_000, "an upload to stop")
  must answer == "stalled", "relay: " & answer
  s.close()
  echo "stalled"

proc reachable() {.async.} =
  let api = await connect("h2")
  let master = await api.fetch("h2", play("master.m3u8"))
  must master.status == 200, "master playlist: " & $master.status
  for v in variantsOf(master.body):
    let variant = v.split('/')[0]
    discard await api.checkObject("h2", variant, (await api.media("h2", variant)).last.uri)
  await api.close()

const usage = """verify COMMAND
  walk                    fetch and check everything the playlists name
  access                  keys, tokens, traversal, size limit
  gate                    a playlist before its segment; reloads that expire
  seed                    publish one segment
  unsaved WHY             uploads while the disk takes nothing
  retention               what leaves the DVR and what expires; the limits of a stream
  reload                  blocking reloads on a live stream
  load                    VIEWERS viewers for SECONDS seconds
  hold                    parked reloads, downloads and an upload across a SIGTERM
  dump                    print the DVR playlists as JSON
  compare FILE N M        what `dump` printed, N discontinuities (or any)
                          and M segments later
  follow                  watch through a restart of the publisher
  metric NAME             print one metric
  reachable               is there something to play?
  relay BYTES_PER_SECOND  listen on 8080 and forward to the ingest port
  cut HOST                have the relay at HOST stop an upload half-way"""

proc main() {.async.} =
  let args = commandLineParams()
  if args.len == 0: quit usage
  case args[0]
  of "walk": await walk()
  of "access": await access()
  of "gate": await gate()
  of "seed": await seed()
  of "unsaved": await unsaved(args[1])
  of "retention": await retention()
  of "reload": await reload()
  of "load": await load()
  of "load-worker":
    await loadWorker(parseInt(args[1]), parseInt(args[2]), parseInt(args[3]))
  of "hold": await hold()
  of "dump": await dump()
  of "compare":
    await compare(args[1], if args[2] == "any": -1 else: parseInt(args[2]),
                  parseInt(args[3]))
  of "follow": await follow()
  of "metric": echo await metric(args[1])
  of "relay": await relay(parseInt(args[1]))
  of "cut": await cut(args[1])
  of "reachable": await reachable()
  else: quit usage

try: waitFor main()
except CatchableError as e:
  echo "FAIL ", commandLineParams().join(" "), ": ", e.msg.split("\nAsync traceback")[0]
  quit 1
