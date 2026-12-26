## What happens when clients vanish, files change, the disk fills up or the server
## is told to stop. Each check starts a registry of its own on a new store.

import std/[osproc, strtabs, net, streams]
from std/posix import nil
import ./common, ./protocol, ./server

const abandoned = 100       ## clients that vanish at once

proc scratch(name: string): string =
  result = env("VERIFY_DATA", "/var/lib/registry") / name
  removeDir(result)

proc storedCopies(s: Server): int =
  for _ in walkDirRec(s.data / "blobs"): inc result

proc blobFile(s: Server, digest: string): string =
  s.data / "blobs" / "sha256" / digest[7 .. 8] / digest.substr(7)

proc truncatedBody*() {.async.} =
  ## Fewer bytes than Content-Length, and a chunked body without its end, over the
  ## plaintext listener. The bytes that did arrive are the whole blob.
  let s = newServer(scratch("truncated"))
  await s.ready()
  let c = await s.client(h2)
  const size = 100_000
  let digest = digestOfContent(1, size)
  let body = content(1, 0, size)
  for i in 0 .. 3:
    let framing = if i < 2: "Content-Length: " & $(size + 1)
                  else: "Transfer-Encoding: chunked"
    let sock = newSocket()
    sock.connect("127.0.0.1", Port(s.plainPort))
    sock.send("POST /v2/a/b/blobs/uploads/?digest=" & digest & " HTTP/1.1\r\n" &
      "Host: localhost\r\nAuthorization: " & pusher() & "\r\n" & framing & "\r\n\r\n")
    if "chunked" in framing: sock.send(toHex(size, 6) & "\r\n" & body & "\r\n")
    else: sock.send(body)
    await sleepAsync(300.milliseconds)
    expect not await c.hasBlob("a/b", digest), framing & ": committed before its end"
    if i mod 2 == 1:
      # Done sending, but still there: only the framing tells that this is not all.
      discard posix.shutdown(sock.getFd, posix.SHUT_WR)
      let answer = sock.recv(12)
      expect answer in ["", "HTTP/1.1 400"], framing & ": half closed: " & answer
    sock.close()
    await c.idleUploads()
    expect not await c.hasBlob("a/b", digest), framing & ": a cut body was committed"
    expect s.storedCopies == 0, framing & ": a cut body left a blob file"
  # Gone before the answer, with the sessions half made: more at once than there are
  # workers, so that some of the requests are over when theirs is done.
  for round in 1 .. 10:
    let hasty = await s.client(h2)
    var calls: seq[Future[Response]]
    for _ in 1 .. 100: calls.add hasty.call(POST, "/v2/a/b/blobs/uploads/")
    await sleepAsync((round * 2).milliseconds)
    for call in calls: await call.cancelAndWait()
    await hasty.close()
  await sleepAsync(300.milliseconds)
  await c.idleUploads()
  await c.close()
  await s.stop()
  say "truncated bodies are not committed; clients gone before the answer hold nothing"

proc sameBlob*() {.async.} =
  ## Pairs of clients finish the same blob at the same moment.
  let s = newServer(scratch("same"))
  await s.ready()
  const size = 6 * mib
  var blobs = 0
  for (left, right) in {h1: h2, h2: h3, h3: h1, h2: h2}:
    let clients = [await s.client(left), await s.client(right)]
    for round in 0'u64 .. 4:
      let seed = 50'u64 + round + uint64(blobs) * 100
      let digest = digestOfContent(seed, size)
      proc push(c: Client, repo: string): Future[int] {.async.} =
        let url = await c.startUpload(repo)
        return (await c.send(PUT, url & "?digest=" & digest, pieces(seed, 0, size))).status
      # In one repository and in two.
      let repos = ["twin/a", if round mod 2 == 0: "twin/a" else: "twin/b"]
      let pushes = [clients[0].push(repos[0]), clients[1].push(repos[1])]
      for i, p in pushes:
        let status = await p
        expect status == 201, "push " & $i & " of the same blob got " & $status
      for i, c in clients:
        expect (await c.fetchDigest("/v2/" & repos[i] & "/blobs/" & digest)) ==
          (digest, size), "one of the pushes stored something else"
    blobs += 1
    for c in clients: await c.close()
  expect s.storedCopies == blobs * 5, "stored " & $s.storedCopies & " files for " &
    $(blobs * 5) & " blobs"
  await s.stop()
  say "the same blob pushed twice at once: both succeed, one copy (" &
    $(blobs * 5) & " pairs)"

proc replacedFile*() {.async.} =
  ## The stored file is replaced, then deleted, while clients download it.
  let s = newServer(scratch("replaced"))
  await s.ready()
  const size = 64 * mib
  let digest = digestOfContent(3, size)
  let c = await s.client(h1)
  let url = await c.startUpload("a/b")
  (await c.send(PUT, url & "?digest=" & digest, pieces(3, 0, size, mib))).expectStatus(201,
    "pushing the blob to replace")
  let path = s.blobFile(digest)
  let blob = "/v2/a/b/blobs/" & digest
  for proto in Proto:
    for deleted in [false, true]:
      copyFile(path, path & ".kept")
      let d = await s.client(proto)
      let download = await d.open(blob)
      var h = initHasher()
      let first = await download.readChunk()
      h.update(first)
      var got = first.len
      if deleted:
        (await c.call(DELETE, blob)).expectStatus(202, "deleting the blob")
        removeFile(path)
      else:
        writeFile(path & ".other", repeat('x', size))
        moveFile(path & ".other", path)
      while true:
        let piece = await download.readChunk()
        if piece.len == 0: break
        h.update(piece)
        got += piece.len
      expect got == size and h.digest == digest,
        $proto & ": the download mixed old and new bytes"
      await d.close()
      moveFile(path & ".kept", path)
      if deleted:
        (await c.call(POST, "/v2/a/b/blobs/uploads/?mount=" & digest & "&from=a/b"))
          .expectStatus(202, "mounting a deleted blob")
        let again = await c.startUpload("a/b")
        (await c.send(PUT, again & "?digest=" & digest, pieces(3, 0, size, mib)))
          .expectStatus(201, "pushing it again")
  await c.close()
  await s.stop()
  say "a file replaced or deleted during a download: all old bytes over h1, h2, h3"

proc abandon*(base: string) {.async.} =
  ## The clients to vanish, in a process of their own: open the sessions, print
  ## them, send into all of them, and be gone without a goodbye.
  var urls: seq[string]
  var clients: seq[Client]
  let opener = newClient(h2, base = base)
  for i in 0 ..< abandoned:
    urls.add await opener.startUpload("gone/" & $i)
    let c = newClient(Proto(i mod 3), base = base)
    await c.ready()
    clients.add c
  for url in urls: say url
  proc endless(c: Client, url: string, seed: uint64) {.async.} =
    # h3 streams only from a plain producer, which cannot pause: 64 MiB there.
    if c.proto == h3:
      discard await c.send(PATCH, url, pieces(seed, 0, 64 * mib))
    else:
      discard await c.api.request(PATCH, c.base & url, headers = c.headers(),
                                  body = pausing(pieces(seed, 0, 3 * mib), 1.hours))
  for i, c in clients: asyncSpawn (proc () {.async: (raises: []).} =
    try: await endless(c, urls[i], uint64(i))
    except CatchableError: discard)()
  await sleepAsync(1500.milliseconds)
  posix.exitnow(0)

proc vanished*() {.async.} =
  ## 100 clients disappear in the middle of their uploads.
  let s = newServer(scratch("vanished"), @{"REGISTRY_BODY_TIMEOUT": "5"})
  await s.ready()
  let c = await s.client(h2)
  for i in 0 ..< 60:            # every event loop and worker has opened what it keeps
    let w = await s.client(Proto(i mod 3))
    discard await w.putBlob("warm/up", $i)
    await w.close()
  await sleepAsync(500.milliseconds)
  let before = await c.metrics()
  let filesBefore = s.openFiles

  let p = startProcess(getAppFilename(), args = ["abandon", s.base],
                       options = {poStdErrToStdOut})
  var urls: seq[string]
  var peak = 0
  while p.running:
    let now = await c.metrics()
    peak = max(peak, now["registry_uploads_active"])
    await sleepAsync(50.milliseconds)
  for line in p.outputStream.lines:
    if line.startsWith("/v2/"): urls.add line
  p.close()
  expect urls.len == abandoned, "only " & $urls.len & " uploads were started"
  let gone = Moment.now()
  var now: typeof(before)
  var released = -1'i64
  while true:
    now = await c.metrics()
    if released < 0 and now["registry_uploads_active"] == 0:
      released = (Moment.now() - gone).milliseconds
    if now["registry_open_fds"] <= before["registry_open_fds"] and
        now["registry_handlers_active"] <= before["registry_handlers_active"] and
        now["registry_uploads_active"] == 0: break
    if Moment.now() - gone > 20.seconds:
      fail("still " & $now["registry_open_fds"] & " open files (" &
        $before["registry_open_fds"] & " before), " &
        $now["registry_handlers_active"] & " handlers, " &
        $now["registry_uploads_active"] & " uploads:" & s.openFiles & "\nbefore:" & filesBefore)
    await sleepAsync(100.milliseconds)
  let settled = (Moment.now() - gone).milliseconds
  expect peak > abandoned div 2, "at most " & $peak & " uploads were running at once"

  var kept, started = 0
  for i, url in urls:
    let state = await c.call(GET, url)
    state.expectStatus(204, "the session of a client that vanished")
    let offset = state.uploadedBytes
    kept += offset
    if offset > 0: inc started
    let size = offset + 1000
    let digest = digestOfContent(uint64(i), size)
    (await c.call(PUT, url & "?digest=" & digest, content(uint64(i), offset, 1000)))
      .expectStatus(201, "resuming upload " & $i & " at " & $offset)
  expect started > abandoned div 2, "only " & $started & " sessions kept any bytes"
  await c.close()
  await s.stop()
  say $abandoned & " clients vanished in mid-upload (" & $peak & " at once): " &
    $before["registry_open_fds"] & " open files before, " & $now["registry_open_fds"] &
    " after " & $settled & " ms; every upload released after " & $released &
    " ms and no handler left; all " & $urls.len &
    " sessions resumed, " & $started & " of them with bytes (" & $(kept div mib) & " MiB)"

proc limits*() {.async.} =
  ## What a client can make the registry hold: one blob's size, however it is sent,
  ## and nothing at all without a password.
  const limit = 3 * mib
  let s = newServer(scratch("limits"), @{"REGISTRY_MAX_BLOB_BYTES": $limit})
  await s.ready()
  for proto in Proto:
    let c = await s.client(proto)
    let seed = uint64(60 + ord(proto))
    let whole = await c.startUpload("a/b")
    (await c.send(PUT, whole & "?digest=" & digestOfContent(seed, limit),
                  pieces(seed, 0, limit))).expectStatus(201, "a blob of the largest size")
    # In two requests, neither of which is too large.
    let url = await c.startUpload("a/b")
    (await c.send(PATCH, url, pieces(seed, 0, 2 * mib))).expectStatus(202, "the first part")
    (await c.send(PATCH, url, pieces(seed, 2 * mib, limit + 1))).expectStatus(413,
      $proto & ": a session over the limit")
    (await c.call(GET, url)).expectStatus(404, "the session that was too large")
    await c.close()
  for kind, path in walkDir(s.data / "uploads"): fail("left behind: " & path)

  # Method names are the client's own text, and this one has no password.
  discard execCmdEx("for i in $(seq 50); do curl -s --http2 --cacert \"$REGISTRY_CA\" " &
    "-X \"M$i\" " & quoteShell(s.base & "/v2/") & "; done")
  let c = await s.client(h2)
  var sets = 0
  for name in (await c.metrics()).keys:
    if name.startsWith("registry_requests_total"): inc sets
  expect sets < 30, $sets & " sets of metric labels after 50 made-up methods"
  await c.close()
  await s.stop()
  say "a blob over the limit gets 413 over h1, h2, h3; made-up methods do not pile up"

proc expiry*() {.async.} =
  let s = newServer(scratch("expiry"), @{"REGISTRY_UPLOAD_TTL": "2"})
  await s.ready()
  let c = await s.client(h1)
  let url = await c.startUpload("a/b")
  (await c.call(PATCH, url, "some bytes")).expectStatus(202, "a chunk")
  expect dirExists(s.data / "uploads" / url.rsplit('/', 1)[1]), "no session on disk"
  await sleepAsync(5.seconds)
  (await c.call(GET, url)).expectStatus(404, "an expired upload")
  for kind, path in walkDir(s.data / "uploads"): fail("left behind: " & path)
  expect (await c.metrics())["registry_uploads_expired_total"] == 1, "expiry not counted"
  await c.close()
  await s.stop()
  say "expired uploads are cleaned up"

proc shutdown*() {.async.} =
  ## SIGTERM while one upload can finish in time and another cannot.
  let s = newServer(scratch("shutdown"), @{"REGISTRY_SHUTDOWN_GRACE": "3"})
  await s.ready()
  const size = 3 * mib
  proc upload(c: Client, url: string, seed: uint64, pause: Duration): Future[int] {.async.} =
    try:
      return (await c.api.request(PUT, c.base & url & "?digest=" & digestOfContent(seed, size),
                                  headers = c.headers(),
                                  body = pausing(pieces(seed, 0, size), pause))).status
    except CatchableError: return 0
  let quick = await s.client(h1)
  let slow = await s.client(h2)
  let quickUrl = await quick.startUpload("a/quick")
  let slowUrl = await slow.startUpload("a/slow")
  let quickDone = quick.upload(quickUrl, 1, 1500.milliseconds)
  let slowDone = slow.upload(slowUrl, 2, 1.hours)
  await sleepAsync(700.milliseconds)
  let asked = Moment.now()
  s.terminate()
  let status = await quickDone
  expect status == 201, "an upload that ends within the grace period got " & $status
  let code = await s.exited(10)
  let took = (Moment.now() - asked).milliseconds
  expect code == 0, "exit code " & $code
  expect not slowDone.finished or slowDone.read != 201, "the endless upload succeeded"
  await slowDone.cancelAndWait()       # navi would wait for the rest of the body
  await quick.close()
  await slow.close()

  s.start()
  await s.ready()
  let c = await s.client(h3)
  expect await c.hasBlob("a/quick", digestOfContent(1, size)), "the finished blob is gone"
  let state = await c.call(GET, slowUrl)
  state.expectStatus(204, "the cut upload after a restart")
  let offset = state.uploadedBytes
  expect offset == size, "of " & $size & " bytes " & $offset & " survived SIGTERM"
  (await c.call(PUT, slowUrl & "?digest=" & digestOfContent(2, size)))
    .expectStatus(201, "finishing it after a restart")
  await c.close()
  await s.stop()
  say "SIGTERM: exit 0 after " & $took & " ms, the slow upload resumed after a restart"

proc garbage*() {.async.} =
  let s = newServer(scratch("gc"))
  await s.ready()
  let c = await s.client(h2)
  proc gc(): (string, int) =
    let r = execCmdEx("registry gc --min-age=0", env = newStringTable(
      {"REGISTRY_DATA": s.data, "PATH": getEnv("PATH")}))
    (r.output, r.exitCode)
  let orphan = await c.putBlob("a/b", "nobody refers to this")
  let config = await c.putBlob("a/b", "{}")
  let layer = await c.putBlob("a/b", "a layer")
  let manifest = manifestOf(descriptor(ociConfig, config, 2),
                            @[descriptor(ociLayer, layer, 7)])
  (await c.putManifest("a/b", "latest", manifest)).expectStatus(201, "the manifest")
  let (refusal, refused) = gc()
  expect refused != 0 and "in use" in refusal, "gc ran beside the server: " & refusal
  expect await c.hasBlob("a/b", orphan), "the refused gc removed a blob"
  await c.close()
  await s.stop()
  let (output, code) = gc()
  expect code == 0, "gc failed: " & output
  expect s.storedCopies == 3, "gc left " & $s.storedCopies & " files, not 3"
  s.start()
  await s.ready()
  let after = await s.client(h2)
  expect not await after.hasBlob("a/b", orphan), "the orphan is still there"
  for digest in [config, layer]:
    expect await after.hasBlob("a/b", digest), "gc removed a blob in use"
  (await after.call(GET, "/v2/a/b/manifests/latest")).expectStatus(200, "the image after gc")
  await after.close()
  await s.stop()
  say "gc: refused beside the server, then " & output.strip

proc fullDisk*() {.async.} =
  ## The store is on a small tmpfs of its own (VERIFY_SMALL).
  let dir = env("VERIFY_SMALL", "/small") / "store"
  removeDir(dir)
  let s = newServer(dir)
  await s.ready()
  const fits = 4 * mib
  let c = await s.client(h2)
  let old = digestOfContent(1, fits)
  let url = await c.startUpload("a/b")
  (await c.send(PUT, url & "?digest=" & old, pieces(1, 0, fits))).expectStatus(201,
    "the blob that fits")
  let copies = s.storedCopies

  const large = 200 * mib
  let digest = digestOfContent(2, large)
  for proto in Proto:
    let path = (await c.startUpload("a/b")) & "?digest=" & digest
    var status = 0
    if proto == h1:
      # curl, as navi gives up on an HTTP/1.1 request it cannot send to its end.
      let r = execCmdEx("head -c " & $large & " /dev/zero 2>/dev/null | curl -s --http1.1 -T - " &
        "--cacert \"$REGISTRY_CA\" -u \"pusher:$PUSHER_PASSWORD\" -o /dev/null " &
        "-w '%{http_code}' " & quoteShell(s.base & path))
      status = parseInt(r.output.strip)
    else:
      let p = await s.client(proto)
      status = (await p.send(PUT, path, pieces(2, 0, large))).status
      await p.close()
    expect status == 507, $proto & ": a full disk gave " & $status
    await c.idleUploads()
    expect not await c.hasBlob("a/b", digest), "a partial blob is visible"
    expect s.storedCopies == copies, "a partial blob file is left"
    say $proto & ": full disk: " & $status

  # Not a byte left: opening a session and storing a manifest fail cleanly too.
  let ballast = dir.parentDir / "ballast"
  let fd = posix.open(ballast.cstring, posix.O_WRONLY or posix.O_CREAT, 0o600)
  var page: array[4096, char]
  while posix.write(fd, addr page, page.len) > 0: discard
  discard posix.close(fd)
  let opened = await c.call(POST, "/v2/a/b/blobs/uploads/")
  expect opened.status == 507, "opening an upload on a full disk gave " & $opened.status
  let manifest = manifestOf(descriptor(ociConfig, old, fits), @[])
  let put = await c.putManifest("a/b", "latest", manifest)
  expect put.status == 507, "a manifest on a full disk gave " & $put.status
  (await c.call(GET, "/v2/a/b/manifests/latest")).expectStatus(404, "its tag")
  expect (await c.fetchDigest("/v2/a/b/blobs/" & old)) == (old, fits),
    "a full disk hurt the old blob"

  removeFile(ballast)
  const later = 20 * mib
  let next = await c.startUpload("a/b")
  let laterDigest = digestOfContent(5, later)
  (await c.send(PUT, next & "?digest=" & laterDigest, pieces(5, 0, later)))
    .expectStatus(201, "a push once there is space again")
  (await c.putManifest("a/b", "latest", manifest)).expectStatus(201, "the manifest")
  await c.close()
  await s.stop()
  say "full disk: clean errors, nothing partial, recovered"
