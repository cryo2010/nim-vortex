## What a client sees, over each protocol, against the registry at REGISTRY_URL.

import ./common

proc authentication(proto: Proto) {.async.} =
  let nobody = newClient(proto, auth = "")
  await nobody.ready()
  for path in ["/v2/", "/v2/some/repo/tags/list", "/metrics"]:
    let res = await nobody.call(GET, path)
    res.expectStatus(401, "anonymous GET " & path)
    expect res.headers.get("www-authenticate").startsWith("Basic realm=\""),
      "no Basic challenge: " & res.headers.get("www-authenticate")
    expect "UNAUTHORIZED" in res.body, "401 without the spec's error body"
  (await nobody.call(POST, "/v2/some/repo/blobs/uploads/")).expectStatus(401,
    "anonymous push")
  await nobody.close()

  for auth in [basic("pusher", "wrong"), basic("nobody", "wrong"), "Bearer x"]:
    let c = newClient(proto, auth = auth)
    await c.ready()
    (await c.call(GET, "/v2/")).expectStatus(401, "a wrong password")
    await c.close()

  let writer = newClient(proto)
  let reader = newClient(proto, auth = puller())
  await writer.ready()
  await reader.ready()
  let digest = await writer.putBlob("auth/repo", "for the reader")
  let blob = "/v2/auth/repo/blobs/" & digest
  (await reader.call(GET, blob)).expectStatus(200, "a read-only user's pull")
  let session = await writer.startUpload("auth/repo")
  for (verb, path) in {POST: "/v2/auth/repo/blobs/uploads/",
                       PATCH: session, PUT: session & "?digest=" & digest, GET: session,
                       DELETE: session, PUT: "/v2/auth/repo/manifests/latest",
                       DELETE: "/v2/auth/repo/manifests/latest", DELETE: blob}:
    let res = await reader.call(verb, path)
    res.expectStatus(403, "a read-only user's " & $verb & " " & path)
    expect "DENIED" in res.body, "403 without the spec's error body"
  expect await reader.hasBlob("auth/repo", digest), "the refused DELETE worked"
  (await writer.call(DELETE, session)).expectStatus(204, "the session, still there")
  await writer.close()
  await reader.close()

proc chunked(c: Client, repo: string, seed: uint64) {.async.} =
  ## Three chunks and a rest in the PUT; a repeated chunk is refused with the state.
  const chunk = 3 * mib + 17
  const size = 3 * chunk + 12_345
  let digest = digestOfContent(seed, size)
  let url = await c.startUpload(repo)
  for i in 0 .. 2:
    let range = @{"content-range": $(i * chunk) & "-" & $((i + 1) * chunk - 1)}
    let res = await c.call(PATCH, url, content(seed, i * chunk, chunk), range)
    res.expectStatus(202, "chunk " & $i)
    expect res.uploadedBytes == (i + 1) * chunk, "Range after chunk " & $i
    let again = await c.call(PATCH, url, content(seed, i * chunk, chunk), range)
    again.expectStatus(416, "a chunk sent twice")
    expect again.uploadedBytes == (i + 1) * chunk, "Range in the 416"
  let done = await c.call(PUT, url & "?digest=" & digest,
    content(seed, 3 * chunk, 12_345), @{"content-range": $(3 * chunk) & "-" & $(size - 1)})
  done.expectStatus(201, "the closing PUT")
  let blob = "/v2/" & repo & "/blobs/" & digest
  let whole = await c.fetchDigest(blob)
  expect whole == (digest, size), "the chunked blob came back different"

  # Ranged and resumed downloads.
  for (range, bounds) in {"bytes=0-0": (0, 0), "bytes=5000000-": (5_000_000, size - 1),
                          "bytes=-777": (size - 777, size - 1),
                          "bytes=1048570-3145999": (1_048_570, 3_145_999)}:
    let (first, last) = bounds
    let part = await c.call(GET, blob, extra = @{"range": range})
    part.expectStatus(206, range)
    expect part.headers.get("content-range") == "bytes " & $first & "-" & $last & "/" & $size,
      range & " gave " & part.headers.get("content-range")
    expect part.body == content(seed, first, last - first + 1), range & " has other bytes"
  (await c.call(GET, blob, extra = @{"range": "bytes=" & $size & "-"})).expectStatus(416,
    "a range behind the end")
  var h = initHasher()
  let half = await c.open(blob)
  var got = 0
  while got < size div 2:
    let piece = await half.readChunk()
    expect piece.len > 0, "the download ended early"
    h.update(piece)
    got += piece.len
  await half.close()
  let rest = await c.call(GET, blob, extra = @{"range": "bytes=" & $got & "-",
                                               "if-range": "\"" & digest & "\""})
  rest.expectStatus(206, "resuming a download")
  h.update(rest.body)
  expect h.digest == digest, "the resumed download has other bytes"

proc sendCut*(c: Client, verb: HttpVerb, path: string, seed: uint64, size: int) {.async.} =
  ## A request whose body stops after `size` bytes without having ended. Whole
  ## 64 KiB steps: navi holds a smaller last piece back until the body goes on.
  const reason = "cut short on purpose"
  var sent = false
  try:
    if c.proto == h3:                # only a plain producer streams over h3
      let next = pieces(seed, 0, size)
      let producer: BodyProducer = proc (): string {.closure, raises: [CatchableError].} =
        result = next()
        if result.len == 0: raise newException(IOError, reason)
      discard await c.send(verb, path, producer)
    else:
      # The pause lets the bytes arrive.
      discard await c.api.request(verb, c.base & path, headers = c.headers(),
        body = pausing(pieces(seed, 0, size), 300.milliseconds, reason))
    sent = true
  except CatchableError: discard
  expect not sent, "the cut request got an answer"

proc idleUploads*(c: Client) {.async.} =
  ## Wait until no request holds an upload session.
  for _ in 1 .. 200:
    if (await c.metrics())["registry_uploads_active"] == 0: return
    await sleepAsync(50.milliseconds)
  fail("an upload is still held by a request that is gone")

proc resumed(c: Client, repo: string, seed: uint64) {.async.} =
  ## The connection dies in a chunk; a new one asks how far it got and goes on.
  const size = 9 * mib + 1
  const first = 5 * mib
  let url = await c.startUpload(repo)
  let doomed = newClient(c.proto)
  await doomed.ready()
  await doomed.sendCut(PATCH, url, seed, first)
  await doomed.close()
  await c.idleUploads()
  let state = await c.call(GET, url)
  state.expectStatus(204, "the state of a cut upload")
  let offset = state.uploadedBytes
  expect offset <= first, "the registry has more than was sent"
  if c.proto != h3: expect offset == first, "of " & $first & " bytes only " & $offset & " are kept"
  let res = await c.send(PATCH, url, pieces(seed, offset, size))
  res.expectStatus(202, "resuming an upload")
  let digest = digestOfContent(seed, size)
  (await c.call(PUT, url & "?digest=" & digest)).expectStatus(201, "finishing it")
  let back = await c.fetchDigest("/v2/" & repo & "/blobs/" & digest)
  expect back == (digest, size), "the resumed blob came back different"
  say $c.proto & ": upload cut at " & $first & " bytes, resumed at " & $offset

proc neverCommitted(c: Client, repo: string, seed: uint64) {.async.} =
  ## A body cut exactly where the content matches the digest is still not the blob.
  const size = 2 * mib
  let digest = digestOfContent(seed, size)
  let url = await c.startUpload(repo)
  for path in [url, "/v2/" & repo & "/blobs/uploads/"]:
    let doomed = newClient(c.proto)
    await doomed.ready()
    await doomed.sendCut(if path == url: PUT else: POST, path & "?digest=" & digest,
                         seed, size)
    await doomed.close()
    await c.idleUploads()
    expect not await c.hasBlob(repo, digest), "a cut upload was committed"
  let offset = (await c.call(GET, url)).uploadedBytes
  if c.proto != h3: expect offset == size, "the cut request had not arrived whole"
  let res = await c.call(PUT, url & "?digest=" & digest,
                         content(seed, offset, size - offset))
  res.expectStatus(201, "the same upload, finished properly")
  expect await c.hasBlob(repo, digest), "the finished blob is missing"
  say $c.proto & ": uploads cut at the end of the blob (" & $offset & " of " & $size &
    " bytes arrived) are not committed"

proc wrongContent(c: Client, repo: string, seed: uint64) {.async.} =
  let digest = digestOfContent(seed, 1000)
  let url = await c.startUpload(repo)
  let res = await c.call(PUT, url & "?digest=" & digest, content(seed, 0, 999) & "?")
  res.expectStatus(400, "content that does not match its digest")
  expect not await c.hasBlob(repo, digest), "wrong content was committed"
  let manifest = manifestOf(descriptor(ociConfig, digest, 1000), @[])
  let put = await c.putManifest(repo, "latest", manifest)
  expect put.status in 400 .. 499 and "BLOB_UNKNOWN" in put.body,
    "a manifest without its blobs: " & $put.status & " " & put.body
  (await c.call(GET, "/v2/" & repo & "/manifests/latest")).expectStatus(404,
    "the refused manifest")

proc protocol*() {.async.} =
  let run = digestOf($Moment.now())[7 .. 14]      # the registry may hold an earlier one
  for proto in Proto:
    await authentication(proto)
    say $proto & ": authentication"
    let c = newClient(proto)
    await c.ready()
    let repo = "verify/" & run & "/" & $proto
    let seed = uint64(1000 * (1 + ord(proto)))
    await c.chunked(repo, seed)
    say $proto & ": chunked upload, ranged and resumed download"
    await c.resumed(repo, seed + 1)
    await c.neverCommitted(repo, seed + 2)
    await c.wrongContent(repo, seed + 3)
    say $proto & ": wrong content is refused"
    await c.close()
