## The store and the upload sessions without a server.

import std/[unittest, os, strutils, random, times]
import content, fsutil, store, uploads, auth

let dir = getTempDir() / "vortex-registry-test-" & $getCurrentProcessId()
doAssert openStore(dir)

proc randomText(r: var Rand, size: int): string =
  for _ in 1 .. size: result.add char(r.rand(255))

proc push(repo, data: string): Digest =
  var w = createUpload(repo, sha256Alg)
  result = digestOf(data)
  doAssert w.commit(data, result)

proc blobRef(d: Digest, size: int): string =
  "{\"mediaType\":\"application/octet-stream\",\"digest\":\"" & $d & "\",\"size\":" &
    $size & "}"

proc manifest(config: Digest, size: int, extra = ""): string =
  "{\"schemaVersion\":2,\"mediaType\":\"" & ociManifest & "\",\"config\":" &
    blobRef(config, size) & ",\"layers\":[]" & extra & "}"

suite "names and digests":
  test "repository names follow the spec's grammar":
    for good in ["a", "a/b", "library/nginx", "a.b", "a_b", "a__b", "a---b", "0/1"]:
      check good.validName
    for bad in ["", "/", "a/", "/a", "a//b", "A", "a..b", "a___b", "a.-b", ".a", "a-",
                "../a", "a/../b", "a\0b", "_blobs", "a/_tags", repeat('a', 256)]:
      check not bad.validName

  test "tags and digests cannot leave their directory":
    for good in ["latest", "v1.2-3_x", "_", repeat('a', 128)]: check good.validTag
    for bad in ["", ".", "..", "-a", "a/b", "a:b", repeat('a', 129)]: check not bad.validTag
    var d: Digest
    check ("sha256:" & repeat('a', 64)).parseDigest(d)
    check ("sha512:" & repeat('0', 128)).parseDigest(d)
    for bad in ["", "sha256:", "sha256:" & repeat('A', 64), "sha256:" & repeat('a', 63),
                "md5:" & repeat('a', 32), "sha256:../" & repeat('a', 61)]:
      check not bad.parseDigest(d)

suite "resumable hash":
  test "known values":
    check $digestOf("abc") ==
      "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check digestOf("abc", sha512Alg).hex.startsWith("ddaf35a193617abacc417349ae204131")

  test "saved and restored at any point, the digest is the same":
    var r = initRand(1)
    for alg in HashAlg:
      let data = r.randomText(5000)
      let whole = digestOf(data, alg)
      for _ in 1 .. 200:
        var h = initHash(alg)
        var at = 0
        while at < data.len:
          let n = min(r.rand(1 .. 400), data.len - at)
          h.update(data.toOpenArray(at, at + n - 1))
          h = h.serialize.deserializeHash
          at += n
        check h.digest == whole

suite "files":
  test "a replaced file is always the old one or the new one":
    # kill -9 rarely falls between the creation of a file and its content.
    var writer: Thread[string]
    createThread(writer, proc (path: string) {.thread.} =
      for i in 1 .. 300: replaceFile(path, repeat(chr(ord('a') + i mod 26), 2000), tmpDir())
    , dir / "replaced")
    var torn, seen = 0
    while writer.running:
      var content: string
      if readSmall(dir / "replaced", content):
        inc seen
        if content.len != 2000 or content != repeat(content[0], 2000): inc torn
      elif seen > 0: inc torn
    joinThread writer
    check seen > 0 and torn == 0

suite "upload sessions":
  test "one writer at a time, and the next one goes on where it stopped":
    var w = createUpload("up/one", sha256Alg)
    let id = w.id
    check openUpload("up/one", id).status == osBusy
    w.append("hello ")
    w.suspend("wor")
    check uploadOffset("up/one", id) == 9
    check openUpload("up/other", id).status == osUnknown
    var again = openUpload("up/one", id)
    check again.status == osClaimed
    check again.writer.commit("ld", digestOf("hello world"))
    check blobSize("up/one", digestOf("hello world")) == 11
    check openUpload("up/one", id).status == osUnknown
    check claimedUploads() == 0

  test "bytes behind the saved offset, from a killed server, do not count":
    var w = createUpload("up/killed", sha256Alg)
    let id = w.id
    w.suspend("saved")
    let f = open(uploadsDir() / id / "data", fmAppend)
    f.write("not saved")
    f.close()
    var again = openUpload("up/killed", id)
    check again.writer.offset == 5
    check again.writer.commit("!", digestOf("saved!"))
    check readFile(blobPath(digestOf("saved!"))) == "saved!"

  test "a session whose state file a power cut left empty is unknown, not an error":
    var w = createUpload("up/torn", sha256Alg)
    let id = w.id
    w.suspend("x")
    for torn in ["", "{", "{}", "[]", "{\"repo\":\"up/torn\",\"offset\":1,\"hash\":\"\"}"]:
      writeFile(uploadsDir() / id / "state", torn)
      check openUpload("up/torn", id).status == osUnknown
      check uploadOffset("up/torn", id) == -1
    check claimedUploads() == 0
    check sweepUploads(0) == 1

  test "wrong content is not stored":
    var w = createUpload("up/wrong", sha256Alg)
    check not w.commit("a", digestOf("b"))
    check blobSize("up/wrong", digestOf("b")) == -1
    check not dirExists(uploadsDir() / w.id)

  test "the sweeper leaves claimed and recent sessions":
    var w = createUpload("up/sweep", sha256Alg)
    let id = w.id
    check sweepUploads(0) == 0
    w.suspend("x")
    check sweepUploads(1000) == 0
    check sweepUploads(0) == 1
    check uploadOffset("up/sweep", id) == -1

suite "manifests":
  let config = push("img/a", "{}")

  test "references must exist, in this repository, with the right size":
    let body = manifest(config, 2)
    check putManifest("img/a", "v1", ociManifest, body, @[]).refusal.status == 0
    check putManifest("img/b", "v1", ociManifest, body, @[]).refusal.status in 400 .. 499
    check putManifest("img/a", "v2", ociManifest, manifest(config, 3),
                      @[]).refusal.status in 400 .. 499
    check resolveManifest("img/a", "v1").digest == digestOf(body)
    check not resolveManifest("img/a", "v2").found
    check deleteBlob("img/a", config).status == 405

  test "tags are listed in order and in pages":
    let body = manifest(config, 2)
    discard putManifest("img/a", "v1", ociManifest, body, @["b", "a", "c"])
    let first = listTags("img/a", 2, "")
    check first.items == @["a", "b"]
    check listTags("img/a", 2, first.next).items == @["c", "v1"]
    check listTags("img/a", 2, "c").next == ""

  test "referrers appear and disappear with their manifest":
    let subject = digestOf(manifest(config, 2))
    let body = manifest(config, 2, ",\"subject\":" & blobRef(subject, 1))
    let put = putManifest("img/a", $digestOf(body), ociManifest, body, @[])
    check put.subject == $subject
    check listReferrers("img/a", subject, "", "").items.len == 1
    check listReferrers("img/a", subject, "other/type", "").items.len == 0
    check deleteManifest("img/a", $digestOf(body)).status == 0
    check listReferrers("img/a", subject, "", "").items.len == 0

  test "garbage collection keeps what an image needs and what is recent":
    let orphan = push("img/a", "orphan")
    check collectGarbage(1000, dryRun = false).hidden == 0
    let planned = collectGarbage(0, dryRun = true)
    check planned.hidden > 0 and blobSize("img/a", orphan) == 6
    check collectGarbage(0, dryRun = false) == planned
    check blobSize("img/a", orphan) == -1
    check not fileExists(blobPath(orphan))
    check blobSize("img/a", config) == 2
    check resolveManifest("img/a", "v1").found

  test "a blob pushed or mounted again counts as recent":
    for again in [true, false]:
      let old = push("img/again", "pushed twice")
      let mark = dir / "repos/img/again/_blobs/sha256" / old.hex
      setLastModificationTime(mark, getTime() - initDuration(hours = 48))
      if again: discard push("img/again", "pushed twice")
      else: check mountBlob("img/again", "img/again", old)
      discard collectGarbage(3600, dryRun = false)
      check blobSize("img/again", old) == 12

suite "users":
  test "roles and passwords":
    loadUsers("# comment\n\n" & userLine("ann", readWrite, "pass:word") & "\n" &
              userLine("bob", readOnly, "x") & "\n")
    var c: Credentials
    check parseBasic("Basic YW5uOnBhc3M6d29yZA==", c)        # ann:pass:word
    check c.name == "ann" and c.password == "pass:word"
    check knownRole(c) == noAccess
    check verify(c) == readWrite
    check knownRole(c) == readWrite
    check verify(Credentials(name: "ann", password: "x")) == noAccess
    check verify(Credentials(name: "bob", password: "x")) == readOnly
    check verify(Credentials(name: "eve", password: "x")) == noAccess
    for bad in ["", "Basic", "Basic !!", "Bearer x", "Basic " & "Ong="]:   # ":x"
      check not parseBasic(bad, c)

  test "a users file that is not understood is refused":
    for bad in ["", "ann", "ann:rw:plain", "ann:admin:pbkdf2-sha256$1$00$00"]:
      expect ValueError: loadUsers(bad)

removeDir(dir)
