## `kill -9` at random moments while clients push, then look at what is left: first
## the files, without the registry's help, then what a restarted registry serves.

import std/[random, sets, json]
from std/times import getTime, toUnix
import ./common, ./server

type
  Image = object
    repo, tag: string
    seeds: seq[uint64]
    sizes: seq[int]

  Acknowledged = object
    ## What the registry said it has.
    blobs: seq[(string, string)]          ## repository, digest
    manifests: seq[(string, string, string)]    ## repository, tag, digest

const pushers = 6

proc imageOf(round, pusher, turn: int): Image =
  ## The same arguments give the same image, so a retry pushes the same content.
  ## All pushers of a turn have the first layer in common.
  let common = uint64(round * 1000 + turn) * 100 + 99
  let own = common - 99 + uint64(pusher)
  result.repo = "crash/" & $(pusher mod 3)
  result.tag = "r" & $round & "t" & $turn & "p" & $pusher
  result.seeds = @[common, own]
  var sizes = initRand(int64(common))
  result.sizes = @[sizes.rand(1 .. mib)]
  sizes = initRand(int64(own))
  result.sizes.add sizes.rand(1 .. 2 * mib)

proc push(c: Client, image: Image, acks: ref Acknowledged) {.async.} =
  var layers: seq[string]
  for i, seed in image.seeds:
    let size = image.sizes[i]
    let digest = digestOfContent(seed, size)
    layers.add descriptor(ociLayer, digest, size)
    let url = await c.startUpload(image.repo)
    let half = size div 2
    (await c.send(PATCH, url, pieces(seed, 0, half))).expectStatus(202, "a chunk")
    (await c.send(PUT, url & "?digest=" & digest, pieces(seed, half, size)))
      .expectStatus(201, "a layer")
    acks.blobs.add (image.repo, digest)
  let config = "{\"tag\":\"" & image.tag & "\"}"
  let digest = await c.putBlob(image.repo, config)
  acks.blobs.add (image.repo, digest)
  let manifest = manifestOf(descriptor(ociConfig, digest, config.len), layers)
  let res = await c.putManifest(image.repo, image.tag, manifest)
  res.expectStatus(201, "a manifest")
  acks.manifests.add (image.repo, image.tag, digestOf(manifest))

proc keepPushing(c: Client, round, pusher: int, turns: ref seq[int],
                 acks: ref Acknowledged) {.async.} =
  while true:
    await c.push(imageOf(round, pusher, turns[pusher]), acks)
    inc turns[pusher]

proc files(dir: string): seq[string] =
  for path in walkDirRec(dir): result.add path

proc checkFiles(data: string): (int, int) =
  ## Every blob hashes to its name, every manifest a repository shows references
  ## only blobs that repository shows, every tag names such a manifest.
  var good: HashSet[string]
  for path in files(data / "blobs"):
    expect digestOfFile(path) == "sha256:" & path.extractFilename, "corrupt: " & path
    good.incl path.extractFilename
  for kind, repo in walkDir(data / "repos" / "crash"):
    var shown, manifests: HashSet[string]
    for mark in files(repo / "_blobs"):
      expect mark.extractFilename in good, "visible but not stored: " & mark
      shown.incl mark.extractFilename
    for mark in files(repo / "_manifests"):
      let hex = mark.extractFilename
      expect hex in good, "manifest without content: " & mark
      expect readFile(mark) == ociManifest, "torn media type: " & mark
      manifests.incl hex
      let m = parseFile(data / "blobs" / "sha256" / hex[0 .. 1] / hex)
      for part in m["layers"].getElems & m["config"]:
        expect part["digest"].getStr.substr(7) in shown,
          "manifest " & hex & " references a missing blob"
    for tag in files(repo / "_tags"):
      expect readFile(tag).strip.substr(7) in manifests, "dangling tag: " & tag
    result[1] += manifests.len
  result[0] = good.len

proc checkServed(c: Client, acks: Acknowledged) {.async.} =
  ## Nothing the registry acknowledged is lost, and every tag it lists is whole.
  for (repo, digest) in acks.blobs:
    expect await c.hasBlob(repo, digest), "an acknowledged blob is lost: " & digest
  for (repo, tag, digest) in acks.manifests:
    let res = await c.call(GET, "/v2/" & repo & "/manifests/" & tag)
    res.expectStatus(200, "an acknowledged image")
    expect digestOf(res.body) == digest, "an acknowledged image changed"
  for i in 0 .. 2:
    let repo = "crash/" & $i
    let list = await c.call(GET, "/v2/" & repo & "/tags/list")
    if list.status == 404: continue
    for tag in parseJson(list.body)["tags"]:
      let res = await c.call(GET, "/v2/" & repo & "/manifests/" & tag.getStr)
      res.expectStatus(200, "a listed tag")
      let m = parseJson(res.body)
      for part in m["layers"].getElems & m["config"]:
        expect await c.hasBlob(repo, part["digest"].getStr), "a listed image lacks a blob"

proc crashes*(points: int) {.async.} =
  let seed = parseInt(env("VERIFY_SEED", $(getTime().toUnix)))
  say "crash: " & $points & " kills, VERIFY_SEED=" & $seed
  var r = initRand(seed)
  let data = env("VERIFY_DATA", "/var/lib/registry") / "crash"
  removeDir(data)
  let s = newServer(data)
  await s.ready()
  var finished, retries = 0
  var stored: (int, int)
  for round in 1 .. points:
    let acks = new Acknowledged
    let turns = new seq[int]
    turns[] = newSeq[int](pushers)
    var clients: seq[Client]
    var pushes: seq[Future[void]]
    for i in 0 ..< pushers: clients.add await s.client(Proto(i mod 3))
    for i, c in clients: pushes.add c.keepPushing(round, i, turns, acks)
    await sleepAsync(r.rand(1 .. 300).milliseconds)
    s.kill9()
    for p in pushes: await p.cancelAndWait()   # over h3 nothing tells it that the server died
    for c in clients: await c.close()
    for n in turns[]: finished += n
    stored = checkFiles(data)

    s.start()
    await s.ready()
    let c = await s.client(h2)
    await c.checkServed(acks[])
    # The interrupted pushes again, all at once.
    let retried = new Acknowledged
    pushes.setLen(0)
    for i in 0 ..< pushers: pushes.add c.push(imageOf(round, i, turns[i]), retried)
    for p in pushes:
      await p
      inc retries
    await c.checkServed(retried[])
    await c.close()
  stored = checkFiles(data)
  await s.stop()
  var leftovers = 0
  for kind, path in walkDir(data / "uploads"): inc leftovers
  say "kill -9 at " & $points & " points among " & $finished & " finished pushes: " &
    $retries & " interrupted pushes succeeded when retried, " & $leftovers &
    " sessions left over; " & $stored[0] & " blobs re-hashed, " & $stored[1] &
    " manifests whole"
