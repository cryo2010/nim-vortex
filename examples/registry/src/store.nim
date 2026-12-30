## The on-disk store. Blocking file I/O: call it from `req.blocking` bodies, the
## housekeeping threads or the offline commands, never from an event loop.
##
##   lock                                       held (fcntl) by the one process using the store
##   tmp/                                       files not renamed into place yet
##   uploads/<id>/{data,state}                  upload sessions, see uploads.nim
##   blobs/<alg>/<2 hex>/<hex>                  every blob and manifest, one copy each
##   repos/<name>/_blobs/<alg>/<hex>            empty: this blob is visible in <name>
##   repos/<name>/_manifests/<alg>/<hex>        its media type: this manifest is visible
##   repos/<name>/_tags/<tag>                   the manifest digest
##   repos/<name>/_referrers/<alg>/<hex>/<d>    descriptor of manifest <d>, whose subject is <hex>
##
## Order makes it crash-safe. Content is in place before a marker names it, and a
## manifest's marker is written only when everything it references is visible,
## its tags after that. Removal goes the other way round.

import std/[os, posix, json, strutils, algorithm, locks, hashes]
import ./content, ./fsutil
from vortex/clientjson import parseClientJson

type
  ManifestInfo* = object
    found*: bool
    digest*: Digest
    mediaType*: string
    size*: int64

  Refusal* = object
    ## Why a request was turned down, as the spec's error code. `status` 0 means
    ## that it was not.
    status*: int
    code*, message*: string

  PutResult* = object
    refusal*: Refusal
    digest*: Digest
    subject*: string          ## the manifest's `subject` digest, "" without one

  Page* = object
    refusal*: Refusal
    items*: seq[string]
    next*: string             ## `last` of the next page, "" on the final one

const
  ociManifest* = "application/vnd.oci.image.manifest.v1+json"
  ociIndex* = "application/vnd.oci.image.index.v1+json"
  dockerManifest* = "application/vnd.docker.distribution.manifest.v2+json"
  dockerList* = "application/vnd.docker.distribution.manifest.list.v2+json"
  maxPageTags* = 1000
  maxPageBytes = 4 * 1024 * 1024      ## of one page of referrers

  # Layers that a client is told to fetch from elsewhere, so they may be missing.
  foreignLayers = ["application/vnd.oci.image.layer.nondistributable.v1.tar",
                   "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
                   "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
                   "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"]

var
  rootDir: string                     ## set once by openStore, then read only
  lockFd: cint = -1
  repoLocks: array[64, Lock]          ## by repository name

proc root(): string = {.gcsafe.}: rootDir
proc tmpDir*(): string = root() / "tmp"
proc uploadsDir*(): string = root() / "uploads"

proc blobPath*(d: Digest): string =
  root() / "blobs" / $d.alg / d.hex.substr(0, 1) / d.hex

proc reposDir(): string = root() / "repos"
proc repoDir(repo: string): string = reposDir() / repo
proc blobMark(repo: string, d: Digest): string =
  repoDir(repo) / "_blobs" / $d.alg / d.hex
proc manifestMark(repo: string, d: Digest): string =
  repoDir(repo) / "_manifests" / $d.alg / d.hex
proc tagsDir(repo: string): string = repoDir(repo) / "_tags"
proc referrersDir(repo: string, subject: Digest): string =
  repoDir(repo) / "_referrers" / $subject.alg / subject.hex

proc fileName(d: Digest): string = $d.alg & "-" & d.hex
proc parseFileName(s: string, d: var Digest): bool =
  s.replace('-', ':').parseDigest(d)

proc refuse*(status: int, code, message: string): Refusal =
  Refusal(status: status, code: code, message: message)

template withRepoLock(repo: string, body: untyped) =
  ## Changes to one repository's manifests, tags and visibility markers are made
  ## one at a time: a blob must not vanish between a manifest's check and its
  ## marker.
  {.gcsafe.}:
    withLock(repoLocks[hash(repo) and repoLocks.high]): body

# --- opening -----------------------------------------------------------------

proc openStore*(dir: string): bool =
  ## Create the store if needed and take its lock, which lasts as long as the
  ## process. False if another process has it.
  rootDir = dir.absolutePath
  createDir(rootDir)
  lockFd = openFile(rootDir / "lock", O_RDWR or O_CREAT)
  var request = Tflock(l_type: cshort(F_WRLCK), l_whence: cshort(SEEK_SET))
  if fcntl(lockFd, F_SETLK, addr request) != 0: return false
  for l in repoLocks.mitems: initLock(l)
  for sub in ["tmp", "uploads", "blobs", "repos"]: ensureDir(rootDir / sub)
  for kind, path in walkDir(tmpDir()):     # left by a crash, never visible
    if kind == pcFile: discard removeDurably(path)
  true

# --- blobs -------------------------------------------------------------------

proc blobSize*(repo: string, d: Digest): int64 =
  ## -1 unless the blob is visible in `repo`.
  if not fileExists(blobMark(repo, d)): return -1
  fileSize(blobPath(d))

proc showBlob*(repo: string, d: Digest) =
  let mark = blobMark(repo, d)
  ensureDir(mark.parentDir)
  touch(mark)

proc adoptBlob*(source: string, repo: string, d: Digest) =
  ## Move a finished, flushed file whose content hashes to `d` into the store.
  ## An existing copy is replaced by this one, which has the same bytes.
  let dest = blobPath(d)
  ensureDir(dest.parentDir)
  renameOver(source, dest)
  syncDir(dest.parentDir)
  showBlob(repo, d)

iterator repositories*(): string =
  ## Every repository name. A repository can hold others below it.
  var pending = @[""]
  while pending.len > 0:
    let name = pending.pop()
    var isRepo = false
    for kind, sub in walkDir(reposDir() / name, relative = true):
      if kind != pcDir: continue
      if sub[0] == '_': isRepo = true
      else: pending.add(if name.len > 0: name & "/" & sub else: sub)
    if isRepo: yield name

proc mountBlob*(repo, source: string, d: Digest): bool =
  ## Make a blob that is visible in `source` visible in `repo`. With no `source`
  ## any repository will do: every user may read them all.
  if source.len > 0:
    if blobSize(source, d) < 0: return false
  else:
    block search:
      for other in repositories():
        if blobSize(other, d) >= 0: break search
      return false
  showBlob(repo, d)
  true

# --- manifests ---------------------------------------------------------------

type
  Descriptor = object
    mediaType: string
    digest: Digest
    size: int64

  Manifest = object
    isIndex: bool
    blobs: seq[Descriptor]      ## config and layers, foreign layers left out
    children: seq[Descriptor]   ## the manifests of an index
    subject: string
    artifactType: string
    annotations: JsonNode

proc parseDescriptor(n: JsonNode, what: string): Descriptor =
  template bad(why: string) = raise newException(ValueError, what & ": " & why)
  if n == nil or n.kind != JObject: bad("not a descriptor")
  let size = n{"size"}
  if size == nil or size.kind != JInt or size.getBiggestInt < 0:
    bad("size is missing or invalid")
  if not n{"digest"}.getStr.parseDigest(result.digest):
    bad("digest is missing, malformed or of an unsupported algorithm")
  result.size = size.getBiggestInt
  result.mediaType = n{"mediaType"}.getStr

proc parseManifest(body, mediaType: string): Manifest =
  ## Raises ValueError with the reason the manifest is refused for.
  let n = try: parseClientJson(body)
          except CatchableError: raise newException(ValueError, "not valid JSON")
  if n.kind != JObject: raise newException(ValueError, "not a JSON object")
  if n{"schemaVersion"}.getInt != 2:
    raise newException(ValueError, "schemaVersion must be 2")
  let own = n{"mediaType"}.getStr
  if own.len > 0 and own != mediaType:
    raise newException(ValueError, "mediaType differs from the Content-Type")
  result.isIndex = mediaType in [ociIndex, dockerList]
  if result.isIndex:
    let children = n{"manifests"}
    if children == nil or children.kind != JArray:
      raise newException(ValueError, "manifests is missing")
    for i, child in children.elems:
      result.children.add parseDescriptor(child, "manifests[" & $i & "]")
  else:
    result.blobs.add parseDescriptor(n{"config"}, "config")
    let layers = n{"layers"}
    if layers == nil or layers.kind != JArray:
      raise newException(ValueError, "layers is missing")
    for i, layer in layers.elems:
      let d = parseDescriptor(layer, "layers[" & $i & "]")
      if d.mediaType notin foreignLayers: result.blobs.add d
  if n.hasKey("subject"):
    result.subject = $parseDescriptor(n["subject"], "subject").digest
  result.artifactType = n{"artifactType"}.getStr
  if result.artifactType.len == 0 and not result.isIndex:
    result.artifactType = n{"config", "mediaType"}.getStr
  let annotations = n{"annotations"}
  if annotations != nil and annotations.kind == JObject:
    result.annotations = annotations

proc resolveManifest*(repo, reference: string): ManifestInfo =
  ## Look a manifest up by tag or digest.
  var digest: Digest
  if reference.validTag:
    var content: string
    if not readSmall(tagsDir(repo) / reference, content) or
        not content.parseDigest(digest): return
  elif not reference.parseDigest(digest): return
  if not readSmall(manifestMark(repo, digest), result.mediaType): return
  result.digest = digest
  result.size = fileSize(blobPath(digest))
  result.found = result.size >= 0

proc missingContent(repo: string, m: Manifest): Refusal =
  for b in m.blobs:
    let size = blobSize(repo, b.digest)
    if size < 0:
      return refuse(400, "MANIFEST_BLOB_UNKNOWN", "blob unknown: " & $b.digest)
    if size != b.size:
      return refuse(400, "MANIFEST_INVALID", "size of " & $b.digest & " is " &
        $size & ", not " & $b.size)
  for c in m.children:
    if not fileExists(manifestMark(repo, c.digest)):
      return refuse(400, "MANIFEST_BLOB_UNKNOWN", "manifest unknown: " & $c.digest)

proc putManifest*(repo, reference, contentType, body: string,
                  extraTags: seq[string]): PutResult =
  ## `reference` and `extraTags` are validated by the caller.
  var wanted: Digest
  let byDigest = reference.parseDigest(wanted)
  let digest = digestOf(body, if byDigest: wanted.alg else: sha256Alg)
  if byDigest and digest != wanted:
    return PutResult(refusal: refuse(400, "DIGEST_INVALID",
      "the manifest's digest is " & $digest))
  if contentType notin [ociManifest, ociIndex, dockerManifest, dockerList]:
    return PutResult(refusal: refuse(400, "MANIFEST_INVALID",
      "unsupported media type"))
  var m: Manifest
  try: m = parseManifest(body, contentType)
  except ValueError as e:
    return PutResult(refusal: refuse(400, "MANIFEST_INVALID", e.msg))

  result.digest = digest
  result.subject = m.subject
  let path = blobPath(digest)
  ensureDir(path.parentDir)
  replaceFile(path, body, tmpDir())
  var tags = extraTags
  if not byDigest: tags.add reference
  withRepoLock(repo):
    result.refusal = missingContent(repo, m)
    if result.refusal.status != 0: return
    if m.subject.len > 0:
      # Before the marker: a listing shows only entries whose manifest is visible.
      var subject: Digest
      discard m.subject.parseDigest(subject)
      let entry = %*{"mediaType": contentType, "size": body.len,
                     "digest": $digest}
      if m.artifactType.len > 0: entry["artifactType"] = %m.artifactType
      if m.annotations != nil: entry["annotations"] = m.annotations
      let dir = referrersDir(repo, subject)
      ensureDir(dir)
      replaceFile(dir / digest.fileName, $entry, tmpDir())
    let mark = manifestMark(repo, digest)
    ensureDir(mark.parentDir)
    replaceFile(mark, contentType, tmpDir())
    if tags.len > 0: ensureDir(tagsDir(repo))
    for tag in tags: replaceFile(tagsDir(repo) / tag, $digest, tmpDir())

proc removeTag(repo, tag: string): bool = removeDurably(tagsDir(repo) / tag)

proc deleteManifest*(repo, reference: string): Refusal =
  ## A tag removes only itself; a digest removes the manifest and its tags.
  withRepoLock(repo):
    let info = resolveManifest(repo, reference)
    if not info.found:
      return refuse(404, "MANIFEST_UNKNOWN", "manifest unknown")
    if reference.validTag:
      discard removeTag(repo, reference)
      return
    for kind, tag in walkDir(tagsDir(repo), relative = true):
      var target: string
      if readSmall(tagsDir(repo) / tag, target) and target == $info.digest:
        discard removeTag(repo, tag)
    var body: string
    discard readSmall(blobPath(info.digest), body)
    discard removeDurably(manifestMark(repo, info.digest))
    var subject: Digest
    if parseJson(body){"subject", "digest"}.getStr.parseDigest(subject):
      discard removeDurably(referrersDir(repo, subject) / info.digest.fileName)

iterator manifests*(repo: string): Digest =
  for alg in HashAlg:
    for kind, hex in walkDir(repoDir(repo) / "_manifests" / $alg, relative = true):
      yield Digest(alg: alg, hex: hex)

proc referencedBlobs*(repo: string, d: Digest): seq[Digest] =
  ## The blobs manifest `d` of `repo` needs.
  var mediaType, body: string
  if not readSmall(manifestMark(repo, d), mediaType) or
      not readSmall(blobPath(d), body): return
  for b in parseManifest(body, mediaType).blobs: result.add b.digest

proc deleteBlob*(repo: string, d: Digest): Refusal =
  ## Hide the blob from `repo`; `registry gc` frees the space. A blob that a
  ## manifest of the repository needs stays.
  withRepoLock(repo):
    if blobSize(repo, d) < 0:
      return refuse(404, "BLOB_UNKNOWN", "blob unknown to repository")
    for m in manifests(repo):
      if d in referencedBlobs(repo, m):
        return refuse(405, "UNSUPPORTED",
          "manifest " & $m & " references this blob: delete that first")
    discard removeDurably(blobMark(repo, d))

# --- listings ----------------------------------------------------------------

proc listTags*(repo: string, limit: int, last: string): Page =
  if not dirExists(repoDir(repo) / "_blobs") and
      not dirExists(repoDir(repo) / "_manifests"):
    result.refusal = refuse(404, "NAME_UNKNOWN", "repository name not known to registry")
    return
  for kind, tag in walkDir(tagsDir(repo), relative = true):
    if tag > last: result.items.add tag
  result.items.sort()
  if result.items.len > limit:
    result.items.setLen(limit)
    if limit > 0: result.next = result.items[^1]

proc listReferrers*(repo: string, subject: Digest, artifactType, last: string): Page =
  ## Descriptors as JSON text, as many as fit into one page.
  var names: seq[string]
  let dir = referrersDir(repo, subject)
  for kind, name in walkDir(dir, relative = true):
    if name > last: names.add name
  names.sort()
  var size = 0
  for name in names:
    var digest: Digest
    var entry: string
    if not name.parseFileName(digest) or
        not fileExists(manifestMark(repo, digest)) or
        not readSmall(dir / name, entry): continue
    if artifactType.len > 0 and
        parseJson(entry){"artifactType"}.getStr != artifactType: continue
    if result.items.len > 0 and size + entry.len > maxPageBytes: return
    size += entry.len
    result.items.add entry
    result.next = name
  result.next = ""

# --- garbage collection ------------------------------------------------------

type GcStats* = object
  hidden*: int                ## blobs no manifest of their repository uses
  removed*: int               ## files deleted from blobs/
  bytes*: int64

proc collectGarbage*(minAge: int64, dryRun: bool): GcStats =
  ## Offline only: the caller holds the store lock. Hide blobs that no manifest
  ## of their repository needs and that were pushed at least `minAge` seconds ago
  ## (a push may have been interrupted before its manifest), then delete every
  ## file no repository shows.
  var used: seq[string]
  for repo in repositories():
    var needed: seq[Digest]
    for m in manifests(repo):
      used.add blobPath(m)
      needed.add referencedBlobs(repo, m)
    needed.sort(proc (a, b: Digest): int = cmp($a, $b))
    for alg in HashAlg:
      for kind, hex in walkDir(repoDir(repo) / "_blobs" / $alg, relative = true):
        let d = Digest(alg: alg, hex: hex)
        let isNeeded = needed.binarySearch(d,
          proc (a, b: Digest): int = cmp($a, $b)) >= 0
        if isNeeded or age(blobMark(repo, d)) < minAge:
          used.add blobPath(d)
          continue
        inc result.hidden
        if not dryRun: discard removeDurably(blobMark(repo, d))
    for path in walkDirRec(repoDir(repo) / "_referrers"):   # left by a crash
      var d: Digest
      if path.extractFilename.parseFileName(d) and
          not fileExists(manifestMark(repo, d)) and not dryRun:
        discard removeDurably(path)
  used.sort()
  for path in walkDirRec(root() / "blobs"):
    if used.binarySearch(path) >= 0: continue
    inc result.removed
    result.bytes += fileSize(path)
    if not dryRun: discard removeDurably(path)
