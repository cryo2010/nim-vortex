## OCI image layouts on disk: made up for the tools to push, and compared with
## what they pulled.

import std/[json, algorithm]
import ./common

type Descriptor = object
  text, digest: string

proc store(dir, data: string): string =
  result = digestOf(data)
  writeFile(dir / "blobs" / "sha256" / result.substr(7), data)

proc makeLayer(dir: string, seed: uint64, size: int): tuple[digest: string, size: int] =
  ## An uncompressed tar with one file of `size` bytes, written in pieces.
  proc octal(value, width: int): string = toOct(value, width - 1) & "\0"
  var header = "data-" & $seed
  header.add repeat('\0', 100 - header.len)
  header.add octal(0o644, 8) & octal(0, 8) & octal(0, 8) & octal(size, 12) &
    octal(0, 12)
  let sumAt = header.len
  header.add "        0" & repeat('\0', 100) & "ustar\x0000"
  header.add repeat('\0', 512 - header.len)
  var sum = 0
  for ch in header: sum += ord(ch)
  let sumText = toOct(sum, 6) & "\0 "
  for i, ch in sumText: header[sumAt + i] = ch

  let path = dir / "layer.tmp"
  let f = open(path, fmWrite)
  var h = initHasher()
  var total = 0
  proc emit(s: string) =
    f.write(s)
    h.update(s)
    total += s.len
  emit(header)
  var at = 0
  while at < size:
    let n = min(mib, size - at)
    emit(content(seed, at, n))
    at += n
  emit(repeat('\0', (512 - size mod 512) mod 512 + 1024))
  f.close()
  result = (h.digest, total)
  moveFile(path, dir / "blobs" / "sha256" / result.digest.substr(7))

proc makeImage(dir: string, seed: uint64, arch: string, layerSizes: seq[int]): Descriptor =
  var layers, diffIds: seq[string]
  for i, size in layerSizes:
    let layer = makeLayer(dir, seed + uint64(i), size)
    layers.add descriptor(ociLayer, layer.digest, layer.size)
    diffIds.add layer.digest
  let config = $(%*{"architecture": arch, "os": "linux", "config": {},
                    "rootfs": {"type": "layers", "diff_ids": diffIds}})
  let manifest = manifestOf(descriptor(ociConfig, dir.store(config), config.len), layers)
  result.digest = dir.store(manifest)
  result.text = descriptor(ociManifest, result.digest, manifest.len)

proc makeLayout*(dir, kind: string) =
  ## `multi`: three architectures. A number: one image with a layer of that many
  ## MiB and two small ones. The tag is `test`; the digest goes to `<dir>.digest`.
  removeDir(dir)
  createDir(dir / "blobs" / "sha256")
  var top: Descriptor
  if kind == "multi":
    var children: seq[string]
    for i, arch in ["amd64", "arm64", "riscv64"]:
      let image = dir.makeImage(uint64(100 * (i + 1)), arch, @[3 * mib, 70_000, 1])
      children.add image.text.substr(0, image.text.high - 1) &
        ",\"platform\":{\"os\":\"linux\",\"architecture\":\"" & arch & "\"}}"
    let index = "{\"schemaVersion\":2,\"mediaType\":\"" & ociIndex &
      "\",\"manifests\":[" & children.join(",") & "]}"
    top = Descriptor(digest: dir.store(index))
    top.text = descriptor(ociIndex, top.digest, index.len)
  else:
    top = dir.makeImage(7, "arm64", @[parseInt(kind) * mib, 5 * mib, 1000])
  writeFile(dir / "oci-layout", "{\"imageLayoutVersion\":\"1.0.0\"}")
  writeFile(dir / "index.json", "{\"schemaVersion\":2,\"manifests\":[" &
    top.text.substr(0, top.text.high - 1) &
    ",\"annotations\":{\"org.opencontainers.image.ref.name\":\"test\"}}]}")
  writeFile(dir & ".digest", top.digest)
  say "made " & dir & ": " & top.digest

proc blobsOf(dir: string): seq[string] =
  for path in walkFiles(dir / "blobs" / "sha256" / "*"): result.add path.extractFilename
  result.sort()

proc compareLayouts*(original, pulled: string) =
  ## Same image, same set of blobs, and every pulled one hashes to its name.
  let want = readFile(original & ".digest")
  let index = parseFile(pulled / "index.json")
  expect index["manifests"][0]["digest"].getStr == want,
    "pulled " & $index["manifests"][0]["digest"] & " instead of " & want
  let blobs = blobsOf(pulled)
  expect blobs == blobsOf(original), "the pulled image has other blobs"
  for name in blobs:
    expect digestOfFile(pulled / "blobs" / "sha256" / name) == "sha256:" & name,
      "blob " & name & " is corrupt"
  say pulled & " is identical: " & $blobs.len & " blobs, " & want
