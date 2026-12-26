## Upload sessions. A session is a directory with the bytes so far and a state
## file: the repository, the offset and the hash up to it. It therefore outlives
## the connection, the event loop and the process, and any of them can go on.
##
## One request at a time may write to a session: it claims it, and gives it up by
## `suspend`, `drop` or `commit`. Claims live in memory, as one process has
## the whole store.
##
## Blocking file I/O, like store.nim.

import std/[os, posix, json, locks, sets]
import ./content, ./fsutil, ./store

type
  Writer* = object
    ## A claimed session. Plain data: it travels between the event loop and the
    ## workers by value. `offset` and `hash` go together.
    id*, repo*: string
    offset*: int64
    fd: cint
    saved: int64              ## the offset in the state file
    hash: HashState

  OpenStatus* = enum
    osUnknown,                ## no such session in this repository
    osBusy,                   ## another request is writing to it
    osClaimed

  Opened* = object
    status*: OpenStatus
    writer*: Writer

const checkpointBytes = 64 * 1024 * 1024
  ## What a killed server may forget of one request's body

var
  claimLock: Lock
  claimed: HashSet[string]

initLock(claimLock)

proc claim(id: string): bool =
  {.gcsafe.}:
    withLock(claimLock): result = not claimed.containsOrIncl(id)

proc unclaim(id: string) =
  {.gcsafe.}:
    withLock(claimLock): claimed.excl(id)

proc claimedUploads*(): int =
  {.gcsafe.}:
    withLock(claimLock): result = claimed.len

proc dir(id: string): string = uploadsDir() / id

proc validId(id: string): bool =
  if id.len != 32: return false
  for c in id:
    if c notin {'0'..'9', 'a'..'f'}: return false
  true

proc loadState(repo, id: string, w: var Writer): bool =
  ## False for no session. One whose state is not readable, which is what a power
  ## cut can make of it, is none either: the client starts again.
  var text: string
  if not id.validId or not readSmall(dir(id) / "state", text) or
      fileSize(dir(id) / "data") < 0: return false      # killed while committing
  try:
    let n = parseJson(text)
    if n{"repo"}.getStr != repo: return false
    w = Writer(id: id, repo: repo, offset: n{"offset"}.getBiggestInt, fd: -1,
               hash: deserializeHash(n{"hash"}.getStr))
  except ValueError: return false
  w.saved = w.offset
  true

proc saveState(w: var Writer) =
  let path = dir(w.id) / "state"
  let fd = openFile(path & ".new", O_WRONLY or O_CREAT or O_TRUNC)
  try:
    writeAt(fd, $(%*{"repo": w.repo, "offset": w.offset,
                     "hash": w.hash.serialize}), 0)
  finally: closeFile(fd)
  renameOver(path & ".new", path)
  w.saved = w.offset

proc checkpoint(w: var Writer) =
  ## From here a restarted server goes on at `offset`. The data is flushed before
  ## the state says so.
  if w.saved == w.offset: return
  syncData(w.fd)
  saveState(w)

proc finish(w: Writer, keep: bool) =
  closeFile(w.fd)
  if not keep:
    try: removeDir(dir(w.id))
    except OSError: discard                # the sweeper tries again
  unclaim(w.id)

proc createUpload*(repo: string, alg: HashAlg): Writer =
  ## A new session, claimed by the caller.
  result = Writer(id: randomId(), repo: repo, fd: -1, hash: initHash(alg))
  discard claim(result.id)
  try:
    createDir(dir(result.id))
    result.fd = openFile(dir(result.id) / "data", O_RDWR or O_CREAT or O_EXCL)
    saveState(result)
  except OSError:
    result.finish(keep = false)
    raise

proc openUpload*(repo, id: string): Opened =
  if not id.validId: return
  if not claim(id): return Opened(status: osBusy)
  var ok = false
  defer:
    if not ok: unclaim(id)
  if not loadState(repo, id, result.writer): return
  result.writer.fd = openFile(dir(id) / "data", O_RDWR)
  ok = true
  result.status = osClaimed

proc uploadOffset*(repo, id: string): int64 =
  ## How far a session is, claimed or not: -1 if there is none.
  var w: Writer
  if loadState(repo, id, w): w.offset else: -1

proc append*(w: var Writer, data: openArray[char]) =
  writeAt(w.fd, data, w.offset)
  w.hash.update(data)
  w.offset += data.len
  if w.offset - w.saved >= checkpointBytes: checkpoint(w)

proc suspend*(w: var Writer, tail: openArray[char] = "") =
  ## End this request's writing and keep the session. After an OSError the caller
  ## still has it, to drop it.
  w.append(tail)
  checkpoint(w)
  w.finish(keep = true)

proc drop*(w: Writer) =
  ## End this request's writing and the session.
  w.finish(keep = false)

proc hashAlg*(w: Writer): HashAlg = w.hash.alg

proc rehashStep*(w: Writer, h: var HashState, done: var int64) =
  ## Hash what is on disk again, 64 MiB at a time: for a digest algorithm the
  ## client names only at the end of the upload.
  let stop = min(w.offset, done + 64 * 1024 * 1024)
  while done < stop:
    let part = readAt(w.fd, int(min(stop - done, 1024 * 1024)), done)
    if part.len == 0: raise newException(IOError, "upload data is shorter than its offset")
    h.update(part)
    done += part.len

proc useHash*(w: var Writer, h: HashState) = w.hash = h

proc commit*(w: var Writer, tail: openArray[char], d: Digest): bool =
  ## Store the session as blob `d`. False, with nothing stored, if that is not
  ## what the content hashes to. Ends the session either way; after an OSError
  ## the caller still has it.
  w.append(tail)
  if w.hash.digest != d:
    w.finish(keep = false)
    return false
  truncateTo(w.fd, w.offset)     # drop what an interrupted write left behind it
  syncData(w.fd)
  adoptBlob(dir(w.id) / "data", w.repo, d)
  w.finish(keep = false)
  true

proc sweepUploads*(ttl: int): int =
  ## Remove the sessions nothing was written to for `ttl` seconds.
  for kind, path in walkDir(uploadsDir()):
    let id = path.extractFilename
    if not claim(id): continue
    let expired = max(age(path / "state"), age(path)) >= ttl
    Writer(id: id, fd: -1).finish(keep = not expired)
    if expired: inc result
