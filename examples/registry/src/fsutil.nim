## Durable file operations. A name becomes visible only by `rename`, after the
## content under it was flushed, and a rename is flushed with its directory: at
## any instant a crash leaves a complete file or none.

import std/[os, posix, sysrand, strutils]

proc rename(source, dest: cstring): cint {.importc, header: "<stdio.h>".}

proc check(ok: bool, what: string) =
  if not ok:
    let code = osLastError()
    raise newOSError(code, what)

template retrying(call: untyped): untyped =
  var r = call
  while r == -1 and errno == EINTR: r = call
  r

proc isFull*(e: ref OSError): bool =
  ## The volume (or a quota on it) has no room left.
  e.errorCode in [cint(ENOSPC), cint(EDQUOT)]

proc randomId*(): string =
  ## 128 random bits as hex: temporary names and upload ids.
  for b in urandom(16): result.add toHex(b).toLowerAscii

proc openFile*(path: string, flags: cint): cint =
  result = retrying(posix.open(path.cstring, flags or O_CLOEXEC, Mode(0o600)))
  check(result >= 0, path)

proc closeFile*(fd: cint) =
  if fd >= 0: discard posix.close(fd)

proc writeAt*(fd: cint, data: openArray[char], offset: int64) =
  var done = 0
  while done < data.len:
    let n = retrying(pwrite(fd, unsafeAddr data[done], data.len - done,
                            Off(offset + done)))
    check(n > 0, "write")
    done += n

proc readAt*(fd: cint, size: int, offset: int64): string =
  ## Up to `size` bytes; shorter only at the end of the file.
  result = newString(size)
  var got = 0
  while got < size:
    let n = retrying(pread(fd, addr result[got], size - got, Off(offset + got)))
    check(n >= 0, "read")
    if n == 0: break
    got += n
  result.setLen(got)

proc truncateTo*(fd: cint, size: int64) =
  check(retrying(ftruncate(fd, Off(size))) == 0, "truncate")

proc syncData*(fd: cint) =
  check(retrying(fsync(fd)) == 0, "fsync")

proc syncDir*(path: string) =
  let fd = openFile(path, O_RDONLY)
  defer: closeFile(fd)
  syncData(fd)

proc ensureDir*(path: string) =
  ## Create `path` and its missing parents, each flushed into its own parent.
  if dirExists(path): return
  let parent = path.parentDir
  ensureDir(parent)
  if mkdir(path.cstring, Mode(0o700)) != 0 and errno != EEXIST:
    check(false, path)
  syncDir(parent)

proc renameOver*(source, dest: string) =
  check(rename(source.cstring, dest.cstring) == 0, dest)

proc replaceFile*(path, content, tmpDir: string) =
  ## Put `content` at `path` in one step, durably. `tmpDir` is on the same volume.
  let tmp = tmpDir / randomId()
  try:
    let fd = openFile(tmp, O_WRONLY or O_CREAT or O_EXCL)
    try:
      writeAt(fd, content, 0)
      syncData(fd)
    finally: closeFile(fd)
    renameOver(tmp, path)
  except OSError:
    discard unlink(tmp.cstring)
    raise
  syncDir(path.parentDir)

proc touch*(path: string) =
  ## Create an empty marker file, durably, or make an old one new: `age` counts
  ## from here. It has no content that could be torn.
  closeFile(openFile(path, O_WRONLY or O_CREAT))
  check(utimes(path.cstring, nil) == 0, path)
  syncDir(path.parentDir)

proc removeDurably*(path: string): bool =
  ## Durable unlink; false if there was nothing to remove.
  if unlink(path.cstring) != 0:
    if errno == ENOENT: return false
    check(false, path)
  syncDir(path.parentDir)
  true

proc readSmall*(path: string, content: var string): bool =
  ## Read a whole small file; false if it does not exist.
  let fd = retrying(posix.open(path.cstring, O_RDONLY or O_CLOEXEC))
  if fd < 0:
    if errno == ENOENT or errno == ENOTDIR: return false
    check(false, path)
  defer: closeFile(fd)
  var st: Stat
  check(fstat(fd, st) == 0, path)
  content = readAt(fd, int(st.st_size), 0)
  true

proc fileSize*(path: string): int64 =
  ## -1 if there is no such file.
  var st: Stat
  if stat(path.cstring, st) != 0:
    if errno == ENOENT or errno == ENOTDIR: return -1
    check(false, path)
  int64(st.st_size)

proc age*(path: string): int64 =
  ## Seconds since the file was last written; -1 if there is no such file.
  var st: Stat
  if stat(path.cstring, st) != 0: return -1
  var now: Time
  discard time(now)
  max(0, int64(now) - int64(st.st_mtime))
