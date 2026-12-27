## The open file a response is streamed from (`res.sendFile`). One descriptor
## serves the whole response, so a file replaced (renamed over) halfway through a
## download still arrives as one consistent version, and the descriptor goes with
## the last handle to it: whichever of the worker task, the outbox message or the
## parked drain callback held the source is dropped when the response ends, on
## every path (done, client gone, stream reset, aborted, server shut down).

import std/atomics
from std/posix import nil
from std/oserrors import osLastError

type
  FileSourceObj = object
    refs: Atomic[int]         ## handles beyond the first
    fd: cint
    offset: int64             ## where the next read starts
    remaining: int64          ## bytes the response still owes after that
  FileSource* = object
    ## A counted handle, nil by default. It lives in the shared heap with an
    ## atomic count, so unlike a ref it may cross threads inside a message. One
    ## thread at a time uses the position: a response has one read in flight.
    p: ptr FileSourceObj

proc release(p: ptr FileSourceObj) {.raises: [].} =
  if p != nil and p.refs.fetchSub(1, moAcquireRelease) == 0:
    discard posix.close(p.fd)
    deallocShared(p)

when defined(gcDestructors):
  proc `=destroy`*(s: FileSource) {.raises: [].} = release(s.p)
else:
  proc `=destroy`*(s: var FileSource) {.raises: [].} =
    release(s.p)
    s.p = nil

proc `=copy`*(a: var FileSource, b: FileSource) {.raises: [].} =
  if a.p == b.p: return
  if b.p != nil: discard b.p.refs.fetchAdd(1, moRelaxed)
  release(a.p)
  a.p = b.p

func isNil*(s: FileSource): bool {.inline.} = s.p == nil

func remaining*(s: FileSource): int64 {.inline.} = s.p.remaining

proc openFileSource*(path: string, st: var posix.Stat): FileSource {.raises: [].} =
  ## Open the regular file or directory at `path` and stat what was opened, so
  ## the size and time belong to the bytes that will be read. Nil if that fails
  ## (`osLastError` says why) or it is something else: O_NONBLOCK is there so
  ## that opening a FIFO, with nobody writing to it, does not hang the worker.
  var fd: cint
  while true:
    fd = posix.open(path.cstring, posix.O_RDONLY or posix.O_NONBLOCK or
                                  posix.O_CLOEXEC)
    if fd >= 0 or cint(osLastError()) != posix.EINTR: break
  if fd < 0: return
  result.p = createShared(FileSourceObj)
  result.p.fd = fd
  if posix.fstat(fd, st) != 0: return FileSource()
  if not posix.S_ISREG(st.st_mode) and not posix.S_ISDIR(st.st_mode):
    posix.errno = posix.ENOENT
    return FileSource()

proc window*(s: FileSource, start, length: int64) =
  ## What the response sends of the file.
  s.p.offset = start
  s.p.remaining = length

proc readNext*(s: FileSource, buf: pointer, length: int): bool {.raises: [].} =
  ## Read the next `length` bytes of the window into `buf`. False if the file
  ## cannot supply all of them: a read error, or it was truncated since it was
  ## opened. `pread` is retried until they are in, because `read(2)` may return
  ## fewer than asked for on a regular file too, and taking that for its end
  ## would close a response short of the Content-Length it declared.
  if length > s.p.remaining: return false
  let p = cast[ptr UncheckedArray[byte]](buf)
  var got = 0
  while got < length:
    let n = posix.pread(s.p.fd, addr p[got], length - got,
                        posix.Off(s.p.offset + int64(got)))
    if n > 0: got += n
    elif n < 0 and cint(osLastError()) == posix.EINTR: continue
    else: return false
  s.p.offset += int64(length)
  s.p.remaining -= int64(length)
  true
