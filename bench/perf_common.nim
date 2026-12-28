## Shared plumbing for the perf_* benchmarks: raw-socket helpers, the
## HTTP/1.1 pipelined client loop, load runner, and result reporting.

import std/[os, atomics, strutils, posix, nativesockets, net]

const responseBody* = "Hello, World!"   # what every server under test answers

type
  ClientCtx* = tuple
    port: int
    depth: int
    stop: ptr Atomic[bool]
    total: ptr Atomic[int64]
    errors: ptr Atomic[int64]

  ClientProc* = proc (ctx: ClientCtx) {.thread, nimcall.}

proc connectLocal*(port: int): SocketHandle =
  result = createNativeSocket(Domain.AF_INET, SockType.SOCK_STREAM,
                              Protocol.IPPROTO_TCP)
  let ai = getAddrInfo("127.0.0.1", net.Port(port), Domain.AF_INET)
  let rc = connect(result, ai.ai_addr, SockLen(ai.ai_addrlen))
  freeAddrInfo(ai)
  if rc < 0:
    result.close()
    return osInvalidSocket
  var one = cint(1)
  discard setsockopt(result, IPPROTO_TCP, TCP_NODELAY,
                     addr one, SockLen(sizeof(one)))
  # Bound recv so a server that accepts but never answers as expected (e.g. a
  # non-pipelining server fed a pipelined batch) can't block the client thread
  # forever -- the client reconnects and re-checks the stop flag instead of the
  # whole orchestrator hanging on joinThread.
  var tv = Timeval(tv_sec: posix.Time(2), tv_usec: Suseconds(0))
  discard setsockopt(result, cint(SOL_SOCKET), cint(SO_RCVTIMEO),
                     addr tv, SockLen(sizeof(tv)))

proc findSub*(hay: string, hayLen: int, start: int, needle: string): int =
  ## Naive substring search over hay[start..<hayLen]; -1 if absent.
  if needle.len == 0 or hayLen < needle.len: return -1
  for i in start .. hayLen - needle.len:
    var ok = true
    for j in 0 ..< needle.len:
      if hay[i + j] != needle[j]:
        ok = false
        break
    if ok: return i
  -1

proc contentLengthOf*(buf: string, start, headerEnd: int): int =
  ## Parse Content-Length within one response head; -1 if absent.
  var i = start
  while i < headerEnd:
    var nl = findSub(buf, headerEnd, i, "\r\n")
    if nl < 0: nl = headerEnd
    let colon = findSub(buf, min(nl, headerEnd), i, ":")
    if colon > i:
      let name = buf[i ..< colon].toLowerAscii
      if name == "content-length":
        return parseInt(buf[colon + 1 ..< nl].strip())
    i = nl + 2
  -1

proc countError*(ctx: ClientCtx) =
  ## Record a failed connect, a timeout or a wrong answer. The pause keeps a
  ## client that fails every time from using up the local ports, which would
  ## fail the rows after it too.
  discard ctx.errors[].fetchAdd(1, moRelaxed)
  sleep(100)

proc h1ClientLoop*(ctx: ClientCtx) {.thread.} =
  ## Keep-alive pipelined HTTP/1.1 load; reconnects when the server
  ## closes the connection so close-happy servers are measured fairly.
  var request = ""
  for i in 0 ..< ctx.depth:
    request.add "GET / HTTP/1.1\r\nHost: bench\r\n\r\n"
  var buf = newString(256 * 1024)
  var count = 0'i64
  var fd = osInvalidSocket
  var answered = false      # this connection has had a complete response
  while not ctx.stop[].load(moRelaxed):
    if fd == osInvalidSocket:
      fd = connectLocal(ctx.port)
      if fd == osInvalidSocket:
        ctx.countError()
        continue
      answered = false
    block batch:
      var sent = 0
      while sent < request.len:
        let n = send(fd, unsafeAddr request[sent], request.len - sent, cint(0))
        if n <= 0:
          fd.close()
          fd = osInvalidSocket
          if not answered: ctx.countError()
          break batch
        sent += n
      var pending = ctx.depth
      var pos = 0
      var have = 0
      while pending > 0:
        let n = recv(fd, addr buf[have], buf.len - have, cint(0))
        if n <= 0:
          let timedOut = n < 0 and errno == EAGAIN
          fd.close()
          fd = osInvalidSocket
          # A close between responses is allowed.
          if timedOut or not answered or pos < have: ctx.countError()
          break batch
        have += n
        while pending > 0:
          let headerEnd = findSub(buf, have, pos, "\r\n\r\n")
          if headerEnd < 0: break
          let bodyLen = contentLengthOf(buf, pos, headerEnd)
          if bodyLen != responseBody.len or
              not buf.continuesWith("HTTP/1.1 200", pos):
            fd.close()
            fd = osInvalidSocket
            ctx.countError()
            break batch
          let respEnd = headerEnd + 4 + bodyLen
          if respEnd > have: break
          if not buf.continuesWith(responseBody, headerEnd + 4):
            fd.close()
            fd = osInvalidSocket
            ctx.countError()
            break batch
          answered = true
          pos = respEnd
          dec pending
          inc count
  discard ctx.total[].fetchAdd(count, moRelaxed)
  if fd != osInvalidSocket:
    fd.close()

proc runLoad*(client: ClientProc, port: int,
              conns, seconds, depth: int): tuple[rps: float, errors: int64] =
  ## Requests per second measured over `seconds`, and the client errors.
  var stop: Atomic[bool]
  var total, errors: Atomic[int64]
  stop.store(false)
  total.store(0)
  errors.store(0)
  var threads = newSeq[Thread[ClientCtx]](conns)
  for i in 0 ..< conns:
    createThread(threads[i], client,
                 (port: port, depth: depth, stop: addr stop,
                  total: addr total, errors: addr errors))
  sleep(seconds * 1000)
  stop.store(true)
  for t in threads.mitems:
    joinThread(t)
  (float(total.load()) / float(seconds), errors.load())

proc waitReady*(port: int): bool =
  for attempt in 0 ..< 100:
    let fd = connectLocal(port)
    if fd != osInvalidSocket:
      fd.close()
      return true
    sleep(50)
  false

proc report*(results: seq[(string, float)]) =
  var best = 0.0
  for (_, rps) in results:
    best = max(best, rps)
  if best == 0: return
  echo ""
  echo "relative:"
  for (name, rps) in results:
    echo "  ", name.alignLeft(26),
         align(formatFloat(100 * rps / best, ffDecimal, 1), 6), "%"

proc measure*(results: var seq[(string, float)], name: string,
              client: ClientProc, port, conns, seconds, depth: int) =
  ## Warm up, measure and print one row. Errors (in the warmup too), or no
  ## response at all, make the benchmark exit nonzero.
  let warmup = runLoad(client, port, conns, 1, depth)
  var (rps, errors) = runLoad(client, port, conns, seconds, depth)
  errors += warmup.errors
  results.add (name, rps)
  echo name.alignLeft(26), align($int(rps), 10), " req/s",
       (if errors > 0: "  (" & $errors & " client errors)" else: "")
  if errors > 0 or rps == 0: programResult = 1
