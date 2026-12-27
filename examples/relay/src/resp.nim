## A small blocking Redis client (RESP2) for threads that may wait: the workers,
## the tail and the presence thread. One connection belongs to one thread.
##
## Any I/O error or timeout closes the connection, since a late reply would be
## taken for the answer to the next command. The caller connects again.

import std/[net, posix, strutils]

type
  RedisError* = object of CatchableError   ## the connection failed: outcome unknown
  RedisReplyError* = object of RedisError  ## Redis answered with an error

  RespKind* = enum rNil, rStatus, rError, rInt, rBulk, rArray
  Resp* = object
    kind*: RespKind
    str*: string
    num*: int64
    items*: seq[Resp]

  Redis* = object
    sock: Socket
    buf: string
    pos: int

const
  ioTimeoutMs = 3000
  connectTimeoutMs = 1500      ## short: Redis may be back at another address by then
  maxBulk = 512 * 1024 * 1024  ## Redis's own limit
  maxDepth = 16

proc connected*(r: Redis): bool = r.sock != nil

proc close*(r: var Redis) {.raises: [].} =
  if r.sock != nil:
    try: r.sock.close()
    except Exception: discard  # what std/net declares
  r.sock = nil
  r.buf.setLen 0
  r.pos = 0

proc setTimeout(r: Redis, ms: int) =
  var tv = Timeval(tv_sec: posix.Time(ms div 1000),
                   tv_usec: Suseconds((ms mod 1000) * 1000))
  for opt in [SO_RCVTIMEO, SO_SNDTIMEO]:
    discard setsockopt(r.sock.getFd, SOL_SOCKET, opt, addr tv, SockLen(sizeof tv))

proc fail(r: var Redis, msg: string) {.noreturn.} =
  r.close()
  raise newException(RedisError, "redis: " & msg)

proc fill(r: var Redis) =
  if r.pos > 0 and r.pos == r.buf.len:
    r.buf.setLen 0
    r.pos = 0
  let old = r.buf.len
  r.buf.setLen old + 16384
  var n: int
  while true:
    n = posix.recv(r.sock.getFd, addr r.buf[old], 16384, 0)
    if n >= 0 or errno != EINTR: break
  if n <= 0: r.fail(if n == 0: "connection closed" else: "read: " & $strerror(errno))
  r.buf.setLen old + n

proc line(r: var Redis): string =
  while true:
    let nl = r.buf.find('\n', r.pos)
    if nl >= 0:
      if nl == r.pos or r.buf[nl - 1] != '\r': r.fail("bad line end")
      result = r.buf[r.pos ..< nl - 1]
      r.pos = nl + 1
      return
    r.fill()

proc readReply*(r: var Redis, depth = 0): Resp =
  let head = r.line()
  if head.len == 0: r.fail("empty reply line")
  let rest = head[1 .. ^1]
  template number(): int64 =
    try: parseBiggestInt(rest)
    except ValueError: r.fail("bad reply line")
  template length(most: int): int =
    let n = number()
    if n notin -1'i64 .. int64(most): r.fail("bad length")
    int(n)
  case head[0]
  of '+': result = Resp(kind: rStatus, str: rest)
  of '-': result = Resp(kind: rError, str: rest)
  of ':': result = Resp(kind: rInt, num: number())
  of '$':
    let n = length(maxBulk)
    if n < 0: return Resp(kind: rNil)
    while r.buf.len - r.pos < n + 2: r.fill()
    result = Resp(kind: rBulk, str: r.buf[r.pos ..< r.pos + n])
    if r.buf[r.pos + n] != '\r' or r.buf[r.pos + n + 1] != '\n': r.fail("bad string end")
    r.pos += n + 2
  of '*':
    let n = length(high(int32).int)
    if n < 0: return Resp(kind: rNil)
    if depth == maxDepth: r.fail("reply nested too deep")
    result = Resp(kind: rArray)
    for _ in 0 ..< n: result.items.add r.readReply(depth + 1)
  else: r.fail("unknown reply type")

proc encode*(args: openArray[string]): string =
  result = "*" & $args.len & "\r\n"
  for a in args:
    result.add "$" & $a.len & "\r\n"
    result.add a
    result.add "\r\n"

proc sendRaw(r: var Redis, data: string) =
  var sent = 0
  while sent < data.len:
    let n = posix.send(r.sock.getFd, unsafeAddr data[sent], data.len - sent, 0)
    if n < 0 and errno == EINTR: continue
    if n <= 0: r.fail("write: " & $strerror(errno))
    sent += n

proc pipeline*(r: var Redis, cmds: openArray[seq[string]],
               timeoutMs = ioTimeoutMs): seq[Resp] =
  ## Send all commands at once and read their replies. Error replies are returned,
  ## not raised.
  if r.sock == nil: raise newException(RedisError, "redis: not connected")
  if cmds.len == 0: return
  r.setTimeout(timeoutMs)
  var data = ""
  for c in cmds: data.add encode(c)
  r.sendRaw(data)
  for _ in cmds: result.add r.readReply()

proc call*(r: var Redis, args: varargs[string]): Resp =
  result = r.pipeline([@args])[0]
  if result.kind == rError: raise newException(RedisReplyError, "redis: " & result.str)

proc callFor*(r: var Redis, timeoutMs: int, args: varargs[string]): Resp =
  ## `call` for a command that blocks in Redis for a while.
  result = r.pipeline([@args], timeoutMs)[0]
  if result.kind == rError: raise newException(RedisReplyError, "redis: " & result.str)

proc connect*(r: var Redis, host: string, port: int, password: string)
    {.raises: [RedisError].} =
  ## Looking `host` up is not covered by the timeout. `RES_OPTIONS` in the Dockerfile
  ## bounds it.
  r.close()
  try:
    r.sock = newSocket(buffered = false)
    r.sock.connect(host, Port(port), connectTimeoutMs)
    r.sock.setSockOpt(OptNoDelay, true, level = IPPROTO_TCP.cint)
    if password.len > 0: discard r.call("AUTH", password)
    discard r.call("PING")                 # an error while Redis loads its log
  except Exception as e:       # what std/net declares
    r.close()
    raise newException(RedisError, "redis: connect: " & e.msg)
