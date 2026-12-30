## The process-wide limiter (#432): one policy that holds across event loops,
## where the per-loop `rateLimit` allows its burst once per loop. Also run under
## ThreadSanitizer by `nimble testrace`.

import std/[unittest, net, httpcore, strutils, atomics, monotimes, times, os,
            hashes]
import vortex/[settings, request, server, ratelimit]
import ./[helper, collide]

# A global read from a {.gcsafe.} handler: that has to compile.
let limiter = newRateLimiter(ratePerSec = 0.0001, burst = 40)

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.path
  of "/shared":
    res.send(if limiter.allow("client"): Http200 else: Http429, "x")
  of "/worker":
    req.blocking:
      res.send(if limiter.allow("client"): Http200 else: Http429, "x")
  else:
    res.send(if rateLimit("client", 0.0001, 40): Http200 else: Http429, "x")

type Hammer = tuple[limiter: ptr RateLimiter, key: string, calls: int,
                    distinctKeys: bool, allowed: ptr Atomic[int]]

proc hammer(a: Hammer) {.thread.} =
  for i in 0 ..< a.calls:
    let key = if a.distinctKeys: a.key & $i else: a.key
    if a.limiter[].allow(key): discard a.allowed[].fetchAdd(1)

proc run(l: var RateLimiter, calls: int, keys: openArray[string],
         distinctKeys = false): int =
  var allowed: Atomic[int]
  var threads = newSeq[Thread[Hammer]](keys.len)
  for i, k in keys:
    createThread(threads[i], hammer,
                 (addr l, k, calls, distinctKeys, addr allowed))
  joinThreads(threads)
  allowed.load

suite "process-wide rate limiter (#432)":
  test "the burst holds across threads, exactly":
    var l = newRateLimiter(0.0001, 100)
    check run(l, 2000, ["k", "k", "k", "k"]) == 100
    check not l.allow("k")
    check l.allow("other")
    check l.trackedKeys == 2

  test "the rate holds across threads":
    var l = newRateLimiter(2000, 1)
    var allowed: Atomic[int]
    proc spin(a: Hammer) {.thread.} =
      let start = getMonoTime()
      while (getMonoTime() - start).inMilliseconds < 1000:
        if a.limiter[].allow("k"): discard a.allowed[].fetchAdd(1)
    let start = getMonoTime()
    var threads: array[4, Thread[Hammer]]
    for t in threads.mitems:
      createThread(t, spin, (addr l, "", 0, false, addr allowed))
    joinThreads(threads)
    let secs = float((getMonoTime() - start).inMicroseconds) / 1e6
    check float(allowed.load) <= 2000 * secs + 1      # never over
    check allowed.load >= 1000                        # the floor is for a busy host

  test "a distinct-key flood is bounded and keeps the limits in force":
    var l = newRateLimiter(0.0001, 1, maxKeys = 2000)
    check l.allow("victim")
    discard run(l, 5000, ["a", "b", "c", "d"], distinctKeys = true)
    check l.trackedKeys in 1000 .. 2000
    check not l.allow("victim")

  test "keys picked by their public hash do not fill one part of the table":
    # The limit of a key nobody has asked about yet must hold until the whole
    # table is full, whatever the other keys are.
    let l = newRateLimiter(0.0001, 1)
    let part = (hash("victim") shr 32) and 63
    var sent, i = 0
    while sent < 2000:
      let key = "k" & $i
      inc i
      if ((hash(key) shr 32) and 63) != part: continue
      check l.allow(key)
      inc sent
    check l.trackedKeys == sent
    check l.allow("victim")
    check not l.allow("victim")

  test "idle keys make room again":
    var l = newRateLimiter(1000, 1, maxKeys = 1)
    check l.allow("a")
    sleep(1100)                       # refilled, and past the prune throttle
    check l.allow("b")
    check l.trackedKeys == 1

  test "limiters do not share buckets, and copies of one do":
    let a = newRateLimiter(0.0001, 1)
    let b = newRateLimiter(0.0001, 1)
    var c = a
    check a.allow("k")
    check b.allow("k")
    check not c.allow("k")
    c = b
    check not c.allow("k")
    check not a.allow("k")

  test "edge policies and keys":
    let off = newRateLimiter(0, 5)
    for i in 0 ..< 10: check off.allow("k")
    expect ValueError: discard newRateLimiter(1, 1, maxKeys = 0)
    let l = newRateLimiter(0.0001, 1)
    check l.allow("")
    check not l.allow("")
    let long = repeat('a', 5000)
    check l.allow(long & "1")
    check l.allow(long & "2")
    check not l.allow(long & "1")
    var unset: RateLimiter
    expect AssertionDefect: discard unset.allow("k")

  test "nobody can fill the shard of a key of their choice (#522)":
    # A full one lets new keys pass. These all have one hash in std/hashes, and shared
    # a shard whatever its seed, so that 1562 of them turned the limit off for one more.
    let l = newRateLimiter(0.0001, 1)
    let keys = collidingKeys(3000)
    for key in keys: check l.allow(key)
    check l.trackedKeys == 3000
    check not l.allow(keys[^1])

  test "a limiter captured by a handler closure outlives its scope":
    proc serve(): Vortex =
      let l = newRateLimiter(0.0001, 3)
      newVortex(RequestHandler(proc (req: Request, res: Response) {.gcsafe.} =
        res.send(if l.allow("k"): Http200 else: Http429, "x")),
        initVortexConfig(numThreads = 2)).start(0)
    let srv = serve()
    var ok = 0
    for i in 0 ..< 10:
      if "200 OK" in rawExchange(srv.port,
          "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"): inc ok
    srv.close()
    check ok == 3

  test "one limit over the loops of two servers, blocking bodies included":
    # Two servers, so requests reach several loops even where SO_REUSEPORT does
    # not spread them (macOS).
    let cfg = initVortexConfig(numThreads = 2, workerThreads = 2)
    withServer(RequestHandler(handler), cfg, one):
      withServer(RequestHandler(handler), cfg, two):
        proc count(path: string, n: int): int =
          for i in 0 ..< n:
            let port = if i mod 2 == 0: one.port else: two.port
            if "200 OK" in rawExchange(port, "GET " & path &
                " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"): inc result
        check count("/per-loop", 100) >= 80       # what the shared one is for
        check count("/shared", 60) + count("/worker", 60) == 40

echo "shared rate limiter ok"
