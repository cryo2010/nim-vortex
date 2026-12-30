## SEC3: per-client token-bucket rate limiting (OWASP API4:2023).

import std/[unittest, hashes, sets, tables, importutils, net, httpcore, sequtils, os, monotimes,
            times, strutils]
import std/httpclient except Response
import vortex/[settings, request, server]
import vortex/ratelimit {.all.}
import ./collide

proc handler(req: Request, res: Response) {.gcsafe.} =
  # ~0 refill so burst is the only budget in the test window; burst 3 per IP.
  if not rateLimit(req.remoteAddress, 0.0001, 3):
    res.send(Http429, "slow down")
  else:
    res.send(Http200, "ok")

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1)).start(0)
let base = "http://127.0.0.1:" & $srv.port

suite "rate limiting (SEC3)":
  test "burst is allowed, then denied (token bucket)":
    check rateLimit("a", 0.0001, 3)
    check rateLimit("a", 0.0001, 3)
    check rateLimit("a", 0.0001, 3)
    check not rateLimit("a", 0.0001, 3)     # 4th over burst 3

  test "keys that a client made to collide do not (#522)":
    # std/hashes gives them all one hash, and each was compared with all others.
    privateAccess(Table[BucketId, Bucket])
    privateAccess(BucketId)
    let keys = collidingKeys(3000)
    for key in keys: check rateLimit(key, 0.0001, 1)
    var hashes: HashSet[Hash]
    for slot in buckets.data:
      if slot.hcode != 0 and slot.key.key.len == 32: hashes.incl slot.hcode
    check hashes.len == 3000

  test "separate keys have independent buckets":
    check rateLimit("b", 0.0001, 1)
    check not rateLimit("b", 0.0001, 1)
    check rateLimit("c", 0.0001, 1)          # different key, fresh bucket

  test "disabled when rate or burst <= 0":
    for i in 0 ..< 50:
      check rateLimit("d", 0, 0)

  test "two policies on one key do not share a bucket (#432)":
    for i in 0 ..< 10: check rateLimit("both", 0.0001, 10)
    check not rateLimit("both", 0.0001, 10)
    check rateLimit("both", 0.0001, 2)          # the strict limit is untouched
    check rateLimit("both", 0.0001, 2)
    check not rateLimit("both", 0.0001, 2)
    check rateLimit("both", 0.0001, 20)         # and does not clamp this one
    for i in 1 ..< 20: check rateLimit("both", 0.0001, 20)
    check not rateLimit("both", 0.0001, 20)

  test "a key polled faster than once a millisecond still refills (#432)":
    # Elapsed time was cut to whole milliseconds at every call, so a client
    # hammering the limiter never earned a token back.
    check rateLimit("fast", 1000, 1)
    let start = getMonoTime()
    var allowed = 0
    while (getMonoTime() - start).inMilliseconds < 500:
      if rateLimit("fast", 1000, 1): inc allowed
    check allowed in 100 .. 501               # the floor allows for a busy host

  test "a policy that is not a number is disabled, an infinite rate never denies":
    for i in 0 ..< 5:
      check rateLimit("nan", NaN, 1)
      check rateLimit("inf", Inf, 1_000_000)

  test "long keys stay distinct":
    let a = repeat('a', 5000)
    check rateLimit(a & "1", 0.0001, 1)
    check not rateLimit(a & "1", 0.0001, 1)
    check rateLimit(a & "2", 0.0001, 1)

  test "long keys do not cost their length":
    # The cap counts buckets, and a key can come from a header.
    let before = getOccupiedMem()
    for i in 0 ..< 1000:
      check rateLimit(repeat('x', 16_000) & $i, 0.0001, 1)
    check getOccupiedMem() - before < 2_000_000        # 16 MB otherwise

  test "distinct-key flood keeps the table bounded (R5)":
    # A spoofed/rotated source-address flood used to grow the per-thread table
    # without bound within the 60s prune window. The hard size cap must hold it.
    let before = rateLimitTrackedKeys()
    for i in 0 ..< 250_000:
      discard rateLimit("flood-" & $i, 0.0001, 1)
    check rateLimitTrackedKeys() >= before      # sanity: it did track some
    check rateLimitTrackedKeys() <= 100_000     # capped, not ~250k

  test "pruning judges a bucket by its own policy (#432)":
    # Must run while the table is full of never-refilling buckets (the flood
    # above): the generous call then finds it full and prunes. It used to judge
    # every bucket by its own rate and burst, which deleted the exhausted strict
    # ones and gave them their full allowance back.
    check rateLimitTrackedKeys() == 100_000
    check not rateLimit("flood-0", 0.0001, 1)
    sleep(1100)                                 # past the prune throttle
    check rateLimit("generous", 1e9, 1)
    check rateLimitTrackedKeys() >= 99_000      # only idle buckets went
    check not rateLimit("flood-0", 0.0001, 1)

  test "handler enforces the per-IP burst end to end":
    var c = newHttpClient()                  # keep-alive: one loop thread
    defer: c.close()
    var codes: seq[int]
    for i in 0 ..< 6:
      codes.add c.get(base & "/x").code.int
    check codes.count(200) == 3
    check codes.count(429) == 3

srv.close()
echo "rate limit ok"
