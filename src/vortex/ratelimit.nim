## Token-bucket rate limiting (OWASP API4:2023 Unrestricted Resource
## Consumption). Keyed by an opaque string, typically `req.remoteAddress`.
##
## `rateLimit(key, ratePerSec, burst)` is the cheap default. Its state is per
## loop thread (a threadvar), matching vortex's per-core loop design and keeping
## it lock-free. With `numThreads > 1` the limit is therefore per thread: a client
## whose connections spread across loops (SO_REUSEPORT hashes by 4-tuple) can get
## up to `rate x numThreads`. Call it at the top of the handler (on the loop
## thread), before any `req.blocking:` -- inside a worker it would use that
## worker's own table.
##
## `newRateLimiter(ratePerSec, burst)` makes a limiter with one policy and one
## set of buckets for the whole process: the limit holds however many loops
## there are, at the cost of a lock (split over the keys) per call.

import std/[tables, hashes, monotimes, locks, atomics, math]
when defined(macosx):
  # std/sysrand links Security.framework, and with it Apple's own libssl gets
  # loaded into every program that uses vortex.
  import std/oserrors
  proc getentropy(buf: pointer, len: csize_t): cint
    {.importc, header: "<sys/random.h>".}
  proc urandom(size: Natural): seq[byte] =
    result = newSeq[byte](size)
    if size > 0 and getentropy(addr result[0], csize_t(size)) != 0:
      raiseOSError(osLastError())
else:
  import std/sysrand
import nimcrypto/sha2

type
  Bucket = object
    tokens: float
    last: int64               ## MonoTime ticks (ns)

  BucketId = tuple[key: string, ratePerSec: float, burst: int]
    ## The policy is part of a bucket's identity, so two limits applied to one
    ## key are two buckets, and pruning judges each by its own policy (#432).

const
  pruneIntervalNs = 60_000_000_000'i64
  pruneRetryNs = 1_000_000_000'i64
  maxBuckets = 100_000
    ## Hard cap on distinct buckets tracked per loop thread (R5). A distinct-key
    ## flood -- spoofable `req.remoteAddress`, or a client rotating through an
    ## IPv6 /64 -- used to grow the table without bound within the 60s prune
    ## window. When the table is full, a throttled prune reclaims idle buckets;
    ## if it is still full, a new (unseen) key is allowed through but not tracked,
    ## so the limiter can never become a memory-DoS amplifier. Keys already
    ## tracked keep being limited. Keys are stored in at most `maxStoredKey`
    ## bytes, so the ceiling is a few tens of MB/thread.
  maxStoredKey = 64

var buckets {.threadvar.}: Table[BucketId, Bucket]
var lastPrune {.threadvar.}: int64

proc storedKey(key: string): string =
  ## A key taken from a request header can be as long as `maxHeaderSize`, which
  ## would defeat the cap on the number of buckets: keep long ones as a digest.
  if key.len <= maxStoredKey: key else: "sha256:" & $sha256.digest(key)

proc disabled(ratePerSec: float, burst: int): bool =
  not (ratePerSec > 0) or burst <= 0      # `not >`: NaN counts as disabled

proc refilled(b: Bucket, now: int64, ratePerSec: float, burst: int): float =
  ## In nanoseconds: whole milliseconds dropped the remainder at every call, so
  ## a key asked about more often than once a millisecond never refilled.
  if now <= b.last: b.tokens
  else: min(float(burst), b.tokens + ratePerSec * (float(now - b.last) / 1e9))

proc take(b: var Bucket, now: int64, ratePerSec: float, burst: int): bool =
  b.tokens = refilled(b, now, ratePerSec, burst)
  b.last = max(b.last, now)
  result = b.tokens >= 1.0
  if result: b.tokens -= 1.0

proc pruneStale(now: int64) =
  ## Forget buckets that have refilled back to full: an idle, brimming bucket is
  ## indistinguishable from a fresh one, so dropping it changes nothing.
  lastPrune = now
  var stale: seq[BucketId]
  for id, b in buckets:
    if refilled(b, now, id.ratePerSec, id.burst) >= float(id.burst): stale.add id
  for id in stale: buckets.del id

proc rateLimit*(key: string, ratePerSec: float, burst: int): bool =
  ## Consume one token for `key`. Returns true if the request is allowed, false
  ## if `key` is over its limit (answer 429 then). `ratePerSec` is the steady
  ## refill rate and `burst` the bucket capacity (the most requests a key may
  ## make in a spike). `ratePerSec <= 0` or `burst <= 0` disables it (always
  ## true). A key costs nothing until first seen; idle keys are pruned and the
  ## table is size-capped, so a distinct-key flood cannot exhaust memory.
  ##
  ## Each policy (`ratePerSec`, `burst`) keeps its own bucket per key, so a
  ## generous limit on every request and a strict one on the login route can use
  ## the same key without affecting each other. Two call sites with the same key
  ## and the same policy share a bucket: put a prefix in the key to separate
  ## them. Policies are meant to be fixed values: a call with a changed rate or
  ## burst starts from a full bucket.
  ##
  ## Per loop thread; see `newRateLimiter` for a limit shared by all loops.
  if disabled(ratePerSec, burst): return true
  let now = getMonoTime().ticks
  let id: BucketId = (storedKey(key), ratePerSec, burst)
  # Lazy prune: drop full (idle) buckets so memory stays bounded under many keys.
  if buckets.len > 0 and now - lastPrune >= pruneIntervalNs: pruneStale(now)
  # Hard size cap (R5): a distinct-key flood must not grow the table without
  # bound between the periodic prunes. When an unseen key would overflow the
  # cap, try one throttled prune (at most ~1/s, so this stays O(1) amortized
  # under a flood); if the table is still full, allow the key but do not track
  # it -- failing open here is safer than letting the limiter eat memory.
  if buckets.len >= maxBuckets and id notin buckets:
    if now - lastPrune >= pruneRetryNs: pruneStale(now)
    if buckets.len >= maxBuckets: return true
  buckets.mgetOrPut(id, Bucket(tokens: float(burst), last: now)).take(
    now, ratePerSec, burst)

proc rateLimitTrackedKeys*(): int =
  ## Number of buckets (one per key and policy) the calling thread's limiter is
  ## currently tracking. For metrics and tests; the table is bounded by an
  ## internal size cap so a distinct-key flood cannot grow it without limit.
  buckets.len

# --- process-wide limiter ----------------------------------------------------
#
# Everything lives in shared memory and holds no GC'd value: handlers on several
# loops use one limiter at once, and neither ORC's refcounts nor refc's
# per-thread heaps allow a Table to be shared like that.

const
  maxShards = 64
  minShardKeys = 256

type
  Node = object
    next: ptr Node
    hash: Hash
    bucket: Bucket
    keyLen: int
    key: UncheckedArray[char]

  Shard = object
    lock: Lock
    count: int                ## guarded by `lock`, like the rest
    lastPrune: int64
    slots: ptr UncheckedArray[ptr Node]

  LimiterState = object
    refs: Atomic[int]
    ratePerSec: float
    burst: int
    keysPerShard: int
    seed: Hash                ## secret, so that nobody can tell which keys share
                              ## a shard and fill one of them on purpose
    shardMask, slotMask: int  ## both counts are powers of two
    shards: ptr UncheckedArray[Shard]

  RateLimiter* = object
    ## A token-bucket limiter shared by every thread of the process (see
    ## `newRateLimiter`). A cheap handle: copies refer to the same buckets, and
    ## the last copy to go frees them.
    state: ptr LimiterState

proc free(st: ptr LimiterState) =
  for i in 0 .. st.shardMask:
    let sh = addr st.shards[i]
    for j in 0 .. st.slotMask:
      var n = sh.slots[j]
      while n != nil:
        let next = n.next
        deallocShared(n)
        n = next
    deallocShared(sh.slots)
    deinitLock(sh.lock)
  deallocShared(st.shards)
  deallocShared(st)

proc `=destroy`(x: var RateLimiter) =    # var: refc takes no other signature
  if x.state != nil and x.state.refs.fetchSub(1, moAcquireRelease) == 1:
    free(x.state)

proc `=copy`(dest: var RateLimiter, src: RateLimiter) =
  if dest.state == src.state: return
  `=destroy`(dest)
  dest.state = src.state
  if src.state != nil: discard src.state.refs.fetchAdd(1, moRelaxed)

proc newRateLimiter*(ratePerSec: float, burst: int,
                     maxKeys = 100_000): RateLimiter =
  ## A limiter whose policy (`ratePerSec` refill, `burst` capacity, per key)
  ## holds for the whole process, however many loops and worker threads call it.
  ## Create it once, before serving, and share it with the handlers, as a global
  ## or captured by a closure:
  ##
  ##   let loginLimit = newRateLimiter(ratePerSec = 0.1, burst = 5)
  ##
  ##   proc login(req: Request, res: Response) {.gcsafe.} =
  ##     if not loginLimit.allow(req.remoteAddress):
  ##       res.send(Http429, "slow down"); return
  ##
  ## At most `maxKeys` keys are tracked at once. Idle ones are dropped; while the
  ## table is full of busy ones a new key is allowed and not tracked, so a
  ## distinct-key flood costs neither memory nor the limits already in force.
  ## `ratePerSec <= 0` or `burst <= 0` makes a limiter that allows everything.
  ## For the per-loop default, which takes no lock, see `rateLimit`.
  if maxKeys < 1:
    raise newException(ValueError, "maxKeys must be at least 1")
  let shards = min(maxShards, nextPowerOfTwo(maxKeys div minShardKeys + 1))
  let st = createShared(LimiterState)
  st.refs.store(1, moRelaxed)
  st.ratePerSec = ratePerSec
  st.burst = burst
  st.keysPerShard = max(1, maxKeys div shards)
  let secret = urandom(sizeof(Hash))
  copyMem(addr st.seed, unsafeAddr secret[0], sizeof(Hash))
  st.shardMask = shards - 1
  st.slotMask = nextPowerOfTwo(st.keysPerShard div 2 + 1) - 1
  st.shards = cast[ptr UncheckedArray[Shard]](
    allocShared0(shards * sizeof(Shard)))
  for i in 0 ..< shards:
    initLock(st.shards[i].lock)
    st.shards[i].slots = cast[ptr UncheckedArray[ptr Node]](
      allocShared0((st.slotMask + 1) * sizeof(ptr Node)))
  RateLimiter(state: st)

proc pruneShard(st: ptr LimiterState, sh: ptr Shard, now: int64) =
  ## Lock held. Same rule as pruneStale.
  sh.lastPrune = now
  for j in 0 .. st.slotMask:
    var link = addr sh.slots[j]
    while link[] != nil:
      let n = link[]
      if refilled(n.bucket, now, st.ratePerSec, st.burst) >= float(st.burst):
        link[] = n.next
        deallocShared(n)
        dec sh.count
      else:
        link = addr n.next

proc find(head: ptr Node, h: Hash, key: string): ptr Node =
  result = head
  while result != nil:
    if result.hash == h and result.keyLen == key.len and
        (key.len == 0 or equalMem(addr result.key[0], unsafeAddr key[0], key.len)):
      return
    result = result.next

proc allow*(limiter: RateLimiter, key: string): bool =
  ## Consume one token for `key`. Returns true if the request is allowed, false
  ## if `key` is over the limit (answer 429 then). Callable from any thread, a
  ## `req.blocking:` body included.
  let st = limiter.state
  doAssert st != nil, "RateLimiter used without newRateLimiter"
  if disabled(st.ratePerSec, st.burst): return true
  let stored = storedKey(key)
  let h = hash(hash(stored) xor st.seed)
  let sh = addr st.shards[(h shr 32) and st.shardMask]
  let slot = h and st.slotMask
  acquire(sh.lock)
  defer: release(sh.lock)
  let now = getMonoTime().ticks         # under the lock, so it never runs back
  if sh.count > 0 and now - sh.lastPrune >= pruneIntervalNs:
    pruneShard(st, sh, now)
  var n = find(sh.slots[slot], h, stored)
  if n == nil:
    if sh.count >= st.keysPerShard:
      if now - sh.lastPrune >= pruneRetryNs: pruneShard(st, sh, now)
      if sh.count >= st.keysPerShard: return true
    n = cast[ptr Node](allocShared(sizeof(Node) + stored.len))
    n.hash = h
    n.bucket = Bucket(tokens: float(st.burst), last: now)
    n.keyLen = stored.len
    if stored.len > 0: copyMem(addr n.key[0], unsafeAddr stored[0], stored.len)
    n.next = sh.slots[slot]
    sh.slots[slot] = n
    inc sh.count
  n.bucket.take(now, st.ratePerSec, st.burst)

proc trackedKeys*(limiter: RateLimiter): int =
  ## Number of keys the limiter is currently tracking, at most its `maxKeys`.
  ## For metrics and tests.
  let st = limiter.state
  if st == nil: return 0
  for i in 0 .. st.shardMask:
    let sh = addr st.shards[i]
    acquire(sh.lock)
    result += sh.count
    release(sh.lock)
