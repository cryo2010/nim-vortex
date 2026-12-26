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

import std/[tables, hashes, monotimes]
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
