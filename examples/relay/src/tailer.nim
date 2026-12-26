## The thread that follows the log and hands every loop each new batch.

import std/[atomics, os]
import vortex/chronos
import ./[config, eventlog, hub, metrics, resp]

type Args = object
  cfg: Config
  loops: seq[LoopHandle]
  start: EventId

const
  maxWaiting = 200             ## batches a loop may be behind

var
  thread: Thread[Args]
  stopping: Atomic[bool]
  waiting: array[256, Atomic[int]]    ## by loop id: batches posted and not yet run

proc deliverCounted(batch: seq[Event]) {.gcsafe.} =
  discard waiting[currentLoop().id].fetchSub(1)
  deliver(batch)

proc run(a: Args) {.thread.} =
  var
    redis: Redis
    last = a.start
    behind = newSeq[bool](a.loops.len)   ## missed a batch, owed a resync
    suspect = false                      ## entries may have been trimmed unread
  while not stopping.load:
    try:
      if not redis.connected:
        redis.open(a.cfg)
        suspect = true
      if suspect:
        # Only after a break or a full read can the log have been cut past `last`.
        # The newest id is taken first: what follows it is read here, and what
        # precedes it the subscribers read themselves.
        let newest = redis.newest()
        if redis.lostSince(last):
          last = newest
          for b in behind.mitems: b = true
        suspect = false
      let batch = redis.tail(last, blockMs = 250)
      if batch.len > 0:
        last = batch[^1].id
        suspect = batch.len == tailCount
        Tailed.add batch.len
      for i, loop in a.loops:
        # A loop that falls behind gets no more until it has caught up, so the
        # tasks waiting for it are bounded. Its subscribers then read the log.
        if behind[i]:
          if waiting[i].load == 0: behind[i] = not loop.post(resync)
        elif batch.len > 0:
          if waiting[i].load >= maxWaiting: behind[i] = true
          else:
            discard waiting[i].fetchAdd(1)
            discard loop.post(batch, deliverCounted)
      # Events that come in the meantime go out together: one write per
      # subscriber and pause, however many there are.
      if batch.len > 0: sleep a.cfg.batchMs
    except CatchableError as e:
      RedisErrors.add
      redis.close()
      stderr.writeLine "relay: tail: ", e.msg
      sleep 250
  redis.close()

proc firstId*(cfg: Config, stopAsked: var Atomic[bool]): EventId =
  ## Where to tail from. Asked before the first subscriber can come, so that all it
  ## needs is either in the log by then or read by the tail. Waits for Redis, or until
  ## the process is to stop.
  while not stopAsked.load:
    try:
      var redis: Redis
      redis.open(cfg)
      result = redis.newest()
      redis.close()
      return
    except CatchableError as e:
      stderr.writeLine "relay: waiting for Redis: ", e.msg
      sleep 500

proc startTail*(cfg: Config, loops: seq[LoopHandle], start: EventId) =
  doAssert loops.len <= waiting.len
  createThread(thread, run, Args(cfg: cfg, loops: loops, start: start))

proc stopTail*() =
  stopping.store true
  joinThread(thread)
