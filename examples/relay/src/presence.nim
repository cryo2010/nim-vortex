## Who is subscribed, across all replicas.
##
## Each replica keeps one Redis hash, channel -> its members there, and only its
## presence thread writes it. The hash has a TTL that a heartbeat renews, so the
## members of a replica that crashed expire with it.

import std/[json, os, sets, tables, times]
import ./[config, eventlog, metrics, resp]

type
  Change = object
    channel, member: string
    joined: bool
  Presence* = object
    members*: CountTable[string]   ## connections per member

const
  replicasKey = "relay:replicas"
  flushMs = 100
  dropGone = """
for _, r in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  if redis.call('EXISTS', ARGV[1] .. r) == 0 then redis.call('SREM', KEYS[1], r) end
end"""                       ## replicas that crashed, or have no members, leave a name

var
  changes: Channel[Change]
  thread: Thread[Config]
  stopping: bool

proc replicaKey(replica: string): string = "relay:presence:" & replica

proc joined*(channel, member: string) =
  changes.send Change(channel: channel, member: member, joined: true)
proc left*(channel, member: string) =
  changes.send Change(channel: channel, member: member, joined: false)

proc run(cfg: Config) {.thread.} =
  var
    redis: Redis
    here: Table[string, CountTable[string]]
    dirty: HashSet[string]
    beatAt = 0.0
  let
    key = replicaKey(cfg.replica)
    ttl = $cfg.presenceTtlSec
    beat = cfg.presenceTtlSec / 4
  while true:
    let last = atomicLoadN(addr stopping, ATOMIC_ACQUIRE)
    while true:
      let (got, c) = changes.tryRecv()
      if not got: break
      here.mgetOrPut(c.channel, initCountTable[string]()).inc(
        c.member, if c.joined: 1 else: -1)
      if here[c.channel].len == 0: here.del c.channel
      dirty.incl c.channel
    try:
      if last:
        if redis.connected:
          discard redis.pipeline([@["DEL", key], @["SREM", replicasKey, cfg.replica]])
        break
      if not redis.connected:
        redis.open(cfg)
        beatAt = 0
      if epochTime() >= beatAt:
        # Redis may have dropped the hash while it could not be renewed.
        if redis.call("EXPIRE", key, ttl).num == 0:
          for ch in here.keys: dirty.incl ch
        discard redis.call("EVAL", dropGone, "1", replicasKey, replicaKey(""))
        beatAt = epochTime() + beat
      if dirty.len > 0:
        # In one transaction, so that the hash never exists without its TTL, or
        # without this replica's name in the set.
        var cmds = @[@["MULTI"], @["SADD", replicasKey, cfg.replica]]
        for ch in dirty:
          if ch in here:
            var m = newJObject()
            for name, n in here[ch]: m[name] = %n
            cmds.add @["HSET", key, ch, $m]
          else: cmds.add @["HDEL", key, ch]
        cmds.add @["EXPIRE", key, ttl]
        cmds.add @["EXEC"]
        if redis.pipeline(cmds)[^1].kind != rArray:
          raise newException(RedisError, "redis: presence update refused")
        dirty.clear()
    except CatchableError as e:
      # What is dirty stays so, and a new connection starts with a heartbeat.
      if last: break
      RedisErrors.add
      redis.close()
      stderr.writeLine "relay: presence: ", e.msg
      sleep 400
    sleep flushMs
  redis.close()

proc startPresence*(cfg: Config) =
  changes.open()
  createThread(thread, run, cfg)

proc stopPresence*() =
  ## Call when no loop is left. Takes this replica's members out at once.
  atomicStoreN(addr stopping, true, ATOMIC_RELEASE)
  joinThread(thread)

proc presence*(r: var Redis, channel: string): Presence =
  var cmds: seq[seq[string]]
  for name in r.call("SMEMBERS", replicasKey).items:
    cmds.add @["HGET", replicaKey(name.str), channel]
  for reply in r.pipeline(cmds):
    if reply.kind == rBulk:
      for member, n in parseJson(reply.str): result.members.inc(member, n.getInt)
