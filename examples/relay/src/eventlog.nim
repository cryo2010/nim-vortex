## The event log in Redis.
##
## Two streams per event, written by one script: `relay:log`, short, which every
## replica tails, and `relay:ch:<channel>`, long, which subscribers resume from.
## Redis assigns the id once and both entries carry it.

import std/strutils
import ./[config, resp]

type
  EventId* = object
    ms*, seq*: uint64
  Event* = object
    channel*: string           ## empty on a replayed event
    id*: EventId
    name*, data*: string       ## `data` is JSON text without line breaks
  Published* = object
    id*: string
    duplicate*: bool           ## this idempotency key was published before
  PageStatus* = enum
    Failed,                    ## Redis did not answer: try again
    Ok,
    Trimmed                    ## what followed the given id is no longer all there
  Page* = object
    status*: PageStatus
    last*: EventId             ## the channel's newest id
    events*: seq[Event]
    more*: bool

const
  logKey* = "relay:log"
  logLength = 20_000           ## the tail is behind by a few events, not by this
  tailCount* = 1000            ## most events per read. Well below logLength: only a
                               ## full read can mean that entries were trimmed
  pageCount = 500
  pageBytes* = 256 * 1024
  dedupeMs = 10 * 60 * 1000

proc `<`*(a, b: EventId): bool = a.ms < b.ms or (a.ms == b.ms and a.seq < b.seq)
proc `<=`*(a, b: EventId): bool = not (b < a)
proc `$`*(id: EventId): string = $id.ms & "-" & $id.seq

proc parseEventId*(s: string): EventId =
  ## Raises ValueError.
  let dash = s.find('-')
  if dash < 1 or s.len > 41 or not s.allCharsInSet(Digits + {'-'}):
    raise newException(ValueError, "not an event id")
  EventId(ms: parseBiggestUInt(s[0 ..< dash]), seq: parseBiggestUInt(s[dash + 1 .. ^1]))

proc channelKey*(channel: string): string = "relay:ch:" & channel

const publishScript = """
local seen = KEYS[3] and redis.call('GET', KEYS[3])
if seen then return {seen, 1} end
local id = redis.call('XADD', KEYS[1], 'MAXLEN', '~', ARGV[1], '*',
                      'c', ARGV[3], 'e', ARGV[4], 'd', ARGV[5])
redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[2], id, 'e', ARGV[4], 'd', ARGV[5])
if KEYS[3] then redis.call('SET', KEYS[3], id, 'PX', ARGV[6]) end
return {id, 0}
"""

# {status, newest id, entries after ARGV[1]}. An id older than the oldest entry of
# a stream that has lost entries may have missed some of them. So may an id newer
# than the newest: then the log itself is not the one the id came from.
const replayScript = """
local after = ARGV[1]
if redis.call('EXISTS', KEYS[1]) == 0 then
  return {(after == '' or after == '0-0') and 'ok' or 'trimmed', '0-0', {}}
end
local info, raw = {}, redis.call('XINFO', 'STREAM', KEYS[1])
for i = 1, #raw, 2 do info[raw[i]] = raw[i + 1] end
local last = info['last-generated-id']
if after == '' then return {'ok', last, {}} end
local function less(a, b)
  local ams, aseq = string.match(a, '(%d+)-(%d+)')
  local bms, bseq = string.match(b, '(%d+)-(%d+)')
  ams, aseq, bms, bseq = tonumber(ams), tonumber(aseq), tonumber(bms), tonumber(bseq)
  return ams < bms or (ams == bms and aseq < bseq)
end
local oldest = info['length'] > 0 and info['first-entry'][1] or last
if less(last, after) or
   (info['entries-added'] > info['length'] and less(after, oldest)) then
  return {'trimmed', last, {}}
end
return {'ok', last, redis.call('XRANGE', KEYS[1], '(' .. after, '+', 'COUNT', ARGV[2])}
"""

proc open*(r: var Redis, cfg: Config) =
  r.connect(cfg.redisHost, cfg.redisPort, cfg.redisPassword)

proc publish*(r: var Redis, cfg: Config, channel, name, data, key: string): Published =
  ## Append one event. With an idempotency `key` a repeated call returns the first
  ## one's id and appends nothing, so an unanswered call can be made again.
  var cmd = @["EVAL", publishScript, if key.len > 0: "3" else: "2",
              logKey, channelKey(channel)]
  if key.len > 0: cmd.add "relay:key:" & channel & ":" & key
  cmd.add [$logLength, $cfg.history, channel, name, data, $dedupeMs]
  let reply = r.call(cmd)
  Published(id: reply.items[0].str, duplicate: reply.items[1].num == 1)

proc toEvent(entry: Resp): Event =
  result.id = parseEventId(entry.items[0].str)
  let f = entry.items[1].items
  for i in countup(0, f.len - 2, 2):
    case f[i].str
    of "c": result.channel = f[i + 1].str
    of "e": result.name = f[i + 1].str
    of "d": result.data = f[i + 1].str
    else: discard

proc replay*(r: var Redis, channel, after: string): Page =
  ## The events after the id `after`, a page at a time. With "" only the newest id.
  let reply = r.call("EVAL", replayScript, "1", channelKey(channel), after, $pageCount)
  result.status = if reply.items[0].str == "ok": Ok else: Trimmed
  result.last = parseEventId(reply.items[1].str)
  let entries = reply.items[2].items
  result.more = entries.len == pageCount
  var bytes = 0
  for e in entries:
    if bytes >= pageBytes:
      result.more = true
      break
    result.events.add toEvent(e)
    bytes += result.events[^1].data.len

proc newest*(r: var Redis): EventId =
  ## The id the tail starts after.
  if r.call("EXISTS", logKey).num == 0: return
  let info = r.call("XINFO", "STREAM", logKey).items
  for i in countup(0, info.len - 2, 2):
    if info[i].str == "last-generated-id": return parseEventId(info[i + 1].str)

proc lostSince*(r: var Redis, id: EventId): bool =
  ## May entries after `id` have been trimmed from the tailed stream, or the whole
  ## stream been lost?
  if r.call("EXISTS", logKey).num == 0: return id != EventId()
  let info = r.call("XINFO", "STREAM", logKey).items
  var length, added: int64
  var oldest, last: EventId
  for i in countup(0, info.len - 2, 2):
    let v = info[i + 1]
    case info[i].str
    of "length": length = v.num
    of "entries-added": added = v.num
    of "last-generated-id": last = parseEventId(v.str)
    of "first-entry":
      if v.kind == rArray: oldest = parseEventId(v.items[0].str)
    else: discard
  if length == 0: oldest = last
  last < id or (added > length and id < oldest)

proc tail*(r: var Redis, after: EventId, blockMs: int): seq[Event] =
  ## Wait up to `blockMs` for events after `after`.
  let reply = r.callFor(blockMs + 3000, "XREAD", "COUNT", $tailCount, "BLOCK",
                        $blockMs, "STREAMS", logKey, $after)
  if reply.kind != rArray: return
  for e in reply.items[0].items[1].items: result.add toEvent(e)
