## Settings, from the environment. Read once, before any thread starts.

import std/[os, strutils, tables]
import ./m3u8, ./tokens

type Config* = object
  dataDir*, assetsDir*: string
  ingestPort*, edgePort*: int
  edgeThreads*: int           ## event loops of the edge, 0 = one per core
  certFile*, keyFile*: string
  publishKeys*: Table[string, string]   ## stream -> bearer token
  playSecret*: string
  liveWindow*: int            ## segments in the live playlist
  dvrSeconds*, retainSeconds*, vodTtlSeconds*: int
  gateSeconds*: int           ## how long a playlist waits for its segments
  maxSegmentBytes*, maxWaiters*: int

proc setting(name: string, default: int, least = 0): int =
  let s = getEnv(name)
  try: result = if s.len == 0: default else: parseInt(s)
  except ValueError: quit name & " must be a number, not " & s.escape
  if result < least: quit name & " must be at least " & $least

proc loadConfig*(): Config =
  let demo = getEnv("HLS_DEMO") == "1"
  result = Config(
    dataDir: getEnv("HLS_DATA", "/data"),
    assetsDir: getEnv("HLS_ASSETS", "/app/assets"),
    ingestPort: setting("HLS_INGEST_PORT", 8080),
    edgePort: setting("HLS_EDGE_PORT", 8443),
    edgeThreads: setting("HLS_EDGE_THREADS", 0),
    certFile: getEnv("HLS_CERT"), keyFile: getEnv("HLS_KEY"),
    playSecret: getEnv("HLS_PLAY_SECRET"),
    liveWindow: setting("HLS_LIVE_SEGMENTS", 6, 3),
    dvrSeconds: setting("HLS_DVR_SECONDS", 3600, 10),
    retainSeconds: setting("HLS_RETAIN_SECONDS", 120),
    vodTtlSeconds: setting("HLS_VOD_TTL_SECONDS", 86_400, 1),
    gateSeconds: setting("HLS_GATE_SECONDS", 10, 1),
    maxSegmentBytes: setting("HLS_MAX_SEGMENT_BYTES", 32 * 1024 * 1024, 1),
    maxWaiters: setting("HLS_MAX_WAITERS", 10_000))
  var keys = getEnv("HLS_PUBLISH_KEYS")
  if demo:
    # Secrets nobody else knows, new at every start.
    if result.playSecret.len == 0: result.playSecret = randomHex(32)
    if keys.len == 0: keys = "demo=" & randomHex(16)
  for entry in keys.split(','):
    let eq = entry.find('=')
    if eq < 0: continue
    let (stream, key) = (entry[0 ..< eq].strip(), entry[eq + 1 .. ^1].strip())
    if not stream.isSafeName: quit "HLS_PUBLISH_KEYS: bad stream name " & stream.escape
    if key.len < 16: quit "HLS_PUBLISH_KEYS: the key of " & stream & " is shorter than 16"
    result.publishKeys[stream] = key
  if result.publishKeys.len == 0:
    quit "HLS_PUBLISH_KEYS is not set (stream=key,...); HLS_DEMO=1 makes one up"
  if result.playSecret.len < 32:
    quit "HLS_PLAY_SECRET needs 32 characters or more; HLS_DEMO=1 makes one up"
  if result.certFile.len == 0 or result.keyFile.len == 0:
    quit "HLS_CERT and HLS_KEY are not set: the edge serves TLS only"

var settings: Config

proc useConfig*(c: Config) = settings = c     ## before any thread starts

proc sharedConfig*(): ptr Config {.gcsafe.} =
  {.cast(gcsafe).}: addr settings

template conf*(): untyped = sharedConfig()[]  ## read-only
