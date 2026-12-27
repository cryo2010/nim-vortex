## The certificate watcher: a thread that reads the certificate files every few
## seconds and has vortex load them when they changed. Connections that are open stay
## open; new handshakes get the new certificate.

import std/[atomics, os]
import vortex/chronos
import ./[config, pool, state]

var
  watcher: Thread[ptr Vortex]
  stop: Atomic[bool]
  reloads*, failedReloads*: Atomic[int]

proc contents(): seq[string] =
  ## Every file's content: a modification time can miss a change, or tell of none.
  var paths = @[cfg().cert, cfg().key]
  if cfg().clientCa.len > 0: paths.add cfg().clientCa
  for s in cfg().sni:
    paths.add s.cert
    paths.add s.key
  for p in paths:
    result.add(try: readFile(p) except IOError: "")

proc watch(server: ptr Vortex) {.thread.} =
  var applied = contents()
  var failed: seq[string]
  while not stop.load:
    # In small steps, or a long interval would hold up the shutdown.
    let next = nowMs() + max(100, int(cfg().watchSeconds * 1000))
    while nowMs() < next and not stop.load: sleep 50
    if stop.load: break
    let now = contents()
    if now == applied: continue
    # All or nothing: a pair caught half written does not load, the old one stays in
    # use, and the next round tries again.
    if server[].reloadTls():
      applied = now             # read before vortex did, so a later write is noticed
      failed = @[]
      reloads.atomicInc
      logLine "certificates reloaded"
    elif now != failed:
      failed = now
      failedReloads.atomicInc
      logLine "certificates not loaded, keeping the old ones: ", server[].lastTlsReloadError

proc startWatcher*(server: var Vortex) =
  if cfg().watchSeconds > 0: createThread(watcher, watch, addr server)

proc stopWatcher*() =
  stop.store(true)
  if cfg().watchSeconds > 0: joinThread(watcher)
