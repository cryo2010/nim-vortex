## Active health checks: one loop asks every origin, all loops use the answers.

import vortex/chronos
import navi/chronos except Request, Response
import ./[config, pool, state]

proc ask(api: Navi, origin: int): Future[bool] {.async.} =
  let sr = await api.stream(GET, cfg().origins[origin].url & cfg().healthPath)
  result = sr.status == 200
  await sr.close()

proc watchOrigin(origin: int) {.async.} =
  # Two failures in a row take an origin out, one success brings it back. On a
  # connection of its own: how busy the clients keep the others says nothing about
  # the origin.
  var bad = 0
  var api = newClient(cfg().origins[origin])
  while true:
    var healthy = false
    try: healthy = await api.ask(origin).wait(milliseconds(int(cfg().healthTimeout * 1000)))
    except CancelledError as e: raise e
    except CatchableError: discard
    if healthy: bad = 0
    else:
      inc bad
      await api.closeQuietly()
      api = newClient(cfg().origins[origin])
    if healthy or bad >= 2:
      if origins.checked(origin, healthy):
        logLine cfg().origins[origin].name, (if healthy: " is healthy" else: " is not healthy")
    await sleepAsync(milliseconds(int(cfg().healthInterval * 1000)))

proc watchOrigins*(): seq[Future[void]] =
  for i in 0 ..< cfg().origins.len: result.add watchOrigin(i)
