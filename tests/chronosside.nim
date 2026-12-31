## A server with the chronos adapter, for a program whose other one uses asyncdispatch
## (test_two_adapters).

import std/httpcore
import vortex/[settings, server, routing]
import vortex/chronos

proc hWait(req: Request, res: Response) {.async.} =
  await sleepAsync(chronos.milliseconds(20))
  res.send(Http200, "chronos")

proc startChronosServer*(cfg: VortexConfig): Vortex =
  let rt = newRouter()
  rt.get("/", hWait)
  newVortex(rt.toHandler, cfg).start(0)
