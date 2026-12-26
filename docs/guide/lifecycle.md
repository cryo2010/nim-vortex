---
description: "Graceful shutdown, readiness checks, worker and loop hooks, and running work on an event loop."
---

# Server lifecycle

## Graceful shutdown

A stop request (SIGINT or SIGTERM under `serve`, or `requestShutdown` / `close`)
drains the server: the listeners close, requests in flight finish, those whose body
is still arriving included, WebSockets get their 1001 close, and whatever is still
open after `shutdownGrace` seconds is cut.

A load balancer finds out only from a refused connection, unless you give it
notice. With `drainDelay` the server first goes on serving as before, new
connections included, for that many seconds, while `isDraining` already reads
true. Answer the readiness check from it:

```nim
app.get("/readyz", proc (req: Request, res: Response) =
  if req.isDraining: res.send(Http503, "draining")
  else: res.send(Http200, "ok"))

app.serve(8080, config = initVortexConfig(
  drainDelay = 10,        # longer than the balancer needs to notice a failed check
  shutdownGrace = 20))    # starts once the delay is over
```

`req.isDraining` and `isDraining` on the object `start` returns may be asked from
any thread at any time. They turn true with the stop request and stay true after
the server has closed. `drainDelay` also comes on top of `shutdownHardTimeout`.
