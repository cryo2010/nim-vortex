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

## Worker threads

`onWorkerStart` and `onWorkerStop` run once on each
worker thread, before its first `blocking:` body and after its last, to open and
close what the bodies use:

```nim
var db {.threadvar.}: DbConn        # one per worker

proc openDb(worker: int) = db = open("localhost", "app", "secret", "shop")
proc closeDb(worker: int) = db.close()

app.serve(8080, config = initVortexConfig(
  onWorkerStart = openDb, onWorkerStop = closeDb))
```

`start` and `serve` wait for every worker's start hook, and raise if one of them
raised: a server never takes requests with a worker that is missing its
connection. Catch the error in the hook to start without. The stop hooks run once
all requests are done, within `shutdownHardTimeout`. An error in one is logged.

`req.workerStats` (also on the object `start` returns, from any thread) has the
pool's gauges: `workers`, `busy`, `queued` (bodies waiting for a worker) and
`shed` (bodies refused at `maxBlockingQueue`, a running total).
