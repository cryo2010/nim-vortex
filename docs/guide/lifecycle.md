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

A second server on an address and port that this process already serves is refused
at `start`, until the first one has been asked to stop. Another process may share
them, so a new release can start before the old one stops. Different addresses may
have the same port, also when one of them is the wildcard: a server on `127.0.0.1`
then gets every connection to that address, and one on all interfaces the others.

TCP connections stay with the old process then. Those over HTTP/3 may not: the kernel
divides the UDP packets anew among the sockets of both, so half of the open connections,
if both have as many threads, end when the second process starts, with the requests on
them. Give both the same `h3ResetKey`, and their clients are told at once and connect
again. Without it they wait for their idle timeout. The same goes for the clients of a
process that crashed.

```nim
app.serve(443, config = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  h3ResetKey = getEnv("H3_RESET_KEY")))    # openssl rand -hex 32
```

The key belongs to one host and is a secret. Use another one on each host: see
[HARDENING.md](https://github.com/cryo2010/nim-vortex/blob/main/HARDENING.md#quic-ingress-http3). To end no connection at all, start the
new process on another host or port and have a load balancer move the clients.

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

## Work on an event loop

Each connection belongs to one event loop, a thread of its own, and only that
thread may write to its `SseStream`s and streamed responses. `post` hands a task
to a loop from any thread:

```nim
var streams {.threadvar.}: seq[SseStream]       # one list per loop

proc events(req: Request, res: Response) =
  streams.add res.sse()

proc deliver(event: string) {.gcsafe.} =        # runs on the loop
  var i = 0
  while i < streams.len:
    if streams[i].alive:
      discard streams[i].send(event)
      inc i
    else: streams.del(i)

# on the thread that receives the events, with `server` what start() returned
for loop in server.loops: loop.post(event, deliver)
```

`post` returns `true` when the task will run: exactly once, on the loop's own
thread, never inside the call, and in the order of the calls made by one thread.
It returns `false` once the loop has ended, and the task then never runs. A loop
that is draining still takes tasks and runs all it took before it ends. Only
values may cross, as with `req.blocking(...)`: a ref, ptr or closure is a compile
error, `isolate(...)` moves a uniquely-owned ref in, and handles (`WebSocket`,
`Response`, `SseStream`) may cross as they are. With an async adapter the task may
start a coroutine. Nothing limits how many tasks may wait.

A loop handle comes from `server.loops`, `req.loop`, `ws.loop`, `s.loop`, or
`currentLoop()` on the loop itself. It can be kept and used at any time, after the
server has closed too. `loop.id` is its index in `server.loops` and never changes.

Three settings run code on every loop's own thread: `onLoopStart` before it serves
(`start` waits for it and raises if it raised), `onLoopDrain` when a graceful
shutdown begins, after `drainDelay`, and `onLoopStop` as the last thing, with all
connections gone and all tasks done:

```nim
proc started(loop: LoopHandle) = echo "loop ", loop.id, " is up"

app.serve(8080, config = initVortexConfig(onLoopStart = started))
```

## Open event streams at shutdown

An event stream has no end of its own, so a graceful shutdown waits for it until
`shutdownGrace` is up and then cuts it, without a proper end. End the streams when
the drain begins instead, from `onLoopDrain`, which runs on each loop:

```nim
proc endStreams(loop: LoopHandle) =
  for s in streams:                   # the per-loop list from the example above
    discard s.send("", event = "reconnect")
    s.close()
  streams.setLen(0)

app.serve(8080, config = initVortexConfig(onLoopDrain = endStreams))
```

Each client then gets the last event and a clean end of stream on HTTP/1.1, 2 and
3, reconnects to another server with its `Last-Event-ID`, and the server exits as
soon as the last one is through. The listener is closed by then, so nobody comes
back here. An async handler that loops on its own stream can check `req.isDraining`
on each turn instead.
