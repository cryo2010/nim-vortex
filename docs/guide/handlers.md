---
description: "Writing sync and async handlers, and moving blocking work to the worker pool."
---

# Handlers

A handler is a plain `proc (req: Request, res: Response)` or `proc (req: Request, res: Response) {.async.}`. It runs
**inline on the event loop**, so it must never block (no sync DB calls, no
`sleep`). Read the request through `req`, reply through `res`.

## What handlers share

Every event loop calls the same handlers, middleware and hooks, many at a time. What
such a closure captures, they share:

```nim
proc greet(name: string): RequestHandler =       # one `name` for all loops
  result = proc (req: Request, res: Response) =
    req.onDisconnect(proc (req: Request) = echo name, " was not greeted")
    res.send(Http200, "Hello, " & name)
```

- Reading a captured value is safe, and so are closures that a handler makes over
  it, as above.
- Changing one is not, unless it is an `Atomic` or a lock guards it.
- Reading *through* a captured `ref` is safe. **Copying** it (`let s = store`, or
  passing it to an `{.async.}` proc, which keeps its arguments) changes its reference
  count, which Nim does not do atomically. vortex takes care of the refs that Nim's
  cycle collector can find: closures, and **inheritable** types, which a type of your
  own becomes with `ref object of RootObj`. It finds those wherever they are, in
  tables and in other objects too.
- Any other `ref` that handlers copy needs `--mm:atomicArc`, which makes every count
  atomic: a plain `ref object`, a `JsonNode`, a node of a tree or a linked list. (vortex
  does find a type that refers to itself when a closure captures it directly, but not
  in a `Table` or behind a plain `ref object`.) If you need the cycle collector,
  `-d:gcAtomicArc` with `--mm:orc` makes the counts atomic of types that cannot be part
  of a cycle, a `JsonNode` or an object of strings, say, but **not** those of a type that
  refers to itself, nor of an inheritable one marked `{.acyclic.}`: leave the mark out.
  The define must come **after** `--mm:orc` on the command line. Nim 2.4 silently drops
  one that comes before, or that is in a `.nims` file while `--mm:orc` is on the command
  line.
- A **global** is not captured, so vortex does not see it. To share a `ref`, hand it to
  a proc that makes the handler, as above.
- **vortex can only take care of what is there when the first server that uses it
  starts.** A closure or `ref` that is put into shared state later (a list of
  subscribers, a cache of objects) has an ordinary count. Two loops that copy it can
  crash the program, with a lock around each copy too, since the copies are dropped
  outside of it. Plain values, strings included, are fine under a lock.

For such state there are two ways:

- Give each loop its own, in a `{.threadvar.}`, and reach the others with
  [`loop.post`](/guide/lifecycle#work-on-an-event-loop), which takes a value to each of them:

  ```nim
  var subscribers {.threadvar.}: Table[int, proc (s: string) {.gcsafe.}]

  proc deliver(news: string) {.gcsafe.} =          # runs on each loop
    for tell in subscribers.values: tell(news)

  for loop in server.loops: loop.post("news", deliver)
  ```
- Build with `--mm:atomicArc`, where every count is atomic. It has no cycle collector,
  so a cycle that your code makes and does not break is never freed.

What handlers, middleware and hooks capture stays for the life of the process, since
a reference to it may have gone anywhere. A destructor does not close a captured
file or database: close it yourself after `close`. (With Nim 2.2, also drop what
handlers gave to a thread of your own before `close`, or build with `-d:useMalloc`:
its allocator can crash when it frees what a thread that has ended made.) To start
the same application again costs nothing; a program that builds a new one for each
start keeps the closures of all. Two servers may share an application. What they do
not share is best made in a proc for each: the closures in one proc have all its
captured variables in common, and those that are set after the first of the servers
started are "later" as above.

## Blocking work

For synchronous work (a sync DB driver, file IO, CPU-bound work), `req.blocking:`
moves the body to a worker pool. Inside it, `req`/`res` are injected and the
block must call `res.send`. The block runs on another thread, so it **cannot
capture surrounding locals**; instead, name the values you need in the call and
they are **moved** into the worker, usable by name inside:

```nim
import std/tables

proc handler(req: Request, res: Response) =
  let limit = req.query.getOrDefault("limit")
  req.blocking(limit):                          # `limit` moved into the worker
    let rows = db.getAllRows(sql"select … limit ?", limit)
    res.send(Http200, rows)   # seq -> JSON array, application/json automatically
```

Pass several values (`req.blocking(a, b, c):`); they ride in as a tuple, each
usable by name. Capturing any other surrounding local is a compile error (that
is the guardrail that keeps loop-thread state off the worker). Globals are not
covered by it: a global used in the block, like `db` above, is shared by every
worker, so it must be thread-safe. With no values, `req.blocking:` just runs the block on a worker.

### Pool size and load shedding

The pool is bounded by `workerThreads` (default `numThreads * 2`). By default
work queues without limit behind busy workers; set `maxBlockingQueue` to shed
load instead: once every worker is busy and that many tasks are already
waiting, a new `req.blocking:` answers `503 Service Unavailable` and the
awaitable `req.blocking(...)` raises `PoolSaturatedError`, so one slow or stuck
endpoint cannot back up the whole server. Keep `blocking:` bodies bounded and
give them their own timeouts: Nim cannot cancel a running thread, so a body
that never returns holds its worker until shutdown, where `shutdownHardTimeout`
(default `shutdownGrace + 5` seconds) detaches it rather than hanging `close`.
`responseTimeout` does not run while a body of the request is queued or running.
The pool keeps taking work while the server drains, so a request in flight at a
stop request can finish, blocking calls included, within `shutdownGrace`.

Over HTTP/1.1 a connection waits for its blocking body, since its responses go out
in order. Over HTTP/2 and HTTP/3 the other requests on the connection do not wait.
One HTTP/2 or HTTP/3 connection can have `maxConcurrentStreams` such bodies queued
or running, holding request bodies of `max(h2ConnWindow, maxBodySize)` in all
(`h3ConnWindow` on HTTP/3). At either limit the server takes no more from an
HTTP/2 connection until one is done, and gives an HTTP/3 client no credit for more
data or streams.

### What may cross to the worker

Only **value data** may cross to the worker. A `ref`, `ptr`, or `closure` (or a
value that has one nested in a field, e.g. an object with a `ref` field) is
**rejected at compile time**: it would be *shared* with the worker, not copied,
so mutating it there races the loop thread. Value types are deep-copied and
safe, including `string`, `seq`, `Table`, and objects/tuples built from them. To
move a *uniquely-owned* reference in, wrap it with `isolate(...)` (from the
re-exported `std/isolation`) as a `var`; inside the block it is the plain type:

```nim
var user = isolate(loadUser(id))   # compiler-checked proof of unique ownership
req.blocking(user):                # allowed; `user` is a User inside the block
  res.send(Http200, render(user))
```

Otherwise, pass the value data the block needs and return the result rather than
sharing a reference across the boundary.

### In an async handler

In an async handler (`import vortex/asyncdispatch` or `vortex/chronos`),
`req.blocking` is *awaitable and returns the block's value*: the handler
suspends until the worker finishes (the loop keeps serving others), then resumes
with the result moved back. The `await` is implicit, so it reads the same as the
sync form:

```nim
proc report(req: Request, res: Response) {.async.} =
  let user = await loadUser(req.param("id"))
  let data = req.blocking(user):     # runs on a worker; handler suspends here
    buildReport(user)                # whatever the block returns...
  res.send(Http200, data)            # ...is available back on the loop
```

Returning a value is async-only: a pure sync handler can't suspend, so there
`req.blocking` is terminal (the block sends the response itself).

### When the request is already over

If the request is over when the handler reaches this awaitable `req.blocking`,
the block does not run and the line raises `RequestGoneError`. There are two
ways to get there, and the error's `answered` field tells them apart:

- **The client left** (`answered` is false): it disconnected, or its HTTP/2 or
  HTTP/3 stream was reset. It is false as well when vortex ended the request over
  the handler's head, with a `413` for its body or a timeout. Uncaught, the error
  unwinds the handler, so each `finally` runs, and sends and logs nothing.
- **The response is already complete** (`answered` is true): `res.send`,
  `res.finish`, `res.abort` or `res.sendFile` came first, or a `sendHead` for a
  HEAD request. This holds whatever the response's size, however much of it is
  still being written, and if the client leaves before the rest is out. A
  `sendFile` counts from the call, whether it ends as the file, a `404` or a
  `503` from a full worker pool. Uncaught, it is also logged (at most one line every few
  seconds per loop thread), because work you meant to do was dropped. Do worker
  work before answering, or run it on a thread of your own.

A response that is still open (`sendHead`, then `req.blocking`, then `write`)
may use it freely. An awaited `res.write` or `res.drained()` raises `RequestGoneError`
as well, only when the client left. Do not retry on it: a request that is over stays
over, so every further call raises it again.

```nim
proc upload(req: Request, res: Response) {.async.} =
  let tmp = openTemp()
  try:
    while true:
      let chunk = await req.read()
      if chunk.len == 0: break
      tmp.write(chunk)
    if not req.bodyComplete:           # "" also means the body was cut short
      res.send(Http400, "incomplete upload")   # no-op if the client left
      return
    let path = tmp.path
    let digest = req.blocking(path):   # RequestGoneError if the client left
      sha256File(path)
    res.send(Http200, digest)
  finally:
    tmp.remove()                       # runs either way
```

A request that goes away once the block was dispatched does not interrupt it:
the block runs to its end and its result comes back as usual.

### Exceptions

An exception the block raises fails the awaited call, so it re-raises in the
handler at the `req.blocking` line; left uncaught it answers `500` like any
other handler exception. A `Defect` (a failed `doAssert`, an `IndexDefect`;
catchable under the default `--panics:off`) cannot fail a future, so it arrives
as a `BlockingDefectError` whose message names the Defect
(`"AssertionDefect: ..."`), followed by a `Stack trace:` line and the trace (a
full trace on a debug build, the raise site only with stack traces off).

## Answering from a detached task

An async handler does not have to answer before its future completes. It can
hand `res` to a task it does not await (an `asyncCheck`ed or `asyncSpawn`ed
producer, a timer) and return; that task's `res.send` answers the request
whenever it runs, flushes it at once and moves the connection on to the next
request. A loop-thread `send` that answers a request after the handler
suspended does this wherever it runs, so the request is over at the `send`,
not when the handler returns: read what you still need from `req` before
answering, since its reads come back empty after that, and the handler's
later calls on `res` are no-ops. This works even when the handler returns
without ever suspending.

A detached task is not watched by the server, so nothing answers for it if it
fails: an exception that escapes an `asyncCheck`ed (or `asyncSpawn`ed)
producer is logged (`vortex: async adapter: a detached task failed (the loop
carries on): ...`) and the loop keeps serving, but that request gets no answer
until `responseTimeout`, which is off by default. Under `--panics:on` a failed
`asyncSpawn`ed task aborts the process. Catch errors inside the producer and
answer them yourself:

```nim
proc producer(res: Response) {.async.} =
  try:
    res.send(Http200, await fetchReport())
  except CatchableError:
    res.send(Http500, "report failed")
```
