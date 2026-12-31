## Handles to a server's event loops: run a task on a loop from any thread.
##
## A connection belongs to one event-loop thread for its whole life, and so does
## everything that writes to it (an `SseStream`, a streamed response). A thread
## that is not that loop, a subscriber feeding a broadcast, say, hands the work
## over: `post` queues a task that the loop then runs on its own thread.
##
##   var streams {.threadvar.}: seq[SseStream]     # one list per loop
##
##   proc deliver(event: string) {.gcsafe.} =      # runs on the loop
##     for s in streams: s.send(event)
##
##   for loop in server.loops: loop.post(event, deliver)   # from any thread

import std/isolation
import ./connection, ./blockingguard, ./settings

export LoopHandle, LoopHook

type
  TaskBox[T] = object
    run: proc (data: T) {.nimcall, gcsafe.}
    data: T

var loopOfThread* {.threadvar.}: ptr LoopCore
  ## Internal: set by the loop thread itself.

var installAsync*: proc (core: ptr LoopCore) {.nimcall, gcsafe.}
  ## Internal: set by the async adapter's module as the program starts. Each loop's
  ## thread calls it before the first event, and so before any code of the
  ## application's: the loop then has a dispatcher, and a pump that drives it.

var asyncAdapters*: int
  ## Internal: how many of them the program has. A loop drives one. With two it is
  ## the one that the loop uses first, and `installAsync`, which is the last one's,
  ## is called only for hooks and posted tasks.

var dispatcherDescriptors*: int
  ## Internal: how many descriptors that dispatcher takes. Set with `installAsync`.

func isNil*(loop: LoopHandle): bool {.inline.} = loop.core == nil
  ## True for the handle `currentLoop` returns off a loop.

proc id*(loop: LoopHandle): int {.inline.} =
  ## 0 ..< the number of loops, the loop's place in the server's `loops`, the same
  ## for as long as the server runs. Unique within one server only. -1 for a nil
  ## handle.
  if loop.core == nil: -1 else: loop.core.id

proc currentLoop*(): LoopHandle {.inline.} =
  ## The event loop whose thread this is; nil (`isNil`) on any other thread, a
  ## `blocking:` worker's included (ask the request there: `req.loop`).
  LoopHandle(core: loopOfThread)

proc isDraining*(loop: LoopHandle): bool {.inline.} =
  ## The loop's server has been asked to stop. Any thread, any time.
  loop.core != nil and loop.core.shared.isDraining

proc runBox[T](box: pointer, run: bool) {.nimcall, gcsafe.} =
  let b = cast[ptr TaskBox[T]](box)
  try:
    if run: b.run(move b.data)
  finally:
    `=destroy`(b[])
    deallocShared b

proc postBox[T](loop: LoopHandle, data: sink T,
                task: proc (data: T) {.nimcall, gcsafe.}): bool =
  if loop.core == nil: return false
  let b = createShared(TaskBox[T])
  b.run = task
  b.data = data
  settleRefs(T)
  result = loop.core.outbox.tryPush OutMsg(kind: omTask, user: b,
                                           buf: cast[pointer](runBox[T]))
  if not result: runBox[T](b, run = false)

proc post*[T](loop: LoopHandle, data: sink T,
              task: proc (data: T) {.nimcall, gcsafe.}): bool {.discardable.} =
  ## Run `task(data)` on this event loop's thread. Call it from any thread, the
  ## loop itself included; it never waits.
  ##
  ## True means that the task will run, exactly once: after `onLoopStart` and
  ## before `onLoopStop`, and in the order of the calls when one thread posts
  ## several (`ws.send` and `res.send` from that thread keep their place among
  ## them). It never runs inside this call, not even on the loop itself. False
  ## means that it never will, because the loop has ended.
  ##
  ## A loop goes on taking tasks throughout a graceful shutdown. It refuses them
  ## once its last connection is gone; the ones it had accepted run first. A loop
  ## that has ended, with its server or on its own, refuses for good, and the
  ## handle stays safe to use.
  ##
  ## Only values may cross: `data` that reaches a ref, a ptr or a closure is
  ## rejected at compile time, as for `req.blocking`, and `task` is a plain proc
  ## that captures nothing. Handles may cross (`WebSocket`, `Response`,
  ## `SseStream`, `LoopHandle`), and a ref wrapped in `isolate(...)`. The task finds
  ## what belongs to its loop in `{.threadvar.}`s.
  ##
  ## The task runs between the loop's other work, so keep it short, and do not
  ## block in it. With an async adapter it may start a coroutine (`asyncCheck` or
  ## `asyncSpawn`); the loop's end does not wait for that. One that raises is
  ## logged to stderr. Nothing bounds how many tasks may wait: a sender that
  ## outruns the loop has to pace itself.
  assertPostedType(T)
  postBox(loop, data, task)

proc post*[T](loop: LoopHandle, data: sink Isolated[T],
              task: proc (data: T) {.nimcall, gcsafe.}): bool {.discardable.} =
  ## The same with a uniquely-owned reference: `loop.post(isolate(x), task)`.
  var d = data
  postBox(loop, extract(d), task)

proc post*(loop: LoopHandle,
           task: proc () {.nimcall, gcsafe.}): bool {.discardable.} =
  ## The same without data.
  postBox(loop, task, proc (t: proc () {.nimcall, gcsafe.}) {.nimcall, gcsafe.} =
    t())

proc workerStats*(loop: LoopHandle): WorkerStats =
  ## The gauges of the worker pool this loop's server runs. Any thread, any time.
  if loop.core != nil: result = loop.core.shared.workerStats
