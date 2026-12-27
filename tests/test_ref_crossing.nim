## Refs that cross threads: `loop.post(isolate(x), ...)` and `req.blocking(x)`. ORC
## lists the refs that may be part of a cycle per thread; one that crossed while
## still listed corrupted both threads' lists and crashed within a few hundred
## calls. The awaited `req.blocking` is in test_adapter_loops.nim. Also run under
## TSan by `nimble testrace`.

import std/[unittest, net, os, atomics, httpcore]
import vortex/[settings, request, server]
import ./helper, ./drainhelper, ./reftree

const each = 4000

var ran, wrong: Atomic[int]

proc task(t: Tree) {.nimcall, gcsafe.} =
  if t.count != 6: discard wrong.fetchAdd(1)
  discard ran.fetchAdd(1)

proc poster(loop: LoopHandle) {.thread.} =
  for i in 1 .. each:
    doAssert loop.post(isolate(build(5)), task)
    if i mod 200 == 0: sleep(1)

proc handler(req: Request, res: Response) {.gcsafe.} =
  var tree = isolate(build(5))
  req.blocking(tree):
    tree.kids.add tree.kids[0]
    res.send(Http200, $tree.count)

proc client(port: Port) {.thread.} =
  {.gcsafe.}:
    let s = connectTimeout(port, 10_000)
    for i in 0 ..< 500:
      s.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
      if s.readHttpResponse(10_000).body != "6": discard wrong.fetchAdd(1)
    s.close()

suite "refs that cross threads":
  setup:
    ran.store(0)
    wrong.store(0)
    let srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 2, workerThreads = 4)).start(0)
  teardown: srv.close()

  test "posted to a loop":
    var threads: array[4, Thread[LoopHandle]]
    for i, t in threads.mpairs: createThread(t, poster, srv.loops[i mod 2])
    joinThreads threads
    check until(proc(): bool = ran.load == 4 * each)
    check wrong.load == 0

  test "moved into a blocking: body":
    var threads: array[4, Thread[Port]]
    for t in threads.mitems: createThread(t, client, srv.port)
    joinThreads threads
    check wrong.load == 0
