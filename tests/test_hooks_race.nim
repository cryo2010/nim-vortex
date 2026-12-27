## ThreadSanitizer regression: the request hooks across threads (#430, #431).
##
## `onComplete` and `onError` are closures the application makes on one thread
## and every loop thread and worker calls. Like the handler they travel as raw
## pointers (RawClosure): a traced copy per thread would race the environment's
## non-atomic refcount. What a worker's error carries of its request comes from
## its snapshot, never from loop memory. Built under `-fsanitize=thread` by
## `nimble testrace`, which aborts on a race; the counts are checked either way.
import vortex
import std/[atomics, net, os, posix, strutils]
import ./drainhelper

const paths = ["/ok/1", "/raise/2", "/worker/3", "/worker-args/4", "/nope", "/leave"]

type Tally = ref object                  # captured: an environment to refcount
  prefix: string

var completed, errors, left, mismatched: Atomic[int]

proc hooks(cfg: var VortexConfig) =
  let tally = Tally(prefix: "/")
  cfg.onComplete = proc (info: RequestInfo) {.gcsafe.} =
    if info.path.startsWith(tally.prefix): completed.atomicInc
  cfg.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
    errors.atomicInc
    if not info.path.startsWith(tally.prefix) or e.msg != info.path or
        info.header("host") != "x" or info.route.len == 0:
      mismatched.atomicInc

proc exchange(port: Port, path: string) =
  let s = newSocket(buffered = false)
  try:
    s.connect("127.0.0.1", port)
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    if path != "/leave":
      var buf = newString(4096)
      while posix.recv(s.getFd, addr buf[0], buf.len, cint(0)) > 0: discard
  except CatchableError: discard
  finally: s.close()

proc hammer(arg: tuple[port: Port, reps: int]) {.thread.} =
  for _ in 0 ..< arg.reps:
    for p in paths: exchange(arg.port, p)

when isMainModule:
  let router = newRouter()
  router.get("/ok/:id", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  router.get("/raise/:id", proc (req: Request, res: Response) {.gcsafe.} =
    raise newException(ValueError, req.path))
  router.get("/worker/:id", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking: raise newException(ValueError, req.path))
  router.get("/worker-args/:id", proc (req: Request, res: Response) {.gcsafe.} =
    let msg = req.path
    req.blocking(msg): raise newException(ValueError, msg))
  router.get("/leave", proc (req: Request, res: Response) {.gcsafe.} =
    req.onDisconnect(proc (req: Request) {.gcsafe.} =
      left.atomicInc
      response(req).send(Http200, "")))
  let clients = parseInt(getEnv("RR_CLIENTS", "6"))
  let reps = parseInt(getEnv("RR_REPS", "40"))
  for round in 1 .. 2:                   # the second server's hooks are its own
    var cfg = initVortexConfig(numThreads = 4, workerThreads = 4,
                               reusePort = true, shutdownGrace = 3)
    hooks(cfg)
    let srv = newVortex(router.toHandler, cfg).start(0)
    var threads = newSeq[Thread[tuple[port: Port, reps: int]]](clients)
    for t in threads.mitems: createThread(t, hammer, (srv.port, reps))
    joinThreads(threads)
    let n = clients * reps * round
    # The last `/leave` may still be in a listen queue, which close() drops.
    discard until(proc(): bool = completed.load >= n * paths.len)
    srv.close()
    doAssert completed.load == n * paths.len, $completed.load
    doAssert errors.load == n * 3, $errors.load
    doAssert left.load == n, $left.load
    doAssert mismatched.load == 0
  echo "hooks race regression ok"
