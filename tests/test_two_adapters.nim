## A program that imports both async adapters: each server uses the one of its handlers
## (#547). chronos is not a dependency of the default suite, so -d:vortexChronos only.

when defined(vortexChronos):
  import std/[unittest, httpcore, net]
  from std/httpclient import newHttpClient, getContent, close
  import vortex/[settings, server, routing]
  import vortex/asyncdispatch
  import ./chronosside

  proc hWait(req: Request, res: Response) {.async.} =
    await sleepAsync(20)
    res.send(Http200, "asyncdispatch")

  proc body(srv: Vortex): string =
    let c = newHttpClient(timeout = 5000)
    defer: c.close()
    c.getContent("http://127.0.0.1:" & $srv.port & "/")

  suite "both async adapters in one program (#547)":
    test "each server has its own":
      let cfg = initVortexConfig(numThreads = 2)
      let rt = newRouter()
      rt.get("/", hWait)
      let a = newVortex(rt.toHandler, cfg).start(0)
      let b = startChronosServer(cfg)
      for _ in 1 .. 8:
        check a.body == "asyncdispatch"
        check b.body == "chronos"
      a.close()
      b.close()
else:
  echo "test_two_adapters: needs -d:vortexChronos, skipped"
