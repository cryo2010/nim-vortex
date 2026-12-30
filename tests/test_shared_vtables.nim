## Handlers that call the methods of what they capture, built with
## `--experimental:vtables`, where a type's description also has its methods (#489).

import std/[unittest, httpcore, net]
import vortex
import ./helper

type
  Store = ref object of RootObj
  Memory = ref object of Store
    names: seq[string]

method find(s: Store, i: int): string {.base, gcsafe.} = "nobody"
method find(s: Memory, i: int): string {.gcsafe.} = s.names[i]

proc show(s: Store): RequestHandler =
  result = proc (req: Request, res: Response) {.gcsafe.} = res.send(Http200, s.find(0))

test "a method of a captured object":
  let app = newVortex()
  app.get("/anna", show(Memory(names: @["anna"])))
  app.get("/nobody", show(Store()))
  let srv = app.start(0, "127.0.0.1", initVortexConfig(numThreads = 1))
  for name in ["anna", "nobody"]:
    let s = connectTimeout(srv.port, 5000)
    s.send("GET /" & name & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check s.readHttpResponse(5000).body == name
    s.close()
  srv.close()
