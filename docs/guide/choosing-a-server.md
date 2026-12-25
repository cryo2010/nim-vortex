---
description: "The sync, asyncdispatch and chronos servers and when each import applies."
---

# Choosing a server

vortex is future-agnostic and ships with three server options:

1. A sync server via `import vortex`
2. An async server via `import vortex/asyncdispatch`
3. An async server via `import vortex/chronos`

## Synchronous

Handlers are plain procs.

```nim
import vortex

proc hello(req: Request, res: Response) =
  res.send(Http200, "Hello, World!")

var app = newVortex()
app.get("/", hello)
app.serve(8080)
```

## asyncdispatch

An async server that uses `std/asyncdispatch` futures.

```nim
import vortex/asyncdispatch

proc hello(req: Request, res: Response) {.async.} =
  res.send(Http200, "Hello, World!")

var app = newVortex()
app.get("/", hello)
app.serve(8080)
```

## chronos

An async server that uses `chronos` futures. Add `chronos >= 4.0.0` to your own
project to use it.

```nim
import vortex/chronos

proc hello(req: Request, res: Response) {.async.} =
  res.send(Http200, "Hello, World!")

var app = newVortex()
app.get("/", hello)
app.serve(8080)
```
