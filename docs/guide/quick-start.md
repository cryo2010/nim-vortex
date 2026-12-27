---
description: "Build and run a first vortex server."
---

# Quick start

Save this as `app.nim`:

```nim
import vortex

proc hello(req: Request, res: Response) =
  res.send(Http200, "Hello, World!")

var app = newVortex()
app.get("/", hello)
app.serve(8080)
```

Build and run it, then request it from another terminal:

```sh
nim c -r --mm:orc --threads:on app.nim
curl http://localhost:8080/
```

To try vortex before [installing the TLS stack](/guide/installation#installing-the-tls-stack),
add `-d:plainHttp` for a cleartext build with no OpenSSL dependency.

## Routes

`newVortex()` returns an app (a router): register routes on it, then `serve`
(blocks) or `start` (non-blocking, returns the running server).

```nim
var app = newVortex()
app.get("/", hello)
app.post("/users", createUser)
app.serve(8080)
```

For a single handler with no routing, pass it straight to `newVortex`:
`newVortex(handler).serve(8080)`.

## Next steps

- [Choosing a server](/guide/choosing-a-server): sync, asyncdispatch or chronos
- [Handlers](/guide/handlers): what may run on the event loop, and `req.blocking:`
- [Routing](/guide/routing) and [middleware](/guide/middleware)
- [Configuration](/guide/configuration) and [TLS](/guide/tls)
- [Example projects](https://github.com/cryo2010/nim-vortex/tree/main/examples):
  complete services, from a video origin to a reverse proxy
