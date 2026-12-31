---
description: "Composable middleware, response headers and CORS."
---

# Middleware

`router.use(mw)` wraps every route (and the 404/405 responses) with a
`Middleware`: `proc(next: RequestHandler): RequestHandler`. Run code before or
after `next(req, res)`, or skip `next` to short-circuit. Middleware run in
registration order: the first `use`d is outermost (runs first in, last out).

```nim
import std/[monotimes, times]

proc logging(next: RequestHandler): RequestHandler =
  let inner = next
  proc(req: Request, res: Response) =
    let t0 = getMonoTime()
    inner(req, res)
    echo req.method, " ", req.path, " ", getMonoTime() - t0

proc requireAuth(next: RequestHandler): RequestHandler =
  let inner = next
  proc(req: Request, res: Response) =
    if req.header("authorization").len == 0:
      res.send(Http401, "unauthorized")   # short-circuit: never calls inner
    else:
      inner(req, res)

var app = newVortex()
app.use(logging)         # outermost
app.use(requireAuth)
app.get("/users/:id", getUser)
app.serve(8080)
```

`use` is sugar over closure composition, so it is not required: since a handler
is a plain proc, you can wrap one directly without a router:
`newVortex(logging(requireAuth(handler))).serve(8080)`. An `{.async.}`
handler needs wrapping first: `logging(requireAuth(toHandler(handler)))`.

To guard a part of the site, [mount a router](/guide/routing#mounting-routers) that has the middleware: it then
runs for exactly the routes in it. A middleware that decides by path must not compare
`req.path` or `req.url.path`, which are what the client sent. The router ignores empty
segments and decodes percent-escapes, so `//admin/x` and `/%61dmin/x` reach the route
`/admin/x` too. `req.routePath` is the path as the router reads it. Compare whole
segments of it:

```nim
let path = req.routePath
if path == "/admin" or path.startsWith("/admin/"): ...
```

Do not redirect to `req.path` or `req.url.path` alone either: a browser takes
`//evil.example` for another site. Put `"https://"` and your host in front.

The request stays readable for as long as its handler runs, also after the response
was sent, in an `{.async.}` handler as in middleware behind `next`. Only `req.body`
reads empty after an `await` during which the client left before the response was
complete. After an `await` a request that is over can also read as empty altogether, if
the event loop keeps a lot for such handlers already (16 MiB, or 4 MiB for clients that
left): copy first what you cannot do without.
Around an async handler, `next` returns at its first `await` that has to wait: to log
what became of a request use [`onComplete`](/guide/observability).

## Response headers

To contribute a header to whatever response the handler eventually sends, set
`res.headers` before calling `next` (a `Response` is otherwise write-once via
`send`'s `headers` argument):

```nim
proc requestId(next: RequestHandler): RequestHandler =
  let inner = next
  proc(req: Request, res: Response) =
    res.headers["X-Request-Id"] = newRequestId()
    inner(req, res)
```

`res.headers["Name"] = v` overwrites by name; `res.headers.add("Set-Cookie", c)`
keeps duplicates. The `send` call's own `headers` still win per name. `Vary` is added
to instead, by both, so that what a middleware put there stays. `res.headers`
applies to buffered `send` and to streamed responses (`sendHead`, `res.stream`,
SSE) alike, and is loop-thread only: set it before a
`req.blocking:` section, or pass headers to `send` from inside the worker. From
any other thread it returns a scratch table, so what is written there never
reaches the response; inside a `blocking:` body, writing the body's own
`res.headers` is always a mistake, so it asserts there with assertions on (the
default, `-d:release` included), which fails the body (a 500 in the
`blocking:` form, a `BlockingDefectError` at the await in the awaitable one),
and only a build with assertions off (`-d:danger` or `--assertions:off`) drops
the write silently. Under `--panics:on` (with assertions on) that assertion
aborts the process instead of answering 500, the same as the SSE stream's
loop-thread check.

## CORS

`cors(...)` is a bundled middleware for Cross-Origin Resource Sharing. It adds
the `Access-Control-*` headers on requests from an allowed `Origin` and answers a
CORS preflight (an `OPTIONS` carrying `Access-Control-Request-Method`) directly
with 204, before the request reaches a route:

```nim
app.use(cors(initCorsOptions(
  origins = @["https://app.example"],   # or @["*"] (the default) for any origin
  allowCredentials = true,              # echoes the Origin (a wildcard is invalid with credentials)
  maxAge = 600)))                       # preflight cache seconds
```

A request from a disallowed origin is served normally but without CORS headers
(its preflight gets 403), and so is a request with no `Origin`. As a cache may keep
such a response and give it to an allowed origin, every one has `Vary: Origin`. With
a plain `*` there is nothing to vary by: every response gets the same headers, with an
`Origin` in the request or not.
