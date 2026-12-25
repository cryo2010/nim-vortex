---
description: "Path parameters, wildcards, automatic OPTIONS and 405, and mounting routers."
---

# Routing

`newVortex()` gives you an app (a path router): register a handler per method,
with `:name` path parameters and a trailing `*` wildcard, then `serve`/`start`:

```nim
proc getUser(req: Request, res: Response) =
  res.send(Http200, "user " & req.param("id"))

var app = newVortex()
app.get("/users/:id", getUser)
app.get("/static/*", staticHandler("public"))
app.serve(8080)
```

(`newVortex()` with no arguments is the same as `newRouter()`; use whichever name
reads better. Hand a router's `toHandler` and `streamPredicate` to
`newVortex(handler, ...)` when you want to wire the server yourself.)

Route parameters are stored eagerly at match time, so `req.param` / `req.params`
work anywhere the handler does, including inside `blocking:` bodies. 

## Unmatched requests

A path with
no matching route gets a 404; a path that matches but not the method, a 405 with
an `Allow` header.

An unhandled `OPTIONS` on a known path is answered automatically with a 204 and
an `Allow` header listing the resource's methods (register an `options` handler
to override it). Registering the same `(method, path)` twice, directly or via a
mount, raises `RouteConflictError` at registration rather than silently
overwriting.

## Mounting routers

Compose routers by mounting one under a prefix with `use`:

```nim
var users = newRouter()                # a child router, mounted below
users.use(requireAuth)                 # scoped to this router's routes
users.get("/", listUsers)
users.get("/:id", getUser)             # relative to the child's own root

var app = newVortex()
app.get("/", home)
app.use("/users", users)               # /users -> listUsers, /users/:id -> getUser
app.serve(8080)
```

The child's routes merge into the parent's tree at registration time (so there's
no per-request delegation, and `:param`/`*` carry over). The child's own `use`
middleware wraps just its routes, while the parent's `use` still wraps
everything. Mount after the child is fully configured and before serving.
