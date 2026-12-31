---
description: "Path parameters, wildcards, automatic OPTIONS and 405, and mounting routers."
---

# Routing

`newVortex()` gives you an app (a path router): register a handler per method,
with `:name`, `*name` and trailing `*` captures in the path, then `serve`/`start`:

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

## Path patterns

Path segments can be captured four ways:

| Pattern segment | Matches | `req.param` |
|---|---|---|
| `:name` or `{name}` | exactly one segment | percent-decoded |
| `*name` or `{*name}` | one or more segments, anywhere in the pattern | raw, `/` included |
| `*` | the rest of the path; last segment only | raw, as `req.param("*")` |

```nim
app.get("/v2/*name/blobs/:digest", getBlob)   # /v2/team/app/blobs/sha256:ab
app.get("/v2/*name/tags/list", listTags)      #   name = "team/app"
```

A multi-segment capture is not decoded, so an encoded `%2F` or `%2e%2e` in it
stays visible: validate it before using it as a file path.

The order of registration does not matter. Segments are compared from the left,
and a literal beats `:name`, which beats `*name` and `*`. A capture takes as few
segments as lead to a match, so `/x/*name/tags` wins over `/x/*name`. The path is
decided before the method: a path whose best route lacks the method is a 405.

A pattern the router cannot match as written raises `RoutePatternError` at
registration: an unnamed `*` before the last segment, a capture without a name,
or one mixed with other text (`{id}.json`).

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
overwriting. `OPTIONS *`, which asks about the server and no path, gets an empty 204
that no route can take over.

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
