---
description: "Serving directories and single files with conditional requests and byte ranges."
---

# Static files

`staticHandler(rootDir)` returns a handler that serves a directory, keyed off a
route's trailing `*` wildcard. Register it on `/prefix/*` (and the bare
`/prefix` for the directory index):

```nim
var app = newVortex()
let assets = staticHandler("public")
app.get("/assets", assets)     # /assets and /assets/ -> public/index.html
app.get("/assets/*", assets)   # /assets/<path> -> public/<path>
```

`/assets/app.js` maps to `public/app.js`; `/assets/` and `/assets` serve the
directory's `index.html` (configurable). It runs on the worker pool (file I/O
blocks, so it never stalls the event loop), and the same code path serves over
HTTP/1.1, /2 and /3, plaintext or TLS. Each response includes:

- **Content-Type** from a built-in extension → MIME table (text types carry
  `charset=utf-8`; HLS `.m3u8`, `.ts` and `.m4s` are included); unknown
  extensions get `application/octet-stream`. Set `contentType` in the options to
  name the type yourself.
- **Conditional requests**: `ETag` + `Last-Modified`, answering `304 Not Modified` to `If-None-Match` / `If-Modified-Since` without resending the body,
  and `412 Precondition Failed` to a non-matching `If-Match` / `If-Unmodified-Since` (RFC 9110 13.2.2). (For a dynamic in-memory body, `req.serveContent`
  applies the same rules.)
- **Byte ranges**: `Range` yields `206 Partial Content` with `Content-Range`
  (single range; `If-Range` honored), `416` when unsatisfiable, and
  `Accept-Ranges: bytes` is advertised, except on a [compressed](/guide/compression) copy. (Multiple ranges on a streamed
  file serve the full `200`; `req.serveContent` emits `multipart/byteranges`.)
- **Traversal safety**: each segment of the request path is percent-decoded, one that
  then is `.` or `..`, or has a `/` or NUL in it, is a 404, and the resolved path
  (symlinks included) must stay within `rootDir`. On macOS each name must also be written
  as it is on the disk, in upper and lower case and in its Unicode form, although the
  file system does not mind: `/assets/PRIVATE/f` would get a file past a
  [middleware](/guide/middleware) that guards `/assets/private/`. On Linux vortex cannot tell this for a
  directory that ignores case (vfat, SMB, `casefold`): serve no guarded files from one.

## Options

Tune it with `staticOptions` (index file, `Cache-Control`, ETag/Last-Modified
toggles, a fixed `contentType`):

```nim
let assets = staticHandler("public",
                           staticOptions(index = "index.html",
                                         cacheControl = "public, max-age=3600"))
app.get("/assets/*", assets)
```

`Cache-Control` is sent with the file and with a `304`, not with a `412` or `416`.

## A single file

To serve one specific file from any handler, use `res.sendFile(path)` (a
trusted path, no traversal resolution):

```nim
app.get("/favicon.ico", proc(req: Request, res: Response) =
  res.sendFile("public/favicon.ico"))
```

It takes the same options. `contentType` serves a file whose name does not say
what it is: `res.sendFile(blobPath, staticOptions(contentType = "video/mp4"))`.

`entityTag` names the content, for a file stored under its digest:

```nim
res.sendFile(blobPath, staticOptions(entityTag = "sha256:" & digest))
```

It is sent as the `ETag` (quoted for you) and is what `If-None-Match`, `If-Match`
and `If-Range` are compared with. Without it the tag is made from the file's size
and its modification time, to the nanosecond where the file system records that.

It can be called from a `blocking:` body, so a handler can look the file up and
send it in one go. It answers the request like a `send` there: once, with the
body running on until it returns.

```nim
app.get("/blobs/:digest", proc(req: Request, res: Response) =
  let digest = req.param("digest")
  req.blocking(digest):
    res.sendFile(db.blobPath(digest), staticOptions(entityTag = digest)))
```

## Large files

Large `GET` responses, whole files and ranges over 512 KiB alike (128 KiB over
HTTP/2 and HTTP/3), are
**streamed** from the worker pool in bounded chunks (memory stays flat no matter how big the file is) with `Content-Length`
preserved (length-delimited, keep-alive intact). Smaller ones
are read in one shot. `HEAD` gets the headers of the `GET`, and does not read a large file for them. `sendfile(2)` is intentionally not used: it composes with
neither TLS nor the readiness event loop.

Each response reads one open file, so a file replaced by renaming a new one over it
(the way to publish: write a temporary file, then rename) reaches clients that are
already downloading it as it was. A streamed download therefore holds one file
descriptor besides its connection's until it ends: allow for both in the process's
descriptor limit. A file rewritten or truncated in place cannot be protected that
way; if it gets shorter mid-download the response is cut.
