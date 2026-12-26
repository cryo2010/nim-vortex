# A container registry

A private registry for `docker push`, `skopeo` and `crane`, built on vortex. It
implements the OCI [distribution spec](https://github.com/opencontainers/distribution-spec)
1.1 and passes its conformance suite. It exercises the parts of vortex that large
transfers need: request bodies that stream to disk with back pressure, `sendFile`
with ranges and digest ETags, blocking file I/O off the event loop, HTTP/1.1, 2 and
3 beside a plaintext listener, and a graceful stop.

```sh
sh run.sh up       # or: nimble exampleRegistry
sh run.sh test     # or: nimble exampleRegistryTest
```

`up` needs Docker and openssl. It prints two users, their passwords and the commands
to push an image, and runs until Ctrl-C. The settings of `run.sh` are listed at its
top.

## Using it

```sh
echo "$PASSWORD" | docker login localhost:5050 -u pusher --password-stdin
docker tag alpine localhost:5050/demo/alpine
docker push localhost:5050/demo/alpine
```

Docker accepts plaintext only for `localhost`. For the HTTPS port, put the CA
certificate that `up` names into `/etc/docker/certs.d/localhost:8443/ca.crt` (Docker
Desktop: `~/.docker/certs.d/...`, then restart it). `skopeo` and `crane` take the CA
from `SSL_CERT_FILE` on Linux.

## Deploying it

The image runs as user 10001 and keeps everything under `/var/lib/registry`. It does
not start without a certificate and a users file. `REGISTRY_DEMO=1` makes up two
users instead and prints their passwords to the log.

A line of the users file comes from
`echo "$PASSWORD" | registry passwd NAME rw` (or `ro`: pull only). Passwords are
stored as PBKDF2 hashes. Restart the server to load a changed file.

| Variable | Default | |
|---|---|---|
| `REGISTRY_TLS_CERT`, `REGISTRY_TLS_KEY` | required | PEM files |
| `REGISTRY_USERS_FILE` | required | see above |
| `REGISTRY_DATA` | `/var/lib/registry` | the store |
| `REGISTRY_TLS_ADDRESS`, `REGISTRY_TLS_PORT` | all, `8443` | HTTPS, TCP and UDP. Publish the same port number: HTTP/3 is announced on it |
| `REGISTRY_LOCAL_ADDRESS`, `REGISTRY_LOCAL_PORT` | `127.0.0.1`, `5000` | plaintext; port `-1` turns it off |
| `REGISTRY_THREADS` | `4` | event loops of the HTTPS server |
| `REGISTRY_MAX_BLOB_BYTES` | 16 GiB | larger uploads get 413 |
| `REGISTRY_UPLOAD_TTL` | `86400` | seconds until an abandoned upload is deleted |
| `REGISTRY_BODY_TIMEOUT` | `30` | seconds an upload may send nothing |
| `REGISTRY_DRAIN_DELAY` | `0` | seconds to go on serving after SIGTERM, with `/readyz` at 503 |
| `REGISTRY_SHUTDOWN_GRACE` | `20` | seconds after that for requests to finish |

`/healthz` and `/readyz` are open. `/metrics` (Prometheus) needs a user.

`registry gc` deletes what no image uses. It works on a stopped registry and refuses
to run beside a server. `--dry-run` only counts. `--min-age=SECONDS` (a day by
default) spares blobs whose manifest may still be on its way.

## How it works

**Threads.** Two vortex servers share one router: HTTPS with four event loops, and
plaintext with two. Handlers are chronos `async` procs. An event loop never touches
the disk: all file work, and password hashing, runs in `req.blocking` on the servers'
worker threads. A blob upload is read into a 1 MiB batch, and the next one is read
only when a worker has hashed and written it, so a client is slowed down to the speed
of the disk and an upload of any size needs a few MiB of memory. Downloads are
`res.sendFile`. Two more threads belong to the application: the main one deletes
expired uploads, and one saves the uploads whose client has gone away.

**What is stored.** Files, no database; `src/store.nim` describes the layout. Every
blob is stored once, under its digest. Small marker files say which repository may
show it, and a tag is a file with a digest in it. A new file is written elsewhere,
flushed and renamed into place, and its directory flushed. Content comes before the
marker, a manifest comes after everything it references, and tags come last. So a
crash can leave garbage, which `gc` finds, but nothing half visible.

**Uploads.** A session is a directory with the bytes so far, the offset, and the
SHA-256 state up to it. It survives its connection and the process, and any client
that has the URL and a user can resume it. A request that is cut short is never
committed, even if its bytes happen to match the digest: `req.bodyComplete` decides.
The bytes that did arrive stay in the session. A killed server may forget up to 64 MiB
of an unfinished request, and the client is told where to go on.

**SIGTERM** (or Ctrl-C) closes the listeners after the drain delay, gives requests the
grace period, saves uploads that did not finish, and exits with 0.

**A full disk** gives 507. The upload that hit it is deleted, to make room again.

## Limits

- One process per store. A lock file makes a second one refuse to start.
- Basic authentication only. Every user may read, and `rw` users may write, every
  repository.
- No replication, no pull-through cache, no web UI.
- `v1` and `V1` are different tags, so the store needs a case-sensitive file system.
- `Range: 0-0` means both an empty session and one with one byte. That is the spec's
  own notation.
- A manifest's parts must have been pushed before it. Referenced blobs cannot be
  deleted (405) until the manifest is.
- HTTP/3 needs its UDP port reachable. Docker, skopeo and crane do not use it.

## What the tests check

`run.sh test` needs no host ports and removes what it made. It runs:

- unit tests of the store,
- the official conformance suite, v1.1.1, and its unreleased successor from the spec's
  main branch, both pinned and unmodified,
- pushes and pulls of a three-architecture image and a large one with skopeo and crane,
  each pulling what the other pushed, while the server's memory is watched. CI moves
  300 MiB; `REGISTRY_BIG_MIB=2100` goes past 2^31 bytes,
- chunked, resumed and cut uploads and ranged downloads over HTTP/1.1, 2 and 3 with
  [navi](https://github.com/cryo2010/nim-navi),
- 100 clients that vanish at once, files replaced during a download, two pushes of the
  same blob, expiry, SIGTERM, `gc`, and a full disk,
- 50 times `kill -9` at a random moment of concurrent pushes. Then every stored file is
  hashed again and every reference followed, without the registry's code. This shows
  that no order of file operations is wrong. It does not show that data survives a
  power failure, as the kernel keeps running.
