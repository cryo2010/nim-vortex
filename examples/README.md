# Example projects

Five complete services built on vortex, meant to be read and to be run. Each has an
end-to-end suite that judges it with real clients.

| Project | What it is | Adapter | Judged by |
|---|---|---|---|
| [hls](hls) | Live video origin with DVR. ffmpeg publishes over HTTP; ffmpeg, ffplay and browsers play over HTTP/1.1, 2 and 3 | asyncdispatch | ffmpeg, ffprobe, a hash-checking client |
| [registry](registry) | Private OCI image registry for Docker, skopeo and crane | chronos | the OCI conformance suite, skopeo, crane |
| [orders](orders) | Multi-tenant order API on Postgres, two replicas, deployed without a failed request | sync | Postgres and HAProxy, reconciled with the client's ledger |
| [relay](relay) | Realtime event hub over SSE and WebSocket: presence, and resuming without loss or repeats | chronos | hash-chained event ids |
| [gateway](gateway) | TLS-terminating reverse proxy and load balancer, vortex in front and nim-navi behind | chronos | the origins' own logs |

## Running one

You need Docker, openssl and Nim. From the root of the repository:

```sh
nimble exampleHls        # runs it until Ctrl-C and prints the URLs
nimble exampleHlsTest    # runs its test suite
```

The tasks are `example<Name>` and `example<Name>Test`, and call
`examples/<name>/run.sh up` and `run.sh test`. Without nimble, call those.

## Conventions

- **Layout:** `examples/<name>/` holds `README.md`, `run.sh`, `Dockerfile`, `src/`
  (the service), `verify/` (the test client) and `tests/`. Projects share no code.
- **run.sh** makes a private CA and all secrets for each run, labels its containers
  and networks, removes them however it ends, and exits with the result of the
  tests. It works on arm64 and x86_64. Host ports can be changed.
- **HTTP client:** [nim-navi](https://github.com/cryo2010/nim-navi), pinned to a
  commit. Third-party tools are used as additional judges.
- **Downloads in a Dockerfile** are pinned and checked against a checksum.
- **The service** is built with `-d:release`, runs as an ordinary user, has a health
  check, and refuses to start without its secrets unless in demo mode.
- **Only the public vortex API** is used. Needing more is a bug in vortex.
- **CI** calls `run.sh test` directly, because nimble can hide a task's exit code
  ([nimble#1802](https://github.com/nim-lang/nimble/issues/1802)). That run takes
  less than 10 minutes; larger loads are behind environment variables. When it
  fails, the container logs are written to the directory in `<NAME>_LOGS` and
  uploaded.
- **Every README** says which threads do what, what is stored, and what happens on
  SIGTERM.

These are examples, not part of the package: `nimble install vortex` does not
install them.
