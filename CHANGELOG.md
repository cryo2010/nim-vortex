# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `req.routePath` is new public API: the path as the router reads it, without empty
  segments and with percent-escapes decoded, for a middleware that decides by path.
  `//admin/x` and `/%61dmin/x` reach the route `/admin/x`, which a check of `req.path`
  misses. (#550)
- `parseClientJson(text)` is new public API: it reads JSON from clients that does not come
  through `req.json`, such as WebSocket messages. Unlike `parseJson` it refuses all that
  is not JSON as RFC 8259 has it, and an object whose keys were picked to collide in a
  hash table. (#522)
- `ws.abort()` is new public API: it ends a WebSocket without waiting for a client
  that is behind, by dropping what is queued, before or after `ws.close`. `onClose`
  gets code 1006. (#431)
- `examples/orders`: a multi-tenant JSON API on Postgres, deployed behind HAProxy
  without failing a request, with a test that rolls it under load and reconciles the
  client's record with the logs, the metrics and the database. (#430)
- `examples/`: complete services built on vortex, each with an end-to-end suite
  that CI runs. The first is `examples/hls`, a live HLS origin with DVR that ffmpeg
  publishes to and plays from (`nimble exampleHls`). (#428)
- `req.clientCert` is new public API: the verified client certificate of an mTLS
  connection on HTTP/1.1, HTTP/2 and HTTP/3, with its `subject` and `issuer` (RFC
  4514), `serial`, SHA-256 `fingerprint` and `san` entries (`SanEntry`,
  `SanKind`); `present` is false when there is none. A name that is malformed for
  its kind, such as one with a NUL byte, is reported as `SanKind.Other`. (#432)
- `reloadTls` takes `clientCaFile` / `clientCaPem`: the CA that client
  certificates are verified against (`verifyClient`) rotates without a restart, on
  HTTP/1.1, HTTP/2 and HTTP/3 and for every SNI host. The bundle replaces the
  trusted one; with neither argument a configured `clientCaFile` is re-read and an
  in-memory CA is kept, as before. A bundle that does not load, or one for a
  server that does not verify clients, rejects the reload. (#432)
- `newRateLimiter(ratePerSec, burst, maxKeys = 100_000)` is new public API: a
  rate limiter with its own policy that holds for the whole process, where
  `rateLimit` allows its rate once per event loop. `limiter.allow(key)` consumes a
  token and may be called from any thread, a `req.blocking:` body included;
  `limiter.trackedKeys` reads how many keys it holds, at most `maxKeys`. (#432)
- `config.onComplete` is called once for every request when it is over, with a
  `RequestInfo`: method, path, matched route pattern, status, body bytes sent,
  duration, protocol, outcome (completed, aborted, client gone), peer address
  and request headers. It covers responses vortex generates itself (parser
  errors, 404, 405, shed 503s, timeouts) and requests that end without one.
  (#430)
- `config.onError` receives every exception application code lets escape, with
  the request it came from: sync handlers, `blocking:` bodies, async handlers on
  both adapters, body sinks, and drain and WebSocket callbacks. (#430)
- `req.onDisconnect` and `SseStream.onDisconnect` run a callback once, on the loop
  thread, when a request is over before the application answered it: the client
  left, or the server gave up on it. Until now `isAlive` had to be polled. (#431)
- `StaticOptions.entityTag` gives `res.sendFile` the `ETag` to send, such as the
  digest a blob is stored under. (#429)
- Routes take their own `maxBodySize`, larger or smaller than the server's:
  `app.put("/up", h, streaming = true, maxBodySize = 1 shl 30)`. Over it a request
  is answered 413 over HTTP/1.1, HTTP/2 and HTTP/3, declared or chunked, and on a
  streaming route it bounds the whole body. (#429)
- Routes can capture several path segments under a name, anywhere in the
  pattern: `/v2/*name/blobs/:digest` (or `{*name}`) matches
  `/v2/team/app/blobs/x` with `name` set to `team/app`. A literal segment beats a
  `:name` one, which beats a multi-segment one, and matching takes time
  proportional to the path's length whatever the patterns. (#429)
- `StaticOptions.contentType` (also a `staticOptions` argument) sets the
  `Content-Type` of a file served by `res.sendFile` or `staticHandler`, whatever
  its extension, for whole files, ranges and `HEAD`. The extension table gained
  the HLS types `.m3u8` (`application/vnd.apple.mpegurl`), `.ts` (`video/mp2t`)
  and `.m4s` (`video/iso.segment`). (#428)
- `maxWsSendBacklog` is a new setting, 64 MiB by default: a WebSocket client that is
  further behind with reading is dropped, `onClose` getting 1006 and a reason that
  names the setting. The backlog had no limit before, for sends from other threads
  either, so an application that queues more than that at once must raise it (0 = no
  limit). (#431)
- `ws.bufferedAmount` may be read from any thread and counts what other threads have
  sent as soon as `ws.send` returns. (#431)
- `ws.messages` and `ws.receive` stop reading a WebSocket whose handler is
  `maxWsReceiveQueue` bytes behind (new, 1 MiB by default, 0 = no limit), on
  HTTP/1.1, 2 and 3, instead of queueing without limit. `ws.pauseReading` and
  `ws.resumeReading` do the same for an application with a queue of its own. (#431)
- `loop.post(data, task)` is new public API: run a task on an event loop from any
  thread, the only thread that may write to that loop's `SseStream`s and streamed
  responses. It returns true when the task will run, exactly once, and false once
  the loop has ended; a draining loop runs all it accepted. Only values cross, checked
  at compile time. A `LoopHandle` comes from `server.loops`, `req.loop`, `ws.loop`,
  `s.loop` or `currentLoop()`, has a stable `id`, and stays safe to use after the
  server has closed. (#431)
- `onLoopStart`, `onLoopDrain` and `onLoopStop` are new settings: hooks run on each
  event loop's own thread before it serves, as its graceful shutdown begins, and
  after its last connection and task. `start` waits for the start hooks and
  raises if one of them did. With an async adapter hooks and tasks may start
  coroutines. (#431)
- Open SSE streams can be ended cleanly at a graceful shutdown, from `onLoopDrain`,
  or by an async handler that checks `req.isDraining`: clients get a proper end of
  stream on HTTP/1.1, 2 and 3 instead of a cut when `shutdownGrace` is up. (#431)
- A `WebSocket`, `Response` or `LoopHandle` may be passed to `req.blocking(...)`,
  whose compile-time check used to reject it for the pointer it holds. (#431)
- `onWorkerStart` and `onWorkerStop` are new settings: hooks run once on each
  worker thread, before its first `blocking:` body and after its last, to open and
  close a per-worker resource such as a database connection. `start` waits for
  the start hooks and raises if one of them did, after stopping the workers that
  had started. `workerStats` is new public API on `Request`, `Vortex` and
  `Server`: busy workers, bodies waiting for one, and bodies refused at
  `maxBlockingQueue`, readable from any thread. (#430)
- `drainDelay` is a new setting: for that many seconds after a stop request the
  server goes on serving, new connections included, before the listeners close
  and `shutdownGrace` starts, so that a load balancer sees the readiness check
  fail first. `isDraining` is new public API to answer that check from, on
  `Request`, `Vortex` and `Server`: true from the stop request on, readable from
  any thread at any time, after `close()` too. The default delay is 0, as before.
  (#430)
- `RequestGoneError` is new public API: the exported `CatchableError` an
  awaitable `req.blocking(...)` raises when its body was not run because the
  request is over. Its `answered` field tells a complete response (true) from a
  client that left (false). Do not retry on it. (#433)
- `req.bodyComplete` is new public API: true only once the whole request body
  really arrived. Check it before storing or acknowledging a streamed upload; it
  is false for a body that was cut short, and whenever the answer is not known.
  See the README's Upload section for how long it holds. (#434)
- Documentation site at <https://cryo2010.github.io/nim-vortex/>: a VitePress
  project in `docs/` with the README's content split into guide pages and local
  search. The new `Docs` workflow builds it on pull requests and deploys it to
  GitHub Pages from `main`.
- `tests/packaging/installed_build.sh` installs the working tree as a nimble
  package and builds a consumer of each entry (sync, asyncdispatch, chronos)
  outside the checkout; each must link OpenSSL >= 3.5, share it with ngtcp2's
  crypto library (one libssl image in the process), and serve an HTTPS request,
  with no loader variables set. `tests/packaging/distro_smoke.sh` does the same in a
  stock Linux image from distro packages alone, or with nghttp3 + ngtcp2 built
  into a prefix only pkg-config knows (`--h3-from-source`). CI runs the first
  on `macos-latest` (new `macos` job) and the second on
  Fedora 43 and latest (OpenSSL 4), Ubuntu 26.04, Arch, Debian 13 and Alpine 3.23 (new `distros` job).

- `BlockingDefectError` is new public API: the exported `CatchableError` an
  awaitable `req.blocking(...)` future fails with when its body raised a
  `Defect`; its message is `<DefectName>: <msg>` followed by the stack trace.
  (#416)
- Stress harness: `VORTEX_CLIENT=python|navi|all`, which makes the **load
  client** an axis of the soak matrix beside `VORTEX_PROTO` and `VORTEX_SERVER`.
  The Python canary (httpx + websockets + aioquic) stays the default and the
  interop reference; `navi` swaps in a new compiled Nim client
  (`conformance/stress/client/navi/stress_navi.nim`, built on nim-navi) that
  reproduces the canary's contract exactly: the same typed payload catalogue and
  `Content-Type` round-trip, the same download SHA-1 and upload 200-vs-400
  negative probe, the same SSE id order and 20-event batches, the same
  abandon-at-deadline semantics, the same per-workload progress check. The
  Python client caps what the harness can measure and test. It is one asyncio
  loop per container behind the GIL with QUIC crypto and framing done in Python,
  so on the hot cells the soak measures aioquic at least as much as vortex, and
  the client's own failure modes land in the log as vortex failures (#390 was a
  teardown race inside httpcore/anyio that failed a healthy cell one run in
  three; the loop watchdog exists because a wedged Python loop trips the
  server's idle timeout and reads as a server stall). navi is also a second,
  independent HTTP/1.1, HTTP/2, HTTP/3, WebSocket and SSE implementation with
  its own HPACK, h2 framing and flow control, so where the two clients agree a
  vortex pass means more, and it streams its request bodies, which removes the
  one undecidable arm of the no-progress diagnosis (aioquic buffers an h3 upload
  body up front, so that cell counts bytes only on completion and cannot tell a
  stall from a slow transfer; under navi the message is always the decidable
  one). Measured in 60 s cells at the sync server, python then navi back to
  back on one server image: `requests` h2 673968 requests under navi against
  130464 under python (5.2x), `streamdownload` h3 at 64 MiB 245 MB/s against
  42 MB/s (5.8x), `streamupload` h3 437 MB/s against 74 MB/s (5.9x), and the
  mixed h3 cell completes nine 16 MiB downloads in 10 s where python completes
  none -- the first measurement of how much of the harness's h3 numbers was
  aioquic. One-minute cells on a shared host, so a reason to run a navi cell,
  not a benchmark of either side; the sizing defaults stay client-agnostic and
  the README now carries the navi tables beside the Python ones.
  The **output grammar is unchanged**, deliberately: the harness is read by
  watchers that match exact line forms, so the navi client prints the same lines
  on stdout -- the three-token `[<workload> <proto> <server>]` report prefix (no
  fourth token), the `final ` line, `== <workload> <server> <proto> passed
  (<tally>) ==`, `FAIL <workload>: <cause> (<codes>)`, config errors on stdout
  with exit 2, and the exit codes 0/1/2 -- and a `grep` that works on a python
  log works on a navi log unchanged. The client is named by `run.sh`'s cell
  banner (`=== requests [proto=h2 server=sync client=navi/chronos] : 10s,
  3x32 ===`) and by one `client: navi/<backend> <sha>` header line the binary
  prints first; there is no `client=python` token, so a python log stays
  byte-identical to what it was before this axis existed. The one line the
  navi client adds is its own footprint, `client: rss <n>MB heap <n>MB fds <n>
  t=<n>s`, beside every report line: a 30-minute h3 mixed soak ended in a bare
  `FAILED (exit 137)` because the kernel OOM-killed the client container, and
  nothing in the log could say so. That OOM is why the default backend is
  **chronos**: navi's asyncdispatch total-timeout guard never clears its timer
  when the request wins, so a completed request stays reachable until the
  timer fires (nim-navi #468), which is memory proportional to request rate x
  timeout (a 750 MB plateau on `requests`, and every download's buffers pinned
  until the end of the run when the timer is the time left); chronos cancels
  its timer, and downloads carry no total timeout on either backend since the
  per-chunk deadline check is their abandon mechanism. The client also forces
  an ORC cycle collection every second (`VORTEX_NAVI_COLLECT_SECONDS`): the
  runtime's own trigger is a root-count threshold that grows 1.5x after every
  collection that frees less than half of what it touched, which in an async
  program is every collection, so it effectively stops; an `sse` h1 cell at
  ~16k short streams a second reached 15 GB RSS in 120 s of collectable
  garbage, and with the explicit collection the full h3 mix holds at ~200 MB.
  `VORTEX_NAVI_BACKEND=chronos|asyncdispatch` selects which navi client the
  single binary is compiled against and `VORTEX_NAVI_REF` which nim-navi tree,
  both **build**-time, so the image is built once per run and never per cell
  (about a minute with no cache on a 14-cpu arm64 host, the `-d:naviHttp3`
  compile itself 10-12 s; the compile layer depends on the six codec modules
  only, not on all of `src/`, and `nimble stress` keeps the client tags across
  its six per-workload re-execs so a smoke builds each once); an unknown
  `VORTEX_CLIENT` or `VORTEX_NAVI_BACKEND`, or a `VORTEX_NAVI_REF` that is not
  one git-ref word, is rejected on stdout with exit 2 before any docker build
  burns minutes. nim-navi is **pinned by sha** (`62244a8`), not latest,
  because an unpinned client silently changes the thing being measured: the
  bench client image installs latest and that is exactly what made its numbers
  move under it. The pin is consumed as a `git clone` + `git checkout --detach`
  worktree reached with `--path:/navi/src` rather than `nimble install
  navi@#<sha>`, because navi's package spec omits the HTTP/3 driver's own
  `h3client.h`, so an installed package's `-d:naviHttp3` build fails at the C++
  step -- a navi packaging gap (nim-navi #465), and a stricter pin in the
  meantime. The binary is built `-d:release` with stack/line traces, not
  `-d:danger` like the bench client and not `--panics:on` like the server's
  soak profile: a verifier has to say where it died, and it prints its cause
  and trace on stdout because stderr is not teed (#387), which a Defect made
  fatal at the raise site would never reach. Workers are waited on first
  failure wins, as `asyncio.gather` does, so the first defect ends the cell
  with its own cause rather than whichever worker happened to finish first. It links all
  three codecs with `run.sh`'s own `codec_flags`, so it compresses request
  bodies with vortex's own encoders, and it runs with navi's retries and
  redirects **off**, since navi retries 5xx by default and that would mask
  exactly what the soak exists to catch. `VORTEX_REQ_COMPRESSION` and
  `VORTEX_RESP_COMPRESSION` mean what they mean under python, with no skip
  notice: navi adds its default `accept-encoding` only when the caller sent
  none, and an explicit `content-type` on a string body survives verbatim,
  multipart boundary included. The chaos sidecar is **unaffected and stays
  Python** -- `chaos.py` models a misbehaving *client* and is client-independent
  by design -- so it runs unchanged from the python image beside a navi canary,
  which means a navi run with chaos on builds both client images and
  `VORTEX_CLIENT=navi VORTEX_CHAOS=none` builds no Python image at all.
  `VORTEX_CLIENT=all` runs every cell twice, python then navi, with the client
  as the innermost loop so the two hit the same freshly built server image back
  to back, the only arrangement in which the comparison is a comparison. The
  sizing tables and the 1200 s `VORTEX_STREAM_BYTES` threshold were measured at
  the Python client and the defaults are kept client-agnostic until navi figures
  exist; every number in the stress README is now labelled by client. (#397)

- Stress harness: `nimble stressMixed`, a soak that drives all five verified
  workloads -- `requests`, `ws`, `sse`, `streamupload`, `streamdownload` -- at
  ONE server process at the same time, over the same protocol x server-runtime
  matrix, with the same chaos sidecar, checksum/echo hard-fails and tee-friendly
  stdout as the per-workload soaks. Every soak before this one drove one
  workload at a server, so nothing ever verified the bytes when a bulk transfer,
  a sendFile download, an idle SSE feed and a busy `/echo` stream share a server
  -- which is where several recent fixes lived or nearly lived (loop-thread
  starvation and deadline credit, QUIC idle reap and h3 keep-alive next to a
  busy upload, h2 flow-control fairness between one big stream and many small
  ones). The chaos sidecar already produced mixed traffic, but it is unverified
  by design: it swallows its errors and asserts only the fd count.
  A mixed cell runs the same `VORTEX_CLIENTS x VORTEX_CONCURRENCY` workers as
  any other cell and SPLITS them across the five, so it is not a
  five-times-heavier cell. The two streaming slices are fixed at ONE worker
  each when present -- one whole transfer in flight per client, which is exactly
  what the dedicated `stressStreamUpload` / `stressStreamDownload` soaks run,
  since they take their parallelism from `VORTEX_CLIENTS` -- and `requests`,
  `ws` and `sse` split what is left by weight (40/20/20, normalized by the sum
  of just those three, largest remainder, floor of one each), which is 15/8/7/1/1
  per client at the default `3x32`. `VORTEX_MIX=requests=40,ws=20,...`
  overrides it, `0` drops a workload, and for the two streaming slices the
  weight is presence-only. A `VORTEX_CONCURRENCY` below the number of slices in
  the mix is refused on stdout with exit 2 rather than silently overshot. Each
  slice reuses its single-workload coroutine unchanged and opens connections
  exactly as it does alone, so this is all five at one *server*, not down one
  connection. "No successful iterations" is checked PER WORKLOAD rather than on
  the sum, so a stalled SSE feed cannot hide behind a healthy `/echo` counter,
  and the report line keeps the `[mixed <proto> <server>]` prefix watchers match
  while listing each workload with its cumulative tally AND its per-interval
  delta, so a slice that stops counting is visible without diffing successive
  lines (measured, h3 + sync, 10 s at the 2 MiB short default, t=11s):
  `req 8820 (+340/s) | ws 17378 msgs (+803/s) | sse 219600 ev (+10052/s) |
  up 6 xfers 12MB (+0) | down 3 xfers 6.0MB (+3)`. The pass banner keeps the
  cumulative figures; a hard failure appends them in brackets, since the cell
  ends before its final report line. A slice that wedges outright needs no
  separate verdict: it blocks the supervisor's `gather` and trips the client's
  `deadline + 60 s` stall net, as in any single-workload soak. `nimble stress`
  runs `mixed` as a sixth short cell per matrix entry, and the chaos sidecar
  gives a mixed cell every one of its workload-targeted variants, since it is
  the one cell that drives every route at once (uniform over entries, so with
  `VORTEX_CHAOS=all` that pool is 15 entries where `vanish` is 27% of the picks
  and the generic catalog 33%).
  `VORTEX_STREAM_BYTES` follows the same duration rule for `mixed` as for the
  streaming soaks, at its own measured pair of sizes: 16 MiB at
  `VORTEX_SECONDS` >= 1200 and 2 MiB below it. Measured on 10 s h3 mixed cells
  (sync server, `3x32`, chaos on), the download slice moved 5.9-6.8 MB whatever
  the body size -- 64, 32, 16, 8 and 4 MiB all completed zero downloads, and
  2 MiB completed three, one per client. So aggregate mixed h3 download
  throughput is ~0.6 MB/s over the three in-flight transfers, ~0.2 MB/s each and
  essentially independent of the body size: the ceiling is per-stream bandwidth
  under a client event loop also driving ~900 echoes/s, ~1900 ws messages/s and
  ~24000 SSE events/s, not per-transfer overhead. A 300 s cell then completed 9
  downloads and 35 uploads at 16 MiB, the downloads in three clean rounds at
  t=90s, t=181s and t=272s, i.e. ~90 s each and ~13x margin at the 1200 s
  threshold; 32 MiB would be ~180 s, under 7x, and 1 GiB ~90 minutes, so neither
  is the default. `nimble stress` no longer pins one size for the whole smoke:
  `run.sh` inlines a per-cell smoke size instead -- 64 MiB for the five
  single-workload cells at ANY smoke duration (the task's historical behaviour,
  so a long smoke does not silently become a 1 GiB soak) and the 2 MiB mixed
  short default for `mixed` -- and an explicit `VORTEX_STREAM_BYTES` from the
  caller still wins everywhere. (#394)

- Tests: `test_h3_idle_keepalive` now pins the server's half of the h3
  keep-alive, not just the transport parameter it is derived from. The suite
  passed with the `ngtcp2_conn_set_keep_alive_timeout` arming deleted from the
  shim, because curl's own QUIC stack sends keep-alive PINGs and a received
  packet refreshes our idle timer (RFC 9000 10.1) whether we send anything or
  not -- so the one thing the suite existed to protect was the one thing it
  could not see, and only the h3 stress cells (driven by aioquic, which does not
  PING) would have caught a regression. The shim grows a test-only observation
  hook behind `-d:vortexH3FrameLog` (`tests/test_h3_idle_keepalive.nims` sets
  it): ngtcp2's frame logger is installed, the PING frames we *transmit* in a
  packet that carries no ACK are counted into an atomic, and `ngPingsSent()`
  reads it back -- with the PINGs that rode *with* an ACK counted apart, as
  `ngPingsSentWithAck()`, so an undercounted run can be told from a connection
  that never armed a keep-alive at all. Frame lines are matched positionally
  (`frm` and `tx` and the frame name in their fixed token slots) rather than by
  substring, because a peer-controlled `CONNECTION_CLOSE` reason string is
  logged verbatim. The ACK-less condition is what makes the number a keep-alive
  pin: ngtcp2 also appends a PING to a packet that would otherwise be
  non-ack-eliciting, which answering the client's keep-alives produces two of
  per quiet gap, and path-MTU probes are padded PINGs (that build turns PMTUD
  off as well, so nothing in the suite pins a PMTUD interaction). What is left
  is a lower bound on keep-alives -- one that fires while an ACK is pending
  rides in that packet and is not counted -- and an upper bound once PTO probes,
  ACK-less too, are included. So the slow-exchange test now also asserts >= 3
  transmitted ACK-less PINGs across the 9 s `/slow` gap (six are observed, one
  per `keepAliveTimeout / 3`, while a PTO burst is two), and a fast exchange is
  held to <= 2; both print their counts and the gap through `checkpoint` for
  triage. Deleting the arming fails the former with zero. A normal build is
  untouched: no log callback is installed, the counters read 0 and ngtcp2's
  logging stays off, and the suite skips in the zero-dependency `plainHttp`
  build like its h3 siblings. (#347)

- Stress harness: `VORTEX_DOWNLOAD_CHUNK`, and two targeted cells in
  `nimble stress` for server paths the smoke never reached. No `/download`
  body wrote above `respHighWater`: the sync build used `sendFile` and the
  async ones `await`ed 64 KiB writes, exactly the mark, so no soak could
  reproduce or confirm the parked-producer stall of #399, which nim-navi's
  stress origin hit writing 1 MiB per `res.write`. `VORTEX_DOWNLOAD_CHUNK=N`
  (the server's `DOWNLOAD_CHUNK`, default 0 = the unchanged bodies) switches
  every server build, sync and async alike, to `N`-byte `res.write` calls that
  re-register `onDrain` on backpressure, written from a startup-built pattern
  with no per-chunk allocation; the async handlers await the producer's
  completion, so they still suspend for the whole transfer. The value is
  canonicalized (leading zeros stripped), capped at 1 GiB, and clamped to the
  body size by the server. It is a knob on the existing route rather than
  a `/download-big` route so neither load client changes: both still request
  `/download` and verify the same SHA-1, and every output line keeps its form
  (every cell's banner gains `, chunk=<size>` only when the knob is set). The
  smoke now runs a `streamdownload` h2 cell at 1 MiB (skipped when the caller
  set the knob), and a `ws` step on
  `VORTEX_SERVER=async` over h2 and h3, because only the async builds
  register `/ws` with `rt.ws` and its Extended CONNECT leg (#400) is what
  those protocols take; the step is skipped when the workload matrix already
  covered it. Three more cells per client under the defaults.
  `VORTEX_PROTO` and `VORTEX_SERVER` also accept a comma-separated list.
  (#405)

### Fixed

- HTTP/3: after a handler had held up the event loop for a second or more, a connection that
  had lost packets just before went on with small ones for half a minute, as if its path
  took no others.
- HTTP/3: beside handlers that hold up the event loop all the time, it could go unnoticed
  that a connection's path takes smaller packets than before, so that the response hung.
- HTTP/2, only without `-d:release`: a connection could be closed after an upload to a
  streaming route was refused because of its `Content-Length`. The check of the codec's
  own counters had it wrong.
- WebSockets over HTTP/1.1: of several messages that came before an async handler set
  `onMessage` or read `ws.messages`, with a close behind them, those after the first 2 ms
  of handling could be lost.
- permessage-deflate: after a message that ends in a final block (RFC 7692 7.2.3.4), which
  few clients send, all later compressed messages of that client arrived empty.
- HTTP/3: on a graceful shutdown a connection was closed in the moment in which its last
  request had ended. curl could then report an upload that was complete and answered as
  failed (exit code 56). vortex waits for 20 ms now.
- The trailer section of a chunked HTTP/1.1 request was bounded line by line only. One
  that was large in all could have its connection closed without an answer, depending on how
  it arrived. The section may be as large as `maxHeaderSize`, as on HTTP/2 and HTTP/3, and
  one that is larger gets a `431`.
- HTTP/2: after vortex had reset a stream for an error or refused it, the DATA and trailers
  that the client had already sent on it were each answered with one more `RST_STREAM`, `STREAM_CLOSED`. A
  client could take that for its own mistake instead of a `REFUSED_STREAM`, which it may
  send again. They are ignored now, as RFC 9113 wants it.
- A malformed date from a client, such as `If-Modified-Since: Sun, 06 Nov 1994 08:69:37 GMT`
  or one that stops within its `GMT`, raised a Defect in `std/times`, which ends a server
  built with `--panics:on`. It is ignored like any other malformed date.
- An HTTP/1.1 client that sent further requests behind a body before that had arrived in
  full could have its connection reset without an answer, once more than `maxHeaderSize` +
  `maxBodySize` of them was there to read at a time. Two uploads in a row, each within the
  limit, were enough. The further requests now wait their turn.
- A `Range` with numbers such as `1_0` or `+3` is malformed and ignored, and one that ends
  past the largest 64-bit number goes to the end of the file instead of being ignored.
- A chunked HTTP/1.1 request could carry a trailer line over `maxHeaderSize` if it arrived
  in one piece. It gets a `431`, as in several. The status of a line that is both too long
  and malformed no longer depends on that either.
- An IPv4-mapped IPv6 entry in `trustedProxies`, such as `::ffff:10.0.0.1` or
  `::ffff:10.0.0.0/104`, matched nobody. It means the IPv4 addresses.
- An async handler or `ws.doAsync` body that waits for `ws.onDrain` ends when its client
  goes or never reads. Nobody called it then, so the body stayed for good and kept its
  place among the running handlers: a few of them on one HTTP/2 connection could use up
  `maxConcurrentStreams`, and its next requests got no answer. (#585)
- After `res.sendFile`, changes to `res.headers` and `res.trailers` and a call of
  `res.informational` or `res.earlyHints` still took effect, or not, depending on how
  fast the file was read. They do nothing, like the other calls (#578).
- A trusted proxy that uses the PROXY protocol got 421 for an `https://` target over
  plaintext HTTP/1.1: it was the client's address that was looked up in `trustedProxies`
  (#570).
- Over HTTP/1.1 a streamed response that an async handler left without `finish` kept its
  connection for good after the client had closed. It ends once nothing has been written
  for `writeTimeout`. So does a request that is not answered at all, with a `503`
  (#582).
- An exception that was handled inside a `res.stream`, `res.withSse` or async `req.stream`
  block, or around it, and then raised again out of the block, ended the response as if it
  were complete. It cuts the response like any other (#577).
- An HTTP/2 response written from `res.onDrain` could stop short of its end until the
  client sent something, if the client read on while the callback ran. What the callback
  leaves in the buffer now always gets a flush of its own (#556).
- `ws.messages(msg, k)` compiles whatever the second name is. Only `kind` did.
  (#587)
- Server-sent events (`res.sse`, or any streamed `text/event-stream` response) take turns
  with the other responses of their connection, over HTTP/2 and HTTP/3, as WebSockets
  do. Beside a download of the same urgency none arrived until that was over, over HTTP/3
  not even the response head. That is still so over HTTP/3 if the client asks for both at
  the highest urgency, 0. (#564)
- HTTP/3: a new process that takes the port over from an old one tells the old one's
  clients that their connections are gone, if both have the same new `h3ResetKey`. The
  kernel gives the new process the packets of half of the connections that are open, if
  both have as many threads, and those clients heard nothing until their idle timeout.
  The key is not to be used on more than one host, see HARDENING.md. (#565)
- `reloadTls()`: HTTP/3 serves the same certificates as TCP. It opened the files again up
  to a second after the reload had returned, and so got other ones, or none, if they had
  been replaced in the meantime. Now a reload reads each file once, and wipes the private
  keys and passwords it has read when they are loaded. (#562)
- HTTP/3: IP never fragments the server's packets, as RFC 9000 requires. Linux did once it
  had been told of a smaller path MTU, so that a big response could not find out what the
  path takes and lost a whole packet with each fragment. (#558)
- HTTP/3: a connection whose path takes smaller packets than before, over a VPN that was
  just turned on, say, goes on with packets of 1200 bytes after a pause of about a
  second. The same big packets were sent again and again, and nothing longer arrived for
  the rest of the connection. Bigger ones are tried again after half a minute, then twice
  as long each time, up to ten minutes, or once the client has another address.
  (#557)
- HTTP/3: connections refused at `maxConnections` are counted in `acceptDrops().cap` and
  logged, as the documentation says, and the client gets `CONNECTION_REFUSED` instead of
  silence. The count is of attempts: a client may try again several times a second.
  (#559)
- HTTP/3: a client has `headerTimeout` to complete the handshake. One that did not was
  kept for `keepAliveTimeout`, 60 seconds, so few packets, whose sender address may be
  made up, could keep `maxConnections` full. (#560)
- HTTP/3: a client that resets its side of a stream in the middle of a request, without
  STOP_SENDING, ends the request, as over HTTP/2: `onDisconnect` runs, `req.read` and
  `onBody` get the end, and the server's side is reset too (`H3_REQUEST_INCOMPLETE`).
  Handlers heard nothing, and the stream kept its place until `bodyTimeout`: after
  `maxConcurrentStreams` of them the connection took no more requests. An answer that has
  begun goes on. (#563)
- HTTP/3: a client that resets a request before the end of it, or whose request the server
  resets, is told that its field sections are not read any more (RFC 9204 2.2.2.2). It
  could not drop the QPACK table entries they refer to, and with enough of them could add
  none for the life of the connection. (#561)
- An HTTP/1.1 request for an `https://` target that comes over plaintext is answered 421,
  as RFC 9110 requires, and does not reach the handler. One from a peer in
  `trustedProxies` is served (#570).
- `onComplete` and `onError` get the host of an HTTP/1.0 request in absolute form without
  a `Host` among the headers, as `req.headers` has it (#555).
- With `securityHeaders = true` the HTTP/1.1 answers that no handler makes (`400`, `413`,
  `414`, `431`, `501`, `503`, `505`) have the security headers too, as over HTTP/2 and
  HTTP/3, and `Alt-Svc` (#554).
- A `return` in a `res.stream` or `res.withSse` block cut the response, and one in an
  async `req.stream` block, whose `break` was fine, left the request unanswered, with
  nothing in the log. Leaving a block by `return`, `break` or `continue` now ends it as
  running to its end does; only an exception that leaves it cuts the response
  (#577).
- A `req.onBody` sink registered inside the empty last call of another was never called,
  so a request that it was to answer stayed open. It gets its own empty last call once
  the other has returned (#580).
- A sink that registers itself again in each empty last call, and a loop that goes on
  reading the end of a body (`await req.read()`) or of a WebSocket (`await
  ws.receive()`), held the event loop's thread, and with it every other connection and
  the shutdown. After 16 calls in a row a sink gets one on each pass of the loop, only
  the newest if it registers several, and none once the request is over. A read after
  the one that told the end completes on the next turn (#580).
- A Defect in the destructor of something that such a sink captured ended the event
  loop's thread. It is reported to `config.onError` (#580).
- Over HTTP/1.1 a `res.onDrain` callback that was registered while nothing was queued,
  before `sendHead`, was never called, so a response that the callback begins never
  came. It is called on the next pass of the loop, as over HTTP/2 and HTTP/3, or once
  the responses before it have left. If it raises before there is a head, the request
  is answered `500` instead of never (#574).
- Over HTTP/1.1 a `res.onDrain` callback that registers itself again before `sendHead`
  went on for ever, at full speed, after its client had left. Once the client has closed
  its side of the connection, which is all that HTTP/1.1 shows of a client that leaves,
  it is called every 10 ms, until `writeTimeout` ends the request (#574).
- An HTTP/1.1 response that is cut (`res.abort`, a handler that raises after the
  head, a file that ends early) no longer takes the end of the responses before it
  along, when the client is slow to read a pipeline: those arrive whole, and then
  the connection ends (#544).
- After `res.sendFile` the response belongs to the file, as documented. A later
  `res.write`, `res.sse` or `res.stream`, or an `onDrain` callback, put its bytes inside
  the file, and `res.finish`, a second `sendFile`, an exception or a `res.send` from
  another thread cut it. Now all of them do nothing, on every protocol, and `res.ended`
  is true at once; only `res.abort()` still ends it. (#578)
- Over HTTP/1.1 with an async adapter, a response that something else still writes is no
  longer cut when the handler returns after an `await`: a detached task, an `onDrain`
  callback, an `SseStream` kept for later, or an ordinary async handler behind an async
  middleware. It goes on until `finish` or `abort`, as over HTTP/2 and HTTP/3 and as
  without the `await`. (#581)
- A client that sends messages and then at once a close frame, or ends its side, gets the
  answers of a `ws.messages` loop, of `ws.doAsync` and of an awaited `req.blocking` in
  them, as it got those of `onMessage` and `ws.blocking`. The close frame went out ahead
  of them, and they were dropped. It now waits for them, up to `wsPongTimeout` seconds
  without progress, so that a stuck handler does not hold the WebSocket. Messages that
  came before the handler asked for any are not lost to the close either.
  (#585)
- WebSocket messages that arrive before an async handler has asked for any are kept for
  it. One that awaited something between `acceptWebSocket` and `ws.messages`, or before
  it set `ws.onMessage`, never got them, and was not told. They count towards
  `maxWsReceiveQueue`, past which the client is held up, and are dropped after 30 seconds
  or once the handler has ended. (#586)
- HTTP/1.1: a WebSocket client that does not answer a ping within `wsPongTimeout` gets a
  close frame with 1011 before the connection is closed, as over HTTP/2 and HTTP/3 and as
  documented. It got a bare end of the connection. `ws.onClose` reports 1011, where it
  reported 1006. (#589)
- `ws.onClose` is called by the event loop, and never inside a call of the application's.
  A `ws.send` that found the client gone called it at once. If it took the client off the
  list that the application was broadcasting to, other clients got no message, or the
  loop raised and the one that had published was closed with 1011; if it took a lock that
  the broadcast held, the event loop hung. `ws.close` could do the same. The request can
  still be read in it. (#588)
- The async handlers of one HTTP/2 or HTTP/3 connection could hold request bodies without
  a limit: with `decompressRequest`, 250 requests of 8 KB of gzip that decode to 8 MB each
  took 2 GB if the handler awaited something. Once they hold more than `max(h2ConnWindow, maxBodySize)`
  (HTTP/3: `h3ConnWindow`), the next request with a body that is not small waits until some
  of them have ended, and the rest of the connection goes on. A handler that has ended
  holds none once its response is complete, however slowly the client takes that.
  (#546)
- An HTTP/2 or HTTP/3 client could make the server hold 8.7 MB of header fields for 10 KB
  sent, by naming a large one of its HPACK or QPACK table in 250 requests at once. The
  open requests of a connection may now hold 12 KiB for each stream it may have, 3 MiB
  by default. One past that is refused as not processed, and can be sent again.
  With `onComplete` or `onError` set, an open request no longer holds its header fields
  twice. (#569)
- The `cookie` fields of an HTTP/2 or HTTP/3 request, of which browsers send one for each
  cookie, are joined to one, as RFC 9113 requires: `req.header("cookie")` had the first
  cookie only. `req.cookies` was right. (#548)
- An HTTP/2 connection that opened no new request was ended with `ENHANCE_YOUR_CALM` at its
  1000th PING, however slowly they came and though WebSocket messages or events went to
  and fro. A tenth of `maxControlFrames` now comes back each second, and a PING for each
  frame of data costs nothing. (#575)
- An HTTP/2 client with 250 responses waiting for its window cost the server up to 3 ms of
  CPU with every `SETTINGS_INITIAL_WINDOW_SIZE`, though it let nothing be sent. Such a
  change now costs microseconds, and counts more towards `maxControlFrames` the more
  streams are open. (#579)
- HTTP/2 and HTTP/3 answer 501 to a request whose method this server does not have, such
  as `PROPFIND` or `delete`, as HTTP/1.1 does. They reset it as malformed. A method that
  is not a token still is. (#572)
- `maxResetStreams` also counts the requests that a client makes the server end early.
  A stream error over HTTP/2 (#535), or an upload over its route's limit over HTTP/2 and
  HTTP/3 (#536), freed the request's place on the connection while its handler could
  run on, so one connection could have any number of async handlers running
  (CVE-2025-8671). Such a request counts once, and only if its handler had started.
- One connection can have at most `maxConcurrentStreams` async handlers running. A
  client can complete a request while its handler goes on, with a `HEAD` on a streamed
  route or by closing a WebSocket whose handler is busy, and so had any number of them
  running: 100,000 after 0.2 seconds. At the limit the next request, over HTTP/1.1 too,
  waits until a handler of its connection ends. The rest of the connection goes on.
  (#539)
- chronos: a Defect that an `{.async.}` handler raises after an `await` is answered 500,
  or closes the WebSocket with 1011, and `onError` gets it as an `AsyncBodyDefect`, as
  with asyncdispatch. The handler never ended before, and the client got no answer. This
  replaces what #423 says of such handlers below. (#540)
- chronos: a handler that is cancelled before it has answered is answered 500. Its client
  got no answer. (#540)
- HTTP/1.1 over TLS: pipelined requests could be left unread, and the connection stall,
  if they arrived in one piece behind a request that others had to wait for. (#541)
- A request that `responseTimeout` had answered 503 while it was queued could still have
  its handler called. (#539)
- HTTP/3: a connection that is about to be closed for what its client did no longer
  starts the handlers that are queued. (#539)
- HTTP/3: what the server ends for its own reasons no longer counts towards
  `maxResetStreams`: `res.abort`, a response finished at another length than it
  declared, `ws.abort`, a WebSocket whose client is too far behind, an upload for which
  the connection has no memory left, and a request that comes after the final GOAWAY of
  a shutdown. Enough of them closed the connection, and its other requests with it.
  Nor does an upload over its limit count while a file, the whole answer to it, is
  being sent. (#537)
- A `blocking:` block that answered with the handler's own `res`, passed to it as in
  `req.blocking(id, res): ...`, left its connection held for good: a shutdown waited for
  it until `shutdownHardTimeout`, 15 seconds by default. (#542)
- An HTTP/2 or HTTP/3 request whose `host` field names another target than its
  `:authority` is reset as malformed. `req.host` gave the one and `req.header("host")`
  the other. They may differ in case, and in having the default port of the scheme.
  (#545)
- `staticHandler` answers 404 to a path with a `.` or `..` segment, also `%2e%2e`, or
  with an escaped `/`. It resolved them within its directory, so that
  `/assets/x/../private/f` or `/assets/private%2Ff` got a file past a middleware that
  guards `/assets/private/`. On macOS, whose file systems find `private` as `PRIVATE`
  too, a name must now be written as it is on the disk. (#550)
- `req.url.path` is the path that was sent, always. Of `//admin/x` it was `/x`, with
  `admin` as the host name, while the router went to `/admin/x`: a middleware that
  checks `req.url.path` was got around. A `#`, which no request target may have, no
  longer ends the path or the query either. (#550)
- With `compress`, a response that would have been compressed for another client has
  `Vary: Accept-Encoding` too, as do its `304` and a `206` of the same content. Only the
  compressed one had it, so a shared cache that saw the other first could give that to
  everyone. (#584)
- HTTP/1.1 takes a request target in absolute form, `GET http://host/path`, as RFC 9112
  requires; it was a 404. `req.path` and `req.url` have it from the path on, and its
  host replaces that of `Host`, in `req.host` and `req.headers`. `req.scheme` and
  `req.isSecure` go by the connection, whatever scheme it has. An HTTP/1.0 request
  without a `Host` gets that of its target. (#555)
- An HTTP/1.1 `Host` that is not a host and port, such as `u@h`, `a/b` or `a:b`, is
  answered 400. HTTP/2 and HTTP/3 have the same rule for theirs, and now refuse a port
  that is no number too. (#555)
- A request target that does not start with `/` is answered 400. `GET admin` reached the
  route `/admin`, past a middleware that looks for that path. `OPTIONS *` is answered
  204 by the router; it was a 404, or went to a route like `/*`. (#555)
- `Transfer-Encoding: chunked` with a parameter, as in `chunked;a=b`, is answered 400.
  (#555)
- `high(int)` means unlimited for every limit and timeout, as documented. With it as
  `shutdownGrace` or `listenBacklog` the server did not start (`OverflowDefect`,
  `RangeDefect`); as `h3StreamWindow`, `h3ConnWindow` or `maxConcurrentStreams` the first
  HTTP/3 connection ended the process; and as `h2StreamWindow` it sent HTTP/2 clients a
  window size that they refuse. A negative value is now refused at start for every numeric
  setting, by name; it was for some, while a negative `writeTimeout` or `wsPingInterval`
  silently turned the timeout off. (#553)
- `reloadTls` or `lastTlsReloadError` on one thread while another closed the server read the
  TLS configuration that `close()` had freed, which could crash the process. A reload that
  has begun now completes first; once the server is closed `reloadTls` returns false and
  `lastTlsReloadError` says why. `close()`, or `close()` beside `waitFor`, on several threads
  at once crashed or hung too: one thread now takes the server down and the others return
  when that is done. In a handler, a `blocking:` body or a hook `close()` held up the very
  shutdown it had asked for, until `shutdownHardTimeout`, and then leaked the server: there
  it now asks for the shutdown and returns, and `close` or `waitFor` on another thread
  frees the server. (#576)
- Behind a trusted proxy, a client could forge `req.clientIp`, `req.host` and `req.scheme`.
  Only the first line of `X-Forwarded-For` or `Forwarded` was read, which is the client's
  where the proxy adds a line of its own, as HAProxy does; and a `Forwarded` from the
  client, which HAProxy and nginx pass on, beat the `X-Forwarded-*` that they set. All
  lines now count as one list, in `req.forwardedFor` too, and one family of headers is
  read: `X-Forwarded-*`, or `Forwarded` with the new setting `forwardedHeaders =
  ForwardedHeaders.Forwarded`. **A server behind a proxy that sends only `Forwarded` needs
  that setting.** Of several `X-Forwarded-Host` or `X-Forwarded-Proto` values the last
  counts, not the first, and of several `Forwarded` elements the outermost trusted
  proxy's. The proxy must overwrite or remove those two headers; HARDENING.md shows how.
  `req.clientIp` is the bare address also where the proxy writes `1.2.3.4:5001` or
  `[2001:db8::1]:77` in `X-Forwarded-For`: such a trusted proxy was taken for the client,
  and a rate limit by client saw another one for each port. (#552)
- `cors()` sends `Vary: Origin` with every response that would have other headers for
  another `Origin`, preflights included. It did so only for an allowed origin, so a cache
  could keep the copy of another client, which has no CORS headers, and give it to that
  origin. With a plain `*` every response now has `Access-Control-Allow-Origin: *`, also
  if the request has no `Origin`, for the same reason. A `Vary` that the handler sets, in
  `res.headers` or with `res.send`, is added to that of a middleware and no longer
  replaces it. (#583)
- `If-Modified-Since`, `If-Unmodified-Since` and `If-Range` take a date in the obsolete
  RFC 850 and asctime forms too, as RFC 9110 requires. A condition with one was ignored,
  so that an `If-Unmodified-Since` that had failed let the request through.
  (#549)
- `req.json` and `parseClientJson` accept JSON as RFC 8259 has it and nothing else.
  They took over from `parseJson` that anything may follow a NUL character, and that
  `-`, `.`, `01`, `[1,2,]`, comments, control characters and unknown escapes in strings
  are fine; text that is not UTF-8 is refused too. Half a surrogate pair, such as
  `"\ud800"`, is read as U+FFFD. Reading is faster than before. A number with hundreds
  of digits, or a huge exponent, is the double next to it; it could be off by any factor.
  (#571)
- A `;` or `,` in a quoted string no longer ends the value. In a multipart body,
  `filename="cat.png; filename=shell.php; x"` was a file named `shell.php`, and
  `name="note; name=role; x"` a field named `role`. Escaped quotes and backslashes, as
  curl sends them, are decoded, and the backslashes of a Windows path stay. The first of
  two `name` or `filename` parameters counts, and a part that has only a `filename*` is
  a file. The same goes for the boundary, `Forwarded` (a client could forge its address
  with a `Host` that a proxy passed on in quotes), `Accept` and the extensions of a
  WebSocket handshake. (#573)
- Of two `Content-Disposition` or `Content-Type` headers in one multipart part the first
  counts, not the last. (#573)
- The head of a multipart part ends at its first empty line. A part with bare LF line
  ends was dropped, and one with no head took it from its content. (#573)
- `req.form` and `req.query` no longer make an empty field of nothing between two `&`,
  as in `a=1&&b=2&`, and `req.form` bounds the memory that many tiny fields take. A
  body of 8 MB of `&` took 850 MB, and one of `a&` 680 MB. An urlencoded body with over
  10,000 fields, and one more for every 16 bytes, now raises the new `FormLimitError`.
  (#551)
- A server with an async adapter no longer stops accepting for good when a client uses
  up its file descriptors. With chronos, an event loop ended if the first task posted to
  it (`loop.post`) ran while there was no descriptor for its dispatcher; with
  asyncdispatch, the task or handler that needed the dispatcher failed. Each loop now
  creates it as it starts, and `start` raises if there are too few descriptors for the
  loops. With an adapter each takes 3 on Linux (4 with chronos 4.6) and 5 to 7 on macOS,
  also in a program that imports one and never uses it. A program that imports both
  adapters still creates a loop's dispatcher at its first use.
  (#547)
- `examples/hls`: a viewer that leaves over HTTP/1.1 while it waits for a playlist no
  longer keeps its connection until the server stops. Nobody answered its request, and
  as it no longer counted as waiting, `HLS_MAX_WAITERS` did not bound such connections.
  Nor can viewers of different streams that arrive together exceed that limit any more.
  (#567)
- `examples/hls` notices when the disk is full. A short segment, or the end of a long
  one, was lost without an error: the upload got 201, and viewers a truncated file. The
  saved timeline could be replaced by an empty one, with which the server did not start
  again. Such uploads now get 507, and the timeline stays as it was. (#568)
- `examples/hls` builds although Docker still has an older layer of its base image. It
  installed the compiler with the package index of that layer, and the mirrors no longer
  had the versions named there. (#566)
- An HTTP/3 client could crash a server built with ngtcp2 1.25, as in Homebrew, or 1.26. A
  request that was answered from its `req.onBody` callback, or refused in the middle of
  its body, was stopped while ngtcp2 delivered parts of it that had arrived out of
  order, and ngtcp2 freed what vortex went on to read. (#531)
- An HTTP/3 packet that one event loop hands to another has its sender's address read
  at an aligned place. x86-64 and ARM64 forgive that; others may not. (#472)
- `res.abort`, and dropping a WebSocket whose client is too far behind, free over HTTP/3
  too what the client did not take, at once. It stayed until the client had
  acknowledged the reset and ended the request, which it may never do. (#530)
- Many small WebSocket messages, or small `res.write` chunks, to one HTTP/3 client no
  longer cost more for each one that it has not acknowledged yet. (#529)
- `maxWsSendBacklog` also bounds what an HTTP/3 client leaves unacknowledged. One that
  acknowledged all but a single packet had the server keep everything it sent after
  that, 200 MB in ten seconds. Now twice the setting, or the setting and 16 MiB if that
  is more, drops the client. (#528)
- An HTTP/3 connection that the server cannot go on with, for want of memory or of
  random bytes, is closed with an error. It was dropped without a word, and the client
  waited until its idle timeout. (#527)
- The `onDrain` callbacks of one HTTP/2 or HTTP/3 connection no longer hold the loop
  until all of its streams have had theirs: with 100 streams and callbacks of 5 ms, the
  other connections waited for half a second. (#478)
- `--mm:refc`, and every other memory manager without destructors, is refused at compile
  time. Such a program compiled, and in a release build crashed at its first requests:
  the collector freed connection tables that the event loops still used. Use `--mm:orc`,
  the default, or `--mm:atomicArc`. (#523)
- Clients could pick keys that collide in tables of vortex. `rateLimit` with a key that
  the client sends, such as the name in a login, took 0.05 ms for a call after 20,000
  such keys, and more with each; with `newRateLimiter`, 1562 of them turned the limit
  off for a key of the client's choice. Both now hash with a secret of the process.
  HTTP/3 connection ids could be picked so that each packet was compared with all
  connections, and HTTP/2 and HTTP/3 stream ids so that each request was compared with
  all that wait for an answer. (#522)
- `req.json` raises `JsonParsingError` for an object with keys that were picked to
  collide in a hash table. Each was compared with all before it, so that a body of 200 KB
  held an event loop for a quarter of a second, and one twice as long four times that.
  Keys that nobody made for this are never refused, however many they are and whatever
  they look like. (#522)
- `ws.bufferedAmount` and `res.bufferedAmount` count all that waits for an HTTP/3
  client. A message or chunk that its window had no room for was left out, nearly all
  of it: a client that read nothing escaped `maxWsSendBacklog`, `onDrain` was called
  and `res.write` said to go on although it had not taken what was sent. (#517)
- `ws.onClose` is called also if the client had left just before
  `req.acceptWebSocket`, unnoticed so far. The accept wrote the handshake at once when
  it came after an `await`, or behind much output on HTTP/2. It then ended the
  WebSocket before the handler could set its callbacks, so what an application keeps
  for each WebSocket stayed for good. (#526)
- The request of an HTTP/1.1 WebSocket stays readable, in the handler after
  `req.acceptWebSocket` and in the callbacks of the WebSocket, as it always was over
  HTTP/2 and HTTP/3. The client's frames lay in its place, so `req.path` or
  `req.header("cookie")` returned bytes of a message, which the client chooses. (#525)
- A loop over `req.headers` or `req.trailers` may answer the request, or `await`. Over
  HTTP/2 and HTTP/3 it went on with the memory of a stream that was gone by then, or
  had been moved as the client opened others. The handler then failed with an
  `AssertionDefect`, read the fields of another request of that connection, or read
  freed memory. (#524)
- A WebSocket producer that sends until `ws.bufferedAmount` passes a mark and goes on
  from `ws.onDrain` no longer holds its loop thread when the client reads fast. No
  backlog ever built up then, so it sent all it had, and one with an endless source
  never stopped, while every other connection of the loop waited. Once a WebSocket has
  kept the loop busy for its share of the time (about 2 ms), `bufferedAmount` counts
  what it sends until its next turn, which `onDrain` announces. No message is held
  back, and `maxWsSendBacklog` counts real backlog only. (#505)
- `ws.onDrain` is called after every backlog that `ws.bufferedAmount` has reported.
  It was only if the socket had refused bytes, while `bufferedAmount` also counts
  frames that wait for the end of the batch (below 64 KiB, HTTP/1.1) or that another
  thread has just sent. A producer that stopped for one of these, in an `onMessage`, an
  async task or a `ws.blocking` body, waited for good. Nor is `onDrain` called inside a
  `ws.send` any more, where a producer that goes on from it ran within itself and could
  send messages twice or out of order. (#506)
- An async WebSocket handler that awaited something before it accepted, or between
  that and `ws.messages`, never ended if the client left meanwhile. It waited for a
  message for good, and kept its request in memory. `ws.messages` ends at once then,
  and `ws.receive` returns `closed`. (#520)
- macOS and the BSDs: a client that closed its sending side after a pipeline of
  requests, and then reset the connection just while its last request was in line,
  went unnoticed. The connection stayed open until that request was answered. (#519)
- A compressed request body (`decompressRequest`) may have 1000 gzip members or zstd
  frames, and one more for every 16 KiB of `maxBodySize`; past that it is answered `400`.
  A body of hundreds of thousands of empty ones held an event loop for a tenth of a
  second. Files that were joined, and `bgzip`'s with a member for each 64 KiB, stay far
  below that. (#459)
- `req.form` and `req.files` read the rest of a multipart body again for each part whose
  delimiter follows a bare LF, so that a body of 1 MB made for it held an event loop for
  most of a minute, and one of 8 MB for an hour. Parts now take time in proportion to
  their size. (#521)
- With `-d:wsDeflate`, a WebSocket handshake with thousands of parameters in its
  `Sec-WebSocket-Extensions` took time that grew with the square of their number, so
  40 bytes over HTTP/2, which can refer to a field it sent before, held an event loop
  for 10 ms. An offer is now left at its first bad parameter, and only the first 16
  extensions of a handshake are looked at. (#521)
- What an event loop keeps of requests that are over, for async handlers that go on
  (#492), is bounded. Clients that opened requests on a slow route and left, again and
  again, made a server hold the header fields of all of them, 15 KB for a few bytes
  sent over HTTP/2, until those handlers ended: 1.5 MB of traffic for 860 MB. A loop
  now keeps up to 16 MiB of answered requests and 4 MiB of requests whose client left;
  one past that reads as empty. A body was also kept for a client that left in the
  middle of a response, and is not any more. (#492)
- `Accept-Ranges` set in `res.headers` is left out of a response that `res.send`
  compresses, as it is when set anywhere else: there are no ranges of the compressed
  copy to be had. (#490)
- Over HTTP/1.1 a handler that raises, or accepts, after its request was answered no
  longer reaches the WebSocket that a later request opened on the same connection. The
  raise closed it with code 1011, and `req.acceptWebSocket`, which refuses then,
  returned a handle that wrote to it. (#518)
- An HTTP/1.1 WebSocket client that took longer than `wsPingInterval` +
  `wsPongTimeout` to send one large message was closed in the middle of it, though it
  sent all the time: only whole frames counted as a sign of life, and it can send no
  pong inside of one. (#510)
- A WebSocket client that reads a large backlog slowly but steadily is no longer
  closed for not answering a keepalive ping it has not got to. Over HTTP/1.1
  `wsPongTimeout` counted from the moment the ping was queued, behind the backlog.
  It now starts over for as long as the client takes output and the ping is still
  behind it, also in the socket's send buffer, and there over HTTP/2 as well. A
  client that takes nothing is closed as before. (#509)
- Over HTTP/2 and HTTP/3 the messages a client had sent before its WebSocket was
  accepted, or while it was paused, were lost if the client's end arrived just after
  the accept or `ws.resumeReading`, before the event loop had got to them: it was
  sent a close frame in place of the answers. (#508)
- Over HTTP/2 and HTTP/3 a client that ended its side of a WebSocket, and waited for
  the answer of a `ws.blocking:` body that ran for longer than `wsPingInterval` +
  `wsPongTimeout`, was pinged and closed with 1011 in place of the answer: it can
  send no pong any more. The keepalive leaves it alone now, as over HTTP/1.1. (#507)
- An HTTP/3 client that resets its control stream or a QPACK stream has the connection
  closed with `H3_CLOSED_CRITICAL_STREAM`, as RFC 9114 asks. It was ignored. (#516)
- A worker that waits for `ws.bufferedAmount` to go down is no longer held up when an
  HTTP/3 client leaves while a `blocking:` body runs for its connection. If that body
  was the one waiting, it never ended. (#515)
- What a client sends on HTTP/3 WebSockets that no handler has accepted yet is limited
  to one `h3ConnWindow` for its connection. It could be an `h3StreamWindow` for each
  stream, 256 MiB with the defaults. And a request that was refused before its header
  section had arrived no longer keeps the connection from `keepAliveTimeout`. (#514)
- A `:path` with a tab in it is refused as malformed over HTTP/2 and HTTP/3. Over
  HTTP/3 it closed the connection, with every other request on it. (#513)
- An error of an HTTP/3 connection could be found while nghttp3 was calling the
  application, for one when a request was refused or answered before its body had
  arrived. The connection's state was freed at once and then still used (use after
  free), which a client could bring about. It is freed once nghttp3 has returned. And
  a client that does not take the server's QPACK decoder stream has the connection
  closed with `H3_EXCESSIVE_LOAD` once too much waits there. (#512)
- A client that closed its HTTP/3 connection could end the server process, if a
  `blocking:` body still ran for that connection and one of its WebSocket requests was
  accepted after the close. Whatever a handler does with a request or response of such
  a connection now has no effect, and `res.write` returns false, which said to go on.
  Requests that still waited for their handler are dropped. (#511)
- A client that left while an `onDrain` callback was sending could leave its event
  loop unable to hear of new connections (macOS and the BSDs), until the socket's
  number was used again: the flush that had called the callback went on with the
  closed socket (#504)
- A request stays readable for as long as its handler runs, whatever became of it
  meanwhile. On HTTP/2 it read as empty (`GET`, no path, no headers) once the response
  was sent, so middleware that logs after `next(req, res)` logged nonsense and
  `onError` got an exception raised behind the answer without its request. On every
  protocol the same went for an async handler after an `await`, and `info.route` was
  missing. (#492)
- A download that `compress` packed can be resumed. The compressed `200` had the
  strong `ETag` of the plain bytes, so a client that asked for the rest of its copy
  was given plain bytes to append. A compressed response now has a weak `ETag`
  (`W/"..."`) and no `Accept-Ranges`, and so has the `304` that stands for one:
  `If-None-Match` still works, and `If-Range` gets the whole file. Compression also
  takes note of what is set in `res.headers`: a `Content-Encoding` there means the
  body is encoded already, and a `Vary`, such as `cors()` sets, is added to and no
  longer replaced. (#490)
- With `compress`, a byte range of a file or of `serveContent` goes out as it is. It
  was compressed on its own, under a `Content-Range` that counts uncompressed bytes,
  so a client that resumed a download put together a corrupt file. (#476)
- With `compress`, `HEAD` of a static file of up to 512 KiB announces what the `GET`
  sends. It always claimed a compressed body of unknown length, also for a file too
  small to compress and an empty one. (#476)
- `keepAliveTimeout` closes idle HTTP/3 connections, with a GOAWAY and `H3_NO_ERROR`.
  They stayed open for as long as the client answered the server's own PINGs, so idle
  clients could use up `maxConnections`. (#473)
- HTTP/3 connections that end without an error are closed with `H3_NO_ERROR`, as RFC
  9114 asks. The code was 0, which HTTP/3 does not define. (#485)
- An HTTP/3 client learns that the server closed its connection even if the packet
  that says so is lost: the server answers what it sends in the next seconds with the
  close again. It got no answer, and waited for its idle timeout. (#485)
- With more than one thread, an HTTP/3 connection survives a client whose address or
  port changes, as on a new network or behind a NAT that forgot it. The kernel gave
  its packets to another event loop, which did not know the connection and dropped
  them, so it hung until a timeout. (#472)
- Closing many HTTP/3 connections at once no longer holds up their event loop: for
  each one it looked through the connection ids of all the others. (#472)
- A QUIC client that offers no ALPN protocol is refused with
  `no_application_protocol`, as RFC 9001 requires. It was let in. (#475)
- An HTTP/3 connection survives a client that changes its address several times
  within seconds, taking a new connection id each time as RFC 9000 asks. The server
  kept two ids, and from the second move on it dropped everything the client sent.
  (#474)
- A `sendFile` download whose client stops reading holds up to 128 KiB instead of up
  to 1.5 MB over HTTP/2 and HTTP/3: 1000 such streams, four connections' worth, were
  enough to use up the memory of a small host. There, files and ranges over
  128 KiB are streamed; it was 512 KiB. (#477)
- HTTP/2: a small write no longer costs more with every stalled stream on its
  connection. Each one looked through all streams for a response that may go on, so an
  event stream beside 200 downloads that the client did not read took over thirty times
  as long. (#503)
- A streaming handler whose client reads fast no longer holds its loop thread for the
  whole response. A backlog never built up, so `res.write` returned true, and
  `await res.write` completed at once, until all was written: a 1 GB download made other
  connections wait for up to two seconds. `res.write` now also returns false once the
  response has kept the loop busy for its share of the time (about 2 ms), and `onDrain`
  or the `await` goes on in the next pass. Code that takes `false` for a slow client
  should look at `res.bufferedAmount` instead. (#502)
- `await res.write` and `await res.drained()` (`s.drained()` of an event stream) fail with
  `RequestGoneError` once the client has left. That ends the producer, runs its `finally`
  blocks, and is not logged or reported to `onError`. They completed at once, so the loop
  that the README recommends went through the rest of its source at full speed, for
  nobody: a hundred clients that left kept a core busy and other requests waiting for
  seconds. Code that catches `CatchableError` around its writes sees this error now. A
  response that the application has ended itself is no error, as before. (#479)
- HTTP/2: a client that closes its sending side (a FIN, or a TLS `close_notify`) gets
  the answers to the requests that are still running, a worker's, an async handler's or
  a file, and then the connection is closed. They were dropped. One that has gone
  altogether is still noticed, and a request it had not finished sending ends at once.
  (#481)
- HTTP/2: `keepAliveTimeout` closes a connection without requests also if the client
  sends PINGs, SETTINGS or window updates. Each of them started the time over, so a
  connection could be kept for good that way. (#482)
- HTTP/2: an ordinary client that downloads a file and uses a WebSocket with small
  messages on the same connection is no longer closed with `GOAWAY(ENHANCE_YOUR_CALM)`.
  The server filled every few bytes of returned window with a frame of that size, until
  the download went out in tiny frames and the window updates for them counted as a
  flood. It now waits for 1 KiB of window, or for half of a smaller one, for a second or
  two at most. (#471)
- HTTP/2: frames are 16 KiB at most, also for a client that takes larger ones. A
  response or WebSocket message went out as one frame of up to 16 MiB, which held up
  every other stream, and `ws.onDrain` was never called for it. (#480)
- One client can no longer keep an event loop to itself. While a connection had input
  waiting, the loop read and handled it, and every other client of that loop waited: for
  as long as somebody sent small HTTP/2 frames, WebSocket frames, chunks, TLS key updates
  or just a fast upload, or while the 250 requests or thousands of messages of one batch
  were handled. Accepts, timers and a graceful shutdown waited too. Each connection now
  has a turn of about 2 ms on every protocol, and what is left waits for its next one.
  An HTTP/2 `WINDOW_UPDATE` no longer searches all streams for a response that may go on.
  (#478)
- Over HTTP/2 and HTTP/3, what a client sent before the handler accepted its
  WebSocket after an `await` was not handled until the client sent more, its close
  included. It also no longer costs the client the stream if it is more than a
  message: flow control holds it up. (#493)
- A WebSocket client that went on sending after it had passed `maxWsSendBacklog`
  could be left connected over HTTP/2 and HTTP/3 although `onClose` had run, with
  all it sent buffered until the server ran out of memory. Once a WebSocket is over,
  on any protocol, nothing of it is read, kept or answered. (#483)
- A client that sent pings and did not read could fill the server's memory with the
  answers, which `maxWsSendBacklog` did not count. One that is behind has a single
  pong waiting, for its latest ping. A full send backlog also takes about what it
  holds and no longer several times that. (#484)
- An HTTP/1.1 client still sending when the server closed its WebSocket could lose
  the last messages and the close frame to a connection reset. The server now ends
  its side and reads on for up to 5 seconds, as after an error response. (#468)
- Over HTTP/2 and HTTP/3, small messages that waited behind a `ws.blocking:` body
  were taken for one that was too big, and the WebSocket was closed with 1009. The
  client is now held up by flow control, as over HTTP/1.1. (#469)
- HTTP/2 trailers on a WebSocket stream were ignored, and with them the end of the
  stream. They reset it. (#470)
- A WebSocket message over `maxWsMessageSize` in a single frame was closed with 1002
  and not 1009, and a compressed one within the limit was refused if compression had
  made it a little larger. (#486)
- Messages a WebSocket client sent before it ended its side were dropped if a
  `ws.blocking:` body was running, and over HTTP/2 and HTTP/3 then answered with a
  close code of 1000. They are handled first, over HTTP/1.1 also when the client
  closes only its sending side. (#487)
- The WebSocket handshake accepts `Connection` and `Upgrade` in several lines. It
  refuses `Upgrade` values that only contain "websocket", an HTTP/1.0 request, a
  `Sec-WebSocket-Key` that is not 16 bytes or is given twice, and permessage-deflate
  offers with a duplicate or invalid parameter. An Extended CONNECT for another
  `:protocol` is answered 501 and not reset. (#488)
- Starting a second server on an address and port that the same process already serves
  fails with an `OSError` that says so. It succeeded, and the two applications each got
  a part of the connections. A successor can still start once the first server was
  asked to stop, and a restart by another process still overlaps. One server on
  `127.0.0.1` and another on all interfaces may share a port as before: the system
  gives the first every connection to its address. (#501)
- HTTP/3: when the shutdown grace is over, the requests of a connection that a
  `blocking:` body holds are reported to `onComplete` and `onDisconnect` at once, and
  the client is told with a `CONNECTION_CLOSE`. With a body that outlasted the hard
  timeout none of it happened. Such a connection also gets its GOAWAY when the
  shutdown begins. (#491)
- A `req.onBody` sink on a route that is not streamed, such as one a middleware sets,
  leaves `req.body` as it is for the handler over HTTP/2 and HTTP/3 too. It was empty
  there. (#500)
- PROXY protocol: a v2 header may be as long as the format allows. Over 520 bytes,
  which a client certificate from HAProxy easily is, the connection was dropped. A v1
  line is refused if its addresses are not of the family it names or a port is not
  one. A header that arrives in part no longer keeps an event loop busy until the rest
  is there. The documentation says that HTTP/3 has no such header, under
  `ProxyProtocol.Require` either. (#499)
- A `res.send`, `res.sendFile` or a worker's answer while a streamed response is open
  (`res.sendHead` without `res.finish`, `res.sse`) cuts that response, and `onError`
  is told why. The answer was dropped without a word, and the client waited for the
  end until something timed out, on every protocol. (#498)
- HTTP/1.1: the `500` for a handler that raises has what was set in `res.headers`,
  such as CORS headers and a request id, and the security headers, and the connection
  goes on after it. HTTP/2 and HTTP/3 did so already. (#497)
- `setCookie` and `setSignedCookie` raise `ValueError` for a `;` or a control
  character in the name, value, path, domain or `sameSite`, and for an empty name or
  one with a `=` or whitespace. A value such as `a; Domain=evil.example` added
  attributes to the cookie. A signed cookie with an empty value now verifies. (#496)
- A handler that answers with a 1xx status, or none at all (`res.send(0)`), gets a
  `500` sent and a line in the log. The client took it for an interim response and
  waited on, or for a broken one. (#495)
- `res.earlyHints` and `res.informational` do nothing for an HTTP/1.0 client, which
  took the `103` for the response, nor with status `101`, which told the client that
  the connection was no longer HTTP. (#494)
- A handler, middleware or hook that captures a value and makes a closure per request
  (`req.onDisconnect`, `res.onDrain`, `req.onBody`, an `{.async.}` handler from a proc)
  no longer corrupts memory. All event loops share what it captured, and changed its
  reference count without atomics, so plain load on a server with more than one loop,
  the default, crashed it within a minute. `start` now makes everything that Nim's
  cycle collector can reach from the application's closures safe to share, and keeps
  it for the life of the process. (#489)
- What a handler shares under a lock is no longer walked by the cycle collectors of
  other loops, which take no lock. (#489)
- Not covered, and now described in "What handlers share" in the guide, with what to
  do: a plain `ref object` that handlers copy (make it a `ref object of RootObj`, or
  build with `--mm:atomicArc`, or for some types with `-d:gcAtomicArc` after
  `--mm:orc`: Nim 2.4 drops one before it), a type that refers to itself in a
  table or behind such an object, which `-d:gcAtomicArc` does not help (#489), and
  closures and refs that handlers store in shared state while the server runs (one
  state per loop, or `--mm:atomicArc`). `--mm:arc`, where nothing can be done, gives a warning, and
  `--mm:orc` on a 32 bit target is an error: use `--mm:atomicArc`. (#489)
- `router.toHandler` and `router.streamPredicate` return the same closure each time
  instead of a new one, unless middleware was added in between. A middleware is called
  once to wrap the handler, not once per call of `toHandler` or `start`. (#489)
- `decompressRequest` decodes all members of a gzip body and all frames of a zstd one,
  within `maxBodySize` together, and answers `400` to a body with anything after its
  end. The handler got the first member or frame, and the rest was dropped without a
  word. (#459)
- Header and trailer fields from the application follow one rule on every protocol,
  wherever they are passed: a control character in a value becomes a space, spaces at
  its ends are dropped, and a field is left out if its name is not a valid one or
  belongs to the server (`Content-Length`, `Transfer-Encoding`, `Connection`, ...).
  Over HTTP/2 and HTTP/3 any name and value went out as it was, line breaks, a second
  `content-length` and over HTTP/2 a `:status` included; over HTTP/1.1 only CR and LF
  were removed, which joined the lines of a value. (#467)
- HTTP/2 and HTTP/3: a request whose headers or trailers are over `maxHeaderSize` is
  reset at once (`ENHANCE_YOUR_CALM`, `H3_EXCESSIVE_LOAD`) and its connection goes on.
  Over HTTP/3 the limit was announced but not applied: from the default 16 KiB up to
  64 KiB such a request was neither refused nor answered, above that the connection
  was closed, and a small section that names a large table entry many times could use
  any amount of memory. Over HTTP/2 the connection was closed. (#466)
- HTTP/3: a malformed request (a pseudo-header that is missing or sent twice, a
  connection-specific field, a body that does not match its content-length, bad
  trailers) resets its own stream with `H3_MESSAGE_ERROR`, as over HTTP/2. It closed
  the connection, and every other request on it was lost. A stream that the client
  opens and abandons before it sends a frame is forgotten, and one that arrives after
  the final GOAWAY is refused with `H3_REQUEST_REJECTED`; it was left unanswered.
  (#465)
- HTTP/2 and HTTP/3 refuse as malformed a request with control characters in a field
  value, more than one `host`, userinfo or other characters that do not belong in
  `:authority`, a `:path` that does not start with `/` (or is not `*` for `OPTIONS`),
  or a `host` trailer. (#465)
- A `PRIORITY_UPDATE` for an HTTP/3 request that is open or finished, as browsers
  send when a page changes what it needs first, no longer closes the connection.
  (#464)
- A `res.sendFile` under way is no longer cut in the middle when `maxBlockingQueue` is
  reached: the limit refuses new work, not the next read of a file whose head is out.
  (#461)
- `responseTimeout` works over HTTP/2 and HTTP/3 too: an unanswered request gets its
  `503`, and the others of the connection go on. It did nothing there. Over HTTP/1.1
  it no longer cuts a streamed response that began in time, after an `await` or from a
  task, nor a request whose awaited `req.blocking` was running when the time was up;
  on every protocol the time starts over when that is done. (#457)
- Any number of coroutines may wait for one response to drain, with
  `await res.write`, `await res.drained()` or `await s.drained()`, beside a
  `res.onDrain`. Only the last to wait went on; the others stayed suspended for good,
  with what they held, also after the client had left. (#460)
- HTTP/2 and HTTP/3: a handler that raises after `res.sendHead` has its stream reset
  (`INTERNAL_ERROR`), as HTTP/1.1 cuts the response. The stream stayed open for good,
  sync and async handlers alike: enough of them used up the connection, and one held
  a graceful shutdown for the whole grace. (#456)
- A `Defect` raised by a handler, and any exception raised by an `onBody` sink, a
  WebSocket's `onMessage` or a `streamRoute` predicate, costs that request only: a
  `500`, or a cut response if one had begun, close code 1011 for the WebSocket, and a
  request the predicate did not pick. It used to close the whole connection, without a
  response on HTTP/1.1 and with every other request on HTTP/2 and HTTP/3. A
  `ws.onDrain` that raises closes its WebSocket with 1011 as well, instead of cutting
  it, and so does a handler that raises after `acceptWebSocket`. A `router.ws` handler
  that raises before it accepts is answered `500`; it was not answered at all. (#455)
- HTTP/1.1: a client can no longer fill the server's memory by pipelining. Every request
  received was answered at once, whether or not the client read the responses, so 76 KB
  of requests for a 1 MB route took the process down, over TLS too, from handlers of any
  kind. The next pipelined request now waits while 64 KB or more of output does, what the
  client sends meanwhile waits in the kernel, also behind an answer that is still owed,
  and a long pipeline takes turns with the loop's other connections. (#453)
- HTTP/1.1: WebSocket frames that a client sends right behind its handshake, before it
  has the 101, are handled at once. They waited until it sent more. (#532)
- HTTP/1.1: requests that a client pipelined before it closed its sending side (`nc -N`,
  a TLS `close_notify`) are all answered. Those behind one that was answered later, by a
  worker, an async handler or `sendFile`, were dropped. (#462)
- `keepAliveTimeout` no longer cuts a response short that is still being written. It
  ran from the moment `res.send` returned, so a client that took longer than that to
  read a large response, 60 seconds by default, lost the rest of it. It now starts once
  the response has left; until then `writeTimeout` watches the client. (#454)
- HTTP/1.1: a HEAD request that the event loop itself answers with an error gets no
  body after the head: the 500 for a handler that raised, a 413 or another parser
  error, the 503 of `responseTimeout`. A client that reused the connection, or a proxy,
  could take those bytes for the next response. (#463)
- No timeout ends anything early. The loop counts whole seconds, and `responseTimeout`,
  `headerTimeout`, `bodyTimeout`, `keepAliveTimeout`, `writeTimeout`, `wsPingInterval`,
  `wsPongTimeout` and `shutdownGrace` could be up to a second or so short: with
  `responseTimeout = 1` a handler that answered after 300 ms could get a 503. They are
  now up to about two seconds late instead. (#458)
- When the server is done with a callback of a request or a WebSocket and frees it, a
  Defect raised by the destructor of something it captured is reported to `onError`. It
  could end the event loop: when the client of an `onDisconnect` left, or after an
  `onDrain` with nothing left to send.
- A WebSocket's `onMessage`, `onClose` and `onDrain` may set another callback in their
  own place. That freed the one that was running.
- HTTP/2: an `onDrain` or `drained()` started by another callback while its connection
  closes completes also when that one is an `onDrain`, or ends the response.
- HTTP/3: a WebSocket request that is reset before it is accepted, for sending too
  much, gets its `onDrain` call, and a WebSocket whose client sends invalid trailers
  its `onClose`.
- HTTP/3: what an `onDisconnect` callback sends to another request leaves at once. It
  could wait for up to a second.
- HTTP/2: an object captured by an `onDisconnect`, `onBody` or `onDrain` callback may
  answer another request in its destructor. The server could crash when that callback
  was dropped: by a HEAD answered with `sendHead` or an accepted WebSocket, for example.
- Callbacks that lead to each other no longer overflow the stack: an `onBody`,
  `onDrain` or WebSocket `onClose` that ends the next waiting request or writes to the
  next client, each in turn, on any protocol. An empty HTTP/2 answer did so after some
  180 streams in a debug build and 2000 in a release build. Past a fixed depth they
  are made one after another.
- HTTP/2, when a client disconnects: a WebSocket `onClose` that answers another
  request of the connection no longer stops the event loop, an `onDrain` or
  `drained()` started from an `onClose` completes, an `onBody` registered from one
  gets its last call, and an `onBody` callback that raises a Defect no longer costs
  the other uploads theirs.
- A server with HTTP/3 started on port 0 no longer fails at random with "Address
  already in use". It takes a free TCP port and the UDP port of the same number, and
  picks another one now when the UDP port is taken. On macOS the server could also
  share that port with another program, which then got the HTTP/3 datagrams, and
  the TCP port with one that uses it on `::1`.
- HTTP/2: cancelling one large download no longer closes the whole connection. Some
  clients, Python's `h2` for one, answer each DATA frame still in flight on the
  cancelled stream with another RST_STREAM. Every one counted towards
  `maxResetStreams`, so the server ended the connection and with it all its other
  requests. Only the reset of an open stream counts now. The peer may repeat one per
  DATA frame it was sent; any more count towards `maxControlFrames`.
- Stress harness: the Python client no longer slows down over a long h2 soak. The
  `h2` library keeps a record of the last 65536 closed streams per connection, and
  the request workers hold their connections for the whole run, so 30 minutes of
  `stressMixed` cost the client 215 MiB and 22% of its request rate. The record is
  now capped at 1024 streams, and both stay flat.
- Stress harness: the chaos client's HTTP/2 aborts cancel the stream with RST_STREAM
  and go on using the connection, and a cell fails if the connection does not
  survive. `httpcore` sends no RST_STREAM when a response is closed early, so no
  HTTP/2 soak had covered a cancelled stream.
- On macOS, a server started on port 0 no longer gets a port that another program
  already uses on `127.0.0.1`, which then received the IPv4 loopback connections
  meant for the server. (#432)
- A coroutine that is ready again each time it yields no longer waits 1 ms after every
  eighth turn, on asyncdispatch and chronos. That limited, for example, a proxied
  download from one HTTP/2 origin to about 50 MB/s. (#432)
- `req.acceptWebSocket` sees every subprotocol a client offers when it sends more than
  one `Sec-WebSocket-Protocol` field, on all protocols, and likewise extensions. All
  but the first field were ignored. (#432)
- An HTTP/1.1 client over TLS that ends its sending side with a `close_notify`
  gets its answer, as one that half-closes a plaintext connection does. The
  requests that arrived together with it were dropped unread, along with the last
  bytes of a streamed upload, and an answer still owed or being sent was cut off.
  For `req.onDisconnect` such a client counts as gone, on both. An event stream
  therefore stays open after it until the application ends it or a write fails, so
  one without heartbeats should end it from `onDisconnect`. A request pipelined
  behind one that is answered later is still dropped, on both. (#432)
- `res.abort` ends a `res.sendFile` whose head has not left yet, on every protocol.
  Until then it had no effect, and the client got the whole file. (#431)
- `res.abort` and `s.abort` over HTTP/1.1 drop what a slow client has not taken, as
  over HTTP/2 and HTTP/3. The connection stayed open until the client had read it all,
  which took as long as the client liked. (#431)
- Over HTTP/1.1, a pipelined request whose handler raises a `Defect` closes its
  connection also when it was started by the response to the request before it. The
  connection stayed open, and the client's next bytes ran the handler again. (#430)
- HTTP/3: an upload reset for a malformed trailer section no longer counts against
  what its connection may hold in unfinished request bodies. Uploads that followed on
  the connection could be refused. (#439)
- `req.remoteAddress` is always the connection's own IPv4 address. With several loops
  on macOS or on Linux with musl it could be that of a connection another loop accepted
  at the same time, and with it the key of `rateLimit` and the address in access logs.
- HTTP/3: a malformed request is reset with `H3_MESSAGE_ERROR` (it was
  `H3_FRAME_UNEXPECTED`), and one refused for the connection's limit on buffered bodies
  with `H3_REQUEST_REJECTED`, which a client may retry.
- The last messages and the close frame of a WebSocket arrive when the client closes
  the connection right behind them: under TLS what came with the end was dropped, and
  the close was reported as 1006. The last frames of an HTTP/2 connection likewise.
  `ws.receive` reports the code and reason of a close that came in while the handler
  was busy, where it reported 0. (#432)
- `acceptWebSocket` after an `await` answers the handshake at once. On HTTP/1.1 the
  101 stayed in the write buffer until the first keepalive ping, 30 s by default.
  (#432)
- `req.remoteAddress` of an IPv4 client on HTTP/3 is its IPv4 address, as on
  HTTP/1.1 and HTTP/2, and not `::ffff:192.0.2.1`: a rate limiter keyed by it gave
  the same client a second allowance. (#432)
- A WebSocket close without a status code is reported to `onClose` and
  `ws.receive` as 1005 (RFC 6455 7.1.5) and answered with a close without one; it
  was reported and answered as 1000. `ws.close(1005)` sends such a close, where it
  used to put the reserved code on the wire. The registered codes 1012 to 1014 are
  accepted from clients. (#432)
- `sendHead` with a 204 or 304 sends the head alone and ends the response, on
  HTTP/1.1, 2 and 3. It used to announce a chunked body on HTTP/1.1, which RFC 9112
  forbids for a 204 and which desynchronised a client that trusts the status. (#432)
- A `Date` or `Server` header the application sets replaces the automatic one, so a
  proxy can pass on the origin's. The response used to carry both. (#432)
- `res.sendFile` ignores a `Range` header on methods other than GET and HEAD (RFC
  9110 14.2), as `req.serveContent` does. (#429)
- A static file or directory in the served root whose name starts with `..`, such
  as `..data`, is served instead of answered 404. (#429)
- `staticHandler("")` keeps to the current directory, as `staticHandler(".")` does:
  it used to follow symlinks that lead out of it. (#429)
- `res.sendFile`, `staticHandler` and `req.serveContent` no longer send the
  configured `Cache-Control` with a 412 or 416, which allowed a cache to keep the
  error and answer later requests for the file with it. (#428)
- A `res.onDrain` callback that raises cuts its response on every protocol.
  Unless the bytes it waited for had just left over HTTP/1.1, the client was left
  waiting for the rest until a timeout. (#430)
- On Linux, a graceful shutdown of a server with several loops no longer holds up
  HTTP/3 responses in flight. The first loop to finish closed its UDP socket, which
  moved the clients of the others to a loop that did not know them; they waited for
  the end of `shutdownGrace` and were cut. (#437)
- A ref moved to a worker with `req.blocking(isolate(...))`, or returned or raised
  by an awaited `req.blocking`, no longer corrupts memory. With `--mm:orc` a value
  whose type can form cycles crashed the server after some hundreds of requests.
  Such calls now run the cycle collector on the thread that gives the value away;
  calls that pass plain values do not. (#431)
- `req.blocking` rejects a generic object with a `ref` or a closure in one of its
  fields (`DoublyLinkedList[int]`) at compile time, like any other object. So it does
  a `proc` type without a calling convention, which is a closure, a `ref` that is the
  only field of its `case` branch, and one in a type that has its name in common with
  a plain one. Such a value was shared with the worker unnoticed; wrap it in
  `isolate(...)`. (#431)
- `headerTimeout` covers a request head that does not arrive whole over HTTP/3,
  where nothing did, and is a total over HTTP/2, where every byte received
  extended the wait. HTTP/3 resets the stream, or closes the connection if it
  carries nothing else. (#439)
- HTTP/3: an Extended CONNECT that the application does not accept is ended by
  `bodyTimeout`, as over HTTP/2. (#436)
- HTTP/3: `bodyTimeout` applies to uploads. A request whose client sends none of
  its body for that long, although it could, is ended: its stream is reset, the
  handler sees the end of the body with `req.bodyComplete` false, and the other
  requests on the connection go on. Until now such a handler waited for as long as
  the connection lasted. (#439)
- HTTP/3: what one connection's `blocking:` work can hold is bounded, as on HTTP/2:
  `maxConcurrentStreams` tasks and `max(h3ConnWindow, maxBodySize)` bytes of
  request bodies. At either the client gets no credit for more data or streams
  until a task is done. (#430)
- HTTP/2: `bodyTimeout` no longer closes a connection whose uploads have used up
  their flow-control window while their handlers do something else: the client may
  not send until they read, and then has the full timeout to go on. (#439)
- `req.clientCertSubject` returns the whole subject. It was cut off at 511 bytes
  without a sign. (#432)
- An HTTP/3 session is resumed only under the client verification policy it was
  made with (`verifyClient` and the set of trusted CA certificates); otherwise the
  client does a full handshake and presents its certificate again. The ticket keys
  are shared by the whole process (#382), so before this a session stayed valid
  after the client CA changed, and on another server in the same process with a
  different policy. (#432)
- Two `reloadTls` calls within a second both reach HTTP/3. An event loop picks up a
  reload on its next tick and saw only the latest call, so a bare `reloadTls()`
  right after one that named new material left HTTP/3 on the old one. (#432)
- `rateLimit` policies no longer interfere with each other. A bucket now belongs
  to its key and its policy (`ratePerSec`, `burst`) together. Before, calls with
  different policies shared one bucket per key, and pruning judged every bucket by
  the current caller's policy, so a generous limit could give an exhausted strict
  one its full allowance back. Calling with a changed rate or burst now starts
  from a full bucket. (#432)
- `rateLimit` refills a key that is asked about more often than once a
  millisecond. Elapsed time was cut to whole milliseconds at every call, so a busy
  key earned back too few tokens, or none. (#432)
- `rateLimit` stores a key longer than 64 bytes as a digest, so the cap on the
  number of buckets also bounds the memory when keys come from a header. (#432)
- A `blocking:` body, sync or awaited, no longer holds up the other requests on its
  HTTP/2 connection: a health check sharing a connection with a slow upload is
  answered at once. A connection can have `maxConcurrentStreams` such bodies queued
  or running, holding `max(h2ConnWindow, maxBodySize)` of request bodies; at either
  limit it is not read until one is done. A client that sends more than 1 MiB
  meanwhile is made to wait, where it used to be disconnected. A graceful shutdown
  sends its GOAWAY notice to such a connection at once. (#430)
- An exception in a sync `req.stream(chunk, last)` block answers `500` when no
  response was started, instead of leaving the client without an answer. A streamed
  response in progress is still aborted. The block does not run again for that
  request; it used to run for every later chunk. (#440)
- `newVortex(asyncHandler, streamRoute = ...)` delivers the request body to
  `req.read()` and `req.stream(chunk)` on both async adapters. It used to read as
  empty, so an upload was acknowledged with a `200` and lost. The predicate decides
  per request: one it does not pick keeps the buffered `req.body`. The same goes
  for a handler wrapped with `toHandler`, and a `req.onBody` sink of the handler's
  own still gets the whole body. (#439)
- `req.read()` fails with a `ValueError` where nothing feeds it (a buffered route, a
  `req.doAsync:` block of a sync handler, a thread that is not the request's loop)
  instead of returning `""`, which reads as the end of the body. Reads past the end
  of a streamed body still return `""`. (#439)
- An exception that left an awaitable `req.blocking` body could corrupt the
  cycle collector's state and crash the server later: it was registered with the
  worker thread's collector and freed by the loop thread. (#430)
- `res.sendFile` works from a `blocking:` body, from another request's worker and
  from a thread of the application's own. In a `blocking:` body it answered 500,
  and in a `-d:danger` build or over HTTP/3 it changed state belonging to the
  event loop from the wrong thread. (#424)
- An async handler that completes while its `res.sendFile` is still going out over
  HTTP/1.1 no longer cuts the file short and closes the connection. (#424)
- `If-None-Match`, `If-Match` and `If-Range` match an entity tag that contains a
  comma. (#429)
- `res.sendFile` and `staticHandler` read the whole response from one open file.
  They used to open the path again for every chunk, so a file replaced during a
  download arrived as a mix of the old and the new one, under the old `ETag`. A
  streamed download now holds one descriptor until it ends, however it does. A
  FIFO or device is a 404 and no longer blocks a worker. (#429)
- An HTTP/1.1 chunked upload to a streaming route is no longer refused or cut
  when a single chunk, or what arrived in one read, is larger than `maxBodySize`,
  and one whose handler calls `req.onBody` late waits in the socket instead of
  being closed. A chunk size close to 2^63 is answered 413 like any other that is
  too large. (#429)
- A router pattern with segments after `*` used to drop them silently and match
  everything below the `*`. It, and any other pattern that cannot be matched as
  written (`/a/:`, `/a/{id}.json`, `/a/*.js`), now raises the new
  `RoutePatternError` at registration. Such segments with `*`, `{` or `}` used to
  be taken literally. (#429)
- Two routes that name the capture at the same position differently
  (`GET /u/:id`, `GET /u/:owner/repos`) each see their own name in `req.param`;
  the first one registered used to win for both. A path that is only the
  beginning of a longer route now falls through to a more general route that
  matches it (`/a/b` to `/a/*` beside `/a/b/c`) instead of answering 404. (#429)
- An HTTP/1.1 WebSocket client that sent many small messages at once, together more
  than `maxWsMessageSize`, could have its connection closed as if one message had
  been too large. (#431)
- `ws.bufferedAmount` was 0 on HTTP/2, and `onDrain` never came, when all of it was
  sent while the client's flow-control window was shut. (#431)
- An HTTP/1.1 request still being received when a graceful shutdown begins, an
  upload to a buffered route for one, is now read to its end and answered within
  `shutdownGrace`, with `Connection: close`. Its connection used to be closed at
  once. HTTP/2, HTTP/3 and streaming routes already finished theirs. (#430)
- A WebSocket no longer waits for the end of a download on the same connection.
  A response keeps its turn among those of the same urgency until it is complete
  (RFC 9218, unless it is incremental), and over HTTP/2 and HTTP/3 that held for
  WebSocket messages, pings and closes too, over HTTP/3 even for the answer to
  the handshake. They take turns now, and the order of ordinary responses is
  unchanged. A healthy client was closed with 1011 for a ping it had never been
  sent, or lost its close frame to a reset. Nor does `wsPongTimeout` run while a
  frame still waits behind other streams. (#437)
- `wsPongTimeout` over HTTP/2 and HTTP/3, and the bound on a client that takes no
  response bytes, could fire up to a second early. They are now never early, and
  up to about two seconds late. (#437)
- Over HTTP/2, frames sent on a WebSocket the server had closed kept a stalled
  upload beside another WebSocket alive past `bodyTimeout`. They no longer do, and
  empty ones are charged to `maxControlFrames`. (#436)
- Over HTTP/3, a `req.blocking:` begun after the client had closed the WebSocket
  failed with `RequestGoneError.answered` set, as if the application had closed
  it. It is false now, as on the other protocols. (#433)
- A client that never opened its flow-control window could hold a connection and
  the response parked on it for as long as it liked. Over HTTP/2 `bodyTimeout`
  ended such a stall only if the client was silent: a PING, a SETTINGS, a window
  update that freed nothing or a message on a WebSocket beside it started the
  timeout again. Over HTTP/3 nothing ended it at all. Now only progress counts:
  response bytes the client takes (acknowledges, over HTTP/3), or other requests
  moving on the same connection. A slow reader is not cut off, not even one that
  spends longer than the timeout on what the kernel had already buffered for it
  (Linux and macOS), nor for the time a `blocking:` body held the connection, nor
  for a response that waits behind busy WebSockets. The same bound covers
  WebSocket output. If the connection also carries a live WebSocket, or an answer
  the server has not finished, only the stalled responses are reset
  (`CANCEL`, `H3_REQUEST_CANCELLED`) and it stays open, so a page may pause a
  download and go on using its WebSocket. Otherwise it is closed.
- HTTP/1.1 uploads read with `req.onBody(cb, manualAck = true)` or `req.read()`
  could stall for good, with no timeout left running to end them: after a
  partial `req.ackBody` made while a `blocking:` body held the connection, and
  when another sink was registered with the first one's bytes unacknowledged
  (`req.read()`, then `req.onBody` to discard the rest). HTTP/2 and HTTP/3
  uploads stalled in the second case too. The new sink now takes over with the
  old one's debt forgiven, and an acknowledgement never returns more flow-control
  credit than is owed. (#434)
- A handler, body sink or WebSocket callback that raised while the result of an
  earlier `req.blocking` was being applied took every other worker result
  waiting with it: those clients got no answer, and shutdown waited for them
  until `shutdownHardTimeout`. Only the connection it ran for is closed now.
- When a graceful shutdown finds a `ws.blocking:` body running, every protocol now
  follows one rule: the body finishes and its reply is sent, no message buffered
  behind it is started, and the client gets a single 1001. Over HTTP/1.1 the
  buffered messages were started one after another, so a busy WebSocket used up
  `shutdownGrace` and was then cut without a close frame. A body that outlasts
  the grace period no longer costs an HTTP/1.1 client its 1001 either, nor does a
  `blocking:` request that shares the WebSocket's HTTP/2 or HTTP/3 connection.
  An HTTP/1.1 client still sending when the shutdown begins is no longer at risk
  of a TCP reset that discards the 1001: the connection half-closes and drains
  for up to 5 s. (#437)
- An HTTP/2 or HTTP/3 WebSocket the application closed stayed open, and `onClose`
  was not called, for as long as the client would not take the close frame (its
  flow-control window shut). It is now given `wsPongTimeout`, counted from the
  last byte the client took, and then reset; `onClose` reports 1006. Over HTTP/3,
  a client that stops reading the stream (STOP_SENDING) no longer holds up the
  close, or a graceful shutdown until its grace period ends. (#437)
- An `onClose` callback that raises can no longer disturb the teardown it runs in
  (over HTTP/2 the stream was ended twice; over HTTP/3 it was never ended, and
  held a graceful shutdown for its whole grace period), and one that accepts
  another WebSocket while the keepalive is reaping its own no longer kills the
  event loop thread. (#437)
- Over HTTP/2, frames a client had in flight when the server closed a WebSocket
  were answered with one RST_STREAM each and charged to `maxControlFrames`, which
  could end the connection, and its other requests, with
  GOAWAY(ENHANCE_YOUR_CALM). They are ignored now, up to the flow-control window
  the client held. (#437)
- HTTP/1.1: two ways a client could end an event-loop thread. A body sink that
  answers at the end of the body, on a connection whose client had reset it, let
  the loop go on using the closed connection; and with `maxBodySize` near
  `high(int)` the sum of the limits overflowed on a refused request. A handler
  whose own write finds the client gone no longer has its connection touched
  afterwards either, limits and timeouts now saturate on every protocol, and an
  error in the drain, a response's delivery or a timeout sweep stays contained.
- `req.onBody` over HTTP/1.1 on a request dispatched as buffered (a `streaming =
  true` route on a server built without `router.streamPredicate`) was never
  given the body, and then ended with `req.bodyComplete` true. It now gets the
  whole body at once, as over HTTP/2 and HTTP/3. A sink registered after an
  `await` gets what has already arrived at once, and a sink that cannot be given
  the whole body (a second one, or one on a request that is over) is ended with
  `req.bodyComplete` false. HTTP/2 and HTTP/3 also returned flow-control credit
  twice for a body delivered that way. (#434)
- `HEAD` on a streaming `router.get` route was dispatched as a buffered request.
  `router.streamPredicate` now falls back to the GET route as dispatch does. (#434)
- With `decompressRequest`, an upload to a streaming route that carried a
  `Content-Encoding` got a 400 when its head arrived before its body. Streaming
  routes are no longer decoded: their handlers read the encoded bytes.
- Sending from a thread of your own while the server shut down, or after
  `close()` had returned, read freed memory: `ws.send`, `ws.ping`, `ws.close`,
  `res.send` and the rest of the calls that are safe from any thread, and
  `req.clientIp`, `scheme`, `host` and `isSecure`, which read `trustedProxies`
  (also from a `blocking:` body whose event loop has died). The sends now do
  nothing once their event loop is gone, and the accessors go on answering. For
  that, vortex keeps under 1 KB per event loop, plus its `trustedProxies`, for
  every server started. That is not all a stopped server leaves behind: Nim's
  default allocator does not return the heap of a thread that ends, some MB for
  each start and close, as before. A process that starts servers over and over
  should be built with `-d:useMalloc`. (#435)
- Dropping the last reference to a started server without `close()`, or
  starting it a second time, freed memory its event loops were using. Such a
  server now goes on serving, and what it uses is never freed. `close()` is
  still what stops it and frees it. (#435)
- `close()` on a thread that then exits could corrupt memory: it dropped the
  handler's references there, and ORC's cycle collector keeps its bookkeeping
  per thread. It now touches no reference-counted object at all. Likewise after
  a failed start. (#435)
- A shutdown that gave up on a stuck `blocking:` body (`shutdownHardTimeout`)
  freed the settings and handlers its event loop was still using. They are kept
  now, as the rest of what a detached loop needs already was. (#435)
- HTTP/1.1: a client that half-closed after its request (`shutdown(SHUT_WR)`,
  as `nc -N` does) got a truncated `sendFile` or streamed response when that
  began after its FIN, and the server used a full core for as long as any
  response to it was streaming or stalled. The response is now complete, and
  waiting costs nothing; a reset is still noticed at once, also while the
  response is owed, where it was not before. The same busy loop is gone without
  a half-close: a client sending more than the server would read while a
  `blocking:` body held its request, or while an async handler was behind in
  reading its upload. (#434)
- `writeTimeout` never fired for a client that did not read its response but
  kept sending (a body, pipelined bytes, HTTP/2 frames), or that had
  half-closed: every attempt to write restarted it. Only bytes the client takes
  restart it now. They count also while they come out of the socket's send
  buffer (Linux and macOS), so a client that reads slowly and steadily is no
  longer cut off because the socket had no room for more. (#434)
- An awaitable `req.blocking(...)` called after the client had gone never
  completed: the handler stayed suspended for good, its `finally` never ran,
  and whatever it held leaked (typically an upload handler that hashes or
  cleans up on a worker after `req.read()` returned `""` for a disconnect). It
  now raises `RequestGoneError` without running the body, on both async
  adapters and over HTTP/1.1, HTTP/2 and HTTP/3. Left uncaught the error sends
  nothing and is not logged when the client left, in a detached task either. Any
  other failure to dispatch the body now fails the await too. (#433)
- An HTTP/1.1 async handler that closed its own WebSocket before returning had
  the connection's file descriptor closed twice. The second close could hit
  whatever had been given that number since: another connection, or the async
  dispatcher's own selector, after which no suspended handler on that loop
  thread was ever resumed. (#433)
- A graceful drain no longer fails the requests it is draining (#435). The
  worker pool stopped with the stop request, so a request in flight could not
  use it for the rest of `shutdownGrace`: an awaitable `req.blocking` raised
  `PoolSaturatedError` (a 500 if uncaught), a sync one answered 503, a
  `sendFile` download was cut short at its next chunk, and a `ws.blocking` body
  still in the queue never ran. The pool now takes work until every event loop has
  exited, then stops; `shutdownHardTimeout` still bounds the two together, and
  `maxBlockingQueue` still sheds. Also fixed in the drain: an HTTP/1.1 request
  with no worker on it at the stop (between two awaits, a download waiting for
  its next chunk, an upload still arriving) had its connection closed without
  the rest of its response; an HTTP/2 connection with a worker on it at the stop
  got no GOAWAY and was held for the whole grace, and one that finished later
  kept its final GOAWAY unsent until then; a loop could exit, freeing the state
  its workers use, under a body that had already responded or an HTTP/2 or
  HTTP/3 `ws.blocking` body (use-after-free). An endless HTTP/1.1 stream (SSE)
  now holds the drain until the grace ends, as it did on HTTP/2 and HTTP/3. An
  idle server stops in about 2 ms instead of 12.
- Graceful shutdown sent no close frame to WebSockets over HTTP/2 and HTTP/3:
  they got a GOAWAY, waited out `shutdownGrace` and were cut, so the client saw
  1006. Each now gets one 1001 (going away), as over HTTP/1.1, and the connection
  closes once those have left and its other requests are done. A handshake
  accepted during the drain gets one too; a running `ws.blocking:` body finishes
  first, or up to the grace period, on HTTP/1.1 as well. Over HTTP/3, a close
  the server starts now ends its stream, and `ws.onDrain` fires, on the client's
  acknowledgement rather than on its next frame, and a connection still open
  when the grace period ends gets a CONNECTION_CLOSE. (#437)
- An idle WebSocket over HTTP/2 was closed by `bodyTimeout` (30 s by default),
  with every other stream on its connection, before any keepalive ping was sent.
  An accepted Extended CONNECT never ends its request side, so it was counted as
  a body still arriving. `wsPingInterval` / `wsPongTimeout` govern it now, as on
  HTTP/1.1, and with pings disabled nothing times it out. A CONNECT nobody has
  accepted and a stalled upload are still cut off by `bodyTimeout`, and a
  WebSocket's own frames (its pongs, say) no longer keep re-arming that timeout
  for a stalled upload on the same connection; a response still being read under
  an open request, and an upload the server is holding back, are not stalled. The connection becomes idle, and
  subject to `keepAliveTimeout`, when a WebSocket the application closes or the
  keepalive reaps was its last stream, and the keepalive no longer reaps a peer
  whose pong could not be read because a `blocking:` body held the connection.
  Over HTTP/3, a `keepAliveTimeout` more than three times the client's own QUIC
  idle timeout let the connection expire between two keep-alive PINGs; their
  interval now follows whichever of the two windows is shorter, but never below
  1 s. (#436)
- HTTP/1.1: a response that completes before its request body has arrived now
  closes the connection. On a streaming route, an answer sent from a
  `req.blocking` body (or a streamed file) while the client was still uploading
  reset the connection for the next request in the middle of the body, so the
  rest of the body was parsed as new requests: a request smuggling risk behind a
  proxy that reuses connections. An early answer sent from an async handler did
  not desync, but sat unsent until the upload ended, and a handler still in
  `await req.read()` was left waiting. Now nothing after such a response is
  parsed or given to the handler: it is sent at once, with `Connection: close`
  when its head has not gone out yet, a pending read ends with
  `req.bodyComplete` false, and the rest of the upload is discarded, bounded in
  time and bytes, so the client reads the response rather than a reset. A
  request whose body arrived whole keeps the connection. HTTP/2 and HTTP/3 were
  not affected: they already ask the client to stop sending that stream.
  Also, `req.isWebSocketUpgrade` is false while a request body is still
  arriving, a malformed chunk no longer puts a second response head inside a
  streamed response, and a body read still pending in a detached task when the
  handler returns ends instead of never completing.
- Streaming uploads: a truncated body can be told from a complete one. A
  disconnect, a stream reset, a body timeout, a framing or length error and a
  forced close at shutdown all end the body the way a complete upload does
  (`onBody` gets `last = true`, `req.read()` returns `""`), so a handler stored
  or acknowledged the partial upload as whole; `req.bodyComplete` now says which
  it was, on HTTP/1.1, HTTP/2 and HTTP/3. The async `req.stream(chunk)` loop no
  longer sends its automatic `200` for a body that did not arrive. `last = true`
  is now delivered exactly once: on HTTP/1.1 and HTTP/2 a connection or stream
  torn down after a complete body used to deliver it a second time. An HTTP/1.1
  client that half-closed partway through its body while the response was already
  streaming left the handler waiting for the rest indefinitely, and a malformed
  HTTP/3 trailer section dropped the stream without ending the body at all; both
  now end it as truncated. (#434)
- `acceptDrops()` could trail the drop it reports: the connection-cap and TLS
  setup paths closed the accepted socket before counting it, so a client that
  had already seen the close could read a count one short (the sanitize job's
  `test_security_dos` caught it under ASan). Both now count first.

- WebSocket permessage-deflate (`-d:wsDeflate`) failed every compressed
  message with `deflate failed` on zlib 1.4 (Arch, since late 2026). zlib's
  stream state keeps a pointer back to its `z_stream` and checks it on every
  call; `Deflator`/`Inflator` held the `z_stream` inline and were moved after
  init (returned by value into the connection), so each call answered
  `Z_STREAM_ERROR`. The `z_stream` now lives on the heap
  (`src/vortex/websocket/deflate.nim`). The gzip codec already kept its stream
  in a ref object.
- The chronos adapter leaked one descriptor per loop thread on every server
  shutdown under chronos 4.6, whose dispatcher owns a wake-up eventfd (a
  socketpair on BSD/macOS) beside its selector; vortex closed only the
  selector. Teardown now calls chronos's `closeThreadDispatcher` where it
  exists, and keeps the previous release path on older chronos. Found by the
  memcheck `shutdown` scenario (valgrind, helgrind and tsan on chronos).

- A program that imports vortex now builds and runs on macOS and Linux with
  nothing in its own config or environment. The compile and link flags for
  OpenSSL, ngtcp2 and nghttp3 come from pkg-config
  (`src/vortex/transport/ossl_link.nim`, imported by every module that reaches
  OpenSSL), with Homebrew's keg-only `openssl@3` and MacPorts' `openssl3` added
  to its search path. The OpenSSL used is the one ngtcp2's crypto library was
  built with (on macOS read from the dylib with `otool -L` and put first on
  pkg-config's path), so vortex and ngtcp2 share one libssl even on a Mac with
  several: current Homebrew `libngtcp2` links `openssl@4`. Before, every TLS build on a stock Mac failed in the C++
  step (`'ngtcp2/ngtcp2.h' file not found`) unless the user exported
  `CPATH=/opt/homebrew/include LIBRARY_PATH=/opt/homebrew/lib`, and only
  Homebrew's two prefixes were known to the run-time loader. Without pkg-config
  the build falls back to bare `-l` flags plus, on macOS, the Homebrew formula
  and MacPorts directories that exist, so `brew install libngtcp2 libnghttp3`
  is all a Mac needs; `-d:vortexNoPkgConfig` forces that fallback (for cross
  builds). Library directories outside the system's own
  (an ngtcp2 built into `/opt/h3`, an OpenSSL 3.5 in `/opt/ossl`) are recorded
  as rpaths, so the program runs without `LD_LIBRARY_PATH`; on macOS the OpenSSL
  3 kegs are recorded too, so Nim's std/openssl in the same program (`-d:ssl`)
  prefers Homebrew's OpenSSL 3 over Apple's LibreSSL.
  `-d:vortexNoOpenSSLRpath` leaves the rpaths out. On macOS the C++ shim no
  longer passes `-lstdc++` (clang++ links libc++ itself).

- Async adapters: a detached task that fails no longer ends its loop thread.
  A task a handler started with `asyncCheck` (asyncdispatch) or `asyncSpawn`
  (chronos) and never awaited has its error raised by the dispatcher's own
  callback when it fails: asyncCheck re-raises the error, asyncSpawn raises a
  `FutureDefect`. That raise surfaced inside the adapter pump's poll, and
  nothing between the pump and the loop thread's entry caught it, so the loop
  thread exited (`vortex: event-loop thread exited on error: ...`), its
  listener closed, and the next connection to that loop was refused: a
  one-thread server was dead after one failing detached task. The pump (and
  the adapter's shutdown drain) now catch each poll's raise, log it once per
  loop thread at most every 5 s with a running count (`vortex: async adapter:
  a detached task failed (the loop carries on): ...`), and carry on, the way a
  failing handler costs only its own connection. A Defect is caught too,
  except under `--panics:on`, where it aborts the process as anywhere else; on
  chronos every detached failure arrives as a `FutureDefect`, so under
  `--panics:on` none of this applies there and a failing detached task still
  aborts the process. The runtimes still leak the failed task itself on that
  path (about 4 KB per failure on asyncdispatch, whose callback loop in Nim
  2.2.10 skips the raising callback's destructor, and about 200 bytes on
  chronos), so a detached task should still catch its own errors. chronos's
  async transform also lets a Defect out of any async body that raises it
  after an `await` (it re-raises Defects instead of failing the future, even
  under `-d:chronosHandleException` or `{.async: (handleException: true).}`),
  and the future never completes. The pump now tells that apart from a
  detached task's `FutureDefect` and logs it as what it is (`vortex: async
  adapter: an async body raised a Defect past an await ...`). In a `doAsync:`
  body, which is the adapter's own closure, the Defect now fails the body's
  future, so the request is answered 500 (a WebSocket closed with 1011) as on
  asyncdispatch; before, it got no response until its timeout. A
  router-registered `{.async.}` handler is the application's own proc, which
  the adapter cannot wrap: on chronos its request still gets no response until
  the timeout, and a graceful shutdown waits out the 3 s async drain for it,
  so catch the Defects you can expect in the handler or move that code into a
  `doAsync:` block. The event loop also releases its adapter state when it
  does leave on an exception: that exit skipped the adapter fd unregister, the
  selector close and the adapter's teardown, so the dispatcher and reader
  tables #422 frees on a clean exit leaked there. That exit now also closes the
  loop's live connections, whose clients hung on sockets nothing served, and no
  longer closes a listener a shutdown drain had already closed (a descriptor
  number another thread may have been handed since). (#423)
- Async adapters: a loop thread's exit now frees the adapter's dispatcher and
  thread-local tables instead of leaking them. On chronos every loop thread
  that ever used the adapter leaked its whole dispatcher (about 15 KB with its
  timer heap, callback queue and selector tables) when it exited, so every
  server stop or restart leaked one per loop thread. The teardown closed the
  dispatcher's selector fd and called `setThreadDispatcher(nil)`, but chronos
  asserts there that the dispatcher it replaces has an empty callback queue,
  and outside `-d:chronosStrictReentrancy` an idle dispatcher always keeps the
  sentinel entry `poll()` re-queues: the assertion fired, the teardown
  swallowed it, and the dispatcher stayed in chronos's threadvar, which nothing
  frees when the thread exits. The teardown now empties the queue first, and
  releases the dispatcher that each loop creates as it starts (see
  #547) even if no handler ever suspended.
  Both adapters also leaked the storage of their thread-local reader tables
  (2.5 KB each once a loop thread had streamed a request body or read a
  WebSocket through the adapter); the teardown now frees them. A worker
  thread of the `blocking:` pool also leaked its ORC cycle-root buffer (20 KB)
  when it exited with a released cycle still queued there; it now collects
  before it exits, as a loop thread already did. Measured with
  `leaks --atExit` over the adapter suite: chronos went from 5 leaked
  dispatcher roots to none, asyncdispatch from two 2.5 KB table roots to
  none; what the suite still leaks is its own `SSL_CTX`, a few objects its
  failing handlers raise, and the detached tasks its #423 cases let fail (about
  4 KB each on asyncdispatch, see #423). `nimble leakcheck`
  (`tests/leakcheck.sh`) runs that check, and CI's sanitize job runs it under
  LeakSanitizer on Linux: it fails on any leaked block allocated by a
  dispatcher or an adapter table, and on a suite that did not run to its end
  (judged by the suite's final success line under `leaks` on macOS, which
  reports on any exit, and by the suite's exit status under LeakSanitizer).
  (#422)
- A Future completed by a write-buffer drain that the loop's held flushes
  fire no longer waits up to a second to resume. Since #412 the loop holds the
  flushes the async pump makes and sends them once the pump returns, but the
  pump computed the loop's next wait before that. When one of those flushes
  emptied a backed-up connection it fired the drain callback there: a sync
  `ws.onDrain` the app turns into a Future, an HTTP/1 `res.onDrain`, an HTTP/2
  producer's drain resume. The adapter only queues the continuation of a
  Future completed that way, and with the pump having reported nothing pending
  the selector slept its full 1 s idle wait before running it, on both
  adapters. Before #412 the completion happened inside the pump, whose bounded
  poll ran the continuation in the same pass. The release now reports whether
  a flush ran such a callback (every drain and teardown callback site bumps a
  per-loop counter the release compares), and the loop then polls again at
  once instead of sleeping. A plain response flushed into a socket with room,
  or a flush that only meets a full socket again under a client that is not
  reading, keeps the normal wait, and `res.drained()` was never affected (its
  drain kick already forces a zero wait). The outbox batch's release needs no
  such flag: it runs ahead of the same iteration's pump. Measured with a
  WebSocket producer parked on such a Future under a slow reader: 1000 ms from
  the drain to the next frame before, under 1 ms after. The same wait followed
  a connection the loop's timeout sweeps closed (they also run after the pump):
  a handler in `ws.messages` on a WebSocket closed for an unanswered keepalive
  ping resumed 1000 ms after the close on both adapters, and now at once. The
  HTTP/3 backend's drain, body and teardown callbacks are counted too, for the
  extra HTTP/3 pass the loop makes after the pump. (#421)
- Reading a kept `Request` or `Response` from a thread that holds no snapshot
  of its request (a worker task it does not belong to, or a thread the
  application owns) no longer reaches the loop's connection table through
  `req.clientCertSubject`, `req.isSecure`, `req.scheme`, `req.url`,
  `req.query`, `req.json`, `req.params`, `req.param` or `res.responded`.
  #413 made the `header`, `path`, `body` and other carrier accessors fail
  closed there, but these still took the live path: with assertions on (the
  default, `-d:release` included) they tripped its loop-thread assertion
  (#343), so a worker task answered `500` and an app-owned thread ended the
  process, and with assertions off (`-d:danger` or `--assertions:off`, where
  the assertion is compiled out) they read loop-owned tables unsynchronised.
  Each now returns its documented default there, the same rule `req.isAlive`
  states: "" for the string readers, false for `isSecure`, an empty `url`,
  `query` and `params`, `{}` for `json`, and true for `responded`, like
  `res.ended`. A `blocking:` body asking `res.responded` of its own `res`
  reads whether it has answered yet, so `if not res.responded: res.send(...)`
  still sends there. The calls that write loop-owned state do nothing on any
  thread but the loop's, a `blocking:` body included: `req.setParams`,
  `req.onBody`, `req.acceptWebSocket` and `req.decodeRequestBody` are no-ops,
  and `res.headers` and `res.trailers` hand back a thread-local scratch table
  whose writes are discarded (before, they asserted with assertions on, and
  with assertions off they wrote into the loop's pending-header table from the
  foreign thread). A `blocking:` body writing its own `res.headers` or
  `res.trailers` is always a bug (pass headers to `send` there), so that case
  still asserts with assertions on (the default, `-d:release` included), which
  fails the body (a `500` in the `blocking:` form, a `BlockingDefectError` at
  the await in the awaitable one); with assertions off (`-d:danger` or
  `--assertions:off`) the write is discarded silently. A `blocking:` body
  over an HTTP/2 or HTTP/3 Extended CONNECT also reads `:protocol` from its
  request snapshot now, so `req.isWebSocketUpgrade` and `isWebSocketIntent`
  answer there instead of reading the loop-owned stream (which asserted on
  HTTP/2 and raced the loop on HTTP/3). (#420)
- Async adapters: a task waiting only on the adapter's own I/O now resumes as
  soon as that I/O is ready, instead of when the loop next wakes for some other
  reason. A detached task (`asyncSpawn`/`asyncCheck` from a handler that has
  already completed) that waits on nothing but its own socket (a chronos
  `StreamTransport`, an asyncdispatch `AsyncSocket`; no timer, no callback)
  owned nothing the adapter's pump could see, and the dispatcher's fds are
  invisible to the loop's selector, so on chronos it ran only when a request
  arrived or the loop's 1 s idle wait expired. A handler's own awaits on such
  I/O were covered only by a 5 ms wake cap on both adapters, which kept the
  loop thread spinning for as long as the wait lasted. The loop now registers
  the adapter dispatcher's selector fd (its kqueue or epoll fd, which reads
  ready while it holds pending events; nested kqueue checked on macOS) with its
  own selector once the dispatcher exists, and that fd's readiness has the pump
  poll the dispatcher in the same pass, so the dispatcher's I/O wakes the loop
  like any connection. Both pumps drop their I/O wake caps: the wait is capped
  only at the dispatcher's next timer, so a loop thread with an idle async
  connection open sleeps its full wait. The fd is unregistered before the
  adapter's teardown closes the dispatcher. Measured from the peer's write to
  the response, on a one-thread server idle in its selector wait: under 1 ms on
  both adapters, against 0.8 s on chronos before. On asyncdispatch the old 5 ms
  cap answered within 7 ms but kept the loop thread polling through the whole
  wait: 0.013 s of loop thread CPU over 2 s with a task parked on its socket
  before, 0.0007 s after. If the fd cannot be registered the loop polls the
  dispatcher on every pass and caps its wait at 5 ms. On chronos's poll engine,
  which has no pollable selector fd, the pump polls on every pass while chronos
  watches any fd, under the same 5 ms cap, so a detached task waiting only on
  I/O is driven there too. (#419)
- `close()` (and `serve()` after SIGINT/SIGTERM) on an idle server no longer
  waits out the event loops' idle wait. A stop request only set the server's
  stop flag, and a loop thread asleep in its selector wait read it when it next
  woke on its own, up to its 1 s idle timeout, so stopping an idle server took
  up to a second, set by whichever loop was furthest from its wakeup. Measured
  with a detached heartbeat timer, `close()` took 0.7 s on the chronos adapter
  (whose pump caps the wait at the app's 10 s timer, so the loop slept its full
  second); asyncdispatch's 5 ms pump cap hid it (0.01 s), and an idle server
  with no async adapter took 0.8 s with eight loop threads. That time was this
  wait, not drain work. `requestShutdown(server)` now stores the flag and then
  wakes each of the server's loops through its worker outbox's wakeup
  descriptor, and the no-argument `requestShutdown()` the signal handler calls
  does the same for every live server: the process-wide registry records each
  loop's wakeup descriptor beside the flag. That descriptor is now vortex's own
  (an `eventfd` on Linux, a non-blocking pipe elsewhere) instead of a
  std/selectors `SelectEvent`, whose `trigger` raises on a full pipe and whose
  descriptors are private: a worker's push and a stop request both wake the
  loop with one bare `write()`, so the signal path stays async-signal-safe (no
  lock, no allocation, no exception, errno preserved), and the loop empties the
  descriptor itself. Both forms read a server's registry entry only under a
  reader count that teardown waits out before it frees the entry and closes
  the outboxes' descriptors, and `requestShutdown(server)` finds its entry by
  slot and registration tag, so a request racing the owner's `waitFor` from
  another thread, or made after the server is gone, never reads freed memory
  or writes to a closed or reused descriptor. `close()` on an idle server now
  takes about 10 ms on both adapters. A start that fails after the server's
  entry is registered (a bad certificate or key, a taken port, descriptor
  exhaustion) now releases that entry along with the worker pool and its
  threads: the registration used to happen ahead of the worker pool and the TLS
  setup, outside the unwind that frees it, so every start that failed on a bad
  certificate kept one of the registry's 256 entries, and once they were gone a
  later server was out of reach of the signal path. (#418)
- asyncdispatch adapter: a live timer that no request waits on no longer wakes
  its loop thread every 5 ms. The adapter's pump capped the loop's selector
  wait at 5 ms whenever the dispatcher's `hasPendingOperations()` was true, and
  that predicate counts every timer the dispatcher holds: a detached heartbeat
  (an `asyncCheck`ed loop around `sleepAsync(10_000)`), or the timer of a
  `withTimeout` whose operation finished early, which stays in the heap until
  it expires. Any such timer kept the loop thread spinning through a poll pass
  every 5 ms for as long as it lived, on every loop thread that held one. The
  pump now runs the dispatcher's ready callbacks and expired timers and caps
  the wait at its next timer, the way the chronos pump's idle exit already did,
  so a 30 s timer costs a wakeup when it is due and an idle server otherwise
  sleeps its full 1 s wait. While the dispatcher has an fd registered the pump
  still polls it on every pass under the 5 ms cap, since the dispatcher's
  selector is invisible to the loop's own (dropped again by #419). Measured
  with a 10 s heartbeat and a finished `withTimeout(30 s)` live on a
  one-thread server: 0.036 s of loop thread CPU over 2 s of idle before,
  0.0008 s after (0.0007 s on chronos).
  (#417)
- An awaitable `req.blocking(...)` whose body raises a `Defect` (a failed
  `doAssert`, an `IndexDefect`; catchable under the default `--panics:off`) now
  fails the awaited call, so the handler answers `500`, instead of leaving the
  request hanging. The worker side of the awaitable form caught only
  `CatchableError`; a Defect escaped it past the completion it posts back to
  the loop, so the awaiting future never completed and the client got no
  response at all, the task's connection pin was never released (on HTTP/1.1
  that connection served nothing more), and a graceful shutdown waited for the
  outstanding result until its deadlines ran out (about 18 s in the test). The
  worker thread itself survived, but kept a stale record of the finished task.
  The completion now always runs, and a Defect reaches the handler as a
  `BlockingDefectError` (a new exported `CatchableError` type) carrying the
  Defect's name, message and, after a `Stack trace:` line, its trace (a full
  trace on a debug build, the raise site only with stack traces off), which
  the handler can catch or leave to the usual `500`. The synchronous `blocking:`
  form already answered `500` for a Defect; it now also clears its task record
  if that fallback answer itself raises. (#416)
- Compression: a buffered `res.send` from a worker thread no longer answers
  `500` when its body is eligible for compression. On a compression build with
  `compress = true`, a `blocking:` body sending at least 1400 bytes of a
  compressible type, or `staticHandler` / `sendFile` serving a file at or below
  the stream threshold (a `.txt`, say), failed with or without an
  `Accept-Encoding` header: negotiation read that header through a Request
  built from the Response with no request snapshot, so the lookup fell through
  to the loop-owned connection table and tripped its loop-thread assertion
  (#343), which the worker turned into a 500. Under `-d:danger` (the bench and
  `PROFILE=bench` stress builds) the assertion is compiled out and the worker
  read that table unsynchronised instead. A worker task's own `res` now
  negotiates through the task's request snapshot, so it is compressed exactly
  as a loop-thread send is. Any other off-loop handle (a kept `Response` a
  worker body answers, or a send from a thread the application owns) has no
  snapshot to read (on an app-owned thread the same assertion went uncaught
  and ended the process), and the request accessors now fail closed off the
  loop thread without one: they return their empty value instead of reaching
  the connection table, so such a send goes out as identity. (#413)

- A buffered `res.send` from a task the handler detached (an `asyncCheck`ed
  or `asyncSpawn`ed producer, a timer) that runs after the handler's own
  future has completed now answers the request at once, on every protocol. On
  HTTP/1.1 the response only filled the connection's write buffer: the
  adapter's completion kick had already run and found nothing to resume, so
  the response left when the client's next request arrived, and that request
  was never answered (a request pipelined behind it, already buffered, waited
  for good). On HTTP/2 the frames sat in the write buffer the same way until
  some other socket event, and on HTTP/3 the response waited in the QUIC send
  buffer for the loop's next wakeup, up to its 1 s idle wait. A loop-thread
  `send` that answers a deferred HTTP/1.1 request now flushes and resumes the
  connection itself, as `finish` does for a streamed body: it closes on
  `Connection: close`, otherwise it serves the next request. A send made
  before the handler's future completes is answered at send time the same
  way, so a handler that keeps running after it (logging, cleanup awaits) no
  longer holds a pipelined request back; its later calls on the answered
  request are no-ops and its reads of `req` come back empty, like those of any
  kept handle (#407) and as on HTTP/2 and HTTP/3 once the stream has closed,
  so read what you need before answering. An HTTP/2 send flushes
  (inside a read batch the batch's single flush still carries it) and an
  HTTP/3 send has the loop drive QUIC egress before it sleeps. On the chronos
  adapter such a task did not run at all once the handler finished: the pump
  polled chronos only while a watched future was outstanding, so the
  detached task's timer never fired until another request suspended. The
  pump now also runs work chronos holds on its own (an expired timer, a
  queued callback) and caps the loop's wait at chronos's next timer, so an
  idle server with no timers still sleeps its full wait; this holds under
  `-d:chronosStrictReentrancy` (and `-d:chronosPreviewV5`) too, where chronos
  keeps no idle sentinel in its callback queue. A handler that detaches such a
  task and returns without ever suspending is answered too: on a loop thread
  where no earlier handler had suspended, nothing had installed the adapter's
  pump, so the task never ran and the request was never answered (both
  adapters). On HTTP/3 the same wait hit any streamed response produced after
  an `await`, detached or not: `sendHead`, `write`, `finish` and `abort` from
  the async pump left their bytes in the QUIC send buffer for the loop's 1 s
  idle wait, so the last write and the end of the body arrived about a second
  late; they now have the loop drive egress before it sleeps. A detached
  `sendFile` refused by a saturated worker pool (`maxBlockingQueue`) answered
  its 503 the same broken way as the buffered send and now answers it at once.
  Loop-thread flushes made while the async pump runs are held to the pump's
  end, so N responses resumed in one pass (fifty handlers woken by one timer,
  answering on one HTTP/2 connection) still cost one `send()` rather than one
  each. `res.drained()` puts a held write on the socket before it decides to
  wait, so a `res.write` then `await res.drained()` loop keeps the throughput
  it had (parked on the drain instead, it paid a loop iteration per chunk). A
  `res.onDrain` callback that raises when the held flush runs closes its own
  connection, as a handler error does, instead of ending the loop thread. A
  graceful shutdown no longer waits out its 3 s async drain deadline
  for a timer the application owns (a detached heartbeat loop): it waits for
  the handlers and `doAsync` bodies the adapter watches, not for every timer in
  the dispatcher, on both adapters (asyncdispatch had always waited the full
  deadline in that case). (#412)
- HTTP/1.1: a `HEAD` request routed to a streamed handler that calls
  `res.sendHead(code, contentType)` without a `contentLength` now gets its
  head. `sendHead` marked the request answered before falling back to a
  headers-only buffered answer for HEAD, and that answer is a no-op on an
  already-answered request, so nothing reached the wire and the client waited
  out its own timeout. Such a HEAD now gets the head a GET to the same route
  gets, with no body: `Transfer-Encoding: chunked` (close-delimited with
  `Connection: close` on HTTP/1.0), `Content-Encoding` and `Vary` when
  compression is negotiated, and no `Content-Length` (RFC 9110 section 8.6
  forbids one that differs from the GET's, and `Content-Length: 0` made size
  probes read the resource as empty). It is flushed at once, also when an
  async handler calls `sendHead` after an `await` and keeps running (it used
  to wait for the handler's future, forever for an SSE-style loop), and the
  connection then moves on to the next request; the handler's following
  `res.write` is a no-op and `res.finish` is harmless. On compression builds a
  HEAD with a declared length (static files) and a matching
  `Accept-Encoding` takes the same path, since negotiation drops the length,
  so it was affected too. HTTP/2 and HTTP/3 were already correct. Separately,
  on every protocol a streamed head no longer carries two `Content-Type`
  fields when the handler set `res.headers["Content-Type"]` before
  `sendHead`: the pending one wins, as for a buffered `res.send`, and
  compression is negotiated on it. (#410)
- A thread the application owns can now answer several kept `Response`
  handles in turn. The off-loop branch of `send` drops a duplicate response
  with a first-send latch, and that latch was a thread-wide `{.threadvar.}`
  bool that only the worker trampolines reset at task start. On an app-owned
  thread nothing ever reset it, so the thread's first `res.send` pushed its
  response and set the latch, and every later `send` from that thread, for any
  other request, returned without pushing anything: those requests hung until
  the response timeout, even though the `Response` doc invites copying handles
  to any thread (the #407 off-loop test passed only because it spawned a fresh
  thread per send). The latch now covers only a worker task's own handle: a
  `blocking:` body's `res` is answered at most once from its task (a repeat
  `send`, or the 500 for a body that raises after answering, is dropped), since
  its first answer releases the task's pin. Sends on any other handle, a kept
  `Response` a body answers or anything sent from an app-owned thread, always
  push; they release no pin, and the loop drops a second response for a
  request already answered. So a body that answers its own request and then a
  kept handle is not mistaken for one that answered nothing (that would push a
  second, pin-releasing 500 and lose the rest of the outbox batch). A
  `blocking:` body's own `res` must not be kept past the body. The exported
  `workerResponded` threadvar is gone (nothing outside `request.nim` used it)
  (#409).
- HTTP/1.1: a `Request` / `Response` kept past its own request no longer
  reaches the next request on the same keep-alive connection. A handle was
  fd + generation + stream, and the generation changes only when the
  connection slot is recycled, not between keep-alive requests, so a handle
  from request N resolved to request N+1's state once N+1 was in flight: a
  stale `res.write` spliced bytes into N+1's body, `res.finish` / `res.abort`
  ended or cut it, `res.onDrain` replaced N+1's drain callback (and, with the
  #403 arming, had its own closure fired promptly to write into N+1),
  `res.headers` / `res.trailers` / `res.send` answered N+1 with the stale
  values, `req.header` / `req.path` read N+1's request, an async body that
  outlived its request kicked N+1 as "left mid-stream" and closed the
  connection under it, and a late send from a thread of the app's own landed
  as N+1's response (or wrote an unsolicited response onto an idle
  connection). HTTP/1.1 handles now carry a per-request serial, bumped each
  time the connection resets for a new request (keep-alive reuse and slot
  recycling alike) and checked on every h1 resolve (`reqState`, the connection
  lookup, the `res.headers` / `res.trailers` / drain-kick keys, the async
  adapters' `req.read` table, the loop's resume kick, and the outbox, which now
  drops a worker or off-loop response or sendFile chunk whose request has
  finished while still releasing its pin). A stale h1 handle now reads exactly
  as a dead HTTP/2 stream does: writes return `false`, `isAlive` is `false`,
  sends, finishes, aborts and drain registrations are no-ops, accessors read
  empty, and `res.drained()` completes without parking. HTTP/2 and HTTP/3 are
  unchanged (stream ids are never reused inside a connection). (#407)
- Async adapters: a coroutine parked in `await res.drained()` (or `await
  res.write`, which awaits it after a false verdict) now resumes when another
  task calls `res.finish()` or `res.abort()` on the same response, or (on
  HTTP/1.1) answers it with a buffered `res.send`, instead of staying parked
  until the connection died (the 30 s write timeout on a stalled HTTP/1.1 peer;
  on a long-lived HTTP/2 connection whose peer stopped crediting the window,
  longer still; for the buffered send, for good). On HTTP/1.1
  `bufferedAmount` counts an earlier pipelined response still queued, so a wait
  (or a sync `res.onDrain`) can park before any head; only `sendHead` armed
  such a registration, and a buffered `send` went straight to the keep-alive
  reset, which dropped the callback with the rest of the request state.
  `applyResponse` now detaches and fires it once after marking the request
  answered, for a send from the loop thread and from a `blocking:` worker
  (the outbox apply) alike. The only thing that completes that Future is the
  response's drain callback, and every end of a response dropped it:
  `h2StreamAbort` and `h2StreamFinish` nil'd `onRespDrain` before tearing the
  stream down (the `respDeclaredLen` mismatch abort included), HTTP/1.1
  `finish` / `abort` cleared it with `respBackedUp`, and `h3StreamFinish` /
  `h3StreamAbort` did the same. Each now detaches the callback, ends the
  response, then fires it once with exceptions contained (as `h2NotifyClosed`
  does), so the connection-close path finds nothing left to fire a second
  time; that covers the Content-Length mismatch abort `finish` turns into on
  all three protocols (#248, #345) and a finish carrying trailers. The rule is
  uniform: a pending callback fires on every finish / abort, including a sync
  producer's own, since which task ended the response is not observable and a
  producer that stops on a false `write` (the documented pattern) does nothing
  there; the one exception is a finish / abort from inside a close
  notification, where `closeConn` / `h2NotifyClosed` keep delivering each
  callback exactly once and never re-enter the producer. The callback always
  observes a dead response, which is now a contract on every protocol: a new
  `res.ended` reports it; `res.write` on a finished, aborted, peer-reset or
  HTTP/2 or HTTP/3 HEAD response returns false and is a no-op (HTTP/2 and HTTP/3
  used to report such a stream writable whenever the connection had room);
  `res.drained()` on an ended response completes, on the next turn of the
  event loop rather than inside the call (a finished h2 or h3 stream whose
  last DATA was still queued behind a closed window used to park the wait for
  good; and since an `await` on an already-completed Future never yields, a
  producer that ignored the verdict and looped on `await res.write` froze the
  loop thread once another task ended its response, where it now yields every
  turn and other connections keep being served, though such a loop still
  never finishes its source: stop on a false `write` or check `res.ended`);
  `res.onDrain` on one is rejected rather than stored on dead state, or on the
  next keep-alive request's; and `res.headers` /
  `res.trailers` set from inside the callback are dropped instead of leaking
  onto the next response on an HTTP/1.1 keep-alive connection. A queued
  `drainKicks` entry for a response finished before its pass runs finds no
  callback and does nothing. A streamed `sendFile` also stops reading once its
  response has ended: an HTTP/2 or HTTP/3 peer that reset the stream while
  keeping the connection up used to have the rest of the file read, hop by
  hop, into the dropped stream, since each hop's pin was still granted and a
  gone stream's backlog reads 0, so the read-ahead gate always passed. Pinned
  by `tests/test_adapter.nim` (asyncdispatch and chronos: a coroutine parked
  on a stalled HTTP/1.1 peer, a closed 16 KiB h2 window and an h3 stream
  behind a trickling curl, in `drained()` and `write` shapes, resumed by a
  second task's abort, finish, short finish and finish with trailers, and
  checked against what the peer sees; a wait parked behind a queued 16 MiB
  pipelined response and answered by a second task's buffered send; a
  producer looping on `await res.write` after an abort, while a `/ping` on
  another connection is answered mid-loop), the reworked #403 guards in
  `tests/test_http2_write_stall.nim` (the callback fires once, after teardown,
  its write refused and its re-registration rejected), four HTTP/1.1 cases in
  `tests/test_streaming_drain.nim` (finish, abort, and a buffered send inline
  and from a `blocking:` worker) and a reset sendFile stream in
  `tests/test_http2_download.nim` that holds no read pin afterwards. (#408)
- Streaming responses: a drain wait registered without a preceding `false` from
  `res.write` now fires instead of parking forever. `res.drained()` completes at
  once only when nothing is queued; otherwise it registers `res.onDrain` and
  waits, and on HTTP/2 the only thing that delivers a drain is the resume scan
  in `h2ResumeProducers`, which visits a stream only once a false verdict has
  marked it backed up. So `await res.drained()` after a write that returned
  `true` but left a small backlog (part of the chunk still in the write buffer
  or held by the scheduler) registered a callback no socket drain, WINDOW_UPDATE
  or scheduler pass would ever deliver, and the response stopped mid-body; the
  same went for a sync `res.onDrain` registered unconditionally, which with
  nothing queued at all was owed no event whatsoever. HTTP/1.1 had the same
  hole, since `flushOut` fires a drain only with `c.respBackedUp` set, and the
  same false verdict was the only thing setting it. HTTP/3 was not affected by
  the small-backlog case, because its writable callback checks the backlog on
  every ack instead of a flag, but a sync registration made after the last ack
  had the same no-event problem. Registration now arms itself: `res.onDrain`
  marks an open h2 stream (or h1 response, including one registered before
  `sendHead`, which the head now marks) backed up exactly as a false verdict
  would, so whichever drain event is still owed delivers it through the existing
  paths under that path's own rule (both caps under the mark on h2), and queues
  one loop pass for the registration (`LoopCore.drainKicks`, run by the event
  loop beside the TLS read-ready pass, at most one entry per response per pass)
  that fires the callback only if the response is already fully drained (nothing
  in the stream backlog or the write buffer) and otherwise leaves it to that
  event. Firing the pass on "under the mark" instead would turn a
  flush-before-finish loop (`while res.bufferedAmount > 0: await res.drained()`)
  against a peer that stops crediting its window into a busy loop. The callback
  still fires exactly once and never from inside the registration (it can fire
  inside a later `res.write` on the same response, whose flush runs the drain
  path), so a producer can re-register from its own callback without
  recursing, and `finish` / `abort` still drop a pending one (#408 makes them
  fire it). With every registration marked, the debug `h2CheckCounters` audit
  now asserts the strict invariant -- no drain callback on an open h2 response
  without the mark -- where it could only check the empty-backlog case before.
  Pinned by `tests/test_http2_write_stall.nim` (4 MiB in 32 KiB writes with
  `await res.drained()` or `res.onDrain` after every write, against a wide
  window, a bursty reader and a small window; a flush-before-finish loop that
  must park on a stalled peer; a burst of registrations queuing one pass),
  `tests/test_streaming_drain.nim` (the same two producers over HTTP/1.1 behind
  a slow reader, and a registration made before `sendHead`) and
  `tests/test_http3.nim` (the sync shape over h3). A client that disconnects
  mid-body now also resumes an HTTP/1.1 producer parked on a drain: `closeConn`
  fires the parked callback once (as `h2NotifyClosed` already did per h2
  stream), so an `await res.drained()` coroutine runs to its `finally` instead
  of leaking its Future and request handles until exit, and a write, `finish`
  or re-registration from inside the callback is a no-op on the dying
  connection rather than a send into the dead socket that could re-enter
  `closeConn` (pinned by two disconnect cases in
  `tests/test_streaming_drain.nim`). (#403)
- Async adapters: a `router.ws` route now serves the HTTP/2 and HTTP/3 spelling
  of the handshake too, and `wsToHandler` is exported for a route an app
  registers by hand. `ws` registered only `HttpGet`, which is the HTTP/1.1
  upgrade; over h2 and h3 a WebSocket arrives as `:method CONNECT` with
  `:protocol websocket` (RFC 8441 / RFC 9220), so an h2 or h3 client reaching an
  `rt.ws("/ws", h)` route got a 405 and never touched the handler. Registering
  the CONNECT leg by hand was the workaround, but `wsToHandler` -- the wrapper
  that closes the socket with 1011 instead of writing an HTTP 500 into an
  already upgraded stream, exactly what `ws`'s own doc comment warns about --
  was private, so the only wrapper available was the wrong one (`toHandler`) and
  the handler had to catch every `CatchableError` itself. `ws` now registers
  `HttpGet` and `HttpConnect` for the path, both with WebSocket completion
  semantics, and `wsToHandler` is public for a `streamRoute`-style predicate, a
  custom method, or any other hand-registered leg. The HEAD-for-GET fallback and
  the 405/OPTIONS `Allow` builder work off the per-method handler slots, so the
  path simply also advertises `CONNECT`. Because `ws` registers that leg itself,
  an app that already added it by hand beside `ws` -- the documented workaround
  -- must drop that `addRoute`, or `ws` raises `RouteConflictError` at startup
  like any other duplicate route; the loud failure is deliberate, and a test
  pins it. The stress target server drops its hand-written CONNECT route for
  `rt.ws`, and `conformance/h3websocket`'s echo server moves onto `rt.ws` too,
  so `nimble h3websocket` covers the router path over h3 instead of only a bare
  handler.
  Both legs are now screened by one wrapper, and `acceptWebSocket` enforces its
  own documented contract. Each leg can be matched by a request that is not a
  handshake -- HTTP/1.1 has a CONNECT of its own (the proxy tunnel of RFC 9110
  9.3.6), a plain `GET` (or a `HEAD`, which falls back to the GET slot) matches
  the GET leg, and the h2/h3 codecs classify an Extended CONNECT on `:protocol`
  alone, so one with a missing or unsupported `Sec-WebSocket-Version` reaches
  the route as well. None of those reach the handler any more. A request that
  asked for a WebSocket but cannot be upgraded is answered `426 Upgrade
  Required` with the `Sec-WebSocket-Version: 13` this server speaks (RFC 6455
  4.2.2(4), which RFC 8441 5 keeps for h2 and h3), and one that never asked at
  all gets a 400. `isWebSocketIntent` is exported for a hand-registered leg that
  wants the same rule. Underneath, `acceptWebSocket` returns a dead handle
  (`ws.isAlive == false`) for any request `isWebSocketUpgrade` rejects, on every
  transport, and sends nothing: before, h1 wrote `101 Switching Protocols` with
  a `Sec-WebSocket-Accept` computed over an empty key and switched the
  connection into WebSocket mode off a plain GET, while h2 and h3 answered their
  200 for a version-less Extended CONNECT. The response stays the caller's to
  send, as the docs say, so a handler on a route it registered itself still owes
  a non-handshake an answer -- the sync stress server's `/ws` handler does that
  check explicitly now, so all five of its runtime builds behave alike. (#400)
- HTTP/3: the ngtcp2 shim compiles against OpenSSL 3.5 again, the version
  README.md, HARDENING.md and CONTRIBUTING.md all give as the project minimum.
  `src/vortex/http3/ngtcp2/vq_ngtcp2.cpp` took the server-preference option
  straight from `<openssl/ssl.h>` as `SSL_OP_SERVER_PREFERENCE`, and that name
  only arrived in OpenSSL 3.6.0 ("Introduced `SSL_OP_SERVER_PREFERENCE`,
  superseding misleadingly named `SSL_OP_CIPHER_SERVER_PREFERENCE`"): 3.5
  defines nothing but the old spelling, so the translation unit did not build
  on the documented minimum at all. Nobody saw it, because the vortex images are
  Arch-based and carry a newer OpenSSL, and nim-navi's stress image had papered
  over it with `--passC:-DSSL_OP_SERVER_PREFERENCE=SSL_OP_CIPHER_SERVER_PREFERENCE`.
  The shim now carries a fallback define for the older spelling, and since the
  Nim side was never affected -- `transport/tls.nim` declares the bit itself as
  `uint64(1) shl 22` instead of reading a header -- that one define covers the
  whole build; the minimum stays at 3.5 rather than being raised to match the
  code. The comments and docs that explained the two names had it backwards,
  saying 3.5 introduced the new name and kept the old one as an alias when it is
  3.6 that does so, and they overstated the bit's reach: 3.5 extended it to
  cover server-side TLS 1.3 key exchange group selection while 3.5's own manual
  still describes it as cipher selection only, and 3.6 is where the full
  "cipher, signature, (TLS 1.2) curve or (TLS 1.3) group" wording is documented.
  Both claims are corrected in the shim, `transport/tls.nim`, README.md,
  HARDENING.md and `tests/test_tls_cipher_order.nim`, and the build is pinned by
  `tests/test_h3_tls_ossl35.nim`, whose harness rewrites the macros to the
  single spelling 3.5's header has, compiles the shim against them, and checks
  the context it builds still carries `SSL_OP_BIT(22)`, so neither a lost define
  nor a fallback resolving to the wrong bit can pass. It is a separate binary
  from `tests/test_h3_tls_ctx.nim` because both include the shim's translation
  unit. (#398)
- HTTP/2: a streamed response written in chunks larger than `respHighWater`
  (64 KiB) no longer stalls partway through, with no RST_STREAM and no GOAWAY.
  `res.write` accepts a chunk whole, so a 1 MiB write parks most of itself in the
  stream's `pendingBody`; the flush that `write` then runs drains up to
  `h2MaxRefillRounds` x `respHighWater` (1 MiB) of that straight to the socket,
  so with a peer whose window is wider than the response -- curl, which returns
  no WINDOW_UPDATE at all for a 4 MiB download -- the chunk was routinely gone by
  the time the call returned. The backpressure verdict, though, was taken on the
  backlog `h2StreamWrite` had reported BEFORE that flush, so the producer was
  marked backed up with an empty backlog and an empty write buffer: no socket
  drain, no WINDOW_UPDATE and no scheduler pass was left to come, every path that
  re-arms a parked producer is driven by one of those three events, and the
  registered `onDrain` could never fire again. 64 KiB chunks completed because
  the direct-emit path leaves no backlog, so `write` kept returning true and the
  producer never parked at all. The verdict now reads the live backlog, the same
  way it already read the live `pendingOut`, so backpressure is reported only
  while one of the two caps is genuinely exceeded -- and then the socket or the
  peer's window still owes the event that resumes it. It reads that backlog
  under `h2StreamWrite`'s own guards, so a `write` after `finish()` with the
  final DATA still queued no longer re-marks a finished stream, and a
  WebSocket-over-h2 stream's frame queue is not mistaken for a response backlog.
  The re-arm condition is unchanged (a producer is invited back only once its own
  backlog is under the mark, so a slow peer cannot be fed another megabyte per
  drain). HTTP/1 and HTTP/3 were never affected.

  `res.sendFile` had the same stall one layer down. Its read-ahead gate ran
  before the arrived chunk was written and, when the backlog was already at the
  budget, parked the next disk read on `onDrain` -- relying on the write that
  followed to report backpressure and arm it. On a wide peer window that write
  now routinely reports writable with everything already flushed, so the parked
  read was owed no event at all and the download stopped mid-file. The gate's
  dispatch half still runs before the write (the disk read overlaps the socket
  write, #340); the decision to wait moved after it and is taken from the
  write's own verdict, which also closes the same hole on HTTP/1 (whose drain
  path needs `c.respBackedUp`) and HTTP/3 (whose `on_stream_writable` only fires
  on an ack that may already have happened).

  The contract is documented on `res.write` and in the README: a chunk above the
  mark is accepted whole, so the backlog can overshoot by one chunk, and the
  verdict is taken on what is LEFT when the call returns -- false only while the
  stream backlog or the connection write buffer is still at or above the mark, so
  a fast peer that absorbs a whole 1 MiB chunk inside the call gets true back.
  `onDrain` then fires once both are under the mark again. Chunk size trades
  memory for callbacks and can never stall the stream. The debug-only
  `h2CheckCounters` audit now also covers `backedUpProducers` and asserts that no
  stream parks a drain callback with nothing queued to fire it. (#399)
- HTTP/2 and HTTP/3: a response that completes while the request is still open
  now tells the client to stop sending, as RFC 9113 8.1 and RFC 9114 4.1 allow.
  The common shape is a refused Extended CONNECT -- `router.ws` answering a
  version-less handshake with 426 -- where the client never sends END_STREAM
  because it expected a WebSocket, but any early answer qualifies, such as a
  413 from a streaming route whose body is still arriving. On h2 the codec
  already dropped the stream after END_STREAM, yet said nothing, so the client
  stayed half-closed (local) and kept writing into an id the server had
  forgotten, each DATA frame drawing a `RST_STREAM(STREAM_CLOSED)` and a charge
  to the control-frame budget. Every path that emits a response's final frame
  (buffered `send`, the scheduler's last DATA, an empty body, a streamed
  `finish`, trailers, HEAD) now appends `RST_STREAM(NO_ERROR)` after the
  END_STREAM frame when the request side is still open. The DATA the client
  already had in flight is then ignored, as RFC 9113 5.1 requires once
  RST_STREAM is sent: its connection-window credit is returned, but it draws no
  `RST_STREAM(STREAM_CLOSED)` and no control-frame budget charge (which used to
  end a client writing small frames with `GOAWAY(ENHANCE_YOUR_CALM)`), up to
  the stream window the client held at the reset; a racing trailer section or
  `RST_STREAM` is ignored too, and DATA past that window is answered as before.
  The teardown is otherwise the usual one, so a `req.onBody` sink or parked
  `await req.read()` gets its final `last=true`. A request the client already
  finished, an accepted WebSocket and an already reset stream are untouched, so
  the common case is byte-identical. On h3 the gap was worse: the stream could
  not close until the client sent its FIN, so it held a `MAX_STREAMS` credit
  while vortex kept crediting and buffering its pipelined bytes, and about a
  hundred refusals starved the connection of streams. The backend now sends
  `STOP_SENDING(H3_NO_ERROR)` once the response FIN is submitted while the
  request side is still open (`vq_stream_stop_sending` in the ngtcp2 shim),
  and the close that follows is not charged to the rapid-reset budget unless
  the client had already reset the stream itself. (#404)

- Stress harness: a short `stressStreamUpload` / `stressStreamDownload` smoke no
  longer fails its h3 cell at a transfer size it cannot finish.
  `conformance/stress/run.sh` defaulted `VORTEX_STREAM_BYTES` to 1 GiB for every
  run, and one 1 GiB transfer over aioquic takes about 125 s on `streamupload`
  and 163 s on `streamdownload` (4-15 s on h1/h2, which is the only reason those
  cells passed). So `VORTEX_SECONDS=10 nimble stressStreamUpload` abandoned
  every h3 transfer at the deadline as designed, counted none, and reported
  `FAIL streamupload: no successful iterations` with nothing wrong on either
  side; only `nimble stress` escaped it, because that wrapper passes 64 MiB
  explicitly. The default is now scaled by the run length -- 1 GiB at
  `VORTEX_SECONDS` >= 1200, 64 MiB below it -- and an explicit
  `VORTEX_STREAM_BYTES` still always wins. 1200 s is about 7x the slowest
  measured h3 transfer, because counting iterations needs a comfortable multiple
  of one transfer time, not a bare one: these soaks are deliberately run
  oversubscribed (eight or more cells at one host, load averages of 20-50),
  where a transfer takes several times its measured best, and a cell that
  completed one transfer has measured almost nothing even when it passes. Each
  cell banner now prints the size it ran at (`stream=64MiB`), so a log says
  which one it was.
  The client also tells the diagnoses apart, and on the right evidence: an
  abandoned transfer alone proves nothing, since a wedged server abandons at the
  deadline exactly like an oversized transfer does. The discriminator is the
  bytes that actually moved, and the figure is in the message either way. With
  bytes moved it prints `no transfer of N bytes completed within S s on h3
  (K abandoned at the deadline, B bytes moved); the transfers are too big for
  this run: lower VORTEX_STREAM_BYTES or raise VORTEX_SECONDS`; with none moved
  it says `the server delivered nothing, a stall rather than a sizing problem;
  check the server log` and drops the sizing advice. An h3 *upload* with no
  bytes moved is the one undecidable case (aioquic buffers the body up front, so
  that workload counts bytes only on completion), and there the message names
  both possibilities instead of guessing. The generic `no successful iterations`
  remains for a run where no transfer was ever started. It stays a failure, not
  a skip: a soak that verified zero bytes must not read as a pass. Server side
  there was nothing to fix. Also fixed in passing: `run.sh` now rejects a
  non-integer `VORTEX_SECONDS` / `VORTEX_STREAM_BYTES` on stdout with exit 2
  instead of aborting mid-script on a bare `arithmetic syntax error` after a
  docker build (`VORTEX_SECONDS=2h` is a natural way to write it), and
  `w_streamupload` no longer counts one abandoned transfer twice when its
  deadline arm unwinds through the #390 teardown arm. (#393)
- Stress harness: the `streamupload` cell no longer fails on a client-side
  teardown race at the deadline. `w_streamupload` bounds an in-flight transfer
  with `asyncio.wait_for`, and the cancellation that fires at the deadline runs
  httpcore's `handle_async_request` `except BaseException` arm ->
  `_response_closed()` -> `aclose()` -> anyio's `SocketStream.aclose()`, which
  closes the asyncio transport, yields once and then calls `transport.abort()`.
  If the loop ran the selector transport's `_call_connection_lost` inside that
  yield it had already set `self._loop = None`, so `_force_close` raised
  `AttributeError: 'NoneType' object has no attribute 'call_soon'`. That
  replaced the `asyncio.TimeoutError` the deadline arm expects, and a healthy
  10 s h1 cell failed about one run in three with
  `FAIL streamupload: unexpected AttributeError` and a silent server log. The
  client now skips starting a transfer that its own slowest completed transfer
  says cannot finish (an optimization only: the first transfer of a cell has
  nothing to measure against), and accepts that teardown `AttributeError` -- and
  a `CancelledError` that leaks out with it -- as the expiry it is. The
  tolerance is scoped to *after* the deadline, so the same error before it still
  hard-fails the run; `streamdownload`, which abandons its last transfer the
  same way, gets the same treatment. The client libraries in
  `conformance/stress/client.Dockerfile` (httpx, httpcore, anyio, h2,
  websockets, brotli, zstandard, aioquic) are now pinned with `==` so a soak's
  client is reproducible instead of whatever the rebuild resolved to. Server
  side there was nothing to fix. (#390)
- SSE: `s.send("")` (a payload-free event) now reaches the client. An empty
  `data` goes on the wire as two empty `data:` fields rather than one: a client
  appends an LF to its data buffer per `data:` field and strips a single
  trailing LF before dispatch, so one field left the buffer empty and the
  WHATWG EventSource dispatch step discarded the event, firing no listener.
  `s.send("", event = "ping")` now dispatches with `event.data == "\n"`. (#266)
- SSE: `send` splits `data` on the three terminators the wire format defines
  (CRLF, LF, CR) explicitly instead of leaning on `splitLines`. Behaviour is
  unchanged, and the lossiness it implies is now documented: the format has no
  escape for a literal CR, so a CR in `data` is a field boundary that the
  client rebuilds as an LF (`send("a\r\nb")` arrives as `"a\nb"`). Encode the
  payload (base64, or JSON) when it must survive byte for byte. (#267)
- SSE, streaming: `req.isAlive`, `res.bufferedAmount` and the `SseStream`
  `alive` / `bufferedAmount` that delegate to them are now guarded by the same
  loop-thread check every mutating call takes, so an off-thread read reports
  false / 0 instead of racing the loop over the connection table, the h2/h3
  stream maps and the write buffers. A `blocking:` worker still sees
  `req.isAlive == true`: its connection is pinned for the body's duration. This
  matches the WebSocket handles, which already guarded both. (#268)
- SSE: `res.withSse` forwards `res.sse`'s arguments, so the block form can set
  the reconnect delay and extra response headers:
  `res.withSse(s, headers = [("X-Stream", "report")], retry = 3000): ...`. It
  hardcoded `res.sse()`, which meant reaching for the handle constructor and
  hand-writing the close/abort pairing to get either. The existing
  `res.withSse(s): ...` form is unchanged. (#269)
- SSE: `s.send` and `s.comment` called from off the loop thread now assert
  (`res.headers`-style, so compiled out under `--assertions:off` / `-d:danger`)
  instead of returning false. False is the producer's "backlog full, pause and
  wait for `onDrain`", so a worker pushing events got a silent no-op that read
  as backpressure, and a producer waiting on a drain that could never come.
  `res.write`, `res.onDrain` and their SSE wrappers document that false, and a
  dropped `onDrain` registration, mean an off-thread call too. (#270)
- HTTP/2 and HTTP/3: a streamed response that declared a `Content-Length` and
  then ended at a different length is now reset (RST_STREAM / RESET_STREAM with
  INTERNAL_ERROR) instead of closed with a clean END_STREAM / FIN. Only HTTP/1
  reconciled the declared length against the body written (#248, where the
  mismatch forces the connection closed); on h2/h3 a short streamed body -- a
  truncated file read, a producer that stopped early -- was a well-formed lie
  that only the client could notice, and the server logged nothing. HEAD, which
  declares a length and writes no body by design, stays exempt. (#345)
- HTTP/2: a stream's response buffer (`pendingBody`) is now compacted once the
  sent prefix passes the high-water mark, not only when the backlog reaches
  zero. A long streamed download with a client that kept the backlog non-zero
  grew the buffer without bound (tens of MB per stream; ~768 MB RSS on the
  cross-language download bench). (#331)
- HTTP/2: legitimate flow control on a long download no longer trips
  `maxControlFrames`. A WINDOW_UPDATE that unblocks nothing (connection-level
  credit while nothing waits on the connection window, or credit for a closed
  stream) now spends credit earned by response DATA sent (one per 256 bytes,
  capped at 4x the budget) and is charged only past that; the budget also
  decays per 64 KiB of response DATA sent. A peer we send nothing to still
  trips GOAWAY(ENHANCE_YOUR_CALM) after the budget, as before. (#335)
- HTTP/2: a connection the server closes on its own account (an expired idle,
  header, body or pong deadline, the receive-buffer cap, or the end of the
  shutdown grace) now sends GOAWAY first, NO_ERROR for a timeout or shutdown
  and ENHANCE_YOUR_CALM for the cap, so a client can tell a server-side close
  from a network fault and retry what was never processed. (#342)
- HTTP/2: the refused-`HEADERS` accounting that made a `REFUSED_STREAM` a
  stream-level event (#242) is re-audited, and three residual gaps are fixed. A
  `HEADERS` on a half-closed(remote) stream reset the stream and returned before
  the field block was buffered, so the block was never HPACK-decoded (RFC 9113
  4.3 and 5.1 both require decoding a block that is discarded) and `contStream`
  was never set: a client that split that block across a `CONTINUATION` had the
  whole connection taken down with GOAWAY(PROTOCOL_ERROR), and its dynamic table
  desynced from the server's. That same refusal is now charged to the
  control-frame budget, as every other `RST_STREAM`-emitting refusal already was,
  and the field block is captured from the receive buffer *before* the reset, so
  the teardown callbacks it fires cannot move the buffer under the copy. Second,
  a refusal on a stream the client had not finished (no `END_STREAM`) left the id
  outside the racing-frame tolerance, so a trailer section already pipelined
  behind it was a connection error rather than the `RST_STREAM` RFC 9113 5.1 asks
  for; the id is now remembered like a server-early-closed one, except for a
  self-dependency refusal, which is the client's own violation and so may not
  churn that bounded window. Third, a `GOAWAY` sent after the final one no longer
  raises the last-stream-id already announced, which RFC 9113 6.8 forbids and
  which advancing `lastStreamId` for refused ids had made possible; a connection
  error freezes the announced cutoff itself rather than relying on the parse loop
  stopping. A new frame-level suite covers the cap, the self-dependency, the
  `CONTINUATION` and pipelined-frame cases, the dynamic-table entry a refused
  block adds, and -- over the real graceful drain, with the write side stalled --
  the drain refusal and the frozen `GOAWAY` cutoff. (#233)
- HTTP/1 streaming: every clear of a paused body read now releases the loop's
  paused-connection slot. A response applied from a worker or async completion
  while the read was still paused leaked the count and pinned that loop thread
  at the 2 ms paused-body selector cadence for good; a debug build now audits
  the count every second. (#344)
- A connection whose fd lands beyond the connection table is now served rather
  than refused. The table was one flat `seq[Connection]`, so growing it moved
  every slot and would have dangled the `addr conns[fd]` a running `blocking:`
  worker holds; `handleAccept` therefore scanned for a pinned slot and, on
  finding one, accepted the connection and immediately closed it, which from the
  client is an empty connect error indistinguishable from a network fault or a
  stalled loop. It is now a segmented table: fixed-size blocks (1024 slots,
  ~712 KiB each) that are never resized or moved once allocated, so growth
  appends a block and leaves every outstanding `ptr Connection` valid. The pinned
  scan, the refusal and its drop counter are gone, growth is unconditional, and
  the fd rlimit remains the real bound on the table (the accept path still backs
  off on EMFILE/ENFILE). `maxConnections` is unchanged. (#343)
- HTTP/3 WebSockets: frames the client pipelines with the Extended CONNECT
  handshake are handed to the accepted WebSocket instead of being lost; a
  client that half-closes before the handler accepts now gets `onClose`
  delivered; a send or close issued on the loop thread outside the input path
  (a timer, an async continuation) drives QUIC egress instead of stalling until
  an unrelated packet; pre-accept bytes are bounded by the WebSocket message
  limit and no longer counted against the request-body aggregate. (#259, #261,
  #262, #263)
- WebSocket: `ws.subprotocol` is loop-thread only like the other accessors (it
  reports "" off-loop) instead of resolving the connection ref across threads;
  the permessage-deflate contexts are freed exactly once, so a second teardown
  of the same WebSocket is a no-op. (#260, #264)
- Regression coverage for fixes that had already landed without tests: the
  HTTP/2 stream-level error scope and racing-frame tolerance (#239), the HTTP/2
  conformance follow-ups (#240), and the HTTP/1 streaming read-ahead bound for
  async `req.read()` consumers (#271).
- TLS: an in-memory certificate chain (`certPem`, and the same bytes on the
  HTTP/3 side) that does not parse in full is now rejected instead of loaded
  up to the point of damage. `PEM_read_bio_X509` returns nil for every failure,
  not only end-of-data, so a mangled or truncated block after the leaf left a
  silently leaf-only chain: the server started, `reloadTls` returned true, and
  clients without the intermediate cached failed the handshake with "unable to
  get local issuer certificate". The loaders now read the OpenSSL error queue
  and accept the stop only on PEM's benign "no start line", exactly as
  OpenSSL's own `SSL_CTX_use_certificate_chain_file` does. (#367)
- TLS: a `clientCaPem` bundle must now parse in full. The loader treated any
  read failure as clean end-of-data and reported success whenever at least one
  CA had loaded, so a bundle truncated or corrupted part-way through (a
  ConfigMap or Vault render, a non-atomic `curl` fetch) silently installed a
  partial trust store: the server started healthy and every client issued by a
  CA after the damage was rejected at handshake time with an unable-to-get-issuer
  alert, with no startup failure to correlate against. A trust-anchor set is now
  accepted only when the whole bundle was consumed cleanly and held at least one
  CA. (#368)
- TLS: `verifyClient` other than `None` with neither `clientCaFile` nor
  `clientCaPem` is now rejected at startup instead of arming client-certificate
  verification against an empty trust store (OpenSSL 3 does not populate a new
  context's store, and the system trust store is never loaded). Under `Require`
  that rejected every connection with "unable to get local issuer certificate";
  under `Optional` clients that sent no certificate still connected, so the
  deployment looked healthy while client-cert auth was non-functional and
  `clientCertSubject` was always "". `validateConfig` names the missing setting,
  and the context build refuses it too, so direct `TlsConfig` users and rebuilds
  fail closed as well. (#369)
- TLS: an ALPN offer that overlaps nothing the server supports now gets the
  fatal `no_application_protocol` alert RFC 7301 3.2 requires, instead of
  completing the handshake with no ALPN extension. The callback returned
  `SSL_TLSEXT_ERR_NOACK`, which OpenSSL implements as "behave as if no callback
  were set", so an HTTP/3-only or legacy client that reached the TCP port got a
  successful handshake, was framed as HTTP/1, and answered 400 or hung until the
  idle timeout. The QUIC shim already alerted; the two paths now agree. A client
  that sends no ALPN extension at all is unaffected (OpenSSL does not invoke the
  callback for it) and still gets HTTP/1.1. (#370)
- TLS: `reloadTls(keyFile = ...)` against a server whose certificate came from
  a PKCS#12 bundle now returns false instead of reporting a rotation that never
  happened. The `keyFile` branch did not clear `pkcs12`/`pkcs12File` the way the
  `certFile` branch does, and `loadCertKey` gives a bundle unconditional
  precedence, so the context was rebuilt from the old bundle, the cert/key
  consistency check passed (they match each other), and an operator rotating a
  disclosed key got positive confirmation while the server kept presenting it. A
  lone key cannot apply to a bundle that carries both halves, so the call is
  rejected outright, and the ignored path is no longer recorded in the stored
  material (which used to let a later cert-only reload pair a new certificate
  with it). Rotate both halves together. (#363)
- TLS: every context is now built with `SSL_OP_NO_RENEGOTIATION`, so
  renegotiation is refused as this server's own policy rather than inherited
  from a library default. A renegotiation is a full ECDHE key agreement plus a
  server signature run inline on the loop thread for a few hundred bytes of
  client effort, unmetered (the CVE-2011-1473 shape). OpenSSL 3.0 already
  refuses client-initiated renegotiation unless
  `SSL_OP_ALLOW_CLIENT_RENEGOTIATION` is set, but that default can be flipped by
  a system `openssl.cnf` and does not exist in a pre-3.0 libssl, which the
  Linux dynlib pattern can still resolve. TLS 1.3 has no renegotiation and is
  unaffected. (#376)
- TLS: `reloadTls` is now serialised by a lock, so two threads reloading at
  once (a SIGHUP loop plus an admin endpoint, say) can no longer interleave the
  bookkeeping that retires the displaced `SSL_CTX`. Both could claim the same
  retire slot, which either freed one context twice (memory corruption) or
  dropped the other thread's entry and leaked it. The documented contract
  ("call from an ordinary thread") always implied concurrent calls were fine;
  now they are. (#360)
- TLS: a certificate hot-reload now releases the displaced `SSL_CTX` right
  away and `newTlsSession` holds a reference to the context it hands to
  `SSL_new`, replacing the four-slot retire ring and its 5 s grace window. The
  ring had to evict, and free, a context once a fifth reload arrived inside the
  window, which by construction is the moment every retained context was still
  within its grace period: a renewal hook or config-file watcher firing a few
  times in a few seconds could free a context a loop thread had loaded but not
  yet up-ref'd, along with the OCSP staple attached to it. A reference per
  session makes a displaced context live exactly as long as the last connection
  using it, so both the slot cap and the window are gone. (#364)
- HTTP/3: a connection error from nghttp3 is now terminal for nghttp3 before
  control returns to ngtcp2. The QUIC shim deleted nothing and reported success
  when `nghttp3_conn_read_stream` failed, so ngtcp2 kept decoding the rest of
  the datagram and every remaining STREAM frame, stream close, ack and window
  update re-entered a connection the library documents as usable only for
  `nghttp3_conn_del`: one hostile datagram (a malformed frame sequence on one
  stream, any bytes on a second) could crash the loop thread and every
  connection on it. The poisoned connection is now freed on the spot, the
  callback fails so ngtcp2 abandons the datagram, and the CONNECTION_CLOSE
  still carries the HTTP/3 error code. (#362)
- HTTP/3: `tlsCipherSuites` now applies to QUIC. The engine hardcoded TLS 1.3
  and never called `SSL_CTX_set_ciphersuites`, so a suite restriction held on
  HTTP/1.1 and HTTP/2 and was silently ignored on every HTTP/3 connection,
  which negotiated whatever OpenSSL's defaults allowed. `tlsCipherList` stays
  TCP-only by definition (no QUIC handshake is TLS 1.2), and `minTlsVersion` is
  clamped up to TLS 1.3 for QUIC as before. `maxTlsVersion = TlsVersion.V12`
  together with `http3 = true` is now rejected at startup, naming
  `http3 = false` as the fix, instead of applying the ceiling on TCP and
  ignoring it on HTTP/3. (#359)
- HTTP/3: `verifyClient` (mTLS) is now enforced on QUIC. The engine never
  called `SSL_CTX_set_verify`, so a server that required client certificates
  advertised `h3` via Alt-Svc and then completed the QUIC handshake with a
  client that presented none: the mTLS requirement held on TCP and was absent
  on HTTP/3. The client CA (`clientCaFile` / `clientCaPem`) is loaded the same
  way as on the TCP path, and an in-memory bundle that is truncated or damaged
  fails the configuration instead of installing a partial trust store.
  `req.clientCertSubject` now also reports the client certificate over h3
  (it was always ""), and the QUIC connection teardown clears the SSL's app
  data before `SSL_free` as ngtcp2's OpenSSL backend requires, which a
  handshake rejected for a missing client certificate would otherwise turn into
  a use-after-free. (#351)
- HTTP/3: `sni` (per-hostname certificates) is now served over QUIC. The engine
  had one `SSL_CTX` and one certificate per loop and no servername callback at
  all, so a browser that followed the server's own Alt-Svc advertisement for an
  SNI host was handed the *default* certificate and aborted with a name
  mismatch, while the identical request over TCP got the right certificate. Each
  host now gets its own QUIC context, built through the same path as the default
  one (so it inherits the verify mode, cipher suites and TLS 1.3 pinning), and
  the servername callback switches to it: an exact host wins over a wildcard,
  matched case-insensitively. A certificate reload rebuilds the per-host
  contexts from their own material, and they are freed with the engine. (#374)
- TLS: a handshake that blocked on a full socket send buffer (`WANT_WRITE`) and
  then went back to waiting for the peer now drops write interest. The
  handshake driver's `WANT_READ` arm left it armed, and since the selector is
  level-triggered and every event on a handshaking connection re-enters the
  driver, a writable socket re-entered `SSL_do_handshake` on every selector
  pass: a client that stalls its handshake there pinned a loop thread at 100%
  CPU (0.98 s of CPU per second, measured) for the whole `headerTimeout`
  window, starving every other connection on that thread. (#365)
- TLS: the `SSL_write` `WANT_READ` arm of the response flush now drops write
  interest and notifies the producers parked on the write buffer. It returned
  with write interest still armed from the preceding `WANT_WRITE`, so a
  writable socket re-entered the flush on every selector pass (the same
  level-triggered spin as the handshake case above), and it skipped the
  WebSocket backpressure signal and the HTTP/2 buffer-drain resume that both
  neighbouring stall arms perform. The write-stall deadline
  (`writeTimeout`) is kept, since such a flush is stalled rather than
  finished. (#371)
- TLS: an `SSL_read` that returns `WANT_WRITE` is now retried from the write
  event. OpenSSL's contract is that the same call is repeated once the socket
  is writable, because the bytes it must emit first (a TLS 1.3 KeyUpdate
  answer, a renegotiation flight, an alert) live in the SSL object's own write
  buffer, not in the connection's. The loop instead ran the response flush,
  which found nothing pending, dropped write interest and never touched the
  SSL object, so the record was stranded until the connection timed out. The
  flush also no longer drops the write interest that such a retry depends
  on. (#372)
- TLS: decrypted plaintext left inside OpenSSL is no longer stranded. The
  receive loop's early exits (a streaming body parked at the read-ahead
  high-water, a `blocking:` worker that forbids growing the receive buffer)
  assumed the bytes not taken were still in the kernel, waiting as TCP
  backpressure for the next readable event. Under TLS a read with a small
  `wanted` returns that much and keeps the rest of the record decrypted inside
  OpenSSL with the socket already drained, and a level-triggered fd never
  reports readable for those bytes again: an HTTPS upload to an
  `await req.read()` handler could stall until `bodyTimeout`, and a pipelined
  HTTPS request behind a worker was never answered. Such connections are now
  queued and re-driven by the loop (re-checked when the body ack or the worker
  unpin lifts the block), and the selector does not wait while any are
  queued. (#366)
- TLS: a connection that asked for a lingering close now gets one. It was
  exempted on the grounds that "TLS has its own close_notify", but close_notify
  is a TLS-layer record and does nothing to stop the kernel sending RST instead
  of FIN when `close()` runs with unread data still in the receive queue, and
  that RST discards the whole send queue: the error response the client had not
  read yet, and the close_notify with it (the truncated upstream response a
  reverse proxy reports). HTTPS now takes the same sequence as plaintext,
  close_notify then `shutdown(SHUT_WR)` then drain to the peer's FIN or the
  drain deadline, and the session is shut down and freed exactly once. (#373)
- HTTP/2: the remaining ways to push overhead frames past the
  `maxControlFrames` budget are charged. A SETTINGS ACK returned before the
  charge, exactly as a PING ACK once did (we send our SETTINGS once, so every
  ACK past the first is pure overhead); a zero-increment WINDOW_UPDATE naming a
  stream we have seen answered with a RST_STREAM before the charge, and on an
  already-closed id it tore nothing down, so the peer could repeat it forever;
  and a stream-level WINDOW_UPDATE was never charged at all, which left the
  cheapest flood of them all (13 bytes a frame against an open stream the server
  owes no bytes on, so the scheduler pass it forces emits nothing). A
  stream-level update that unblocks nothing now goes through the same
  credit-then-charge path as the connection-level and closed-stream ones, so
  flow control from a client that consumed response DATA still rides the credit
  those bytes earned. Charging only the updates that unblock *nothing* left the
  issue's headline vector free, since an increment of 1 always unblocks exactly
  one byte: after `SETTINGS_INITIAL_WINDOW_SIZE=0`, a flood of
  `WINDOW_UPDATE(sid, 1)` still bought one 1-byte DATA frame and one full
  scheduler pass per 13-byte frame. An update that merely dribbles (an increment
  below 256 bytes that leaves the window it credits below 256 bytes while bytes
  are waiting on that window, at either level) is now charged straight to the
  budget and never to the credit pool, because the 1-byte frames it forces would
  otherwise bank exactly the credit that pays for it. No correct client asks for
  more data in pieces that small while holding the window under 256 bytes; that
  is the CVE-2019-9511 data-dribble shape. Conversely, the credit response DATA
  earns now has a floor of two per DATA frame emitted on top of the one per 256
  bytes: the server chooses the frame size, and one stream-level plus one
  connection-level WINDOW_UPDATE per frame is the finest acknowledgement a
  correct client can send, so a streaming handler writing 1500 16-byte events to
  such a client used to be torn down with GOAWAY(ENHANCE_YOUR_CALM) after about
  1070 of them. DATA on a closed stream no longer answers with a RST_STREAM
  after the GOAWAY its own charge triggered, like the other charged replies. The
  budget's bypasses are covered by a frame-level regression suite (PING ACK,
  SETTINGS ACK, received GOAWAY, unknown frame types, WINDOW_UPDATE,
  self-dependent PRIORITY including the RFC 9113 5.1 rule against resetting an
  idle stream, closed-stream DATA, per-entry SETTINGS charging, and a
  one-request-per-burst interleave against the per-request reset), together with
  the dribble vector at both the stream and the connection level and the two
  correct clients that must survive it: a small-frame producer acked per frame on
  both levels, and a 200 KiB download acked in 4096-byte increments. (#234)
- h2, h3: a streaming (`onBody`) route now reconciles the declared
  `content-length` against the DATA actually received on every path a request
  can end on, and as soon as the running tally passes the declared length
  rather than only at the end. Two gaps remained: `content-length: 10` with
  END_STREAM on the request HEADERS themselves (no DATA frame and no trailer
  section, so neither end-of-message check ran) dispatched the handler and
  flushed it a clean, complete, empty body; and excess DATA was handed to the
  sink chunk by chunk, with the reset only following the terminating frame, so
  a route relaying the body upstream under the declared Content-Length had
  already desynchronized that h1 connection (request smuggling) by the time
  the mismatch was noticed. Both now fail the stream with PROTOCOL_ERROR
  (RFC 9113 8.1.1) before anything reaches the handler, and the h3 backend
  takes the same early check (RFC 9114 4.1.2). On h3 the reset by itself was
  not enough. A streaming route is queued for dispatch while its HEADERS are
  parsed and the handler runs only once the whole engine pump is done, and both
  reconciliation sites deliberately leave the rejected stream in the table so
  its flow-control credit can be returned when it closes, so a request whose
  head, body and FIN were parsed in one read batch (out-of-order delivery
  flushes a buffered DATA frame together with the HEADERS that precede it) was
  still handed to the handler afterwards, with all of its side effects. The
  ready-list consumer now skips a stream the backend rejected or has already
  dropped, which is what h2 gets from reconciling before it enqueues, and a
  rejected stream also stops accumulating body bytes it will never deliver.
  Buffered routes are unchanged: they never see a partial body. (#237)
- h2, h3: a `content-length` field in a request *trailer* section is now
  rejected (stream PROTOCOL_ERROR / H3_MESSAGE_ERROR) instead of being stored
  in `req.trailers`. The rest of the trailer-field validation was already in
  place: the shared rule checks the name and value bytes exactly as for the
  request head and rejects pseudo-headers and the connection-specific fields,
  but it was built on the response-side forbidden-field set, which excludes
  `content-length` on purpose. In a trailer section that is not a
  response-generation concern but the framing field RFC 9110 6.5.1 names
  first, the one the h1 parser already drops, so a handler that logged or
  relayed `req.trailers` could emit a second Content-Length for the same
  message. Regression coverage for the whole trailer rule set (CR/LF/NUL and
  edge-whitespace values, uppercase and non-token names, pseudo-headers,
  `connection` / `proxy-connection` / `keep-alive` / `transfer-encoding` /
  `upgrade` / `te`, one bad field poisoning the whole block, and the
  `maxHeaderSize` bound on the block) now lives in
  `tests/test_http2_request_body.nim`. The outbound direction is closed with
  it: a `res.trailers` entry named `content-length` or `te` is now dropped on
  every protocol instead of going out in the trailer section. The three writers
  had drifted (h1's chunked trailer dropped `content-length` but not `te`, h2's
  trailing HEADERS emitted both, h3 dropped `te` but not `content-length`), so a
  handler relaying an upstream's trailers verbatim could hand a client a second,
  later Content-Length for a message it had already framed, which is the same
  smuggling primitive in the other direction, or a `te` RFC 9113 8.2.2 forbids
  on a response outright. They now share one predicate
  (`fieldrules.forbiddenResponseTrailerField`, also the inbound rule's forbidden
  set), and h2 and h3 drop a non-token or pseudo-header trailer name and a
  CR/LF/NUL value there too, as h3's value check already did. (#238)
- SSE: an `id` can no longer break `Last-Event-ID` resume. NUL joins CR and LF
  in the field sanitizer, so no SSE field value (`id`, `event`, a comment's
  text) can carry a byte the wire format has no escape for; a NUL in an `id`
  used to go out verbatim, and the WHATWG EventSource rules make a client ignore
  such a field entirely, leaving `Last-Event-ID` stuck on the previous event. An
  `id` that the sanitizer empties (`"\r\n"`, `"\0"`) now emits no `id:` field at
  all instead of the empty one that *resets* the client's `Last-Event-ID`, so a
  resume point is never cleared by characters that never reached the wire. An
  `event` name that sanitizes away is likewise dropped rather than sent as an
  empty type, which dispatches as the default "message" anyway. (#265)
- HTTP/2: regression coverage for the per-connection cap on un-dispatched
  buffered request-body bytes (added in #242, never covered by a test). A
  buffered body is retained until END_STREAM dispatch and its flow-control bytes
  are credited on receipt, so `h2ConnWindow` cannot bound it: the new suite
  trickles 32 concurrent POST streams past the cap and asserts the connection
  never pins more than `max(h2ConnWindow, maxBodySize)`, and never less than
  the 64 KiB default receive window (verified at 3 MiB with
  the cap check removed), that the stream which crosses it is reset with
  REFUSED_STREAM so the client may retry, that a cancelled stream gives its
  reservation back for a later upload, and that a single upload up to
  `maxBodySize` still succeeds across a smaller connection window because the
  credit stays eager. The debug-only counter audit now re-derives the aggregate
  from a full stream scan too, so a teardown path that forgets to release a
  reservation fails the test suite instead of permanently shrinking what the
  connection will accept. (#235)
- HTTP/2: a response stalled on the peer's flow-control window is now timed out
  from the timeout sweep as well as from the input path. #242 made "response
  bytes owed but blocked on a peer send window" arm the body deadline, but the
  classification runs only in the deadline tail of an inbound-frame pass, and a
  streamed `sendFile` parks its bytes from the outbox instead: a chunk read holds
  a file-chunk pin, which deliberately does not pause input, and its release
  re-processes input only when bytes are already buffered, which a silent client
  never has. So a download to a client that absorbed its initial window and then
  stopped sending WINDOW_UPDATEs reached the loop with no deadline armed at all
  and pinned the fd, the connection slot and the parked chunks until the process
  exited: zero traffic, no timeout. The sweep now arms the same deadline from the
  same predicate (one O(1) counter read per connection per second), so the stall
  is bounded whichever path parked the bytes, and the close sends
  GOAWAY(NO_ERROR) first so the client can tell it from a network fault (unless
  the deadline lands while a file-chunk read is in flight, when the deferred
  close is a bare FIN). A client
  that keeps returning credit re-arms the deadline on every pass and is never cut
  off. Covered by tests/test_http2_backpressure.nim for a buffered response and
  for a streamed `sendFile`. (#236)
- Static files: a streamed `res.sendFile` no longer ends its body early when a
  file read comes up short. Each 256 KiB hop read through one buffered
  `readBuffer` and the trampoline treated any shortfall as end of file, closing
  the response with a clean terminator at a length contradicting the
  `Content-Length` already on the wire. Both ways there are ordinary: `read(2)`
  may legally return fewer bytes than asked for on a regular file, and
  `readBuffer` raises on a short read whose stream has its error flag set,
  discarding the bytes it had already copied, so a partially-satisfied hop
  reported zero. Hops now `pread` in a loop until the buffer is full, which
  makes a short result mean end of file and nothing else and a failure raise. A
  hop that cannot deliver what the declared length still owes aborts the
  response (RST_STREAM on HTTP/2 and /3, connection close on HTTP/1) instead of
  completing it short, a mangled read continuation aborts rather than silently
  restarting the body at offset 0, and a failed *initial* read answers 500,
  since nothing has been sent and the length is still ours to retract. (#386)
- Timeouts: a loop thread that did not get to run for several seconds no longer
  charges that gap to the deadlines armed on its connections. It used to come
  back and fire every deadline that fell inside the gap at once, at peers that
  had done nothing wrong, and the phase a connection happened to be in decided
  what the peer saw: a connection still in its TLS handshake was reset with no
  alert, an HTTP/2 connection closed with no GOAWAY, an in-flight request or
  response truncated -- an unexplained connect failure or read error from a
  server that was otherwise healthy. Measured on an oversubscribed soak host
  (HTTP/2, 14 loop threads, load ~20), ticks were missed by 2 to 33 seconds
  against a 10 s `headerTimeout`. The armed deadlines are now pushed out by the
  gap less its final second, so `headerTimeout`, `bodyTimeout`, `writeTimeout`,
  `keepAliveTimeout` and the WebSocket keep-alive stamps measure a peer that has
  gone quiet while the server could serve it, rather than the host's scheduler.
  They stay finite and absolute, so a peer that is still silent once the loop
  recovers is reaped one gap later, and a slowloris gains only the time the
  server could not serve anyone at all. (#386)
- chronos adapter: the pump no longer spins on futures that only the loop thread
  can complete. Every awaited handler future counted toward `pendingOps`, and a
  non-zero tally made the pump run eight `poll()` passes per loop iteration and
  cap the selector wait at 5 ms. But a handler parked in `ws.messages` or
  `await req.read()` waits on a core callback that runs on the loop thread:
  chronos has no fd, timer or callback of its own for it and can never complete
  it by polling, so a server holding long-lived WebSocket or streaming
  connections never reached zero and every loop thread spun ~1600 chronos polls
  a second forever without ever sleeping on its selector. Futures parked on a
  core wakeup are now tracked separately and the spin (with the cap) ends once
  every outstanding future is parked that way; anything chronos itself drives
  keeps the old behaviour. On the soak's WebSocket cell (HTTP/1, 96 sockets, 14
  loop threads) this was 150-374% CPU against 25-37% for the sync build at the
  same 33k messages/s, and the missing headroom is what let individual
  SO_REUSEPORT threads stall long enough to miss handshake deadlines. (#386)
- HTTP/3: a live but quiet QUIC connection is no longer reaped as idle. RFC 9000
  10.1 restarts an endpoint's idle timer only on a packet it receives, so a peer
  waiting for a response never refreshes its own and any gap in application data
  leaves the connection silent until one side tears it down and blames an "idle
  timeout" on a server that is healthy and still serving its other connections.
  Two things made that gap reachable: the shim advertised a hardcoded 30 s
  `max_idle_timeout`, half the HTTP/1 and /2 budget and narrower than the h3
  drain grace -- and, because QUIC takes `min(local, peer)`, that also talked
  the *client's* timer down -- and ngtcp2's keep-alive was left at its disabled
  default, so nothing ever filled a gap. The advertised window now comes from
  `keepAliveTimeout`, so both protocols give a peer the same budget, and the
  keep-alive PING is armed at a third of it (ack-eliciting, so it restarts the
  timer at both ends, with room for two lost PINGs). ngtcp2's own idle and
  loss-detection timers are absolute stamps on the clock the shim hands it and
  are deliberately NOT given the loop's stall credit above: ngtcp2 asserts that
  the clock never goes behind a stamp it has already seen, and the loop drives
  h3 before it ticks, so crediting the gap aborted the process. (#386)
- Stress harness: a soak cell that fails for an unhandled reason now records
  that reason. The canary client (`conformance/stress/client/stress_client.py`)
  handled exactly two failure classes, `Fail` and `asyncio.TimeoutError`, and
  printed both to stdout; anything else -- an `AttributeError` in a workload, a
  `RuntimeError` out of aioquic/httpx -- propagated out of `asyncio.run`, which
  puts the traceback on stderr. The canary container was also run without
  `2>&1`, and the harness is driven as `nimble stress | tee stress.log`, which
  tees only stdout, so the archived log showed a bare `FAILED (exit 1)` with no
  cause anywhere and the cell could not be root-caused after the fact. The
  canary's stderr is now merged into the tee'd stream, and `main` has a
  catch-all (plus an `ExceptionGroup` arm, since a library's `TaskGroup` can
  raise one that neither existing handler matches) that prints
  `FAIL <workload>: unexpected <type>: <message>` and the full traceback to
  stdout before exiting non-zero. `KeyboardInterrupt` and `SystemExit` still
  propagate. The fire-and-forget `reporter` and `loop_watchdog` tasks, which
  `main` cancels without awaiting, report their own death on stdout too: an
  exception in either was never retrieved, so a dead reporter and a healthy
  quiet run both looked like zero report lines. The chaos sidecar's catch-all
  prints its traceback for the same reason and now covers `BaseException`, so a
  `CancelledError` escaping its `run()` exits 2 (internal error) instead of 1,
  which is its fd-leak verdict. (#387)
- HTTP/3: the QUIC receive buffer now holds a datagram as large as the
  `max_udp_payload_size` the server advertises. It was 2048 bytes while the
  transport parameters carried ngtcp2's 65527 default, so a conforming client on
  a large-MTU path (a 9000-byte VPC MTU, 65536 on loopback) was entitled to send
  a datagram the kernel then truncated: header protection and AEAD failed,
  ngtcp2 dropped the packet, the client retransmitted the same oversize datagram
  indefinitely, and the connection died on the idle timer with nothing logged at
  either end. Both numbers now come from one constant in the shim
  (`vq_max_recv_udp_payload`), so they cannot drift apart; the advertisement was
  deliberately NOT clamped down to the old buffer, which would have capped every
  datagram the peer sends us and cost throughput on exactly those paths. 65527
  is also the largest a UDP payload can be, so nothing can arrive truncated any
  more: the `MSG_TRUNC` the receive passes on Linux, and the `ngTruncatedDrops`
  counter behind it, are a guard against a future smaller buffer rather than a
  live path. That counter and `ngRecvBufSize` are shared `Atomic`s instead of a
  threadvar and a plain global: read off the main thread a threadvar copy was
  always the main thread's own and so always zero, which made the regression
  test's assertion on it vacuous, and a plain global written by every loop
  thread was a data race whatever the values. The two per-thread buffers are
  released with the engine now (`ngEngineFree`), so a process that starts and
  stops servers no longer leaks the 64 KiB receive buffer per loop thread per
  cycle. (#380)
- HTTP/3: QUIC ingress now takes at most 256 datagrams per drain of the UDP
  socket (and the loop may drain up to four times per pass: `h3Drive` runs from
  the outbox, the main drive, the tick's idle sweep and the end-of-pass flush
  re-drive), so a UDP flood can no longer starve the HTTP/1.1 and HTTP/2
  connections on the same loop thread. `ngReceive` drained the socket with
  `while true`, and every datagram is decrypted and parsed synchronously
  before the next `recvfrom`, so a source whose datagrams cost the server more
  than they cost the sender kept the thread inside the receive loop: TLS
  handshakes stalled, responses did not flush, deadlines fired. Reproduced with a flood of Initial
  packets naming an unsupported QUIC version (each answered with a Version
  Negotiation packet, so each costs a parse plus a send): a plain HTTP/1.1
  request on the same server went unserved past a 2 s client timeout, and now
  completes well inside the bound (tens of milliseconds with four senders,
  about a second with every core but one blasting). The loop treats a spent
  budget the way it
  treats its `sslReady` queue, going straight back round without waiting on the
  selector, so the backlog is still drained promptly, just with the TCP fds
  serviced between batches. Address validation (a Retry token) is still not
  issued, so a spoofed-source flood can still make the shim commit
  per-connection state up to `maxConnections`. (#381)
- Accept path: a connection the server accepts and then drops is now counted and
  explained instead of vanishing. Three paths did it in silence -- the
  `maxConnections` cap, `startTls` failing because `newTlsSession` returned nil,
  and `registerHandle` raising (the reason swallowed by `except CatchableError`)
  -- and at the client every one of them is a socket that opens and dies with
  nothing on it, which is indistinguishable from a network fault. A 1-hour soak
  lost a cell to an empty `ConnectError` 90 s in with nothing anywhere to say
  which. New `server.acceptDrops()` / `vortex.acceptDrops()` (and a no-argument
  `acceptDrops()` a `{.gcsafe.}` handler can call) return a process-wide
  `AcceptDrops` whose `total` sums exactly those three (`cap`, `tls`,
  `register`). A fourth counter, `acceptSuspend`, reports the times `accept()`
  itself failed on fd/memory exhaustion and the listener was deregistered for
  ~1s; it is reported beside `total` and deliberately not part of it, because
  nothing was accepted there and the kernel's backlog simply waits for the
  listener to come back, so it counts backoff events rather than connections.
  Each of the four writes one line to stderr saying why -- which cap, the
  OpenSSL reason, the selector's message -- rate-limited to one per cause per
  5 s per loop thread, with the first occurrence of a cause never suppressed.
  Those lines, and the handful of other operator messages the server emits, go
  through a single sink (`opLog`) rather than bare `stderr.writeLine` calls
  scattered through the loop. The stress harness grew a `/drops` endpoint
  (`/stats` keeps its exact three fields), prints the tally on SIGTERM and then
  shuts the server down through the blocking `close` so its loop threads are
  joined before the process exits (it used to fall off the end of `main` with
  them still running), and dumps the server container's log when a cell fails,
  so the server's stderr survives in the run log. (#388)
- TLS: a private-key load failure now names its reason. `loadKeyMem` cleared the
  OpenSSL error queue on the failure path, so by the time `buildTlsCtx` read it
  there was nothing left and every key problem -- a wrong `keyPassword`, a
  truncated PEM block, a key in an encoding the decoder rejects -- was reported
  as `cannot load TLS certificate/key: unknown TLS error`, which reads like a
  library fault rather than the configuration mistake it is. The reason now
  survives to the exception message (`bad decrypt` for a wrong passphrase), on
  key files and in-memory `keyPem` alike, and `lastErrorMsg` drains the queue it
  read from so one failed load cannot lend its reason to the next attempt on the
  same thread. The QUIC path names its files the same way: a missing or
  unreadable certificate, key or PKCS#12 path was reported as `cannot load TLS
  certificate/key: error:80000002:system library::No such file or directory`,
  with neither the path nor which half of the pair failed in it, and now reads
  `cannot read private key <path>: <reason>`. (#377)
- TLS: SNI host matching on the TCP listener is ASCII-case-insensitive. Host
  names are case-insensitive (RFC 6066, and DNS generally), but `cstrEq` and
  `wildMatch` compared bytes, so a client that sent `Example.com` for a
  configured `example.com` matched nothing, fell through to the default
  certificate and failed the handshake on a name mismatch. Both sides of the
  comparison are now folded, so the configured `host` need not be lower-cased
  either, and the fold is ASCII-only rather than locale-aware (a locale tolower
  folds `I` to a dotless `i` under tr_TR, which would make matching depend on
  the server's locale). The HTTP/3 path already folded case. (#358)
- TLS: a per-host SNI certificate that fails to build no longer leaks the
  half-built config. `newTlsConfigWith` let the exception escape, so the default
  context, every per-host context ahead of the failing one and the shared
  `TlsConfig` block were all abandoned. They are freed before the raise, and the
  message now names the host (`SNI host "broken.example": ...`) rather than
  reporting only the material, so an operator with several SNI entries can tell
  which one is broken and an embedder that catches the raise can retry with
  corrected configuration. (#361)
- TLS: SNI keeps working after a certificate reload. `reloadTlsConfig` rebuilds
  the default context and re-registered only the ALPN callback on the
  replacement, so the servername callback went away with the old context: from
  the first `reloadTls()` onwards every configured SNI host was served the
  *default* certificate and failed the handshake on a name mismatch, until the
  process restarted. Because the fault only appears after a reload it would
  surface in production long after deployment rather than in testing. The
  callback registration both paths need is now one helper (`installDefaultCbs`),
  so the initial build and the reload cannot drift apart again. (#355)
- TLS: per-host (SNI) certificates rotate on reload. `reloadTlsConfig` rebuilt
  only the default context, so every SNI host served the certificate it loaded
  at startup for the lifetime of the process and eventually served an expired
  one, with no API to rotate it short of a restart. `TlsConfig` now keeps each
  host's `TlsMaterial` alongside its host name and context, every per-host
  context is rebuilt from it on reload (so a bare `reloadTls()` re-reads the
  per-host files, the certbot pattern), and `reloadTls`/`reloadTlsConfig` take
  an `sni` override that replaces the per-host material wholesale, host set
  included, persisted only on success. The reload is all-or-nothing with the
  default context: one per-host certificate that fails to build rejects it and
  leaves everything as it was, rather than half-rotating or dropping a host back
  to the default certificate. The new contexts are published and the old ones
  released under `ctxLock`, which `servernameCb` now holds across its whole
  lookup, so a handshake can neither index a context array that disagrees with
  the host list it scanned nor have a context freed between the load and
  `SSL_set_SSL_CTX` (which up-refs what it is handed). The override reaches
  HTTP/3 as well: the loops used to be signalled with the cert/key paths alone
  and rebuilt their host contexts from the material the engine was configured
  with, so a host *added* through `sni` was served the default certificate over
  QUIC and every client that followed Alt-Svc failed on a name mismatch (the
  #374 bug again, for any host configured after startup), while a host removed
  from it kept being served its retired certificate over h3 for the life of the
  process. `CertReload` now carries the replacement set across to the loop
  threads as a serialised, GC-free blob published with the generation, and the
  QUIC reload installs it in the same all-or-nothing transaction as the default
  certificate, so the host set and the material are identical on both
  transports. An empty `sni` still means "keep what is configured" on either
  side; there is no spelling for "drop every host". (#356)
- TLS: a rejected certificate reload says why. `reloadTlsConfig` caught the
  exception carrying the only diagnostic that existed and returned a bare
  false, which `server.reloadTls` passed on with nothing written anywhere and
  no accessor to ask, so an operator whose certbot deploy hook failed could not
  tell an unreadable certificate from a mismatched key, a missing OCSP file or a
  rejected cipher string. Every false return now records the reason on the
  config and writes one `vortex: TLS reload failed: <reason>` line to stderr,
  matching the convention `applyQuicReload` already follows, so a hook that
  ignores the bool still leaves a trace. Read the reason back with
  `server.lastTlsReloadError` / `vortex.lastTlsReloadError` (present and
  constant under `-d:plainHttp`); a successful reload clears it. The reason is
  published and read under the short context lock, not the reload lock, so
  reading it from a health handler on a loop thread cannot stall that loop for
  the length of a rotation. (#378)
- HTTP/3: the ngtcp2 ossl crypto backend is initialized exactly once per
  process instead of once per QUIC engine. `ngtcp2_crypto_ossl_init` allocates
  an OpenSSL `ex_data` index and parks it in a library-level global, and is
  documented as a once-per-process, not-thread-safe initializer -- yet
  `vq_engine_new` ran it on every loop thread as the loops came up, all at the
  same time. Each extra call leaked an index, and while they raced a session
  configured under one index could be read back under another, which yields a
  null crypto context and a failed handshake: non-deterministic, only during
  startup of a `numThreads > 1` server, and indistinguishable from a flaky
  client. The initializer now runs under a `std::call_once` and every engine
  sees the same verdict, so a failure fails them all rather than leaving some
  loops on a half-initialized backend. (#357)
- HTTP/3: the shim's certificate loaders clear the context's existing chain
  before installing a new one, so an in-place certificate reload no longer
  grows what h3 clients receive. `SSL_CTX_use_certificate` does not touch the
  chain (unlike `SSL_CTX_use_certificate_chain_file`, which clears it first),
  and the PEM loader appended the new intermediates on top of the previous
  leaf's, as did the PKCS#12 loader's `SSL_CTX_add1_chain_cert` calls. After a
  CA rotated its intermediate, the next reload handed clients the new leaf
  together with the old, no-longer-valid intermediates -- rejected outright by
  strict clients, a larger handshake for the rest -- and the chain grew again
  with every subsequent reload. (#354)
- HTTP/3: a certificate hot reload now builds a complete replacement `SSL_CTX`
  and installs it only once every piece of material loaded and the key matches
  the certificate, so a refused reload leaves the engine serving exactly what
  it was serving before. It used to write into the live context, certificate
  first then key, with no validation and no rollback: OpenSSL's `ssl_set_cert`
  silently frees the existing private key when the new leaf does not match it,
  and `ssl_set_pkey` silently frees the existing certificate when the new key
  does not match, so an unreadable, missing or mismatched key left the loop's
  context holding one half of a pair and every later HTTP/3 handshake on it
  failed until the process restarted -- while the operator was told the old
  certificate was still serving. A cert-only reload was even reported as a
  success. The per-host (SNI) rebuild is part of the same transaction, so a
  failure anywhere leaves every context untouched, and the reload's failure
  reason now reaches the log line instead of generic text: the shim's context
  builder records which step failed plus whatever OpenSSL queued about it
  (`vq_engine_last_error`), and the same reason is appended to the "HTTP/3
  engine setup failed" line at startup. (#352)
- HTTP/3: a bare `reloadTls()` now rotates the HTTP/3 certificate too. The
  no-argument form means "re-read the configured material", which the TCP
  listener has always honoured, but nothing resolved it on the QUIC side: the
  loop handed the shim `readFile("")`, which raised, so the reload failed and
  was logged. That is the certbot pattern the project documents (renew in
  place, then `srv.reloadTls()`), so after a renewal HTTP/1.1 and HTTP/2 served
  the new certificate while HTTP/3 kept serving the one loaded at startup until
  it expired, at which point every h3 connection failed while the other
  protocols stayed healthy. The QUIC engine now keeps the material it was
  configured from -- cert/key paths, in-memory PEM, PKCS#12 bundle and the key
  passphrase -- and a reload with no paths rebuilds from it, re-reading any
  files, exactly as `reloadTlsConfig` does; what loads successfully becomes
  what the next bare reload re-reads. Explicit paths replace the configured
  source under the same rules as the TCP path, including refusing a one-sided
  reload against a PKCS#12-sourced certificate: a `keyFile` without a
  `certFile`, and now a `certFile` without a `keyFile` too, which cleared the
  bundle and left the key half with nothing to load, so it came back as a bare
  `certificate/key mismatch` instead of naming the one thing to change. For
  material configured as PEM bytes or PKCS#12 *bytes* there is nothing to
  re-read, so the rebuild is a correct no-op for the default certificate (a
  configured `pkcs12File` is re-read like any other path) and still refreshes
  the per-host files. (#353)
- TLS, HTTP/3: certificate validity (`notBefore` / `notAfter`) is now checked
  wherever material is installed -- at startup and on reload, on the TCP path
  (`buildTlsCtx`) and the QUIC path alike, default and per-host certificates
  both. Nothing checked it before: an expired certificate loaded cleanly and
  `reloadTls()` returned true, so a renewal hook racing a certbot symlink swap,
  or one pointed at `archive/` instead of `live/`, reported success while every
  new connection from that moment failed at the client with
  `certificate_expired`, masked until the in-flight ones turned over. The
  policy is a hard failure with no clock-skew allowance and no warning-only
  mode: startup raises `certificate expired at <notAfter>` or `certificate not
  valid until <notBefore>`, and a reload is rejected with the running
  certificate left serving. A time that cannot be read at all is refused too:
  `X509_cmp_current_time` returns 0 only on failure (it reports an exact
  equality as -1), and that 0 used to count as "inside the window", so a
  certificate whose `notAfter` OpenSSL's own `x509` command prints as `Bad time
  value` was installed on the strength of a comparison that never happened; it
  now fails with `certificate validity time could not be parsed`.
  **Behaviour change**: a server that previously started while serving an
  expired certificate now refuses to start. (#379)
  certificate left serving. A `notBefore`/`notAfter` that OpenSSL cannot parse
  at all is a rejection too (`certificate validity time could not be parsed`)
  rather than a pass: it is the one case where nothing is known about the
  window. **Behaviour change**: a server that previously started while serving
  an expired certificate now refuses to start. (#379)
- HTTP/3: TLS 1.3 session resumption now works across loop threads. Each loop
  builds its own QUIC `SSL_CTX` and OpenSSL mints a random ticket key per
  context, so a ticket was only decryptable by the loop that issued it -- while
  which loop receives a returning client's first datagram is decided by the
  kernel's SO_REUSEPORT hash over its new 4-tuple, which has nothing to do with
  the issuing loop. On an N-loop server roughly (N-1)/N of resumption attempts
  therefore fell back to a full handshake, invisibly: the connection succeeded,
  just a round trip slower, every time. The contexts stay per-loop (the
  per-loop certificate reload is built on that) and a process-wide ticket key
  is installed on every one of them, default and per-host, initial and rebuilt,
  alongside an explicit session-id context like the TCP path's. The key rotates
  hourly: the current key encrypts, the previous one still decrypts for one
  more lifetime with the ticket reissued under the new key, and any older name
  is refused and costs that client one full handshake -- so a disclosed key
  exposes at most two hours of resumed sessions instead of every session since
  startup, which is what nginx and envoy rotate for. The rotation is driven
  from the per-tick engine entry the loops already run, not only from the
  encrypt side of the callback: keyed off ticket traffic alone the hourly bound
  held only on a busy server, and a ticket minted at t=0 was still accepted at
  t=10h if no ticket had been issued in between. The TCP listener is unchanged
  and keeps OpenSSL's per-context key: nothing rotates it on a schedule, but it
  (and the TLS 1.2 session cache) is regenerated by every certificate reload,
  which invalidates every ticket issued before it -- so h3 resumption now
  survives a rotation where TCP's does not. 0-RTT early data is not offered on
  any protocol and is unaffected. (#382)
- TLS: an OpenSSL failure reason is now formatted into a buffer of its own, and
  the thread's error queue is cleared before each session is created, so the
  reason an operator reads belongs to the failure in front of them.
  `lastErrorMsg` formatted with `ERR_error_string(e, nil)`, which writes into
  OpenSSL's single process-wide `static char buf[256]` and is documented as not
  thread-safe. That was harmless while only the configuration path used it, but
  #388 exported it as `tlsLastErrorMsg()` and the accept path calls it from
  every loop thread, so two threads reporting a failure at the same moment could
  each be handed the other's message: a two-thread probe read 128 to 2,760 wrong
  messages per 400,000 samples, and none at all through
  `ERR_error_string_n` into a local buffer. `newTlsSession` also never cleared
  the queue, and `tlsHandshake` / `tlsRead` / `tlsWrite` leave their reason on
  it when a connection fails, so the accept path's `TLS session setup failed`
  line could name the failure of an *earlier* connection accepted on the same
  loop thread. `loadPkcs12` and `buildTlsCtx` now clear the queue on entry as
  the PEM loaders already did, so a rejected bundle, cipher string or protocol
  version is not reported with a leftover from unrelated OpenSSL work either.
  (#377, #388)
- TLS: a certificate-only `reloadTls(certFile = ...)` against material that came
  from a PKCS#12 bundle is rejected with a reason, the way the key-only case
  already was. The bundle carries both halves, so clearing the bundle fields for
  a lone certificate left no private key at all: the reload did fail, but its
  reason was `cannot read private key : cannot open:` -- the path and the OS
  reason both blank, naming neither the key nor the bundle. It is now refused
  before anything is built, with `a certificate-only reload cannot replace a
  PKCS#12 bundle: rotate certFile and keyFile together, or reconfigure with a
  new bundle`, and an empty key or bundle path reaching the loader anywhere else
  reports `no private key configured` rather than asking the OS to open `""`.
  (#377, #378)
- TLS: an SNI handshake no longer serialises every loop's accept path. The
  servername callback held the config's context lock across `SSL_set_SSL_CTX`,
  which in OpenSSL 3 is not a pointer store: it duplicates the entire CERT of
  the context it is handed (an allocation plus an up-ref per chain entry and per
  key slot) and frees the connection's old one. `acquireCtx` takes that same
  lock on every accept, so every accepted connection on every loop thread
  queued behind each SNI handshake's certificate duplication. The lock now
  covers only the host scan and an up-ref of the chosen context -- which is what
  keeps a concurrent reload from releasing it -- while the switch itself runs
  outside the lock and the callback's own reference is dropped straight
  afterwards. (#356)
- TLS: `tlsCipherList` and `tlsCipherSuites` are now enforced as the server's
  preference order. `SSL_OP_SERVER_PREFERENCE` (the same option bit OpenSSL < 3.5
  spelled `SSL_OP_CIPHER_SERVER_PREFERENCE`) was never set, so OpenSSL walked the
  *client's* list and took the first entry the server also allowed: the
  configured order was accepted, applied, and then silently inverted by any
  client that disagreed with it. An operator writing
  `"ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"` to prefer AES-256
  got AES-128 on every connection from every AES-128-first client. The option
  governs TLS 1.3 ciphersuite selection as well as TLS 1.2 cipher selection, and
  it is set on the QUIC context and every per-SNI context too, so HTTP/3 orders
  `tlsCipherSuites` the same way HTTP/1.1 and HTTP/2 do. The lists are still
  allow-sets: a client that cannot do the preferred entry still connects on
  another one.

  Three things about that policy, stated plainly rather than discovered later. On
  OpenSSL 3.5+ (the project minimum) the same option also makes ECDH group, TLS
  1.2 curve and signature-algorithm selection follow the server's order; the
  server's group list is OpenSSL's default unless configured, and a client key
  share for the server's preferred group is still used, so no extra round trip
  appears. With *both* lists empty the operator configured no policy, so
  `SSL_OP_PRIORITIZE_CHACHA` is now set as well: the order being imposed would
  otherwise be OpenSSL's own, and a client that offers ChaCha20-Poly1305 first is
  signalling that it has no AES hardware, so it keeps ChaCha instead of being
  moved onto software AES, which is what Go's `crypto/tls` and the
  BoringSSL-based servers do by default. Writing either list withholds that
  courtesy, because then the order is a policy statement a ChaCha-first client
  must not be able to reorder; QUIC never sees `tlsCipherList`, so an operator
  who sets only that one gets strict server order on TCP while HTTP/3, which has
  no TLS 1.2 to order, keeps the courtesy. And the per-SNI bit is defence in
  depth only: `SSL_set_SSL_CTX` does not re-read options, so an SNI connection is
  governed by the option word copied from the default context. (#375)
- TLS: a `tlsCipherList` whose first TLS 1.2 suite is on the RFC 7540 Appendix A
  blacklist is now rejected at startup (and on `reloadTls`, and for every per-SNI
  context) with the suite named and what to do about it. Enforcing the server's
  order created this footgun: vortex only ever checked that OpenSSL *accepted*
  the cipher string, and a CBC-first list used to be rescued by every real
  client's own AEAD-first preference, but the server now imposes it, so HTTP/2
  was negotiated on a forbidden cipher and browsers failed the connection with
  `INADEQUATE_SECURITY`. The screen inspects only the suite that would actually
  be chosen, so an AEAD-first list with CBC fallbacks further down is accepted,
  and it is skipped when the configured version range excludes TLS 1.2 or the
  context does not offer `h2`. There is no QUIC counterpart: QUIC is TLS 1.3
  only and every TLS 1.3 suite is AEAD. (#375)

### Changed

- What may need a look when upgrading, each described under Fixed:
  - `ws.onDrain` is called once more when a WebSocket is gone, after `onClose`, if an async
    handler or `ws.doAsync` body of it still runs. `ws.isAlive` is false and
    `ws.bufferedAmount` 0 then. (#585)
  - Over HTTP/3, a client's reset of its side of a stream ends a request that is not being
    answered yet, for `onDisconnect` and `maxResetStreams` too. (#563)
  - A client's close frame is answered once the messages before it are handled, which may
    be later than before, up to `wsPongTimeout` seconds after the last progress. A body
    that sends for as long as the client is there should ask `ws.isAlive`, which is false
    meanwhile. If you call `ws.close` or `ws.abort` then, `onClose` still gets the
    client's code. (#585)
  - An async handler gets the WebSocket messages that arrived before it began its
    `ws.messages` or set `ws.onMessage`, which were dropped. (#586)
  - `ws.onClose` reports 1011, not 1006, for an HTTP/1.1 client that did not answer the
    keepalive ping, as it did over HTTP/2 and HTTP/3. (#589)
  - `ws.onClose` runs after the `ws.send` or `ws.close` that ended the WebSocket has
    returned, not inside it, and `ws.isAlive` is false from the moment that
    a WebSocket is closing, not only once it is gone. (#588)
  - A request with a body of more than 32 KB, or a compressed one, waits while the handlers
    of its HTTP/2 or HTTP/3 connection hold more than 8 MB of bodies. Raise `h2ConnWindow`
    and `h3ConnWindow` if a proxy sends many large uploads to slow handlers over one
    connection. (#546)
  - An HTTP/2 or HTTP/3 request is refused, to be sent again, if the header fields of all
    open requests of its connection take over 12 KiB for each of `maxConcurrentStreams`.
    (#569)
  - An unknown method is answered 501 over HTTP/2 and HTTP/3 too, no longer with a reset.
    (#572)
  - A negative value is refused at start for every numeric setting, a negative
    `writeTimeout` or `wsPingInterval` included: 0 turns those off. (#553)
  - `Forwarded` from a trusted proxy is ignored unless `forwardedHeaders` is set to it, and
    the last `X-Forwarded-Host` / `-Proto` value counts, not the first. (#552)
  - `req.clientIp` never has a port or brackets, whatever the proxy writes; lines of
    `X-Forwarded-For` after the first count, in `req.forwardedFor` too. (#552)
  - An HTTP/1.1 request is answered 400 if its `Host` is not a host and port, if its
    target does not start with `/`, or if its `Transfer-Encoding: chunked` has a
    parameter. (#555)
  - An absolute-form target, `GET http://host/path`, now reaches the route `/path`. Its
    host replaces `Host`, in `req.host` and `req.headers`. (#555)
  - The router answers `OPTIONS *` with 204 itself. A route like `/*` no longer gets it.
    (#555)
  - An HTTP/2 or HTTP/3 request is reset if its `host` names another target than its
    `:authority`, or if either has a port that is no number. (#545)
  - `req.url` has only a path and a query, never a host or an anchor. `req.url.path` keeps
    a leading `//` and a `#`: do not redirect to it without a host of your own in front.
    (#550)
  - `staticHandler` answers 404 to a path with a `.` or `..` segment or an escaped `/`,
    which it resolved. Links to files must be written without them. (#550)
  - On macOS `staticHandler` answers 404 also to a name in other upper and lower case, or
    in another Unicode form, than on the disk, as it always did on Linux.
    (#550)
  - `req.json` and `parseClientJson` raise `JsonParsingError` for all that is not strict
    JSON: comments, a comma behind the last element, `01`, a NUL character, text that is
    not UTF-8. (#571)
  - `req.form` raises `FormLimitError` for an urlencoded body with over 10,000 fields and
    one more for every 16 bytes. Catch it to answer 413; uncaught it is a 500. (#551)
  - `req.form` and `req.query` have no empty field for nothing between two `&`.
    (#551)
  - In a multipart part the first `name`, the first `filename` and the first header of a
    name count, not the last. (#573)
  - A multipart `name` or `filename` has the escapes `\"` and `\\` decoded, and a part with
    only a `filename*` is in `req.files`, no longer in `req.form`. (#573)
  - `res.headers["Vary"] = v` adds to the `Vary` that is there, and so does one passed to
    `res.send`. Call `res.headers.del("Vary")` first to replace it. (#583)
  - `cors()` with a plain `*` sends its headers with every response, also to a request
    without an `Origin`. Otherwise every response has `Vary: Origin`. (#583)
  - With `compress`, responses that go out uncompressed have `Vary: Accept-Encoding` too,
    if another client would get them compressed. (#584)
  - A conditional request with a date in the RFC 850 or asctime form is no longer taken for
    an unconditional one, so it may get a 304 or 412. (#549)
  - `close()` and `waitFor()` return at once in a handler, a `blocking:` body or a hook.
    There `close()` only asks the server to stop: call `close` or `waitFor` on another
    thread as well, which frees it. (#576)
  - After `close()`, `reloadTls` returns false, and `lastTlsReloadError` says that the
    server is closed. (#576)
  - With an async adapter `start` raises if there are fewer free file descriptors than the
    event loops take: 3 for each on Linux (4 with chronos 4.6), 5 to 7 on macOS. Raise
    the limit (`ulimit -n`) or lower `numThreads`. (#547)
  - Over HTTP/1.1 too, an async handler that returns without `res.finish` leaves its
    streamed response open; before, that cut it. (#581)
  - Over HTTP/1.1 such a response ends, as if the client had left, once the client has
    closed its side and nothing has been written for `writeTimeout`. A request that is
    not answered yet gets a `503` then, or after a longer `responseTimeout`. Not while
    its async handler or a `blocking:` body runs or `onBody` waits for the body, nor
    for `text/event-stream`: send heartbeats there. So a client that closes its sending side alone is lost to an
    answer that a detached task, a timer or another thread takes longer for. With
    `writeTimeout = 0` it stays until it is answered. (#582)
  - `res.send`, `res.sendHead` or an exception right after `res.sendFile` no longer
    replaces the file, and `res.ended` is true from that call on. To answer something
    else, decide before it. (#578)
  - Middleware that sets `res.headers` after the handler has run is too late for a
    `sendFile`, as it always was for a `send`: set them before. (#578)
  - Over HTTP/1.1 `res.onDrain` before `sendHead` no longer waits for the head: with
    nothing queued the callback runs on the next pass of the loop, as over HTTP/2 and
    HTTP/3. A producer that sends the head later has to register again, or after it.
    (#574)
  - Over HTTP/1.1 a client that closes only its sending side looks like one that has
    left. A handler that waits by registering `res.onDrain` again and again without
    writing, or a body sink again and again after the body, is called every 10 ms then,
    after the first 16 calls, and for `writeTimeout` at most. (#574)
  - `return` in a `res.stream`, `res.withSse` or async `req.stream` block ends the
    response in full. To cut it, raise or call `res.abort()`. (#577)
  - `GET https://host/path` over plaintext HTTP/1.1 is answered 421, unless the peer is in
    `trustedProxies`. (#570)
  - `res.write` returns false also to give other connections a turn, and `onDrain`
    follows at once; `ws.bufferedAmount` may be above 0 for a client that keeps up.
    (#502, #505)
  - `await res.write` and `drained()` raise `RequestGoneError` once the client has left.
    (#479)
  - `setCookie` raises `ValueError` for a `;` or a control character. (#496)
  - A WebSocket callback that raises closes its WebSocket with 1011. (#455)
  - Compressed responses have a weak `ETag` and no `Accept-Ranges`. (#490)
  - Timeouts never fire early, and may be up to 2 s late. (#458)
  - `responseTimeout` and `keepAliveTimeout` now work over HTTP/2 and HTTP/3 as well.
    (#457, #473, #482)
  - Requests and WebSocket handshakes that break their RFC are refused more strictly.
    (#465, #488)
  - A second server on a port that the process already serves is refused. (#501)
  - `--mm:refc`, and `--mm:orc` on 32 bit targets, no longer compile. (#489, #523)
  - The new checks cost some CPU for each request: about 11 to 16% more instructions
    for the smallest ones.
- Small HTTP/2 responses cost much less CPU: a server that `res.send`s a few bytes
  per request answers 40% (Linux) to 80% (macOS) more of them. That undoes the
  slowdown that came with the write scheduler of 0.5.0, and more. Such a response is
  written at once when no other stream is waiting, and is queued as before when one
  is, so the order and the fairness between streams stay the same.
- On an async streaming route `Expect: 100-continue` is answered by the first
  `req.read()` that has to wait for the client, no longer as the handler starts.
  A handler can check a token over an `await` and refuse the upload before any of
  it is sent, as a sync handler already could. `bodyTimeout` does not run until the
  client has been asked for the body. `res.sendHead` with a 2xx status asks for it
  too. After any other status the client may not send it, so a read then ends at
  once with `req.bodyComplete` false, unless some of it had been sent. (#428)
- An exception that escapes application code is now one line on stderr when no
  `onError` hook is set. Most were dropped without a trace: only the 500 showed
  that something had failed. (#430)
- The `ETag` that `res.sendFile` and `staticHandler` make for a file includes the
  nanoseconds of its modification time, so a file rewritten within one second is
  no longer answered with a stale 304. Clients fetch each file once more after the
  upgrade. (#429)
- HTTP/2 and HTTP/3 answer 413 for a request body over `maxBodySize`, as
  HTTP/1.1 does, instead of resetting the stream. (#429)
- An awaitable `req.blocking(...)` called once the response is complete (after
  `res.send`, `res.finish`, `res.abort` or `res.sendFile`) now always raises
  `RequestGoneError`, with `answered` true even if the client leaves before the
  rest is out, and its body never runs. Before, whether it ran depended on the
  protocol, the response's size and timing, and over HTTP/2 and HTTP/3 it
  could run against an empty request. Left uncaught this is logged, as the work
  is dropped: do it before answering, or on a thread of your own. A response
  still open (`sendHead`, `req.blocking`, `write`) is unaffected, and so is the
  sync, terminal `req.blocking:`. (#433)
- Intel macOS now has limited support. Apple dropped Intel x86_64 in macOS
  Golden Gate, and Homebrew's Intel formulae (OpenSSL, ngtcp2, nghttp3) build
  from source, which ran past the CI job budget, so CI tests macOS on Apple
  Silicon only. The `/usr/local` Homebrew prefix is still searched, but nothing
  verifies it. See TESTING.md.

- OpenSSL is now linked rather than dlopened: `transport/tls.nim` and
  `hwcrypto.nim` bind their symbols at link time, from the same libssl and
  libcrypto that ngtcp2's crypto library links, so a process can no longer end
  up with two OpenSSLs (the old macOS load pattern tried Homebrew's
  `/opt/homebrew/opt/openssl@3` first even when the build had linked another
  OpenSSL). The `-d:sslLibName` / `-d:cryptoLibName` overrides are gone with the
  dlopen; point pkg-config at the OpenSSL to use instead. A notarized macOS app
  (hardened runtime with library validation) must therefore bundle and sign
  its OpenSSL or carry the `com.apple.security.cs.disable-library-validation`
  entitlement: there is no LibreSSL fallback, which never had the QUIC API
  anyway. Developer scripts that injected `-I/opt/homebrew/include
  -L/opt/homebrew/lib` (`conformance/tls/run.sh`, `.checkmate.toml`) or extra
  `-l` flags (`conformance/h3load/ngtcp2_smoke.sh`) no longer do.

- An async handler's loop-thread `res.send` that answers a request after the
  handler has suspended now ends the request at the `send`, not when the
  handler returns: the connection moves on to the next request at once, and the
  handler's later calls on `res` are no-ops. (#412)
- WebSocket: frames sent from an `onMessage` handler, or by a worker's burst
  through the outbox, are written to the socket once per batch instead of once
  per message (`Connection.flushHold`), and HTTP/1 frames are serialized
  straight into the connection buffer. Inbound frames reuse one payload buffer
  per loop thread, are unmasked 8 bytes at a time, and reach the handler with no
  extra copy. The outbox wakes the loop only on the empty-to-nonempty
  transition. Echo throughput with several messages in flight is roughly 9x in
  a local micro-benchmark. (#333, #336, #337, #338)
- HTTP/2: after the socket drains, the write loop refills from the scheduler and
  keeps writing (up to 16 refills per pass) instead of returning to the selector
  after every 64 KiB. `res.write` on a stream with an empty backlog emits DATA
  straight from the caller's buffer and parks only what flow control refuses;
  writes in one frame batch or outbox batch are flushed once. The deadline
  policy reads maintained counters instead of scanning the stream table on every
  input event. (#332, #334, #339)
- `sendFile` over HTTP/2 dispatches the next disk read before writing the chunk
  that arrived, so the read overlaps the write instead of idling the socket. (#340)
- `writeTimeout` now defaults to 30 s (was 0, off), matching `bodyTimeout`, so a
  slow-reading client that stops draining a response is reaped out of the box.
  It is idle-style (re-armed on every partial write), so a response that keeps
  moving is never cut off; set it to 0 to restore the old behaviour. The
  `maxHeaderCount` limit is documented as answering 431, not 400, and as
  HTTP/1 only. (#249)

## [0.5.0] - 2026-09-24

### Added

- Worker-pool load shedding: `maxBlockingQueue` (default 0 = unbounded) caps the
  number of `blocking:` tasks that may wait for a free worker. Once every worker
  is busy and the queue is at the cap, new `blocking:` dispatches fail fast with
  `503 Service Unavailable` (the synchronous `blocking:` template) or raise
  `PoolSaturatedError` in the awaitable `req.blocking(...)` form, instead of
  queuing without bound behind slow/stuck work. `blocking:` bodies should do
  bounded work and carry their own timeouts.
- Bounded, non-hanging shutdown: `close`/`waitFor` now wait at most
  `shutdownHardTimeout` seconds (default `shutdownGrace + 5`) for the event loops
  and workers to finish, then **detach** any thread still inside a
  never-returning `blocking:` handler and return, intentionally leaking only what
  that thread references. Nim cannot cancel a running thread, so this mirrors
  Go's `Server.Shutdown(ctx)` returning on its deadline and tokio's
  `Runtime::shutdown_timeout` abandoning stuck blocking threads: a misbehaving
  handler can no longer wedge `close()` forever.
- `writeTimeout` config (seconds, 0 = off, default off): closes a connection
  whose socket stays unwritable with output pending for that long, bounding a
  slow-reading client that never drains its response (a slow-read DoS the
  read-side `bodyTimeout` did not cover). Idle-style: re-armed on send progress,
  so a legitimately long streamed response is never cut off.
- Trailers, both directions, shaped like `req.headers` / `res.headers`.
  `req.trailers` is a read-only view of the header fields a client sent after a
  chunked (HTTP/1.1) or streamed (HTTP/2, HTTP/3) request body:
  `req.trailers["checksum"]` ("" if absent), `"x" in req.trailers`, and
  iteration, populated once the body has fully arrived. `res.trailers` sets the
  trailers emitted after a streamed response body (`res.trailers["X-Checksum"]
  = digest`); `res.finish` sends them as the chunked trailer section on
  HTTP/1.1 or a trailing `HEADERS` section on HTTP/2 and HTTP/3. Previously
  received request trailers were discarded and there was no typed response-side
  API.
- HTTP/2 per-connection write scheduler with RFC 9218 extensible
  prioritization. Concurrent streams are now served from a ready queue one
  `DATA` frame at a time instead of draining one stream fully before the next,
  with 8 urgency levels (lowest urgency first). Within a level, *incremental*
  streams interleave round-robin and non-incremental streams are delivered one
  at a time. Clients signal via the `Priority` request header (`u=N, i`) or a
  `PRIORITY_UPDATE` frame (one arriving ahead of the stream's `HEADERS` is
  buffered, capped); `res.setPriority(urgency, incremental)` overrides the
  client signal server-side. `SETTINGS_NO_RFC7540_PRIORITIES=1` is advertised.
  Bounded by the connection send window and the write-buffer cap, so no stream
  buffers a whole response in memory. On the fairness micro-benchmark (64
  concurrent 2 MiB streams, constrained windows) p99 completion fell from
  1006 ms to 77 ms with throughput and RSS unchanged. `nimble fairness` runs it.
  No-op over HTTP/1.1 and HTTP/3 (nghttp3 owns its own scheduling).
- OCSP staple rotation at runtime: `reloadTls(ocspFile = ...)` or
  `reloadTls(ocspResponse = derBytes)` swaps the stapled response without a
  restart (an unreadable explicit path rejects the whole reload, like a bad
  cert), `reloadTls(clearOcsp = true)` drops it, and a bare `reloadTls()`
  re-reads a configured `ocspFile` best-effort so a certbot-style renewal picks
  up a refreshed staple. Previously the staple was frozen at startup. SNI
  contexts and HTTP/3 still do not staple.
- `maxResetStreams` now also applies to HTTP/3: a per-connection rapid-reset
  budget (CVE-2023-44487 class) tears the QUIC connection down with
  `H3_EXCESSIVE_LOAD` once a client's `RESET_STREAM` churn exceeds it.
- `PoolSaturatedError` (raised by the awaitable `req.blocking(...)` when
  `maxBlockingQueue` is hit) and `res.setPriority` are new public API.
- Test infrastructure: a reverse-proxy interop suite (`nimble proxy`, nginx /
  Caddy / HAProxy in front of the origin over h1/h2/h3, incl. a PROXY-protocol
  check), a Dockerized cross-language benchmark suite (`nimble bench*`, vortex
  vs Go vs Rust via the navi client), a chaos sidecar for the stress soaks
  (`VORTEX_CHAOS`: slow readers, drip-fed and stalling uploads, idle and
  vanishing clients, with an open-fd leak check), and a `methods` workload.

### Changed

- `res.finish` no longer takes a `trailers` argument; set response trailers via
  `res.trailers` before calling `res.finish()` instead. (Migration:
  `res.finish({"X-Checksum": v})` becomes `res.trailers["X-Checksum"] = v;
  res.finish()`.)
- Graceful shutdown now performs the RFC-standard two-step GOAWAY drain on both
  HTTP/2 and HTTP/3 (matching Go/Node): an initial `GOAWAY(2^31-1)` "shutting
  down" notice so in-flight and racing streams still complete, followed by the
  final `GOAWAY(last-accepted-id)` cutoff. `maxConnections` now also caps
  concurrent HTTP/3 (QUIC) connections.

- HTTP/1.1 request methods are matched case-sensitively (RFC 9110 9.1): a
  mis-cased method such as `delete /x` is now a `501` like on HTTP/2 and
  HTTP/3, instead of dispatching the handler. Over HTTP/2 an unknown or
  non-token `:method` (previously silently mapped to `GET`) and any `CONNECT`
  request are rejected; this server does not tunnel.
- Handler-supplied framing and hop-by-hop headers (`Content-Length`,
  `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `Proxy-Connection`)
  are dropped from responses and trailers on all three protocols; the codec
  generates its own framing. Previously HTTP/1.1 echoed them (a second
  `Content-Length`, or `Transfer-Encoding` alongside `Content-Length`, that a
  downstream intermediary reads as smuggling) and HTTP/2 and HTTP/3 encoded the
  connection-specific ones verbatim.
- A plaintext HTTP/1.1 connection that closes after a response now always
  linger-closes (`shutdown(SHUT_WR)` then drain) instead of a bare `close()`,
  so a slow-reading peer never sees a `RST` discard the untransmitted tail of
  the response (a truncated ~4 KiB echo behind Caddy under load).
- `Expect: 100-continue` from an HTTP/1.0 client is ignored (RFC 9110 10.1.1)
  instead of eliciting an unsolicited `100 Continue`.
- Signed-cookie HMAC and the WebSocket `Sec-WebSocket-Accept` SHA-1 run through
  OpenSSL EVP (hardware SHA-NI / ARMv8 crypto) in TLS builds; output is
  byte-identical so existing signed cookies keep verifying. The pure-Nim paths
  (nimcrypto, the bundled SHA-1) remain the fallback under `-d:plainHttp`.
- Streamed file downloads (`res.sendFile`) read 256 KiB per hop (was 128 KiB)
  with a two-chunk read-ahead so disk and socket I/O overlap; file-chunk
  buffers come from a loop-owned pool (no per-chunk cross-thread allocation)
  capped at 16 idle buffers per loop. The per-connection streaming write
  high-water drops from 256 KiB to 64 KiB, and a closed connection frees its
  read/write buffers instead of pinning peak capacity for the server's life.
- `validateConfig` names the offending field and value in its error instead of
  a bare "settings must not be negative".

### Fixed

- HTTP/1.1 use-after-free: an awaitable `req.blocking` on a keep-alive
  connection could decrement the connection pin twice (once for the response,
  once for the task completion) and, with a pipelined follow-up request, release
  a different request's pin -- letting the receive buffer be reallocated under a
  running worker. The pin is now released exactly once, by the task completion.
- HTTP/2 slowloris hold-open: a connection with a stream still awaiting the
  client's request head/body (no `END_STREAM`) had its read deadline cleared, so
  a silent client held it forever. Such a stream is now bounded by `bodyTimeout`
  (a stream the client has finished while the server streams a long response is
  excluded, so SSE/downloads are unaffected).
- HTTP/3 graceful shutdown now actually transmits the final `GOAWAY` and a
  `CONNECTION_CLOSE` on a clean close: previously the connection was freed in the
  same pass that queued them, so neither reached the wire and peers waited out
  their idle timeout.
- HTTP/3 now replies to an unsupported QUIC version with a Version Negotiation
  packet (RFC 9000 6.1) instead of dropping the datagram.
- The accept loop no longer busy-spins at 100% CPU on `EMFILE`/`ENFILE` (fd
  exhaustion): it backs off and re-arms the listener, mirroring Go's handling of
  temporary accept errors.
- Graceful shutdown blocked by a `blocking:` handler that never returns now logs
  a clear diagnostic (Nim cannot safely cancel a running thread, so such a
  handler still blocks shutdown; the wedge is now visible instead of silent).
- HTTP/2 `sendFile` over a small peer flow-control window (httpx, nghttp2
  clients) wedged at 0 bytes/s: the connection was pinned for every chunk read
  so the peer's `WINDOW_UPDATE`s were never processed mid-stream. Flow control
  is now processed while only file-chunk reads are in flight.
- HTTP/2 keep-alive: a connection serving one stream at a time (e.g. a client
  consuming SSE batches) was closed `keepAliveTimeout` seconds after it
  *opened* regardless of traffic, because the idle deadline was armed once and
  never refreshed. It is re-armed after every request, as on HTTP/1.1.
- HTTP/2 flow control: the advertised receive window is now enforced
  (`FLOW_CONTROL_ERROR` on overrun; previously a streaming route could buffer
  without bound), the first frame after the preface must be `SETTINGS`, a
  zero-increment `WINDOW_UPDATE` on an idle stream is a connection error, and a
  `PRIORITY` self-dependency is a stream error rather than a `GOAWAY` that kills
  every concurrent stream.
- HTTP/2 correctness review (#230-#240): a use-after-move in the compressed
  streaming `finish()` path (the stream table could be mutated under a captured
  pointer); deferred connection-window credit leaked on every abnormal stream
  end (a few client cancels drained the connection window and every later
  upload deadlocked); a parked `await res.drained()` producer stranded forever
  when the client disconnected mid-stream (its `finally` cleanup never ran);
  refused `HEADERS` (max streams, drain, self-dependency) skipped HPACK decoding
  and stream accounting so a `REFUSED_STREAM` degraded into connection
  teardown; `maxControlFrames` bypasses (uncharged PING ACK / GOAWAY / unknown
  frames / closed-stream `WINDOW_UPDATE` and `DATA`, `SETTINGS` charged per
  frame not per entry, budget reset on every request) closed and `RST_STREAM`
  is no longer sent on idle stream ids; a connection whose peer absorbed the
  initial window then went silent while the server owed response bytes pinned
  its slot forever and is now reaped via `bodyTimeout`; a declared
  `content-length` is reconciled against `DATA` received on streaming routes
  (stream `PROTOCOL_ERROR` on mismatch, an upstream-desync vector); trailer
  names and values are validated (CR/LF/NUL injection through `req.trailers`);
  trailers without `END_STREAM`, `HEADERS` on a half-closed stream, and
  `HEADERS` racing a server early-close are stream-level errors instead of
  connection errors (h2spec 5.1 cases stay connection errors); frames on
  even (server-push space) stream ids are rejected; a synchronous response
  produced while resuming buffered input after a `blocking:` task is flushed;
  the encoder emits the HPACK dynamic-table-size update after the peer lowers
  `SETTINGS_HEADER_TABLE_SIZE`; WebSocket-over-h2 no longer `RST_STREAM`s a
  merely slow peer; a short `GOAWAY` is a `FRAME_SIZE_ERROR`; field values with
  leading or trailing whitespace are rejected.
- HTTP/2: a connection error raised while growing the receive buffer (e.g. a
  frame larger than `SETTINGS_MAX_FRAME_SIZE`) left the queued `GOAWAY` unsent
  and the socket open until the peer's timeout (h2spec 4.2). Pending output is
  flushed before unwinding. A deferred worker apply (outbox message, sendFile
  chunk) racing HTTP/2 teardown under a client abort could dereference freed
  codec state and crash the loop thread; the codec entry points now degrade to
  the documented no-op. Tearing down a connection with a parked file-chunk read
  no longer pins the connection being freed.
- HTTP/1.1 review fixes (#243-#257): the receive buffer is bounded to
  `maxHeaderSize` while parsing the head (a header flood without a terminating
  blank line pinned up to `maxHeaderSize + maxBodySize` per connection);
  `res.informational` / `res.earlyHints` header names and values are sanitized
  (CRLF response splitting); a streamed response opened with
  `sendHead(contentLength = N)` that writes a different number of bytes now
  closes the connection instead of desyncing the next keep-alive response.
- HTTP/1.1 framing conformance with Go and llhttp: more than one
  `Transfer-Encoding` field line is rejected (a TE-desync / smuggling vector),
  `gzip, chunked` is framed as chunked instead of `501` (only a coding list
  without a final `chunked` is unsupported), framing / routing / control field
  names are dropped from the trailer section so they can never reach
  `req.trailers`, and chunk-extension bytes carrying C0 controls or a bare CR
  are rejected.
- HTTP/1.1 async streaming uploads (`await req.read`) buffered whole request
  bodies: the loop read every connection's body far faster than the handler
  consumed it, so the streamupload soak (96 concurrent 64 MiB uploads) pinned
  ~1.3-1.5 GB RSS and was OOM-killed. Delivered-but-unacked bytes now apply
  socket-level backpressure (high/low water marks, TCP does the rest); RSS on
  that soak drops to ~480 MB. Sync auto-ack handlers are unaffected.
- HTTP/3 with PKCS#12-only TLS material advertised h3 via `Alt-Svc` but every
  QUIC handshake failed: the bundle was never forwarded to the QUIC context,
  which also accepted a certless context. It is forwarded and the context fails
  closed. A failed HTTP/3 setup is now logged instead of silently leaving a
  bound-but-unpolled UDP socket.
- HTTP/3 `res.trailers` were dropped on send and request trailers were never
  delivered (nghttp3's trailer callbacks were unregistered); both now work over
  HTTP/3. The final `GOAWAY` narrowing the accepted-stream range is issued on
  graceful shutdown (RFC 9114 5.2).
- HTTP/3 QUIC flow control leaked the shared connection window: buffered
  request bodies were never credited back, consumed WebSocket tunnel bytes were
  not credited, and a streaming body the handler never read was not credited at
  teardown. After ~4 MiB of cumulative body bytes on a long-lived connection
  the peer stalled flow-control-blocked and the connection closed with
  application error code 1 (the direct-h3 `requests` and `ws` soaks). All three
  paths credit correctly. `maxBodySize` is now enforced on buffered HTTP/3
  bodies: an oversized body is reset with `H3_MESSAGE_ERROR` immediately
  instead of stalling until the idle timeout.
- HTTP/3 review fixes (#250-#257): a single `onBody` EOF on normal completion
  (a raw consumer got a spurious second `last=true`); the configured
  `maxHeaderSize` is advertised to nghttp3 as `max_field_section_size`
  (previously unlimited); connections in the draining period after a
  peer-initiated `CONNECTION_CLOSE` are reaped instead of living until the idle
  timeout (a connection-slot leak); a rejected accept is honored; a parked
  `await res.drained()` producer is woken on stream or connection teardown;
  per-connection un-dispatched buffered request-body memory is capped at
  `max(h3ConnWindow, maxBodySize)` (mirroring HTTP/2); inbound trailers,
  outbound response headers / trailers and `content-length` get the same
  validation as HTTP/2, and a declared length is reconciled against `DATA`
  received.
- WebSocket: the 64-bit extended frame length is parsed into `uint64` before
  the `maxWsMessageSize` check (latent on 64-bit targets).
- Graceful shutdown could orphan an in-flight async `req.blocking` future when
  the response and task completion landed in the shutdown window, leaking the
  suspended continuation (a rare valgrind CI flake). The drain now waits for
  outstanding async-blocking completions.
- Worker-pin accounting: a refused `sendFile` chunk read under a saturated
  pool left a pin counter permanently skewed, a raising chunk reader's fallback
  `500` released the wrong counter, and a reused worker could drop an awaitable
  body's send. The pins are now typed per kind with explicit release ownership
  and asserted on the loop thread. Under load shedding a refused mid-stream
  file-chunk read now aborts the streamed response cleanly (the client sees a
  cut-short transfer) and returns its buffer instead of stalling until timeout.
- The worker pool is shut down before its outboxes are freed on both the clean
  and the startup-unwind teardown paths (Helgrind flagged the race).

### Security

- Request smuggling / response splitting hardening across the three protocols:
  duplicate `Transfer-Encoding` rejection, strict RFC 9110 `1*DIGIT`
  `Content-Length` grammar (no `+`/`-`/underscore forms, no duplicate-differing
  values) shared by h1/h2/h3, content-length reconciliation on HTTP/2 and
  HTTP/3 streaming routes, handler framing / hop-by-hop headers filtered from
  responses, CRLF sanitization of 1xx interim responses, and trailer field
  validation. See Changed / Fixed above for the individual items.
- HTTP/2 denial-of-service budgets: the `maxControlFrames` bypasses are closed,
  the per-connection un-dispatched buffered request-body memory is capped at
  `max(h2ConnWindow, maxBodySize)` (was up to `maxBodySize x maxConcurrentStreams`,
  ~2 GiB at defaults), a peer that absorbs the send window and goes silent is
  reaped, and a slow reader that never drains its response can be bounded with
  `writeTimeout`.
- HTTP/3 denial-of-service: `maxResetStreams` rapid-reset budget, the same
  buffered-body cap as HTTP/2, `max_field_section_size` advertised, and
  draining connections reaped.
- The bounded gzip/brotli/zstd request-body decode loop (decompression-bomb
  cap) and the zlib FFI bindings are now single shared implementations instead
  of three copies that could drift.

## [0.4.0] - 2026-08-29

### Added

- Request-side cookie parsing: `req.cookies[name]` reads an incoming cookie
  (a view matching the `req.headers[name]` shape; "" when absent), and
  `req.cookies.all(name)` iterates every value. Names are case-sensitive
  (RFC 6265), and all `cookie` header fields are scanned so cookies that HTTP/2
  and HTTP/3 split across several fields are recombined. On a duplicate name,
  `[]` returns the first occurrence (RFC 6265 §5.4 most-specific-path first), the
  safer pick against cookie shadowing; `all` exposes every value for detection.
  A single matched pair of surrounding double quotes is stripped from a value
  (RFC 6265 §4.1.1); interior/unbalanced quotes and any other encoding are left
  as-is.
- Forms and file uploads. `req.form` returns the submitted form fields from an
  `application/x-www-form-urlencoded` body OR the text parts of a
  `multipart/form-data` body (RFC 7578), and `req.files` returns the uploaded
  files. Both are shaped like `req.headers`: `req.form["email"]` is the first
  value ("" if absent), `req.files["avatar"]` is the first `UploadedFile`
  (`.filename`/`.contentType`/`.content`; raises `KeyError` if absent, so check
  `"avatar" in req.files` first), each with `in` and iteration. `req.mediaType`
  exposes the Content-Type media type without parameters.
- Content negotiation: `req.accepts`, `req.acceptsLanguage`, and
  `req.acceptsCharset` choose the best of the server-offered values against the
  corresponding `Accept*` header, honoring q-values and wildcards (`type/*`,
  `*/*`, and language prefix ranges). Returns "" if none is acceptable, or the
  first offer when the client sends no such header.
- CORS middleware: `cors(initCorsOptions(...))` (register with `app.use`) sets
  the `Access-Control-*` headers for allowed origins and answers preflight
  `OPTIONS` requests directly with 204 (403 for a disallowed origin). Supports a
  wildcard or exact-allowlist of origins, credentials, exposed headers, and
  Max-Age.
- Signed (tamper-proof) cookies: `setSignedCookie(name, value, secret, ...)`
  writes an HMAC signed value and `req.cookies.signed(name, secret)` returns it
  only if the signature verifies (constant-time), else `none`. The HMAC hash
  defaults to SHA-256 and is selectable via `CookieMac` (`macSha256`/`macSha512`/
  `macSha1`). Signing uses nimcrypto (pure Nim), so it works in every build mode
  including `-d:plainHttp` (no OpenSSL). This is integrity, not confidentiality.
  `sign`/`verify` are exported for other uses. Adds a `nimcrypto` dependency.
- Router: an unhandled `OPTIONS` on a known path is now answered automatically
  with a 204 and an `Allow` header (an explicit `options` handler still wins;
  `OPTIONS` is also added to the `Allow` header on 405 responses).
- Cookie attributes: `setCookie` gains `expires` (an absolute IMF-fixdate,
  alongside Max-Age), `partitioned` (CHIPS), and a name `prefix`
  (`cpSecure`/`cpHost`) that prepends `__Secure-`/`__Host-` and forces the
  attributes the browser requires (`__Host-`: Secure, Path=/, no Domain).
- Redirects: `res.redirect(location, preserveMethod = true)` sends 307/308
  (method and body preserved), in addition to the default method-droppable
  301/302.
- `req.serveContent(res, body, contentType, etag, lastModified, cacheControl)`
  serves an in-memory body with full conditional-request handling (If-Match /
  If-Unmodified-Since → 412, If-None-Match / If-Modified-Since → 304, If-Range)
  and byte ranges (206 for one range, `multipart/byteranges` for several, 416),
  the analog of Go's `http.ServeContent`. The static-file handler also honors
  If-Match / If-Unmodified-Since.
- Trusted forwarded-header resolution. Behind a reverse proxy, `req.scheme`,
  `req.host`, `req.isSecure`, and `req.clientIp` reflect `X-Forwarded-Proto` /
  `-Host` / `-For` and RFC 7239 `Forwarded` — but only from a peer in the new
  `trustedProxies` setting (ignored entirely otherwise, so a direct client can't
  forge them). `req.clientIp` peels only trusted hops. Also
  `req.forwardedProto` / `req.forwardedHost` / `req.fromTrustedProxy`.
- 103 Early Hints: `res.earlyHints(links)` (RFC 8297, `Link` preload/preconnect)
  and the general `res.informational(code, headers)` send a 1xx response ahead
  of the final one (HTTP/1.1 and HTTP/2; a best-effort no-op over HTTP/3 for now).
- Configurable HTTP/2 and HTTP/3 receive (upload) flow-control windows:
  `h2StreamWindow` / `h2ConnWindow` (default 1 MiB each) and
  `h3StreamWindow` / `h3ConnWindow` (1 MiB / 4 MiB). Larger windows raise upload
  throughput on higher-latency links; the connection window bounds total
  un-consumed upload buffer per connection (like Go's
  `MaxUploadBufferPerConnection`).

### Changed

- **`req.form` now returns a `FormFields` view instead of
  `Table[string, string]` (breaking).** It also covers `multipart/form-data`
  text parts, not just urlencoded; `req.form["x"]` returns "" for a missing key
  (was a `Table` `KeyError`) and the first value wins on a duplicate key (was the
  last). Uploaded files moved to the new `req.files`.
- `bodyTimeout` is now an *idle* timeout — re-armed on every read that carries
  body bytes — rather than a total deadline, so a large upload on a slow link is
  no longer cut off while it is actively transferring. A genuine stall (no bytes
  for `bodyTimeout`) still fires, and `maxBodySize` still bounds the total.
- TLS: a session-id context is set on the server `SSL_CTX`, so connections using
  client certificates (mTLS) can now resume instead of paying a full handshake
  each time. (Non-mTLS resumption already worked via OpenSSL defaults.)
- HTTP/2: outbound `WINDOW_UPDATE` frames are batched — emitted once the returned
  credit reaches half the window — instead of one per consumed DATA frame,
  cutting control-frame overhead on large uploads (matching nghttp2 and Go).
- Router: registering the same `(method, path)` twice, directly or via a
  sub-router mount, now raises `RouteConflictError` at registration instead of
  silently overwriting the earlier handler.

### Fixed

- HTTP/1.1: a fast `Transfer-Encoding: chunked` streaming upload (`req.onBody` /
  `req.read`) no longer retains the whole raw body in the connection receive
  buffer — it is compacted as it is consumed — so a large chunked upload can no
  longer drive the server to gigabytes of RSS and OOM (a denial of service).
- HTTP/2: a streamed response is bounded by the connection receive buffer, not
  just the per-stream flow-control window, so a slow client can't drive
  unbounded server memory during a large streamed download.
- Routing: the router trie is traversed with non-owning pointers/cursors,
  fixing a cross-thread ORC refcount race (a SIGSEGV under concurrent requests
  on a multi-threaded server).

## [0.3.0] - 2026-08-20

### Added

- `req.blocking(...)` accepts a value wrapped in `isolate(...)` to move a
  *uniquely-owned* reference into the worker; inside the block it is the plain
  type (`var u = isolate(load()); req.blocking(u): use(u)`). vortex re-exports
  `std/isolation`, so `isolate`/`extract`/`Isolated` come with `import vortex`.

### Changed

- **`req.blocking(...)` now rejects `ref`/`ptr`/`closure` arguments at compile
  time** (top-level or nested in a field). Such a value would be *shared* with
  the worker thread, not copied, and mutating it there races the loop thread (a
  silent data race). Value data still crosses freely -- numbers, `string`,
  `seq`, `Table`, and objects/tuples built from them are deep-copied. Migration:
  pass the value data the block needs and return the result, or move a
  uniquely-owned reference in with `isolate(...)`. Note that a value which
  transitively holds a `ref` is rejected too -- e.g. `std/times.DateTime` (it
  carries a `ref Timezone`), whose cross-thread use was already unsafe.

## [0.2.0] - 2026-08-19

### Added

- `req.blocking(a, b, ...): body` moves the named values into the worker pool,
  where they are usable by name inside the block (any movable type; they ride in
  as a tuple). Replaces the old capture-free-only body: instead of "read
  everything via `req`", you name what crosses. `req.blocking:` (no values) still
  works, and capturing an unnamed local remains a compile error (the guardrail
  that keeps loop-thread state off the worker).
- In an async handler (`vortex/asyncdispatch` / `vortex/chronos`), `req.blocking`
  is awaitable and returns the block's value: the handler suspends until the
  worker finishes and resumes with the result moved back (`let x =
  req.blocking(user): compute(user)`; the `await` is implicit). A sync handler
  keeps the terminal form (the block sends the response).

- `newVortex()` (no arguments) returns an app (a router) you register routes on,
  then `serve` (blocks) or `start` (non-blocking): `var app = newVortex();
  app.get("/", h); app.serve(8080)`. `serve`/`start` on a router build the server
  and wire the streaming-route predicate automatically, so `streaming = true`
  routes work without passing `streamRoute` by hand. `newVortex(handler)` still
  works for a single handler with no routing.

- Router composition: `parent.use(prefix, childRouter)` mounts a child router's
  routes under `prefix` (e.g. `root.use("/users", userRouter)` makes the child's
  `/:id` reachable at `/users/:id`). Routes merge into the parent tree at
  registration time; the child's own `use` middleware scopes to just its routes,
  and `:param`/`*` carry over.

- `req.json` parses the request body as JSON (cached per request; empty body is
  `{}`, raises `JsonParsingError` on malformed input), and `res.send(code, json)`
  replies with `application/json`. vortex now re-exports `std/json`, so
  `JsonNode`/`%`/`%*`/`parseJson` come with `import vortex`.
- `res.send` accepts `headers` as a JSON object (`res.send(Http200, body,
  %*{"X-Trace": "abc"})`).
- `res.send` accepts any `%`-able value as a JSON body: an object, `ref object`,
  string-keyed `Table`/`OrderedTable`, `seq`, `enum`, `Option`, or a named tuple
  (`res.send(Http200, user)`, `res.send(Http200, (ok: true, n: 3))`).
  `Content-Type` defaults to `application/json`. Anonymous tuples are rejected at
  compile time (use a named tuple, an object, or `%*{...}`).
- `res.headers` accumulates response headers to send with the eventual `send`
  (`res.headers["X-Request-Id"] = id`; `add` keeps duplicates like Set-Cookie).
  Set it from middleware or a handler; the `send` call's `headers` win per name.
  Buffered `send` only, loop-thread only.
- `req.headers[name]` reads request headers (case-insensitive, "" if absent),
  matching the `res.headers[name]` shape: `name in req.headers` tests presence
  and `for (n, v) in req.headers` iterates. A zero-copy read-only view;
  `req.header(name)` is now an alias.

### Changed

- **Security docs split:** `SECURITY.md` is now a focused vulnerability-reporting
  policy (GitHub private vulnerability reporting); the threat analysis moved to a
  new STRIDE-based `THREAT_MODEL.md`, and defensive configuration to a new
  `HARDENING.md`.
- **HTTP/3 now runs on ngtcp2 + nghttp3** (with OpenSSL >= 3.5 as ngtcp2's `ossl`
  crypto backend) instead of OpenSSL's QUIC server API. The OpenSSL-QUIC path and
  the hand-rolled HTTP/3 codec/QPACK are removed. **New build dependency:**
  building HTTP/3 (any non `-d:plainHttp` build) now requires ngtcp2 + nghttp3
  (`pacman -S libngtcp2 libnghttp3` on Arch; build from source with
  `--with-openssl` elsewhere). `-d:plainHttp` needs neither.
- `dispatchBlockingData` is no longer part of the public API (`import vortex`);
  it stays as an internal building block. Use `req.blocking(...)`.
- **Breaking:** the router's `stream` registrar is replaced by a `streaming`
  parameter on the route registrars: `router.get/post/put/...` and `addRoute`
  now take `streaming = false`. Migration:
  `router.stream(HttpPost, path, h)` -> `router.post(path, h, streaming = true)`.
  Same for the async adapters. This aligns streaming-route registration with the
  per-verb shape (no more passing `HttpPost` positionally).
- **Breaking:** `res.send` no longer takes a `contentType` parameter; set the
  content type through `headers` instead. When `headers` has no `Content-Type`,
  one is injected automatically: `text/plain` for a string body,
  `application/json` for a `JsonNode` body. A `Content-Type` in `headers` always
  wins (no more duplicate header when it was passed both ways). Migration:
  `res.send(code, body, "text/plain")` -> `res.send(code, body)`;
  `res.send(code, body, "text/html")` -> `res.send(code, body,
  %*{"Content-Type": "text/html"})` (or a `@[("Content-Type", "text/html")]`
  seq). `res.sendHead` (streaming) still takes `contentType`.

### Fixed

- HTTP/3 now loads encrypted and in-memory-PEM (`keyPem` / PKCS#12) TLS keys
  without prompting on the controlling tty, which previously blocked h3 startup.
- Static file serving streams large byte ranges and answers `HEAD` from the file
  size, instead of reading the whole file or slice into memory.
- The event loop no longer busy-spins at 100% CPU when a client half-closes
  (`SHUT_WR`) while a worker or async response is still in flight.
- HTTP/3 responses larger than the peer's per-stream flow-control window no
  longer stall permanently: blocked streams are unblocked when the window
  reopens. Also fixes a flaky streamed-response drain on large-file responses.
- A `req.blocking:` worker that calls `res.send` more than once is now idempotent
  (the first response wins) instead of corrupting the connection pipeline.
- Response headers set via `res.headers[...]` before a streaming or file response
  (`res.sendHead`) are no longer dropped.
- permessage-deflate handles an empty message and a compressor error without
  crashing or emitting a corrupt frame.
- HTTP/3 emits a `CONNECTION_CLOSE` on transport errors (instead of forcing the
  peer to idle-time-out) and honors UDP send backpressure.
- Fixed several teardown and lifecycle leaks: an HTTP/3 connection on a failed
  accept, the OCSP staple buffer on a set failure, a WebSocket reader entry on an
  abnormal close, and an accept-path fd/counter leak; a raise while accepting a
  connection or applying a worker response no longer tears down the loop thread.
- Fixed a cross-thread reference-count race in `req.blocking(a, b, ...)` that
  could corrupt an ORC refcount under the worker pool.

### Security

Following a package-wide security review, this release closes:

- **HTTP/2 request smuggling and header injection:** reject duplicate and
  negative `Content-Length`, and validate header names/values for `CR`/`LF`/`NUL`,
  matching the strict HTTP/1 parser.
- **Rate-limiter denial of service:** the per-thread token-bucket table is now
  size-capped, so a distinct-key flood (spoofed or rotated source addresses)
  cannot grow it without bound.
- **Static-file path traversal:** a directory whose index is a symlink pointing
  outside the served root is now refused (containment is re-checked after the
  index is appended).
- **Memory-amplification denial of service:** a large-file `Range` or `HEAD`
  request no longer buffers the whole file or slice into memory.

## [0.1.0] - 2026-08-10

Initial release: a fast, POSIX HTTP server for Nim speaking HTTP/1.1, HTTP/2,
and HTTP/3 from a single port and a single handler API. This is a 0.x release;
the public API may still change before 1.0.

### Added

#### Protocols

- **HTTP/1.1**: keep-alive, request pipelining, chunked transfer encoding, and
  `100-continue`.
- **HTTP/2**: over TLS (ALPN) and h2c prior knowledge; h2spec-clean, with
  rapid-reset and framing-flood defenses.
- **HTTP/3 over QUIC** on the OpenSSL >= 3.5 server API, with automatic
  `Alt-Svc` advertisement so clients upgrade.
- **WebSockets** (RFC 6455) over `ws://` and `wss://`, and over HTTP/2
  (RFC 8441) and HTTP/3 (RFC 9220) via Extended CONNECT; optional
  permessage-deflate (RFC 7692) with `-d:wsDeflate`.

#### Architecture

- One **event loop per thread** over `SO_REUSEPORT` listeners (kqueue/epoll via
  `std/selectors`); handlers run inline on the loop.
- **`req.blocking:`** escape hatch runs a handler body on a worker pool for sync
  DB drivers, file I/O, and CPU work; routes that never use it pay no overhead.
- **Future-agnostic core** (handlers are plain procs, responses may be deferred)
  with optional **asyncdispatch** and **chronos** adapters that add `await` on
  the loop thread without a runtime dependency in the core.
- **Dual-stack** IPv4/IPv6 by default, with graceful fallback.

#### TLS

- Certificates from files, in-memory PEM, or PKCS#12; **SNI** per-hostname
  certs; **mTLS** client-certificate verification; **OCSP stapling**;
  configurable TLS version range and ciphers; and hot `reloadTls`.

#### Routing and handlers

- Path **router** with `:name` parameters and a trailing `*` wildcard,
  composable **middleware**, and automatic 404 / 405 (with `Allow`).
- `Request` / `Response` API: buffered `send`, redirects, header helpers, and a
  hardened `setCookie` (Secure / HttpOnly / SameSite defaults).

#### Static files

- `staticHandler` / `res.sendFile`: extension-to-MIME typing, conditional
  requests (`ETag` / `Last-Modified`, `304`), byte ranges (`206` / `416`),
  bounded-memory streaming of large files, and path-traversal safety.

#### Streaming

- Inbound (upload) streaming with end-to-end flow control and outbound
  (download) streaming with backpressure, across HTTP/1.1, /2, and /3.
- **Server-Sent Events** over the same streaming primitives.

#### Compression

- gzip / brotli / zstd **response compression** with q-value negotiation, and
  gzip / brotli / zstd **request-body decompression** bounded against
  decompression bombs. Opt-in via `-d:httpGzip` / `-d:httpBrotli` / `-d:httpZstd`.

#### Operations and security

- **PROXY protocol** (v1/v2) and `X-Forwarded-For` for the real client address
  behind an L4/L7 load balancer.
- Per-IP token-bucket **rate limiting**; OWASP `securityHeaders` helper;
  `req.originAllowed` (cross-site WebSocket hijacking defense).
- Configurable request size limits (headers / body / WebSocket message) and
  per-phase timeouts; DoS budgets for rapid reset and framing/control-frame
  floods.
- **Graceful shutdown**: stop accepting, send HTTP/2 and HTTP/3 `GOAWAY`, close
  WebSockets with `1001`, drain in-flight work, then force-close after a grace
  window.

#### Conformance and testing

- Conformance / interop CI: h1spec, h2spec, h3spec, Autobahn (WebSocket),
  REDbot, OWASP ZAP, testssl.sh, and cross-client interop
  (Node / Python / Go / Rust / Java).
- Safety CI: AddressSanitizer + UBSan, ThreadSanitizer, a valgrind
  memcheck/helgrind race-and-leak matrix, and libFuzzer fuzzing of the
  parser / HPACK / QPACK decoders.

[Unreleased]: https://github.com/cryo2010/nim-vortex/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/cryo2010/nim-vortex/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/cryo2010/nim-vortex/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cryo2010/nim-vortex/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cryo2010/nim-vortex/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cryo2010/nim-vortex/releases/tag/v0.1.0
