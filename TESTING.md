# Testing

A registry of every test in vortex, what it verifies, and how it runs. Tests
fall into six groups:

1. [Default unit + integration suite](#default-suite-nimble-test) (`nimble test`)
2. [Opt-in feature tests](#opt-in-feature-tests) (need a build flag or dependency)
3. [Docker conformance & load suites](#docker-conformance--load-suites)
4. [Interactive load & stress tools](#interactive-load--stress-grafana) (k6 / h2load + Grafana)
5. [Fuzzing](#fuzzing)
6. [Benchmarks](#benchmarks) (performance, not correctness)

The **CI** column says whether a check runs on every PR (see
`.github/workflows/ci.yml`). "local" means it is not wired into CI and is run on
demand.

## Running at a glance

```sh
nimble test            # default unit + integration suite (orc)
NIM_MM=arc nimble test # same suite under the arc memory manager
NIM_SANITIZE=1 nimble test   # same suite under AddressSanitizer + UBSan

nimble testgzip        # gzip response compression (needs zlib)
nimble teststreamcomp  # streaming (sendHead/write/SSE) gzip+brotli (needs zlib+brotli)
nimble testreqdecomp   # inbound request-body gzip/br decode (needs zlib+brotli)
nimble testzstd        # zstd response compression + negotiation (needs zstd+brotli+zlib)
nimble testdeflate     # WebSocket permessage-deflate (needs zlib)
nimble testrace        # cross-thread race regressions (ThreadSanitizer)
nimble testchronos     # chronos async adapter (needs chronos)
nimble leakcheck       # adapter suite under leaks(1) / LeakSanitizer: no leaked dispatcher (needs chronos)
# the chronos suite again under strict reentrancy (implied by
# -d:chronosPreviewV5), where chronos keeps no idle sentinel in its queue:
nim c -r --mm:orc --threads:on -d:ssl -d:vortexChronos \
  -d:chronosStrictReentrancy=true -p:src \
  --nimcache:nimcache/test_adapter_chronos_strict \
  -o:tests/test_adapter_chronos_strict tests/test_adapter.nim

# A user's build: install as a nimble package, build consumers outside the tree
bash tests/packaging/installed_build.sh --chronos
docker run --rm -v "$PWD:/vortex:ro" fedora:43 sh /vortex/tests/packaging/distro_smoke.sh

# Docker conformance / load (each builds images and exits non-zero on failure):
nimble h1spec h2spec h3spec h3websocket autobahn redbot \
       zap testssl h2load h3load interop brotli

# Fuzzing (Docker), a minute per target
nimble fuzz            # or fuzzHttp1 fuzzHttp2 fuzzHttp3 fuzzWs fuzzFields fuzzDecode fuzzRouting

# Stress soaks (pass/fail, checksum-verified; Docker):
nimble stressRequests stressWs stressSse stressStreamUpload stressStreamDownload
nimble stressMixed     # all five at one server at the same time
nimble stress          # short smoke of all six

# Interactive load/stress with live Grafana charts (the stack stays up):
nimble loadtest        # k6: hold a load, chart latency + server CPU/mem  (localhost:3000)
nimble saturate        # h2load: saturate, chart server CPU/mem + req/s   (localhost:3001)

nimble perf         # local HTTP/1.1 throughput vs other servers (fails on errors, not on speed)
nimble perf2        # local HTTP/2 vs HTTP/1.1 throughput on vortex (same)
nimble bench        # Dockerized per-workload perf suite: req/s | MB/s + latency
```

---

## Default suite (`nimble test`)

Compiles and runs every `tests/test_*.nim`. In CI it runs twice in the **`test`**
job (memory-manager matrix: `orc` and `arc`) and again in the **`sanitize`** job
under AddressSanitizer + UBSanitizer (`NIM_SANITIZE=1`, which also switches to
`-d:useMalloc`). Both jobs set `NIM_COMPRESS=1` (and install zlib/brotli/zstd), so
the compression tests build with the codecs and **run** here (rather than
skipping) -- gzip/brotli/zstd get orc, arc, and ASan coverage. All of the tests
below are covered by those three CI runs.

Each of the three is split over four parallel jobs, `SHARD=1/4` to `4/4`: `tests/run.sh`
runs every fourth suite it finds, so a new test needs no entry anywhere. To run one share
locally: `SHARD=2/4 bash tests/run.sh`.

Configuration lives in `tests/config.nims` (adds `src` to the path, `--threads:on`,
`-d:ssl`, and reads `NIM_MM` / `NIM_SANITIZE` / `NIM_COMPRESS`). Shared helpers:
`tests/helper.nim`
(raw-socket client with faithful recv, curl/cert fixtures, `withServer`),
`tests/h2client.nim` (minimal HTTP/2 client), `tests/wsclient.nim` (raw
WebSocket client: upgrade handshake + full RFC 6455 frame codec), `tests/wspeer.nim`
(one WebSocket client for HTTP/1.1, HTTP/2 and HTTP/3).

### Protocol parsers & decoders (unit, RFC vectors)

| Test | Verifies |
|------|----------|
| `test_http1_parser.nim` | HTTP/1.1 request-line and header parsing |
| `test_http1_codec.nim` | HTTP/1.1 response framing |
| `test_hpack.nim` | HPACK decoding against RFC 7541 Appendix C vectors |
| `test_http3_connect.nim` | HTTP/3 Extended CONNECT header classifier (RFC 9220), without a live QUIC stream, and how a request ends that no client here can send; also the h3 side of the shared `:method` / CONNECT / field-value rules (#240) |

### HTTP/1.1

| Test | Verifies |
|------|----------|
| `test_http1_server.nim` | HTTP/1.1 integration: keep-alive, pipelining, chunked bodies, 100-continue |
| `test_send_after_head.nim` | A whole response sent while a streamed one is open cuts that one and tells `onError`: from a handler, a later task, a worker and `sendFile`, over every protocol; a finished response and a file under way are left alone (#498) |
| `test_timeout_clock.nim` | No timeout is early, at whatever point of a second it begins: `headerTimeout` (HTTP/1.1 and HTTP/2), `bodyTimeout`, `keepAliveTimeout`, `responseTimeout`, `wsPingInterval`, `shutdownGrace` (#458). `keepAliveTimeout` does not cut a response that a slow client is still reading (#454) |
| `test_http1_pipeline.nim` | A client that pipelines and does not read (#453), over HTTP and TLS, for buffered, streamed, file and worker responses: the server takes no more requests than it has room for responses, reads no more input, and `writeTimeout` ends it. Requests that had to wait are all answered: without further input, before a half-close, a WebSocket upgrade, an early answer, during a shutdown. Other connections get their turn |
| `test_loop_fairness.nim` | One client cannot hold an event loop (#478): under floods of empty DATA frames, WINDOW_UPDATEs, 1-byte chunks, WebSocket messages, pings and fragments the other connections are answered and a shutdown ends on time. A batch of slow requests or messages over HTTP/1.1, HTTP/2 and HTTP/3 is spread over turns, and all of it is handled, in order, also behind a FIN or END_STREAM. That a TLS KeyUpdate ends a read is in `test_tls_io.nim`. The same for a streaming producer whose client keeps up (#502). An HTTP/2 write costs the same beside 200 stalled streams (#503) |
| `test_half_close.nim` | Client half-close (`shutdown(SHUT_WR)`): every kind of response arrives whole, waiting on one costs no CPU (measured over an idle second), a later reset is noticed, and `writeTimeout` ends a client that never reads even if it keeps sending (HTTP/1.1 and HTTP/2). The requests of an HTTP/2 connection that are still running are answered, one without any is closed at once (#481). A reset that comes while the last pipelined request is in line is noticed (#519) |
| `test_half_close_tls.nim` | The same for a TLS client whose `close_notify` comes right behind a request, or while its answer is owed or on its way, over TLS 1.2 and 1.3 (#432): whole requests, pipelined and streamed ones included, are answered in full, one cut short is a truncated upload and ends the connection at once, and an idle connection is not kept. Over HTTP/2 every whole request is answered as well, then the connection closes, and one cut short ends at once (#481). The async handlers' side is in `test_adapter.nim` |
| `test_ipv6.nim` | Dual-stack bind (`::`) accepts both IPv4 and IPv6 clients |

### Streaming request bodies

| Test | Verifies |
|------|----------|
| `test_on_complete.nim` | `config.onComplete` (#430) over HTTP/1.1, HTTP/2 and HTTP/3 (that part skips without an HTTP/3-capable curl): exactly one report per request with its route pattern, status, body bytes, protocol and outcome, for plain, HEAD, streamed, SSE, file, worker and WebSocket-upgrade responses, for the 4xx, 405, 413, 501 and 503 vortex sends itself, for cut responses, clients that leave, timeouts and shutdown; a hook that raises |
| `test_on_error.nim` | `config.onError` (#430) for sync code: handlers, `blocking:` bodies, body sinks, `onDrain` and WebSocket callbacks over HTTP/1.1, HTTP/2 and HTTP/3 (that part skips without an HTTP/3-capable curl): one report each with its request, a 500 that does not leak the cause, one stderr line without a hook, a hook that raises. And that a raise, a Defect too, costs one request or WebSocket and not the others of its connection (#455), and ends the response it leaves open (#456). The async half is in `test_adapter.nim`, on both backends |
| `test_request_after_send.nim` | The request stays readable while its handler runs (#492): in middleware after the answer, after an `await`, in a body sink, and in `onError`, over HTTP/1.1, HTTP/2 and HTTP/3, and without its body once the client has left. Nothing is kept beyond the handler. `nimble testchronos` runs it with chronos |
| `test_on_disconnect.nim` | `req.onDisconnect` and `SseStream.onDisconnect` (#431) in sync code over HTTP/1.1, HTTP/2 and HTTP/3 (that part skips without an HTTP/3-capable curl): once per registration, on the loop thread, for a pending, streamed, uploading or worker-held request, a half-close, a timeout and shutdown; never after the application's own end; late registration, registration from a worker, order against `onComplete`. The async half is in `test_adapter.nim`, on both backends |
| `test_body_complete.nim` | `req.bodyComplete` in sync handlers (#434), over HTTP/1.1, HTTP/2 and HTTP/3 (via an HTTP/3-capable curl; that part skips if absent): true after a whole upload however it is framed, false after a disconnect, RST_STREAM, a missing chunked terminator, malformed framing or trailers, a content-length mismatch, a connection error, a body timeout and a server shutdown; one `last = true` per body, so a body that ended before the disconnect is never reported again as truncated; no leak across keep-alive requests; kept handles; the `blocking:` snapshot. The async half (`req.read`, the pull-loop `req.stream`, queued chunks drained after a disconnect) is in `test_adapter.nim`, on both backends |
| `test_body_sink.nim` | `req.onBody` where the body does not simply stream into it (#434), over HTTP/1.1, HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped): a streaming handler dispatched as buffered, HEAD on a streaming GET route, a sink registered after the handler returned, a second sink, a WebSocket handshake, `Expect: 100-continue`. Every sink ends once, and `req.bodyComplete` is true there only if it was given every byte. The async half is in `test_adapter.nim` ("body sink"), on both backends |
| `test_send_file_shed.nim` | `res.sendFile` with the worker pool saturated (#461), over HTTP/1.1 and HTTP/2: a download under way arrives whole while new work gets its 503 |
| `test_response_timeout.nim` | `responseTimeout` (#457) over HTTP/1.1, HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped): a 503 to an unanswered request, never early, with the other streams going on; not to one a worker has, nor to a response that has begun. Awaited blocking work is in `test_adapter.nim` |
| `test_stream_block_raise.nim` | A sync `req.stream(chunk, last)` block that raises (#440), over HTTP/1.1, HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped): `500` before a response, a Defect included, a streamed response in progress cut, a complete one left alone, and the block never run again |
| `test_upload_pause.nim` | An upload whose `manualAck` sink falls behind: reading stops at the read-ahead mark and starts again when the debt is paid or another sink takes over (HTTP/1.1 plaintext and TLS, HTTP/2 and HTTP/3 windows, the latter with an HTTP/3-capable curl, else skipped), without returning a window twice. `bodyTimeout` does not run while the server is the one not reading, and runs again after. Debug builds also audit once a second that no connection is left unread with nothing to restart it |
| `test_outbox_batch.nim` | Several worker results applied in one batch, one of which raises (an HTTP/1.1 or HTTP/2 handler): the other HTTP/1.1, HTTP/2 and HTTP/3 clients are answered, and shutdown is not held up by a pin. The awaitable side of this file and of `test_upload_pause.nim` is in `test_adapter.nim` ("upload pause"), on both backends |

### HTTP/2

| Test | Verifies |
|------|----------|
| `test_http2.nim` | HTTP/2 integration (h2c prior knowledge, via curl) |
| `test_http2_flowcontrol.nim` | Flow-control regression for h2spec 6.9.2 (SETTINGS_INITIAL_WINDOW_SIZE change) |
| `test_http2_respond.nim` | Buffered responses, written at once or queued: frame sizes and END_STREAM around the maximum frame size, a body split by the stream window and by the connection window arrives byte-exact, a later response does not overtake one that waits (nor one sent from inside a scheduler pass the others of that pass), a WebSocket has the next turn after one, responses sent as another one ends go out by priority and do not nest, a stream-route predicate that answers costs the other streams nothing, and a large body does not fill the write buffer past `respHighWater` |
| `test_http2_malformed.nim` | Malformed HEADERS answered with RST_STREAM(PROTOCOL_ERROR): bad/duplicate Content-Length (RFC 9113 8.1.1), NUL/CR/LF in field names/values (8.2.1). Plus the #240 conformance follow-ups that are visible on the wire: any frame on a permanently idle even stream id (5.1), the 1*DIGIT Content-Length grammar and the field-value whitespace rule (8.2.1), unknown and non-token `:method` values, the CONNECT pseudo-header rules (8.5), connection-specific response fields (8.2.2), the HPACK dynamic-table-size update (RFC 7541 4.2), and the GOAWAY length check (4.2/6.8) |
| `test_http2_request_body.nim` | Request-body `content-length` reconciliation on a streaming (`onBody`) route (#237): DATA past the declared length rejected on arrival rather than after the terminating frame, a short body and a mismatch revealed by the trailer section rejected at END_STREAM, `content-length` with END_STREAM on the request HEADERS rejected before the handler is dispatched, `content-length: 0` with DATA rejected, matching bodies (with and without trailers) still answered, and a rejected stream still terminating the sink so a suspended handler cannot leak (#232). Plus request trailer-field validation (#238): CR/LF/NUL and edge-whitespace values, uppercase and non-token names, pseudo-headers, the connection-specific and framing fields forbidden in a trailer section (RFC 9113 8.2.2 / RFC 9110 6.5.1), one bad field poisoning the whole block, a valid trailer still reaching `req.trailers` on a buffered and a streaming route, and the `maxHeaderSize` bound on the trailer block |
| `test_http2_stream_errors.nim` | Stream-level conditions stay stream-level instead of GOAWAY-ing the connection (#239): trailers without END_STREAM (RFC 9113 8.1), HEADERS on a half-closed(remote) stream (5.1), and DATA/trailers racing the server's own early final response (5.1 closed-stream tolerance) |
| `test_http2_download.nim` | Streaming-download regressions: the per-stream `pendingBody` buffer stays bounded while the backlog never reaches zero (#331); benign connection-level WINDOW_UPDATEs during a long download do not trip the control-frame budget (#335); a single write larger than the peer window arrives byte-exact across the direct-emit / parked-remainder seam, and a wide window still frames one full-sized DATA per producer chunk (#334); a sendFile download against a small peer window keeps the per-stream backlog within two 64 KiB chunks and still completes byte-exact (#340, #477) |
| `test_http2_budget.nim` | The `maxControlFrames` budget has no bypass (#234): a flood of PING ACKs, SETTINGS ACKs, received GOAWAYs, unknown frame types, stream-level WINDOW_UPDATEs, self-dependent PRIORITY on a used stream, or DATA or repeated RST_STREAM on a closed stream ends in GOAWAY(ENHANCE_YOUR_CALM); a self-dependency on an idle stream id is a connection error and never a RST_STREAM (RFC 9113 5.1); SETTINGS entries are charged per entry, not per frame; and a one-GET-per-burst interleave still trips the budget (it used to reset it). The converse too: a few control frames or window updates per request are answered normally, and a cancelled download that the client resets once per late DATA frame does not close the connection, while resets of open streams still count towards `maxResetStreams`, as do stream errors and uploads over their limit on a request whose handler has started (#535, #536), once each, but not what the server ends for its own reasons. A download beside a chatty WebSocket keeps its frame size, a client with a small window is served at once, and one that waits for the last bytes of its window gets them (#471) |
| `test_http2_backpressure.nim` | The two per-connection backpressure caps (#242, untested until now): un-dispatched buffered request bodies cannot pin more than `max(h2ConnWindow, maxBodySize)` (never below the 64 KiB default receive window) across concurrently trickled POST streams (the stream that crosses it is reset with REFUSED_STREAM, a cancelled stream gives its reservation back, and a single upload up to `maxBodySize` still succeeds because credit stays eager) (#235); and a connection whose requests have all finished while the server owes response bytes parked on an exhausted peer window is closed with a GOAWAY within `bodyTimeout` instead of being pinned, for a buffered response and for a streamed `sendFile` alike, while a client that keeps returning credit is never cut off (#236); nothing a stalled client sends (PING, SETTINGS, PRIORITY, a window update that frees nothing, a WebSocket) extends that, while a slow reader and a connection whose other streams move are left alone, as is a response that waits behind busy WebSockets. Beside a live WebSocket or an unfinished answer only the stalled response is reset, and its producer let go, each time anew |
| `test_http2_priority.nim` | RFC 9218 prioritization: urgency ordering, incremental interleaving, PRIORITY_UPDATE, `res.setPriority` override |
| `test_connect_disconnect.nim` | Half-open stream closed by the read-idle deadline (slowloris, #201); two-step GOAWAY on graceful shutdown (RFC 9113 6.8, #208) |
| `test_http2_goaway.nim` | A close by `keepAliveTimeout` or `bodyTimeout` is announced with GOAWAY(NO_ERROR) and the last stream (#342); PINGs, SETTINGS and window updates do not extend `keepAliveTimeout`, requests do (#482) |
| `test_http2_websocket.nim` | HTTP/2 Extended CONNECT WebSockets (RFC 8441), frame level; a close queued behind an exhausted send window drains on the next WINDOW_UPDATE instead of RST_STREAM(CANCEL) (#240.9); a client that allows frames of 16 MiB gets them at 16 KiB, and `ws.onDrain` fires (#480) |
| `test_http2_blocking_input.nim` | Other streams of an HTTP/2 connection beside `blocking:` work (#430): a health check and an upload are answered while a body runs, a reset under a worker costs the others nothing, a drain announces itself at once. The bounds per connection, on tasks and on the body bytes they hold, pause input (plaintext and TLS) without cutting the client off or timing it out, and work the pool refuses does not count. Under `nimble testrace`: bodies, resets and uploads interleaved on each connection |
| `test_http2_ws_timeout.nim` | Which timeout governs an HTTP/2 WebSocket (#436): an idle one outlives `bodyTimeout` and `keepAliveTimeout` and is pinged, including when accepted late after an `await`, and is left alone with `wsPingInterval = 0`; an unaccepted CONNECT and a stalled body are still timed out, the latter also beside a WebSocket that answers its pings; a partial frame then silence is caught by the pong timeout; the connection turns idle when a WebSocket ends outside the input path; a `blocking:` body on the connection does not cost the WebSocket its pong, nor a handshake accepted meanwhile its connection. Beside a WebSocket, a response moving under an open request and an upload the server holds back are not cut, while pings and window updates do not save a stalled one. Nor do frames on a WebSocket the server has closed. A close the peer will not take is given up on, but not one that moves a byte at a time or could not be heard about, and an `onClose` may accept another WebSocket. A WebSocket is served in the middle of a download beside it, and not reaped while more urgent streams hold its frames back |

### HTTP/3

| Test | Verifies |
|------|----------|
| `test_http3.nim` | HTTP/3 integration over QUIC (via an HTTP/3-capable curl; skips if absent), including a streaming route's declared `content-length` against the body received |
| `test_h3_idle_keepalive.nim` | `keepAliveTimeout` reaches the QUIC transport parameters, a narrow idle window neither breaks a normal exchange nor truncates a slower-than-idle one, and the server itself PINGs through the quiet gap (>= 3 ACK-less transmitted PINGs, six observed; a fast exchange is held to <= 2) -- counted with the shim's `-d:vortexH3FrameLog` frame-log hook, which the suite's `.nims` sidecar switches on. The count is a lower bound on keep-alives (one coalesced with an ACK is counted apart) and an upper bound including PTO probes (#347) |
| `test_h3_priority_update.nim` | A `PRIORITY_UPDATE` for a request that is open, finished or not there yet, as the streams a client may open grow (#464). Through `tests/h3client.nim`, a client that sends any bytes on a QUIC stream |
| `test_h3_handover.nim` | The bounded inboxes through which event loops pass each other QUIC datagrams (#472): content and order, the wakeup, what is dropped, and several threads at once |
| `test_h3_client_reset.nim` | A client that resets its side of a request before the end of it: the handler is told, the stream and its credit come back, an answer that has begun goes on, and the QPACK decoder stream cancels the field sections |
| `test_h3_admission.nim` | `maxConnections` over HTTP/3: refusals are answered and counted once, and a handshake that is not completed makes room after `headerTimeout` |
| `test_h3_path_mtu.nim` | A path that stops taking big packets, by a client that loses them, and the socket options against IP fragments |
| `test_h3_reset_key.nim` | Two servers with the same `h3ResetKey`: the clients of one whose packets reach the other get a stateless reset, and nobody else does |
| `test_sse_beside_download.nim` | Server-sent events on a connection with a long download of the same urgency arrive while that goes on, over HTTP/2 and HTTP/3 |
| `test_h3_gone.nim` | An HTTP/3 connection that is gone while a `blocking:` body still holds it: every call an application may still make, requests that waited for their turn (#511), and a worker that waits for a WebSocket's backlog (#515). One that fails inside a callback of nghttp3 (#512), under an allocator that unmaps what is freed, and a client that resets a critical stream (#516) |
| `test_h3_connection.nim` | The life of an HTTP/3 connection, with a raw client that does not read, moves or loses packets: what a stalled `sendFile` holds (#477) and a streamed response counts (#517), moving to another port several times in a row (#474) and to one of another event loop (#472, which only Linux can show), `keepAliveTimeout` on an idle connection and on ones with a slow handler, a quiet stream, an upload or a WebSocket (#473), what may wait on WebSockets that are not accepted yet (#514), a lost CONNECTION_CLOSE that is repeated, ever less often, after an error and at a shutdown (#485), and a handshake without ALPN (#475) |
| `test_h3_malformed_request.nim` | A malformed HTTP/3 request is reset alone (#465): heads, trailers, body length, a stream with no request, in pieces, at random, and with every byte in every field (#513); what is an error of the connection still ends it |
| `test_h3_reset_budget.nim` | What counts towards `maxResetStreams` over HTTP/3, once per request: the client's resets, and an upload over its limit, a body of the wrong length or bad trailers once the handler has started (#536); and what does not: a 413 before the handler has started, a timeout, and what the application aborts (#537) |
| `test_header_section_size.nim` | Headers and trailers over `maxHeaderSize` are refused alone on HTTP/2 and HTTP/3 (#466), a small section that names a large table entry many times included |

### WebSockets

| Test | Verifies |
|------|----------|
| `test_websocket_frames.nim` | Upgrade handshake and frame codec |
| `test_websocket_server.nim` | Server-level WebSocket behavior |
| `test_websocket_conformance.nim` | Regressions for the fixes the Autobahn run drove |
| `test_websocket_subprotocol.nim` | Subprotocol negotiation |
| `test_websocket_timeout.nim` | Idle ping / pong timeout |
| `test_websocket_backpressure.nim` | Backpressure introspection (`bufferedAmount`) |
| `test_websocket_blocking.nim` | Per-connection backpressure for `ws.blocking` |
| `test_websocket_async.nim` | `ws.doAsync` (asyncdispatch adapter) |
| `test_ws_messages.nim` | `ws.messages` async iterator, from a plain async handler / `router.ws`; both legs `router.ws` registers (h1 GET upgrade, h2 Extended CONNECT) and `wsToHandler` on a hand-registered route; the refusals on both legs (426 + `Sec-WebSocket-Version` for a bad/missing version, 400 for no handshake intent) and `acceptWebSocket`'s dead handle |
| `test_ws_idle.nim` | Idle keepalive sweep for h2/h3 WebSocket streams, and the bound on a close the peer does not take: never early, and not running while the frame waits behind other streams. How long messages are kept for a handler that does not ask for them (#586) |
| `test_ws_origin.nim` | Origin allowlisting (SEC4, CSWSH defense) |
| `test_shutdown_ws.nim` | Server-initiated WebSocket close (1001) on graceful shutdown, over HTTP/1.1, also for one held by a `ws.blocking:` body and for a peer still sending |
| `test_shutdown_ws_h2.nim` | The same over HTTP/2 (#437): one 1001 per stream and a prompt exit; beside an async and a `blocking:` request that still complete; for a handshake accepted during the drain, a `ws.blocking:` body that ends within or outlasts the grace period, a shut flow-control window, an `onClose` that calls back into other WebSockets, racing off-loop sends, a peer still sending, a `blocking:` request that outlasts the grace period, frames still arriving after the close beside another request, and an `onClose` that raises |

### TLS

| Test | Verifies |
|------|----------|
| `test_tls.nim` | TLS termination basics (h1/h2 over TLS) |
| `test_tls_key_options.nim` | In-memory cert/key (`certPem`/`keyPem`) and passphrase-protected keys |
| `test_tls_advanced.nim` | PKCS#12 bundles, mTLS client-cert verification, and SNI |
| `test_tls_polish.nim` | Wildcard SNI, max TLS version cap, OCSP stapling |
| `test_tls_reload.nim` | Certificate hot-reload for new h1/h2 connections (`reloadTls`) |
| `test_tls_reload_h3.nim` | Certificate hot-reload for HTTP/3 (QUIC), cross-thread reload signal, no copies of the keys left in memory |
| `test_tls_client_ca_reload.nim` | Client CA (mTLS) rotation through `reloadTls` (#432) over h1, h2 and h3: from memory and from a file, default and SNI contexts, rejected bundles, and saved TCP sessions of a dropped CA. The h3 session half is in `test_h3_tls_ctx.nim` |
| `test_tls_client_identity.nim` | `req.clientCert` / `req.clientCertSubject` (#432) over h1, h2 and h3, in the handler and in a `blocking:` body: every SAN kind, long subjects, embedded NULs and malformed names, resumed sessions |
| `test_tls_h3_material.nim` | TLS key/cert material matrix (files, in-memory PEM, encrypted keys) actually reaching the HTTP/3 (QUIC) engine, not just h1 |
| `test_tls_helpers.nim` | TLS deployment helpers: `res.redirect`, `req.isSecure` (SEC5) |
| `test_h3_tls_ossl35.nim` | The ngtcp2 shim compiles against OpenSSL 3.5, the documented minimum: the harness rewrites `SSL_OP_SERVER_PREFERENCE` away and checks the context still carries `SSL_OP_BIT(22)` |

### Routing, adapters & core API

| Test | Verifies |
|------|----------|
| `test_router.nim` | Router matching, path params, per-method dispatch, 404/405 |
| `test_router_features.nim` | Automatic OPTIONS (Allow header), duplicate-route detection at registration, an explicit OPTIONS handler wins. Absolute-form targets and `OPTIONS *` (#555); `req.url.path` and `req.routePath` against what the router matches, over h1, h2 and h3 (HTTP/3-capable curl, else skipped) (#550). Runs with `-d:plainHttp` too, without HTTP/3 |
| `test_router_middleware.nim` | `router.use` middleware: ordering/nesting, short-circuit, wraps unmatched (404) routes too |
| `test_route_body_limit.nim` | A route's own `maxBodySize` (#429): raised, lowered and zero limits over h1, h2 and h3, declared and chunked, buffered and streaming, all 413; the server-wide limit; connection credit after a refusal; a body that waits for a late `onBody` |
| `test_router_patterns.nim` | Route patterns (#429): multi-segment captures anywhere in a path, precedence between literal, one-segment and multi-segment matches, per-route capture names, patterns refused at registration, and a lookup built to backtrack that must stay cheap |
| `test_router_mount.nim` | Mounting a child router under a path prefix: `:params` carry over, child middleware scoped to its routes |
| `test_shared_closures.nim` | Closures that application closures make on every loop: what they capture outlives the load, the server and a restart, and the parts of Nim's ORC that `src/vortex/sharedrefs.nim` relies on (#489) |
| `test_handler_cap.nim` | One connection has at most `maxConcurrentStreams` async handlers running (#539), over HTTP/1.1, HTTP/2 and HTTP/3 on either async adapter: after HEAD on a streamed route or a closed WebSocket, requests that wait are served, reset, timed out or shut down, and other connections and open streams go on |
| `test_adapter_closures.nim` | The same for coroutines, on either async adapter (#489) |
| `test_shared_vtables.nim` | Methods of a captured object, built with `--experimental:vtables` (#489) |
| `test_shared_refs.nim` | A captured plain ref that every loop copies, built with `-d:gcAtomicArc` (#489) |
| `test_router_race.nim` | Concurrent route-trie traversal against a multi-threaded server (the race itself only shows under `nimble testrace` / TSan) |
| `test_app_entry.nim` | `newVortex()` app entry: routes on the app, `start`/`serve` wire the streaming predicate |
| `test_refc.nim` | `--mm:refc` is refused at compile time, with a hint (compiles a program of its own) (#523) |
| `test_adapter.nim` | Async-handler adapter scenario matrix (streaming reads/writes, `req.blocking` and its failure once the client left or the response is complete, with what is logged (#433), several coroutines waiting for one drain (#460), `ws.doAsync`/`ws.messages`, error paths). `adapter_bodystream.nim`, which it includes, covers which handlers get a body to `req.read()` (#439) that `100 Continue` waits for the first read (#428), and that an awaited `req.blocking` leaves the other streams of its HTTP/2 connection running (#430). Built plain it tests `vortex/asyncdispatch` (this default suite); the same file built with `-d:vortexChronos` is the `nimble testchronos` suite. A producer whose client has left ends by `RequestGoneError` at its next awaited write or drain, its `finally` runs, and nothing is logged (#479). One whose client keeps up lets other connections have a turn (#502) |
| `test_cors.nim` | CORS middleware: Access-Control-* on cross-origin requests, preflight answered with 204, origin allowlist rejects others |

### Request & response API

| Test | Verifies |
|------|----------|
| `test_cookies.nim` | Cookie round-trip (`req.cookies` / `Set-Cookie` building) over h1, h2 and h3, incl. recombining split `cookie` fields (RFC 7540 8.1.2.5 / RFC 9114 4.2.1) |
| `test_signed_cookies.nim` | HMAC-signed cookies (`setSignedCookie` / `cookies.signed`): SHA-256/-1/-512; tamper, wrong secret or wrong algo yield none |
| `test_json.nim` | `req.json` (lazy-parsed + cached, empty body -> `{}`, raises on malformed) and `res.send(json)`. `parseClientJson` takes RFC 8259 JSON and nothing else, refuses keys made to collide (#522), and reads a number of any length as the double next to it (#571) |
| `test_content.nim` | `req.form` (application/x-www-form-urlencoded: empty pairs, `FormLimitError` for too many fields, #551) and content negotiation (`req.accepts` / `acceptsLanguage`, with separators in quoted parameters) |
| `test_multipart.nim` | multipart/form-data (RFC 7578): pure parser (quoted separators and escapes, the first of two parameters or headers counts, `filename*`, #573) plus `req.form` / `req.files` end-to-end with a real curl `-F` upload |
| `test_response_headers.nim` | `res.headers` pending headers (middleware/handler) merged into the eventual send; the send call's headers win per name |
| `test_response_fields.nim` | Header names and values from the application that are not well-formed, wherever one can be passed, over h1, h2 and h3 (#467) |
| `test_early_hints.nim` | 103 Early Hints (`res.earlyHints` / `res.informational`) before the final response, over HTTP/1.1 and HTTP/2 |
| `test_trailers.nim` | Request trailers (`req.trailers`) over h1 chunked framing and an h2 trailing HEADERS frame, plus the framing fields a `res.trailers` section must never carry on either (delivery: `test_streaming.nim`) |

### Streaming & static files

| Test | Verifies |
|------|----------|
| `test_streaming.nim` | Response body streaming (`res.sendHead` / `write` / `finish`) |
| `test_sse_streaming.nim` | Streaming API end-to-end over HTTP/1.1 (SSE pattern); `id` / `event` / comment sanitization (CR, LF, NUL) and the empty-`id` rule, asserted against the exact wire bytes (#265); `s.abort` does not wait for a client that is behind (#431) |
| `test_streaming_request.nim` | Streaming request bodies via a `router.stream` route |
| `test_early_response.nim` | An HTTP/1.1 response completed before its request body: whichever path answers (inline, body sink, worker, an app-owned thread, streamed, SSE, redirect, file, HEAD, 500, 503), a request placed in the rest of the body is never dispatched, the sink ends as truncated, a client that writes its whole body first still reads the answer (plaintext and TLS), and the drain is bounded in bytes and time; a whole body keeps the pipeline. A sink that answers at the end, and handlers and sinks whose own write finds the client gone, leave the loop thread serving (plaintext and TLS), and so do limits and timeouts of `high(int)`. Also the HTTP/2 and HTTP/3 (HTTP/3-capable curl, else skipped) counterparts. The async handlers' cases are in `test_adapter.nim`, for both backends |
| `test_last_callbacks.nim` | The last callbacks of requests, responses and WebSockets, and `onDrain`, that end or write to others: how deep they nest, that each finds its request, destructors that send or raise, callbacks that replace themselves, and `onDrain` registered while the connection closes |
| `test_streaming_read.nim` | Pull-based request-body streaming (asyncdispatch adapter) |
| `test_streaming_drain.nim` | Awaitable outbound backpressure (producer yields on a full buffer) |
| `test_send_file.nim` | `res.sendFile` over HTTP/1.1, HTTP/2 and HTTP/3: the HLS media types and `StaticOptions.contentType` on small, streamed, ranged and `HEAD` answers (#428); one descriptor per response, closed after every kind of answer, a client that leaves, a truncated file and a shutdown, and one consistent file when it is replaced mid-download; `entityTag`, and the default tag of a file rewritten within the second (#429); calls from a `blocking:` body, another request's worker and an app-owned thread (#424) |
| `test_static_files.nim` | Static file serving (`staticHandler`, `res.sendFile`): status/headers/body over raw sockets; dot segments, escaped slashes, symlinks out of the root, and names in another case or Unicode form are a 404 (#550) |
| `test_serve_content.nim` | `serveContent` + `conditional.nim`: conditional GET (304), write preconditions (412), byte ranges (206 / multipart/byteranges / 416) |

### Server lifecycle & concurrency

| Test | Verifies |
|------|----------|
| `test_blocking.nim` | Worker pool / `req.blocking:` escape hatch |
| `test_blocking_args.nim` | `req.blocking(a, b, ...)`: values moved into the worker, usable by name in the block (the refcount race only shows under `nimble testrace` / TSan) |
| `test_blocking_guard.nim` | Compile-time guard on `req.blocking` captures: value data allowed, ref/ptr/closure rejected, in a generic object too, `isolate(...)` may cross |
| `test_blocking_pool.nim` | Worker-pool load shedding: a saturated pool answers 503 (`maxBlockingQueue`); `close()` detaches a wedged worker after `shutdownHardTimeout` (#204) |
| `test_conn_table.nim` | Growth-stable connection table: a slot keeps its address across growth, and a high fd arriving while a `blocking:` worker pins a slot is served instead of silently dropped (#343). Built with `-d:vortexConnBlock=8` from its sibling `tests/test_conn_table.nims` so the growth path needs only a couple of dozen connections |
| `test_graceful_shutdown.nim` | `requestShutdown()` drains in-flight requests, frees the port |
| `test_drain_blocking.nim` | Blocking work during a graceful drain (#435): an h2 stream dispatched after the stop, `sendFile` downloads in progress on h1, h2 and h3, an upload in flight, a running `ws.blocking` body on h1 and h2 (it replies, the messages buffered behind it do not start, one 1001 follows, also at the forced close), tasks queued at the forced close, and bodies that outlive their response or stream (a use-after-free before, seen under ASan). Also run under TSan by `nimble testrace`. The awaitable form is in `test_adapter.nim` on both backends |
| `test_loop_post.nim` | `loop.post` from the application's threads, a worker and the loop itself: order, ownership of the data, no run inside the call, what is refused at compile time; `onLoopStart` / `onLoopDrain` / `onLoopStop` and a failing start; every task a closing or dying loop accepted runs once and later ones are refused (#431). Also run under TSan |
| `test_ws_ends.nim` | How a WebSocket ends and what a client can make it hold, the same over HTTP/1.1, HTTP/2 and HTTP/3: past `maxWsSendBacklog`, a ping flood, a close while the client sends, messages behind a `ws.blocking` body, a half-close, trailers, a message that is too big, refused handshakes, an unknown `:protocol`, frames sent before the handler accepts, and a callback that closes, aborts, sends or raises on its own socket (#468, #469, #470, #483, #484, #486, #487, #488, #493) |
| `test_ws_limits.nim` | A WebSocket client that does not read is dropped at `maxWsSendBacklog`, with loop-thread and off-loop senders; `ws.abort` cuts one, closing or not; `bufferedAmount` from another thread; `pauseReading` on h1, wss and h2: the client is held up, siblings go on, nothing is lost or reordered, and either side's close, a vanished client, the keepalive and a shutdown meet a paused WebSocket (#431). Also run under TSan |
| `test_ws_closing.nim` | What an application may rely on as a WebSocket ends, over HTTP/1.1, HTTP/2 and HTTP/3: `onClose` never runs inside a send, close or abort, for a broadcast to a list that it removes from, runs once, and can read the request (#588). Messages that arrive before an async handler asks for them, more than `maxWsReceiveQueue` of them too, are not lost (#586). What a client sent before it closed, or ended its side, is answered ahead of the close frame by every kind of async handler, slow ones too, a stuck one is given up, an answer paced by `ws.onDrain` is sent to its end, however slowly the client reads, and ends if the client goes, never reads or is shut down on, one that has read a message and returned holds nothing up, and a shutdown waits for the answers (#585). `nimble testchronos` runs it with chronos |
| `test_adapter_ws.nim` | `ws.messages` with a handler slower than its client: reading stops at `maxWsReceiveQueue` and resumes, on h1 and h2, and nothing locks up whichever side ends it (#431). A handler whose client left before the first `ws.messages` ends (#520). The message and its kind under any name of the application's, `_` too (#587). `nimble testchronos` runs it with chronos; h3 is in `conformance/h3websocket` |
| `test_sse_shutdown.nim` | Open SSE streams ended from `onLoopDrain`, or by a thread that watches `isDraining` and posts to the loops, get a clean end on h1, h2 and h3 (HTTP/3-capable curl, else skipped) well before the grace period is over; one left open is cut then (#431) |
| `test_ref_crossing.nim` | Refs moved to another thread with `isolate(...)`, by `loop.post` and by `req.blocking`, thousands of times: ORC's per-thread list of possible cycles must not go with them (#431). `test_adapter_loops.nim` has the awaited `req.blocking`. Also run under TSan |
| `test_peer_ip.nim` | The peer address of a connection formatted on two threads at once: each gets its own (libc's `inet_ntoa` shares one buffer on macOS and musl) |
| `test_adapter_loops.nim` | The features of `test_loop_post.nim` with the async adapters: coroutines started from a loop hook or a posted task before any request used the adapter, and SSE streams of parked handlers ended at the drain; refs taken, returned and raised by an awaited `req.blocking` (#431). A loop with no file descriptor left still runs posted tasks and their coroutines, and `start` raises when there are too few for the loops, but not when there are just enough. `nimble testchronos` runs it with chronos |
| `test_two_adapters.nim` | A program that imports both async adapters: a server whose handlers use asyncdispatch beside one whose handlers use chronos (`tests/chronosside.nim`). Needs `-d:vortexChronos`, and does nothing without it. |
| `test_worker_hooks.nim` | `onWorkerStart` / `onWorkerStop` run once per worker on its own thread around every `blocking:` body, a raising start hook fails `start()` and takes the other workers back, and `workerStats` counts busy, queued and shed as read by the owner, a loop and a worker (#430). Also run under TSan |
| `test_drain_upload.nim` | A request still arriving at the drain finishes within the grace period (#430): its body on a buffered and a streaming route over h1, h2 and h3 (HTTP/3-capable curl, else skipped), and its head over h1; the connection then closes, one that never finishes ends with the grace period, an idle one closes at once |
| `test_drain_delay.nim` | `drainDelay` and `isDraining` (#430): new and kept-alive connections, HTTP/2 included, are served and told until the delay is over, which comes on top of `shutdownHardTimeout`; `isDraining` before a start, after a close, per server, on a worker, and from another thread during the close. Also run under TSan |
| `test_shutdown_threads.nim` | `close()` on a thread that ends, a loop detached by the hard timeout, a loop that died under a worker, a server that is dropped without `close()`, and `ws.send` / `res.send` from an application thread during and after `close()`. Also `close()` / `waitFor` on several threads at once, in a handler, a `blocking:` body, a hook and a signal handler, one that comes between two steps of a reload included, and `reloadTls` / `lastTlsReloadError` during and after it, also when a worker had to be left behind (#576). Built with `-d:useMalloc`; also run under ASan (the `sanitize` job) and TSan (`nimble testrace`) |
| `test_multi_server.nim` | Multiple `Server` instances in one process are independent. A second one on a port already served is refused, but not once the first was asked to stop, nor when another process shares the port (#501). One on a specific address beside one on the wildcard gets all connections to its address (#501) |
| `test_config_limits.nim` | Every numeric setting by itself at `high(int)`: the server starts, serves HTTP/1.1, HTTP/2, a WebSocket and HTTP/3 (HTTP/3-capable curl, else skipped) and stops; and at -1: `start` refuses it by name (#553). A failure names the setting |
| `test_remote_address.nim` | `req.remoteAddress` (peer IP) and `req.forwardedFor` (SEC1) |
| `test_forwarded.nim` | X-Forwarded-Proto/-Host/-For, or RFC 7239 Forwarded with `settings.forwardedHeaders`, believed only from `settings.trustedProxies`, ignored otherwise (fail-safe). Forged ones that a proxy appended to, on the same line or another, do not count, nor does the family that is not configured, over h1, h2 and h3 (HTTP/3-capable curl, else skipped). Ports and brackets are left out of `req.clientIp` (#552) |
| `test_proxy_protocol.nim` | PROXY protocol v1/v2 parsing + trust gating; overrides `req.remoteAddress` (SEC1) |

### Security

| Test | Verifies |
|------|----------|
| `test_security_parsing.nim` | Request smuggling, integer overflow, pure/fast parser hardening |
| `test_security_dos.nim` | Live-server denial-of-service budgets (asserts the secure behavior) |
| `test_security_headers.nim` | `securityHeaders()` OWASP baseline + `req.isSecure` gating (SEC2) |
| `test_security_headers_toggle.nim` | `settings.securityHeaders` auto-inject toggle |
| `test_ratelimit.nim` | Per-client token-bucket rate limiting (SEC3, OWASP API4:2023), independent policies on one key (#432) |
| `test_ratelimit_shared.nim` | The process-wide `newRateLimiter` (#432): one limit over several threads, loops, servers and `blocking:` bodies, its memory bound, copies. Also run under TSan by `nimble testrace` |

> The compression tests (`test_compression`, `test_streaming_compression`,
> `test_request_decompression`, `test_zstd_compression`) and the TSan suites
> `test_thread_race` and `test_blocking_race` match the default `tests/test_*.nim`
> glob but only carry weight with the right build: the compression tests skip
> without their `-d:http*` flags (CI's `NIM_COMPRESS=1` supplies them; a plain
> local `nimble test` skips them), and `test_thread_race` / `test_blocking_race`
> only detect their races under ThreadSanitizer. All have dedicated tasks too
> (see [Opt-in feature tests](#opt-in-feature-tests)).

---

## Opt-in feature tests

Separate `nimble` tasks because they need a build flag or an extra dependency.

| Task | CI | Verifies |
|------|----|----------|
| `nimble testgzip` | local | gzip response compression (`settings.compress`, `-d:httpGzip`, links zlib). Runs `test_compression.nim` (compressible body round-trips; identity without `Accept-Encoding`; small bodies and non-compressible types skipped; ranges, entity tags, conditional requests and `res.headers` beside compression, over each protocol, #490). Gzip is *also* exercised in CI through the `interop` job. |
| `nimble teststreamcomp` | **yes** (`teststreamcomp`) | Streaming response compression: `res.sendHead`/`write`/`finish` (thus SSE and file streaming) compressed with gzip + brotli, over HTTP/1.1 (chunked) and h2c; curl + the gzip/brotli CLIs verify framing and a byte-exact round-trip. `HEAD` of a static file has the headers of the `GET`, whatever its size (#476) |
| `nimble testreqdecomp` | **yes** (`testreqdecomp`) | Inbound request-body decompression (`settings.decompressRequest`): gzip/br bodies decoded into `req.body` over h1 + h2c, a decompression bomb rejected with 413, a corrupt body with 400, and a streaming route given the encoded bytes over HTTP/1.1, HTTP/2 and HTTP/3. |
| `nimble testzstd` | **yes** (`testzstd`) | Zstd response compression, buffered + streamed over HTTP/1.1 and h2c, plus br/zstd/gzip Accept-Encoding negotiation (q-values + tie-break); byte-exact round-trip via the zstd/brotli/gzip CLIs. |
| `nimble testdeflate` | **yes** (`testdeflate`) | WebSocket permessage-deflate (RFC 7692, `-d:wsDeflate`, links zlib) over a live server and the negotiation, with separators in quoted parameters (#573), plus the h2 (RFC 8441) deflate case. |
| `nimble testrace` | **yes** (`testrace`) | ThreadSanitizer regression suites: `test_thread_race` (the handler/stream-route closure refcount race across loop threads at `start()`/shutdown), `test_blocking_race` (C3/IMP2 -- a `req.blocking:` worker reading a request snapshot rather than live h2 state, under concurrent h2c blocking requests -- plus the awaitable-emit double-release race: many concurrent h2 streams whose awaitable `req.blocking` bodies emit their response inside the body, so the prNone response and the prAwait omBlockingDone must not double-release the pkAwait pin), `test_http2_blocking_input` (HTTP/2 input processed while workers read their bodies, #430), `test_blocking_args` (the `req.blocking(a, b, ...)` box refcount touched on one thread only), `test_router_race` (concurrent route-trie traversal on a multi-threaded server), `test_shared_closures`, `test_adapter_closures` and `test_shared_refs` (closures, coroutines and refs of the application on every loop; the count of a shared closure is marked as a benign race, that one word only, by `src/vortex/sharedrefs.nim`, #489), `test_drain_blocking` (workers and loops through a graceful drain, #435), `test_shutdown_threads` (sends from an application thread while the loops exit), `test_ratelimit_shared` (one limiter called from several loops and workers, #432), `test_hooks_race` (`onComplete` / `onError` closures called from every loop and worker thread, with `onDisconnect`, #430 and #431), `test_offloop_send` (sends and files from `blocking:` bodies and an app thread, #424), `test_drain_delay` (`isDraining` from another thread during a close), `test_worker_hooks` (the worker hooks and gauges), `test_loop_post` (tasks posted to loops that serve, drain, end and die), `test_ref_crossing` and `test_adapter_loops` (refs moved between threads, tasks and hooks with an async adapter), `test_ws_limits` (the send backlog counted on both sides of the outbox), and `test_adapter_ws` (see its header). TSan aborts on any data race. |
| `nimble testchronos` | **yes** (`testchronos`) | The chronos async adapter: the shared `test_adapter.nim` suite rebuilt with `-d:vortexChronos`; chronos is opt-in so this build is kept out of the default suite. |
| `nimble leakcheck` | **yes** (`leakcheck`, LeakSanitizer) | `tests/leakcheck.sh`: the shared `test_adapter.nim` suite built against asyncdispatch and chronos (`strict` adds the `-d:chronosStrictReentrancy` build) and run under a leak checker, `leaks --atExit --list` over a `-d:useMalloc` build on macOS, LeakSanitizer over the `NIM_SANITIZE=1` build on Linux. Fails when any leaked block (a root or a block only another leak reaches, each by its own allocation stack) was allocated by a dispatcher (`newDispatcher`) or by the adapters' thread-local reader tables, which a loop thread's teardown must release (#422), or when the suite did not run to its end (on macOS its final success line, since `leaks` reports on any exit and does not pass the suite's exit status on; on Linux the suite's exit status); the suite's other leaks are counted but do not fail it. |

## Packaging: a user's build

The default suite compiles with this repo's config and `--path:src`, so it
cannot see what a user's build gets wrong. These two scripts build the way a
user does: from outside the checkout, with no repo config, nothing in the
environment, and no loader variables at run time. Each consumer must link
OpenSSL >= 3.5, share it with ngtcp2's crypto library (one libssl in the
process), and serve an HTTPS request that curl makes to it.

| Script | CI | Verifies |
|--------|----|----------|
| `bash tests/packaging/installed_build.sh [--chronos]` | **yes** (`macos`, `macos-latest`) | Installs the working tree as a nimble package into a scratch nimble dir, checks every non-.nim build input (the ngtcp2 shim's `.cpp`/`.h`) was installed, then builds a sync, asyncdispatch and (with `--chronos`) chronos consumer against the install. On macOS it also requires exactly one libssl image in the process (`DYLD_PRINT_LIBRARIES`, ignoring the shared-cache images dyld reports as delayed); on Linux, that libssl resolves from pkg-config's libdir. Needs `curl` and `openssl` on PATH, and `pkg-config` on Linux. |
| `docker run --rm -v "$PWD:/vortex:ro" <image> sh /vortex/tests/packaging/distro_smoke.sh [--h3-from-source]` | **yes** (`distros`: Fedora 43 and latest (OpenSSL 4), Ubuntu 26.04, Arch, Debian 13 and Alpine 3.23 from source) | A stock image with distro packages only, Nim built from the release tarball. `--h3-from-source` builds nghttp3 + ngtcp2 into `/opt/h3`, which only `PKG_CONFIG_PATH` names, and requires the binary to resolve them through its own RUNPATH. |

**Intel Macs: limited support.** Apple dropped Intel x86_64 in macOS Golden
Gate, and Homebrew's Intel support is Tier 3 (no bottles: OpenSSL, ngtcp2 and
nghttp3 all build from source, which ran past the CI job budget), so Intel macOS
is not tested in CI; the `macos` job runs on Apple Silicon only. vortex may
still build there, since `transport/ossl_link.nim` still searches the
`/usr/local` Homebrew prefix, but nothing verifies it. Reports and fixes are
welcome; they are not prioritized.

---

## Docker conformance & load suites

Each builds a vortex server image (and usually a client image), runs a
third-party tool over a private docker network, and exits non-zero on any
finding or failure. All need Docker; `interop` also needs host `openssl`.

| Task | CI | Tool | Verifies |
|------|----|------|----------|
| `nimble redbot` | **yes** (`redbot`) | [REDbot](https://redbot.org) | HTTP/1.1 conformance; fails on any BAD-level finding |
| `nimble h1spec` | **yes** (`h1spec`) | [h1spec](https://github.com/dropseed/h1spec) | HTTP/1.1 request/header/body/framing cases |
| `nimble h2spec` | **yes** (`h2spec`) | [h2spec](https://github.com/summerwind/h2spec) | HTTP/2 conformance over TLS |
| `nimble h3spec` | **yes** (`h3spec`) | [h3spec](https://github.com/kazu-yamamoto/h3spec) | HTTP/3 + QPACK error-case group (QUIC transport group excluded) |
| `nimble h3websocket` | **yes** (`h3websocket`) | [aioquic](https://github.com/aiortc/aioquic) | HTTP/3 WebSockets (RFC 9220) echo/handshake; an idle one outliving the client's QUIC idle timeout (#436); a raise closing only its own connection (#430); downloads from several loops completing in a drain (#437); one 1001 per WebSocket and a prompt close on graceful shutdown (#437), also for one held by `ws.blocking:`, one whose `onClose` raises and one the client stopped reading; a close behind a shut window; a client that never opens its window on a response is cut off after `bodyTimeout`, or loses only that response if a WebSocket or an unfinished answer shares the connection, and a slow one is served, beside a busy WebSocket too; a worker task longer than `bodyTimeout` is not charged to the client; a WebSocket opened during a download is answered in the middle of it; a refused `req.blocking:` tells which side closed the WebSocket; a full `ws.messages` queue holds the client up and loses nothing, and a client that takes nothing is dropped at `maxWsSendBacklog` (#431) |
| `nimble autobahn` | local (paused) | [Autobahn](https://github.com/crossbario/autobahn-testsuite) | Full RFC 6455 WebSocket suite; paused in CI for runtime (see `ci.yml`) |
| `nimble zap` | **yes** (`zap`) | [OWASP ZAP](https://www.zaproxy.org/) | Passive baseline scan; gates against dropping a security header |
| `nimble testssl` | **yes** (`testssl`) | [testssl.sh](https://testssl.sh/) | TLS protocols/ciphers/vulnerabilities; fails on HIGH/CRITICAL |
| `nimble h2load` | **yes** (`h2load`) | [h2load](https://nghttp2.org/) | h1 + h2c load/stress smoke; fails on any failed/errored/non-2xx |
| `nimble h3load` | **yes** (`h3load`) | h2load (HTTP/3) | QUIC throughput/stress with a real QUIC client; fails on any failed/errored/non-2xx |
| `nimble interop` | **yes** (`interop`, matrix `mtls=0` and `mtls=1`) | Node / Python / Go / Rust / Java clients | Cross-client HTTP/2 + TLS + gzip over every method; asserts h2 negotiation and gzip round-trip; mTLS mode checks the client-cert subject |
| `nimble brotli` | **yes** (`brotli`) | Node / Python / Go / Rust / Java clients | Same harness with `INTEROP_ENCODING=br`: every client requests and asserts `Content-Encoding: br` and decodes it with its ecosystem's brotli library |

Details for each live in the matching `conformance/<name>/README.md`.

---

## Stress soaks (pass/fail)

Focused soak tests that drive **one workload** at a vortex server, sustained, and
**verify** it: streaming transfers are checksummed and any mismatch, echo
mismatch, non-2xx, or missing SSE event **hard-fails**. Responses are discarded
so memory stays flat; the server's CPU/RSS is printed each interval. Each task
builds the server (a **protocol × server-runtime** matrix) and a load client,
which is an axis of its own (`VORTEX_CLIENT`): the Python canary (httpx +
websockets + aioquic) by default, or a compiled Nim navi client. Local-only. See
`conformance/stress/README.md`.

| Task | Workload |
|------|----------|
| `nimble stressRequests` | buffered GET/POST/PUT at `/echo` with req/resp compression |
| `nimble stressWs` | persistent WebSocket echo |
| `nimble stressSse` | SSE subscribe; server drops mid-stream; reconnect + Last-Event-ID |
| `nimble stressStreamUpload` | stream up; the **server** verifies the SHA-1 |
| `nimble stressStreamDownload` | stream down; the **client** verifies the SHA-1 |
| `nimble stressMixed` | **all five of the above at one server at the same time**, with the cell's workers split across them -- one transfer in flight per client for each streaming slice, the rest shared by `requests`/`ws`/`sse` (`VORTEX_MIX`); progress is checked per workload |
| `nimble stress` | short smoke of all six (default 20 s; honors an explicit `VORTEX_SECONDS` / `VORTEX_STREAM_BYTES`); fails on any. `run.sh` inlines a per-cell smoke size: 64 MiB for the five single-workload cells at **any** smoke duration, and the `mixed` short default (2 MiB) for `mixed`. Then two targeted steps: `streamdownload` on h2 at `VORTEX_DOWNLOAD_CHUNK=1048576` (the parked-producer path; skipped when the caller set `VORTEX_DOWNLOAD_CHUNK`, since a non-zero value already reached every step and `0` opts out) and `ws` on the async server over h2 and h3 (`rt.ws`'s Extended CONNECT leg), skipped when the matrix already covered it |

`nimble stressMixed` is the only soak that drives more than one workload at a
time, so it is the only one that can see interactions *between* workloads: a
bulk transfer competing with short requests for a loop thread, an idle SSE
stream next to a busy upload on one QUIC connection, h2 flow control shared
between one big stream and many small ones. The chaos sidecar has always
generated such traffic but never verified it (it swallows its errors by
design), so the bytes went unchecked. `nimble stress` runs it as a sixth short
cell per matrix entry. Its report line carries a per-interval delta next to each
slice's cumulative tally, so a slice that stops counting is visible without
diffing successive lines; a slice that wedges outright blocks the cell and trips
the client's `deadline + 60 s` stall net, exactly as in a single-workload soak.

Configured by `VORTEX_*` env (mirrors nim-navi's `NAVI_*`); the matrix is
`VORTEX_PROTO` × `VORTEX_SERVER`:

| Var | Default | Description |
|-----|---------|-------------|
| `VORTEX_PROTO` | `h2` | Transport: `h1` \| `h2` \| `h3` \| `all` (`all` = h1 + h2 + h3; h3 drives QUIC via aioquic and runs all six workloads, `mixed` included, with `ws` over RFC 9220 Extended CONNECT; h3 cells reuse the h2 server image, so the extra cost is one client run per cell, see the stress README) |
| `VORTEX_SERVER` | `sync` | Handler runtime: `sync` \| `async` \| `async-await` \| `chronos` \| `chronos-await` \| `all` (`async`/`chronos` = `vortex/asyncdispatch` / `vortex/chronos` without an in-handler `await`; the `-await` variants exercise the `await` path). `VORTEX_PROTO` and `VORTEX_SERVER` also take a comma- or space-separated list (`h2,h3`, `sync,async`) |
| `VORTEX_CLIENT` | `python` | Which load client drives the cells: `python` \| `navi` \| `all`. `python` is the httpx + websockets + aioquic canary, the default and the harness's interop reference (and its only non-ngtcp2 QUIC stack); `navi` is the compiled Nim client, for the cells where the Python event loop and not vortex is the ceiling; `all` runs every cell **twice**, python then navi, with the client as the innermost loop so both hit the same freshly built server image. The chaos sidecar stays Python either way |
| `VORTEX_NAVI_BACKEND` | `chronos` | `chronos` \| `asyncdispatch`: the navi client backend the binary is **built** against. A docker build arg, so it is fixed per image rather than per cell |
| `VORTEX_NAVI_REF` | the sha pinned in `conformance/stress/client/navi/Dockerfile` (nim-navi `62244a8`) | nim-navi ref the navi client image is built from; empty keeps the pin. Pinned, not latest, so a navi change cannot silently move vortex's numbers. Pass a **sha**: a branch or tag name is frozen by the docker build cache at its first build on that host |
| `VORTEX_SECONDS` | `60` | Runtime per cell, in seconds |
| `VORTEX_REPORT_SECONDS` | `60` | Cadence of the status-code + server-RSS report |
| `VORTEX_CONCURRENCY` | `32` | In-flight requests per client (async fan-out width); under `mixed` this is the per-client worker budget, **split** across the five workloads rather than given to each, and it must be at least the number of workloads in the mix (5 by default) -- a smaller value is refused with exit 2 instead of overshot |
| `VORTEX_CLIENTS` | `3` | Client workers per cell |
| `VORTEX_REQ_COMPRESSION` | `gzip` | Request-body encoding the client sends (server decompresses): `none` \| `gzip` \| `br` \| `zstd` |
| `VORTEX_RESP_COMPRESSION` | `gzip` | Response encoding the server applies: `none` \| `gzip` \| `br` \| `zstd` |
| `VORTEX_STREAM_BYTES` | `1073741824`, or `67108864` when `VORTEX_SECONDS` < 1200; `mixed`: `16777216`, or `2097152` when `VORTEX_SECONDS` < 1200 | Streaming transfer size in bytes: 1 GiB for a real soak, 64 MiB for a short run, because one 1 GiB transfer takes ~125 s on `streamupload` h3 and ~163 s on `streamdownload` h3 (4-15 s on h1/h2) and a cell that finishes none counts none. The 1200 s threshold is ~7x that worst case: counting iterations needs a comfortable multiple of one transfer, and these soaks are run oversubscribed (eight or more cells at one host), where a transfer takes several times its measured best. `mixed` follows the same rule at 16 MiB / 2 MiB: its streaming slices share one client event loop with 30 request/ws/sse workers, so a mixed h3 download moves ~0.2 MB/s whatever the body size, which is ~10 s for 2 MiB and ~90 s for 16 MiB. An explicit value always wins; each cell prints the size it ran at in its banner, and `nimble stress` inlines a per-cell smoke size |
| `VORTEX_DOWNLOAD_CHUNK` | `0` | Bytes per `res.write` on the server's `/download`. `0` keeps the historical body (`sendFile` on sync, awaited 64 KiB writes on async); `N > 0` switches every build to `N`-byte `res.write` calls with `onDrain` re-registration, so a value above `respHighWater` (64 KiB) parks the producer, the path #399 stalled; the async handlers await the producer's completion, so they still suspend for the transfer. Applies to every cell that downloads (`streamdownload`, `mixed`, the chaos sidecar in every workload); the clients verify the same SHA-1 unchanged. Leading zeros are stripped and the ceiling is `1073741824` (1 GiB; exit 2 above it), and the server clamps a chunk above `STREAM_BYTES` to it. When non-zero, every cell's banner gains `, chunk=<size>` |
| `VORTEX_MIX` | `requests=40,ws=20,sse=20,streamupload=10,streamdownload=10` | `mixed` only: how one cell's worker budget splits across the five workloads. Weights, normalized by the sum of the weights that compete for the same workers (so `requests=100` alone is not "100%"); an omitted workload keeps its default and an explicit `0` drops it from the cell (and from the progress check). For `streamupload`/`streamdownload` the weight is **presence-only**: they are fixed at one transfer in flight per client. The rest is allocated by largest remainder with a floor of one worker each. A repeated key or a non-integer weight exits 2 |
| `VORTEX_RUN_ID` | this run's PID | Isolation id for the docker network / container / image names, so several runs can go in parallel without clobbering one another |
| `VORTEX_CHAOS` | `all` | Chaos sidecar: `none` \| `all` \| CSV of `slowread` \| `slowwrite` \| `idle` \| `abort` \| `vanish`. Launches a second, **unverified** misbehaving client per cell alongside the verified canary (see below); `none` = no sidecar (and no drain pause), the behavior from before the knob existed |
| `VORTEX_CHAOS_CONC` | `8` | Chaos sidecar worker count |
| `VORTEX_CHAOS_SEED` | `1` | Seed for the sidecar's per-worker RNG, so a failing chaos schedule replays exactly |
| `VORTEX_CHAOS_GATE_SECONDS` | `180` | How long a cell waits for the sidecar's `chaos: baseline fds=N` line before giving up on the cell; its pre-baseline warm-up takes minutes on a loaded h3 host |
| `VORTEX_CHAOS_DRAIN_SECONDS` | `150` | How long a cell waits for the sidecar to exit after a passing canary (drain pause plus settle re-sampling); on cap the cell fails as a sidecar watchdog (exit 3) |

The `VORTEX_SERVER` axis runs each soak against the sync, `vortex/asyncdispatch`,
and `vortex/chronos` servers - e.g. `VORTEX_SERVER=chronos nimble stressWs`
exercises chronos's WebSocket path under load.

`VORTEX_CLIENT` makes the **load client** an axis as well. The Python canary is
the default and stays the interop reference: a green run proves vortex serves a
widely deployed third-party stack (httpx, h2, websockets, aioquic) under load,
and aioquic is the only QUIC implementation in the harness that is not ngtcp2.
`VORTEX_CLIENT=navi` swaps in a compiled Nim client built on navi
(`conformance/stress/client/navi/`) that verifies exactly the same contract and
prints exactly the same line grammar - the same three-token
`[<workload> <proto> <server>]` report prefix, the same pass/`FAIL` banners, the
same exit codes, config errors on stdout with exit 2 - so a watcher written
against a python log works on a navi log unchanged; the client is named by the
cell banner's `client=navi/<backend>` token and by a `client: navi/<backend>
<sha>` header line, never by a fourth prefix token; the navi client also prints
its own `client: rss ... heap ...` footprint beside each report line, and its
backend defaults to chronos because navi's asyncdispatch timeout guard pins
completed requests for the timeout window (nim-navi #468), and it forces an
ORC cycle collection every second because the runtime's adaptive trigger stops
firing in an async program (an `sse` h1 cell reached 15 GB RSS in 120 s without
it). Reach for it when the
question is vortex's own throughput, h3 behaviour under a peer that is not the
bottleneck, or a cross-check against an independent HTTP implementation:
measured back to back in 60 s cells on one host, navi completed 5.2x the h2
`requests` of python (673968 against 130464) and moved 5.8-5.9x the bytes on the
h3 streaming cells (245 and 437 MB/s against 42 and 74 MB/s), so most of the
harness's h3 figures were aioquic's. Two caveats go with it. vortex and navi share an
author and the ngtcp2 + nghttp3 QUIC stack, so a cell that passes only under navi
is not interop evidence and a navi h3 pass is not foreign-stack evidence; and a
failure under navi has two suspects, so re-run the cell with
`VORTEX_CLIENT=python` and reproduce the request with `curl` / `h2load` / the
Python client before touching vortex. The sizing figures above and the 1200 s
`VORTEX_STREAM_BYTES` threshold were measured at the **Python** client, and the
defaults stay client-agnostic until navi figures exist.

`VORTEX_CHAOS` adds a **chaos sidecar**: a second client container that
misbehaves on purpose (slow reads, drip-fed uploads, idle connections,
mid-transfer aborts, abrupt vanishing with no goodbye) while the verified
workload keeps running unchanged as the canary. Its induced transport errors are
expected and swallowed; what it asserts is server health - the canary must still
pass, and the server's open-fd count (a third field on `/stats`) must return to
its pre-run baseline after a drain pause, so teardown leaks fail the cell.
Verdicts merge canary-first: the sidecar can add a failure but never mask one.
On top of the five generic behaviors, the sidecar runs **workload-targeted**
variants selected by `VORTEX_WORKLOAD` (slow, idle, and vanishing SSE clients
for `stressSse`, half-closing WebSocket clients for `stressWs`, mid-body-dying
uploaders for `stressStreamUpload`, ...); enabling a style enables both its
generic and targeted forms, and `stressMixed` gets **every** targeted variant
since it drives every route at once. Chaos is on by default; `VORTEX_CHAOS=none` gives a
chaos-free run (no sidecar, no drain pause). See `conformance/stress/README.md`
for the behavior catalog, exit codes, and per-transport degraded modes.

---

## Interactive load & stress (Grafana)

Two Docker-based tools that drive load at a vortex server and stream metrics to a
local Grafana + Prometheus stack for live charts. Unlike the pass/fail load smokes
above (`h2load`/`h3load`), these are **interactive**: they leave the observability
stack running so you can watch a run and compare runs over time. Not wired into
CI. Each brings up its own stack on its own ports; stop it with the runner's
`--down` (add `-v` to also drop retained history).

| Task | CI | Driver | Grafana | For |
|------|----|--------|---------|-----|
| `nimble loadtest` | local | k6 | http://localhost:3000 | Hold a chosen load; chart client throughput, latency (p50/p95/p99), errors, plus server CPU/memory |
| `nimble saturate` | local | h2load | http://localhost:3001 | Saturate (max req/s); chart the server's own CPU/memory live, with achieved req/s as a summary |

Both build the selected backend(s) (`BACKEND=h1|h2|h2-gzip|all`) from the shared
`conformance/loadtest/loadtest_server.nim` (TechEmpower-style `/plaintext`,
`/json`, `/big`) and show the server's own CPU/memory sampled from `docker stats`
(pushed to a Pushgateway -- cAdvisor can't name containers on Docker Desktop).

**`nimble loadtest` (k6).** Holds a load and charts the client's view. Also
varies the handler runtime (`RUNTIME=sync|async|async-await|chronos|chronos-await|all`)
and the load model (`MODE=throughput|rate`); knobs: `DURATION`, `VUS`, `RATE`,
`ENDPOINT`. Latency is a Prometheus native histogram. k6 cannot drive HTTP/3 or
h2c, and its memory grows with total requests, so long high-rate runs are
memory-bound. See `conformance/loadtest/README.md`.

**`nimble saturate` (h2load).** Saturates the server so the *client* is not the
bottleneck; knobs: `DURATION` (seconds), `CONNS`, `STREAMS` (h2), `ENDPOINT`.
Achieved req/s is a summary stat, not a live curve (h2load reports only at the
end); the live signal is the server's CPU/memory. h2load drives h1/h2c/h2-TLS;
for HTTP/3 saturation use `nimble h3load`. (Formerly `nimble stress`; that name
is now the per-workload soaks above.) See `conformance/stress/README.md`.

---

## Fuzzing

libFuzzer with AddressSanitizer and UBSan over everything that takes bytes from a client: the
parsers and decoders, and whole HTTP/1.1, HTTP/2, HTTP/3 and WebSocket connections through the
event loop. Each target compares with a model or a second implementation, so it finds wrong
answers as well as crashes.

| Task | Fuzzes |
|------|--------|
| `nimble fuzz` | every target, or those in `VORTEX_FUZZ_TARGET` |
| `nimble fuzzHttp1`, `fuzzHttp2`, `fuzzHttp3`, `fuzzWs` | one protocol: its parsers and a connection |
| `nimble fuzzFields` | field values, the PROXY header, response heads |
| `nimble fuzzDecode` | gzip, brotli, zstd, multipart, JSON |
| `nimble fuzzRouting` | the router, its dispatch and static files |

Knobs: `VORTEX_FUZZ_SECONDS` (per target, 60), `VORTEX_FUZZ_INTENSITY` (`light`, `normal`,
`deep`), `VORTEX_FUZZ_JOBS`, `VORTEX_FUZZ_MODE` (`run`, `replay`, `merge`, `coverage`,
`minimize`). CI replays the seeds and fuzzes for 2 minutes per target on each pull request
(`fuzz`, `fuzz-selftest`), and for 30 minutes per target every night (`fuzz.yml`), which opens an
issue for what it finds. See `fuzz/README.md`.

---

## Benchmarks

Performance measurement, not pass/fail (CI does not gate on throughput numbers).

Dockerized per-workload perf suite (same `VORTEX_*` knobs as the stress soaks;
see `conformance/bench/README.md`):

| Task | Measures |
|------|----------|
| `nimble benchRequests` | Buffered GET/POST/PUT throughput (req/s) + latency |
| `nimble benchWs` | WebSocket echo (msg/s) + round-trip latency |
| `nimble benchSse` | SSE (evt/s) + inter-event latency |
| `nimble benchStreamUpload` | Stream upload throughput (MB/s) |
| `nimble benchStreamDownload` | Stream download throughput (MB/s) |
| `nimble bench` | Short smoke of all five above (20 s, 64 MiB) |

Local (non-Docker) throughput tools:

| Task | Measures |
|------|----------|
| `nimble perf` | HTTP/1.1 throughput vs httpbeast / powpow / mummy / asynchttpserver / chronos |
| `nimble perf2` | HTTP/2 (h2c) throughput vs HTTP/1.1 on vortex; CI runs a short smoke of it |
| `nimble benchServer` | Builds the release TechEmpower server (`bench/handlers`) for `bench/run.sh` (wrk/oha/ab/h2load) |

The Dockerized `bench` suite runs anywhere (builds happen in Linux containers);
its numbers are for relative/regression tracking, not absolute peak (the
Python client caps cheap-endpoint throughput). Use `nimble saturate` (h2load)
for absolute peak req/s and `nimble h3load` for HTTP/3 throughput.
