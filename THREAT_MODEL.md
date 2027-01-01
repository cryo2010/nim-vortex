# Threat model

vortex is a from-scratch HTTP/1.1, HTTP/2, and HTTP/3 server, so it sits on the
untrusted-input boundary: it parses attacker-controlled bytes on every
connection. This document describes what it defends against, organized with the
STRIDE framework (Spoofing, Tampering, Repudiation, Information disclosure,
Denial of service, Elevation of privilege), and how each defense is verified.

To report a vulnerability, see [SECURITY.md](SECURITY.md). For how to turn these
defenses on and tune them, see [HARDENING.md](HARDENING.md).

The guiding principle is **bounded by default**: every place where a client can
make the server allocate memory, spawn work, or hold a resource has a limit with
a safe default, configurable in `initVortexConfig`.

## System and trust boundaries

- **Client to server (untrusted).** Every byte from a connection is
  attacker-controlled until parsed and validated. This is the primary boundary
  and where most defenses live.
- **Fronting proxy or CDN (optional, semi-trusted).** When present, vortex can
  recover the real client IP and the client-facing scheme/host from a HAProxy
  PROXY header or from the `X-Forwarded-*` headers (or RFC 7239 `Forwarded`
  instead, whichever `forwardedHeaders` names, never both), but only
  from a peer in the `trustedProxies` allowlist. With no trusted proxies
  configured, forwarded headers are ignored entirely (fail-safe), and
  `req.clientIp` peels only trusted hops, so a client cannot forge its apparent
  address. That rests on the proxy writing these headers: what no trusted proxy
  overwrites, appends to or removes reaches vortex as the client sent it, and
  cannot be told from the proxy's own.
- **Loop thread and worker pool (internal).** Blocking work runs on a worker
  pool. A `req.blocking:` worker reads a value-only snapshot of the request
  captured on the loop thread, never live loop-owned memory, so a handler on a
  worker cannot race or dangle loop state.
- **Transport crypto (trusted upstream).** TLS and ALPN are OpenSSL's (>= 3.5);
  QUIC is ngtcp2's, with OpenSSL as its crypto backend. vortex layers policy on
  top (versions, ciphers, verification) but does not implement the primitives.

## STRIDE analysis

Each row: the threat, vortex's defense, and how it is verified. "Verified by"
names the test/fuzz/conformance coverage (see the Verification section).

### Spoofing (identity)

| Threat | Defense | Verified by |
|--------|---------|-------------|
| Forged client IP behind a proxy | Real client IP recovered from a PROXY header only from a `trustedProxies` peer (`proxyProtocol`), and from no header whose fields contradict each other. HTTP/3 carries no PROXY header: there the address is the sender's, under `Require` too | `test_proxy_protocol` |
| Spoofed `X-Forwarded-*` / RFC 7239 `Forwarded` headers | Believed only from a peer in `trustedProxies`; ignored entirely when none is configured (fail-safe). Only one family is read (`forwardedHeaders`, `X-Forwarded-*` by default), as a proxy that writes the one passes on the client's own copy of the other. All lines of a header are one list, so a line the proxy adds after the client's counts. `req.clientIp` walks the chain from its right end and returns the first non-trusted hop, peeling only trusted proxies, so a forged prefix can't move the result. `req.host` and `req.scheme` take the last value of `X-Forwarded-Host` / `-Proto`, or the outermost trusted proxy's `Forwarded` element. Left to the operator: a trusted proxy must write every header of the family, or remove it (HARDENING.md) | `test_forwarded` |
| Cross-site WebSocket hijacking (CSWSH) | `req.originAllowed(allowed)` gates the upgrade on an Origin allowlist; a cross-site page sends its own Origin, which is not in the list | `test_ws_origin` |
| Host-header confusion (HTTP/1.1) | A request with no `Host`, or more than one, or with one that is not a host and port (`user@host`, `a/b`, `a:b`), is rejected with 400 (RFC 9112 3.2), by the rule that `:authority` has on HTTP/2 and HTTP/3, where a `host` that differs from it resets the request. The authority of an absolute-form target replaces `Host`, in `req.headers` too. One with the scheme `https` on a plaintext connection is answered 421 (RFC 9110 7.4), unless the peer is in `trustedProxies`; `req.scheme` never comes from the target. Nor does it come from the `:scheme` of HTTP/2, which is not checked against the connection: a gateway that ends TLS passes on the client's | `test_http1_parser`, `test_router_features` |
| Unauthenticated client (when auth is required) | Optional mutual TLS: `verifyClient = Optional/Require` makes OpenSSL validate the client cert during the handshake; `req.clientCert` identifies the client by subject, SAN entries, issuer, serial and SHA-256 fingerprint, with names made to mislead (an embedded NUL, a line break) escaped or set apart, and the CA rotates through `reloadTls` without old sessions outliving it | `test_tls_advanced`, `test_tls_key_options`, `test_tls_client_identity`, `test_tls_client_ca_reload`, `test_h3_tls_ctx` |

### Tampering (integrity)

| Threat | Defense | Verified by |
|--------|---------|-------------|
| Request smuggling (CL/TE) | Reject Content-Length together with Transfer-Encoding, duplicate Content-Length, non-chunked TE (501), space in a field name, and bare-LF line endings (CRLF required), before dispatch | `test_security_parsing`, `test_http1_parser` |
| Request smuggling (HTTP/1.1 response before the request body) | A streaming route can answer while the body is still arriving. The connection then never parses another request, whatever sent the response (the handler, a `req.blocking` worker, an async continuation, a file stream, a 500 or 503): the response goes out (announcing `Connection: close` when its head is still to be written), the rest of the body is discarded without reaching the parser or the handler, for at most the drain deadline and the larger of 64 MiB and `maxBodySize` plus `maxHeaderSize`, and the connection closes. Work still running for the request does not extend that deadline, and one connection's input is read a bounded amount per loop pass. Only a body that arrived whole keeps it alive. h2 and h3 frame each stream, so there an early answer only stops that stream (RST_STREAM / STOP_SENDING with a no-error code) | `test_early_response`, `test_adapter` |
| Request smuggling (h2/h3 Content-Length vs body) | The declared `content-length` is reconciled against the body actually received on every path a request can end on, buffered and streaming alike, and a streaming body is rejected as soon as the running tally passes the declared length so excess bytes never reach a handler that relays them upstream. A mismatch is a stream PROTOCOL_ERROR (RFC 9113 8.1.1) / H3_MESSAGE_ERROR, not a dispatched request, and on h3 a rejected stream is skipped when the dispatch queue drains, so a request already refused on the wire cannot reach a handler even when its head and body were parsed in one read batch | `test_http2_request_body`, `test_http2_malformed`, `test_http3`, `test_h3_malformed_request` |
| One bad request ending the others on its connection (HTTP/3) | nghttp3 treats a malformed request as an error of the connection, on which a browser or proxy may have many requests. The server follows the frames of each request stream itself and judges its field sections, and the length of its body, before nghttp3 gets them, so a malformed request is reset alone (RFC 9114 4.1.2, `H3_MESSAGE_ERROR`). | `test_h3_malformed_request` |
| Response splitting / header injection | One rule (`fieldrules.sendableField`, `wireValue`) for every field an application supplies, in heads, trailers and informational responses, on all three protocols: in a value each control byte becomes a space, so CR, LF and NUL cannot reach the wire, and a field whose name is not a token, or is a pseudo-header or framing field, is left out | `test_response_fields`, `test_security_parsing` |
| Cookie attribute injection | `setCookie` and `setSignedCookie` raise `ValueError` for a `;` or a control character in the name, value, path, domain or `sameSite`, so a value the client chose cannot add `Domain` or drop `Secure` | `test_cookies` |
| Header injection via request trailers | A trailer section is a field section, so HPACK/QPACK-decoded trailers take the same name/value byte rules as the request head (lowercase token name, no CR/LF/NUL or edge whitespace in the value, no pseudo-header) and the connection-specific and framing fields RFC 9110 6.5.1 forbids there. h2/h3 reset the stream, h1 drops the field, so neither exposes it through `req.trailers` to code that logs or relays it | `test_http2_request_body`, `test_trailers`, `test_h3_malformed_request` |
| Framing injection via response headers and trailers | A `res.trailers` section is filtered by the same forbidden set on all three protocols (one shared predicate): `content-length`, which RFC 9110 6.5.1 forbids generating in a trailer section, and the connection-specific fields including `te`. A handler relaying an upstream's trailers cannot hand a client a second Content-Length for a message it has already framed | `test_trailers`, `test_http3` |
| On-path modification | TLS integrity (OpenSSL / ngtcp2); see Information disclosure for the policy vortex sets | conformance (`testssl`) |
| Cookie shadowing / tossing | On a duplicate cookie name (a distinct cookie an attacker set on a broader path or a sibling subdomain), `req.cookies[name]` returns the **first** occurrence, which per RFC 6265 §5.4 is the most-specific-path cookie the client sends first, i.e. the legitimate one rather than the attacker's broader-scoped shadow. `req.cookies.all(name)` exposes every value so a handler can detect the duplicate and reject the request outright | `test_cookies` |

### Repudiation (attribution)

vortex exposes the data needed to attribute a request: `req.remoteAddress` (the
direct peer, or the real client IP when a trusted PROXY header is honored) and
`req.forwardedFor()` (the parsed `X-Forwarded-For` hops, untrusted by default),
or `req.clientIp` where proxies are trusted.
Access logging and audit trails are the application's responsibility; structured
request/lifecycle logging hooks are a known gap (see Residual risk).

### Information disclosure

| Threat | Defense | Verified by |
|--------|---------|-------------|
| Downgrade to weak TLS | `minTlsVersion` defaults to TLS 1.2, set explicitly so TLS 1.0/1.1 are refused regardless of the system OpenSSL default; `tlsV13` restricts to 1.3; QUIC is always 1.3 | `test_tls`, `testssl` |
| Weak ciphers | `tlsCipherList` (1.2) and `tlsCipherSuites` (1.3) override OpenSSL's defaults; an invalid value fails fast at startup | `test_tls_key_options` |
| MIME sniffing / clickjacking / referrer leak | `securityHeaders` (opt-in) injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, plus HSTS on TLS; the `securityHeaders()` helper builds a per-response set (incl. CSP) | `test_security_headers`, `test_security_headers_toggle`, CI `zap` |
| Cookie theft (XSS / cross-site) | `setCookie()` defaults to `Secure`, `HttpOnly`, `SameSite=Lax` | `test_tls_helpers` |
| CRIME (compression oracle) | Response compression is off by default; enable `compress` only when the body is not attacker-influenced | (design default) |
| Server fingerprinting | `serverHeader` is configurable and can be blanked | (config) |
| Verbose errors | Error responses are generic and do not leak internals | `test_security_dos` |

### Denial of service

The largest category. Every client-driven allocation, work item, or held
resource is bounded.

| Threat | Defense | Verified by |
|--------|---------|-------------|
| HTTP/2 and HTTP/3 Rapid Reset (CVE-2023-44487), and resets a client provokes (CVE-2025-8671) | Per-connection budget for requests that the client ends early (`maxResetStreams`), GOAWAY(ENHANCE_YOUR_CALM) on HTTP/2 and `H3_EXCESSIVE_LOAD` on HTTP/3 when exceeded. A reset of an open stream counts, and so does a stream error or a body over its limit that makes the server end a request whose handler has started, once per request (over HTTP/3 a malformed request counts even if its handler has not started); a stream reset in the same read batch is never dispatched, so no handler or `blocking:` worker runs for a cancelled request | `test_security_dos`, `test_http2_budget`, `test_h3_reset_budget` |
| HTTP/2 framing floods (PING/SETTINGS/PRIORITY) | Per-connection control-frame budget (`maxControlFrames`) that decays on real progress in either direction (accepted requests and response DATA sent), GOAWAY when exceeded. Every overhead frame is charged before the work it forces, with no early return around it: PING and SETTINGS ACKs, a received GOAWAY, unknown frame types, CONTINUATION, a self-dependent PRIORITY (charged before its RST_STREAM reply is emitted), DATA on a closed stream, RST_STREAM on a closed stream beyond one per DATA frame sent, and SETTINGS per entry rather than per frame, so one 16 KiB frame cannot rewrite every stream's window thousands of times for a single unit (#234). A changed SETTINGS_INITIAL_WINDOW_SIZE costs one unit more for every 32 open streams, whose windows move with it, and no work is done for a stream that it does not let send (#579). The counter decays rather than resets on a request, so interleaving one minimal GET per burst caps the sustained ratio instead of renewing the budget. A WINDOW_UPDATE that unblocks nothing (connection-level while nothing waits on the connection window, for a closed stream, or for an open stream the server owes no bytes on) spends credit earned by response DATA sent and is charged only past that, so a client's flow control on a long download is never mistaken for a flood while a peer we send nothing to still trips the budget (#335). The credit is one per 256 bytes plus three per DATA frame emitted (capped at 4x the budget): the server picks the frame size, and one stream-level plus one connection-level update per frame, with a PING to measure the bandwidth, is the finest acknowledgement a correct client can send, so a 16-byte-event SSE stream must not run the pool dry. PINGs, but not their ACKs, spend it like those updates, and a DATA frame received for an open stream earns one. A tenth of the budget also comes back each second after the first, which leaves a peer that sends nothing else 100 such frames a second by default, and never more than the budget in one burst (#575). A WINDOW_UPDATE that merely dribbles (increment under 256 bytes, the window it credits still under 256 bytes after it, bytes waiting on that window) is charged straight to the budget and never to the credit pool: that is the CVE-2019-9511 data-dribble shape, where each 13-byte frame forces a 1-byte DATA frame and a full scheduler pass, and the frames it forces would otherwise bank the credit that pays for it (#234). An update that leaves the window under 1 KiB, or half of a smaller one, is treated as one that unblocks nothing: the server waits for more, for a second or two at most, rather than fill it with a tiny frame (#471) | `test_http2_budget`, `test_security_dos`, `test_http2_download` |
| HPACK decompression bomb | The decoder tracks the accumulated decoded size and keeps no field past `maxHeaderSize`; the request is reset. It reads on only to keep the dynamic table in step with the client's, and closes the connection when the block goes past four times the limit, or its encoded bytes past twice. What the open requests of one connection have decoded, trailers included, is bounded together: 12 KiB for each stream it may have, 3 MiB by default. Past that a request is refused, unprocessed (#569) | `test_security_parsing`, `test_hpack`, `test_header_section_size` |
| QPACK abuse (HTTP/3) | QPACK is handled by nghttp3; vortex advertises a bounded dynamic-table capacity (4096 bytes) as its decoder limit. A field section whose encoded or decoded size is over `maxHeaderSize` is refused before more of it is read or decoded (nghttp3 announces that limit but does not apply it), so one that names a large table entry thousands of times costs no memory. The bound on what all open requests of a connection hold is that of HTTP/2 (#569) | `test_header_section_size`, conformance (`h3spec`) |
| Slowloris / slow body / slow read | Coarse timeout wheel: `headerTimeout` (first byte → headers; for HTTP/3 also the handshake), `bodyTimeout` (*idle* during the body, re-armed on each read, so a stalled upload fires while an actively-transferring one on a slow link does not; it pauses while an HTTP/1.1 upload waits for its own handler to catch up; it also arms while an HTTP/2 stream still awaits the client's head/body, an Extended CONNECT nobody accepted included; an accepted WebSocket is reaped by its ping/pong keepalive instead, and its frames do not re-arm the timeout for a stalled body beside it), `keepAliveTimeout` (idle between requests); `writeTimeout` (idle while output is pending, re-armed only when the socket takes bytes, so a client that never drains its response is cut off even if it keeps sending or has half-closed) and the optional `responseTimeout`. An HTTP/2 or HTTP/3 client that keeps its flow-control window shut on output it is owed is closed after `bodyTimeout` too, or loses only the stalled responses (reset, buffers freed) if the connection carries a live WebSocket or an unfinished answer as well. The timeout sweep measures that by the bytes the client takes, not by the frames it sends, so PINGs or a busy WebSocket do not extend it, and it covers a stall that begins outside an inbound event (a streamed `sendFile` chunk parking on a shut window). A client can still hold a stalled stream by keeping another request on the connection moving. What a WebSocket client sends before an async handler asks for messages is kept for 30 s at most, and one that closes is held for its answers only while the handler gets on (`wsPongTimeout`), both within `maxWsReceiveQueue` | `test_security_dos`, `test_half_close`, `test_http2_backpressure`, `test_http2_ws_timeout`, `test_ws_closing`, `nimble h3websocket` |
| Monopolising an event loop (small frames, chunks, messages, key updates or requests without a pause; messages that inflate a thousandfold) | A connection's input is handled in turns of about 2 ms, measured in time and checked after each read, frame, message and request; the rest waits in one queue, first come first served, behind the loop's other connections, accepts, timers and results. A handler that is slow itself is not interrupted | `test_loop_fairness` |
| HTTP/1.1 pipelining (a few bytes of requests for megabytes of responses) | A connection's next pipelined request is taken only once less than 64 KB of output waits for the client, and at most 256 in one go before other connections have their turn, so what one connection holds is one response past that mark, however many requests it sends and however slowly it reads. Its further input stays in the kernel; `writeTimeout` ends a client that does not read | `test_http1_pipeline` |
| Oversized header / body | 431 / 413 with reliable delivery via lingering close (see Elevation of privilege) | `test_http1_parser`, `test_http1_server`, `test_security_dos` |
| Integer overflow | Overflow guards on Content-Length and chunk-size parsing (413 rather than wrapping); fixed-width and bounded varints elsewhere | `test_security_parsing` |
| Connection / stream exhaustion | `maxConnections` (accept-and-drop past the cap, keeping the accept queue clear); `maxConcurrentStreams` advertised and enforced (excess refused with RST_STREAM); the HTTP/2 receive buffer is compacted as frames are consumed. An async handler can outlive its request, so a connection starts no more than `maxConcurrentStreams` of them; the next request waits until one ends. So does the next one with a body while the handlers hold more than `max(h2ConnWindow, maxBodySize)` of bodies (HTTP/3: `h3ConnWindow`), counted as decoded, so small compressed ones do not pile up behind handlers that await; a body no longer counts once its handler has ended and its response is complete, whether or not the client takes that (#546). `blocking:` tasks outlive a reset stream, so they have a cap of their own per HTTP/2 connection, in number (`maxConcurrentStreams`) and in body bytes held (`max(h2ConnWindow, maxBodySize)`): at it the connection is not read, with at most 1 MiB read ahead | `test_security_dos`, `test_http2_blocking_input`, `test_handler_cap` |
| Worker-pool saturation (slow or stuck `blocking:` endpoint) | `maxBlockingQueue` caps the tasks waiting for a free worker; past it the sync `blocking:` template answers 503 and the awaitable form raises `PoolSaturatedError`, so one slow endpoint cannot queue work without bound. `shutdownHardTimeout` bounds `close`/`waitFor` when a handler never returns (the thread is detached, not joined) | `test_blocking_pool` |
| Streaming-upload memory exhaustion | A streaming request body (`req.onBody` / `req.read`) is compacted out of the receive buffer as it is consumed, so it stays O(read-burst): an HTTP/1.1 `Transfer-Encoding: chunked` upload no longer retains the whole raw body (a fast chunked upload could otherwise drive RSS to gigabytes and OOM the server). On HTTP/2 and HTTP/3 the per-connection receive window (`h2ConnWindow` / `h3ConnWindow`) additionally caps total un-consumed upload buffer across all streams, regardless of stream count (the analog of Go's `MaxUploadBufferPerConnection`) | `test_http2_flowcontrol`, `test_streaming_request` |
| Buffered-upload memory exhaustion (HTTP/2) | A buffered (non-streaming) body is retained until END_STREAM dispatch and its flow-control bytes are credited on receipt, so `h2ConnWindow` does not bound it: 256 concurrently trickled POSTs could pin `maxBodySize` each. An independent per-connection aggregate of un-dispatched buffered bytes, `max(h2ConnWindow, maxBodySize)` (never below the 64 KiB default receive window, nor below the route `maxBodySize` of a buffered request on the connection), caps that; the stream that crosses it is reset with REFUSED_STREAM (retryable, the handler never ran) and every teardown path releases the reservation. A complete body counts until its handler is called; while such bodies wait, the client gets no more credit for the connection instead of a reset, unless a WebSocket or a streaming upload needs it, or that has gone on for `bodyTimeout`, and never more than a window's worth on top (#546) | `test_http2_backpressure` |
| Decompression bomb (request body) | `decompressRequest` (opt-in) decodes gzip/br/zstd bounded by `maxBodySize` over all its gzip members or zstd frames together, and to a number of those (1000, and one for every 16 KiB of `maxBodySize`), as each has a price even if it is empty; a bomb hits 413, a corrupt body, one with anything after its end or one with too many parts 400, before the handler runs. Streaming routes are not decoded: their handlers get the encoded bytes, so a handler that decodes them must bound the result itself | `test_request_decompression` |
| Many tiny form fields (CWE-770) | A field of an urlencoded body takes two bytes there and 50 or more in memory. `req.form` raises `FormLimitError` for a body with over 10,000 fields and one more for every 16 bytes, before it makes any. The parts of a multipart body are long enough that they need no such limit | `test_content` |
| Hash collisions (JSON keys, CWE-407) | `req.json` and `parseClientJson` count how many slots of the hash table the keys of an object pass, and raise `JsonParsingError` past 32 for each key on average (keys not made to collide pass fewer than 2). `std/json`'s own `parseJson` has no such bound. `req.query` is bounded by `maxHeaderSize` alone. In vortex's own tables, ids that a client picks come with something it does not know (a random generation in the keys of requests), or the table is ordered (HTTP/3 connection ids) | `test_json`, `test_conn_table`, `test_h3_connection` |
| Per-client request flooding | Token-bucket rate limiting, `rateLimit(key, ratePerSec, burst)`, keyed on the client IP; returns 429 over budget. Per loop thread; `newRateLimiter` makes a limit that holds for the whole process (see [HARDENING.md](HARDENING.md)). Both bound their memory under a distinct-key flood, and hash the keys with a secret (SipHash), so that nobody can pick ones that collide | `test_ratelimit`, `test_ratelimit_shared` |
| Keep-alive amortization abuse | `maxRequestsPerSocket` (opt-in) answers the last allowed request with `Connection: close` | `test_http1_server` |

### Elevation of privilege

| Threat | Defense | Verified by |
|--------|---------|-------------|
| Handler bug taking down the server | A handler exception becomes a 500 and the loop survives; an unexpected exception in a connection's processing closes only that connection, never the loop thread, and one raised by a sweep over all connections (timeouts, shutdown) skips the rest of that pass; one raised while a worker's result is applied leaves the other results of the batch intact; a handler or body sink whose write finds the client gone leaves nothing to act on the closed connection; a limit or timeout of `high(int)` means unlimited rather than overflowing, and a negative one is refused at start; HTTP/2 and HTTP/3 protocol errors send GOAWAY / stream resets rather than crashing | `test_graceful_shutdown`, `test_security_dos`, `test_early_response`, `test_config_limits`, `test_outbox_batch` |
| Cross-thread memory corruption | A `req.blocking:` worker reads a value-only request snapshot, never live loop memory; which is why an HTTP/2 connection can be read on while its workers run; regressed under ThreadSanitizer | `test_blocking_race`, `test_http2_blocking_input`, `test_thread_race` (CI `testrace`) |
| Path check bypass (`//admin`, `/%61dmin`) | The router ignores empty segments and decodes each one, so a middleware that compares `req.path` can miss what a route gets. `req.routePath` is the path as the router reads it, a mounted router's middleware runs for its routes however they are written, and a target that does not start with `/` is a 400 | `test_router_features` |
| Path traversal (static files) | `staticHandler` confines requests to its root, symlinks included, and answers 404 to a dot segment, an escaped `/` or a NUL. On macOS a name must be spelt as on the disk, so that `/PRIVATE/f` gets no file past a middleware that guards `/private/`; on Linux that is not detected for a directory that ignores case (vfat, SMB, `casefold`), so keep guarded files out of one. `res.sendFile` takes a trusted path and confines nothing: a handler must not build it from the request | `test_static_files` |
| Truncated error delivery | Lingering close: on a mid-stream rejection (for example an oversized header) vortex half-closes and drains the peer to its FIN before closing, so the 4xx is delivered instead of being lost to a TCP RST; bounded by a deadline, a byte cap and the connection cap. HTTPS takes the same path, with `close_notify` queued ahead of the FIN: close_notify is a TLS record and does not stop the kernel sending RST | `test_http1_server`, `test_tls_io` |

## Out of scope

- **Rate limiting across processes or hosts.** `rateLimit` counts per loop thread
  (with `numThreads > 1` and SO_REUSEPORT a client can receive up to
  `rate x numThreads`) and `newRateLimiter` per process. For a limit over several
  processes or hosts, enforce it at a fronting proxy / load balancer / CDN, which
  is also where you resolve the real client IP. This is the consensus of the
  mainstream server ecosystem (Node's `http` core, Go's `net/http`, Python's
  ASGI/WSGI servers all treat per-IP as infrastructure's job).
- **Transport cryptography.** The primitives are OpenSSL's (TLS) and ngtcp2's
  (QUIC). vortex sets policy (versions, ciphers, verification) but trusts the
  libraries for the crypto itself.
- **Application-level authn/authz, CSRF tokens, input validation** beyond the
  protocol layer. Those belong in the handler.

## Residual risk / known limitations

These are future work, not open holes:

- **`rateLimit` is per loop thread:** not a strict cap under `numThreads > 1`. Use
  `newRateLimiter` for one that holds for the whole process.
- **OCSP stapling is static:** a configured response is stapled but not refreshed
  automatically; rotate it yourself.
- **Observability hooks pending:** no built-in request/lifecycle logging or
  metrics callbacks yet (relevant to Repudiation).

## Verification

Security behavior is covered at several levels.

- **Unit (pure, fast).** `test_security_parsing` drives the HTTP/1 parser and the
  HPACK decoder directly (smuggling, integer-overflow, and a hand-built HPACK
  bomb that must raise rather than expand); `test_http1_parser` and `test_hpack`
  add parser edge cases and the RFC 7541 vectors.
- **Integration (live server).** `test_security_dos` drives a running server at
  the frame level via `h2client` (rapid-reset / PING / SETTINGS floods must
  GOAWAY while a well-behaved request still succeeds; oversized requests
  rejected; stalled requests time out; connections past the cap dropped);
  `test_security_headers*`, `test_ratelimit*`, `test_ws_origin`,
  `test_proxy_protocol`, and `test_tls_*` cover the SEC1-SEC5 hardening features;
  `test_http1_server` confirms the lingering close delivers a 431 before closing,
  and `test_tls_io` that an HTTPS connection takes the same path (a FIN, never a
  RST that would discard the response).
- **Conformance.** HTTP/2 passes `h2spec` (145 passed, 1 skipped, 0 failed
  against a TLS server; the skip is TLS-only and does not apply to the cleartext
  run). HTTP/3 passes `h3spec`'s HTTP/3-servers group (15 examples, 0 failures),
  covering the HTTP/3 and QPACK error cases. CI also runs an OWASP ZAP baseline
  scan (fails if a security header regresses) and a `testssl.sh` TLS scan (fails
  on HIGH/CRITICAL).
- **Sanitizers.** AddressSanitizer + UBSan over the test suite, and
  ThreadSanitizer over the handler-race and blocking-request stress
  (`testrace`).
- **Fuzzing.** Coverage-guided libFuzzer targets in `fuzz/`, with ASan, UBSan and
  Nim's own checks, for everything that consumes untrusted bytes: the parsers and
  decoders (HTTP/1.1, HPACK, WebSocket frames and compression, the PROXY header,
  field values, bodies), the router and static files, and whole HTTP/1.1, HTTP/2,
  HTTP/3 and WebSocket connections through the real event loop, down to QUIC
  datagrams. They check behavior too: request boundaries, flow control, no header
  injection, nothing served from outside the directory. CI runs them briefly on each
  pull request and for 30 minutes per target every night, from a corpus that is kept.
  What is inside OpenSSL, ngtcp2 and nghttp3 (QPACK, for one) is left to their own
  fuzzers. See `fuzz/README.md`.

Run the suite with `bash tests/run.sh` (or `nimble test`).
