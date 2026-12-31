# Hardening guide

How to configure vortex defensively. This is the operational companion to the
[THREAT_MODEL.md](THREAT_MODEL.md) (which explains *why* each defense exists) and
[SECURITY.md](SECURITY.md) (how to report a vulnerability).

All settings below are fields on `VortexConfig`, passed to `initVortexConfig`.
The guiding principle is **bounded by default**: the resource limits ship with
safe defaults, so an out-of-the-box server already resists the main abuse
classes. The feature toggles are opt-in.

## Defaults and philosophy

Safe by omission. These are **off by default** so you turn on only what you need:

| Feature | Field | Default | Turn on when |
|---------|-------|---------|--------------|
| OWASP response headers | `securityHeaders` | `false` | serving a browser-facing app (see per-response `securityHeaders()` for finer control) |
| Response compression | `compress` | `false` | the response body is not attacker-influenced (avoids CRIME) |
| Request-body decompression | `decompressRequest` | `false` | you accept gzip/br/zstd request bodies (needs `-d:httpGzip`/`-d:httpBrotli`/`-d:httpZstd`) |
| PROXY protocol | `proxyProtocol` | `Disabled` | behind a PROXY-aware load balancer |
| Mutual TLS | `verifyClient` | `None` | you require client certificates |

The resource limits, by contrast, are **on by default** with the values in the
reference below.

## Configuration reference

### Resource limits (denial of service)

| Setting | Default | Purpose |
|---------|---------|---------|
| `maxConnections` | 65536 | Live connections per loop thread; excess is accepted then dropped. The fd-indexed connection table behind it grows in 1024-slot blocks (~712 KiB each) up to the highest fd a loop thread sees, so its worst case is loop threads x ceil(fd rlimit / 1024) x 712 KiB, bounded by the fd rlimit rather than by this cap |
| `maxConcurrentStreams` | 256 | Open HTTP/2 and HTTP/3 streams per connection, and requests of one connection, HTTP/1.1 included, whose async handler is running (see below) |
| `maxResetStreams` | 512 | Requests an HTTP/2 or HTTP/3 peer may end early over a connection's life before it is torn down (rapid reset); 0 disables. Its resets of open streams count, and so do its errors and uploads over their limit that make the server end a request whose handler has started. Over HTTP/3 a malformed request counts even if its handler has not. What the server ends for its own reasons, such as `res.abort` or a timeout, does not. Behind a proxy that sends many clients' requests over one connection they share this budget, and one client can use it up for the rest: raise it there, or have the proxy limit the size of uploads and how often a client may cancel. HTTP/2 resets of closed streams count towards `maxControlFrames` instead, beyond one per DATA frame sent |
| `maxControlFrames` | 1000 | HTTP/2 overhead frames (PING and SETTINGS including their ACKs, PRIORITY, received GOAWAY, CONTINUATION, unknown types) between stream progress or over a short time, each charged before the reply it forces, so an RST_STREAM sent in answer is paid for by the frame that caused it; SETTINGS is charged per entry, and a new SETTINGS_INITIAL_WINDOW_SIZE one unit more for every 32 open streams; decays on accepted requests and on response body bytes sent, and WINDOW_UPDATEs that unblock nothing (connection-level, closed-stream, or an open stream the server owes no bytes on) spend credit earned by response DATA before they count: one credit per 256 bytes plus a floor of three per DATA frame emitted, so a small-frame producer acked on both levels per frame, with a PING, is never charged. PINGs spend that credit too, and each DATA frame received with an upload or a WebSocket message earns one (#575). A tenth of the budget comes back each second, so keep-alive PINGs on a quiet connection never use it up. A WINDOW_UPDATE that only dribbles (increment under 256 bytes, window still under 256 bytes after it, bytes waiting on that window) is charged straight to this budget instead, because the 1-byte DATA frames it forces would otherwise earn the credit for it. An update that leaves the window under 1 KiB, or half of a smaller one, is treated as one that unblocks nothing: the server waits for more, for a second or two at most, rather than fill it with a tiny frame (#471); 0 disables |
| `maxRequestsPerSocket` | 0 (off) | HTTP/1 keep-alive requests before the connection is closed |
| (HTTP/1.1 pipelining) | 64 KiB | Output of one connection that may wait for the client before the server leaves its next pipelined request in the receive buffer, and stops reading more. What a connection holds is thus one response past this mark, not one for each request sent. At most 16 pipelined requests are answered before the loop's other connections have their turn |
| (turns on an event loop) | about 2 ms | How long the input of one connection is handled before the loop's other connections have their turn. When very many are busy at once, turns get shorter. It bounds the server's work, not your code: a handler that computes for a second still holds its loop for a second, use `blocking:` for that |
| `maxBlockingQueue` | 0 (unbounded) | `blocking:` tasks that may queue for a free worker; past it new dispatches fail fast (503 / `PoolSaturatedError`) instead of queuing behind slow or stuck work. A `sendFile` that has begun goes on: its further reads, one at a time, are queued regardless. `workerStats.shed` counts them |
| `maxHeaderSize` | 16 KiB | Request line + headers (431). On HTTP/2 and HTTP/3, the decoded size of a header or trailer section: one over it is reset, and the connection goes on. HTTP/3 also refuses a field name over 256 bytes and a value over 64 KiB, whatever this is |
| `maxHeaderCount` | 100 | Header fields per request (431); HTTP/1 only (HTTP/2 and HTTP/3 bound the decoded header list by size instead, see `maxHeaderSize`) |
| `maxBodySize` | 8 MiB | Request body (413); per stream on HTTP/2 and HTTP/3; also caps a decompressed body. A route's own `maxBodySize` replaces it for that route. Without one, a streaming route has no total limit for a body of undeclared length (nor, on HTTP/3, a declared one): give public upload routes a limit |
| `maxWsMessageSize` | 1 MiB | Largest inbound WebSocket message (close 1009). One socket can also have about as much waiting behind a `ws.blocking:` body before the client is held up, over HTTP/2 and HTTP/3 plus a receive window. With `-d:wsDeflate` a compressed message may be an eighth larger on the wire; the limit applies to what comes out of it |
| `maxWsSendBacklog` | 64 MiB | Unsent bytes one WebSocket may have, those other threads queued included; the client is dropped past it (`onClose` 1006). Over HTTP/3 so is one that leaves twice as much unacknowledged (or 16 MiB more, if that is larger). The other bounds on a slow reader, `writeTimeout` and `bodyTimeout`, start over with every byte it takes, so a server that pushes to the public should lower this to what one slow client may cost, and above its largest message. Pongs do not add up: a client that is behind has one waiting, the answer to its latest ping. 0 disables |
| `maxWsReceiveQueue` | 1 MiB | Messages `ws.messages` / `ws.receive` hold for a handler that is behind; past it the WebSocket is not read, so the client is held up by flow control. In addition up to one receive window (HTTP/2, HTTP/3) or about 64 KiB (HTTP/1.1) stays in the server's buffers. It also bounds what is kept, for 30 s at most, for an async handler that has accepted a WebSocket and not asked for its messages yet. An `onMessage` callback has no queue to bound; one that keeps messages must call `ws.pauseReading` itself. 0 disables |
| `h2StreamWindow` | 1 MiB | HTTP/2 per-stream receive window (upload flow control) |
| `h2ConnWindow` | 1 MiB | HTTP/2 per-connection cap on total un-consumed upload buffer across streams (bounds memory regardless of stream count, like Go's `MaxUploadBufferPerConnection`). It bounds *streaming* routes directly, through flow control; a buffered route is bounded by the aggregate below |
| (buffered bodies) | `max(h2ConnWindow, maxBodySize)`, or the largest route `maxBodySize` a buffered request on the connection had | HTTP/2 cap on total *un-dispatched buffered* request-body bytes across a connection's streams, independent of the receive window: a buffered body is retained until END_STREAM and its flow-control bytes are credited on receipt (a body larger than the window must be, or it could never arrive), so the window cannot bound it. Never below `maxBodySize`, so any single upload still fits, and never below the 64 KiB protocol default receive window; the stream that crosses it is reset with REFUSED_STREAM (retryable) |
| (header fields) | 12 KiB for each of `maxConcurrentStreams`, so 3 MiB; at least 8 times `maxHeaderSize` | What the header and trailer sections of the requests a client has open on one HTTP/2 or HTTP/3 connection may take in memory, each field counted as its text and 96 bytes, and all `cookie` fields as the one that they are joined to. HPACK and QPACK let a client name a large field with a byte or two, so it could have `maxHeaderSize` held for each of 256 streams for 10 KB sent. The request that does not fit is reset as not processed (`REFUSED_STREAM`, `H3_REQUEST_REJECTED`), which a client may send again, and the connection goes on. 8 KB of cookies in every request of 250 at once fit, in one field or in a hundred. It has no setting of its own: a lower `maxConcurrentStreams` or `maxHeaderSize` lowers it (#569) |
| (`blocking:` work) | `maxConcurrentStreams` tasks, `max(h2ConnWindow, maxBodySize)` bytes of bodies and header fields | HTTP/2 cap, per connection, on the `blocking:` tasks queued or running for it and on the request bodies they hold (each has its own copy, which a stream reset does not free). At either the server stops reading from the connection until a task is done, and no request is refused. The body that crosses the byte limit is taken whole, so up to one `maxBodySize`, or the requests that came in one read, can come on top |
| (`blocking:` work, HTTP/3) | `maxConcurrentStreams` tasks, `max(h3ConnWindow, maxBodySize)` bytes of bodies and header fields | The same cap for an HTTP/3 connection. At either the server withholds the client's credit for data and for new streams until a task is done, and no request is refused. What the client had been allowed before that can come on top: one `h3ConnWindow` and the bodies then arriving, and up to `maxConcurrentStreams` tasks |
| (requests kept for async handlers) | 16 MiB answered, 4 MiB given up on, per loop thread | An async handler can go on after its response is complete, or after its client left. Its request stays readable until it returns: with its body if the response was complete, without if the client left before that. Past either limit a request that ends reads as empty from then on; one alone is kept whatever its size, so a body as large as `maxBodySize` allows is not lost. Middleware behind `next`, and a handler that does not wait, always find theirs. The limits count memory, not characters |
| (request bodies of handlers) | `max(h2ConnWindow, maxBodySize)`, over HTTP/3 `max(h3ConnWindow, maxBodySize)` | Bytes of request bodies, decoded, that the handlers of one HTTP/2 or HTTP/3 connection may hold: each counts from the call of its handler until that has ended and the stream is gone. Over it the connection's next request with a body waits until enough of them have ended; requests without one, WebSockets, streaming uploads and what is open go on. The body that crosses the limit comes on top, and so may one of up to a 256th of it (`maxConcurrentStreams`) for each handler: those never wait. Complete bodies that wait and those still arriving have the same limit once more. While some wait, the client gets no further credit for data at that point (over HTTP/3 its new requests need that too), and nothing is refused, except beside an open WebSocket or streaming upload, which needs that credit: there an upload that does not fit is reset as not processed. Without it 250 requests of 8 KB of gzip each were 2 GB with `decompressRequest`. If a proxy sends many large requests to slow handlers over one connection, such as prompts that are answered with a long event stream, raise `h2ConnWindow` / `h3ConnWindow`. A handler that waits for another large upload of the same client may wait for a request that waits for it: stream such uploads, or give the wait a time (#546) |
| (async handlers) | `maxConcurrentStreams` | Per connection, the requests whose async handler has not ended, answered or not. A client can complete a request while its handler goes on, with a HEAD on a streamed route or by closing a WebSocket. At the cap the connection's next request waits until a handler ends; its open streams go on. If handlers work on for long after they answer, behind a proxy that sends everything over a few connections, raise it or hand that work to a queue. Handlers whose connection has gone count against nothing, nor do futures a handler starts itself and does not await (`doAsync` counts): bound that work yourself. `responseTimeout` answers a request that waits too long with 503. A handler keeps its place until it returns, also if its client has reset the request: one that waits for an event, a long poll for example, should end at `onDisconnect` or after a time of its own, or enough abandoned ones hold up their connection |
| `h3StreamWindow` | 1 MiB | HTTP/3 per-stream receive window (upload flow control) |
| `h3ConnWindow` | 4 MiB | HTTP/3 per-connection receive window: the cap, over all streams, on request bodies that a streaming route has not read and on what a client sends on WebSockets that are not accepted yet. Bodies of buffered routes together get `max(h3ConnWindow, maxBodySize)`, or the largest route `maxBodySize` a buffered request on the connection had; the stream that crosses it is reset with `H3_REQUEST_REJECTED` (retryable). Accepted WebSockets are bounded one by one, see `maxWsReceiveQueue` |

The HTTP/3 rows above bound *buffered upload bytes*. The UDP socket underneath
them is bounded separately, in work rather than memory, and has its own residual
risks: see [QUIC ingress (HTTP/3)](#quic-ingress-http3) below.

HTTP/1 has no configurable upload window, but it is bounded too: a streaming
route whose consumer acks on consume (the async `await req.read()` API, which
registers its `onBody` sink with `manualAck`) may hold at most 1 MiB
delivered-but-unacked before the loop stops reading the socket, so the rest of
the upload waits in the kernel as TCP backpressure instead of piling up in the
consumer's queue. `req.ackBody` repays that debt and resumes the read. It is the
coarse HTTP/1 analog of `h2StreamWindow` / `h3StreamWindow`.

#### Seeing the limits fire

A connection the server refuses after accepting it looks, at the client, exactly
like a network fault: the socket opens and then dies with nothing on it, which
httpx and friends report as an empty `ConnectError`. Three paths do that, and each
one keeps a counter plus one rate-limited `vortex:` line on stderr saying why:

| `acceptDrops()` field | Cause |
|-----------------------|-------|
| `cap` | `maxConnections` reached on that loop thread, by TCP connections or, counted apart from them, by HTTP/3 ones. An HTTP/3 client is told so (`CONNECTION_REFUSED`) |
| `tls` | the TLS session could not be created (the line carries the OpenSSL reason) |
| `register` | the selector refused the accepted fd |
| `total` | `cap + tls + register`, i.e. every connection accepted and then dropped |

A fourth counter sits beside them and is **not** part of `total`:

| `acceptDrops()` field | Cause |
|-----------------------|-------|
| `acceptSuspend` | `accept()` itself failed with fd/memory exhaustion (EMFILE/ENFILE/ENOBUFS/ENOMEM) and the listener was deregistered for ~1s |

Nothing is accepted or dropped on that path: the connections already in the
kernel's backlog simply wait for the listener to come back (or time out there),
so counting them as drops would be wrong. It is one count per backoff, not per
waiting connection, and it reads "this process is out of descriptors".

```nim
let d = srv.acceptDrops()     # also acceptDrops() with no argument
echo "refused: ", d.total, " (cap=", d.cap, " tls=", d.tls,
     " register=", d.register, ") accept backoffs: ", d.acceptSuspend
```

The tally is process-wide and monotonic, so sample it and watch the rate. A
rising `cap` means raise `maxConnections` or add loop threads (the cap is per
thread); a rising `acceptSuspend` means raise the fd rlimit. Both are the server
shedding load on purpose, not a broken network. The counts are of attempts, not of
clients: one that is refused may try again at once, and curl does so over HTTP/3 about
five times a second.

#### QUIC ingress (HTTP/3)

HTTP/3 arrives on a UDP socket, which has no accept queue and no backlog: every
datagram the kernel hands up is decrypted and parsed synchronously, on the loop
thread that owns the socket, before the next one is read. That thread also owns
HTTP/1.1 and HTTP/2 connections, so the UDP side has to be bounded in *work*,
not just in memory. Nothing here is configurable; the numbers are listed so you
know what the floor is.

| Property | Value | Why |
|----------|-------|-----|
| Receive buffer | 65527 bytes | Sized from the `max_udp_payload_size` the server advertises, from one constant in the shim so the two cannot drift. A conforming client on a large-MTU path (a 9000-byte VPC MTU, 65536 on loopback) is entitled to fill the advertisement; a smaller buffer had the kernel truncate those datagrams, AEAD then failed, and the connection died on the idle timer with nothing logged at either end. On Linux the receive passes `MSG_TRUNC`, so anything that still does not fit is dropped and counted rather than fed to ngtcp2 as line corruption |
| Datagrams per drain | 256 (`ngRecvBudget`), or about 2 ms | A work quantum, not a rate limit. The drain hands the thread back after that so the TCP fds on it get serviced between batches; a legitimate burst is still received in full, just across several passes |
| Datagrams from other loops | 128 and 256 KiB waiting per loop; at most 128, or about 2 ms, per drain | When a client's address changes, the kernel gives its packets to another loop's socket. The connection ids say which loop has the connection, encrypted under a key made at each start, and that loop is passed the packet through a bounded inbox; what does not fit is dropped, as in a full socket buffer. The network cannot link one connection's ids by it, and a made-up id is not passed on |
| Closed connections remembered | 1024 per loop, 3 s | The CONNECTION_CLOSE may be lost, so later packets of that client are answered with it again: to the same address only, to the 1st, 2nd, 4th, 8th.. of them, and with at most three times the bytes received. A stopping server waits for that for 3 PTO, at most 1 s. Packets for an unknown connection get no answer, and no stateless reset is sent |
| Drains per loop pass | up to 4 | Ingress runs once after the selector and again wherever the pass may have produced QUIC egress (a batch flush, the WebSocket idle sweep, a deferred flush), so a pass can take up to 4 x 256 datagrams |
| Selector wait with a spent budget | 0 ms | When a drain stops on the budget rather than on an empty socket, the loop goes straight back round instead of sleeping, so the backlog is still cleared promptly. Without that the budget would mean one batch per second-long sleep |

The point of the budget is that a UDP source whose datagrams cost the server
more than they cost the sender can no longer keep a loop thread inside the
receive loop. The worst such datagram is an Initial naming a QUIC version the
server does not support: ngtcp2 answers each with a Version Negotiation packet,
so every one buys a parse plus a `sendto`. Unbounded, a flood of those left a
plain HTTP/1.1 request on the same server unserved until the client gave up; it
is now answered while the flood runs, in well under 2 s with every core but one
blasting (`tests/test_h3_udp_flood.nim` asserts it, with a 5 s bound).

`h3ResetKey` (off by default) has the server answer a packet for a connection it does
not have with a stateless reset, which ends the connection, if the connection's id was
made with the same key. That is for a process that takes the port over from another one.
The reset is smaller than the packet, and it goes only to the address and port for which
the id was made. So somebody who has seen a client's packets cannot end its connection by
sending copies of them: from one address, the kernel gives all packets to the same socket.
Between hosts nothing ensures that, so never use one key on two hosts, and keep it out of
the repository like a private key. Servers on different ports of one host may have the same
one: the port is part of the id. A server that is draining sends no resets, because the
kernel may give it packets of connections that its successor has.

**Residual risk.** Two things the budget does not fix:

- **No address validation.** The server does not issue a Retry token, so a
  spoofed-source Initial flood still makes the QUIC stack commit per-connection
  state before it knows the peer address is real, up to `maxConnections`. A
  handshake that is not complete after `headerTimeout` is dropped, so `maxConnections /
  headerTimeout` such packets a second (6554 by default) keep new HTTP/3 clients out. The
  budget bounds how much loop time that costs per pass, not how much state
  accumulates. If you are exposed to this, rate-limit UDP to the QUIC port
  upstream (or turn `http3` off) until Retry lands.
- **Version Negotiation is unmetered.** One reply per unsupported-version
  Initial, with no per-source limit. The reply is smaller than the Initial that
  provoked it, so the amplification factor is below 1 and this is not a
  reflection vector, but it is work an off-path sender can make the server do.

A build with `-d:wsDeflate` adds 270 to 340 KB for each WebSocket that negotiated
permessage-deflate, most of it for sending: zlib's window and tables, which last as
long as the socket so that a message can refer to earlier ones. Each direction is
allocated with the first compressed message that goes that way, so a silent socket
costs nothing, but a client can bring both about with one small message to a handler
that answers. For many sockets with little to compress, leave the flag out or set
`wsCompression = false`.

### Timeouts

In seconds, on a clock that counts whole ones: a timeout is never early, and up to
about two seconds late. `high(int)`, here and for the limits above, means unlimited. A
negative value is refused at start, for every numeric setting.

| Setting | Default | Purpose |
|---------|---------|---------|
| `headerTimeout` | 10 s | First byte to end of headers (slowloris); 0 disables. A total, on every protocol: bytes that arrive meanwhile do not extend it. HTTP/2 counts it for each header block, and the connection is closed, since nothing else can arrive on it before the block ends. HTTP/3 counts it for each request stream, also one with nothing on it yet, and resets that stream (`H3_REQUEST_REJECTED`), or closes the connection if it carries nothing else. The QUIC handshake has the same time. Not counted: time in which the server itself does not read the connection or withholds the client's credit |
| `bodyTimeout` | 30 s | Idle time during the body (re-armed on every read that carries body bytes), so an actively-transferring upload on a slow link is never cut off; only a genuine stall fires. `maxBodySize` still bounds the total. On an HTTP/2 connection without a WebSocket every read re-arms it, a PING included. HTTP/3 keeps the time per request: only that request's body bytes, or bytes of its response that the client acknowledges, re-arm it, and at its end only that stream is reset (`H3_REQUEST_CANCELLED`). On HTTP/2 and HTTP/3 it also bounds the reverse stall, the zero-window slow read: the server owes response or WebSocket bytes and the client keeps its flow-control window shut, which no read-side or write-side timeout would otherwise cover. Once the client has taken none of them for this long, the connection is closed, or, if it also carries a live WebSocket or a request the server has not finished answering, only the stalled responses are reset (`CANCEL`, `H3_REQUEST_CANCELLED`): their buffers are freed and their producers let go as if the client had reset them. A client can start over, on the same connection as on a new one, but holds no more at a time than `maxConcurrentStreams` responses, each for this long; one that keeps another request moving can hold them for longer. Nothing else it sends extends that (PINGs, SETTINGS, window updates that free nothing, a busy WebSocket beside a stalled response), except another request moving on the same connection: response bytes taken or body bytes received. A client that keeps reading, however slowly, is not cut off, as long as it returns some window within the timeout. Nor is the time counted during which the server does not read the connection because of its `blocking:` work (the limits above), or in which every HTTP/2 upload still open has used up its flow-control window because its handler has not read it (over HTTP/3: that upload has three quarters of its window, or the uploads together three quarters of the connection's, unread, or the `blocking:` limits withhold the credit), or a response only waits behind WebSockets that use up the connection's window. An accepted WebSocket has no body to wait for and is not covered: `wsPingInterval` / `wsPongTimeout` reap a dead peer on every protocol, so do not set `wsPingInterval = 0` on a public edge. An Extended CONNECT that is not accepted is covered on HTTP/2 and HTTP/3, and on an HTTP/2 connection that also carries a WebSocket only the other requests' frames re-arm the timeout, or, if the client has been heard from, those requests moving in the meantime: response bytes sent to it, or an upload that has used up its flow-control window and waits for the server to read. Pings, window updates and WebSocket frames, on one that is over too, alone never do, so a stalled upload is cut within twice the timeout. 0 disables |
| `keepAliveTimeout` | 60 s | Idle time between requests, from the moment the last response has left for the socket: while it is being written `writeTimeout` alone watches the client; 0 disables. An HTTP/2 PING or any other frame that is not about a request does not extend it. An HTTP/3 connection is idle once no request or WebSocket is under way and the client has acknowledged the responses, and it is then closed whatever PINGs the client sends (checked once a second, never early) |
| `responseTimeout` | 0 (off) | End of request to the start of its response (stuck handler). The request is then answered `503`, and `onDisconnect` called. HTTP/1.1 closes the connection after that; over HTTP/2 and HTTP/3 only that stream ends, and there it is checked once a second and never early (up to about two seconds late). A response that has begun is not covered. The time does not run while a worker has a task of the request, queued or running: a `blocking:` body cannot be stopped. It starts over when the task is done, so give such bodies timeouts of their own, and see `maxBlockingQueue` for those that wait |
| `writeTimeout` | 30 s | Idle time the socket may stay unwritable with output pending (slow-read client that never drains its response); re-armed on every partial write, and (Linux and macOS) whenever the client acknowledges some of what the socket already holds, so a response that keeps moving is never cut off (nothing the client sends meanwhile extends it); 0 disables |
| `wsPingInterval` | 30 s | Silence on a WebSocket before the server pings it; 0 disables, and a dead peer is then never noticed. HTTP/3 also keeps the QUIC connection itself alive with PING frames, at a third of the shorter of `keepAliveTimeout` and the client's idle timeout but never more than one a second: a client that advertises an idle timeout close to 1 s or below can still lose an idle connection |
| `wsPongTimeout` | 10 s | Time the peer has to send anything after that ping before it is closed (1011). It starts over while the ping waits behind output that the peer is still taking, however slowly, also (Linux and macOS, HTTP/1.1 and HTTP/2) from the socket's send buffer; a peer that takes nothing is closed. Over HTTP/2 and HTTP/3 it is checked once a second and never early (up to about two seconds late), and it does not run while the frame waits behind other streams of the connection. There it also bounds a close frame the peer will not take because its flow-control window is shut, with pings disabled too (at least 1 s); the stream is then reset. Over HTTP/1.1 `writeTimeout` does that. On every protocol it is also how long (at least 1 s) the close of a client waits for the answers to what the client had sent before: it starts over whenever an async handler is done with a message, of which `maxWsReceiveQueue` bounds the number, and after that the WebSocket is closed without the rest |
| `shutdownGrace` | 10 s | Drain window on graceful shutdown. It is an upper bound: the server exits as soon as in-flight requests finish and every WebSocket (HTTP/1.1, 2 and 3) has been sent its 1001 close, and each connection is closed: vortex sends its FIN first and waits up to 5 s (within the grace) for the client's, so a client that never closes its side adds up to that much. A `ws.blocking:` body that is running finishes first, within the window; messages buffered behind it are not started. Requests in flight, one still being received included, run to completion in it, including new `blocking:` work they dispatch; what is still open when it ends (an endless SSE stream the application did not end from `onLoopDrain`, say) is closed, and closed connections can dispatch nothing more |
| `drainDelay` | 0 | Seconds a server goes on serving after a stop request, new connections included, with `isDraining` true, before `shutdownGrace` starts. Set it above the time your load balancer needs to act on a failed readiness check |
| `shutdownHardTimeout` | `shutdownGrace` + 5 s | Upper bound on `close`/`waitFor`, counted from the end of `drainDelay`; covers the drain and the worker pool's stop together. A thread still inside a never-returning `blocking:` body is detached (leaked) so shutdown cannot hang |

### TLS

| Setting | Default | Purpose |
|---------|---------|---------|
| `certFile` / `keyFile` | "" | PEM cert and key (presence of any cert enables TLS) |
| `certPem` / `keyPem` | "" | In-memory PEM alternative |
| `pkcs12File` / `pkcs12` / `keyPassword` | "" | PKCS#12 bundle and passphrase |
| `minTlsVersion` | `V12` | Lowest accepted TLS version (`V12` or `V13`); 1.0/1.1 always refused; QUIC is always 1.3 |
| `maxTlsVersion` | `None` (no cap) | Highest accepted TLS version; `V12` requires `http3 = false` (QUIC cannot negotiate below 1.3) |
| `tlsCipherList` | "" | OpenSSL cipher list for TLS 1.2 ("" keeps OpenSSL's default); the order is enforced as the **server's** preference order, not an unordered allow-set (still an allow-set: a client that cannot do the preferred entry connects on another); **lead with an ECDHE/DHE AEAD suite** -- the first mutually supported entry is now forced, and HTTP/2 clients refuse the non-AEAD suites RFC 7540 Appendix A blacklists, so a blacklisted lead is rejected at startup; TCP only, no TLS 1.2 on QUIC |
| `tlsCipherSuites` | "" | OpenSSL cipher suites for TLS 1.3 ("" keeps OpenSSL's default); server preference order likewise, and likewise still an allow-set (a client that cannot do the preferred entry connects on another); every TLS 1.3 suite is AEAD, so there is no HTTP/2 blacklist to avoid here; applies to HTTP/1.1, HTTP/2 and HTTP/3 |
| `verifyClient` | `None` | mTLS: `None` / `Optional` / `Require` client-cert policy; enforced on HTTP/1.1, HTTP/2 and HTTP/3 |
| `clientCaFile` / `clientCaPem` | "" | CA to verify client certs against, rotated at runtime via `reloadTls(clientCaPem = ...)` (**required** when `verifyClient != None`: a config with neither is rejected at startup, since it would verify against an empty trust store) |
| `sni` | `@[]` | Per-hostname certificates (`SniCertEntry`, wildcard `*.example.com` supported); served on HTTP/1.1, HTTP/2 and HTTP/3 |
| `ocspFile` / `ocspResponse` | "" | DER OCSP response to staple (rotate at runtime via `reloadTls(ocspFile = ...)`) |
| `http3` | `true` | Serve HTTP/3 over QUIC (requires a cert; ignored without TLS) |

### Policy and identity

| Setting | Default | Purpose |
|---------|---------|---------|
| `securityHeaders` | `false` | Auto-inject the OWASP baseline (nosniff, DENY, no-referrer, + HSTS on TLS) on every response |
| `serverHeader` | "vortex" | `Server` header value; set "" to omit |
| `proxyProtocol` | `Disabled` | HAProxy PROXY header: `Disabled` / `Optional` / `Require`. TCP only: HTTP/3 is served without one under `Require` too, so close the UDP port or turn HTTP/3 off if every client has to come through the balancer |
| `trustedProxies` | `@[]` | IPs/CIDRs allowed to supply a PROXY header, and whose forwarded headers (`forwardedHeaders`) `req.scheme` / `req.host` / `req.clientIp` will believe. Empty = a PROXY header is trusted from any direct peer (safe only if the listener isn't public), but forwarded **headers** are ignored entirely (fail-safe), so `req.clientIp` can't be spoofed without a configured proxy |
| `forwardedHeaders` | `XForwarded` | Which headers of a trusted proxy count: `X-Forwarded-For` / `-Host` / `-Proto`, or with `Forwarded` the RFC 7239 header. The other family is ignored, as a proxy that does not know it passes on what the client sent. See [what the proxy has to do](#behind-a-proxy-that-sets-x-forwarded-headers) |
| `decompressRequest` | `false` | Decode gzip/br/zstd request bodies, bounded by `maxBodySize`, and to 1000 gzip members or zstd frames plus one for every 16 KiB of it. Buffered routes only: a streaming route's handler reads the encoded bytes, and must bound what it decodes itself |
| `compress` | `false` | gzip/brotli-compress eligible responses |

Both cipher settings are enforced as the server's preference order
(`SSL_OP_SERVER_PREFERENCE`, the name OpenSSL 3.6.0 introduced for the option
bit that 3.5, the project minimum, spells only
`SSL_OP_CIPHER_SERVER_PREFERENCE`), so the first entry both ends support is what
gets negotiated whatever order the client offered. Three consequences worth
knowing before you write a list:

- **It is wider than ciphers.** OpenSSL 3.5, which is the project minimum,
  extended that one option to server-side TLS 1.3 key exchange group selection,
  and 3.6 documents its whole scope: "when choosing a cipher, signature, (TLS
  1.2) curve or (TLS 1.3) group, use the server's preferences", so ECDH group,
  TLS 1.2 curve and signature-algorithm selection follow the server's order too.
  There is no cipher-only variant to ask for instead, and the wider policy is
  the one a server wants. It costs no round trip: the server's group list is
  OpenSSL's default unless an embedder configures one, and a client key share
  for the server's preferred group is still used, so no extra HelloRetryRequest
  appears.
- **An unconfigured list keeps the ChaCha courtesy.** With both settings empty
  the operator stated no policy, and the order being enforced would just be
  OpenSSL's built-in one (AES-256-GCM, ChaCha20, AES-128-GCM). A client that puts
  ChaCha20-Poly1305 first is signalling that it has no AES hardware, so vortex
  sets `SSL_OP_PRIORITIZE_CHACHA` in exactly that case and hands it ChaCha
  instead of software AES, the way Go's `crypto/tls` and the BoringSSL-based
  servers do by default. Everyone else still gets the server's order. Writing
  *either* list withholds the courtesy, because then the order is a policy
  statement a ChaCha-first client must not be able to reorder. One edge: QUIC
  never sees `tlsCipherList`, so an operator who sets only that gets strict
  server order on TCP for both TLS versions while HTTP/3, which has no TLS 1.2
  to order, keeps the courtesy.
- **A `tlsCipherList` that leads with a non-AEAD or non-ephemeral suite is
  rejected at startup.** RFC 7540 Appendix A blacklists those for HTTP/2, and an
  h2 client that is served one closes the connection with `INADEQUATE_SECURITY`.
  Before the order was enforced such a list was quietly rescued by every real
  client's own AEAD-first preference; now the server imposes it, so the
  configuration is refused with the suite named instead. The screen looks only at
  the suite that would actually be chosen, so AEAD-first lists with CBC
  fallbacks further down are fine, and it is skipped when the version range
  excludes TLS 1.2.

TLS renegotiation is refused on every context (`SSL_OP_NO_RENEGOTIATION`), and
there is no setting to allow it. A renegotiation is a full ECDHE key agreement
plus a server signature, run inline on the event-loop thread, for a few hundred
bytes of client effort, and OpenSSL neither counts nor rate-limits it: the
CVE-2011-1473 shape. A client that asks gets a warning-level
`no_renegotiation` alert and keeps its connection. This is a TLS 1.2 and below
mechanism; TLS 1.3 has no renegotiation (its KeyUpdate is a separate and much
cheaper thing) and QUIC is TLS 1.3 only.

The TLS listener offers ALPN `h2` and `http/1.1`. A client that advertises an
ALPN list overlapping neither is refused with a fatal `no_application_protocol`
alert (RFC 7301 3.2) rather than being handed a no-ALPN connection that it would
misframe; a client that advertises no ALPN at all still gets HTTP/1.1. Over QUIC a
client has to offer `h3`, and one that offers no ALPN is refused the same way
(RFC 9001 8.1).

Session resumption works across loop threads on every protocol. The TCP
listener shares one `SSL_CTX` between loops, so its session cache and ticket key
are shared; HTTP/3 keeps a context per loop (the per-loop certificate reload is
built on that) and installs a process-wide TLS 1.3 ticket key on each of them
instead, so a returning client resumes on whichever loop the kernel's
SO_REUSEPORT hash hands it rather than only on the one that issued the ticket.
The HTTP/3 ticket key rotates hourly: the current key encrypts, the previous one
still decrypts for one more hour and the ticket is reissued under the new key,
and anything older costs that client one full handshake, so a disclosed key
exposes at most two hours of resumed sessions. Rotation is driven off the clock
from the per-tick engine entry every loop runs, not off ticket traffic, so the
bound holds on an idle server too (keyed off traffic alone, a ticket minted at
t=0 was still accepted at t=10h if no ticket had been issued in between).

The TCP listener keeps OpenSSL's own ticket key, which belongs to the
`SSL_CTX` rather than to the process. Nothing rotates it on a schedule, but a
certificate reload builds a replacement context, so the ticket key and the TLS
1.2 session cache are both regenerated on every `reloadTls` and every ticket or
cached session issued before it stops resuming (a saved session resumes with
`Reused` before the reload and `New` after it). The two transports therefore
behave in opposite ways across a rotation: the HTTP/3 key is process-wide, so an
h3 client's ticket survives a certificate reload, while a TCP client's is
invalidated by it and costs that client one full handshake on its next visit.
Having the TCP listener share the rotating key is not implemented.

A resumed handshake takes the client's identity over from the session without
checking its certificate again, so with `verifyClient` a session is only good
under the policy it was made with: an HTTP/3 ticket is bound to the verify mode
and the set of trusted CA certificates, and one that comes from a different set
(before a CA rotation, or from another server in the process) falls back to a
full handshake. On TCP every reload drops all sessions.

0-RTT early data is not offered on any protocol, so none of this changes what a
client may send on its first flight.

Certificate material is checked against its own validity window wherever it is
installed: a leaf whose `notAfter` has passed, or whose `notBefore` has not
arrived, is refused outright on HTTP/1.1, HTTP/2 and HTTP/3 alike. There is no
clock-skew allowance and no warning-only mode -- serving an expired certificate
is never intentional and every client rejects it. At startup that is a hard
failure (`certificate expired at <notAfter>` / `certificate not valid until
<notBefore>`), so a server that would have come up serving an expired
certificate now refuses to start; on a reload it is a rejection like any other
bad material, so the running certificate keeps serving. This is what catches a
renewal hook racing a certbot symlink swap, or one pointed at `archive/`
instead of `live/`.

Certificates can be rotated at runtime with `server.reloadTls(certFile, keyFile)`
(TCP and h3), which validates the new material and swaps it in without dropping
connections. The same call rotates the stapled OCSP response:
`reloadTls(ocspFile = "staple.der")` (or `ocspResponse = bytes`) swaps in a
refreshed staple, `clearOcsp = true` drops it, and a bare `reloadTls()` re-reads
a configured `ocspFile` so a certbot renewal picks up a refreshed staple too.
Staple rotation applies to the default certificate (SNI and HTTP/3 do not
staple), and OpenSSL only sends a staple whose serial matches the served
certificate, so rotate the cert and its staple together. Reload from any
ordinary thread, and from two at once if that is how your renewal plumbing is
built (concurrent reloads serialise internally); not from inside a raw signal
handler, since the call takes a lock and reads files.

The client CA of a `verifyClient` server rotates on the same call:
`reloadTls(clientCaPem = bundle)` or `clientCaFile = path`, and a bare
`reloadTls()` re-reads a configured `clientCaFile`. The bundle replaces the
trusted set, for the default certificate and every SNI host, so pass both CAs
while clients move from one to the other. It is read once per reload, and every
context on both transports verifies against those same bytes. What a rotation
does not do is end connections that are already open: a client of a dropped CA
keeps the connection it has. Restart gracefully, or check
`req.clientCert.fingerprint` in the handler, when access must end at once. HTTP/3
applies a reload on each loop's next tick (within about a second); a loop that
cannot apply it logs `HTTP/3 certificate reload failed` and goes on with its
previous certificate *and* client CA, so treat that line as a rotation that did not
happen and call `reloadTls` again.

A rejected reload says why. `server.lastTlsReloadError` (and
`vortex.lastTlsReloadError`) returns the reason the most recent `reloadTls`
returned false, "" after one that succeeded, and the same reason goes to stderr
as a single `vortex: TLS reload failed: <reason>` line, so a deploy hook that
ignores the bool still leaves a trace in the log. Every rejection is covered:
unreadable or mismatched material, a certificate-only or key-only rotation
against a PKCS#12 bundle (rotate both halves, or reconfigure with a new
bundle), a client CA that does not load or that a server without `verifyClient`
was given, contradictory OCSP arguments, an unreadable explicit `ocspFile`, and a
per-host certificate that fails to build (which names the host). Reading the
reason is cheap and takes no lock a reload holds for any length of time, so a
health endpoint or a request handler on a loop thread can report it without
stalling its loop behind a rotation in progress. A reload may meet the server's
shutdown on another thread: `close` lets one that has begun finish, and later ones
return false.

Per-host (SNI) certificates rotate on the same call: each per-host context is
rebuilt from the material it was configured with, so per-host certificate
*files* replaced by the same renewal are picked up even though `reloadTls` names
only the default pair. The reload is all-or-nothing --
one per-host certificate that fails to build rejects it and leaves the default
certificate and every host exactly as they were, rather than half-rotating or
silently dropping a host back to the default certificate, which the client
would reject as a name mismatch. `reloadTls(sni = @[SniCertEntry(...)])`
replaces the per-host material outright, so the host set may change on both
transports: the HTTP/3 engine is handed the same replacement set and installs
it in the same all-or-nothing transaction as its default certificate, so a host
added through the override is served its own certificate over QUIC and one
removed through it stops being served over QUIC instead of keeping its retired
certificate for the life of the process. The set is persisted only on success,
and an empty `sni` means "keep what is configured" (there is no way to drop
every host).

## Deployment recipes

### Behind a trusted proxy or load balancer

Let the proxy resolve the real client IP, then rate-limit on it. Timeouts can be
tighter since the proxy absorbs slow clients.

```nim
var cfg = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  proxyProtocol = ProxyProtocol.Require,   # demand a PROXY header from the LB
  trustedProxies = @["10.0.0.0/24"],       # your load balancer(s)
  keepAliveTimeout = 30,
  securityHeaders = true)

proc handler(req: Request, res: Response) =
  # req.remoteAddress is now the real client IP (from the PROXY header).
  if not rateLimit(req.remoteAddress, 100.0, 20):   # 100 req/s, burst 20
    res.send(Http429, "too many requests"); return
  res.send(Http200, "ok")
```

### Behind a proxy that sets X-Forwarded headers

An L7 proxy (nginx, HAProxy in HTTP mode, a CDN) names the client in request headers.
vortex reads them only from a peer in `trustedProxies`:

```nim
var cfg = initVortexConfig(trustedProxies = @["10.0.0.0/24"])
# req.clientIp, req.host and req.scheme now speak of the client's request.
```

A client can send the same headers, and vortex cannot tell a line that the proxy wrote
from one that it passed on. So the proxy must write all of them, on every request:

| Header | The proxy must | What vortex takes |
|--------|----------------|-------------------|
| `X-Forwarded-For` | append its peer's address, on the same line or a new one, or overwrite the header | from the right, the first address not in `trustedProxies` |
| `X-Forwarded-Host`, `X-Forwarded-Proto` | overwrite them, or remove them if it does not set them | the last value, also of several lines |
| `Forwarded` (only with `forwardedHeaders = ForwardedHeaders.Forwarded`) | append an element with `for`, `host` and `proto`, or overwrite the header | `for` as in `X-Forwarded-For`; `host` and `proto` of the outermost trusted proxy that gives them |

nginx:

```nginx
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Host  $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
```

HAProxy, whose `option forwardfor` alone leaves a client's `X-Forwarded-Host` and
`X-Forwarded-Proto` in place:

```
option forwardfor
http-request set-header X-Forwarded-Host  %[req.hdr(host)]
http-request set-header X-Forwarded-Proto %[ssl_fc,iif(https,http)]
```

With several proxies in a row, the outermost one overwrites `X-Forwarded-Host` and
`X-Forwarded-Proto` and the inner ones leave them alone; an inner one that appends or
overwrites reports its own hop instead, which is wrong but nothing a client controls. List
all of them in `trustedProxies`, and do not let clients reach vortex past the proxy from an
address in that list.

### Public edge (no proxy in front)

Rate-limit on the direct peer and enable the baseline headers. `rateLimit` counts
per loop thread; use `newRateLimiter` where the limit must hold for the whole
process (see [Rate limiting](#rate-limiting)).

```nim
var cfg = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  headerTimeout = 5, bodyTimeout = 15, keepAliveTimeout = 15,
  maxRequestsPerSocket = 10000,
  securityHeaders = true)

proc handler(req: Request, res: Response) =
  if not rateLimit(req.remoteAddress, 50.0, 10):
    res.send(Http429, "too many requests"); return
  ...
```

### TLS best practice

```nim
var cfg = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  minTlsVersion = TlsVersion.V13,          # 1.3 only, if your clients allow it
  ocspFile = "staple.der",                 # pre-fetched; rotate via reloadTls
  sni = @[SniCertEntry(host: "api.example.com",
                       certFile: "api.pem", keyFile: "api.key")])
```

Mutual TLS (zero-trust): require and inspect a client certificate.

```nim
var cfg = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  verifyClient = ClientVerify.Require,
  clientCaFile = "client-ca.pem")

proc handler(req: Request, res: Response) =
  # Any certificate the CA issued gets this far: decide which ones may.
  let cert = req.clientCert
  if SanEntry(kind: SanKind.Uri, value: "spiffe://example/billing") notin cert.san:
    res.send(Http403, "forbidden"); return
  ...
```

### Browser-facing web app

Use per-response `securityHeaders()` (it includes CSP, which the auto-inject
omits), gate HSTS on `req.isSecure`, set secure cookies, check WebSocket Origin,
and redirect plaintext to HTTPS.

```nim
proc handler(req: Request, res: Response) =
  if not req.isSecure:                      # run a plaintext listener on :80
    res.redirect("https://" & req.host & req.path, permanent = true); return
  if req.isWebSocketUpgrade and
      not req.originAllowed(@["https://app.example.com"]):
    res.send(Http403, "forbidden origin"); return
  res.send(Http200, page, securityHeaders(hsts = req.isSecure) &
           @[setCookie("sid", token, maxAge = 3600)])  # Secure/HttpOnly/SameSite=Lax
```

`securityHeaders()` knobs (all with safe defaults): `hsts`, `hstsMaxAge`
(default 2 years), `hstsIncludeSubdomains`, `hstsPreload`, `frameOptions`
(`DENY`), `contentSecurityPolicy` (`default-src 'none'; frame-ancestors 'none'`),
`referrerPolicy`, `permissionsPolicy`, `noSniff`.

### JSON / API server

Keep it lean: skip the browser headers, leave response compression off (CRIME),
and only decode compressed uploads if you need to, always with a body cap.

```nim
var cfg = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem",
  decompressRequest = true,     # needs -d:httpGzip / -d:httpBrotli / -d:httpZstd
  maxBodySize = 4 * 1024 * 1024)  # caps the DECODED size too (bomb defense)
```

Read what clients send with `req.json`, or with `parseClientJson` where it comes another
way (WebSocket messages, a body you collected). The keys of an object go into a hash table,
and the hash of Nim's standard library has no secret, so that anybody can make keys that
all collide: 200 KB of them take `parseJson` up to a quarter of a second, 2 MB many seconds.
The two raise `JsonParsingError` instead. The same goes for a `Table` or `HashSet` that you
fill with values from clients: bound their number. `req.query` is such a table too, and
bounded by `maxHeaderSize`: at 16 KiB the worst query takes some milliseconds, at 64 KiB
sixteen times that, so think of it before you raise the limit.

## Rate limiting

`rateLimit(key, ratePerSec, burst): bool` is a per-client token bucket. Call it
at the top of the handler, on the loop thread, **before any `req.blocking:`**
(the bucket state is thread-local and not visible from a worker). Key it on the
real client IP: `req.remoteAddress` when you use PROXY protocol from a trusted
proxy, `req.clientIp` behind a proxy that sets forwarded headers, or the direct peer if
there is no proxy. It returns `false` (deny, reply 429) when over budget; passing
`ratePerSec <= 0` or `burst <= 0` disables it. Buckets are pruned when idle and
their number is capped, so memory stays bounded. Because the state is per loop
thread, a client whose connections spread over the loops can get up to
`rate x numThreads`.

Limits with different policies are independent even on the same key: a generous
limit on every request and a strict one on the login route can both be keyed on
`req.remoteAddress`. Two call sites with the same key *and* the same policy share
one bucket; put a prefix in the key (`"login:" & req.remoteAddress`) to separate
them. Use fixed policies: a changed rate or burst starts a new, full bucket.

`newRateLimiter(ratePerSec, burst, maxKeys = 100_000)` makes a limiter with its
own policy that holds for the whole process, whatever `numThreads` is, and that
may be called from any thread, a `req.blocking:` body included:

```nim
let loginLimit = newRateLimiter(ratePerSec = 0.1, burst = 5)   # once, at startup

proc login(req: Request, res: Response) {.gcsafe.} =
  if not loginLimit.allow(req.remoteAddress):
    res.send(Http429, "slow down"); return
  ...
```

It takes a lock per call (split over the keys, so loops rarely wait for each
other). It tracks at most `maxKeys` keys. As with `rateLimit`, a new key that
arrives while the table is full of busy ones is allowed without being tracked:
a flood of distinct keys costs neither memory nor the limits already in force. It
does not span processes or hosts; enforce those limits at your proxy.

## Verify your deployment

Mirror what CI does against your running server: an OWASP ZAP baseline scan (it
flags missing security headers) and a `testssl.sh` scan (protocols, ciphers,
known TLS vulnerabilities). See `conformance/zap` and `conformance/testssl` for
the exact invocations.
