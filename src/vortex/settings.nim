import std/[net, macros]
import ./lifecycle
from ./connection import LoopHandle

macro fieldPassthrough(procDef: untyped): untyped =
  ## Fill a constructor proc's body with `ReturnType(p: p, ...)` derived from its
  ## own formal parameters, so the field list is stated once (the signature) plus
  ## once on the object type -- not a third time as a hand-maintained `field:
  ## field` block that every new setting must be added to in sync. The proc's
  ## written body (a placeholder `discard`) is replaced.
  procDef.expectKind nnkProcDef
  let formals = procDef.params
  let objConstr = nnkObjConstr.newTree(formals[0])   # formals[0] is the return type
  for i in 1 ..< formals.len:
    let idents = formals[i]                           # IdentDefs(name.., type, default)
    for j in 0 ..< idents.len - 2:                    # every name but the type + default
      objConstr.add nnkExprColonExpr.newTree(idents[j], idents[j])
  procDef.body = newStmtList(objConstr)
  result = procDef

type
  TlsVersion* {.pure.} = enum
    ## Shared by minTlsVersion and maxTlsVersion. `None` means "unset": as a
    ## minimum it applies the secure default (TLS 1.2 -- never 1.0/1.1); as a
    ## maximum it means no cap (up to the newest supported).
    None,   ## unset (min: default TLS 1.2 floor; max: no cap)
    V12,    ## TLS 1.2
    V13     ## TLS 1.3

  ClientVerify* {.pure.} = enum
    None,      ## no client certificate requested (default)
    Optional,  ## request a client cert; if presented it must verify (mTLS)
    Require    ## require a valid client cert or refuse the handshake (mTLS)

  ProxyProtocol* {.pure.} = enum
    ## HAProxy PROXY protocol on the listener, for recovering the real client
    ## address behind an L4 / TLS-passthrough load balancer (feeds
    ## req.remoteAddress). Only honored from a trusted peer (trustedProxies).
    ## For HTTP/1.1 and HTTP/2: HTTP/3 has no such header, and is served without
    ## one under Require too.
    Disabled,  ## never read a PROXY header (default)
    Optional,  ## from a trusted peer, consume a PROXY header if present;
               ## otherwise treat the bytes as normal traffic
    Require    ## require a valid PROXY header from a trusted peer; drop
               ## the connection otherwise

  ForwardedHeaders* {.pure.} = enum
    ## Which headers of a trusted proxy (`trustedProxies`) say who the client is and
    ## what it asked for. Only one family is ever read, for a proxy that writes the
    ## one passes the other on as the client sent it. The proxy must overwrite these
    ## headers, or append to them; see HARDENING.md.
    XForwarded,  ## X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto (default)
    Forwarded    ## RFC 7239 Forwarded

  SniCertEntry* = object
    ## A per-hostname certificate for SNI. `host` selects it; the cert/key come
    ## from one source (files, in-memory PEM, or PKCS#12), like the defaults.
    host*: string
    certFile*, keyFile*: string
    certPem*, keyPem*: string
    pkcs12File*, pkcs12*: string
    keyPassword*: string

  WorkerHook* = proc (worker: int) {.nimcall, gcsafe.}
    ## `worker` tells the server's workers apart: 0 ..< workerThreads. A plain
    ## proc, not a closure, as it runs on many threads; keep what it opens in a
    ## `{.threadvar.}`, which the `blocking:` bodies of that worker then find:
    ##
    ##   var db {.threadvar.}: DbConn
    ##   proc openDb(worker: int) {.gcsafe.} = db = open(...)
    ##   proc closeDb(worker: int) {.gcsafe.} = db.close()
    ##
    ## An `onWorkerStart` that raises fails the start: `start` / `serve` raises
    ## with its message, having stopped the workers that did start (each of those
    ## runs `onWorkerStop`, the one that raised does not). So a server never
    ## serves with a worker whose hook did not complete. To start without the
    ## resource, catch the error in the hook. An `onWorkerStop` that raises is
    ## logged to stderr.
    ##
    ## `onWorkerStop` runs once every event loop has finished, within
    ## `shutdownHardTimeout`. A worker still inside a body then, which is
    ## detached, never runs it.

  LoopHook* = proc (loop: LoopHandle) {.nimcall, gcsafe.}
    ## A hook run on an event loop's own thread, each loop's on its own. A plain
    ## proc, not a closure; keep per-loop state in a `{.threadvar.}`. With an async
    ## adapter it may start coroutines (`asyncCheck` / `asyncSpawn`).

  VortexConfig* = object
    port*: Port
    address*: string          ## bind address; "" = all interfaces, dual-stack
                              ## ("::" with IPv4-mapped, IPv4 fallback). Set an
                              ## explicit IPv4/IPv6 address to pin the family.
    numThreads*: int          ## 0 = countProcessors()
    workerThreads*: int       ## worker pool size for `blocking:` (0 = numThreads * 2)
    maxBlockingQueue*: int    ## load-shedding cap: reject new `blocking:` work
                              ## with 503 once this many tasks are queued waiting
                              ## for a free worker (0 = unbounded). Bounds a slow/
                              ## stuck blocking endpoint from queuing without limit.
                              ## Never cuts a `sendFile` that has begun
    onWorkerStart*: WorkerHook ## run by each worker before its first
                              ## `blocking:` body, on the worker's own thread, to
                              ## open what the bodies use: `start` returns only
                              ## once every worker has run it, and raises if one
                              ## of them raised (see WorkerHook)
    onWorkerStop*: WorkerHook ## run by each worker after its last body, on the
                              ## same thread, to close it again
    onLoopStart*: LoopHook    ## run by each event loop before it serves its first
                              ## connection. `start` returns only once every loop
                              ## has run it, and raises if one of them raised, as
                              ## for onWorkerStart
    onLoopDrain*: LoopHook    ## run by each loop as its graceful shutdown begins,
                              ## after `drainDelay`, with the listener closed and
                              ## every connection still open: the place to end
                              ## long-lived streams (`sse.close()`), which would
                              ## otherwise be cut off when `shutdownGrace` is up.
                              ## One that raises is logged
    onLoopStop*: LoopHook     ## run by each loop that ran onLoopStart, as the last
                              ## thing on it: its connections are gone, and the
                              ## tasks posted to it are done. One that raises is
                              ## logged
    shutdownHardTimeout*: int ## seconds close()/waitFor waits for loops+workers to
                              ## finish before detaching them and returning; bounds
                              ## a `blocking:` handler that never returns from
                              ## hanging shutdown (0 = derive from shutdownGrace)
    listenBacklog*: int
    reusePort*: bool          ## SO_REUSEPORT per-thread listeners
    proxyProtocol*: ProxyProtocol  ## accept a HAProxy PROXY header (see enum)
    trustedProxies*: seq[string]   ## IPs/CIDRs allowed to send a PROXY header;
                                   ## empty trusts any direct peer (safe only when
                                   ## the listener is not publicly reachable).
                                   ## Also whose forwarded headers are believed,
                                   ## where empty means nobody's
    forwardedHeaders*: ForwardedHeaders  ## which ones those are, for
                                   ## `req.clientIp`, `req.host`, `req.scheme` and
                                   ## `req.isSecure`; the other family is ignored
                                   ## (see enum)

    # Limits (bytes unless noted)
    maxHeaderSize*: int       ## request line + headers, 431 when exceeded
    maxHeaderCount*: int      ## 431 when exceeded (HTTP/1; HTTP/2 and
                              ## HTTP/3 bound the header list by size)
    maxBodySize*: int         ## 413 when exceeded
    initialBufferSize*: int   ## per-connection read/write buffer starting size
    maxWsMessageSize*: int    ## largest inbound WebSocket message (close 1009 over it)
    maxWsSendBacklog*: int    ## most unsent bytes one WebSocket may have. A client
                              ## that reads too slowly for what it is sent is
                              ## dropped there (onClose 1006, for a close frame
                              ## could not get past the backlog). Set it above the
                              ## largest message or burst you send. 0 = no limit
    maxWsReceiveQueue*: int   ## bytes of messages `ws.messages` / `ws.receive`
                              ## (async) hold for a slow handler; then the server
                              ## stops reading that WebSocket until half of them
                              ## are taken. 0 = no limit
    wsCompression*: bool      ## negotiate permessage-deflate (only with -d:wsDeflate)
    compress*: bool           ## gzip/brotli eligible responses (needs -d:httpGzip/httpBrotli)
    decompressRequest*: bool  ## transparently decode a gzip/br/zstd request body
                              ## into req.body, bounded by maxBodySize (needs
                              ## -d:httpGzip/httpBrotli/httpZstd); over the cap -> 413.
                              ## Not on streaming routes: their handlers read
                              ## the encoded bytes

    # DoS budgets (0 disables the check)
    maxConnections*: int          ## live connections per loop thread
    maxConcurrentStreams*: int    ## open h2/h3 streams per connection, and async
                                  ## handlers one may have running (h1 too): at that
                                  ## number its next request waits for one to end
    maxResetStreams*: int         ## requests an h2/h3 peer may end early before its
                                  ## connection is closed (rapid reset): by a reset,
                                  ## or by an error or an upload over its limit once
                                  ## the handler has started. Over h3 a malformed
                                  ## request always counts
    maxControlFrames*: int        ## h2 PING/SETTINGS/etc. between stream progress; a
                                  ## tenth comes back each second
    maxRequestsPerSocket*: int    ## HTTP/1 keep-alive requests before close
    h2StreamWindow*: int          ## h2 receive window advertised per stream
                                  ## (SETTINGS_INITIAL_WINDOW_SIZE): the upload
                                  ## flow-control window and the cap on one
                                  ## stream's un-consumed streaming-body buffer.
                                  ## Larger = higher upload throughput on
                                  ## higher-latency links (bandwidth-delay
                                  ## product); the 64 KiB HTTP/2 default throttles
                                  ## it. See h3StreamWindow for the HTTP/3 analog.
    h2ConnWindow*: int            ## h2 per-connection receive window: the cap on
                                  ## total un-consumed streaming-body buffer
                                  ## across all streams (bounds memory regardless
                                  ## of stream count). Should be >= h2StreamWindow.
    h3StreamWindow*: int          ## h3 (QUIC) per-stream receive window for
                                  ## request bodies: initial_max_stream_data on
                                  ## client-opened bidi streams. The h3 analog of
                                  ## h2StreamWindow (upload flow control).
    h3ConnWindow*: int            ## h3 (QUIC) per-connection receive window:
                                  ## initial_max_data, the aggregate flow-control
                                  ## limit across all of a connection's streams.
                                  ## Should be >= h3StreamWindow.
    h3ResetKey*: string           ## a secret of 32 characters or more that this
                                  ## process has in common with the ones before and
                                  ## after it on this host and port ("" = none).
                                  ## With it, an HTTP/3 client whose connection was
                                  ## with one of those is told so and reconnects at
                                  ## once, instead of waiting for its idle timeout.
                                  ## Not for more than one host: whoever sees the
                                  ## traffic of a client could then end its
                                  ## connections through the other one.

    # Timeouts (seconds; 0 disables). Never early, up to about two seconds late.
    # Here and above high(int) means unlimited; no number may be negative.
    headerTimeout*: int       ## from first byte of a request to end of headers
    bodyTimeout*: int         ## from end of headers to end of body
    keepAliveTimeout*: int    ## idle time between requests, not counting the time a
                              ## response is being written (see writeTimeout).
                              ## HTTP/3: with no request or WebSocket under way
    responseTimeout*: int     ## end of request to first response byte (0 disables):
                              ## a 503, on every protocol. Not while the request has
                              ## a `blocking:` body queued or running; the time
                              ## starts over when that is done
    writeTimeout*: int        ## max time the socket may stay unwritable (no send
                              ## progress) while output is pending; bounds a slow-
                              ## reading client that never drains the response.
                              ## Idle, not total: every partial write re-arms it,
                              ## so a response that keeps moving (a stream, an
                              ## SSE feed) is never cut off. Defaults to 30 s,
                              ## like bodyTimeout; 0 disables.
    securityHeaders*: bool    ## auto-add the OWASP baseline headers to responses
    wsPingInterval*: int      ## WebSocket idle before a keepalive ping (0 disables)
    wsPongTimeout*: int       ## close a WebSocket if no frame arrives this long after a ping,
                              ## or if its client has closed and an async handler gets no
                              ## further for this long with what it sent before
    shutdownGrace*: int       ## drain window on graceful shutdown
    drainDelay*: int          ## seconds to go on serving after a stop request,
                              ## with `isDraining` already true, before the
                              ## listeners close and `shutdownGrace` starts: time
                              ## for a load balancer to see the readiness check
                              ## fail and stop sending (0 = drain at once)

    serverHeader*: string     ## "" disables the Server header

    # TLS (a cert + key enables it; PEM format). Provide either files
    # (certFile/keyFile) or in-memory PEM (certPem/keyPem); keyPassword
    # decrypts an encrypted key.
    certFile*: string
    keyFile*: string
    certPem*: string          ## in-memory PEM cert chain (instead of certFile)
    keyPem*: string           ## in-memory PEM private key (instead of keyFile)
    keyPassword*: string      ## passphrase for an encrypted key/PKCS#12 ("" = none)
    pkcs12File*: string       ## PKCS#12 (.pfx) bundle file (cert + key + chain)
    pkcs12*: string           ## PKCS#12 bundle bytes (in-memory)
    verifyClient*: ClientVerify   ## mTLS: request/require a client certificate
                                  ## (needs clientCaFile or clientCaPem; a
                                  ## non-None mode without one is rejected)
    clientCaFile*: string     ## CA (PEM file) to verify client certs against
    clientCaPem*: string      ## CA (in-memory PEM) to verify client certs against
    sni*: seq[SniCertEntry]   ## additional certs selected by SNI hostname, on
                              ## HTTP/1.1, HTTP/2 and HTTP/3 alike
    http3*: bool              ## serve HTTP/3 over QUIC (requires certFile)
    minTlsVersion*: TlsVersion  ## lowest accepted TLS version (QUIC clamps it up
                                ## to 1.3, which is all QUIC can negotiate)
    maxTlsVersion*: TlsVersion  ## highest accepted TLS version (default = no
                                ## cap). `V12` requires `http3 = false`: QUIC
                                ## cannot negotiate below TLS 1.3, so the pair
                                ## is rejected instead of being applied on TCP
                                ## and ignored on HTTP/3
    ocspFile*: string         ## DER OCSP response to staple (file; default cert;
                              ## rotate at runtime via reloadTls(ocspFile = ...))
    ocspResponse*: string     ## DER OCSP response to staple (in-memory bytes;
                              ## rotate at runtime via reloadTls(ocspResponse=...))
    tlsCipherList*: string    ## OpenSSL cipher list for TLS <= 1.2 ("" = default).
                              ## TCP only: a QUIC handshake is never TLS 1.2.
                              ## The order is the server's preference order and
                              ## wins over the client's (#375), so **lead with an
                              ## ECDHE/DHE AEAD suite**: the first mutually
                              ## supported entry is now forced, and HTTP/2
                              ## clients refuse the non-AEAD suites RFC 7540
                              ## Appendix A blacklists. A list whose first TLS
                              ## 1.2 suite is blacklisted is rejected at startup
    tlsCipherSuites*: string  ## OpenSSL cipher suites for TLS 1.3 ("" = default).
                              ## Applies to HTTP/1.1, HTTP/2 and HTTP/3, and its
                              ## order is the server's preference order too.
                              ## Every TLS 1.3 suite is AEAD, so there is no
                              ## HTTP/2 blacklist to avoid here
                              ##
                              ## Two notes on the enforced ordering. On OpenSSL
                              ## 3.5+ the option that enforces it also makes
                              ## ECDH group, TLS 1.2 curve and
                              ## signature-algorithm selection follow the
                              ## server's order; the group list is OpenSSL's
                              ## default unless configured, and a client key
                              ## share for the server's preferred group is still
                              ## used, so no extra round trip appears. And when
                              ## BOTH lists are empty the operator configured no
                              ## policy, so a client that offers
                              ## ChaCha20-Poly1305 first (the "no AES hardware"
                              ## signal) still gets ChaCha20-Poly1305;
                              ## configuring either list withholds that
                              ## courtesy. QUIC never sees `tlsCipherList`, so
                              ## setting only that one leaves HTTP/3 with the
                              ## courtesy while TCP enforces strict order

    onComplete*: CompleteHook ## called once for every request, when it is over:
                              ## an access log line, a metric (#430). Requests
                              ## vortex answers itself count too: a parser 4xx,
                              ## a 413, a 404 or 405, a shed 503, a timeout. So
                              ## do those that end without a response, as
                              ## `status` 0. An accepted WebSocket is complete
                              ## with its handshake (101, or 200 on HTTP/2 and
                              ## HTTP/3).
                              ##
                              ## It runs on the request's loop thread, soon after
                              ## the end rather than inside it, and several loop
                              ## threads call it at once: do not block, and guard
                              ## what they share. A raise is logged and dropped.
                              ##
                              ## Not called for: a connection closed before a
                              ## whole request head arrived, unless vortex
                              ## answered it, and an HTTP/2 stream refused with
                              ## REFUSED_STREAM before it was opened (too many
                              ## streams, or shutting down), which the client
                              ## retries

    onError*: ErrorHook       ## called with every exception that application
                              ## code lets escape: from a handler, a `blocking:`
                              ## body, an async handler or `doAsync:` block, a
                              ## body sink, `res.onDrain` or WebSocket callback
                              ## (#430). nil writes one line to stderr instead.
                              ## The client learns nothing of the cause: it gets
                              ## a plain 500, or a cut response if one had begun.
                              ##
                              ## `info` is the request as far as it is known:
                              ## `httpMethod`, `path`, `query`, `route`,
                              ## `protocol`, `remoteAddress` and `headers`. Most
                              ## are empty for a WebSocket callback, and for a
                              ## request that was over by then. How the request
                              ## ended is `onComplete`'s to tell.
                              ##
                              ## It runs where the exception was caught: on a
                              ## loop thread, or on a worker thread for a
                              ## `blocking:` body. As with `onComplete`, do not
                              ## block a loop thread, guard what the threads
                              ## share, and a raise is logged and dropped. Copy
                              ## what is needed of `error`: the object must not
                              ## be kept or given to another thread.
                              ##
                              ## Not called for a `RequestGoneError` that says
                              ## the client left: that is traffic, not a fault.
                              ## chronos never reports a Defect raised after an
                              ## `await` to the future that awaits it, so that
                              ## one is only a line on stderr

proc initVortexConfig*(
    port = Port(8080),
    address = "",
    numThreads = 0,
    workerThreads = 0,
    maxBlockingQueue = 0,
    onWorkerStart: WorkerHook = nil,
    onWorkerStop: WorkerHook = nil,
    onLoopStart: LoopHook = nil,
    onLoopDrain: LoopHook = nil,
    onLoopStop: LoopHook = nil,
    shutdownHardTimeout = 0,
    listenBacklog = 1024,
    reusePort = true,
    proxyProtocol = ProxyProtocol.Disabled,
    trustedProxies: seq[string] = @[],
    forwardedHeaders = ForwardedHeaders.XForwarded,
    maxHeaderSize = 16 * 1024,
    maxHeaderCount = 100,
    maxBodySize = 8 * 1024 * 1024,
    initialBufferSize = 8 * 1024,
    maxWsMessageSize = 1024 * 1024,
    maxWsSendBacklog = 64 * 1024 * 1024,
    maxWsReceiveQueue = 1024 * 1024,
    wsCompression = true,
    compress = false,
    decompressRequest = false,
    maxConnections = 65536,
    maxConcurrentStreams = 256,
    maxResetStreams = 512,
    maxControlFrames = 1000,
    maxRequestsPerSocket = 0,
    h2StreamWindow = 1024 * 1024,
    h2ConnWindow = 1024 * 1024,
    h3StreamWindow = 1024 * 1024,
    h3ConnWindow = 4 * 1024 * 1024,
    h3ResetKey = "",
    headerTimeout = 10,
    bodyTimeout = 30,
    keepAliveTimeout = 60,
    responseTimeout = 0,
    writeTimeout = 30,
    securityHeaders = false,
    wsPingInterval = 30,
    wsPongTimeout = 10,
    shutdownGrace = 10,
    drainDelay = 0,
    serverHeader = "vortex",
    certFile = "",
    keyFile = "",
    certPem = "",
    keyPem = "",
    keyPassword = "",
    pkcs12File = "",
    pkcs12 = "",
    verifyClient = ClientVerify.None,
    clientCaFile = "",
    clientCaPem = "",
    sni: seq[SniCertEntry] = @[],
    maxTlsVersion = TlsVersion.None,
    ocspFile = "",
    ocspResponse = "",
    http3 = true,
    minTlsVersion = TlsVersion.V12,
    tlsCipherList = "",
    tlsCipherSuites = "",
    onComplete: CompleteHook = nil,
    onError: ErrorHook = nil
): VortexConfig {.fieldPassthrough.} =
  ## Body generated by {.fieldPassthrough.}: constructs a VortexConfig mapping
  ## each parameter above to its like-named field. Keep every parameter name
  ## identical to its VortexConfig field.
  discard

proc hasTls*(s: VortexConfig): bool =
  ## True when TLS material is configured (files, in-memory PEM, or PKCS#12).
  s.certFile.len > 0 or s.certPem.len > 0 or
    s.pkcs12File.len > 0 or s.pkcs12.len > 0
