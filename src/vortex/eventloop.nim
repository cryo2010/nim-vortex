## The per-thread event loop: kqueue/epoll readiness via std/selectors,
## nonblocking accept/read/write, request dispatch, and a coarse 1-second
## timeout sweep (slowloris protection without per-connection timers).

import std/[selectors, httpcore, times, atomics, options, oserrors,
            deques]
when defined(nimdoc):
  # `nim doc` defines `nimdoc`, which flips std/net & std/nativesockets to their
  # winlean (Windows) socket types so Windows APIs document on any host -- that
  # collides with the std/posix syscalls this module uses (SocketHandle,
  # Sockaddr_*, SockLen, recv/send/setsockopt/... exist in both winlean and
  # posix). For doc builds ONLY, take the platform socket types from posix (one
  # consistent family) and stub the nativesockets handle-returning helpers to
  # posix types so the bodies type-check. The real build (`else`) is unchanged.
  import std/nativesockets except SocketHandle, AddrInfo, SockAddr, SockLen,
    Sockaddr_in, Sockaddr_storage, MSG_PEEK, SOL_SOCKET, SO_REUSEADDR,
    SO_REUSEPORT, close, createNativeSocket, getAddrInfo, freeAddrInfo,
    bindAddr, setBlocking, osInvalidSocket, getAddrString
  import std/posix
  proc getAddrString(sockAddr: ptr SockAddr, strAddress: var string) = discard
  const osInvalidSocket = SocketHandle(-1)
  proc createNativeSocket(domain, sockType, protocol: cint): SocketHandle =
    SocketHandle(-1)
  proc getAddrInfo(address: string, port: Port, domain = Domain.AF_INET,
                   sockType = SockType.SOCK_STREAM,
                   protocol = Protocol.IPPROTO_TCP): ptr AddrInfo = nil
  proc freeAddrInfo(ai: ptr AddrInfo) = discard
  proc bindAddr(socket: SocketHandle, name: ptr SockAddr,
                namelen: SockLen): cint = 0
  proc setBlocking(socket: SocketHandle, blocking: bool) = discard
  proc close(socket: SocketHandle) = discard   # nativesockets' close is void
else:
  import std/[net, nativesockets, posix]
import ./clock
import ./settings
import ./connection
import ./entropy
from ./fieldrules import wireValue
import ./lifecycle
import ./oplog
import ./request
import ./workerpool
import ./sharedrefs
import ./filesource
import ./startgate
import ./loops
import ./proxyprotocol
import ./http1/parser as h1parser
import ./http1/codec as h1codec
import ./http2/codec as h2codec
import ./websocket/codec as wscodec
from ./http2/frames import connectionPreface, errNoError, errEnhanceYourCalm
when not defined(plainHttp):
  import ./transport/tls
  import ./http3/ngtcp2/backend as h3codec   # HTTP/3 over ngtcp2 + nghttp3
  from ./http3/handover import Handover

  proc tlsVerifyMode*(v: ClientVerify): cint =
    ## Map the public verify enum to OpenSSL's SSL_VERIFY_* mode.
    case v
    of ClientVerify.None: TlsVerifyNone
    of ClientVerify.Optional: TlsVerifyOptional
    of ClientVerify.Require: TlsVerifyRequire

  proc toSniCerts*(s: VortexConfig): seq[SniCert] =
    ## Convert the plain-data SNI entries into TLS-layer SniCerts.
    for e in s.sni:
      result.add SniCert(host: e.host, material: TlsMaterial(
        certFile: e.certFile, keyFile: e.keyFile, certPem: e.certPem,
        keyPem: e.keyPem, pkcs12File: e.pkcs12File, pkcs12: e.pkcs12,
        keyPassword: e.keyPassword))

  proc toH3SniCerts*(s: VortexConfig): seq[H3SniCert] =
    ## The same SNI entries in the shape the h3 backend takes, so per-host
    ## certificates are served over QUIC too (#374).
    for e in s.sni:
      result.add H3SniCert(host: e.host, certFile: e.certFile,
        keyFile: e.keyFile, certPem: e.certPem, keyPem: e.keyPem,
        pkcs12File: e.pkcs12File, pkcs12: e.pkcs12,
        keyPassword: e.keyPassword)

  proc toH3SniCert(e: sink SniCert): H3SniCert =
    ## The same, for the material a reload carries over to the loop threads (#356).
    ## Moves it: it has a private key.
    H3SniCert(host: move e.host, certPem: move e.material.certPem,
              keyPem: move e.material.keyPem, pkcs12: move e.material.pkcs12,
              keyPassword: move e.material.keyPassword)

  proc tlsMaxVer*(v: TlsVersion): clong =
    ## Map the max-version enum to an OpenSSL version number (0 = no cap).
    case v
    of TlsVersion.None: 0
    of TlsVersion.V12: TLS1_2_VERSION
    of TlsVersion.V13: TLS1_3_VERSION

  proc ocspBytes*(s: VortexConfig): string =
    ## The DER OCSP response to staple: in-memory bytes, else the file, else "".
    if s.ocspResponse.len > 0: s.ocspResponse
    elif s.ocspFile.len > 0:
      try: readFile(s.ocspFile) except CatchableError: ""
    else: ""

  proc ocspSourceFile*(s: VortexConfig): string =
    ## The staple's source path to remember for empty-arg reload re-reads: "" when
    ## in-memory `ocspResponse` takes precedence (it has no file to re-read).
    if s.ocspResponse.len > 0: "" else: s.ocspFile

when defined(macosx):
  const SO_NOSIGPIPE = cint(0x1022)
when defined(linux):
  # MSG_NOSIGNAL; std/posix exports it as an importc var on some targets,
  # which cannot initialize a const. The value is uniform across Linux
  # architectures.
  const sendFlags = cint(0x4000)
else:
  const sendFlags = cint(0)

type
  FdKind = enum fkListen, fkClient, fkWakeup, fkQuic, fkAdapter

  AcceptDropCause* = enum
    ## Why the accept path gave up on a connection. The first three are
    ## connections the kernel had already handed us and we let go of: each
    ## reaches the client as a connection that opened and then died with nothing
    ## on it -- httpx reports an empty `ConnectError` -- which is exactly what a
    ## network fault looks like, so each one is counted and logged with a reason
    ## (#388). `adSuspend` is the odd one out: nothing was accepted there, so it
    ## counts events rather than connections (see below).
    adCap            ## `maxConnections` reached; accepted and closed at once
    adTls            ## `startTls` failed (newTlsSession returned nil)
    adRegister       ## the selector refused the fd (registerHandle raised)
    adSuspend        ## accept() itself failed with fd/memory exhaustion
                     ## (EMFILE/ENFILE/ENOBUFS/ENOMEM) and the listener was
                     ## suspended for ~1s. No connection was accepted or
                     ## dropped: whatever is in the backlog waits for the
                     ## listener to come back, or times out there. One count per
                     ## backoff, not per waiting connection.

  AcceptDrops* = object
    ## Accept-path drop tally. Process-wide: summed over every loop thread of
    ## every server in the process, which is the granularity the counters are
    ## kept at (the loops have no back-pointer to their Server). Read it with
    ## `acceptDrops()` and watch it alongside your own connect-error rate: a
    ## rising `cap` or `tls` here is the server refusing connections on purpose,
    ## not the network breaking.
    cap*: int            ## connections refused by the `maxConnections` cap
    tls*: int            ## connections dropped because TLS setup failed
    register*: int       ## connections dropped because the selector refused the fd
    acceptSuspend*: int  ## times accept() hit fd/memory exhaustion and the
                         ## listener backed off for ~1s. An event count, not a
                         ## connection count: nothing had been accepted, so this
                         ## is deliberately NOT part of `total`. A rising
                         ## `acceptSuspend` means raise the fd rlimit
    total*: int          ## connections accepted and then dropped:
                         ## `cap + tls + register`. `acceptSuspend` is excluded
                         ## (it counts backoffs, not connections)

  Loop* = ref object
    selector: Selector[FdKind]
    listenFd: int
    corePtr: ptr LoopCore        # see `core` below, and LoopCore for its lifetime
    settings*: VortexConfig
    limits: ParserLimits
    handlerRaw: RawClosure       # the request handler as a raw (proc, env) pair
                                 # so it never refcounts across loop threads
                                 # (see RawClosure); kept alive by the Vortex
                                 # object, or by server.pinHandlers.
    shared: ptr ServerShared     # the server's stop flag
    lastWallSec: int64
    sweptSec: int64              # the second of the last timeout sweep, see tick
    pumpCap: int                 # adapter-suggested selector timeout cap
    adapterFd: int               # the async adapter's dispatcher selector fd,
                                 # registered for Read (#419);
                                 # -1 = not yet, -2 = registration failed
    inPump: bool                 # the adapter's pump is running: loop-thread
                                 # flushes are held to its end (pumpHold)
    pumpOwed: bool               # the pump's held-flush release ran code that
                                 # may have queued async work after pumpCap was
                                 # computed: do not sleep before the next pump
                                 # (#421)
    wakeFd: int                  # the outbox's wakeup read end, registered
                                 # for Read (#418)
    outboxScratch: seq[OutMsg]   # reused drain buffer
    pendingFlush: seq[(int32, uint32)]
                                 # connections holding a flush for the outbox
                                 # batch being applied (one entry per hold taken,
                                 # so the counts always balance); drained at the
                                 # end of processOutbox, which flushes each
                                 # connection once (#333); the async pump holds
                                 # its flushes the same way (pumpHold)
    unpackCt: string             # reused worker-response unpack buffers, so
    unpackHeaders: seq[(string, string)]  # draining the outbox allocates no
                                 # per-header string/seq (see unpackResponseInto)
    tls: pointer                 # ptr TlsConfig; nil = plaintext
    udpFd: int                   # -1 = no HTTP/3
    h3FlushPending: bool         # an h3 WebSocket send/close buffered frames
                                 # outside the input path (flushHook with fd < 0):
                                 # QUIC egress must be driven before the loop
                                 # sleeps again (#262). h3Drive clears it.
    quicMorePending: bool        # the last ngReceive stopped on its per-pass
                                 # datagram budget rather than on an empty
                                 # socket, so QUIC ingress has more to read.
                                 # While set the selector does not wait at all
                                 # (as with `turns` below): the loop goes
                                 # round, services its TCP fds, and comes back
                                 # for the next budget, so a UDP flood costs
                                 # bounded time per pass instead of pinning the
                                 # thread inside the receive loop (#381)
    quicReload: pointer          # ptr CertReload: main-thread reload signal
    quicReloadSeen: int          # last reload generation this loop applied
    connCount: int               # live TCP connections (maxConnections cap)
    draining: bool               # graceful shutdown in progress
    gate: ptr StartGate          # start() waits for this loop; nil once told
    started: bool                # onLoopStart is done: onLoopStop is due
    noWait: bool                 # do not wait on the selector this once: a hook
                                 # ran outside the pass that would have pumped and
                                 # flushed what it started
    drainAt: int64               # monotonic ms at which the drain begins, set when
                                 # the stop request is seen; 0 = none seen
    drainDeadline: int64         # monotonic sec; force-close remaining after
    asyncDrainDeadline: int64    # monotonic sec; bound the wait for pending async
                                 # continuations once all connections are gone
    drainOnWorkers: bool         # drainComplete found only worker tasks left
    servesQuic: bool             # counted in ServerShared.quicLoops
    quicLeaveAt: int64           # monotonic ms: see leaveQuic; 0 = not waiting
    warnedDrainStuck: bool       # one-time warning emitted when graceful
                                 # shutdown is blocked by a still-running worker
    acceptDropped: array[AcceptDropCause, int]
                                 # this loop's accept-path drops per cause; also
                                 # folded into the process-wide tally that
                                 # acceptDrops() reports (#388)
    acceptDropLoggedAt: array[AcceptDropCause, int64]
                                 # monotonic sec of the last operator-log line
                                 # per cause on this loop, for the rate limiter
                                 # in noteAcceptDrop. 0 = never logged, so the
                                 # FIRST occurrence of each cause always prints
    acceptSuspendedUntil: int64  # monotonic sec; while > nowSec the listener is
                                 # deregistered after an fd/memory-exhaustion
                                 # accept() error (EMFILE/ENFILE/...), then
                                 # re-armed in tick(). 0 = listener armed.
    turns: Deque[(int32, uint32)]
                                 # connections that only the loop can go on with,
                                 # as no fd event is coming, first come first
                                 # served by driveTurns (queueTurn): their last
                                 # turn ended with input left (Connection.
                                 # inputLeft, #478), their next pipelined request
                                 # may go on (holdPipeline), or their TLS session
                                 # holds decrypted bytes the recv loop left there
                                 # while the socket is drained (#366).
                                 # fd+generation, like pendingFlush, so a recycled
                                 # slot is skipped instead of read under its new
                                 # occupant. While non-empty the selector does not
                                 # wait at all.
    bodyPausedConns: int         # HTTP/1 streaming connections whose socket read
                                 # is paused at the read-ahead high-water (the recv
                                 # loop stops pulling; the fd stays armed). While
                                 # > 0 the selector wait is capped short so the
                                 # async pump keeps draining the consumer (whose
                                 # ack un-pauses the read); without the cap an idle
                                 # dispatcher would only wake on the 1s tick and
                                 # stall the drain (see the select below).

template core(loop: Loop): var LoopCore = loop.corePtr[]

export opLog

# --- accept-path drop counters ----------------------------------------------

var gAcceptDrops: array[AcceptDropCause, Atomic[int]]
  ## Process-wide accept-drop tally. Shared (not a threadvar) and atomic because
  ## every loop thread adds to it and the reader is usually the main thread.
  ## Relaxed ordering: these are counters, nothing is ordered against them.

const acceptDropLogSec = 5
  ## Minimum seconds between operator-log lines for the SAME cause on the SAME
  ## loop. Under a flood the cap fires on every accept, and a line per drop would
  ## turn a diagnosis into a denial of service all by itself. The first
  ## occurrence of each cause is never suppressed (see acceptDropLoggedAt).

proc acceptDrops*(): AcceptDrops =
  ## The process-wide accept-path drop tally (see `AcceptDrops`). Cheap: four
  ## relaxed atomic loads. `total` sums only the three causes that dropped an
  ## accepted connection (`cap`, `tls`, `register`); `acceptSuspend` counts
  ## accept() backoffs and is reported beside it. Also reachable as
  ## `server.acceptDrops()` / `vortex.acceptDrops()`; the no-argument form
  ## exists because a `{.gcsafe.}` handler cannot touch the `Vortex` ref.
  result.cap = gAcceptDrops[adCap].load(moRelaxed)
  result.tls = gAcceptDrops[adTls].load(moRelaxed)
  result.register = gAcceptDrops[adRegister].load(moRelaxed)
  result.acceptSuspend = gAcceptDrops[adSuspend].load(moRelaxed)
  # `total` is connections accepted and then dropped. adSuspend is not one of
  # those -- accept() itself failed, nothing was accepted, and the backlog waits
  # for the listener to be re-armed -- so it stays out of the sum even though it
  # shares the counter array and the rate-limited log line (#388).
  result.total = result.cap + result.tls + result.register

proc callHandler(loop: Loop, req: Request, res: Response) {.inline.} =
  ## Invoke the request handler from its raw (proc, env) pair. This is exactly
  ## how the compiler calls a closure -- prc(args..., env) -- so it works for
  ## both a capturing closure (router.toHandler) and a bare top-level proc
  ## (nil env, ignored), without touching any refcount. See RawClosure.
  when defined(httpGzip) or defined(httpBrotli) or defined(httpZstd):
    # Transparently decode a gzip/br/zstd request body (opt-in) before dispatch; a
    # bomb/corrupt body is rejected (413/400) without running the handler. No-op
    # for streaming routes (their body isn't buffered here).
    if not decodeRequestBody(req, res): return
  forgetReported()
  loop.core.addr.handling(reqKey(req.fd, req.gen, req.stream, req.serial)):
    try:
      cast[proc (req: Request, res: Response, env: pointer) {.nimcall, gcsafe.}](
        loop.handlerRaw.prc)(req, res, loop.handlerRaw.env)
    except Exception as e:
      req.handlerRaised(e)           # while the request is still there; the
      raise                          # caller answers or cuts

proc reportCaught(loop: Loop, c: ptr Connection, e: ref Exception) =
  ## A raise that reached the loop. A handler, body sink or drain callback has
  ## reported its own by now, so what is left came from a WebSocket callback.
  if c != nil: reportWsError(addr loop.core, c.fd, uint32(c.h2 != nil), e)
  else: reportWsError(addr loop.core, -1, 0, e)

proc openBoundSocket(host: string, port: Port, sockType: SockType,
                     proto: Protocol, reusePort: bool,
                     reuseAddr = true): SocketHandle =
  ## Resolve `host`, create a socket of the resolved address family, and bind
  ## it. An IPv6 wildcard ("::") is made dual-stack (IPV6_V6ONLY off) so it
  ## also accepts IPv4-mapped connections. Raises OSError on failure.
  let ai = getAddrInfo(host, port, Domain.AF_UNSPEC, sockType, proto)
  let fd = createNativeSocket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
  if fd == osInvalidSocket:
    freeAddrInfo(ai)
    raiseOSError(osLastError())
  var one = cint(1)
  if reuseAddr:
    discard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
                       addr one, SockLen(sizeof(one)))
  if reusePort:
    discard setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,
                       addr one, SockLen(sizeof(one)))
  if ai.ai_family == posix.AF_INET6:
    var v6only = cint(0)               # accept IPv4-mapped too (dual-stack)
    discard setsockopt(fd, posix.IPPROTO_IPV6, posix.IPV6_V6ONLY,
                       addr v6only, SockLen(sizeof(v6only)))
  let bindRes = bindAddr(fd, ai.ai_addr, SockLen(ai.ai_addrlen))
  freeAddrInfo(ai)
  if bindRes < 0:
    fd.close()
    raiseOSError(osLastError())
  fd.setBlocking(false)
  fd

when defined(macosx):
  proc boundPort*(fd: SocketHandle): Port

  proc bindFreePort(sockType: SockType, proto: Protocol,
                    reusePort: bool): SocketHandle =
    ## Bind "::" to a port that is free for IPv4 too. Asked for any port on "::",
    ## macOS also hands out one that another socket holds on 127.0.0.1, and that
    ## socket then gets the IPv4 loopback connections. So an IPv4 socket picks
    ## the port, and holds it until "::" is bound. "::" also shares a port held on
    ## "::1", so bind that one too first.
    let pick = openBoundSocket("127.0.0.1", Port(0), sockType, proto,
                               reusePort = false)
    try:
      try:
        openBoundSocket("::1", boundPort(pick), sockType, proto,
                        reusePort = false).close()
      except OSError as e:
        if e.errorCode == EADDRINUSE: raise    # else: this host has no "::1"
      openBoundSocket("::", boundPort(pick), sockType, proto, reusePort)
    finally: pick.close()

proc bindListener(settings: VortexConfig, sockType: SockType,
                  proto: Protocol): SocketHandle =
  ## Bind with the configured address, or dual-stack ("::") by default.
  ## The default falls back to IPv4 ("0.0.0.0") on hosts without IPv6.
  let host = if settings.address.len > 0: settings.address else: "::"
  when defined(macosx):
    if settings.port == Port(0) and host == "::":
      for _ in 0 ..< 1000:             # picks come in sequence, maybe all taken
        try: return bindFreePort(sockType, proto, settings.reusePort)
        except OSError as e:
          if e.errorCode != EADDRINUSE: break
  try:
    result = openBoundSocket(host, settings.port, sockType, proto,
                             settings.reusePort)
  except OSError:
    if settings.address.len > 0: raise
    result = openBoundSocket("0.0.0.0", settings.port, sockType, proto,
                             settings.reusePort)

type ClaimPort* = proc (fd: SocketHandle)
  ## Raises OSError (EADDRINUSE) if the address `fd` is bound to is taken.

proc newListenSocket*(settings: VortexConfig,
                      claim: ClaimPort = nil): SocketHandle =
  ## Raw nonblocking listener fd. Plain data so it can cross threads;
  ## with reusePort every loop thread creates its own. `claim` is asked before the
  ## socket listens, as from then on it is given connections.
  result = bindListener(settings, SockType.SOCK_STREAM, Protocol.IPPROTO_TCP)
  if claim != nil:
    try: claim(result)
    except OSError:
      result.close()
      raise
  if posix.listen(result, cint(settings.listenBacklog)) < 0:
    result.close()
    raiseOSError(osLastError())

proc newUdpSocket*(settings: VortexConfig): SocketHandle =
  ## Nonblocking SO_REUSEPORT UDP socket for QUIC, bound like the TCP one.
  bindListener(settings, SockType.SOCK_DGRAM, Protocol.IPPROTO_UDP)

proc boundPort*(fd: SocketHandle): Port =
  ## The actual bound port (useful after binding port 0 in tests). The port
  ## sits at the same offset in sockaddr_in and sockaddr_in6, so one cast
  ## works for both families.
  var sa: Sockaddr_storage
  var saLen = SockLen(sizeof(sa))
  if getsockname(fd, cast[ptr SockAddr](addr sa), addr saLen) < 0:
    raiseOSError(osLastError())
  Port(nativesockets.ntohs(cast[ptr Sockaddr_in](addr sa).sin_port))

type BoundAddr* = object
  ## What a socket is bound to, comparable: IPv4 as IPv4-mapped IPv6, and either
  ## wildcard as "::".
  ip: array[16, uint8]
  port: Port

proc boundAddr*(fd: SocketHandle): BoundAddr =
  var sa: Sockaddr_storage
  var saLen = SockLen(sizeof(sa))
  if getsockname(fd, cast[ptr SockAddr](addr sa), addr saLen) < 0:
    raiseOSError(osLastError())
  result.port = boundPort(fd)
  if cint(sa.ss_family) == posix.AF_INET6:
    copyMem(addr result.ip, addr cast[ptr Sockaddr_in6](addr sa).sin6_addr, 16)
  else:
    let v4 = cast[ptr array[4, uint8]](addr cast[ptr Sockaddr_in](addr sa).sin_addr)[]
    if v4 != default(array[4, uint8]):
      result.ip[10] = 0xff
      result.ip[11] = 0xff
      for i in 0 ..< 4: result.ip[12 + i] = v4[i]

proc boundFamily(fd: SocketHandle): cint =
  var sa: Sockaddr_storage
  var saLen = SockLen(sizeof(sa))
  if getsockname(fd, cast[ptr SockAddr](addr sa), addr saLen) < 0:
    raiseOSError(osLastError())
  cint(sa.ss_family)

proc bindTwin(settings: VortexConfig, tcp: SocketHandle): SocketHandle =
  ## The UDP socket on the port that `tcp` was given for port 0. Raises OSError
  ## when another socket has that port on any address this one would cover, and
  ## does not fall back to IPv4 beside a dual-stack TCP listener.
  var cfg = settings
  cfg.port = boundPort(tcp)
  if cfg.address.len == 0:
    cfg.address = if boundFamily(tcp) == posix.AF_INET6: "::" else: "0.0.0.0"
  # With SO_REUSEADDR the bind can share the port with its holder, who then gets
  # the datagrams. So bind without it first. macOS needs both wildcards for that:
  # "::" alone misses a holder on an IPv4 address.
  for host in (if cfg.address == "::": @["0.0.0.0", "::"] else: @[cfg.address]):
    openBoundSocket(host, cfg.port, SockType.SOCK_DGRAM, Protocol.IPPROTO_UDP,
                    reusePort = false, reuseAddr = false).close()
  newUdpSocket(cfg)

proc closeAll(fds: var openArray[SocketHandle]) =
  for fd in fds.mitems:
    if fd != osInvalidSocket: fd.close()
    fd = osInvalidSocket

proc openListeners*(settings: VortexConfig, quic: bool,
                    tcp, udp: var openArray[SocketHandle],
                    claim: ClaimPort = nil): Port =
  ## Fill `tcp`, and with `quic` also `udp`, with one listener per loop, all on
  ## one port, and return it. For port 0 the system picks a port that is free for
  ## TCP, but HTTP/3 needs the same one for UDP: when that is taken, pick again.
  ## On failure every socket is closed and both arrays hold osInvalidSocket.
  const maxPicks = 1000      # macOS picks in sequence, so a taken range costs one each
  var picks = 0
  while true:
    inc picks
    tcp[0] = newListenSocket(settings, claim)   # EADDRINUSE here: no port is left
    try:
      var cfg = settings
      cfg.port = boundPort(tcp[0])
      for i in 1 ..< tcp.len: tcp[i] = newListenSocket(cfg)
      if quic:
        for i in 0 ..< udp.len:
          udp[i] = if i == 0 and settings.port == Port(0): bindTwin(settings, tcp[0])
                   else: newUdpSocket(cfg)
      return cfg.port
    except OSError as e:
      closeAll(tcp)
      closeAll(udp)
      if settings.port != Port(0) or e.errorCode != EADDRINUSE or picks == maxPicks:
        raise

proc refreshDate(loop: Loop) =
  let now = wallSec()
  if now != loop.lastWallSec:
    loop.lastWallSec = now
    loop.core.dateStr = httpDate(now)

proc newLoop(core: ptr LoopCore, settings: VortexConfig, handler: RawClosure,
             shared: ptr ServerShared, listenFd: SocketHandle,
             pool: pointer, tls: pointer, udpFd: SocketHandle,
             streamRoute: RawClosure, quicReload, handover: pointer): Loop =
  let outbox = core.outbox
  result = Loop(
    corePtr: core,
    selector: newSelector[FdKind](),
    listenFd: int(listenFd),
    settings: settings,
    limits: ParserLimits(
      maxHeaderSize: settings.maxHeaderSize,
      maxHeaderCount: settings.maxHeaderCount,
      maxBodySize: settings.maxBodySize),
    handlerRaw: handler,
    shared: shared,
    tls: tls,
    udpFd: -1,
    adapterFd: -1)
  result.core.streamRouteRaw = streamRoute
  result.limits.stopAtHead = hasStreamRoute(result.corePtr)
  result.core.serverHeader = wireValue(settings.serverHeader)
  if settings.securityHeaders:
    # OWASP Secure Headers baseline auto-injected on every response (skipping any
    # a handler set). CSP is deliberately excluded -- a forced content-security
    # policy breaks apps; set it per response via securityHeaders() instead.
    # HSTS only when this server terminates TLS (a whole listener is TLS or not).
    result.core.secHeaders = @[
      ("X-Content-Type-Options", "nosniff"),
      ("X-Frame-Options", "DENY"),
      ("Referrer-Policy", "no-referrer")]
    if settings.hasTls:
      result.core.secHeaders.add ("Strict-Transport-Security",
                                  "max-age=63072000; includeSubDomains")
  result.core.config.maxWsMessage = settings.maxWsMessageSize
  result.core.config.maxWsSendBacklog = settings.maxWsSendBacklog
  result.core.config.maxWsReceiveQueue = settings.maxWsReceiveQueue
  result.core.config.wsPingInterval = settings.wsPingInterval
  result.core.config.wsPongTimeout = settings.wsPongTimeout
  result.core.config.wsCompression = settings.wsCompression
  result.core.config.compress = settings.compress
  result.core.config.decompressRequest = settings.decompressRequest
  result.core.config.trustedProxies = settings.trustedProxies
  result.core.config.usesForwarded =
    settings.forwardedHeaders == ForwardedHeaders.Forwarded
  result.core.config.maxDecompressedBody = settings.maxBodySize
  result.core.config.maxHandlers = settings.maxConcurrentStreams
  result.core.config.creditHold = if settings.bodyTimeout > 0: settings.bodyTimeout else: 30
  result.core.nowSec = monoSec()
  result.sweptSec = result.core.nowSec
  result.core.pool = pool
  result.core.loopPtr = cast[pointer](result)
  # The connection table starts at one block, which covers the common fd range
  # without ever growing. Growth past it appends another block and leaves the
  # existing ones in place, so a `addr core.conns[fd]` a blocking: worker holds
  # keeps pointing at the same Connection (see the ConnTable docstring): the
  # table can grow under a pinned slot, and handleAccept serves a high fd instead
  # of refusing it (#343). A large fd rlimit is NOT used as the initial size:
  # preallocating millions of slots wastes memory and startup time.
  result.core.conns = initConnTable()
  let random = urandom(sizeof(uint32))
  copyMem(addr result.core.firstGen, unsafeAddr random[0], sizeof(uint32))
  result.refreshDate()
  result.selector.registerHandle(int(listenFd), {Event.Read}, fkListen)
  # The outbox's wakeup is a plain descriptor vortex owns (an eventfd on Linux,
  # a pipe's read end elsewhere; see connection.newOutbox), watched for Read
  # and emptied by run()'s wakeup branch: the stop fan-out writes to it too,
  # with the same bare write() a worker's push makes (#418).
  result.wakeFd = -1
  result.selector.registerHandle(int(outbox.wakeRead), {Event.Read}, fkWakeup)
  result.wakeFd = int(outbox.wakeRead)
  when not defined(plainHttp):
    if udpFd != osInvalidSocket:
      # A valid udpFd means the server enabled h3 and validated the TLS cert.
      # The ngtcp2/nghttp3 C++ shim owns the QUIC engine + TLS for this loop.
      result.quicReload = quicReload
      if ngSetup(addr result.core, cint(udpFd), settings.certFile,
                 settings.keyFile, settings.maxBodySize,
                 settings.maxConcurrentStreams, settings.maxHeaderSize,
                 certPem = settings.certPem, keyPem = settings.keyPem,
                 keyPassword = settings.keyPassword,
                 pkcs12File = settings.pkcs12File, pkcs12 = settings.pkcs12,
                 streamRecvWindow = settings.h3StreamWindow,
                 connRecvWindow = settings.h3ConnWindow,
                 maxConnections = settings.maxConnections,
                 maxResetStreams = settings.maxResetStreams,
                 tlsCipherSuites = settings.tlsCipherSuites,
                 maxTlsVersion = int(tlsMaxVer(settings.maxTlsVersion)),
                 verifyClient = int(tlsVerifyMode(settings.verifyClient)),
                 clientCaFile = settings.clientCaFile,
                 clientCaPem = settings.clientCaPem,
                 sni = toH3SniCerts(settings),
                 # QUIC's idle timeout is the h3 spelling of keepAliveTimeout:
                 # the budget a connection gets with nothing in flight. Advertise
                 # the same number the h1/h2 wheel enforces so one protocol does
                 # not reap a blameless peer the other would have kept -- and so
                 # it stays wider than the h3 drain grace.
                 maxIdleTimeout = settings.keepAliveTimeout,
                 handshakeTimeout = settings.headerTimeout,
                 handover = cast[ptr Handover](handover),
                 resetKey = settings.h3ResetKey,
                 localPort = int(settings.port)):
        result.udpFd = int(udpFd)
        result.selector.registerHandle(int(udpFd), {Event.Read}, fkQuic)
        # Counted last: a loop that fails to start never reaches leaveQuic, and the
        # others would wait for it at a shutdown.
        result.servesQuic = true
        discard shared.quicLoops.fetchAdd(1)
        result.core.altSvc = "h3=\":" & $int(settings.port) & "\"; ma=86400"
      else:
        # http3 was requested (a udpFd was bound) but the QUIC engine could not
        # start -- most often TLS material the ngtcp2 ossl backend can't load
        # (e.g. a cert/key that failed makeCtx's check). Surface it instead of
        # silently serving h1/h2 with a bound-but-unused UDP socket and no
        # Alt-Svc. h1/h2 keep working; only h3 is unavailable on this loop.
        opLog("HTTP/3 engine setup failed (" & ngLastError() &
              "); serving HTTP/1.1 and HTTP/2 only on this loop")

const drainTimeoutSec = 5    # bound on how long a lingering close waits

proc timeoutOf(loop: Loop, kind: DeadlineKind): int =
  ## Its seconds, 0 = off.
  case kind
  of dkHeader: loop.settings.headerTimeout
  of dkBody: loop.settings.bodyTimeout
  of dkIdle: loop.settings.keepAliveTimeout
  of dkResponse: loop.settings.responseTimeout
  of dkDrain: drainTimeoutSec
  of dkWsPing: loop.settings.wsPingInterval
  of dkWsPong: loop.settings.wsPongTimeout
  of dkNone: 0

proc setDeadline(c: ptr Connection, loop: Loop, kind: DeadlineKind) =
  c.dlKind = kind
  let secs = loop.timeoutOf(kind)
  c.deadline = if secs > 0: deadlineIn(secs) else: 0
  if kind == dkIdle and c.h2 != nil: h2IdleArmed(c)

const
  streamBodyHighWater = 1024 * 1024
    ## HTTP/1 manualAck read-ahead ceiling (one streamRecvBufferCap worth): pause
    ## the socket recv loop once this many delivered-but-unacked body bytes are
    ## outstanding. An async pull-reader (await req.read) drains the delivered
    ## chunks into its own queue and acks on consume; without this bound the loop
    ## reads (and copies into that queue) the whole upload far faster than the
    ## handler hashes it -- ~maxBodySize buffered per connection, gigabytes across
    ## many concurrent uploads (OOM). The sync auto-ack path hashes inline and
    ## never accrues debt, so it is unaffected.
  streamBodyLowWater = streamBodyHighWater div 4
    ## Resume reading once ackBody brings the debt back below this (hysteresis so
    ## a resume isn't immediately re-paused after one small ack).

const streamRecvBufferCap = 1024 * 1024
  ## Ceiling on an HTTP/1 connection's receive buffer while it streams a request
  ## body to a `req.onBody` handler. Past this, compact (feed onBody + drop the
  ## delivered bytes) instead of doubling toward maxHeaderSize+maxBodySize, so a
  ## fast upload can't pin ~maxBodySize of receive buffer per connection --
  ## across many concurrent uploads that is gigabytes (OOM). A buffered (non
  ## streaming) request still grows to the body cap, as it must hold the whole
  ## body to dispatch.

func streamBufferCap(loop: Loop): int {.inline.} =
  ## streamRecvBufferCap, or the flood guard of handleRead where a small
  ## maxBodySize puts that lower.
  min(streamRecvBufferCap,
      satAdd(loop.settings.maxHeaderSize, loop.settings.maxBodySize))

func bodyBehind(loop: Loop, c: ptr Connection): bool {.inline.} =
  ## A manualAck body's consumer is a full read-ahead behind: nothing more is
  ## read until it acks. The live debt, where bodyReadPaused is its state as of
  ## the last read: an ack that brings it under the mark has to count at once.
  ## Likewise a handler that has not called `onBody` yet, once the buffer holds
  ## as much as it may: the bytes wait in the kernel until it does (or answers).
  c.rs.reqStreaming and
    (if c.rs.bodyManualAck: c.bodyUnacked >= streamBodyHighWater
     else: c.rs.onBodyCb == nil and not c.rs.bodyTaken and
       not c.rs.bodyEnded and not c.endedEarly and
       c.rlen >= loop.streamBufferCap)

proc unparkReads(loop: Loop, c: ptr Connection) {.gcsafe.}
  ## Forward declaration; next to setInterest.

proc clearBodyPause(loop: Loop, c: ptr Connection) {.inline.} =
  ## Single owner of "this connection is no longer read-paused": clear the flag AND
  ## release its slot in bodyPausedConns, so the selector wait un-caps once none
  ## remain. Every clear must go through here: one that only cleared the flag (a
  ## request reset, a streaming re-dispatch) leaked the count and pinned this loop
  ## thread's selector wait at the 2 ms paused-body cadence for the rest of its
  ## life (#344). checkBodyPause audits the pairing in a debug build.
  if c.bodyReadPaused:
    c.bodyReadPaused = false
    if loop.bodyPausedConns > 0: dec loop.bodyPausedConns
  loop.unparkReads(c)

proc checkBodyPause(loop: Loop) =
  ## Debug-only audit of bodyPausedConns against a full scan of the connection
  ## table, in the spirit of h2CheckCounters: a clear that bypasses clearBodyPause
  ## trips an assertion in the test suite instead of silently capping the selector
  ## wait for the life of the loop thread in production. Compiled out of release.
  when not defined(release):
    var paused = 0
    for c in loop.core.conns.slots:
      if c.state != csFree and c.bodyReadPaused:
        inc paused
    assert paused == loop.bodyPausedConns,
      "bodyPausedConns drift: " & $loop.bodyPausedConns & " vs " & $paused

proc recvHeld(loop: Loop, c: ptr Connection): bool {.inline.} =
  ## Something keeps the recv loop from reading on: a worker's pin, an answer the
  ## client has to wait for or to read first (readsHeld), a body or a WebSocket's
  ## messages the application is behind with.
  c.readsHeld or loop.bodyBehind(c) or wsReadHeld(c)

proc checkParked(loop: Loop) =
  ## Debug-only audit, once a second: a connection whose reads are parked must
  ## have something left to unpark it, a worker pin, an unfinished response, an
  ## unpaid body debt or a paused WebSocket.
  ## Nothing else would: no readable event is reported and no deadline runs.
  when not defined(release):
    for c in loop.core.conns.slots:
      if c.state == csActive and c.readParked:
        assert loop.recvHeld(c) or wsResumeQueued(c),
          "reads parked with nothing to unpark them (unacked " &
          $c.bodyUnacked & ")"

proc beginPhase(loop: Loop) = loop.core.addr.beginPhase()
proc beginTurn(loop: Loop) = loop.core.addr.beginTurn()
proc phaseOver(loop: Loop): bool = loop.core.addr.phaseOver

proc queueTurn(loop: Loop, c: ptr Connection) =
  ## Have driveTurns go on with this connection, on this pass or the next.
  if c.turnQueued: return
  c.turnQueued = true
  loop.turns.addLast (c.fd, c.gen)

proc noteSslPending(loop: Loop, c: ptr Connection) =
  ## Settle what OpenSSL still holds after the recv loop stopped early. Drivable
  ## now: queue it. Still read-paused or held by a worker (the two conditions the
  ## recv loop breaks on): let the resume paths queue it once the block clears, so
  ## the loop never spins on a connection it is not allowed to read yet. Either way
  ## it stays noted on the connection until the next read, as the turn may go to a
  ## pipelined request (takeTurn).
  when not defined(plainHttp):
    if c.ssl == nil or c.state != csActive: return
    c.sslPending = tlsPending(c.ssl)
    if c.sslPending and not loop.recvHeld(c): loop.queueTurn(c)

proc sslResumeCheck(loop: Loop, c: ptr Connection) =
  ## Re-check the debt from a resume path (a body ack, a worker unpin, a deferred
  ## response landing): whatever blocked the recv loop is gone, so the plaintext
  ## inside OpenSSL can be pulled now. The recv loop is deliberately NOT
  ## re-entered here -- resumeBodyImpl can run inside feedBody inside handleRead,
  ## where a second recv loop would corrupt rbuf mid-move -- the queue defers it
  ## to the loop. The same paths let the selector report what waits in the kernel
  ## again (unparkReads).
  if loop.recvHeld(c): return
  loop.unparkReads(c)
  when not defined(plainHttp):
    if c.sslPending and c.state == csActive: loop.queueTurn(c)

template leftOpen(c: ptr Connection): bool =
  ## An HTTP/1 request is with its handler, which has not completed the response.
  c.h2 == nil and (c.awaitingResponse or c.rs.reqStreaming) and
    not c.rs.fileAnswer and (not c.rs.responded or c.rs.respStreaming)

proc later(loop: Loop, c: ptr Connection,
           step: proc (loop: Loop, c: ptr Connection) {.nimcall.}) =
  ## LoopCore.later, for a connection that is still there by then.
  let (fd, gen) = (c.fd, c.gen)
  loop.core.addr.later(proc () {.gcsafe, raises: [].} =
    let c = conn(addr loop.core, fd, gen)
    if c == nil: return
    try: {.gcsafe.}: step(loop, c)
    except Exception as e: loop.reportCaught(nil, e))

proc endWs(loop: Loop, c: ptr Connection) =
  ## The HTTP/1.1 WebSocket on `c` is over: its onClose is due (1006 if the peer sent
  ## no close frame), and what it held is freed.
  if not WsConn(c.ws).appClosed:
    # Gone before the application was done with it (h2 notes it per stream) (#433).
    noteClientLeft(addr loop.core, reqKey(c.fd, c.gen, 0, c.reqSerial))
  wsClosed(addr loop.core, c)

proc closeConn(loop: Loop, c: ptr Connection,
               outcome = RequestOutcome.ClientGone) =
  ## `outcome` is what the requests still open on `c` end as (#430): a caller
  ## that closes for a reason of the server's own passes Aborted.
  # First, also ahead of a close a worker's pin defers: nothing more is sent.
  endAllH1(addr loop.core, c, outcome)
  if c.h2 != nil: h2EndAll(c, outcome)
  c.readParked = false           # nothing to unpark for
  loop.clearBodyPause(c)         # going away: give up its paused-conns slot
  if c.registered:
    loop.selector.unregister(int(c.fd))
    c.registered = false
  c.deadline = 0
  c.dlKind = dkNone
  c.writeDeadline = 0
  c.stall = default(StallClock)
  if c.totalPins > 0:
    # A worker still holds a Request handle into this slot: keep the fd
    # open (reserving the fd number and the slot) until it unpins.
    c.closeRequested = true
    c.state = csClosing
    if c.ws != nil: wsNoteBacklog(addr loop.core, c, WsConn(c.ws))
    elif c.h2 != nil: h2WsNoteBacklogs(c)
    return
  if loop.core.deep:
    # As with a pin: the last callbacks below wait their turn, and the request
    # they are for has to be there until then.
    c.closeRequested = true
    c.state = csClosing
    loop.later(c, proc (loop: Loop, c: ptr Connection) =
      loop.closeConn(c))
    return
  # Committed to freeing this slot: mark it closing BEFORE firing any teardown
  # callback below. Those callbacks resume suspended producers/consumers so their
  # finally-cleanup runs, but a resumed handler may reach for the dispatch API
  # (e.g. a streamed sendFile's parked onRespDrain calls dispatchNextRead, or an
  # onClose body calls ws.blocking) -- which would acquire a fresh worker pin on
  # a connection we are about to free, tripping the totalPins invariant below.
  # acquireDispatchPin treats a closing connection as gone and refuses to pin, so
  # any such dispatch becomes a graceful no-op (the caller reclaims its buffer /
  # sends nowhere) instead of re-pinning a dead slot.
  c.closeRequested = true
  if c.ws == nil and c.leftOpen:
    # Gone before the response was complete (h2 notes it per stream) (#433).
    noteClientLeft(addr loop.core, reqKey(c.fd, c.gen, 0, c.reqSerial))
  if c.h2 == nil: loop.core.addr.keep reqKey(c.fd, c.gen, 0, c.reqSerial)
  if c.rs.onBodyCb != nil:
    # A streaming request's body sink is still open (the client disconnected
    # mid-upload). Deliver a final last=true so an async adapter suspended in
    # await req.read() resumes at end-of-body and its Future / reader-table
    # entry are released instead of leaking forever (the entry is keyed by the
    # about-to-be-bumped generation and would never be reused or deleted).
    # Not a real end: feedBody detaches the sink when it delivers one, so a
    # sink still here was never given the whole body. Clear bodyEnded too, for
    # one registered after the body had already ended: req.bodyComplete must
    # read false in this call (#434).
    c.rs.bodyEnded = false
    loop.core.addr.endSink(c.rs.onBodyCb)
  if c.h2 == nil and c.rs.onRespDrain != nil:
    # A streamed HTTP/1.1 response's producer is still parked on a drain (the
    # client disconnected mid-body). Fire it once so an async adapter suspended
    # in await res.drained() resumes and its Future / closure / request handles
    # are released instead of leaking until process exit, and a sync onDrain
    # producer sees the end of its stream. h2 is handled per stream by
    # h2NotifyClosed below. Detach first: the producer may write, finish or
    # re-register from inside the callback, and closeRequested (set above)
    # makes the flush and kick hooks no-ops, so none of that reaches the
    # socket, the selector or the pipeline of this dying slot. A queued kick
    # for this request finds its generation gone and does nothing.
    c.respBackedUp = false
    loop.core.addr.endDrain(c.rs.onRespDrain, c.fd, c.gen, 0)
    # Drop a registration the producer made from inside the callback: nothing
    # will ever fire it, and the slot would hold its closure until reuse.
    loop.core.addr.letGo c.rs.onRespDrain
    c.rs.drainKickQueued = false
    c.respBackedUp = false
  if c.ws != nil: loop.endWs(c)
  if c.h2 != nil:
    h2NotifyClosed(c)             # the same, for every stream
  when not defined(plainHttp):
    if c.ssl != nil:
      # One close_notify per session: beginLingerClose may already have sent it
      # (tlsCloseNotified) and this socket is half-closed by now, so a second
      # SSL_shutdown could only fail into the error queue. The session is freed
      # exactly once either way: c.ssl is nil'd here, and the pinned-connection
      # guard above returns before this block, so the deferred close frees it.
      if not c.handshaking and not c.tlsCloseNotified:
        tlsShutdown(c.ssl)
      freeTlsSession(c.ssl)
      c.ssl = nil
  var ended = move c.h2          # freed last: a destructor of what the
                                 # application left in it may send
  clearRespHeaders(addr loop.core, c.fd, c.gen)  # drop pending res.headers, if any
  # Actually freeing: no worker task may still pin this slot (R2). The guard at
  # the top defers while pinned, and c.closeRequested (set above) makes
  # acquireDispatchPin refuse a re-pin from any teardown callback, so this can
  # only fire on a genuine accounting defect -- catch it, don't mask it.
  doAssert c.totalPins == 0, "connection freed with live worker pins"
  discard posix.close(cint(c.fd))
  # Return the read/write buffers to the allocator now, rather than pinning their
  # peak capacity until the slot is reused (which may never happen). setLen(0) on
  # flush/reset keeps capacity, and clear()'s wbuf shrink check reads .len (0 after
  # a flush) so it never fires -- without this a slot that once streamed a large
  # body or response holds its high-water buffers for the server's lifetime. clear()
  # reallocates both from initialBufferSize on the next accept into this slot.
  c.rbuf = ""
  c.wbuf = ""
  c.rlen = 0
  c.wpos = 0
  inc c.gen
  c.state = csFree
  c.closeRequested = false
  dec loop.connCount
  if ended != nil: loop.core.addr.nested: loop.core.addr.letGo ended

when defined(linux):
  type
    EpollData {.importc: "epoll_data_t", header: "<sys/epoll.h>", union.} = object
      u64 {.importc: "u64".}: uint64
    EpollEvent {.importc: "struct epoll_event", header: "<sys/epoll.h>".} = object
      events {.importc: "events".}: uint32
      data {.importc: "data".}: EpollData
  var EPOLL_CTL_MOD {.importc, header: "<sys/epoll.h>".}: cint
  var EPOLLIN {.importc, header: "<sys/epoll.h>".}: uint32
  var EPOLLOUT {.importc, header: "<sys/epoll.h>".}: uint32
  var EPOLLRDHUP {.importc, header: "<sys/epoll.h>".}: uint32
  proc epoll_ctl(epfd, op, fd: cint, event: ptr EpollEvent): cint
    {.importc, header: "<sys/epoll.h>".}

  proc epollMask(loop: Loop, fd: int32, events: uint32) =
    ## Narrow or restore what epoll reports for an fd std/selectors registered:
    ## it adds EPOLLRDHUP to every registration, whatever was asked for.
    var ev = EpollEvent(events: events)
    ev.data.u64 = uint64(fd)
    discard epoll_ctl(cint(loop.selector.getFd), EPOLL_CTL_MOD, fd, addr ev)
elif defined(macosx) or defined(freebsd) or defined(openbsd) or
    defined(netbsd) or defined(dragonfly):
  from std/kqueue import KEvent, kevent, EVFILT_READ, EV_ADD, EV_DELETE, EV_CLEAR

  proc rearmRead(loop: Loop, fd: int32, flags: cushort) =
    ## Replace the read filter std/selectors registered for `fd`.
    for f in [cushort(EV_DELETE), cushort(EV_ADD) or flags]:
      var ev = KEvent(ident: uint(fd), filter: cshort(EVFILT_READ), flags: f)
      discard kevent(cint(loop.selector.getFd), addr ev, 1, nil, 0, nil)

proc setInterest(loop: Loop, c: ptr Connection, events: set[Event]) =
  ## Point the selector at exactly `events` for c's fd: register the fd if it was
  ## unregistered, else update it, keeping c.registered / c.writeArmed in sync.
  ## The caller owns deadlines.
  ##
  ## Once the peer has half-closed (peerHalfClosed) there is nothing left to read,
  ## but the EOF stays readable, and a level-triggered selector would report it
  ## on every pass for as long as the response takes: a core per connection.
  ## Reads are quiet from then on. The loop is still woken for write interest and
  ## for a reset, so a client that goes away is noticed (handleRead's
  ## peerReset). csDraining is the exception: handleDrain is waiting for that
  ## EOF and closes on it.
  ##
  ## The same goes for bytes the recv loop will not take yet (readParked), with
  ## or without a FIN behind them.
  ##
  ## Leaving Event.Read out has to silence the EOF too, for a caller that stops
  ## reading (discardInput): on epoll that takes the same narrowing.
  ##
  ## Never for a freed slot: its fd is closed, and std/selectors keeps a change that
  ## kqueue refuses, with every later one behind it, so the loop would hear of no
  ## new connection.
  if c.state == csFree: return
  let mute = (c.peerHalfClosed or c.readParked) and c.state != csDraining
  let events = if mute: events + {Event.Read} else: events
  if not c.registered:
    loop.selector.registerHandle(int(c.fd), events, fkClient)
    c.registered = true
    c.readQuiet = false
  else:
    loop.selector.updateHandle(int(c.fd), events)
  c.writeArmed = Event.Write in events
  when declared(epollMask):
    # EPOLLERR and EPOLLHUP, which a reset raises, are reported regardless.
    let quiet = mute or Event.Read notin events
    if quiet or c.readQuiet:
      loop.epollMask(c.fd, (if c.writeArmed: EPOLLOUT else: 0'u32) or
                           (if quiet: 0'u32 else: EPOLLIN or EPOLLRDHUP))
      c.readQuiet = quiet
  elif declared(rearmRead):
    # Edge-triggered: the EOF is reported once and a reset is a new event.
    if mute != c.readQuiet:
      loop.rearmRead(c.fd, if mute: cushort(EV_CLEAR) else: 0)
      c.readQuiet = mute
  else:
    # poll/select: no such mode. A reset then shows at the next write.
    if mute:
      if c.writeArmed:
        loop.selector.updateHandle(int(c.fd), {Event.Write})
      else:
        loop.selector.unregister(int(c.fd))
        c.registered = false

proc refreshInterest(loop: Loop, c: ptr Connection) =
  ## peerHalfClosed or readParked changed: apply it to what the fd is watched for.
  loop.setInterest(c, if c.writeArmed: {Event.Read, Event.Write}
                      else: {Event.Read})

proc parkReads(loop: Loop, c: ptr Connection) =
  ## Bytes are left in the kernel on purpose (TCP backpressure): stop the selector
  ## from reporting them on every pass until unparkReads. No read deadline runs
  ## meanwhile, since it is the server that is not reading.
  if c.readParked: return
  c.readParked = true
  if c.dlKind in {dkBody, dkWsPing, dkWsPong}: c.deadline = 0
  loop.refreshInterest(c)

proc armWrite(loop: Loop, c: ptr Connection, progress = false) {.gcsafe.}

proc unparkReads(loop: Loop, c: ptr Connection) =
  if not c.readParked: return
  c.readParked = false
  if c.state == csActive:
    if c.ws != nil: armWsPing(addr loop.core, c)
    elif c.dlKind == dkBody: c.setDeadline(loop, dkBody)
  loop.refreshInterest(c)
  if c.sslReadWantsWrite: loop.armWrite(c)   # see flushOut

proc peerReset(c: ptr Connection): bool =
  ## Is a connection whose reads are quiet gone altogether? recv alone cannot
  ## say: on Linux it goes on returning EOF after a reset.
  var err: cint
  var size = SockLen(sizeof(err))
  if getsockopt(SocketHandle(c.fd), SOL_SOCKET, posix.SO_ERROR, addr err,
                addr size) != 0 or err != 0: return true
  when defined(linux):
    # The selector may have taken the pending error already; the hang-up stays.
    var p = TPollfd(fd: cint(c.fd))
    if posix.poll(addr p, 1, 0) > 0: return true
  false

proc armWriteDeadline(loop: Loop, c: ptr Connection, progress: bool) {.inline.} =
  # The socket could not take all pending output: arm a write-stall deadline so a
  # slow-reading client that never drains the response is closed (writeTimeout).
  # It is an idle timeout, so only bytes the socket took (`progress`) push it
  # back: a response that keeps moving is never cut off, while a flush that was
  # merely tried again (every read tries one) leaves the clock running, or a
  # client could hold the connection by sending a byte now and then. The sweep
  # adds what the socket does not report: noteWriteDrain. Independent
  # of c.deadline so it doesn't clobber a request/idle/response deadline.
  # sweepTimeouts enforces it. (No-op if off.)
  # Separate from armWrite because a flush can stall on something other than
  # writability (an SSL_write that must consume TLS input first): that must not
  # watch the socket for writability, but it must still be reaped.
  if loop.settings.writeTimeout > 0 and (progress or c.writeDeadline == 0):
    c.writeDeadline = deadlineIn(loop.settings.writeTimeout)
    c.writeQueued = 0

proc armWrite(loop: Loop, c: ptr Connection, progress = false) =
  loop.armWriteDeadline(c, progress)
  if not c.registered:
    # Read interest is added once the write drains (disarmWrite).
    loop.setInterest(c, {Event.Write})
  elif not c.writeArmed:
    loop.setInterest(c, {Event.Read, Event.Write})

proc dropWriteInterest(loop: Loop, c: ptr Connection) =
  if c.writeArmed:
    if c.registered:
      loop.setInterest(c, {Event.Read})
    else:
      c.writeArmed = false

proc disarmWrite(loop: Loop, c: ptr Connection) =
  c.writeDeadline = 0            # output fully flushed: the write is not stalled
  loop.dropWriteInterest(c)

proc beginLingerClose(loop: Loop, c: ptr Connection) =
  ## Half-close after flushing an error response, or the close frame of a
  ## WebSocket (#468), then drain the peer's remaining bytes so close() sends a
  ## clean FIN instead of a RST that would truncate what the client hasn't read
  ## yet. Bounded by the drain deadline and the connection cap.
  ##
  ## TLS takes the same path, with close_notify queued ahead of the FIN.
  ## close_notify is a TLS-layer record: it does nothing to stop the kernel
  ## sending RST instead of FIN when close() runs with unread data still in the
  ## receive queue, and that RST discards the whole send queue -- close_notify
  ## and the response with it. The window is wider under TLS than plaintext,
  ## not narrower (#373).
  when not defined(plainHttp):
    if c.ssl != nil and not c.handshaking:
      tlsShutdown(c.ssl)         # close_notify into the send queue
      c.tlsCloseNotified = true  # ... so closeConn does not repeat it
  discard shutdown(SocketHandle(c.fd), cint(SHUT_WR))
  c.state = csDraining
  # Ensure the fd watches Read so handleDrain observes the peer FIN and reaps
  # promptly. It may be write-armed, or quiet because the peer half-closed;
  # without read interest the connection would strand in csDraining until the
  # drain deadline (5s), holding an fd + connCount slot for every such close.
  if not c.registered or c.writeArmed or c.readQuiet:
    loop.setInterest(c, {Event.Read})
  c.setDeadline(loop, dkDrain)
  # Its close frame is on the way: nothing is left for a WebSocket but to drain. Its
  # onClose does not wait for the peer's FIN, nor its memory.
  if c.ws != nil: loop.endWs(c)

const
  drainPassReads = 32          # reads per loop pass: a fast sender must not keep
                               # the loop thread here past its other connections
                               # (or past the tick that enforces the deadline)
  drainMinCap = 64 * 1024 * 1024

proc drainCap(loop: Loop): int =
  ## Most input discarded for one closing HTTP/1 connection: what a client that
  ## honours the limits can still have on its way, and never less than
  ## drainMinCap, so a client told 413 can finish its write and read the answer.
  max(drainMinCap,
      satAdd(loop.settings.maxBodySize, loop.settings.maxHeaderSize))

proc handleDrain(loop: Loop, c: ptr Connection) =
  ## Read and discard peer bytes until EOF (clean close), the drain deadline or
  ## drainCap; never processed as HTTP. At most drainPassReads reads per call:
  ## the level-triggered selector reports the rest on the next pass.
  var scratch: array[8192, char]
  for _ in 0 ..< drainPassReads:
    if c.drained >= loop.drainCap:
      loop.closeConn(c)
      return
    let n = recv(SocketHandle(c.fd), addr scratch[0], scratch.len, cint(0))
    if n > 0: c.drained += n
    elif n == 0:
      loop.closeConn(c)          # peer FIN: recv buffer empty, no RST
      return
    else:
      let err = cint(osLastError())
      if err == EINTR: continue
      if err == EAGAIN or err == EWOULDBLOCK: return
      loop.closeConn(c)
      return

const h2MaxRefillRounds = 16
  ## How many times one flushOut call may refill c.wbuf from the HTTP/2 write
  ## scheduler and write it straight back out (#332). h2DrainResume tops the
  ## buffer up to respHighWater (64 KiB), so this bounds one connection at ~1 MiB
  ## of h2 output per flushOut before it must yield to the selector. Without a
  ## bound a producer that refills forever (a large file, a generated stream)
  ## would starve every other fd in the loop; with one, a fast peer still gets
  ## ~1 MiB per loop iteration instead of the 64 KiB an arm/wait/disarm round
  ## trip per chunk used to allow.

const
  pipelineBatch = 256
    ## Most pipelined requests of one HTTP/1 connection answered in one go, however
    ## short its turn and their responses (outputFull). Each go costs a send() and a
    ## pass of the loop, more than such a request itself (#478).
  pipelineEnding = 64
    ## Most answered requests whose `onComplete` report waits for the socket: each
    ## holds a copy of its header fields, many times the size of a short response.

func outputFull(c: ptr Connection): bool {.inline.} =
  ## HTTP/1: too much output waits for the client to take another request. Measured
  ## by the whole buffer, the part already written included, as that is what it
  ## costs: it is given back only once all of it has left.
  c.wbuf.len >= respHighWater or c.ending.len >= pipelineEnding

proc holdPipeline(loop: Loop, c: ptr Connection) =
  ## Leave the next pipelined request of an HTTP/1 connection in the receive buffer
  ## for now: others have to get their turn, or too much output waits already. A
  ## client that pipelines sends some 40 bytes for a response of any size, so
  ## without this its requests alone filled the server's memory, however fast it
  ## read (#453). driveTurns goes on with it: on the next pass or, if the
  ## socket does not take all of the output, once it has. Meanwhile the client's
  ## further requests wait in the kernel (readsHeld), and writeTimeout ends one
  ## that does not read.
  c.pipeHeld = true
  c.deadline = 0
  c.dlKind = dkNone
  loop.queueTurn(c)

proc noteSocketTook(loop: Loop, c: ptr Connection, n: int) {.inline.} =
  ## `n` bytes of wbuf left for the socket.
  if c.stall.noteTaken(n): inc c.outMoves
  if c.ws != nil: wsOutputMoved(c, WsConn(c.ws), n)
  if c.ending.len > 0: releaseEnding(addr loop.core, c)
  if c.pipeHeld and c.pendingOut == 0: loop.queueTurn(c)

proc dropCut(c: ptr Connection) =
  ## Forget what is left of a response that was cut, but nothing before it.
  let stop = max(c.respStart, c.wpos)
  if stop < c.wbuf.len:
    c.wbuf = c.wbuf[c.wpos ..< stop]      # not setLen, which keeps the memory
    c.respStart = c.wbuf.len
    c.wpos = 0

proc cutOutput(loop: Loop, c: ptr Connection): bool =
  ## The socket takes no more, and the response in wbuf was cut (cutShort): drop what
  ## is left of it. Not the end of the responses before it, which are complete. True
  ## if there is none, so that the connection is closed.
  if c.wpos >= c.respStart:
    if c.requestCount <= ord(c.rs.bodyEnded):      # the connection's first request
      loop.closeConn(c, RequestOutcome.Aborted)
    else:
      # An earlier response may still be in the kernel, which drops it at a close
      # that leaves requests of the client's unread.
      c.wbuf = ""
      c.wpos = 0
      loop.disarmWrite(c)
      loop.beginLingerClose(c)
    return true
  # OpenSSL wants all of what it could not write again: later, then (flushOut).
  if c.ssl == nil: dropCut(c)

proc flushOut(loop: Loop, c: ptr Connection) =
  ## Write as much pending output as the socket accepts; arm write
  ## interest only when the kernel buffer is full.
  ##
  ## For HTTP/2 the write scheduler is the source of the bytes, so a drained
  ## buffer is not the end of the work: refill it and keep writing while the
  ## socket still takes bytes, up to h2MaxRefillRounds. Returning to the selector
  ## after every 64 KiB refill (the pre-#332 behaviour) capped an h2 download at
  ## loop-iterations x respHighWater.
  ##
  ## A no-op on a slot that is free or being torn down. Callers reach this after
  ## running user code (a handler, a body sink), whose own writes can find the
  ## client gone and close the connection; flushing then would shut down and
  ## register a closed fd number.
  ##
  ## Nor on one in its linger close, which has written everything and half-closed:
  ## that may have begun inside the callback whose batch is flushed now.
  if c.state in {csFree, csDraining} or c.closeRequested: return
  template drainResume() =
    ## Refill from the write scheduler and resume producers parked on the buffer
    ## cap, with the flush held (#334): a resumed producer's res.write would
    ## otherwise re-enter flushOut through the flush hook and pay a send() per
    ## resumed stream, when this call is already either about to write the bytes
    ## itself (the refill branch) or has just armed write interest for them (the
    ## EAGAIN branches). Holding is never an ordering rule -- wbuf stays FIFO --
    ## so the bytes go out in the same order either way.
    holdFlush(c)
    h2codec.h2DrainResume(c, addr loop.core)
    discard releaseFlushHold(c)
  template resumeStalled() =
    ## The same once the socket takes no more, and that is seen to. A write past the
    ## mark ignores the hold: a flush in here may find that the client has read on,
    ## send all there is and stop watching the socket. What the producer adds after
    ## that nobody would send, so it gets a flush of its own (#556).
    if c.h2 != nil and c.pendingOut < respHighWater:
      let taken = c.stall.taken
      drainResume()
      if c.stall.taken != taken and c.pendingOut > 0 and
          c.state notin {csFree, csDraining} and not c.closeRequested:
        loop.armWrite(c)
  var refills = 0
  var progress = false           # the socket took bytes: see armWriteDeadline
  while true:
    while c.pendingOut > 0:
      when not defined(plainHttp):
        if c.ssl != nil:
          let (n, st) = tlsWrite(c.ssl, addr c.wbuf[c.wpos], c.pendingOut)
          case st
          of tlsOk:
            c.wpos += n
            loop.noteSocketTook(c, n)
            progress = true
            if c.cutShort and c.writeArmed: dropCut(c)
            continue
          of tlsWantWrite:
            if c.cutShort and loop.cutOutput(c): return
            if c.ws != nil: wsBackpressure(addr loop.core, c)
            loop.armWrite(c, progress)
            resumeStalled()
            return
          of tlsWantRead:
            # SSL_write has TLS input it must consume before it can emit more
            # application data (a renegotiation handshake in flight). Drop write
            # interest: the socket is writable (that is why we are here) and the
            # selector is level-triggered, so leaving it armed re-enters flushOut
            # on every pass and burns a core until the write deadline (#371).
            # Read interest remains and handleRead's tail re-enters flushOut once
            # the peer's bytes arrive; the write-stall deadline stays armed, for
            # this flush *is* stalled. The parked producers are notified exactly as
            # the WANT_WRITE arm does: to them this is the same stall.
            if c.cutShort and loop.cutOutput(c): return
            if c.ws != nil: wsBackpressure(addr loop.core, c)
            loop.dropWriteInterest(c)
            loop.armWriteDeadline(c, progress)
            resumeStalled()
            return
          of tlsClosed, tlsError:
            loop.closeConn(c)
            return
      let n = send(SocketHandle(c.fd), addr c.wbuf[c.wpos],
                   c.pendingOut, sendFlags)
      if n > 0:
        c.wpos += n
        loop.noteSocketTook(c, n)
        progress = true
      else:
        let err = cint(osLastError())
        if err == EINTR: continue
        if err == EAGAIN or err == EWOULDBLOCK:
          if c.cutShort and loop.cutOutput(c): return
          if c.ws != nil: wsBackpressure(addr loop.core, c)
          loop.armWrite(c, progress)
          resumeStalled()
          return
        loop.closeConn(c)
        return
    c.wbuf.setLen(0)
    c.wpos = 0
    c.respStart = 0
    if c.ws != nil and WsConn(c.ws).takeWaiting(c.wbuf): continue
    if not c.sslReadWantsWrite or c.readParked:
      # No-op once already disarmed, so looping is free. Held while the SSL
      # layer owes a write-driven SSL_read retry: that retry is what flushes
      # OpenSSL's own write buffer, and it only runs while the loop still
      # watches writability (#372). Always false on a plaintext connection. A
      # parked connection reads nothing, so there the retry waits for unparkReads.
      loop.disarmWrite(c)
    if progress and c.dlKind == dkIdle and c.deadline != 0 and
        (c.h2 == nil or not h2StillIdle(c)):
      # The last response has only now left: the time between requests starts here.
      c.setDeadline(loop, dkIdle)
    if c.closeAfterFlush:
      # Close gracefully after writing a response on an HTTP/1 connection: a bare
      # close() while the kernel still holds untransmitted response bytes and the
      # peer has unread/half-closed can emit a RST that truncates the tail (a
      # slow-reading reverse proxy then reports an incomplete body). beginLingerClose
      # does shutdown(SHUT_WR) + drain so the send buffer flushes with a clean FIN.
      # This covers every close-after-response path (Connection: close, streaming
      # finish, drain shutdown, peer-half-close), not just error responses, and TLS
      # as well as plaintext: close_notify is a TLS record and does not stop the
      # RST (#373). So does a WebSocket's close frame, whose peer may be sending at
      # that moment: closed directly, it lost our last messages and the frame to the
      # RST (#468). h2 keeps the direct close unless lingerClose is set.
      if c.lingerClose or c.h2 == nil:
        loop.beginLingerClose(c)
      else:
        loop.closeConn(c)
      return
    elif c.ws != nil:
      wsDrained(addr loop.core, c)
      return
    elif c.respBackedUp:                    # HTTP/1, with or without a head
      if c.rs.onRespDrain != nil and loop.core.deep:
        if not c.drainQueued:
          c.drainQueued = true
          loop.later(c, proc (loop: Loop, c: ptr Connection) =
            c.drainQueued = false
            loop.flushOut(c))
        return
      c.respBackedUp = false
      if c.rs.onRespDrain != nil:
        # Fire once, then clear -- the producer re-registers if it wants the next
        # drain (matches the h2/h3 codecs). One-shot is required by the file
        # streamer's read-ahead: it may prefetch the next chunk while still backed
        # up (no fresh onDrain registered), and a persistent callback would then
        # re-fire spuriously on the next full drain (issue #273).
        let res = Response(core: addr loop.core, fd: c.fd, gen: c.gen,
                           serial: c.reqSerial)
        if not res.core.callDrain(c.rs.onRespDrain, c.fd, c.gen, 0):
          res.abort()                       # as in runDrainKicks
      return
    else:
      # HTTP/2: the socket drained c.wbuf; run the write scheduler to refill it
      # and resume producers parked on the cap (no-op for non-h2 connections).
      drainResume()
      if c.state == csFree or c.closeRequested: return   # a resumed producer's own
                                                         # write found the client gone
      if c.pendingOut == 0:                 # nothing more to send: done
        if c.h2 != nil and h2AllDone(c):
          loop.beginLingerClose(c)
        return
      inc refills
      if refills >= h2MaxRefillRounds or
          (c.h2 != nil and loop.core.addr.turnOver):
        # Yield: arm write so the fresh frames go out on the next writable and
        # the rest of the loop gets a turn.
        loop.armWrite(c, progress)
        return
      # else: the socket was still accepting bytes a moment ago, so write the
      # refill now instead of paying an arm / wait / disarm round trip for it.

proc respondError(loop: Loop, c: ptr Connection, code: HttpCode) =
  if c.state == csFree or c.closeRequested: return   # the handler's own write
                                                     # found the client gone
  let msg = $code
  # The parser has the method once it has the target; before, it is the last one's.
  let isHead = c.parser.pathLen > 0 and c.parser.httpMethod == HttpHead
  appendResponse(c.wbuf, code, loop.core.dateStr, loop.core.serverHeader,
                 "text/plain", msg, [], keepAlive = false, skipBody = isHead,
                 altSvc = loop.core.altSvc, secHeaders = loop.core.secHeaders)
  if c.leftOpen:                     # by the handler, as far as it knows (#433)
    noteClientLeft(addr loop.core, reqKey(c.fd, c.gen, 0, c.reqSerial))
  c.rs.responded = true
  c.rs.noteStatus(int(code))
  if not isHead: c.rs.noteSent(msg.len)
  fireGone(addr loop.core, c.rs)     # whatever a pending handler sends is lost
  endH1(addr loop.core, c)
  loop.clearBodyPause(c)     # its input may have waited for this response
  c.closeAfterFlush = true
  c.lingerClose = true       # drain the peer so the error is delivered, no RST
  c.state = csClosing

proc closeWithGoaway(loop: Loop, c: ptr Connection, err: uint32) =
  ## closeConn, preceded by a GOAWAY when this is an HTTP/2 connection the server
  ## is dropping on its own account: an expired timeout, the receive-buffer cap,
  ## the end of the shutdown grace. Without it the peer sees a bare TCP close,
  ## which is indistinguishable from a network fault, so even an idempotent
  ## in-flight request cannot be safely retried (httpx reports "Server
  ## disconnected"). The GOAWAY names the last stream this server processed, so
  ## everything above it is known-unhandled and retryable.
  ##
  ## Best effort and non-blocking: the frame rides the pending output if the
  ## socket takes it, and the connection closes either way -- a peer that has
  ## stopped reading must not hold the close. One already closing, but for a
  ## worker's pin, has had its GOAWAY.
  if c.h2 != nil and not c.closeRequested:
    h2Goaway(c, err)
    loop.flushOut(c)
    if c.state == csFree: return      # the flush found the socket dead and closed
  loop.closeConn(c, RequestOutcome.Aborted)

proc h2Deadline(c: ptr Connection): DeadlineKind =
  ## Classify an active h2 connection's timeout policy for this pass:
  ##  - dkIdle: no streams open -- arm keep-alive, and again on every pass that
  ##    had a request (h2StillIdle), not just the first: a fully synchronous one
  ##    opens and closes its stream within one processInput, so activeStreams is 0
  ##    at both ends (e.g. a client streaming SSE batches, one stream at a time).
  ##  - dkBody: a stream still awaits the client's request head/body (a slowloris
  ##    hold-open, bounded by bodyTimeout). A stream the client finished while the server
  ##    streams a long response back (endStreamSeen) is excluded by
  ##    h2AwaitingClient, so a legitimately-silent client is never wrongly reaped.
  ##    So is an accepted WebSocket (#436): sweepWsIdle's ping/pong governs it,
  ##    and with wsPingInterval = 0 nothing does, as on HTTP/1.1.
  ##  - dkNone: nothing to time here. Response bytes parked on a send window the
  ##    client keeps shut (#236) are not a deadline of this kind, since frames of
  ##    any sort re-arm these: sweepTimeouts asks h2SweepStall.
  ##
  ## Both questions are answered from counters maintained at the state
  ## transitions (#339). This runs on every input event, and the two predicates
  ## used to walk the whole stream table with mpairs, so a 256-stream download
  ## scanned 256 entries twice for every inbound WINDOW_UPDATE batch. The
  ## debug-only audit below re-derives them by scanning, so a codec mutation
  ## site that forgets to update a counter fails the test suite.
  when not defined(release): h2CheckCounters(c)
  if h2ActiveStreams(c) == 0: dkIdle
  elif h2AwaitingClient(c): dkBody
  else: dkNone

proc h2Input(loop: Loop, c: ptr Connection) =
  ## Feed buffered bytes to the HTTP/2 codec and dispatch ready streams.
  if c.inputPausePins > 0:
    # As much `blocking:` work waits for this client as one connection may have
    # (HeldWork): take no more until some of it is done. releasePin resumes this.
    c.inputLeft = false
    return
  let h2 = h2Conn(c)
  c.inputLeft = h2Feed(c)
  if not c.inputLeft: h2NoteHead(c, loop.core.nowSec)
  while c.state notin {csClosing, csFree} and h2HasReady(h2, c):
    if loop.core.addr.full(c.asyncRunning):
      h2HoldReady(c)                   # driveUnheld goes on with it
      break
    var sid: uint32
    if not h2NextReady(h2, c, sid): break
    # Rapid Reset: a stream can be RST in the same read batch after it was
    # queued as ready. Skip it so the handler (and any blocking: worker
    # task) never runs for an already-cancelled request.
    var whole = false
    if not h2Start(h2, c, sid, whole): continue
    let req = Request(core: addr loop.core, fd: c.fd, gen: c.gen,
                      stream: sid, bodyWhole: whole)
    try:
      {.gcsafe.}:
        loop.callHandler(req, response(req))
    except Exception: req.failRequest()
    if h2HasReady(h2, c) and loop.core.addr.turnOver:
      c.inputLeft = true
      break
  if c.state == csActive:
    if c.inputLeft: loop.queueTurn(c)
    let dk = h2Deadline(c)
    if dk == dkNone:
      c.deadline = 0
      c.dlKind = dkNone
    elif dk == dkBody and c.dlKind == dkBody and c.deadline != 0 and
        h2AwaitingClient(c) and not h2Conn(c).requestInput:
      # A request body is outstanding and this pass brought nothing of it, only
      # frames of a WebSocket on the same connection: its deadline stands (#436).
      # sweepTimeouts asks h2BodyStillMoving before it acts on it.
      h2Conn(c).peerHeard = true
    elif dk == dkIdle and c.dlKind == dkIdle and c.deadline != 0 and h2StillIdle(c):
      discard                          # its time goes on
    else:
      c.setDeadline(loop, dk)
      h2BodyDeadlineArmed(c)

proc initH2(loop: Loop, c: ptr Connection) =
  c.h2 = newH2Conn(addr loop.core,
                   loop.settings.maxBodySize, loop.settings.maxHeaderSize,
                   loop.settings.maxConcurrentStreams,
                   loop.settings.maxResetStreams,
                   loop.settings.maxControlFrames,
                   loop.settings.h2StreamWindow,
                   loop.settings.h2ConnWindow)
  # The aggregate the codec has for bodies still arriving, once more for those a
  # worker has: never below maxBodySize, so any one upload fits.
  c.h2Held = HeldWork(maxTasks: loop.settings.maxConcurrentStreams,
                      maxBytes: max(max(loop.settings.h2ConnWindow,
                                        loop.settings.maxBodySize), 65535))
  c.bodies = loop.core.addr.initBodies(c.h2Held.maxBytes)   # and for what handlers have

proc dropRawChunks(c: ptr Connection) =
  ## Compact the raw receive buffer under a chunked body. The parser copied the
  ## consumed chunk data into c.chunkBody, but its raw framing still occupies rbuf
  ## up to parser.pos. Drop it: keep the request head [reqStart, bodyStart), which
  ## req.header still reads, the trailer fields and what is not parsed. Otherwise rbuf
  ## grows to the whole raw body on each connection.
  let (start, size) = c.parser.dropParsedBody()
  if size == 0: return
  let tail = c.rlen - start - size
  if tail > 0: moveMem(addr c.rbuf[start], addr c.rbuf[start + size], tail)
  c.rlen = start + tail

proc feedBody(loop: Loop, c: ptr Connection, last: bool) =
  ## Deliver newly-arrived request-body bytes to a streaming handler's onBody.
  ## `c.bodyFed` tracks how much has been delivered; `last` is set once the
  ## whole body is in so the final call carries the tail with last=true.
  if c.rs.onBodyCb == nil: return
  var cb = c.rs.onBodyCb
  defer: loop.core.addr.letGo cb   # a destructor's Defect is not the client's
  let gen = c.gen
  template give(data: openArray[char], isLast: bool) =
    c.rs.bodyTaken = true
    cb(data, isLast)
    if c.gen != gen: return      # a write in the sink closed the connection
  if last: c.rs.onBodyCb = nil   # one end of body: closeConn must not fire a
                                 # second, which would read as truncated (#434)
  if c.parser.chunked:
    # Decoded chunk bytes accumulate in c.chunkBody; end-of-body (the 0-chunk)
    # is only known when the parser reaches prComplete, i.e. `last`.
    let avail = c.chunkBody.len - c.bodyFed
    if avail > 0:
      # Counted before the call: a consumer that takes the chunk at once acks it
      # from inside, and an ack of bytes not yet counted would be lost.
      if c.rs.bodyManualAck: c.bodyUnacked += avail
      give(toOpenArray(c.chunkBody, c.bodyFed, c.chunkBody.len - 1), last)
      # Drop the delivered bytes so a streaming chunked upload stays O(read
      # burst) in memory, matching the Content-Length path. The parser keeps
      # appending to the now-empty buffer, and counts the body against the
      # route's limit separately (limitBody).
      c.chunkBody.setLen(0)
      c.bodyFed = 0
    elif last:
      give(toOpenArray(c.chunkBody, 0, -1), true)   # empty final chunk
    if not last: dropRawChunks(c)
  else:
    # Content-Length. Deliver the buffered body bytes, then drop them from rbuf
    # so an arbitrarily large upload streams in O(read-burst) memory instead of
    # being held whole. The parser stays authoritative: bodyStart is fixed and
    # the consumed count is subtracted from parser.bodyLen, so ppBody still
    # reaches prComplete when the final bytes arrive; parser.pos is set to the
    # tail so resetForNextRequest (here or via the deferred-resume path) drops
    # exactly the head + consumed body and keeps any pipelined next request.
    let bodyStart = c.parser.bodyStart
    let avail = min(c.rlen - bodyStart, c.parser.bodyLen)
    if avail <= 0:
      if last and c.parser.bodyLen == 0:
        give(toOpenArray(c.rbuf, 0, -1), true)    # empty body
      return
    if c.rs.bodyManualAck: c.bodyUnacked += avail   # before the call, as above
    give(toOpenArray(c.rbuf, bodyStart, bodyStart + avail - 1),
         avail == c.parser.bodyLen)
    let tailLen = c.rlen - (bodyStart + avail)
    if tailLen > 0:                              # a pipelined request follows
      moveMem(addr c.rbuf[bodyStart], addr c.rbuf[bodyStart + avail], tailLen)
    c.rlen = bodyStart + tailLen
    c.parser.bodyLen -= avail
    c.parser.pos = bodyStart                     # tail now begins here

template streamCall(c: ptr Connection, body: untyped) =
  ## Run a streaming route's handler or body sink (Connection.inStreamCall).
  c.inStreamCall = true
  try: body
  finally: c.inStreamCall = false

proc finishEarly(loop: Loop, c: ptr Connection): bool =
  ## The HTTP/1 response on `c` is over but its request body is not
  ## (Connection.endedEarly): this connection parses nothing more. The rest of
  ## the body is thrown away, never read as a request and never given to the
  ## handler; the caller flushes the response, and closeAfterFlush then drains
  ## the peer before closing so a client still sending gets the response rather
  ## than a RST. A sink still open is given its end now, as truncated
  ## (req.bodyComplete false), so a handler parked in `req.read()` resumes.
  ## Idempotent. A no-op on a connection already closing its slot.
  ##
  ## True when the caller is to flush. The sink runs user code: a send in it must
  ## not wind the connection up a second time underneath the caller
  ## (streamCall), and a write in it can close the connection.
  if c.state notin {csActive, csClosing} or c.closeRequested: return false
  c.state = csClosing
  c.closeAfterFlush = true
  c.deadline = 0                  # the body is no longer awaited; writeTimeout
  c.dlKind = dkNone               # bounds the flush, dkDrain what follows it
  loop.clearBodyPause(c)
  let gen = c.gen
  streamCall(c): loop.core.addr.callSink(c.rs.onBodyCb)
  result = c.gen == gen and c.state != csFree and not c.closeRequested

proc discardInput(loop: Loop, c: ptr Connection) =
  ## Read side of an HTTP/1 connection that has stopped parsing (csClosing) with
  ## output still to flush. The peer may write its whole body before it reads, so
  ## keep taking the bytes, but into a scratch buffer: the receive buffer still
  ## holds the head a running handler may read, and must not grow. Bounded like
  ## handleDrain, except that at the cap it only stops reading, so the response
  ## is not cut short; writeTimeout then bounds a peer that never reads it.
  var scratch: array[8192, char]
  template stopReading() =
    # The flush is what finds the connection dead, after a reset woke us.
    if c.pendingOut > 0: loop.setInterest(c, {Event.Write})
    loop.flushOut(c)
    return
  for _ in 0 ..< drainPassReads:
    if c.drained >= loop.drainCap: stopReading()
    when not defined(plainHttp):
      if c.ssl != nil:
        c.sslReadWantsWrite = false
        let (n, st) = tlsRead(c.ssl, addr scratch[0], scratch.len)
        case st
        of tlsOk:
          c.drained += n
          continue
        of tlsWantRead: break
        of tlsWantWrite:
          c.sslReadWantsWrite = true
          loop.armWrite(c)
          break
        of tlsClosed:
          c.peerHalfClosed = true  # it may still read the response
          stopReading()
        of tlsError:
          loop.closeConn(c)
          return
    let n = recv(SocketHandle(c.fd), addr scratch[0], scratch.len, cint(0))
    if n > 0: c.drained += n
    elif n == 0:
      c.peerHalfClosed = true    # it may still read the response
      stopReading()
    else:
      let err = cint(osLastError())
      if err == EINTR: continue
      if err == EAGAIN or err == EWOULDBLOCK: break
      loop.closeConn(c)
      return
  if c.pendingOut > 0 or c.closeAfterFlush: loop.flushOut(c)

proc startStreamingDispatch(loop: Loop, c: ptr Connection) =
  ## Dispatch a streaming route's handler at headers-complete so it can
  ## register `req.onBody` before the body arrives. Handles both
  ## Content-Length and chunked (Transfer-Encoding) request bodies.
  if not c.rs.streamRoute: return
  c.rs.reqStreaming = true
  c.bodyFed = 0
  c.bodyUnacked = 0
  loop.clearBodyPause(c)   # fresh body: no read-ahead debt, so no pause to hold
  let req = Request(core: addr loop.core, fd: c.fd, gen: c.gen,
                    serial: c.reqSerial)
  try:
    {.gcsafe.}:
      streamCall(c): loop.callHandler(req, response(req))
  except Exception:
    if c.state == csFree: return
    req.failRequest()                # as processInput does for a buffered route

proc processInput(loop: Loop, c: ptr Connection) =
  ## Parse and dispatch as many complete pipelined requests as the buffer
  ## holds. Parsing pauses while a response is outstanding (deferred
  ## handlers) so responses stay ordered.
  if c.ws != nil:
    # Pause frame dispatch while a ws.blocking worker holds the connection:
    # buffered frames wait until it unpins (one message at a time).
    if c.inputPausePins == 0:
      # Hold the socket flush for the whole read batch (#333): frames produced by
      # the onMessage handlers land in c.wbuf and go out in one send() here,
      # instead of one send() (plus an armWrite/disarmWrite pair on every EAGAIN)
      # per echoed message. A handler that closes mid-batch only sets
      # closeAfterFlush, so the close still rides this flush.
      holdFlush(c)
      wsInput(addr loop.core, c)
      c.inputLeft = c.ws != nil and WsConn(c.ws).cut
      if c.inputLeft and c.state == csActive: loop.queueTurn(c)
      if releaseFlushHold(c) and c.state != csFree and
          (c.pendingOut > 0 or c.closeAfterFlush):
        loop.flushOut(c)
    else:
      # We can't parse frames to observe the peer's pong while pinned, but this
      # call is driven by inbound bytes, which prove the peer is alive. Refresh
      # the idle-ping deadline so sweepWsPing's pong timeout can't close a
      # healthy connection whose pong sits unparsed in rbuf. h2/h3 get this for
      # free: wsFeed updates lastRx on raw bytes even while a worker holds it.
      c.inputLeft = false          # the unpin goes on with them
      armWsPing(addr loop.core, c)
    return
  if c.h2 != nil:
    # Hold the socket flush for the whole frame batch (#334), as the WebSocket
    # read batch above does (#333): every handler dispatched from this batch --
    # and every res.write a streamed producer does inside it -- lands in c.wbuf
    # and goes out in one send() here, instead of one send() per response and
    # per chunk. A write that fills the buffer past respHighWater still meets the
    # socket immediately (flushImpl ignores the hold there), so a producer that
    # emits megabytes inside one dispatch is unchanged.
    holdFlush(c)
    loop.h2Input(c)
    if releaseFlushHold(c) and c.state != csFree and
        (c.pendingOut > 0 or c.closeAfterFlush):
      loop.flushOut(c)
    return
  if c.awaitingResponse or c.pipeHeld or c.state in {csClosing, csDraining}:
    return                       # closing: buffered bytes are never parsed (a
                                 # worker's unpin can arrive in this state)
  if not c.parser.started and c.rlen > 0 and c.rbuf[0] == 'P' and
      (c.ssl == nil or c.alpn == "h2"):
    # Possible h2 connection preface ("PRI * HTTP/2.0..."): prior
    # knowledge on cleartext, or ALPN-negotiated h2 after the handshake.
    var isPreface = true
    for i in 0 ..< min(c.rlen, connectionPreface.len):
      if c.rbuf[i] != connectionPreface[i]:
        isPreface = false
        break
    if isPreface:
      if c.rlen < connectionPreface.len:
        return                       # wait for the full preface
      loop.initH2(c)
      loop.h2Input(c)
      return
  var answered = 0               # requests, in this call
  while true:
    if c.rlen > 0 and not c.parser.started and loop.core.addr.full(c.asyncRunning):
      # Until driveUnheld. The request has responseTimeout for that, as over HTTP/2.
      c.pipeHeld = true
      c.setDeadline(loop, dkResponse)
      return
    if c.rlen > 0 and not c.parser.started and
        (answered == pipelineBatch or c.outputFull or
         (answered > 0 and loop.core.addr.turnOver)):
      loop.holdPipeline(c)
      return
    if c.rs.life == nil and not c.rs.responded and c.rlen > c.parser.reqStart:
      beginLife(addr loop.core, c.rs, HttpProtocol.Http11, c.remoteAddr)
    let res = c.parser.parse(c.rbuf, c.rlen, loop.limits, c.chunkBody)
    # One that was still arriving when the drain began is answered, and closes
    # the connection (#430). Parsing its head has just set keepAlive.
    if loop.draining: c.parser.keepAlive = false
    if c.parser.httpsTarget and c.ssl == nil and c.parser.headDone and
        not c.proxied and (loop.settings.trustedProxies.len == 0 or
          not isTrustedProxy(c.remoteAddr, loop.settings.trustedProxies)):
      # An https resource is served over TLS only (RFC 9110 7.4): the client, or
      # what stands between, has mixed up its connections.
      loop.respondError(c, Http421)
      discard loop.finishEarly(c)
      return
    case res
    of prHead:
      # The route is known now, so its own limit applies before any body byte,
      # declared length included, is accepted.
      c.rs.streamRoute = callStreamRoute(addr loop.core, c.fd, c.gen, 0)
      if c.rs.bodyLimit.isSome: c.parser.limitBody(c.rs.bodyLimit.get)
      elif c.rs.streamRoute and c.parser.chunked:
        # Unlimited, chunk by chunk too: what the server holds of it is bounded
        # by the receive buffer (streamBufferCap), not by maxBodySize.
        c.parser.limitBody(high(int))
    of prNeedMore:
      if c.parser.inBody:
        # bodyTimeout is an *idle* timeout: re-arm on every read that carries
        # body bytes (processInput runs per readable event), so a large upload
        # that keeps making progress is never cut off. Arming it once at
        # headers-complete made it a total-duration cap that rejected any body
        # taking longer than bodyTimeout even while actively transferring (a
        # 1 GiB upload on a slow link always failed). Only a genuine stall -- no
        # bytes for bodyTimeout -- now fires; maxBodySize still bounds the total.
        c.setDeadline(loop, dkBody)
        # Streaming route: dispatch at headers-complete, then feed the body
        # incrementally to onBody instead of waiting for the whole request.
        # 100 Continue is sent implicitly when the handler first reads
        # (req.onBody, or a req.read that has to wait), Go-style; a handler that
        # responds before reading (a reject) never prompts the body.
        if hasStreamRoute(addr loop.core) and not c.rs.reqStreaming and
            not c.rs.responded:
          loop.startStreamingDispatch(c)
        if c.state == csFree: return
        if c.rs.reqStreaming:
          if not c.endedEarly:
            streamCall(c): loop.feedBody(c, last = false)
          if c.state != csFree and c.endedEarly:
            discard loop.finishEarly(c)   # answered with the body still
                                          # arriving; the caller flushes
        elif c.parser.expectContinue and not c.sent100 and not c.rs.responded:
          # Buffered route: the loop must receive the whole body to dispatch, so
          # prompt an Expect: 100-continue client to send it (buffering is the
          # read).
          c.sent100 = true
          c.wbuf.add continue100
        if not c.rs.reqStreaming and c.parser.chunked and c.state != csFree:
          dropRawChunks(c)
      elif c.rlen > c.parser.reqStart and c.dlKind != dkHeader:
        # Bytes of the next request head are pending.
        c.setDeadline(loop, dkHeader)
      return
    of prError:
      if c.rs.respStreaming:
        # Malformed body under a response already on its way: an error head here
        # would land inside that response's body. Cut it instead.
        c.rs.respStreaming = false
        endH1(addr loop.core, c, RequestOutcome.Aborted)
      else:
        loop.respondError(c, c.parser.errorStatus)
      discard loop.finishEarly(c)
      return
    of prComplete:
      c.rs.bodyEnded = true      # the whole body is in (#434)
      c.deadline = 0
      c.dlKind = dkNone
      inc c.requestCount
      inc answered
      # Bound keep-alive request count: the last allowed request is answered
      # with Connection: close (respond reads keepAlive).
      if loop.settings.maxRequestsPerSocket > 0 and
          c.requestCount >= loop.settings.maxRequestsPerSocket:
        c.parser.keepAlive = false
      if c.peerHalfClosed and c.rlen <= c.parser.pos:
        c.parser.keepAlive = false     # the last one, see endHalfClosed
      # A whole streaming request that arrived in one read never hit the
      # prNeedMore path, so try to dispatch it here (startStreamingDispatch
      # evaluates the predicate and sets reqStreaming only for a stream route).
      if not c.rs.reqStreaming and hasStreamRoute(addr loop.core):
        loop.startStreamingDispatch(c)
        if c.state == csFree: return
      if c.rs.reqStreaming:
        # Streaming handler already ran (early or just now): deliver the tail.
        streamCall(c): loop.feedBody(c, last = true)
      else:
        let req = Request(core: addr loop.core, fd: c.fd, gen: c.gen,
                          serial: c.reqSerial, bodyWhole: true)
        try:
          {.gcsafe.}:
            loop.callHandler(req, response(req))
        except Exception:
          if c.state == csFree: return
          # Like any response, so with what is in res.headers, and the connection
          # goes on after it: as over HTTP/2 and HTTP/3 (#497). One that had
          # begun is cut.
          req.failRequest()
      # The handler's own flush freed the connection: it closed its WebSocket, or
      # a write found the client gone. Going on would mark the free slot closing
      # and close its fd number again, by now perhaps another connection's or the
      # async dispatcher's own.
      if c.state == csFree or c.closeRequested: return
      # It closed its WebSocket, and all of that is written: the linger close has
      # begun and must not begin again (#519).
      if c.state == csDraining: return
      if not c.rs.responded:
        # Deferred response (worker pool / adapter); pause until respond.
        c.awaitingResponse = true
        # Backstop a stuck/never-arriving deferred response with responseTimeout
        # (opt-in, 0 = off). It does not run while a worker has the request, see
        # sweepTimeouts.
        if loop.settings.responseTimeout > 0:
          c.setDeadline(loop, dkResponse)
        return
      if c.rs.respStreaming:
        # A streaming response is open (sendHead sent, not finished): pause
        # the pipeline until finish() resumes it via kick.
        c.awaitingResponse = true
        return
      if c.ws != nil:
        # Handler upgraded to WebSocket: the 101 is queued; the loop
        # flushes it and all further bytes flow through wsInput. So do the frames
        # that came with the request: no readable event may follow for them.
        if c.rlen > 0: loop.processInput(c)
        return
      if c.closeAfterFlush:
        c.state = csClosing
        return
      # The reset scrubs bodyReadPaused along with the rest of the per-request
      # state, so hand the paused-conns slot back with it (#344).
      loop.clearBodyPause(c)
      dropRequestEntries(addr loop.core, c)   # before the serial bump (#407)
      c[].resetForNextRequest()
      if c.rlen == 0:
        c.setDeadline(loop, dkIdle)
        return
      # Loop again: pipelined request already buffered.

proc pumpHold(loop: Loop, c: ptr Connection): bool =
  ## While the async pump runs, hold `c`'s flush to the pump's end and say
  ## whether the caller may skip its own: true while the buffer is under
  ## respHighWater (past it the bytes must meet the socket now, as with the
  ## outbox hold). The first hold per connection per pump is recorded in
  ## pendingFlush and released by releaseBatchFlushes after the pump returns,
  ## which flushes each connection once. N responses resumed in one pump pass
  ## (fifty handlers woken by one timer, each answering on the same h2
  ## connection) then cost one send() rather than one per response (#412: a
  ## loop-thread send flushes at once, so a detached task's answer is not left
  ## in the buffer, and without this hold that turned into one send() per
  ## response). Outside the pump it is a no-op returning false.
  if not loop.inPump: return false
  if c.flushHold == 0:
    loop.pendingFlush.add (c.fd, c.gen)
    holdFlush(c)
  c.pendingOut < respHighWater

proc endHalfClosed(loop: Loop, c: ptr Connection, wrote: bool) =
  ## The peer sends nothing more, and what it had sent has been taken as far as it
  ## can be now: close once the last response is written. The peer may still be
  ## reading, and may take as long as it likes. `wrote`: some of a response went out
  ## just now.
  if c.inputLeft and (c.h2 != nil or c.ws != nil):
    # What came with the end is still owed: the last messages and the close frame of
    # a WebSocket, whose sender may close right behind them, or the last frames of
    # an HTTP/2 upload (#432).
    discard
  elif c.ws != nil:
    # The client may have closed only its write side, and wait for the answers. So
    # the connection stays until those are out, with a close frame behind them as
    # over HTTP/2 and HTTP/3, and as long as messages of it wait for a ws.blocking
    # body or for resumeReading, each of which comes back here (#487). A client
    # that is gone altogether shows as a reset at the first write, if not before.
    if c.inputPausePins == 0 and not (WsConn(c.ws).readPaused and c.rlen > 0):
      wsPeerClosed(addr loop.core, c, WsConn(c.ws))
    if c.pendingOut > 0 or c.closeAfterFlush: loop.flushOut(c)
    if c.state == csActive:
      c.deadline = 0                 # it can answer no ping
      loop.refreshInterest(c)
  elif c.h2 != nil:
    if c.inputPausePins > 0: return    # there may be more requests, see releasePin
    let owed = wrote or c.pendingOut > 0
    h2PeerDone(c)
    if c.h2 == nil or c.closeRequested: return    # its callbacks closed it (#481)
    # What that wrote has to go out too: the close frame of a WebSocket, or the
    # reset of a request that was cut short (#481).
    if c.pendingOut > 0 or owed or not h2AllDone(c):
      loop.flushOut(c)                 # which closes it after the last response
    if c.h2 != nil and not owed and h2AllDone(c) and c.pendingOut == 0:
      # As for an idle HTTP/1 connection below: no response needs a linger-close,
      # which over TLS would wait for a FIN that need not come.
      loop.closeConn(c)
  elif c.pipeHeld: discard         # there are more requests, see nextRequests
  elif c.awaitingResponse:
    # The response is still owed (a deferred or worker one) or mid-stream (a
    # sendFile between two chunks, an SSE stream). keepAlive = false makes its own
    # end close the connection. Not closeAfterFlush, which means "the response is
    # complete" and would close at the first empty write buffer. With pipelined
    # requests behind this one it is not the last: nextRequests comes back here.
    if c.rlen <= c.parser.pos: c.parser.keepAlive = false
  elif c.pendingOut > 0:
    # Complete, or never to be: when the FIN cut the request body short, a
    # handler answering while it reads (an echo) would wait forever for the
    # rest (#434). flushOut linger-closes once this is written.
    c.closeAfterFlush = true
  elif c.ssl != nil and not wrote:
    # Nothing owed and nothing just written: an idle connection, or a request
    # cut short. The linger-close below would wait for a FIN, which need not
    # follow a close_notify as it has followed the plaintext half-close.
    loop.closeConn(c)
  else:
    # Response already handed to the kernel (pendingOut == 0) but not
    # necessarily transmitted; linger-close so the send buffer flushes with a
    # FIN instead of a possible RST that would truncate it.
    loop.beginLingerClose(c)

proc nextRequests(loop: Loop, c: ptr Connection) =
  ## Go on with an HTTP/1 connection after a response that no read led to: requests
  ## may be waiting in the buffer.
  loop.processInput(c)
  if c.state == csFree: return
  if c.pendingOut > 0 or c.closeAfterFlush:
    loop.flushOut(c)
  if c.state == csActive and c.ws == nil and not c.awaitingResponse and
      not c.pipeHeld:
    if c.rlen == 0: c.setDeadline(loop, dkIdle)
    if c.peerHalfClosed: loop.endHalfClosed(c, wrote = true)
  if c.state != csFree: loop.sslResumeCheck(c)   # a read pause may be over

proc resumeAfterRespond(loop: Loop, c: ptr Connection, stream: uint32) =
  ## Flush a response that was produced outside the dispatch call
  ## (worker outbox or same-thread async completion) and, for HTTP/1,
  ## resume the paused pipeline.
  if stream != 0:
    # An h2 completion kick from the pump leaves its flush to the pump's end
    # (pumpHold), so the kicks of N streams answered in one pass share a send().
    if not loop.pumpHold(c): loop.flushOut(c)
    if c.state != csFree and c.inputPausePins == 0:
      loop.processInput(c)       # resume input paused during pinning
      if c.state != csFree and c.pendingOut > 0 and not loop.pumpHold(c):
        loop.flushOut(c)
  elif c.state == csDraining:
    discard                      # already flushed and closing (a second answer,
                                 # or the last file chunk after its own finish)
  elif not c.rs.bodyEnded:
    # Never reset here: the parser is inside the request body, and the reset
    # would have it read the rest of that body as the next request. A streamed
    # response still open (a failed worker behind a sendHead) is cut, as below.
    c.rs.respStreaming = false
    dropGone(addr loop.core, c.rs)
    endH1(addr loop.core, c, RequestOutcome.Aborted)
    if loop.finishEarly(c): loop.flushOut(c)
  elif c.closeAfterFlush:
    c.state = csClosing
    loop.clearBodyPause(c)       # its input may have waited for this response
    loop.flushOut(c)
  elif c.rs.respStreaming:
    # A worker's message ended the request with the response mid-stream. The
    # chunked body was never terminated, so the connection cannot be safely
    # reused -- reusing it would let the next response's bytes be read as chunk
    # data of this one (response desync). Flush whatever is buffered and close
    # instead of resetting.
    c.rs.respStreaming = false
    dropGone(addr loop.core, c.rs)
    endH1(addr loop.core, c, RequestOutcome.Aborted)
    c.state = csClosing
    c.closeAfterFlush = true
    loop.clearBodyPause(c)
    loop.flushOut(c)
  else:
    # A response produced outside the dispatch call (worker outbox, async
    # completion) can land while the socket read is still paused: a manualAck
    # consumer that answered without draining its read-ahead debt. The reset
    # clears bodyReadPaused, so release the counter slot with it (#344).
    loop.clearBodyPause(c)
    dropRequestEntries(addr loop.core, c)     # before the serial bump (#407)
    c[].resetForNextRequest()
    loop.flushOut(c)
    if c.state != csFree: loop.nextRequests(c)

proc goingAway(loop: Loop, c: ptr Connection, ws: WebSocket) =
  ## Graceful shutdown: send this WebSocket its 1001 close, unless it is closing
  ## already. `c` is its connection, nil for h3.
  ##
  ## The peer may be sending right now. Closing an h2 connection's socket with its
  ## bytes unread makes the kernel send RST and drop our send queue, the close frame
  ## in it, so the connection half-closes and drains instead (at most
  ## drainTimeoutSec), as an HTTP/1.1 WebSocket's always does.
  if c != nil: c.lingerClose = true
  wscodec.close(ws, 1001, "going away")

proc releasePin(loop: Loop, c: ptr Connection, k: PinKind,
                stream = 0'u32): bool {.discardable.} =
  ## Release one typed pin after applying its outbox message, then run the
  ## post-release hooks that used to be scattered per message kind:
  ##  * honor a close deferred while pinned (closeRequested -> closeConn), and
  ##  * the generalized input resume (formerly only on the omFile* branch): the
  ##    moment no input-pausing pin remains and bytes are buffered, re-process
  ##    input. A WINDOW_UPDATE or pipelined request parked in rbuf while input
  ##    was paused has NO other re-processing trigger once the socket goes
  ##    idle (the #167 deadlock class), so this is a property of every release,
  ##    not of specific message kinds. Note this means input can now resume one
  ##    message earlier than before (e.g. on omBlockingDone) -- strictly less
  ##    stall, and every path below the resume tolerates a state change.
  ## Returns false when the connection is no longer safe to touch (the
  ## deferred close ran, or the resume freed the slot).
  ##
  ## No-pool servers dispatch inline without acquiring pins but still route
  ## omBlockingDone/omFile* through the outbox: skip the counter (releasePin
  ## would underflow a pin that was never taken), keep the hooks.
  if loop.core.pool != nil:
    releasePin(c, k)               # doAssert-guarded dec (connection.nim)
    if k != pkFileChunk: c.h2Held.drop stream
  if c.closeRequested:
    loop.closeConn(c)              # re-defers if other pins remain
    return false
  if loop.draining and c.ws != nil and c.inputPausePins == 0 and
      not WsConn(c.ws).isHeld:
    # The ws.blocking body that held this WebSocket is done, and a shutdown
    # starts none of the messages buffered behind it. Close now rather than from
    # drainSweep: the frames of a busy peer would be dispatched first, each
    # pinning the connection again, until the grace period ran out.
    loop.goingAway(c, WebSocket(core: addr loop.core, fd: c.fd, gen: c.gen))
    if c.state == csFree: return false
    loop.sslResumeCheck(c)         # the peer's close frame is still to be read
    return true
  if c.inputPausePins == 0 and
      (c.rlen > 0 or (c.h2 != nil and h2HasReady(h2Conn(c), c)) or c.wsMoreEarly):
    loop.processInput(c)
    if c.state == csClosing and c.closeAfterFlush and c.pendingOut == 0:
      loop.flushOut(c)           # ended with nothing left to write: no message
                                 # handler would flush, so start the close here
    if c.state == csFree: return false
  if (c.h2 != nil or c.ws != nil) and c.peerHalfClosed and c.state == csActive:
    loop.endHalfClosed(c, wrote = true)
    if c.state == csFree: return false
  loop.sslResumeCheck(c)   # TLS: the pin that stopped the recv loop is gone, and
                           # a pipelined request may be decrypted inside OpenSSL
  true

when not defined(plainHttp):
  proc releasePin(loop: Loop, idx: int, k: PinKind, stream: uint32) =
    ## h3 twin. A deferred free must `continue` the outbox message loop, so it
    ## stays at the call sites (unpinH3ThenSkip / omBlockingDone).
    if loop.core.pool != nil:
      let slot = addr loop.core.h3slots[idx]
      releasePin(slot, k)
      if k != pkFileChunk: slot.held.drop stream
      h3SyncHold(addr loop.core, idx)

proc kicked(loop: Loop, fd: int32, gen, stream,
            serial: uint32): ptr Connection =
  ## The connection a kick has something to do for, or nil. An HTTP/1 kick whose
  ## `serial` is not the connection's current request serial comes from a
  ## handle of a request that already finished (an async body that outlived
  ## it, a stale `res.finish`): it must not resume the NEXT request, which
  ## would reset it under its handler or close it as "left mid-stream" (#407).
  if fd < 0:
    return nil                 # h3 responses flush inside h3Respond
  let c = conn(addr loop.core, fd, gen)
  # closeRequested: the connection is being torn down (a teardown callback in
  # closeConn resumed a producer that called finish), or its close is deferred
  # behind a worker pin. Either way there is no pipeline left to resume.
  # csDraining: an earlier kick for this request already flushed it and began
  # the linger close (a send or finish kicks at once, and the handler's
  # completion kick follows with the same serial, #412); resuming again
  # would flip the state back to csClosing and half-close a second time.
  if c == nil or c.closeRequested or c.state == csDraining: return nil
  if stream == 0 and c.reqSerial != serial: return nil   # stale h1 handle (#407)
  if stream == 0 and not (c.awaitingResponse and c.rs.responded) and
      not (c.endedEarly and not c.inStreamCall):
    return nil                 # nothing deferred is pending. A response that
                               # ended before its request body is; one made
                               # inside the dispatch is wound up on its return
  if stream == 0 and c.rs.respStreaming:
    return nil                 # the handler has completed, its response goes on:
                               # a file (#424), or a task or an onDrain callback
                               # that writes it. Its end resumes the pipeline,
                               # which `abort` makes of a handler's failure
  c

proc resumeKicked(loop: Loop, c: ptr Connection, stream: uint32) =
  let gen = c.gen
  try: loop.resumeAfterRespond(c, stream)
  except Exception as e:
    # From the handler of the pipelined request that was next. Whoever sent
    # this response is not to have it, and the request must not stay in the
    # buffer, where the client's next bytes would start its handler again.
    loop.reportCaught(c, e)
    if c.gen == gen and c.state != csFree:
      loop.closeConn(c, RequestOutcome.Aborted)

proc kickLater(loop: Loop, key: ReqKey) {.gcsafe.}

proc kickImpl(loopPtr: pointer, fd: int32, gen: uint32,
              stream: uint32, serial: uint32) {.nimcall, gcsafe.} =
  ## LoopCore.hooks.kick: adapters call this on the loop thread after a deferred
  ## respond. Redundant calls are harmless. An HTTP/1 kick can start the handler
  ## of a pipelined request, and that one answer the next connection's.
  {.gcsafe.}:
    let loop = cast[Loop](loopPtr)
    let c = loop.kicked(fd, gen, stream, serial)
    if c == nil: return
    if loop.core.deep:
      # Behind the last callbacks of this request, which wait as well. The
      # response need not. An early one has its connection closed by the kick:
      # by the flush, that would come before the sink's end.
      loop.kickLater((fd, gen, stream, serial))
      if stream == 0:
        let closing = c.closeAfterFlush
        if not c.rs.bodyEnded: c.closeAfterFlush = false
        loop.flushOut(c)
        c.closeAfterFlush = closing
    else:
      loop.core.addr.nested: loop.resumeKicked(c, stream)

proc kickLater(loop: Loop, key: ReqKey) =
  loop.core.addr.later(proc () {.gcsafe, raises: [].} =
    let (fd, gen, stream, serial) = key
    try:
      let c = loop.kicked(fd, gen, stream, serial)
      if c != nil:
        loop.core.addr.nested: loop.resumeKicked(c, stream)
    except Exception as e: loop.reportCaught(nil, e))

proc flushImpl(loopPtr: pointer, fd: int32, gen: uint32) {.nimcall, gcsafe.} =
  ## LoopCore.hooks.flushHook: write a connection's pending output now. Used by a
  ## loop-thread WebSocket send outside the read path.
  {.gcsafe.}:
    let loop = cast[Loop](loopPtr)
    if fd < 0:
      # HTTP/3 handle: there is no ptr Connection to resolve (fd is a slot
      # encoding), and the frames are already in the QUIC stream's send buffer
      # (wsFlushH3ng put them there). Nothing would push them onto the wire
      # until some unrelated event drove the connection, so mark the loop and
      # let it drive QUIC egress before it sleeps again (#262). A flag rather
      # than a direct h3Drive: this hook can run inside a nghttp3 callback
      # (an inbound frame dispatching onMessage, which sends), and re-entering
      # the stack from there is not safe.
      loop.h3FlushPending = true
      return
    let c = conn(addr loop.core, fd, gen)
    if c == nil or c.pendingOut <= 0: return
    # A connection being torn down (closeConn's teardown callbacks resume
    # producers that may write) or whose close is deferred behind a worker pin:
    # its output is discarded with the slot. Flushing here would send into a
    # dead socket, re-register it with the selector after closeConn dropped it,
    # or re-enter closeConn from flushOut's error path (#403).
    if c.closeRequested: return
    # A flush from the async pump (a resumed handler's send or write, a
    # detached task's answer) is held to the pump's end, so everything the pass
    # produced on this connection goes out in one send() (pumpHold).
    discard loop.pumpHold(c)
    if c.flushHold > 0 and c.pendingOut < respHighWater:
      # A batch is dispatching on this connection (a WebSocket read batch, an
      # outbox drain): the frames this send produced are already in wbuf and the
      # batch owner flushes once when its hold drops, so one recv() carrying N
      # messages costs one send() instead of N (#333). Past respHighWater the
      # hold is ignored: a handler that emits megabytes inside a single dispatch
      # must still meet the socket (and its EAGAIN -> wsBackpressure/onDrain
      # signal) rather than buffering the whole burst in wbuf.
      return
    loop.flushOut(c)

proc flushNowImpl(loopPtr: pointer, fd: int32, gen: uint32) {.nimcall, gcsafe.} =
  ## LoopCore.hooks.flushNowHook: write a connection's pending output now, past
  ## any flush hold, the pump's included (a direct flushOut is always allowed,
  ## see Connection.flushHold). `res.drained()` calls it before it decides
  ## whether to wait: with the pump hold a streamed write leaves its bytes in
  ## wbuf, and a `write` then `await res.drained()` loop would otherwise park on
  ## the drain kick and pay a full loop iteration per chunk (about 4 to 15
  ## times slower than flushing at once). The held entry in pendingFlush
  ## stays and finds nothing left to flush when the pump returns.
  {.gcsafe.}:
    if fd < 0: return
    let loop = cast[Loop](loopPtr)
    let c = conn(addr loop.core, fd, gen)
    if c == nil or c.pendingOut <= 0 or c.closeRequested or
        c.state == csDraining:
      return
    loop.flushOut(c)

const h2RecvBufferCap = 1024 * 1024
  ## Hard ceiling on an HTTP/2 connection's receive buffer. With
  ## process-and-compact it is never approached in practice (a single
  ## frame is <= max frame size); it only bounds what is read ahead while
  ## input is paused behind `blocking:` work (inputPausePins).

const wsCompactAt = 64 * 1024
  ## An HTTP/1.1 WebSocket's receive buffer grows to this under load, and further
  ## only for a message that needs it.

proc handleRead(loop: Loop, c: ptr Connection) =
  # processInput (called from the grow branches below) can transition the
  # connection out of csActive -- e.g. a frame-size / protocol error queues a
  # GOAWAY and sets csClosing. Returning straight out of handleRead would skip
  # the post-read flush at the end, stranding that GOAWAY unsent, so the socket
  # never closes and the peer times out (h2spec 4.2). This only surfaces when the
  # error frame does not fit in one buffer-fill (so it is handled from the grow
  # branch rather than after the read loop). Flush the pending output here before
  # unwinding. csFree means processInput already closed the slot: nothing to
  # flush -- just return.
  template returnAfterStateChange() =
    if c.state != csFree and (c.pendingOut > 0 or c.closeAfterFlush):
      loop.flushOut(c)
    return
  if c.inputLeft:
    # Before anything more is read, or the buffer would grow with each turn.
    loop.processInput(c)
    if c.state != csActive: returnAfterStateChange()
    if c.inputLeft: return
    if c.peerHalfClosed:
      loop.endHalfClosed(c, wrote = true)
      return
  if c.peerHalfClosed or c.readParked:
    # The EOF was read already (plaintext HTTP/1, or a WebSocket accepted since:
    # see below) or the bytes have to wait, so this wake is one of those again,
    # which kqueue's edge-triggered filter allows, or a reset.
    if peerReset(c): loop.closeConn(c)
    return
  if c.h2 == nil and not c.closeRequested and
      (if c.ws == nil: c.state == csClosing else: WsConn(c.ws).isClosing):
    loop.discardInput(c)         # nothing more is parsed: keep the peer moving
    return
  template compactThenRetry() =
    ## rbuf is full at a soft compaction threshold (the streaming-body or
    ## header-size ceiling handled below): let the parser consume + compact the
    ## buffered bytes instead of doubling toward the whole-body cap (a fast upload
    ## or header flood would otherwise pin far more than advertised). Bail if that
    ## closed/transitioned the connection; re-read into any room it freed;
    ## otherwise fall through to the grow-or-close below.
    loop.processInput(c)
    if c.state != csActive: returnAfterStateChange()
    if c.rlen < c.rbuf.len: continue
    if c.readsHeld:              # it came to a request that has to be answered first
      pinnedFull = true
      break
  template halfClosed() =
    ## The peer sends nothing more. For HTTP/1 it may have closed only its write
    ## side, after a complete request, and now be waiting for the response (a
    ## legitimate client pattern), so process what is buffered and close after
    ## replying rather than dropping the request. HTTP/2 does the same for its
    ## open streams (h2PeerDone). A WebSocket gets its answers and a close frame
    ## (endHalfClosed).
    c.peerHalfClosed = true
    if c.h2 == nil and c.ws == nil:
      fireGone(addr loop.core, c.rs) # all that HTTP/1 shows of a client leaving
  let taken = c.stall.taken
  var pinnedFull = false       # readsHeld stopped the recv loop, see parkReads
  while true:
    if loop.bodyBehind(c):
      # A manualAck streaming body (an async await-req.read consumer) has fallen
      # behind: >= high-water bytes are delivered-but-unacked (its queue is full).
      # Stop pulling more -- the unread tail waits in the kernel as TCP
      # backpressure. handleRead's tail flags the connection so the selector
      # wait is capped short (bodyPausedConns), keeping the async pump cycling to
      # drain the consumer, and parks reads so the tail does not make that a
      # busy-spin. The recv loop resumes on the next readable event once ackBody
      # drains the debt.
      # Under TLS part of the tail can be decrypted inside OpenSSL rather than
      # waiting in the kernel, and no readable event announces that: handleRead's
      # tail records it (noteSslPending) so the resume re-drives the connection
      # instead of waiting for an event that never comes (#366).
      break
    if c.wsReadHeld: break               # paused: the rest waits in the kernel.
                                         # Or over: nobody is to have it
    if c.rlen == c.rbuf.len and c.ws != nil and c.inputPausePins == 0 and
        c.rbuf.len >= min(wsCompactAt, satAdd(loop.settings.maxWsMessageSize, 1024)):
      # Dispatch what is complete before asking for room: many small messages, as
      # after a pause, are no flood. One message that fills the buffer grows it.
      loop.processInput(c)
      if c.state != csActive: returnAfterStateChange()
      if c.inputLeft: break
      if c.wsReadHeld or c.rlen < c.rbuf.len: continue
    if c.rlen == c.rbuf.len:
      if c.h2 != nil:
        # HTTP/2: process buffered frames to compact consumed bytes, so the
        # receive buffer stays small regardless of total upload size and is
        # not clipped by a tight h1 body limit. Grow only if nothing could
        # be compacted (input is paused, see h2Input), up to a hard ceiling.
        loop.processInput(c)
        if c.state != csActive: returnAfterStateChange()
        if c.inputLeft: break
        if c.rlen == c.rbuf.len:
          if c.rbuf.len >= h2RecvBufferCap:
            if c.readsHeld:
              pinnedFull = true       # it waits in the kernel, as for HTTP/1 below
              break
            # Nothing could be compacted and the peer keeps sending: drop it, but
            # say so first. ENHANCE_YOUR_CALM, not NO_ERROR: this is the peer's
            # volume, not our housekeeping.
            loop.closeWithGoaway(c, errEnhanceYourCalm)
            return
          c.rbuf.setLen(c.rbuf.len * 2)
      else:
        # Flood guard on the receive buffer. A WebSocket frame can be as
        # large as one whole message; HTTP/1 never buffers more than a
        # single request head plus body. parseFrame rejects an oversized
        # frame from its length header before this cap is reached, so for
        # a WebSocket this is only a backstop.
        if c.readsHeld:
          # Nothing of it can be parsed before the last request is answered, or its
          # response read. And a blocking: worker may hold a Request into this
          # connection, whose fields are slices of c.rbuf: growing that moves the
          # bytes, a use-after-free on the worker thread. Stop reading instead: the
          # rest stays in the kernel (backpressure) and is consumed after that. The
          # current request is already fully buffered; only the next one waits.
          # Under TLS that next request may already be decrypted inside OpenSSL
          # with the socket drained, so the unpin, or the response, re-drives the
          # connection rather than waiting for a readable event (noteSslPending /
          # sslResumeCheck, #366).
          pinnedFull = true
          break
        if c.rs.reqStreaming and c.rs.onBodyCb != nil and
            c.rbuf.len >= loop.streamBufferCap:
          # Streaming request body at the ceiling: feed the buffered bytes to
          # onBody and drop them (feedBody compacts rbuf) instead of doubling
          # toward the whole-body cap. A fast h1 upload would otherwise pin
          # ~maxBodySize per connection; across many concurrent uploads that is
          # gigabytes -> OOM. Mirrors the h2 process-and-compact path above.
          compactThenRetry()
        if c.ws == nil and not c.parser.inBody and
            c.rbuf.len >= loop.settings.maxHeaderSize:
          # Still parsing the request head at the header-size ceiling: run the
          # parser now so its own cap trips (431/414) instead of doubling the
          # buffer toward maxHeaderSize+maxBodySize. Otherwise a header flood (no
          # terminating blank line) pins far more than the advertised header
          # limit before rejection (#246). Mirrors the streaming/h2 branches.
          compactThenRetry()
        if c.ws == nil and c.parser.inBody and c.parser.chunked and
            not c.rs.reqStreaming and c.rbuf.len >= loop.settings.maxHeaderSize:
          # Buffered chunked body: decode what is here and drop its raw framing
          # rather than keeping the body twice. The parser also counts it now, so
          # one over the limit gets its 413 however fast the client sends.
          compactThenRetry()
        let most =
          if c.ws != nil: wsHoldCap(WsConn(c.ws))
          elif c.rs.reqStreaming: satAdd(loop.settings.maxHeaderSize,
                                         loop.settings.maxBodySize)
          else: satAdd(loop.settings.maxHeaderSize,
                       max(loop.settings.maxBodySize, int(c.parser.maxBody)))
        # The trailer section may be as large as the head, and is kept beside it.
        let cap = if c.ws == nil and c.parser.chunked: satAdd(most, loop.settings.maxHeaderSize)
                  else: most
        if c.rlen > cap:
          # More than one request can be: what follows the body that was awaited are
          # the next ones, sent ahead. One that is too large gets its 413 here.
          if c.ws == nil: compactThenRetry()
          loop.closeConn(c, RequestOutcome.Aborted)
          return
        c.rbuf.setLen(c.rbuf.len * 2)
    let wanted = c.rbuf.len - c.rlen
    when not defined(plainHttp):
      if c.ssl != nil:
        # SSL buffers internally, so keep reading until WANT_READ; a
        # level-triggered fd event won't refire for buffered TLS data.
        # This call is the retry the write event may have been armed for, so
        # the debt is settled here and re-taken below if it repeats (#372).
        c.sslReadWantsWrite = false
        let (n, st) = tlsRead(c.ssl, addr c.rbuf[c.rlen], wanted)
        case st
        of tlsOk:
          c.rlen += n
          if loop.core.addr.turnOver: break   # noteSslPending, or the selector,
          continue                            # brings it back
        of tlsWantRead:
          break
        of tlsWantWrite:
          # OpenSSL must emit a record (a TLS 1.3 KeyUpdate answer, a
          # renegotiation flight, an alert) before this read can proceed, and
          # its contract is that the *same* call is retried once the socket is
          # writable. Those bytes are in the SSL object's write buffer, not in
          # c.wbuf, so the write event must come back here: flushOut would find
          # pendingOut == 0, disarm write and never touch the SSL object,
          # stranding the record until the connection timed out (#372).
          c.sslReadWantsWrite = true
          loop.armWrite(c)
          break
        of tlsClosed:            # close_notify, the FIN of TLS (#432)
          halfClosed()
          break
        of tlsError:
          loop.closeConn(c)
          return
    let n = recv(SocketHandle(c.fd), addr c.rbuf[c.rlen], wanted, cint(0))
    if n > 0:
      c.rlen += n
      if n < wanted:
        break                  # kernel buffer drained; skip the EAGAIN syscall
      if loop.core.addr.turnOver: break       # the selector reports the rest
    elif n == 0:
      halfClosed()               # peer sent FIN
      break
    else:
      let err = cint(osLastError())
      if err == EINTR: continue
      if err == EAGAIN or err == EWOULDBLOCK: break
      loop.closeConn(c)
      return
  loop.processInput(c)
  if c.state != csFree and (c.pendingOut > 0 or c.closeAfterFlush):
    loop.flushOut(c)
  # Read-ahead backpressure bookkeeping for a manualAck streaming body. Decide on
  # the LIVE bodyUnacked after this read: the consumer's acks fire synchronously
  # from inside feedBody (onConsume runs when a fed chunk completes a parked
  # reader), so a connection that looked behind mid-recv may already be caught up
  # here. While paused, bodyPausedConns caps the selector wait so the async pump
  # keeps draining the consumer even though this fd has no new readable event; the
  # recv loop above stops pulling until ackBody's resume drains the debt.
  let nowPaused = c.state == csActive and loop.bodyBehind(c)
  if nowPaused and not c.bodyReadPaused:
    c.bodyReadPaused = true
    inc loop.bodyPausedConns
  elif not nowPaused and c.bodyReadPaused:
    loop.clearBodyPause(c)
  # Under TLS the "unread bytes wait in the kernel as backpressure" invariant the
  # recv loop's early breaks rely on does not hold: a tlsRead with a small
  # `wanted` returns that much and keeps the rest of the record decrypted inside
  # OpenSSL, with the socket already drained. Settle that debt here, on the live
  # pause/pin state after this read (#366).
  loop.noteSslPending(c)
  # A held connection has room again if its body was streamed out of rbuf just
  # now: then the selector has to go on reporting what waits.
  if c.state == csActive and (nowPaused or
      (c.wsReadHeld and not c.closeAfterFlush and not c.peerHalfClosed) or
      (pinnedFull and c.readsHeld and c.rlen == c.rbuf.len)):
    loop.parkReads(c)
    return
  if c.peerHalfClosed and c.state == csActive:
    loop.endHalfClosed(c, wrote = c.stall.taken != taken)
    if c.state == csActive: loop.refreshInterest(c)

when not defined(plainHttp):
  proc driveHandshake(loop: Loop, c: ptr Connection) =
    case tlsHandshake(c.ssl)
    of tlsOk:
      c.handshaking = false
      c.alpn = tlsSelectedAlpn(c.ssl)
      if c.alpn == "h2":
        loop.initH2(c)
      loop.disarmWrite(c)
      loop.handleRead(c)       # first request may already be buffered
    of tlsWantRead:
      # Wait for the peer's next flight, and stop watching writability while we
      # do. A handshake that passed through a WANT_WRITE has write interest
      # armed; the selector is level-triggered and the dispatcher routes every
      # event on a handshaking connection back here, so leaving it armed on a
      # writable socket re-enters driveHandshake on every selector pass and
      # spins the loop thread for the whole handshake (#365). This also clears
      # the write-stall deadline armWrite installed: the flight it was watching
      # has drained, so the handshake is no longer blocked on the socket.
      loop.disarmWrite(c)
    of tlsWantWrite:
      loop.armWrite(c)
    of tlsClosed, tlsError:
      loop.closeConn(c)

proc resumeBodyImpl(loopPtr: pointer, fd: int32, gen: uint32,
                    n: int) {.nimcall, gcsafe.} =
  ## LoopCore.hooks.resumeBodyHook: HTTP/1 req.ackBody credit. Repay `n` bytes of
  ## read-ahead debt and, once it falls below the low-water, clear the pause so the
  ## recv loop pulls the kernel-buffered tail again: clearing it also has the
  ## selector report the fd again, and the next readable event resumes the recv
  ## loop. Called on the loop thread; may run re-entrantly (the consumer's
  ## onConsume fires from inside feedBody's onBody callback, itself inside
  ## handleRead), so it must not re-enter the recv loop -- doing so would corrupt
  ## the shared rbuf mid-move.
  {.gcsafe.}:
    let loop = cast[Loop](loopPtr)
    if fd < 0: return
    let c = conn(addr loop.core, fd, gen)
    if c == nil: return
    c.bodyUnacked = max(0, c.bodyUnacked - n)
    if c.bodyUnacked < streamBodyLowWater: loop.clearBodyPause(c)
    # Below the mark that paused it, handleRead reads on (and lifts the pause) as
    # soon as the selector reports the fd: a consumer that acks in part and waits
    # for more must get it. With a worker on the connection, its unpin does this.
    loop.sslResumeCheck(c)

proc feedBodyImpl(loopPtr: pointer, fd: int32, gen: uint32) {.nimcall, gcsafe.} =
  ## LoopCore.hooks.feedBodyHook: a sink registered after an await gets the bytes
  ## that came before it now, not with the client's next ones, which the client
  ## may be holding back until it hears from the handler.
  {.gcsafe.}:
    let loop = cast[Loop](loopPtr)
    let c = conn(addr loop.core, fd, gen)
    if c == nil or c.closeRequested or c.state != csActive or
        not c.rs.reqStreaming or c.rs.bodyEnded:
      return
    # A sink that took over from a manualAck one: nobody will ack what that one
    # was given, so its debt goes with it, and the pause.
    c.bodyUnacked = 0
    loop.clearBodyPause(c)
    loop.sslResumeCheck(c)
    if c.inStreamCall: return          # the caller goes on with the new sink
    if c.inputPausePins > 0: return    # the unpin re-runs processInput
    streamCall(c): loop.feedBody(c, last = false)
    if c.gen == gen and c.endedEarly and loop.finishEarly(c):
      loop.flushOut(c)

proc takeTurn(loop: Loop, c: ptr Connection) =
  if c.pipeHeld:
    if c.pendingOut > 0: loop.flushOut(c)
    if c.state != csActive or c.pendingOut > 0: return   # noteSocketTook
    c.pipeHeld = false
    loop.nextRequests(c)
  elif loop.recvHeld(c):
    # Blocked again since: the resume paths queue it once more, so this never spins.
    loop.noteSslPending(c)
  else: loop.handleRead(c)

proc driveTurns(loop: Loop) =
  ## Go on with the connections that wait in `turns`. Each gets one turn at most,
  ## and those the phase has no time for keep their place.
  if loop.turns.len == 0: return
  loop.beginPhase()
  for _ in 0 ..< loop.turns.len:
    let (fd, gen) = loop.turns.popFirst()
    let c = conn(addr loop.core, fd, gen)   # nil once closed or recycled
    if c == nil: continue
    c.turnQueued = false
    if c.state != csActive: continue
    loop.beginTurn()
    try: loop.takeTurn(c)
    except Exception as e:
      # A per-connection bug must never take down the loop thread (as in run()).
      loop.reportCaught(c, e)
      if c.gen == gen and c.state != csFree:
        loop.closeConn(c, RequestOutcome.Aborted)
    if loop.phaseOver: break

proc driveUnheld(loop: Loop) =
  ## Connections that had as many async handlers running as they may, until one
  ## ended (asyncRunning), or held more of bodies than they may (HeldBodies): have those
  ## with a request that waits go on, in their turn.
  if loop.core.unheld.len == 0: return
  for (fd, gen) in loop.core.unheld:
    if fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(addr loop.core, fd, gen)
        if h3c != nil: h3c.queueReady()          # for the h3Drive of this pass
      continue
    let c = conn(addr loop.core, fd, gen)
    if c == nil or c.state != csActive: continue
    if c.h2 != nil: c.inputLeft = true
    if c.h2 != nil or c.pipeHeld: loop.queueTurn(c)
  loop.core.unheld.setLen(0)

proc startTls(loop: Loop, c: ptr Connection): bool =
  ## Begin TLS for a TLS listener (leave plaintext otherwise). Returns false if
  ## the session could not be created. Called at accept, or after a PROXY header
  ## is consumed when proxyProtocol is enabled.
  when not defined(plainHttp):
    if loop.tls != nil:
      c.ssl = newTlsSession(cast[ptr TlsConfig](loop.tls), cint(c.fd))
      if c.ssl == nil: return false
      c.handshaking = true
  true

proc noteAcceptDrop(loop: Loop, cause: AcceptDropCause, why: string) =
  ## Record, and rate-limitedly explain, a connection the accept path gave up
  ## on. Every one of these used to be a silent `posix.close` (or a bare
  ## stderr line the stress harness never captured), so a server refusing
  ## connections on purpose was indistinguishable at the client from a broken
  ## network: an empty `ConnectError` and nothing anywhere to say why (#388).
  ##
  ## `why` is the operator-facing reason, already specific (which cap, which
  ## OpenSSL error). The counters are what a soak samples; the line is what a
  ## human reads. At most one line per cause per `acceptDropLogSec` per loop,
  ## and the first occurrence of a cause is never suppressed.
  inc loop.acceptDropped[cause]
  discard gAcceptDrops[cause].fetchAdd(1, moRelaxed)
  let now = loop.core.nowSec
  if loop.acceptDropLoggedAt[cause] != 0 and
      now - loop.acceptDropLoggedAt[cause] < acceptDropLogSec:
    return
  loop.acceptDropLoggedAt[cause] = max(now, 1)   # 0 stays "never logged"
  opLog(why & " [" & $loop.acceptDropped[cause] & " on this loop thread so far]")

proc peerIp*(sa: ptr SockAddr): string =
  ## The IP address in `sa`, or "" if it has none. Formatted into a buffer of its
  ## own: the overload that returns a string goes through `inet_ntoa` for IPv4,
  ## whose static buffer all threads share on macOS and musl, so one loop could
  ## record the address another loop had just accepted.
  result = newString(46)               # the size getAddrString requires
  try: getAddrString(sa, result)
  except CatchableError: result = ""

proc suspendAccept(loop: Loop) =
  ## fd/memory exhaustion during accept(): deregister the listener for a short
  ## spell and re-arm it in tick(). The listen fd is level-triggered, so simply
  ## returning would immediately re-fire Read -> accept() -> EMFILE -> ... and
  ## spin a whole CPU core (Go backs off on temporary accept errors instead).
  if loop.listenFd >= 0 and loop.acceptSuspendedUntil == 0:
    try: loop.selector.unregister(loop.listenFd)
    except CatchableError: discard
    loop.acceptSuspendedUntil = loop.core.nowSec + 1
    loop.noteAcceptDrop(adSuspend,
      "accept() hit fd/memory exhaustion; pausing new connections ~1s " &
      "(raise the fd rlimit or lower maxConnections)")

proc handleAccept(loop: Loop) =
  var some = false
  while true:
    if some and loop.core.addr.turnOver: return   # the selector reports the rest
    some = true
    var sa: Sockaddr_storage
    var saLen = SockLen(sizeof(sa))
    let client = posix.accept(SocketHandle(loop.listenFd),
                              cast[ptr SockAddr](addr sa), addr saLen)
    if cint(client) < 0:
      let err = cint(osLastError())
      if err == EINTR: continue
      if err == EAGAIN or err == EWOULDBLOCK:
        return                 # accept queue drained: wait for the next readable
      if err == ECONNABORTED:
        continue               # peer vanished before accept; skip to the next
      if err == EMFILE or err == ENFILE or err == ENOBUFS or err == ENOMEM:
        loop.suspendAccept()   # fd/memory exhaustion: back off, don't busy-spin
        return
      return                   # any other error: back to the loop
    setBlocking(client, false)
    var one = cint(1)
    discard setsockopt(client, IPPROTO_TCP, TCP_NODELAY,
                       addr one, SockLen(sizeof(one)))
    when defined(macosx):
      discard setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE,
                         addr one, SockLen(sizeof(one)))
    let fd = int(client)
    # Connection cap: accept then immediately drop beyond the limit, which
    # keeps the accept queue clear rather than letting it back up.
    if loop.settings.maxConnections > 0 and
        loop.connCount >= loop.settings.maxConnections:
      # Count before closing: a client that has seen the close must also see
      # the drop in acceptDrops() (the counter used to trail the EOF).
      loop.noteAcceptDrop(adCap, "connection cap " &
        $loop.settings.maxConnections & " reached on this loop thread; " &
        "dropping the connection just accepted (raise maxConnections, or add " &
        "loop threads: the cap is per thread)")
      discard posix.close(client)
      continue
    if fd >= loop.core.conns.len:
      # Grow the table for a higher fd. Unconditional, and that is the fix for
      # #343: the table is segmented, so growth appends a block and never moves
      # an existing Connection, which leaves the `addr core.conns[oldFd]` a
      # running blocking: worker holds valid. The flat seq this replaced had to
      # scan for a pinned slot and, on finding one, accept the connection and
      # immediately close it -- a drop the client could not tell from a network
      # fault. A high fd arriving while a worker runs is now served.
      loop.core.conns.grow(fd)
    let c = loop.core.conns.at(fd)
    c.fd = int32(fd)
    if c.gen == 0: c.gen = loop.core.firstGen     # never used
    loop.core.addr.dropBodies(c.bodies)
    c[].clear(loop.settings.initialBufferSize)
    # Record the peer IP for req.remoteAddress (access logging, rate limiting,
    # audit). Best-effort: a formatting failure just leaves it empty.
    c.remoteAddr = peerIp(cast[ptr SockAddr](addr sa))
    inc loop.connCount
    if loop.settings.proxyProtocol != ProxyProtocol.Disabled:
      # Read (and strip) the PROXY header from the raw socket before starting
      # TLS or HTTP; the transport is set up in handleProxyHeader once done.
      c.awaitingProxy = true
    elif not loop.startTls(c):
      # SSL_new / SSL_set_fd failed: an allocation failure, or a context in a
      # state OpenSSL refuses. Pop its error queue so the line says which --
      # without it this was the one drop path with a plausible cause and no way
      # to confirm it (#388).
      when not defined(plainHttp):
        loop.noteAcceptDrop(adTls,
          "TLS session setup failed: " & tlsLastErrorMsg() &
          "; dropping the connection just accepted")
      discard posix.close(client)
      inc c.gen
      c.state = csFree
      dec loop.connCount
      continue
    c.setDeadline(loop, dkHeader)   # handshake counts toward header timeout
    try:
      loop.selector.registerHandle(int(client), {Event.Read}, fkClient)
    except CatchableError:
      # registerHandle can raise (selector limits, a stale duplicate fd). Clean
      # up the fd and the connCount/slot we reserved rather than leaking them
      # and letting the exception unwind out of the loop thread (R11).
      loop.noteAcceptDrop(adRegister,
        "selector registration failed: " & getCurrentExceptionMsg() &
        "; dropping the connection just accepted")
      discard posix.close(client)
      inc c.gen
      c.state = csFree
      dec loop.connCount
      continue
    c.registered = true

proc beginAfterProxy(loop: Loop, c: ptr Connection) =
  ## The PROXY phase is done (parsed, skipped, or absent): start the transport
  ## and process whatever bytes are already buffered in the socket.
  c.awaitingProxy = false
  if not loop.startTls(c):
    when not defined(plainHttp):
      loop.noteAcceptDrop(adTls,
        "TLS session setup failed after the PROXY header: " & tlsLastErrorMsg() &
        "; dropping the connection")
    loop.closeConn(c)
    return
  when not defined(plainHttp):
    if c.handshaking:
      loop.driveHandshake(c)
      return
  loop.handleRead(c)

proc handleProxyHeader(loop: Loop, c: ptr Connection) =
  ## Peek the PROXY-protocol header (MSG_PEEK leaves the bytes in the kernel so
  ## the untouched TLS ClientHello / HTTP request that follows is read normally),
  ## and consume exactly the header and override remoteAddr. headerTimeout covers it.
  if c.proxySkip == 0:
    let require = loop.settings.proxyProtocol == ProxyProtocol.Require
    if not isTrustedProxy(c.remoteAddr, loop.settings.trustedProxies):
      # Whatever it sends, a header from an untrusted source is never believed.
      # Require -> drop; optional -> the bytes are the client's own data.
      if require: loop.closeConn(c)
      else: loop.beginAfterProxy(c)
      return
    var buf: array[proxyPeek, char]
    let n = recv(SocketHandle(c.fd), addr buf[0], buf.len, cint(MSG_PEEK))
    if n == 0:
      loop.closeConn(c); return
    if n < 0:
      let err = cint(osLastError())
      if err == EAGAIN or err == EWOULDBLOCK or err == EINTR: return
      loop.closeConn(c); return
    let res = parseProxyHeader(toOpenArray(buf, 0, n - 1))
    case res.kind
    of ppNeedMore:
      # The peeked bytes stay in the socket, which would report itself readable
      # without end: ask to be woken by more of them only. Woken with no more, the
      # peer has shut down its side.
      if n == int(c.proxySeen): loop.closeConn(c); return
      c.proxySeen = int32(n)
      setSockOptInt(SocketHandle(c.fd), SOL_SOCKET, SO_RCVLOWAT, n + 1)
      return
    of ppError:
      loop.closeConn(c); return
    of ppNotPresent:
      # No PROXY header. Mandatory under ProxyProtocol.Require; otherwise a direct client.
      if require: loop.closeConn(c); return
    of ppLocal, ppProxy:
      c.proxySkip = int32(res.consumed)
      if res.kind == ppProxy:
        c.remoteAddr = res.src         # the real client IP for req.remoteAddress
        c.proxied = loop.settings.trustedProxies.len > 0
    if c.proxySeen != 0: setSockOptInt(SocketHandle(c.fd), SOL_SOCKET, SO_RCVLOWAT, 1)
  # Take exactly the header off the socket, as it comes: it can be longer than what
  # the socket buffers (#499).
  var scratch: array[4096, char]
  while c.proxySkip > 0:
    let m = recv(SocketHandle(c.fd), addr scratch[0],
                 min(int(c.proxySkip), scratch.len), cint(0))
    if m < 0:
      let err = cint(osLastError())
      if err == EAGAIN or err == EWOULDBLOCK or err == EINTR: return
    if m <= 0: loop.closeConn(c); return
    c.proxySkip -= int32(m)
  loop.beginAfterProxy(c)

when not defined(plainHttp):
  proc h3FreeSlot(loop: Loop, idx: int) =
    let slot = addr loop.core.h3slots[idx]
    if slot.totalPins > 0:
      # Only the freeing waits for the worker, which may never return: the client
      # and the application hear now that it is over, as from closeConn (#491).
      # (The worker has no part in the H3Conn: it reads its task's snapshot.)
      if slot.conn != nil and not slot.closeReq:
        slot.closeReq = true
        h3EndAll(H3Conn(slot.conn), RequestOutcome.Aborted)
        h3GracefulClose(H3Conn(slot.conn))
      return
    slot.closeReq = true         # before h3Free's teardown callbacks: a handler
                                 # they resume must not pin this slot again (as
                                 # closeRequested in closeConn)
    if slot.conn != nil:
      h3Free(H3Conn(slot.conn))
      slot.conn = nil
    clearRespHeaders(addr loop.core, h3SlotFd(idx), slot.gen)
    inc slot.gen
    slot.closeReq = false
    slot.asyncRunning = 0
    loop.core.addr.dropBodies(slot.bodies)

  proc h3Drive(loop: Loop) =
    ## Advance the QUIC stack: the ngtcp2/nghttp3 shim accepts connections and
    ## parses HTTP/3 via its callbacks (which fill h3slots and the ready list);
    ## we drain UDP in, run timers, dispatch ready requests, and flush UDP out.
    ## Datagrams other loops handed over, those of our own socket and requests get
    ## a turn each (turnOver); what is left waits for the next pass
    ## (quicMorePending).
    ##
    ## ngReceive takes at most ngRecvBudget datagrams and reports whether it
    ## stopped on the budget rather than on an empty socket. Record that: the
    ## selector must not wait while QUIC ingress still has work, or a flood's
    ## backlog would be drained one budget per second-long sleep (#381).
    loop.beginPhase()
    loop.beginTurn()
    let moreHanded = ngReceiveHanded()
    loop.beginTurn()
    loop.quicMorePending = ngReceive() or moreHanded
    for _ in 1 .. ngTakeRefused():
      loop.noteAcceptDrop(adCap, "connection cap " &
        $loop.settings.maxConnections & " reached for HTTP/3 on this loop thread; " &
        "refusing a new QUIC connection (raise maxConnections, or add loop " &
        "threads: the cap is per thread)")
    # Before the handlers, which may take long: what clients send meanwhile is not read
    # yet, and must not look as if it were missing.
    ngHandleExpiry()
    loop.beginTurn()
    var next: tuple[slot: int, gen: uint32, sid: uint64]
    var some = false
    while ngAnyReady():
      if some and loop.core.addr.turnOver:
        loop.quicMorePending = true
        break
      some = true
      if not ngNextReady(next): break
      let (slot, gen, sid) = next
      if slot < loop.core.h3slots.len and
          loop.core.h3slots[slot].gen == gen and
          loop.core.h3slots[slot].conn != nil:
        # The entry was queued while the engine parsed the request head; the rest
        # of that read batch may have invalidated it. A stream that was reset may
        # be gone from the table, or still in it, flagged rejected, so that its
        # flow-control credit can be returned. Either way the request was already
        # refused on the wire, so running the handler now would give a rejected
        # request its side effects (the h2 twin returns before adding the stream
        # to its ready list, in finishHeaders) (#237). Nor is there anybody to
        # answer if the connection went while the request waited for a later pass,
        # which a worker's pin lets one see (#511).
        let ready = h3ConnOf(addr loop.core, h3SlotFd(slot), gen)
        if ready == nil or not h3StreamAlive(ready, sid) or
            loop.core.h3slots[slot].closeReq or
            h3StreamRejected(ready, sid) or h3Failed(ready):
          continue
        # A raise ends its own connection and no more: other clients' requests may
        # come next.
        try:
          let req = Request(core: addr loop.core, fd: h3SlotFd(slot),
                            gen: gen, stream: uint32(sid),
                            bodyWhole: h3Start(ready, sid))
          try:
            {.gcsafe.}:
              loop.callHandler(req, response(req))
          except Exception: req.failRequest()
        except Exception as e:
          reportWsError(addr loop.core, h3SlotFd(slot), uint32(sid), e)
          h3Fail(ready)
    # Everything buffered up to here goes out in this pump, so a flush request
    # from a send earlier in this pass is satisfied; only a send after it (none
    # today) needs another pass (#262).
    loop.h3FlushPending = false
    ngPump()
    for idx in 0 ..< loop.core.h3slots.len:
      if loop.core.h3slots[idx].conn != nil and
          loop.core.h3slots[idx].closeReq and
          loop.core.h3slots[idx].totalPins == 0:
        loop.h3FreeSlot(idx)

proc staleConn(c: ptr Connection, msgGen: uint32): bool {.inline.} =
  ## h1/h2: the message's connection died or its fd slot was reused. Every outbox
  ## branch checks the endpoint's generation BEFORE touching its pin -- a stale
  ## message must never dec a pin the *current* occupant took for an in-flight
  ## task, which would let the loop free the endpoint under a worker.
  c.gen != msgGen or c.state == csFree

when not defined(plainHttp):
  proc staleH3(slot: ptr H3SlotEntry, msgGen: uint32): bool {.inline.} =
    ## h3 twin of staleConn: the message's slot was freed (gen bumped) or holds
    ## no connection.
    slot.gen != msgGen or slot.conn == nil

  proc unpinH3ThenSkip(loop: Loop, slot: ptr H3SlotEntry, idx: int,
                       rel: PinRelease, stream: uint32): bool =
    ## Release the pin the message names (prNone releases nothing -- e.g. an
    ## awaitable body's own response, whose pkAwait rides its later
    ## omBlockingDone) and honor a close deferred while pinned. Returns true when
    ## the caller should skip the payload: the slot is condemned (freed once the
    ## last pin drops), so there is nothing left to respond to.
    if rel != prNone: loop.releasePin(idx, pinKindOf(rel), stream)
    if slot.closeReq:
      if slot.totalPins == 0: loop.h3FreeSlot(idx)
      return true
    false

proc applyFileMessage(loop: Loop, m: OutMsg) =
  ## Emit an omFileStart (head + first chunk) or omFileChunk (a later chunk) into
  ## its response. The apply is identical for h1/h2 and h3 (the pin release and
  ## post-apply resume differ and stay with each caller).
  let res = Response(core: addr loop.core, fd: m.fd, gen: m.gen,
                     stream: m.stream, serial: m.serial)
  if m.kind == omFileStart:
    let bodyStart = unpackResponseInto(m.data, loop.unpackCt, loop.unpackHeaders)
    applyFileStart(res, int(m.code), loop.unpackCt, loop.unpackHeaders, m.n64,
                   m.data.toOpenArray(bodyStart, m.data.len - 1),
                   m.file)
  else:
    applyFileChunk(res, m.buf, int(m.code), m.file)

proc overtaken(loop: Loop, m: OutMsg): bool =
  ## Is this an answer to a request that `sendFile` has, from someone else? If it is
  ## the file's own (a small one, a 404), the request takes it now.
  let rs = reqStateOf(addr loop.core, m.fd, m.gen, m.stream, m.serial)
  if rs == nil or not rs.fileAnswer: return false
  if m.forFile: rs.fileAnswer = false
  not m.forFile

proc answersOpen(loop: Loop, m: OutMsg): bool =
  ## A worker's whole response for a request whose streamed one is open: that is cut
  ## instead (#498).
  Response(core: addr loop.core, fd: m.fd, gen: m.gen, stream: m.stream,
           serial: m.serial).cutStreamed(tell = m.answer != akFailed)

proc applySendFile(loop: Loop, m: OutMsg) =
  ## A `sendFile` from another thread (#424): dispatch it, now that this is the
  ## loop. Nothing if the request has been answered since.
  let req = Request(core: addr loop.core, fd: m.fd, gen: m.gen,
                    stream: m.stream, serial: m.serial)
  if not response(req).responded:
    dispatchBlockingData(req, cast[BlockingDataProc](m.user), m.data)
  else: discard response(req).cutStreamed()

proc resumeWsStream(loop: Loop, c: ptr Connection, w: WsConn) =
  ## A `ws.blocking:` worker is done with an h2/h3 WebSocket stream (`c` is nil
  ## for h3). During a graceful shutdown the messages buffered behind it are not
  ## started: it is closed at once, as over HTTP/1.1 (see releasePin, #437).
  if loop.draining and not w.isHeld:
    wsReleaseStreamPin(addr loop.core, w)
    loop.goingAway(c, WebSocket(core: addr loop.core, fd: w.fd, gen: w.gen,
                                stream: w.stream))
  else: wsResume(addr loop.core, c, w)

proc dropSlowWs(loop: Loop, c: ptr Connection, w: WsConn) =
  ## Close a WebSocket whose client is more than maxWsSendBacklog behind, or that
  ## the application aborted. The backlog is given up with it, so there is no close
  ## frame: it would have to wait behind the bytes the client does not take. `c` is
  ## nil for h3.
  if w.ended or (w.isClosing and not w.aborted): return
  wsGiveUp(w)
  if c == nil:
    when not defined(plainHttp):
      h3WsAbort(w)
      loop.h3FlushPending = true
  elif c.h2 != nil:
    h2WsAbort(c, w.stream)
    loop.flushOut(c)
  else:
    c.wbuf = ""                  # now, though a worker's pin may defer the close
    c.wpos = 0
    loop.closeConn(c)

proc completeBlocking(loop: Loop, m: OutMsg) =
  ## Complete the future of an awaitable req.blocking, and release its box.
  let base = cast[BlockingResultBase](m.user)
  if base.onDone != nil:
    try: base.onDone(base)                   # complete/fail the future (loop)
    except Exception: discard                # what follows must be settled
  GC_unref(base)                             # release the box
  if loop.core.pendingBlockingResults > 0:   # this task is no longer outstanding
    dec loop.core.pendingBlockingResults

proc applyBlockingDone(loop: Loop, m: OutMsg, h3Touched: var bool) =
  ## An awaitable req.blocking worker finished. Release the boxed result and
  ## complete the future *regardless of connection state* -- on shutdown or after
  ## a client drop the connection may be gone, and a dead-conn skip would leak the
  ## box + future.
  loop.completeBlocking(m)
  # The mapping is fixed: omBlockingDone is the one and only carrier of an
  # awaitable task's release (blockingResultTrampoline stamps it).
  doAssert m.release == prAwait, "omBlockingDone must release prAwait"
  if m.fd < 0:
    when not defined(plainHttp):
      let idx = h3SlotOf(m.fd)
      if idx < loop.core.h3slots.len and loop.core.h3slots[idx].gen == m.gen:
        let slot = addr loop.core.h3slots[idx]
        loop.releasePin(idx, pkAwait, m.stream)
        if slot.closeReq and slot.totalPins == 0: loop.h3FreeSlot(idx)
        h3Touched = true
  elif int(m.fd) < loop.core.conns.len:
    let c = loop.core.conns.at(int(m.fd))
    if not staleConn(c, m.gen):               # unpin/resume only if alive
      # releasePin's hook covers the deferred close, and also resumes buffered
      # input (e.g. pipelined h1 bytes after an awaitable body). That resume can
      # produce a synchronous response into wbuf; unlike omWsDone/omFileChunk/
      # omHttp this branch never flushed it, so it sat with write interest
      # disarmed until an unrelated event or the idle deadline. Flush it (#240.2).
      if loop.releasePin(c, pkAwait, m.stream) and pendingOut(c) > 0:
        loop.flushOut(c)

when not defined(plainHttp):
  proc applyOutboxH3(loop: Loop, m: OutMsg, h3Touched: var bool) =
    ## Apply one non-blockingDone message on an h3 slot (m.fd < 0).
    let idx = h3SlotOf(m.fd)
    if idx >= loop.core.h3slots.len: return
    let slot = addr loop.core.h3slots[idx]
    # RFC 9220 WebSocket messages use per-stream pinning, not the slot pin.
    # Handle (or, when stale, drop) them entirely before the omHttp pin
    # bookkeeping: a stale ws message must never fall through to unpinH3ThenSkip
    # and steal a pin the slot's *current* occupant took for an in-flight
    # blocking: task (which would let the loop free the slot under that worker).
    if m.kind in {omWs, omWsClose, omWsAbort, omWsDone, omWsOverflow}:
      if not staleH3(slot, m.gen):
        if m.kind == omWsDone:
          # An h3 ws.blocking worker finished: release the per-stream pin and pump
          # the frames buffered while it ran (h3 ws never carries a slot-pin
          # release -- per-stream pinnedByWorker instead).
          doAssert m.release == prNone
          let w = wsConnForH3(addr loop.core, m.fd, m.gen, m.stream)
          if w != nil: loop.resumeWsStream(nil, w)
        elif m.kind in {omWsOverflow, omWsAbort}:
          let w = wsConnForH3(addr loop.core, m.fd, m.gen, m.stream)
          if w != nil:
            if m.kind == omWsAbort: wsMarkAborted(w)
            loop.dropSlowWs(nil, w)
        else:
          let w = wsConnForH3(addr loop.core, m.fd, m.gen, m.stream)
          if w != nil: wsFlushRaw(addr loop.core, nil, w, m.data, m.kind == omWsClose)
        h3Touched = true
      return
    if staleH3(slot, m.gen): return
    if m.kind == omSendFile:
      loop.applySendFile(m)
      h3Touched = true
      return
    if m.kind in {omFileStart, omFileChunk}:
      # The initial read (omFileStart <- serveResolved) holds pkBlocking (it reads
      # request headers -- risk R3: a file-classified release would let input
      # mutate state under it); chunk reads are pkFileChunk.
      doAssert (if m.kind == omFileStart: m.release != prFileChunk
                else: m.release in {prFileChunk, prNone})
      if loop.unpinH3ThenSkip(slot, idx, m.release, m.stream): return
      if m.kind == omFileStart and loop.overtaken(m): return
      loop.applyFileMessage(m)
      h3Touched = true
      return
    # omHttp releases what its task held: prBlocking, prFileChunk, or prNone (an
    # awaitable body's response; its pkAwait rides omBlockingDone). Never
    # prAwait/prWsBlocking, which have their own dedicated carrier messages.
    doAssert m.release notin {prAwait, prWsBlocking}
    if loop.unpinH3ThenSkip(slot, idx, m.release, m.stream): return
    h3Touched = true
    if loop.overtaken(m) or loop.answersOpen(m): return
    if m.answer == akCompressed:
      loop.core.addr.dropRanges(reqKey(m.fd, m.gen, m.stream, m.serial))
    let bodyStart = unpackResponseInto(m.data, loop.unpackCt, loop.unpackHeaders)
    h3Apply(addr loop.core, m.fd, m.gen, m.stream, int(m.code),
            loop.unpackCt, loop.unpackHeaders,
            m.data.toOpenArray(bodyStart, m.data.len - 1))

proc deferBatchFlush(loop: Loop, c: ptr Connection) =
  ## Hold this connection's flush for the rest of the outbox batch, to be released
  ## (and flushed, once) by processOutbox's tail (#333), so a worker's burst of
  ## frames costs one send() rather than one per message. The hold is taken BEFORE
  ## the operation it covers, so the counter and the pending list stay balanced
  ## even if that operation closes the connection. At most one hold (and one list
  ## entry) per connection per batch: `flushHold == 0` identifies the first
  ## message for this connection, since nothing else holds across messages -- a
  ## nested hold (processInput resuming a read batch) is taken and released within
  ## one message.
  if c.flushHold == 0:
    loop.pendingFlush.add (c.fd, c.gen)
    holdFlush(c)

proc applyOutboxConn(loop: Loop, m: OutMsg) =
  ## Apply one non-blockingDone message on an h1/h2 connection (m.fd >= 0).
  if int(m.fd) >= loop.core.conns.len: return
  let c = loop.core.conns.at(int(m.fd))
  if staleConn(c, m.gen): return
  if m.kind == omWs or m.kind == omWsClose:
    # A WebSocket frame from an off-loop sender (already serialized): route to the
    # h1 connection or the h2 stream; the batch's single flush pushes it.
    let w = wsConnForStream(addr loop.core, c, m.stream)
    if w != nil:
      loop.deferBatchFlush(c)
      wsFlushRaw(addr loop.core, c, w, m.data, m.kind == omWsClose)
    return
  if m.kind in {omWsOverflow, omWsAbort}:
    let w = wsConnForStream(addr loop.core, c, m.stream)
    if w != nil:
      if m.kind == omWsAbort: wsMarkAborted(w)
      loop.dropSlowWs(c, w)
    return
  if m.kind == omWsDone:
    # A ws.blocking worker finished: release its pin and resume dispatching frames
    # held back while it ran. stream 0 (h1) holds a pkWsBlocking connection pin;
    # an h2 stream holds the per-stream pin, released by wsResume. Either path can
    # dispatch the next message (and its reply) inline, so hold the flush across
    # it and let the batch tail push everything at once.
    loop.deferBatchFlush(c)
    if m.stream == 0:
      # releasePin's hook covers the deferred close and, when frames are buffered,
      # dispatches the next message; its output rides the batch flush.
      doAssert m.release == prWsBlocking
      if not loop.releasePin(c, pkWsBlocking): return
    else:
      doAssert m.release == prNone
      let w = wsConnForStream(addr loop.core, c, m.stream)
      if w != nil:
        loop.resumeWsStream(c, w)
    return
  # An HTTP/1 response or file message names the request it answers by serial.
  # One whose request has already finished (a late send through a kept handle,
  # from a worker or a thread of the app's own) must not land in the next
  # keep-alive request on this connection (#407). Its pin is still this
  # connection's (gen matched), so the release below runs regardless; only the
  # apply and the pipeline resume are skipped. Taken BEFORE the release, whose
  # input resume may itself advance the connection to a further request.
  let staleReq = m.stream == 0 and c.reqSerial != m.serial
  if m.kind == omSendFile:
    if not staleReq: loop.applySendFile(m)
    return
  if m.kind in {omFileStart, omFileChunk}:
    # Only chunk reads (dispatchNextRead -> omFileChunk) release prFileChunk. The
    # initial read (omFileStart -> serveResolved) reads req headers, so it releases
    # the pkBlocking pin it held (risk R3: never classify it as a file pin).
    # releasePin's hook covers the deferred close and the input resume (draining
    # buffered HTTP/2 frames -- chiefly the peer's WINDOW_UPDATEs a streamed
    # sendFile needs) the moment only file pins, if any, remain.
    doAssert (if m.kind == omFileStart: m.release != prFileChunk
              else: m.release in {prFileChunk, prNone})
    if m.release != prNone:
      if not loop.releasePin(c, pinKindOf(m.release), m.stream): return
    elif c.closeRequested:
      loop.closeConn(c)          # re-defers while other pins remain
      return
    if staleReq or c.state != csActive: return
    if m.kind == omFileStart and loop.overtaken(m): return
    # Several chunks of the same download can land in one outbox batch (the
    # read-ahead keeps one read in flight per stream, and a batch can carry the
    # replies of several streams on this connection). Hold the flush so they cost
    # one send() for the batch rather than one per chunk (#334); the tail below
    # no longer needs its own push, releaseBatchFlushes does it.
    loop.deferBatchFlush(c)
    loop.applyFileMessage(m)
    # The final chunk finished the response: reset and resume the pipeline (the
    # blocking-dispatch path doesn't set awaitingResponse, so finish()'s kick is a
    # no-op here -- mirror the buffered omHttp path explicitly).
    # Only while the connection is still on this message's request: the
    # finish() inside the apply may already have kicked the pipeline on to the
    # next one, and resuming again would reset that request under its handler.
    if m.file.isNil and not staleConn(c, m.gen) and
        (m.stream != 0 or c.reqSerial == m.serial):
      loop.resumeAfterRespond(c, m.stream)
    # Otherwise the batch tail flushes: the write scheduler fills c.wbuf up to
    # respHighWater and stops, and on a fast socket flushOut never hits EAGAIN, so
    # write interest is never armed and no later Write event would drain it. The
    # hold above makes that one send() for every chunk in this batch (#334).
    return
  # omHttp releases what its task held: prBlocking, prFileChunk, or prNone (an
  # awaitable body's response -- its pkAwait rides omBlockingDone -- or a send from
  # a non-task thread). Hook as above; the resume may run just before the apply
  # instead of just after -- one message earlier.
  doAssert m.release notin {prAwait, prWsBlocking}
  if m.release != prNone:
    if not loop.releasePin(c, pinKindOf(m.release), m.stream): return
  elif c.closeRequested:
    loop.closeConn(c)          # connection died while the task ran
    return
  if staleReq or loop.overtaken(m): return
  if not loop.answersOpen(m):
    if m.answer == akCompressed:
      loop.core.addr.dropRanges(reqKey(m.fd, m.gen, m.stream, m.serial))
    let bodyStart = unpackResponseInto(m.data, loop.unpackCt, loop.unpackHeaders)
    applyResponse(addr loop.core, c, m.stream, int(m.code), loop.unpackCt,
                  loop.unpackHeaders,
                  m.data.toOpenArray(bodyStart, m.data.len - 1))
  if staleConn(c, m.gen) or (m.stream == 0 and c.reqSerial != m.serial):
    return                       # a drain callback it fired moved things on
  loop.resumeAfterRespond(c, m.stream)

proc releaseBatchFlushes(loop: Loop): bool {.discardable.} =
  ## One socket write per connection for the whole outbox batch (#333). Each entry
  ## is the one hold deferBatchFlush took for that connection, so dropping it
  ## flushes everything the batch produced there. A connection that died while the
  ## batch was applied resolves to nil (its generation was bumped) and its hold
  ## goes with the slot -- clear() scrubs the counter before it is reused. Runs
  ## even if applying a message raised, so a hold is never leaked onto a live
  ## connection (which would mute its flush hook until the next batch).
  ## A connection that reached its linger close inside the batch (an HTTP/1
  ## Connection: close response resumed there) has already flushed and
  ## half-closed: flushing it again would run beginLingerClose a second time.
  ## Nor is one whose close is deferred behind a worker pin (closeRequested):
  ## closeConn unregistered its fd, and flushOut could arm write interest on
  ## it again (#403); its output goes with the slot, as in flushImpl.
  ##
  ## flushOut runs user code (an HTTP/1 onDrain callback, a WebSocket or HTTP/2
  ## drain resume), and the pump's release runs from run() itself, outside any
  ## per-connection guard: a callback that raises closes its own connection,
  ## as a dispatch error does, rather than ending the loop thread. The list is
  ## cleared even then, so no later connection inherits a stale entry.
  ##
  ## Returns true when a flush ran such user code, which can complete a Future
  ## (a sync onDrain the app turns into one, a resumed h2 producer, a teardown
  ## callback) whose continuation the adapter only queues. The pump's caller
  ## must then not sleep on the wake cap it read before this ran (#421). Exact,
  ## not inferred from the connection's stall state: every site that runs a
  ## drain or teardown callback bumps LoopCore.drainFires (noteDrainFire), and
  ## this compares it across the release. A plain response flushed into a
  ## socket with room, or a flush that only meets EAGAIN again under a client
  ## that is not reading, fires nothing, so the pass keeps its wait. A flush
  ## that raised counts too: the user code it ran may have completed a Future
  ## before the raise.
  let fires = loop.core.drainFires
  var raised = false
  try:
    for (fd, gen) in loop.pendingFlush:
      let c = conn(addr loop.core, fd, gen)
      if c == nil: continue
      try:
        if releaseFlushHold(c) and c.state != csDraining and
            not c.closeRequested and (c.pendingOut > 0 or c.closeAfterFlush):
          loop.flushOut(c)
      except Exception as e:
        # A per-connection bug must never take down the loop thread.
        loop.reportCaught(c, e)
        raised = true
        if c.state != csFree:
          loop.closeConn(c, RequestOutcome.Aborted)
  finally:
    loop.pendingFlush.setLen(0)
  raised or loop.core.drainFires != fires

proc driveWsDue(loop: Loop) =
  ## Settle what a `send`, a flush or a `resumeReading` left to the loop (see
  ## wsQueueDue): drop the WebSockets that are too far behind, close those whose
  ## onDrain raised, call the onDrain of the others whose backlog is gone, and go on
  ## with those whose reading was resumed. And write the handshakes of late accepts.
  if loop.core.wsDue.len == 0: return
  loop.beginPhase()
  let due = takeDue(addr loop.core)
  for i, r in due:
    let w = WsConn(r)
    if i > 0 and loop.phaseOver:           # the rest keep their place
      putBackDue(addr loop.core, due.toOpenArray(i, due.high))
      break
    let c = if w.fd >= 0: conn(addr loop.core, w.fd, w.gen) else: nil
    template gone: bool =
      w.ended or (w.fd >= 0 and
                  (c == nil or c.closeRequested or c.state != csActive))
    if gone: continue
    try:
      if w.flushDue:
        w.flushDue = false
        if c != nil: loop.flushOut(c)
        else: loop.h3FlushPending = true
        if gone: continue
      if wsTurnDue(w):
        loop.beginTurn()
        # Held, or a producer of small messages would pay a send() for each.
        if c != nil: holdFlush(c)
        wsNextTurn(addr loop.core, c, w)
        if c != nil and releaseFlushHold(c) and c.pendingOut > 0: loop.flushOut(c)
        if gone: continue
      if wsOverLimit(addr loop.core, c, w): loop.dropSlowWs(c, w)
      elif w.failDue:
        w.failDue = false
        wsFail(addr loop.core, c, w)
        w.flush(addr loop.core, c, w)
        if c != nil: loop.flushOut(c)
        else: loop.h3FlushPending = true
      elif w.resumeDue and not w.readPaused:
        w.resumeDue = false
        loop.beginTurn()
        if c == nil:
          wsFeed(addr loop.core, nil, w, "")
          loop.h3FlushPending = true
        elif c.h2 != nil:
          loop.deferBatchFlush(c)
          wsFeed(addr loop.core, c, w, "")
        else:
          if c.inputPausePins == 0: loop.processInput(c)
          if c.peerHalfClosed and c.state == csActive:
            loop.endHalfClosed(c, wrote = true)
          if c.state == csActive: loop.sslResumeCheck(c)
      if wsSettles(w) and not gone:          # the answers to a client that closed
        wsSettle(addr loop.core, c, w)
        w.flush(addr loop.core, c, w)
        if c != nil: loop.flushOut(c)
        else: loop.h3FlushPending = true
    except Exception as e:       # a callback raised: as in run()
      reportWsError(addr loop.core, w.fd, w.stream, e)
      if c != nil and c.state != csFree:
        loop.closeConn(c, RequestOutcome.Aborted)
      when not defined(plainHttp):
        if w.fd < 0:
          let h3c = h3ConnOf(addr loop.core, w.fd, w.gen)
          if h3c != nil: h3Fail(h3c)
          loop.h3FlushPending = true
  loop.releaseBatchFlushes()

proc driveResumes(loop: Loop) =
  ## Go on with the connections whose turn was over with onDrain callbacks left to
  ## call: h2ResumeProducers, by way of flushOut, as after a socket drain, or
  ## h3ResumeProducers, whose output leaves with the h3Drive of this pass. One turn
  ## each, and those the phase has no time for keep their place (#478).
  if loop.core.resumes.len == 0: return
  loop.beginPhase()
  let due = move loop.core.resumes           # one cut short again: the next pass
  for i, (fd, gen) in due:
    if i > 0 and loop.phaseOver:
      loop.core.resumes = due[i .. ^1] & loop.core.resumes
      break
    if fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(addr loop.core, fd, gen)
        if h3c == nil: continue
        loop.beginTurn()
        try: h3ResumeProducers(h3c)
        except Exception as e:
          reportWsError(addr loop.core, fd, 0, e)
          h3Fail(h3c)
      continue
    let c = conn(addr loop.core, fd, gen)
    if c == nil or c.h2 == nil: continue      # closed: that has called the rest
    h2Conn(c).resumeCut = false
    loop.beginTurn()
    try: loop.flushOut(c)
    except Exception as e:                    # as in driveTurns
      loop.reportCaught(c, e)
      if c.gen == gen and c.state != csFree:
        loop.closeConn(c, RequestOutcome.Aborted)

proc dropFailed(loop: Loop, m: OutMsg, h3Touched: var bool) =
  ## Applying `m` raised. That is user code: a handler, body sink or message
  ## callback run when the release of the message's pin resumed the connection's
  ## input (so the pin itself is already settled). Close that connection, as
  ## run() does for a read that raises.
  try:
    if m.fd < 0:
      when not defined(plainHttp):
        let h3c = h3ConnOf(addr loop.core, m.fd, m.gen)
        if h3c != nil: h3Fail(h3c)
        h3Touched = true
    else:
      let c = conn(addr loop.core, m.fd, m.gen)
      if c != nil: loop.closeConn(c, RequestOutcome.Aborted)
  except Exception: discard

proc chooseAdapter(loop: Loop) {.inline.} =
  ## Before code of the application's that may use async outside of any handler. A
  ## program with one adapter has done this as the loop started.
  if asyncAdapters > 1: installAsync(addr loop.core)

proc runHook(loop: Loop, hook: LoopHook, name: string) =
  ## A hook of the application's that must not end the loop.
  if hook == nil: return
  loop.chooseAdapter()
  try: hook(LoopHandle(core: addr loop.core))
  except Exception as e: opLog(hookError(name, e))
  loop.noWait = true

proc runTask(loop: Loop, m: OutMsg) =
  ## A task posted to this loop (loops.post).
  loop.chooseAdapter()
  try: cast[TaskRun](m.buf)(m.user, run = true)
  except Exception as e: opLog(hookError("a task posted to event loop " &
                                         $loop.core.id, e))

proc startLoop(loop: Loop) =
  ## Run onLoopStart and report to the start() that waits for it.
  let hook = loop.settings.onLoopStart
  var err: ref Exception
  if hook != nil:
    loop.chooseAdapter()
    try: hook(LoopHandle(core: addr loop.core))
    except Exception as e: err = e
    loop.noWait = true
  loop.started = err == nil
  loop.gate.arrive(if err == nil: "" else: hookError("onLoopStart", err))
  loop.gate = nil
  if err != nil: raise newException(CatchableError, hookError("onLoopStart", err))

proc runEvents(loop: Loop) {.gcsafe.}

proc endRequests(loop: Loop) =
  ## The loop dies: every request it still has is over.
  for c in loop.core.conns.slots:
    if c.state != csFree and c.fd >= 0:
      endAllH1(addr loop.core, c, RequestOutcome.Aborted)
      if c.h2 != nil: h2EndAll(c, RequestOutcome.Aborted)
  when not defined(plainHttp):
    for slot in loop.core.h3slots:
      if slot.conn != nil: h3EndAll(H3Conn(slot.conn), RequestOutcome.Aborted)

proc stopLoop(loop: Loop, dying = false) =
  ## The end of the application's work on this loop: from here `post` refuses, what
  ## it had accepted runs, `req.blocking` results that are in arrive, its last
  ## requests are reported, and then onLoopStop runs (not after an onLoopStart that
  ## failed). Both of run's exits come here, with the selector and the async
  ## dispatcher still in place.
  for m in sealOutbox(loop.core.outbox):
    if m.kind == omTask: loop.runTask(m)
    # A dying loop's: the handler that waits goes on in the adapter's teardown. A
    # worker still on such a task keeps the box for good. What is in it was made on
    # this thread, which will be gone, and only it could free that.
    elif m.kind == omBlockingDone: loop.completeBlocking(m)
  if dying:
    try: loop.endRequests()
    except Exception: discard            # the hook is still due
  loop.runEvents()
  if not loop.started: return
  loop.started = false
  loop.runHook(loop.settings.onLoopStop, "onLoopStop")

proc processOutbox(loop: Loop) =
  ## Apply worker-produced responses: unpin, write out, resume parsing. Each
  ## message is dispatched to a per-transport handler (see applyBlockingDone /
  ## applyOutboxH3 / applyOutboxConn), which enforces the stale-generation
  ## invariant before any pin bookkeeping.
  loop.outboxScratch.setLen(0)
  drain(loop.core.outbox, loop.outboxScratch)
  var h3Touched = false
  try:
    for m in loop.outboxScratch.mitems:
      # One guard for every kind: the rest of the batch still has pins to
      # release and responses to deliver.
      loop.beginTurn()
      try:
        if m.kind == omWs: loop.core.outbox.noteApplying(m)
        if m.kind == omTask:
          loop.runTask(m)
          h3Touched = true         # it may have written to any stream
        elif m.kind == omBlockingDone:
          loop.applyBlockingDone(m, h3Touched)
        elif m.fd < 0:
          when not defined(plainHttp):
            loop.applyOutboxH3(m, h3Touched)
        else:
          loop.applyOutboxConn(m)
      except Exception as e:
        reportWsError(addr loop.core, m.fd, m.stream, e)   # see reportCaught
        loop.dropFailed(m, h3Touched)
  finally:
    # A flush here that completes a Future needs no pumpOwed: processOutbox runs
    # from the selector's event branch, ahead of this iteration's pump, which
    # runs the continuation and computes a fresh wake cap (#421).
    loop.releaseBatchFlushes()
    loop.core.outbox.noteApplied()
  # Recycle every sendFile read buffer from this batch back to the pool -- once,
  # here, so a buffer is returned exactly once whether its stream was alive (the
  # data was copied above) or the connection had died (the data is discarded).
  # The messages stay in the scratch buffer until the next batch, which may be
  # long in coming: let go of their files now.
  for m in loop.outboxScratch.mitems:
    if m.kind == omFileChunk and m.buf != nil:
      loop.core.chunkPool.chunkReturn(m.buf)
    m.file = FileSource()
  when not defined(plainHttp):
    if h3Touched and loop.udpFd >= 0:
      loop.h3Drive()             # flush unpinned conns, dispatch new work

when defined(linux):
  var TIOCOUTQ {.importc, header: "<sys/ioctl.h>".}: culong
elif defined(macosx):
  var SO_NWRITE {.importc, header: "<sys/socket.h>".}: cint

proc unsentInKernel(fd: int32): int =
  ## Bytes in the socket's send queue the peer has not acknowledged; -1 if the
  ## platform does not say.
  var n: cint = 0
  when defined(linux):
    if ioctl(cint(fd), TIOCOUTQ, addr n) == 0: return int(n)
  elif defined(macosx):
    var size = SockLen(sizeof(n))
    if getsockopt(SocketHandle(fd), SOL_SOCKET, SO_NWRITE, addr n,
                  addr size) == 0: return int(n)
  -1

proc sweepWsPing(loop: Loop, c: ptr Connection) =
  ## A WebSocket has been idle: send a keepalive ping and wait for any
  ## frame (pong or data) until the pong deadline, after which the peer is
  ## treated as gone.
  if c.ws == nil:
    loop.closeConn(c)
    return
  wsAppendPing(c)
  c.setDeadline(loop, dkWsPong)
  loop.flushOut(c)
  if c.state == csActive and c.ws != nil:    # what is taken counts from here
    discard wsReads(c, WsConn(c.ws), unsentInKernel(c.fd))

const stallCreditGapSec = 2'i64
  ## A tick gap of at least this many seconds means the loop thread missed a
  ## whole second of sweeps it owed, i.e. it did not run -- see creditStall. One
  ## second of slack is normal (the selector waits up to 1 s, and the tick is at
  ## the *end* of an iteration), so only a larger gap counts.

proc creditStall(loop: Loop, gap: int64) =
  ## The loop thread went `gap` seconds without a tick: it was descheduled (an
  ## oversubscribed host, which is the common case), or one dispatch blocked it.
  ##
  ## Every deadline here is an absolute monotonic stamp (setDeadline), and
  ## sweepTimeouts only runs once a second, so without this the first sweep
  ## after a stall fires *every* deadline that fell inside the gap, all in one
  ## pass -- and it fires them at peers that did nothing wrong. Worse, the phase a
  ## connection happens to be in decides what the peer sees: a connection still
  ## in its TLS handshake is reset with no alert (closeConn skips tlsShutdown
  ## while handshaking), an h2 connection is closed with no GOAWAY, and an
  ## in-flight request or response is truncated. From the client that is an
  ## unexplained connect failure, "server disconnected", or a read/write error on
  ## a server that is otherwise perfectly healthy -- which is exactly what the
  ## stress soaks saw on an oversubscribed host. Measured there (h2, 14 loop
  ## threads, host load ~20): in one 60 s window the threads missed ticks by 2, 3,
  ## 4, 5, 6, 7, 8, 10, 11, 12, 15, 16, 18, 19, 20, 23, 25, 27, 28 and 33 seconds
  ## -- against a headerTimeout of 10 s guarding every handshake, a wsPongTimeout
  ## of 10 s, and a bodyTimeout of 30 s.
  ##
  ## So credit the time we were away: push the armed deadlines out by it. The
  ## timeouts then measure what they exist to measure -- a peer that has gone
  ## quiet while we were able to serve it -- rather than the host's scheduler.
  ## They are all still finite and still absolute, so a peer that stays silent
  ## after the loop recovers is reaped one gap later, and a slowloris gains only
  ## the time the server was unable to serve anyone at all.
  for c in loop.core.conns.slots:
    if c.state == csFree: continue
    # At most a whole timeout from now: one may have been set since the stall.
    if c.deadline != 0:
      c.deadline = min(c.deadline + gap, deadlineIn(loop.timeoutOf(c.dlKind)))
    if c.writeDeadline != 0:
      c.writeDeadline = min(c.writeDeadline + gap,
                            deadlineIn(loop.settings.writeTimeout))
    c.stall.credit(gap)
    if c.quietSince != 0: c.quietSince += gap
    h2CreditStall(c, gap)
    if c.h2 != nil and h2Conn(c).headAt != 0: h2Conn(c).headAt += gap
  when not defined(plainHttp):
    for i in 0 ..< loop.core.h3slots.len:
      let slot = addr loop.core.h3slots[i]
      if slot.conn == nil: continue
      h3CreditUploads(H3Conn(slot.conn), gap)
      if slot.totalPins == 0: h3CreditStall(H3Conn(slot.conn), gap)
  for r in loop.core.wsIdle:
    wsCreditStall(WsConn(r), gap)   # h2/h3 ws keepalive stamps (h1 rides above)
  for r in loop.core.wsWaits: wsCreditWait(WsConn(r), gap)
  # ngtcp2's idle and loss timers are absolute stamps of the same kind, but they
  # live inside the QUIC stack and are deliberately *not* credited: the only
  # handle on them is the clock the shim hands ngtcp2, ngtcp2 aborts the process
  # if that clock ever goes behind a stamp it already saw, and a credit from here
  # could only push it there -- run() drives h3 before it ticks, so the drive that
  # followed this stall has already stamped ngtcp2 with the full elapsed time. h3
  # keeps a stalled-on connection by widening the window and PINGing instead; see
  # ngNowNs in the ngtcp2 backend.

when not defined(plainHttp):
  proc sweepH3Stalls(loop: Loop) =
    ## headerTimeout, responseTimeout, bodyTimeout and keepAliveTimeout over HTTP/3:
    ## requests that stand still, connections without any, and the HTTP/3 side of
    ## h2SweepStall. QUIC's idle timeout does not end such a connection: our own
    ## keep-alive PINGs, which the client's stack answers by itself, hold it open.
    let limit = loop.settings.bodyTimeout
    if loop.udpFd < 0: return
    var acted = false
    for i in 0 ..< loop.core.h3slots.len:
      let slot = addr loop.core.h3slots[i]
      if slot.conn == nil: continue
      if loop.settings.headerTimeout > 0:
        case h3SweepHeads(H3Conn(slot.conn), loop.core.nowSec,
                          loop.settings.headerTimeout, slot.holding)
        of ssNone: discard
        of ssReset: acted = true
        of ssClose:
          acted = true
          if slot.totalPins == 0:              # else its tasks' streams are over
            loop.h3FreeSlot(i)
            continue
      if loop.settings.responseTimeout > 0 and
          h3SweepUnanswered(H3Conn(slot.conn), slot.held, loop.core.nowSec,
                            loop.settings.responseTimeout):
        acted = true
      if loop.settings.keepAliveTimeout > 0 and
          h3SweepIdle(H3Conn(slot.conn), loop.core.nowSec,
                      loop.settings.keepAliveTimeout, slot.totalPins > 0):
        acted = true
        continue
      if h3SweepWithheld(H3Conn(slot.conn)): acted = true
      if limit <= 0: continue
      # Pinned or not: it ends single streams, as a client's reset does, and what
      # the workers do for other requests must not suspend it.
      if h3SweepUploads(H3Conn(slot.conn), loop.core.nowSec, limit, slot.holding):
        acted = true
      if slot.totalPins > 0:
        slot.stallSkipped = true               # conn is not ours to touch now
        continue
      if slot.stallSkipped:                    # nobody looked meanwhile: start over
        slot.stallSkipped = false
        H3Conn(slot.conn).stall.since = 0
      case h3SweepStall(H3Conn(slot.conn), loop.core.nowSec, limit)
      of ssNone: discard
      of ssReset: acted = true
      of ssClose:
        loop.h3FreeSlot(i)
        acted = true
    if acted: loop.h3Drive()       # their CONNECTION_CLOSE or RESET_STREAM

proc noteWriteDrain(loop: Loop, c: ptr Connection) =
  ## The socket turns writable only once a good part of its send buffer (which
  ## can be megabytes) has drained, so a slow client may read all through
  ## writeTimeout without it taking another byte from us. What the client's
  ## kernel has acknowledged tells the two apart: a send queue that shrinks is a
  ## client that reads. One that does not read fills its receive buffer, and the
  ## queue then stays as it is, whatever it sends us meanwhile.
  let queued = unsentInKernel(c.fd)
  if queued < 0: return                    # unknown: only the socket's word then
  if c.writeQueued > queued + 1:
    c.writeDeadline = deadlineIn(loop.settings.writeTimeout)
  c.writeQueued = queued + 1

proc sweepH2(loop: Loop, c: ptr Connection): bool =
  ## The timeouts of an HTTP/2 connection that `c.deadline` does not hold. False if
  ## one of them ended the connection.
  let now = loop.core.nowSec
  let h2 = h2Conn(c)
  if loop.settings.headerTimeout > 0 and h2.headAt != 0:
    if c.inputPausePins > 0:
      h2.headAt = now + 1          # the rest of it may be here, unread
    elif now - h2.headAt > loop.settings.headerTimeout:
      loop.closeWithGoaway(c, errNoError)
      return false
  if loop.settings.responseTimeout > 0 and
      h2SweepUnanswered(c, now, loop.settings.responseTimeout):
    loop.flushOut(c)
    if c.state != csActive: return false
  if h2SendHeld(c):
    loop.flushOut(c)
    if c.state != csActive: return false
  if h2SweepWithheld(c):
    loop.flushOut(c)
    if c.state != csActive: return false
  if loop.settings.bodyTimeout > 0:
    if c.inputPausePins > 0:
      c.stall.since = 0            # a WINDOW_UPDATE may sit unread: start over
      return true
    # Does the client keep its window shut on a response (#236)? Asked from the
    # sweep, as the stall can begin outside the input path: a streamed sendFile
    # parks its bytes from the outbox.
    if h2BlockedOnPeerWindow(c):
      let queued = unsentInKernel(c.fd)
      if queued >= 0: c.stall.noteDelivered(queued)
    case h2SweepStall(c, now, loop.settings.bodyTimeout)
    of ssNone: discard
    of ssReset:
      loop.flushOut(c)
      if c.state != csActive: return false
    of ssClose:
      loop.closeWithGoaway(c, errNoError)
      return false
  true

proc leftOver(loop: Loop, c: ptr Connection): bool =
  ## An HTTP/1 request that is not answered in full, of a client that has closed its
  ## side: that may still be reading, or be gone, and then nothing else would end the
  ## request. Nor can we know whether somebody holds the response to write on. So it
  ## gets writeTimeout from the last byte, and until its first one a responseTimeout
  ## that is longer. Not while its handler or a worker is at
  ## work or its body is awaited, nor for events, which may be hours apart. An onDrain
  ## is no reason to wait: with nothing queued it is called, and could have written.
  if not c.peerHalfClosed or not c.leftOpen or c.ws != nil or c.state != csActive or
      loop.settings.writeTimeout <= 0: return false
  let written = c.stall.taken + c.pendingOut
  if c.quietSince == 0 or written != c.quietAt or c.pendingOut > 0 or
      (c.rs.respStreaming and c.eventStream) or c.totalPins > 0 or
      c.rs.onBodyCb != nil or
      loop.core.addr.futuresOf(reqKey(c.fd, c.gen, 0, c.reqSerial)) > 0:
    c.quietAt = written
    c.quietSince = loop.core.nowSec
    return false
  let patience = if c.rs.responded: loop.settings.writeTimeout
                 else: max(loop.settings.writeTimeout, loop.settings.responseTimeout)
  loop.core.nowSec - c.quietSince > patience

proc sweepTimeouts(loop: Loop) =
  for c in loop.core.conns.slots:
    if c.state == csFree: continue
    if c.writeDeadline != 0: loop.noteWriteDrain(c)
    if c.writeDeadline != 0 and c.writeDeadline <= loop.core.nowSec:
      # Output pending but the socket stayed unwritable past writeTimeout: a
      # slow/stalled reader. Close regardless of the request deadline (which is
      # 0 for a mid-stream or active-h2 connection).
      loop.closeConn(c, RequestOutcome.Aborted)
      continue
    if loop.leftOver(c):
      if c.rs.responded: loop.closeConn(c)
      else:                          # as for responseTimeout: it may be reading
        loop.respondError(c, Http503)
        loop.flushOut(c)
      continue
    if c.h2 != nil and c.state == csActive and not loop.sweepH2(c): continue
    if (c.deadline == 0 or c.dlKind == dkBody) and c.state == csActive and
        c.h2 != nil and c.inputPausePins == 0:
      # Re-derive the policy where the last inbound event may have left it stale.
      # The last stream can end outside the input path, a WebSocket the
      # application closed or the keepalive reaped being the usual one, and the
      # connection must then become idle rather than untimed; and a body deadline
      # can outlive the request it was armed for (answered early, from a worker
      # or a continuation) and must not take the WebSockets left on the
      # connection with it (#436).
      #
      # Same predicate h2Input uses, so this can arm nothing that an inbound
      # frame would not have armed; it just does not need one.
      let dk = h2Deadline(c)
      if c.deadline == 0 or dk != c.dlKind: c.setDeadline(loop, dk)
    if c.dlKind == dkBody and c.deadline != 0 and c.rs.reqStreaming and
        (c.owesPrompt or c.declinedBody):
      # The handler has not asked for the body yet (it may be checking a token
      # first), or never will, so the client is not late with it: bodyTimeout
      # starts at the 100.
      c.setDeadline(loop, dkBody)
    if c.dlKind == dkResponse:
      # Over once a response has begun: it may be streamed for as long as it moves
      # (writeTimeout). While a worker has the request the time starts over, as that
      # cannot be stopped and may well take long (#457).
      if c.rs.responded: c.deadline = 0
      elif c.totalPins > 0: c.setDeadline(loop, dkResponse)
    if c.dlKind == dkWsPong and c.deadline != 0 and c.ws != nil:
      # The time for the answer starts over as long as output moves and the ping is
      # behind it: a slow client has that to read first. One that takes nothing is
      # not helped by this (#509).
      let w = WsConn(c.ws)
      let arriving = w.wsPingArriving        # before wsReads looks again
      if wsReads(c, w, unsentInKernel(c.fd)) and arriving:
        c.setDeadline(loop, dkWsPong)
    if c.deadline == 0 or c.deadline > loop.core.nowSec:
      continue
    if c.dlKind == dkIdle and c.pendingOut > 0:
      # Not idle: a response is still being written, however long that takes a slow
      # client. writeTimeout ends one that takes nothing, and flushOut starts the
      # idle time once it is through.
      continue
    if c.dlKind == dkIdle and c.h2 != nil and h2Conn(c).headAt != 0 and
        loop.settings.headerTimeout > 0:
      continue                       # a request is arriving: headerTimeout has it
    if c.dlKind == dkWsPing:
      loop.sweepWsPing(c)          # idle: ping, then wait for the pong
    elif c.dlKind == dkResponse:
      # A deferred/async response never arrived within responseTimeout: answer
      # 503 and close instead of hanging. So for a request that waited as long to
      # be started (pipeHeld). A late response arriving afterward is
      # dropped by the generation check on the (by then torn-down) connection.
      loop.respondError(c, Http503)
      loop.flushOut(c)
    elif c.dlKind == dkBody and c.state == csActive and c.h2 != nil and
        (c.inputPausePins > 0 or h2BodyStillMoving(c)):
      # Paused, it is the server that is not reading.
      c.setDeadline(loop, dkBody)
      h2BodyDeadlineArmed(c)
    elif c.dlKind == dkWsPong and c.ws != nil and c.state == csActive:
      # No answer to the ping. The client may be there all the same, so it is told
      # why, as over h2 and h3 (wsSweepIdle), but not waited for: with output stuck
      # the close frame would be behind that (#589).
      let w = WsConn(c.ws)
      wsFail(addr loop.core, c, w)
      wsFlushH1(addr loop.core, c, w)
      loop.flushOut(c)
      if c.state == csActive and c.pendingOut > 0:
        loop.closeConn(c, RequestOutcome.Aborted)
    else:
      # An h2 connection gets a GOAWAY(NO_ERROR) first so the client can tell this
      # server-side timeout from a network fault and retry what was never processed
      # (#342).
      loop.closeWithGoaway(c, errNoError)

proc sweepWsIdle(loop: Loop) =
  ## Per-stream WebSocket keepalive for h2/h3 (h1 rides the deadline wheel
  ## above). Runs once a second over the tracked WsConns: ping an idle stream,
  ## close an unresponsive one, reset one that will not take a close, and drop
  ## finished ones from tracking.
  ##
  ## The list is taken off the core first: the callbacks run here may accept
  ## another WebSocket, which adds to it.
  if loop.core.wsIdle.len == 0: return
  let tracked = move loop.core.wsIdle
  var survivors: seq[RootRef]
  var h3Touched = false
  for r in tracked:
    let w = WsConn(r)
    # h2 ws (fd >= 0) needs its Connection to flush; h3 ws (fd < 0) reaches the
    # stream through the WsConn. A vanished h2 connection means the ws is gone.
    let c = if w.fd >= 0: conn(addr loop.core, w.fd, w.gen) else: nil
    if w.fd >= 0 and c == nil: continue
    if c != nil and c.inputPausePins > 0:
      # Input is paused behind blocking: work, so a pong or a WINDOW_UPDATE would
      # sit unread in rbuf and the peer be reaped for our own silence. Start over
      # once it is read again.
      wsRestartIdle(addr loop.core, w)
      survivors.add r
      continue
    if w.fd < 0: h3Touched = true
    var held = false
    # Only then is there a clock that this could stop.
    let watched = c != nil and (w.pingSent or w.isClosing)
    if c != nil:
      let arriving = w.wsPingArriving        # as in sweepTimeouts
      let reads = watched and wsReads(c, w, unsentInKernel(c.fd))
      held = h2WsHeld(c, w, reads) or (reads and arriving)
    else:
      when not defined(plainHttp): held = h3WsHeld(w)
    try:
      if wsSweepIdle(addr loop.core, c, w, held) == wsCloseStalled:
        if c != nil: h2WsAbort(c, w.stream)
        else:
          when not defined(plainHttp): h3WsAbort(w)
      if c != nil and pendingOut(c) > 0:
        loop.flushOut(c)           # push the ping / close DATA to the socket
      if w.pingSent and not watched and c != nil and c.state == csActive:
        discard wsReads(c, w, unsentInKernel(c.fd))    # it counts from here
    except Exception as e:         # an onDrain raised: nothing guards the tick
      loop.reportCaught(c, e)
      if c != nil and c.state != csFree:
        loop.closeConn(c, RequestOutcome.Aborted)
    if not w.ended: survivors.add r
  loop.core.wsIdle.add survivors
  when not defined(plainHttp):
    if h3Touched and loop.udpFd >= 0:
      loop.h3Drive()

proc sweepWsWaits(loop: Loop) =
  ## Once a second: give up what a WebSocket has kept for too long.
  if loop.core.wsWaits.len == 0: return
  let waiting = move loop.core.wsWaits
  for r in waiting:
    if not wsWaitOver(addr loop.core, WsConn(r)): loop.core.wsWaits.add r

proc applyQuicReload(loop: Loop) =
  ## Loop thread: apply a pending QUIC certificate reload to this loop's shim
  ## engine. The shim builds a replacement context and swaps it in, so new h3
  ## handshakes present the new cert and in-flight ones keep theirs. A failed
  ## reload keeps the running cert and is logged with its reason (not silently
  ## dropped); the generation is consumed either way, so a permanently-bad cert
  ## does not spin -- the operator fixes the files and re-issues the reload.
  when not defined(plainHttp):
    if loop.quicReload == nil or loop.udpFd < 0: return
    var req: CertReloadRequest
    let gen = pendingCertReload(cast[ptr CertReload](loop.quicReload),
                                loop.quicReloadSeen, req)
    if gen != loop.quicReloadSeen:
      # All of what the TCP listener serves, as the bytes it was made of (see
      # requestCertReload): no file is read again here (#353), and a reloadTls(sni =
      # ...) override replaces the engine's per-host set, hosts included (#356).
      var ok = false
      var why = ""
      var certs: seq[H3SniCert]          # the default one, then those of the hosts
      try:
        certs.add toH3SniCert(SniCert(material: move req.material))
        for e in req.sni.mitems: certs.add toH3SniCert(move e)
        ok = ngReloadCert(certs[0], certs.toOpenArray(1, certs.high), req.clientCa)
        if not ok: why = ngLastError()
      except CatchableError as err:
        ok = false
        why = err.msg
      for c in certs.mitems:
        wipe c.certPem
        wipe c.keyPem
        wipe c.pkcs12
        wipe c.keyPassword
      if not ok:
        # The reason comes from the shim (makeCtx's own diagnosis, or the
        # per-host context that refused to build), so the operator learns what
        # was wrong instead of only that something was (#352).
        opLog("HTTP/3 certificate reload failed (" &
              (if why.len > 0: why else: "unknown reason") &
              "); keeping the current certificate and client CA on this loop")
      loop.quicReloadSeen = gen

proc tick(loop: Loop) =
  let now = monoSec()
  loop.core.nowSec = now
  if now > loop.sweptSec:
    let gap = now - loop.sweptSec
    loop.sweptSec = now
    loop.refreshDate()
    if gap >= stallCreditGapSec:
      # We did not run for `gap` seconds; only the last of them is time the
      # deadlines should be charged for (see creditStall).
      loop.creditStall(gap - 1)
    loop.sweepTimeouts()
    when not defined(plainHttp): loop.sweepH3Stalls()
    loop.sweepWsIdle()
    loop.sweepWsWaits()
    loop.applyQuicReload()
    if loop.acceptSuspendedUntil != 0 and now >= loop.acceptSuspendedUntil and
        loop.listenFd >= 0 and not loop.draining:
      # The accept() backoff (suspendAccept) elapsed: re-arm the listener. If
      # fds are still exhausted the next accept() re-suspends it for another spell.
      try:
        loop.selector.registerHandle(loop.listenFd, {Event.Read}, fkListen)
        loop.acceptSuspendedUntil = 0
      except CatchableError:
        loop.acceptSuspendedUntil = now + 1   # retry next tick

# --- graceful shutdown ------------------------------------------------------

proc activeH3Conns(loop: Loop): int =
  when not defined(plainHttp):
    # Index-based nil check: a `for slot in h3slots` value copy would materialize
    # slot.conn (an ORC ref) on every drainDone poll, racing an h3 worker that
    # holds the same ref. A `!= nil` on the indexed field is a plain pointer read.
    for i in 0 ..< loop.core.h3slots.len:
      if loop.core.h3slots[i].conn != nil: inc result

proc h1InFlight(c: ptr Connection): bool {.inline.} =
  ## An HTTP/1 request has begun and is not finished: it is still arriving, its
  ## head or its body (#430), or the handler has it and the response is owed,
  ## mid-stream, or the body is still streaming in.
  c.awaitingResponse or c.rs.reqStreaming or c.parser.inBody or c.rlen > 0

proc closeDrainingWs(loop: Loop, force = false) =
  ## Graceful shutdown: send every open HTTP/2 and HTTP/3 WebSocket its 1001
  ## (going away) close, as markDrain does for HTTP/1.1 (#437). beginDrain calls
  ## this and drainSweep repeats it, for one that could not be closed yet or was
  ## accepted since; a WebSocket already closing is skipped, so each is sent one
  ## close frame. As on any close the server starts, the stream ends once that
  ## frame has left: only a peer that will not take it (a shut window) lasts
  ## until the grace period runs out.
  ##
  ## One held by a running `ws.blocking:` body waits for it, so the reply the
  ## body is computing still goes out ahead of the close (resumeWsStream closes
  ## it then). So does one whose client has closed and is owed answers. `force` (the
  ## grace period is over) stops waiting. A `blocking:` request on the same
  ## connection holds nothing back: its worker reads a snapshot, never the
  ## connection's state.
  ##
  ## The handles are collected first: a close can end the stream of one, or find the
  ## connection of all gone. close() resolves its handle again, so one that went away
  ## meanwhile is a no-op.
  var open: seq[WebSocket]
  for r in loop.core.wsIdle:
    let w = WsConn(r)
    if not w.isClosing and (force or not (w.pinnedByWorker or w.isHeld)):
      open.add WebSocket(core: addr loop.core, fd: w.fd, gen: w.gen,
                         stream: w.stream)
  if open.len == 0: return
  for ws in open:
    if ws.fd >= 0:
      let c = conn(addr loop.core, ws.fd, ws.gen)
      if c == nil or c.state != csActive: continue
      loop.deferBatchFlush(c)     # one send() for all its WebSockets
      loop.goingAway(c, ws)
    else: loop.goingAway(nil, ws)
  loop.releaseBatchFlushes()

proc markDrain(loop: Loop, c: ptr Connection) =
  ## Signal one TCP connection to finish its in-flight work and close.
  if c.state != csActive: return
  if c.totalPins > 0:
    # A blocking: worker holds this connection. It stays counted (connCount > 0)
    # so the loop will not exit; drainSweep closes it once the worker unpins. The
    # client hears of it now: an HTTP/1 response announces the close (workers never
    # read the parser), and an HTTP/2 client, whose requests are still taken, must
    # not keep the connection busy until the grace expires.
    if c.h2 != nil:
      c.lingerClose = true               # as in drainSweep
      h2GoawayNotice(c)
      loop.flushOut(c)
    elif c.ws == nil: c.parser.keepAlive = false
    return
  if c.h2 != nil:
    # RFC 9113 6.8 two-step drain: send the GOAWAY(2^31-1) notice so streams
    # already on the wire (and any racing new ones) still complete. An idle
    # connection has nothing in flight, so finalize immediately (GOAWAY notice +
    # real cutoff + close); a busy one keeps going and drainSweep finalizes it
    # once its streams drain.
    h2GoawayNotice(c)
    if h2ActiveStreams(c) == 0:
      h2Goaway(c)                         # final GOAWAY(lastStreamId), then close
      c.closeAfterFlush = true
    loop.flushOut(c)
  elif c.ws != nil:
    # HTTP/1 WebSocket: server-initiated 1001 (going away) close handshake. Not if
    # the client has closed it: that ends by itself once it has its answers.
    if WsConn(c.ws).isHeld: return
    loop.goingAway(c, WebSocket(core: addr loop.core, fd: c.fd, gen: c.gen))
  elif c.h1InFlight:
    # Finish the request, then close: keepAlive = false makes the response's own
    # end do that. Not closeAfterFlush, which means "the response is complete":
    # set here it closed the connection at the first empty write buffer, so a
    # handler between two awaits lost its whole response and a download waiting
    # on its next chunk was cut short (#435).
    c.parser.keepAlive = false
  elif c.pendingOut > 0:
    c.closeAfterFlush = true              # a complete response still in the buffer
    loop.flushOut(c)
  else:
    loop.closeConn(c)                     # idle keep-alive

proc beginDrain(loop: Loop) =
  ## Enter graceful shutdown: stop accepting, tell live connections to finish,
  ## and arm the grace deadline.
  loop.draining = true
  if loop.listenFd >= 0:
    try: loop.selector.unregister(loop.listenFd)
    except CatchableError: discard
    discard posix.close(cint(loop.listenFd))   # free the port for a replacement
    loop.listenFd = -1
  # With the connections still as they were, so that the application can finish
  # its streams, or send a last message ahead of a WebSocket's 1001.
  loop.runHook(loop.settings.onLoopDrain, "onLoopDrain")
  # Ahead of markDrain: a connection whose WebSockets were all it had is then
  # already without streams, and markDrain closes it at once.
  loop.closeDrainingWs()
  for c in loop.core.conns.slots:
    loop.markDrain(c)
  when not defined(plainHttp):
    if loop.servesQuic: ngDrain()
    for i in 0 ..< loop.core.h3slots.len:
      let slot = addr loop.core.h3slots[i]
      # Also to one that a worker holds, as over HTTP/2 (see markDrain).
      if slot.conn != nil: h3Goaway(H3Conn(slot.conn))   # RFC 9114 GOAWAY
  let grace = max(0, loop.settings.shutdownGrace)
  loop.drainDeadline = if grace > 0: deadlineIn(grace) else: loop.core.nowSec

proc monoMs(): int64 = monoNs() div 1_000_000

proc drainDue(loop: Loop): bool =
  ## A stop was requested: has `drainDelay` passed since this loop saw it? Until
  ## then nothing changes for clients, new ones included; only `isDraining` tells.
  if loop.drainAt == 0:
    loop.drainAt = monoMs() + 1000 * int64(min(loop.settings.drainDelay, 1_000_000_000))
  loop.shared.stop.load(moAcquire) == ord(slStopNow) or monoMs() >= loop.drainAt

proc drainSweep(loop: Loop) =
  ## Close connections that finished their in-flight work this iteration.
  loop.closeDrainingWs()
  for c in loop.core.conns.slots:
    if c.state != csActive: continue
    if c.totalPins > 0: continue
      # A pinned connection is not "finished" (a blocking: worker is running).
      # forceCloseAll (deferred) closes it once the worker unpins.
    if c.ws != nil:
      # One accepted since the drain began starts its 1001 close now; a no-op
      # once that was sent.
      loop.markDrain(c)
    elif c.h2 != nil:
      # An h2 connection that has drained its in-flight streams: send the final
      # GOAWAY(lastStreamId) (the real cutoff, if only the notice went out) so a
      # client can retry any request above it, then close.
      #
      # Both GOAWAYs are flushed here. Neither has anything else to push it: with
      # the last response already written, write interest is not armed, so the
      # connection used to sit out the grace period with the final one in wbuf
      # (#437).
      let h2 = h2Conn(c)
      if not h2.drainNoticeSent and not h2.goingAway:
        # Not told when the drain began (it was still in its handshake): send the
        # notice now, or the connection would outlive its last stream until the
        # grace expired (#435). Linger, as below.
        c.lingerClose = true
        loop.markDrain(c)
      elif h2ActiveStreams(c) == 0 and not c.closeAfterFlush:
        h2Goaway(c)                       # a no-op when already sent
        # Linger: the last response may still be in the kernel's send queue with
        # the client's WINDOW_UPDATEs for it unread, and a bare close() then
        # sends a RST that truncates it.
        c.closeAfterFlush = true
        c.lingerClose = true
        loop.flushOut(c)                  # nothing else would send the GOAWAY
    elif not c.h1InFlight and c.pendingOut == 0:
      loop.closeConn(c)                   # h1 became idle after its response
  when not defined(plainHttp):
    for i in 0 ..< loop.core.h3slots.len:
      let slot = addr loop.core.h3slots[i]
      if slot.totalPins > 0: continue        # not finished, as above
      if slot.conn != nil:
        let h3c = H3Conn(slot.conn)
        # Final GOAWAY (once), after beginDrain's notice went out on a prior
        # iteration: completes the RFC 9114 5.2 two-step drain so the peer learns
        # the last-accepted stream id before the connection closes.
        if h3Shutdown(h3c): loop.h3FlushPending = true
        if h3c.h3CloseDue(monoMs()):
          # No in-flight request streams left: close cleanly. The shim flushes
          # the queued final GOAWAY, then emits CONNECTION_CLOSE and reaps the
          # connection, which fires on_conn_close -> the slot is freed. (Freeing
          # the slot here instead would set c->closed immediately and the GOAWAY
          # /CONNECTION_CLOSE would never reach the wire -- the old bug.)
          h3GracefulClose(h3c)
          loop.h3FlushPending = true
    if loop.h3FlushPending and loop.udpFd >= 0:
      # Put the close frames on the wire now rather than after the next wait.
      try: loop.h3Drive()
      except Exception: discard

proc forceCloseAll(loop: Loop) =
  ## Grace expired: drop whatever is still open. A connection still pinned by a
  ## running `blocking:` worker is NOT force-freed here: closeConn / h3FreeSlot
  ## defer its teardown (unregister the fd, keep the slot) until the worker
  ## unpins, because the worker is still reading request state and, for h2/h3,
  ## the protocol object we would free. The run loop keeps spinning (still
  ## processing the outbox) until those pins clear, so we never free a slot or
  ## the loop itself under a worker. Idempotent, so re-calling each tick is fine.
  loop.closeDrainingWs(force = true)      # 1001 even with a ws.blocking: running
  for c in loop.core.conns.slots:
    if c.state != csFree:
      if c.ws != nil and c.state == csActive:
        # The same for an HTTP/1.1 one. Before closeConn, which takes the fd out
        # of the selector and, under a worker's pin, only closes it later: the
        # frame and the FIN leave now. The worker holds a pin and a handle, never
        # the write buffer, so this races nothing.
        loop.goingAway(c, WebSocket(core: addr loop.core, fd: c.fd, gen: c.gen))
      # h2: GOAWAY(NO_ERROR) before the drop, as on the timeout paths. Idempotent
      # (h2Goaway is a no-op once goingAway), so re-calling each tick is fine.
      loop.closeWithGoaway(c, errNoError)
  when not defined(plainHttp):
    if loop.udpFd >= 0 and loop.activeH3Conns > 0:
      # The loop may exit right after this, so pump the close frames out first,
      # then the CONNECTION_CLOSE each freed connection queues. Without the second
      # the peer is left to its idle timeout.
      ngPump()
      for i in 0 ..< loop.core.h3slots.len:
        loop.h3FreeSlot(i)
      ngPump()

proc drainDone(loop: Loop): bool {.inline.} =
  loop.connCount == 0 and loop.activeH3Conns == 0

proc asyncDrained(loop: Loop): bool =
  ## The async half of drainComplete, asked once every connection is gone: the
  ## async adapter must have no pending operations. A `blocking:` worker's
  ## result is delivered via the outbox, which completes the awaiting future and
  ## *then* frees the connection; the future's own continuation is scheduled on the adapter's
  ## dispatcher and runs on a later pump. If we exited on connCount alone, that
  ## in-flight continuation (and the future + blocking box it holds) would be
  ## orphaned at teardown instead of released -- a shutdown-time leak. So keep
  ## pumping until the adapter's watched work drains (its pendingHook reads
  ## false), bounded by a short deadline so a never-completing future can't
  ## wedge shutdown.
  ##
  ## Not the pump's wake cap (pumpCap >= 0): that one also honours timers the
  ## app owns outright, such as a detached heartbeat loop sleeping 10 s, which
  ## no request waits on. Reading the cap held every such server's shutdown for
  ## the whole 3 s deadline (on asyncdispatch, whose pump caps on any timer,
  ## since the adapter existed; on chronos once its pump honoured app timers,
  ## #412).
  ##
  ## `pendingBlockingResults` covers the earlier window too: a void async
  ## `req.blocking` body's `res.send` releases the connection pin one outbox
  ## message before its `omBlockingDone`, so `drainDone` (connection count) can
  ## reach 0 while the completion is still in flight. Waiting for it guarantees
  ## the worker's `onDone` runs -- completing the awaiting future -- before exit,
  ## instead of orphaning the future and its suspended continuation.
  let watched = loop.core.hooks.pendingHook != nil and
                loop.core.hooks.pendingHook()
  if not watched and loop.core.pendingBlockingResults == 0: return true
  if loop.asyncDrainDeadline == 0:
    loop.asyncDrainDeadline = deadlineIn(3)
    return false
  loop.core.nowSec >= loop.asyncDrainDeadline

proc workerTasks(loop: Loop): int =
  ## blocking: tasks queued or running that still refer to this loop's LoopCore.
  if loop.core.pool == nil: 0
  else: cast[ptr WorkerPool](loop.core.pool).tasksFor(addr loop.core)

proc drainComplete(loop: Loop): bool =
  ## Can the drain loop exit? All connections must be gone, the async adapter
  ## drained, and no worker may be on a task of this loop's: a pin covers only
  ## the part of a task up to its first send, and h2/h3 WebSocket tasks take none
  ## on the connection, yet what each still sends is for this loop to deliver or
  ## release (#435). Shutdown gains nothing by exiting earlier: it waits for the
  ## workers as well, under the same hard timeout.
  loop.drainOnWorkers = false
  if loop.core.events.len > 0: return false       # onComplete is still owed
  if loop.core.nextPass.len > 0 or loop.core.slowPass.len > 0: return false
  if not loop.drainDone() or not loop.asyncDrained(): return false
  loop.drainOnWorkers = loop.workerTasks() > 0
  not loop.drainOnWorkers

proc leaveQuic(loop: Loop, abort = false): bool =
  ## This loop is drained: may it close its UDP socket? Only once the server's
  ## other loops are drained too, or the grace period is over. The kernel picks the
  ## socket for a datagram among those bound to the port, so with one fewer it
  ## picks again for every connection, and the other loops would no longer hear
  ## from clients they are still answering.
  ##
  ## Before that it stays for the clients that did not hear of the close (#485):
  ## 3 PTO, which is a few round trips, and a second at most, as after a handshake
  ## that failed it would be three.
  if loop.servesQuic:
    when not defined(plainHttp):
      if not abort and ngClosing() and loop.core.nowSec < loop.drainDeadline:
        if loop.quicLeaveAt == 0: loop.quicLeaveAt = monoMs() + 1000
        if monoMs() < loop.quicLeaveAt: return false
    loop.servesQuic = false
    discard loop.shared.quicLoops.fetchSub(1)
  loop.udpFd < 0 or loop.shared.quicLoops.load <= 0 or
    loop.core.nowSec >= loop.drainDeadline

proc registerAdapterFd(loop: Loop) =
  ## Register the async adapter's dispatcher selector fd (a kqueue or epoll fd)
  ## with the loop's selector for Read (#419). The
  ## dispatcher's own fds are invisible to this selector, so without it a task
  ## parked on the adapter's I/O alone (a detached task reading its own socket,
  ## no timer) ran only when the loop woke for some other reason, up to the 1 s
  ## idle wait later. A kqueue or epoll fd reads ready, level-triggered, while it
  ## holds pending events (nested kqueue checked on macOS), so its readiness
  ## wakes the selector and ioReadyHook has the pump poll it. Called after the
  ## first pump, by when loopThread (server.nim) has created the dispatcher.
  var fd = -1
  try:
    # Below 0 for a dispatcher without a descriptor to watch (chronos on poll).
    # That costs one hook call per loop pass.
    fd = loop.core.hooks.ioFdHook()
  except CatchableError, Defect:
    return
  if fd < 0: return
  try:
    loop.selector.registerHandle(fd, {Event.Read}, fkAdapter)
    loop.adapterFd = fd
  except CatchableError, Defect:
    # Stop asking (-2): an unregistrable fd will not register next pass either.
    # The pump then polls the dispatcher's I/O on every pass and run caps the
    # loop's wait at 5 ms (see run), so that I/O is served within 5 ms, as the
    # pumps' own I/O cap did before #419, rather than on the loop's next
    # unrelated wakeup. The cost is permanent for this loop thread (it never
    # asks again), but it is paid only on this failure path: an idle loop
    # wakes every 5 ms instead of sleeping its full wait.
    loop.adapterFd = -2

proc runEvents(loop: Loop) {.gcsafe.} =
  ## Report the requests that ended (LoopCore.events). What a hook adds waits
  ## for the next pass.
  if loop.core.events.len == 0: return
  let batch = move loop.core.events
  let hook = loop.core.config.onComplete
  for life in batch:
    for cb in life.onGone.mitems:
      noteDrainFire(addr loop.core)      # it may complete a Future (#421), or
                                         # the end of what it captured
      if not life.dropped:
        try: cb()
        except Exception: discard        # reported by onDisconnect's wrapper
      loop.core.addr.letGo cb
    if not life.over: continue
    try:
      {.gcsafe.}:
        cast[proc (info: RequestInfo, env: pointer) {.nimcall.}](
          hook.prc)(life.info, hook.env)
    except Exception as e:
      opLog("onComplete raised " & $e.name & ": " & e.msg)

template contained(body: untyped) =
  ## A sweep over all connections, run outside the event branch's
  ## per-connection guard: a raise for one of them must not end the loop thread.
  ## The sweep resumes on the next pass.
  try: body
  except Exception: discard

proc releaseOnAbort(loop: Loop) =
  ## run's exception exit (#423): release what its normal tail and the drain
  ## would have, each step contained so the exception in flight is the one
  ## runLoopThread reports.
  ##
  ## The application's part comes first (stopLoop), its requests included.
  ##
  ## Then the adapter's teardown, while the selector is still open: its
  ## drain can resume continuations that write a response or re-arm a
  ## connection through it. Then every live connection's fd is closed, so its
  ## client sees a FIN (or a reset) instead of hanging on a socket no thread
  ## serves. A blocking: worker may still be on a task of this loop's. It is not
  ## waited for: all it reads is its own snapshot of the request and the part of
  ## the LoopCore that is never released, the config included, and what it sends
  ## finds the outbox closed (see LoopCore). The same has to hold for a thread of
  ## the application's, which nothing here could wait for. The listeners close
  ## here too, and are set to -1 like beginDrain does, so runLoopThread closes
  ## only the ones a loop never took over (newLoop failed) and never a number
  ## this loop already closed and another thread may have reused.
  contained: loop.stopLoop(dying = true)
  if loop.adapterFd >= 0:
    try: loop.selector.unregister(loop.adapterFd)
    except CatchableError, Defect: discard
    loop.adapterFd = -1
  if loop.core.hooks.teardownHook != nil:      # release the async adapter's dispatcher
    try: loop.core.hooks.teardownHook()
    except CatchableError, Defect: discard
  try:
    for c in loop.core.conns.slots:
      if c.state != csFree and c.fd >= 0:
        discard posix.close(cint(c.fd))
  except CatchableError, Defect: discard
  try: loop.selector.close()
  except CatchableError, Defect: discard
  if loop.listenFd >= 0:
    discard posix.close(cint(loop.listenFd))
    loop.listenFd = -1
  if loop.udpFd >= 0:
    discard loop.leaveQuic(abort = true)
    when not defined(plainHttp): leaveHandover()
    discard posix.close(cint(loop.udpFd))
    loop.udpFd = -1

proc run*(loop: Loop) =
  when not defined(release):
    var auditedSec = 0'i64
  loop.core.threadId = getThreadId()
  loop.core.hooks.kick = kickImpl
  loop.core.hooks.flushHook = flushImpl
  loop.core.hooks.flushNowHook = flushNowImpl
  loop.core.hooks.resumeBodyHook = resumeBodyImpl
  loop.core.hooks.feedBodyHook = feedBodyImpl
  installWsHooks(addr loop.core)   # h2 WebSocket (RFC 8441) stream lookup
  when not defined(plainHttp):
    installH3WsHooks(addr loop.core)   # h3 WebSocket (RFC 9220) stream lookup
  loop.pumpCap = -1
  var keys: array[256, ReadyKey]
  var tailRan = false
  defer:
    if not tailRan:
      # run is leaving on an exception (runLoopThread logs it): still release
      # what the tail and the drain release, or the dispatcher and its tables
      # leak as on any exit before #422, the adapter fd stays registered with a
      # selector nothing closes, and every client of this loop hangs on a
      # socket nothing serves (#423).
      loop.releaseOnAbort()
  loop.startLoop()
  while true:
    if not loop.draining and loop.shared.isDraining and loop.drainDue():
      contained: loop.tick()          # refresh nowSec before arming the deadline
      contained: loop.beginDrain()
    if loop.draining and loop.drainComplete() and loop.leaveQuic():
      break
    var timeoutMs = 1000
    if loop.draining:
      # Check the grace deadline promptly. A worker's task ends without a wakeup
      # when its last message was already applied, so poll for that.
      timeoutMs = if loop.drainOnWorkers: 5
                  elif loop.udpFd >= 0 and
                      (loop.quicLeaveAt != 0 or not loop.servesQuic): 10  # leaveQuic
                  elif loop.activeH3Conns > 0: 20      # h3CloseDue
                  else: 100
    elif loop.drainAt != 0:             # serving out drainDelay
      timeoutMs = int(clamp(loop.drainAt - monoMs(), 1'i64, 1000'i64))
    if loop.pumpCap >= 0:
      # An adapter has pending async operations: bound the wait so
      # timer/IO completions from its dispatcher aren't starved. 0: it has work
      # that is ready now, and 1 ms of sleep per pass would cap its speed.
      timeoutMs = min(timeoutMs, loop.pumpCap)
    if loop.adapterFd == -2:
      # The dispatcher's fd could not be watched (registerAdapterFd): nothing
      # wakes the loop for its I/O, so bound the wait as the pumps did (#419).
      timeoutMs = min(timeoutMs, 5)
    if loop.bodyPausedConns > 0:
      # A streaming read is paused at the read-ahead high-water (recv loop stopped
      # pulling; fd still armed). The async consumer drains from its own queue on
      # the pump; its ack un-pauses the read. But between drained chunks the
      # dispatcher can briefly report no pending operations (pumpCap = -1), which
      # would let the selector block for the full 1s idle wait and stall the drain.
      # Cap the wait so the pump keeps cycling until the consumer catches up.
      timeoutMs = min(timeoutMs, 2)
    when not defined(plainHttp):
      if loop.udpFd >= 0:
        let qt = ngTimeoutMs()
        if qt >= 0:
          timeoutMs = max(1, min(timeoutMs, qt))
      if loop.h3FlushPending: timeoutMs = 0        # runEvents had one send
    if loop.turns.len > 0:
      # Input is waiting where no event announces it, a receive buffer or OpenSSL's:
      # there is nothing to wait for, so do not wait. Without this a body that
      # paused and then resumed stalls until some unrelated event happens to wake
      # the loop (#366).
      timeoutMs = 0
    if loop.core.wsDue.len > 0: timeoutMs = 0     # see driveWsDue
    if loop.core.resumes.len > 0: timeoutMs = 0
    if loop.core.unheld.len > 0: timeoutMs = 0
    if loop.core.nextPass.len > 0: timeoutMs = 0
    if loop.core.addr.isSlow: timeoutMs = min(timeoutMs, loop.core.addr.slowWait)
    if loop.pumpOwed:
      # The last pump's held flushes ran after it computed pumpCap, and one of
      # them may have completed a Future (a WebSocket onDrain turned into one, an
      # h2 producer's drain resume): its continuation is queued with nothing to
      # wake the selector for it, so pump again at once instead of waiting out
      # a cap that predates it, up to the 1 s idle wait (#421).
      timeoutMs = 0
    if loop.core.events.len > 0: timeoutMs = 0     # runEvents owes a report
    if loop.noWait:
      loop.noWait = false
      timeoutMs = 0
    if loop.core.drainKicks.len > 0:
      # A res.onDrain registration (from the async pump, a timer, an onDrain
      # callback) is owed a pass that fires it if the response is already
      # drained, and there may be no fd event left to bring one (#403).
      timeoutMs = 0
    when not defined(plainHttp):
      if loop.quicMorePending:
        # The previous pass hit ngReceive's datagram budget with the UDP socket
        # still readable. Same rule as `turns`: there is known work in hand, so
        # do not sleep on the selector. The point of the budget is to come back
        # here between batches so this iteration's TCP fds get serviced; waiting
        # would undo it (#381).
        timeoutMs = 0
    var n = 0
    try:
      n = loop.selector.selectInto(timeoutMs, keys)
    except IOSelectorsException, OSError:
      continue                 # interrupted by a signal
    var quicWork = false
    inc loop.core.pass
    loop.beginPhase()
    for i in 0 ..< n:
      let key = keys[i]
      if i > 0: loop.beginTurn()
      loop.core.nowSec = monoSec()   # the wait, or the handler before, took time
      if key.fd == loop.wakeFd:
        # A worker's push or a stop request (#418) wrote the outbox's wakeup
        # descriptor. Empty it first (it is level-triggered and would read
        # ready forever), then the queue: see drainWake for why in that order.
        # A stop request finds the queue empty, and the stop flag is read at
        # the top of the next iteration.
        drainWake(loop.core.outbox)
        # Guard like the per-connection block below: a raise while applying a
        # worker response or accepting a connection must never take down the
        # whole loop thread (R11).
        try: loop.processOutbox()
        except Exception as e: loop.reportCaught(nil, e)
        continue
      if key.fd == loop.listenFd:
        try: loop.handleAccept()
        except Exception: discard
        continue
      if key.fd == loop.udpFd:
        quicWork = true
        continue
      if key.fd == loop.adapterFd:
        # The adapter's dispatcher has I/O ready (#419): its pump, at the end
        # of this iteration, polls it. Ahead of the conns guard below, which
        # would read the fd as a connection slot.
        loop.core.hooks.ioReadyHook()
        continue
      if key.fd >= loop.core.conns.len:
        continue
      let c = loop.core.conns.at(key.fd)
      if c.state == csFree:
        continue
      try:
        if c.state == csDraining:
          loop.handleDrain(c)    # read-discard until EOF/deadline, then close
          continue
        if c.awaitingProxy:
          loop.handleProxyHeader(c)   # read the PROXY header before TLS/HTTP
          continue
        when not defined(plainHttp):
          if c.handshaking:
            loop.driveHandshake(c)
            continue
        if Event.Write in key.events:
          when not defined(plainHttp):
            if c.sslReadWantsWrite and not c.turnQueued:
              loop.handleRead(c)     # retry the SSL_read that wanted the write
              if c.state == csFree:
                continue
            if c.ssl != nil:
              # Room in the send buffer means the peer took data. The next
              # SSL_write may use it up on the rest of a record without
              # finishing one, which flushOut cannot tell from no progress.
              c.writeDeadline = 0
          loop.flushOut(c)
          if c.state == csFree:
            continue
        # A peer FIN arrives as Event.Error (kqueue EV_EOF) alongside any
        # buffered request. Read it -- handleRead drains the request, responds,
        # and closes gracefully on the EOF -- rather than resetting, which
        # would discard a response the peer half-closed to wait for. One that waits
        # in `turns` is read when its turn comes.
        if Event.Read in key.events or Event.Error in key.events:
          if not c.turnQueued: loop.handleRead(c)
          elif (c.peerHalfClosed or c.readParked) and peerReset(c):
            # Where nothing is read any more kqueue reports each event once, so
            # this one would be missed: the connection of a client that has gone
            # stayed until its last request was answered (#519).
            loop.closeConn(c)
      except Exception as e:
        # A per-connection bug must never take down the loop thread.
        loop.reportCaught(c, e)
        if c.state != csFree:
          loop.closeConn(c, RequestOutcome.Aborted)
    # Connections with input that no event announces. Anything queued after this
    # point (an ack from the async pump, a worker unpinning) rides the next pass,
    # which does not wait.
    loop.driveUnheld()
    loop.driveTurns()
    loop.driveWsDue()
    # Fire the res.onDrain registrations that are already drained (#403). Ahead
    # of h3Drive, so what a resumed h3 producer writes goes out this pass, and of
    # the pump, so a res.drained() it completes resumes its handler this pass.
    loop.driveResumes()
    let resumed = runDrainKicks(addr loop.core)
    runNextPass(addr loop.core)
    runSlow(addr loop.core, runDrainKicks)
    when not defined(plainHttp):
      # Drive QUIC on datagrams, timer expiry, and every wakeup: the stack owns
      # its own retransmission/idle timers.
      if loop.udpFd >= 0:
        discard quicWork
        try: loop.h3Drive()
        except Exception as e: loop.reportCaught(nil, e)
    if loop.adapterFd == -2:
      loop.core.hooks.ioReadyHook()   # unwatchable dispatcher: poll it anyway
    if loop.core.hooks.pumpHook != nil:
      # Pump at the end of the iteration so callbacks scheduled while
      # handling this batch (e.g. an await that completed immediately)
      # finish in the same pass instead of after a selector timeout. Flushes
      # are held for the pump and released once it returns, one send() per
      # connection for everything it produced (pumpHold).
      loop.inPump = true
      loop.pumpOwed = false
      # A lone producer may write for a turn. Several, which run one after the other
      # in the pump, get the same small share each (request.turnSpent).
      loop.beginTurn()
      if resumed > 1: loop.core.turnEnds = 0
      try:
        loop.pumpCap = loop.core.hooks.pumpHook()
      finally:
        loop.inPump = false
        if loop.releaseBatchFlushes():
          loop.pumpOwed = true         # pumpCap predates what it ran (#421)
    # Everything below runs after the pump computed pumpCap too: tick()'s
    # timeout sweeps close connections (closeConn fires onClose, a final
    # onBody, a parked onRespDrain) and the tail h3Drive runs the HTTP/3
    # backend's fire sites. A Future one of them completes has its continuation
    # only queued, so compare the drain-fire count across them the way the
    # release does, or the handler waits out the cap (up to the 1 s idle wait)
    # before it resumes. The sweeps run at most once a second, so this adds no
    # spin.
    let firesAfterPump = loop.core.drainFires
    if loop.adapterFd == -1 and loop.core.hooks.ioFdHook != nil:
      loop.registerAdapterFd()
    contained: loop.tick()
    when not defined(release):
      if loop.core.nowSec != auditedSec:   # not contained: a failure must show
        auditedSec = loop.core.nowSec
        loop.checkBodyPause()
        loop.checkParked()
    when not defined(plainHttp):
      # Anything that ran after this iteration's h3Drive (a continuation the
      # async pump resumed, a timeout sweep) may have sent or closed on an h3
      # WebSocket: the frames sit in the QUIC send buffer and flushHook flagged
      # the loop, with nothing left in this iteration to put them on the wire.
      # Drive egress once more rather than stalling them until the next datagram
      # or timer wakes us (#262).
      if loop.h3FlushPending and loop.udpFd >= 0:
        try: loop.h3Drive()
        except Exception as e: loop.reportCaught(nil, e)
    loop.runEvents()
    if loop.core.drainFires != firesAfterPump and
        loop.core.hooks.pumpHook != nil:
      loop.pumpOwed = true             # see firesAfterPump (#421)
    if loop.draining:
      contained: loop.drainSweep()    # close connections that just finished
      if loop.drainComplete() and loop.leaveQuic():
        break
      if loop.core.nowSec >= loop.drainDeadline:
        contained: loop.forceCloseAll() # grace expired: drop the rest
        if loop.drainComplete():
          break
        # What is left waits on blocking: tasks (a pinned connection, whose
        # teardown forceCloseAll deferred, or a task that outlived its own), or
        # briefly on the async adapter. A handler cannot add to them:
        # acquireDispatchPin refuses a closed connection. Keep the loop alive and
        # processing the outbox until the workers finish and unpin, rather than
        # freeing the loop's memory under them (use-after-free). Nim has no safe
        # way to cancel a running thread, so a `blocking:` handler that never
        # returns cannot be reclaimed -- surface it once instead of hanging
        # silently, so the operator can see why shutdown is stuck.
        let stuck = if loop.warnedDrainStuck: 0 else: loop.workerTasks()
        if stuck > 0:
          loop.warnedDrainStuck = true
          opLog("graceful shutdown is waiting on " & $stuck &
            " unfinished blocking: task(s); the loop cannot exit until they " &
            "return (a handler that never returns will block shutdown -- " &
            "blocking: bodies must finish)")
  loop.runEvents()                # onLoopStop comes after the requests' hooks
  loop.stopLoop()
  tailRan = true
  when not defined(plainHttp):
    if loop.udpFd >= 0:
      for i in 0 ..< loop.core.h3slots.len:
        loop.core.h3slots[i].pins.reset()
        loop.h3FreeSlot(i)
      ngEngineFree()              # frees the shim engine (all conns + TLS ctx)
      discard posix.close(cint(loop.udpFd))
  loop.runEvents()                # what forceCloseAll and the h3 slots ended
  if loop.adapterFd >= 0:
    # Out of the loop's selector before teardownHook closes the dispatcher
    # that owns the fd: a closed fd left registered could be reused by the next
    # open and misread as the adapter's.
    try: loop.selector.unregister(loop.adapterFd)
    except CatchableError: discard
    loop.adapterFd = -1
  loop.selector.close()
  loop.core.chunkPool.chunkPoolFree()    # free pooled sendFile buffers (workers joined)
  if loop.listenFd >= 0:                 # beginDrain may have closed it already
    discard posix.close(cint(loop.listenFd))
  if loop.core.hooks.teardownHook != nil:      # release the async adapter's dispatcher
    loop.core.hooks.teardownHook()

type LoopThreadArg* = tuple
  ## Plain-data bundle for starting a loop on its own thread; the Loop
  ## itself is constructed inside the thread (refs never cross threads).
  ## The LoopCore and its outbox are created by the caller, so that a handle to
  ## the loop exists from the start. The loop retires the one, and the caller
  ## closes the other after workers and loops have stopped.
  ##
  ## No refs, the handlers included: the Thread holding this tuple is destroyed by
  ## whichever thread closes the server. ORC keeps its cycle candidates in a
  ## per-thread buffer and an object's place in it on the object, so a decref on
  ## a thread that then ends leaves both pointing into freed memory, and one of
  ## an object the starting thread had registered corrupts that thread's buffer.
  settings: VortexConfig
  handler: RawClosure
  shared: ptr ServerShared   ## see LoopCore: never freed
  listenFd: SocketHandle
  pool: pointer
  core: ptr LoopCore         ## with its `id`, `outbox` and `shared` set
  tls: pointer
  udpFd: SocketHandle
  streamRoute: RawClosure
  quicReload: pointer
  handover: pointer          ## ptr Handover, nil without HTTP/3 or other loops
  onComplete, onError: RawClosure   ## config's hooks; `settings` has them nil
  alive: ptr Atomic[int]     ## shared live-loop counter; decremented when this
                             ## loop thread exits so a timed shutdown can detect a
                             ## loop wedged by a stuck worker (nil = not tracked)
  gate: ptr StartGate        ## start() waiting for the loop and its onLoopStart

proc runLoopThread*(arg: LoopThreadArg) {.thread, gcsafe.} =
  # An unhandled exception escaping a thread proc aborts the whole process.
  # newLoop can raise (fd exhaustion, a QUIC cert that changed since the probe),
  # and run() is defended per-connection but not absolutely; contain both so one
  # loop failing degrades the server instead of killing it. Close this loop's
  # listeners so its share of connections isn't blackholed by a dead listener.
  var loopOwnsFds = false     # the Loop took over the listeners (see except)
  let core = arg.core
  core.config.onComplete = arg.onComplete
  core.config.onError = arg.onError
  core.config.tracksRequests = arg.onComplete.prc != nil or arg.onError.prc != nil
  loopOfThread = core
  guardThread()
  try:
    let loop = newLoop(core, arg.settings, arg.handler, arg.shared,
                       arg.listenFd, arg.pool, arg.tls, arg.udpFd,
                       arg.streamRoute, arg.quicReload, arg.handover)
    loopOwnsFds = true
    loop.gate = arg.gate
    loop.run()
  except CatchableError, Defect:
    opLog("event-loop thread exited on error: " & getCurrentExceptionMsg())
    # Once the Loop exists it owns the listeners: run's exit (releaseOnAbort,
    # or beginDrain before it) closes whichever it still holds, and closing
    # arg's numbers again here could close a descriptor another thread has
    # since been handed under the same number (#423).
    if not loopOwnsFds:
      closeOutbox core.outbox            # first, see startServer
      arg.gate.arrive()                  # this loop is lost, the server serves on
      if arg.listenFd != osInvalidSocket:
        discard posix.close(cint(arg.listenFd))
      if arg.udpFd != osInvalidSocket:
        discard posix.close(cint(arg.udpFd))
  # The Loop and any async-dispatcher state are out of scope now, on both paths.
  forgetReported()
  retireCore(core)
  # Under ORC, a cyclic object decref'd here is only queued in this thread's
  # cycle-root buffer; if the thread exits with it still queued, the process-exit
  # collection on the main thread walks this (now-gone) thread's buffer and
  # crashes. Force the collection here, on the owning thread, so nothing is left
  # for teardown to trip over.
  unguardThread()
  # The WebSocket pump's reused frame buffer is a thread-local; free it here on
  # both paths, since nothing destroys a thread-local when the thread exits.
  wsReleasePumpBuffer()
  # Mark this loop thread as exited last (both the clean and error paths), so a
  # timed shutdown (server.waitFor) knows every loop is truly gone before it
  # joins/frees -- and can detach instead of hang if run() never returned.
  if arg.alive != nil: discard arg.alive[].fetchSub(1, moAcquireRelease)
