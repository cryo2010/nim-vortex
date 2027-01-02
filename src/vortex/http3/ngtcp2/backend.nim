## HTTP/3 backend over ngtcp2 (QUIC) + nghttp3, via the vq_ngtcp2 C++ shim.
## The HTTP/3 implementation for vortex: request.nim and eventloop.nim import it
## as `h3codec`. nghttp3 does the framing/QPACK; this module holds per-request
## state and translates request/response calls to the shim. Loop-thread only
## (one engine per thread). Building HTTP/3 (any non -d:plainHttp build) links
## ngtcp2 + nghttp3 (see transport/ossl_link).

import std/[tables, strutils, json, options, os, atomics, deques]
from std/posix import errno, EMSGSIZE
from std/httpcore import HttpCode, Http413, Http501, Http503, `$`
import ../../clock
import ../../connection
import ../../lifecycle
import ../../fieldrules   # pseudo-header machine shared with the h2 codec
import ../../websocket/codec as wscodec
import ../handover

import ../../transport/ossl_link

# The shim is a C++ TU compiled by the C++ compiler (via {.compile.} on a .cpp),
# while the rest of vortex stays on the C backend -- so no -std on passC (it
# would reach Nim's generated .c files). The ngtcp2/nghttp3/OpenSSL header and
# link flags, the C++ runtime included, come from transport/ossl_link.
{.passC: "-I" & currentSourcePath().parentDir.}
when defined(vortexH3FrameLog):
  # Test-only build knob (tests/test_h3_idle_keepalive.nims): compile the shim's
  # frame-log hook, which counts the QUIC PING frames the server transmits so
  # the keep-alive arming can be pinned from a test (ngPingsSent, #347). It also
  # turns path-MTU discovery off, whose probes are padded PINGs. Off by default:
  # a normal build installs no ngtcp2 log callback and keeps PMTUD.
  {.passC: "-DVQ_FRAME_LOG".}
{.compile: "vq_ngtcp2.cpp".}

# --- shim ABI ---------------------------------------------------------------
type
  VqEngine {.importc, header: "vq_ngtcp2.h", incompleteStruct.} = object
  VqConn {.importc, header: "vq_ngtcp2.h", incompleteStruct.} = object
  VqHeader {.importc, header: "vq_ngtcp2.h", bycopy.} = object
    name: cstring
    name_len: csize_t
    value: cstring
    value_len: csize_t

  OnAccept = proc(user: pointer, conn: ptr VqConn, peerIp: cstring): pointer {.cdecl.}
  OnHeaders = proc(user, connUd: pointer, sid: int64, hdrs: ptr VqHeader, n: csize_t) {.cdecl.}
  OnMalformed = proc(user, connUd: pointer, sid: int64, appErr: uint64) {.cdecl.}
  OnBody = proc(user, connUd: pointer, sid: int64, data: ptr uint8, len: csize_t) {.cdecl.}
  OnStream = proc(user, connUd: pointer, sid: int64) {.cdecl.}
  OnStreamReset = proc(user, connUd: pointer, sid: int64): cint {.cdecl.}
  OnStreamClose = proc(user, connUd: pointer, sid: int64, appErr: uint64) {.cdecl.}
  OnConnClose = proc(user, connUd: pointer) {.cdecl.}
  OnSend = proc(user: pointer, conn: ptr VqConn, data: ptr uint8, len: csize_t,
                peer: pointer, peerLen: csize_t): cint {.cdecl.}
  OnRefused = proc(user: pointer) {.cdecl.}
  OnForeign = proc(user: pointer, loop: cint, data: ptr uint8, len: csize_t,
                   peer: pointer, peerLen: csize_t) {.cdecl.}

  VqCallbacks {.importc, header: "vq_ngtcp2.h", bycopy.} = object
    on_accept: OnAccept
    on_headers: OnHeaders
    on_malformed: OnMalformed
    on_body: OnBody
    on_stream_end: OnStream
    on_stream_reset: OnStreamReset
    on_stream_close: OnStreamClose
    on_stream_writable: OnStream
    on_stream_sent: OnStream
    on_conn_close: OnConnClose
    on_send: OnSend
    on_foreign: OnForeign
    on_refused: OnRefused

  VqSniCert {.importc, header: "vq_ngtcp2.h", bycopy.} = object
    host: cstring
    cert_file: cstring
    key_file: cstring
    cert_pem: cstring
    key_pem: cstring
    key_password: cstring
    pkcs12_file: cstring
    pkcs12: ptr uint8
    pkcs12_len: csize_t

  VqConfig {.importc, header: "vq_ngtcp2.h", bycopy.} = object
    user: pointer
    cb: VqCallbacks
    cert_file: cstring
    key_file: cstring
    cert_pem: cstring
    key_pem: cstring
    key_password: cstring
    pkcs12_file: cstring
    pkcs12: ptr uint8
    pkcs12_len: csize_t
    max_body: uint64
    max_concurrent_streams: uint64
    max_connections: uint64
    max_reset_streams: uint64
    max_field_section_size: cint
    stream_recv_window: uint64
    conn_recv_window: uint64
    tls_cipher_suites: cstring
    max_tls_version: cint
    verify_client: cint
    client_ca_file: cstring
    client_ca_pem: cstring
    sni: ptr VqSniCert
    sni_len: csize_t
    max_idle_timeout_sec: uint64
    handshake_timeout_sec: uint64
    loop_index: cint
    loop_count: cint
    cid_key: ptr uint8
    reset_key: cstring
    local_port: cint

  H3SniCert* = object
    ## Per-host certificate material for the QUIC SNI callback (#374). The same
    ## shape as settings.SniCertEntry; eventloop converts, which keeps this
    ## module free of the settings import like the rest of its parameters.
    host*: string
    certFile*, keyFile*: string
    certPem*, keyPem*: string
    pkcs12File*, pkcs12*: string
    keyPassword*: string

{.push header: "vq_ngtcp2.h", cdecl.}
proc vqEngineNew(cfg: ptr VqConfig): ptr VqEngine {.importc: "vq_engine_new".}
proc vqSocketNoFragments(fd: cint) {.importc: "vq_socket_no_fragments".}
proc vqEngineFree(e: ptr VqEngine) {.importc: "vq_engine_free".}
proc vqEngineReloadCert(e: ptr VqEngine, def, sni: ptr VqSniCert,
  sniLen: csize_t, clientCaPem: cstring): cint {.importc: "vq_engine_reload_cert".}
proc vqEngineLastError(e: ptr VqEngine): cstring {.importc: "vq_engine_last_error".}
proc vqEngineRecv(e: ptr VqEngine, pkt: ptr uint8, len: csize_t, peer: pointer,
  peerLen: csize_t, local: pointer, localLen: csize_t, nowNs: uint64) {.importc: "vq_engine_recv".}
proc vqEngineRecvHanded(e: ptr VqEngine, pkt: ptr uint8, len: csize_t, peer: pointer,
  peerLen: csize_t, nowNs: uint64) {.importc: "vq_engine_recv_handed".}
proc vqEnginePump(e: ptr VqEngine, nowNs: uint64) {.importc: "vq_engine_pump".}
proc vqEngineClosing(e: ptr VqEngine, nowNs: uint64): cint {.importc: "vq_engine_closing".}
proc vqEngineDrain(e: ptr VqEngine) {.importc: "vq_engine_drain".}
proc vqEngineNextExpiry(e: ptr VqEngine, nowNs: uint64): uint64 {.importc: "vq_engine_next_expiry_ns".}
proc vqEngineHandleExpiry(e: ptr VqEngine, nowNs, readNs: uint64) {.importc: "vq_engine_handle_expiry".}
proc vqSubmitResponse(conn: ptr VqConn, sid: int64, status: cint, hdrs: ptr VqHeader,
  n: csize_t, body: ptr uint8, bodyLen: csize_t, fin: cint) {.importc: "vq_submit_response".}
proc vqSubmitHead(conn: ptr VqConn, sid: int64, status: cint, hdrs: ptr VqHeader, n: csize_t) {.importc: "vq_submit_head".}
proc vqStreamWrite(conn: ptr VqConn, sid: int64, data: ptr uint8, len: csize_t): csize_t {.importc: "vq_stream_write".}
proc vqSubmitTrailers(conn: ptr VqConn, sid: int64, hdrs: ptr VqHeader, n: csize_t) {.importc: "vq_submit_trailers".}
proc vqStreamFinish(conn: ptr VqConn, sid: int64) {.importc: "vq_stream_finish".}
proc vqStreamBacklog(conn: ptr VqConn, sid: int64): csize_t {.importc: "vq_stream_backlog".}
proc vqStreamUnacked(conn: ptr VqConn, sid: int64): csize_t {.importc: "vq_stream_unacked".}
proc vqStreamTunnel(conn: ptr VqConn, sid: int64) {.importc: "vq_stream_tunnel".}
proc vqStreamTakeTurns(conn: ptr VqConn, sid: int64) {.importc: "vq_stream_take_turns".}
proc vqConnAcked(conn: ptr VqConn, tunnels: cint): uint64 {.importc: "vq_conn_acked".}
proc vqStreamWindow(conn: ptr VqConn, sid: int64): uint64 {.importc: "vq_stream_window".}
proc vqStreamWriteShut(conn: ptr VqConn, sid: int64): cint {.importc: "vq_stream_write_shut".}
proc vqStreamReset(conn: ptr VqConn, sid: int64, appErr: uint64) {.importc: "vq_stream_reset".}
proc vqStreamCut(conn: ptr VqConn, sid: int64, appErr: uint64) {.importc: "vq_stream_cut".}
proc vqConnNoteReset(conn: ptr VqConn) {.importc: "vq_conn_note_reset".}
proc vqStreamConsume(conn: ptr VqConn, sid: int64, n: csize_t) {.importc: "vq_stream_consume".}
proc vqStreamExtend(conn: ptr VqConn, sid: int64, n: csize_t) {.importc: "vq_stream_extend".}
proc vqStreamStopSending(conn: ptr VqConn, sid: int64): cint {.importc: "vq_stream_stop_sending".}
template vqConnConsume(conn: ptr VqConn, n: csize_t) =
  ## Connection-level (MAX_DATA) credit only; sid < 0 skips the per-stream window
  ## (see vq_stream_consume). For received body bytes with no stream to replenish.
  vqStreamConsume(conn, -1, n)
proc vqConnGoaway(conn: ptr VqConn) {.importc: "vq_conn_goaway".}
proc vqConnShutdown(conn: ptr VqConn) {.importc: "vq_conn_shutdown".}
proc vqConnHeadPending(conn: ptr VqConn): cint {.importc: "vq_conn_head_pending".}
proc vqConnClose(conn: ptr VqConn, appErr: uint64) {.importc: "vq_conn_close".}
proc vqConnHold(conn: ptr VqConn, on: cint) {.importc: "vq_conn_hold".}
proc vqConnSweepHeads(conn: ptr VqConn, now, limit: int64, held: cint): cint {.importc: "vq_conn_sweep_heads".}
proc vqConnCreditHeads(conn: ptr VqConn, gap: int64) {.importc: "vq_conn_credit_heads".}
proc vqConnFailed(conn: ptr VqConn): cint {.importc: "vq_conn_failed".}
proc vqConnCloseGraceful(conn: ptr VqConn, appErr: uint64) {.importc: "vq_conn_close_graceful".}
proc vqConnSsl(conn: ptr VqConn): pointer {.importc: "vq_conn_ssl".}
proc vqMaxRecvUdpPayload(): csize_t {.importc: "vq_max_recv_udp_payload".}
proc vqPingTxCount(): uint64 {.importc: "vq_ping_tx_count".}
proc vqPingTxWithAckCount(): uint64 {.importc: "vq_ping_tx_with_ack_count".}
{.pop.}

# --- H3 state (codec-compatible surface) ------------------------------------
type
  H3Stream* = object
    id*: uint64
    headers*: seq[(string, string)]
    trailers*: seq[(string, string)]  ## request trailer fields (after the body)
    headHeld*: int           ## their part of H3Conn.headBytes
    body*: string
    headersDone*: bool
    isHead*: bool
    isWsConnect*: bool
    ws*: RootRef
    wsFinished: bool         ## the server closed this stream's WebSocket and
                             ## queued its FIN, or reset it; at most the client's
                             ## side is open
    rs*: RequestState        ## per-request state shared with h1/h2 (responded,
                             ## lazy caches, pathParams, streaming flags/callbacks)
    dispatched: bool
    started: bool            ## its handler was called (h3Start), not just queued
    finSeen: bool
    bodyManualAck: bool
    rejected: bool           ## the stream was reset for a malformed body length
                             ## or trailer section but deliberately kept in the
                             ## table so
                             ## cbStreamClose can return its flow-control
                             ## credit: it must never be dispatched (#237)
    refused: bool            ## answered 413: the rest of the body is dropped and
                             ## the handler, if not started, never is
    bodyCut: bool            ## the client reset its side before the end of the
                             ## body, but the response goes on (cbStreamReset)
    contentLength: int64     ## declared content-length (-1 = absent). The shim
                             ## holds the body to it, see cbMalformed
    bodyReceived: int64      ## cumulative DATA payload bytes received
    respDeclaredLen: int64   ## Content-Length this streamed RESPONSE declared
                             ## (-1 = none); set by h3SendHead
    respBodyWritten: int64   ## response body bytes accepted by h3StreamWrite so
                             ## far; reconciled against respDeclaredLen at
                             ## h3StreamFinish (#345)
    uncredited: int          ## streaming body bytes received but not yet
                             ## credited to QUIC flow control
    bufferedCounted: int     ## bytes this un-dispatched buffered body currently
                             ## contributes to H3Conn.bufferedBytes (#254)
    takesInput: bool         ## counted in H3Conn.inputStreams
    owedAt: int64            ## nowSec of the sweep that first saw the client owed
                             ## body bytes, or its window shut or opened since;
                             ## 0 = it is owed none
    windowShut: bool         ## the last sweep saw the client's window shut on them
    bodyAt: int64            ## nowSec from which bodyTimeout counts (h3SweepUploads)
    ackedSeen: int64         ## response body bytes the client had acknowledged then
    resumeQueued: bool       ## it is in H3Conn.resumeQ

  H3Conn* = ref object of RootObj
    core*: ptr LoopCore
    ssl*: pointer            ## the shim's SSL* for this connection (it owns the
                             ## handle; borrowed here, nil once the connection
                             ## closes). Read-only: request.nim reads the peer
                             ## certificate through it (req.clientCertSubject
                             ## over h3, #351)
    remoteAddr*: string
    slot*: int
    vq: ptr VqConn
    streams*: Table[uint64, H3Stream]
    ready: Deque[uint64]    ## streams whose handler is to be called; while it has
                            ## any, the connection is in gReady, or has as many
                            ## running as it may (asyncRunning)
    waiting: Deque[uint64]  ## those of `ready` that have to wait until less is held
                            ## of other bodies (HeldBodies)
    inReady: bool           ## it is in gReady
    resumeQ: Deque[uint64]  ## streams whose onDrain is due, but the turn was over
                            ## (h3ResumeProducers); while it has any, the connection
                            ## is in LoopCore.resumes
    closing: bool
    failed: bool              ## see h3Fail
    routeCap: int           ## the largest route maxBodySize a buffered request on
                            ## this connection had, as in H2Conn (#429)
    bufferedBytes: int      ## total un-dispatched buffered (non-streaming) request
                            ## -body bytes across streams; the QUIC window credits
                            ## buffered bodies eagerly, so this independent
                            ## aggregate is what caps per-connection memory (#254)
    headBytes: int          ## what the header fields and trailers of the streams in
                            ## the table take, see headsMax
    queuedBodies: int       ## as in H2Conn, all three
    withheld: int
    holdUntil: int64
    inputStreams: int
    lastStreamId: uint64
    goneAway: bool          ## initial GOAWAY notice sent
    stall*: StallClock      ## output the client does not take, see h3SweepStall
    ackedBody, ackedWs: uint64   ## vq_conn_acked when h3SweepStall last looked
    idleSince: int64        ## nowSec from which keepAliveTimeout counts
    opened, openedSeen: int ## request streams so far, and at the last h3SweepIdle
    finalGoaway: bool       ## final GOAWAY (nghttp3_conn_shutdown) sent
    drainedAt: int64        ## ms, from which h3CloseDue counts; 0: not drained

# One engine + core + UDP fd per loop thread.
var
  gEngine {.threadvar.}: ptr VqEngine
  gCore {.threadvar.}: ptr LoopCore
  gUdpFd {.threadvar.}: cint
  gHandover {.threadvar.}: ptr Handover      # nil when the server has one loop
  gMaxBody {.threadvar.}: int                # the server's maxBodySize
  gMaxStreams {.threadvar.}: int             # maxConcurrentStreams
  gHeadsMax {.threadvar.}: int               # headsMax
  gStreamWindow {.threadvar.}: int           # h3 stream recv window
  gConnWindow {.threadvar.}: uint64          # h3 connection recv window (#254 cap)
  gLocalSa {.threadvar.}: array[128, byte]   # bound local sockaddr (for the QUIC path)
  gLocalLen {.threadvar.}: cuint
  gReadNs {.threadvar.}: uint64              # when the socket was last found empty
  gReady {.threadvar.}: Deque[tuple[slot: int, gen: uint32]]
  gRecvBuf {.threadvar.}: seq[uint8]         # ngReceive's datagram buffer, sized
                                             # from the max_udp_payload_size the
                                             # shim advertises (#380)

# NOT threadvars: the two numbers an operator (or a test) reads back off the
# MAIN thread, where a threadvar copy is always the main thread's own and so
# always zero. gRecvBufSize is the receive buffer size every loop thread
# settles on, stamped by ngSetup; gTruncDrops counts datagrams dropped for not
# fitting it, summed across the loops. Every loop writes gRecvBufSize the same
# number, computed from the one shim constant, but a plain shared global written
# from several threads is a data race whatever the values, so both are Atomics
# (relaxed: neither orders anything) (#380).
var
  gRecvBufSize: Atomic[int]
  gTruncDrops: Atomic[uint64]

proc ngNowNs*(): uint64 = monoNs().uint64
  ## The one clock this loop thread hands ngtcp2 -- every entry point (recv,
  ## pump, expiry, next-expiry) stamps its call with it, and ngtcp2 arms its idle,
  ## keep-alive and loss-detection timers against it.
  ##
  ## It is the raw monotonic clock, with nothing withheld from it, and it must
  ## stay that way: ngtcp2 checks on every entry that the stamp has not gone
  ## behind one it was already given (`conn->log.last_ts <= ts`) and aborts the
  ## process if it has. Crediting a loop-thread stall here -- subtracting the gap
  ## the thread spent descheduled, the h3 analogue of the loop's creditStall --
  ## does exactly that, and there is nowhere to put such a credit that does not:
  ## run() drives h3 *before* it ticks, so the drive that follows a stall has
  ## already handed ngtcp2 the full elapsed time before the loop has even measured
  ## the gap, and crediting it afterwards can only rewind the clock.
  ##
  ## A stall must not make ngtcp2 reap a blameless peer, but that is bought at the
  ## protocol level instead of by lying about the time: acceptConn advertises an
  ## idle window as wide as the h1/h2 keepAliveTimeout and arms ngtcp2's
  ## keep-alive PING at a third of it, so an ordinary stall fits inside the window
  ## and a live-but-quiet connection keeps both ends' timers fed.

proc h3ConnOf*(core: ptr LoopCore, fd: int32, gen: uint32): H3Conn =
  ## Resolve an h3 Request handle (fd = -(slot+2)); nil if gone.
  let idx = h3SlotOf(fd)
  if idx < 0 or idx >= core.h3slots.len: return nil
  if core.h3slots[idx].gen != gen or core.h3slots[idx].conn == nil: return nil
  H3Conn(core.h3slots[idx].conn)

proc h3SyncHold*(core: ptr LoopCore, idx: int) =
  ## The `blocking:` work held for the slot's client has changed: stop the client
  ## from sending more requests at the limit (HeldWork), and let it go on below.
  let slot = addr core.h3slots[idx]
  let full = slot.held.full(slot.taskPins)
  if full == slot.holding or slot.conn == nil: return
  slot.holding = full
  let vq = H3Conn(slot.conn).vq
  if vq != nil: vqConnHold(vq, cint(full))

proc h3StreamPtr*(conn: H3Conn, sid: uint64): ptr H3Stream =
  if sid in conn.streams: addr conn.streams[sid] else: nil

proc live*(conn: H3Conn, sid: uint64): bool =
  ## Can anything be sent or read on this stream still? The one question to ask
  ## ahead of a shim call, for whatever the application or a worker may start: a
  ## connection that is gone keeps its slot and its streams while a worker's pin
  ## holds them, and `vq` is nil then (#511).
  conn != nil and conn.vq != nil and sid in conn.streams

proc h3StreamAlive*(conn: H3Conn, sid: uint64): bool =
  ## For `req.isAlive`, which over every protocol stays true while a worker's pin
  ## holds back the teardown of a connection that is gone, as `res.ended` stays
  ## false (see cutOff). `live` is stricter.
  conn != nil and sid in conn.streams and not conn.streams[sid].rejected
proc h3StreamRejected*(conn: H3Conn, sid: uint64): bool =
  ## True when this request was answered 413 for the size of its body, or 503 as it
  ## waited too long for its handler's turn (asyncRunning), or its
  ## stream has been reset for a malformed request-body length but is still in
  ## the table (so cbStreamClose can return its flow-control credit).
  ## The dispatcher checks it before running a handler the ready list still
  ## carries from cbEndHeaders: the reset happens inside the engine pump, which
  ## finishes before the ready list is drained, so without this a request the
  ## server already rejected would still reach a streaming route (#237).
  sid in conn.streams and
    (conn.streams[sid].rejected or conn.streams[sid].refused or
     conn.streams[sid].rs.responded)

proc h3Drained*(conn: H3Conn): bool =
  ## Nothing on this connection is still worth waiting for in a graceful
  ## shutdown. A WebSocket the server has closed does not count once the client
  ## has acknowledged the close frame: the stream itself stays open until the
  ## client ends its side, which it may never do (#437). Nor does one whose
  ## client stopped reading the stream, as it will never acknowledge the frame.
  for sid, st in conn.streams.mpairs:   # mpairs: no per-stream value copy
    if not st.wsFinished: return false
    if conn.vq != nil and vqStreamUnacked(conn.vq, int64(sid)) > 0 and
        vqStreamWriteShut(conn.vq, int64(sid)) == 0: return false
  true

const closeDelayMs = 20

proc h3CloseDue*(conn: H3Conn, nowMs: int64): bool =
  ## Has it been drained for long enough to close it? What ends the last request may
  ## be a packet of the client's, and with a close right behind its acknowledgment the
  ## client can read both at once. curl then reports a transfer that is complete as
  ## failed (exit code 56).
  if not conn.h3Drained:
    conn.drainedAt = 0
    return false
  if conn.drainedAt == 0: conn.drainedAt = nowMs
  nowMs - conn.drainedAt >= closeDelayMs

proc bufferedMax(h3c: H3Conn): int =
  ## As in the h2 codec, as are the four below.
  max(int(gConnWindow), max(gMaxBody, h3c.routeCap))

func mayWithhold(h3c: H3Conn): bool =
  h3c.queuedBodies > 0 and h3c.inputStreams == 0 and
    (h3c.holdUntil == 0 or h3c.core.nowSec < h3c.holdUntil)

proc settleCredit(h3c: H3Conn) =
  if h3c.withheld == 0: return
  let over = h3c.bufferedBytes > h3c.bufferedMax
  if over and h3c.mayWithhold: return
  h3c.holdUntil = if over: -1 else: 0
  if h3c.vq != nil: vqConnConsume(h3c.vq, csize_t(h3c.withheld))
  h3c.withheld = 0

proc unreserve(h3c: H3Conn, st: var H3Stream) =
  if st.bufferedCounted == 0: return
  h3c.bufferedBytes -= st.bufferedCounted
  st.bufferedCounted = 0
  if st.dispatched: dec h3c.queuedBodies
  h3c.settleCredit()

proc endInput(h3c: H3Conn, st: var H3Stream) =
  if st.takesInput:
    st.takesInput = false
    dec h3c.inputStreams

proc keyOf(conn: H3Conn, sid: uint64): ReqKey =
  reqKey(h3SlotFd(conn.slot), conn.core.h3slots[conn.slot].gen, uint32(sid), 0)

proc h3Start*(conn: H3Conn, sid: uint64): bool =
  ## The handler of `sid` is about to be called. Whether nothing more of its body is
  ## to come: it is a buffered request, or a WebSocket handshake (Request.bodyWhole,
  ## #434).
  let st = h3StreamPtr(conn, sid)
  if st == nil: return false
  st.started = true
  if st.bufferedCounted > 0:
    conn.unreserve(st[])
    if conn.holdUntil != 0 and conn.bufferedBytes <= conn.bufferedMax: conn.holdUntil = 0
  if conn.core.h3slots[conn.slot].bodies.counts(st.body) and
      not st.rs.reqStreaming and not st.isWsConnect:
    conn.core.holdBody(conn.keyOf(sid), st.body.len)
  st.rs.bodyEnded and not st.rs.reqStreaming

# --- header validation (RFC 9114 pseudo-header rules; pure) -----------------
proc classifyH3Headers*(headers: openArray[(string, string)]): RequestHeadClass =
  ## classifyRequestHead (fieldrules, shared with the h2 codec), for a caller that
  ## needs no more than the class.
  var meth, path, scheme, authority, protocol: string
  var cookies = 0
  classifyRequestHead(headers, meth, path, scheme, authority, protocol, cookies)

# --- shim callbacks (all loop-thread) ---------------------------------------
const h3NoError = 0x0100'u64                   # RFC 9114 8.1

proc h3GracefulClose*(conn: H3Conn, code = h3NoError) {.gcsafe.}
proc h3StreamAbort*(conn: H3Conn, sid: uint64) {.gcsafe.}
proc h3Goaway*(conn: H3Conn) {.gcsafe.}
proc h3Shutdown*(conn: H3Conn): bool {.discardable, gcsafe.}

proc h3Fail*(conn: H3Conn) =
  ## Something raised past the handling of what the application lets escape, which
  ## costs one request (#455): close the connection, as over HTTP/1.1 and HTTP/2.
  ## Until that is on the wire, nothing more of what the client sends reaches the
  ## application.
  conn.failed = true
  h3GracefulClose(conn, 0x0102)                # H3_INTERNAL_ERROR

proc h3Failed*(conn: H3Conn): bool =
  ## Is this connection about to be closed for an error, ours (h3Fail) or one the
  ## shim found, such as too many resets?
  conn.failed or conn.vq == nil or vqConnFailed(conn.vq) != 0

template containing(h3c: H3Conn, sid: uint64, body: untyped) =
  ## Run user code from a shim callback. A raise must not leave one: the C++ code
  ## would go on, and every callback it makes after that would end at its first
  ## call, with the frames of other requests lost.
  try: body
  except Exception as e:
    reportWsError(h3c.core, h3SlotFd(h3c.slot), uint32(sid), e)  # once per raise
    h3Fail(h3c)

proc cbAccept(user: pointer, conn: ptr VqConn, peerIp: cstring): pointer {.cdecl.} =
  let core = cast[ptr LoopCore](user)
  var idx = -1
  for i in 0 ..< core.h3slots.len:
    if core.h3slots[i].conn == nil and core.h3slots[i].totalPins == 0:
      idx = i; break
  if idx < 0:
    core.h3slots.add H3SlotEntry(gen: core.firstGen)
    idx = core.h3slots.len - 1
  let h3c = H3Conn(core: core, vq: conn, slot: idx, idleSince: monoSec(),
                   ssl: vqConnSsl(conn),
                   remoteAddr: (if peerIp != nil: $peerIp else: ""))
  core.h3slots[idx].conn = h3c
  core.h3slots[idx].holding = false
  core.h3slots[idx].held = HeldWork(maxTasks: gMaxStreams,
                                    maxBytes: max(int(gConnWindow), gMaxBody))
  core.h3slots[idx].bodies = core.initBodies(core.h3slots[idx].held.maxBytes)
  cast[pointer](h3c)

proc toStr(p: cstring, n: csize_t): string =
  result = newString(int(n))
  if n > 0: copyMem(addr result[0], p, int(n))

proc h3Respond*(core: ptr LoopCore, conn: H3Conn, sid: uint64, code: int,
                contentType: string, extraHeaders: openArray[(string, string)],
                body: openArray[char],
                secHeaders: openArray[(string, string)] = []) {.gcsafe.}

proc noteIfClientLeft(h3c: H3Conn, sid: uint64, st: H3Stream) =
  ## h3 twin of the h2 codec's (#433): the stream ends before its response (or
  ## its WebSocket) was complete.
  if st.dispatched and
      (if st.ws != nil: not WsConn(st.ws).appClosed
       else: not st.rs.fileAnswer and
         (not st.rs.responded or st.rs.respStreaming)):
    noteClientLeft(h3c.core, reqKey(h3SlotFd(h3c.slot),
      h3c.core.h3slots[h3c.slot].gen, uint32(sid), 0))

proc endCut(h3c: H3Conn, sid: uint64, st: var H3Stream,
            outcome: RequestOutcome) =
  ## End a request whose response did not leave in full: the body bytes in no
  ## packet yet were not sent (#430).
  if st.rs.life == nil: return
  if h3c.vq != nil: st.rs.noteSent(-int(vqStreamBacklog(h3c.vq, int64(sid))))
  fillHead(h3c.core, st.rs, st.headers)
  endLife(h3c.core, st.rs, outcome)

proc fireEndedDrain(conn: H3Conn, sid: uint64, cb: var RespDrain) =
  ## Deliver a drain callback h3StreamAbort / h3StreamFinish detached before
  ## ending the response (#408), once, after the reset or FIN was submitted: a
  ## coroutine parked in `await res.drained()` while another task ended the
  ## response resumes now, not on stream or connection close (cbStreamClose /
  ## h3Free find it already detached). The callback observes a dead response:
  ## `res.write` returns false, `res.drained()` completes (next loop turn) and a
  ## re-registration is rejected. Contain Exception: an unannotated user
  ## producer must not unwind into the engine (matches cbStreamClose).
  if cb == nil: return
  conn.core.endDrain(cb, h3SlotFd(conn.slot), conn.core.h3slots[conn.slot].gen,
                     uint32(sid))

proc releaseSink(h3c: H3Conn, usid: uint64) =
  ## A handler waiting for the body gets its end, as truncated, now: the stream
  ## stays in the table until the client is done with it, which may be never.
  h3c.core.endSink(h3c.streams[usid].rs.onBodyCb)

proc rejectStream(h3c: H3Conn, usid: uint64, appErr: uint64, counts = true) =
  ## Reset a request the server will not go on with. `counts`: towards the
  ## rapid-reset budget. It is over now, for its
  ## handler too, though the stream stays in the table, so that cbStreamClose can
  ## return its flow-control credit and the dispatcher skips it (`rejected`).
  template st: H3Stream = h3c.streams[usid]
  noteIfClientLeft(h3c, usid, st)
  st.rejected = true
  h3c.endInput(st)
  h3c.unreserve(st)
  st.rs.responded = true
  st.rs.respStreaming = false
  st.body.setLen(0)
  endCut(h3c, usid, st, RequestOutcome.Aborted)
  if h3c.vq != nil:
    if counts: vqStreamReset(h3c.vq, int64(usid), appErr)
    else: vqStreamCut(h3c.vq, int64(usid), appErr)
  var drainCb = move st.rs.onRespDrain
  releaseSink(h3c, usid)
  h3c.fireEndedDrain(usid, drainCb)

proc answerOver(h3c: H3Conn, usid: uint64, code: HttpCode) =
  ## h3 twin of the h2 codec's.
  template st: H3Stream = h3c.streams[usid]
  if h3c.core.respHeaders.len > 0:
    h3c.core.respHeaders.del reqKey(h3SlotFd(h3c.slot),
      h3c.core.h3slots[h3c.slot].gen, uint32(usid), 0)
  # Its handler, if it runs, did not end the request itself (#431, #433).
  noteIfClientLeft(h3c, usid, st)
  fireGone(h3c.core, st.rs)
  st.rs.fileAnswer = false                   # one that is still due comes too late
  h3Respond(h3c.core, h3c, usid, int(code), "text/plain", [], $code,
            h3c.core.secHeaders)
  if usid in h3c.streams: releaseSink(h3c, usid)

proc refuseBody(h3c: H3Conn, usid: uint64) =
  ## The request body is over its limit: h3 twin of the h2 codec's refuseBody.
  template st: H3Stream = h3c.streams[usid]
  if st.rs.respStreaming:
    # A file is a whole answer, and does not count, as any other complete one.
    rejectStream(h3c, usid, 0x010c, counts = not st.rs.fileAnswer)  # H3_REQUEST_CANCELLED
    return
  # Counts as over h2 (streamError). The shim counts resets at the stream's close,
  # but takes one that was answered in full for a completed request.
  let counts = st.started and not st.rs.responded
  st.refused = true
  h3c.endInput(st)
  h3c.unreserve(st)                              # (#254)
  st.body.setLen(0)
  h3c.answerOver(usid, Http413)
  if counts and h3c.vq != nil: vqConnNoteReset(h3c.vq)

proc h3SweepUnanswered*(h3c: H3Conn, held: HeldWork, now, limit: int64): bool =
  ## h3 twin of h2SweepUnanswered.
  for (sid, _) in held.bodies:
    h3c.streams.withValue(uint64(sid), st): st.rs.waitSince = now
  var late: seq[uint64]
  for usid, st in h3c.streams.mpairs:
    if st.dispatched and st.ws == nil and st.rs.unanswered(now, limit): late.add usid
  for usid in late:
    if usid in h3c.streams and not h3c.streams[usid].rs.responded:
      h3c.answerOver(usid, Http503)
  late.len > 0

proc dropStream(h3c: H3Conn, usid: uint64, outcome: RequestOutcome)

proc openStream(h3c: H3Conn, usid: uint64) =
  if usid notin h3c.streams:
    inc h3c.opened
    h3c.streams[usid] = H3Stream(id: usid, contentLength: -1,
                                 respDeclaredLen: -1)
    beginLife(h3c.core, h3c.streams[usid].rs, HttpProtocol.Http3, h3c.remoteAddr)

template bodies(h3c: H3Conn): HeldBodies = h3c.core.h3slots[h3c.slot].bodies

proc queueReady*(h3c: H3Conn) =
  if h3c.inReady or
      (h3c.ready.len == 0 and (h3c.waiting.len == 0 or h3c.bodies.full)): return
  h3c.inReady = true
  gReady.addLast (h3c.slot, h3c.core.h3slots[h3c.slot].gen)

proc nextReady(h3c: H3Conn, usid: var uint64): bool =
  ## h3 twin of h2NextReady.
  while true:
    if not h3c.bodies.full:
      if h3c.waiting.len > 0: usid = h3c.waiting.popFirst()
      elif h3c.ready.len > 0: usid = h3c.ready.popFirst()
      else: return false
      return true
    if h3c.ready.len == 0: return false
    usid = h3c.ready.popFirst()
    let st = h3StreamPtr(h3c, usid)
    if st == nil: continue
    if st.rs.reqStreaming or st.isWsConnect or
        not h3c.core.bodyWaits(h3c.bodies, st.body, st.headers): return true
    h3c.waiting.addLast usid
    if h3c.waiting.len div 2 > max(gMaxStreams, 256):
      for _ in 0 ..< h3c.waiting.len:
        let id = h3c.waiting.popFirst()
        if id in h3c.streams: h3c.waiting.addLast id

proc noteReady(h3c: H3Conn, usid: uint64) =
  ## This stream's handler is to be called, see ngNextReady.
  h3c.ready.addLast usid
  h3c.queueReady()

proc forget(h3c: H3Conn, usid: uint64) =
  ## A request whose handler was never due is over.
  template st: H3Stream = h3c.streams[usid]
  fillHead(h3c.core, st.rs, st.headers)
  endLife(h3c.core, st.rs, RequestOutcome.Aborted)
  h3c.headBytes -= st.headHeld
  h3c.unreserve(st)
  h3c.endInput(st)
  h3c.streams.del(usid)

proc rejectHead(h3c: H3Conn, usid: uint64) =
  ## A malformed request head: an error of its stream (RFC 9114 4.1.2).
  h3c.forget(usid)
  vqStreamReset(h3c.vq, int64(usid), 0x010e)     # H3_MESSAGE_ERROR

proc holdHead(h3c: H3Conn, st: var H3Stream, fields: openArray[(string, string)],
              cookies: int): bool =
  ## Count the fields of a request towards headsMax. Past that it is refused.
  var size = 0
  for i in 0 ..< fields.len: size += fields[i][0].len + fields[i][1].len + 32
  let cost = headCost(fields.len, size, cookies)
  result = h3c.headBytes <= gHeadsMax - cost
  if result:
    st.headHeld += cost
    h3c.headBytes += cost

proc cbMalformed(user, connUd: pointer, sid: int64, appErr: uint64) {.cdecl.} =
  ## The shim found what cbHeaders cannot see: a body that does not match its
  ## content-length (RFC 9110 8.6), at the frame that goes past it or at the end,
  ## a field section over maxHeaderSize, or a request that ended before its head.
  ## The stream may be on the ready list already: `rejected` makes the dispatcher
  ## skip it (#237).
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  h3c.openStream(usid)
  if not h3c.streams[usid].rejected and not h3c.streams[usid].refused:
    rejectStream(h3c, usid, appErr)

proc cbHeaders(user, connUd: pointer, sid: int64, hdrs: ptr VqHeader, n: csize_t) {.cdecl.} =
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  h3c.openStream(usid)
  template st: H3Stream = h3c.streams[usid]
  if st.headersDone:
    # A header block after the request head is the trailer section (RFC 9114
    # 4.1). Capture it for req.trailers, dropping pseudo-headers (not allowed
    # in trailers) rather than re-classifying it as a malformed request head.
    let tarr = cast[ptr UncheckedArray[VqHeader]](hdrs)
    for i in 0 ..< int(n):
      let name = toStr(tarr[i].name, tarr[i].name_len)
      let val = toStr(tarr[i].value, tarr[i].value_len)
      # RFC 9114 4.1/4.2: trailers are fields, so apply the same validity rules as
      # the head. QPACK does no byte validation, so a CR/LF/NUL value or non-token
      # name would inject via req.trailers; a pseudo-header or connection-specific
      # field is malformed. Reject the stream rather than store it (#257).
      # Shared rule (fieldrules.validTrailerField, also the h2 codec's).
      if not validTrailerField(name, val):
        if st.rs.reqStreaming:
          # The handler may be suspended on the body, or still queued on the
          # ready list. Dropping the stream here would strand it: cbStreamClose
          # would find nothing and its sink would never see an end (#434).
          # Reject it instead, as a content-length mismatch is (#237).
          rejectStream(h3c, usid, 0x010e)
          return
        if h3c.vq != nil: vqStreamReset(h3c.vq, sid, 0x010e)
        dropStream(h3c, usid, RequestOutcome.Aborted)   # may be a WebSocket
        return
      st.trailers.add (name, val)
    let cookies = countCookies(st.trailers)
    if not h3c.holdHead(st, st.trailers, cookies):
      rejectStream(h3c, usid, if st.started: 0x010c else: 0x010b, counts = st.started)
    elif cookies > 1: joinCookies(st.trailers)
    return
  let arr = cast[ptr UncheckedArray[VqHeader]](hdrs)
  var fields = newSeqOfCap[(string, string)](int(n))
  for i in 0 ..< int(n):
    fields.add (toStr(arr[i].name, arr[i].name_len),
                toStr(arr[i].value, arr[i].value_len))
  let cookies = countCookies(fields)
  let fits = h3c.holdHead(st, fields, cookies)
  let class = classifyH3Headers(fields)
  if cookies > 1: joinCookies(fields)
  st.headers = move(fields)
  if not fits:
    h3c.forget(usid)                       # it was not processed: may be sent again
    vqStreamCut(h3c.vq, sid, 0x010b)       # H3_REQUEST_REJECTED
    return
  case class
  of rhInvalid:
    rejectHead(h3c, usid)
    return
  of rhWebSocket: st.isWsConnect = true
  of rhProtocol, rhMethod:         # as in the h2 codec (#488)
    st.headersDone = true
    st.refused = true
    h3c.answerOver(usid, Http501)
    return
  of rhRequest: discard
  for (name, val) in st.headers:
    if name == ":method": st.isHead = val == "HEAD"
    elif name == "content-length":
      # RFC 9110 8.6 grammar (1*DIGIT), so a mis-parsed length can't smuggle when
      # the request is proxied (#257). Shared (fieldrules, also h1/h2). A second
      # one and a value no QUIC stream can hold would fail nghttp3.
      var cl: int64
      if st.contentLength >= 0 or
          parseContentLength(val, -1, cl) != clOk or cl >= 1'i64 shl 62:
        rejectHead(h3c, usid)
        return
      st.contentLength = cl
  st.headersDone = true
  st.bodyAt = h3c.core.nowSec
  if usid > h3c.lastStreamId: h3c.lastStreamId = usid
  # Streaming route or ws-connect dispatch on headers; body flows via onBody.
  if not st.isWsConnect and hasStreamRoute(h3c.core):
    let streaming = callStreamRoute(h3c.core, h3SlotFd(h3c.slot),
      h3c.core.h3slots[h3c.slot].gen, uint32(sid))
    st.rs.reqStreaming = streaming       # st, a table lookup, after the user code
  if not st.isWsConnect:
    if (st.rs.bodyLimit.isSome or not st.rs.reqStreaming) and
        st.contentLength > int64(st.rs.bodyCap(gMaxBody)):
      refuseBody(h3c, usid)
      return
    if st.rs.bodyLimit.isSome and not st.rs.reqStreaming:
      h3c.routeCap = max(h3c.routeCap, st.rs.bodyLimit.get)
  if (st.isWsConnect or st.rs.reqStreaming) and not st.dispatched:
    if st.isWsConnect: st.rs.bodyEnded = true   # no request body to wait for
    st.dispatched = true
    st.takesInput = true
    inc h3c.inputStreams
    h3c.settleCredit()
    noteReady(h3c, usid)

proc h3AckBody*(conn: H3Conn, sid: uint64, n: int) {.gcsafe.}

proc deliverBody(h3c: H3Conn, usid: uint64, last: bool) =
  if usid notin h3c.streams: return
  template st: H3Stream = h3c.streams[usid]
  if st.rs.onBodyCb == nil: return
  if st.body.len > 0 or last:
    # The callback may res.send (deleting this stream from the table), so move
    # the buffer out and capture manualAck *before* the call, and touch nothing
    # on `st` afterwards -- re-check membership before crediting flow control.
    var cb = st.rs.onBodyCb
    defer: h3c.core.letGo cb
    # Only a streaming body's windows are credited on delivery; a buffered one's
    # were as it arrived.
    let manualAck = st.bodyManualAck or not st.rs.reqStreaming
    st.rs.bodyTaken = true
    if last: st.rs.onBodyCb = nil   # single EOF: cbStreamClose must not re-fire (#256)
    var buf: string
    swap(buf, st.body)
    noteDrainFire(h3c.core)   # may complete a req.read() Future (#421)
    cb(buf.toOpenArray(0, buf.len - 1), last)
    if not manualAck and buf.len > 0 and h3c.vq != nil and usid in h3c.streams:
      # nghttp3_conn_read_stream does not credit DATA-frame payload to QUIC
      # flow control (only framing); replenish the consumed body bytes so the
      # peer's stream/connection window reopens. manualAck defers this to
      # req.ackBody so a slow consumer throttles the peer. Mirrors h2DeliverBody.
      # Nothing if cb registered another sink: h3SetOnBody credited it then.
      h3AckBody(h3c, usid, buf.len)

proc cbBody(user, connUd: pointer, sid: int64, data: ptr uint8, len: csize_t) {.cdecl.} =
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  if usid notin h3c.streams or h3c.failed: return
  template st: H3Stream = h3c.streams[usid]
  if st.rejected:
    # Reset for a content-length mismatch already; the stream only lingers in the
    # table so cbStreamClose can settle its flow-control credit. Keep counting
    # the bytes still in flight as uncredited so creditRemainder hands them back,
    # but never buffer them and never offer them to a sink (#237).
    if st.rs.reqStreaming: st.uncredited += int(len)
    return
  if st.refused:
    if len > 0 and h3c.vq != nil: vqConnConsume(h3c.vq, len)
    return
  if st.ws != nil:
    # RFC 9220 tunnel: DATA payload is WebSocket framing.
    if len > 0 and h3c.vq != nil:
      # Credit the consumed tunnel bytes back to QUIC flow control. nghttp3 does
      # not credit DATA-frame payload (only framing), and unlike a request body
      # this stream is long-lived, so without crediting the CONNECT stream's
      # receive window never reopens: cumulative inbound ws bytes exhaust it
      # (1 MiB default), the peer goes flow-control-blocked and cannot send, the
      # tunnel stalls both ways, and the idle connection is torn down (QUIC code
      # 1). The connection's window at once, and the stream's when the bytes are
      # consumed: inline by wsFeed, unless reading is paused.
      vqConnConsume(h3c.vq, len)
    let w = WsConn(st.ws)
    let arr = cast[ptr UncheckedArray[char]](data)
    containing(h3c, usid):
      wsFeed(h3c.core, nil, w, arr.toOpenArray(0, int(len) - 1))
    if len > 0 and h3c.vq != nil and usid in h3c.streams and
        h3c.streams[usid].ws == w:
      if wsHoldsCredit(w): w.uncredited += int(len)     # wsFlushH3ng returns them
      else: vqStreamExtend(h3c.vq, sid, len)
    return
  if st.wsFinished:
    # The client had this on its way when our close went out, or it ignores the
    # close. Drop it and return only the connection's credit, so what it can
    # still send is bounded by the stream window it holds.
    if len > 0 and h3c.vq != nil: vqConnConsume(h3c.vq, len)
    return
  if st.isWsConnect:
    # Same tunnel, before acceptance: the stream dispatched on headers, so DATA
    # coalesced with the Extended CONNECT handshake, or sent while the handler
    # awaits, arrives while there is no WsConn to feed; h3WsAccept hands it over
    # (#259). These are WebSocket bytes, not a request body, so they stay out of the
    # per-connection buffered-body aggregate, which is meant for request bodies
    # (#263). Neither window gets its credit back before the handler accepts, or
    # the stream goes: they bound what waits here, on one stream (#493) and on
    # all of the connection's (#514).
    if len > 0:
      st.bodyAt = h3c.core.nowSec                   # (h3SweepUploads)
      let old = st.body.len
      st.body.setLen(old + int(len))
      copyMem(addr st.body[old], data, int(len))
      st.uncredited += int(len)
    return
  # The route's own limit counts the whole body; the server's applies to a body
  # held in memory, so not to a streaming route's (see overLimit in the h2 codec).
  if (st.rs.bodyLimit.isSome or not st.rs.reqStreaming) and
      int64(len) > int64(st.rs.bodyCap(gMaxBody)) - st.bodyReceived:
    # These bytes counted against MAX_DATA but are dropped: hand their credit
    # back, or a client could leak the shared window with oversized requests.
    if len > 0 and h3c.vq != nil: vqConnConsume(h3c.vq, len)
    refuseBody(h3c, usid)
    return
  if len > 0:
    h3c.stall.moved = true             # an upload in progress (h3SweepStall)
    st.bodyAt = h3c.core.nowSec        # (h3SweepUploads)
  let old = st.body.len
  st.body.setLen(old + int(len))
  if len > 0: copyMem(addr st.body[old], data, int(len))
  st.bodyReceived += int64(len)
  if st.rs.reqStreaming:
    # Track received-but-uncredited body bytes so a stream that tears down with
    # bytes the handler never read (or a manualAck consumer stopped early)
    # returns them to the connection window at teardown (see creditRemainder);
    # deliverBody's auto-ack and h3AckBody decrement this as they credit.
    st.uncredited += int(len)
    containing(h3c, usid): deliverBody(h3c, usid, false)
  elif len > 0 and h3c.vq != nil:
    # Buffered request body (#220): nghttp3_conn_read_stream does not credit
    # DATA-frame payload to QUIC flow control, so replenish it here as the body is
    # consumed into st.body. Both windows are credited (bounded by the maxBody
    # guard above, mirroring the h2 buffered path) so a body up to maxBodySize
    # flows and cumulative body bytes across requests do not exhaust the
    # connection's MAX_DATA window and stall the peer (QUIC code 1).
    vqStreamExtend(h3c.vq, sid, len)
    # The eager connection-window credit above means MAX_DATA does NOT bound
    # buffered memory; an independent per-connection aggregate does. cap >=
    # the largest limit, so any single upload fits; concurrent trickled bodies that
    # together exceed it get the offender reset with H3_REQUEST_REJECTED (it was not
    # processed, so it may be retried, as over h2) rather than pinning maxBody x
    # streams of memory (#254). While complete requests wait for their handler's turn
    # the connection's credit is withheld instead, as over h2 (#546). Here
    # new requests wait for that too, as at the bound of `blocking:` (h3SyncHold).
    st.bufferedCounted += int(len)
    h3c.bufferedBytes += int(len)
    let over = h3c.bufferedBytes > h3c.bufferedMax
    if over and h3c.mayWithhold:
      if h3c.holdUntil == 0: h3c.holdUntil = deadlineIn(h3c.core.config.creditHold)
      h3c.withheld += int(len)
      return
    vqConnConsume(h3c.vq, len)
    if over:
      h3c.forget(usid)
      vqStreamCut(h3c.vq, sid, 0x010b)     # H3_REQUEST_REJECTED

proc cbStreamEnd(user, connUd: pointer, sid: int64) {.cdecl.} =
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  if usid notin h3c.streams or h3c.failed: return
  template st: H3Stream = h3c.streams[usid]
  st.finSeen = true
  h3c.endInput(st)
  if st.rejected or st.refused:
    return                   # already reset or answered: this FIN completes
                             # nothing (#434)
  if st.ws != nil:
    let w = WsConn(st.ws)
    containing(h3c, usid): wsPeerClosed(h3c.core, nil, w)
  elif st.rs.reqStreaming:
    st.rs.bodyEnded = true
    containing(h3c, usid): deliverBody(h3c, usid, true)
  elif not st.dispatched and st.headersDone:
    st.rs.bodyEnded = true
    st.dispatched = true
    if st.bufferedCounted > 0: inc h3c.queuedBodies     # (#254), until h3Start
    noteReady(h3c, usid)

proc creditRemainder(h3c: H3Conn, st: var H3Stream) =
  ## A streaming stream is going away with body bytes received but never
  ## credited (handler never read them, or a manualAck consumer stopped
  ## early), or it is a WebSocket that is being accepted and has some waiting.
  ## They counted against the connection's MAX_DATA, so return them there or the
  ## shared window leaks (QUIC code 1 eventually); the stream window needs nothing
  ## (the stream is gone, or wsFlushH3ng sees to it). Mirrors the oversize path.
  ##
  ## Only in-order-received-but-app-uncredited bytes are tracked here. On a
  ## client RESET_STREAM ngtcp2 reclaims the connection window itself for both
  ## the unreceived gap up to final_size and any out-of-order buffered data
  ## (conn_recv_reset_stream -> ngtcp2_conn_extend_max_offset); those never
  ## enter this counter, so there is no double-credit.
  if st.uncredited > 0 and h3c.vq != nil:
    vqConnConsume(h3c.vq, csize_t(st.uncredited))
    st.uncredited = 0

proc h3EndAll*(h3c: H3Conn, outcome: RequestOutcome) =
  ## The connection is going away under its open streams.
  for sid, st in h3c.streams.mpairs: endCut(h3c, sid, st, outcome)

proc cbStreamSent(user, connUd: pointer, sid: int64) {.cdecl.} =
  ## The response's last byte and FIN were just put in a packet: what the socket
  ## taking them is to HTTP/1 and HTTP/2 (#430). A no-op for a WebSocket, whose
  ## request ended with the handshake.
  let h3c = cast[H3Conn](connUd)
  if h3c == nil: return
  let st = h3StreamPtr(h3c, uint64(sid))
  if st == nil: return
  fillHead(h3c.core, st.rs, st.headers)
  endLife(h3c.core, st.rs, RequestOutcome.Completed)

proc dropStream(h3c: H3Conn, usid: uint64, outcome: RequestOutcome) =
  ## A stream is over: take it out of the table and tell whoever waits on it.
  ## `outcome` is for a request whose response did not leave in full.
  if usid notin h3c.streams: return
  template st: H3Stream = h3c.streams[usid]
  # Snapshot the WebSocket + parked callbacks and reconcile flow-control credit
  # BEFORE removing the stream, then fire the callbacks after -- so a callback
  # that responds (res.send/res.write) cannot invalidate the table access, and
  # BOTH onBodyCb(last=true) AND onRespDrain fire on every teardown (RST /
  # STOP_SENDING / abnormal close). Firing onBodyCb resumes a suspended
  # req.read(); firing onRespDrain resumes a producer parked in res.drained()
  # instead of stranding it forever (#232 analog, #250). Contain Exception (not
  # just CatchableError) so an unannotated user callback cannot unwind across the
  # C++ boundary.
  noteIfClientLeft(h3c, usid, st)
  if st.ws != nil:                             # ahead of `keep`, for its onClose
    let w = WsConn(st.ws)
    st.ws = nil
    wsStreamClosed(h3c.core, nil, w)
  block:
    let p = h3StreamPtr(h3c, usid)         # one look at the table for all of it
    if p.bufferedCounted > 0: h3c.unreserve(p[])       # any buffered reservation (#254)
    h3c.endInput(p[])
    if h3c.core.bodiesHeld > 0 and p.started and not p.rs.reqStreaming:  # see h3Start
      h3c.core.endBody h3c.keyOf(usid)
    fillHead(h3c.core, p.rs, p.headers)
    h3c.headBytes -= p.headHeld
  h3c.core.keep reqKey(h3SlotFd(h3c.slot), h3c.core.h3slots[h3c.slot].gen,
                       uint32(usid), 0)
  endCut(h3c, usid, st, outcome)
  var bodyCb = move st.rs.onBodyCb
  var drainCb = move st.rs.onRespDrain
  creditRemainder(h3c, h3c.streams[usid])
  h3c.streams.del(usid)
  h3c.core.endSink(bodyCb)
  if drainCb != nil:
    h3c.core.endDrain(drainCb, h3SlotFd(h3c.slot),
                      h3c.core.h3slots[h3c.slot].gen, uint32(usid))

proc cbStreamReset(user, connUd: pointer, sid: int64): cint {.cdecl.} =
  ## The client gave up its request before the end of it. As over HTTP/2 that ends the
  ## request, but for one that is being answered already: this side of the stream is
  ## still open, and a client may want an answer that came early (RFC 9114 4.1). It
  ## resets that with STOP_SENDING if not, which is what cbStreamClose sees.
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  let st = h3StreamPtr(h3c, usid)
  if st == nil: return 1                 # no complete head yet, or over already
  if st.rejected or st.wsFinished: return 0
  if st.ws == nil and (st.rs.responded or st.rs.fileAnswer):
    st.bodyCut = true
    releaseSink(h3c, usid)
    return 0
  dropStream(h3c, usid, RequestOutcome.ClientGone)
  1

proc cbStreamClose(user, connUd: pointer, sid: int64, appErr: uint64) {.cdecl.} =
  dropStream(cast[H3Conn](connUd), uint64(sid), RequestOutcome.ClientGone)

proc h3SweepStall*(conn: H3Conn, now, limit: int64): StallSweep =
  ## h3 twin of h2SweepStall: has the client left body bytes we owe it
  ## unacknowledged for `limit` seconds, with none acknowledged in that time? One
  ## that shuts a flow-control window does, however lively its connection is.
  if conn.vq == nil: return ssNone
  let body = vqConnAcked(conn.vq, 0)
  if body != conn.ackedBody:
    conn.ackedBody = body
    conn.stall.moved = true
  let ws = vqConnAcked(conn.vq, 1)
  if ws != conn.ackedWs:
    conn.ackedWs = ws
    conn.stall.wsMoved = true
  var owesResponse, owesWs, ownWindow = false
  for sid, st in conn.streams.mpairs:
    let owes = vqStreamUnacked(conn.vq, int64(sid)) > 0 and
               vqStreamWriteShut(conn.vq, int64(sid)) == 0
    let shut = owes and vqStreamWindow(conn.vq, int64(sid)) == 0
    if not owes: st.owedAt = 0
    elif st.owedAt == 0 or shut != st.windowShut: st.owedAt = now
    st.windowShut = shut
    if not owes: continue
    if st.ws != nil or st.wsFinished: owesWs = true
    else:
      owesResponse = true
      if shut: ownWindow = true
  if not stallExpired(conn.stall, now, limit, ownWindow, owesResponse or owesWs):
    return ssNone
  var stalled: seq[uint64]
  var alive, fresh = false
  for sid, st in conn.streams.mpairs:
    if st.wsFinished: discard
    elif st.ws != nil:
      if not WsConn(st.ws).isClosing: alive = true
    elif st.owedAt != 0 and (st.windowShut or not ownWindow):
      if st.owedAt <= conn.stall.since: stalled.add sid
      else: fresh = true
    elif st.dispatched and st.rs.bodyEnded: alive = true
  if stalled.len == 0 and fresh:
    conn.stall.since = now
    return ssNone
  if stalled.len == 0 or not (alive or fresh): return ssClose
  conn.stall.since = 0
  for sid in stalled:
    if not conn.live(sid): continue          # a callback's doing
    vqStreamCut(conn.vq, int64(sid), 0x010c)         # H3_REQUEST_CANCELLED
    dropStream(conn, sid, RequestOutcome.Aborted)
  ssReset

# ngtcp2 tells the client of new credit once it is more than a quarter of the
# window. So when three quarters are not credited the client may be blocked: it is
# the handler that has to go on, and a client's time starts when it has.
template spent(uncredited, window: int): bool =
  uncredited >= window - window div 4

proc creditSpent(conn: H3Conn, holding: bool): bool =
  ## The client may be out of the connection's credit. `holding`: the server
  ## withholds it (h3SyncHold).
  if holding: return true
  var held = conn.withheld
  for st in conn.streams.values: held += st.uncredited
  gConnWindow > 0 and held.spent(int(gConnWindow))

proc h3SweepHeads*(conn: H3Conn, now, limit: int64, holding: bool): StallSweep =
  ## headerTimeout: a request stream on which no complete header section arrives.
  ## This side knows of a request only from there on, so the shim looks. ssClose if
  ## the connection had nothing else, as HTTP/1.1 and HTTP/2 close theirs.
  if conn.vq == nil: return ssNone
  let r = vqConnSweepHeads(conn.vq, now, limit, cint(conn.creditSpent(holding)))
  if (r and 1) == 0: ssNone                          # VQ_HEADS_CUT
  elif (r and 2) == 0 and conn.streams.len == 0: ssClose     # VQ_HEADS_PENDING
  else: ssReset

proc h3SweepUploads*(conn: H3Conn, now, limit: int64, holding: bool): bool =
  ## bodyTimeout for the request bodies still arriving: end each whose client has
  ## sent none of it for `limit` seconds although it could, and nothing else on the
  ## connection. As with HTTP/2, a client that takes its response meanwhile is not
  ## idle. True if a stream was reset. An accepted WebSocket is not covered, as
  ## the keepalive is (wsPingInterval); a CONNECT that nobody accepts is (#436).
  if conn.vq == nil: return false
  let connSpent = conn.creditSpent(holding)
  var late: seq[uint64]
  for sid, st in conn.streams.mpairs:
    if not st.headersDone or st.finSeen or st.bodyCut or st.ws != nil or
        st.wsFinished or st.rejected or st.refused: continue
    let acked = st.respBodyWritten - int64(vqStreamUnacked(conn.vq, int64(sid)))
    # A CONNECT has no time for being out of credit: its handler reads nothing
    # before it accepts, and that it does not is what ends it here. Once called:
    # until then it waits for others to end (asyncRunning).
    if holding or st.isWsConnect and not st.started or not st.isWsConnect and
        (connSpent or st.uncredited.spent(gStreamWindow)):
      st.bodyAt = now + 1                  # it may end any time before the next look
    elif acked > st.ackedSeen: st.bodyAt = now
    elif now - st.bodyAt > limit: late.add sid
    st.ackedSeen = max(st.ackedSeen, acked)
  for sid in late:
    if not conn.live(sid): continue          # a callback's doing
    template st: H3Stream = conn.streams[sid]
    if st.rs.responded and not st.rs.respStreaming:
      # Answered in full, and the client was told to stop (stopIfRequestOpen). It
      # may still be reading the answer, so only a waiting handler is let go.
      releaseSink(conn, sid)
      continue
    vqStreamCut(conn.vq, int64(sid), 0x010c)         # H3_REQUEST_CANCELLED
    dropStream(conn, sid, RequestOutcome.Aborted)
    result = true

proc h3SweepWithheld*(conn: H3Conn): bool =
  ## h3 twin of h2SweepWithheld. New requests need the credit as well here.
  if conn.withheld == 0: return false
  conn.settleCredit()
  conn.withheld == 0

proc inUse(conn: H3Conn): bool =
  ## Is a request or a WebSocket under way on this connection? Not one that is
  ## answered, with the answer received, whatever the client leaves open.
  if vqConnHeadPending(conn.vq) != 0: return true
  for sid, st in conn.streams.mpairs:
    if st.ws != nil: return true
    if st.wsFinished or st.rejected: continue
    if not st.rs.responded or st.rs.respStreaming: return true
    if vqStreamUnacked(conn.vq, int64(sid)) > 0 and
        vqStreamWriteShut(conn.vq, int64(sid)) == 0: return true

proc h3SweepIdle*(conn: H3Conn, now, limit: int64, pinned: bool): bool =
  ## keepAliveTimeout: close a connection on which nothing has been under way for
  ## `limit` seconds, a client's PINGs or not. QUIC's own idle timeout does not, as
  ## the PINGs that keep a quiet request alive (acceptConn in the shim) are
  ## answered on an idle connection as well (#473). True if it was closed.
  if conn.vq == nil or conn.closing: return false
  if pinned or conn.inUse:
    conn.idleSince = now + 1               # it may end any time before the next look
  elif conn.opened != conn.openedSeen:
    conn.idleSince = now                   # requests came and went since the last
  conn.openedSeen = conn.opened
  if now - conn.idleSince <= limit: return false
  h3Goaway(conn)
  h3Shutdown(conn)
  h3GracefulClose(conn)
  true

proc h3CreditUploads*(conn: H3Conn, gap: int64) =
  ## The loop did not run for `gap` seconds, see creditStall in the event loop.
  conn.idleSince = min(conn.idleSince + gap, monoSec())
  if conn.holdUntil > 0: conn.holdUntil += gap
  for st in conn.streams.mvalues:
    st.bodyAt += gap
    if st.rs.waitSince != 0: st.rs.waitSince += gap
  if conn.vq != nil: vqConnCreditHeads(conn.vq, gap)

proc h3CreditStall*(conn: H3Conn, gap: int64) =
  ## h3 twin of h2CreditStall.
  conn.stall.credit(gap)
  for st in conn.streams.mvalues:
    if st.owedAt != 0: st.owedAt += gap

proc mayResume(h3c: H3Conn, st: H3Stream, usid: uint64): bool =
  ## Is an onDrain due? Under the mark is enough, as over HTTP/2: a producer that is
  ## resumed only once nothing is left has the client wait for each chunk it makes
  ## (#517). (Not so for runDrainKicks, which would spin.)
  st.rs.onRespDrain != nil and
    int(vqStreamBacklog(h3c.vq, int64(usid))) < respHighWater

proc resume(h3c: H3Conn, usid: uint64) =
  ## Call it. A producer that raised will not go on with its response: cut that, as in
  ## request.runDrainKicks.
  if not h3c.core.callDrain(h3c.streams[usid].rs.onRespDrain, h3SlotFd(h3c.slot),
                            h3c.core.h3slots[h3c.slot].gen, uint32(usid)):
    h3StreamAbort(h3c, usid)

proc h3ResumeProducers*(h3c: H3Conn) =
  ## Call the onDrain callbacks that cbStreamWritable left, until the turn is over:
  ## then the loop calls this again on its next pass (driveResumes, #478). Those of
  ## streams that ended meanwhile were called at their end, as were all of them if the
  ## connection has.
  while h3c.resumeQ.len > 0:
    if h3c.vq == nil:
      h3c.resumeQ.clear()
      return
    let usid = h3c.resumeQ.popFirst()
    if usid notin h3c.streams: continue
    h3c.streams[usid].resumeQueued = false
    if not h3c.mayResume(h3c.streams[usid], usid): continue
    h3c.resume(usid)
    if h3c.resumeQ.len > 0 and h3c.core.turnOver:
      h3c.core.resumes.add (h3SlotFd(h3c.slot), h3c.core.h3slots[h3c.slot].gen)
      return

proc cbStreamWritable(user, connUd: pointer, sid: int64) {.cdecl.} =
  let h3c = cast[H3Conn](connUd)
  let usid = uint64(sid)
  if usid in h3c.streams:
    template st: H3Stream = h3c.streams[usid]
    if st.ws != nil:
      # Conclude what the send backlog was holding up: a close waiting to send
      # its FIN and deliver onClose, or an onDrain. Nothing else revisits the
      # WebSocket, so a server-initiated close used to wait for the client's next
      # frame, or for ever (#437). Contained: a user callback must not unwind
      # across the C++ boundary.
      let w = WsConn(st.ws)
      try: w.flush(h3c.core, nil, w)
      except Exception as e: reportWsError(h3c.core, w.fd, w.stream, e)
      if usid notin h3c.streams: return
    if h3c.mayResume(st, usid):
      # One acknowledgement may free any number of streams. Once the turn is over the
      # rest wait for the next, and for their place in the queue (#478).
      if h3c.resumeQ.len > 0 or h3c.core.turnOver:
        if not st.resumeQueued:
          st.resumeQueued = true
          if h3c.resumeQ.len == 0:
            h3c.core.resumes.add (h3SlotFd(h3c.slot),
                                  h3c.core.h3slots[h3c.slot].gen)
          h3c.resumeQ.addLast usid
        return
      # One-shot: clear the callback before firing. nghttp3's acked_stream_data
      # can fire on_stream_writable more than once below the mark (before
      # the drain callback has queued and written the next chunk); re-firing would
      # dispatch the next file read twice (two workers reading the same offset ->
      # duplicate bytes past Content-Length -> the client aborts the stream). The
      # drain re-registers itself per chunk (res.onDrain in applyFileChunk).
      # (Called from the engine only, so never `deep`.)
      h3c.resume(usid)

proc cbConnClose(user, connUd: pointer) {.cdecl.} =
  let h3c = cast[H3Conn](connUd)
  if h3c != nil:
    # The shim frees the VqConn immediately after this returns, so drop our
    # dangling pointers to it now: h3Free and the response procs must not touch
    # a freed VqConn (use-after-free otherwise), and the SSL handle borrowed
    # from it goes the same way (~Conn calls SSL_free), so a later
    # req.clientCertSubject reads nil instead of freed memory.
    h3EndAll(h3c, if h3c.closing or vqConnFailed(h3c.vq) != 0: RequestOutcome.Aborted
                  else: RequestOutcome.ClientGone)
    h3c.vq = nil
    h3c.ssl = nil
    if h3c.slot >= 0 and h3c.slot < h3c.core.h3slots.len:
      h3c.core.h3slots[h3c.slot].closeReq = true
    # Nothing more leaves. A worker may be waiting for just that
    # (`ws.bufferedAmount`), and h3Free may be long in coming: a pin defers it, or
    # for good if the pin is of that worker's own request (#515).
    for st in h3c.streams.values:
      if st.ws != nil: wsDropBacklog(h3c.core, nil, WsConn(st.ws))

proc sendtoUdp(fd: cint, data: pointer, len: csize_t, flags: cint, peer: pointer,
               peerLen: cuint): int {.importc: "sendto", header: "<sys/socket.h>".}
proc recvfromUdp(fd: cint, buf: pointer, n: csize_t, flags: cint, peer: pointer,
                 peerLen: ptr cuint): int {.importc: "recvfrom", header: "<sys/socket.h>".}
proc getsocknameC(fd: cint, a: pointer, l: ptr cuint): cint {.importc: "getsockname", header: "<sys/socket.h>".}

when defined(linux):
  # MSG_TRUNC on a datagram socket makes recvfrom return the packet's REAL
  # length rather than how much it copied, which is the only way to notice a
  # truncated datagram. Hardcoded because std/posix exports it as an importc var
  # on some targets (same reasoning as sendFlags in eventloop.nim); the value is
  # uniform across Linux architectures. BSD/macOS recvfrom has no MSG_TRUNC
  # semantics, so there the larger buffer is the whole mitigation and an
  # oversize datagram stays indistinguishable from a full one (#380).
  const recvFlags = cint(0x20)
else:
  const recvFlags = cint(0)

proc ngMaxRecvUdpPayload*(): int =
  ## The max_udp_payload_size the shim advertises in its transport parameters,
  ## i.e. the largest datagram a conforming client may send us. ngReceive sizes
  ## its buffer from this same number, so the advertisement is honest by
  ## construction; exported so a test can pin the two together (#380).
  int(vqMaxRecvUdpPayload())

proc cbSend(user: pointer, conn: ptr VqConn, data: ptr uint8, len: csize_t,
            peer: pointer, peerLen: csize_t): cint {.cdecl.} =
  # Return < 0 on any send failure (notably EWOULDBLOCK, a full UDP socket
  # buffer) so writeConn stops this cycle instead of spinning out datagrams that
  # the kernel drops. QUIC loss recovery retransmits and the next pump retries
  # the drained socket -- swallowing the failure just wasted work (R15).
  #
  # Except for a packet that is too big for the interface: that one is lost, like
  # one too big for the path further on, and what comes next may be smaller.
  if sendtoUdp(gUdpFd, data, len, cint(0), peer, cuint(peerLen)) < 0 and
      errno != EMSGSIZE: cint(-1)
  else: cint(0)

var gRefused {.threadvar.}: int   ## since ngTakeRefused

proc cbRefused(user: pointer) {.cdecl.} = inc gRefused

proc ngTakeRefused*(): int =
  ## How many connections were refused since the last call, for want of room under
  ## maxConnections.
  swap(result, gRefused)

proc cbForeign(user: pointer, loop: cint, data: ptr uint8, len: csize_t,
               peer: pointer, peerLen: csize_t) {.cdecl.} =
  gHandover.push(int(loop), data, int(len), peer, int(peerLen))

proc toVqSni(sni: openArray[H3SniCert]): seq[VqSniCert] =
  ## Views into the caller's H3SniCert strings, valid as long as `sni` is: both
  ## call sites hand the result straight to a synchronous shim call, and the
  ## shim copies the material it keeps. Shared by ngSetup and ngReloadCert so
  ## the field list exists once.
  result = newSeq[VqSniCert](sni.len)
  for i in 0 ..< sni.len:
    result[i] = VqSniCert(
      host: sni[i].host.cstring,
      cert_file: sni[i].certFile.cstring, key_file: sni[i].keyFile.cstring,
      cert_pem: sni[i].certPem.cstring, key_pem: sni[i].keyPem.cstring,
      key_password: sni[i].keyPassword.cstring,
      pkcs12_file: sni[i].pkcs12File.cstring,
      pkcs12: (if sni[i].pkcs12.len > 0:
                 cast[ptr uint8](unsafeAddr sni[i].pkcs12[0]) else: nil),
      pkcs12_len: csize_t(sni[i].pkcs12.len))

# --- transport drive (called by eventloop's ngtcp2 h3Drive branch) ----------
proc ngSetup*(core: ptr LoopCore, udpFd: cint, certFile, keyFile: string,
              maxBody, maxStreams, maxFieldSection: int,
              certPem = "", keyPem = "", keyPassword = "",
              pkcs12File = "", pkcs12 = "",
              streamRecvWindow = 0, connRecvWindow = 0,
              maxConnections = 0, maxResetStreams = 0,
              tlsCipherSuites = "", maxTlsVersion = 0,
              verifyClient = 0, clientCaFile = "", clientCaPem = "",
              sni: openArray[H3SniCert] = [],
              maxIdleTimeout = 0, handshakeTimeout = 0,
              handover: ptr Handover = nil, resetKey = "", localPort = 0): bool =
  ## Build this loop's QUIC engine. tlsCipherSuites / maxTlsVersion carry the
  ## operator's TLS policy onto the QUIC side (#359); maxTlsVersion is an
  ## OpenSSL version constant (0 = no cap) and anything below TLS 1.3 makes the
  ## engine refuse to start, since QUIC cannot negotiate below 1.3.
  ## verifyClient is the OpenSSL SSL_VERIFY_* bitmask for mTLS, enforced on h3
  ## exactly as on the TCP listener (#351). `sni` carries the per-host
  ## certificates, each getting its own QUIC context in the shim (#374).
  ## maxIdleTimeout is the max_idle_timeout we advertise, in seconds (0 = the
  ## shim default), which also caps the peer's idle timer and arms ngtcp2's
  ## keep-alive at a third of it. handshakeTimeout is in seconds too (0 = none but
  ## that one). `handover` connects the server's loops, if it has
  ## more than one; this loop takes part in it from here to ngEngineFree. `resetKey` is
  ## the h3ResetKey setting, `localPort` the port of `udpFd`.
  gCore = core
  gUdpFd = udpFd
  gMaxBody = maxBody
  gConnWindow = uint64(connRecvWindow)
  # 0 = the shim's default, see tp.initial_max_stream_data_bidi_remote there.
  gStreamWindow = if streamRecvWindow > 0: streamRecvWindow else: 1024 * 1024
  gMaxStreams = maxStreams
  gHeadsMax = headsMax(maxFieldSection, maxStreams)
  var cfg: VqConfig
  cfg.user = core
  cfg.cb = VqCallbacks(on_accept: cbAccept, on_headers: cbHeaders,
    on_malformed: cbMalformed, on_body: cbBody,
    on_stream_end: cbStreamEnd, on_stream_reset: cbStreamReset,
    on_stream_close: cbStreamClose,
    on_stream_writable: cbStreamWritable, on_stream_sent: cbStreamSent,
    on_conn_close: cbConnClose, on_send: cbSend, on_foreign: cbForeign,
    on_refused: cbRefused)
  # The shim reads these only during vqEngineNew below (synchronous), so the
  # views into these parameters stay valid for the call. A PKCS#12 bundle takes
  # precedence, then in-memory PEM, then the file paths; key_password decrypts an
  # encrypted PEM key or the PKCS#12 bundle.
  cfg.cert_file = certFile.cstring
  cfg.key_file = keyFile.cstring
  cfg.cert_pem = certPem.cstring
  cfg.key_pem = keyPem.cstring
  cfg.key_password = keyPassword.cstring
  cfg.pkcs12_file = pkcs12File.cstring
  cfg.pkcs12 = (if pkcs12.len > 0: cast[ptr uint8](unsafeAddr pkcs12[0]) else: nil)
  cfg.pkcs12_len = csize_t(pkcs12.len)
  cfg.max_body = uint64(maxBody)
  cfg.max_concurrent_streams = uint64(maxStreams)
  cfg.max_connections = uint64(max(0, maxConnections))
  cfg.max_reset_streams = uint64(max(0, maxResetStreams))
  cfg.max_field_section_size = cint(min(maxFieldSection, int(high(cint))))
  cfg.stream_recv_window = uint64(streamRecvWindow)
  cfg.conn_recv_window = uint64(connRecvWindow)
  cfg.tls_cipher_suites = tlsCipherSuites.cstring
  cfg.max_tls_version = cint(maxTlsVersion)
  cfg.verify_client = cint(verifyClient)
  cfg.client_ca_file = clientCaFile.cstring
  cfg.client_ca_pem = clientCaPem.cstring
  var sniC = toVqSni(sni)
  cfg.sni = (if sniC.len > 0: addr sniC[0] else: nil)
  cfg.sni_len = csize_t(sniC.len)
  cfg.max_idle_timeout_sec = uint64(max(0, maxIdleTimeout))
  cfg.handshake_timeout_sec = uint64(max(0, handshakeTimeout))
  cfg.loop_count = 1
  cfg.reset_key = resetKey.cstring
  cfg.local_port = cint(localPort)
  gHandover = handover
  if handover != nil:
    cfg.loop_index = cint(core.id)
    cfg.loop_count = cint(handover.loops)
    cfg.cid_key = addr handover.key[0]
  gEngine = vqEngineNew(addr cfg)
  if gEngine == nil: return false
  if handover != nil: handover.open(core.id, core.outbox.wakeWrite)
  vqSocketNoFragments(udpFd)
  gLocalLen = cuint(sizeof(gLocalSa))
  discard getsocknameC(udpFd, addr gLocalSa[0], addr gLocalLen)
  # Size the receive buffer from the max_udp_payload_size the shim advertises,
  # here rather than lazily, so the two can never disagree while traffic flows
  # (#380). gRecvBufSize is the readable record of it.
  gRecvBuf = newSeq[uint8](ngMaxRecvUdpPayload())
  gRecvBufSize.store(gRecvBuf.len, moRelaxed)
  true

proc ngRecvBufSize*(): int =
  ## The ngReceive buffer size the loops settled on, 0 before any ngSetup. It
  ## must equal ngMaxRecvUdpPayload(): that equality IS the #380 fix, and it is
  ## what the regression test asserts.
  gRecvBufSize.load(moRelaxed)

proc ngTruncatedDrops*(): uint64 =
  ## Datagrams the loop threads dropped because they did not fit the receive
  ## buffer. It should never move: the buffer is 65527 bytes, the largest a UDP
  ## payload can be, so there is no datagram that can arrive truncated. The
  ## MSG_TRUNC branch it counts is a guard against a future smaller buffer, not
  ## a live path, and this is how a test asserts the guard stayed dormant. (It
  ## could only ever move on Linux anyway, where MSG_TRUNC reports the real
  ## datagram length; elsewhere a truncated datagram cannot be told from a full
  ## one and goes to the engine, which drops it when AEAD fails.)
  gTruncDrops.load(moRelaxed)

proc ngPingsSent*(): uint64 =
  ## ACK-less PING frames the server has TRANSMITTED, across every loop thread:
  ## a LOWER bound on keep-alives, an UPPER bound once PTO probes are included.
  ## 0 unless the build set -d:vortexH3FrameLog. Only ever increases, so two
  ## readings can be subtracted.
  ##
  ## A test hook, not a metric: under that define the shim installs an ngtcp2
  ## frame-log callback and counts the PINGs we write in a packet that carries no
  ## ACK, which is the only way to observe from a test that the keep-alive the
  ## shim arms per connection actually emits anything. A black-box h3 test
  ## cannot: curl sends keep-alive PINGs of its own, and those refresh our idle
  ## timer whether we send any or not, so the exchange succeeds either way. The
  ## ACK-less condition is what rejects the PING ngtcp2 appends to an otherwise
  ## non-ack-eliciting packet; it also means a keep-alive that fired while an ACK
  ## was pending is missing from this count (it rode with the ACK -- see
  ## ngPingsSentWithAck) and that a PTO probe, which is ACK-less too, is in it.
  ## The shim has the full case list (#347). The counter is shim-side (a C++
  ## std::atomic) rather than a Nim Atomic like gTruncDrops because the frames
  ## are counted where they are written, inside the engine.
  vqPingTxCount()

proc ngPingsSentWithAck*(): uint64 =
  ## The companion to ngPingsSent: transmitted PINGs that rode in a packet which
  ## also carried an ACK, and so are NOT in that count. Same define, same
  ## monotonicity, 0 in a normal build.
  ##
  ## Mostly the PING ngtcp2 appends to an otherwise non-ack-eliciting packet,
  ## but a keep-alive whose timer happened to fire with an ACK pending lands
  ## here, which is why a test prints it next to ngPingsSent: a run that
  ## undercounted keep-alives looks different from a run that never armed one
  ## (#347).
  vqPingTxWithAckCount()

const ngRecvBudget* = 256
  ## Datagrams one ngReceive call will take off the UDP socket before handing the
  ## loop thread back: a per-drain budget, and the loop may drain up to four
  ## times per pass (h3Drive runs from processOutbox, the main drive, the tick's
  ## sweepWsIdle and the end-of-pass flush re-drive), so the true per-pass
  ## ceiling is four times this. Every datagram is decrypted and parsed
  ## synchronously (vq_engine_recv -> ngtcp2_conn_read_pkt -> nghttp3), so an
  ## unbounded drain
  ## let a UDP source at line rate keep the thread inside the receive loop and
  ## starve every HTTP/1.1 and HTTP/2 fd it owns: TLS handshakes stalled,
  ## responses did not flush, deadlines fired. Forging the datagrams is cheap
  ## because a QUIC server commits per-connection state before validating the
  ## peer's address (no Retry token yet; see acceptConn in the shim) (#381).
  ##
  ## 256 is a work quantum, not a rate limit: a legitimate burst is still fully
  ## received, just across drains of the loop, and the budget only bounds how
  ## long the TCP side waits between them. It is the shape of suspendAccept's
  ## accept-side backoff, except that there is nothing to back off from here --
  ## the next pass simply continues.

proc ngReceiveHanded*(): bool =
  ## Take what other loops received for connections of ours, until the turn is over
  ## or as many are done as fit the inbox. True if there may be more.
  if gHandover == nil: return false
  var budget = maxQueued
  for d in gHandover.take(gCore.id):
    vqEngineRecvHanded(gEngine, d.pkt, csize_t(d.len), d.peer,
                       csize_t(d.peerLen), ngNowNs())
    dec budget
    if budget == 0 or gCore.turnOver: return true

proc ngReceive*(): bool =
  ## Drain pending datagrams from the loop's (nonblocking) UDP socket into the
  ## engine, up to ngRecvBudget of them, or until the turn is over (turnOver: what
  ## they carry may cost far more than they do); the shim's callbacks populate
  ## connections and the ready list. Returns true when either ran out before the
  ## socket did, i.e. the caller should come back without waiting on the
  ## selector. (The UDP fd is level-triggered, so a plain return re-fires too,
  ## but the caller would first have blocked in select for up to a second.)
  ##
  ## The buffer is sized from the max_udp_payload_size we advertise, not from a
  ## path-MTU guess. A conforming client on a large-MTU path (a 9000-byte VPC
  ## MTU, 65536 on loopback) is entitled to fill that advertisement, and the old
  ## 2048-byte buffer had the kernel truncate those datagrams: header protection
  ## and AEAD then failed, ngtcp2 dropped the packet, the client retransmitted
  ## the same oversize datagram, and the connection died on the idle timer with
  ## nothing logged at either end. Clamping the advertisement down to the buffer
  ## instead would have capped every datagram the peer sends us and cost
  ## throughput on exactly those paths (#380). One heap buffer per loop thread:
  ## 64 KB of stack per call is not free.
  if gRecvBuf.len == 0: gRecvBuf = newSeq[uint8](ngMaxRecvUdpPayload())
  var peer: array[128, byte]
  var budget = ngRecvBudget
  while budget > 0:
    var plen = cuint(sizeof(peer))
    let n = recvfromUdp(gUdpFd, addr gRecvBuf[0], csize_t(gRecvBuf.len),
                        recvFlags, addr peer[0], addr plen)
    if n <= 0:                         # socket drained: nothing left to come back for
      gReadNs = ngNowNs()
      return false
    dec budget
    if n > gRecvBuf.len:
      # MSG_TRUNC: recvfrom reported a datagram larger than it copied. Feeding
      # the prefix to ngtcp2 would just fail AEAD and look like line corruption,
      # so drop it as the oversize datagram it is and count it.
      discard gTruncDrops.fetchAdd(1, moRelaxed)
      continue
    vqEngineRecv(gEngine, addr gRecvBuf[0], csize_t(n), addr peer[0], csize_t(plen),
                 addr gLocalSa[0], csize_t(gLocalLen), ngNowNs())
    if gCore.turnOver: break
  true                                 # budget spent; the socket may hold more

proc ngPump*() = vqEnginePump(gEngine, ngNowNs())
proc ngHandleExpiry*() = vqEngineHandleExpiry(gEngine, ngNowNs(), gReadNs)
proc ngClosing*(): bool = vqEngineClosing(gEngine, ngNowNs()) != 0
  ## A client may have missed that we closed its connection (vq_engine_closing).
proc ngDrain*() = vqEngineDrain(gEngine)
  ## The server is about to leave (vq_engine_drain).
proc ngTimeoutMs*(): int =
  let now = ngNowNs()
  let e = vqEngineNextExpiry(gEngine, now)
  if e == high(uint64): -1
  elif e <= now: 0
  else: int((e - now) div 1_000_000) + 1
proc ngReloadCert*(default: H3SniCert, sni: openArray[H3SniCert],
                   clientCaPem: string): bool =
  ## Rotate this loop's QUIC certificate. `default` is the material of the default
  ## certificate, whatever its host, and `sni` that of all per-host ones, host names
  ## included (#356): the engine keeps none that it could use instead. A non-empty
  ## `clientCaPem` replaces the client CA in every context (#432). The shim
  ## builds the replacement contexts and installs them only if everything
  ## loaded, so false means nothing changed; ngLastError says why.
  if gEngine == nil: return false
  var defC = toVqSni([default])
  var sniC = toVqSni(sni)
  vqEngineReloadCert(gEngine, addr defC[0],
                     (if sniC.len > 0: addr sniC[0] else: nil),
                     csize_t(sniC.len), clientCaPem.cstring) == 0
proc ngLastError*(): string =
  ## Why this loop's last ngReloadCert was refused, or -- with no engine, i.e.
  ## after a failed ngSetup -- why the engine could not be built (#352). The
  ## shim owns the buffer, so copy it out before the next call.
  $vqEngineLastError(gEngine)
proc ngNextReady*(next: var tuple[slot: int, gen: uint32, sid: uint64]): bool =
  ## Take the next request to dispatch, one connection after the other, so that one
  ## with many does not hold up the rest (#478). False if there is none.
  while gReady.len > 0:
    let (slot, gen) = gReady.popFirst()
    let h3c = h3ConnOf(gCore, h3SlotFd(slot), gen)
    if h3c == nil: continue
    h3c.inReady = false
    if gCore.full(gCore.h3slots[slot].asyncRunning):    # until driveUnheld
      if h3c.ready.len > 2 * gMaxStreams:              # as in h2HoldReady
        for _ in 0 ..< h3c.ready.len:
          let sid = h3c.ready.popFirst()
          if sid in h3c.streams: h3c.ready.addLast sid
      continue
    next = (slot, gen, 0'u64)
    let some = h3c.nextReady(next.sid)
    h3c.queueReady()
    if some: return true
proc ngAnyReady*(): bool = gReady.len > 0

proc leaveHandover*() =
  ## Other loops keep what they get for this one from now on.
  if gHandover != nil: gHandover.close(gCore.id)

proc ngEngineFree*() =
  ## Release everything this loop thread's h3 state owns. The two threadvar
  ## buffers go with the engine: they are per-thread, so a process that starts and
  ## stops servers leaked gRecvBuf's 64 KiB (plus whatever gReady had grown to)
  ## per loop thread per cycle, which 25 cycles over 4 loops turned into 6 MiB
  ## with nothing to free it.
  if gEngine != nil:
    leaveHandover()
    vqEngineFree(gEngine)
    gEngine = nil
  gRecvBuf = @[]
  reset(gReady)

# --- response emission (codec-compatible) -----------------------------------
proc toVq(hdrs: seq[(string, string)]): seq[VqHeader] =
  result = newSeq[VqHeader](hdrs.len)
  for i, (n, v) in hdrs:
    result[i] = VqHeader(name: n.cstring, name_len: csize_t(n.len),
                         value: v.cstring, value_len: csize_t(v.len))

proc addField(hdrs: var seq[(string, string)], name, val: string) =
  ## A header or trailer field the application supplied, by the rule that all
  ## protocols share (fieldrules.sendableField). Names are lowercase on the wire.
  if sendableField(name): hdrs.add (name.toLowerAscii, wireValue(val))

proc buildRespHeaders(core: ptr LoopCore, code: int, contentType: string,
                      extra: openArray[(string, string)], bodyLen: int64,
                      isHead, bodiless: bool,
                      secHeaders: openArray[(string, string)] = []):
                      seq[(string, string)] =
  result.add (":status", $code)
  # The handler's own Server and Date win: a proxy passes the origin's on.
  if core.serverHeader.len > 0 and not hasField(extra, "server"):
    result.add ("server", core.serverHeader)
  if not hasField(extra, "date"): result.add ("date", core.dateStr)
  if contentType.len > 0 and not bodiless:
    result.add ("content-type", wireValue(contentType))
  if not bodiless and bodyLen >= 0: result.add ("content-length", $bodyLen)
  for (name, val) in extra: result.addField(name, val)
  for (name, val) in secHeaders:               # OWASP baseline; app header wins
    var shadowed = false
    for (hn, _) in extra:
      if cmpIgnoreCase(hn, name) == 0: shadowed = true; break
    if not shadowed: result.addField(name, val)

proc stopIfRequestOpen(conn: H3Conn, sid: uint64) =
  ## The response on `sid` is complete (FIN submitted) while the client has not
  ## finished the request -- a refused Extended CONNECT, or an early answer to a
  ## body still arriving. RFC 9114 4.1: stop reading it with H3_NO_ERROR rather
  ## than keep crediting and buffering bytes nobody will read; the h3 twin of
  ## h2's RST_STREAM(NO_ERROR) (#404). An accepted WebSocket never gets here
  ## (responded at accept), and a finished or already-reset request is skipped.
  ## cbStreamClose still finalizes the sink and credit once the client resets.
  if not conn.live(sid): return
  template st: H3Stream = conn.streams[sid]
  if st.finSeen or st.ws != nil or st.rejected: return
  # 1: stopped. 0: nothing to do (the client already reset the stream, so its
  # close is still charged as a reset). < 0: nghttp3/ngtcp2 failed, and the
  # shim has already set the connection to close (CONNECTION_CLOSE on the
  # next pump), so there is nothing more to do from here either.
  discard vqStreamStopSending(conn.vq, int64(sid))

proc h3Respond*(core: ptr LoopCore, conn: H3Conn, sid: uint64, code: int,
                contentType: string, extraHeaders: openArray[(string, string)],
                body: openArray[char],
                secHeaders: openArray[(string, string)] = []) =
  if not conn.live(sid) or conn.streams[sid].rs.responded or
      conn.streams[sid].rs.fileAnswer: return
  template st: H3Stream = conn.streams[sid]
  st.rs.responded = true
  let bodiless = bodilessStatus(code)
  let hdrs = buildRespHeaders(core, code, contentType, extraHeaders, body.len,
                              st.isHead, bodiless, secHeaders)
  var nv = toVq(hdrs)
  let sendBody = body.len > 0 and not st.isHead and not bodiless
  st.rs.noteStatus(code)
  dropGone(core, st.rs)
  if sendBody: st.rs.noteSent(body.len)
  vqSubmitResponse(conn.vq, int64(sid), cint(code), addr nv[0], csize_t(nv.len),
    (if sendBody: cast[ptr uint8](unsafeAddr body[0]) else: nil),
    (if sendBody: csize_t(body.len) else: 0), 1)
  stopIfRequestOpen(conn, sid)
  core.letBodyGo conn.keyOf(sid)

proc h3SendHead*(core: ptr LoopCore, conn: H3Conn, sid: uint64, code: int,
                 contentType: string, extraHeaders: openArray[(string, string)],
                 contentLength: int64 = -1) =
  ## Send a streamed response's HEADERS and open the body. `contentLength`, if it is
  ## not -1, is declared, and h3StreamFinish reconciles it against what the body
  ## actually wrote (#345).
  if not conn.live(sid) or conn.streams[sid].rs.responded: return
  template st: H3Stream = conn.streams[sid]
  st.rs.responded = true
  st.rs.noteStatus(code)
  st.rs.respStreaming = not st.isHead
  st.respDeclaredLen = contentLength
  st.respBodyWritten = 0
  let hdrs = buildRespHeaders(core, code, contentType, extraHeaders,
                              contentLength, st.isHead, bodiless = false)
  var nv = toVq(hdrs)
  if isEventStream(contentType, extraHeaders):
    vqStreamTakeTurns(conn.vq, int64(sid))       # its head already
  vqSubmitHead(conn.vq, int64(sid), cint(code), addr nv[0], csize_t(nv.len))
  if st.isHead:
    vqStreamFinish(conn.vq, int64(sid))
    stopIfRequestOpen(conn, sid)

proc h3StreamWrite*(conn: H3Conn, sid: uint64, data: openArray[char]): int =
  if not conn.live(sid) or not conn.streams[sid].rs.respStreaming: return 0
  if data.len > 0:
    conn.streams[sid].respBodyWritten += data.len   # reconciled at finish (#345)
    conn.streams[sid].rs.noteSent(data.len)
    return int(vqStreamWrite(conn.vq, int64(sid),
                             cast[ptr uint8](unsafeAddr data[0]), csize_t(data.len)))
  int(vqStreamBacklog(conn.vq, int64(sid)))

proc h3StreamAbort*(conn: H3Conn, sid: uint64) =
  ## Reset a streamed response mid-body (H3_INTERNAL_ERROR). A parked drain
  ## callback is detached first and fired after the reset (#408).
  if not conn.live(sid) or
      not (conn.streams[sid].rs.respStreaming or conn.streams[sid].rs.fileDue): return
  conn.streams[sid].rs.responded = true
  conn.streams[sid].rs.respStreaming = false
  var drainCb = move conn.streams[sid].rs.onRespDrain
  endCut(conn, sid, conn.streams[sid], RequestOutcome.Aborted)
  vqStreamCut(conn.vq, int64(sid), 0x0102)     # H3_INTERNAL_ERROR
  conn.fireEndedDrain(sid, drainCb)

proc h3StreamFinish*(conn: H3Conn, sid: uint64,
                     trailers: openArray[(string, string)] = []) =
  ## Terminate a streamed response with the FIN (preceded by any trailer
  ## section). A body that came up short of (or ran past) a Content-Length the
  ## head already declared is RESET instead: a clean end at the wrong length is a
  ## well-formed lie the peer can only report as a protocol error, so the reset
  ## makes the truncation visible on our side too, as HTTP/1 forces the
  ## connection closed on the same mismatch (#248, #345).
  ##
  ## A parked drain callback is detached first and fired once after the FIN
  ## (or by h3StreamAbort on the mismatch), #408.
  if not conn.live(sid) or not conn.streams[sid].rs.respStreaming: return
  if conn.streams[sid].respDeclaredLen >= 0 and
      conn.streams[sid].respBodyWritten != conn.streams[sid].respDeclaredLen:
    h3StreamAbort(conn, sid)   # resets the stream, fires a parked drain
    return
  conn.streams[sid].rs.respStreaming = false
  var drainCb = move conn.streams[sid].rs.onRespDrain
  # Submit any trailer fields before the FIN so nghttp3 keeps the stream open for
  # the trailing HEADERS (RFC 9114 4.1).
  if trailers.len > 0:
    var lower: seq[(string, string)]
    for (name, val) in trailers: lower.addField(name, val)
    if lower.len > 0:
      var tv = newSeq[VqHeader](lower.len)
      for i in 0 ..< lower.len:
        tv[i] = VqHeader(name: lower[i][0].cstring, name_len: csize_t(lower[i][0].len),
                         value: lower[i][1].cstring, value_len: csize_t(lower[i][1].len))
      vqSubmitTrailers(conn.vq, int64(sid), addr tv[0], csize_t(tv.len))
  vqStreamFinish(conn.vq, int64(sid))
  stopIfRequestOpen(conn, sid)
  conn.core.letBodyGo conn.keyOf(sid)
  conn.fireEndedDrain(sid, drainCb)

proc h3StreamBacklog*(conn: H3Conn, sid: uint64): int =
  if not conn.live(sid): return 0
  int(vqStreamBacklog(conn.vq, int64(sid)))

proc h3RespComp*(conn: H3Conn, sid: uint64): RootRef =
  if sid in conn.streams: conn.streams[sid].rs.respComp else: nil
proc h3RespEnc*(conn: H3Conn, sid: uint64): string =
  if sid in conn.streams: conn.streams[sid].rs.respEnc else: ""
proc h3SetRespComp*(conn: H3Conn, sid: uint64, comp: RootRef, enc: string) =
  if sid in conn.streams:
    conn.streams[sid].rs.respComp = comp
    conn.streams[sid].rs.respEnc = enc

proc h3SetOnBody*(conn: H3Conn, sid: uint64, cb: BodyCb, manualAck = false) =
  if sid notin conn.streams: return
  h3AckBody(conn, sid, high(int))   # a replaced sink's bytes, as in h2SetOnBody
  let replaced = move conn.streams[sid].rs.onBodyCb  # freed last (as in dropGone)
  conn.streams[sid].rs.onBodyCb = cb
  conn.streams[sid].bodyManualAck = manualAck
  if conn.streams[sid].isWsConnect:        # as in h2SetOnBody
    conn.streams[sid].rs.onBodyCb = nil
    conn.streams[sid].rs.bodyTaken = true
    cb(toOpenArray("", 0, -1), true)
    return
  deliverBody(conn, sid, conn.streams[sid].finSeen or conn.streams[sid].bodyCut or
                         conn.streams[sid].refused)

proc h3AckBody*(conn: H3Conn, sid: uint64, n: int) {.gcsafe.} =
  ## Replenish `n` consumed request-body bytes of a streaming h3 stream by
  ## extending QUIC stream+connection flow control. nghttp3_conn_read_stream
  ## does not credit DATA-frame payload (RFC 9000 flow control is the app's to
  ## drive), so a manualAck consumer must ack what it reads or the peer stalls
  ## once the initial window fills. Mirrors h2AckBody's WINDOW_UPDATE; the
  ## auto-ack default replenishes in deliverBody instead.
  ## Never more than the sink was given and has not acked: one that was taken
  ## over (h3SetOnBody) may still ack.
  if conn.live(sid) and conn.streams[sid].rs.reqStreaming:   # a buffered body was credited already
    let owed = min(n, conn.streams[sid].uncredited - conn.streams[sid].body.len)
    if owed > 0:
      vqStreamConsume(conn.vq, int64(sid), csize_t(owed))
      conn.streams[sid].uncredited -= owed

proc h3Goaway*(conn: H3Conn) =
  ## Initial GOAWAY notice (RFC 9114 5.2): "shutting down", max stream id.
  if conn.vq == nil or conn.goneAway: return
  conn.goneAway = true
  vqConnGoaway(conn.vq)

proc h3Shutdown*(conn: H3Conn): bool {.discardable.} =
  ## Final GOAWAY (RFC 9114 5.2): the definitive last-accepted stream id. Sent
  ## after h3Goaway's notice, once the drain has given in-flight requests a
  ## chance to finish, so the peer learns the request boundary. True if it was not sent
  ## before.
  if conn.vq == nil or conn.finalGoaway: return
  conn.finalGoaway = true
  vqConnShutdown(conn.vq)
  true

proc h3GracefulClose*(conn: H3Conn, code = h3NoError) =
  ## Complete a clean shutdown of this connection: flush the final GOAWAY, then
  ## emit a QUIC CONNECTION_CLOSE(H3_NO_ERROR) instead of going silent (which would
  ## force the peer to idle-time-out). Unlike h3Free this does NOT tear down the
  ## Nim H3Conn/streams: the shim keeps the connection alive until the frames are
  ## on the wire, then reaps it and fires on_conn_close -> cbConnClose, which
  ## drives h3FreeSlot. Idempotent (guarded by `closing`).
  if conn.vq == nil or conn.closing: return
  conn.closing = true
  vqConnCloseGraceful(conn.vq, code)

proc h3Free*(conn: H3Conn) =
  # Snapshot the parked callbacks and detach them BEFORE firing any, so a
  # callback that responds cannot invalidate the mpairs iterator; then clear the
  # table and fire. Deliver onBodyCb(last=true) AND onRespDrain for every open
  # stream so a suspended req.read()/res.drained() resumes instead of stranding a
  # zombie coroutine when the whole connection dies (#250; matches h2NotifyClosed).
  var bodyCbs: seq[BodyCb]
  var drainCbs: seq[(uint32, RespDrain)]
  h3EndAll(conn, RequestOutcome.Aborted)      # the client's close ended them already
  for sid, st in conn.streams.mpairs:
    noteIfClientLeft(conn, sid, st)
    if st.ws != nil:                           # ahead of `keep`, for its onClose
      let w = WsConn(st.ws)
      st.ws = nil
      wsStreamClosed(conn.core, nil, w)
    conn.core.keep reqKey(h3SlotFd(conn.slot),
                          conn.core.h3slots[conn.slot].gen, uint32(sid), 0)
    if st.rs.onBodyCb != nil:
      bodyCbs.add st.rs.onBodyCb; st.rs.onBodyCb = nil
    if st.rs.onRespDrain != nil:
      drainCbs.add (uint32(sid), st.rs.onRespDrain); st.rs.onRespDrain = nil
  conn.streams.clear()
  for cb in bodyCbs.mitems: conn.core.endSink(cb)
  for (sid, cb) in drainCbs.mitems:
    conn.core.endDrain(cb, h3SlotFd(conn.slot),
                       conn.core.h3slots[conn.slot].gen, sid)
  if conn.vq != nil:
    vqConnClose(conn.vq, h3NoError)
    conn.vq = nil

# --- WebSocket over HTTP/3 (RFC 9220 Extended CONNECT) ----------------------
const inFlightRoom = 16 * 1024 * 1024
  ## What a WebSocket may have on its way to the client beyond maxWsSendBacklog,
  ## if that is less. All that follows a lost packet has to be kept until the client
  ## has it, and one that acknowledges everything but that packet had the server keep
  ## all it sent it, none of which counts as unsent (#528).

proc wsFlushH3ng(core: ptr LoopCore, c: ptr Connection, w: WsConn) {.nimcall, gcsafe.} =
  ## WsConn.flush for HTTP/3: push produced frames as DATA (nghttp3 serves them),
  ## then finalize on close or fire onDrain when the backlog empties.
  let conn = H3Conn(w.h3conn)
  let sid = uint64(w.stream)
  if not conn.live(sid):
    wsDropBacklog(core, c, w)
    return
  let credit = wsTakeCredit(w)
  if credit > 0: vqStreamExtend(conn.vq, int64(sid), csize_t(credit))
  # The client stopped reading this stream: its frames go nowhere, and a close
  # has nothing to wait for.
  let shut = vqStreamWriteShut(conn.vq, int64(sid)) != 0
  template left: int =
    if shut: 0 else: int(vqStreamBacklog(conn.vq, int64(sid)))
  template push(data: string) =
    if not shut and data.len > 0:
      discard vqStreamWrite(conn.vq, int64(sid),
                            cast[ptr uint8](addr data[0]), csize_t(data.len))
  let queued = w.h2Pending
  w.h2Pending = left
  if w.h2Pending < queued: wsOutputMoved(c, w, queued - w.h2Pending)
  push w.outBuf
  w.outBuf.setLen 0
  var chunk: string
  while left < wsTransportMax and w.takeWaiting(chunk): push chunk
  let backlog = left
  let limit = core.config.maxWsSendBacklog
  if limit > 0 and not shut and
      int(vqStreamUnacked(conn.vq, int64(sid))) > satAdd(limit, max(limit, inFlightRoom)):
    w.overflow = true
    wsQueueDue(core, w)
  w.h2Pending = backlog
  if backlog > 0: w.backedUp = true
  wsNoteBacklog(core, nil, w)
  if backlog == 0:
    if w.wantClose:
      # The stream is settled before onClose runs: a callback that raised here
      # left it open and unfinished. As on h2, a close the application did not ask
      # for counts as the client leaving, for a later req.blocking (#433).
      noteIfClientLeft(conn, sid, conn.streams[sid])
      conn.streams[sid].ws = nil
      conn.streams[sid].wsFinished = true
      vqStreamFinish(conn.vq, int64(sid))
      wsStreamClosed(core, nil, w)
    else: wsEmptied(core, w)

proc h3WsHeld*(w: WsConn): bool =
  ## h3 twin of h2WsHeld: queued behind other streams, not held back by the peer.
  let conn = H3Conn(w.h3conn)
  if conn == nil or conn.vq == nil: return false
  let acked = vqConnAcked(conn.vq, 0) + vqConnAcked(conn.vq, 1)
  let moved = acked != w.outSeen
  w.outSeen = acked
  moved and vqStreamBacklog(conn.vq, int64(w.stream)) > 0 and
    vqStreamWindow(conn.vq, int64(w.stream)) > 0

proc h3WsAbort*(w: WsConn) =
  ## Reset a WebSocket stream whose peer does not take our close frame, and
  ## deliver onClose (1006) if it is still owed.
  let conn = H3Conn(w.h3conn)
  let sid = uint64(w.stream)
  if not conn.live(sid) or conn.streams[sid].ws != w: return
  noteIfClientLeft(conn, sid, conn.streams[sid])
  conn.streams[sid].ws = nil
  conn.streams[sid].wsFinished = true
  vqStreamCut(conn.vq, int64(sid), 0x010c)            # H3_REQUEST_CANCELLED
  wsStreamClosed(conn.core, nil, w)

proc h3WsAccept*(core: ptr LoopCore, conn: H3Conn, sid: uint64, fd: int32,
                 gen: uint32, maxMessage: int, extensionsOffer, protocolsOffer: string,
                 serverProtocols: openArray[string]): bool =
  ## Accept an Extended CONNECT WebSocket: 200 headers (no FIN, stream stays
  ## open) and attach a WsConn whose frames tunnel through h3 DATA.
  if not conn.live(sid): return false
  template st: H3Stream = conn.streams[sid]
  if not st.isWsConnect or st.rs.responded or st.ws != nil: return false
  st.rs.responded = true
  let (w, proto, ext) = wsSetup(core, fd, gen, maxMessage, uint32(sid),
                                extensionsOffer, protocolsOffer, serverProtocols)
  w.flush = wsFlushH3ng
  w.h3conn = conn
  st.ws = w
  vqStreamTunnel(conn.vq, int64(sid))
  # Hand over any frames the client pipelined with the Extended CONNECT
  # handshake (#259), and its FIN (#261), as h2WsAccept does: DATA that arrived
  # while there was no WsConn is in st.body.
  let held = st.body.len
  creditRemainder(conn, st)      # the connection's; the stream's as w consumes them
  wsHandOver(core, w, move st.body, st.finSeen, held)
  var hdrs: seq[(string, string)] = @[(":status", "200")]
  if core.serverHeader.len > 0: hdrs.add ("server", core.serverHeader)
  hdrs.add ("date", core.dateStr)
  if proto.len > 0: hdrs.add ("sec-websocket-protocol", proto)
  if ext.len > 0: hdrs.add ("sec-websocket-extensions", ext)
  var nv = toVq(hdrs)
  vqSubmitHead(conn.vq, int64(sid), cint(200), addr nv[0], csize_t(nv.len))
  st.rs.noteStatus(200)
  fillHead(core, st.rs, st.headers)
  endLife(core, st.rs, RequestOutcome.Completed)
  true

proc h3WsLookup(corep: pointer, fd: int32, gen: uint32,
                stream: uint32): RootRef {.nimcall, gcsafe.} =
  let core = cast[ptr LoopCore](corep)
  let conn = h3ConnOf(core, fd, gen)
  if conn != nil and uint64(stream) in conn.streams:
    return conn.streams[uint64(stream)].ws
  nil

proc installH3WsHooks*(core: ptr LoopCore) =
  core.hooks.wsH3Lookup = h3WsLookup
