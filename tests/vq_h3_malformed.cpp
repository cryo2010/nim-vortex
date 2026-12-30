// Test harness for #362: a connection error from nghttp3 must be terminal.
//
// There is no in-process QUIC client in the tree (the aioquic harnesses in
// conformance/ need docker), and a malformed HTTP/3 frame sequence cannot be
// produced with curl, so this drives the shim's own recv_stream_data callback
// instead of a real datagram. That is exactly the path the bug lives on:
// cbRecvStreamData needs no ngtcp2_conn on the error path (it only touches
// c->h3 and, on success, the flow-control extends), so the two STREAM frames of
// one hostile datagram can be replayed as two back-to-back callback calls.
//
// Including the shim's translation unit gives access to its internals (the
// anonymous namespace). This file is compiled ONLY by tests/test_http3_malformed
// .nim, which does not import the vortex h3 backend, so the shim's extern "C"
// ABI is defined exactly once in that binary.
#include "vq_ngtcp2.cpp"   // NOLINT: deliberate, see above

namespace {

// A request stream that opens with DATA (type 0x00, length 5, "hello") instead
// of HEADERS: RFC 9114 4.1 requires HEADERS first, so nghttp3 fails the
// CONNECTION with H3_FRAME_UNEXPECTED.
const uint8_t kDataBeforeHeaders[] = {0x00, 0x05, 'h', 'e', 'l', 'l', 'o'};

}  // namespace

extern "C" {

// Returns a bitmask of observations (see tests/test_http3_malformed.nim), or a
// negative value if the harness itself could not be set up.
int vq_test_malformed_h3(void) {
  Engine e;
  Conn c;
  c.engine = &e;

  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  static const nghttp3_callbacks cbs{};   // no callbacks: nothing to deliver
  if (nghttp3_conn_server_new(&c.h3, &cbs, &settings, nullptr, &c) != 0)
    return -1;

  int result = 0;

  // Frame 1: the malformed request stream. cbRecvStreamData must report the
  // failure to ngtcp2 so it stops parsing the datagram.
  int rv = cbRecvStreamData(nullptr, 0, 0, 0, kDataBeforeHeaders,
                            sizeof kDataBeforeHeaders, &c, nullptr);
  if (rv != 0) result |= 1;
  if (rv == NGTCP2_ERR_CALLBACK_FAILURE) result |= 2;
  if (c.h3 == nullptr) result |= 4;                 // the fix for #362
  if (c.wantClose) result |= 8;
  if (c.ccerr.type == NGTCP2_CCERR_TYPE_APPLICATION &&
      c.ccerr.error_code == NGHTTP3_H3_FRAME_UNEXPECTED)
    result |= 16;

  // Frame 2 of the same datagram, on another stream. Before the fix this
  // re-entered nghttp3_conn_read_stream on the poisoned connection (undefined
  // behavior); it must now be a no-op.
  const uint8_t more[] = {'x'};
  int rv2 = cbRecvStreamData(nullptr, 0, 4, 0, more, sizeof more, &c, nullptr);
  if (rv2 == 0 && c.h3 == nullptr) result |= 32;

  return result;   // ~Conn tolerates h3 == nullptr (no double nghttp3_conn_del)
}

// 0 if a request that was refused is not waited for any more, though the client has
// neither finished nor reset it (#514). A client that uses ngtcp2 cannot do that:
// it answers our STOP_SENDING.
int vq_test_refused_h3(void) {
  Engine e;
  e.cfg.max_field_section_size = 1000;
  Conn c;
  c.engine = &e;
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  static const nghttp3_callbacks cbs{};
  if (nghttp3_conn_server_new(&c.h3, &cbs, &settings, nullptr, &c) != 0)
    return -1;
  auto s = std::make_unique<Stream>();
  s->id = 0;
  c.streams[0] = std::move(s);
  auto *conn = reinterpret_cast<VqConn *>(&c);
  if (vq_conn_head_pending(conn) != 1) return -2;
  const uint8_t tooLarge[] = {0x01, 0x47, 0xd1};      // HEADERS of 2001 bytes
  if (cbRecvStreamData(nullptr, 0, 0, 0, tooLarge, sizeof tooLarge, &c,
                       nullptr) != 0 || !c.streams[0]->dropped)
    return -3;
  return vq_conn_head_pending(conn);
}

// 0 if a connection that fails while nghttp3 calls back (#512) is gone for every
// other caller at once, but freed only when nghttp3 has returned.
int vq_test_failed_in_callback(void) {
  static Conn *conn;
  static int seen;
  seen = 0;
  Engine e;
  Conn c;
  conn = &c;
  c.engine = &e;
  e.cfg.cb.on_body = [](void *, void *, int64_t, uint8_t *, size_t) {
    failConn(conn, NGHTTP3_ERR_QPACK_FATAL);
    if (conn->h3) seen |= 1;                 // still in use by others
    if (!conn->h3Failed) seen |= 2;          // freed under nghttp3
    // Nothing of this reaches nghttp3.
    vq_stream_stop_sending(reinterpret_cast<VqConn *>(conn), 0);
    vq_stream_write(reinterpret_cast<VqConn *>(conn), 0, nullptr, 0);
  };
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  nghttp3_callbacks cbs{};
  cbs.recv_data = h3RecvData;
  if (nghttp3_conn_server_new(&c.h3, &cbs, &settings, nullptr, &c) != 0 ||
      nghttp3_qpack_decoder_new(&c.qdec, 0, 0, nghttp3_mem_default()) != 0 ||
      nghttp3_qpack_stream_context_new(&c.qctx, 0, nghttp3_mem_default()) != 0)
    return -1;
  nghttp3_conn_set_max_client_streams_bidi(c.h3, 1);
  c.streams[0] = std::make_unique<Stream>();
  c.streams[0]->id = 0;
  // GET https://a/, then two DATA frames of a byte each
  const uint8_t bytes[] = {0x01, 0x08, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 1, 'a',
                           0x00, 0x01, 'x', 0x00, 0x01, 'y'};
  if (cbRecvStreamData(nullptr, 0, 0, 0, bytes, sizeof bytes, &c, nullptr) !=
      NGTCP2_ERR_CALLBACK_FAILURE) seen |= 4;
  if (!c.wantClose) seen |= 8;               // on_body was never called
  if (c.h3 || c.h3Failed) seen |= 16;        // not freed at all
  return seen;
}

// 0 if a stream we cut is ours, and stays so when it is cut again, but not one that
// the client had reset or stopped reading before.
int vq_test_cut_h3(void) {
  Engine e;
  Conn c;
  c.engine = &e;
  for (int64_t id : {0, 4, 8}) {
    c.streams[id] = std::make_unique<Stream>();
    c.streams[id]->id = id;
  }
  c.streams[4]->peerReset = true;
  c.streams[8]->writeShut = true;
  int result = 0;
  for (int turn = 0; turn < 2; turn++) {
    for (int64_t id : {0, 4, 8})
      vq_stream_cut(reinterpret_cast<VqConn *>(&c), id, 0x10c);
    if (!c.streams[0]->cut) result |= 1;
    if (c.streams[4]->cut) result |= 2;
    if (c.streams[8]->cut) result |= 4;
  }
  return result;
}

}  // extern "C"
