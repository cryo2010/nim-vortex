// A small QUIC client for the HTTP/3 tests: it sends the bytes it is given on
// the streams it is given, so a test can send what curl refuses to. ngtcp2 does
// the transport; HTTP/3 is the test's business, except that a response's field
// section is decoded here, with nghttp3's QPACK decoder. One connection per
// handle, driven by the caller (h3c_poll). Used through tests/h3client.nim.

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <nghttp3/nghttp3.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace h3client {

struct Stream {
  std::deque<std::string> out;   // everything written, a string for each write.
                             // ngtcp2 borrows it until it is acknowledged, so
                             // none of them ever moves
  size_t at = 0, sent = 0;   // which goes out next, and how much of it did
  bool finQueued = false, finSent = false, blocked = false;
  std::string in;
  bool inFin = false, reset = false, stopped = false;
  uint64_t resetCode = 0;
};

struct Client {
  ngtcp2_crypto_conn_ref ref{};
  int fd = -1;
  sockaddr_in local{}, remote{};
  sockaddr_in dest{};        // where packets go: `remote`, but see h3c_aim
  SSL_CTX *ctx = nullptr;
  SSL *ssl = nullptr;
  ngtcp2_crypto_ossl_ctx *ossl = nullptr;
  ngtcp2_conn *conn = nullptr;
  std::map<int64_t, Stream> streams;
  bool handshaked = false, closed = false;
  uint64_t window = 0;       // of a request stream that is never read, or 0
  bool deaf = false;         // drop what arrives, as a lossy network would
  long long dropped = 0;     // datagrams lost that way
  uint64_t sent = 0;         // stream bytes that went out, each counted once
  uint64_t closeCode = 0;
  bool hold = false;         // keep what is to go out in `held`
  int copies = 1;
  bool stateless = false;    // a stateless reset ended the connection
  size_t maxRx = 65536;      // what is bigger does not arrive
  size_t largest = 0;        // of what did
  std::vector<std::string> held;
  int64_t holeId = -1;       // the packets with byte `holeAt` of this stream are
  uint64_t holeAt = 0;       // never taken, nor acknowledged

  ~Client() {
    if (conn) ngtcp2_conn_del(conn);
    if (ossl) ngtcp2_crypto_ossl_ctx_del(ossl);
    if (ssl) { SSL_set_app_data(ssl, nullptr); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
    if (fd >= 0) close(fd);
  }
};

#ifdef VORTEX_FUZZ
extern "C" uint64_t vortexFuzzNow(void);   // the clock of fuzz/h3harness.nim
uint64_t now() { return vortexFuzzNow(); }
#else
uint64_t now() {
  return static_cast<uint64_t>(
      std::chrono::steady_clock::now().time_since_epoch() /
      std::chrono::nanoseconds(1));
}
#endif

thread_local Client *reading = nullptr;   // the one whose packets are decrypted

// A QUIC variable-length integer; past the end it leaves p > e.
uint64_t varint(const uint8_t *&p, const uint8_t *e) {
  if (p >= e) { p = e + 1; return 0; }
  int more = (1 << (*p >> 6)) - 1;
  uint64_t v = *p++ & 63;
  while (more-- && p < e) v = v << 8 | *p++;
  return v;
}

// Does a packet with these frames carry byte `at` of stream `id`?
bool carries(const uint8_t *p, size_t n, int64_t id, uint64_t at) {
  const uint8_t *e = p + n;
  while (p < e) {
    uint64_t t = varint(p, e);
    if (t >= 0x08 && t <= 0x0f) {                          // STREAM
      int64_t sid = static_cast<int64_t>(varint(p, e));
      uint64_t off = t & 4 ? varint(p, e) : 0;
      uint64_t len = t & 2 ? varint(p, e) : p < e ? e - p : 0;
      if (sid == id && off <= at && at < off + len) return true;
      if (len > static_cast<uint64_t>(e - p)) return false;
      p += len;
    } else if (t == 2 || t == 3) {                         // ACK
      varint(p, e); varint(p, e);
      uint64_t ranges = varint(p, e);
      varint(p, e);
      for (; ranges && p < e; ranges--) { varint(p, e); varint(p, e); }
      if (t == 3) { varint(p, e); varint(p, e); varint(p, e); }
    } else if (t == 0x10) varint(p, e);                    // MAX_DATA
    else if (t == 0x11) { varint(p, e); varint(p, e); }    // MAX_STREAM_DATA
    else if (t > 1) return false;                          // but PADDING and PING
  }
  return false;
}

int decrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead,
            const ngtcp2_crypto_aead_ctx *ctx, const uint8_t *src, size_t n,
            const uint8_t *nonce, size_t noncelen, const uint8_t *ad, size_t adlen) {
  int rv = ngtcp2_crypto_decrypt_cb(dest, aead, ctx, src, n, nonce, noncelen, ad, adlen);
  Client *c = reading;
  return rv == 0 && c && c->holeId >= 0 && n > 16 &&
                 carries(dest, n - 16, c->holeId, c->holeAt)
             ? NGTCP2_ERR_DECRYPT : rv;
}

Client *self(void *u) { return static_cast<Client *>(u); }

int onData(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t,
           const uint8_t *data, size_t n, void *u, void *) {
  Stream &s = self(u)->streams[id];
  if (n) s.in.append(reinterpret_cast<const char *>(data), n);
  if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) s.inFin = true;
  if (!self(u)->window) ngtcp2_conn_extend_max_stream_offset(conn, id, n);
  ngtcp2_conn_extend_max_offset(conn, n);
  return 0;
}

int onReset(ngtcp2_conn *, int64_t id, uint64_t, uint64_t code, void *u, void *) {
  Stream &s = self(u)->streams[id];
  s.reset = true;
  s.resetCode = code;
  return 0;
}

int onWindow(ngtcp2_conn *, int64_t id, uint64_t, void *u, void *) {
  self(u)->streams[id].blocked = false;
  return 0;
}

int onHandshake(ngtcp2_conn *, void *u) {
  self(u)->handshaked = true;
  return 0;
}

// A socket on another port, connected to the server.
bool openSocket(Client *c) {
  c->fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (connect(c->fd, reinterpret_cast<sockaddr *>(&c->dest),
              sizeof c->dest) != 0) return false;
  socklen_t ln = sizeof c->local;
  return getsockname(c->fd, reinterpret_cast<sockaddr *>(&c->local), &ln) == 0;
}

int newCid(ngtcp2_conn *, ngtcp2_cid *cid, uint8_t *token, size_t n, void *) {
  RAND_bytes(cid->data, static_cast<int>(n));
  cid->datalen = n;
  RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
  return 0;
}

void randCb(uint8_t *p, size_t n, const ngtcp2_rand_ctx *) {
  RAND_bytes(p, static_cast<int>(n));
}

void flush(Client *c) {
  uint8_t buf[1452];
  ngtcp2_path_storage ps;
  ngtcp2_path_storage_zero(&ps);
  ngtcp2_pkt_info pi;
  while (!c->closed) {
    int64_t id = -1;
    Stream *s = nullptr;
    if (c->handshaked)
      for (auto &[sid, st] : c->streams)
        if (!st.blocked && !st.stopped &&
            (st.at < st.out.size() || (st.finQueued && !st.finSent))) {
          id = sid;
          s = &st;
          break;
        }
    ngtcp2_vec v{};
    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
    if (s) {
      if (s->at < s->out.size()) {
        std::string &piece = s->out[s->at];
        v.base = reinterpret_cast<uint8_t *>(piece.data()) + s->sent;
        v.len = piece.size() - s->sent;
      }
      if (s->finQueued && s->at + 1 >= s->out.size()) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
    }
    ngtcp2_ssize took = -1;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(c->conn, &ps.path, &pi, buf,
        sizeof buf, &took, flags, id, s ? &v : nullptr, s ? 1 : 0, now());
    if (s && took >= 0) {
      s->sent += static_cast<size_t>(took);
      c->sent += static_cast<uint64_t>(took);
      if (s->at < s->out.size() && s->sent == s->out[s->at].size()) {
        ++s->at;
        s->sent = 0;
      }
      if (s->finQueued && s->at == s->out.size()) s->finSent = true;
    }
    if (n == NGTCP2_ERR_WRITE_MORE) continue;
    if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) { s->blocked = true; continue; }
    if (n == NGTCP2_ERR_STREAM_SHUT_WR || n == NGTCP2_ERR_STREAM_NOT_FOUND) {
      s->stopped = true;
      continue;
    }
    if (n < 0) { c->closed = true; return; }
    if (n == 0) return;
    if (c->hold) c->held.emplace_back(reinterpret_cast<char *>(buf), n);
    else for (int i = 0; i < c->copies; i++) send(c->fd, buf, static_cast<size_t>(n), 0);
  }
}

}  // namespace h3client

using h3client::Client;
using h3client::Stream;

extern "C" {

// Drive the connection for up to `ms` milliseconds, or until something arrived.
// Nonzero while it is open.
int h3c_poll(void *p, int ms) {
  auto *c = static_cast<Client *>(p);
  using namespace h3client;
  flush(c);
  if (c->closed) return 0;
  uint64_t expiry = ngtcp2_conn_get_expiry(c->conn), t = now();
  if (expiry != UINT64_MAX) {
    int left = expiry <= t ? 0 : static_cast<int>((expiry - t) / 1000000) + 1;
    if (left < ms) ms = left;
  }
  pollfd pf{c->fd, POLLIN, 0};
  poll(&pf, 1, ms);
  uint8_t buf[65536];
  ngtcp2_path path{{reinterpret_cast<sockaddr *>(&c->local), sizeof c->local},
                   {reinterpret_cast<sockaddr *>(&c->remote), sizeof c->remote},
                   nullptr};
  for (;;) {
    ssize_t n = recv(c->fd, buf, sizeof buf, MSG_DONTWAIT);
    if (n <= 0) break;
    if (c->deaf || static_cast<size_t>(n) > c->maxRx) { c->dropped++; continue; }
    c->largest = std::max(c->largest, static_cast<size_t>(n));
    ngtcp2_pkt_info pi{};
    reading = c;
    int rv = ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf,
                                  static_cast<size_t>(n), now());
    if (rv != 0) {
      c->closed = true;
      if (rv == NGTCP2_ERR_DRAINING)
        c->closeCode = ngtcp2_conn_get_ccerr(c->conn)->error_code;
      return 0;
    }
  }
  if (ngtcp2_conn_get_expiry(c->conn) <= now() &&
      ngtcp2_conn_handle_expiry(c->conn, now()) != 0) {
    c->closed = true;
    return 0;
  }
  flush(c);
  return c->closed ? 0 : 1;
}

void h3c_free(void *p) { delete static_cast<Client *>(p); }

// Go on from another local port. With `newCid` as a client that knows it moved
// (RFC 9000 9): it uses another connection id, once it has one to spare.
// Without, as one behind a NAT that gave it another port. 0 when it is done.
int h3c_move(void *p, int newCid) {
  auto *c = static_cast<Client *>(p);
  using namespace h3client;
  const int old = c->fd;
  sockaddr_in was = c->local;
  if (!openSocket(c)) return -1;
  ngtcp2_path path{{reinterpret_cast<sockaddr *>(&c->local), sizeof c->local},
                   {reinterpret_cast<sockaddr *>(&c->remote), sizeof c->remote},
                   nullptr};
  if (!newCid) {
    ngtcp2_conn_set_local_addr(c->conn, &path.local);
  } else if (int rv = ngtcp2_conn_initiate_immediate_migration(c->conn, &path,
                                                               now())) {
    close(c->fd);
    c->fd = old;
    c->local = was;
    return rv;
  }
  close(old);
  return 0;
}

// Send what there is to send now with the last datagram first, as a network may.
void h3c_flush_reversed(void *p) {
  auto *c = static_cast<Client *>(p);
  c->hold = true;
  h3client::flush(c);
  c->hold = false;
  for (auto it = c->held.rbegin(); it != c->held.rend(); ++it)
    send(c->fd, it->data(), it->size(), 0);
  c->held.clear();
}

// Lose every datagram that arrives from now on, or stop losing them.
void h3c_deaf(void *p, int on) { static_cast<Client *>(p)->deaf = on != 0; }
long long h3c_dropped(void *p) { return static_cast<Client *>(p)->dropped; }
int h3c_handshaked(void *p) { return static_cast<Client *>(p)->handshaked; }

void *h3c_begin(int port, uint64_t window, uint64_t uniWindow, int alpn, int idle);

// Connect to 127.0.0.1:port and complete the handshake, or have it refused
// (h3c_handshaked); null if there is not even a socket. `window`: all that the server
// may send on a request stream, 0 for no such end. Without `alpn` the ClientHello has
// no such extension. `uniWindow` is what the server may send on each of its
// unidirectional streams.
void *h3c_connect(int port, uint64_t window, uint64_t uniWindow, int alpn) {
  void *p = h3c_begin(port, window, uniWindow, alpn, 60);
  auto *c = static_cast<Client *>(p);
  for (int i = 0; c && i < 1000 && !c->handshaked && !c->closed; i++) h3c_poll(p, 10);
  return p;
}

// The same with nothing sent yet: h3c_poll does the handshake. `alpn` 2 offers another
// protocol than h3. After `idle` seconds without a packet the connection is over.
void *h3c_begin(int port, uint64_t window, uint64_t uniWindow, int alpn, int idle) {
  using namespace h3client;
  static std::once_flag once;
  std::call_once(once, [] { ngtcp2_crypto_ossl_init(); });
  auto *c = new Client;
  c->window = window;
  c->remote.sin_family = AF_INET;
  c->remote.sin_port = htons(static_cast<uint16_t>(port));
  inet_pton(AF_INET, "127.0.0.1", &c->remote.sin_addr);
  c->dest = c->remote;
  if (!openSocket(c)) { delete c; return nullptr; }

  c->ctx = SSL_CTX_new(TLS_client_method());
  c->ssl = SSL_new(c->ctx);
  c->ref.user_data = c;
  c->ref.get_conn = [](ngtcp2_crypto_conn_ref *r) {
    return static_cast<Client *>(r->user_data)->conn;
  };
  SSL_set_app_data(c->ssl, &c->ref);
  SSL_set_connect_state(c->ssl);
  static const unsigned char h3[] = {2, 'h', '3'};
  static const unsigned char other[] = {2, 'h', '2'};
  if (alpn) SSL_set_alpn_protos(c->ssl, alpn == 2 ? other : h3, sizeof h3);
  SSL_set_tlsext_host_name(c->ssl, "localhost");
  ngtcp2_crypto_ossl_configure_client_session(c->ssl);
  ngtcp2_crypto_ossl_ctx_new(&c->ossl, c->ssl);

  ngtcp2_callbacks cb{};
  cb.client_initial = ngtcp2_crypto_client_initial_cb;
  cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  cb.encrypt = ngtcp2_crypto_encrypt_cb;
  cb.decrypt = decrypt;
  cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
  cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
  cb.update_key = ngtcp2_crypto_update_key_cb;
  cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
  cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
  cb.handshake_completed = onHandshake;
  cb.recv_stream_data = onData;
  cb.stream_reset = onReset;
  cb.extend_max_stream_data = onWindow;
  cb.rand = randCb;
  cb.get_new_connection_id = newCid;
  cb.recv_stateless_reset = [](ngtcp2_conn *, const ngtcp2_pkt_stateless_reset *,
                               void *u) {
    static_cast<Client *>(u)->stateless = true;
    return 0;
  };

  ngtcp2_settings st;
  ngtcp2_settings_default(&st);
  st.initial_ts = now();
  ngtcp2_transport_params tp;
  ngtcp2_transport_params_default(&tp);
  tp.initial_max_data = window > 16 << 20 ? window : 16 << 20;
  tp.initial_max_stream_data_bidi_local = window ? window : 4 << 20;
  tp.initial_max_stream_data_uni = uniWindow;
  tp.initial_max_streams_uni = 100;
  tp.max_idle_timeout = idle * NGTCP2_SECONDS;
  tp.active_connection_id_limit = 8;
  ngtcp2_cid dcid, scid;
  dcid.datalen = scid.datalen = 16;
  RAND_bytes(dcid.data, 16);
  RAND_bytes(scid.data, 16);
  ngtcp2_path path{{reinterpret_cast<sockaddr *>(&c->local), sizeof c->local},
                   {reinterpret_cast<sockaddr *>(&c->remote), sizeof c->remote},
                   nullptr};
  if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                             &cb, &st, &tp, nullptr, c) != 0) {
    delete c;
    return nullptr;
  }
  ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl);
  return c;
}

// A new stream id, or -1 when the server grants no more.
long long h3c_open(void *p, int uni) {
  auto *c = static_cast<Client *>(p);
  int64_t id = -1;
  const int rv = uni ? ngtcp2_conn_open_uni_stream(c->conn, &id, nullptr)
                     : ngtcp2_conn_open_bidi_stream(c->conn, &id, nullptr);
  if (rv != 0) return -1;
  c->streams[id];
  return id;
}

// Queue bytes. Sent by the next h3c_poll.
void h3c_send(void *p, long long id, const char *data, size_t n, int fin) {
  Stream &s = static_cast<Client *>(p)->streams[id];
  if (n) s.out.emplace_back(data, n);
  if (fin) s.finQueued = true;
}

// RESET_STREAM, and STOP_SENDING for the other direction.
void h3c_abandon(void *p, long long id, unsigned long long code) {
  auto *c = static_cast<Client *>(p);
  c->streams[id].stopped = true;
  ngtcp2_conn_shutdown_stream(c->conn, 0, id, code);
}

// Let the server send `n` more bytes on a stream, for a client with a `window`.
void h3c_grow(void *p, long long id, uint64_t n) {
  ngtcp2_conn_extend_max_stream_offset(static_cast<Client *>(p)->conn, id, n);
}

// Whether a stateless reset ended the connection.
int h3c_stateless(void *p) { return static_cast<Client *>(p)->stateless; }

// Send to another port from now on, from the same one. The connection does not know.
void h3c_aim(void *p, int port) {
  auto *c = static_cast<Client *>(p);
  c->dest.sin_port = htons(static_cast<uint16_t>(port));
  connect(c->fd, reinterpret_cast<sockaddr *>(&c->dest), sizeof c->dest);
}

// Send every datagram this many times.
void h3c_copies(void *p, int n) { static_cast<Client *>(p)->copies = n; }

// From now on datagrams over `n` bytes get lost on their way here, as on a path whose
// MTU is smaller. Returns the largest that has arrived since the last call.
size_t h3c_path_limit(void *p, size_t n) {
  auto *c = static_cast<Client *>(p);
  c->maxRx = n;
  return std::exchange(c->largest, 0);
}

// RESET_STREAM alone: the server's side stays open.
void h3c_reset_ours(void *p, long long id, unsigned long long code) {
  auto *c = static_cast<Client *>(p);
  c->streams[id].stopped = true;
  ngtcp2_conn_shutdown_stream_write(c->conn, 0, id, code);
}

// Leave with a CONNECTION_CLOSE.
void h3c_leave(void *p, unsigned long long code) {
  auto *c = static_cast<Client *>(p);
  uint8_t buf[1452];
  ngtcp2_path_storage ps;
  ngtcp2_path_storage_zero(&ps);
  ngtcp2_pkt_info pi;
  ngtcp2_ccerr err;
  ngtcp2_ccerr_set_application_error(&err, code, nullptr, 0);
  const auto n = ngtcp2_conn_write_connection_close(
      c->conn, &ps.path, &pi, buf, sizeof buf, &err, h3client::now());
  if (n > 0) send(c->fd, buf, static_cast<size_t>(n), 0);
  c->closed = true;
}

uint64_t h3c_sent(void *p) { return static_cast<Client *>(p)->sent; }

size_t h3c_in_len(void *p, long long id) {
  return static_cast<Client *>(p)->streams[id].in.size();
}
const char *h3c_in(void *p, long long id) {
  return static_cast<Client *>(p)->streams[id].in.data();
}
int h3c_fin(void *p, long long id) {
  return static_cast<Client *>(p)->streams[id].inFin;
}
// The code of the server's RESET_STREAM, -1 without one.
long long h3c_reset(void *p, long long id) {
  Stream &s = static_cast<Client *>(p)->streams[id];
  return s.reset ? static_cast<long long>(s.resetCode) : -1;
}
// The code the server closed the connection with, -1 while it is open.
void h3c_hole(void *p, long long id, unsigned long long at) {
  auto *c = static_cast<Client *>(p);
  c->holeId = id;
  c->holeAt = at;
}

long long h3c_closed(void *p) {
  auto *c = static_cast<Client *>(p);
  return c->closed ? static_cast<long long>(c->closeCode) : -1;
}

// Decode a field section that uses no dynamic table, calling `field` for each
// line. Nonzero if it is not one.
int h3c_decode(const uint8_t *src, size_t n,
               void (*field)(void *, const uint8_t *, size_t, const uint8_t *,
                             size_t),
               void *u) {
  nghttp3_qpack_decoder *d = nullptr;
  nghttp3_qpack_stream_context *sc = nullptr;
  nghttp3_qpack_decoder_new(&d, 0, 0, nghttp3_mem_default());
  nghttp3_qpack_stream_context_new(&sc, 0, nghttp3_mem_default());
  int rv = -1;
  for (;;) {
    nghttp3_qpack_nv nv;
    uint8_t flags = 0;
    nghttp3_ssize took =
        nghttp3_qpack_decoder_read_request(d, sc, &nv, &flags, src, n, 1);
    if (took < 0) break;
    src += took;
    n -= static_cast<size_t>(took);
    if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
      nghttp3_vec k = nghttp3_rcbuf_get_buf(nv.name);
      nghttp3_vec v = nghttp3_rcbuf_get_buf(nv.value);
      field(u, k.base, k.len, v.base, v.len);
      nghttp3_rcbuf_decref(nv.name);
      nghttp3_rcbuf_decref(nv.value);
    }
    if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) { rv = 0; break; }
    if (took == 0) break;
  }
  nghttp3_qpack_stream_context_del(sc);
  nghttp3_qpack_decoder_del(d);
  return rv;
}

}  // extern "C"
