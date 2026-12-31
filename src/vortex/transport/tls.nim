## Minimal OpenSSL (>= 3.x) bindings for the TLS transport: nonblocking
## SSL-on-fd with WANT_READ/WANT_WRITE plumbing and ALPN selection.
## Hand-rolled FFI: we need ~20 symbols, not a wrapper dependency.
##
## Build with -d:plainHttp to exclude TLS (and the libssl runtime
## requirement) entirely.

import std/[locks, strutils]
from std/net import IpAddress, IpAddressFamily, `$`
import ../clientcert
import ./ossl_link   # pkg-config compile/link flags and rpaths for OpenSSL

type
  SslCtxPtr* = pointer
  SslPtr* = pointer

const
  # Public client-verification modes (map settings.ClientVerify -> these).
  TlsVerifyNone* = cint(0)
  TlsVerifyOptional* = cint(1)          ## SSL_VERIFY_PEER
  TlsVerifyRequire* = cint(3)           ## PEER | FAIL_IF_NO_PEER_CERT

const
  SSL_FILETYPE_PEM = cint(1)
  SSL_ERROR_WANT_READ = cint(2)
  SSL_ERROR_WANT_WRITE = cint(3)
  SSL_ERROR_SYSCALL = cint(5)
  SSL_ERROR_ZERO_RETURN = cint(6)
  SSL_CTRL_MODE = cint(33)
  SSL_CTRL_CLEAR_MODE = cint(78)
  SSL_CTRL_EXTRA_CHAIN_CERT = cint(14)     # append a cert to the chain (add0)
  SSL_CTRL_CHAIN_CERT = cint(89)           # add0/add1 a chain cert
  SSL_CTRL_CLEAR_CHAIN_CERTS = cint(88)    # drop the built chain (for in-place reload)
  SSL_CTRL_SET_MIN_PROTO_VERSION = cint(123)
  SSL_CTRL_SET_MAX_PROTO_VERSION = cint(124)
  SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB = cint(63)
  SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG = cint(64)
  SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP = cint(71)
  SSL_VERIFY_NONE = cint(0)
  SSL_VERIFY_PEER = cint(1)
  SSL_VERIFY_FAIL_IF_NO_PEER_CERT = cint(2)
  SSL_CTRL_SET_TLSEXT_SERVERNAME_CB = cint(53)
  SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG = cint(54)
  TLSEXT_NAMETYPE_host_name = cint(0)
  X509_V_OK = clong(0)
  SSL_MODE_ENABLE_PARTIAL_WRITE = clong(1)
  SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER = clong(2)
  SSL_MODE_AUTO_RETRY = clong(4)
  SSL_CTRL_SET_SESS_CACHE_MODE = cint(44)
  SSL_OP_NO_RENEGOTIATION = uint64(1) shl 30   # <openssl/ssl.h> SSL_OP_BIT(30)
  # SSL_OP_BIT(22). OpenSSL 3.5, this project's minimum, spells this bit only
  # `SSL_OP_CIPHER_SERVER_PREFERENCE`; 3.6.0 introduced
  # `SSL_OP_SERVER_PREFERENCE` as the preferred name for it and kept the old one
  # as a backwards-compatible alias, so both names find it in a 3.6
  # <openssl/ssl.h> and only the old one exists in 3.5's (#375, #398). The value
  # is declared here rather than taken from a header, so the Nim side builds on
  # either; the ngtcp2 shim, which does read the name out of <openssl/ssl.h>,
  # carries a fallback define for 3.5.
  SSL_OP_SERVER_PREFERENCE = uint64(1) shl 22
  SSL_OP_PRIORITIZE_CHACHA = uint64(1) shl 21   # ditto, SSL_OP_BIT(21)
  SSL_SESS_CACHE_SERVER = clong(0x0002)
  CRYPTO_EX_INDEX_SSL_CTX = cint(1)   # ex_data class for SSL_CTX (crypto/ex_data)
  # Key-exchange NIDs, for the RFC 7540 Appendix A screen below.
  # <openssl/obj_mac.h>: NID_kx_rsa is 1037, so do not mistake it for a DHE one.
  NID_kx_ecdhe = cint(1038)
  NID_kx_dhe = cint(1039)

const
  # OpenSSL protocol version numbers (for set_min_proto_version).
  TLS1_2_VERSION* = clong(0x0303)
  TLS1_3_VERSION* = clong(0x0304)
  SSL_TLSEXT_ERR_OK = cint(0)
  SSL_TLSEXT_ERR_ALERT_FATAL = cint(2)
  SSL_TLSEXT_ERR_NOACK = cint(3)
  OPENSSL_NPN_NEGOTIATED = cint(1)

type
  PemPasswordCb = proc (buf: cstring, size: cint, rwflag: cint,
                        u: pointer): cint {.cdecl.}
    ## OpenSSL pem_password_cb: fill `buf` (up to `size`) with the passphrase
    ## for an encrypted key, return its length.

{.push importc, cdecl.}
proc TLS_server_method(): pointer
proc SSL_CTX_new(m: pointer): SslCtxPtr
proc SSL_CTX_free(ctx: SslCtxPtr)
proc SSL_CTX_up_ref(ctx: SslCtxPtr): cint
proc SSL_CTX_use_certificate_chain_file(ctx: SslCtxPtr, file: cstring): cint
proc SSL_CTX_use_certificate(ctx: SslCtxPtr, x: pointer): cint   # up-refs x
proc SSL_CTX_use_PrivateKey(ctx: SslCtxPtr, pkey: pointer): cint # up-refs pkey
proc SSL_CTX_check_private_key(ctx: SslCtxPtr): cint
proc SSL_CTX_set_session_id_context(ctx: SslCtxPtr, sid: cstring,
                                    len: cuint): cint
proc SSL_CTX_ctrl(ctx: SslCtxPtr, cmd: cint, larg: clong,
                  parg: pointer): clong
proc SSL_CTX_set_options(ctx: SslCtxPtr, op: uint64): uint64
proc SSL_CTX_get_options(ctx: SslCtxPtr): uint64
proc SSL_CTX_set_cipher_list(ctx: SslCtxPtr, str: cstring): cint
proc SSL_CTX_set_ciphersuites(ctx: SslCtxPtr, str: cstring): cint
proc SSL_CTX_get_ciphers(ctx: SslCtxPtr): pointer   # STACK_OF(SSL_CIPHER)* (borrowed)
proc SSL_CIPHER_get_name(c: pointer): cstring
proc SSL_CIPHER_get_version(c: pointer): cstring
proc SSL_CIPHER_is_aead(c: pointer): cint
proc SSL_CIPHER_get_kx_nid(c: pointer): cint
proc SSL_CTX_set_alpn_select_cb(ctx: SslCtxPtr,
    cb: proc (ssl: SslPtr, outProto: ptr ptr uint8, outLen: ptr uint8,
              inProtos: ptr uint8, inLen: cuint, arg: pointer): cint {.cdecl.},
    arg: pointer)
proc SSL_select_next_proto(outp: ptr ptr uint8, outLen: ptr uint8,
                           server: ptr uint8, serverLen: cuint,
                           client: ptr uint8, clientLen: cuint): cint
proc SSL_new(ctx: SslCtxPtr): SslPtr
proc SSL_free(ssl: SslPtr)
proc SSL_set_fd(ssl: SslPtr, fd: cint): cint
proc SSL_set_accept_state(ssl: SslPtr)
proc SSL_do_handshake(ssl: SslPtr): cint
proc SSL_read(ssl: SslPtr, buf: pointer, num: cint): cint
proc SSL_write(ssl: SslPtr, buf: pointer, num: cint): cint
proc SSL_get_error(ssl: SslPtr, ret: cint): cint
proc SSL_shutdown(ssl: SslPtr): cint
proc SSL_get0_alpn_selected(ssl: SslPtr, data: ptr ptr uint8, len: ptr cuint)
proc SSL_pending(ssl: SslPtr): cint
proc SSL_CTX_get0_certificate(ctx: SslCtxPtr): pointer   # X509* (borrowed)
proc SSL_CTX_set_verify(ctx: SslCtxPtr, mode: cint, cb: pointer)
proc SSL_CTX_get_cert_store(ctx: SslCtxPtr): pointer     # X509_STORE* (borrowed)
proc SSL_get1_peer_certificate(ssl: SslPtr): pointer     # X509* (owned; free it)
proc SSL_get_verify_result(ssl: SslPtr): clong
proc SSL_get_servername(ssl: SslPtr, typ: cint): cstring
proc SSL_set_SSL_CTX(ssl: SslPtr, ctx: SslCtxPtr): SslCtxPtr
proc SSL_CTX_callback_ctrl(ctx: SslCtxPtr, cmd: cint, fp: pointer): clong
proc SSL_ctrl(ssl: SslPtr, cmd: cint, larg: clong, parg: pointer): clong
proc SSL_CTX_set_ex_data(ctx: SslCtxPtr, idx: cint, arg: pointer): cint
{.pop.}

{.push importc, cdecl.}
proc OPENSSL_cleanse(p: pointer, len: csize_t)
proc ERR_clear_error()
proc ERR_get_error(): culong
proc ERR_peek_last_error(): culong
proc ERR_error_string_n(e: culong, buf: cstring, len: csize_t)
  ## Deliberately not ERR_error_string: that one formats into a process-wide
  ## static buffer. See lastErrorMsg.
proc X509_get_subject_name(x: pointer): pointer          # X509_NAME* (borrowed)
proc X509_NAME_oneline(name: pointer, buf: cstring, size: cint): cstring
proc BIO_new_mem_buf(buf: pointer, len: cint): pointer   # read-only mem BIO
proc BIO_free(bio: pointer): cint
proc PEM_read_bio_X509(bio: pointer, x: ptr pointer,
                       cb: PemPasswordCb, u: pointer): pointer
proc PEM_read_bio_X509_AUX(bio: pointer, x: ptr pointer,
                           cb: PemPasswordCb, u: pointer): pointer
proc PEM_read_bio_PrivateKey(bio: pointer, x: ptr pointer,
                             cb: PemPasswordCb, u: pointer): pointer
proc X509_free(x: pointer)
proc EVP_PKEY_free(pkey: pointer)
proc X509_STORE_add_cert(store, x: pointer): cint        # up-refs x
proc d2i_PKCS12_bio(bio: pointer, p12: ptr pointer): pointer
proc PKCS12_parse(p12: pointer, pass: cstring,
                  pkey, cert, ca: ptr pointer): cint
proc PKCS12_free(p12: pointer)
proc OPENSSL_sk_num(st: pointer): cint
proc OPENSSL_sk_value(st: pointer, i: cint): pointer
proc OPENSSL_sk_pop_free(st: pointer, freefn: proc (p: pointer) {.cdecl.})
proc CRYPTO_malloc(num: csize_t, file: cstring, line: cint): pointer
proc CRYPTO_free(p: pointer, file: cstring, line: cint)
proc CRYPTO_get_ex_new_index(classIndex: cint, argl: clong, argp: pointer,
                             newFn, dupFn, freeFn: pointer): cint
proc X509_getm_notBefore(x: pointer): pointer            # ASN1_TIME* (borrowed)
proc X509_getm_notAfter(x: pointer): pointer             # ASN1_TIME* (borrowed)
proc X509_cmp_current_time(t: pointer): cint   # <0 past, >0 future, 0 unparsable
proc ASN1_TIME_print(bio, t: pointer): cint
proc BIO_new(meth: pointer): pointer
proc BIO_s_mem(): pointer
proc BIO_read(bio: pointer, data: pointer, dlen: cint): cint
proc X509_get_issuer_name(x: pointer): pointer           # X509_NAME* (borrowed)
proc X509_NAME_print_ex(bio, name: pointer, indent: cint, flags: culong): cint
proc X509_get0_serialNumber(x: pointer): pointer         # ASN1_INTEGER* (borrowed)
proc X509_digest(x, md: pointer, buf: pointer, len: ptr cuint): cint
proc EVP_sha256(): pointer
proc X509_get_ext_d2i(x: pointer, nid: cint, crit, idx: ptr cint): pointer
proc GENERAL_NAME_get0_value(gn: pointer, kind: ptr cint): pointer   # borrowed
proc GENERAL_NAME_free(gn: pointer)
proc i2d_GENERAL_NAME(gn: pointer, dst: ptr pointer): cint
proc ASN1_STRING_get0_data(s: pointer): pointer
proc ASN1_STRING_length(s: pointer): cint
proc ASN1_STRING_type(s: pointer): cint
proc i2d_X509(x: pointer, dst: ptr pointer): cint
proc d2i_X509(x: ptr pointer, src: ptr pointer, len: clong): pointer
{.pop.}

proc passwdCb(buf: cstring, size: cint, rwflag: cint,
              u: pointer): cint {.cdecl.} =
  ## Copy the NUL-terminated passphrase at `u` into `buf` (bounded by `size`).
  if u == nil: return 0
  let src = cast[cstring](u)
  var n = 0
  while n < int(size) and src[n] != '\0': inc n
  if n > 0: copyMem(buf, u, n)
  cint(n)

const
  # OpenSSL error-code layout (<openssl/err.h>) and the one PEM reason that
  # means "clean end of PEM data" (<openssl/pemerr.h>). ERR_GET_LIB and
  # ERR_GET_REASON are static inlines in the header, so they cannot be
  # imported; errGetLib/errGetReason below mirror them exactly.
  ERR_LIB_SYS = cint(2)
  ERR_LIB_PEM = cint(9)
  ERR_SYSTEM_FLAG = culong(0x80000000)   # (unsigned int)INT_MAX + 1
  ERR_SYSTEM_MASK = culong(0x7FFFFFFF)   # (unsigned int)INT_MAX
  ERR_LIB_OFFSET = 23
  ERR_LIB_MASK = culong(0xFF)
  ERR_REASON_MASK = culong(0x7FFFFF)
  PEM_R_NO_START_LINE = cint(108)

proc errGetLib(e: culong): cint =
  ## ERR_GET_LIB from <openssl/err.h>, including its system-error special case.
  if (e and ERR_SYSTEM_FLAG) != 0: ERR_LIB_SYS
  else: cint((e shr ERR_LIB_OFFSET) and ERR_LIB_MASK)

proc errGetReason(e: culong): cint =
  ## ERR_GET_REASON from <openssl/err.h>, including its system-error case.
  if (e and ERR_SYSTEM_FLAG) != 0: cint(e and ERR_SYSTEM_MASK)
  else: cint(e and ERR_REASON_MASK)

proc pemReadEndedCleanly(): bool =
  ## Did the PEM read loop that just stopped stop at end-of-data, or on a real
  ## parse error? `PEM_read_bio_X509` returns nil for *every* failure (bad
  ## base64, a truncated block, an ASN.1 decode failure, out of memory), so the
  ## error queue is the only thing that distinguishes them: a clean EOF leaves
  ## PEM's benign "no start line", anything else is genuine corruption. Clears
  ## the queue on a clean EOF and leaves the real error in place otherwise, so
  ## the caller's failure is reported with its cause. This is exactly what
  ## OpenSSL's own SSL_CTX_use_certificate_chain_file does.
  let e = ERR_peek_last_error()
  if errGetLib(e) == ERR_LIB_PEM and errGetReason(e) == PEM_R_NO_START_LINE:
    ERR_clear_error()
    true
  else:
    false

proc loadCertChainMem(ctx: SslCtxPtr, pem: string): bool =
  ## Load a PEM certificate chain (leaf first, then intermediates) from memory.
  ## Rejects a chain that does not parse in full (see pemReadEndedCleanly).
  ERR_clear_error()     # so pemReadEndedCleanly sees only our own errors
  let bio = BIO_new_mem_buf(unsafeAddr pem[0], cint(pem.len))
  if bio == nil: return false
  defer: discard BIO_free(bio)
  let leaf = PEM_read_bio_X509_AUX(bio, nil, nil, nil)   # as OpenSSL reads a file
  if leaf == nil: return false
  defer: X509_free(leaf)                               # up-ref'd by use; free ours
  if SSL_CTX_use_certificate(ctx, leaf) != 1: return false
  while true:
    let extra = PEM_read_bio_X509(bio, nil, nil, nil)
    if extra == nil:
      # Not necessarily end-of-data: a mangled or truncated block after the
      # leaf reads as nil too. Accept the stop only on a clean PEM EOF, so a
      # corrupt chain is rejected instead of silently served leaf-only.
      return pemReadEndedCleanly()
    # SSL_CTX_add_extra_chain_cert takes ownership; do not free on success.
    if SSL_CTX_ctrl(ctx, SSL_CTRL_EXTRA_CHAIN_CERT, 0, extra) != 1:
      X509_free(extra)
      return false

proc loadKeyMem(ctx: SslCtxPtr, pem, password: string): bool =
  ## Load a PEM private key from memory, decrypting with `password` if set.
  ## On failure the error queue is left holding the reason (bad decrypt, a
  ## truncated block, an unsupported algorithm), so the caller's exception can
  ## name it; clearing it here is what made every key failure read as "unknown
  ## TLS error" (#377). Clears on entry instead, so what the caller reports is
  ## ours and not a leftover from an earlier step.
  ERR_clear_error()
  if pem.len == 0: return false
  let bio = BIO_new_mem_buf(unsafeAddr pem[0], cint(pem.len))
  if bio == nil: return false
  defer: discard BIO_free(bio)
  # Always pass our own callback (never nil). If it were nil, OpenSSL falls back
  # to its built-in PEM_def_callback, which prompts for a passphrase on the
  # controlling tty (blocking) whenever the key is encrypted. With no password
  # the callback yields an empty passphrase, so an encrypted key fails to load
  # cleanly instead of prompting; an unencrypted key never consults it.
  let ud = if password.len > 0: cast[pointer](password.cstring) else: nil
  let pkey = PEM_read_bio_PrivateKey(bio, nil, passwdCb, ud)
  if pkey == nil: return false      # reason stays queued: see the doc comment
  defer: EVP_PKEY_free(pkey)                            # up-ref'd by use below
  result = SSL_CTX_use_PrivateKey(ctx, pkey) == 1

type
  TlsMaterial* = object
    ## Where a cert + private key come from. Provide one source: a PKCS#12
    ## bundle (file or bytes), in-memory PEM (certPem/keyPem), or PEM files
    ## (certFile/keyFile). keyPassword decrypts an encrypted PEM key or the p12.
    certFile*, keyFile*: string
    certPem*, keyPem*: string
    pkcs12File*, pkcs12*: string
    keyPassword*: string

  SniCert* = object
    ## A per-hostname certificate for SNI: `host` selects `material`.
    host*: string
    material*: TlsMaterial

  OcspBlob = object
    ## An immutable DER OCSP response owned by one SSL_CTX. Allocated with
    ## `allocShared` (loop threads read it lock-free in `statusCb`) and freed by
    ## OpenSSL through the ctx's ex_data destructor `ocspExFree`, so its lifetime
    ## is exactly the ctx's, and the ctx is refcounted: one displaced by a reload
    ## lives until the last SSL created on it is freed, so a handshake thread can
    ## never read a blob whose ctx a reload has released.
    len: int
    data: UncheckedArray[byte]

  TlsConfig* = object
    ## One per server; SSL_CTX is thread-safe for SSL_new. Lives in shared
    ## memory so loop threads can use it via pointer.
    ctx*: SslCtxPtr          ## active SSL_CTX; readers load it and take a
                             ## reference in one step (acquireCtx), so a
                             ## hot-reload can swap and release it underneath
    ctxLock: Lock            ## held only across {load ctx, up-ref it} and
                             ## {swap ctx, release the old one}: see acquireCtx
    reloadLock: Lock         ## serialises reloadTlsConfig. The material/OCSP
                             ## fields below are read-modify-written across the
                             ## call, so two reloads running at once would tear
                             ## them
    protos: string           ## ALPN preference list, wire format
    meth: pointer            ## method the ctx was built with (rebuild on reload)
    material: TlsMaterial    ## the default cert/key source (reloaded in place)
    verify: cint             ## client-cert verification mode (SSL_VERIFY_*)
    clientCaFile: string     ## where the client CA is read from (mTLS); "" for
                             ## one given in memory (or none)
    clientCa: string         ## the CA bundle in force (PEM). Read once per
                             ## (re)load, so the default ctx, every per-host ctx
                             ## and the h3 loops verify against the same one
    minProtoVersion, maxProtoVersion: clong
    cipherList, cipherSuites: string
    ocsp: string             ## DER OCSP staple bytes for the *next* ctx build;
                             ## reload-thread-only. Handshake threads read the
                             ## per-ctx blob (ex_data/cb arg), never this field.
    ocspFile: string         ## source path the staple was last read from ("" =
                             ## none / in-memory), for empty-arg reload re-reads
    sniHosts: seq[string]              ## per-host SNI: hostnames...
    sniCtx: seq[SslCtxPtr]             ## ...their ctxs (parallel to sniHosts)...
    sniMaterial: seq[TlsMaterial]      ## ...and where each one's cert/key came
                             ## from, so a reload can rebuild them (#356). All
                             ## three are swapped together under `ctxLock`,
                             ## which is also what servernameCb holds while it
                             ## scans sniHosts and indexes sniCtx.
    lastReloadError: string  ## why the last reloadTlsConfig returned false ("" =
                             ## the last one succeeded). Written and read under
                             ## `ctxLock` (the short lock), so reading it back
                             ## through lastTlsReloadError never waits for a
                             ## reload in progress. Like `material`, `ocsp` and
                             ## the `sni*` seqs it is a GC string living in
                             ## createShared memory, so its payload is
                             ## allocated and freed from whichever thread
                             ## reloads: the lock, not the allocator, is what
                             ## makes that safe. Same pre-existing pattern as
                             ## the fields above, not a new one

  TlsIo* = enum
    tlsOk, tlsWantRead, tlsWantWrite, tlsClosed, tlsError

proc lastErrorMsg(): string =
  ## The oldest queued error (the root cause: OpenSSL pushes the deepest
  ## failure first and wraps it on the way out), then drain the rest. Draining
  ## matters because the queue is per-thread and outlives the call: a leftover
  ## error would otherwise be reported as the reason for an unrelated later
  ## failure, or be mistaken for real corruption by pemReadEndedCleanly.
  ##
  ## Formats into a buffer of our own. The error *queue* is per-thread, but
  ## `ERR_error_string(e, nil)` formats into a single process-wide
  ## `static char buf[256]` and is documented as not thread-safe: two threads
  ## formatting at once each get whichever message landed in that buffer last.
  ## Since #388 this runs on every loop thread (the accept path's "TLS session
  ## setup failed" line), so a wrong reason was reachable in a running server,
  ## not just in a test. `ERR_error_string_n` writes into the caller's buffer
  ## instead; 256 bytes is the size OpenSSL's own buffer has, and it always
  ## NUL-terminates within whatever it is given.
  let e = ERR_get_error()
  if e == 0: return "unknown TLS error"
  var buf = newString(256)
  ERR_error_string_n(e, cast[cstring](addr buf[0]), csize_t(buf.len))
  var n = 0
  while n < buf.len and buf[n] != '\0': inc n
  buf.setLen(n)
  ERR_clear_error()
  buf

proc tlsLastErrorMsg*(): string =
  ## The oldest error on OpenSSL's thread-local error queue (its root cause), as
  ## a sentence, draining the queue. Exported so a caller that only gets a
  ## nil/false back from this module can still say *why* in its own log line
  ## (the accept path, #388). Safe to call from several loop threads at once.
  lastErrorMsg()

proc alpnSelect(ssl: SslPtr, outProto: ptr ptr uint8, outLen: ptr uint8,
                inProtos: ptr uint8, inLen: cuint,
                arg: pointer): cint {.cdecl.} =
  let cfg = cast[ptr TlsConfig](arg)
  var chosen: ptr uint8
  var chosenLen: uint8
  let r = SSL_select_next_proto(addr chosen, addr chosenLen,
      cast[ptr uint8](unsafeAddr cfg.protos[0]), cuint(cfg.protos.len),
      inProtos, inLen)
  if r == OPENSSL_NPN_NEGOTIATED:
    outProto[] = chosen
    outLen[] = chosenLen
    SSL_TLSEXT_ERR_OK
  else:
    # No overlap between the client's list and ours. RFC 7301 3.2 requires a
    # fatal no_application_protocol alert here, and that is what OpenSSL's
    # ALERT_FATAL means for this callback. NOACK would instead behave as if no
    # callback were set: the handshake completes with no ALPN extension, the
    # connection is framed as HTTP/1, and a client entitled to assume its offer
    # was honoured misreads the result. OpenSSL does not invoke this callback
    # at all when the client sent no ALPN extension, so the no-ALPN case still
    # gets plain HTTP/1 rather than an alert.
    SSL_TLSEXT_ERR_ALERT_FATAL

proc asciiLower(c: char): char {.inline.} =
  ## tolower over ASCII only, deliberately not the locale's. Host names are
  ## case-insensitive (RFC 6066, and DNS generally), but a locale-aware tolower
  ## would make matching depend on the server's locale: under tr_TR it folds
  ## 'I' to a dotless 'i', so `WWW.EXAMPLE.COM` would stop matching
  ## `www.example.com`. Also avoids a libc call per byte on the loop thread.
  if c >= 'A' and c <= 'Z': chr(ord(c) + 32) else: c

proc cstrEq(cs: cstring, s: string): bool =
  ## Compare a NUL-terminated C string to a Nim string, ASCII-case-insensitively
  ## (#358: a client may send `Example.com` for a configured `example.com`) and
  ## without allocating (the SNI callback runs on a loop thread; avoid ORC ops
  ## on the shared config). Both sides are folded, so a configured host does not
  ## have to be lower-cased first.
  var i = 0
  while i < s.len:
    if cs[i] == '\0' or asciiLower(cs[i]) != asciiLower(s[i]): return false
    inc i
  cs[i] == '\0'

proc wildMatch(name: cstring, pat: string): bool =
  ## `*.example.com` matches exactly one leading label: `foo.example.com` yes,
  ## `example.com` no, `a.b.example.com` no. ASCII-case-insensitive like
  ## cstrEq. No allocation (loop-thread cb).
  if pat.len < 3 or pat[0] != '*' or pat[1] != '.': return false
  var dot = 0
  while name[dot] != '\0' and name[dot] != '.': inc dot
  if dot == 0 or name[dot] != '.': return false     # need a label then a dot
  var i = dot                                        # name[dot..] == pat[1..]
  var j = 1                                          # (both include the dot)
  while j < pat.len:
    if name[i] == '\0' or asciiLower(name[i]) != asciiLower(pat[j]): return false
    inc i; inc j
  name[i] == '\0'

proc servernameCb(ssl: SslPtr, al: ptr cint, arg: pointer): cint {.cdecl.} =
  ## SNI: switch the connection to the ctx whose host matches the requested
  ## server name (exact match preferred over a wildcard); fall through to the
  ## default ctx when none matches.
  ##
  ## Runs on a loop thread, and since #356 a reload replaces the per-host table
  ## underneath it, so `cfg.ctxLock` covers the whole *lookup*: the host scan and
  ## an up-ref of the ctx it picks. A reload swaps sniHosts/sniCtx/sniMaterial
  ## under that same lock and releases the displaced ctxs only after it, which
  ## gives two things: the host list we scan always matches the ctx array we
  ## index, and we hold a reference of our own before the reload's release can
  ## turn into a destroy.
  ##
  ## `SSL_set_SSL_CTX` runs *outside* the lock, because in OpenSSL 3 it is not a
  ## pointer store: it `ssl_cert_dup`s the entire CERT of the ctx it is handed
  ## (an allocation plus an up-ref per chain entry and per key slot) and frees
  ## the connection's old one. `acquireCtx` takes this same lock on every
  ## accept, so holding it across that call serialised every loop's accept path
  ## behind one SNI handshake's certificate duplication. The call up-refs the
  ## ctx itself, so our own reference is dropped immediately afterwards.
  let cfg = cast[ptr TlsConfig](arg)
  let name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)
  if name != nil:
    var hostCtx: SslCtxPtr = nil
    acquire(cfg.ctxLock)
    var idx = -1
    for i in 0 ..< cfg.sniHosts.len:
      if cstrEq(name, cfg.sniHosts[i]): idx = i; break
    if idx < 0:
      for i in 0 ..< cfg.sniHosts.len:
        if wildMatch(name, cfg.sniHosts[i]): idx = i; break
    if idx >= 0:
      hostCtx = cfg.sniCtx[idx]
      discard SSL_CTX_up_ref(hostCtx)   # ours until the swap takes its own
    release(cfg.ctxLock)
    if hostCtx != nil:
      discard SSL_set_SSL_CTX(ssl, hostCtx)
      SSL_CTX_free(hostCtx)
  SSL_TLSEXT_ERR_OK

proc ocspExFree(parent, p: pointer, ad: pointer, idx: cint,
                argl: clong, argp: pointer) {.cdecl.} =
  ## CRYPTO_EX_free for the ctx's OcspBlob: OpenSSL calls this exactly when the
  ## SSL_CTX is destroyed, i.e. once the config's reference and every session's
  ## reference are gone, which is the only safe point to free a blob a handshake
  ## thread may still be reading.
  if p != nil: deallocShared(p)

let ocspExIdx = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_CTX, 0, nil,
                                        nil, nil, cast[pointer](ocspExFree))
  ## Runs once at module load, before any loop thread exists. On -1 (allocation
  ## failure) stapling degrades to off rather than crashing (attachOcsp skips).

proc statusCb(ssl: SslPtr, arg: pointer): cint {.cdecl.} =
  ## OCSP stapling: hand the client a copy of this ctx's immutable DER OCSP blob
  ## (OpenSSL frees the copy after sending). `arg` is the OcspBlob, set per-ctx
  ## by attachOcsp; NOACK when none is set. Reads no shared TlsConfig state.
  let blob = cast[ptr OcspBlob](arg)
  if blob == nil or blob.len == 0: return SSL_TLSEXT_ERR_NOACK
  let n = blob.len
  let buf = CRYPTO_malloc(csize_t(n), nil, 0)
  if buf == nil: return SSL_TLSEXT_ERR_NOACK
  copyMem(buf, addr blob.data[0], n)
  # SSL_set_tlsext_status_ocsp_resp (via SSL_ctrl) transfers ownership of `buf`
  # to OpenSSL -- but only on success (returns 1), when it frees the copy after
  # sending. On failure ownership stays with us, so free it and NOACK rather
  # than leaking the buffer and falsely reporting a staple we didn't set (R9).
  if SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, clong(n), buf) != 1:
    CRYPTO_free(buf, nil, 0)
    return SSL_TLSEXT_ERR_NOACK
  SSL_TLSEXT_ERR_OK

proc attachOcsp(ctx: SslCtxPtr, der: string) =
  ## Give `ctx` an immutable OCSP staple: allocShared a private OcspBlob copy of
  ## `der`, publish it as ctx ex_data (so ocspExFree releases it when the ctx
  ## dies) AND as the status-callback arg, then register statusCb. No-op when
  ## `der` is empty or the ex_data slot could not be allocated (ocspExIdx < 0),
  ## in which case the ctx serves without a staple.
  if der.len == 0 or ocspExIdx < 0: return
  let blob = cast[ptr OcspBlob](
    allocShared0(sizeof(OcspBlob) + der.len))
  blob.len = der.len
  copyMem(addr blob.data[0], unsafeAddr der[0], der.len)
  # set_ex_data first: only if it takes ownership do we hand the blob to the
  # callback. On failure OpenSSL will NOT call ocspExFree for it, so free it
  # here and skip stapling rather than leak.
  if SSL_CTX_set_ex_data(ctx, ocspExIdx, blob) != 1:
    deallocShared(blob)
    return
  discard SSL_CTX_callback_ctrl(ctx, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                                cast[pointer](statusCb))
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, blob)

proc wipe*(s: var string) =
  ## Overwrite a secret that is no longer needed: a freed string keeps its bytes.
  if s.len > 0:
    prepareMutation(s)                 # it may be a literal
    OPENSSL_cleanse(addr s[0], csize_t(s.len))
    s.setLen(0)

proc wipe*(m: var TlsMaterial) =
  wipe m.certPem                       # a PEM file may hold both halves
  wipe m.keyPem
  wipe m.pkcs12
  wipe m.keyPassword

proc loadPkcs12(ctx: SslCtxPtr, data, password: string): bool =
  ## Load cert + key (+ any bundled CA chain) from PKCS#12 (.pfx/.p12) bytes.
  ## Clears the error queue on entry like the PEM loaders do, so a rejected
  ## bundle is reported with its own reason and not with a leftover from
  ## earlier OpenSSL work on this thread.
  ERR_clear_error()
  if data.len == 0: return false
  let bio = BIO_new_mem_buf(unsafeAddr data[0], cint(data.len))
  if bio == nil: return false
  defer: discard BIO_free(bio)
  let p12 = d2i_PKCS12_bio(bio, nil)
  if p12 == nil: return false
  defer: PKCS12_free(p12)
  var pkey, cert, ca: pointer
  if PKCS12_parse(p12, password.cstring, addr pkey, addr cert, addr ca) != 1:
    return false
  # Free our references once parse succeeded (cert/pkey are up-ref'd into the ctx
  # below; the ca stack is up-ref'd per entry). defer keeps the frees next to the
  # allocation and covers every exit, like the BIO/p12 defers above.
  defer:
    if cert != nil: X509_free(cert)
    if pkey != nil: EVP_PKEY_free(pkey)
    if ca != nil: OPENSSL_sk_pop_free(ca, X509_free)
  result = cert != nil and pkey != nil and
           SSL_CTX_use_certificate(ctx, cert) == 1 and
           SSL_CTX_use_PrivateKey(ctx, pkey) == 1
  if result and ca != nil:
    for i in 0 ..< OPENSSL_sk_num(ca):
      # add1 (up-ref) so the whole stack is freed uniformly by the defer above
      if SSL_CTX_ctrl(ctx, SSL_CTRL_CHAIN_CERT, 1, OPENSSL_sk_value(ca, i)) != 1:
        result = false
        break

proc loadCaMem(ctx: SslCtxPtr, pem: string): bool =
  ## Add PEM CA cert(s) from memory to the ctx trust store (client verification).
  ## The whole bundle must parse: this is the trust-anchor set for client-cert
  ## verification, so a bundle that is truncated or corrupt part-way through is
  ## rejected rather than installed up to the damage (which would reject every
  ## client issued by a CA that came after it, at handshake time, with nothing
  ## in the config or the logs to point at the cause). The _AUX reader also takes
  ## the "TRUSTED CERTIFICATE" blocks OpenSSL's own CA file loader accepts.
  let store = SSL_CTX_get_cert_store(ctx)
  if store == nil or pem.len == 0: return false
  ERR_clear_error()     # so pemReadEndedCleanly sees only our own errors
  let bio = BIO_new_mem_buf(unsafeAddr pem[0], cint(pem.len))
  if bio == nil: return false
  defer: discard BIO_free(bio)
  var added = 0
  while true:
    let x = PEM_read_bio_X509_AUX(bio, nil, nil, nil)
    if x == nil:
      # A real parse error reads as nil just like end-of-data; only a clean PEM
      # EOF after at least one CA counts as a fully consumed bundle.
      return pemReadEndedCleanly() and added > 0
    let ok = X509_STORE_add_cert(store, x) == 1     # up-refs x
    X509_free(x)
    if not ok: return false
    inc added

proc applyClientVerify(ctx: SslCtxPtr, verify: cint, clientCa: string): string =
  ## Configure mTLS: load the client-cert CA and set the verify mode. Returns ""
  ## or why not. Client verification without a CA is refused: arming
  ## SSL_CTX_set_verify with no trust source verifies client certs against a
  ## completely empty X509_STORE (OpenSSL 3 does not populate a new ctx's store
  ## and we never call SSL_CTX_set_default_verify_paths), so every presented
  ## certificate fails with "unable to get local issuer certificate". Under
  ## Require that rejects 100% of connections; under Optional it is worse,
  ## because a client that sends no certificate still connects and the deployment
  ## looks healthy while client-cert auth is non-functional. validateConfig
  ## catches a missing one earlier; this covers direct TlsConfig users too.
  if verify == SSL_VERIFY_NONE: return ""
  if not loadCaMem(ctx, clientCa):
    return if ERR_peek_last_error() == 0: "it holds no certificate"
           else: lastErrorMsg()
  SSL_CTX_set_verify(ctx, verify, nil)   # nil cb: OpenSSL's default chain check
  ""

proc readMaterialFile(path, what: string): string =
  ## readFile for a key or bundle path, with the path and the OS reason in the
  ## error. A missing or unreadable file never touches OpenSSL's error queue, so
  ## without this it surfaced as "unknown TLS error", the same lost-reason shape
  ## as a key the decoder rejected (#377). (A missing certFile is read by
  ## OpenSSL itself and already reports its own reason.)
  ##
  ## An empty path is a configuration hole, not a file error: `readFile("")`
  ## produced `cannot read private key : cannot open:`, with the path and the OS
  ## reason both blank, which is what a certificate-only reload against PKCS#12
  ## material used to report. Say what is missing instead.
  if path.len == 0:
    raise newException(CatchableError, "no " & what & " configured")
  try:
    let f = open(path, bufSize = 0)    # a buffer would keep a part of the key
    defer: f.close()
    f.readAll()
  except CatchableError as e:
    raise newException(CatchableError,
      "cannot read " & what & " " & path & ": " & e.msg)

proc readClientCa(verify: cint, file, pem: string): string =
  ## The client CA bundle to verify against: in-memory PEM wins over a file, as
  ## at startup. Raises when the file cannot be read.
  if verify == SSL_VERIFY_NONE: ""
  elif pem.len > 0: pem
  else: readMaterialFile(file, "client CA")

proc resolved(m: TlsMaterial): TlsMaterial =
  ## The same material with its files read, so that whatever is built from it has the
  ## same bytes. Raises when a file cannot be read.
  result = TlsMaterial(certPem: m.certPem, keyPem: m.keyPem, pkcs12: m.pkcs12,
                       keyPassword: m.keyPassword)
  if m.pkcs12.len > 0: return
  if m.pkcs12File.len > 0:
    result.pkcs12 = readMaterialFile(m.pkcs12File, "PKCS#12 bundle")
    return
  if m.certPem.len == 0:
    result.certPem = readMaterialFile(m.certFile, "certificate")
  if m.keyPem.len == 0:
    result.keyPem = readMaterialFile(m.keyFile, "private key")

proc loadCertKey(ctx: SslCtxPtr, m: TlsMaterial): bool =
  ## Load the server cert + key from a PKCS#12 bundle, in-memory PEM, or files.
  ## Returns false when OpenSSL rejects the material (the reason is left on its
  ## error queue); raises when a file named by `m` cannot be read at all.
  if m.pkcs12.len > 0 or m.pkcs12File.len > 0:
    if m.pkcs12.len > 0: return loadPkcs12(ctx, m.pkcs12, m.keyPassword)
    var data = readMaterialFile(m.pkcs12File, "PKCS#12 bundle")
    defer: wipe data
    return loadPkcs12(ctx, data, m.keyPassword)
  let certOk = if m.certPem.len > 0: loadCertChainMem(ctx, m.certPem)
               else: SSL_CTX_use_certificate_chain_file(ctx, m.certFile.cstring) == 1
  if not certOk: return false
  # Both the in-memory and file key paths go through loadKeyMem, which passes an
  # explicit passphrase callback to PEM_read_bio_PrivateKey. Reading keyFile into
  # memory here (rather than SSL_CTX_use_PrivateKey_file) keeps that single path:
  # the file loader routes through OpenSSL 3's decoder machinery, whose legacy
  # default-passwd-cb bridge can still fire OpenSSL's interactive tty prompt for
  # an encrypted key even when a callback is registered.
  if m.keyPem.len > 0:
    loadKeyMem(ctx, m.keyPem, m.keyPassword)
  else:
    var key = readMaterialFile(m.keyFile, "private key")
    defer: wipe key
    loadKeyMem(ctx, key, m.keyPassword)

template printed(bio, print: untyped): string =
  ## What `print` (true on success) writes to the memory BIO `bio`, "" on failure.
  let bio = BIO_new(BIO_s_mem())
  var text = ""
  if bio != nil:
    if print:
      var chunk: array[512, char]
      while true:
        let n = BIO_read(bio, addr chunk[0], cint(chunk.len))
        if n <= 0: break
        for i in 0 ..< n: text.add chunk[i]
    discard BIO_free(bio)
  ERR_clear_error()          # an empty BIO reads as an error too
  text

proc asn1TimeStr(t: pointer): string =
  ## An ASN1_TIME rendered the way OpenSSL prints it ("Jan  2 00:00:00 2020
  ## GMT"), or "" if it will not print.
  printed(bio): ASN1_TIME_print(bio, t) == 1

# --- certificate identity ----------------------------------------------------

const
  # <openssl/x509v3.h> GENERAL_NAME types; V_ASN1_NEG_INTEGER; NID_subject_alt_name
  GEN_EMAIL = cint(1)
  GEN_DNS = cint(2)
  GEN_DIRNAME = cint(4)
  GEN_URI = cint(6)
  GEN_IPADD = cint(7)
  V_ASN1_NEG_INTEGER = cint(0x102)
  NID_subject_alt_name = cint(85)
  XN_FLAG_RFC2253 = culong(0x1110317)

proc nameOneline(name: pointer): string =
  ## OpenSSL's one-line form, "/O=Example/CN=service-a". Into a buffer OpenSSL
  ## allocates: given one of ours it cuts the text off at its size, silently.
  let s = X509_NAME_oneline(name, nil, 0)
  if s == nil:
    ERR_clear_error()
    return ""
  result = $s                # it escapes a NUL inside a value as \x00
  CRYPTO_free(s, nil, 0)

proc nameRfc4514(name: pointer): string =
  printed(bio): X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253) >= 0

proc asn1Bytes(s: pointer): string =
  let n = int(ASN1_STRING_length(s))
  result = newString(n)
  if n > 0: copyMem(addr result[0], ASN1_STRING_get0_data(s), n)

proc serialHex(x: pointer): string =
  let serial = X509_get0_serialNumber(x)
  if ASN1_STRING_type(serial) == V_ASN1_NEG_INTEGER: result.add '-'
  let bytes = asn1Bytes(serial)
  result.add(if bytes.len == 0: "00" else: toHex(bytes))

proc sanEntry(gn: pointer): SanEntry =
  ## The certificate's CA vouches for the names, but not every CA checks them
  ## well. One with a NUL inside reads as a different name to C code than to
  ## Nim, and one with a line break forges a log line, so a name is only given its
  ## kind when it is made of visible ASCII, which a valid one is (RFC 5280 4.2.1.6).
  var kind: cint
  let value = GENERAL_NAME_get0_value(gn, addr kind)
  case kind
  of GEN_DNS, GEN_EMAIL, GEN_URI:
    let text = asn1Bytes(value)
    if text.len > 0 and text.allCharsInSet({'!' .. '~'}):
      return SanEntry(kind: (case kind
                             of GEN_DNS: SanKind.Dns
                             of GEN_EMAIL: SanKind.Email
                             else: SanKind.Uri), value: text)
  of GEN_IPADD:
    let raw = asn1Bytes(value)
    if raw.len == 4:
      var ip = IpAddress(family: IpAddressFamily.IPv4)
      for i in 0 .. 3: ip.address_v4[i] = uint8(raw[i])
      return SanEntry(kind: SanKind.Ip, value: $ip)
    if raw.len == 16:
      var ip = IpAddress(family: IpAddressFamily.IPv6)
      for i in 0 .. 15: ip.address_v6[i] = uint8(raw[i])
      return SanEntry(kind: SanKind.Ip, value: $ip)
  of GEN_DIRNAME:
    return SanEntry(kind: SanKind.DirName, value: nameRfc4514(value))
  else: discard
  result = SanEntry(kind: SanKind.Other)
  let n = i2d_GENERAL_NAME(gn, nil)
  if n > 0:
    var der = newString(n)
    var dst = pointer(addr der[0])         # i2d advances it
    discard i2d_GENERAL_NAME(gn, addr dst)
    result.value = toHex(der)

proc identityOf(x: pointer): ClientCert =
  result.subject = nameRfc4514(X509_get_subject_name(x))
  result.issuer = nameRfc4514(X509_get_issuer_name(x))
  result.serial = serialHex(x)
  var digest = newString(32)
  var n: cuint
  if X509_digest(x, EVP_sha256(), addr digest[0], addr n) == 1:
    result.fingerprint = toHex(digest).toLowerAscii
  # nil when there are none; an extension that does not decode has already failed
  # the chain verification.
  let names = X509_get_ext_d2i(x, NID_subject_alt_name, nil, nil)
  if names != nil:
    for i in 0 ..< OPENSSL_sk_num(names):
      result.san.add sanEntry(OPENSSL_sk_value(names, cint(i)))
    OPENSSL_sk_pop_free(names, GENERAL_NAME_free)
  ERR_clear_error()

proc parseCert(der: string): pointer =
  if der.len == 0: return nil
  var src = pointer(unsafeAddr der[0])     # d2i advances it
  result = d2i_X509(nil, addr src, clong(der.len))
  if result == nil: ERR_clear_error()

proc certSubject*(der: string): string =
  ## peerCertSubject for a certificate peerCertDer returned earlier.
  let x = parseCert(der)
  if x == nil: return ""
  result = nameOneline(X509_get_subject_name(x))
  X509_free(x)

proc certIdentity*(der: string): ClientCert =
  ## peerCertIdentity for a certificate peerCertDer returned earlier.
  let x = parseCert(der)
  if x == nil: return
  result = identityOf(x)
  X509_free(x)

proc checkCertValidity(ctx: SslCtxPtr): string =
  ## Why the ctx's leaf certificate must not be installed, or "" when it is
  ## inside its validity window. Nothing checked notBefore/notAfter before, so
  ## an expired certificate loaded cleanly and a `reloadTls` pointed at an
  ## archived copy (or racing a certbot symlink swap) returned true while every
  ## new connection failed at the client with certificate_expired (#379). Hard
  ## failure, with no clock-skew allowance: serving an expired certificate is
  ## never intentional. At startup it fails loudly; on a reload it keeps the
  ## running certificate, like any other bad material.
  ##
  ## `X509_cmp_current_time` returns 0 only on failure: it maps an exact
  ## equality to -1, so 0 means an ASN.1 time it could not parse. Treat it as a
  ## rejection rather than as "inside the window", which is what it used to
  ## mean here: a certificate whose notAfter will not parse must not be
  ## installed on the strength of a comparison that never happened.
  let x = SSL_CTX_get0_certificate(ctx)
  if x == nil: return "no certificate"
  let notAfter = X509_getm_notAfter(x)
  if notAfter != nil:
    let cmp = X509_cmp_current_time(notAfter)
    if cmp == 0: return "certificate validity time could not be parsed"
    if cmp < 0: return "certificate expired at " & asn1TimeStr(notAfter)
  let notBefore = X509_getm_notBefore(x)
  if notBefore != nil:
    let cmp = X509_cmp_current_time(notBefore)
    if cmp == 0: return "certificate validity time could not be parsed"
    if cmp > 0: return "certificate not valid until " & asn1TimeStr(notBefore)
  ""

proc h2InProtos(protos: string): bool =
  ## Is "h2" one of the ALPN protocols this context will offer? `protos` is the
  ## wire format (length-prefixed tokens), so scan it as such rather than
  ## substring-matching, which would also hit a hypothetical "h2c" or a
  ## certificate-shaped token that happens to contain the bytes.
  var i = 0
  while i < protos.len:
    let n = int(uint8(protos[i]))
    if n == 0 or i + 1 + n > protos.len: return false
    if protos[i + 1 ..< i + 1 + n] == "h2": return true
    i += 1 + n
  false

proc firstTls12Cipher(ctx: SslCtxPtr): pointer =
  ## The first TLS <= 1.2 cipher in the context's resolved preference order, or
  ## nil if it has none. `SSL_CTX_get_ciphers` returns one stack holding both
  ## generations, with the TLS 1.3 ciphersuites ahead of the TLS 1.2 list and
  ## no regard for the configured version range, so the 1.3 entries are skipped
  ## by the version each cipher was first defined in.
  let st = SSL_CTX_get_ciphers(ctx)
  if st == nil: return nil
  for i in 0 ..< OPENSSL_sk_num(st):
    let c = OPENSSL_sk_value(st, cint(i))
    if c == nil: continue
    let v = SSL_CIPHER_get_version(c)
    if v != nil and $v == "TLSv1.3": continue
    return c
  nil

proc h2BlacklistedLead(ctx: SslCtxPtr): string =
  ## "" when the first TLS 1.2 cipher this context would pick is an ephemeral
  ## (ECDHE or DHE) AEAD suite, i.e. one RFC 7540 Appendix A does *not*
  ## blacklist. Otherwise the suite's name, for the error message.
  let c = firstTls12Cipher(ctx)
  if c == nil: return ""
  let kx = SSL_CIPHER_get_kx_nid(c)
  if SSL_CIPHER_is_aead(c) == 1 and (kx == NID_kx_ecdhe or kx == NID_kx_dhe):
    return ""
  let n = SSL_CIPHER_get_name(c)
  if n == nil: "(unnamed cipher)" else: $n

proc buildTlsCtx(meth: pointer, m: TlsMaterial, verify: cint,
                 clientCa: string,
                 minProtoVersion, maxProtoVersion: clong,
                 cipherList, cipherSuites: string,
                 h2 = false): SslCtxPtr =
  ## Build a fully-configured SSL_CTX: min version, ciphers, the cert/key from
  ## `m` (PKCS#12, in-memory PEM, or files), and client-cert verification
  ## (mTLS). Raises on any failure, freeing the partial ctx. The ALPN callback
  ## is set by the caller, which owns the stable arg pointer. Shared by initial
  ## config and certificate hot-reload.
  ##
  ## `h2` says whether this context will offer HTTP/2 over ALPN, which turns on
  ## the RFC 7540 Appendix A screen of `cipherList` below. Callers derive it
  ## from the ALPN list they pass (or have stored), so the default context, the
  ## per-host SNI contexts and a hot-reload's replacement all agree.
  ##
  ## Clears the error queue on entry: every failure below reports
  ## `lastErrorMsg()`, and the SSL_CTX_new, version and cipher-string steps do
  ## not go through a loader that clears for itself, so a stale entry left on
  ## this thread by unrelated OpenSSL work would be named as the cause.
  ERR_clear_error()
  let ctx = SSL_CTX_new(meth)
  if ctx == nil:
    raise newException(CatchableError, "SSL_CTX_new failed: " & lastErrorMsg())
  # Refuse renegotiation outright (TLS 1.2 and below; TLS 1.3 has no such
  # mechanism). Each renegotiation costs a full ECDHE key agreement plus a
  # server signature, run synchronously on the loop thread inside tlsRead /
  # tlsWrite, against a few hundred bytes of client effort, with no counter and
  # no cap: the CVE-2011-1473 shape. OpenSSL 3.0 already refuses
  # *client*-initiated renegotiation unless SSL_OP_ALLOW_CLIENT_RENEGOTIATION
  # is set, but that is a library default a system openssl.cnf can flip and one
  # a pre-3.0 libssl does not have, so state the policy here rather than
  # inherit it. OpenSSL answers a renegotiation attempt with a warning-level
  # no_renegotiation alert, leaving the connection usable.
  #
  # Pick ciphers in the order the operator wrote them. Without
  # SSL_OP_SERVER_PREFERENCE (the name OpenSSL 3.6.0 introduced for the bit that
  # 3.5, this project's minimum, spells only SSL_OP_CIPHER_SERVER_PREFERENCE)
  # OpenSSL walks the *client's* list and takes the first entry we also allow,
  # which turns tlsCipherList and tlsCipherSuites into unordered allow-sets: a
  # list of "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256" is
  # accepted, applied, and then silently inverted by any client that happens
  # to put AES-128 first (#375). One option covers both cipher generations,
  # because OpenSSL runs TLS 1.2 cipher selection and TLS 1.3 ciphersuite
  # selection through the same preference pick.
  #
  # Be honest about how wide that is. OpenSSL 3.5, which is this project's
  # minimum, already extended the bit to cover server-side TLS 1.3 key exchange
  # group selection, and 3.6 documents the full scope: "when choosing a cipher,
  # signature, (TLS 1.2) curve or (TLS 1.3) group, use the server's
  # preferences", so the same bit also makes ECDH group, TLS 1.2 curve and
  # signature-algorithm selection follow the server's order. (3.5's own manual
  # still describes it as cipher selection only, under the old name; its
  # changelog is where the group half is recorded.) There is no cipher-only
  # variant to ask for instead, and the wider policy is the right one for a
  # server: the server decides. It costs nothing at the handshake level either
  # -- our group list is OpenSSL's default unless an embedder configures one,
  # and OpenSSL still uses a group the client sent a key share for when that
  # group is in our list, so no extra HelloRetryRequest round trip appears.
  #
  # The ChaCha courtesy. SSL_OP_PRIORITIZE_CHACHA says: keep the server's order,
  # except that a client whose *own* first choice is ChaCha20-Poly1305 gets
  # ChaCha20-Poly1305. That signal means "no AES hardware" in practice (phones),
  # and software AES is both slower and more side-channel exposed for them. When
  # the operator configured neither list there is no policy to defend -- the
  # order being enforced is just OpenSSL's built-in one (AES-256-GCM, ChaCha20,
  # AES-128-GCM) -- so set it and match what Go's crypto/tls and BoringSSL-based
  # servers do by default. When the operator *did* write a list, that list is a
  # policy statement and the courtesy is withheld, because a ChaCha-first client
  # must not be able to reorder it.
  #
  # cipherSuites alone is enough to withhold it on TCP even though it only
  # covers TLS 1.3: it is still an explicit ordering, and the TLS 1.2 half of
  # a context whose operator ordered the 1.3 half should not behave differently.
  # QUIC sees only cipherSuites (there is no TLS 1.2 there), so the QUIC context
  # in the ngtcp2 shim keys the same decision off that field alone.
  var opts = SSL_OP_NO_RENEGOTIATION or SSL_OP_SERVER_PREFERENCE
  if cipherList.len == 0 and cipherSuites.len == 0:
    opts = opts or SSL_OP_PRIORITIZE_CHACHA
  discard SSL_CTX_set_options(ctx, opts)
  if minProtoVersion != 0:
    if SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION,
                    minProtoVersion, nil) != 1:
      SSL_CTX_free(ctx)
      raise newException(CatchableError,
        "cannot set minimum TLS version: " & lastErrorMsg())
  if maxProtoVersion != 0:
    if SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION,
                    maxProtoVersion, nil) != 1:
      SSL_CTX_free(ctx)
      raise newException(CatchableError,
        "cannot set maximum TLS version: " & lastErrorMsg())
  if cipherList.len > 0 and SSL_CTX_set_cipher_list(ctx, cipherList) != 1:
    SSL_CTX_free(ctx)
    raise newException(CatchableError,
      "invalid TLS cipher list: " & lastErrorMsg())
  if cipherSuites.len > 0 and SSL_CTX_set_ciphersuites(ctx, cipherSuites) != 1:
    SSL_CTX_free(ctx)
    raise newException(CatchableError,
      "invalid TLS 1.3 cipher suites: " & lastErrorMsg())
  # RFC 7540 Appendix A screen, now that the list is resolved. HTTP/2 forbids a
  # long list of TLS 1.2 suites -- everything that is not an ephemeral-key AEAD
  # suite -- and a client that sees one of them on an h2 connection closes it
  # with INADEQUATE_SECURITY (browsers show a protocol error). Before server
  # preference was enforced a CBC-first tlsCipherList was quietly rescued by
  # every real client's own AEAD-first order; now we impose it, so the operator
  # would get a server that negotiates h2 on a cipher no browser will accept.
  # Vortex used to check only that OpenSSL *parsed* the string. Refuse the
  # configuration at construction instead, where the message can say what to do
  # (#375). TLS 1.3 has no such list (every 1.3 suite is AEAD), so only the TLS
  # 1.2 lead matters, and a version range that excludes TLS 1.2 altogether
  # skips the screen. There is no QUIC counterpart for the same reason: QUIC is
  # TLS 1.3 only, so tlsCipherSuites can never resolve to a blacklisted suite.
  if h2 and cipherList.len > 0 and minProtoVersion < TLS1_3_VERSION:
    let bad = h2BlacklistedLead(ctx)
    if bad.len > 0:
      SSL_CTX_free(ctx)
      raise newException(CatchableError,
        "tlsCipherList must lead with an ECDHE/DHE AEAD suite: \"" & bad &
        "\" is on the RFC 7540 Appendix A blacklist and HTTP/2 clients refuse " &
        "it; move an AEAD suite first or disable HTTP/2")
  let loaded = try: loadCertKey(ctx, m)
               except CatchableError:
                 SSL_CTX_free(ctx)   # an unreadable key/bundle file: re-raise
                 raise               # with the path and OS reason it carries
  if not loaded:
    SSL_CTX_free(ctx)
    raise newException(CatchableError,
      "cannot load TLS certificate/key: " & lastErrorMsg())
  if SSL_CTX_check_private_key(ctx) != 1:
    SSL_CTX_free(ctx)
    raise newException(CatchableError,
      "certificate/key mismatch: " & lastErrorMsg())
  let validity = checkCertValidity(ctx)
  if validity.len > 0:
    SSL_CTX_free(ctx)
    raise newException(CatchableError, validity)
  let caError = applyClientVerify(ctx, verify, clientCa)
  if caError.len > 0:
    SSL_CTX_free(ctx)
    raise newException(CatchableError, "cannot load client CA: " & caError)
  # Partial writes with a moving buffer match our flushOut retry pattern.
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_MODE,
      SSL_MODE_ENABLE_PARTIAL_WRITE or SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
      nil)
  # On by default: SSL_read then goes on by itself past records that carry no
  # application data. A client that sends KeyUpdates without a pause kept the loop
  # thread inside one SSL_read for as long as it liked (#478). Without it such a
  # record ends the call with WANT_READ, and the selector reports what follows.
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_CLEAR_MODE, SSL_MODE_AUTO_RETRY, nil)
  # Session resumption. OpenSSL already resumes by default -- server session
  # cache (SSL_SESS_CACHE_SERVER) for TLS 1.2 and stateless tickets for TLS 1.3
  # (we never set SSL_OP_NO_TICKET) -- and the SSL_CTX is shared across all loop
  # threads, so its ticket key and session cache are shared: a resumed
  # connection succeeds whichever thread accepts it. The one gap this closes:
  # under client-cert auth (mTLS) OpenSSL refuses to resume a stored session
  # unless a session-id context is set (RFC-mandated, to bind the resumed
  # session to this verification context). Set one so verifyClient deployments
  # can resume too; make the server cache mode explicit rather than relying on
  # the default.
  const sidCtx = "vortex/1"
  discard SSL_CTX_set_session_id_context(ctx, sidCtx.cstring, cuint(sidCtx.len))
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE,
                       SSL_SESS_CACHE_SERVER, nil)
  ctx

proc freeTlsConfig*(cfg: ptr TlsConfig)
  ## Forward-declared: newTlsConfigWith unwinds through it when a per-host SNI
  ## context fails to build (#361). Defined with the rest of the lifecycle below.

proc installDefaultCbs(cfg: ptr TlsConfig, ctx: SslCtxPtr, ocsp: string,
                       hasSni: bool) =
  ## Install on a freshly built *default* ctx everything buildTlsCtx leaves to
  ## the caller, i.e. every callback that needs the stable `cfg` pointer as its
  ## argument. Both the initial build and a hot-reload go through here, because
  ## the reload used to re-register only ALPN: the servername callback was
  ## dropped with the old ctx, so every configured SNI host silently fell back
  ## to the default certificate from the first reload onwards and failed the
  ## handshake on a name mismatch until the process restarted (#355).
  SSL_CTX_set_alpn_select_cb(ctx, alpnSelect, cfg)
  attachOcsp(ctx, ocsp)   # OCSP stapling for the default cert
  if hasSni:
    discard SSL_CTX_callback_ctrl(ctx, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB,
                                  cast[pointer](servernameCb))
    discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, cfg)

proc buildSniCtxs(cfg: ptr TlsConfig, sni: openArray[SniCert],
                  clientCa: string): seq[SslCtxPtr] =
  ## One ctx per SNI host, built from `sni` and `clientCa` with the build
  ## parameters already stored on `cfg` (method, verify mode, version range,
  ## ciphers), each carrying the ALPN callback: servernameCb switches the
  ## connection to the per-host ctx, which then negotiates ALPN on its own.
  ##
  ## All or nothing. Anything built here is freed again before the exception
  ## leaves, and the message names the host, so neither the initial build nor a
  ## reload can leave a half-built set behind or drop a configured host silently
  ## back to the default certificate. Shared by both paths so the two cannot
  ## disagree about what a per-host ctx needs.
  result = newSeqOfCap[SslCtxPtr](sni.len)
  for e in sni:
    var hctx: SslCtxPtr
    try:
      hctx = buildTlsCtx(cfg.meth, e.material, cfg.verify, clientCa,
                         cfg.minProtoVersion, cfg.maxProtoVersion,
                         cfg.cipherList, cfg.cipherSuites,
                         h2 = h2InProtos(cfg.protos))
    except CatchableError as err:
      for c in result: SSL_CTX_free(c)
      # buildTlsCtx only ever sees the material, so without the host name an
      # operator with several SNI entries cannot tell which one is broken.
      raise newException(CatchableError,
        "SNI host \"" & e.host & "\": " & err.msg)
    SSL_CTX_set_alpn_select_cb(hctx, alpnSelect, cfg)
    result.add hctx

proc newTlsConfigWith*(meth: pointer, m: TlsMaterial, protos: string,
                       minProtoVersion: clong = 0, cipherList = "",
                       cipherSuites = "", verify: cint = 0,
                       clientCaFile = "", clientCaPem = "",
                       sni: openArray[SniCert] = [], maxProtoVersion: clong = 0,
                       ocsp = "", ocspFile = ""): ptr TlsConfig =
  let clientCa = readClientCa(verify, clientCaFile, clientCaPem)
  let ctx = buildTlsCtx(meth, m, verify, clientCa, minProtoVersion,
                        maxProtoVersion, cipherList, cipherSuites, h2 = h2InProtos(protos))
  result = createShared(TlsConfig)
  initLock(result.ctxLock)
  initLock(result.reloadLock)
  result.ctx = ctx
  result.protos = protos
  result.meth = meth
  result.material = m
  result.verify = verify
  result.clientCaFile = if clientCaPem.len > 0: "" else: clientCaFile
  result.clientCa = clientCa
  result.minProtoVersion = minProtoVersion
  result.maxProtoVersion = maxProtoVersion
  result.cipherList = cipherList
  result.cipherSuites = cipherSuites
  result.ocsp = ocsp
  result.ocspFile = ocspFile
  for sc in sni:
    result.sniHosts.add sc.host
    result.sniMaterial.add sc.material   # kept so a reload can rebuild (#356)
  installDefaultCbs(result, ctx, ocsp, sni.len > 0)
  # SNI: one ctx per host, selected by the servername callback on the default.
  try:
    result.sniCtx = buildSniCtxs(result, sni, clientCa)
  except CatchableError:
    # Unwind everything built so far -- the default ctx, the shared block and
    # its locks -- rather than letting the exception escape from a
    # half-initialized config (#361). buildSniCtxs has already freed the
    # per-host ctxs it got as far as. The process is usually about to exit, but
    # an embedder may catch this and retry with corrected configuration, and a
    # leak-checked test run should stay quiet.
    freeTlsConfig(result)
    raise

# --- active SSL_CTX lifetime -------------------------------------------------
#
# A reload swaps `cfg.ctx` while loop threads are creating sessions on it, and
# releases the displaced ctx immediately afterwards, so no reader may hold a
# bare pointer across the swap. Readers take `cfg.ctxLock` for exactly as long
# as it takes to up-ref what they loaded: that gives them a reference of their
# own, which turns the reload's release into a decrement and keeps the ctx alive
# until they are done with it. The work itself (SSL_new, reading the cert) then
# runs outside the lock, so a handshake never waits on another thread's session
# setup, and a reload never waits on a handshake.

proc acquireCtx(cfg: ptr TlsConfig): SslCtxPtr =
  ## The active SSL_CTX, with a reference held on the caller's behalf. Pair
  ## every call with an `SSL_CTX_free` once the caller (or an object it handed
  ## the ctx to, like the SSL from `SSL_new`) has taken its own reference.
  acquire(cfg.ctxLock)
  result = atomicLoadN(addr cfg.ctx, ATOMIC_ACQUIRE)
  discard SSL_CTX_up_ref(result)   # only fails without a live reference to it
  release(cfg.ctxLock)

proc reloadFailed(cfg: ptr TlsConfig, reason: string): bool =
  ## Reject a reload *with* a reason: record it on the config for
  ## `lastTlsReloadError` and write one line to stderr. Every `return false` in
  ## reloadTlsConfig goes through here, because a bare false left the operator
  ## nothing at all -- no way to tell an unreadable certificate from a
  ## mismatched key, a missing OCSP file or a rejected cipher string -- and the
  ## reload path's own silence is what made the rest hard to diagnose (#378).
  ## The stderr line matches eventloop's applyQuicReload, so a certbot deploy
  ## hook that ignores the bool still leaves a trace. The caller holds
  ## `reloadLock`; the field itself is published under `ctxLock` (lock order
  ## reloadLock -> ctxLock, the order the ctx swap already uses) so that reading
  ## it back never waits for a reload.
  acquire(cfg.ctxLock)
  cfg.lastReloadError = reason
  release(cfg.ctxLock)
  try:
    stderr.writeLine("vortex: TLS reload failed: " & reason)
  except IOError, OSError: discard
  false

proc lastTlsReloadError*(cfg: ptr TlsConfig): string =
  ## Why the most recent `reloadTlsConfig` returned false; "" when the last one
  ## succeeded, or none has run. Cheap, and safe to call from anywhere
  ## including a request handler on a loop thread: it copies the string under
  ## `ctxLock`, the same short lock `acquireCtx` holds for an up-ref, and does
  ## nothing else. It deliberately does *not* take `reloadLock`, which a reload
  ## holds across file reads, key parsing, one ctx build per SNI host and a
  ## stderr write, so a health endpoint reading the reason used to stall its
  ## whole loop for that long. What it returns is therefore the reason as of the
  ## last reload that finished publishing one, which is exactly what a reload's
  ## own `false` return pairs with.
  acquire(cfg.ctxLock)
  defer: release(cfg.ctxLock)
  result = cfg.lastReloadError

# --- QUIC (HTTP/3) certificate reload ---------------------------------------
#
# The h3 stack (ngtcp2 + nghttp3) owns a per-loop TLS context that the atomic
# pointer swap the TCP path uses would not reach, so each loop thread rebuilds
# its own engine's context on its own thread (eventloop.applyQuicReload ->
# ngReloadCert) and swaps it in once the material checks out. New handshakes
# present the new cert; in-flight connections keep theirs.
#
# The reloading thread publishes what the loops need through this plain-memory
# struct: one flat, GC-free `allocShared` blob, because the loops decode it on
# their own threads and an ORC string handed across them would race its refcount.

type
  CertReloadRequest* = object
    ## What an h3 loop rebuilds its contexts from: everything the TCP listener
    ## serves now, as bytes, never as paths. An empty `sni` means there are no
    ## per-host certificates (#356), an empty `clientCa` that clients are not
    ## verified (#432).
    material*: TlsMaterial  ## of the default certificate
    clientCa*: string       ## PEM bundle
    sni*: seq[SniCert]

  CertReload* = object
    ## Reloading thread -> loop threads. A Lock makes the {generation, blob}
    ## update atomic as a unit, so a loop can never read material spliced from
    ## two overlapping reloads.
    lock: Lock
    gen: int
    blob: pointer           ## the latest request, serialised; nil once all have it
    blobLen: int
    loops, taken: int       ## how many loops will ask for a request, and have

proc initCertReload*(r: ptr CertReload, loops = 0) =
  ## `loops` is how many call pendingCertReload; 0 if that is not known.
  initLock(r.lock)
  r.loops = loops

# The blob is a list of strings, each a 4-byte length plus its bytes: the client CA,
# then those of the default certificate's material, then for every per-host one its
# name and material. It has private keys in it.

iterator parts(req: CertReloadRequest): lent string =
  template material(m: TlsMaterial) =
    yield m.certPem
    yield m.keyPem
    yield m.keyPassword
    yield m.pkcs12
  yield req.clientCa
  material req.material
  for e in req.sni:
    yield e.host
    material e.material

proc putU32(buf: ptr UncheckedArray[byte], off: var int, v: int) =
  buf[off] = byte(v and 0xff)
  buf[off + 1] = byte((v shr 8) and 0xff)
  buf[off + 2] = byte((v shr 16) and 0xff)
  buf[off + 3] = byte((v shr 24) and 0xff)
  off += 4

proc getU32(buf: ptr UncheckedArray[byte], off: var int): int =
  result = int(buf[off]) or (int(buf[off + 1]) shl 8) or
           (int(buf[off + 2]) shl 16) or (int(buf[off + 3]) shl 24)
  off += 4

proc encode(req: CertReloadRequest): (pointer, int) =
  var total = 0
  for f in req.parts: total += 4 + f.len
  let buf = cast[ptr UncheckedArray[byte]](allocShared(total))
  var off = 0
  for f in req.parts:
    putU32(buf, off, f.len)
    if f.len > 0: copyMem(addr buf[off], unsafeAddr f[0], f.len)
    off += f.len
  (cast[pointer](buf), total)

proc decode(blob: pointer, len: int): CertReloadRequest =
  let buf = cast[ptr UncheckedArray[byte]](blob)
  var off = 0
  proc next(): string =
    let n = getU32(buf, off)
    result = newString(n)
    if n > 0: copyMem(addr result[0], addr buf[off], n)
    off += n
  proc nextMaterial(): TlsMaterial =
    TlsMaterial(certPem: next(), keyPem: next(), keyPassword: next(), pkcs12: next())
  result.clientCa = next()
  result.material = nextMaterial()
  while off < len: result.sni.add SniCert(host: next(), material: nextMaterial())

proc dropBlob(r: ptr CertReload) =
  if r.blob == nil: return
  OPENSSL_cleanse(r.blob, csize_t(r.blobLen))
  deallocShared(r.blob)
  r.blob = nil

proc deinitCertReload*(r: ptr CertReload) =
  r.dropBlob()
  deinitLock(r.lock)

proc requestCertReload*(r: ptr CertReload, req: CertReloadRequest) =
  ## Publish `req` for the loops and bump the generation, as one locked update. The
  ## whole state, because a loop picks requests up once a second and sees only the
  ## latest: a bare reload right behind one that rotated the client CA (or named new
  ## certificate paths) must not hide it.
  let (blob, blobLen) = encode(req)
  acquire(r.lock)
  defer: release(r.lock)
  r.dropBlob()              # the previous request's, now stale
  r.blob = blob
  r.blobLen = blobLen
  r.taken = 0
  inc r.gen

proc pendingCertReload*(r: ptr CertReload, seen: int,
                        req: var CertReloadRequest): int =
  ## Loop thread: returns the current reload generation. When it differs from
  ## `seen`, fills `req` with the latest request, one consistent snapshot under
  ## the lock. The caller advances its own `seen` once it has acted on it, and wipes
  ## `req`. The last loop to ask takes the only copy there is.
  acquire(r.lock)
  defer: release(r.lock)           # decode allocates: a raise must not hold it
  result = r.gen
  if result != seen:
    req = decode(r.blob, r.blobLen)
    inc r.taken
    if r.taken == r.loops: r.dropBlob()

proc wipe*(req: var CertReloadRequest) =
  wipe req.material
  for e in req.sni.mitems: wipe e.material

proc reloadTlsConfig*(cfg: ptr TlsConfig, certFile = "", keyFile = "",
                      ocspFile = "", ocspResponse = "",
                      clearOcsp = false,
                      sni: openArray[SniCert] = [],
                      clientCaFile = "", clientCaPem = "",
                      quic: ptr CertReload = nil): bool =
  ## Rebuild the SSL_CTX from `certFile`/`keyFile` (or, when empty, the paths
  ## most recently loaded -- initially the configured ones -- e.g. after an
  ## in-place renewal) and atomically install it, so subsequent TLS handshakes
  ## present the new certificate while in-flight connections keep the old one.
  ## Returns false and leaves the running ctx untouched if the new material is
  ## missing/invalid/mismatched, including a `keyFile`-only reload of a server
  ## whose current material is a PKCS#12 bundle (rotate both halves, or supply
  ## a new bundle by reconfiguring). Nothing is persisted on a rejection.
  ##
  ## The per-host (SNI) contexts rotate on the same swap. Every one of them is
  ## rebuilt from its stored `TlsMaterial`, so a bare `reloadTlsConfig()`
  ## re-reads the per-host certificate *files* too and a renewal that replaces
  ## them in place is picked up without naming them (the certbot pattern);
  ## in-memory per-host PEM is rebuilt from the same bytes, i.e. unchanged. A
  ## non-empty `sni` instead replaces the configured per-host material
  ## wholesale, so the host set may grow or shrink; it is persisted only on
  ## success, like `certFile`/`keyFile`. An empty `sni` means "keep what is
  ## configured", so there is no way to drop every host through this call.
  ## The whole reload is all-or-nothing: one per-host certificate that fails to
  ## build rejects it, and the default context and every other host are left
  ## exactly as they were, rather than leaving the server half-rotated.
  ##
  ## The stapled OCSP response rotates on the same swap: `ocspResponse` supplies
  ## bytes, `ocspFile` a path read now, `clearOcsp` drops the staple; all empty
  ## re-reads a previously configured `ocspFile` (best-effort) or preserves the
  ## current bytes. An unreadable *explicit* `ocspFile` (like a bad certFile)
  ## rejects the whole reload; a failed empty-arg re-read does not (a cert
  ## renewal must not be blocked by a stale staple). `ocspResponse`/`ocspFile`
  ## together with `clearOcsp` is contradictory and rejected.
  ##
  ## The client CA (mTLS) rotates on the same swap, for the default and every
  ## per-host context: `clientCaPem` supplies the bundle, `clientCaFile` a path
  ## read now, both empty re-reads the configured file or keeps the in-memory
  ## bundle. It REPLACES the trusted set, so to overlap two CAs pass a bundle
  ## holding both. Every reload builds contexts with fresh ticket keys and an
  ## empty session cache, so no session from before it can be resumed: a client
  ## of a CA that was dropped has to present its certificate again, and fails.
  ## Naming a CA on a server that does not verify clients is rejected.
  ##
  ## Each file is read once, and with `quic` the HTTP/3 loops get the bytes that were
  ## read, under the same lock. So all protocols end up on the same certificate, also
  ## if the files are replaced again at once, or two threads reload.
  ##
  ## Every false return records why on the config: read it back with
  ## `lastTlsReloadError`, and it is also written to stderr as one
  ## `vortex: TLS reload failed: <reason>` line. A successful reload clears it.
  ##
  ## Callable from any ordinary thread, including several at once: the whole
  ## body runs under `cfg.reloadLock`, so concurrent reloads serialise instead
  ## of tearing the stored material/OCSP fields, which are read at the top and
  ## rewritten at the bottom. Loop threads never take that lock; they take
  ## `cfg.ctxLock` only to up-ref the ctx they load (see acquireCtx above), so
  ## the ctx displaced here is released rather than destroyed and survives
  ## until the last session created on it is freed: in-flight connections keep
  ## the certificate they handshook with, however many reloads follow. Not
  ## callable from a raw signal handler (it takes locks and reads files).
  acquire(cfg.reloadLock)
  defer: release(cfg.reloadLock)
  # Explicit file paths override any stored in-memory/PKCS#12 material; empty
  # means "reuse what was last loaded" (files, PEM, or p12).
  var m = cfg.material
  defer: wipe m                         # what this ends with is not in use: see the swap
  # Per-host material: an explicit `sni` replaces the configured set wholesale
  # (hosts may be added or removed), otherwise the stored material is reused,
  # which is what makes a bare reload re-read renewed per-host files. Built into
  # locals and swapped in only on success, so a rejection persists nothing.
  var newHosts = @(cfg.sniHosts)
  var newSniMaterial = @(cfg.sniMaterial)
  defer:
    for old in newSniMaterial.mitems: wipe old
  if sni.len > 0:
    newHosts = @[]
    newSniMaterial = @[]
    for sc in sni:
      newHosts.add sc.host
      newSniMaterial.add sc.material
  let p12Sourced = m.pkcs12.len > 0 or m.pkcs12File.len > 0
  if certFile.len > 0:
    # The mirror image of the keyFile-only rejection below, and for the same
    # reason: a PKCS#12 bundle carries both halves, so clearing the bundle
    # fields for a lone certFile leaves no private key at all. That reached
    # loadCertKey with an empty keyFile and reported `cannot read private key :
    # cannot open:` -- a blank path and a blank OS reason, with nothing to say
    # the bundle was the problem. Reject it before anything is built.
    if keyFile.len == 0 and p12Sourced:
      return reloadFailed(cfg, "a certificate-only reload cannot replace a " &
        "PKCS#12 bundle: rotate certFile and keyFile together, or " &
        "reconfigure with a new bundle")
    m.certFile = certFile; m.certPem = ""; m.pkcs12File = ""; m.pkcs12 = ""
  if keyFile.len > 0:
    # A key-only rotation cannot apply to a PKCS#12-sourced certificate: the
    # bundle carries both halves and loadCertKey gives it unconditional
    # precedence, so leaving pkcs12/pkcs12File set would rebuild the *old*
    # cert and key, pass the consistency check because they match each other,
    # and report success while the new key was never opened. Reject it (a lone
    # key against a p12 certificate is meaningless) rather than silently
    # no-op, and clear the bundle fields either way so the branches are
    # symmetric with certFile's.
    if certFile.len == 0 and p12Sourced:
      return reloadFailed(cfg, "a keyFile-only reload cannot apply to a " &
        "PKCS#12-sourced certificate: rotate certFile and keyFile together, " &
        "or reconfigure with a new bundle")
    m.keyFile = keyFile; m.keyPem = ""; m.pkcs12File = ""; m.pkcs12 = ""
  # Resolve the staple for the new ctx *before* buildTlsCtx, so any rejection
  # leaves the running ctx (and its staple) completely untouched. newOcsp is the
  # bytes to attach; newOcspFile the path to remember for future re-reads.
  var newOcsp = cfg.ocsp
  var newOcspFile = cfg.ocspFile
  if clearOcsp and (ocspResponse.len > 0 or ocspFile.len > 0):
    return reloadFailed(cfg,                 # contradictory request
      "clearOcsp cannot be combined with ocspResponse or ocspFile")
  elif clearOcsp:
    newOcsp = ""; newOcspFile = ""
  elif ocspResponse.len > 0:
    newOcsp = ocspResponse; newOcspFile = "" # in-memory bytes win, no source path
  elif ocspFile.len > 0:
    try: newOcsp = readFile(ocspFile)        # explicit path: unreadable rejects
    except CatchableError as e:              # the reload (bad-material contract)
      return reloadFailed(cfg, "cannot read ocspFile \"" & ocspFile & "\": " & e.msg)
    newOcspFile = ocspFile
  elif cfg.ocspFile.len > 0:
    # Empty-arg reload with a stored path (certbot pattern): best-effort re-read;
    # a failure keeps the current bytes rather than failing the reload.
    try: newOcsp = readFile(cfg.ocspFile)
    except CatchableError: discard
  if cfg.verify == SSL_VERIFY_NONE and
      (clientCaFile.len > 0 or clientCaPem.len > 0):
    return reloadFailed(cfg, "a client CA was given, but this server does not " &
      "verify client certificates (verifyClient is None)")
  var newCaFile = cfg.clientCaFile
  if clientCaPem.len > 0: newCaFile = ""
  elif clientCaFile.len > 0: newCaFile = clientCaFile
  var newCa: string
  var newCtx: SslCtxPtr
  var live = CertReloadRequest()        # what is served from now on
  defer: wipe live
  try:
    live.material = m.resolved()
    for i, host in newHosts:
      try: live.sni.add SniCert(host: host, material: newSniMaterial[i].resolved())
      except CatchableError as e:
        raise newException(CatchableError, "SNI host \"" & host & "\": " & e.msg)
    # In-memory bytes: the ones given now, else the ones in force unless those
    # came from a file, which is read again.
    newCa = readClientCa(cfg.verify, newCaFile,
      if clientCaPem.len > 0: clientCaPem
      elif newCaFile.len > 0: ""
      else: cfg.clientCa)
    live.clientCa = newCa
    newCtx = buildTlsCtx(cfg.meth, live.material, cfg.verify, newCa,
                         cfg.minProtoVersion, cfg.maxProtoVersion,
                         cfg.cipherList, cfg.cipherSuites,
                         h2 = h2InProtos(cfg.protos))
  except CatchableError as e:
    return reloadFailed(cfg, e.msg)
  # The per-host ctxs, all or nothing with the default one: a host that fails to
  # build rejects the whole reload rather than leaving the server half-rotated
  # (new default certificate, stale per-host ones) or dropping that host back to
  # the default certificate, which the client would reject as a name mismatch.
  var newSniCtx: seq[SslCtxPtr]
  try:
    newSniCtx = buildSniCtxs(cfg, live.sni, newCa)
  except CatchableError as e:
    SSL_CTX_free(newCtx)   # nothing published yet, and no staple attached to
                           # it either: installDefaultCbs has not run
    return reloadFailed(cfg, e.msg)
  installDefaultCbs(cfg, newCtx, newOcsp, newHosts.len > 0)
  swap(cfg.material, m)
  cfg.ocsp = newOcsp            # bytes/path for the *next* build (reload-thread)
  cfg.ocspFile = newOcspFile
  cfg.clientCaFile = newCaFile
  cfg.clientCa = newCa
  # Publish the new ctx and drop the config's reference to the old one, with the
  # swap under the same lock readers up-ref beneath: a reader either loaded
  # `old` before the swap and holds a reference of its own, so the free below is
  # a decrement, or it loads `newCtx` after it. `old` therefore lives exactly as
  # long as the sessions on it, which is what the retire ring this replaces only
  # approximated: with a fixed number of slots and a time-based grace window, a
  # burst of reloads had to evict (and free) a ctx a thread could still be
  # holding between its load and SSL_new.
  #
  # The per-host table goes over in the same critical section, and for the same
  # reason: servernameCb holds `ctxLock` across {scan sniHosts, index sniCtx,
  # SSL_set_SSL_CTX}, so publishing all three together means it never scans a
  # host list that disagrees with the ctx array, and the releases below are
  # decrements for any handshake that got there first. `swap` keeps the critical
  # section allocation-free; the locals carry the retired values out.
  acquire(cfg.ctxLock)
  cfg.lastReloadError = ""   # this one worked; drop any earlier reason
  let old = atomicExchangeN(addr cfg.ctx, newCtx, ATOMIC_ACQ_REL)
  swap(cfg.sniHosts, newHosts)
  swap(cfg.sniMaterial, newSniMaterial)
  swap(cfg.sniCtx, newSniCtx)
  release(cfg.ctxLock)
  if quic != nil: requestCertReload(quic, live)
  SSL_CTX_free(old)       # the config's reference; sessions keep their own
  for c in newSniCtx:     # the retired per-host ctxs, same discipline
    SSL_CTX_free(c)
  true

proc ctxCertSubject*(cfg: ptr TlsConfig): string =
  ## The subject line of the certificate currently installed on `cfg.ctx`, for
  ## tests/introspection: proves an in-place reload actually reached the ctx.
  ## "" if no certificate is set.
  let ctx = acquireCtx(cfg)          # a concurrent reload must not release it
  defer: SSL_CTX_free(ctx)           # under the borrowed X509 below
  let x = SSL_CTX_get0_certificate(ctx)
  if x == nil: return ""
  nameOneline(X509_get_subject_name(x))

proc ctxRefusesRenegotiation*(cfg: ptr TlsConfig): bool =
  ## Is renegotiation refused on the active ctx (SSL_OP_NO_RENEGOTIATION)? For
  ## tests/introspection, like ctxCertSubject above.
  (SSL_CTX_get_options(cfg.ctx) and SSL_OP_NO_RENEGOTIATION) != 0

proc ctxPrefersServerOrder*(cfg: ptr TlsConfig): bool =
  ## Does the active ctx pick ciphers (and, on OpenSSL >= 3.5, groups, curves
  ## and signature algorithms) in the server's order? For tests/introspection.
  (SSL_CTX_get_options(cfg.ctx) and SSL_OP_SERVER_PREFERENCE) != 0

proc ctxPrioritizesChaCha*(cfg: ptr TlsConfig): bool =
  ## Does the active ctx still let a ChaCha-first client have ChaCha
  ## (SSL_OP_PRIORITIZE_CHACHA)? Set only when the operator configured neither
  ## cipher list, so there is no ordering policy of theirs to defend (#375).
  (SSL_CTX_get_options(cfg.ctx) and SSL_OP_PRIORITIZE_CHACHA) != 0

proc sniCtxCount*(cfg: ptr TlsConfig): int =
  ## How many per-host (SNI) contexts the config currently holds. For tests.
  acquire(cfg.ctxLock)
  defer: release(cfg.ctxLock)
  cfg.sniCtx.len

proc sniCtxPrefersServerOrder*(cfg: ptr TlsConfig, i: int): bool =
  ## Server-preference bit of per-host context `i`, read straight off the
  ## SSL_CTX. A handshake cannot observe this bit on a per-host context -- a
  ## connection carries the option word copied from the ctx it was created on,
  ## which is always the default one, and SSL_set_SSL_CTX does not re-read
  ## options -- so an assertion over the real bit is the only way to pin it
  ## (#375).
  acquire(cfg.ctxLock)
  defer: release(cfg.ctxLock)
  if i < 0 or i >= cfg.sniCtx.len: return false
  (SSL_CTX_get_options(cfg.sniCtx[i]) and SSL_OP_SERVER_PREFERENCE) != 0

proc newTlsConfig*(certFile, keyFile: string, enableH2 = false,
                   minProtoVersion: clong = 0, cipherList = "", cipherSuites = "",
                   certPem = "", keyPem = "", keyPassword = "",
                   pkcs12File = "", pkcs12 = "", verify: cint = 0,
                   clientCaFile = "", clientCaPem = "",
                   sni: openArray[SniCert] = [], maxProtoVersion: clong = 0,
                   ocsp = "", ocspFile = ""): ptr TlsConfig =
  let m = TlsMaterial(certFile: certFile, keyFile: keyFile, certPem: certPem,
                      keyPem: keyPem, pkcs12File: pkcs12File, pkcs12: pkcs12,
                      keyPassword: keyPassword)
  newTlsConfigWith(TLS_server_method(), m,
    (if enableH2: "\x02h2\x08http/1.1" else: "\x08http/1.1"),
    minProtoVersion, cipherList, cipherSuites, verify, clientCaFile,
    clientCaPem, sni, maxProtoVersion, ocsp, ocspFile)

proc peerCertSubject*(ssl: SslPtr): string =
  ## Subject DN of the peer's (client's) certificate, "" if none was presented.
  ## In SSL_VERIFY_PEER mode OpenSSL has already verified any presented cert
  ## during the handshake, so a non-empty result is a verified client cert.
  if ssl == nil: return ""
  let x = SSL_get1_peer_certificate(ssl)
  if x == nil: return ""
  result = nameOneline(X509_get_subject_name(x))
  X509_free(x)

proc peerCertIdentity*(ssl: SslPtr): ClientCert =
  ## Everything `req.clientCert` reports, from the certificate peerCertSubject
  ## describes; empty if there is none.
  if ssl == nil: return
  let x = SSL_get1_peer_certificate(ssl)
  if x == nil: return
  result = identityOf(x)
  X509_free(x)

proc peerCertDer*(ssl: SslPtr): string =
  ## That certificate in DER form, "" if there is none: a copy another thread can
  ## read (certSubject, certIdentity), and cheaper to take than to parse.
  if ssl == nil: return ""
  let x = SSL_get1_peer_certificate(ssl)
  if x == nil: return ""
  let n = i2d_X509(x, nil)
  if n > 0:
    result = newString(n)
    var dst = pointer(addr result[0])      # i2d advances it
    discard i2d_X509(x, addr dst)
  X509_free(x)

proc freeTlsConfig*(cfg: ptr TlsConfig) =
  # Releases the config's references; a ctx with sessions still open on it is
  # destroyed by their last SSL_free. Loop threads are joined before this runs,
  # so no acquireCtx can be in flight.
  SSL_CTX_free(cfg.ctx)
  for c in cfg.sniCtx: SSL_CTX_free(c)
  cfg.sniCtx = @[]
  cfg.sniHosts = @[]
  wipe cfg.material
  for m in cfg.sniMaterial.mitems: wipe m
  cfg.sniMaterial = @[]   # the per-host material a reload rebuilds from (#356)
  cfg.protos = ""
  cfg.material = TlsMaterial()
  cfg.clientCaFile = ""
  cfg.clientCa = ""
  cfg.cipherList = ""
  cfg.cipherSuites = ""
  cfg.ocsp = ""
  cfg.ocspFile = ""
  cfg.lastReloadError = ""
  deinitLock(cfg.reloadLock)
  deinitLock(cfg.ctxLock)
  deallocShared(cfg)

proc newTlsSession*(cfg: ptr TlsConfig, fd: cint): SslPtr =
  # Start from an empty error queue. The queue is per-thread and outlives the
  # call, and tlsHandshake/tlsRead/tlsWrite leave their reason on it when a
  # connection fails, so without this the accept path's "TLS session setup
  # failed: <tlsLastErrorMsg()>" line (#388) could name the failure of an
  # *earlier* connection accepted on the same loop thread.
  ERR_clear_error()
  # A concurrent hot-reload may swap cfg.ctx and release the old one, so take a
  # reference to what we loaded (acquireCtx) instead of carrying a bare pointer
  # into SSL_new, which up-refs the ctx itself once it gets there. Ours is
  # dropped on the way out; the SSL keeps the ctx alive for its own lifetime.
  let ctx = acquireCtx(cfg)
  defer: SSL_CTX_free(ctx)
  result = SSL_new(ctx)
  if result == nil: return nil
  if SSL_set_fd(result, fd) != 1:
    SSL_free(result)
    return nil
  SSL_set_accept_state(result)

proc freeTlsSession*(ssl: SslPtr) =
  SSL_free(ssl)

proc classify(ssl: SslPtr, ret: cint): TlsIo =
  case SSL_get_error(ssl, ret)
  of SSL_ERROR_WANT_READ: tlsWantRead
  of SSL_ERROR_WANT_WRITE: tlsWantWrite
  of SSL_ERROR_ZERO_RETURN: tlsClosed
  of SSL_ERROR_SYSCALL:
    if ret == 0: tlsClosed else: tlsError
  else: tlsError

proc tlsHandshake*(ssl: SslPtr): TlsIo =
  ERR_clear_error()
  let r = SSL_do_handshake(ssl)
  if r == 1: tlsOk else: classify(ssl, r)

proc tlsRead*(ssl: SslPtr, buf: pointer, len: int): (int, TlsIo) =
  ERR_clear_error()
  let n = SSL_read(ssl, buf, cint(len))
  if n > 0: (int(n), tlsOk) else: (0, classify(ssl, n))

proc tlsWrite*(ssl: SslPtr, buf: pointer, len: int): (int, TlsIo) =
  ERR_clear_error()
  let n = SSL_write(ssl, buf, cint(len))
  if n > 0: (int(n), tlsOk) else: (0, classify(ssl, n))

proc tlsPending*(ssl: SslPtr): bool =
  SSL_pending(ssl) > 0

proc tlsShutdown*(ssl: SslPtr) =
  ## Best-effort close_notify; never blocks (fd is nonblocking).
  ERR_clear_error()
  discard SSL_shutdown(ssl)

proc tlsSelectedAlpn*(ssl: SslPtr): string =
  var data: ptr uint8
  var len: cuint
  SSL_get0_alpn_selected(ssl, addr data, addr len)
  if data == nil or len == 0: return ""
  result = newString(int(len))
  copyMem(addr result[0], data, int(len))
