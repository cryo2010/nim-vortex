## A TLS client with a close of its own: it can end its sending side with a
## close_notify and go on reading, or keep the socket open behind one, which
## std/net's `close` cannot. Compile with -d:ssl.

import std/[net, posix, openssl]
import ./helper

type TlsClient* = object
  sock*: Socket
  ctx: SslContext

proc SSL_CTX_set_alpn_protos(ctx: SslCtx, protos: cstring, len: cuint): cint
  {.importc, dynlib: DLLSSLName.}

proc SSL_get_version(ssl: SslPtr): cstring {.importc, dynlib: DLLSSLName.}

const maxProtoVersion = 124              # SSL_CTRL_SET_MAX_PROTO_VERSION
const tls12* = 0x0303

proc connectTls*(port: Port, maxVersion = 0, h2 = false,
                 timeoutMs = 20_000): TlsClient =
  result.ctx = newContext(verifyMode = CVerifyNone)
  if maxVersion != 0:
    discard SSL_CTX_ctrl(result.ctx.context, maxProtoVersion, maxVersion, nil)
  if h2: doAssert SSL_CTX_set_alpn_protos(result.ctx.context, "\x02h2", 3) == 0
  result.sock = newSocket(buffered = false)
  result.ctx.wrapSocket(result.sock)
  result.sock.connect("127.0.0.1", port)
  result.sock.setRecvTimeout(timeoutMs)

proc version*(c: TlsClient): string = $SSL_get_version(c.sock.sslHandle)

proc send*(c: TlsClient, data: string) = c.sock.send(data)

proc closeNotify*(c: TlsClient) =
  ## Nothing more will be sent. The socket stays open, for reading too.
  discard SSL_shutdown(c.sock.sslHandle)

proc recvSome*(c: TlsClient): string =
  ## One read; "" at the end, a reset or a timeout.
  result = newString(16 * 1024)
  let n = SSL_read(c.sock.sslHandle, addr result[0], result.len.cint)
  result.setLen(max(n, 0))

proc recvUntilClose*(c: TlsClient): string =
  while true:
    let some = c.recvSome()
    if some.len == 0: break
    result.add some

proc serverClosed*(c: TlsClient): bool =
  ## Has the server ended it properly, with a close_notify of its own?
  (SSL_get_shutdown(c.sock.sslHandle) and SSL_RECEIVED_SHUTDOWN) != 0

proc close*(c: TlsClient) =
  ## The socket, saying nothing (more).
  SSL_set_shutdown(c.sock.sslHandle, SSL_SENT_SHUTDOWN or SSL_RECEIVED_SHUTDOWN)
  c.sock.close()
  c.ctx.destroyContext()

proc reset*(c: TlsClient) =
  var lin = TLinger(l_onoff: 1, l_linger: 0)
  discard setsockopt(c.sock.getFd, SOL_SOCKET, SO_LINGER, addr lin,
                     SockLen(sizeof(lin)))
  c.close()
