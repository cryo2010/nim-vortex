"""Malformed and ambiguous requests, the cases of vortex's own tests and a few more.

Each carries a marker in its headers or in a hidden second request. The gateway has to
refuse it, and no marker may show up in an origin's log. python-h2 and aioquic are the
clients because they send what they are told to; navi would not.
"""
import asyncio, base64, glob, hashlib, json, os, ssl, socket, sys, threading, time

from h2 import config as h2_config, connection as h2_connection, events as h2_events
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StreamReset

HOST, PORT = "a.test", int(os.environ.get("GATEWAY_PORT", "8443"))
CA = os.environ.get("CERTS", "/certs") + "/ca.pem"
LOGS = os.environ.get("LOGS", "/logs")
RUN = "smuggle-%d-%d" % (os.getpid(), time.time())
failures, sent = [], 0


def marker():
    global sent
    sent += 1
    return "%s-%03d" % (RUN, sent)


def judge(proto, name, answer):
    """`answer` is a status or how it ended. A 502, 503 or 504 is no refusal: then the
    gateway had passed the request on, or was about to."""
    if answer not in ("reset", "goaway", "closed", "501", "505") and answer[:1] != "4":
        failures.append("%s: %s was accepted: %s" % (proto, name, answer))


# --- HTTP/1.1 -------------------------------------------------------------------

def h1(raw, host=HOST):
    ctx = ssl.create_default_context(cafile=CA)
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((host, PORT), 5) as tcp, \
            ctx.wrap_socket(tcp, server_hostname=host) as s:
        s.settimeout(1.5)
        s.sendall(raw)
        got = b""
        try:
            while chunk := s.recv(65536):
                got += chunk
        except TimeoutError:
            return got or b"HTTP/1.1 silence"
        except (ssl.SSLError, ConnectionResetError):
            pass
        return got or b"HTTP/1.1 closed"


HIDDEN = "GET /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: %s\r\n\r\n"
H1_REFUSED = {
    "Content-Length with Transfer-Encoding":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nHIDDEN",
    "Transfer-Encoding with Content-Length":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n"
        "Content-Length: 5\r\n\r\n0\r\n\r\nHIDDEN",
    "two lengths":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: 5\r\n"
        "Content-Length: 6\r\n\r\nhello!HIDDEN",
    "a list of lengths":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: 5, 6\r\n\r\nhelloHIDDEN",
    "bare LF": "GET /reflect HTTP/1.1\nHost: a.test\nX-Id: M\n\n",
    "Transfer-Encoding: gzip":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: gzip\r\n\r\nHIDDEN",
    "Transfer-Encoding: chunked, identity":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked, identity\r\n\r\n"
        "0\r\n\r\nHIDDEN",
    "Transfer-Encoding with a leading vertical tab":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: \x0bchunked\r\n\r\n"
        "0\r\n\r\nHIDDEN",
    "space in a field name": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nBad Header: x\r\nX-Id: M\r\n\r\n",
    "space before the colon":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\nHIDDEN",
    "bare CR in a field name":
        "GET /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nFoo\rContent-Length: 10\r\n\r\n",
    "tab in a field name": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nBad\tName: x\r\nX-Id: M\r\n\r\n",
    "NUL in a field name": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nBad\0Name: x\r\nX-Id: M\r\n\r\n",
    "NUL in a field value": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nX-A: a\0b\r\nX-Id: M\r\n\r\n",
    "separators in a field name": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nBad(Name): x\r\nX-Id: M\r\n\r\n",
    "a control byte in the target": "GET /re\x01flect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\n\r\n",
    "a long chunk extension":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5;" + "a" * 200 + "\r\nhello\r\n0\r\n\r\n",
    "too many trailers":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n0\r\n" + "".join("x-t%d: v\r\n" % i for i in range(200)) + "\r\n",
    "a folded field": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nX-A: v\r\n folded: c\r\nX-Id: M\r\n\r\n",
    "a length that overflows":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: 99999999999999999999\r\n\r\n",
    "a chunk size that overflows":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n\r\n"
        "FFFFFFFFFFFFFFFF\r\n",
    "a chunk size with a sign":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n\r\n"
        "+5\r\nhello\r\n0\r\n\r\n",
    "a length that is not a number":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: 1e1\r\n\r\n0123456789",
    "a length with a sign":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nContent-Length: +5\r\n\r\nhello",
    "two hosts": "GET /reflect HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\nX-Id: M\r\n\r\n",
    "no host": "GET /reflect HTTP/1.1\r\nX-Id: M\r\n\r\n",
    "an unknown method": "PURGE /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\n\r\n",
    "TRACE": "TRACE /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\n\r\n",
    "CONNECT": "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nX-Id: M\r\n\r\n",
    "a target of another server": "GET http://b.test/reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\n\r\n",
}
# Unusual but legal. The origin must see one plain request.
H1_ACCEPTED = {
    "a chunk extension":
        "POST /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nTransfer-Encoding: chunked\r\n"
        "Connection: close\r\n\r\n5;name=value\r\nhello\r\n0\r\n\r\n",
    "a hop-by-hop field that names a forwarded one":
        "GET /reflect HTTP/1.1\r\nHost: a.test\r\nX-Id: M\r\nConnection: close, x-forwarded-for\r\n\r\n",
}


def run_h1():
    for name, raw in H1_REFUSED.items():
        m = marker()
        raw = raw.replace("HIDDEN", HIDDEN % (m + "-hidden")).replace("X-Id: M", "X-Id: " + m)
        got = h1(raw.encode("latin1"))
        judge("h1", name, got.split(b"\r\n")[0].decode("latin1")[9:].split(" ")[0])
        if got.count(b"HTTP/1.1 ") > 1:
            failures.append("h1: %s had two answers" % name)
    for name, raw in H1_ACCEPTED.items():
        got = h1(raw.replace("X-Id: M", "X-Id: ok").encode("latin1"))
        if not got.startswith(b"HTTP/1.1 200") or got.count(b"x-forwarded-for") != 1:
            failures.append("h1: %s was not passed on: %r" % (name, got[:200]))


# --- HTTP/2 and HTTP/3 ------------------------------------------------------------

def head(method="POST", path="/reflect", authority="a.test", scheme="https"):
    fields = [(":method", method), (":scheme", scheme), (":path", path), (":authority", authority)]
    return [f for f in fields if f[1] is not None]


FIELDS = {
    "a negative length": (head() + [("content-length", "-1")], b""),
    "two lengths": (head() + [("content-length", "5"), ("content-length", "0")], b""),
    "a length that is too short": (head() + [("content-length", "1")], b"hello"),
    "a length that is too long": (head() + [("content-length", "9")], b"hello"),
    "a length with a sign": (head() + [("content-length", "+5")], b"hello"),
    "a length with an underscore": (head() + [("content-length", "1_0")], b"0123456789"),
    "Transfer-Encoding": (head() + [("transfer-encoding", "chunked")], b"0\r\n\r\n"),
    "Connection": (head() + [("connection", "close")], b""),
    "CR LF in a value": (head() + [("x-bad", "a\r\nx-injected: 1")], b""),
    "LF in a value": (head() + [("x-bad", "a\nx-injected: 1")], b""),
    "NUL in a value": (head() + [("x-bad", "a\0b")], b""),
    "CR in a name": (head() + [("x\rbad", "v")], b""),
    "a separator in a name": (head() + [("x(bad)", "v")], b""),
    "a colon in a name": (head() + [("x-a: 1\r\nx-b", "v")], b""),
    "an upper-case name": (head() + [("X-Bad", "v")], b""),
    "a leading space in a value": (head() + [("x-ws", " v")], b""),
    "a trailing tab in a value": (head() + [("x-ws", "v\t")], b""),
    "no authority": (head(authority=None), b""),
    "no path": (head(path=None), b""),
    "an empty path": (head(path=""), b""),
    "a request line in the path": (head(path="/reflect HTTP/1.1\r\nx-injected: 1\r\n\r\n"), b""),
    "a space in the path": (head(path="/reflect HTTP/1.1"), b""),
    "a path without a slash": (head(path="reflect"), b""),
    "a target of another server": (head(path="https://b.test/reflect"), b""),
    "an unknown method": (head(method="PURGE"), b""),
    "a method with a space": (head(method="GET /x HTTP/1.1\r\nx: y\r\n\r\nGET"), b""),
    "CONNECT with a path": (head(method="CONNECT"), b""),
    "TRACE": (head(method="TRACE"), b""),
    "a pseudo-header after a field": (head(path=None) + [("x-a", "1"), (":path", "/reflect")], b""),
    "two paths": (head() + [(":path", "/other")], b""),
    "an unknown pseudo-header": (head() + [(":injected", "1")], b""),
}


def h2(fields, body):
    ctx = ssl.create_default_context(cafile=CA)
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection((HOST, PORT), 5) as tcp, \
            ctx.wrap_socket(tcp, server_hostname=HOST) as s:
        s.settimeout(3)
        conn = h2_connection.H2Connection(h2_config.H2Configuration(
            client_side=True, header_encoding=None, validate_outbound_headers=False,
            normalize_outbound_headers=False, validate_inbound_headers=False))
        conn.initiate_connection()
        conn.send_headers(1, fields, end_stream=not body)
        if body:
            conn.send_data(1, body, end_stream=True)
        s.sendall(conn.data_to_send())
        while True:
            try:
                data = s.recv(65536)
            except TimeoutError:
                return "silence"
            if not data:
                return "closed"
            for event in conn.receive_data(data):
                if isinstance(event, h2_events.ResponseReceived):
                    return dict(event.headers).get(b":status", b"?").decode()
                if isinstance(event, h2_events.StreamReset):
                    return "reset"
                if isinstance(event, h2_events.ConnectionTerminated):
                    return "goaway"
            s.sendall(conn.data_to_send())


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.answer = asyncio.get_running_loop().create_future()

        self.body, self.ended = b"", asyncio.Event()

    def settle(self, what):
        if not self.answer.done():
            self.answer.set_result(what)

    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.settle("reset")
        elif isinstance(event, ConnectionTerminated):
            self.settle("closed")
        for e in self.http.handle_event(event):
            if isinstance(e, HeadersReceived):
                self.settle(dict(e.headers).get(b":status", b"?").decode())
            if isinstance(e, DataReceived):
                self.body += e.data
            if getattr(e, "stream_ended", False):
                self.ended.set()


async def h3(fields, body, keep=None):
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=HOST)
    config.load_verify_locations(CA)
    async with connect(HOST, PORT, configuration=config, create_protocol=Client) as c:
        stream = c._quic.get_next_available_stream_id()
        c.http.send_headers(stream, [(n.encode(), v.encode()) for n, v in fields], end_stream=not body)
        if body:
            c.http.send_data(stream, body, end_stream=True)
        c.transmit()
        try:
            answer = await asyncio.wait_for(asyncio.shield(c.answer), 3)
            if keep is not None and answer == "200":
                await asyncio.wait_for(c.ended.wait(), 3)
                keep.append(json.loads(c.body))
            return answer
        except TimeoutError:
            return "silence"


# nghttp3 removes a field like these from a request before vortex sees it, and nothing
# tells vortex that it did. Then what goes on has to be the request without the field.
DROPPED_BY_NGHTTP3 = [
    "CR LF in a value", "LF in a value", "NUL in a value", "CR in a name",
    "a separator in a name", "a colon in a name", "a leading space in a value",
    "a trailing tab in a value"]


def run_dropped():
    def seen(fields):
        got = []
        answer = asyncio.run(h3(fields + [("x-id", "ok")], b"", keep=got))
        return got[0] if got else answer
    plain = seen(head())
    if not isinstance(plain, dict) or plain["target"] != "/reflect":
        failures.append("h3: a plain request was answered %r" % (plain,))
    for name in DROPPED_BY_NGHTTP3:
        got = seen(FIELDS[name][0])
        if got != plain:
            failures.append("h3: %s was passed on: %s" % (name, got))


# Only the end of the body shows that these are malformed. If it comes in a packet of its
# own, the gateway is streaming the request by then, and all it can do is break it off.
FOUND_LATE = ["a length that is too short", "a length that is too long"]
late = set()


def run_fields(proto, exchange):
    for name, (fields, body) in FIELDS.items():
        if proto == "h3" and name in DROPPED_BY_NGHTTP3:
            continue
        m = marker()
        if name in FOUND_LATE:
            late.add(m)
        answer = exchange(fields + [("x-id", m)], body)
        judge(proto, name, answer)
    answer = exchange(head() + [("x-id", "ok")], b"hello")
    if answer != "200":
        failures.append("%s: a plain request was answered %s" % (proto, answer))


# --- what an origin may not do -------------------------------------------------------
# The other origins are vortex, which does not. Each path has its answer, and what of it
# may reach the client: a status, whether the response is whole, and a piece of text.

def reply(status, fields="", body="ok", length=None):
    return ("HTTP/1.1 %s X\r\nConnection: close\r\nContent-Length: %d\r\n%s\r\n%s" %
            (status, len(body) if length is None else length, fields, body))


CHUNKED = "HTTP/1.1 200 X\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
ANSWERS = {
    "status-999": (reply(999), "502", True, ""),
    "status-600": (reply(600), "502", True, ""),
    "status-99": (reply(99), "502", True, ""),
    "status-0": (reply(0), "502", True, ""),
    "status-negative": (reply(-5), "502", True, ""),
    "status-599": (reply(599), "599", True, "ok"),
    "interim": ("HTTP/1.1 100 X\r\n\r\nHTTP/1.1 103 X\r\nLink: x\r\n\r\n" + reply(200), "200", True, "ok"),
    "length-and-chunked": (CHUNKED + "Content-Length: 2\r\n\r\n2\r\nok\r\n0\r\n\r\n", "502", True, ""),
    "two-lengths": (reply(200, "Content-Length: 3\r\n"), "502", True, ""),
    "too-short": (reply(200, length=20), "200", False, "ok"),
    "chunk-cut": (CHUNKED + "\r\n5\r\nok", "200", False, ""),
    "bad-chunk": (CHUNKED + "\r\nzz\r\nok\r\n0\r\n\r\n", "502", True, ""),
    "no-content": (reply(204), "204", True, ""),
    "bad-fields": (reply(200, "X Bad: 1\r\nX-Nul: a\0b\r\nX-Good: 1\r\n"), "200", True, "X-Good: 1"),
    "trailers": (CHUNKED + "\r\n2\r\nok\r\n0\r\nx-t: 1\r\ncontent-length: 5\r\nset-cookie: a=b\r\n"
                 "x_forwarded_for: 6.6.6.6\r\n\r\n", "200", True, "x-t: 1\r\n\r\n"),
}


cookies_seen, upgrades = [], []


def continue_until_closed(s):
    while s.recv(65536):
        pass


def upgraded(request):
    """The answer to a WebSocket handshake, with a cookie, and a close right behind it."""
    key = next(f for f in request.split(b"\r\n") if f.lower().startswith(b"sec-websocket-key:"))
    upgrades.append(1)
    accept = base64.b64encode(hashlib.sha1(key[18:].strip() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    return (b"HTTP/1.1 101 X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSet-Cookie: s=101; Path=/\r\n"
            b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n\x88\x02\x03\xe8")


def kept(text):
    return "HTTP/1.1 200 X\r\nContent-Length: %d\r\n\r\n%s" % (len(text), text)


UNASKED = "HTTP/1.1 200 X\r\nX-Unasked: 1\r\nContent-Length: 7\r\n\r\nUNASKED"
LEFTOVERS = {                                # sent at once, and 50 ms later
    "double": (kept("ok double") + UNASKED, ""),
    "head": (UNASKED, ""),                   # to a HEAD, which has no body
    "head-double": (kept("") + UNASKED, ""),
    "late": (kept("ok late"), UNASKED),
}
reused = []


def raw_origin():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certs = os.environ.get("CERTS", "/certs")
    ctx.load_cert_chain(certs + "/origin-raw.pem", certs + "/origin-raw.key")
    ctx.set_alpn_protocols(["http/1.1"])

    def one(tcp):
        try:
            with ctx.wrap_socket(tcp, server_side=True) as s:
                served = 0
                while True:
                    request = b""
                    while not request.endswith(b"\r\n\r\n"):
                        data = s.recv(65536)
                        if not data:
                            return
                        request += data
                    path = request.split(b" ")[1].decode().strip("/")
                    if not path.startswith("left/"):
                        break
                    # These connections stay open for the next request.
                    if served:
                        reused.append(path)
                    served += 1
                    now, later = LEFTOVERS.get(path[5:], (kept("ok " + path[5:]), ""))
                    s.sendall(now.encode())
                    if later:
                        time.sleep(0.05)
                        s.sendall(later.encode())
                cookies_seen.extend(f for f in request.split(b"\r\n") if f.lower().startswith(b"cookie:"))
                if path == "socket":
                    s.sendall(upgraded(request))
                    continue_until_closed(s)
                    return
                s.sendall(ANSWERS.get(path, (reply(200, "Set-Cookie: s=1; Path=/\r\n"),))[0].encode("latin1"))
                s.unwrap()
        except OSError:
            pass
    listener = socket.create_server(("", 9443))

    def serve():
        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()


def run_cookies():
    """A cookie on a 101, on an ordinary answer or on a health check is for the client at
    hand, if any: no request that follows has it."""
    shake = ("GET /socket HTTP/1.1\r\nHost: raw.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode()
    plain = b"GET /plain HTTP/1.1\r\nHost: raw.test\r\nConnection: close\r\n\r\n"
    for _ in range(10):                      # enough for every loop to have a turn
        for raw in (shake, plain, plain):
            got = h1(raw, "raw.test")
            if got[9:12] not in (b"101", b"200"):
                failures.append("the raw origin's answer arrived as %r" % got[:200])
    if len(upgrades) < 10:
        failures.append("only %d handshakes reached the raw origin" % len(upgrades))
    if cookies_seen:
        failures.append("requests had cookies that nobody sent: %r" % cookies_seen[:3])


def run_half_closed():
    """A client that ends its sending side with its request counts as gone: the origin is
    told, and the connection does not stay open without an answer."""
    for host in ("a.test", "b.test"):
        for path in ("/reflect", "/silent"):
            ctx = ssl.create_default_context(cafile=CA)
            sent, received = ssl.MemoryBIO(), ssl.MemoryBIO()
            s = ctx.wrap_bio(received, sent, server_hostname=host)
            with socket.create_connection((host, PORT), 5) as tcp:
                tcp.settimeout(3)
                while True:
                    try:
                        s.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        tcp.sendall(sent.read())
                        received.write(tcp.recv(65536))
                s.write(("GET %s HTTP/1.1\r\nHost: %s\r\nX-Id: half-%s\r\n\r\n" % (path, host, host)).encode())
                try:
                    s.unwrap()
                except ssl.SSLWantReadError:
                    pass
                tcp.sendall(sent.read())
                got = b""
                try:
                    while data := tcp.recv(65536):
                        received.write(data)
                    while data := s.read(65536):
                        got += data
                except TimeoutError:
                    got = b"HTTP/1.1 silence"
                except ssl.SSLError:
                    pass
            if got[9:12] != b"400":
                failures.append("%s with an ended sending side was answered %r" % (path, got[:200]))


def run_answers():
    ask = "GET /%s HTTP/1.1\r\nHost: raw.test\r\nConnection: close\r\n\r\n"

    def get(path):
        until = time.time() + 5             # failures in a row take the origin out for 2 s
        while True:
            got = h1((ask % path).encode(), "raw.test").decode("latin1")
            if not got.startswith("HTTP/1.1 503") or time.time() > until:
                return got
            time.sleep(0.1)
    for name, (_, status, whole, text) in ANSWERS.items():
        got = get(name)
        top, _, body = got.partition("\r\n\r\n")
        length = [f[16:] for f in top.split("\r\n") if f.lower().startswith("content-length: ")]
        ended = (len(body) == int(length[0])) if length else \
            (body.endswith("0\r\n\r\n") or "0\r\nx-t" in body or status == "204")
        if got[9:12] != status or ended != whole or text not in got:
            failures.append("an origin's %s was passed on as %r" % (name, got[:300]))
        for bad in ("X Bad", "X-Nul", "a=b", "6.6.6.6"):
            if bad in got:
                failures.append("an origin's %s: %s was passed on" % (name, bad))


def run_leftovers():
    """An origin sends more than it was asked for on a connection that stays open: a second
    response, or a body to a HEAD. Nobody else's request may be answered with that."""
    ask = "%s /left/%s HTTP/1.1\r\nHost: raw.test\r\nConnection: close\r\n\r\n"

    def get(path, method="GET"):
        got = h1((ask % (method, path)).encode(), "raw.test").decode("latin1")
        want = "" if method == "HEAD" else "ok " + path
        if got[9:12] != "200" or got.partition("\r\n\r\n")[2] != want or \
                ("UNASKED" in got or "X-Unasked" in got) and path != "head":
            failures.append("after leftover bytes, %s %s was answered %r" % (method, path, got[:300]))
    for turn in range(6):
        for name in LEFTOVERS:
            get(name, "HEAD" if name.startswith("head") else "GET")
            time.sleep(0.1)
            for i in range(8):               # each loop has connections of its own
                get("next-%d-%d" % (turn, i))
    if len(reused) < 20:
        failures.append("only %d connections to the raw origin were used again" % len(reused))


run_h1()
run_fields("h2", h2)
run_fields("h3", lambda f, b: asyncio.run(h3(f, b)))
run_dropped()
run_half_closed()
raw_origin()
run_answers()
run_cookies()
run_leftovers()
time.sleep(0.3)
broken_off = 0
for path in glob.glob(LOGS + "/origin-*.jsonl"):
    for line in open(path):
        if RUN not in line and "injected" not in line:
            continue
        record = json.loads(line)
        if record["id"] in late and record["event"] == "incomplete":
            broken_off += 1
        else:
            failures.append("reached an origin: " + line.strip())
for f in failures:
    print("FAIL  request smuggling:", f)
if not failures:
    print("ok    request smuggling: %d malformed requests over h1, h2 and h3 refused, none whole at "
          "an origin (%d broken off); %d more over h3 passed on without their malformed field; "
          "%d odd responses; leftover bytes of %d more reached nobody" % (sent, broken_off,
          len(DROPPED_BY_NGHTTP3), len(ANSWERS), 6 * len(LEFTOVERS)))
sys.exit(1 if failures else 0)
