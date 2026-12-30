"""RFC 9220 WebSocket-over-HTTP/3 conformance client for the vortex server.

Opens an Extended CONNECT WebSocket on a QUIC stream via aioquic's H3
connection, then exchanges WebSocket frames (hand-rolled framing, so the test
owns exactly what goes on the wire) and asserts the echo server's replies.
Exits 0 on success, non-zero on any mismatch or timeout.
"""

import argparse
import asyncio
import contextlib
import ssl
import sys
import time

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (ConnectionTerminated, StopSendingReceived,
                                 StreamReset)

OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 0x1, 0x2, 0x8, 0x9, 0xA
H3_NO_ERROR = 0x100
H3_REQUEST_REJECTED = 0x10B
H3_REQUEST_CANCELLED = 0x10C
H3_MESSAGE_ERROR = 0x10e
MASK = b"\x21\x43\x65\x87"


def ws_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    out = bytearray()
    out.append((0x80 if fin else 0) | opcode)
    if len(payload) < 126:
        out.append(0x80 | len(payload))             # mask bit + 7-bit length
    else:
        out.append(0x80 | 126)
        out += len(payload).to_bytes(2, "big")
    out += MASK
    out += bytes(payload[i] ^ MASK[i % 4] for i in range(len(payload)))
    return bytes(out)


def parse_ws(buf: bytearray):
    """Return (frames, consumed): complete server (unmasked) WS frames."""
    frames = []
    pos = 0
    while pos + 2 <= len(buf):
        b0, b1 = buf[pos], buf[pos + 1]
        assert (b1 & 0x80) == 0, "server frame must be unmasked"
        ln, hdr = b1 & 0x7f, 2
        if ln == 126:
            if pos + 4 > len(buf):
                break
            ln = (buf[pos + 2] << 8) | buf[pos + 3]
            hdr = 4
        elif ln == 127:
            if pos + 10 > len(buf):
                break
            ln = int.from_bytes(buf[pos + 2:pos + 10], "big")
            hdr = 10
        if pos + hdr + ln > len(buf):
            break
        frames.append((b0 & 0x0f, bytes(buf[pos + hdr:pos + hdr + ln])))
        pos += hdr + ln
    return frames, pos


class WsClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._sid = None
        self._status = None
        self._headers = {}
        self._data = bytearray()
        self._got_headers = asyncio.Event()
        self._got_data = asyncio.Event()
        self._stops = {}                    # stream id -> STOP_SENDING code
        self._got_stop = asyncio.Event()
        self._by_stream = {}                # stream id -> every DATA byte on it
        self._ended = set()                 # stream ids the server has ended
        self._resets = {}                   # stream id -> RESET_STREAM code
        self.terminated = asyncio.Event()   # the server closed the connection

    def quic_event_received(self, event):
        if self._http is None:
            self._http = H3Connection(self._quic)
        if isinstance(event, StopSendingReceived):
            self._stops[event.stream_id] = event.error_code
            self._got_stop.set()
        if isinstance(event, StreamReset):
            self._resets[event.stream_id] = event.error_code
        if isinstance(event, ConnectionTerminated):
            self.terminated.set()
        for e in self._http.handle_event(event):
            if isinstance(e, DataReceived):
                self._by_stream.setdefault(e.stream_id, bytearray()).extend(e.data)
            if getattr(e, "stream_ended", False):
                self._ended.add(e.stream_id)
            if isinstance(e, HeadersReceived) and e.stream_id == self._sid:
                self._headers = dict(e.headers)
                for k, v in e.headers:
                    if k == b":status":
                        self._status = v.decode()
                self._got_headers.set()
            elif isinstance(e, DataReceived) and e.stream_id == self._sid:
                self._data += e.data
                self._got_data.set()

    async def open_ws(self, authority, path="/", subprotocols=None,
                      pipelined=b"", fin=False, version=b"13"):
        """Open an Extended CONNECT WebSocket; return the handshake status.

        `pipelined` bytes are sent as DATA before the first transmit, so the
        handshake and those WebSocket frames leave in the same packet burst
        (the server sees them before the handler accepts the stream). `fin`
        half-closes the stream in that same burst (a QUIC-level FIN, no DATA
        frame), i.e. before the handler can accept. `version` is the offered
        Sec-WebSocket-Version, left out entirely when empty. Can be called
        again on the same connection: each call opens a new stream.
        """
        if self._http is None:
            self._http = H3Connection(self._quic)
        self._sid = self._quic.get_next_available_stream_id()
        self._status = None
        self._headers = {}
        self._data.clear()
        self._got_headers.clear()
        self._got_data.clear()
        headers = [
            (b":method", b"CONNECT"),
            (b":scheme", b"https"),
            (b":authority", authority.encode()),
            (b":path", path.encode()),
            (b":protocol", b"websocket"),
        ]
        if version:
            headers.append((b"sec-websocket-version", version))
        if subprotocols:
            headers.append(
                (b"sec-websocket-protocol", ", ".join(subprotocols).encode()))
        self._http.send_headers(self._sid, headers, end_stream=False)
        if pipelined:
            self._http.send_data(self._sid, pipelined, end_stream=False)
        if fin:
            self._quic.send_stream_data(self._sid, b"", end_stream=True)
        self.transmit()
        await asyncio.wait_for(self._got_headers.wait(), timeout=5)
        return self._status

    def get(self, authority, path):
        """Send an ordinary GET without waiting; return its stream id."""
        sid = self._quic.get_next_available_stream_id()
        self._http.send_headers(sid, [
            (b":method", b"GET"), (b":scheme", b"https"),
            (b":authority", authority.encode()), (b":path", path.encode()),
        ], end_stream=True)
        self.transmit()
        return sid

    def post(self, authority, path, body=b""):
        """Start a POST and leave it unfinished; return its stream id."""
        sid = self._quic.get_next_available_stream_id()
        self._http.send_headers(sid, [
            (b":method", b"POST"), (b":scheme", b"https"),
            (b":authority", authority.encode()), (b":path", path.encode()),
        ], end_stream=False)
        if body:
            self._http.send_data(sid, body, end_stream=False)
        self.transmit()
        return sid

    def raw_stream(self, data):
        """Open a request stream with just these bytes on it."""
        sid = self._quic.get_next_available_stream_id()
        self._quic.send_stream_data(sid, data)
        self.transmit()
        return sid

    def empty_stream(self):
        """Open a request stream with a STREAM frame that has no bytes.

        aioquic sends none for that, so it is added by hand to the packet that is
        written next, ahead of a stream's own frames.
        """
        sid = self._quic.get_next_available_stream_id()
        self._quic.send_stream_data(sid, b"")          # only makes it known here
        limits = self._quic._write_stream_limits
        todo = [sid]

        def also(builder, space, stream):
            if todo:
                buf = builder.start_frame(0x0A, capacity=16)      # STREAM + LEN
                buf.push_uint_var(todo.pop())
                buf.push_uint_var(0)
            limits(builder=builder, space=space, stream=stream)

        self._quic._write_stream_limits = also
        self.transmit()
        self._quic._write_stream_limits = limits
        assert not todo, "the empty frame was not sent"
        return sid

    async def reset_of(self, sid, timeout):
        """The RESET_STREAM code the server sent for `sid`; None if it did not."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while sid not in self._resets and loop.time() < deadline:
            if self.terminated.is_set():
                return None
            await asyncio.sleep(0.1)
        return self._resets.get(sid)

    async def stop_sending(self, sid, timeout=5):
        """The STOP_SENDING error code the server sent for stream `sid`."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        while sid not in self._stops:
            self._got_stop.clear()
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(f"no STOP_SENDING on stream {sid}")
            await asyncio.wait_for(self._got_stop.wait(), timeout=remaining)
        return self._stops[sid]

    def resp_header(self, name: bytes) -> bytes:
        """A field of the last response HEADERS (b"" if the server omitted it)."""
        return self._headers.get(name, b"")

    def send_raw(self, data: bytes):
        self._http.send_data(self._sid, data, end_stream=False)
        self.transmit()

    def send_ws(self, opcode, payload, fin=True):
        self.send_raw(ws_frame(opcode, payload, fin))

    async def recv_ws(self, want=1, timeout=5):
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        while True:
            frames, consumed = parse_ws(self._data)
            if len(frames) >= want:
                del self._data[:consumed]
                return frames
            self._got_data.clear()
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(f"recv_ws: got {len(frames)}/{want}")
            await asyncio.wait_for(self._got_data.wait(), timeout=remaining)


def client_ctx(host, port, idle_timeout=None, max_stream_data=None):
    """A fresh QUIC connection (async context manager) to the server."""
    config = QuicConfiguration(alpn_protocols=["h3"], is_client=True)
    if idle_timeout is not None:
        config.idle_timeout = idle_timeout
    if max_stream_data is not None:
        config.max_stream_data = max_stream_data
    config.verify_mode = ssl.CERT_NONE
    return connect(host, port, configuration=config, create_protocol=WsClient)


async def run_coalesced(host, port):
    """Frames sent in the same burst as the handshake must not be dropped.

    An Extended CONNECT stream dispatches on headers, so DATA that rides along
    with the handshake reaches the server before the handler accepts the
    WebSocket. Those bytes must be handed to the WsConn and pumped once
    onMessage is installed instead of being discarded as a request body.
    """
    async with client_ctx(host, port) as client:
        status = await client.open_ws(
            "server", "/", pipelined=ws_frame(OP_TEXT, b"coalesced"))
        assert status == "200", f"handshake status {status!r}"
        fr = (await client.recv_ws())[0]
        assert fr == (OP_TEXT, b"coalesced"), f"coalesced echo: {fr}"
        print("coalesced handshake + frame OK")


async def run_early_fin(host, port):
    """A half-close before the handler accepts must still close the WebSocket.

    The FIN reaches the server while the stream has no WsConn yet, so it has to
    be replayed after acceptance: the server answers with a close frame (the
    same path that delivers the application's onClose) instead of leaving the
    handle for the idle sweep.
    """
    async with client_ctx(host, port) as client:
        status = await client.open_ws("server", "/", fin=True)
        assert status == "200", f"handshake status {status!r}"
        fr = (await client.recv_ws())[0]
        assert fr[0] == OP_CLOSE, f"close after pre-accept FIN: {fr}"
        print("half-close before accept OK")


async def run_async_send(host, port):
    """A reply sent from a loop-thread continuation must go out promptly.

    The server answers "later" from a 200 ms timer, i.e. outside the inbound
    packet's processing, where the QUIC send buffer has nothing else pushing
    it onto the wire. The deadline is well under the loop's idle wait, so a
    frame that waits for an unrelated wakeup fails the case.
    """
    async with client_ctx(host, port) as client:
        status = await client.open_ws("server", "/")
        assert status == "200", f"handshake status {status!r}"
        loop = asyncio.get_event_loop()
        started = loop.time()
        client.send_ws(OP_TEXT, b"later")
        fr = (await client.recv_ws())[0]
        elapsed = loop.time() - started
        assert fr == (OP_TEXT, b"later"), f"deferred reply: {fr}"
        assert elapsed < 0.7, f"deferred reply stalled {elapsed:.2f}s on the wire"
        print(f"deferred (async) send OK in {elapsed:.2f}s")


async def run_late_accept(host, port):
    """A handshake accepted after an `await` is answered at once (#432).

    "/soon" accepts 200 ms after the request: the 200 has to reach the wire
    without waiting for an unrelated event.
    """
    async with client_ctx(host, port) as client:
        loop = asyncio.get_event_loop()
        started = loop.time()
        status = await client.open_ws("server", "/soon")
        elapsed = loop.time() - started
        assert status == "200", f"handshake status {status!r}"
        assert elapsed < 0.7, f"late accept stalled {elapsed:.2f}s on the wire"
        print(f"late accept OK in {elapsed:.2f}s")


async def run_bad_version(host, port):
    """A version-less Extended CONNECT is refused, and the connection survives.

    RFC 8441 5 keeps RFC 6455's Sec-WebSocket-Version for h2/h3, and 4.2.2(4)
    answers a missing or unsupported version with an error such as 426 Upgrade
    Required naming the version the server speaks. The h3 codec classifies a
    ws-connect stream on `:protocol` alone, so this is `router.ws`'s screening
    rather than the codec's -- and it must refuse the stream, not upgrade it.

    The client never ends a CONNECT stream itself, so the 426 completes the
    response while the request is still open: RFC 9114 4.1 has the server stop
    reading it with STOP_SENDING(H3_NO_ERROR) (#404). Without that the stream
    never closes, never returns its MAX_STREAMS credit, and enough refusals
    starve the connection of streams; with it, the close must not be charged to
    the rapid-reset budget either (maxResetStreams, 512 by default), which the
    loop runs past.
    """
    async with client_ctx(host, port) as client:
        status = await client.open_ws(
            "server", "/", version=b"", pipelined=ws_frame(OP_TEXT, b"early"))
        assert status == "426", f"version-less handshake status {status!r}"
        offered = client.resp_header(b"sec-websocket-version")
        assert offered == b"13", f"426 must name the version: {offered!r}"
        code = await client.stop_sending(client._sid)
        assert code == H3_NO_ERROR, f"STOP_SENDING code {code:#x} after a 426"
        for i in range(600):
            status = await client.open_ws("server", "/", version=b"")
            assert status == "426", f"refusal {i}: status {status!r}"
            await client.stop_sending(client._sid)
        status = await client.open_ws("server", "/")
        assert status == "200", f"handshake after a refusal: {status!r}"
        client.send_ws(OP_TEXT, b"after-426")
        fr = (await client.recv_ws())[0]
        assert fr == (OP_TEXT, b"after-426"), f"echo after a refusal: {fr}"
        print("version-less Extended CONNECT refused 426 + STOP_SENDING"
              "(H3_NO_ERROR), 600 more refusals, connection OK")


async def run_idle(host, port):
    """An idle WebSocket must outlive the client's own QUIC idle timeout.

    QUIC applies the shorter of the two advertised windows (RFC 9000 10.1), so
    the server's keep-alive PINGs have to follow this client's 4 s and not only
    its own 60 s (#436). The silence is shorter than the server's WebSocket ping
    interval, so nothing else is on the wire.
    """
    async with client_ctx(host, port, idle_timeout=4.0) as client:
        status = await client.open_ws("server", "/")
        assert status == "200", f"handshake status {status!r}"
        await asyncio.sleep(9)
        client.send_ws(OP_TEXT, b"still here")
        fr = (await client.recv_ws())[0]
        assert fr == (OP_TEXT, b"still here"), f"echo after idling: {fr}"
        print("idle past the client's QUIC idle timeout OK")


async def run_shut_window(host, port):
    """A close this client will not take must not leave the WebSocket open.

    It grants no more stream credit than it starts with, so the big reply and
    the close behind it stay on the server, which gives the stream up after its
    `wsPongTimeout` (1 s here) and reports onClose: a second WebSocket asks for
    the count of closes, before and after.
    """
    async with client_ctx(host, port, max_stream_data=20000) as client:
        client._quic._write_stream_limits = lambda *a, **k: None
        assert await client.open_ws("server", "/") == "200"
        stuck = client._sid
        assert await client.open_ws("server", "/") == "200"

        async def closes():
            client.send_ws(OP_TEXT, b"closes?")
            return int((await client.recv_ws())[0][1])

        before = await closes()
        client._http.send_data(stuck, ws_frame(OP_TEXT, b"big bye"),
                               end_stream=False)
        client.transmit()
        for _ in range(40):
            await asyncio.sleep(0.25)
            if await closes() > before:
                break
        else:
            raise AssertionError("onClose never fired behind a shut window")
        print("close behind a shut window given up on OK")


async def run_stalled_reader(host, port):
    """A client that takes no response bytes is cut off, however lively it is.

    Its stream window stays shut on a large response while it sends QUIC PINGs
    or WebSocket messages; its stack acknowledges everything. After its
    `bodyTimeout` (3 s here) the server ends the connection, or resets only the
    response if something else is alive, a WebSocket or an answer the server has
    not finished: twice over, as one reset does not protect the next. A client that does open
    its window, slowly, gets the whole response over several timeouts.
    """
    for beside in (None, "websocket", "answer"):
        async with client_ctx(host, port, max_stream_data=20000) as client:
            client._quic._write_stream_limits = lambda *a, **k: None
            client._http = H3Connection(client._quic)
            if beside == "websocket":
                assert await client.open_ws("server", "/") == "200"
            elif beside == "answer":
                client.get("server", "/idle")
            for _ in range(2 if beside else 1):
                sid = client.get("server", "/big")
                start = asyncio.get_running_loop().time()
                for uid in range(100):
                    await asyncio.sleep(0.1)
                    if client.terminated.is_set() or sid in client._resets:
                        break
                    if beside == "websocket":
                        client.send_ws(OP_TEXT, b"x")
                    else:
                        client._quic.send_ping(uid)
                        client.transmit()
                took = asyncio.get_running_loop().time() - start
                assert sid not in client._ended, "it got the response?"
                assert took > 2, f"cut after only {took:.1f}s"
                if beside:
                    assert client._resets.get(sid) == 0x10c, \
                        f"{client._resets} beside a live {beside}"
                    await asyncio.sleep(0.3)
                    assert not client.terminated.is_set(), "closed as well"
                else:
                    assert client.terminated.is_set(), "never cut"
            if beside == "websocket":
                client._data.clear()
                client.send_ws(OP_TEXT, b"still here")
                assert (await client.recv_ws())[0] == (OP_TEXT, b"still here")
    for kind in ("alone", "websocket", "unfinished upload"):
        # The last is answered before its body ends, which it never does.
        busy = kind == "websocket"
        async with client_ctx(host, port, max_stream_data=20000) as client:
            grant = client._quic._write_stream_limits
            start = last = asyncio.get_running_loop().time()

            def slowly(builder, space, stream):    # the window doubles every 2 s
                nonlocal last
                now = asyncio.get_running_loop().time()
                if stream.stream_id == 0 and now - last > 2.0:
                    last = now
                    grant(builder=builder, space=space, stream=stream)

            client._quic._write_stream_limits = slowly
            client._http = H3Connection(client._quic)
            sid = (client.post("server", "/big", b"part")     # stream 0
                   if kind == "unfinished upload" else
                   client.get("server", "/big"))
            if busy:
                assert await client.open_ws("server", "/") == "200"
            while sid not in client._ended:
                assert not client.terminated.is_set(), f"a slow reader was cut off ({kind}, {last - start:.0f}s)"
                assert not client._resets, "a slow reader was reset"
                await asyncio.sleep(0.2)
                if busy:
                    client.send_ws(OP_TEXT, b"x")
                client._quic.send_ping(1)
                # aioquic raises the limits of queued streams only, and one it has
                # nothing to send or receive on has left the queue.
                queue = client._quic._streams_queue
                stream = client._quic._streams.get(sid)     # None once finished
                if stream is None:
                    pass
                elif isinstance(queue, dict):
                    queue.setdefault(sid, stream)
                elif stream not in queue:
                    queue.append(stream)
                client.transmit()
            assert len(client._by_stream[sid]) == 200_000
            took = asyncio.get_running_loop().time() - start
            assert took > 6, f"not slow enough to tell: {took:.1f}s"
    print("stalled response cut off, slow one completed OK")


async def run_stalled_upload(host, port):
    """bodyTimeout (3 s here) ends the one upload that stands still.

    An accepted WebSocket beside it is no upload, although its stream never ends
    either and it is silent for longer than that; it goes on working.
    """
    async with client_ctx(host, port) as client:
        assert await client.open_ws("server", "/") == "200"
        ws = client._sid
        stuck = client.post("server", "/upload", b"part")
        code = await client.reset_of(stuck, 8)
        assert code == H3_REQUEST_CANCELLED, f"stalled upload: {code}"
        await asyncio.sleep(3)
        assert ws not in client._resets and not client.terminated.is_set()
        client.send_ws(OP_TEXT, b"still here")
        fr = (await client.recv_ws())[0]
        assert fr == (OP_TEXT, b"still here"), f"echo after the reset: {fr}"
        print("stalled upload reset, idle WebSocket beside it kept OK")


async def run_unaccepted(host, port):
    """A CONNECT that nobody accepts is ended by bodyTimeout, as over HTTP/2."""
    async with client_ctx(host, port) as client:
        client._http = H3Connection(client._quic)
        assert await client.open_ws("server", "/") == "200"
        try:
            await asyncio.wait_for(client.open_ws("server", "/never"), 1)
            raise AssertionError("it was answered")
        except asyncio.TimeoutError:
            pass
        code = await client.reset_of(client._sid, 8)
        assert code == H3_REQUEST_CANCELLED, f"unaccepted CONNECT: {code}"
        assert await client.open_ws("server", "/late") == "200"
        print("CONNECT that nobody accepts reset OK")


async def run_malformed(host, port):
    """A request vortex finds malformed is reset with H3_MESSAGE_ERROR.

    An unknown method passes nghttp3, which closes the connection itself for what
    it finds malformed.
    """
    async with client_ctx(host, port) as client:
        client._http = H3Connection(client._quic)
        sid = client._quic.get_next_available_stream_id()
        client._http.send_headers(sid, [
            (b":method", b"BREW"), (b":scheme", b"https"),
            (b":authority", b"server"), (b":path", b"/")], end_stream=True)
        client.transmit()
        code = await client.reset_of(sid, 5)
        assert code == H3_MESSAGE_ERROR, f"malformed request: reset with {code}"
        print("malformed request reset with H3_MESSAGE_ERROR OK")


async def run_refused_uploads(host, port):
    """A 413 on an upload whose handler is running frees the stream but not the
    handler, so it counts toward maxResetStreams, 1 here."""
    async with client_ctx(host, port) as client:
        client._http = H3Connection(client._quic)
        for n in range(2):
            assert client._quic._close_event is None, f"closed after {n} uploads"
            sid = client._quic.get_next_available_stream_id()
            client._http.send_headers(sid, [
                (b":method", b"POST"), (b":scheme", b"https"),
                (b":authority", b"server"), (b":path", b"/limited")])
            client.transmit()
            await asyncio.sleep(0.3)
            client._http.send_data(sid, b"x" * 11, end_stream=False)
            client.transmit()
            await asyncio.sleep(0.5)
        event = client._quic._close_event
        assert event is not None and event.error_code == 0x107, \
            f"two refused uploads: {event}"
        print("uploads refused while their handler runs are counted OK")


async def run_bad_trailers(host, port):
    """Uploads reset for a malformed trailer section leave no reservation behind.

    The second listener holds 65,536 bytes of unfinished bodies per connection.
    """
    async with client_ctx(host, port + 1) as client:
        client._http = H3Connection(client._quic)
        for _ in range(3):
            sid = client.post("server", "/none", b"x" * 40_000)
            await asyncio.sleep(0.3)
            assert sid not in client._resets, "an upload was refused"
            client._http.send_headers(sid, [(b"te", b"trailers")], end_stream=True)
            client.transmit()
            code = await client.reset_of(sid, 5)
            assert code == H3_MESSAGE_ERROR, f"malformed trailers: reset with {code}"
        print("malformed trailers release what the upload held OK")


async def run_stalled_headers(host, port):
    """headerTimeout (3 s here) ends request streams without a whole header section.

    Nothing on the stream, part of a HEADERS frame, and one that grows a byte at a
    time: each is reset, and more of them than the reset budget allows costs the
    connection nothing. The WebSocket, control and QPACK streams stay. A connection
    with nothing but such streams is closed, an idle one is not.
    """
    # HEADERS of 1000 bytes: the QPACK prefix, and "abc" with a value of 927 bytes,
    # of which none is here.
    part = b"\x01\x43\xe8" + b"\x00\x00" + b"\x23abc" + b"\x7f\xa0\x06"
    async with client_ctx(host, port) as client:
        assert await client.open_ws("server", "/") == "200"
        ws = client._sid
        started = asyncio.get_running_loop().time()
        stuck = [client.empty_stream() if i % 2 else client.raw_stream(part)
                 for i in range(40)]
        slow = client.raw_stream(part)
        while slow not in client._resets:
            assert not client.terminated.is_set(), "closed beside a WebSocket"
            took = asyncio.get_running_loop().time() - started
            assert took < 8, "a header section that drips in is never cut"
            client._quic.send_stream_data(slow, b"v")
            client.transmit()
            await asyncio.sleep(0.2)
        assert took > 2, f"cut after only {took:.1f}s"
        await asyncio.sleep(1.5)
        codes = {client._resets.get(sid) for sid in stuck + [slow]}
        assert codes == {H3_REQUEST_REJECTED}, f"stalled headers: {codes}"
        assert ws not in client._resets and not client.terminated.is_set()
        client.send_ws(OP_TEXT, b"still here")
        assert (await client.recv_ws())[0] == (OP_TEXT, b"still here")
        sid = client.get("server", "/slow")
        await asyncio.sleep(2.5)
        assert bytes(client._by_stream[sid]) == b"slow done"
    async with client_ctx(host, port) as client:
        client._http = H3Connection(client._quic)
        await asyncio.sleep(6)               # control and QPACK streams only
        assert not client.terminated.is_set(), "an idle connection was closed"
        client.raw_stream(part)
        await asyncio.wait_for(client.terminated.wait(), timeout=8)
    async with client_ctx(host, port) as client:
        client._http = H3Connection(client._quic)
        stuck = client.raw_stream(part)
        await asyncio.sleep(1.2)
        sid = client.get("server", "/hog")   # the server's only loop sleeps 5 s
        async with asyncio.timeout(10):
            while sid not in client._ended:
                await asyncio.sleep(0.05)
        await asyncio.sleep(0.3)
        assert stuck not in client._resets, "charged for the server's own stall"
        # aioquic reports the end only after three probe timeouts, which the stall
        # has made long; this is set when the server's CONNECTION_CLOSE arrives.
        async with asyncio.timeout(8):
            while client._quic._close_event is None:
                await asyncio.sleep(0.05)
    # The second listener takes two such bodies for its workers and then gives this
    # client no more credit, so the rest of a header section could not come.
    async with client_ctx(host, port + 1) as client:
        client._http = H3Connection(client._quic)
        started = asyncio.get_running_loop().time()
        stuck = client.raw_stream(part)
        held = []
        for _ in range(2):
            sid = client.post("server", "/hold", b"x" * 40_000)
            client._http.send_data(sid, b"", end_stream=True)
            client.transmit()
            held.append(sid)
            await asyncio.sleep(0.5)       # one at a time, to be handed over
        async with asyncio.timeout(20):
            while not all(sid in client._ended for sid in held):
                assert stuck not in client._resets, "cut while credit was withheld"
                await asyncio.sleep(0.1)
        took = asyncio.get_running_loop().time() - started
        assert took > 6, f"not held long enough to tell: {took:.1f}s"
        async with asyncio.timeout(8):
            while stuck not in client._resets and client._quic._close_event is None:
                await asyncio.sleep(0.05)
        print("stalled header sections cut off OK")


async def run_pinned_reader(host, port):
    """A worker task longer than `bodyTimeout` does not cost a response its time.

    The server does not look at the connection while a `req.blocking:` body holds
    it, so a stall that began before counts anew from the end of the body.
    """
    async with client_ctx(host, port, max_stream_data=20000) as client:
        grant = client._quic._write_stream_limits
        client._quic._write_stream_limits = lambda *a, **k: None
        client._http = H3Connection(client._quic)
        sid = client.get("server", "/big")
        await asyncio.sleep(1.2)                 # a sweep has seen the stall
        client.get("server", "/work")            # 4.5 s, and no answer after it
        await asyncio.sleep(4.5 + 1.7)           # and at least one since
        assert not client._resets and not client.terminated.is_set(), \
            "cut right after the worker task"
        client._quic._write_stream_limits = grant
        for _ in range(100):
            if sid in client._ended:
                break
            stream = client._quic._streams.get(sid)
            queue = client._quic._streams_queue
            if isinstance(queue, dict):
                queue.setdefault(sid, stream)
            elif stream not in queue:
                queue.append(stream)
            client._quic.send_ping(1)
            client.transmit()
            await asyncio.sleep(0.02)
        assert len(client._by_stream[sid]) == 200_000
    print("a stall is not charged for the length of a worker task OK")


async def run_beside_download(host, port):
    """A WebSocket opened during a download is served in the middle of it.

    The response is not incremental, so it keeps its turn among its equals, and
    the handshake answer, the echo and the close used to wait for its end.
    """
    async with client_ctx(host, port, max_stream_data=20_000_000) as client:
        receive = client.datagram_received

        def slowly(data, addr):             # so that the download takes a while
            time.sleep(0.0005)
            receive(data, addr)

        client.datagram_received = slowly
        client._http = H3Connection(client._quic)
        sid = client.get("server", "/huge")
        while not client._by_stream.get(sid):
            await asyncio.sleep(0.01)
        assert await client.open_ws("server", "/") == "200"
        client.send_ws(OP_TEXT, b"hello")
        assert (await client.recv_ws())[0] == (OP_TEXT, b"hello")
        client.send_ws(OP_TEXT, b"bye")
        assert (await client.recv_ws())[0][0] == OP_CLOSE
        got = len(client._by_stream[sid])
        assert got < 6_000_000, f"served only after {got} bytes of the download"
    async with client_ctx(host, port, max_stream_data=20_000_000) as client:
        # Nor the other way round: a response beside a WebSocket that sends a lot.
        assert await client.open_ws("server", "/") == "200"
        ws = client._sid
        client.send_ws(OP_TEXT, b"flood")
        while not client._by_stream.get(ws):
            await asyncio.sleep(0.01)
        sid = client.get("server", "/big")
        while sid not in client._ended:
            await asyncio.sleep(0.01)
        got = len(client._by_stream[ws])
        assert got < 3_000_000, f"served only after {got} bytes of the message"
    print("WebSocket and download beside each other both served in time OK")


async def run_gone(host, port):
    """A `req.blocking:` begun after the WebSocket closed says who closed it."""
    for who, fin in (("left", False), ("left", True), ("answered", False)):
        async with client_ctx(host, port) as client:
            assert await client.open_ws("server", "/gone") == "200"
            if who == "answered":
                client.send_ws(OP_TEXT, b"bye")
            else:
                client._http.send_data(client._sid,
                                       ws_frame(OP_CLOSE, b"\x03\xe8"),
                                       end_stream=fin)
                client.transmit()
            assert await client.open_ws("server", "/") == "200"
            await asyncio.sleep(1)
            client.send_ws(OP_TEXT, b"gone?")
            said = (await client.recv_ws())[0][1].decode()
            assert said == who, f"fin={fin}: {said!r}, not {who!r}"
    print("refused req.blocking tells who closed the WebSocket OK")


async def run_receive_queue(host, port):
    """`ws.messages` that nobody takes from holds the client up (#431).

    The queue takes 64 KB, and then the stream's window (1 MiB) is not renewed, so
    most of what this client sends stays with it, while another WebSocket on the
    connection still answers. Once the handler goes on, everything arrives in
    order, and so does a FIN that was behind it.
    """
    def message(i):
        return ws_frame(OP_TEXT, str(i).encode().ljust(1000))

    async with client_ctx(host, port) as client:
        for count, fin in ((3000, False), (500, True)):
            assert await client.open_ws("server", "/queue") == "200"
            sid = client._sid
            for i in range(count):
                client._http.send_data(sid, message(i), end_stream=False)
            # The server answers a FIN at once, so then nothing the handler sends
            # comes back on the stream.
            last = message(count) if fin else ws_frame(OP_TEXT, b"sum")
            client._http.send_data(sid, last, end_stream=fin)
            client.transmit()
            await asyncio.sleep(1.5)
            sender = client._quic._streams[sid].sender
            unsent = len(sender._buffer)
            if fin:
                assert unsent == 0, f"{unsent} bytes left, all should fit"
            else:
                assert unsent > 1_500_000, f"only {unsent} bytes held up"
            assert await client.open_ws("server", "/") == "200"
            client.send_ws(OP_TEXT, b"beside")
            assert (await client.recv_ws())[0] == (OP_TEXT, b"beside")
            assert sid not in client._ended, "the FIN overtook the messages"
            client.send_ws(OP_TEXT, b"go")
            want = (OP_CLOSE, b"\x03\xe8") if fin else (OP_TEXT, f"{count} 0".encode())
            frames = []
            for _ in range(200):
                await asyncio.sleep(0.05)
                frames, _ = parse_ws(client._by_stream.get(sid, bytearray()))
                if frames:
                    break
            assert frames == [want], f"{count} messages, fin={fin}: {frames}"
            if fin:
                await asyncio.sleep(1)
                client.send_ws(OP_TEXT, b"sum?")
                got = (await client.recv_ws())[0][1]
                assert got == f"{count + 1} 0".encode(), f"before the FIN: {got}"
    print("full receive queue holds the client up, nothing lost OK")


async def run_send_backlog(host, port):
    """A client that takes nothing is dropped at `maxWsSendBacklog` (#431).

    Only its stream: H3_REQUEST_CANCELLED, and onClose with a reason that names the
    setting. The server's 1 s `wsPongTimeout` and 3 s `bodyTimeout` would act on it
    as well, but later and without that reason.
    """
    async with client_ctx(host, port, max_stream_data=20000) as client:
        client._quic._write_stream_limits = lambda *a, **k: None
        assert await client.open_ws("server", "/") == "200"
        stuck = client._sid
        client.send_ws(OP_TEXT, b"drown")
        for _ in range(100):
            await asyncio.sleep(0.05)
            if stuck in client._resets:
                break
        assert client._resets.get(stuck) == H3_REQUEST_CANCELLED, client._resets
        assert await client.open_ws("server", "/") == "200"
        client.send_ws(OP_TEXT, b"why?")
        why = (await client.recv_ws())[0][1]
        assert b"maxWsSendBacklog" in why, f"onClose reason {why!r}"
    print("send backlog past its limit drops the WebSocket OK")


async def run_raise(host, port):
    """A handler that raises costs its own request, a callback its WebSocket (1011).

    While the loop is held, one client's request and then another's arrive, so both
    are in the batch the server takes next. The first raises: its request, or for a
    message its WebSocket, is over, and the second client gets its answer. A raise in a message that arrives on its own, or
    that a pause in reading held back, closes the WebSocket too, and that message is
    not delivered again.
    """
    async with client_ctx(host, port) as holder:
        assert await holder.open_ws("server", "/") == "200"

        async def booms():
            holder.send_ws(OP_TEXT, b"booms?")
            return (await holder.recv_ws())[0][1]

        for case in ("message", "handler", "predicate"):
            async with client_ctx(host, port) as bad, \
                    client_ctx(host, port) as other:
                holder.send_ws(OP_TEXT, b"nap")
                await asyncio.sleep(0.2)
                if case == "message":
                    opening = asyncio.ensure_future(bad.open_ws(
                        "server", "/", pipelined=ws_frame(OP_TEXT, b"boom")))
                else:
                    failed = bad.get(
                        "server", "/defect" if case == "handler" else "/predicate")
                await asyncio.sleep(0.1)
                sid = other.get("server", "/big")
                if case == "message":
                    assert await opening == "200"
                    assert await bad.recv_ws() == [(OP_CLOSE, b"\x03\xf3")]
                else:
                    for _ in range(100):
                        if failed in bad._ended or failed in bad._resets:
                            break
                        await asyncio.sleep(0.05)
                    assert failed in bad._ended or failed in bad._resets, case
                assert not bad.terminated.is_set(), case
                for _ in range(100):
                    if sid in other._ended:
                        break
                    await asyncio.sleep(0.05)
                assert len(other._by_stream.get(sid, b"")) == 200_000, \
                    f"{case}: the other client's request was lost"
        assert await booms() == b"1"

        for count, before in ((b"2", b""), (b"3", ws_frame(OP_TEXT, b"pause"))):
            async with client_ctx(host, port) as bad:
                assert await bad.open_ws("server", "/") == "200"
                bad.send_raw(before + ws_frame(OP_TEXT, b"boom"))
                bad.send_ws(OP_TEXT, b"hello")
                assert await bad.recv_ws() == [(OP_CLOSE, b"\x03\xf3")]
                assert await bad.open_ws("server", "/") == "200"
            assert await booms() == count
        # An onDrain that raises costs its WebSocket, not the connection (#430).
        assert await holder.open_ws("server", "/") == "200"
        holder.send_ws(OP_TEXT, b"drip")
        frames = await holder.recv_ws(want=2)
        assert frames[-1] == (OP_CLOSE, b"\x03\xf3"), frames[-1][0]
        assert await holder.open_ws("server", "/") == "200"
    print("a raise ends its own WebSocket or request and no other OK")


async def run_drain_loops(host, port, clients=12):
    """Downloads in flight when a server with several loops drains (#437).

    The kernel spreads the clients over the loops' UDP sockets. A loop that is done
    must not close its own while others are busy: their clients would be moved to a
    loop that does not know them, and wait for the end of the grace period (60 s).
    """
    async with contextlib.AsyncExitStack() as stack:
        ctl = await stack.enter_async_context(client_ctx(host, port))
        assert await ctl.open_ws("server", "/") == "200"
        cs = [await stack.enter_async_context(client_ctx(host, port + 2))
              for _ in range(clients)]
        sids = [c.get("server", "/huge") for c in cs]
        while not all(c._by_stream.get(s) for c, s in zip(cs, sids)):
            await asyncio.sleep(0.005)
        ctl.send_ws(OP_TEXT, b"stop many")
        deadline = asyncio.get_event_loop().time() + 25
        while not all(s in c._ended for c, s in zip(cs, sids)):
            left = [len(c._by_stream[s]) for c, s in zip(cs, sids)
                    if s not in c._ended]
            assert asyncio.get_event_loop().time() < deadline, \
                f"downloads held up in the drain, bytes so far: {left}"
            await asyncio.sleep(0.05)
        assert all(len(c._by_stream[s]) == 8_000_000 for c, s in zip(cs, sids))
    print("downloads from several loops completed during a drain OK")


async def run_abort(host, port):
    """`ws.abort` resets the stream of a client that takes nothing (#431), with a
    close frame queued behind the backlog or not."""
    for order in (b"cut", b"bye cut"):
        async with client_ctx(host, port, max_stream_data=20000) as client:
            client._quic._write_stream_limits = lambda *a, **k: None
            assert await client.open_ws("server", "/") == "200"
            stuck = client._sid
            client.send_ws(OP_TEXT, order)
            for _ in range(100):
                await asyncio.sleep(0.05)
                if stuck in client._resets:
                    break
            assert client._resets.get(stuck) == H3_REQUEST_CANCELLED, client._resets
            assert await client.open_ws("server", "/") == "200"
            client.send_ws(OP_TEXT, b"why?")
            why = (await client.recv_ws())[0][1]
            assert b"aborted" in why, f"onClose reason {why!r}"
    print("abort of a WebSocket that is behind resets its stream OK")


async def run_drain(host, port):
    """A graceful shutdown closes every WebSocket with one 1001 (#437).

    In flight when it starts: an idle WebSocket, one held by a `ws.blocking:`
    body (its reply comes first; the messages behind it are not started), one
    whose handshake is accepted only later, one whose onClose raises, one whose
    stream this client has asked the server to stop, and an ordinary request,
    which completes. The client neither answers the close
    frames nor ends its streams, and the server closes the connection as soon as
    all that is done, long before its 60 s grace period. A second connection has
    nothing but an idle WebSocket. Runs last: the server is gone afterwards.
    """
    async with client_ctx(host, port) as client, client_ctx(host, port) as other:
        sids = []
        assert await other.open_ws("server", "/") == "200"
        for _ in range(2):
            assert await client.open_ws("server", "/") == "200"
            sids.append(client._sid)
        held = client._sid
        for _ in range(4):
            client.send_ws(OP_TEXT, b"work")
        assert await client.open_ws("server", "/raise") == "200"
        sids.append(client._sid)
        assert await client.open_ws("server", "/") == "200"
        client._quic.stop_stream(client._sid, H3_REQUEST_CANCELLED)
        client.transmit()
        slow = client.get("server", "/slow")
        late = asyncio.ensure_future(client.open_ws("server", "/late"))
        await asyncio.sleep(0.4)            # all of it has reached the server
        sids.append(client._sid)

        loop = asyncio.get_event_loop()
        started = loop.time()
        client._http.send_data(sids[0], ws_frame(OP_TEXT, b"shutdown"),
                               end_stream=False)
        client.transmit()
        assert await late == "200", "handshake accepted during the drain"
        await asyncio.wait_for(client.terminated.wait(), timeout=30)
        await asyncio.wait_for(other.terminated.wait(), timeout=30)
        elapsed = loop.time() - started

        close = (OP_CLOSE, b"\x03\xe9going away")
        for sid in sids:
            frames, _ = parse_ws(client._by_stream.get(sid, bytearray()))
            want = [(OP_TEXT, b"worked"), close] if sid == held else [close]
            assert frames == want, f"stream {sid} during the drain: {frames}"
            assert sid in client._ended, f"stream {sid} was not ended"
        frames, _ = parse_ws(other._by_stream.get(other._sid, bytearray()))
        assert frames == [close], f"second connection: {frames}"
        body = bytes(client._by_stream.get(slow, b""))
        assert body == b"slow done", f"request during the drain: {body!r}"
        assert elapsed < 20, f"closed only after {elapsed:.1f}s"
        print(f"graceful shutdown: one 1001 each, closed after {elapsed:.1f}s OK")


async def run(host, port):
    async with client_ctx(host, port) as client:
        status = await client.open_ws("server", "/", ["chat", "json"])
        assert status == "200", f"handshake status {status!r}"
        print("handshake 200 OK")

        client.send_ws(OP_TEXT, b"hello")
        assert (await client.recv_ws())[0] == (OP_TEXT, b"hello"), "text echo"
        print("text echo OK")

        client.send_ws(OP_BINARY, b"\x00\x01\x02\xff")
        assert (await client.recv_ws())[0] == (OP_BINARY, b"\x00\x01\x02\xff"), \
            "binary echo"
        print("binary echo OK")

        client.send_ws(OP_PING, b"pingpayload")
        fr = (await client.recv_ws())[0]
        assert fr == (OP_PONG, b"pingpayload"), f"ping/pong: {fr}"
        print("ping/pong OK")

        client.send_ws(OP_TEXT, b"proto?")
        assert (await client.recv_ws())[0] == (OP_TEXT, b"chat"), "subprotocol"
        print("subprotocol OK")

        # fragmented text: "Hel" (fin=0) + continuation "lo!" (fin=1)
        client.send_raw(ws_frame(OP_TEXT, b"Hel", fin=False) +
                        ws_frame(0x0, b"lo!", fin=True))
        assert (await client.recv_ws())[0] == (OP_TEXT, b"Hello!"), "fragmented"
        print("fragmented message OK")

        client.send_ws(OP_CLOSE, b"\x03\xe8")           # close, code 1000
        fr = (await client.recv_ws())[0]
        assert fr[0] == OP_CLOSE, f"close echo: {fr}"
        print("close handshake OK")

    await run_coalesced(host, port)
    await run_early_fin(host, port)
    await run_async_send(host, port)
    await run_late_accept(host, port)
    await run_bad_version(host, port)
    await run_idle(host, port)
    await run_shut_window(host, port)
    await run_stalled_reader(host, port)
    await run_stalled_upload(host, port)
    await run_unaccepted(host, port)
    await run_malformed(host, port)
    await run_refused_uploads(host, port)
    await run_bad_trailers(host, port)
    await run_stalled_headers(host, port)
    await run_pinned_reader(host, port)
    await run_beside_download(host, port)
    await run_gone(host, port)
    await run_receive_queue(host, port)
    await run_send_backlog(host, port)
    await run_raise(host, port)
    await run_drain_loops(host, port)
    await run_abort(host, port)
    await run_drain(host, port)
    print("RESULT: all HTTP/3 WebSocket cases passed.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="server")
    ap.add_argument("--port", type=int, default=4433)
    args = ap.parse_args()
    try:
        asyncio.run(run(args.host, args.port))
    except Exception as exc:                            # noqa: BLE001
        print(f"RESULT: FAILED: {exc!r}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
