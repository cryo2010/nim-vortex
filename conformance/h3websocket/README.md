# HTTP/3 WebSocket conformance (RFC 9220)

Verifies vortex's HTTP/3 Extended CONNECT WebSocket support end to end, using
[aioquic](https://github.com/aiortc/aioquic) (the reference RFC 9220-capable
QUIC/HTTP/3 stack) as the client. There is no browser or `curl` that speaks
WebSockets over HTTP/3, so this stands in for the h1 Autobahn / h2 frame-level
coverage.

## Running

```sh
nimble h3websocket      # or: sh conformance/h3websocket/run.sh
```

Needs Docker. `run.sh` builds two images and connects them over a private
docker network (QUIC is UDP):

- **server** (`Dockerfile`, `echo_server.nim`) — a vortex HTTP/3 WebSocket
  echo server on `archlinux` (for OpenSSL >= 3.5, which ngtcp2's ossl crypto backend
  needs). It advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL` and echoes each
  message with its kind. The route is registered with `router.ws`, so the
  harness covers the router path over h3 and not just a bare handler.
- **client** (`client.Dockerfile`, `client.py`) — an aioquic client that
  opens an Extended CONNECT WebSocket and checks: the 200 handshake, text and
  binary echo, ping→pong, subprotocol negotiation, a fragmented message, the
  close handshake, a frame coalesced with the handshake (sent before the
  handler accepts the stream), a half-close in that same burst, a reply
  sent from an async continuation (which must reach the wire without waiting
  for an unrelated event), and a version-less Extended CONNECT, which must be
  refused with a 426 carrying `Sec-WebSocket-Version: 13` and followed by
  `STOP_SENDING(H3_NO_ERROR)` on that stream (RFC 9114 4.1, #404), 600 times
  over on one connection (more than the rapid-reset budget and the stream
  credit), while leaving the connection usable for a proper handshake, and an
  idle WebSocket outliving the client's own (shorter) QUIC idle timeout, and a close
  the client never takes (its stream window stays shut), which the server must
  give up on, and a large response the client leaves behind a shut window, which
  must end the connection after `bodyTimeout` however many PINGs it sends, or
  reset only the response if a WebSocket or an unfinished answer shares the
  connection, while a client that opens its window slowly gets it all, and a
  worker task longer than `bodyTimeout` is not held against it, nor is a client
  that slowly reads the answer to an upload it never finished. An upload that stands still, a
  CONNECT that nobody accepts and a request without a whole header section are each
  reset in time, and an idle WebSocket beside them is not. Time in which the server's
  loop does not run, or in which it withholds the client's credit (a second listener,
  on UDP 4434, has little of it), does not count toward the header section. A WebSocket opened during a
  download is answered in the middle of it, and a `req.blocking:` begun after a
  WebSocket closed says which side closed it. A `ws.messages` handler that takes no
  messages holds the client up at the stream's window, with the rest of the connection
  working, and gets them all in order later, a FIN last; a client that takes nothing
  of an endless sender is dropped at `maxWsSendBacklog` (#431). The last case has the server shut
  down gracefully and checks that every open WebSocket gets one 1001 close (one
  held by a `ws.blocking:` body with more messages behind it, one whose `onClose`
  raises and one the client asked to stop sending among them), that an ordinary request still completes, and
  that the connection closes without waiting out the grace period (#437). It
  exits non-zero (failing the run) on any mismatch.

The WebSocket framing in `client.py` is hand-rolled so the test owns exactly
what goes on the wire; aioquic supplies only the QUIC + HTTP/3 transport.
