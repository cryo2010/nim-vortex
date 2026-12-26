## On graceful shutdown, an open HTTP/1.1 WebSocket receives a server-initiated
## close frame with code 1001 (going away). HTTP/2: test_shutdown_ws_h2.

import std/[unittest, monotimes, net, os, strutils, times]
from std/posix import nil
import vortex/[settings, request, server]
import ./wsclient

const bigReply = 8 * 1024 * 1024

proc handler(req: Request, res: Response) {.gcsafe.} =
  let ws = req.acceptWebSocket()
  ws.onMessage = proc(ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    if data == "work":
      ws.blocking(data):
        sleep(800)
        ws.send("worked")
    elif data == "work, big reply":
      ws.blocking(data):
        sleep(800)
        ws.send(repeat('r', bigReply))
    else: ws.send(data)

var srv = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, shutdownGrace = 5)).start(0)
let port = srv.port

suite "graceful shutdown: WebSocket":
  test "an open WebSocket gets a 1001 going-away close":
    let s = openWs(port, timeoutMs = 4000).sock
    sleep(100)                             # ensure the upgrade settled
    requestShutdown()                      # begin graceful drain
    # Read the server's close frame: 0x88 (FIN|close), then len, then 2-byte code.
    let f = s.recvFrame()
    check f.op == 0x08                     # close opcode
    check f.payload.len >= 2
    let code = (uint16(uint8(f.payload[0])) shl 8) or uint16(uint8(f.payload[1]))
    check code == 1001
    s.close()
    srv.waitFor()                          # the loop drains and exits

  test "one held by a running ws.blocking body gets it once the body is done":
    # The connection was pinned when the drain began and nothing came back to it,
    # so it sat out the grace period and was then cut (#437).
    let held = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1, workerThreads = 1, shutdownGrace = 60,
                       shutdownHardTimeout = 90)).start(0)
    let s = openWs(held.port, timeoutMs = 20_000).sock
    s.sendText("work")
    sleep(300)                             # let it reach the worker
    let t0 = getMonoTime()
    held.requestShutdown()
    check s.recvFrame().payload == "worked"
    let f = s.recvFrame()
    check f.op == 0x08
    check f.payload == "\x03\xe9going away"
    s.close()
    held.waitFor()
    check getMonoTime() - t0 < initDuration(seconds = 30)

  test "one that is neither read nor reading gets its last reply and the 1001":
    # Its buffer filled up while the worker ran, so the server stopped reading;
    # the reply fills the socket, so the close waits. Once the worker is done
    # the server must read it again (debug builds audit that once a second).
    let full = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1, workerThreads = 1, shutdownGrace = 60,
                       shutdownHardTimeout = 90)).start(0)
    let s = openWs(full.port, timeoutMs = 20_000).sock
    s.sendText("work, big reply")
    sleep(200)                             # let it reach the worker
    for _ in 0 ..< 100: s.sendText(repeat('x', 1000))
    full.requestShutdown()
    sleep(3500)
    check s.recvFrame().payload.len == bigReply
    check s.recvFrame().payload == "\x03\xe9going away"
    s.close()
    let t0 = getMonoTime()
    full.waitFor()
    check getMonoTime() - t0 < initDuration(seconds = 30)

  test "a peer still sending when the drain begins gets its 1001":
    # Its bytes are unread when the connection closes. A plain close() answers
    # them with a RST, which drops whatever of our output is still unsent.
    let busy = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 1, shutdownGrace = 60)).start(0)
    let s = openWs(busy.port, timeoutMs = 20_000).sock
    busy.requestShutdown()
    var sent = true
    for _ in 0 ..< 200:
      if sent:
        # Not Socket.send: on a reset connection that retries for ever.
        let ping = buildFrame(0x9, "x")
        sent = posix.send(s.getFd, cstring(ping), ping.len, 0) == ping.len
      sleep(1)
    check sent                             # half-closed, never reset
    var last = s.recvFrame()
    while last.op != 0x08: last = s.recvFrame()
    check last.payload == "\x03\xe9going away"
    s.close()
    busy.waitFor()

echo "server shut down cleanly"
