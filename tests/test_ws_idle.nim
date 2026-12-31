## WebSocket idle keepalive for h2/h3 streams: the per-stream sweep logic
## (ping after the idle interval, close after the pong timeout) and the
## registration rule (h2/h3 tracked, h1 not -- it uses the connection deadline
## wheel). The framing itself is covered by the h2/h3 WebSocket suites; this
## drives the sweep directly since a live idle-ping round trip needs a
## frame-inspecting multiplexed client.

import std/unittest
import vortex/connection
import vortex/websocket/codec

var flushLog {.threadvar.}: string
proc testFlush(core: ptr LoopCore, c: ptr Connection, w: WsConn)
              {.nimcall, gcsafe.} =
  flushLog.add w.outBuf
  w.outBuf.setLen 0

proc mkWs(now: int64): WsConn =
  WsConn(fd: -1, flush: testFlush, lastRx: now)   # fd < 0 => h3-like (c may be nil)

suite "WebSocket idle sweep (h2/h3)":
  test "pings after the idle interval, then times out with no reply":
    var core = LoopCore(config: LoopConfig(wsPingInterval: 5, wsPongTimeout: 3), nowSec: 100)
    let w = mkWs(100)
    flushLog = ""
    core.nowSec = 104                        # idle 4s < 5: no ping
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check flushLog.len == 0
    core.nowSec = 105                        # 5s by whole seconds: maybe not yet
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check flushLog.len == 0
    core.nowSec = 106                        # idle for more than 5s: ping
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check w.pingSent
    check flushLog.len == 2                  # a bare ping frame
    check (flushLog[0].ord and 0x0f) == 0x9  # opcode Ping
    core.nowSec = 108                        # 2s since ping < 3: still alive
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check not w.closeNotified
    core.nowSec = 109                        # 3s by whole seconds: maybe not yet
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check not w.closeNotified
    core.nowSec = 110                        # more than 3s since ping: peer gone
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check w.closeNotified                    # and its close has to leave yet
    wsStreamClosed(addr core, nil, w)
    check wsSweepIdle(addr core, nil, w) == wsGone

  test "a frame before the pong deadline keeps it alive":
    var core = LoopCore(config: LoopConfig(wsPingInterval: 5, wsPongTimeout: 3), nowSec: 100)
    let w = mkWs(100)
    flushLog = ""
    core.nowSec = 106
    discard wsSweepIdle(addr core, nil, w)   # ping
    check w.pingSent
    w.lastRx = 106                           # inbound frame resets activity
    w.pingSent = false                       #   (as wsFeed does)
    core.nowSec = 110                        # past the old pong deadline
    check wsSweepIdle(addr core, nil, w) == wsKeep   # not timed out
    check not w.closeNotified
    core.nowSec = 112                        # more than an interval since 106: re-ping
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check w.pingSent

  test "a finished ws is dropped from tracking":
    var core = LoopCore(config: LoopConfig(wsPingInterval: 5, wsPongTimeout: 3), nowSec: 100)
    let w = mkWs(100)
    wsStreamClosed(addr core, nil, w)
    check wsSweepIdle(addr core, nil, w) == wsGone

  test "a close the peer does not take is given up on, unless it is moving":
    for ping in [5, 0]:                      # the keepalive has no part in it
      var core = LoopCore(config: LoopConfig(wsPingInterval: ping, wsPongTimeout: 3), nowSec: 100)
      let w = mkWs(100)
      wsPeerClosed(addr core, nil, w)
      check wsSweepIdle(addr core, nil, w) == wsKeep
      core.nowSec = 102
      check wsSweepIdle(addr core, nil, w) == wsKeep
      wsOutputMoved(nil, w, 1)               # some of it left (as a flush notes)
      for t in 104 .. 107:                   # counts from the sweep at 104
        core.nowSec = t
        check wsSweepIdle(addr core, nil, w) == wsKeep
      core.nowSec = 108
      check wsSweepIdle(addr core, nil, w) == wsCloseStalled

  test "no clock runs while the frame waits behind other streams":
    for closing in [false, true]:
      var core = LoopCore(config: LoopConfig(wsPingInterval: 5, wsPongTimeout: 3), nowSec: 106)
      let w = mkWs(100)
      if closing: wsPeerClosed(addr core, nil, w)
      check wsSweepIdle(addr core, nil, w) == wsKeep         # else: pings
      for t in 107 .. 120:
        core.nowSec = t
        check wsSweepIdle(addr core, nil, w, held = true) == wsKeep
        check w.isClosing == closing
      for t in 121 .. 123:                   # counts from 120, the last held sweep
        core.nowSec = t
        check wsSweepIdle(addr core, nil, w) == wsKeep
        check w.isClosing == closing
      core.nowSec = 124
      let last = wsSweepIdle(addr core, nil, w)
      if closing: check last == wsCloseStalled
      else: check w.isClosing                # 1011

  test "a ws whose close frame is queued is not pinged behind it":
    # The close can sit behind a shut send window for longer than the ping
    # interval; a ping appended after it would break RFC 6455 5.5.1 (#437).
    var core = LoopCore(config: LoopConfig(wsPingInterval: 5, wsPongTimeout: 3), nowSec: 100)
    let w = mkWs(100)
    flushLog = ""
    wsPeerClosed(addr core, nil, w)          # queues the close frame
    check (flushLog[0].ord and 0x0f) == 0x8
    flushLog = ""
    core.nowSec = 106
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check flushLog.len == 0

  test "disabled when wsPingInterval is 0":
    var core = LoopCore(config: LoopConfig(wsPingInterval: 0, wsPongTimeout: 3), nowSec: 100)
    let w = mkWs(0)
    core.nowSec = 10_000
    check wsSweepIdle(addr core, nil, w) == wsKeep
    check not w.pingSent

suite "WebSocket idle registration":
  test "wsSetup tracks h2/h3 streams but not h1":
    var core = LoopCore(nowSec: 5)
    discard wsSetup(addr core, 3, 0, 1024, 0, "", "", [])   # h1: fd>=0, stream 0
    check core.wsIdle.len == 0
    discard wsSetup(addr core, 3, 0, 1024, 7, "", "", [])   # h2: stream != 0
    check core.wsIdle.len == 1
    discard wsSetup(addr core, -2, 0, 1024, 0, "", "", [])  # h3: fd < 0
    check core.wsIdle.len == 2

suite "messages that nobody has asked for (#586)":
  proc feedText(core: ptr LoopCore, w: WsConn, s: string) =
    # One masked text frame, with a key of zeros.
    core.beginPhase()
    core.beginTurn()
    let bytes = "\x81" & char(0x80 or s.len) & "\0\0\0\0" & s
    wsFeed(core, nil, w, bytes.toOpenArray(0, bytes.high))

  proc accepted(core: ptr LoopCore, handled: bool): WsConn =
    ## `handled`: by an async handler, which still runs.
    result = wsSetup(core, -1, 0, 1000, 0, "", "", []).w
    result.flush = testFlush
    if handled: core.handlerWaits reqKey(result.fd, result.gen, result.stream, 0)

  proc mkCore(limit: int): LoopCore =
    LoopCore(config: LoopConfig(maxWsReceiveQueue: limit), nowSec: 100)

  test "the client is held up at maxWsReceiveQueue, for 30 seconds at most":
    var core = mkCore(100)
    let w = accepted(addr core, handled = true)
    feedText(addr core, w, "a")
    check not w.readPaused
    for _ in 1 .. 5: feedText(addr core, w, "a")
    check w.readPaused
    check core.wsWaits.len == 1                  # once, however many
    core.nowSec = 130
    check not wsWaitOver(addr core, w)
    check w.readPaused
    core.nowSec = 131                            # one that only sends, then
    check wsWaitOver(addr core, w)
    check not w.readPaused
    check core.wsDue.len == 1                    # the loop goes on reading
    for _ in 1 .. 5: feedText(addr core, w, "a")
    check not w.readPaused                       # and drops them

  test "or until the handler is done, and none are kept without one":
    var core = mkCore(100)
    let w = accepted(addr core, handled = true)
    for _ in 1 .. 5: feedText(addr core, w, "a")
    check w.readPaused
    handlerDone(addr core, reqKey(w.fd, w.gen, w.stream, 0))
    check wsWaitOver(addr core, w)
    check not w.readPaused
    let other = accepted(addr core, handled = false)
    for _ in 1 .. 5: feedText(addr core, other, "a")
    check not other.readPaused
    check core.wsWaits.len == 1                  # the first

echo "ws idle ok"
