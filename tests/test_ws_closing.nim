## What an application may rely on as a WebSocket ends, the same over HTTP/1.1, HTTP/2
## and HTTP/3: `onClose` is called by the event loop and never inside a call of the
## application's (#588). And as it begins: what the client sends before an
## async handler has got to its messages is not lost (#586). And what the
## client had sent when it closed is answered, ahead of the close frame
## (#585). Built for asyncdispatch, and with -d:vortexChronos for chronos.

import std/[unittest, net, os, atomics, posix, strutils, monotimes, times]
when defined(vortexChronos):
  import vortex/chronos
  proc nap(ms: int): Future[void] {.used.} = sleepAsync(chronos.milliseconds(ms))
  const backend = "chronos"
else:
  import vortex/asyncdispatch
  proc nap(ms: int): Future[void] {.used.} = sleepAsync(ms)
  const backend = "asyncdispatch"
import ./helper
import ./drainhelper
import ./wsclient
import ./wspeer
from ./h2client import sendRaw
from vortex/http2/frames import addRstStream, addWindowUpdate
when not defined(plainHttp):
  from ./h3client import leave, abandon, poll, close

var
  opens, closes, inside, unread, code: Atomic[int]
  busy, go: Atomic[bool]
  clients {.threadvar.}: seq[WebSocket]
  calling {.threadvar.}: bool

proc listed(req: Request, res: Response) {.gcsafe.} =
  ## A broadcaster as one writes it: a list, and an onClose that removes from it.
  let ws = req.acceptWebSocket()
  clients.add ws
  ws.onClose = proc (ws: WebSocket, c: uint16, reason: string) {.gcsafe.} =
    if calling: inside.atomicInc
    if req.path != "/list" or req.header("sec-websocket-version") != "13":
      unread.atomicInc
    clients.delete clients.find(ws)
    code.store(int(c))
    closes.atomicInc
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    busy.store(true)
    while not go.load: sleep 1
    calling = true
    defer: calling = false
    for other in clients:            # an onClose in here fails the iteration
      if data != "send" and other == ws: continue
      case data
      of "close": other.close(4000)
      of "abort": other.abort()
      else: other.send("news")
      if data in ["close", "abort"] and other.isAlive: inside.atomicInc
    ws.send("done")
  opens.atomicInc

proc waitGo() {.async.} =
  while not go.load: await nap(5)

proc noteClose(ws: WebSocket) =
  ws.onClose = proc (ws: WebSocket, c: uint16, reason: string) {.gcsafe.} =
    code.store(int(c))
    closes.atomicInc

proc early(req: Request, res: Response) {.async.} =
  ## Awaits something between the accept and its messages, as for a token.
  let how = req.path[7 .. ^1]
  let ws = req.acceptWebSocket()
  opens.atomicInc
  if how == "sends":                       # and never asks for any
    await waitGo()
    ws.send("sent")
    return
  await waitGo()
  if how == "messages":
    ws.messages(msg): ws.send(msg)
  elif how == "blocking":
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.blocking(data):
        sleep 20
        ws.send(msg)
  else:
    if how == "floods": ws.noteClose()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      if how == "floods":                  # past maxWsSendBacklog
        unread.atomicInc
        for i in 1 .. 70: ws.send(repeat('x', 1 shl 20))
        return
      if how == "slow": sleep 5            # longer than a turn of the loop
      ws.send(data)
  closes.atomicInc

proc runOn(ws: WebSocket) {.nimcall, gcsafe.} =
  ws.doAsync: await waitGo()

proc runLater(ws: WebSocket) {.raises: [].} =
  try: ws.loop.post(ws, runOn)
  except Exception: discard

const paced = 40                    ## messages of "drain", 100 KB each

proc sendPaced(ws: WebSocket, n: int) {.async.} =
  ## Waits for onDrain whenever there is a backlog.
  for i in 1 .. n:
    ws.send(align($i, 100_000))
    if ws.bufferedAmount > 0:
      let drained = newFuture[void]("drained")
      ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
        ws.onDrain = nil
        drained.complete()
      busy.store(true)
      await drained

proc readAll(ws: WebSocket) {.async.} =
  try:
    ws.messages(msg):
      await nap(50)
      ws.send(msg)
  except CatchableError: discard

proc answers(req: Request, res: Response) {.async.} =
  ## Takes `ms` for each message, in one of the ways there are.
  let parts = req.path.split('/')
  let how = parts[2].replace("+", " ")
  let ms = parseInt(parts[3])
  let ws = req.acceptWebSocket()
  if how in ["tasks", "callback"]: ws.noteClose()
  opens.atomicInc
  case how
  of "tasks":
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.doAsync:
        await nap(ms)
        ws.send(data)
  of "callback":
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.blocking(data):
        sleep 20
        ws.send(msg)
  of "worker":
    ws.messages(msg):
      let text = msg
      let answer = req.blocking(text, ms):
        sleep ms
        text
      ws.send(answer)
  of "stuck":
    ws.messages(msg):
      busy.store(true)
      await waitGo()
      ws.send(msg)
  of "loop":
    ws.messages(msg):                           # as "feed", in the handler itself
      while ws.isAlive:
        ws.send(msg)
        await nap(ms)
      unread.atomicInc
  of "once":                                    # one message, and it is done
    ws.installWsReader()
    let m = await ws.receive()
    ws.send(m.data)
  of "once, sends":                             # one message, then only sends
    ws.installWsReader()
    let m = await ws.receive()
    while ws.isAlive:
      ws.send(m.data)
      await nap(ms)
  of "once, tasks":                             # what it starts later is no answer
    ws.installWsReader()
    let m = await ws.receive()
    ws.runLater()
    ws.send(m.data)
  of "waits":
    let closed = newFuture[void]("closed")
    ws.onClose = proc (ws: WebSocket, c: uint16, reason: string) {.gcsafe.} =
      closed.complete()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.doAsync:                               # a subscription that onClose ends
        ws.send(data)
        await closed
  of "drain":
    ws.noteClose()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.doAsync:
        await ws.sendPaced(paced)
  of "parks":                                   # its client does not read all of that
    ws.noteClose()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.doAsync:
        await ws.sendPaced(400)
        unread.atomicInc
  of "parks, messages":
    ws.messages(msg):
      await ws.sendPaced(400)
      unread.atomicInc
  of "detached":                                # a task of its own reads
    let reads = ws.readAll()
    await nap(1)
    discard reads
  of "feed":
    ws.noteClose()
    ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
      ws.doAsync:
        while ws.isAlive:                       # a subscription: it ends with the client
          ws.send(data)
          await nap(ms)
        unread.atomicInc
  else:
    ws.installWsReader()
    while true:
      let m = await ws.receive()
      if m.closed:
        code.store(int(m.code))
        closes.atomicInc
        break
      await nap(ms)
      ws.send(m.data)
    ws.clearWsReader()

proc callbacks(req: Request, res: Response) {.gcsafe.} =
  ## An application without async: nothing of it waits.
  let ws = req.acceptWebSocket()
  ws.noteClose()
  ws.onDrain = proc (ws: WebSocket) {.gcsafe.} =
    if not ws.isAlive: inside.atomicInc
  ws.onMessage = proc (ws: WebSocket, data: string, kind: WsKind) {.gcsafe.} =
    for i in 1 .. 200: ws.send(align($i, 100_000))
    busy.store(true)
  opens.atomicInc

var app = newRouter()
for how in ["messages", "tasks", "callback", "worker", "stuck", "feed", "loop",
            "once", "once,+sends", "once,+tasks", "waits", "drain", "parks",
            "parks,+messages", "detached"]:
  app.ws("/answers/" & how & "/:ms", answers)
for m in [HttpGet, HttpConnect]:          # by hand, not with app.ws
  app.addRoute(m, "/callbacks", RequestHandler(callbacks))
  app.addRoute(m, "/request/once/:ms", toHandler(answers))
for how in ["messages", "callback", "blocking", "sends", "slow",
            "floods"]: app.ws("/early/" & how, early)
app.get("/list", RequestHandler(listed))
app.addRoute(HttpConnect, "/list", RequestHandler(listed))

let certs = when defined(plainHttp): (cert: "", key: "")
            else: makeCertPair("vortex_ws_closing_")

proc start(kind: Kind, config = initVortexConfig()): Vortex =
  for a in [addr opens, addr closes, addr inside, addr unread, addr code]: a[].store(0)
  busy.store(false)
  go.store(false)
  var config = config
  config.numThreads = 1
  if kind == h3: (config.certFile, config.keyFile) = (certs.cert, certs.key)
  newVortex(app.toHandler, config).start(0)

proc open(kind: Kind, srv: Vortex, path: string, window = 0): Peer =
  let before = opens.load
  result = dial(kind, srv.port, path, window)
  let p = addr result
  check p[].sees(opens.load > before)

proc vanish(p: var Peer) =
  ## Leave without a word, so that the server's next write fails.
  let fd = if p.kind == h1: p.s.getFd else: p.c.sock.getFd
  var now = TLinger(l_onoff: 1, l_linger: 0)
  check setsockopt(fd, SOL_SOCKET, SO_LINGER, addr now, SockLen(sizeof now)) == 0
  p.close()

for kind in kinds:
  suite backend & ": onClose is called by the loop, " & $kind & " (#588)":
    for what in ["send", "close", "abort"]:
      test "a " & what & " to each of a list that onClose removes from":
        let srv = start(kind)
        var peers: seq[Peer]
        for _ in 0 ..< 6: peers.add open(kind, srv, "/list")
        peers[0].send text(what)
        check until(proc (): bool = busy.load)
        # Over HTTP/3 a send does not find out that the client has gone.
        let gone = if what == "send" and kind != h3: @[2, 4] else: @[]
        for i in gone: peers[i].vanish()
        sleep 50
        go.store(true)
        check peers[0].sees("done" in peers[0].texts)
        for i in 1 .. 5:
          if i in gone: continue
          if what == "send": check peers[i].sees("news" in peers[i].texts)
          elif what == "close": check peers[i].sees(peers[i].closeCode == 4000)
          else: check peers[i].sees(peers[i].reset >= 0) or peers[i].ended
        let over = if what == "send": gone.len else: 5
        check until(proc (): bool = closes.load == over)
        sleep 50
        check closes.load == over
        check inside.load == 0
        check unread.load == 0                 # the request can still be read
        check peers[0].closeCode == 0
        for i in 0 .. 5:
          if i notin gone: peers[i].close()
        check until(proc (): bool = closes.load == 6)
        srv.close()
        check closes.load == 6

    test "once for a client that closes, and once for each at a shutdown":
      let srv = start(kind)
      var a = open(kind, srv, "/list")
      var b = open(kind, srv, "/list")
      a.send buildFrame(opClose, "\x0f\xa1bye")
      check a.sees(a.closeCode == 4001)
      check until(proc (): bool = closes.load == 1)
      check code.load == 4001
      srv.close()
      check closes.load == 2
      check unread.load == 0
      a.close()
      b.close()

  suite backend & ": messages before the handler asks, " & $kind & " (#586)":
    for how in ["messages", "callback", "blocking"]:
      test how:
        let srv = start(kind)
        var p = open(kind, srv, "/early/" & how)
        p.send text("one") & text("two")
        p.send text("three") & buildFrame(opPing, "p")
        check p.sees(p.frames.len == 1)          # a ping is answered meanwhile
        check p.frames[0].op == opPong
        go.store(true)
        check p.sees(p.texts.len == 3)
        p.send text("four")
        check p.sees(p.texts.len == 4)
        check p.texts == ["one", "two", "three", "four"]
        p.close()
        srv.close()

      test how & ", more than maxWsReceiveQueue of them":
        const each = 1000
        const n = 400
        let srv = start(kind, initVortexConfig(maxWsReceiveQueue = 32 * 1024,
                                               maxWsMessageSize = 8192))
        var p = open(kind, srv, "/early/" & how)
        for i in 0 ..< n: p.send text(align($i, each))
        p.take(200)
        check p.frames.len == 0
        go.store(true)
        check p.sees(p.texts.len == n, 30)
        for i, t in p.texts: check t.strip == $i
        p.close()
        srv.close()

    test "a handler that never asks: they are dropped once it is done":
      let srv = start(kind, initVortexConfig(maxWsReceiveQueue = 32 * 1024,
                                             maxWsMessageSize = 8192))
      var p = open(kind, srv, "/early/sends")
      for i in 0 ..< 100: p.send text(repeat('x', 1000))
      p.send buildFrame(opPing, "p")
      p.take(300)
      check p.frames.len == 0                    # held up
      go.store(true)
      check p.sees(p.frames.len == 2)
      check p.texts == ["sent"]
      check p.frames[1].op == opPong
      p.close()
      srv.close()

  suite backend & ": the answers to a client that closes, " & $kind & " (#585)":
    let three = text("one") & text("two") & text("three")
    let bye = buildFrame(opClose, "\x0f\xa1bye")

    for how in ["messages", "tasks", "callback", "worker"]:
      test how:
        let srv = start(kind)
        for ms in [0, 20]:
          for fin in [false, true]:
            checkpoint $ms & " ms each, " & (if fin: "end of its side" else: "close frame")
            for a in [addr closes, addr code]: a[].store(0)
            var p = open(kind, srv, "/answers/" & how & "/" & $ms)
            if fin: p.send(three, fin = true) else: p.send three & bye
            check p.sees(p.closeCode != 0)
            check p.texts == ["one", "two", "three"]
            check p.closeCode == (if fin: 1000 else: 4001)
            if how != "worker":
              check until(proc (): bool = closes.load == 1)
              check code.load == (if fin: 1006 else: 4001)
            p.close()
            if how != "worker":
              sleep 50
              check closes.load == 1
        srv.close()

    test "messages sent before the handler asked for any, and a close":
      let srv = start(kind)
      var p = open(kind, srv, "/early/messages")
      p.send three & bye
      p.take(200)
      check p.frames.len == 0
      go.store(true)
      check p.sees(p.closeCode == 4001)
      check p.texts == ["one", "two", "three"]
      p.close()
      srv.close()

    test "a client that has closed, and is dropped for what it does not read":
      let srv = start(kind)
      var p = open(kind, srv, "/early/floods")
      p.send three & bye
      p.take(300)                                # it is there before the first answer
      go.store(true)
      check until(proc (): bool = closes.load == 2, 20_000)   # the handler's end is one
      check code.load == 4001                    # not 1006, as it had closed first
      check unread.load == 1                     # what else it had sent is dropped
      p.close()
      srv.close()

    test "messages sent before the handler asked, which take longer than a turn":
      let srv = start(kind)
      var p = open(kind, srv, "/early/slow")
      for t in ["one", "two", "three"]: p.send text(t)
      p.send buildFrame(opClose, "\x03\xe8")
      p.take(100)
      go.store(true)
      check p.sees(p.closeCode == 1000)
      check p.texts == ["one", "two", "three"]
      p.close()
      srv.close()

    test "a slow handler has wsPongTimeout for each message, not for all":
      let srv = start(kind, initVortexConfig(wsPongTimeout = 1))
      var p = open(kind, srv, "/answers/messages/700")
      p.send three & text("four") & bye
      check p.sees(p.closeCode == 4001)
      check p.texts == ["one", "two", "three", "four"]
      p.close()
      srv.close()

    test "a stuck one does not hold the WebSocket, nor does it die of the close":
      let srv = start(kind, initVortexConfig(wsPongTimeout = 1))
      var p = open(kind, srv, "/answers/stuck/0")
      p.send three & bye
      p.take(700)
      check busy.load
      check p.frames.len == 0
      check p.sees(p.closeCode == 4001, 5)
      check p.frames.len == 1
      go.store(true)                             # its sends go nowhere
      p.close()
      srv.close()

    for how in ["once", "once, sends", "once, tasks", "waits"]:
      test "a close long after the last answer is answered at once: " & how:
        let srv = start(kind)                    # wsPongTimeout is 10 s
        var p = open(kind, srv, "/answers/" & how.replace(" ", "+") & "/20")
        p.send text("one")
        check p.sees("one" in p.texts)
        p.take(100)
        if how != "waits": p.send text("nobody reads this")
        p.send bye
        let began = getMonoTime()
        check p.sees(p.closeCode == 4001)
        check (getMonoTime() - began).inMilliseconds < 3000
        go.store(true)
        p.close()
        srv.close()

    test "and so without app.ws":
      let srv = start(kind)
      var p = open(kind, srv, "/request/once/0")
      p.send text("one")
      check p.sees("one" in p.texts)
      p.take(100)
      p.send bye
      check p.sees(p.closeCode == 4001, 3)
      p.close()
      srv.close()

    test "a loop in a task of its own, whose handler has ended, answers too":
      let srv = start(kind)
      var p = open(kind, srv, "/answers/detached/0")
      p.take(100)
      p.send three & bye
      check p.sees(p.closeCode == 4001)
      check p.texts == ["one", "two", "three"]
      p.close()
      srv.close()

    for how in ["parks", "parks, messages"]:
      for gone in ["the client vanishes", "a reset", "the client stays", "a shutdown"]:
        if gone == "a reset" and kind == h1: continue
        test "what waits for onDrain ends with the WebSocket: " & how & ", " & gone:
          let srv = start(kind, initVortexConfig(wsPongTimeout = 1, writeTimeout = 2,
                                                 shutdownGrace = 1))
          var p = open(kind, srv, "/answers/" & how.replace(" ", "+") & "/0", 200_000)
          p.send text("go") & (if gone == "the client vanishes" and how != "parks": ""
                               else: bye)
          check until(proc (): bool = busy.load)
          if how == "parks": check until(proc (): bool = closes.load == 1)
          sleep 200                              # until it is stuck
          check unread.load == 0
          case gone
          of "the client vanishes":
            when not defined(plainHttp):
              if kind == h3:
                p.q.leave()
                p.q.close()
            if kind != h3: p.vanish()
          of "a reset":
            if kind == h2:
              var f = ""
              f.addRstStream(1, 8)
              p.c.sendRaw(f)
            else:
              when not defined(plainHttp):
                p.q.abandon(p.id)
                p.q.poll()
          of "a shutdown": srv.close()
          else: discard
          check until(proc (): bool = unread.load == 1)
          if gone in ["a reset", "the client stays"]: p.close()
          srv.close()
          check unread.load == 1

    test "without an async body onDrain is not called once it is gone":
      let srv = start(kind)
      var p = open(kind, srv, "/callbacks", 200_000)
      p.send text("go")
      check until(proc (): bool = busy.load)
      sleep 200
      if kind != h3: p.vanish()
      else:
        when not defined(plainHttp):
          p.q.leave()
          p.q.close()
      check until(proc (): bool = closes.load == 1)
      srv.close()
      check inside.load == 0

    test "an answer that waits for onDrain is sent to its end":
      let srv = start(kind)
      var p = open(kind, srv, "/answers/drain/0")
      p.send text("go") & bye
      let began = getMonoTime()
      check p.sees(p.closeCode == 4001, 30)
      check (getMonoTime() - began).inMilliseconds < 8000
      check p.texts.len == paced
      for i, t in p.texts: check t.strip == $(i + 1)
      check closes.load == 1
      p.close()
      srv.close()

    if kind == h2:                    # where the test says how fast the client reads
      test "a slow reader has wsPongTimeout for each onDrain, not for all":
        let srv = start(kind, initVortexConfig(wsPongTimeout = 1))
        var p = open(kind, srv, "/answers/drain/0")
        p.send text("go") & bye
        let began = getMonoTime()
        var last = began
        var pause = 0'i64                        # the longest of this client
        while p.closeCode == 0 and p.reset < 0 and not p.ended and
            (getMonoTime() - began).inSeconds < 30:
          let now = getMonoTime()
          pause = max(pause, (now - last).inMilliseconds)
          last = now
          p.take(5)
          var more = ""                          # some 800 KB a second, no more
          for id in [0'u32, 1]: more.addWindowUpdate(id, 125_000)
          p.c.sendRaw(more)
          sleep 150
        pause = max(pause, (getMonoTime() - last).inMilliseconds)
        # One that does not get to read for seconds is rightly given up.
        checkpoint "after " & $(getMonoTime() - began) & ", reset " & $p.reset &
          ", the client paused for up to " & $pause & " ms"
        check (getMonoTime() - began).inMilliseconds > 3000
        check p.texts.len == paced
        check p.closeCode == 4001
        p.close()
        srv.close()

    test "what a message has started ends with the client":
      for how in ["feed", "loop"]:
        checkpoint how
        let srv = start(kind)                    # wsPongTimeout is 10 s
        var p = open(kind, srv, "/answers/" & how & "/20")
        p.send text("tick")
        check p.sees(p.texts.len >= 2)
        p.send bye
        check p.sees(p.closeCode == 4001, 3)
        check until(proc (): bool = unread.load == 1)
        p.close()
        srv.close()

    test "a shutdown lets the answers out":
      let srv = start(kind)
      var p = open(kind, srv, "/answers/messages/200")
      p.send three & bye
      p.take(100)
      srv.requestShutdown()
      check p.sees(p.closeCode != 0)
      check p.texts == ["one", "two", "three"]
      check p.closeCode == 4001
      p.close()
      srv.close()

    test "a client that is gone altogether":
      let srv = start(kind)
      var p = open(kind, srv, "/answers/messages/100")
      p.send three & bye
      p.take(50)
      if kind == h3: p.close()
      else: p.vanish()
      check until(proc (): bool = closes.load == 1)
      check code.load == 4001                    # it had closed
      srv.close()
      check closes.load == 1
