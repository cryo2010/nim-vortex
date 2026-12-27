## WebSockets: one connection to the client, one to the origin, and whole messages in
## between. The origin is dialled first, so that a refusal reaches the client as the
## answer to its handshake.

import std/[atomics, httpcore]
import vortex/chronos as vtx
import navi/chronos as nv except Request, Response
import ./[config, headers, pool, proxy, state]

const
  maxMessage* = 16 * 1024 * 1024
  highWater = 1024 * 1024        ## unsent bytes to a client that stop the origin
  noStatus = 1005'u16            ## a close without a code
  abnormal = 1006'u16            ## no close at all

type
  Socket = vtx.WebSocket
  Upstream = nv.WebSocket
  Closing = tuple[code: uint16, reason: string]

proc roomFor(ws: Socket) {.async.} =
  ## Wait until the client has taken most of what it was sent.
  while ws.bufferedAmount > highWater div 2 and ws.isAlive:
    let drained = newFuture[void]("gateway.drained")
    ws.onDrain = proc(ws: Socket) {.gcsafe.} =
      if not drained.finished: drained.complete()
    # `onDrain` tells of an empty backlog; half of it will do.
    discard await drained.withTimeout(100.milliseconds)
  ws.onDrain = nil

proc clientToOrigin(ws: Socket, up: Upstream): Future[Closing] {.async.} =
  while true:
    # Stops reading the client when the origin is behind (maxWsReceiveQueue).
    let m = await ws.receive()
    if m.closed: return (m.code, m.reason)
    await up.send(m.data, binary = m.kind == WsKind.Binary)

proc originToClient(up: Upstream, ws: Socket): Future[Closing] {.async.} =
  while true:
    let m = await up.receive()
    if m.kind == wmClose: return (m.closeCode, m.data)
    ws.send(m.data, if m.kind == wmBinary: WsKind.Binary else: WsKind.Text)
    if ws.bufferedAmount > highWater: await ws.roomFor()

proc relay(ws: Socket, up: Upstream, req: Request) {.async.} =
  let fromClient = clientToOrigin(ws, up)
  let fromOrigin = originToClient(up, ws)
  try:
    discard await race(fromClient, fromOrigin)
    if fromClient.failed and not fromOrigin.finished:
      # Sending failed, so the origin is closing: its close says why.
      discard await fromOrigin.withTimeout(2.seconds)
    if fromOrigin.finished:
      let (code, reason) = if fromOrigin.completed: fromOrigin.value
                           else: (abnormal, "")
      # There is no close to pass on when the origin just vanished: 1014, bad gateway.
      if code == abnormal: ws.close(1014, "the origin failed")
      else: ws.close(code, reason)
    elif fromClient.completed:
      let (code, reason) = fromClient.value
      if code == abnormal:
        # The client broke off, or this gateway is shutting down and told it so.
        if req.isDraining: await up.close(1001, "the gateway is shutting down")
        else: await up.abort()
      elif code == noStatus: await up.close(1000)      # navi sends no close without one
      else: await up.close(code, reason)
    else: ws.close(1014, "the origin failed")
  finally:
    await noCancel cancelAndWait(fromClient, fromOrigin)
    await noCancel up.abort()

proc webSocket*(req: Request, res: Response, route: int) {.async.} =
  let r = cfg().routes[route]
  var fields: Headers
  if not req.fieldsFor(res, fields, websocket = true): return
  var origin = -1
  var up: Upstream
  for attempt in 1 .. 2:
    origin = origins.acquire(r.origins, avoid = origin)
    if origin < 0:
      if attempt == 1: res.refuse(Http503, "No origin is available.")
      else: res.refuse(Http502, "The origin failed.")
      return
    var gone = false
    let began = nowNs()
    try:
      let dial = dialer(origin).websocket(cfg().origins[origin].url & req.path, fields,
        maxMessageBytes = maxMessage, keepAlive = 30_000)
      req.onDisconnect proc(req: Request) {.gcsafe.} =
        gone = true
        if not dial.finished: dial.cancelSoon()
      up = await dial.wait(cfg().responseTimeout.seconds)
      break
    except CancelledError as e:
      origins.release(origin)
      if gone:
        res.answerGone()
        return
      raise e
    except CatchableError as e:
      origins.release(origin)
      if e of WsHandshakeError:
        # The origin answered, but not with a WebSocket: that is the client's answer.
        let refused = (ref WsHandshakeError)(e)
        if refused.status in 300 .. 599:
          res.send(refused.status, "", responseFields(refused.headers.fieldsOf, cfg().name,
                     if cfg().origins[origin].http == "h2": 2 else: 1))
          return
      origins.failed(origin, began)
      logLine cfg().origins[origin].name, " failed a WebSocket handshake: ", e.msg
      if attempt == 2 or req.isDraining:
        if e of AsyncTimeoutError: res.refuse(Http504, "The origin did not answer in time.")
        else: res.refuse(Http502, "The origin failed.")
        return
      counters.retries.atomicInc
  origins.succeeded(origin)
  counters.websockets.atomicInc
  try:
    # The client learns which subprotocol the origin chose.
    let ws = req.acceptWebSocket(if up.protocol.len > 0: @[up.protocol] else: @[])
    if not ws.isAlive:
      await up.abort()
      return
    ws.installWsReader()
    try: await relay(ws, up, req)
    finally: ws.clearWsReader()
  finally:
    counters.websockets.atomicDec
    origins.release(origin)
