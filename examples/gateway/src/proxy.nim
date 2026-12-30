## One HTTP exchange: pick an origin, send the request to it while the client is still
## sending it to us, and pass the response on while it arrives.
##
## Neither body is ever held, but for the first `keepMax` bytes of an upload that may
## have to be repeated. Each side is read only when the other has taken the
## previous chunk, so whichever end stalls, the opposite one is stopped by its own
## flow control.

import std/[atomics, httpcore, tables]
import vortex/chronos
import navi/chronos except Request, Response
from navi/core/response as naviResponse import nil
import ./[config, headers, pool, state]

const keepMax = 64 * 1024

type
  Exchange = ref object
    ## What the sweeper and the disconnect callback need to end an exchange.
    work: Future[void]
    route: int
    waiting: bool              ## for the origin: the clock runs
    clientReads: int           ## waits for the client's upload: the clock does not
    since: int64               ## when the origin last did something, ms
    limit: int64               ## ms it may take; 0 = no limit
    timedOut, gone: bool

  UploadCut = object of IOError
    ## The client did not finish its request, or it was `tooLarge` to go on with.
    tooLarge: bool

var
  active {.threadvar.}: Table[int, Exchange]
  serial {.threadvar.}: int

proc tooLarge(why: string): ref UploadCut =
  result = newException(UploadCut, why)
  result.tooLarge = true

proc touch(x: Exchange) = x.since = nowMs()

proc sweep*() {.async.} =
  ## Runs on every loop: ends the exchanges whose origin has been silent for too long.
  ## One timer for all of them, instead of one per chunk.
  while true:
    await sleepAsync(250.milliseconds)
    let now = nowMs()
    for x in active.values:
      if x.waiting and x.clientReads == 0 and x.limit > 0 and now - x.since > x.limit:
        x.timedOut = true
        x.work.cancelSoon()

proc idempotent(m: HttpMethod): bool =
  m in {HttpGet, HttpHead, HttpOptions, HttpPut, HttpDelete}

proc verbOf(m: HttpMethod, verb: var HttpVerb): bool =
  result = true
  case m
  of HttpGet: verb = GET
  of HttpHead: verb = HEAD
  of HttpPost: verb = POST
  of HttpPut: verb = PUT
  of HttpPatch: verb = PATCH
  of HttpDelete: verb = DELETE
  of HttpOptions: verb = OPTIONS
  else: result = false             # TRACE and CONNECT are for the server they reach

proc clientOf*(req: Request): Client =
  result = Client(ip: req.remoteAddress, host: req.host, version: req.httpVersion)
  let cert = req.clientCert
  if cert.present:
    result.subject = cert.subject
    result.fingerprint = cert.fingerprint

proc fieldsOf*(req: Request): Fields =
  for (n, v) in req.headers: result.add (n, v)

proc fieldsOf*(h: Headers): Fields =
  for n, v in h.pairs: result.add (n, v)

proc trailersOf(req: Request): Headers =
  var t: Fields
  for (n, v) in req.trailers: t.add (n, v)
  if t.tooLarge("", cfg().maxHeader): raise tooLarge("The trailers are too large.")
  initHeaders(t.trailerFields)

proc refuse*(res: Response, code: HttpCode, why: string, extra: Fields = @[]) =
  ## Answer for the gateway itself.
  if code.is5xx: counters.failed.atomicInc
  res.send(code, why & "\n", extra)

proc answerGone*(res: Response) =
  ## The client has left, or has only ended its sending side: over HTTP/1.1 the two look
  ## alike, and such a connection stays open until there is an answer.
  if not res.responded: res.send(Http400, "The connection was closed before the response.\n")

proc fieldsFor*(req: Request, res: Response, fields: var Headers, websocket = false): bool =
  ## What the origin gets; false when that is too much, and answered.
  let all = requestFields(req.fieldsOf, req.clientOf, cfg().name, websocket)
  result = not all.tooLarge(req.path, cfg().maxHeader)
  if result: fields = initHeaders(all)
  else: res.refuse(Http431, "The request header is too large.")

proc forward(x: Exchange, req: Request, res: Response) {.async.} =
  var verb: HttpVerb
  discard verbOf(req.method, verb)
  let route = cfg().routes[x.route]
  let repeatable = req.method.idempotent
  var fields: Headers
  if not req.fieldsFor(res, fields): return

  # A body that has already arrived, which includes having none, is sent as it is and
  # keeps its length. Otherwise it is passed on as it comes in.
  var body = ""
  let streamed = not req.bodyComplete
  if not streamed:
    while true:
      let chunk = await req.read()
      if chunk.len == 0: break
      body.add chunk
    if body.len > route.maxBody:
      res.refuse(Http413, "The request body is too large.")
      return

  var received = 0
  var kept = ""                        # what was received, while it is this little
  var reading: Future[string]          # from the client. An attempt that is given up
                                       # leaves it to the next one
  defer:
    if reading != nil and not reading.finished: reading.cancelSoon()

  proc newUpload(): AsyncBodyProducer =
    var again = kept.len > 0
    result = proc(): Future[string] {.async.} =
      if again:
        again = false
        return kept
      x.touch()                        # the origin has taken what it had
      inc x.clientReads
      try:
        if reading == nil: reading = req.read()
        await reading.join()           # cancelling this does not cancel the read
        result = await move(reading)
      finally:
        dec x.clientReads
        x.touch()
      if result.len == 0 and not req.bodyComplete:
        raise newException(UploadCut, "the client did not finish its request")
      if repeatable and received == kept.len and received + result.len <= keepMax:
        kept.add result
      received += result.len
      if received > route.maxBody:
        raise tooLarge("The request body is too large.")

  var origin = -1
  var sr: StreamResponse
  var link: Link
  var began: int64
  for attempt in 1 .. 2:
    let next = origins.acquire(route.origins, avoid = origin)
    if next < 0:
      if attempt == 1:
        res.refuse(Http503, "No origin is available.", @[("Retry-After", "1")])
      else: res.refuse(Http502, "The origin failed.")
      return
    origin = next
    link = take(origin, uploading = streamed)
    began = nowNs()
    x.limit = cfg().responseTimeout * 1000
    x.touch()
    x.waiting = true
    try:
      let url = cfg().origins[origin].url & req.path
      if streamed:
        sr = await link.api.stream(verb, url, fields, body = newUpload(),
          trailersAtEnd = proc(): Headers = trailersOf(req))
      else:
        sr = await link.api.stream(verb, url, fields, body = body,
                                   trailers = trailersOf(req))
      break
    except CancelledError as e:
      origins.release(origin)
      link.giveBack(if x.timedOut: Failed else: Cut)
      if x.timedOut:
        origins.failed(origin, began)
        res.refuse(Http504, "The origin did not answer in time.")
        return
      raise e
    except CatchableError as e:
      origins.release(origin)
      link.giveBack(if e of UploadCut: Cut else: Failed)
      if e of UploadCut:
        if (ref UploadCut)(e).tooLarge: res.refuse(Http413, e.msg)
        else: res.abort()
        return
      origins.failed(origin, began)
      logLine cfg().origins[origin].name, " failed before a response: ", e.msg
      # Once more, elsewhere, and only what may safely run twice.
      if attempt == 1 and repeatable and received == kept.len and not req.isDraining:
        counters.retries.atomicInc
        continue
      if e of naviResponse.TimeoutError: res.refuse(Http504, "The origin did not answer in time.")
      else: res.refuse(Http502, "The origin failed.")
      return
    finally: x.waiting = false

  # From here on the client has a status. Whatever goes wrong now ends its response
  # visibly unfinished.
  var ending = Cut
  try:
    if sr.status notin 200 .. 599:           # not a final status, or not one at all
      logLine cfg().origins[origin].name, " answered with status ", sr.status
      res.refuse(Http502, "The origin failed.")
      return
    res.sendHead(HttpCode(sr.status), headers = responseFields(sr.headers.fieldsOf, cfg().name,
                   if cfg().origins[origin].http == "h2": 2 else: 1),
                 contentLength = declaredLength(sr.headers.fieldsOf))
    x.limit = route.idleTimeout * 1000
    while true:
      x.touch()
      x.waiting = true
      let chunk = await sr.readChunk()
      x.waiting = false
      if chunk.len == 0: break
      await res.write(chunk)
      if res.ended: return                 # a HEAD over HTTP/2: no body wanted
    for (n, v) in sr.trailers.fieldsOf.trailerFields: res.trailers.add(n, v)
    res.finish()
    ending = if sr.bodySent: Whole else: Cut
    origins.succeeded(origin)
  except CancelledError as e:
    counters.aborted.atomicInc
    res.abort()
    if not x.timedOut: raise e
    ending = Failed
    origins.failed(origin, began)
  except RequestGoneError:
    discard                                # the client is gone
  except CatchableError as e:
    counters.aborted.atomicInc
    res.abort()
    if not (e of UploadCut):
      ending = Failed
      origins.failed(origin, began)
      logLine cfg().origins[origin].name, " failed during a response: ", e.msg
  finally:
    x.waiting = false
    origins.release(origin)
    await noCancel sr.close()
    link.giveBack(ending)

proc exchange*(req: Request, res: Response, route: int) {.async.} =
  ## Forward a request and see that it ends: with the client, or when its time is up.
  var verb: HttpVerb
  if not verbOf(req.method, verb):
    res.send(Http405, "This method is not forwarded.\n",
             @[("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")])
    return
  if req.fieldsOf.declaredLength > cfg().routes[route].maxBody:
    res.refuse(Http413, "The request body is too large.")
    return
  let x = Exchange(route: route)
  inc serial
  let id = serial
  active[id] = x
  try:
    x.work = forward(x, req, res)
    req.onDisconnect proc(req: Request) {.gcsafe.} =
      # Closes the request to the origin, which sees it as cancelled in turn.
      if not x.work.finished:
        x.gone = true
        counters.cancelled.atomicInc
        x.work.cancelSoon()
    await x.work
  except CancelledError as e:
    if not x.gone: raise e
    res.answerGone()
  finally:
    active.del id
