## What the server tells an application about its requests (#430): the
## `config.onComplete` and `config.onError` hooks and the record they are given.
##
## A leaf module: settings and the protocol codecs both import it, so it knows
## neither a `Request` nor a connection.

import std/[times, monotimes, strutils]

type
  HttpProtocol* {.pure.} = enum
    ## The protocol a request came in on; `$` gives the usual log spelling.
    Http10 = "HTTP/1.0", Http11 = "HTTP/1.1", Http2 = "HTTP/2",
    Http3 = "HTTP/3"

  RequestOutcome* {.pure.} = enum
    ## How a request ended.
    Completed = "completed",
      ## the last byte of the response was handed to the kernel
    Aborted = "aborted",
      ## the server ended it early: `res.abort`, a handler that raised after
      ## `sendHead`, a timeout, a request it reset without a response, or the
      ## end of the shutdown grace
    ClientGone = "client gone"
      ## the client disconnected, or reset the stream, before that last byte

  RequestInfo* = object
    ## One request, as plain values: it may be kept, copied and handed to
    ## another thread.
    httpMethod*: string       ## as sent; "" when the request line could not be
                              ## read (vortex answered a parser 4xx or 5xx)
    path*: string             ## the request target up to the `?`, not decoded
    query*: string            ## what follows the `?` ("" if nothing does)
    route*: string            ## the router pattern that matched, mount prefix
                              ## included ("/users/:id"): what to label metrics
                              ## with. A 405 and an automatic OPTIONS answer have
                              ## it too. "" when no route matched, when no handler
                              ## ran, and without a `Router`
    status*: int              ## the status sent; 0 when there was none
    bytesSent*: int64         ## response body bytes, after any
                              ## Content-Encoding: no headers, no framing
    duration*: Duration       ## since the first bytes of the request (HTTP/1) or
                              ## since its headers (HTTP/2, HTTP/3)
    protocol*: HttpProtocol
    outcome*: RequestOutcome
    remoteAddress*: string    ## as `req.remoteAddress`: the direct peer, or the
                              ## client a trusted PROXY header named
    headers*: seq[(string, string)]
                              ## the request headers. HTTP/2 and HTTP/3 names are
                              ## lowercase and include the pseudo-headers
                              ## (":authority"); see `header`

  CompleteHook* = proc (info: RequestInfo) {.gcsafe.}
    ## `config.onComplete`; see there.
  ErrorHook* = proc (info: RequestInfo, error: ref Exception) {.gcsafe.}
    ## `config.onError`; see there.

  RequestLife* = ref object
    ## Internal: what is tracked of a request while it is open. It exists only
    ## while something asked for it (a hook, an `onDisconnect`), so others pay a
    ## nil check per event. Loop thread only.
    info*: RequestInfo
    started: int64            ## monotonic, ns
    over*: bool               ## concluded: `info` is complete, and is reported.
                              ## Not set on one that only carries onGone
    onGone*: seq[proc () {.gcsafe.}]
                              ## `onDisconnect` callbacks (#431), run before that
    dropped*: bool            ## onGone is only to be freed (dropGone)
    endPos*: int64            ## HTTP/1 and HTTP/2, once the response is complete:
                              ## where it ends in the bytes given to the socket
    headHeld*: int            ## HTTP/2: its part of Connection.headBytes, once the
                              ## stream is gone
    queued: seq[(int64, int32)]
                              ## HTTP/2: the DATA the write buffer may still have,
                              ## as where each frame ends in those bytes and its
                              ## body bytes. Other streams' frames lie between

func header*(info: RequestInfo, name: string): string =
  ## Case-insensitive lookup of a request header; "" when absent.
  for (n, v) in info.headers:
    if cmpIgnoreCase(n, name) == 0: return v

proc newRequestLife*(): RequestLife =
  RequestLife(started: getMonoTime().ticks)

proc setTarget*(info: var RequestInfo, target: string) =
  ## Split a raw request target into path and query.
  let q = target.find('?')
  if q < 0: info.path = target
  else:
    info.path = if q == 0: "/" else: target[0 ..< q]    # http://host?query
    info.query = target[q + 1 .. ^1]

proc setHead*(life: RequestLife, headers: openArray[(string, string)]) =
  ## Take over an HTTP/2 or HTTP/3 request head, valid or not.
  life.info.headers = @headers
  for (name, val) in headers:
    if name == ":method": life.info.httpMethod = val
    elif name == ":path": life.info.setTarget(val)

proc noteQueued*(life: RequestLife, endPos, taken: int64, n: int) =
  ## `n` body bytes went into the write buffer, up to `endPos`; the socket has
  ## had `taken`.
  if life.queued.len >= 64 and life.queued[31][0] <= taken:
    var gone = 32                      # amortized: half of them or more
    while gone < life.queued.len and life.queued[gone][0] <= taken: inc gone
    life.queued = life.queued[gone .. ^1]
  life.queued.add (endPos, int32(n))

proc dropUnsent*(life: RequestLife, taken: int64) =
  ## The connection is gone: what the socket did not take was not sent. A frame's
  ## body is its tail, so of one that is cut the header went first.
  for i in countdown(life.queued.high, 0):
    let (endPos, n) = life.queued[i]
    if endPos <= taken: break
    life.info.bytesSent -= min(int64(n), endPos - taken)
  life.queued.setLen(0)

proc conclude*(life: RequestLife, outcome: RequestOutcome) =
  life.over = true
  life.info.outcome = outcome
  life.info.duration = initDuration(
    nanoseconds = getMonoTime().ticks - life.started)
