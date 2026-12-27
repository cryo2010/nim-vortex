## Phase-4 streaming API, end to end over HTTP/1.1:
##   - SSE (res.sse / send / comment / close): the actual bytes a streaming
##     response emits, dechunked and checked against the text/event-stream wire
##     format.
##   - Router-free inbound streaming: streamPaths(...) (4a) dispatches an upload
##     handler at headers-complete, which consumes the body with the req.stream
##     sync template (4b) and echoes the byte count.
## Plus pure structural checks on the StreamRoutes predicate.

import std/[unittest, net, strutils, httpcore, atomics, os, monotimes, times]
import vortex/[settings, request, server, streaming]
import ./helper

# #268: `alive` and `bufferedAmount` read loop-owned state (the connection
# table, the h2/h3 stream maps, the write buffers), so an off-thread read has to
# report "dead"/"idle" instead of racing the loop thread. The probe runs on a
# plain createThread while the loop thread is parked in joinThread, so the
# handle it reads is genuinely live: only the thread guard makes it answer
# false/0. SseStream is a handle of a pointer plus three ints, so a global copy
# of one carries no GC'd memory across the thread boundary.
var probeSse: SseStream
var probeAlive = true
var probeBuffered = -1
var probeSendAsserted = false

# #270: off-thread `send` asserts rather than returning the false a producer
# would read as backpressure. The assert is compiled out with assertions off
# (-d:danger), and under --panics:on it aborts instead of raising, so the probe
# only tries it where the Defect can be caught.
const sseAssertLive = compileOption("assertions") and not defined(nimPanics)

proc probeOffThread(unused: int) {.thread.} =
  probeAlive = probeSse.alive
  probeBuffered = probeSse.bufferedAmount
  when sseAssertLive:
    try:
      discard probeSse.send("from a worker")
      probeSendAsserted = false
    except Defect:
      probeSendAsserted = true

proc pathOnly(req: Request): string =
  ## streaming.nim keeps its own copy private, so the handler needs a local one.
  result = req.path
  let q = result.find('?')
  if q >= 0: result.setLen(q)

const
  events = 512                            ## of 64 KiB: more than a socket takes
  eventLen = 64 * 1024

var cut: Atomic[bool]                     ## the server aborted it

proc handler(req: Request, res: Response) {.gcsafe.} =
  case req.pathOnly
  of "/events":
    let s = res.sse(retry = 3000)
    discard s.send("hello", event = "greet", id = "1")
    discard s.send("a\nb")                # multi-line data
    discard s.comment("ping")
    s.close()
  of "/breaks":
    # #267: every line terminator the wire format knows, including a bare CR.
    let s = res.sse()
    discard s.send("a\r\nb")
    discard s.send("c\rd")
    discard s.send("e\nf")
    discard s.send("g\n")
    s.close()
  of "/cut", "/cut-now":
    # A client far behind, whom the server gives up on.
    let s = res.sse()
    for i in 0 ..< events: discard s.send(repeat('x', eventLen))
    doAssert s.bufferedAmount > 0
    if req.pathOnly == "/cut-now":
      s.abort()
      cut.store(true)
    else: s.loop.post(s, proc(s: SseStream) {.gcsafe.} =
      s.abort()
      cut.store(true))
  of "/withsse":
    # #269: the bare block form, unchanged.
    res.withSse(s):
      discard s.send("plain")
  of "/withsse-opts":
    # #269: res.sse's arguments forwarded through the block form.
    res.withSse(s, headers = [("X-Stream", "report")], retry = 3000):
      discard s.send("opts")
  of "/withsse-retry":
    res.withSse(s, retry = 1500):
      discard s.send("retry")
  of "/probe":
    let s = res.sse()
    probeSse = s
    var thr: Thread[int]
    createThread(thr, probeOffThread, 0)
    joinThread(thr)
    discard s.send("off " & $probeAlive & " " & $probeBuffered)
    discard s.send("on " & $s.alive)
    s.close()
  of "/blocking-alive":
    # #413: a `blocking:` body's own handle carries the worker task's request
    # snapshot, for which `isAlive` reports the pinned connection as live. The
    # SSE `alive` is loop-thread only, so it must still read false here, or a
    # producer polling it on a worker never sees the client leave.
    req.blocking:
      let s = res.sse()
      var n = 0
      while s.alive and n < 50: inc n
      res.send(Http200, "alive-polls=" & $n)
  of "/empty":
    # #266: a payload-free typed event must still dispatch on the client.
    let s = res.sse()
    discard s.send("", event = "ping")
    discard s.send("")
    s.close()
  of "/ids":
    # #265: id/event field values are single-line, and an id that sanitizes to
    # empty must not go out as the `id:` field that resets Last-Event-ID.
    let s = res.sse()
    discard s.send("ok", id = "abc")            # normal id: emitted as-is
    discard s.send("nul", id = "x\0y")          # NUL stripped, never on the wire
    discard s.send("crlf", id = "\r\n")         # sanitizes to "": no id field
    discard s.send("zero", id = "\0")           # ditto
    discard s.send("ev", event = "pi\0ng", id = "4")
    discard s.send("evgone", event = "\r\n")    # type sanitizes away: no field
    discard s.comment("be\0ep")
    s.close()
  of "/upload":
    var total = 0
    req.stream(chunk, last):
      total += chunk.len
      if last: res.send(Http200, "got " & $total)
  else:
    res.send(Http404, "nope")

# streamPaths (router-free) opts /upload into inbound streaming; /events is a
# plain buffered handler that happens to stream its *response*.
withServer(RequestHandler(handler), initVortexConfig(numThreads = 1, workerThreads = 2),
           streamPaths("/upload"), srv):
  let port = srv.port

  proc splitHeadBody(resp: string): (string, string) =
    let i = resp.find("\r\n\r\n")
    (resp[0 ..< i], resp[i + 4 .. ^1])

  proc dechunk(body: string): string =
    var pos = 0
    while true:
      let nl = body.find("\r\n", pos)
      if nl < 0: break
      let size = parseHexInt(body[pos ..< nl].strip())
      pos = nl + 2
      if size == 0: break
      result.add body[pos ..< pos + size]
      pos += size + 2

  proc rawGet(path: string): string =
    let s = connectTimeout(port, 3000)
    defer: s.close()
    s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    result = s.recvUntilClose(3000)

  proc rawPost(path, body: string): string =
    let s = connectTimeout(port, 3000)
    defer: s.close()
    s.send("POST " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" &
           "Content-Length: " & $body.len & "\r\n\r\n" & body)
    result = s.recvUntilClose(3000)

  suite "SSE over HTTP/1.1":
    test "headers advertise event-stream and disable buffering":
      let (head, _) = splitHeadBody(rawGet("/events"))
      check "HTTP/1.1 200" in head
      check "Content-Type: text/event-stream" in head
      check "Cache-Control: no-cache, no-transform" in head
      check "X-Accel-Buffering: no" in head
      check "Transfer-Encoding: chunked" in head

    test "events, multi-line data, and a comment frame per the spec":
      let (_, body) = splitHeadBody(rawGet("/events"))
      check dechunk(body) ==
        "retry: 3000\n\n" &                       # initial retry field
        "id: 1\nevent: greet\ndata: hello\n\n" &  # first event
        "data: a\ndata: b\n\n" &                  # multi-line data
        ": ping\n\n"                              # comment / heartbeat

    test "an empty data payload emits two data: fields so the event dispatches":
      # One `data:` field leaves the client's data buffer empty after it strips
      # the trailing LF, and EventSource then discards the event. Two fields
      # leave "\n", which dispatches (#266).
      let (_, body) = splitHeadBody(rawGet("/empty"))
      check dechunk(body) ==
        "event: ping\ndata:\ndata:\n\n" &      # typed, empty payload
        "data:\ndata:\n\n"                     # untyped, empty payload

    test "CRLF, CR and LF in data all split into data: fields":
      # The wire format has no escape for a literal CR, so a CR is a field
      # boundary and the client rebuilds it as an LF: documented, lossy for a
      # byte-exact payload, which is what base64/JSON encoding is for (#267).
      let (_, body) = splitHeadBody(rawGet("/breaks"))
      check dechunk(body) ==
        "data: a\ndata: b\n\n" &     # "a\r\nb": one CRLF break, not two
        "data: c\ndata: d\n\n" &     # "c\rd":   a bare CR breaks the line
        "data: e\ndata: f\n\n" &     # "e\nf":   plain LF
        "data: g\ndata: \n\n"        # "g\n":    trailing break -> empty tail

    test "id and event field values are sanitized, and an empty id is not sent":
      # A NUL in an `id` makes a client ignore the field entirely (WHATWG
      # EventSource), so resume silently kept a stale Last-Event-ID; an `id` of
      # only CR/LF reached the wire as the empty `id:` that *resets* it. Both are
      # now impossible: CR/LF/NUL are stripped from every field value, and an id
      # left empty by that stripping emits no field at all (#265).
      let (_, body) = splitHeadBody(rawGet("/ids"))
      let wire = dechunk(body)
      check wire ==
        "id: abc\ndata: ok\n\n" &            # ordinary id, untouched
        "id: xy\ndata: nul\n\n" &            # "x\0y" -> "xy", never a NUL byte
        "data: crlf\n\n" &                   # "\r\n"  -> "": no id: line
        "data: zero\n\n" &                   # "\0"    -> "": no id: line
        "id: 4\nevent: ping\ndata: ev\n\n" & # NUL out of the event name too
        "data: evgone\n\n" &                 # event sanitized away: no field
        ": beep\n\n"                         # comments share the sanitizer
      check '\0' notin wire                  # the whole point: no NUL on the wire

    test "alive and bufferedAmount are loop-thread guarded":
      # Off-thread: false / 0 without touching loop state. On the loop thread
      # the same live handle still reports alive (#268).
      let (_, body) = splitHeadBody(rawGet("/probe"))
      check dechunk(body) ==
        "data: off false 0\n\n" &
        "data: on true\n\n"

    test "alive is false inside a blocking: body (#413)":
      let (head, body) = splitHeadBody(rawGet("/blocking-alive"))
      checkpoint head
      check "HTTP/1.1 200" in head
      check body.endsWith("alive-polls=0")

    test "send from another thread asserts instead of returning false":
      # False is the producer's "pause and wait for onDrain", so an off-thread
      # send that returned it would park the producer for good (#270).
      when sseAssertLive:
        discard rawGet("/probe")
        check probeSendAsserted
      else:
        skip()

  suite "withSse block form":
    test "the bare form still opens, sends and closes the stream":
      let (head, body) = splitHeadBody(rawGet("/withsse"))
      check "Content-Type: text/event-stream" in head
      check dechunk(body) == "data: plain\n\n"

    test "retry passes through to res.sse":
      let (_, body) = splitHeadBody(rawGet("/withsse-retry"))
      check dechunk(body) == "retry: 1500\n\n" & "data: retry\n\n"

    test "headers and retry both pass through to res.sse":
      let (head, body) = splitHeadBody(rawGet("/withsse-opts"))
      check "X-Stream: report" in head
      check "Cache-Control: no-cache, no-transform" in head   # still applied
      check dechunk(body) == "retry: 3000\n\n" & "data: opts\n\n"

  suite "abort does not wait for a client that is behind (#431)":
    for path in ["/cut", "/cut-now"]:
      test path:
        let s = newSocket()
        defer: s.close()
        s.connect("127.0.0.1", srv.port)
        s.send("GET " & path & " HTTP/1.1\r\nHost: x\r\n\r\n")
        while not cut.load: sleep(10)       # reads nothing until then
        cut.store(false)
        sleep(300)
        var got = 0
        var over = false
        let t0 = getMonoTime()
        var buf = newString(eventLen)
        while not over and (getMonoTime() - t0).inSeconds < 20:
          let n = try: s.recv(addr buf[0], buf.len, 5000)
                  except TimeoutError: break
                  except CatchableError: 0
          got += max(0, n)
          over = n <= 0
        check over
        check got in 1 ..< events * eventLen

  suite "router-free inbound streaming (streamPaths + req.stream)":
    test "the upload body is streamed to the handler and counted":
      let (head, body) = splitHeadBody(rawPost("/upload", repeat('x', 5000)))
      check "HTTP/1.1 200" in head
      check body == "got 5000"

    test "an empty streamed body still completes":
      let (head, body) = splitHeadBody(rawPost("/upload", ""))
      check "HTTP/1.1 200" in head
      check body == "got 0"

  suite "StreamRoutes predicate (structural)":
    test "empty StreamRoutes -> nil predicate (buffered fast path)":
      check newStreamRoutes().predicate == nil

    test "a rule / combinators yield a callable predicate":
      let s = newStreamRoutes()
      s.stream(HttpPost, "/upload")
      check s.predicate != nil
      check streamAll() != nil
      check streamPaths("/a", "/b") != nil
      check streamWhen(proc(req: Request): bool = true) != nil

    test "streamPaths with no paths -> nil (nothing streams)":
      check streamPaths() == nil

echo "sse + streaming ok"
