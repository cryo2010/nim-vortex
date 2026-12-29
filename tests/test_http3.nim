import std/[unittest, net, httpcore, osproc, streams, strutils, os, atomics,
            monotimes, times]
import vortex/[settings, request, server, connection, staticfiles]
import ./helper, ./tlsclient

# HTTP/3 needs a curl built with HTTP/3 (libnghttp3/ngtcp2 or OpenSSL QUIC);
# helper.requireH3Curl prefers any system curl that advertises HTTP3 and falls
# back to Homebrew's path.
let h3curlBin = requireH3Curl()

var upDispatched: Atomic[int]   ## streaming /up handlers that actually ran
var upCleanEof: Atomic[int]     ## onBody(last = true) deliveries on /up

let (certFile, keyFile) = makeCertPair("nhs_h3_certs_")
let certDir = certFile.parentDir

const bigBody = "0123456789abcdef".repeat(8 * 1024)   # 128 KiB
const bigFilePath = "/tmp/nhs_h3_bigfile.dat"
writeFile(bigFilePath, "0123456789abcdef".repeat(64 * 1024))  # 1 MiB, > stream threshold

const chainLen = 2 * maxCallDepth
var chain {.threadvar.}: seq[Response]
var depth {.threadvar.}: int
var nested: Atomic[int]         ## how deep `finishNext` was inside itself

proc finishNext() {.gcsafe.} =
  ## Ends the response that has waited longest, whose drain callback is this.
  inc depth
  nested.store max(nested.load, depth)
  if chain.len > 0:
    let next = chain[0]
    chain.delete 0
    next.finish()
  dec depth

type
  Answers = object              ## answers `res` when it is destroyed
    res: Response
    armed: bool
  AnswersRef = ref Answers

proc `=destroy`(a: Answers) =
  if a.armed:
    try: {.gcsafe.}: a.res.send(Http200, "from a destructor")
    except Exception: discard

var held {.threadvar.}: Response
var holds: Atomic[int]

proc answerHeldAtEnd(req: Request) =
  let a = AnswersRef(res: held, armed: true)
  req.onDisconnect proc (r: Request) {.gcsafe.} = discard a.armed

type
  Bomb = object                 ## raises when it is destroyed
    armed: bool
  BombRef = ref Bomb

proc `=destroy`(b: Bomb) =
  if b.armed:
    let none = newSeq[int](1)
    {.cast(raises: []).}: discard none[none.len + 2]

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path.startsWith("/chain"):
    chain.add res
    if chain.len == chainLen:
      for r in chain:
        r.sendHead(Http200, "text/plain")
        discard r.write("chained")
        r.onDrain proc (r: Response) {.gcsafe.} = finishNext()
      finishNext()
    return
  case req.path
  of "/":
    res.send(Http200, "hello h3")
  of "/bomb":
    let b = BombRef(armed: true)
    res.sendHead(Http200)
    res.onDrain proc (r: Response) {.gcsafe.} =
      r.onDrain proc (r: Response) {.gcsafe.} =
        r.write("whole")
        r.finish()
      discard b.armed
  of "/held":
    held = res
    holds.atomicInc
  of "/answer-held":
    answerHeldAtEnd(req)
    res.send(Http200, "ok")
  of "/whoami":
    res.send(Http200, req.remoteAddress)
  of "/bigfile":
    res.sendFile(bigFilePath)   # > stream threshold: streams over h3
  of "/echo":
    res.send(Http200, req.body, @[("Content-Type", req.header("Content-Type")),
                                   ("X-Proto", $req.httpVersion)])
  of "/big":
    res.send(Http200, bigBody, @[("Content-Type", "application/octet-stream")])
  of "/slow":
    req.blocking:
      sleep(100)
      res.send(Http200, "slow h3 done")
  of "/stream":
    res.sendHead(Http200, "text/plain")
    res.write("Hello, ")
    res.write("streamed ")
    res.write("h3!")
    res.finish()
  of "/owndate":
    res.sendHead(Http200, headers = @[("Date", "Thu, 01 Jan 1970 00:00:00 GMT"),
                                      ("Server", "origin")])
    res.finish()
  of "/s204":
    res.sendHead(Http204, contentLength = 5)
    res.write("never")
    res.finish()
  of "/pendingct":
    res.headers["Content-Type"] = "application/json"   # wins over sendHead's
    res.sendHead(Http200, "text/plain")
    res.write("{}")
    res.finish()
  of "/streambig":
    res.sendHead(Http200, "application/octet-stream")
    let chunk = repeat('y', 4096)
    for i in 0 ..< 64:
      discard res.write(chunk)
    res.finish()
  of "/ondrain-every":
    # res.onDrain after EVERY write, whatever the verdict (#403): h3's writable
    # callback needs no mark, but a registration that finds nothing left to send
    # is owed no ack, so only the loop's pass for the registration can fire it.
    res.sendHead(Http200, "application/octet-stream")
    let n = new(int)
    proc pump(r: Response) {.gcsafe.} =
      if n[] >= 64:
        r.finish()
        return
      inc n[]
      discard r.write(repeat('e', 32 * 1024))
      r.onDrain(pump)
    pump(res)
  of "/exactlen":
    # A streamed body that delivers exactly the Content-Length it declared: the
    # normal case (every sendFile response), which must still end cleanly.
    res.sendHead(Http200, "text/plain", [], contentLength = 5)
    res.write("short")
    res.finish()
  of "/shortlen":
    # ... and one that ends short of it. A clean FIN there is a well-formed lie
    # only the client can catch, so h3StreamFinish must reset the stream instead
    # (#345), as HTTP/1 forces the connection closed on the same mismatch (#248).
    res.sendHead(Http200, "text/plain", [], contentLength = 64)
    res.write("short")
    res.finish()
  of "/trailer":
    res.sendHead(Http200, "text/plain")
    res.write("body")
    res.trailers["X-Checksum"] = "abc123"
    res.finish()
  of "/trailerbad":
    # A handler that puts framing fields in the trailer section (the shape of a
    # route relaying an upstream's trailers verbatim): none of them may reach the
    # wire, on any protocol (#238).
    res.sendHead(Http200, "text/plain")
    res.write("body")
    res.trailers["Content-Length"] = "999"
    res.trailers["TE"] = "trailers"
    res.trailers["Transfer-Encoding"] = "chunked"
    res.trailers["X-Checksum"] = "abc"
    res.finish()
  of "/boom":
    res.stream(Http200, "text/plain"):
      res.write("partial")
      raise newException(ValueError, "boom mid-stream")
  of "/up":
    # Streaming request body: consume via onBody, reply with the byte count. The
    # counters stand in for a streaming route's real side effects (an upstream
    # request, a database write): a request the server rejected for its declared
    # length must never reach here (#237).
    discard upDispatched.fetchAdd(1)
    let acc = new(int)
    req.onBody proc(chunk: openArray[char], last: bool) {.gcsafe.} =
      acc[] += chunk.len
      if last:
        discard upCleanEof.fetchAdd(1)
        res.send(Http200, "got " & $acc[])
  of "/drain":
    # Streaming route that responds immediately WITHOUT reading the body. The
    # received-but-unread body bytes must be credited back to the connection
    # window at stream teardown, or a long-lived connection leaks MAX_DATA.
    res.send(Http200, "ok")
  else:
    res.send(Http404, "nope")

proc streamPred(core: ptr LoopCore, fd: int32, gen: uint32,
                stream: uint32): bool {.gcsafe.} =
  let req = Request(core: core, fd: fd, gen: gen, stream: stream)
  req.path in ["/up", "/drain"] and req.method == HttpPost

withServer(RequestHandler(handler),
           initVortexConfig(numThreads = 1, workerThreads = 2,
                            certFile = certFile, keyFile = keyFile,
                            maxBodySize = 1024 * 1024), streamPred, srv):
  let base = "https://localhost:" & $srv.port

  proc h3curl(args: string): (string, int) = helper.h3curl(h3curlBin, args)

  suite "HTTP/3 streaming route vs a declared content-length (#237)":
    ## A streaming route is handed each chunk as it arrives, so a body that does
    ## not match the content-length it declared must never produce a successful
    ## response. Which layer refuses depends on the shape: nghttp3 fails the
    ## message itself as soon as DATA passes the declared length, the backend
    ## reconciles its own tally in cbBody and at the FIN (#237 / #257), and a
    ## body the client never finishes simply never completes -- so these cases
    ## pin the property that matters on the wire (never a 200) rather than the
    ## layer. curl will not FIN a stream whose Content-Length it has not
    ## satisfied, so two of the three shapes are a client left hanging: -m 2
    ## overrides helper.h3curl's -m 10 to keep the suite quick.
    test "10 bytes under content-length 5 is never answered":
      let (output, rc) = h3curl("-m 2 -o /dev/null -w '%{http_code}' " &
                                "-H 'Content-Length: 5' " &
                                "--data-binary '0123456789' " & base & "/up")
      check rc != 0
      check output != "200"

    test "10 bytes under content-length 64 is never answered":
      let (output, rc) = h3curl("-m 2 -o /dev/null -w '%{http_code}' " &
                                "-H 'Content-Length: 64' " &
                                "--data-binary '0123456789' " & base & "/up")
      check rc != 0
      check output != "200"

    test "no body at all under content-length 5 is never answered":
      let (output, rc) = h3curl("-m 2 -o /dev/null -w '%{http_code}' -X POST " &
                                "-H 'Content-Length: 5' " & base & "/up")
      check rc != 0
      check output != "200"

    test "the server is still healthy after those three":
      check h3curl(base & "/")[0] == "hello h3"

  suite "HTTP/3 (QUIC, via curl)":
    test "GET":
      let (output, rc) = h3curl("-w '|%{http_version}' " & base & "/")
      check rc == 0
      check output == "hello h3|3"

    test "POST echo":
      let (output, rc) = h3curl(
        "-H 'Content-Type: text/plain' -d 'payload h3' " &
        "-w '|%{http_version}' " & base & "/echo")
      check rc == 0
      check output == "payload h3|3"

    test "404":
      let (output, rc) = h3curl("-o /dev/null -w '%{http_code}' " & base & "/x")
      check rc == 0
      check output == "404"

    test "HEAD has no body":
      let (output, rc) = h3curl("-I -w '%{size_download}' " & base & "/")
      check rc == 0
      check "HTTP/3 200" in output
      check output.endsWith("0")

    test "a pending Content-Type yields exactly one content-type on a streamed head":
      let (own, orc) = h3curl("-D - -o /dev/null " & base & "/owndate")
      check orc == 0                      # the application's Date and Server (#432)
      check own.toLowerAscii.count("\ndate:") == 1
      check "server: origin" in own.toLowerAscii
      check own.toLowerAscii.count("\nserver:") == 1
      let (bare, brc) = h3curl("-D - " & base & "/s204")
      check brc == 0                      # a 204 has no body, streamed or not
      check " 204" in bare
      check "content-length" notin bare.toLowerAscii
      check "never" notin bare
      let (output, rc) = h3curl("-D - -o /dev/null " & base & "/pendingct")
      check rc == 0
      check output.toLowerAscii.count("content-type:") == 1
      check "content-type: application/json" in output.toLowerAscii

    test "HEAD over a streamed h3 route without contentLength (#410)":
      let (output, rc) = h3curl("-I -m 5 -w '%{size_download}' " & base & "/stream")
      check rc == 0
      check "HTTP/3 200" in output
      check output.endsWith("0")

    test "large response":
      let (output, rc) = h3curl("-o /dev/null -w '%{size_download}' " & base & "/big")
      check rc == 0
      check output == $bigBody.len

    test "blocking route over h3 (worker respond path)":
      let (output, rc) = h3curl(base & "/slow")
      check rc == 0
      check output == "slow h3 done"

    test "several sequential requests":
      for i in 0 ..< 3:
        check h3curl(base & "/")[0] == "hello h3"

    test "streamed response over h3":
      let (output, rc) = h3curl("-w '|%{http_version}' " & base & "/stream")
      check rc == 0
      check output == "Hello, streamed h3!|3"

    test "large streamed response over h3":
      let (output, rc) = h3curl(
        "-o /dev/null -w '%{size_download}' " & base & "/streambig")
      check rc == 0
      check output == $(64 * 4096)

    test "res.onDrain after every write completes over h3 (#403)":
      let (output, rc) = h3curl(
        "-o /dev/null -w '%{size_download}' " & base & "/ondrain-every")
      check rc == 0
      check output == $(64 * 32 * 1024)

    test "response trailers are emitted over h3 (trailing HEADERS)":
      # curl surfaces h3 trailers by dumping them with the response headers (-D).
      # Before the fix the h3 finish path dropped res.trailers entirely.
      let (output, rc) = h3curl("-D - -o /dev/null -sS " & base & "/trailer")
      check rc == 0
      check "x-checksum: abc123" in output.toLowerAscii

    test "framing fields set as response trailers never reach the wire (#238)":
      # Same shape as the h1/h2 cases in test_trailers.nim. -D dumps the response
      # head and the trailing HEADERS together, and a streamed h3 response
      # declares no content-length of its own, so a content-length anywhere in
      # the dump would be the trailer leaking. curl's own h3 stack drops a
      # content-length trailer as well, so what this case pins on h3 is that the
      # shared predicate keeps te and transfer-encoding out while x-checksum is
      # still delivered: the h2 case in test_trailers.nim is the one that sees a
      # leaked content-length on the wire.
      let (output, rc) = h3curl("-D - -o /dev/null -sS " & base & "/trailerbad")
      check rc == 0
      let dump = output.toLowerAscii
      check "x-checksum: abc" in dump
      check "content-length" notin dump
      check "te: trailers" notin dump
      check "transfer-encoding" notin dump

    test "a mid-stream exception resets the h3 stream (client sees an error)":
      let (_, rc) = h3curl("-o /dev/null " & base & "/boom")
      check rc != 0

    test "a body short of its declared Content-Length resets the stream (#345)":
      # Before the fix, finish() FIN'd the stream cleanly after 5 of the 64 bytes
      # the head declared: a well-formed response that only the client could tell
      # was a lie (its QUIC stack reported a short read, and the server logged
      # nothing). The reset makes it the server's error, which is what curl now
      # names -- so assert the diagnostic, not just the non-zero exit: the short
      # read alone failed the transfer before the fix too. -S shows the error on
      # stderr, which execCmdEx folds into the output.
      let (err, rc) = h3curl("-S -o /dev/null " & base & "/shortlen")
      check rc != 0
      check "reset" in err.toLowerAscii

    test "a body matching its declared Content-Length completes (#345)":
      let (output, rc) = h3curl(base & "/exactlen")
      check rc == 0
      check output == "short"

    test "streamed request body over h3 (DATA -> onBody)":
      let tmp = certDir / "up.bin"
      writeFile(tmp, "u".repeat(300 * 1024))
      let (output, rc) = h3curl("--data-binary @" & tmp & " " & base & "/up")
      check rc == 0
      check output == "got " & $(300 * 1024)

    test "streamed upload beyond both QUIC windows":
      # 9 MiB > 1 MiB stream window AND > 4 MiB connection window, so a completed
      # transfer proves both MAX_STREAM_DATA and MAX_DATA replenish as the handler
      # reads (deliverBody auto-ack), plus the maxBodySize streaming exemption.
      # -m 60 makes a flow-control stall fail (timeout) instead of hanging.
      let big = certDir / "up9.bin"
      let n = 9 * 1024 * 1024
      writeFile(big, "u".repeat(n))
      let (output, rc) = h3curl("-m 60 --data-binary @" & big & " " & base & "/up")
      check rc == 0
      check output == "got " & $n

    test "unread streaming upload does not leak the connection window":
      # Regression for the teardown credit-remainder fix. Ten 512 KiB POSTs to
      # /drain (a streaming route that responds without reading the body) over ONE
      # reused QUIC connection: cumulative 5 MiB > the 4 MiB connection window.
      # Each unread body's bytes must return to MAX_DATA at stream teardown (a
      # clean close, appErr 0) or requests past the 4 MiB mark stall
      # flow-control-blocked. All ten must return 200. Verified to time out
      # (0 codes) with the counter change stashed, and pass with it.
      #
      # Driven with --next (not one multi-URL invocation): --next completes each
      # transfer before the next, so no concurrent unread streams pile up and
      # starve the pump; a single invocation multiplexes all ten at once and
      # deadlocks regardless of the fix. --http3-only/-sk are re-specified per
      # segment because they do not carry across --next (curl would otherwise
      # fall back to h2/TCP and abort on the self-signed cert). num_connects is 1
      # on the first transfer and 0 after, confirming one reused h3 connection.
      # 512 KiB stays under the 1 MiB stream window so each upload completes.
      let drainBody = certDir / "drain.bin"
      writeFile(drainBody, "d".repeat(512 * 1024))
      let seg = "-o /dev/null -w '%{http_code}\\n' --data-binary @" & drainBody &
        " " & base & "/drain"
      var args = "-m 30 " & seg
      for i in 1 ..< 10:
        args &= " --next -sk --http3-only -m 30 " & seg
      let (output, rc) = h3curl(args)
      check rc == 0
      let codes = output.splitLines()
      check codes.len == 10
      for c in codes:
        check c == "200"

    test "a streaming upload matching its content-length still dispatches":
      # The dispatch guard the ready-list consumer applies (a stream the backend
      # reset for a malformed length stays in the table so its flow-control
      # credit can be returned, and must not be handed to a handler afterwards,
      # #237) must not cost the normal case its dispatch or its clean EOF.
      upDispatched.store(0); upCleanEof.store(0)
      let (output, rc) = h3curl(
        "-H 'Content-Length: 10' --data-binary '0123456789' " & base & "/up")
      check rc == 0
      check output == "got 10"
      check upDispatched.load() == 1
      check upCleanEof.load() == 1

    test "remoteAddress reports the QUIC peer IP":
      # Over h3 the peer address comes from ngtcp2 (the connection path's remote
      # sockaddr), reported at accept; it must be a loopback here (empty allowed
      # only defensively for a stale handle).
      let (output, rc) = h3curl(base & "/whoami")
      check rc == 0
      check output in ["", "127.0.0.1", "::1"]
      # A client of either family reads the same as over TCP: an IPv4 one is not
      # `::ffff:127.0.0.1` for coming in on a dual-stack socket (#432).
      for version in ["--http3-only", "--http1.1"]:
        let (v4, rc4) = execCmdEx(h3curlBin & " -sk4 -m 5 " & version & " " & base & "/whoami")
        check rc4 == 0
        check v4.strip == "127.0.0.1"

    test "large file streams over h3 (full body)":
      let (output, rc) = h3curl("-o /dev/null -w '%{size_download}' " & base & "/bigfile")
      check rc == 0
      check output == "1048576"

    test "responses that end each other do not nest":
      let (output, rc) = h3curl("-Z --parallel-immediate " & base &
        "/chain[1-" & $chainLen & "]")
      check rc == 0
      check output.count("chained") == chainLen
      check nested.load <= maxCallDepth + 1      # the first is the handler's own

    test "a Defect in the destructor of an onDrain capture does not end the response":
      let (body, rc) = h3curl("-m 10 " & base & "/bomb")
      check rc == 0
      check body == "whole"

    test "what is sent as the last thing of a loop pass does not wait":
      # The answer is given when the loop frees the onDisconnect of another
      # request. Nothing else wakes it then for up to a second, so the client of
      # that request, over TCP, must stay silent. The best of three, as a slow
      # machine takes its time.
      var best = initDuration(seconds = 60)
      for i in 1 .. 3:
        let before = holds.load
        let p = startProcess(h3curlBin, args = ["-sk", "--http3-only", "-m", "10",
                                                base & "/held"])
        for _ in 1 .. 1000:
          if holds.load > before: break
          sleep 5
        check holds.load == before + 1
        let other = connectTls(srv.port)
        sleep 50                          # its handshake is done with
        let at = getMonoTime()
        other.send "GET /answer-held HTTP/1.1\r\nHost: x\r\n\r\n"
        check p.outputStream.readAll == "from a destructor"
        best = min(best, getMonoTime() - at)
        check p.waitForExit == 0
        p.close()
        other.close()
      check best < initDuration(milliseconds = 500)

    test "alt-svc advertised on h1/h2":
      let (output, rc) = execCmdEx(
        "curl -skI -m 5 " & base & "/")
      check rc == 0
      check ("h3=\":" & $srv.port & "\"") in output

suite "HTTP/3 on a multi-threaded server (#357)":
  ## Every loop thread builds its own QUIC engine, and vq_engine_new used to run
  ## the ngtcp2 ossl backend's once-per-process initializer on each of them,
  ## concurrently. That initializer is documented as once-per-process and is not
  ## thread safe. The race itself cannot be provoked on demand (the once-only
  ## invariant is pinned white-box in tests/test_h3_tls_ctx.nim); what this
  ## covers is that a server with several loops starts and answers h3 on
  ## whichever loop the kernel's SO_REUSEPORT hash hands each connection to.
  test "four loops all start and serve h3":
    var srv = newVortex(RequestHandler(handler),
      initVortexConfig(numThreads = 4, workerThreads = 2, certFile = certFile,
                       keyFile = keyFile, maxBodySize = 1024 * 1024)).start(0)
    defer: srv.close()
    let multiBase = "https://localhost:" & $srv.port
    for i in 0 ..< 12:
      let (output, rc) = helper.h3curl(h3curlBin,
        "-w '|%{http_version}' " & multiBase & "/")
      check rc == 0
      check output == "hello h3|3"

removeDir(certDir)
echo "server shut down cleanly"
