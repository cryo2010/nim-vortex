## A field section larger than maxHeaderSize refuses its own request, at once, on
## HTTP/2 and HTTP/3; the connection and its other requests go on (#466).

import std/[unittest, httpcore, os, strutils]
import vortex
import ./helper
import ./h2client except request
import vortex/http2/frames

let certs = makeCertPair("vortex_section_size_")

let app = newVortex()
app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "ok"))
app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
  req.blocking:
    sleep 300
    res.send(Http200, "slow"))
app.post("/echo", proc (req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.body & $req.trailers.len))

proc cfg(tls: bool): VortexConfig =
  result = initVortexConfig(numThreads = 1, workerThreads = 1)
  if tls:
    result.certFile = certs.cert
    result.keyFile = certs.key

proc big(n: int): (string, string) = ("a", repeat('x', n))

suite "maxHeaderSize on HTTP/2":
  var srv = app.start(0, config = cfg(false))

  proc head(meth, path: string): seq[(string, string)] =
    @[(":method", meth), (":scheme", "http"), (":authority", "localhost"),
      (":path", path)]

  test "a head over it":
    var c = newH2TestConn(srv.port)
    var f = ""
    f.addRequest(1, head("GET", "/slow"), endStream = true)
    f.addRequest(3, head("GET", "/") & big(16_300), endStream = true)
    # The table the refused request changed is the one the next is read with.
    var bomb = ""
    bomb.addIndexedLiteral("a", repeat('x', 3000))
    for _ in 1 .. 10: bomb.addDynamicIndex()
    f.addRawHeaders(5, bomb, flagEndHeaders or flagEndStream)
    f.addRequest(7, head("GET", "/"), endStream = true)
    c.sendAll(f)
    let fs = c.readFrames(5000, until = proc(fs: seq[Frame]): bool =
      fs.hasResponse(1) and fs.hasResponse(7))
    check fs.rstError(3) == int(errEnhanceYourCalm)
    check fs.rstError(5) == int(errEnhanceYourCalm)
    check fs.hasResponse(1)
    check fs.hasResponse(7)
    check fs.goawayError() < 0
    c.close()

  srv.close()

when not defined(plainHttp):
  import ./h3client

  suite "maxHeaderSize on HTTP/3":
    const excessive = 0x0107
    var srv = app.start(0, config = cfg(true))
    let port = int(srv.port)

    template refused(bytes: string) =
      block:
        let c = h3Connect(port)
        let slow = c.start(headers(request("GET", "/slow")))
        let id = c.start(bytes)
        # At once: before the slow one is done.
        check c.finish(id).reset == excessive
        check not c.answer(slow).ended
        check c.finish(slow).body == "slow"
        check c.get("/").body == "ok"
        check c.closed == -1
        c.close()

    test "a head over it":
      for n in [16_300, 20_000, 60_000, 70_000, 200_000]:
        checkpoint $n
        refused(headers(request("GET", "/", {"a": repeat('x', n)})))

    test "a head just within it":
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      check c.finish(c.start(headers(request("GET", "/",
        {"a": repeat('x', 16_000)})))).body == "ok"
      c.close()

    test "trailers over it":
      for n in [16_384, 20_000, 70_000]:
        refused(headers(request("POST", "/echo")) & data("abc") &
                headers({"a": repeat('x', n)}))

    test "it does not wait for the rest":
      let c = h3Connect(port)
      let id = c.start("\x01\x80\x00\x80\x00", fin = false)    # 32 KiB to come
      check c.waitFor(3, c.answer(id).reset == excessive)
      check c.get("/").body == "ok"
      c.close()

    test "a name that nghttp3 will not decode":
      for f in [repeat('n', 257), repeat('n', 5000)]:
        refused(headers(request("GET", "/", {f: "v"})))
      # Huffman coded, 200 bytes that may stand for 320.
      refused(frame(1, section(request("GET", "/")) & "\x2f\xc1\x01" &
                    repeat('\x18', 200) & "\x01v"))
      let c = h3Connect(port)
      check c.finish(c.start(headers(request("GET", "/",
        {repeat('n', 256): "v"})))).body == "ok"
      c.close()

    test "a small section that stands for a large one":
      # One entry of the dynamic table, named a thousand times.
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      let value = repeat('x', 3000)
      c.send(c.openUni(), "\x02" & "\x3f\xe1\x1f" &                 # capacity 4096
                "\x41a" & "\x7f\xb9\x16" & value)
      c.settle(200)
      let one = "\x02\x00" & "\x80"        # insert count 1, base 1, entry 0
      check c.finish(c.start(frame(1, "\x02\x00" &
        section(request("GET", "/"))[2 .. ^1] & "\x80"))).body == "ok"
      let id = c.start(frame(1, one & repeat('\x80', 1000)))
      check c.finish(id).reset == excessive
      # Both decoders still have the entry.
      check c.finish(c.start(frame(1, "\x02\x00" &
        section(request("GET", "/"))[2 .. ^1] & "\x80"))).body == "ok"
      check c.closed == -1
      c.close()

    srv.close()

  test "a larger maxHeaderSize admits larger heads on HTTP/3":
    var config = cfg(true)
    config.maxHeaderSize = 100_000
    var wide = app.start(0, config = config)
    let c = h3Connect(int(wide.port))
    for n in [20_000, 60_000]:
      check c.finish(c.start(headers(request("GET", "/",
        {"a": repeat('x', n)})))).body == "ok"
    # Longer than nghttp3 decodes, so refused below the limit.
    check c.finish(c.start(headers(request("GET", "/",
      {"a": repeat('x', 70_000)})))).reset == 0x0107
    check c.get("/").body == "ok"
    c.close()
    wide.close()
