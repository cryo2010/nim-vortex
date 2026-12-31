## A malformed HTTP/3 request is an error of its stream (RFC 9114 4.1.2, #465). To
## nghttp3 it is one of the connection, which took every other request with it.

import std/[unittest, httpcore, os, strutils, atomics, random, sequtils]
import vortex
import ./helper

when not defined(plainHttp):
  import ./h3client
  let certs = makeCertPair("vortex_h3_malformed_")
  const
    messageError = 0x010e
    incomplete = 0x010d
  var completed, others, errors, ends, cleanEnds, pieces: Atomic[int]

  let app = newVortex()
  app.get("/", proc (req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "ok"))
  app.get("/slow", proc (req: Request, res: Response) {.gcsafe.} =
    req.blocking:
      sleep 300
      res.send(Http200, "slow"))
  app.post("/echo", proc (req: Request, res: Response) {.gcsafe.} =
    var t = ""
    for (n, v) in req.trailers: t.add n & "=" & v & ";"
    res.send(Http200, req.body & "|" & t))
  proc stream(req: Request, res: Response) {.gcsafe.} =
    req.onBody(proc (chunk: openArray[char], last: bool) {.gcsafe.} =
      pieces.atomicInc chunk.len
      if last:
        ends.atomicInc
        if req.bodyComplete:
          cleanEnds.atomicInc
          res.send(Http200, "all"))
  app.post("/stream", stream, streaming = true)
  proc early(req: Request, res: Response) {.gcsafe.} =
    res.send(Http200, "early")
  app.post("/early", early, streaming = true)

  var config = initVortexConfig(numThreads = 1, workerThreads = 1,
                                certFile = certs.cert, keyFile = certs.key,
                                maxResetStreams = 100_000)
  config.onComplete = proc (info: RequestInfo) {.gcsafe.} =
    if info.outcome == RequestOutcome.Completed: completed.atomicInc
    else: others.atomicInc
  config.onError = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
    errors.atomicInc
  var srv = app.start(0, config = config)
  let port = int(srv.port)
  # A client that leaves without acknowledging its last answer has that request
  # reported much later, so only the tests that wait for the reports use `srv`.
  config.onComplete = nil
  var uncounted = app.start(0, config = config)
  let uncountedPort = int(uncounted.port)

  let good = request("GET", "/")
  proc without(name: string): Fields = good.filterIt(it[0] != name)
  proc changed(name, value: string): Fields =
    good.mapIt(if it[0] == name: (name, value) else: it)

  let badHeads = {
    "no :path": without(":path"),
    "no :method": without(":method"),
    "no :scheme": without(":scheme"),
    "no authority": without(":authority"),
    "two :path": good & @[(":path", "/")],
    "a pseudo-header after a field": @[("a", "b")] & good,
    "an unknown pseudo-header": good & @[(":x", "y")],
    ":status": good & @[(":status", "200")],
    ":protocol on GET": good & @[(":protocol", "websocket")],
    "a plain CONNECT": @[(":method", "CONNECT"), (":authority", "a:1")],
    "an empty path": changed(":path", ""),
    "a path with a space": changed(":path", "/a b"),
    "a path with a tab": changed(":path", "/a\tb"),
    "a path without its slash": changed(":path", "a"),
    "an empty authority": changed(":authority", ""),
    "userinfo in the authority": changed(":authority", "u@localhost"),
    "a port that is none": changed(":authority", "localhost:x"),
    "a scheme that is none": changed(":scheme", "1https"),
    "a method that is no token": changed(":method", "G T"),
    "two hosts": good & @[("host", "a"), ("host", "a")],
    "a host other than the authority": good & @[("host", "other")],
    "an empty host": good & @[("host", "")],
    "an uppercase name": good & @[("X-A", "b")],
    "a space in a name": good & @[("x a", "b")],
    "no name": good & @[("", "b")],
    "CR LF in a value": good & @[("a", "b\r\nc: d")],
    "NUL in a value": good & @[("a", "b\0c")],
    "a control byte in a value": good & @[("a", "b\x01c")],
    "connection": good & @[("connection", "close")],
    "transfer-encoding": good & @[("transfer-encoding", "chunked")],
    "te: gzip": good & @[("te", "gzip")],
    "two lengths": good & @[("content-length", "0"), ("content-length", "0")],
    "a length that is no number": good & @[("content-length", "+0")],
    "a length no stream can hold": good & @[("content-length", $(1'i64 shl 62))],
    "a length with no body": good & @[("content-length", "3")]}

  proc zero() =
    for v in [addr completed, addr others, addr errors, addr ends,
              addr cleanEnds, addr pieces]: v[].store 0

  template beside(bytes: string, code: int, fin = true) =
    ## Send `bytes` as a request next to a good one. It is reset with `code`; the
    ## other is answered and the connection stays.
    block:
      zero()
      let c = h3Connect(port)
      check c.get("/").body == "ok"
      let slow = c.start(headers(request("GET", "/slow")))
      let bad = c.start(bytes, fin)
      let got = c.finish(bad)
      check got.reset == code
      check got.status == 0
      check c.finish(slow).body == "slow"
      check c.closed == -1
      check c.get("/").body == "ok"
      # A response is complete once the client has acknowledged it, which this one
      # does only while it is driven.
      let told = c.waitFor(10, completed.load == 3 and others.load == 1)
      checkpoint $completed.load & " completed, " & $others.load & " not"
      check told
      c.close()
      check errors.load == 0

  suite "a malformed HTTP/3 request":
    for (what, fields) in badHeads:
      test what:
        beside(headers(fields), messageError)

    test "an unknown method is answered 501 (#572)":
      let c = h3Connect(uncountedPort)
      let slow = c.start(headers(request("GET", "/slow")))
      for verb in ["PURGE", "delete", "M-SEARCH", "!#$%&'*+-.^_`|~9"]:
        checkpoint verb
        for body in ["", data("a body")]:
          let got = c.finish(c.start(headers(request(verb, "/echo")) & body))
          check got.status == 501
          check got.body == "501 Not Implemented"
          check c.closed == -1
      check c.finish(slow).body == "slow"
      check c.get("/").body == "ok"
      c.close()

    test "an empty header section":
      beside(frame(1, ""), messageError)

    test "a stream that ends with no request":
      beside("", incomplete)
      beside(frame(0x21, "abc"), incomplete)      # a reserved frame

    test "in small pieces, the server reads the same":
      let c = h3Connect(uncountedPort)
      let bytes = headers(request("POST", "/echo", {"content-length": "5"})) &
        frame(0x21, "skip") & data("he") & data("") & data("llo") &
        headers({"t": "1"})
      let id = c.open()
      for i, ch in bytes:
        c.send(id, $ch, i == bytes.high)
        c.poll(1)
      check c.finish(id).body == "hello|t=1;"
      let bad = c.open()
      for ch in headers(good & @[("connection", "close")]):
        c.send(bad, $ch)
        c.poll(1)
      check c.finish(bad).reset == messageError
      check c.get("/").body == "ok"
      c.close()

    test "a body shorter or longer than its content-length":
      for path in ["/echo", "/stream"]:
        let head = headers(request("POST", path, {"content-length": "5"}))
        beside(head & data("1234"), messageError)
        beside(head & data("12345") & data("6"), messageError)
        # Past the length, before the end: not one byte of that frame counts.
        beside(head & data("123456"), messageError, fin = false)
        check pieces.load == 0
        check cleanEnds.load == 0

    test "a streaming handler learns that its body is broken":
      zero()
      let c = h3Connect(uncountedPort)
      let id = c.start(headers(request("POST", "/stream",
        {"content-length": "5"})) & data("12"), fin = false)
      check c.waitFor(5, pieces.load == 2)
      c.send(id, data("3"), fin = true)
      check c.finish(id).reset == messageError
      check c.waitFor(5, ends.load == 1)
      check cleanEnds.load == 0
      check c.get("/").body == "ok"
      c.close()

    test "malformed trailers":
      for t in [@[(":path", "/")], @[("content-length", "3")], @[("te", "gzip")],
                @[("X", "y")], @[("a", "b\r\n")], @[("host", "a")]]:
        beside(headers(request("POST", "/echo")) & data("abc") & headers(t),
               messageError)

    test "a body that goes on after an early answer":
      let c = h3Connect(uncountedPort)
      let id = c.start(headers(request("POST", "/early",
        {"content-length": "3"})) & data("a"), fin = false)
      check c.waitFor(5, c.answer(id).ended)
      check c.answer(id).body == "early"
      c.send(id, data("too much"), fin = true)
      check c.get("/").body == "ok"
      check c.closed == -1
      c.close()

    test "what is an error of the connection still is one":
      for (bytes, code) in {data("x"): 0x0105,                # DATA first
                            headers(good) & frame(4, ""): 0x0105,   # SETTINGS
                            headers(good) & headers({"a": "b"}) & data("x"): 0x0105,
                            headers(good) & headers({"a": "b"}) &
                              headers({"a": "b"}): 0x0105,
                            "\x01\x05ab": 0x0106,             # cut short
                            frame(1, "\0\0\xff\xff\xff"): 0x0200}:   # QPACK
        checkpoint bytes.escape
        let c = h3Connect(uncountedPort)
        discard c.start(bytes)
        check c.waitFor(5, c.closed != -1)
        check c.closed == code
        c.close()

    test "random heads never cost the connection":
      # What the server lets pass to nghttp3 must pass there as well.
      var rng = initRand(12)
      let names = [":method", ":scheme", ":authority", ":path", ":protocol",
                   ":status", "host", "te", "content-length", "connection",
                   "priority", "cookie", "x", "", "x y", "trailer", "upgrade"]
      let values = ["GET", "POST", "CONNECT", "OPTIONS", "HEAD", "https", "http",
                    "ftp", "localhost", "a:1", "/", "/x?y=z", "*", "websocket",
                    "trailers", "0", "3", "", " ", "\x7f", "\x80\xff", "\"", "@",
                    "u=1", "u=9,,", "[::1]", "a\\b", "#", "/\xc3\xa9", "007", "/a\tb", "\t"]
      var answered = 0
      let c = h3Connect(uncountedPort)
      for round in 1 .. 1500:
        var f = good
        for _ in 0 ..< rng.rand(1 .. 3):
          let field = (rng.sample(names), rng.sample(values))
          case rng.rand(5)
          of 0: f[rng.rand(f.high)] = field
          of 1: f.insert(field, rng.rand(f.len))
          of 2: f.delete(rng.rand(f.high))
          else: f.add field
          if f.len == 0: f = good
        var bytes = headers(f)
        if rng.rand(3) == 0: bytes.add data("abc")
        if rng.rand(3) == 0:
          bytes.add headers({rng.sample(names): rng.sample(values)})
        let got = c.finish(c.start(bytes))
        if got.status != 0: inc answered
        else: check got.reset == messageError
        if c.closed != -1:
          checkpoint f.join(" ").escape
          check c.closed == -1
          break
      check answered > 50           # so both kinds were tried
      c.close()

    test "no byte anywhere costs the connection (#513)":
      # Ours and nghttp3's idea of what each field may hold, compared over all bytes:
      # what we let pass and it does not ends the connection.
      let socket = connectWs("/")
      let heads = {
        ":method": (good, "GET"), ":scheme": (good, "https"),
        ":authority": (good, "localhost"), ":path": (good, "/ab"),
        ":protocol": (socket, "websocket"), "host": (good, "localhost"),
        "te": (good, "trailers"), "priority": (good, "u=1"),
        "content-length": (good, "0"), "cookie": (good, "a=b"), "x": (good, "y")}
      let c = h3Connect(port)
      var refused, passed = 0
      proc alone(what: string, bytes: string) =
        let got = c.finish(c.start(bytes))
        if got.reset == -1: inc passed else: inc refused
        if c.closed != -1: checkpoint what
        require c.closed == -1
      for b in char.low .. char.high:
        for (name, usual) in heads:
          let (head, value) = usual
          for changed in [$b, b & value, value & b, value[0] & b & value[1 .. ^1]]:
            let f = head.filterIt(it[0] != name)
            let field = (name, changed)
            alone(name & " " & changed.escape,
                  headers(if name[0] == ':': field & f else: f & field))
        for name in [$b, "a" & b, b & "a", "a" & b & "c"]:
          alone("name " & name.escape, headers(good & (name, "v")))
          alone("trailer " & name.escape,
                headers(request("POST", "/echo")) & data("a") & headers({name: "v"}))
        for value in [$b, "a" & b, b & "a"]:
          alone("trailer value " & value.escape,
                headers(request("POST", "/echo")) & data("a") & headers({"x": value}))
      check passed > 1000
      check refused > 1000
      c.close()

  srv.close()
  uncounted.close()
