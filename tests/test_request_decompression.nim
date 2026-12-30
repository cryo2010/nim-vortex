## Inbound request-body decompression (settings.decompressRequest): a gzip/br/zstd
## request body is transparently decoded into req.body, bounded by maxBodySize
## so a decompression bomb is rejected with 413 (corrupt -> 400). Run via
## `nimble testreqdecomp`; skips under a build without a compression flag.

# The test body after the compile-time skip below is intentionally unreachable
# when the flags are absent (the SKIP path quits).
{.warning[UnreachableCode]: off.}

when not defined(httpGzip) and not defined(httpBrotli) and not defined(httpZstd):
  echo "SKIP: request decompression needs -d:httpGzip, -d:httpBrotli and/or -d:httpZstd"
  quit 0

import std/[unittest, os, osproc, strutils, httpcore, net]
import vortex/[settings, request, server, routing]
import ./helper
when defined(httpGzip): import vortex/gzip
when defined(httpBrotli): import vortex/brotli
when defined(httpZstd): import vortex/zstd

let curlBin = requireCurl()

const maxBody = 1_000_000
proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.body)

let routes = newRouter()
routes.post("/echo", handler)
routes.post("/echo/raised", handler, maxBodySize = 6_000_000)
routes.post("/echo/lowered", handler, maxBodySize = 1000)
var srv = newVortex(routes.toHandler, initVortexConfig(numThreads = 1,
  decompressRequest = true, maxBodySize = maxBody), routes.streamPredicate).start(0)
let base = "http://127.0.0.1:" & $srv.port
let tmp = getTempDir() / "vortex_reqdecomp_" & $getCurrentProcessId()
createDir(tmp)

proc post(h2: bool, enc, file: string, path = "/echo"): (int, string) =
  ## POST the file as the body with Content-Encoding: enc; return (status, body).
  let bodyf = tmp / "resp.bin"
  let proto = if h2: " --http2-prior-knowledge" else: ""
  let (outp, rc) = execCmdEx(curlBin & " -s" & proto & " -o " & bodyf &
    " -w '%{http_code}' --data-binary @" & file &
    " -H 'Content-Encoding: " & enc & "' -H 'Content-Type: text/plain' " &
    base & path)
  check rc == 0
  (parseInt(outp.strip), readFile(bodyf))

let expected = "the quick brown fox. ".repeat(300)   # ~6 KB, well under the cap
let bomb = "A".repeat(5_000_000)                      # decodes to 5 MB > cap

# Write compressed request bodies with vortex's own encoders.
var encs: seq[string]
when defined(httpGzip):
  writeFile(tmp / "ok.gzip", gzip(expected))
  writeFile(tmp / "bomb.gzip", gzip(bomb))
  encs.add "gzip"
when defined(httpBrotli):
  writeFile(tmp / "ok.br", brotli(expected))
  writeFile(tmp / "bomb.br", brotli(bomb))
  encs.add "br"
when defined(httpZstd):
  writeFile(tmp / "ok.zstd", zstd(expected))
  writeFile(tmp / "bomb.zstd", zstd(bomb))
  encs.add "zstd"

suite "request-body decompression":
  for enc in encs:
    test "HTTP/1.1 " & enc & " body is decoded into req.body":
      let (status, body) = post(false, enc, tmp / ("ok." & enc))
      check status == 200
      check body == expected                      # server echoed the decoded body

    test "HTTP/2 (h2c) " & enc & " body is decoded":
      let (status, body) = post(true, enc, tmp / ("ok." & enc))
      check status == 200
      check body == expected

    test "decompression bomb over the cap -> 413 (" & enc & ")":
      let (status, _) = post(false, enc, tmp / ("bomb." & enc))
      check status == 413

    test "a route's own maxBodySize bounds the decoded size (" & enc & ", #429)":
      for h2 in [false, true]:
        let (status, body) = post(h2, enc, tmp / ("bomb." & enc), "/echo/raised")
        check status == 200
        check body.len == bomb.len
        check getFileSize(tmp / ("ok." & enc)) < 1000     # only decoded over it
        check post(h2, enc, tmp / ("ok." & enc), "/echo/lowered")[0] == 413

    test "nothing may follow the end of the " & enc & " body (#459)":
      let good = readFile(tmp / ("ok." & enc))
      for junk in ["\0", "junk", "\x1f", "\x1f\x8b", "\x28\xb5\x2f\xfd",
                   good[0 .. ^2]]:
        writeFile(tmp / "junk", good & junk)
        for h2 in [false, true]:
          check post(h2, enc, tmp / "junk")[0] == 400

    if enc != "br":                      # it has no such thing
      proc pack(data: string): string =
        when defined(httpGzip):
          if enc == "gzip": return gzip(data)
        when defined(httpZstd):
          if enc == "zstd": return zstd(data)

      test "all members of a " & enc & " body are decoded (#459)":
        writeFile(tmp / "many", pack("first ") & pack("") & pack(expected) &
                                pack("") & pack(" last") & pack(""))
        for h2 in [false, true]:
          let (status, body) = post(h2, enc, tmp / "many")
          check status == 200
          check body == "first " & expected & " last"

      test "maxBodySize bounds the members of a " & enc & " body together (#459)":
        let half = 'x'.repeat(maxBody div 2)
        writeFile(tmp / "full", pack(half) & pack(half) & pack("") & pack(""))
        check post(false, enc, tmp / "full") == (200, half & half)
        writeFile(tmp / "over", pack(half) & pack(half) & pack("x"))
        check post(false, enc, tmp / "over")[0] == 413
        writeFile(tmp / "bombs", pack(half).repeat(500))
        check post(false, enc, tmp / "bombs")[0] == 413

      test "the number of " & enc & " members is bounded (#459)":
        const most = 1000 + maxBody div (16 * 1024)
        for one in [pack(""), pack("x")]:
          for (n, want) in {most: 200, most + 1: 400, maxBody div one.len: 400}:
            checkpoint $n & " of " & $one.len & " bytes"
            writeFile(tmp / "tiny", one.repeat(n))
            for h2 in [false, true]:
              let (status, body) = post(h2, enc, tmp / "tiny")
              check status == want
              if want == 200: check body.len == (if one == pack(""): 0 else: n)

      test "a " & enc & " body in blocks of 64 KiB, as bgzip makes them (#459)":
        var blocks, whole = ""
        for i in 0 ..< maxBody div (64 * 1024):
          let part = repeat(char(ord('a') + i mod 26), 64 * 1024)
          blocks.add pack(part)
          whole.add part
        writeFile(tmp / "blocks", blocks & pack(""))
        check post(false, enc, tmp / "blocks") == (200, whole)

  test "a route's own maxBodySize bounds the decoded size over HTTP/3 (#429)":
    let h3 = findH3Curl()
    if h3.len > 0:
      let (certFile, keyFile) = makeCertPair("vortex_reqdecomp_h3_")
      withServer(routes.toHandler, initVortexConfig(numThreads = 1,
          decompressRequest = true, maxBodySize = maxBody, certFile = certFile,
          keyFile = keyFile), routes.streamPredicate, tls):
        proc send(enc, file, path: string): string =
          execCmdEx(h3 & " -sk -m 20 --http3-only -o " & tmp / "h3.bin" &
            " -w '%{http_code}' --data-binary @" & tmp / (file & "." & enc) &
            " -H 'Content-Encoding: " & enc & "' https://localhost:" &
            $tls.port & path).output.strip
        for enc in encs:
          check send(enc, "ok", "/echo") == "200"
          check readFile(tmp / "h3.bin") == expected
          check send(enc, "bomb", "/echo") == "413"
          check send(enc, "ok", "/echo/lowered") == "413"
          check send(enc, "bomb", "/echo/raised") == "200"
          check getFileSize(tmp / "h3.bin") == bomb.len
      removeDir(certFile.parentDir)

  test "a streaming route gets the encoded bytes, on every protocol":
    # Dispatched before its body, so there is nothing to decode at that point:
    # a head that arrived ahead of the body used to be refused with a 400.
    when defined(httpGzip):
      let wire = gzip(expected)
      proc up(req: Request, res: Response) {.gcsafe.} =
        var got = ""
        req.stream(chunk, last):
          for ch in chunk: got.add ch
          if last: res.send(Http200, got)
      var rt = newRouter()
      rt.post("/up", up, streaming = true)
      let (certFile, keyFile) = makeCertPair("vortex_reqdecomp_tls_")
      withServer(rt.toHandler, initVortexConfig(numThreads = 1,
          decompressRequest = true, certFile = certFile, keyFile = keyFile),
          rt.streamPredicate, tls):
        for proto in ["--http1.1", "--http2", "--http3-only"]:
          let bin = if proto == "--http3-only": findH3Curl() else: curlBin
          if bin.len == 0: continue
          let (_, rc) = execCmdEx(bin & " -sk -m 20 " & proto & " -o " &
            tmp / "stream.bin" & " --data-binary @" & tmp / "ok.gzip" &
            " -H 'Content-Encoding: gzip' https://localhost:" & $tls.port & "/up")
          check rc == 0
          check readFile(tmp / "stream.bin") == wire
      withServer(rt.toHandler, initVortexConfig(numThreads = 1,
          decompressRequest = true), rt.streamPredicate, plain):
        # The head alone, part of the body, and everything in one read.
        for first in [0, 10, wire.len]:
          let s = connectTimeout(plain.port, 5000)
          s.send("POST /up HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\n" &
                 "Content-Length: " & $wire.len & "\r\n\r\n" & wire[0 ..< first])
          if first < wire.len:
            sleep(100)
            s.send(wire[first .. ^1])
          let r = s.readHttpResponse(5000)
          check r.head.startsWith("HTTP/1.1 200")
          check r.body == wire
          s.close()
      removeDir(certFile.parentDir)

  test "corrupt gzip body -> 400":
    when defined(httpGzip):
      writeFile(tmp / "bad.gzip", "this is not a gzip stream at all")
      let (status, _) = post(false, "gzip", tmp / "bad.gzip")
      check status == 400

  test "corrupt zstd body -> 400":
    when defined(httpZstd):
      writeFile(tmp / "bad.zstd", "this is not a zstd stream at all")
      let (status, _) = post(false, "zstd", tmp / "bad.zstd")
      check status == 400

srv.close()
removeDir(tmp)
echo "request decompression ok"
