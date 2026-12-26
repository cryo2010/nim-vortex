## `res.sendFile` over HTTP/1.1, HTTP/2 and HTTP/3 (one TLS server, a curl that
## speaks all three): the content type of small and streamed files (#428).

import std/[unittest, os, osproc, net, strutils, sequtils]
import vortex/[settings, request, server, routing, staticfiles]
import ./helper

let curlBin = requireH3Curl()
let certs = makeCertPair("vortex_send_file_cert_")
let dir = getTempDir() / "vortex_send_file_" & $getCurrentProcessId()
removeDir(dir)
createDir(dir)

const
  small = "0123456789"
  bigLen = 3 * 1024 * 1024          # streamed: many chunk reads
let big = "0123456789ABCDEF".repeat(bigLen div 16)

for ext in ["m3u8", "ts", "m4s"]: writeFile(dir / "small." & ext, small)
writeFile(dir / "blob", small)
writeFile(dir / "bigblob", big)
writeFile(dir / "big.ts", big)

proc serveOne(path: string, opts: StaticOptions): RequestHandler =
  proc (req: Request, res: Response) {.gcsafe.} = res.sendFile(path, opts)

let rt = newRouter()
rt.get("/files/*", staticHandler(dir))
let manifest = staticOptions(contentType = "application/vnd.test.v1+json")
rt.get("/typed/small", serveOne(dir / "blob", manifest))
rt.get("/typed/big", serveOne(dir / "bigblob", manifest))
rt.get("/typed/dir/*", staticHandler(dir, manifest))

type Got = tuple[status: int, headers: seq[(string, string)], body: string]

const protos = ["--http1.1", "--http2", "--http3-only"]

proc fetch(port: Port, proto, path: string, args = ""): Got =
  ## One request; `status` 0 when curl failed. The final response's headers.
  let hf = dir / ".." / "vortex_sf_h_" & $getCurrentProcessId()
  let bf = dir / ".." / "vortex_sf_b_" & $getCurrentProcessId()
  removeFile(bf)
  let (outp, rc) = execCmdEx(curlBin & " -sk -m 20 " & proto & " -D " & hf &
    " -o " & bf & " -w '%{http_code}' " & args & " https://localhost:" &
    $port & path)
  if rc != 0: return
  result.status = parseInt(outp.strip)
  for line in readFile(hf).splitLines:
    let c = line.find(':', 1)
    if c > 0: result.headers.add (line[0 ..< c].toLowerAscii, line[c+1 .. ^1].strip)
  if fileExists(bf): result.body = readFile(bf)
  removeFile(hf); removeFile(bf)

proc header(g: Got, name: string): string =
  let hits = g.headers.filterIt(it[0] == name)
  if hits.len == 1: hits[0][1] else: "<" & $hits.len & " values>"

let cfg = initVortexConfig(numThreads = 1, workerThreads = 2,
                           certFile = certs.cert, keyFile = certs.key)

suite "sendFile content type (#428)":
  withServer(rt.toHandler, cfg, srv):
    for proto in protos:
      test "HLS files have their media types " & proto:
        for (ext, mime) in {"m3u8": "application/vnd.apple.mpegurl",
                            "ts": "video/mp2t", "m4s": "video/iso.segment"}:
          let g = fetch(srv.port, proto, "/files/small." & ext)
          check g.status == 200
          check g.header("content-type") == mime
          check g.body == small
        let g = fetch(srv.port, proto, "/files/big.ts")
        check g.header("content-type") == "video/mp2t"
        check g.body == big

      test "StaticOptions.contentType, small, streamed, range and HEAD " & proto:
        const want = "application/vnd.test.v1+json"
        for path in ["/typed/small", "/typed/big", "/typed/dir/small.ts"]:
          let g = fetch(srv.port, proto, path)
          check g.status == 200
          check g.header("content-type") == want
          check g.body == (if path == "/typed/big": big else: small)
          let head = fetch(srv.port, proto, path, "-I")
          check head.status == 200
          check head.header("content-type") == want
          let part = fetch(srv.port, proto, path, "-r 2-5")
          check part.status == 206
          check part.header("content-type") == want
          check part.body == "2345"
        let bigPart = fetch(srv.port, proto, "/typed/big", "-r 1-")
        check bigPart.status == 206
        check bigPart.header("content-type") == want
        check bigPart.body == big[1 .. ^1]

removeDir(dir)
removeDir(certs.cert.parentDir)
echo "send file ok"
