## The suites are built with ORC. This is all that is checked of `--mm:refc`: a
## program built with it compiles, serves a request and drops its server.

import std/[os, osproc, unittest]

const program = """
import std/httpclient except Response
import vortex/[settings, server, request]
proc hello(req: Request, res: Response) {.gcsafe.} = res.send(Http200, "hi")
proc run() =
  let v = newVortex(RequestHandler(hello), initVortexConfig(numThreads = 1))
  v.start(0)
  let c = newHttpClient()
  doAssert c.getContent("http://127.0.0.1:" & $v.port.int) == "hi"
  c.close()
  v.close()
run()
GC_fullCollect()
echo "refc ok"
"""

suite "--mm:refc":
  test "a server compiles, serves and is dropped":
    let dir = getTempDir() / ("vortex_refc_" & $getCurrentProcessId())
    createDir dir
    writeFile(dir / "prog.nim", program)
    let src = currentSourcePath().parentDir.parentDir / "src"
    let (output, code) = execCmdEx(quoteShellCommand([
      "nim", "c", "-r", "--mm:refc", "--threads:on", "--hints:off",
      "--warnings:off", "-d:plainHttp", "--path:" & src,
      "--nimcache:" & dir / "cache", "-o:" & dir / "prog", dir / "prog.nim"]))
    checkpoint output
    check code == 0
    removeDir dir
