## The server needs ORC or atomic ARC. With `--mm:refc` it compiled, and then crashed
## under load in a release build (#523): now it says so.

import std/[os, osproc, strutils, unittest]

suite "--mm:refc":
  test "is refused with a hint at what to use (#523)":
    let dir = getTempDir() / ("vortex_refc_" & $getCurrentProcessId())
    createDir dir
    writeFile(dir / "prog.nim", "import vortex\ndiscard newRouter()\n")
    let src = currentSourcePath().parentDir.parentDir / "src"
    let (output, code) = execCmdEx(quoteShellCommand([
      "nim", "check", "--mm:refc", "--threads:on", "--hints:off", "--warnings:off",
      "-d:plainHttp", "--path:" & src, dir / "prog.nim"]))
    checkpoint output
    check code != 0
    check "Use --mm:orc" in output
    removeDir dir
