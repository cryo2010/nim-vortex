## A registry process of our own, to be killed, starved of disk or restarted.

import std/[osproc, strtabs, net]
import std/posix except SocketHandle
import ./common

type Server* = ref object
  process: Process
  data*: string
  base*, plainBase*: string
  settings: seq[(string, string)]
  ports: (int, int)

proc freePort(): int =
  ## Free for TCP and UDP a moment ago; nothing else in this container wants it.
  let s = newSocket()
  s.bindAddr(Port(0), "127.0.0.1")
  result = int(s.getLocalAddr[1])
  s.close()

proc openFiles*(s: Server): string =
  ## What the process has open, for a failure's message.
  for kind, fd in walkDir("/proc/" & $s.process.processID & "/fd"):
    result.add " " & (try: expandSymlink(fd) except OSError: "?")

proc running*(s: Server): bool = s.process != nil and s.process.running

proc start*(s: Server) =
  var env = newStringTable(modeCaseSensitive)
  for (k, v) in {"PATH": getEnv("PATH"), "REGISTRY_DATA": s.data,
                 "REGISTRY_USERS_FILE": env("REGISTRY_USERS_FILE"),
                 "REGISTRY_TLS_CERT": env("REGISTRY_TLS_CERT"),
                 "REGISTRY_TLS_KEY": env("REGISTRY_TLS_KEY"),
                 "REGISTRY_TLS_PORT": $s.ports[0], "REGISTRY_LOCAL_PORT": $s.ports[1]}:
    env[k] = v
  for (k, v) in s.settings: env[k] = v
  s.process = startProcess("/usr/local/bin/registry", args = ["serve"], env = env,
                           options = {poParentStreams})

proc newServer*(data: string, settings: seq[(string, string)] = @[]): Server =
  result = Server(data: data, settings: settings, ports: (freePort(), freePort()))
  result.base = "https://localhost:" & $result.ports[0]
  result.plainBase = "http://127.0.0.1:" & $result.ports[1]
  result.start()

proc plainPort*(s: Server): int = s.ports[1]

proc ready*(s: Server) {.async.} =
  for _ in 1 .. 200:
    if not s.running: fail("the registry did not start")
    let c = newClient(h2, base = s.base)
    let up = try: (await c.api.request(GET, s.base & "/readyz")).status == 200
             except CatchableError: false
    await c.close()
    if up: return
    await sleepAsync(50.milliseconds)
  fail("the registry is not ready after 10 s")

proc kill9*(s: Server) =
  s.process.kill()
  discard s.process.waitForExit()
  s.process.close()
  s.process = nil

proc terminate*(s: Server) = discard posix.kill(Pid(s.process.processID), SIGTERM)

proc exited*(s: Server, seconds: int): Future[int] {.async.} =
  ## The exit code, once the process has ended by itself.
  for _ in 1 .. seconds * 20:
    if not s.process.running:
      let code = s.process.waitForExit()
      s.process.close()
      s.process = nil
      return code
    await sleepAsync(50.milliseconds)
  fail("the registry is still running after " & $seconds & " s")

proc stop*(s: Server) {.async.} =
  s.terminate()
  let code = await s.exited(30)
  expect code == 0, "the registry exited with " & $code

proc client*(s: Server, proto: Proto): Future[Client] {.async.} =
  let c = newClient(proto, base = s.base)
  await c.ready()
  return c
