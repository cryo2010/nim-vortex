## For the targets that talk QUIC to the loop: a certificate, a clock for the client of
## tests/h3client.nim and fixed random numbers for OpenSSL. Included after loopharness.

import std/osproc
import ../tests/h3client as h3
{.compile: "fixed_random.c".}

proc seedRandom(seed: uint64) {.importc: "vortex_fuzz_seed", cdecl.}

proc vortexFuzzNow(): uint64 {.exportc, cdecl.} = uint64(fuzzNs)

var certPem, keyPem: string

proc quicConfig(): VortexConfig =
  if certPem.len == 0:
    let dir = getTempDir() & "vortex-fuzz-cert-" & $getCurrentProcessId()
    let (text, code) = execCmdEx("openssl req -x509 -newkey ec -pkeyopt " &
      "ec_paramgen_curve:prime256v1 -nodes -keyout " & dir & ".key -out " & dir &
      ".pem -days 3650 -subj /CN=localhost")
    doAssert code == 0, text
    certPem = readFile(dir & ".pem")
    keyPem = readFile(dir & ".key")
    for ending in [".pem", ".key"]: discard posix.unlink(cstring(dir & ending))
  initVortexConfig(numThreads = 1, shutdownGrace = 1, certPem = certPem, keyPem = keyPem,
                   h3ResetKey = "0123456789abcdef0123456789abcdef")

const quietQuic = 60
  ## Passes in which nothing happens: longer than an acknowledgment may be put off.

proc get(fields: h3.Fields, name: string): string =
  for (n, v) in fields:
    if n == name: return v
