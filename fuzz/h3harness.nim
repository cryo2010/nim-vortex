## For the targets that talk QUIC to the loop: a certificate, a clock for the client of
## tests/h3client.nim and fixed random numbers for OpenSSL. Included after loopharness.

import ../tests/h3client as h3
{.compile: "fixed_random.c".}

proc seedRandom(seed: uint64) {.importc: "vortex_fuzz_seed", cdecl.}

proc vortexFuzzNow(): uint64 {.exportc, cdecl.} = uint64(fuzzNs)

var portsSeen: seq[uint16]

proc vortexFuzzPort(port: uint16): uint16 {.exportc, cdecl.} =
  ## The first port that a run comes across is 1, the next 2.
  if port notin portsSeen: portsSeen.add port
  uint16(portsSeen.find(port) + 1)

# For localhost, and nothing but the fuzzing. Always the same: another one has another length,
# and with it an input would make another connection.
const
  certPem = """-----BEGIN CERTIFICATE-----
MIIBXTCCAQSgAwIBAgIUaiYVF+uDtuWVCRidx+euoZHrFJkwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI3MDEwMTAzMjkzMFoYDzIxMjYxMjA4
MDMyOTMwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASwgq+j3EtQHucz8okvtCU4xz3t92+VO2WuQcD3rfyAV2WnsF4A+hV5
YJWAa8eq/Y9dtdAbHcHRa7RtLWik+UyWozIwMDAdBgNVHQ4EFgQUCfw7U0oedNlN
zd6NlNicgOcszLEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBC
ND41M9i8reV6qdSxmagKoH7sJdtm0CI5KmRloP1VAgIgVpdXO8UujcTis20pyQ0d
u/v/scuhXp6rgkOwiHBIikg=
-----END CERTIFICATE-----
"""
  keyPem = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWs+QPLYOCxOuHOsq
4uZs5Yo31n01B5KdOf0PtflB7N+hRANCAASwgq+j3EtQHucz8okvtCU4xz3t92+V
O2WuQcD3rfyAV2WnsF4A+hV5YJWAa8eq/Y9dtdAbHcHRa7RtLWik+UyW
-----END PRIVATE KEY-----
"""

proc quicConfig(): VortexConfig =
  portsSeen.setLen 0
  initVortexConfig(numThreads = 1, shutdownGrace = 1, certPem = certPem, keyPem = keyPem,
                   h3ResetKey = "0123456789abcdef0123456789abcdef")

const quietQuic = 60
  ## Passes in which nothing happens: longer than an acknowledgment may be put off.
const quietMoved = 1500
  ## The same for a client that has changed its port. What was on its way to the old one is
  ## lost, and sent again when a timer runs out, which takes longer each time.

proc get(fields: h3.Fields, name: string): string =
  for (n, v) in fields:
    if n == name: return v
