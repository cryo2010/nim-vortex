## PROXY protocol (v1 + v2) support: settings.proxyProtocol / trustedProxies.
## A trusted proxy's PROXY header overrides req.remoteAddress with the real
## client IP; an untrusted peer's header is never believed. Raw sockets, so the
## PROXY header can be prepended ahead of the HTTP request.

import std/[unittest, net, httpcore, strutils, os, times]
from std/posix import shutdown
import vortex/[settings, request, server]
import vortex/proxyprotocol
import ./helper

proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, req.remoteAddress)

# --- raw client: optional PROXY prologue, then a plain GET; return the body,
# or "" if the server dropped the connection without responding. ---
proc rawIp(port: Port, prologue: string): string =
  var s = newSocket()
  defer: s.close()
  s.connect("127.0.0.1", port)
  s.send(prologue & "GET /ip HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
  var resp = ""
  var chunk = newString(4096)
  try:
    while true:
      let n = s.recv(chunk, 4096, 2000)
      if n <= 0: break
      resp.add chunk[0 ..< n]
  except TimeoutError:
    discard
  let idx = resp.find("\r\n\r\n")
  if idx < 0: "" else: resp[idx + 4 .. ^1]

# A v2 header: PROXY, AF_INET/STREAM, src 198.51.100.9, then TLS-ish trailing.
proc v2(tlvs = 0): string =
  let length = 12 + tlvs
  result = "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"  # signature
  result.add "\x21"                    # version 2, command PROXY
  result.add "\x11"                    # AF_INET, STREAM
  result.add char(length shr 8)        # length of the address block and TLVs
  result.add char(length and 255)
  result.add "\xC6\x33\x64\x09"        # src 198.51.100.9
  result.add "\xC6\x33\x64\x02"        # dst
  result.add "\x30\x39"                # src port
  result.add "\x01\xBB"                # dst port
  result.add repeat('\x04', tlvs)      # the server does not read them

const v1 = "PROXY TCP4 203.0.113.7 198.51.100.2 12345 443\r\n"

# Server A: optional, trust any direct peer (empty list).
var srvA = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, proxyProtocol = ProxyProtocol.Optional)).start(0)
# Server B: require, loopback trusted.
var srvB = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, proxyProtocol = ProxyProtocol.Require, trustedProxies = @["127.0.0.0/8"])).start(0)
# Server C: require, loopback NOT trusted.
var srvC = newVortex(RequestHandler(handler), initVortexConfig(numThreads = 1, proxyProtocol = ProxyProtocol.Require, trustedProxies = @["10.0.0.0/8"])).start(0)

suite "PROXY protocol":
  test "v1 header from a trusted peer overrides remoteAddress":
    check rawIp(srvA.port, v1) == "203.0.113.7"

  test "v2 header from a trusted peer overrides remoteAddress":
    check rawIp(srvA.port, v2()) == "198.51.100.9"

  test "optional + no header: falls back to the direct peer":
    check rawIp(srvA.port, "") == "127.0.0.1"

  test "require + trusted peer + header: client IP":
    check rawIp(srvB.port, v1) == "203.0.113.7"

  test "require + no header: connection dropped":
    check rawIp(srvB.port, "") == ""

  test "require + untrusted peer: dropped even with a valid header":
    check rawIp(srvC.port, v1) == ""

  test "a v2 header with any amount of TLVs (#499)":
    # HAProxy sends the client's certificate in one: 520 bytes were the most.
    for tlvs in [1, 508, 509, 5_000, 65_523]:
      checkpoint $tlvs
      check rawIp(srvA.port, v2(tlvs)) == "198.51.100.9"
      check rawIp(srvB.port, v2(tlvs)) == "198.51.100.9"
      check rawIp(srvC.port, v2(tlvs)) == ""

  test "a header in pieces, however small (#499)":
    for (header, ip) in [(v1, "203.0.113.7"), (v2(300), "198.51.100.9"),
                         ("", "127.0.0.1")]:
      let s = connectTimeout(srvA.port, 5000)
      defer: s.close()
      let all = header & "POST /ip HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n"
      for i in 0 ..< min(all.len, 60):
        s.send($all[i])
        sleep(2)
      s.send(all[min(all.len, 60) .. ^1])
      check s.readHttpResponse(5000).body == ip

  test "an unfinished header costs no CPU, and ends with the client's side (#499)":
    for part in [v1[0 ..< 20], v2()[0 ..< 20], v2(2000)[0 ..< 500], "PRO"]:
      let s = connectTimeout(srvB.port, 5000)
      defer: s.close()
      s.send(part)
      sleep(100)
      let before = cpuTime()
      sleep(1000)
      checkpoint part.escape
      check cpuTime() - before < 0.3
      check s.getFd.shutdown(cint(1)) == 0      # SHUT_WR
      check s.waitForClose()

  test "a v1 line that contradicts itself is dropped (#499)":
    for line in ["TCP4 203.0.113.7 198.51.100.2 99999 443",
                 "TCP4 203.0.113.7 198.51.100.2 12345 65536",
                 "TCP4 203.0.113.7 198.51.100.2 -1 443",
                 "TCP4 203.0.113.7 198.51.100.2 1x 443",
                 "TCP4 203.0.113.7 198.51.100.2  443",
                 "TCP4 203.0.113.7 nonsense 12345 443",
                 "TCP4 203.0.113.7 2001:db8::2 12345 443",
                 "TCP4 2001:db8::1 2001:db8::2 12345 443",
                 "TCP6 203.0.113.7 198.51.100.2 12345 443"]:
      checkpoint line
      check rawIp(srvA.port, "PROXY " & line & "\r\n") == ""
    check rawIp(srvA.port, "PROXY TCP6 2001:DB8::1 2001:db8::2 0 65535\r\n") ==
      "2001:db8::1"

  test "IPv4-mapped addresses are IPv4 ones, as peers and in trustedProxies":
    for entry in ["10.1.2.3", "10.0.0.0/8", "::ffff:10.1.2.3", "::ffff:10.0.0.0/104"]:
      for peer in ["10.1.2.3", "::ffff:10.1.2.3"]:
        check isTrustedProxy(peer, [entry])
      check not isTrustedProxy("11.1.2.3", [entry])
      check not isTrustedProxy("2001:db8::1", [entry])
    check not isTrustedProxy("10.1.2.3", ["::/0"])        # as before, IPv6 only
    check isTrustedProxy("2001:db8::1", ["::/0"])
    check not isTrustedProxy("10.1.2.3", ["::ffff:0.0.0.0/95"])

  test "the parser needs no more than it is given":
    let whole = v2(60_000)
    check parseProxyHeader(whole.toOpenArray(0, proxyPeek - 1)) ==
      ProxyResult(kind: ppProxy, consumed: whole.len, src: "198.51.100.9")
    check parseProxyHeader(whole.toOpenArray(0, 26)).kind == ppNeedMore

srvA.close()
srvB.close()
srvC.close()
echo "proxy protocol ok"
