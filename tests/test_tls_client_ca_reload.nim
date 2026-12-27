## The client CA (mTLS) rotates through reloadTls (#432), on HTTP/1.1, HTTP/2 and
## HTTP/3, for the default certificate and for SNI hosts, from memory and from a
## file, and a session saved under the old CA does not get a client in.

import std/[unittest, net, httpcore, os, osproc, strutils]
import vortex/[settings, request, server]
import ./helper

let curl = requireCurl()
let h3curlBin = findH3Curl()   # "" when no HTTP/3-capable curl is installed
if h3curlBin.len == 0: echo "    (h3 cases skipped: no HTTP/3-capable curl)"

let (certFile, keyFile) = makeCertPair("nhs_ca_reload_")
let dir = certFile.parentDir
genCert(dir / "host.pem", dir / "host.key", "host.example.com")

proc must(cmd: string) =
  let (o, rc) = execCmdEx(cmd)
  doAssert rc == 0, cmd & "\n" & o

for ca in ["one", "two"]:                  # a CA each, with one client
  genCert(dir / ca & "-ca.pem", dir / ca & "-ca.key", "ca-" & ca)
  must("openssl req -newkey rsa:2048 -nodes -keyout " & dir / ca & ".key -out " &
       dir / "c.csr -subj /CN=client-" & ca)
  must("openssl x509 -req -in " & dir / "c.csr -CA " & dir / ca & "-ca.pem" &
       " -CAkey " & dir / ca & "-ca.key -CAcreateserial -days 2 -out " &
       dir / ca & ".pem")
let caOne = readFile(dir / "one-ca.pem")
let caTwo = readFile(dir / "two-ca.pem")

proc handler(req: Request, res: Response) {.gcsafe.} =
  res.send(Http200, "subject=" & req.clientCertSubject)

let protos = if h3curlBin.len > 0: @["--http1.1", "--http2", "--http3-only"]
             else: @["--http1.1", "--http2"]

proc fetch(port: Port, proto, client: string, host = "localhost"): string =
  ## The body served to `client` ("" for no certificate); "" when refused.
  let bin = if proto == "--http3-only": h3curlBin else: curl
  let ident = if client.len == 0: ""
              else: " --cert " & dir / client & ".pem --key " & dir / client & ".key"
  let (o, rc) = execCmdEx(bin & " -sk -m 10 " & proto & ident & " --resolve " &
    host & ":" & $port & ":127.0.0.1 https://" & host & ":" & $port & "/ 2>/dev/null")
  if rc == 0: o.strip() else: ""

proc settled(port: Port, client: string, served: bool): bool =
  ## The h3 loops apply a reload on their next tick: wait until every one has.
  if h3curlBin.len == 0: return true
  for i in 0 ..< 60:
    var all = true
    for j in 0 ..< 6:                      # connections spread over the loops
      if (fetch(port, "--http3-only", client) != "") != served: all = false
    if all: return true
    sleep(100)

template checkClients(port: Port, good, bad: string) =
  ## A template: a failed check only fails the test it is expanded in.
  check settled(port, bad, served = false)
  check settled(port, good, served = true)
  for proto in protos:
    for host in ["localhost", "host.example.com"]:
      checkpoint proto & " " & host
      check fetch(port, proto, good, host) == "subject=/CN=client-" & good
      check fetch(port, proto, bad, host) == ""

proc config(caFile = "", caPem = "",
            verify = ClientVerify.Require): VortexConfig =
  initVortexConfig(numThreads = 2, workerThreads = 1, certFile = certFile,
    keyFile = keyFile, verifyClient = verify, clientCaFile = caFile,
    clientCaPem = caPem, sni = @[SniCertEntry(host: "host.example.com",
      certFile: dir / "host.pem", keyFile: dir / "host.key")])

suite "client CA rotation through reloadTls (#432)":
  test "an in-memory CA is replaced, and kept by a bare reload":
    withServer(RequestHandler(handler), config(caPem = caOne), srv):
      checkClients(srv.port, "one", "two")
      check srv.reloadTls(clientCaPem = caTwo)
      # Right behind it, before the h3 loops looked: it must not hide the CA.
      check srv.reloadTls()
      checkClients(srv.port, "two", "one")

  test "a CA file: re-read in place, replaced by path, by bytes, and overlapped":
    let live = dir / "live-ca.pem"
    writeFile(live, caOne)
    withServer(RequestHandler(handler), config(caFile = live), srv):
      checkClients(srv.port, "one", "two")
      writeFile(live, caTwo)
      check srv.reloadTls()
      checkClients(srv.port, "two", "one")
      check srv.reloadTls(clientCaFile = dir / "one-ca.pem")
      checkClients(srv.port, "one", "two")
      check srv.reloadTls(clientCaPem = caOne & caTwo)
      check settled(srv.port, "two", served = true)
      for proto in protos:
        for client in ["one", "two"]:
          check fetch(srv.port, proto, client) == "subject=/CN=client-" & client
      check srv.reloadTls(clientCaPem = caTwo)
      writeFile(live, caOne)               # no longer where the CA comes from
      check srv.reloadTls()
      checkClients(srv.port, "two", "one")

  test "a CA that does not load rejects the reload and changes nothing":
    withServer(RequestHandler(handler), config(caPem = caOne), srv):
      check not srv.reloadTls(clientCaFile = dir / "no-such.pem")
      check "cannot read client CA " & dir / "no-such.pem" in srv.lastTlsReloadError
      check not srv.reloadTls(clientCaPem = "not a certificate")
      check "client CA: it holds no certificate" in srv.lastTlsReloadError
      check not srv.reloadTls(
        clientCaPem = caTwo & "-----BEGIN CERTIFICATE-----\nzz\n")
      check "client CA" in srv.lastTlsReloadError
      sleep(1500)
      checkClients(srv.port, "one", "two")

  test "a CA for a server that does not verify clients is rejected":
    withServer(RequestHandler(handler),
               initVortexConfig(numThreads = 1, certFile = certFile,
                                keyFile = keyFile), srv):
      check not srv.reloadTls(clientCaPem = caOne)
      check "does not verify client certificates" in srv.lastTlsReloadError
      check srv.reloadTls()

  test "with verifyClient = Optional":
    withServer(RequestHandler(handler),
               config(caPem = caOne, verify = ClientVerify.Optional), srv):
      check srv.reloadTls(clientCaPem = caTwo)
      checkClients(srv.port, "two", "one")
      for proto in protos: check fetch(srv.port, proto, "") == "subject="

  test "a saved TCP session does not get a client of the old CA in":
    proc sclient(port: Port, args: string): string =
      execCmdEx("printf 'GET / HTTP/1.1\\r\\nHost: h\\r\\nConnection: close\\r\\n\\r\\n'" &
        " | openssl s_client -ign_eof -connect 127.0.0.1:" & $port & " -cert " &
        dir / "one.pem -key " & dir / "one.key " & args & " 2>&1")[0]
    withServer(RequestHandler(handler), config(caPem = caOne), srv):
      for version in ["-tls1_2", "-tls1_3"]:
        for host in ["localhost", "host.example.com"]:
          let sess = dir / "sess.pem"
          let args = version & " -servername " & host
          check srv.reloadTls(clientCaPem = caOne)
          check "client-one" in sclient(srv.port, args & " -sess_out " & sess)
          let again = sclient(srv.port, args & " -sess_in " & sess)
          check "Reused, " in again          # it does resume while the CA stays
          check "subject=/CN=client-one" in again
          discard sclient(srv.port, args & " -sess_out " & sess)
          check srv.reloadTls(clientCaPem = caTwo)
          let after = sclient(srv.port, args & " -sess_in " & sess)
          check "Reused, " notin after
          check "HTTP/1.1 200" notin after

removeDir(dir)
echo "client CA reload ok"
