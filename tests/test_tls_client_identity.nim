## The identity of a verified client certificate (#432): `req.clientCert` and
## `req.clientCertSubject` on HTTP/1.1, HTTP/2 and HTTP/3, in the handler and in a
## `req.blocking:` body, including names made to mislead whoever reads them.

import std/[unittest, net, httpcore, os, osproc, strutils, json]
import vortex/[settings, request, server]
import vortex/transport/[ossl_link, tls]
import ./helper

let curl = requireCurl()
let h3curlBin = findH3Curl()
if h3curlBin.len == 0: echo "    (h3 cases skipped: no HTTP/3-capable curl)"

let (certFile, keyFile) = makeCertPair("nhs_client_id_")
let dir = certFile.parentDir
genOcspCa(dir)                             # the client CA: dir/ca.pem, dir/ca.key

proc must(cmd: string): string =
  let (o, rc) = execCmdEx(cmd)
  doAssert rc == 0, cmd & "\n" & o
  o.strip

proc issue(name, subj, ext: string) =
  ## dir/name.pem and .key: a client certificate the openssl CLI can express.
  writeFile(dir / "ext.cnf", ext)
  discard must("openssl req -newkey rsa:2048 -nodes -keyout " & dir / name &
    ".key -out " & dir / "c.csr -subj " & quoteShell(subj))
  discard must("openssl x509 -req -in " & dir / "c.csr -CA " & dir / "ca.pem" &
    " -CAkey " & dir / "ca.key -CAcreateserial -days 2 -extfile " &
    dir / "ext.cnf -out " & dir / name & ".pem")

# The CLI cannot put a NUL into a name, so mint those certificates with libcrypto.
{.push importc, cdecl.}
proc BIO_new_file(path, mode: cstring): pointer
proc BIO_free(b: pointer): cint
proc PEM_read_bio_X509(b, x, cb, u: pointer): pointer
proc PEM_read_bio_PrivateKey(b, x, cb, u: pointer): pointer
proc PEM_write_bio_X509(b, x: pointer): cint
proc X509_dup(x: pointer): pointer
proc X509_NAME_new(): pointer
proc X509_NAME_add_entry_by_txt(n: pointer, field: cstring, typ: cint,
  bytes: cstring, len, loc, set: cint): cint
proc X509_set_subject_name(x, n: pointer): cint
proc X509_delete_ext(x: pointer, loc: cint): pointer
proc X509_get_ext_count(x: pointer): cint
proc X509_EXTENSION_create_by_NID(ex: pointer, nid, crit: cint, data: pointer): pointer
proc X509_add_ext(x, ex: pointer, loc: cint): cint
proc ASN1_OCTET_STRING_new(): pointer
proc ASN1_OCTET_STRING_set(s: pointer, data: cstring, len: cint): cint
proc X509_sign(x, key, md: pointer): cint
proc EVP_sha256(): pointer
{.pop.}

proc loadPem(path: string, key = false): pointer =
  let b = BIO_new_file(path.cstring, "r")
  doAssert b != nil
  result = if key: PEM_read_bio_PrivateKey(b, nil, nil, nil)
           else: PEM_read_bio_X509(b, nil, nil, nil)
  doAssert result != nil
  discard BIO_free(b)

proc remint(base, name, cn, sanDer: string) =
  ## `base`'s certificate and key with another common name and SAN extension,
  ## signed by the CA again. The process exits soon: nothing is freed.
  const utf8 = cint(12)                    # V_ASN1_UTF8STRING
  let x = X509_dup(loadPem(dir / base & ".pem"))
  let n = X509_NAME_new()
  if cn.len > 0:
    doAssert X509_NAME_add_entry_by_txt(n, "CN", utf8, cn.cstring, cint(cn.len),
                                        -1, 0) == 1
  doAssert X509_set_subject_name(x, n) == 1
  while X509_get_ext_count(x) > 0: discard X509_delete_ext(x, 0)
  let data = ASN1_OCTET_STRING_new()
  doAssert ASN1_OCTET_STRING_set(data, sanDer.cstring, cint(sanDer.len)) == 1
  doAssert X509_add_ext(x, X509_EXTENSION_create_by_NID(nil, 85, 0, data), -1) == 1
  doAssert X509_sign(x, loadPem(dir / "ca.key", key = true), EVP_sha256()) > 0
  let b = BIO_new_file(cstring(dir / name & ".pem"), "w")
  doAssert PEM_write_bio_X509(b, x) == 1
  discard BIO_free(b)
  copyFile(dir / base & ".key", dir / name & ".key")

proc tlv(tag: int, value: string): string =
  doAssert value.len < 128
  char(tag) & char(value.len) & value

issue("full", "/O=Example, Inc/CN=service-a", """
subjectAltName=DNS:a.example.com,DNS:*.b.example.com,email:ops@example.com,URI:spiffe://example/billing,IP:192.0.2.1,IP:2001:db8::1,dirName:dn,RID:1.2.3.4
[dn]
CN=other
""")
issue("plain", "/CN=plain", "")
var longSubject = ""
for i in 0 ..< 20: longSubject.add "/OU=" & repeat(char(ord('a') + i), 64)
longSubject.add "/CN=the-end"
issue("long", longSubject, "")
issue("separators", "/CN=mallory\\/CN=admin,O=Example\\\\", "")
remint("plain", "nul", "admin\0.evil", tlv(0x30,
  tlv(0x82, "admin.example.com\0.evil.com") &          # DNS with a NUL
  tlv(0x82, "x.example.com\nadmin.example.com") &      # with a line break
  tlv(0x82, "") &
  tlv(0x81, "a b@example.com") &
  tlv(0x86, "spiffe://example/\xc3\xa9") &
  tlv(0x87, "\x01\x02\x03") &                          # an IP of three bytes
  tlv(0x82, "good.example.com")))
remint("plain", "nosubject", "", tlv(0x30, tlv(0x86, "spiffe://example/x")))

proc describe(req: Request): string {.gcsafe.} =
  let c = req.clientCert
  var san = newJArray()
  for e in c.san: san.add %*[$e.kind, e.value]
  $(%*{"present": c.present, "subject": c.subject, "issuer": c.issuer,
       "serial": c.serial, "fingerprint": c.fingerprint, "san": san,
       "oneline": req.clientCertSubject})

proc handler(req: Request, res: Response) {.gcsafe.} =
  if req.path == "/worker":
    req.blocking: res.send(Http200, describe(req))
  else: res.send(Http200, describe(req))

let protos = if h3curlBin.len > 0: @["--http1.1", "--http2", "--http3-only"]
             else: @["--http1.1", "--http2"]

proc hex(s: string): string = toHex(s)

withServer(RequestHandler(handler),
           initVortexConfig(numThreads = 1, workerThreads = 2,
                            certFile = certFile, keyFile = keyFile,
                            verifyClient = ClientVerify.Optional,
                            clientCaFile = dir / "ca.pem"), srv):
  proc ask(proto, client: string, path = "/"): JsonNode =
    let bin = if proto == "--http3-only": h3curlBin else: curl
    let ident = if client.len == 0: ""
                else: " --cert " & dir / client & ".pem --key " &
                      dir / client & ".key"
    let (o, rc) = execCmdEx(bin & " -sk -m 10 " & proto & ident &
      " https://localhost:" & $srv.port & path & " 2>/dev/null")
    doAssert rc == 0, proto & " " & client & " " & $rc
    parseJson(o)

  template everywhere(client: string, body: untyped) =
    for proto in protos:
      for path in ["/", "/worker"]:
        checkpoint proto & " " & path
        let cert {.inject.} = ask(proto, client, path)
        body

  suite "client certificate identity (#432)":
    test "subject, issuer, serial, fingerprint and every kind of SAN":
      let x509 = "openssl x509 -noout -in " & dir / "full.pem "
      let serial = must(x509 & "-serial").split('=')[1]
      let print = must(x509 & "-fingerprint -sha256").split('=')[1]
                    .replace(":", "").toLowerAscii
      everywhere("full"):
        check cert["present"].getBool
        check cert["subject"].getStr == "CN=service-a,O=Example\\, Inc"
        check cert["issuer"].getStr == "CN=OCSP-CA"
        check cert["serial"].getStr == serial
        check cert["fingerprint"].getStr == print
        check cert["oneline"].getStr == "/O=Example, Inc/CN=service-a"
        check cert["san"] == %*[
          ["Dns", "a.example.com"], ["Dns", "*.b.example.com"],
          ["Email", "ops@example.com"], ["Uri", "spiffe://example/billing"],
          ["Ip", "192.0.2.1"], ["Ip", "2001:db8::1"], ["DirName", "CN=other"],
          ["Other", "88032A0304"]]

    test "a certificate without SANs, and no certificate":
      everywhere("plain"):
        check cert["present"].getBool
        check cert["san"].len == 0
      everywhere(""):
        check cert == %*{"present": false, "subject": "", "issuer": "",
                         "serial": "", "fingerprint": "", "san": [],
                         "oneline": ""}

    test "a long subject is not cut off":
      everywhere("long"):
        check cert["oneline"].getStr == longSubject     # 512 bytes before
        check cert["subject"].getStr.startsWith("CN=the-end,OU=tttt")
        check cert["subject"].getStr.endsWith("OU=" & repeat('a', 64))

    test "a separator inside a value cannot pass for another attribute":
      everywhere("separators"):
        check cert["subject"].getStr == "CN=mallory/CN=admin\\,O=Example\\\\"

    test "embedded NULs, control characters and malformed names":
      everywhere("nul"):
        check cert["subject"].getStr == "CN=admin\\00.evil"
        check cert["oneline"].getStr == "/CN=admin\\x00.evil"
        check cert["san"] == %*[
          ["Other", hex(tlv(0x82, "admin.example.com\0.evil.com"))],
          ["Other", hex(tlv(0x82, "x.example.com\nadmin.example.com"))],
          ["Other", hex(tlv(0x82, ""))],
          ["Other", hex(tlv(0x81, "a b@example.com"))],
          ["Other", hex(tlv(0x86, "spiffe://example/\xc3\xa9"))],
          ["Other", hex(tlv(0x87, "\x01\x02\x03"))],
          ["Dns", "good.example.com"]]

    test "a certificate with no subject is still a certificate":
      everywhere("nosubject"):
        check cert["present"].getBool
        check cert["subject"].getStr == "" and cert["oneline"].getStr == ""
        check cert["san"] == %*[["Uri", "spiffe://example/x"]]

    test "the identity survives session resumption":
      proc sclient(args: string): string =
        execCmdEx("printf 'GET / HTTP/1.1\\r\\nHost: h\\r\\nConnection: close\\r\\n\\r\\n'" &
          " | openssl s_client -ign_eof -connect 127.0.0.1:" & $srv.port &
          " -cert " & dir / "full.pem -key " & dir / "full.key " & args & " 2>&1")[0]
      for version in ["-tls1_2", "-tls1_3"]:
        discard sclient(version & " -sess_out " & dir / "sess.pem")
        let again = sclient(version & " -sess_in " & dir / "sess.pem")
        check "Reused, " in again
        check "spiffe://example/billing" in again

suite "certificate parsing":
  test "bytes that are not a certificate read as none":
    for der in ["", "junk", "\x30\x82\xff\xff"]:
      check certSubject(der) == ""
      check not certIdentity(der).present

removeDir(dir)
echo "client identity ok"
