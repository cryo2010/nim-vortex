---
description: "Certificates, mTLS, SNI, version and cipher policy, OCSP stapling and hot reload."
---

# TLS

Providing a certificate turns on TLS, which enables HTTP/2 (via ALPN) and
HTTP/3 (over QUIC). The TLS listener offers `h2` and `http/1.1`; a client that
offers no ALPN gets HTTP/1.1, and one whose offer overlaps neither is refused
with the fatal `no_application_protocol` alert RFC 7301 requires. Over QUIC a client
has to offer `h3` (RFC 9001 8.1):

```nim
app.serve(8443, config = initVortexConfig(
  certFile = "cert.pem", keyFile = "key.pem"))
```

## Certificates from memory

The cert and key can also come **from memory** instead of files. Pass the PEM
directly (e.g. loaded from a secret manager), with `keyPassword` for an
encrypted key:

```nim
app.serve(8443, config = initVortexConfig(
  certPem = vault.get("tls/cert"),
  keyPem = vault.get("tls/key"),
  keyPassword = vault.get("tls/key-pass")))
```

`certPem`/`keyPem` take precedence over `certFile`/`keyFile`; either source works
for HTTP/1.1, /2 and /3, and both compose with `server.reloadTls`. Any key type
OpenSSL accepts (RSA, ECDSA, Ed25519) is supported. `keyPassword` applies to a
file or in-memory key; without it, an encrypted key fails to start (rather than
prompting).

## Validity checks

The certificate's validity window is checked wherever material is installed, on
every transport: an expired or not-yet-valid leaf fails startup outright
(`certificate expired at <notAfter>` / `certificate not valid until <notBefore>`) and makes `reloadTls` return `false` with the running certificate
untouched. There is no skew allowance and no warning-only mode.

## PKCS#12 (.pfx/.p12)

PKCS#12 bundles the cert, key, and chain in one blob; pass the
file or the bytes, with `keyPassword` as the bundle passphrase:

```nim
initVortexConfig(pkcs12File = "server.p12", keyPassword = "…")   # or pkcs12 = bytes
```

## Client certificates (mTLS)

Request or require a client cert and verify it
against a CA. `verifyClient = ClientVerify.Optional` accepts connections with no cert but
validates any that is presented; `ClientVerify.Require` refuses the handshake without a
valid one. Either mode needs a CA: a `verifyClient` other than `None` with no
`clientCaFile`/`clientCaPem` is rejected at startup, because it would verify
against an empty trust store and reject every client certificate. The policy
covers HTTP/1.1, HTTP/2 and HTTP/3 alike, so a client cannot skip it by taking
the Alt-Svc upgrade to QUIC:

```nim
initVortexConfig(certFile = "cert.pem", keyFile = "key.pem",
                 verifyClient = ClientVerify.Require, clientCaFile = "client-ca.pem")
                 # (clientCaPem takes in-memory CA)
```

Inside a handler, `req.clientCert` identifies the verified client:

```nim
let cert = req.clientCert                 # cert.present is false if there is none
cert.subject        # "CN=service-a,O=Example" (RFC 4514, never truncated)
cert.issuer         # the CA's name, same form
cert.serial         # "5C2A..."  upper-case hex, unique per issuer
cert.fingerprint    # SHA-256 of the certificate, lower-case hex
cert.san            # @[SanEntry(kind: SanKind.Uri, value: "spiffe://example/billing"), ...]

if SanEntry(kind: SanKind.Uri, value: "spiffe://example/billing") notin cert.san:
  res.send(Http403, "forbidden"); return
```

Compare a whole name, as above, rather than searching for a substring. A
certificate can carry a name built to mislead (a NUL byte, a line break): such a
subject value is escaped, and such a SAN gets the kind `SanKind.Other` with its
DER encoding in hex, so it never matches a real name. `req.clientCertSubject`
gives just the subject in OpenSSL's one-line form (`/O=Example/CN=service-a`), for
logs.

The client CA rotates through `reloadTls` too, on every protocol and for every
SNI host, without a restart:

```nim
discard srv.reloadTls(clientCaPem = oldCa & newCa)   # trust both while clients move
discard srv.reloadTls(clientCaPem = newCa)           # then only the new one
# clientCaFile = "path" works as well, and a bare reloadTls() re-reads a CA file
```

The bundle given replaces the trusted one. Sessions saved under a different CA are
not resumed, so a client whose CA was dropped cannot get back in with one.
Connections that are already open stay open until they close.

## Per-hostname certificates (SNI)

Serve different certs by requested host. The
default cert is the fallback; `sni` adds host-specific certs (each from files,
PEM, or PKCS#12). A `host` of `*.example.com` matches a single leading label
(`api.example.com`, not `example.com` or `a.b.example.com`); an exact host wins
over a wildcard. Host matching is ASCII-case-insensitive on both sides (RFC
6066), so a client sending `API.Example.com` gets the same certificate and the
configured `host` need not be lower-cased. Per-host certificates are served over
HTTP/3 as well, so a browser that follows the Alt-Svc upgrade to QUIC gets the
same certificate it got over TCP:

```nim
initVortexConfig(certFile = "default.pem", keyFile = "default.key",
                 sni = @[SniCertEntry(host: "*.example.com",
                                      certFile: "wild.pem", keyFile: "wild.key")])
```

Per-host certificates rotate through `reloadTls` along with the default one, on
both transports: a bare `srv.reloadTls()` re-reads every per-host file as well,
so one certbot deploy hook covers the whole set. Pass
`sni = @[SniCertEntry(...)]` to replace the per-host material outright, adding
or removing hosts or handing over new in-memory PEM, and HTTP/3 takes the
replacement set too, so a host added there is served its own certificate over
QUIC and one removed there stops being served over QUIC. An empty `sni` means
"keep what is configured" (there is no way to drop every host). A reload is
all-or-nothing: one bad per-host certificate rejects it and leaves the default
certificate and every host as they were.

## Versions and ciphers

`minTlsVersion` (default `TlsVersion.V12`) sets the lowest TLS version accepted;
`maxTlsVersion` (default `TlsVersion.None` = no cap) sets the highest, e.g. `maxTlsVersion = TlsVersion.V12` to keep
a client on 1.2. QUIC/HTTP/3 is always 1.3, so a 1.2 floor is raised to 1.3 there, and a 1.2
*ceiling* needs `http3 = false` (the combination is refused rather than quietly ignored on
HTTP/3). `tlsCipherSuites` (TLS 1.3) applies to both transports; `tlsCipherList` is TLS 1.2
only, so HTTP/3 never consults it. Both are preference *orders*, not unordered allow-sets:
vortex sets `SSL_OP_SERVER_PREFERENCE` (the name OpenSSL 3.6.0 introduced for the option bit
that 3.5, the project minimum, spells only `SSL_OP_CIPHER_SERVER_PREFERENCE`), so the first
entry both ends support is what gets negotiated, whatever order the client offers. They
remain allow-*sets* as well: a client that cannot do the preferred entry still connects on
another.

That option is wider than ciphers. OpenSSL 3.5 (the project minimum) extended it to
server-side TLS 1.3 key exchange group selection, and 3.6 documents the whole of it: "when
choosing a cipher, signature, (TLS 1.2) curve or (TLS 1.3) group, use the server's
preferences". So ECDH group, TLS 1.2 curve and signature-algorithm selection follow the
server's order too; the server's group list is OpenSSL's default unless
configured, and a client key share for the server's preferred group
is still used, so no extra round trip appears. With *both* lists empty the operator
configured no policy, so vortex also sets `SSL_OP_PRIORITIZE_CHACHA`: a client that offers
ChaCha20-Poly1305 first (the "no AES hardware" signal) gets ChaCha rather than software AES,
as Go's `crypto/tls` does, while everyone else still gets the server's order. Writing either
list withholds that courtesy. QUIC never sees `tlsCipherList`, so setting only that one
leaves HTTP/3 with the courtesy while TCP enforces strict order.

One thing to get right in a `tlsCipherList`: **lead with an ECDHE/DHE AEAD suite.** The
first mutually supported entry is now forced, and HTTP/2 clients refuse the non-AEAD and
non-ephemeral suites RFC 7540 Appendix A blacklists (`INADEQUATE_SECURITY`). A list whose
first TLS 1.2 suite is blacklisted is rejected at startup, naming the suite, instead of
producing a server browsers cannot talk h2 to. CBC fallbacks further down the list are fine.

## OCSP stapling

Hand clients a cached OCSP response in the handshake so they
don't query the responder. Provide the DER bytes; vortex doesn't fetch OCSP
itself. The staple applies to the default certificate on HTTP/1.1 and HTTP/2;
per-host (`sni`) certificates and HTTP/3 are served without one. Responses expire in days, so refresh them out-of-band and rotate the
staple at runtime with `reloadTls` (no restart, in-flight connections kept):

```nim
initVortexConfig(certFile = "cert.pem", keyFile = "key.pem",
                 ocspFile = "ocsp.der")        # or ocspResponse = derBytes
# later, after refreshing ocsp.der (or renewing the cert):
discard srv.reloadTls(ocspFile = "ocsp.der")   # rotate the staple
```

## Reload errors

A `reloadTls` that returns false records why: read it back with
`srv.lastTlsReloadError`, and the same reason is written to stderr as one
`vortex: TLS reload failed: <reason>` line so a deploy hook that ignores the
bool still leaves a trace. A successful reload clears it. Reading it is cheap
and safe from a request handler: it never waits for a reload in progress. Both may be
called while another thread closes the server; once it is closed, `reloadTls` returns
false and the reason is that.
