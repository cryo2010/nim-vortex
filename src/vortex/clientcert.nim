## The identity in a verified client certificate (mTLS), as `req.clientCert`
## returns it. Plain data, so it is available in every build and may be kept or
## moved to another thread.

type
  SanKind* {.pure.} = enum
    ## What a subject alternative name is.
    Dns       ## a host name, exactly as in the certificate
    Email
    Uri       ## a SPIFFE id is one of these
    Ip        ## in text form: "192.0.2.1", "2001:db8::1"
    DirName   ## a distinguished name, formatted like `ClientCert.subject`
    Other     ## any other kind, and a name that is malformed for its kind (a NUL
              ## byte, a space, a control or non-ASCII character, an address of
              ## the wrong length): its DER encoding in hex

  SanEntry* = object
    kind*: SanKind
    value*: string

  ClientCert* = object
    ## `present` tells whether there is one: every field can be empty in a valid
    ## certificate except `serial` and `fingerprint`.
    subject*: string      ## the subject as an RFC 4514 string, most specific part
                          ## first: `CN=service-a,O=Example`. Unambiguous: a
                          ## separator, NUL or non-ASCII byte inside a value is
                          ## escaped with a backslash. Never truncated
    issuer*: string       ## the issuing CA's name, in the same form
    serial*: string       ## upper-case hex, as `openssl x509 -serial` prints it;
                          ## unique only together with `issuer`
    fingerprint*: string  ## SHA-256 of the whole certificate, 64 lower-case hex
                          ## digits
    san*: seq[SanEntry]   ## the subject alternative names, in certificate order

proc present*(cert: ClientCert): bool =
  ## Whether the client presented a certificate (which was then verified).
  cert.fingerprint.len > 0
