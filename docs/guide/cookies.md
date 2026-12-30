---
description: "Setting, reading and signing cookies."
---

# Cookies

## Setting cookies

`setCookie(...)` builds a `Set-Cookie` header as a `(name, value)` pair to pass
in `res.send`'s `headers`. It defaults to the OWASP session-management baseline
(`Secure`, `HttpOnly`, `SameSite=Lax`), so a plain call is already hardened:

```nim
proc login(req: Request, res: Response) =
  res.send(Http200, %*{},
           @[setCookie("sid", newSession(), maxAge = 3600)])   # session cookie
```

The full signature is:

```nim
setCookie(name, value, maxAge = -1, path = "/", domain = "", secure = true,
          httpOnly = true, sameSite = "Lax", expires = none(Time),
          partitioned = false, prefix = cpNone)
```

`maxAge < 0` omits `Max-Age` (a browser session cookie); set
`secure = false` only for local plaintext development. `expires` sets an absolute
expiry (`Max-Age` still takes precedence in modern browsers); `partitioned` adds
`Partitioned` (CHIPS); `prefix` prepends `__Secure-` (`cpSecure`) or `__Host-`
(`cpHost`) and forces the attributes the browser requires for them (`__Host-`:
`Secure`, `Path=/`, no `Domain`). Emit several cookies by passing several pairs:

```nim
res.send(Http200, body,
         @[("Content-Type", "text/html"),
           setCookie("sid", sid, maxAge = 3600),
           setCookie("theme", "dark", httpOnly = false, maxAge = 31536000)])
```

`setCookie` and `setSignedCookie` raise `ValueError` for a `;` or a control character in the name, the value,
`path`, `domain` or `sameSite`, and for a name that is empty or has a `=` or whitespace: a client that chooses the
value could otherwise add attributes of its own, such as `Domain`. Encode a value that may have them (`encodeUrl`
from `std/uri`) and decode it when you read it back.

## Reading cookies

Reading cookies from the request uses `req.cookies`.

```nim
let sid = req.cookies["sid"]        # "" when absent
```

**Cookie names are case-sensitive** (RFC 6265). All `cookie` header fields are
scanned, so cookies that HTTP/2 or HTTP/3 split across several fields are
recombined transparently. If the same name appears more than once (distinct
cookies sharing a name, e.g. set at different paths), `[]` returns the **first**
occurrence: per RFC 6265 §5.4 the client sends the most-specific-path cookie
first, so it is the safer pick against cookie shadowing. To see every value (for
example to detect and reject a shadowed cookie), iterate `all`:

```nim
for v in req.cookies.all("sid"):    # client order, most-specific first
  ...
```

A single matched pair of surrounding double quotes is stripped
(`sid="abc"` reads as `abc`), per RFC 6265 §4.1.1; interior or unbalanced
quotes are left untouched. No other decoding is done (no percent-decoding).

## Signed cookies

`setSignedCookie` appends an HMAC signature
so the client cannot forge or alter the value; read it back with
`req.cookies.signed(name, secret)`, which verifies the signature in constant
time and returns `none` when the cookie is absent, unsigned, or tampered:

```nim
import std/options

res.send(Http200, "ok", @[setSignedCookie("sid", sessionId, secret)])

let sid = req.cookies.signed("sid", secret)   # Option[string]
if sid.isSome: use(sid.get)
```

The HMAC hash defaults to SHA-256 and is selectable via `CookieMac`
(`macSha256` / `macSha512` / `macSha1`); pass the same `algo` to `setSignedCookie`
and `signed`. This is integrity, not confidentiality: the value stays readable,
only unforgeable. Keep `secret` private and stable (rotating it invalidates live
cookies). The HMAC runs through OpenSSL (hardware SHA where available) in the
default build and falls back to [nimcrypto](https://github.com/cheatfate/nimcrypto)
(pure Nim) under `-d:plainHttp`; both produce identical tags.
