---
description: "Security documents and the hardened response helpers."
---

# Security

- [SECURITY.md](https://github.com/cryo2010/nim-vortex/blob/main/SECURITY.md): how to report a vulnerability (private disclosure).
- [THREAT_MODEL.md](https://github.com/cryo2010/nim-vortex/blob/main/THREAT_MODEL.md): what vortex defends against, as a STRIDE
  analysis (Rapid Reset, framing floods, decompression bombs, request smuggling,
  slowloris, resource exhaustion, and more), with how each defense is verified.
- [HARDENING.md](https://github.com/cryo2010/nim-vortex/blob/main/HARDENING.md): how to configure vortex defensively, with
  deployment recipes (behind a proxy, public edge, TLS/mTLS, web app, API).

## Secure responses

Two helpers make secure responses easy: `securityHeaders(...)` returns the OWASP
Secure Headers baseline as a header list, and `setCookie(...)` builds a hardened
`Set-Cookie` (see [Cookies](/guide/cookies)). Both go in
`res.send`'s `headers`:

```nim
proc handler(req: Request, res: Response) =
  res.send(Http200, "ok",
           securityHeaders(hsts = req.isSecure) &
           @[setCookie("sid", newSession(), maxAge = 3600)])
```

The defaults suit an API or JSON endpoint (a locked-down
`Content-Security-Policy`). For an HTML page, pass an appropriate
`contentSecurityPolicy` and `frameOptions`. Enable `hsts` only over TLS, as
above: browsers ignore `Strict-Transport-Security` on plain HTTP.
