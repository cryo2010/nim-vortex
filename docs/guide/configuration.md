---
description: "VortexConfig, timeouts, thread counts and client addresses behind a proxy."
---

# Configuration

The server's `VortexConfig` is passed to `serve`/`start`. It carries the TLS
material, timeouts, worker/thread counts, and the feature toggles used
throughout this guide.

```nim
var config = initVortexConfig(
  address = "::",                 # dual-stack (default); pin a family with "0.0.0.0"
  numThreads = 0,                 # 0 = one event loop per core
  compress = true,                # response compression (default: off)
  decompressRequest = true,       # decode gzip/br/zstd request bodies (default: off)
  responseTimeout = 30,           # seconds before an unanswered request gets a 503 (default: 0 = off)
  writeTimeout = 30,              # close a client that stops draining its response (default; 0 = off)
  shutdownGrace = 10)             # seconds to drain in-flight work on shutdown
config.serverHeader = "acme"      # fields are settable before serving

var app = newVortex()
app.get("/", hello)
app.serve(8080, config = config)
```

## Stopping a server

End a server you `start`ed with `close()`. Dropping the last reference to it does
not stop it: it goes on serving and is never freed. If a process starts and
closes servers over and over, build it with `-d:useMalloc`: Nim's default
allocator does not return the heap of a thread that has ended, which is some MB
for each start and close.

How a stop request drains the server, and how to give a load balancer notice of
it, is in [Server lifecycle](/guide/lifecycle).

## Client address behind a proxy

`req.remoteAddress` is the direct peer.
Behind an L4 / TLS-passthrough load balancer (AWS NLB, HAProxy in TCP mode),
enable the **PROXY protocol** so vortex uses the real client address the
balancer prepends (v1 and v2, TCP over IPv4/IPv6), honored only from a trusted
peer:

```nim
initVortexConfig(proxyProtocol = ProxyProtocol.Require,   # or ProxyProtocol.Optional
                 trustedProxies = @["10.0.0.0/8"])        # IPs/CIDRs; empty = any peer
```

`ProxyProtocol.Require` drops a connection without a valid header from a trusted peer;
`ProxyProtocol.Optional` uses the header when present and otherwise treats the peer as a
direct client. A header from an untrusted peer is never believed. The setting is for the TCP listener:
HTTP/3 has no such header, is served without one under `Require` too, and `req.remoteAddress` is the
sender of the QUIC packets there. If every request has to come through the balancer, do not let the UDP
port be reached, or turn HTTP/3 off with `http3 = false`. Behind an L7
proxy that sets `X-Forwarded-For`, recover the origin client from
`req.forwardedFor` under a trust policy you control (see [Requests](/guide/requests)).

## More configuration

- [Compression](/guide/compression)
- [TLS](/guide/tls)
- [Request size limits](/guide/limits)
- [Observability](/guide/observability): access logs and metrics
- [Hardening guide](https://github.com/cryo2010/nim-vortex/blob/main/HARDENING.md): every security-relevant setting, with deployment recipes
