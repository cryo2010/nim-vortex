---
description: "Compiler flags for release builds, plaintext builds and optional compression."
---

# Build flags

Release builds use:

```sh
nim c --mm:orc --threads:on -d:danger --passC:-flto app.nim
```

`--mm:atomicArc` works too. `--mm:refc` is refused: its collector frees what the event
loops still use.

| Flag | Default | Effect |
|------|---------|--------|
| `-d:plainHttp` | Off | Zero-dependency cleartext build (h1 + h2c); removes OpenSSL and TLS/h2-over-TLS/h3 |
| `-d:wsDeflate` (`--passL:-lz`) | Off | WebSocket permessage-deflate compression via zlib |
| `-d:httpGzip` / `-d:httpBrotli` / `-d:httpZstd` | Off | Response + request compression codecs (see [Compression](/guide/compression) for link flags) |
| `--mm:orc -d:gcAtomicArc`, in this order | Off | Atomic reference counts for the plain refs that handlers capture and copy (see [What handlers share](/guide/handlers#what-handlers-share)) |

The codecs are all off by default, so the standard build pulls in no extra compression libraries.
