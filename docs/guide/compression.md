---
description: "gzip, brotli and zstd response compression and request decompression."
---

# Compression

vortex supports gzip, brotli and zstd compression for requests and responses when built with the matching flags ([below](#build-flags)). **Request decompression** is off by default and generally not recommended. **Response compression** is recommended and enabled via `VortexConfig.compress` (boolean).

## Responses

An eligible response is compressed with the best encoding `Accept-Encoding` offers, 
adding `Content-Encoding` + `Vary: Accept-Encoding`. One that goes out as it is, because the client did not ask, has the `Vary` too, for the sake of shared caches. Negotiation honors q-values (`gzip;q=0` opts out);
on a tie the server prefers **br**, then **zstd**, then **gzip**. A range (`206`) is never compressed. A `blocking:` body negotiates from its own request, but a kept `Response` answered from a worker or a thread your application owns has no request to read `Accept-Encoding` from, so it negotiates nothing and goes out as identity.

A compressed response has other bytes than the ones its `ETag` was made for, so a strong tag becomes a weak one
(`"v1"` is sent as `W/"v1"`), and `Accept-Ranges` is left out. `If-None-Match` still gets its `304` from
`res.sendFile`, `staticHandler` and `req.serveContent`; if you compare tags yourself, ignore the `W/`.

## Requests

The **inbound** direction is opt-in with `config.decompressRequest`: a request
whose `Content-Encoding` is `gzip`, `br`, or `zstd` is transparently decoded into `req.body`,
a gzip body of several members and a zstd one of several frames included. A body that does not
decode, or has anything after its end, is answered `400`; one larger than `maxBodySize` decoded, `413`.
It may have 1000 members or frames, and one more for every 16 KiB of `maxBodySize` (1512 by default), or it is answered `400`.
Streaming routes (`streaming = true`) are not decoded: `req.onBody`, `req.stream` and
`req.read` give the encoded bytes, with `Content-Encoding` still in the request headers,
so the handler decodes them and bounds the decoded size itself.

```nim
var config = initVortexConfig()
config.compress = true              # Enables response compression
config.maxBodySize = 8*1024*1024    # Defends against decompression bomb attacks
config.decompressRequest = true     # Enables request decompression
# ... app.serve(8080, config = config)
```

## Build flags

| Algorithm | Compiler Flags | 
|-----------|---------------|
| brotli    | `-d:httpBrotli --passL:"-lbrotlienc -lbrotlicommon"` |
| gzip      | `-d:httpGzip --passL:-lz` |
| zstd      | `-d:httpZstd --passL:-lzstd`|

With all three:

```sh
nim c -d:httpBrotli -d:httpGzip -d:httpZstd --passL:"-lbrotlienc -lbrotlicommon" \
  --passL:-lz --passL:-lzstd --threads:on app.nim
```

> [!TIP]
> Build with multiple compression options and let the client choose.

> [!CAUTION]
> vortex disables request decompression by default in accordance with OWASP guidelines for attack-surface reduction. Enable at your own risk.
