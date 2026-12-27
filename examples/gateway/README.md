# Gateway

A reverse proxy and load balancer. [vortex](../../README.md) faces the clients over
HTTP/1.1, HTTP/2 and HTTP/3, and [nim-navi](https://github.com/cryo2010/nim-navi) talks to
the origins over HTTP/2 or HTTP/1.1, with mutual TLS where an origin asks for it.

It shows how to forward a request in full duplex without ever holding a body, what has to
happen to headers at a trust boundary, and how a stall, a cut or a cancellation on one side
reaches the other.

```
            h1 h2 h3 + TLS                       h2 + TLS
  client  ----------------->  +---------+  ----------------->  origin a
          client certificate  | gateway |
          (optional)          +---------+  ----------------->  origin b
                                   |             h1 + mTLS
                              :9090 metrics
```

## Run it

Docker, `openssl` and a shell are all it needs.

```sh
sh examples/gateway/run.sh up       # https://localhost:8443/, Ctrl-C stops it
sh examples/gateway/run.sh test     # the test suite, about 7 minutes
sh examples/gateway/run.sh bench    # against nginx
```

`nimble exampleGateway` and `nimble exampleGatewayTest` do the same. All certificates come
from CAs made for the run, so the browser warns. `GATEWAY_PORT` picks another port. The
head of [run.sh](run.sh) lists the other settings.

## What it does

- **Routing** by host (exact, `*.example.com`, `*`) and path prefix. The most specific host
  wins, then the longest prefix.
- **Balancing** to the available origin with the fewest requests in flight. All event loops
  count in the same place.
- **Health**: `GET /healthz` at every origin on a timer (two failures take it out, one
  success brings it back), and three failed requests in a row eject it for ten seconds.
  Requests that were on the way together and fail together count as one.
- **Retries**: once, at another origin, before any byte of a response, and only GET, HEAD,
  OPTIONS, PUT and DELETE that had sent no more than 64 KiB of their body. A POST or PATCH
  is never sent twice.
- **Streaming** both ways at once, trailers included. Neither body is held (save 64 KiB
  that a retry may need): each side is read when the other has taken the last chunk.
- **WebSockets** message by message, with close codes and reasons, and **server-sent
  events** on routes without an idle timeout.
- **Certificates** per host name, and client certificates (optional), which the origin
  learns about. The files are read every two seconds and new ones are used for new
  handshakes. Open connections stay open.
- **Rate limits** per client address and route, shared by all loops. An IPv6 client counts
  by the first 64 bits of its address, for it can choose the rest.
- `/healthz`, `/readyz` and Prometheus `/metrics` on a second, plaintext port (9090) that is
  not reachable through the gateway. The access log is JSON on stderr.

Not included: caching, plaintext listeners or origins, configuration changes without a
restart, and a rate limit that spans several gateways.

## Configuration

One JSON file, [gateway.json](gateway.json) for the demo. Unknown keys are errors.

| Key | Meaning | Default |
|---|---|---|
| `name` | this gateway in `Via`, unique in a chain of proxies | `gateway` |
| `listen` | `port`, `adminPort`, `threads` (0 is one per core), `maxHeader` in bytes | 8443, 9090, 0, 16384 |
| `tls` | `cert`, `key`, `clientCa`, `sni` (`host`, `cert`, `key`), `watchSeconds` | `watchSeconds` 2 |
| `timeouts` | seconds to `connect` and to the head of a `response` | 3, 30 |
| `health` | `path`, `interval`, `timeout`, `failures`, `ejectSeconds` | `/healthz`, 2, 2, 3, 10 |
| `shutdown` | `delay` with `/readyz` failing before the listener closes, then `grace` | 0, 20 |
| `accessLog` | log every request | off |
| `origins` | by name: `url`, `http` (`h2` or `h1`), `ca`, `cert` and `key` for mTLS, `window` in bytes (`h2` only, see below) | `h2`, the system's CAs, 1 MiB |
| `routes` | `host`, `prefix`, `origins`, `maxBody`, `idleTimeout` (0 is none), `rate` (`perSecond`, `burst`) | `*`, `/`, -, 8 MiB, 60, none |

## What changes on the way

Method, target, status, headers (repeated ones too), body and trailers pass unchanged,
except:

| | Request | Response |
|---|---|---|
| Hop-by-hop fields and those `Connection` names | dropped (`TE: trailers` stays) | dropped |
| `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, also with underscores | dropped, then `X-Forwarded-For`, `-Host`, `-Proto` and `Forwarded` say what the gateway saw | - |
| `X-Client-Cert-*` | dropped, then `-Subject` and `-Fingerprint` of a verified certificate | - |
| Malformed names and values | a 400 | dropped |
| `Via` | extended. A request that names this gateway already is a 508 | extended |
| `Host` | the origin's. The client's is in `X-Forwarded-Host` | - |
| `Content-Length` | kept if the body had arrived with the head, else the body is chunked | kept |
| `Expect`, 1xx responses | answered by the gateway | dropped |
| `User-Agent`, `Accept` | navi adds its own if there is none | - |
| `Alt-Svc` | - | the gateway's own |
| `Cookie` | joined into one field, as HTTP/1.1 needs it | - |
| Trailers | without fields that frame, route or authenticate | the same |

The gateway trusts nobody in front of it: its `X-Forwarded-For` has one address, the peer's.

It refuses with a 400 what two servers could read differently: dot segments (also escaped,
between escaped slashes, or with a `;` behind them), `#`, whitespace and backslashes in the
path, and targets that are not a path. For the choice of a route, `/%61dmin` and `//admin`
are `/admin`, and `example.com.` is `example.com`; the origin gets the target as it came. TRACE and CONNECT are a 405. A bare `?` at the end of
a target is lost.

| Answer | When |
|---|---|
| 400 | an odd target, see above, or an HTTP/1.1 client ended its sending side before the response |
| 413 | the body is longer than the route's `maxBody` |
| 429 | over the rate limit |
| 431 | the fields and the target come to more than `maxHeader`, or there are more than 90 fields. Many origins would close the connection, which others share |
| 502 | the origin failed, and so did the retry if there was one, or it answered with a status outside 200 to 599 |
| 503 | no origin is available |
| 504 | no response head in time |

Once a response has begun, a failure ends it visibly unfinished: a reset stream, or a
connection closed before the end. A response that looks complete is complete.

## How it works

| File | |
|---|---|
| [src/gateway.nim](src/gateway.nim) | startup, routing, shutdown |
| [src/proxy.nim](src/proxy.nim) | one exchange: retry, stream, time out, cancel |
| [src/relay.nim](src/relay.nim) | one WebSocket |
| [src/headers.nim](src/headers.nim) | the rules above, as pure functions |
| [src/pool.nim](src/pool.nim), [src/health.nim](src/health.nim) | origins: counts, ejection, checks |
| [src/state.nim](src/state.nim) | what the loops share, and the navi clients |
| [src/certs.nim](src/certs.nim), [src/admin.nim](src/admin.nim), [src/config.nim](src/config.nim) | certificate watcher, operator endpoints, configuration |

**Threads.** One event loop per core with vortex's chronos adapter. A request stays on its
loop, and the navi clients it uses belong to that loop. The loops share the configuration (read-only), the
origins' counters (atomics) and the rate limiters. Two more threads watch the certificates
and serve the operator port.

**Connections to origins.** A loop has a pool of HTTP/1.1 connections per origin, or as
many HTTP/2 connections as it needs, so that one client cannot spoil a connection for the
others on it: at most 100 requests share one, it is replaced after 100 requests that were
broken off, and an upload that is passed on as it comes has one to itself. Health checks
have their own too.

**Backpressure.** `forward` in proxy.nim reads one chunk, writes it, and awaits the
write. The upload is a producer that navi calls when the origin has taken the last chunk.
So a side that stops reading stops the other through the flow control of TCP, HTTP/2 or
QUIC, and what the gateway holds is bounded by a few windows.

**`window`** is how much of a response an HTTP/2 origin may send ahead of the client. A
response whose client has stalled takes that much memory and some more, for the 30 seconds
until the client is cut off, and no response comes faster than about one window per round
trip to the origin. The distance to the client hardly matters for it. Measured with 200
stalled clients, and with one download from an origin at a distance (medians, on a busy
laptop). From an origin next door it is about 850 MB/s with any of them:

| `window` | 200 stalled clients | MB/s at 10 ms | at 50 ms |
|---|---:|---:|---:|
| 256 KiB | 120 MiB | 22 | 5 |
| 512 KiB | 150 MiB | 40 | 10 |
| 1 MiB, the default | 280 MiB | 61 | 18 |
| 2 MiB | 520 MiB | 127 | 36 |
| 4 MiB | 1 GiB | 212 | 55 |
| 8 MiB | 2 GiB | 245 | 62 |

The default favours memory: stalled clients come in numbers, and most origins are near.
Raise it for a distant origin with large responses, and lower it for many slow clients.
With an HTTP/1.1 origin the kernel's buffers do this work, and 200 stalled clients take
about 40 MiB.

**Timeouts.** navi's read timeout bounds a whole HTTP/2 connection, not one stream, so it is
off. One timer per loop looks at all exchanges instead. The time a client takes for its
upload does not count against the origin. vortex cuts off a client that takes nothing of its
response, or sends nothing of its upload, for 30 seconds.

**Cancellation.** When the client leaves, `req.onDisconnect` cancels the exchange, and navi
resets the stream or closes the connection to the origin.

**State.** Nothing is persisted. Health, ejection and rate limits start afresh.

**SIGTERM.** `/readyz` fails, and after `shutdown.delay` the listener closes. Requests in
flight finish, WebSockets are closed with 1001 on both sides, and the process exits 0, at
the latest after `shutdown.grace` seconds.

## Limits

- navi resolves host names with a blocking call on the event loop. Use names that resolve
  quickly, or addresses. The image sets `RES_OPTIONS=timeout:1`, so that a name server
  that does not answer is asked again after 1 s, not 5, and given up on after 2. Each
  search domain in `/etc/resolv.conf` adds 2 more: run it with `--dns-search .`.
- An HTTP/1.1 client that ends its sending side after a request counts as gone, and gets a
  400 if there is no response yet. One that has really left looks the same until something
  is sent to it, and its request would go on at the origin for as long.
- An exchange that streams both ways ends when the client sends nothing for 30 seconds. Use
  a WebSocket for conversations with longer pauses.
- The memory for stalled clients has a bound per response (`window`), but not for all of
  them together.
- An HTTP/1.1 origin that sends more than it was asked for loses the connection, before
  another request is sent on it. Bytes that arrive in the moment after that look cannot be
  told from the answer to the next request, which may be another client's. Use HTTP/2 for an
  origin that you do not trust with that.
- A client that asks for something slow again and again, with nobody else asking, can have
  the origin ejected through its timeouts.
- An origin may close a connection in the moment a request is sent on it. The request counts
  as failed there, and goes to another origin or is answered with a 502.
- A client's WebSocket close without a code reaches the origin as 1000, as navi sends none
  without. The answer to a refused handshake keeps its status and fields, but not its body.
- The certificates for mTLS to origins are read at startup only.
- An HTTP/3 client that is killed says nothing, so the gateway notices after QUIC's idle
  timeout of 30 seconds.
- A body that turns out longer or shorter than its `Content-Length` over HTTP/2 or HTTP/3
  is noticed when it does. The origin may have the beginning of that request by then, and
  sees it broken off.
- Over HTTP/3, nghttp3 removes a malformed field (a line break in a value, say) from a request
  instead of refusing the request, which then goes on without it.

## Tests

`run.sh test` starts two origins and the gateway on a private Docker network. The client is
navi over all three protocols, against both the HTTP/2 and the mTLS HTTP/1.1 origin. The
smuggling client uses python-h2 and aioquic, which send what no proper client would. Each origin logs
what reached it, and the checks read those logs.

| Check | What has to hold |
|---|---|
| exchanges | methods, statuses, headers, bodies and trailers arrive unchanged. An echo returns before the upload ends. Forged headers do not get through. Server-sent events arrive one by one. WebSockets keep subprotocol, close codes and refusals |
| neighbours | an origin breaks off without an answer: what may be repeated arrives whole at the other one, the rest is a 502 and runs once. A header too large for the origin is refused. Cookies that origins set reach no other client's request. One client that holds 1200 requests open and breaks them off, with stalled uploads beside them, disturbs nobody |
| smuggling | malformed and ambiguous requests are refused and reach no origin, or never whole if only the end of the body gives them away. Odd responses of an origin are not passed on as if they were sound, and what an origin sends unasked reaches nobody |
| endings | a client that leaves is noticed by a silent origin within 2 s. An upload or a response cut in half is never taken for complete |
| backpressure | with either side stalled, the sender stops within 40 MiB of what the receiver took, and the gateway's memory grows by less than 32 MiB. The hashes match afterwards |
| crowd | 200 clients that take nothing cost the gateway less than 2 MiB each, and another client is served within a second |
| ratelimit | N per second over four loops stays within 10 % |
| rotation | 50 rotations of every certificate and of the client CA under load without a failed request, each seen by new handshakes |
| failover | each origin is killed and restarted under load. Idempotent requests all succeed, no POST runs twice, the origin rejoins |
| shutdown | SIGTERM with requests, transfers and WebSockets in flight: all end properly, exit code 0 |
| grace | after SIGTERM the gateway serves on for `delay` while `/readyz` fails, and what does not end is cut off after `grace`. A SIGTERM during the start is not lost |

`GATEWAY_BYTES=1073741824` runs the backpressure check with 1 GiB.

## Compared with nginx

`run.sh bench`: 64 requests at a time, 4 threads or workers in each proxy, no access logs, mutual TLS
to the same origin, everything on one busy laptop (Apple silicon, Docker). Two runs, for
orientation only: the host was shared, so the numbers differ much between runs.

| Client | Response | Proxy | Requests/s | MB/s | p99, ms |
|---|---|---|---:|---:|---:|
| HTTP/1.1 | 100 bytes | gateway | 35 000 to 90 000 | | 3.5 to 8.9 |
| | | nginx 1.27 | 39 000 to 159 000 | | 1.0 to 8.5 |
| | 1 MB | gateway | | 1050 to 2300 | 54 to 235 |
| | | nginx 1.27 | | 810 to 2140 | 65 to 368 |
| HTTP/2 | 100 bytes | gateway | 31 000 to 63 000 | | 6.1 to 11 |
| | | nginx 1.27 | 46 000 to 101 000 | | 3.6 to 6.6 |
| | 1 MB | gateway | | 1970 to 2010 | 91 to 119 |
| | | nginx 1.27 | | 1410 to 1660 | 97 to 125 |

nginx handles more small requests; for large bodies the two are close. Both run with
response buffering off, as the gateway has none.
