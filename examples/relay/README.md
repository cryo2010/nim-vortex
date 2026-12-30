# relay: a realtime event hub

Backends `POST` events to channels. Clients subscribe over SSE or WebSocket, see who
is present, and resume by event id after a disconnect. Nothing is lost, and what may
arrive twice is recognised by its id.

```sh
nimble exampleRelay        # the stack, with a browser demo at https://localhost:8443/
nimble exampleRelayTest    # the test suite
```

It needs Docker, openssl and Nim. `run.sh` lists the settings, such as
`RELAY_HOST_PORT` if 8443 is taken. Certificates and secrets are made for each run.

```
publishers --h1/h2--+            +--> relay-a --+
                    +- HAProxy --+              +-- Redis
subscribers -h1/h2--+            +--> relay-b --+
subscribers --h3-----------------^ (HAProxy's TCP mode does not carry QUIC)
```

## Endpoints

| | |
|---|---|
| `POST /channels/:name/events` | Publish `{"data": ..., "event": "name"}`; `event` is optional, and not `open`, `reset` or `error`. Answers `{"id", "duplicate"}` once the event is on disk. |
| `GET /channels/:name/sse` | Subscribe over SSE. |
| `/channels/:name/ws` | Subscribe over WebSocket. Each message is `{"id", "event", "data"}`. |
| `GET /channels/:name/presence` | Who is subscribed, on all replicas. |
| `/healthz`, `/readyz`, `/metrics` | `/readyz` answers 503 once the replica is to stop. |

**Tokens** go into `Authorization: Bearer`, or into `?token=` where a browser cannot
set headers. A token is `<pub|sub>.<channel>.<expires>.<member>.<HMAC-SHA256>`: good
for one channel, and for either publishing or subscribing. A subscription ends when
its token expires. A WebSocket handshake that sends an `Origin` must also come from
one of `RELAY_ORIGINS`.

**Resuming.** Reconnect with `Last-Event-ID` (EventSource does so itself) or
`?last_event_id=`. The first message is `open`, whose id is the place to resume from
when nothing else has come yet. A client that was away for longer than the log goes
back gets `reset` instead of a silent gap: it should load its state anew. Delivery is
at least once and in order, so a client ignores ids it has seen.

**Publishing twice.** Without an answer, a publisher cannot know whether its event was
stored. With an `Idempotency-Key` it can repeat the call for ten minutes, and gets the
first one's id.

## How it works

**Threads.** Each replica has

- four event loops (chronos). Each has its own table of subscribers, which no other
  thread touches, so there are no locks on the way out;
- eight workers for `req.blocking`, each with a Redis connection: they publish, read
  the log for resuming clients, and read presence;
- one tail thread. It follows the log with `XREAD` and posts each batch to every loop
  (`loop.post`). A batch holds plain values only. The loop encodes an event once and
  writes it to all its subscribers;
- one presence thread.

**Joining without a gap.** A new subscriber is first entered into the loop's table,
where live events are held for it. Then it is sent the log after its last id, a page
at a time, then the held events it has not had, and from there on it is live.

**Slow readers** are dropped, never buffered without limit. Before each write the
relay compares what the client has not taken yet with `RELAY_MAX_BACKLOG` (1 MiB). A
client that would go over is cut off, and can resume from its last id. For WebSockets
vortex does this itself (`maxWsSendBacklog`). A client that is still behind when its
subscription ends has 5 s to read the rest. A batch too large for one write is read
from the log by each subscriber at its own pace, a page at a time. One that takes nothing
for 30 s then is cut off by vortex's `writeTimeout`.

**What is persisted.** Events, in Redis Streams, with `appendfsync always`: an answered
publish survives a crash of Redis. Each channel keeps about `RELAY_HISTORY` events
(100,000). Idempotency keys last ten minutes. Presence is one hash per replica that
expires after `RELAY_PRESENCE_TTL` (10 s) without a heartbeat, so the members of a
crashed replica go away. The relay itself keeps nothing.

**SIGTERM.**

1. For 2 s `/readyz` fails while all else goes on, so that HAProxy stops sending
   clients (`drainDelay`).
2. Over the next 5 s the subscribers are sent away, a few at a time: SSE streams end,
   WebSockets close with 1001. SSE clients were told a random `retry`, so they do not
   come back as one. Who comes back to this replica nonetheless, as a browser does on
   the HTTP/2 connection it has, is served until the end: an `EventSource` that gets
   a 503 gives up for good.
3. The listener closes, and requests in progress have 5 s (`shutdownGrace`). A client
   that has not read its close by then is cut off.
4. The tail and presence threads stop, and the process exits with 0.

**When Redis is away** publishing answers 503, and subscribers stay connected and get
what they missed when it is back. Each attempt to connect is short, so that none outlasts
the outage by much. That goes for looking up its name too, when the name server does not
answer: the image sets `RES_OPTIONS=timeout:1`, so the resolver asks again every second,
not every 5. After two questions it goes on to the name in each search domain of
`/etc/resolv.conf`, and does not notice meanwhile that the plain name is back. Run the
relay without search domains (`--dns-search .`), or end `REDIS_HOST` in a dot.

`Dockerfile` runs the relay as `nobody`, with a health check. It refuses to start
without a certificate and a secret of at least 32 characters. `src/config.nim` has
every setting. `RELAY_DEMO=1` adds the demo page, which hands a token to anyone who
asks: not for production.

## Tests

`run.sh test` runs the stack and checks it with
[nim-navi](https://github.com/cryo2010/nim-navi) clients on h1, h2 and h3:

| `RELAY_CHECKS` | |
|---|---|
| `units` | tokens, ids, wire formats, the chain |
| `functional` | rights and origins, resume, reset, idempotency, a 5 MB burst, token expiry, presence |
| `idle` | connections with no events for 90 s; SSE clients that insist on the heartbeats |
| `drain` | how a replica that is to stop sends its subscribers away, and what it answers to those who still come |
| `sigterm` | both replicas restarted under load; every connection must end cleanly |
| `sigkill` | both replicas killed under load |
| `redis` | Redis killed, then restarted, under load |
| `stalled` | 50 clients that stop reading, all on one replica; the p99 of its other clients may double at most. They are compared with the quieter of the phases before and after, or with the other replica at the same time if that was slow too |
| `slow` | clients that read one byte a second, while the channel is busy and when their token expires |
| `crash` | presence after a replica is killed |

Under load every event carries a hash of the ones before it, and each subscriber works
the hashes out for itself. One lost, repeated, altered or swapped event fails the run,
and so does a subscriber that gets nothing for 8 s while events are published. Only an
HTTP/3 client whose replica was killed may: nothing tells it.

CI uses 180 subscribers. The full profile is

```sh
RELAY_SUBSCRIBERS=2000 RELAY_PROCS=2 RELAY_CHECKS="sigterm sigkill" nimble exampleRelayTest
```
