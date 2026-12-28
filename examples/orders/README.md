# Orders: a JSON API that is deployed without failing a request

A multi-tenant order API on Postgres. Two replicas run behind HAProxy and are
replaced one at a time while clients keep sending. The API is small on purpose:
the deployment around it is the point.

```
nimble exampleOrders        # run it until Ctrl-C (or: sh examples/orders/run.sh up)
nimble exampleOrdersTest    # roll it under load, break it, reconcile the records
```

Needs Docker and openssl. `up` prints a `curl` command with a token to start from;
`ORDERS_HTTPS_PORT` moves it off port 8443.

```
client --TLS, h1 or h2--> HAProxy (TCP mode) --PROXY v2--> orders-a, orders-b --> Postgres
                             \--GET /readyz--> admin listener :9000
```

TLS ends at vortex. HAProxy in TCP mode does not carry QUIC, so there is no HTTP/3.

## API

| | |
| --- | --- |
| `POST /login` | `{tenant, email, password}`: starts a session, answers with a `csrfToken` |
| `POST /logout` | ends the session |
| `POST /orders` | `{currency, reference?, items: [{sku, quantity, unitPriceCents}]}`; needs `Idempotency-Key` |
| `GET /orders?limit=&cursor=` | newest first; pass `nextCursor` on for the next page |
| `GET /orders/:id` | one order |
| `POST /orders/:id/cancel` | may be repeated |
| `GET /healthz` | the process is alive (also on the admin port) |

Admin port, not published: `/healthz`, `/readyz`, `/metrics` (Prometheus).

An API client sends `Authorization: Bearer <token>`. A browser gets a session cookie
from `/login` and sends the `csrfToken` as `X-CSRF-Token` with every `POST`.

Errors are `{"error": {"code", "message", "fields"?}}`. Unreadable input is a 400;
readable input that breaks a rule is a 422 that names each field. What vortex refuses
before a handler runs (404 for an unknown path, 405, 413, 431, a full queue) is plain
text.

## How it works

**Threads.** The sync adapter. Event loops (`ORDERS_LOOPS`) only parse, answer
`/healthz` and hand each request to a worker as one `req.blocking:` body, which holds
the whole transaction. A worker owns one Postgres connection, opened in
`onWorkerStart`, so `ORDERS_WORKERS` is the pool size.

**Overload.** The queue decides how long a stall of the database or the host goes
unnoticed: at 200 requests per second, 16 workers and 256 places last 1.3 seconds.
More workers help when the database is slow, not when it stops. At most `ORDERS_QUEUE`
requests wait for a worker; the next one gets a 503 with `Retry-After` at once. A
request that waited longer than `ORDERS_QUEUE_TIMEOUT_MS` gets one too, without
touching the database. Every statement has a deadline of its own
(`ORDERS_DB_TIMEOUT_MS`), kept by the client side: a `statement_timeout` does not help
when Postgres itself stands still. A broken connection is replaced when a worker next
needs it.

**Idempotency.** A unique index on `(tenant_id, idempotency_key)` decides; the order's
row stores a hash of the request and the response. A repeated key gets the first
answer with `Idempotent-Replayed: true`, or a 422 if the order differs. A 503 may hide
a commit whose answer was lost, so repeat it with the same key.

**Sessions** are rows, found by a hash of the id in a signed `__Host-` cookie. Every
login makes a new id and ends the session the client came with. Logins are limited per
client address and account, and per client address: a password hash costs a worker
some 100 ms.

**Secret rotation.** `ORDERS_SESSION_SECRETS` is a list: the first signs, all are
accepted. Deploy `old,new`, then `new,old`, and `new` alone once the last session
signed with `old` has expired (`ORDERS_SESSION_HOURS`).

**Logs** are JSON lines on stdout: one `request` line for every request, from vortex's
`onComplete`, those vortex refused included, and one `exception` line with the cause
from `onError`. `X-Request-Id` and the ids of a valid `traceparent` are logged. A
thread of its own writes them, so a slow stdout does not stall a loop; past 16 MiB
unwritten, lines are dropped and counted.

**Readiness** does not look at the database. The replicas share it: if all of them
turned "not ready" with it, clients would get refused connections and not a 503.

## What is persisted

Orders, their events, sessions and accounts, all in Postgres. The replicas keep nothing:
log lines go to stdout, and metrics and login limits start again at zero.
`run.sh` deletes its Postgres when it ends.

## SIGTERM

1. `/readyz` answers 503, everything else goes on for `ORDERS_DRAIN_DELAY` seconds.
   HAProxy sees two failed checks within one second and sends new connections elsewhere.
2. The listener closes. HTTP/2 clients get a GOAWAY, idle HTTP/1.1 connections are
   closed, and requests that have begun are finished, for `ORDERS_SHUTDOWN_GRACE`
   seconds at most.
3. The workers close their Postgres connections. The admin port stays for
   `ORDERS_METRICS_LINGER` seconds with `orders_drained 1`, so that a last scrape gets
   the final counts. Then the process exits with 0.

A client can still send on a connection at the moment it is closed. It must repeat such a
request once on a new connection, which `Idempotency-Key` makes safe for a `POST`.

Migrations run in a container of their own before the replicas. The old replicas are
still serving then, so a migration must suit both versions.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `ORDERS_DATABASE_URL` | | libpq connection string; give it a `connect_timeout`. That does not cover looking up the host: the image sets `RES_OPTIONS=timeout:1`, and `--dns-search .` keeps search domains from adding to it |
| `ORDERS_SESSION_SECRETS` | | comma-separated, 32 characters or more each |
| `ORDERS_TLS_CERT`, `ORDERS_TLS_KEY` | | PEM files |
| `ORDERS_TRUSTED_PROXIES` | | peers that must send a PROXY header; empty: no proxy |
| `ORDERS_PORT`, `ORDERS_ADMIN_PORT` | 8443, 9000 | |
| `ORDERS_LOOPS`, `ORDERS_WORKERS`, `ORDERS_QUEUE` | 2, 16, 256 | one replica must carry the whole load during a deploy |
| `ORDERS_DB_TIMEOUT_MS`, `ORDERS_QUEUE_TIMEOUT_MS` | 2000, 5000 | |
| `ORDERS_DRAIN_DELAY`, `ORDERS_SHUTDOWN_GRACE`, `ORDERS_METRICS_LINGER` | 3, 15, 2 | seconds |
| `ORDERS_SESSION_HOURS` | 12 | |
| `ORDERS_DEMO` | | `1`: make up a session secret; fit for one replica only |

The first two can also be read from a file, named by `ORDERS_DATABASE_URL_FILE` and
`ORDERS_SESSION_SECRETS_FILE`. Without them the service does not start.

`orders migrate` connects as the schema's owner. It creates the role the replicas use
if `ORDERS_APP_PASSWORD` (or `_FILE`) is set, and demo accounts from `ORDERS_SEED_FILE`.

## What the test shows

`verify/` is the judge, a client built on [nim-navi](https://github.com/cryo2010/nim-navi).
It writes every request it puts on the wire to a ledger, with the hidden re-sends of navi
turned off and a check that none is missing. A request may be repeated
once, on a new connection, and only after a GOAWAY or a connection that closed before any
byte of the response.

1. Session fixation, CSRF, tampered cookies, other tenants, password guessing, bad input,
   and malformed HTTP on a raw socket.
2. Open-loop HTTP/1.1 and HTTP/2 load while each replica is replaced twice and the
   session secret is rotated. One wrong or missing answer fails the test. Inserts are
   slowed by 20 ms, so requests are always open when a replica is told to stop, and
   Postgres is paused for half a second while one replica carries the whole load.
   HAProxy's own counters must show no refused connection, because it hides those by
   trying the other replica.
3. A deploy that drops the old secret: only the old sessions end.
4. An exception in every query: a bare 500 for the client, one log line with the cause.
5. 10,000 order ids: no new metric series.
6. Postgres paused under 300 orders per second: 99% of `/healthz` stay within 100 ms and all
   within 500 ms, on an HTTP/2 connection with queries pending; the rest is shed, memory stays level, and service
   returns by itself. A process of its own times `/healthz`, so the load does not
   disturb it, and nothing is subtracted.
7. Postgres restarted under load: the workers reconnect.
8. Reconciliation of the whole run: the ledger, the access logs of all replicas and their
   last metrics agree on every status; ledger and log agree request by request, on status,
   client address and trace id; each confirmed idempotency key has exactly one row; and no
   request was carried out by a replica that then left without answering.

`tests/` has unit tests, and shows the exception hooks on sync, `blocking:` and async
handlers with both async adapters.

For a longer run raise `ORDERS_LOAD_H1`, `ORDERS_LOAD_H2` (operations per second),
`ORDERS_ROUNDS` and `ORDERS_OUTAGE_SECONDS`. `ORDERS_LOGS=dir` keeps the records.
