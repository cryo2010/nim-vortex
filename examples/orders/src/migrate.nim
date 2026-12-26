## Schema changes, applied once each by a one-shot container before the replicas
## start. They must suit the old replicas too, which are still serving.

import std/[json, os, strutils]
import db, secrets, settings

const migrations = [
  """
  create table tenants (id text primary key);
  create table users (
    id text primary key,
    tenant_id text not null references tenants,
    email text not null,
    password_hash text not null,
    unique (tenant_id, email));
  create table api_tokens (
    token_hash text primary key,
    tenant_id text not null references tenants);
  create table sessions (
    id_hash text primary key,
    tenant_id text not null references tenants,
    user_id text not null references users,
    csrf_token text not null,
    expires_at timestamptz not null);
  create index on sessions (user_id);
  create table orders (
    seq bigint generated always as identity,
    id text primary key,
    tenant_id text not null references tenants,
    idempotency_key text not null,
    request_hash text not null,
    response text,
    status text not null default 'open' check (status in ('open', 'cancelled')),
    currency text not null,
    reference text not null,
    total_cents bigint not null,
    items jsonb not null,
    created_at timestamptz not null default now());
  create unique index orders_idempotency on orders (tenant_id, idempotency_key);
  create index orders_page on orders (tenant_id, seq desc);
  """,
  """
  create table order_events (
    order_id text not null references orders,
    kind text not null check (kind in ('created', 'cancelled')),
    at timestamptz not null default now(),
    primary key (order_id, kind));
  """
]

proc seed(path: string) =
  ## Demo tenants: {"tenants": [{"id", "tokens": [..], "users": [{"email", "password"}]}]}
  for t in parseFile(path)["tenants"]:
    let tenant = t["id"].getStr
    query("insert into tenants values ($1) on conflict do nothing", tenant)
    for token in t["tokens"]:
      query("insert into api_tokens values ($1, $2) on conflict do nothing",
            sha256Hex(token.getStr), tenant)
    for u in t["users"]:
      query("insert into users values ($1, $2, $3, $4) on conflict (tenant_id, email) " &
            "do update set password_hash = excluded.password_hash",
            "usr_" & randomHex(12), tenant, u["email"].getStr,
            hashPassword(u["password"].getStr))

proc migrate*() =
  ## Connects as the owner of the schema and leaves the service's own role with
  ## no more than it needs.
  connect(databaseUrl(), 60_000)
  # One migration at a time; the lock ends with the connection.
  query("select pg_advisory_lock(430)")
  query("create table if not exists schema_migrations (version int primary key, " &
        "applied_at timestamptz not null default now())")
  let done = query("select coalesce(max(version), 0) from schema_migrations")[0][0].parseInt
  for i in done ..< migrations.len:
    transaction:
      script(migrations[i])
      query("insert into schema_migrations (version) values ($1::int)", $(i + 1))
    echo "applied migration ", i + 1
  let password = secret("ORDERS_APP_PASSWORD")
  if password.len > 0:
    if not password.allCharsInSet(Letters + Digits):
      raise newException(ValueError, "ORDERS_APP_PASSWORD must be letters and digits")
    if query("select 1 from pg_roles where rolname = 'orders_app'").len == 0:
      script("create role orders_app login")
    script("alter role orders_app password '" & password & "'; " &
           "revoke all on all tables in schema public from orders_app; " &
           "grant select, insert, update on orders to orders_app; " &
           "grant insert on order_events to orders_app; " &
           "grant select, insert, delete on sessions to orders_app; " &
           "grant select on users, api_tokens to orders_app")
  let seedFile = getEnv("ORDERS_SEED_FILE")
  if seedFile.len > 0: seed(seedFile)
  disconnect()
  echo "schema is at version ", migrations.len
