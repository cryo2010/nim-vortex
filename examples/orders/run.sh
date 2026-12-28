#!/bin/sh
# The orders example: two replicas behind HAProxy, on Postgres.
#
#   sh examples/orders/run.sh up      run it until Ctrl-C
#   sh examples/orders/run.sh test    roll it under load, break it, reconcile
#
# Needs docker and openssl. Env:
#   ORDERS_HTTPS_PORT    host port for `up`                       (default 8443)
#   ORDERS_LOAD_H1/_H2   operations per second during the rollout (default 60/120)
#   ORDERS_ROUNDS        times each replica is replaced           (default 2)
#   ORDERS_OUTAGE_SECONDS  overload while Postgres is paused        (default 20)
#   ORDERS_RUN_ID        isolation id for docker names            (default this PID)
#   ORDERS_LOGS       keep the test's records and the container logs in this directory
set -eu

mode=${1:-}
case "$mode" in up|test) ;; *) echo "usage: run.sh up|test" >&2; exit 2 ;; esac
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
id="${ORDERS_RUN_ID:-$$}"
p="vortex-ex-orders-$id"
label="vortex-ex-orders=$id"
rounds=${ORDERS_ROUNDS:-2}
[ "$rounds" -ge 2 ] || { echo "ORDERS_ROUNDS must be 2 or more" >&2; exit 2; }
postgres=postgres:17-alpine
haproxy=haproxy:3.0
base=menci/archlinuxarm:latest
[ "$(docker version -f '{{.Server.Arch}}')" = amd64 ] && base=archlinux:latest

tmp=$(mktemp -d)
certs="$tmp/certs"; secrets="$tmp/secrets"; results="$tmp/results"
mkdir "$certs" "$secrets" "$results" "$results/logs"

# docker hears a second Ctrl-C even where this shell ignores it. Each step can be
# repeated, and is until it went through.
again() {
  for _ in 1 2 3 4 5; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done
  echo "$0: could not $*" >&2
}
remove_containers() {
  ids=$(docker ps -aq --filter "label=$label") || return
  [ -z "$ids" ] || docker rm -fv $ids
}
remove_network() {
  ids=$(docker network ls -q --filter "name=^$p\$") || return
  [ -z "$ids" ] || docker network rm $ids
}
remove_images() {
  for t in app verify tests; do
    ids=$(docker images -q "$p-$t") || return
    [ -z "$ids" ] || docker rmi "$p-$t" || return
  done
}

cleanup() {
  rc=$?
  trap - EXIT
  trap '' INT TERM   # a second Ctrl-C must not cut this short
  set +e
  if [ "$rc" -ne 0 ] && [ "$mode" = test ]; then
    echo "--- FAILED ($rc); last lines of every container ---" >&2
    for c in $(docker ps -aq --filter "label=$label"); do
      docker inspect -f '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}}' "$c" >&2
      docker logs "$c" 2>&1 | grep -v '"event":"request"' | tail -8 >&2
      docker logs "$c" > "$results/$c.log" 2>&1
    done
  fi
  again remove_containers
  again remove_network
  again remove_images
  if [ -n "${ORDERS_LOGS:-}" ] && [ "$mode" = test ]; then
    mkdir -p "$ORDERS_LOGS" && cp -R "$results/." "$ORDERS_LOGS/"
  fi
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

say() { printf '\n=== %s  [%ss]\n' "$1" "$(( $(date +%s) - began ))"; }
began=$(date +%s)
random() { openssl rand -hex "$1"; }

build() {  # target
  docker build -q -f "$here/Dockerfile" --target "$1" --build-arg BASE="$base" \
    -t "$p-$1" "$root" >/dev/null
}

# --- secrets, made up for this run -----------------------------------------

make_secrets() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout "$tmp/ca.key" \
    -out "$certs/ca.pem" -subj "/CN=vortex-ex-orders" >/dev/null 2>&1
  printf 'subjectAltName=DNS:orders,DNS:localhost,IP:127.0.0.1\n' > "$tmp/san"
  openssl req -newkey rsa:2048 -nodes -keyout "$certs/key.pem" -out "$tmp/csr" \
    -subj "/CN=orders" >/dev/null 2>&1
  openssl x509 -req -in "$tmp/csr" -CA "$certs/ca.pem" -CAkey "$tmp/ca.key" \
    -CAcreateserial -days 30 -extfile "$tmp/san" -out "$certs/cert.pem" >/dev/null 2>&1

  random 16 > "$secrets/owner-password"
  random 16 > "$secrets/app-password"
  url() { echo "host=postgres dbname=orders user=$1 password=$(cat "$2") connect_timeout=2$3"; }
  url postgres "$secrets/owner-password" "" > "$secrets/owner-url"
  # The server gives up on a statement soon after the service has.
  url orders_app "$secrets/app-password" \
    " options='-c statement_timeout=3s -c idle_in_transaction_session_timeout=10s'" \
    > "$secrets/app-url"

  # The steps of a rotation: every replica must accept the new secret before the
  # first one signs with it.
  old=$(random 32); new=$(random 32)
  echo "$old" > "$secrets/sessions.1"
  echo "$old,$new" > "$secrets/sessions.2"
  echo "$new,$old" > "$secrets/sessions.3"
  echo "$new" > "$secrets/sessions.4"

  {
    printf '{"tenants":['
    for t in acme globex; do
      [ $t = acme ] || printf ','
      printf '{"id":"%s","tokens":["%s"],"users":[' $t "$(random 24)"
      for n in 1 2 3 4 5 6 7 8 9 10; do
        [ $n = 1 ] || printf ','
        printf '{"email":"user%s@%s.example","password":"%s"}' $n $t "$(random 12)"
      done
      printf ']}'
    done
    printf ']}'
  } > "$secrets/seed.json"
  chmod 755 "$certs" "$secrets" "$results"
  chmod 644 "$certs"/* "$secrets"/*   # read by the containers' own users
}

# --- the stack --------------------------------------------------------------

await_exit() {  # name: sets code to its exit code
  # In the background, because the shell handles a signal only between two commands
  # or in `wait`.
  docker wait "$p-$1" > "$tmp/exit-code" & wait $!
  code=$(cat "$tmp/exit-code")
}

run() { docker run --label "$label" --network "$p" "$@"; }

start_data() {
  docker network create --label "$label" "$p" >/dev/null
  run -d --name "$p-postgres" --network-alias postgres -v "$secrets":/secrets:ro \
    -e POSTGRES_DB=orders -e POSTGRES_PASSWORD_FILE=/secrets/owner-password \
    "$postgres" >/dev/null
  wait_postgres
  run --rm -v "$secrets":/secrets:ro -e ORDERS_DATABASE_URL_FILE=/secrets/owner-url \
    -e ORDERS_APP_PASSWORD_FILE=/secrets/app-password \
    -e ORDERS_SEED_FILE=/secrets/seed.json "$p-app" migrate
}

wait_postgres() {
  i=0
  until docker exec "$p-postgres" pg_isready -q -h 127.0.0.1 -U postgres -d orders; do
    i=$((i + 1)); [ "$i" -lt 120 ] || { echo "Postgres did not start" >&2; return 1; }
    sleep 0.5
  done
}

start_proxy() {  # [docker run options]
  # A copy, because a checkout made with a strict umask is not readable for its user.
  cp "$here/haproxy.cfg" "$tmp/"; chmod 644 "$tmp/haproxy.cfg"
  run -d --name "$p-haproxy" --network-alias haproxy --network-alias orders "$@" \
    -v "$tmp/haproxy.cfg":/usr/local/etc/haproxy/haproxy.cfg:ro "$haproxy" >/dev/null
  # The only peer whose PROXY header the replicas believe.
  proxy_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
    "$p-haproxy")
}

generation=0
start_replica() {  # a|b step-of-the-secret-rotation
  generation=$((generation + 1))
  echo "$generation" > "$tmp/$1"
  run -d --name "$p-$1" --network-alias "orders-$1" --stop-timeout 40 --dns-search . \
    --log-driver json-file --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$certs":/certs:ro -v "$secrets/app-url":/run/secrets/db:ro \
    -v "$secrets/sessions.$2":/run/secrets/sessions:ro \
    -e ORDERS_TLS_CERT=/certs/cert.pem -e ORDERS_TLS_KEY=/certs/key.pem \
    -e ORDERS_DATABASE_URL_FILE=/run/secrets/db \
    -e ORDERS_SESSION_SECRETS_FILE=/run/secrets/sessions \
    -e ORDERS_TRUSTED_PROXIES="$proxy_ip" "$p-app" >/dev/null
}

stop_replica() {  # a|b: SIGTERM, then keep its log
  docker stop "$p-$1" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$p-$1")
  log="$results/logs/$1-$(cat "$tmp/$1")"
  docker logs "$p-$1" > "$log.log" 2> "$log.stderr"
  docker rm "$p-$1" >/dev/null
  [ "$code" = 0 ] || { echo "replica $1 ended with $code" >&2; cat "$log.stderr" >&2; return 1; }
  if [ -s "$log.stderr" ]; then echo "replica $1 wrote to stderr:"; cat "$log.stderr"; fi
}

if [ "$mode" = up ]; then
  say "building"; build app
  make_secrets
  start_data
  start_proxy -p "${ORDERS_HTTPS_PORT:-8443}:8443"
  start_replica a 1; start_replica b 1
  url="https://localhost:${ORDERS_HTTPS_PORT:-8443}"
  i=0
  until openssl s_client -connect "${url#https://}" -CAfile "$certs/ca.pem" \
      -verify_return_error </dev/null >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "the API did not come up" >&2; exit 1; }
    sleep 0.5
  done
  token=$(sed 's/.*"acme","tokens":\["\([0-9a-f]*\)".*/\1/' "$secrets/seed.json")
  cat <<EOF

The API is at $url. Accounts: $secrets/seed.json

  curl --cacert $certs/ca.pem $url/orders \\
    -H 'Authorization: Bearer $token' \\
    -H 'Idempotency-Key: first' -H 'Content-Type: application/json' \\
    -d '{"currency":"EUR","items":[{"sku":"A-1","quantity":2,"unitPriceCents":1250}]}'

Logs:     docker logs -f $p-a
Metrics:  docker exec $p-a orders probe http://127.0.0.1:9000/metrics
Ctrl-C ends it and deletes everything, the database included.
EOF
  await_exit haproxy
  echo "HAProxy ended" >&2
  exit 1
fi

# --- test -------------------------------------------------------------------

say "building"
build tests; build verify; build app
docker run --rm --label "$label" "$p-tests"

say "starting"
make_secrets
if out=$(docker run --rm --label "$label" -e ORDERS_DATABASE_URL=x -e ORDERS_TLS_CERT=x \
         -e ORDERS_TLS_KEY=x "$p-app" 2>&1); then
  echo "it started without a session secret" >&2; exit 1
fi
echo "without a secret: $out"
start_data
as_service() { docker exec "$p-postgres" psql -qX -U orders_app -d orders -c "$1"; }
as_service "select from orders" >/dev/null
for no in "delete from orders" "delete from order_events" "update sessions set user_id = ''" \
          "update users set password_hash = ''" "insert into api_tokens values ('', '')"; do
  if as_service "$no" >/dev/null 2>&1; then
    echo "the service's own role may: $no" >&2; exit 1
  fi
done
start_proxy
# A SIGTERM that comes while a replica still starts must end it all the same.
docker pause "$p-postgres" >/dev/null   # its workers wait here to connect
start_replica c 1
until [ "$(docker exec "$p-c" sh -c 'ls /proc/1/task | wc -l')" -gt 1 ]; do sleep 0.1; done
docker kill -s TERM "$p-c" >/dev/null
docker unpause "$p-postgres" >/dev/null
i=0
until [ "$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$p-c")" = "exited 0" ]; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { echo "SIGTERM was lost while the replica started" >&2; exit 1; }
  sleep 0.5
done
docker rm "$p-c" >/dev/null
start_replica a 1; start_replica b 1
verify_in() { how=$1; shift  # docker-run-options-as-one-word command...
  run $how --user "$(id -u):$(id -g)" -v "$certs":/certs:ro -v "$secrets":/secrets:ro \
    -v "$results":/results "$p-verify" verify "$@"; }
verify() { verify_in --rm "$@"; }
in_background() { name=$1; shift; verify_in "-d --name $p-$name" "$@" >/dev/null; }
finish() {  # name: the end of a background check, with its output and verdict
  await_exit "$1"; docker logs "$p-$1" 2>&1; docker rm "$p-$1" >/dev/null
  [ "$code" = 0 ]
}
await_file() {  # file container
  until [ -e "$results/$1" ]; do
    [ "$(docker inspect -f '{{.State.Running}}' "$p-$2")" = true ] || { finish "$2"; return 1; }
    sleep 0.2
  done
}
in_background scraper scrape
up() { docker exec "$p-scraper" verify wait-up "$1"; }
up a; up b

replace() {  # a|b step [seconds of a stall]
  t=$(date +%s)
  stop_replica "$1"
  stopped=$(date +%s)
  if [ -n "${3:-}" ]; then      # Postgres stalls while one replica carries the load
    sleep 1; docker pause "$p-postgres" >/dev/null
    sleep "$3"; docker unpause "$p-postgres" >/dev/null; sleep 1
  fi
  start_replica "$1" "$2"
  up "$1"
  echo "replaced $1 (secrets: step $2): $((stopped - t)) s to stop, $(( $(date +%s) - stopped )) s to be back"
}

sql() { docker exec "$p-postgres" psql -qX -v ON_ERROR_STOP=1 -U postgres -d orders -c "$1"; }

say "the ledger misses no request"
verify attempts

say "attacks on sessions and tenants"
verify security
say "requests vortex refuses itself"
verify rejects

say "rolling deploy under load"
# Orders that take 20 ms, so that a replica always has some open when it must stop.
# More would be too much: while one is replaced, one pool of workers carries the whole load.
sql "create function slow() returns trigger language plpgsql as
  'begin perform pg_sleep(0.02); return new; end';
  create trigger slow before insert on orders for each row execute function slow()"
in_background load load rolling "${ORDERS_LOAD_H1:-60}" "${ORDERS_LOAD_H2:-120}" 3600 rolling.stop
await_file rolling.running load
sleep 3
replaced=0
while [ "$replaced" -lt "$rounds" ]; do
  replaced=$((replaced + 1))
  step=$((replaced + 1)); [ "$step" -le 3 ] || step=3
  replace a "$step" 0.5; replace b "$step"
done
sleep 3
touch "$results/rolling.stop"
finish load; verify none-refused
sql 'drop trigger slow on orders; drop function slow'

say "the old secret is dropped"
verify cookies rolling.cookies 200   # opened before the deploy, signed with the old one
verify load fresh 5 5 2 none
replace a 4; replace b 4
replaced=$((replaced + 1))
verify cookies rolling.cookies 401
verify cookies fresh.cookies 200
sql "update sessions set expires_at = now()"
verify cookies fresh.cookies 401   # expired

say "an exception in every query"
sql 'alter table orders rename to orders_gone'
verify fault
sql 'alter table orders_gone rename to orders'

say "10,000 order ids"
verify cardinality

say "Postgres stands still"
in_background outage outage "${ORDERS_OUTAGE_SECONDS:-20}"
in_background health health
await_file outage.ready outage; await_file health.ready health
docker pause "$p-postgres" >/dev/null; touch "$results/outage.paused"
await_file outage.done outage
docker unpause "$p-postgres" >/dev/null; touch "$results/outage.over"
finish health
finish outage

say "Postgres restarts"
in_background restart load restart 50 50 600 restart.stop allow-503
await_file restart.running restart
sleep 2
docker restart "$p-postgres" >/dev/null
wait_postgres
sleep 3
touch "$results/restart.stop"
finish restart
docker restart "$p-postgres" >/dev/null   # with no request to notice it
wait_postgres
verify load after-restart 50 50 5 none     # and now nothing may fail

say "reconciliation"
stop_replica a; stop_replica b
sleep 1
docker rm -f "$p-scraper" >/dev/null
sql "copy (select tenant_id, idempotency_key, id, status,
  (select count(*) from order_events e where e.order_id = o.id and kind = 'created') created,
  (select count(*) from order_events e where e.order_id = o.id and kind = 'cancelled') cancelled
  from orders o) to stdout csv header" > "$results/orders.csv"
verify reconcile "$replaced"

say "passed"
