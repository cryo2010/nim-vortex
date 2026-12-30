#!/bin/sh
# The relay example: two replicas behind HAProxy, with Redis.
#
#   sh examples/relay/run.sh up      run it until Ctrl-C (nimble exampleRelay)
#   sh examples/relay/run.sh test    run the suite       (nimble exampleRelayTest)
#
# Needs docker and openssl. Environment:
#   RELAY_HOST_PORT     port of `up` on this host (default 8443; TCP and UDP)
#   RELAY_SUBSCRIBERS   subscribers of the restart runs (default 180; the full
#                       profile is 2000 and wants about 8 GB and 10 cores)
#   RELAY_RATE          events a second in those runs (default 200)
#   RELAY_PROCS         client processes per transport and protocol (default 1)
#   RELAY_LIMIT         seconds until subscribers that are not done count as hung
#                       (default 300)
#   RELAY_IDLE_SECONDS  how long idle connections are held (default 90)
#   RELAY_CHECKS        which checks to run (default all, see below)
#   RELAY_LOGS          a directory to keep the servers' logs in
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)

mode=${1:-up}
case "$mode" in up|test) ;; *) echo "usage: $0 up|test" >&2; exit 2 ;; esac

id=$$
prefix=vortex-ex-relay
label=$prefix=$id
net=$prefix-$id
redis_img=redis:7.4.1-alpine
haproxy_img=haproxy:3.0.6-alpine
server_img=$net:server          # this run's own: another may build other sources
verify_img=$net:verify
subscribers=${RELAY_SUBSCRIBERS:-180}
rate=${RELAY_RATE:-200}
procs=${RELAY_PROCS:-1}
limit=${RELAY_LIMIT:-300}
checks=${RELAY_CHECKS:-"units idle functional drain sigterm sigkill redis stalled slow crash"}

if [ "$(uname -m)" = x86_64 ]; then base=archlinux:latest; else base=menci/archlinuxarm:latest; fi

tmp=$(mktemp -d)
certs=$tmp/certs
ctl=$tmp/ctl
mkdir -p "$certs" "$ctl"
chmod 755 "$tmp" "$certs"    # whatever the umask is
chmod 777 "$ctl"             # the containers do not run as this user

# docker hears a second Ctrl-C even where this shell ignores it. Each step can be
# repeated, and is until it went through.
again() {
  for _ in 1 2 3 4 5; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done
  echo "$0: could not $*" >&2
}
remove_containers() {
  ids=$(docker ps -aq --filter "label=$label") || return
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rm -fv $ids
}
remove_network() {
  ids=$(docker network ls -q --filter "label=$label") || return
  [ -z "$ids" ] || docker network rm "$ids"
}
remove_images() {
  ids=$(docker images --format '{{.Repository}}:{{.Tag}}' "$net") || return
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rmi $ids
}

idler=
cleanup() {
  code=$?
  set +e                       # a container that is gone must not end this
  trap - EXIT
  trap '' INT TERM             # nor a second Ctrl-C
  if [ -n "${RELAY_LOGS:-}" ]; then
    mkdir -p "$RELAY_LOGS"
    for c in redis relay-a relay-b haproxy; do
      docker logs "$net-$c" > "$RELAY_LOGS/$c.log" 2>&1
    done
  fi
  [ -z "$idler" ] || kill "$idler" 2>/dev/null
  again remove_containers
  again remove_network
  again remove_images
  rm -rf "$tmp"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

exit_code() { # container; sets `code`. In the background, so that a signal is not
              # held up until the container is done.
  docker wait "$net-$1" > "$tmp/code" & wait $!
  code=$(cat "$tmp/code")
}

terminate() { # container seconds; SIGTERM, and SIGKILL if that is not enough
  docker stop -t "$2" "$net-$1" >/dev/null & wait $!
  exit_code "$1"
}

fail() { echo "FAILED: $*" >&2; exit 1; }

# --- certificates and secrets, made for this run ------------------------------

openssl ecparam -name prime256v1 -genkey -noout -out "$certs/ca.key" 2>/dev/null
openssl req -x509 -new -key "$certs/ca.key" -days 30 -subj "/CN=relay example CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$certs/ca.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$certs/key.pem" 2>/dev/null
openssl req -new -key "$certs/key.pem" -subj "/CN=hub" -out "$certs/hub.csr" 2>/dev/null
printf 'subjectAltName=DNS:hub,DNS:relay-a,DNS:relay-b,DNS:localhost\n' > "$certs/san.ext"
openssl x509 -req -in "$certs/hub.csr" -CA "$certs/ca.pem" -CAkey "$certs/ca.key" \
  -CAcreateserial -days 30 -extfile "$certs/san.ext" -out "$certs/cert.pem" 2>/dev/null
openssl rand -hex 32 > "$certs/secret"
openssl rand -hex 32 > "$certs/redis"
printf 'requirepass %s\nappendonly yes\nappendfsync always\nsave ""\n' \
  "$(cat "$certs/redis")" > "$certs/redis.conf"
rm "$certs/ca.key"
chmod 644 "$certs"/*         # read by other users in the containers, gone after the run

# --- images -------------------------------------------------------------------

build() { # target image
  docker build -q -f "$here/Dockerfile" --target "$1" --build-arg BASE="$base" \
    -t "$2" "$root" >/dev/null || fail "building $1"
}
echo "building..."
build server "$server_img"
[ "$mode" = test ] && build verify "$verify_img"

# --- the stack ----------------------------------------------------------------

# Without the search domains of this host: see "When Redis is away" in the README.
start_relay() { # name [docker arguments]
  name=$1; shift
  docker run -d --label "$label" --name "$net-$name" --network "$net" \
    --dns-search . --network-alias "$name" -v "$certs:/certs:ro" --stop-timeout 20 \
    -e RELAY_NAME="$name" -e RELAY_CERT=/certs/cert.pem -e RELAY_KEY=/certs/key.pem \
    -e RELAY_SECRET_FILE=/certs/secret -e REDIS_HOST=redis \
    -e REDIS_PASSWORD_FILE=/certs/redis -e RELAY_ORIGINS="$origins" \
    "$@" "$server_img" >/dev/null
}

healthy() { # name
  i=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$net-$1")" = healthy ]; do
    i=$((i + 1))
    [ $i -gt 150 ] && { docker logs --tail 20 "$net-$1" >&2; fail "$1 is not healthy"; }
    sleep 0.2
  done
}

port=${RELAY_HOST_PORT:-8443}
if [ "$mode" = up ]; then
  origins=https://localhost:$port
  # The browser learns HTTP/3 from the port it came in on, and HAProxy has no UDP
  # there: give that to one replica.
  a_args="-p $port:8443/udp -e RELAY_DEMO=1"; b_args="-e RELAY_DEMO=1"
  proxy_args="-p $port:8443/tcp"
else
  origins=https://localhost:8443
  a_args=""; b_args=""; proxy_args=""
fi

docker network create --label "$label" "$net" >/dev/null
docker run -d --label "$label" --name "$net-redis" --network "$net" \
  --network-alias redis -v "$certs/redis.conf:/redis.conf:ro" \
  "$redis_img" redis-server /redis.conf >/dev/null
# shellcheck disable=SC2086
start_relay relay-a $a_args
# shellcheck disable=SC2086
start_relay relay-b $b_args
healthy relay-a
healthy relay-b
# shellcheck disable=SC2086
docker run -d --label "$label" --name "$net-haproxy" --network "$net" \
  --network-alias hub -v "$certs:/certs:ro" $proxy_args \
  -v "$here/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" "$haproxy_img" >/dev/null

if [ "$mode" = up ]; then
  echo
  echo "relay is at https://localhost:$port/"
  echo "The certificate is from a CA made for this run, so the browser will warn."
  echo "Ctrl-C stops it."
  while :; do sleep 3600 & idler=$!; wait $!; done
fi

# --- checks -------------------------------------------------------------------

begin() { echo; echo "== $*"; begun=$(date +%s); }
finish() { echo "   ($(( $(date +%s) - begun )) s)"; }

verify() { # name [docker arguments --] check
  name=$1; shift
  docker run --label "$label" --name "$net-$name" --network "$net" \
    -v "$certs:/certs:ro" -v "$ctl:/ctl" -e LIMIT="$limit" "$@"
}

verify_now() { # as verify; in the background, so that a signal is not held up
  verify "$@" & wait $!
}

clear_ctl() { rm -f "$ctl"/*; }

stop_checks() { # a check may have done it, as root: its file cannot be opened
  [ -e "$ctl/stop" ] || : > "$ctl/stop"
}

wait_for() { # file seconds
  i=0
  while [ ! -e "$ctl/$1" ]; do
    i=$((i + 1))
    [ $i -gt $(($2 * 5)) ] && fail "no $1 after $2 s"
    sleep 0.2
  done
}

swarm_names=""
swarm_args=""
start_swarm() { # channel count processes-per-kind
  clear_ctl
  swarm_names=""
  parts=$((6 * $3)); part=0
  for kind in sse ws; do for proto in h1 h2 h3; do
    p=0
    while [ $p -lt "$3" ]; do
      n=$(( $2 / parts + (part < $2 % parts ? 1 : 0) ))
      name=swarm-$kind-$proto-$p
      part=$((part + 1)); p=$((p + 1))
      [ $n -eq 0 ] && continue
      swarm_names="$swarm_names $name"
      # shellcheck disable=SC2086
      verify "$name" -d -e NAME="$name" -e KIND=$kind -e PROTO=$proto -e COUNT=$n \
        -e CHANNEL="$1" $swarm_args "$verify_img" swarm >/dev/null
    done
  done; done
  for name in $swarm_names; do wait_for "$name.ready" 120; done
}

start_publisher() { # channel rate size
  verify publisher -d -e CHANNEL="$1" -e RATE="$2" -e SIZE="$3" "$verify_img" publisher >/dev/null
  sleep 3
}

end_swarm() { # [docker arguments for the report]
  stop_checks
  bad=0
  for name in publisher $swarm_names; do
    exit_code "$name"
    [ "$code" = 0 ] || { bad=1; echo "$name failed:"; docker logs --tail 5 "$net-$name"; }
  done
  verify_now report --rm "$@" "$verify_img" report || bad=1
  # shellcheck disable=SC2086
  for name in publisher $swarm_names; do docker rm "$net-$name" >/dev/null; done
  [ $bad = 0 ] || fail "$current"
}

subscribers_on() { # name
  docker exec "$net-$1" curl -sk https://localhost:8443/metrics |
    awk '/^relay_subscribers/ { n += $2 } END { print n + 0 }'
}

stop_relay() { # name signal; checks the exit
  echo "  $1 has $(subscribers_on "$1") subscribers, sending SIG$2"
  t=$(date +%s)
  if [ "$2" = TERM ]; then terminate "$1" 25
  else
    docker kill -s "$2" "$net-$1" >/dev/null
    exit_code "$1"
  fi
  t=$(( $(date +%s) - t ))
  echo "  $1 exited with $code after $t s"
  if [ "$2" = TERM ]; then
    # 2 s notice + 5 s to spread the goodbyes + 5 s grace, up to 2 s late
    [ "$code" = 0 ] || fail "$1 exited with $code"
    [ $t -le 15 ] || fail "$1 took $t s to exit"
  fi
}

roll() { # signal: each replica in turn
  for r in relay-a relay-b; do
    stop_relay $r "$1"
    sleep 3
    docker start "$net-$r" >/dev/null
    healthy $r
    sleep 12
  done
}

redis_back() {
  i=0
  until docker exec -e REDISCLI_AUTH="$(cat "$certs/redis")" "$net-redis" \
      redis-cli ping 2>/dev/null | grep -q PONG; do
    i=$((i + 1))
    [ $i -gt 150 ] && fail "Redis does not come back"
    sleep 0.2
  done
}

wants() { case " $checks " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

if wants units; then
  begin "unit tests"
  # The name server is a socket of the tests.
  verify_now units --rm --dns 127.0.0.53 --dns-search . --entrypoint units "$verify_img"
  # An event that no subscriber could take without being evicted.
  code=0
  docker run --rm --label "$label" -v "$certs:/certs:ro" -e RELAY_CERT=/certs/cert.pem \
    -e RELAY_KEY=/certs/key.pem -e RELAY_SECRET_FILE=/certs/secret \
    -e RELAY_MAX_EVENT=1048576 "$server_img" || code=$?
  [ "$code" = 2 ] || fail "RELAY_MAX_EVENT above what the backlog allows: exit $code"
  # A SIGTERM while a replica still waits for Redis.
  start_relay early -e REDIS_HOST=nowhere
  sleep 2
  terminate early 8
  [ "$code" = 0 ] || fail "a replica that waits for Redis exited with $code"
  finish
fi

if wants idle; then   # beside the functional checks, which leave it alone
  verify idle -d -e SECONDS="${RELAY_IDLE_SECONDS:-90}" "$verify_img" idle >/dev/null
fi
if wants functional; then
  begin "rights, resume, reset, expiry, presence"
  verify_now functional --rm "$verify_img" functional || fail functional
  finish
fi
if wants idle; then
  begin "idle connections"
  exit_code "idle"
  docker logs "$net-idle"
  [ "$code" = 0 ] || fail idle
  finish
fi

if wants drain; then
  current="leaving clients"
  begin "$current"
  clear_ctl
  verify drain -d "$verify_img" drain >/dev/null
  wait_for drain.ready 60
  : > "$ctl/drain.sent"
  stop_relay relay-a TERM
  exit_code drain
  docker logs "$net-drain"
  [ "$code" = 0 ] || fail "$current"
  docker start "$net-relay-a" >/dev/null
  healthy relay-a
  sleep 3
  finish
fi

if wants sigterm; then
  current="rolling restart"
  begin "$current, $subscribers subscribers, $rate events/s"
  start_swarm sigterm "$subscribers" "$procs"
  start_publisher sigterm "$rate" 100
  roll TERM
  end_swarm -e COUNT="$subscribers" -e ENDS=clean -e MOVES=1 -e MAX_GAP=8
  finish
fi

if wants sigkill; then
  current="replicas killed"
  begin "$current, $subscribers subscribers, $rate events/s"
  start_swarm sigkill "$subscribers" "$procs"
  start_publisher sigkill "$rate" 100
  roll KILL
  # An HTTP/3 client has to find out by itself, in 8 s.
  end_swarm -e COUNT="$subscribers" -e MOVES=1 -e MAX_GAP=20
  finish
fi

if wants redis; then
  current="Redis killed and restarted"
  begin "$current"
  swarm_args="-e SILENCE=60"
  start_swarm redis 60 1
  swarm_args=""
  start_publisher redis "$rate" 100
  t=$(date +%s)
  docker kill -s KILL "$net-redis" >/dev/null
  docker wait "$net-redis" >/dev/null
  sleep 3
  docker start "$net-redis" >/dev/null
  redis_back
  away=$(( $(date +%s) - t ))
  sleep 10
  t=$(date +%s)
  docker restart -t 10 "$net-redis" >/dev/null
  redis_back
  t=$(( $(date +%s) - t ))
  [ $t -gt $away ] && away=$t
  echo "  Redis was away for up to $away s"
  sleep 10
  end_swarm -e COUNT=60 -e ENDS=none -e MAX_GAP=$((away + 4))
  finish
fi

if wants stalled; then
  current="stalled readers"
  begin "$current"
  swarm_args="-e DIRECT=1"
  start_swarm stalled 60 1
  swarm_args=""
  start_publisher stalled 200 4000
  verify_now stalled --rm -e CHANNEL=stalled "$verify_img" stalled || fail "$current"
  end_swarm -e COUNT=60 -e ENDS=none -e COMPARE=1
  finish
fi

if wants slow; then
  current="readers of one byte a second"
  begin "$current"
  clear_ctl
  start_publisher slow 200 4000
  verify_now slow --rm -e CHANNEL=slow "$verify_img" slow || fail "$current"
  stop_checks
  exit_code publisher
  [ "$code" = 0 ] || fail "$current: publisher"
  docker rm "$net-publisher" >/dev/null
  finish
fi

if wants crash; then
  current="presence after a crash"
  begin "$current"
  clear_ctl
  verify crash -d -e CHANNEL=crash "$verify_img" crash >/dev/null
  wait_for crash.ready 30
  docker kill -s KILL "$net-relay-a" >/dev/null
  : > "$ctl/crash.killed"
  exit_code "crash"
  docker logs "$net-crash"
  [ "$code" = 0 ] || fail "$current"
  finish
fi

for r in relay-a relay-b; do
  if docker logs "$net-$r" 2>&1 | grep -E "vortex: .*failed|unhandled exception|SIGSEGV|Defect|Traceback"; then
    fail "$r reported errors"
  fi
done
echo
echo "all checks passed"
