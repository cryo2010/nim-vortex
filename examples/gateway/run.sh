#!/bin/sh
# The gateway example: the gateway in front of two demo origins.
#
#   sh examples/gateway/run.sh up      run it until Ctrl-C  (nimble exampleGateway)
#   sh examples/gateway/run.sh test    run the suite        (nimble exampleGatewayTest)
#   sh examples/gateway/run.sh bench   compare it with nginx
#
# Needs docker and openssl. Environment:
#   GATEWAY_PORT          port of `up` on this host (default 8443; TCP and UDP)
#   GATEWAY_CHECKS        which checks to run (default all, see below)
#   GATEWAY_BYTES         size of the stalled transfers (default 256 MiB; the full
#                         profile is 1073741824)
#   GATEWAY_ROTATIONS     certificate rotations (default 50)
#   GATEWAY_RATE_SECONDS  how long the shared limit is measured (default 10)
#   GATEWAY_BENCH_SECONDS seconds per cell of `bench` (default 10)
#   GATEWAY_LOGS          a directory to keep the containers' logs in
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)

mode=${1:-up}
case "$mode" in up|test|bench) ;; *) echo "usage: $0 up|test|bench" >&2; exit 2 ;; esac

id=$$
prefix=vortex-ex-gateway-$id         # names of everything this run creates, the images
label=vortex-ex-gateway=$id          # too: another run may build other sources
net=$prefix
nginx_img=nginx:1.27.3
checks=${GATEWAY_CHECKS:-"units exchanges neighbours smuggling endings backpressure crowd ratelimit rotation failover shutdown grace"}

if [ "$(uname -m)" = x86_64 ]; then base=archlinux:latest; else base=menci/archlinuxarm:latest; fi

tmp=$(mktemp -d)
mkdir "$tmp/certs" "$tmp/ca" "$tmp/logs" "$tmp/ctl" "$tmp/etc"
chmod 777 "$tmp/certs" "$tmp/logs" "$tmp/ctl"    # the containers do not run as this user
chmod 755 "$tmp/ca" "$tmp/etc"                   # whatever the umask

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
  ids=$(docker network ls -q --filter "label=$label") || return
  [ -z "$ids" ] || docker network rm $ids
}
remove_images() {
  ids=$(docker images --format '{{.Repository}}:{{.Tag}}' "$prefix") || return
  [ -z "$ids" ] || docker rmi $ids
}

# A command that takes long runs in the background, or a SIGTERM would have to wait for
# it. SIGINT does not reach it there; `cleanup` ends it.
child=
attend() {
  "$@" & child=$!
  rc=0; wait "$child" || rc=$?
  child=
  return "$rc"
}

cleanup() {
  code=$?
  set +e                            # a container that is gone must not end this
  trap - EXIT
  trap '' INT TERM                  # nor a second Ctrl-C
  [ -z "$child" ] || kill "$child" 2>/dev/null
  [ "$mode" != up ] || docker stop -t 30 "$net-gateway" >/dev/null 2>&1
  if [ -n "${GATEWAY_LOGS:-}" ]; then
    mkdir -p "$GATEWAY_LOGS"
    for c in $(docker ps -aq --filter "label=$label"); do
      name=$(docker inspect -f '{{.Name}}' "$c" | sed "s|^/$net-||")
      docker logs "$c" > "$GATEWAY_LOGS/$name.log" 2>&1
    done
    cp "$tmp"/logs/* "$GATEWAY_LOGS"/ 2>/dev/null
  fi
  again remove_containers
  if [ -n "$child" ]; then          # it may have had something on the way
    wait "$child" 2>/dev/null
    again remove_containers
  fi
  again remove_network
  again remove_images
  rm -rf "$tmp"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "FAILED: $*" >&2; exit 1; }

exit_code() { # container [seconds]; waits for its end and sets `code`
  i=0
  while [ "$(docker inspect -f '{{.State.Running}}' "$net-$1")" = true ]; do
    i=$((i + 1))
    [ $i -gt $((${2:-600} * 5)) ] && fail "$1 did not end"
    sleep 0.2
  done
  code=$(docker inspect -f '{{.State.ExitCode}}' "$net-$1")
}

# --- certificates, made for this run --------------------------------------------

ca() { # name
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -keyout "$tmp/ca/$1.key" -out "$tmp/ca/$1.pem" -subj "/CN=gateway example $1" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
leaf() { # name ca san
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$tmp/certs/$1.key" -out "$tmp/ca/$1.csr" -subj "/CN=$1" 2>/dev/null
  printf 'subjectAltName=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
    "$3" > "$tmp/ca/$1.ext"
  openssl x509 -req -in "$tmp/ca/$1.csr" -CA "$tmp/ca/$2.pem" -CAkey "$tmp/ca/$2.key" \
    -set_serial "0x$(openssl rand -hex 8)" -days 30 -extfile "$tmp/ca/$1.ext" \
    -out "$tmp/certs/$1.pem" 2>/dev/null
}
names="a.test b.test both.test limited.test small.test dead.test raw.test"
san=DNS:localhost,IP:127.0.0.1,DNS:gateway
for n in $names; do san=$san,DNS:$n; done
printf '%s' "$san" > "$tmp/ca/gateway.san"
ca ca
ca client-ca
leaf gateway ca "$san"
leaf api ca DNS:api.test,DNS:api.localhost
leaf origin-a ca DNS:origin-a
leaf origin-b ca DNS:origin-b
leaf origin-raw ca DNS:origin-raw
leaf gateway-client ca DNS:gateway
leaf client client-ca DNS:client
cp "$tmp/ca/ca.pem" "$tmp/ca/client-ca.pem" "$tmp/certs/"
chmod 644 "$tmp"/certs/* "$tmp"/ca/*   # read by another user in the containers, and
                                       # gone after the run

# --- images -----------------------------------------------------------------------

build() { # target
  attend docker build -q -f "$here/Dockerfile" --target "$1" --build-arg BASE="$base" \
    -t "$prefix:$1" "$root" >/dev/null || fail "building $1"
}
echo "building..."
build gateway
build origin
[ "$mode" = test ] && build verify
[ "$mode" = bench ] && build h2load

# --- the stack --------------------------------------------------------------------

healthy() { # name
  i=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$net-$1")" = healthy ]; do
    i=$((i + 1))
    [ $i -gt 150 ] && { docker logs --tail 20 "$net-$1" >&2; fail "$1 is not healthy"; }
    sleep 0.2
  done
}

start_origin() { # name [docker arguments]
  o=$1; shift
  docker run -d --label "$label" --name "$net-origin-$o" --network "$net" \
    --network-alias "origin-$o" -v "$tmp/certs:/certs:ro" -v "$tmp/logs:/logs" \
    -e ORIGIN_NAME="$o" -e ORIGIN_CERT="/certs/origin-$o.pem" \
    -e ORIGIN_KEY="/certs/origin-$o.key" "$@" "$prefix:origin" >/dev/null
}

start_gateway() { # [docker arguments]
  aliases="--network-alias gateway --network-alias api.test"
  for n in $names; do aliases="$aliases --network-alias $n"; done
  # shellcheck disable=SC2086
  docker run -d --label "$label" --name "$net-gateway" --network "$net" $aliases \
    --dns-search . \
    -v "$tmp/certs:/certs:ro" -v "$tmp/etc:/etc/gateway:ro" --stop-timeout 30 \
    "$@" "$prefix:gateway" >/dev/null
  healthy gateway
}

docker network create --label "$label" "$net" >/dev/null
log_a="-e ORIGIN_LOG=/logs/origin-a.jsonl"; log_b="-e ORIGIN_LOG=/logs/origin-b.jsonl"
[ "$mode" = test ] || { log_a=""; log_b=""; }
# shellcheck disable=SC2086
start_origin a $log_a
# shellcheck disable=SC2086
start_origin b $log_b -e ORIGIN_CLIENT_CA=/certs/ca.pem
healthy origin-a
healthy origin-b

if [ "$mode" = up ]; then
  # The gateway tells browsers its own port for HTTP/3, so it is the same outside.
  port=${GATEWAY_PORT:-8443}
  sed "s/\"port\": 8443/\"port\": $port/" "$here/gateway.json" > "$tmp/etc/gateway.json"
  chmod 644 "$tmp/etc/gateway.json"
  start_gateway -p "$port:$port/tcp" -p "$port:$port/udp"
  echo
  echo "the gateway is at https://localhost:$port/"
  echo "The certificate is from a CA made for this run, so the browser will warn."
  echo "Ctrl-C stops it."
  attend docker logs -f "$net-gateway" || true
  exit_code gateway
  fail "the gateway stopped with $code"
fi

cp "$here/tests/gateway.json" "$tmp/etc/gateway.json"
chmod 644 "$tmp/etc/gateway.json"
start_gateway

# --- comparison with nginx --------------------------------------------------------

if [ "$mode" = bench ]; then
  docker run -d --label "$label" --name "$net-nginx" --network "$net" --network-alias nginx \
    -v "$tmp/certs:/certs:ro" -v "$here/tests/nginx.conf:/etc/nginx/nginx.conf:ro" \
    "$nginx_img" >/dev/null
  sleep 1
  echo "| client | request | proxy | requests/s | MB/s | p99 ms |"
  echo "|---|---|---|---:|---:|---:|"
  for proto in h1 h2; do for size in 100 1000000; do for proxy in gateway nginx; do
    if [ $proto = h1 ]; then args="--h1 -c 64 -m 1"; else args="-c 16 -m 4"; fi
    # `gateway` picks the route by :authority; nginx has one route only.
    docker run --rm --label "$label" --network "$net" "$prefix:h2load" sh -c "
      h2load $args -t 4 -D ${GATEWAY_BENCH_SECONDS:-10} --warm-up-time 2 --log-file /tmp/log \
        --connect-to=$proxy:8443 'https://b.test:8443/download?bytes=$size' > /tmp/out || exit 1
      grep -q ' 0 failed, 0 errored' /tmp/out || { cat /tmp/out >&2; exit 1; }
      sort -n -k3 /tmp/log | awk -v r=\"\$(sed -n 's/^finished in [^,]*, \([0-9.]*\) req.*/\1/p' /tmp/out)\" \
        '{ t[NR] = \$3 } END { printf \"| $proto | $size bytes | $proxy | %d | %d | %.1f |\n\",
          r, r * $size / 1000000, t[int(NR * 0.99) + 1] / 1000 }'
    " || fail "h2load against $proxy"
  done; done; done
  exit 0
fi

# --- checks -----------------------------------------------------------------------

begin() { echo; echo "== $*"; begun=$(date +%s); }
finish() { echo "   ($(( $(date +%s) - begun )) s)"; }
wants() { case " $checks " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

verify() { # name [docker arguments] image [arguments]
  name=$1; shift
  attend docker run --label "$label" --name "$net-$name" --network "$net" \
    -v "$tmp/certs:/certs" -v "$tmp/ca:/ca:ro" -v "$tmp/logs:/logs:ro" -v "$tmp/ctl:/ctl" "$@"
}
join() { # name: wait for a detached check
  exit_code "$1"
  docker logs "$net-$1"
  [ "$code" = 0 ] || fail "$1"
}
wait_for() { # file seconds container
  i=0
  while [ ! -e "$tmp/ctl/$1" ]; do
    i=$((i + 1))
    [ $i -gt $(($2 * 5)) ] && { docker logs "$net-$3"; fail "no $1 after $2 s"; }
    sleep 0.2
  done
}

if wants units; then
  begin "unit tests"
  verify units --rm --entrypoint units "$prefix:verify" || fail units
  finish
fi

if wants exchanges; then
  begin "exchanges, streaming, WebSockets, the gateway's own answers"
  verify exchanges --rm "$prefix:verify" exchanges || fail exchanges
  finish
fi

if wants neighbours; then
  begin "retries, and what one client can do to another"
  verify neighbours --rm "$prefix:verify" neighbours || fail neighbours
  finish
fi

if wants smuggling; then
  begin "malformed requests and responses"
  # This one is an origin besides, one that answers what no proper origin would.
  verify smuggling --rm --network-alias origin-raw --entrypoint python3 \
    "$prefix:verify" /usr/local/bin/smuggle.py || fail smuggling
  finish
fi

if wants endings; then
  begin "cancellation and truncation"
  verify endings --rm "$prefix:verify" endings || fail endings
  finish
fi

if wants backpressure; then
  docker restart "$net-gateway" >/dev/null     # what it has kept so far would hide growth
  healthy gateway
  begin "stalled clients and origins, ${GATEWAY_BYTES:-268435456} bytes"
  verify backpressure --rm -e BACKPRESSURE_BYTES="${GATEWAY_BYTES:-268435456}" \
    "$prefix:verify" backpressure || fail backpressure
  finish
fi

if wants crowd; then
  docker restart "$net-gateway" >/dev/null
  healthy gateway
  begin "200 clients that take nothing"
  verify crowd --rm "$prefix:verify" crowd || fail crowd
  finish
fi

if wants ratelimit; then
  begin "a rate limit over four loops"
  verify ratelimit --rm "$prefix:verify" ratelimit 200 "${GATEWAY_RATE_SECONDS:-10}" || fail ratelimit
  finish
fi

if wants rotation; then
  begin "certificate rotation under load"
  verify rotation --rm "$prefix:verify" rotation "${GATEWAY_ROTATIONS:-50}" || fail rotation
  finish
fi

if wants failover; then
  begin "each origin killed under load, and back"
  verify failover -d "$prefix:verify" failover /ctl/failover.stop >/dev/null
  sleep 3
  for o in a b; do
    docker kill -s KILL "$net-origin-$o" >/dev/null
    sleep 4
    docker start "$net-origin-$o" >/dev/null
    healthy "origin-$o"
    sleep 4
  done
  : > "$tmp/ctl/failover.stop"
  join failover
  finish
fi

if wants shutdown; then
  begin "SIGTERM with requests in flight"
  verify shutdown -d "$prefix:verify" drain /ctl/drain.ready /ctl/drain.gone >/dev/null
  wait_for drain.ready 30 shutdown
  t=$(date +%s)
  docker kill -s TERM "$net-gateway" >/dev/null
  exit_code gateway 60
  t=$(( $(date +%s) - t ))
  : > "$tmp/ctl/drain.gone"
  echo "the gateway exited with $code after $t s"
  [ "$code" = 0 ] || fail "the gateway exited with $code"
  # The work in flight takes 4 s, the grace period is 20 s.
  [ $t -le 12 ] || fail "the gateway did not end with its last request"
  join shutdown
  finish
fi

if wants grace; then
  begin "SIGTERM: the drain delay, the grace period, and no wait for anything else"
  docker rm -f "$net-gateway" >/dev/null
  sed -e 's/"delay": 0, "grace": 20/"delay": 3, "grace": 3/' -e 's/"watchSeconds": 0.2/"watchSeconds": 3600/' \
    "$here/tests/gateway.json" > "$tmp/etc/gateway.json"
  start_gateway
  verify grace -d "$prefix:verify" grace /ctl/grace.ready >/dev/null
  wait_for grace.ready 30 grace
  t=$(date +%s)
  docker kill -s TERM "$net-gateway" >/dev/null
  exit_code gateway 60
  t=$(( $(date +%s) - t ))
  echo "the gateway exited with $code after $t s"
  [ "$code" = 0 ] || fail "the gateway exited with $code"
  { [ $t -ge 5 ] && [ $t -le 10 ]; } || fail "a delay and a grace period of 3 s each took $t s"
  join grace
  # A signal at any moment of the start.
  sed 's/"delay": 3/"delay": 0/' "$tmp/etc/gateway.json" > "$tmp/etc/start.json"
  chmod 644 "$tmp/etc/start.json"
  verify start --rm -v "$tmp/etc:/etc/gateway:ro" --entrypoint sh "$prefix:gateway" -c '
    for ms in $(seq 0 2 60); do
      gateway /etc/gateway/start.json 2>/tmp/log & g=$!
      sleep "$(printf 0.%03d "$ms")"
      kill -TERM $g
      (sleep 8; kill -KILL $g) 2>/dev/null & k=$!
      wait $g; code=$?
      kill $k
      [ $code != 137 ] || { echo "a SIGTERM $ms ms after the start was lost"; cat /tmp/log; exit 1; }
    done' || fail "a SIGTERM during the start"
  finish
fi

for c in gateway origin-a origin-b; do
  # A rotation seen half way: the new key is there and the certificate is not. The old
  # pair stays until the next look.
  if docker logs "$net-$c" 2>&1 | grep -v "TLS reload failed.*key values mismatch" |
      grep -E "vortex: .*failed|SIGSEGV|Defect|Traceback|Unhandled"; then
    fail "$c reported errors"
  fi
done
echo
echo "all checks passed"
