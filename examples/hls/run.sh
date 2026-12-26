#!/bin/sh
# The HLS origin in Docker.
#
#   sh examples/hls/run.sh up      server plus a demo publisher, until Ctrl-C
#   sh examples/hls/run.sh test    the end-to-end suite; exits non-zero on a failure
#
# Needs docker, and openssl to mint a private CA. Every run has its own secrets,
# containers, network and volume, and removes them when it ends.
#
# up:
#   HLS_EDGE_PORT    host port of the edge, TCP and UDP (default 8443)
#   HLS_INGEST_PORT  host port of the ingest, on 127.0.0.1 only (default 8080)
#   HLS_VOLUME       keep the DVR in this Docker volume (default: a throwaway one)
#   HLS_PUBLISHER=0  do not start the demo publisher
# test:
#   HLS_VIEWERS, HLS_LOAD_SECONDS  size of the load test (default 60 and 30)
#   HLS_PROFILE=full               200 viewers for 60 s
#   HLS_LOGS                       directory for container logs of a failed run
# both:
#   HLS_BASE  base image, by default Arch Linux for this machine's architecture
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
mode=${1:-}
case $mode in up|test) ;; *) echo "usage: $0 up|test" >&2; exit 2 ;; esac

id=$$
p=vortex-ex-hls-$id                 # names of everything this run creates
label=vortex-ex-hls=$id
net=$p-net volume=${HLS_VOLUME:-$p-data} server=$p-server
tmp=$(mktemp -d)
certs=$tmp/certs
mkdir "$certs"

if [ "$(uname -m)" = x86_64 ]; then base=archlinux:latest
else base=menci/archlinuxarm:latest; fi
base=${HLS_BASE:-$base}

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
remove_volumes() {                  # not one that HLS_VOLUME asks to keep
  ids=$(docker volume ls -q --filter "name=^$p-") || return
  [ -z "$ids" ] || docker volume rm $ids
}
remove_images() {
  ids=$(docker images --format '{{.Repository}}:{{.Tag}}' "$p") || return
  [ -z "$ids" ] || docker rmi $ids
}

cleanup() {
  status=$?
  set +e                            # a container that is gone must not end this
  trap - EXIT
  trap '' INT TERM                  # nor a second Ctrl-C
  [ "$mode" != up ] || docker stop -t 30 "$server" >/dev/null 2>&1
  if [ "$status" -ne 0 ] && [ "$mode" = test ]; then
    logs=${HLS_LOGS:-}
    [ -z "$logs" ] || mkdir -p "$logs"
    for c in $(docker ps -aq --filter "label=$label"); do
      name=$(docker inspect -f '{{.Name}}' "$c"); name=${name#"/$p-"}
      if [ -n "$logs" ]; then docker logs "$c" >"$logs/$name.log" 2>&1
      else echo "--- $name"; docker logs "$c" 2>&1 | tail -30; fi
    done
  fi
  again remove_containers
  again remove_network
  again remove_volumes
  again remove_images
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

say() { printf '%s\n' "$*"; }
image() { echo "$p:$1"; }           # this run's own: another may build other sources
build() {
  for target in "$@"; do
    say "building $target"
    docker build --progress plain -f "$here/Dockerfile" --target "$target" --build-arg "BASE=$base" \
      -t "$(image "$target")" "$root" >"$tmp/build.log" 2>&1 ||
      { tail -60 "$tmp/build.log"; exit 1; }
  done
}
secret() { openssl rand -hex 24; }
now() { date +%s; }

mint() {  # mint HOST...: a CA, and a certificate from it for the edge
  san=$(printf 'DNS:%s,' "$@")
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -keyout "$certs/ca.key" -out "$certs/ca.pem" -subj "/CN=vortex example CA" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$certs/key.pem" -out "$certs/edge.csr" -subj "/CN=$1" 2>/dev/null
  printf 'subjectAltName=%sIP:127.0.0.1\nbasicConstraints=CA:FALSE\n' "$san" >"$certs/ext"
  openssl x509 -req -in "$certs/edge.csr" -CA "$certs/ca.pem" -CAkey "$certs/ca.key" \
    -CAcreateserial -days 30 -extfile "$certs/ext" -out "$certs/cert.pem" 2>/dev/null
  rm "$certs/ca.key"
  chmod 755 "$certs"
  chmod 644 "$certs"/*.pem          # the server does not run as this user
}

run() {  # run NAME ARGS...: a labelled container on our network
  name=$1; shift
  docker run --init --label "$label" --name "$p-$name" --network "$net" "$@"
}

serve() {  # serve NAME ALIAS VOLUME DOCKER_ARGS...
  name=$1 alias=$2 vol=$3; shift 3
  run "$name" -d --network-alias "$alias" -v "$vol:/data" -v "$certs:/certs:ro" \
    -e HLS_CERT=/certs/cert.pem -e HLS_KEY=/certs/key.pem \
    -e HLS_PLAY_SECRET="$play_secret" -e HLS_PUBLISH_KEYS="$publish_keys" \
    "$@" "$(image server)" >/dev/null
  healthy "$p-$name"
}
start_server() { serve server hls "$volume" "$@"; }

healthy() {  # healthy [CONTAINER]
  c=${1:-$server} i=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$c")" = healthy ]; do
    i=$((i + 1))
    if [ "$i" -gt 100 ] || [ "$(docker inspect -f '{{.State.Running}}' "$c")" != true ]; then
      say "the server did not start:"; docker logs "$c"; exit 1
    fi
    sleep 0.2
  done
}

token() {  # token STREAM SECONDS
  docker exec "$server" hls token "$1" "$2"
}

docker network create --label "$label" "$net" >/dev/null
play_secret=$(secret)

if [ "$mode" = up ]; then
  edge=${HLS_EDGE_PORT:-8443} ingest=${HLS_INGEST_PORT:-8080}
  key=$(secret) publish_keys=demo=$key
  build server publisher
  mint localhost hls
  # The same port inside: Alt-Svc tells browsers which UDP port HTTP/3 is on.
  start_server -p "$edge:$edge/tcp" -p "$edge:$edge/udp" -p "127.0.0.1:$ingest:8080" \
    -e HLS_EDGE_PORT="$edge"
  if [ "${HLS_PUBLISHER:-1}" != 0 ]; then
    run publisher -d "$(image publisher)" publish.sh http://hls:8080/ingest/demo "$key" >/dev/null
  fi
  path=/play/$(token demo 86400)/demo/master.m3u8
  cp "$certs/ca.pem" "$tmp/ca.pem"
  cat <<END

  CA       $tmp/ca.pem (browsers warn until it is trusted)
  Player   https://localhost:$edge/#$path
           add ?dvr=1 to the end to rewind
  Playlist https://localhost:$edge$path
           ffplay -tls_verify 0 'https://localhost:$edge$path'
  Publish  sh examples/hls/tests/publish.sh http://localhost:$ingest/ingest/demo $key
  Metrics  http://localhost:$ingest/metrics

The first segment takes a few seconds. Ctrl-C stops everything.

END
  docker logs -f "$server" &
  wait $! || true
  # Here only when the server has stopped by itself.
  exit "$(docker inspect -f '{{.State.ExitCode}}' "$server")"
fi

# --- test --------------------------------------------------------------------

. "$here/tests/e2e.sh"
