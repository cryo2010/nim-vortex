#!/bin/sh
# The container registry example.
#
#   sh run.sh up      build it and serve until Ctrl-C   (nimble exampleRegistry)
#   sh run.sh test    run every check                   (nimble exampleRegistryTest)
#
# Needs docker, and openssl for a CA and passwords made up for each run.
#
# Env, with defaults:
#   REGISTRY_PORT=8443          up: HTTPS port on 127.0.0.1, TCP and UDP
#   REGISTRY_PLAIN_PORT=5050    up: plaintext port on 127.0.0.1
#   REGISTRY_VOLUME=            up: docker volume to keep the store in; without
#                               one it is deleted at the end
#   REGISTRY_BIG_MIB=300        test: largest layer that skopeo and crane move
#                               (2100 for the full check, past 2^31 bytes)
#   REGISTRY_KILLS=50           test: how often the server gets kill -9
#   REGISTRY_LOGS=              test: directory for the container logs of a failed run
#   REGISTRY_RUN_ID=$$          part of every docker name of this run
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
id=${REGISTRY_RUN_ID:-$$}
label=vortex-ex-registry=$id
name=vortex-ex-registry-$id
port=${REGISTRY_PORT:-8443}
plain=${REGISTRY_PLAIN_PORT:-5050}
big=${REGISTRY_BIG_MIB:-300}
kills=${REGISTRY_KILLS:-50}

skopeo=quay.io/skopeo/stable:v1.22.0@sha256:06dd47ee861e143268f0b811cdf1f9d6509b097945de447dbcdfb668ca15364c
crane=gcr.io/go-containerregistry/crane:v0.21.0@sha256:ce0d9cffa63d62c547b7df1cad9875fe90e8f7e2413870f0b50ca03839f56901

if [ "$(uname -m)" = x86_64 ]; then base=archlinux:latest; else base=menci/archlinuxarm:latest; fi

mode=${1:-}
tmp=$(mktemp -d)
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
remove_volumes() {
  ids=$(docker volume ls -q --filter "label=$label") || return
  [ -z "$ids" ] || docker volume rm $ids
}
remove_images() {
  ids=$(docker images --format '{{.Repository}}:{{.Tag}}' "$name") || return
  [ -z "$ids" ] || docker rmi $ids
}

cleanup() {
  code=$?
  set +e
  trap - EXIT
  trap '' INT TERM                        # a second Ctrl-C must not leave things behind
  if [ "$code" -ne 0 ] && [ -n "${REGISTRY_LOGS:-}" ]; then
    mkdir -p "$REGISTRY_LOGS"
    docker ps -a --filter "label=$label" --format '{{.Names}}' | while read -r c; do
      docker logs "$c" >"$REGISTRY_LOGS/$c.log" 2>&1
    done
  fi
  [ "${1:-}" != up ] || docker stop -t 30 "$name" >/dev/null 2>&1
  again remove_containers
  again remove_network
  again remove_volumes
  again remove_images
  rm -rf "$tmp"
  exit "$code"
}
trap 'cleanup "$mode"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

step() { echo; echo "== $*"; }

build() {   # TARGET
  docker build -q -f "$here/Dockerfile" --build-arg "BASE=$base" --target "$1" \
    -t "$name:$1" "$root" >/dev/null
}

secrets() {
  # Readable for the container's user; the directory above is ours alone.
  certs=$tmp/certs
  mkdir "$certs"
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=vortex-registry-ca" \
    -keyout "$tmp/ca.key" -out "$certs/ca.pem" 2>/dev/null
  printf 'subjectAltName=DNS:registry,DNS:localhost,IP:127.0.0.1\n' > "$tmp/san"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=registry" \
    -keyout "$certs/key.pem" -out "$tmp/csr" 2>/dev/null
  openssl x509 -req -in "$tmp/csr" -CA "$certs/ca.pem" -CAkey "$tmp/ca.key" \
    -CAcreateserial -days 30 -extfile "$tmp/san" -out "$certs/cert.pem" 2>/dev/null
  pusher=$(openssl rand -hex 12)
  puller=$(openssl rand -hex 12)
  { echo "$pusher" | docker run --rm -i --label "$label" "$name:server" passwd pusher rw
    echo "$puller" | docker run --rm -i --label "$label" "$name:server" passwd puller ro
  } > "$certs/users"
  chmod 755 "$certs"
  chmod 644 "$certs"/*
}

serve() {   # [docker run options]
  docker run -d --name "$name" --label "$label" -v "$certs:/certs:ro" \
    -e REGISTRY_USERS_FILE=/certs/users -e REGISTRY_TLS_CERT=/certs/cert.pem \
    -e REGISTRY_TLS_KEY=/certs/key.pem "$@" "$name:server" >/dev/null
  ready
}

ready() {
  i=0
  until docker exec "$name" sh -c \
      'curl -fsSk "https://127.0.0.1:${REGISTRY_TLS_PORT:-8443}/readyz"' >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then docker logs "$name"; echo "the registry did not start"; exit 1; fi
    sleep 0.2
  done
}

up() {
  echo "building..."
  build server
  secrets
  set -- -p "127.0.0.1:$port:$port/tcp" -p "127.0.0.1:$port:$port/udp" \
    -p "127.0.0.1:$plain:5000" -e "REGISTRY_TLS_PORT=$port" -e REGISTRY_LOCAL_ADDRESS=0.0.0.0
  if [ -n "${REGISTRY_VOLUME:-}" ]; then set -- "$@" -v "$REGISTRY_VOLUME:/var/lib/registry"; fi
  serve "$@"
  cat <<TEXT

https://localhost:$port   HTTP/1.1, 2 and 3; CA certificate: $certs/ca.pem
http://localhost:$plain    plaintext, on this machine only

user pusher, password $pusher   (push and pull)
user puller, password $puller   (pull only)

  echo $pusher | docker login localhost:$plain -u pusher --password-stdin
  docker tag alpine localhost:$plain/demo/alpine && docker push localhost:$plain/demo/alpine

Ctrl-C stops it.
TEXT
  docker logs -f "$name" &
  docker wait "$name" > "$tmp/code" &
  wait $!                                 # in the background, for a signal to end it
  return "$(cat "$tmp/code")"
}

verify() {
  docker run --rm --init --label "$label" --network "$name" -v "$certs:/certs:ro" \
    -v "$name-work:/work" --tmpfs /small:size=64m,uid=10001 \
    -e REGISTRY_URL=https://registry:8443 -e REGISTRY_CA=/certs/ca.pem \
    -e "PUSHER_PASSWORD=$pusher" -e "PULLER_PASSWORD=$puller" \
    -e REGISTRY_USERS_FILE=/certs/users -e REGISTRY_TLS_CERT=/certs/cert.pem \
    -e REGISTRY_TLS_KEY=/certs/key.pem -e VERIFY_SEED "$@"
}

tool() {   # IMAGE ARGS...: skopeo or crane as the pushing user
  docker run --rm --label "$label" --network "$name" --user 0 -v "$name-work:/work" \
    -v "$certs/ca.pem:/ca.pem:ro" -e SSL_CERT_FILE=/ca.pem \
    -v "$tmp/docker:/auth:ro" -e DOCKER_CONFIG=/auth -e REGISTRY_AUTH_FILE=/auth/config.json \
    "$@"
}

memory() { docker exec "$name" awk "/^$1:/ {print \$2}" /proc/1/status; }   # KiB

conformance() {
  docker run --rm --label "$label" --network "$name" -v "$certs/ca.pem:/ca.pem:ro" \
    -e SSL_CERT_FILE=/ca.pem -e OCI_USERNAME=pusher -e "OCI_PASSWORD=$pusher" "$@"
}

conformance_released() {
  # Specs that this suite itself skips: two setup steps for a registry that cannot be
  # pushed to, and two answers to a cross-repository mount that are alternatives to
  # the ones this registry gives (it finds the blob without `from`).
  cat > "$tmp/skips" <<'TEXT'
Content Discovery Setup Populate registry with test tags (no push)
Pull Setup Get tag name from environment
Push Cross-Repository Blob Mount Cross-mounting of nonexistent blob should yield session id
Push Cross-Repository Blob Mount Cross-mounting without from, and automatic content discovery disabled should return a 202
TEXT
  conformance -e OCI_ROOT_URL=https://registry:8443 \
    -e OCI_NAMESPACE=conformance/released -e OCI_CROSSMOUNT_NAMESPACE=conformance/other \
    -e OCI_TEST_PULL=1 -e OCI_TEST_PUSH=1 -e OCI_TEST_CONTENT_DISCOVERY=1 \
    -e OCI_TEST_CONTENT_MANAGEMENT=1 -e OCI_HIDE_SKIPPED_WORKFLOWS=0 \
    -e OCI_AUTOMATIC_CROSSMOUNT=1 "$name:conformance" \
    sh -c '/conformance-1.1.1 -ginkgo.no-color; code=$?; echo "== junit"; cat junit.xml; exit $code' \
    > "$tmp/released" 2>&1 || { sed '/^== junit/,$d' "$tmp/released"; return 1; }
  grep -E '^(Ran|SUCCESS)' "$tmp/released"
  grep '<testcase' "$tmp/released" | grep 'status="skipped"' |
    sed 's/.*name="OCI Distribution Conformance Tests \([^"]*\)".*/\1/' | sort > "$tmp/skipped"
  echo "skipped by the suite itself:"
  sed 's/^/  /' "$tmp/skipped"
  LC_ALL=C sort -o "$tmp/skips" "$tmp/skips"
  LC_ALL=C sort -o "$tmp/skipped" "$tmp/skipped"
  diff "$tmp/skips" "$tmp/skipped" || { echo "other specs than expected were skipped"; return 1; }
}

conformance_next() {
  conformance -e OCI_REGISTRY=registry:8443 -e OCI_REPO1=conformance/repo1 \
    -e OCI_REPO2=conformance/repo2 -e OCI_RESULTS_DIR=/results -e OCI_VERSION=1.1 \
    -e OCI_API_BLOBS_DIGEST_HEADER=true -e OCI_API_BLOBS_UPLOAD_CANCEL=true \
    -e OCI_API_MANIFESTS_DIGEST_HEADER=true -e OCI_API_MANIFESTS_TAG_PARAM=true \
    "$name:conformance" /conformance-next > "$tmp/next" 2>&1 || { cat "$tmp/next"; return 1; }
  grep -E '^  (Pass|FAIL|Error|Skip|Disabled|Total)\.*:' "$tmp/next"
  # Sparse manifests: images whose parts are missing, which this registry refuses.
  others=$(sed -n '/^API conformance/,$p' "$tmp/next" | grep -E ':  ' |
    grep -v -E ': +Pass$|^  Sparse Manifests\.+: +Disabled$' || true)
  if [ -n "$others" ]; then echo "$others"; return 1; fi
}

images() {   # KIND: push with each tool, pull with each, compare
  kind=$1
  all=
  if [ "$kind" = multi ]; then all=--all; fi
  verify --user 0 "$name:verify" layout "/work/$kind" "$kind"
  digest=$(verify --user 0 --entrypoint cat "$name:verify" "/work/$kind.digest")
  # Started afresh, so that no memory of earlier work hides what this one needs.
  docker restart -t 30 "$name" >/dev/null
  ready
  before=$(memory VmRSS)
  tool "$skopeo" copy -q --preserve-digests $all "oci:/work/$kind:test" \
    "docker://registry:8443/tools/skopeo-$kind:test"
  tool "$crane" push "/work/$kind" "registry:8443/tools/crane-$kind:test" \
    > "$tmp/crane" 2>&1 || { cat "$tmp/crane"; return 1; }
  # Each pulls what the other one pushed.
  for pair in skopeo:crane crane:skopeo; do
    from=registry:8443/tools/${pair#*:}-$kind:test
    got=$(tool "$crane" digest "$from")
    [ "$got" = "$digest" ] || { echo "$from is $got, not $digest"; return 1; }
    if [ "${pair%:*}" = skopeo ]; then
      tool "$skopeo" copy -q --preserve-digests $all "docker://$from" "oci:/work/pulled:test"
    else
      tool "$crane" pull --format=oci "$from" /work/pulled
    fi
    echo "pushed by ${pair#*:}, pulled by ${pair%:*}:"
    verify --user 0 "$name:verify" compare "/work/$kind" /work/pulled
    verify --user 0 --entrypoint rm "$name:verify" -rf /work/pulled
  done
  verify --user 0 --entrypoint rm "$name:verify" -rf "/work/$kind"
  peak=$(memory VmHWM)
  grown=$(((peak - before) / 1024))
  echo "server memory: $((before / 1024)) MiB before, $((peak / 1024)) MiB at most (+$grown MiB)"
  [ "$grown" -lt 64 ] || { echo "it grew by 64 MiB or more"; return 1; }
}

tests() {
  started=$(date +%s)
  step "building"
  build server
  build verify
  docker build -q -f "$here/tests/conformance.Dockerfile" -t "$name:conformance" \
    "$here/tests" >/dev/null
  docker pull -q "$skopeo" >/dev/null
  docker pull -q "$crane" >/dev/null
  secrets
  mkdir "$tmp/docker"
  printf '{"auths":{"registry:8443":{"auth":"%s"}}}' \
    "$(printf 'pusher:%s' "$pusher" | openssl base64 -A)" > "$tmp/docker/config.json"
  chmod 755 "$tmp/docker"
  docker network create --label "$label" "$name" >/dev/null
  docker volume create --label "$label" "$name-work" >/dev/null
  serve --network "$name" --network-alias registry

  step "unit tests"
  docker run --rm --label "$label" --entrypoint test_store "$name:verify"
  step "OCI conformance suite v1.1.1: pull, push, content discovery, content management"
  conformance_released
  step "its successor, from the spec's main branch"
  conformance_next
  step "a client on nim-navi over HTTP/1.1, 2 and 3"
  verify "$name:verify" protocol
  step "skopeo and crane: a multi-architecture image"
  images multi
  step "skopeo and crane: an image with a layer of $big MiB"
  images "$big"
  step "vanishing clients, replaced files, SIGTERM, gc, a full disk"
  verify "$name:verify" faults
  step "kill -9 during pushes"
  verify "$name:verify" crash "$kills"

  step "the server's log"
  docker logs "$name"
  docker stop -t 30 "$name" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
  [ "$code" = 0 ] || { echo "the server exited with $code"; return 1; }
  echo
  echo "all passed in $(($(date +%s) - started)) s"
}

case "$mode" in
  up) up ;;
  test) tests ;;
  *) echo "usage: sh run.sh up|test" >&2; exit 2 ;;
esac
