# The end-to-end suite. Sourced by run.sh, which has the helpers.
#
# Four streams. demo (fMP4) and ts (MPEG-TS) come from ffmpeg, gate and hold from the
# verifier. Both ffmpeg are killed half-way through an upload once and started again
# with the other -http_persistent.

max_segment=8000000
demo_key=$(secret) ts_key=$(secret) gate_key=$(secret) hold_key=$(secret)
publish_keys="demo=$demo_key,ts=$ts_key,gate=$gate_key,hold=$hold_key"
if [ "${HLS_PROFILE:-}" = full ]; then
  viewers=${HLS_VIEWERS:-200} load_seconds=${HLS_LOAD_SECONDS:-60}
else
  viewers=${HLS_VIEWERS:-60} load_seconds=${HLS_LOAD_SECONDS:-30}
fi

step() { say "[$(($(now) - suite_start)) s] $*"; }
die() { say "FAIL $*"; exit 1; }

data=$volume host=hls
check() {  # check STREAM COMMAND...: run the verifier, against $host and its volume $data
  stream=$1; shift
  n=$((${n:-0} + 1))
  eval "key=\$${stream}_key tok=\$${stream}_token"
  run "verify-$n-$stream-$1" --rm -v "$certs:/certs:ro" -v "$data:/data:ro" -v "$tmp:/out:ro" \
    -e EDGE="https://$host:8443" -e INGEST_HOST="$host" \
    -e STREAM="$stream" -e KEY="$key" -e TOKEN="$tok" \
    -e OTHER_KEY="$ts_key" -e OTHER_TOKEN="$ts_token" -e EXPIRED_TOKEN="$expired" \
    -e MAX_SEGMENT_BYTES="$max_segment" -e VIEWERS="$viewers" -e SECONDS="$load_seconds" \
    "$(image verify)" "$@"
}
metric() { check demo metric "$1"; }

publish() {  # publish STREAM fmp4|mpegts HTTP_PERSISTENT
  eval "key=\$${1}_key"
  docker rm -f "$p-pub-$1" >/dev/null 2>&1 || true
  # Through the relay: it can stop an upload half-way.
  run "pub-$1" -d "$(image publisher)" \
    publish.sh "http://$p-relay:8080/ingest/$1" "$key" "$2" "$3" >/dev/null
}

record() {  # record STREAM
  eval "tok=\$${1}_token"
  run "record-$1" --rm -v "$certs:/certs:ro" "$(image publisher)" \
    record.sh "https://hls:8443/play/$tok/$1/master.m3u8"
}

replay() {  # replay STREAM VARIANT
  eval "tok=\$${1}_token"
  run "replay-$1" --rm -v "$certs:/certs:ro" "$(image publisher)" \
    replay.sh "https://hls:8443/play/$tok/$1/$2/index.m3u8"
}

both() {  # both "COMMAND" "COMMAND": at the same time, fail if either does
  (eval "$1") & a=$!
  (eval "$2") & b=$!
  ok=0
  wait $a || ok=1
  wait $b || ok=1
  [ $ok = 0 ] || exit 1
}

suite_start=$(now)
build unit server verify publisher
mint hls short full localhost

suite_start=$(now)
step "start"
if docker run --rm --label "$label" "$(image server)" >"$tmp/bare.log" 2>&1; then
  die "the server started without secrets"
fi
grep -q HLS_PUBLISH_KEYS "$tmp/bare.log" || die "no reason given: $(cat "$tmp/bare.log")"
start_server --stop-timeout 30 -e HLS_MAX_SEGMENT_BYTES="$max_segment"
[ "$(docker exec "$server" id -u)" != 0 ] || die "the server runs as root"
demo_token=$(token demo 3600) ts_token=$(token ts 3600)
gate_token=$(token gate 3600) hold_token=$(token hold 3600) expired=$(token gate -1)
run relay -d "$(image verify)" relay 900000 >/dev/null

step "keys, tokens, paths and limits; playlists before their segments"
check gate access
check gate gate

step "a short DVR: what leaves it is deleted, and so is a stream nobody publishes"
serve short short "$p-short" -e HLS_DVR_SECONDS=10 -e HLS_RETAIN_SECONDS=2 \
  -e HLS_VOD_TTL_SECONDS=8 -e HLS_MAX_WAITERS=5
(data=$p-short host=short; check gate retention)
docker rm -f "$p-short" >/dev/null

step "a disk that takes no more: no segment and no timeline is stored in part"
docker volume create --opt type=tmpfs --opt device=tmpfs --opt o=size=2m,uid=10001 \
  "$p-full" >/dev/null
serve full full "$p-full" --stop-timeout 30
run full-disk -d -v "$p-full:/data" "$(image publisher)" sleep 900 >/dev/null  # keeps it
on_full() { docker exec -u 0 "$p-full" sh -c "$1"; }
(
  data=$p-full host=full
  check gate seed
  on_full 'chmod 555 /data/gate /data/gate/obj'
  check gate unsaved "may not be written to"
  on_full 'chmod 755 /data/gate /data/gate/obj; dd if=/dev/zero of=/data/pad bs=4k 2>/dev/null' || true
  check gate unsaved "is full"
  on_full 'rm /data/pad'
  stopping=$(now)
  docker restart "$p-full" >/dev/null
  healthy "$p-full"
  [ $(($(now) - stopping)) -le 15 ] || die "the restart took $(($(now) - stopping)) s"
  check gate reachable
)
docker rm -f "$p-full" "$p-full-disk" >/dev/null

step "publishing fMP4 (http_persistent 1) and MPEG-TS (http_persistent 0)"
started=$(now)
publish demo fmp4 1
publish ts mpegts 0
until check demo reachable >/dev/null 2>&1; do
  [ $(($(now) - started)) -le 15 ] || die "nothing to play 15 s after the publisher started"
done
run first-picture --rm "$(image publisher)" ffmpeg -v error -nostdin -tls_verify 0 \
  -i "https://hls:8443/play/$demo_token/demo/master.m3u8" -frames:v 1 -f null -
took=$(($(now) - started))
[ "$took" -le 15 ] || die "the first picture took $took s"
step "first picture $took s after the publisher started"

step "recording 20 s of each with ffmpeg"
both "record demo" "record ts"
step "everything the playlists name, over h1, h2 and h3"
both "check demo walk" "check ts walk"
step "blocking reloads"
check demo reload

step "both publishers are killed during an upload and start again"
check demo dump >"$tmp/demo.json"
check ts dump >"$tmp/ts.json"
for s in demo ts; do
  check $s follow >"$tmp/follow-$s.log" 2>&1 &
  eval "follow_$s=\$!"
done
sleep 3
for s in demo ts; do
  before=$(metric hls_ingest_truncated_total)
  check $s cut "$p-relay" | {
    read -r answer
    [ "$answer" = stalled ] || die "$s: $answer"
    docker kill -s KILL "$p-pub-$s" >/dev/null
  }
  killed=$(now)                 # the relay closes the upload 2 s after it stopped
  until [ "$(metric hls_ingest_truncated_total)" -gt "$before" ]; do
    [ $(($(now) - killed)) -le 15 ] || die "$s: the upload was not cut short"
    sleep 0.2
  done
  say "  $s: ffmpeg killed with an upload half-way"
done
publish demo fmp4 0
publish ts mpegts 1
for s in demo ts; do
  eval "wait \$follow_$s" || { cat "$tmp/follow-$s.log"; die "viewers of $s"; }
  cat "$tmp/follow-$s.log"
done
both "check demo compare /out/demo.json 1 5" "check ts compare /out/ts.json 1 5"
both "replay demo v0" "replay ts v0"      # the variant whose upload was cut
# A killed container takes its network along, sometimes before its connections are
# closed. The server gives such an upload up after 60 silent seconds.
i=0
while old=$(docker exec "$server" find /data -path '*/tmp/*' -mmin +0.3) && [ -n "$old" ]; do
  i=$((i + 1)); [ $i -le 70 ] || die "part files left behind: $old"
  sleep 1
done
step "recording again, with http_persistent the other way round"
both "record demo" "record ts"

step "load: $viewers viewers for $load_seconds s"
check demo load

step "SIGTERM with parked reloads, downloads and an upload under way"
check demo dump >"$tmp/demo.json"
check hold hold >"$tmp/hold.log" 2>&1 & holding=$!
until grep -q holding "$tmp/hold.log"; do
  kill -0 $holding 2>/dev/null || { cat "$tmp/hold.log"; die "hold"; }
  sleep 0.2
done
stopping=$(now)
docker stop -t 30 "$server" >/dev/null
took=$(($(now) - stopping))
wait $holding || { cat "$tmp/hold.log"; die "hold"; }
cat "$tmp/hold.log"
code=$(docker inspect -f '{{.State.ExitCode}}' "$server")
[ "$code" = 0 ] || die "the server exited with $code"
[ "$took" -le 15 ] || die "stopping took $took s"
say "  the process exited with 0 after $took s"

# ffmpeg rides out the restart with -ignore_io_errors, but not for MPEG-TS with
# -http_persistent 1, where it gives up on the first broken connection.
step "the DVR after a restart, with the fMP4 publisher still running"
docker start "$server" >/dev/null
healthy
held=$(check hold dump)
case $held in
  *'"msn":1'*) die "a truncated upload was published: $held" ;;
  *'"msn":0'*) ;;
  *) die "the segment stored before the stop is gone: $held" ;;
esac
check hold reachable
[ -z "$(docker exec "$server" sh -c 'ls /data/hold/tmp')" ] || die "part files left"
check demo compare /out/demo.json any 3
errors=$(docker logs "$server" 2>&1 | grep -ciE 'error|exception|unhandled|SIGSEGV' || true)
[ "$errors" = 0 ] || { docker logs "$server" 2>&1 | grep -iE 'error|exception|unhandled|SIGSEGV'; die "errors in the log"; }
step "all checks passed"
