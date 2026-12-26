#!/bin/sh
# Record from the edge with ffmpeg and check the file with ffprobe.
#
#   record.sh URL [SECONDS]
#
# /certs/ca.pem is the CA the edge's certificate must chain to.
set -eu
url=$1 seconds=${2:-20} segment=2
out=$(mktemp -d)
# Into the system store: the HLS demuxer does not hand -ca_file on to the requests
# for segments.
cp /certs/ca.pem /usr/local/share/ca-certificates/hls.crt
update-ca-certificates >/dev/null 2>&1

ffmpeg -hide_banner -loglevel error -nostdin -tls_verify 1 -i "$url" \
  -t "$seconds" -c copy "$out/rec.mp4" >&2

probe() { ffprobe -v error "$@" "$out/rec.mp4"; }
fail() { echo "FAIL record: $*"; exit 1; }

codecs=$(probe -show_entries stream=codec_name -of csv=p=0 | sort -u | tr '\n' ' ')
[ "$codecs" = "aac h264 " ] || fail "codecs: $codecs"
duration=$(probe -show_entries format=duration -of csv=p=0)
awk -v d="$duration" -v want="$seconds" -v s="$segment" \
  'BEGIN { exit !(d >= want - s && d <= want + s) }' || fail "duration $duration"
for kind in v a; do
  # Decoding order must never go back, and no step may be longer than a segment.
  probe -select_streams $kind:0 -show_entries packet=dts_time -of csv=p=0 |
    awk -F, -v s="$segment" '
      { t = $1 + 0 }
      NR > 1 && t <= last { print "timestamp " t " after " last; bad = 1; exit }
      NR > 1 && t - last > s { print "a hole from " last " to " t; bad = 1; exit }
      { last = t }
      END { if (!bad && NR < 100) { print "only " NR " packets"; bad = 1 }; exit bad }
    ' || fail "stream $kind"
done
echo "  recorded ${duration} s of ${codecs}with monotonic timestamps"
