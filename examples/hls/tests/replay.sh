#!/bin/sh
# Decode every segment of one variant's DVR and count its pictures, which must be as
# many as the playlist's duration says. A truncated segment fails either way.
#
#   replay.sh MEDIA_PLAYLIST_URL [FRAMES_PER_SECOND]
#
# One segment at a time: played as one, MPEG-TS from two runs of ffmpeg has a jump in
# its packet counters, which ffmpeg takes for damage.
#
# /certs/ca.pem is the CA the edge's certificate must chain to.
set -eu
url=$1 rate=${2:-30}
cp /certs/ca.pem /usr/local/share/ca-certificates/hls.crt
update-ca-certificates >/dev/null 2>&1
cd "$(mktemp -d)"
wget -q -O list "$url?dvr=1"

count=0 breaks=0 duration=0
: >init
while IFS= read -r line; do
  case $line in
    '#EXT-X-DISCONTINUITY') breaks=$((breaks + 1)) ;;
    '#EXT-X-MAP:'*)
      name=${line#*URI=\"}
      wget -q -O init "${url%/*}/${name%%\"*}" ;;
    '#EXTINF:'*) duration=${line#*:}; duration=${duration%%,*} ;;
    '#'*|'') ;;
    *)
      wget -q -O segment "${url%/*}/$line"
      cat init segment >whole
      ffmpeg -hide_banner -loglevel error -nostdin -xerror -err_detect explode \
        -i whole -f null - >&2 || { echo "FAIL replay: $line is damaged"; exit 1; }
      frames=$(ffprobe -v error -select_streams v:0 -count_packets \
        -show_entries stream=nb_read_packets -of default=nw=1:nk=1 whole | head -1)
      awk -v f="$frames" -v d="$duration" -v r="$rate" \
        'BEGIN { e = f - d * r; exit !(e > -1 && e < 1) }' ||
        { echo "FAIL replay: $line has $frames pictures for $duration s"; exit 1; }
      count=$((count + 1)) ;;
  esac
done <list
[ "$count" -gt 0 ] || { echo "FAIL replay: an empty playlist"; exit 1; }
echo "  $count segments decoded whole, discontinuities between them: $breaks"
