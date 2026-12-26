#!/bin/sh
# Publish a test picture with a clock and a tone: 720p, 480p and 240p from one
# ffmpeg, cut at the same frames.
#
#   publish.sh URL KEY [fmp4|mpegts] [HTTP_PERSISTENT] [SECONDS]
#
# ffmpeg does not look at the answers to its uploads. The server's log does.
set -eu
url=$1 key=$2 type=${3:-fmp4} persistent=${4:-1} seconds=${5:-}
case $type in fmp4) ext=m4s ;; mpegts) ext=ts ;; *) echo "bad type $type" >&2; exit 2 ;; esac
auth=$(printf 'Authorization: Bearer %s\r\n.' "$key")    # $() strips a trailing newline
auth=${auth%.}

exec ffmpeg -hide_banner -loglevel warning -nostats \
  -re -f lavfi -i testsrc2=s=1280x720:r=30 -re -f lavfi -i sine=r=48000 \
  ${seconds:+-t "$seconds"} \
  -filter_complex "[0:v]split=3[a][b][c];[b]scale=854:480[b1];[c]scale=426:240[c1]" \
  -map "[a]" -map 1:a -map "[b1]" -map 1:a -map "[c1]" -map 1:a \
  -c:v libx264 -preset "${PRESET:-veryfast}" -pix_fmt yuv420p \
  -g 60 -keyint_min 60 -sc_threshold 0 \
  -b:v:0 3M -b:v:1 1200k -b:v:2 400k -c:a aac \
  -f hls -hls_time 2 -hls_list_size 6 -hls_segment_type "$type" \
  -hls_flags independent_segments+delete_segments \
  -var_stream_map "v:0,a:0 v:1,a:1 v:2,a:2" -master_pl_name master.m3u8 \
  -method PUT -http_persistent "$persistent" -ignore_io_errors 1 -headers "$auth" \
  -hls_segment_filename "$url/v%v/%08d.$ext" "$url/v%v/index.m3u8"
