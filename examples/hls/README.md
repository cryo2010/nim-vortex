# HLS origin with DVR

A live video origin. ffmpeg publishes to it over HTTP; ffmpeg, ffplay or a browser
plays from it over HTTP/1.1, HTTP/2 and HTTP/3, live or up to an hour back.

```sh
nimble exampleHls        # server and a demo publisher, until Ctrl-C
nimble exampleHlsTest    # the end-to-end suite
```

Needs Docker and openssl on the host. `run.sh` lists the settings, for example
`HLS_EDGE_PORT=9443 nimble exampleHls` when port 8443 is taken.

## Using it

`nimble exampleHls` prints these with the token, the key and the CA filled in.

Publish three renditions of a test picture (this is what `tests/publish.sh` runs):

```sh
ffmpeg -re -f lavfi -i testsrc2=s=1280x720:r=30 -re -f lavfi -i sine=r=48000 \
 -filter_complex "[0:v]split=3[a][b][c];[b]scale=854:480[b1];[c]scale=426:240[c1]" \
 -map "[a]" -map 1:a -map "[b1]" -map 1:a -map "[c1]" -map 1:a \
 -c:v libx264 -preset veryfast -pix_fmt yuv420p -g 60 -keyint_min 60 -sc_threshold 0 \
 -b:v:0 3M -b:v:1 1200k -b:v:2 400k -c:a aac \
 -f hls -hls_time 2 -hls_list_size 6 -hls_segment_type fmp4 \
 -hls_flags independent_segments+delete_segments \
 -var_stream_map "v:0,a:0 v:1,a:1 v:2,a:2" -master_pl_name master.m3u8 \
 -method PUT -http_persistent 1 -ignore_io_errors 1 \
 -headers $'Authorization: Bearer KEY\r\n' \
 -hls_segment_filename "http://localhost:8080/ingest/demo/v%v/%08d.m4s" \
 "http://localhost:8080/ingest/demo/v%v/index.m3u8"
```

For MPEG-TS use `-hls_segment_type mpegts` and `%08d.ts`. ffmpeg does not look at
the answers to its uploads: a wrong key shows up in the server's log and in
`hls_ingest_rejected_total`, not in ffmpeg's output. `-ignore_io_errors 1` lets it
survive a restart of the server; MPEG-TS with `-http_persistent 1` gives up even so.

Play and record:

```sh
ffplay 'https://localhost:8443/play/TOKEN/demo/master.m3u8'
ffmpeg -i 'https://localhost:8443/play/TOKEN/demo/master.m3u8' -t 20 -c copy out.mp4
```

Add `?dvr=1` to the master playlist for the whole DVR window. The player page is
`https://localhost:8443/#/play/TOKEN/demo/master.m3u8`. `hls token STREAM SECONDS` in
the server's container prints another token.

## Routes

| Listener | Route | |
|---|---|---|
| ingest `:8080`, plaintext HTTP/1.1 | `PUT /ingest/:stream/*` | init file, segment, media or master playlist |
| | `DELETE /ingest/:stream/*` | 204 and nothing else: the DVR window decides |
| | `GET /healthz`, `/readyz`, `/metrics` | |
| edge `:8443`, TLS, TCP and UDP | `GET /play/:token/:stream/master.m3u8` | |
| | `GET /play/:token/:stream/:variant/index.m3u8` | waits for segment N with `?_HLS_msn=N` |
| | `GET /play/:token/:stream/:variant/:object` | init file or segment |
| | `GET /`, `/assets/*` | player page |

Keep the ingest port on a private network: publish keys cross it unencrypted.

## How it works

A segment is written to `tmp/` while it arrives, 256 KiB at a time, and becomes
`obj/<random id>` once it is complete. A truncated upload (`req.bodyComplete` is
false) is deleted. A playlist is held back until every segment it names is stored,
because ffmpeg does not wait for one upload before it starts the next. If a segment
has not arrived after 10 seconds the playlist is published without it.

ffmpeg starts again at `00000000` after a restart, so its file names cannot be
cached. The server's own names are never reused, which makes every object
`immutable`. When the publisher's numbers go back, a discontinuity is inserted and
the stream carries on.

### Threads

| Thread | Work |
|---|---|
| ingest event loop (1) and 4 workers | receive uploads; the workers write to disk |
| edge event loops (one per core) and their workers | check tokens, send, park playlist requests; the workers read the files |
| publisher (1) | owns the timelines: file moves, `timeline.json`, and answering parked requests |
| sweeper (1) | answers requests that waited too long (503), deletes old objects |

The ingest and the edge are two vortex servers, so viewers cannot hold up the
publisher. They share one lock per stream around plain values (`src/store.nim`). A
parked request is its `Response`, a handle that any thread may answer, and whoever
takes it out of the table answers it.

The publisher is a thread rather than `req.blocking` because its work outlives the
client: without `-http_persistent 1` ffmpeg hangs up right after the last byte.

### What is stored

Under `HLS_DATA`, per stream: `timeline.json`, replaced atomically before a new
segment is shown to anyone, and the objects in `obj/`. At start the timelines are
read back, and objects none of them mentions are deleted.

Only `timeline.json` is synced to disk. A crash of the process loses nothing that was
published; a power cut may damage the last seconds of video. While the disk is full,
segments get 507 and the timeline on disk stays as it was last saved. Tokens and parked requests are not
stored.

Segments leave the DVR window after an hour and their files 2 minutes later, for
viewers that still hold an older playlist. A stream without uploads is deleted
after a day.

### SIGTERM

1. `/readyz` answers 503 and new uploads are refused.
2. Uploads under way get 5 seconds. What is still incomplete then is discarded.
3. Every parked request is answered with 503 and `Retry-After`.
4. The ingest closes, then the edge, where downloads under way get 4 seconds.

The process exits with 0 after about 14 seconds at most.

## Settings

| Variable | Default | |
|---|---|---|
| `HLS_PUBLISH_KEYS` | required | `stream=key,...`, keys of 16 characters or more |
| `HLS_PLAY_SECRET` | required | signs playback tokens, 32 characters or more |
| `HLS_CERT`, `HLS_KEY` | required | PEM files for the edge |
| `HLS_DEMO` | | `1` makes up missing secrets at each start |
| `HLS_INGEST_PORT`, `HLS_EDGE_PORT` | 8080, 8443 | |
| `HLS_EDGE_THREADS` | one per core | |
| `HLS_LIVE_SEGMENTS` | 6 | length of the live playlist |
| `HLS_DVR_SECONDS`, `HLS_RETAIN_SECONDS` | 3600, 120 | DVR window, and how long files outlive it |
| `HLS_VOD_TTL_SECONDS` | 86400 | deletes a stream this long after its last upload |
| `HLS_GATE_SECONDS` | 10 | how long a playlist waits for its segments |
| `HLS_MAX_SEGMENT_BYTES` | 32 MiB | a larger upload gets 413 |
| `HLS_MAX_WAITERS` | 10000 | parked requests; more get 503 |

## The suite

`run.sh test` judges the server with ffmpeg and ffprobe, and with `verify/`, a client
built on nim-navi that compares every byte served with the files on disk over all
three protocols. It covers keys and tokens, oversized and truncated uploads, playlists
that overtake their segments, recordings of fMP4 and MPEG-TS, both publishers killed
half-way through an upload (after which every segment must still decode), a load test,
and SIGTERM with 100 parked requests.

ffmpeg finishes a segment before it uploads it, so its uploads take milliseconds. To
kill it in the middle of one, it publishes through a relay in `verify/` that slows
uploads down and can stop one half-way.

The load test is 60 viewers for 30 seconds by default; `HLS_PROFILE=full` makes it
200 viewers for 60.

Partial segments (LL-HLS `EXT-X-PART`) are not supported: ffmpeg does not emit them.
