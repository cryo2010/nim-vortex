# Package

version       = "0.5.0"
author        = "Craig Younker"
description   = "A fast HTTP/1.1-3 server with TLS, streaming, SSE and WebSockets"
license       = "MIT"
srcDir        = "src"


# Dependencies

import std/strutils

requires "nim >= 2.2.10"
requires "nimcrypto >= 0.6.0"   # HMAC for signed cookies (pure Nim; plainHttp-safe)

task benchServer, "Build the TechEmpower bench server binary (bench/handlers)":
  exec "nim c --mm:orc --threads:on -d:danger --passC:-flto -o:bench/handlers bench/handlers.nim"

task docs, "Generate the public API documentation into htmldocs/":
  exec "nim doc --project --index:on --outdir:htmldocs src/vortex.nim"

proc ensureNimblePath() =
  ## The perf/testchronos tasks compile the third-party comparison servers
  ## (httpbeast, chronos, mummy) with a raw `nim c`, which resolves them from
  ## the global nimble package path. `nimble setup`/`install` regenerates
  ## nimble.paths with `--noNimblePath`, which disables that path and breaks
  ## the build (`cannot open file: pkg/chronos`); strip the line so the deps
  ## resolve. nimble.paths is machine-local, so this only touches local state.
  let p = "nimble.paths"
  if not fileExists(p): return
  var kept: seq[string]
  var changed = false
  for ln in readFile(p).splitLines():
    if ln.strip() == "--noNimblePath": changed = true
    elif ln.len > 0: kept.add ln
  if changed: writeFile(p, kept.join("\n") & "\n")

taskRequires "perf", "httpbeast >= 0.4.0"
taskRequires "perf", "chronos >= 4.0.0"
taskRequires "perf", "mummy >= 0.4.0"
taskRequires "perf", "powpow >= 0.1.8"

task perf, "Run the HTTP/1.1 throughput comparison benchmark":
  ensureNimblePath()
  # -d:plainHttp: this is a plaintext HTTP/1.1 benchmark, so build vortex without
  # TLS and the ngtcp2/nghttp3 HTTP/3 shim. That keeps the h1 hot path identical
  # while dropping the QUIC C++ shim, whose headers are not on the default macOS
  # search path (they live under Homebrew) -- otherwise the build fails with
  # "ngtcp2/ngtcp2.h file not found".
  var extra = ""
  when defined(macosx):
    # powpow (a comparison server) still links -lssl/-lcrypto directly, so point
    # the linker at Homebrew's OpenSSL. Missing -L dirs are ignored, so listing
    # both Apple-silicon and Intel prefixes is harmless.
    extra = " --passL:-L/opt/homebrew/lib --passL:-L/usr/local/lib"
  exec "nim c -r --mm:orc --threads:on -d:danger -d:plainHttp" & extra &
       " -o:bench/perf_http1_1 bench/perf_http1_1.nim"

taskRequires "perf2", "chronos >= 4.0.0"

task perf2, "Run the HTTP/2 throughput benchmark":
  ensureNimblePath()
  # h2c (cleartext prior-knowledge) benchmark, so -d:plainHttp: no TLS, no QUIC
  # shim to compile (its headers are off the default macOS search path).
  exec "nim c -r --mm:orc --threads:on -d:danger -d:plainHttp -o:bench/perf_http2 bench/perf_http2.nim"

# HTTP/3 throughput is measured with a real QUIC client via `nimble h3load`
# (conformance/h3load, Docker): an in-process hand-rolled QUIC client is
# client-bound and under-reports the server, so there is no local perf3.

taskRequires "testchronos", "chronos >= 4.0.0"

task testchronos, "Test the chronos async adapter (needs chronos)":
  ensureNimblePath()
  # The shared adapter suite (tests/test_adapter.nim) built against the
  # chronos backend via -d:vortexChronos; a distinct output name so it never
  # clobbers the default (asyncdispatch) build of the same file. The adapter
  # also reads chronos's dispatcher state, which differs under
  # -d:chronosStrictReentrancy (implied by -d:chronosPreviewV5); TESTING.md has
  # the command for that variant of this suite.
  for t in ["test_adapter", "test_adapter_closures", "test_adapter_loops",
            "test_adapter_ws", "test_adapter_streams", "test_stream_block_exits",
            "test_ws_closing", "test_request_after_send", "test_handler_cap",
            "test_endless_callbacks", "test_two_adapters"]:
    exec "nim c -r --mm:orc --threads:on -d:ssl -d:vortexChronos -p:src " &
         "-o:tests/" & t & "_chronos tests/" & t & ".nim"

taskRequires "leakcheck", "chronos >= 4.0.0"

task leakcheck, "Leak gate for the async adapters' per-thread state (needs chronos)":
  ensureNimblePath()
  # tests/test_adapter.nim built against asyncdispatch and chronos, run under
  # `leaks --atExit` on macOS (LeakSanitizer on Linux); fails on a leaked
  # dispatcher or adapter table (#422). CI runs the script directly in the
  # leakcheck job (a failure here would be masked by nim-lang/nimble#1802).
  exec "bash tests/leakcheck.sh asyncdispatch chronos"

proc runCodecTest(test, flags: string) =
  ## Compile-and-run one opt-in codec test: the shared orc/threads/ssl prefix,
  ## the per-task defines + linker libs, binary written next to the source.
  exec "nim c -r --mm:orc --threads:on -d:ssl " & flags &
       " -p:src -o:tests/" & test & " tests/" & test & ".nim"

task testdeflate, "Test WebSocket permessage-deflate (needs zlib)":
  runCodecTest "websocket_deflate", "-d:wsDeflate --passL:-lz"
  # The HTTP/2 (RFC 8441) suite gains a permessage-deflate case under the flag.
  runCodecTest "test_http2_websocket", "-d:wsDeflate --passL:-lz"

task testgzip, "Test gzip response compression (needs zlib)":
  runCodecTest "test_compression", "-d:httpGzip --passL:-lz"

task teststreamcomp, "Test streaming response compression (needs zlib + brotli)":
  # Streaming (res.sendHead/write/finish, SSE, file streaming) compressed with
  # gzip + brotli, over HTTP/1.1 (chunked) and h2c; curl + the gzip/brotli CLIs
  # verify the framing and a byte-exact round-trip.
  runCodecTest "test_streaming_compression",
    "-d:httpGzip -d:httpBrotli --passL:-lz --passL:\"-lbrotlienc -lbrotlicommon\""

task testreqdecomp, "Test request-body decompression (needs zlib + brotli + zstd)":
  # Inbound gzip/br/zstd request bodies decoded into req.body (settings.
  # decompressRequest), bounded by maxBodySize: over-cap -> 413, corrupt -> 400.
  # Decoding also needs -lbrotlidec, unlike the response-side tasks.
  runCodecTest "test_request_decompression",
    "-d:httpGzip -d:httpBrotli -d:httpZstd --passL:-lz " &
    "--passL:\"-lbrotlienc -lbrotlidec -lbrotlicommon\" --passL:-lzstd"

task testzstd, "Test zstd response compression (needs zstd + zlib + brotli)":
  # Buffered + streamed zstd responses over HTTP/1.1 and h2c, plus br/zstd/gzip
  # Accept-Encoding negotiation (built with all three encoders); curl + the
  # gzip/brotli/zstd CLIs verify framing and a byte-exact round-trip.
  runCodecTest "test_zstd_compression",
    "-d:httpGzip -d:httpBrotli -d:httpZstd --passL:-lz " &
    "--passL:\"-lbrotlienc -lbrotlicommon\" --passL:-lzstd"

task testrace, "ThreadSanitizer regressions for the cross-thread races":
  # TSan stress tests; TSan aborts the process on any data race, failing the
  # task. -d:plainHttp keeps OpenSSL out of the report; -d:useMalloc lets TSan
  # see all allocations.
  #  - test_thread_race: start()/shutdown handler-closure refcount race.
  #  - test_blocking_race: a req.blocking: worker reading a snapshot, not live
  #    h2 state (C3 / IMP2) -- concurrent h2c blocking requests.
  #  - test_http2_blocking_input: an h2 connection's input processed while its
  #    workers run (#430).
  #  - test_blocking_args: req.blocking(a, b, ...) box ORC refcount must be
  #    touched on one thread only (loop wasMoves it to the worker) -- guards the
  #    loop-decref vs worker-incref race that surfaced as an ASan use-after-free.
  #  - test_router_race: concurrent requests against a numThreads>1 server --
  #    guards route()/match() traversing the shared route trie/handlers with
  #    ptr/{.cursor.} instead of owning copies that race a shared ORC refcount.
  #  - test_drain_blocking: workers still on a loop's tasks while it drains and
  #    exits, and the pool stopping after the last loop (#435).
  #  - test_shutdown_threads: sends from an app thread while loops exit. It
  #    detaches one loop on purpose, hence report_thread_leaks=0.
  #  - test_ratelimit_shared: one RateLimiter called from several loops, workers
  #    and plain threads at once (#432).
  #  - test_hooks_race: onComplete/onError closures called from every loop and
  #    worker thread, and onDisconnect (#430, #431).
  #  - test_offloop_send: sends and sendFile (its descriptor moves between the
  #    loop and the workers) from blocking bodies and an app thread (#424).
  #  - test_drain_delay: isDraining from another thread during a close (#430).
  #  - test_worker_hooks: worker hooks and gauges read from other threads (#430).
  #  - test_loop_post: tasks posted from many threads to loops that end (#431).
  #  - test_ws_limits: WebSocket sends and their byte counts across threads (#431).
  #  - test_ref_crossing: refs moved to a loop or a worker (#431).
  #  - test_shared_closures, test_shared_refs, test_adapter_closures: closures and
  #    coroutines over captured values, and copies of a captured ref, made on every
  #    loop (#489). The count of a shared closure is a race that sharedrefs.nim
  #    tells TSan to accept, word by word.
  #  - test_adapter_loops, test_adapter_ws: the same with an async adapter, an
  #    awaited req.blocking included (#431).
  for t in ["test_thread_race", "test_blocking_race",
            "test_http2_blocking_input", "test_blocking_args",
            "test_router_race", "test_conn_table", "test_drain_blocking", "test_shutdown_threads",
            "test_ratelimit_shared", "test_hooks_race",
            "test_offloop_send",
            "test_drain_delay",
            "test_worker_hooks",
            "test_loop_post",
            "test_ws_limits",
            "test_ref_crossing",
            "test_shared_closures",
            "test_shared_refs",
            "test_adapter_closures",
            "test_adapter_loops",
            "test_adapter_ws"]:
    # After --mm:orc: Nim 2.4 resets it there, a define in a .nims file too (#489).
    let define = if t == "test_shared_refs": "-d:gcAtomicArc " else: ""
    exec "TSAN_OPTIONS=report_thread_leaks=0 nim c -r --mm:orc " & define &
         "--threads:on -d:plainHttp -d:useMalloc " &
         "--passC:-fsanitize=thread --passL:-fsanitize=thread --debugger:native " &
         "-p:src -o:tests/" & t & " tests/" & t & ".nim"

# Fuzzing, in Docker as libFuzzer does not come with macOS's clang. A task for all targets
# and one per group; VORTEX_FUZZ_TARGET picks single ones. Knobs: VORTEX_FUZZ_{TARGET,
# SECONDS,INTENSITY,JOBS,MODE,SEED,INPUT} and VORTEX_RUN_ID, which keeps runs at the same
# time apart. The corpus, what was found and the coverage reports stay in fuzz/. The last
# line of the output is the verdict. See fuzz/README.md.
proc runFuzz(targets = "") =
  var id = ""
  for ch in getEnv("VORTEX_RUN_ID"):
    if ch in {'a'..'z', 'A'..'Z', '0'..'9', '_', '-'}: id.add ch.toLowerAscii
  let name = "vortex-fuzz" & (if id.len > 0: "-" & id else: "")
  let base =
    if hostCPU == "amd64": " --build-arg BASE=archlinux:latest" else: ""
  exec "docker build -f fuzz/Dockerfile -t " & name & base & " ."
  var run = "docker run --rm --stop-timeout 60"     # time to save the corpus
  if id.len > 0: run.add " --name " & name
  for dir in ["corpus", "findings", "coverage"]:
    mkDir "fuzz/" & dir
    run.add " -v \"" & getCurrentDir() & "/fuzz/" & dir & ":/vortex/fuzz/" & dir & "\""
  for knob in ["TARGET", "SECONDS", "INTENSITY", "JOBS", "MODE", "SEED", "INPUT"]:
    if existsEnv("VORTEX_FUZZ_" & knob): run.add " -e VORTEX_FUZZ_" & knob
  exec run & " " & name & " " & targets

task fuzz, "Fuzz every target, or those in VORTEX_FUZZ_TARGET (Docker)":
  runFuzz()

task fuzzHttp1, "Fuzz HTTP/1.1: the parser, and a connection through the event loop (Docker)":
  runFuzz("http1")

task fuzzHttp2, "Fuzz HTTP/2: HPACK, and a connection through the event loop (Docker)":
  runFuzz("http2")

task fuzzHttp3, "Fuzz HTTP/3: streams over QUIC, and the datagrams themselves (Docker)":
  runFuzz("http3")

task fuzzWs, "Fuzz WebSocket: frames, compression, and a connection (Docker)":
  runFuzz("ws")

task fuzzFields, "Fuzz field values, the PROXY header and response heads (Docker)":
  runFuzz("fields")

task fuzzDecode, "Fuzz body decoding: gzip, brotli, zstd, multipart, JSON (Docker)":
  runFuzz("decode")

task fuzzRouting, "Fuzz the router and static files (Docker)":
  runFuzz("routing")

task redbot, "HTTP conformance check with REDbot in Docker (needs docker)":
  # The Dockerfile bundles Nim + REDbot; the image's default base is
  # arm64, so override it on x86_64 hosts. Exits non-zero on a BAD finding.
  let base =
    if hostCPU == "amd64": " --build-arg BASE=archlinux:latest" else: ""
  exec "docker build -f conformance/Dockerfile -t vortex-redbot" & base & " ."
  exec "docker run --rm vortex-redbot"

task autobahn, "WebSocket conformance via the Autobahn testsuite (Docker)":
  # run.sh builds a vortex echo server image and runs the
  # crossbario/autobahn-testsuite fuzzingclient against it; it picks the
  # image base by host arch and exits non-zero on any failing case.
  exec "sh conformance/autobahn/run.sh"

task h1spec, "HTTP/1.1 conformance via h1spec (Docker)":
  # run.sh builds a plaintext vortex HTTP/1.1 server image and a
  # dropseed/h1spec client image, then runs h1spec against it over a private
  # docker network; h1spec exits non-zero on any failing case.
  exec "sh conformance/h1spec/run.sh"

task h2spec, "HTTP/2 conformance via h2spec over TLS (Docker)":
  # run.sh builds a vortex HTTP/2-over-TLS server image and runs the
  # summerwind/h2spec image against it; h2spec exits non-zero on failures.
  exec "sh conformance/h2spec/run.sh"

task h3websocket, "HTTP/3 WebSocket conformance (RFC 9220) via aioquic (Docker)":
  # run.sh builds a vortex h3 WebSocket echo server image and an aioquic
  # client image, then runs the client against the server over a private
  # docker network; the client exits non-zero on any mismatch.
  exec "sh conformance/h3websocket/run.sh"

task h3spec, "HTTP/3 conformance via h3spec, HTTP/3-servers group (Docker)":
  # run.sh builds a vortex h3 server image and an h3spec client image, then
  # runs h3spec's HTTP/3 + QPACK error-case group against it; h3spec exits
  # non-zero on any failure. (The QUIC transport group is ngtcp2's stack,
  # not vortex, so it is excluded.)
  exec "sh conformance/h3spec/run.sh"

task zap, "Security scan via the OWASP ZAP baseline scanner (Docker)":
  # run.sh builds a plaintext vortex site image and runs ZAP's packaged
  # zap-baseline.py against it over a private docker network. zap.conf
  # promotes the security-header rules the app satisfies to FAIL, so the run
  # exits non-zero if a regression drops one of those headers.
  exec "sh conformance/zap/run.sh"

task h2load, "HTTP/1.1 + HTTP/2 load/stress smoke via h2load (Docker)":
  # run.sh builds a plaintext vortex server image and an nghttp2 h2load client
  # image, then fires many concurrent h1 and h2c requests at it over a private
  # docker network; it fails on any failed/errored/timed-out or non-2xx request.
  exec "sh conformance/h2load/run.sh"

task h3load, "HTTP/3 (QUIC) throughput/stress via h2load-http3 (Docker)":
  # run.sh builds the vortex HTTP/3 server image (ngtcp2 + nghttp3) and an h2load
  # client image built with HTTP/3, then drives many concurrent QUIC connections/
  # streams at it, printing req/s and failing on any failed/errored/timed-out or
  # non-2xx request. A real QUIC client, so the number reflects the server -- the
  # HTTP/3 throughput/regression measurement.
  exec "sh conformance/h3load/run.sh"

task loadtest, "Configurable k6 load test with live Grafana/Prometheus charts (Docker)":
  # run.sh brings up Prometheus + Grafana, builds the selected vortex backend
  # image(s) (h1 / h2 / h2-gzip, or all), and drives k6 load into them for a
  # configurable duration, streaming metrics to Grafana (http://localhost:3000).
  # Env knobs: BACKEND, RUNTIME, MODE (throughput|rate), DURATION, VUS, RATE,
  # ENDPOINT. Interactive, so not a CI gate. See conformance/loadtest/README.md.
  exec "sh conformance/loadtest/run.sh"

# Stress soaks: each drives one workload at the vortex server (protocol x
# server-runtime matrix) and verifies it -- checksums/echoes hard-fail --
# except stressMixed, which drives all five at ONE server at the same time.
# Env knobs (mirror nim-navi): VORTEX_PROTO, VORTEX_SERVER (sync|
# async|chronos|...|all), VORTEX_SECONDS, VORTEX_REPORT_SECONDS, VORTEX_CLIENTS,
# VORTEX_CONCURRENCY, VORTEX_REQ_COMPRESSION, VORTEX_RESP_COMPRESSION,
# VORTEX_STREAM_BYTES (1 GiB, 64 MiB for a run under 1200 s; mixed has its own
# measured pair, 16 MiB and 2 MiB under 1200 s), VORTEX_MIX (stressMixed's
# worker split), VORTEX_CHAOS[,_CONC,_SEED] (misbehaving-client sidecar; default
# all, VORTEX_CHAOS=none for a chaos-free run), VORTEX_DOWNLOAD_CHUNK (bytes per
# res.write on /download; default 0 = sendFile on sync / awaited 64 KiB writes on
# async, N > 0 = N-byte writes with onDrain re-registration in every build, the
# above-respHighWater producer of #399; at most 1 GiB). VORTEX_PROTO /
# VORTEX_SERVER take a comma-separated list as well as `all`. Local-only.
# The load client is an axis too: VORTEX_CLIENT (python|navi|all, default
# python -- the httpx/websockets/aioquic canary; navi is the compiled Nim client
# for the cells where the Python loop, not vortex, is the ceiling), with
# VORTEX_NAVI_BACKEND (chronos|asyncdispatch) and VORTEX_NAVI_REF (nim-navi git
# ref; empty uses the sha pinned in the client image) selecting how that image
# is built.
# See conformance/stress/README.md.

task stressRequests, "Stress soak: buffered GET/POST/PUT with compression (Docker)":
  exec "VORTEX_WORKLOAD=requests sh conformance/stress/run.sh"

task stressWs, "Stress soak: persistent WebSocket echo (Docker)":
  exec "VORTEX_WORKLOAD=ws sh conformance/stress/run.sh"

task stressSse, "Stress soak: SSE subscribe with reconnect / Last-Event-ID (Docker)":
  exec "VORTEX_WORKLOAD=sse sh conformance/stress/run.sh"

task stressStreamUpload, "Stress soak: stream up, server verifies SHA-1 (Docker)":
  exec "VORTEX_WORKLOAD=streamupload sh conformance/stress/run.sh"

task stressStreamDownload, "Stress soak: stream down, client verifies SHA-1 (Docker)":
  exec "VORTEX_WORKLOAD=streamdownload sh conformance/stress/run.sh"

task stressMixed, "Stress soak: all five workloads at one server at once (Docker)":
  # The only soak that drives requests + ws + sse + streamupload +
  # streamdownload at ONE server process simultaneously, so the interactions
  # the per-workload soaks cannot see (loop-thread fairness between a bulk
  # transfer and short requests, an idle SSE stream next to a busy upload, h2
  # flow control shared between one big stream and many small ones) are
  # actually verified rather than merely generated by the chaos sidecar. One
  # cell's VORTEX_CLIENTS x VORTEX_CONCURRENCY workers are SPLIT across the
  # five, so a mixed cell is not a five-times-heavier cell: the two streaming
  # slices take ONE transfer in flight each (what their dedicated soaks run),
  # and requests/ws/sse share what is left, 40/20/20 by default and VORTEX_MIX
  # to change it. "No successful iterations" is checked per workload, so a
  # stalled slice cannot hide in a healthy total.
  exec "VORTEX_WORKLOAD=mixed sh conformance/stress/run.sh"

task stress, "Short smoke of all six stress workloads (Docker)":
  # Runs every workload short (20s), mixed included, and hard-fails on any
  # mismatch. Then two targeted steps (#405): streamdownload on h2 with
  # VORTEX_DOWNLOAD_CHUNK=1048576 (1 MiB res.write + onDrain, the parked
  # producer no default cell reaches) and ws on VORTEX_SERVER=async over h2 and
  # h3 (rt.ws's Extended CONNECT leg, which the sync default never registers).
  # Three more cells per client under the defaults; see run.sh. An explicit
  # VORTEX_DOWNLOAD_CHUNK skips the download step (non-zero already reached
  # every step, 0 opts out).
  # Default to 20s but honor an explicit VORTEX_SECONDS from the caller -- an
  # inline `VORTEX_SECONDS=20 sh ...` would otherwise shadow the inherited env
  # (VORTEX_REPORT_SECONDS already passes through, so the two were
  # inconsistent: `VORTEX_SECONDS=10` ran 20s).
  #
  # The transfer size is deliberately NOT pinned here, because no single value
  # fits every cell of the smoke. run.sh inlines a PER-CELL default on each
  # re-exec instead: 64 MiB for the five single-workload cells at ANY smoke
  # duration (this task's historical behaviour, kept on purpose -- the smoke
  # proves every workload still works end to end, and `VORTEX_SECONDS=1800
  # nimble stress` must not silently become a 1 GiB soak), and the mixed cell's
  # own measured size for `mixed`, whose streaming slices cannot finish a 64 MiB
  # transfer in a short cell. Pinning 64 MiB HERE applied it to every cell,
  # mixed included, which is exactly the sizing accident #393 is about. An
  # explicit VORTEX_STREAM_BYTES from the caller is inherited and still wins
  # everywhere.
  let secs = getEnv("VORTEX_SECONDS", "20")
  exec "STRESS_SMOKE=1 VORTEX_SECONDS=" & secs & " sh conformance/stress/run.sh"

# Cross-language performance benches: drive vortex vs Go vs Rust servers with the
# compiled navi client over h1/h2/h3 and print ONE comparison table per workload
# (throughput + p50/p90/p99 + err% + container RSS). Knobs: VORTEX_PROTO
# (h1|h2|h3|all), BENCH_FRAMEWORKS (vortex|go|rust|all), VORTEX_{SECONDS,
# CONCURRENCY,CLIENTS,STREAM_BYTES,RUN_ID}. Numbers are for relative/cross-language
# comparison, not absolute peak. See conformance/bench/README.md.
task benchRequests, "Bench: GET/POST/PUT req/s + latency, vortex vs go vs rust (Docker)":
  exec "VORTEX_WORKLOAD=requests sh conformance/bench/run.sh"

task benchWs, "Bench: WebSocket echo msg/s (h1), vortex vs go vs rust (Docker)":
  exec "VORTEX_WORKLOAD=ws sh conformance/bench/run.sh"

task benchSse, "Bench: SSE evt/s, vortex vs go vs rust (Docker)":
  exec "VORTEX_WORKLOAD=sse sh conformance/bench/run.sh"

task benchStreamUpload, "Bench: stream upload MB/s, vortex vs go vs rust (Docker)":
  exec "VORTEX_WORKLOAD=streamupload sh conformance/bench/run.sh"

task benchStreamDownload, "Bench: stream download MB/s, vortex vs go vs rust (Docker)":
  exec "VORTEX_WORKLOAD=streamdownload sh conformance/bench/run.sh"

task bench, "Bench: all workloads x frameworks, one big comparison table (Docker)":
  # Runs every workload short (20s, 64 MiB) across the selected frameworks/protos
  # and prints one consolidated table; honors an explicit VORTEX_SECONDS /
  # VORTEX_STREAM_BYTES / VORTEX_PROTO / BENCH_FRAMEWORKS from the caller.
  let secs = getEnv("VORTEX_SECONDS", "20")
  let sbytes = getEnv("VORTEX_STREAM_BYTES", "67108864")
  exec "BENCH_SMOKE=1 VORTEX_SECONDS=" & secs & " VORTEX_STREAM_BYTES=" &
       sbytes & " sh conformance/bench/run.sh"

task saturate, "Interactive h2load saturation with live Grafana charts (Docker)":
  # The former `nimble stress`: saturates the selected backend(s) with h2load
  # (max req/s) while Grafana (http://localhost:3001) shows the server's own
  # CPU/memory live. Env knobs: BACKEND, DURATION, CONNS, STREAMS, ENDPOINT.
  # Interactive, not a CI gate. See conformance/stress/README.md.
  exec "sh conformance/stress/saturate.sh"

task fairness, "HTTP/2 write-scheduler fairness / tail-latency micro-benchmark (local)":
  # Builds a cleartext h2c stress server and drives it with h2load over one
  # connection carrying many concurrent streams, reporting the spread of
  # per-request completion times (a fair write scheduler tightens it). Local,
  # no Docker. Env knobs: FAIRNESS_STREAMS, FAIRNESS_REQUESTS, FAIRNESS_BYTES,
  # FAIRNESS_RUNTIME, FAIRNESS_WINDOWS. See conformance/fairness/run.sh.
  exec "bash conformance/fairness/run.sh"

task interop, "Cross-client interop test (Node/Python/Go/Rust/Java) (Docker)":
  # run.sh mints a shared CA, builds a vortex TLS server (h1/h2, gzip) image and
  # five language-client images, then drives every HTTP method from each client
  # over HTTP/2 with gzip (sequentially, so runtime x 5 backends). Each client
  # asserts h2 + gzip round-trip; INTEROP_MTLS=1 adds mutual-TLS with a
  # client-cert subject check. Fails if any backend errors. Needs docker +
  # host openssl. Knobs: INTEROP_RUNTIME / INTEROP_CLIENTS / INTEROP_MTLS.
  exec "sh conformance/interop/run.sh"

task brotli, "Cross-client brotli interop test (Node/Python/Go/Rust/Java) (Docker)":
  # Same harness as `interop`, but every client requests and asserts
  # Content-Encoding: br (INTEROP_ENCODING=br). The server image is built with
  # -d:httpBrotli, and each client decodes brotli with its ecosystem's library
  # (Node zlib, Python brotli, Go andybalholm/brotli, Rust brotli, Java
  # org.brotli.dec). Needs docker + host openssl.
  exec "INTEROP_ENCODING=br sh conformance/interop/run.sh"

task proxy, "Reverse-proxy interop (nginx/caddy/HAProxy) (Docker)":
  # run.sh mints a CA + proxy cert, builds the vortex origin (stress server,
  # -d:plainHttp) and the stress client, then stands each proxy in front of the
  # origin and verifies TLS, every HTTP method, streaming (up+down), SSE and
  # WebSockets through it, over h1/h2/h3 (client<->proxy; the proxy re-originates
  # h1). Includes a HAProxy PROXY-protocol check. Fails if any supported cell
  # fails. Needs docker + host openssl. Knobs: PROXY (nginx|caddy|haproxy|all),
  # PROXY_PROTOS, VORTEX_SECONDS, VORTEX_STREAM_BYTES.
  exec "sh conformance/proxy/run.sh"

task testssl, "TLS configuration scan via testssl.sh (Docker)":
  # run.sh builds a vortex TLS server image and runs testssl.sh (ghcr.io/testssl) against
  # it over a private docker network, checking protocols/ciphers/vulnerabilities;
  # it fails on any HIGH/CRITICAL finding.
  exec "sh conformance/testssl/run.sh"

# The projects under examples/. CI calls their run.sh directly, because nimble can
# hide a task's exit code (nim-lang/nimble#1802).

task exampleGateway, "Example: a reverse proxy in front of two origins, until Ctrl-C (Docker)":
  # HTTP/1.1, 2 and 3 in, HTTP/2 and mTLS HTTP/1.1 out, on https://localhost:8443/
  # (GATEWAY_PORT to change). See examples/gateway/README.md.
  exec "sh examples/gateway/run.sh up"

task exampleGatewayTest, "Example gateway: backpressure, truncation, failover, rotation (Docker)":
  # GATEWAY_BYTES=1073741824 stalls transfers of 1 GiB instead of 256 MiB.
  exec "sh examples/gateway/run.sh test"

task exampleHls, "Live HLS origin with a demo publisher, until Ctrl-C (Docker)":
  # Prints the player, playlist and metrics URLs. See examples/hls/README.md.
  exec "sh examples/hls/run.sh up"

task exampleHlsTest, "End-to-end suite of the HLS origin: ffmpeg, navi, chaos (Docker)":
  # Knobs: HLS_PROFILE=full (200 viewers for 60 s), HLS_VIEWERS, HLS_LOAD_SECONDS.
  exec "sh examples/hls/run.sh test"

task exampleOrders, "Example: a multi-tenant order API on Postgres, until Ctrl-C (Docker)":
  # Two replicas behind HAProxy; see examples/orders/README.md.
  exec "sh examples/orders/run.sh up"

task exampleOrdersTest, "Example orders: rolling deploys under load, reconciled (Docker)":
  exec "sh examples/orders/run.sh test"

task exampleRegistry, "Example: OCI container registry, until Ctrl-C (Docker)":
  # examples/registry: HTTPS (h1/h2/h3) and a plaintext port, on 127.0.0.1. Prints
  # its users and how to push. Settings: see the top of its run.sh.
  exec "sh examples/registry/run.sh up"

task exampleRegistryTest, "Example: OCI container registry, all its checks (Docker)":
  # Official OCI conformance suite, skopeo, crane, navi over h1/h2/h3, vanishing
  # clients, full disk, kill -9. REGISTRY_BIG_MIB=2100 moves an image over 2 GiB.
  exec "sh examples/registry/run.sh test"

task exampleRelay, "Example: realtime event hub with SSE, WebSockets and Redis (Docker)":
  # Two chronos replicas behind HAProxy, with a browser demo at
  # https://localhost:8443/ (RELAY_HOST_PORT to change). Runs until Ctrl-C. See
  # examples/relay/README.md.
  exec "sh examples/relay/run.sh up"

task exampleRelayTest, "Test the realtime event hub example (Docker)":
  # Restarts, kills, stalled readers and more against the running stack, with
  # nim-navi clients. RELAY_SUBSCRIBERS=2000 for the full profile.
  exec "sh examples/relay/run.sh test"
