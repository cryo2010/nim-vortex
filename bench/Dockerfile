# Arch Linux environment for the HTTP/1.1 comparison benchmark.
# Linux SO_REUSEPORT actually balances connections across the per-thread
# listeners (macOS delivers everything to one), so multi-thread scaling
# is only visible here.
#
# Build from the repository root:
#   docker build -f bench/Dockerfile -t nhs-bench .
# On x86_64 hosts use the official image instead of the arm64 one:
#   docker build -f bench/Dockerfile -t nhs-bench --build-arg BASE=archlinux:latest .
# Run:
#   docker run --rm nhs-bench                      # HTTP/1.1 comparison table
#   docker run --rm nhs-bench ./bench/perf_http2   # HTTP/2 benchmark
#   docker run --rm nhs-bench nimble test          # test suite on epoll
#   docker run --rm nhs-bench sh fuzz/run.sh        # fuzz the decoders
# (HTTP/3 throughput is measured separately with a real QUIC client via
#  `nimble h3load`; see conformance/h3load.)

ARG BASE=menci/archlinuxarm:latest
FROM ${BASE}

# clang + compiler-rt provide the libFuzzer runtime for fuzz/run.sh.
# --disable-sandbox: pacman's Landlock sandbox cannot apply in a container.
RUN pacman -Syu --noconfirm --needed --disable-sandbox \
      nim gcc git curl openssl clang compiler-rt libngtcp2 libnghttp3 && \
    pacman -Scc --noconfirm

WORKDIR /nhs
COPY vortex.nimble ./
COPY src ./src
COPY tests ./tests
COPY fuzz ./fuzz
COPY bench/*.nim bench/run.sh ./bench/

# The package index from its source: the sites nimble asks first can fail.
RUN mkdir -p ~/.nimble && curl -fsSL --retry 3 -o ~/.nimble/packages_official.json \
      https://raw.githubusercontent.com/nim-lang/packages/master/packages.json
RUN nimble install -y "nimcrypto@>= 0.6.0" "chronos@>= 4.0.0" \
      "httpbeast@>= 0.4.0" "mummy@>= 0.4.0" "powpow@== 0.1.8"
RUN nim c --mm:orc --threads:on -d:danger -d:plainHttp \
      -o:bench/perf_http1_1 bench/perf_http1_1.nim && \
    nim c --mm:orc --threads:on -d:danger -d:plainHttp \
      -o:bench/perf_http2 bench/perf_http2.nim

CMD ["./bench/perf_http1_1"]
