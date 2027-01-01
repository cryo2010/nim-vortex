# vortex's fuzz targets under libFuzzer. Its runtime ships with clang on Linux but not with
# macOS's clang, so this image gives the same run on any host.
#
#   docker build -f fuzz/Dockerfile -t vortex-fuzz .
#   docker run --rm -e VORTEX_FUZZ_SECONDS=60 vortex-fuzz h2conn
#
# On x86_64 hosts use the official Arch image instead of the arm64 one: add
# `--build-arg BASE=archlinux:latest`. Usually driven by `nimble fuzz` (see vortex.nimble),
# which also mounts the corpus. The settings are in fuzz/run.sh.
ARG BASE=menci/archlinuxarm:latest
FROM ${BASE}

# compiler-rt has libFuzzer's runtime, llvm the symbols in a stack trace, lcov the coverage
# reports; the libraries are those that vortex links.
# --disable-sandbox: pacman's Landlock sandbox cannot apply in a container.
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        nim gcc clang compiler-rt llvm lcov pkgconf openssl zlib brotli zstd \
        libngtcp2 libnghttp3 nimble git && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && \
    pacman -Scc --noconfirm

COPY conformance/nimble_seed.sh /tmp/nimble_seed.sh
RUN sh /tmp/nimble_seed.sh && nimble install -y "nimcrypto@>= 0.6.0"   # signed cookies

WORKDIR /vortex
COPY src ./src
COPY tests ./tests
COPY fuzz ./fuzz

ENTRYPOINT ["bash", "/vortex/fuzz/run.sh"]
