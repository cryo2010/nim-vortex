# Built by run.sh from the repository root, one image per target:
#   server     the HLS origin
#   verify     the nim-navi client that judges it
#   unit       the unit tests, run while building
#   publisher  ffmpeg: publishes, plays and probes
# Arch has OpenSSL >= 3.5, ngtcp2 and nghttp3 as packages. BASE defaults to its
# arm64 port; run.sh passes archlinux:latest on x86_64.
ARG BASE=menci/archlinuxarm:latest
FROM ${BASE} AS base
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        openssl libngtcp2 libnghttp3 curl && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm

FROM base AS build
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox nim gcc git pkgconf && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
# Libraries are checkouts of one commit each, so nothing is looked up or resolved.
# nimcrypto 0.7.3.
RUN git clone -q https://github.com/cheatfate/nimcrypto.git /lib/nimcrypto && \
    git -C /lib/nimcrypto checkout -q --detach b3dbc9c4d08e58c5b7bfad6dc7ef2ee52f2f4c08
WORKDIR /vortex

FROM build AS compile
COPY src src
COPY examples/hls/src examples/hls/src
RUN nim c --hints:off --mm:orc --threads:on -d:release -p:/lib/nimcrypto -p:src \
      -o:/hls examples/hls/src/hls.nim

FROM build AS unit
COPY examples/hls/src examples/hls/src
COPY examples/hls/tests examples/hls/tests
RUN for t in examples/hls/tests/test_*.nim; do \
      nim c -r --hints:off -p:/lib/nimcrypto "$t" || exit 1; \
    done

FROM build AS verify
ARG NAVI_REF=d5fd6685d1c69ac647ac6894a393465ac42859a7
RUN git clone -q https://github.com/cryo2010/nim-navi.git /lib/navi && \
    git -C /lib/navi checkout -q --detach "$NAVI_REF" && \
    git clone -q https://github.com/nim-lang/checksums.git /lib/checksums && \
    git -C /lib/checksums checkout -q --detach 0845c735a9746188b2257ee2cff672eb6ec26e8a
COPY examples/hls/verify examples/hls/verify
RUN nim c --hints:off --mm:orc --threads:on -d:release -d:ssl -d:naviHttp3 \
      -p:/lib/navi/src -p:/lib/checksums/src -o:/usr/local/bin/verify examples/hls/verify/verify.nim
ENTRYPOINT ["verify"]

FROM base AS player
RUN curl -fsSL -o /tmp/hls.tgz https://registry.npmjs.org/hls.js/-/hls.js-1.7.5.tgz && \
    echo "abcddc768851c45d70afb3edade9b3e5a2307e2d8380232446b0d51073e1a14e  /tmp/hls.tgz" \
      | sha256sum -c - && \
    mkdir /hlsjs && tar -xzf /tmp/hls.tgz -C /hlsjs --strip-components=1

FROM alpine:3.23 AS publisher
RUN apk add --no-cache ffmpeg ca-certificates
COPY examples/hls/tests/publish.sh examples/hls/tests/record.sh \
     examples/hls/tests/replay.sh /usr/local/bin/

FROM base AS server
RUN useradd --uid 10001 --user-group --no-create-home hls && \
    install -d -o hls -g hls /data
COPY examples/hls/assets /app/assets
COPY --from=player /hlsjs/dist/hls.min.js /app/assets/
COPY --from=player /hlsjs/LICENSE /app/assets/hls.LICENSE
COPY --from=compile /hls /usr/local/bin/hls
USER hls
VOLUME /data
EXPOSE 8080/tcp 8443/tcp 8443/udp
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --start-interval=250ms \
  CMD curl -fsS -o /dev/null "http://127.0.0.1:${HLS_INGEST_PORT:-8080}/healthz"
STOPSIGNAL SIGTERM
CMD ["hls"]
