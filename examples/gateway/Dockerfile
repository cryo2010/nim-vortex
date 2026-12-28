# syntax=docker/dockerfile:1
# The images of the gateway example, built from the repository root by run.sh:
#   --target gateway   the gateway
#   --target origin    the demo origin
#   --target verify    unit tests, the test client and the request-smuggling client
#   --target h2load    nghttp2's load generator, for the comparison with nginx
# BASE defaults to arm64; run.sh passes archlinux:latest on x86_64.
ARG BASE=menci/archlinuxarm:latest

FROM ${BASE} AS build
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        nim gcc git openssl libngtcp2 libnghttp3 pkgconf && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
# Nim packages, pinned by commit and found through --path.
RUN set -eu; while read -r name url sha; do \
      git init -q "/deps/$name"; cd "/deps/$name"; \
      git fetch -q --depth 1 "https://github.com/$url" "$sha"; \
      git checkout -q FETCH_HEAD; git submodule -q update --init --depth 1; \
      src=; [ -d src ] && src=/src; \
      echo "path=\"/deps/$name$src\"" >> /etc/nim/nim.cfg; \
    done <<'DEPS'
nimcrypto cheatfate/nimcrypto        b3dbc9c4d08e58c5b7bfad6dc7ef2ee52f2f4c08
chronos   status-im/nim-chronos      55adad164db35f7f6973177c5b5ff48fcd6b6450
results   arnetheduck/nim-results    df8113dda4c2d74d460a8fa98252b0b771bf1f27
stew      status-im/nim-stew         4382b18f04b3c43c8409bfcd6b62063773b2bbaa
bearssl   status-im/nim-bearssl      945ac7beb5f18172c04f253e6210ebe9b0545050
httputils status-im/nim-http-utils   1e11ab929058e43c825d92006660c84caea9b1c0
unittest2 status-im/nim-unittest2    26f2ef3ae0ec72a2a75bfe557e02e88f6a31c189
checksums nim-lang/checksums         0845c735a9746188b2257ee2cff672eb6ec26e8a
navi      cryo2010/nim-navi          d5fd6685d1c69ac647ac6894a393465ac42859a7
DEPS
WORKDIR /vortex
COPY src ./src
RUN printf 'mm="orc"\nthreads="on"\ndefine="release"\ndefine="ssl"\npath="/vortex/src"\nhints="off"\n' \
      >> /etc/nim/nim.cfg

FROM build AS build-gateway
COPY examples/gateway/src ./gateway/src
RUN nim c -o:/out/gateway gateway/src/gateway.nim

FROM build AS build-verify
COPY examples/gateway/src ./gateway/src
COPY examples/gateway/tests ./gateway/tests
COPY examples/gateway/verify ./gateway/verify
RUN nim c -o:/out/origin gateway/verify/origin.nim && \
    nim c -p:gateway/src -o:/out/units gateway/tests/units.nim && \
    nim c -d:naviHttp3 -o:/out/verify gateway/verify/verify.nim

FROM ${BASE} AS runtime
# Ask again after a second when a name server does not answer, not after the default 5:
# navi looks names up on the event loop, which stands still meanwhile.
ENV RES_OPTIONS=timeout:1
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        openssl libngtcp2 libnghttp3 curl && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
RUN useradd --uid 10001 --no-create-home --shell /usr/bin/nologin gateway

FROM runtime AS gateway
COPY --from=build-gateway /out/gateway /usr/local/bin/gateway
USER gateway
EXPOSE 8443/tcp 8443/udp 9090
HEALTHCHECK --interval=2s --timeout=2s --start-period=5s \
  CMD curl -fsS -o /dev/null http://127.0.0.1:9090/healthz
ENTRYPOINT ["gateway"]
CMD ["/etc/gateway/gateway.json"]

FROM runtime AS origin
COPY --from=build-verify /out/origin /usr/local/bin/origin
USER gateway
EXPOSE 9443/tcp
# Only that it listens: one of the two wants a certificate from every client.
HEALTHCHECK --interval=1s --timeout=2s --start-period=5s \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/9443"]
ENTRYPOINT ["origin"]

FROM runtime AS verify
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox python-h2 python-aioquic && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
COPY --from=build-verify /out/units /out/verify /usr/local/bin/
COPY --chmod=644 examples/gateway/verify/smuggle.py /usr/local/bin/smuggle.py
USER gateway
ENTRYPOINT ["verify"]

FROM debian:12.8-slim AS h2load
RUN apt-get update && apt-get install -y --no-install-recommends nghttp2-client && \
    rm -rf /var/lib/apt/lists/*
