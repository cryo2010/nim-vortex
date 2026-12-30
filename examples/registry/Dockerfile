# syntax=docker/dockerfile:1
# Two images from one file, built from the repository root by run.sh:
#   --target server   the registry
#   --target verify   the registry plus the test programs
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
COPY examples/registry/src ./registry/src
RUN nim c --mm:orc --threads:on -d:release -p:src --hints:off \
      -o:/out/registry registry/src/registry.nim

FROM build AS build-verify
COPY examples/registry/tests ./registry/tests
COPY examples/registry/verify ./registry/verify
RUN nim c --mm:orc --threads:on -d:release -p:src -p:registry/src --hints:off \
      -o:/out/test_store registry/tests/test_store.nim && \
    nim c --mm:orc --threads:on -d:release -d:ssl -d:naviHttp3 \
      --hints:off -o:/out/verify registry/verify/verify.nim

FROM ${BASE} AS server
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        openssl libngtcp2 libnghttp3 curl && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
RUN useradd --uid 10001 --no-create-home --shell /usr/bin/nologin registry && \
    install -d -o registry -g registry -m 700 /var/lib/registry
COPY --from=build /out/registry /usr/local/bin/registry
# glibc would give each of some 20 threads a heap of its own, which keeps the most it
# ever held.
ENV MALLOC_ARENA_MAX=2
USER registry
VOLUME /var/lib/registry
EXPOSE 8443/tcp 8443/udp 5000
HEALTHCHECK --interval=5s --timeout=3s \
  CMD curl -fsSk -o /dev/null "https://127.0.0.1:${REGISTRY_TLS_PORT:-8443}/healthz"
ENTRYPOINT ["registry"]
CMD ["serve"]

FROM server AS verify
COPY --from=build-verify /out/test_store /out/verify /usr/local/bin/
HEALTHCHECK NONE
ENTRYPOINT ["verify"]
CMD []
