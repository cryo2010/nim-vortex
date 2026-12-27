# syntax=docker/dockerfile:1
# The relay (target `server`) and the program that checks it (target `verify`).
# Built from the repository root by run.sh; on x86_64 with
# --build-arg BASE=archlinux:latest.
ARG BASE=menci/archlinuxarm:latest
FROM ${BASE} AS toolchain
# Ask again after a second when a name server does not answer. The default is 5 s, in
# which Redis can be back without a thread that looks it up noticing.
ENV RES_OPTIONS=timeout:1
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        nim gcc git curl openssl zlib brotli zstd libngtcp2 libnghttp3 pkgconf && break; \
      [ "$i" = 5 ] && exit 1; \
      echo "pacman failed (attempt $i/5); retrying in 15s"; sleep 15; \
    done && pacman -Scc --noconfirm
# Nim packages, pinned by commit and found through --path, so that nothing is looked
# up in nimble's index.
RUN set -eu; while read -r name url sha; do \
      git init -q "/deps/$name"; cd "/deps/$name"; \
      for i in 1 2 3 4 5; do \
        git fetch -q --depth 1 "https://github.com/$url" "$sha" && break; \
        [ "$i" = 5 ] && exit 1; sleep 15; \
      done; \
      git checkout -q FETCH_HEAD; git submodule -q update --init --depth 1; \
      src=; [ -d src ] && src=/src; \
      echo "path=\"/deps/$name$src\"" >> /etc/nim/nim.cfg; \
    done <<'DEPS'
nimcrypto    cheatfate/nimcrypto        b3dbc9c4d08e58c5b7bfad6dc7ef2ee52f2f4c08
chronos      status-im/nim-chronos      55adad164db35f7f6973177c5b5ff48fcd6b6450
results      arnetheduck/nim-results    df8113dda4c2d74d460a8fa98252b0b771bf1f27
stew         status-im/nim-stew         4382b18f04b3c43c8409bfcd6b62063773b2bbaa
bearssl      status-im/nim-bearssl      945ac7beb5f18172c04f253e6210ebe9b0545050
httputils    status-im/nim-http-utils   1e11ab929058e43c825d92006660c84caea9b1c0
unittest2    status-im/nim-unittest2    26f2ef3ae0ec72a2a75bfe557e02e88f6a31c189
checksums    nim-lang/checksums         0845c735a9746188b2257ee2cff672eb6ec26e8a
navi         cryo2010/nim-navi          d5fd6685d1c69ac647ac6894a393465ac42859a7
DEPS
WORKDIR /build

FROM toolchain AS server
COPY src ./src
COPY examples/relay/src ./examples/relay/src
RUN nim c --mm:orc --threads:on -d:release --hints:off -p:src \
      -o:/usr/local/bin/relay examples/relay/src/relay.nim && rm -rf /root/.cache
USER nobody
EXPOSE 8443/tcp 8443/udp
HEALTHCHECK --interval=2s --timeout=3s --start-period=5s \
  CMD curl -fsSk -o /dev/null "https://localhost:${RELAY_PORT:-8443}/healthz"
CMD ["relay"]

FROM toolchain AS verify
COPY src ./src
COPY examples/relay ./examples/relay
RUN nim c --mm:orc --threads:on -d:release -d:ssl -d:naviHttp3 --hints:off \
      -o:/usr/local/bin/verify examples/relay/verify/verify.nim
RUN nim c --mm:orc --threads:on --hints:off -p:src \
      -o:/usr/local/bin/units examples/relay/tests/test_units.nim && rm -rf /root/.cache
USER nobody
ENTRYPOINT ["verify"]
