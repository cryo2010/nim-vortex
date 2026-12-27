# syntax=docker/dockerfile:1
# Targets: `app` (the service), `verify` (the judge), `tests` (unit tests).
# Built from the repository root. x86_64: --build-arg BASE=archlinux:latest.
ARG BASE=menci/archlinuxarm:latest

FROM ${BASE} AS runtime
# Ask again after a second when a name server does not answer. The default is 5 s, in
# which Postgres can be back without a worker that looks it up noticing:
# libpq's connect_timeout does not cover the lookup.
ENV RES_OPTIONS=timeout:1
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox \
        openssl libngtcp2 libnghttp3 postgresql-libs && break; \
      [ "$i" = 5 ] && exit 1; sleep 15; \
    done && pacman -Scc --noconfirm

FROM runtime AS build
RUN for i in 1 2 3 4 5; do \
      pacman -Syu --noconfirm --needed --disable-sandbox nim gcc git pkgconf && break; \
      [ "$i" = 5 ] && exit 1; sleep 15; \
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
db_connector nim-lang/db_connector      29450a2063970712422e1ab857695c12d80112a6
chronos      status-im/nim-chronos      55adad164db35f7f6973177c5b5ff48fcd6b6450
results      arnetheduck/nim-results    df8113dda4c2d74d460a8fa98252b0b771bf1f27
stew         status-im/nim-stew         4382b18f04b3c43c8409bfcd6b62063773b2bbaa
bearssl      status-im/nim-bearssl      945ac7beb5f18172c04f253e6210ebe9b0545050
httputils    status-im/nim-http-utils   1e11ab929058e43c825d92006660c84caea9b1c0
unittest2    status-im/nim-unittest2    26f2ef3ae0ec72a2a75bfe557e02e88f6a31c189
checksums    nim-lang/checksums         0845c735a9746188b2257ee2cff672eb6ec26e8a
navi         cryo2010/nim-navi          d5fd6685d1c69ac647ac6894a393465ac42859a7
DEPS
WORKDIR /vortex
COPY src ./src
COPY examples/orders/src ./examples/orders/src

FROM build AS app-build
RUN nim c --mm:orc --threads:on -d:release -p:src -o:/orders examples/orders/src/orders.nim

FROM build AS tests
COPY examples/orders/tests ./examples/orders/tests
RUN set -e; f="--mm:orc --threads:on -d:release -p:src"; cd examples/orders/tests; \
    nim c $f -p:../../../src -o:/tests/units test_units.nim; \
    nim c $f -p:../../../src -d:plainHttp -o:/tests/asyncdispatch test_exceptions.nim; \
    nim c $f -p:../../../src -d:plainHttp -d:vortexChronos -o:/tests/chronos test_exceptions.nim
CMD ["sh", "-ec", "/tests/units; /tests/asyncdispatch; /tests/chronos"]

FROM build AS verify-build
COPY examples/orders/verify ./examples/orders/verify
RUN nim c --mm:orc --threads:on -d:release -d:ssl -o:/verify \
      examples/orders/verify/verify.nim

FROM runtime AS verify
COPY --from=verify-build /verify /usr/local/bin/verify

FROM runtime AS app
COPY --from=app-build /orders /usr/local/bin/orders
USER 10001:10001
EXPOSE 8443 9000
HEALTHCHECK --interval=5s --timeout=3s CMD ["orders", "probe", "http://127.0.0.1:9000/healthz"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["orders"]
CMD ["serve"]
