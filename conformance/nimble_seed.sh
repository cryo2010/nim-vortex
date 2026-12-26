#!/bin/sh
# Give nimble its two index files, so that installing what vortex's tests need takes the
# packages' own repositories and nothing else.
#
#   sh conformance/nimble_seed.sh [nimble dir, default ~/.nimble]
#
# Without them nimble asks nim-lang.org for the list of Nim releases and for the package
# index, and when that site is down it can exit 0 having installed nothing. A package that
# is not listed here still works: nimble then fetches the full index.
set -eu
dir="${1:-$HOME/.nimble}"
mkdir -p "$dir"

# Of the Nim that is installed, so that nimble never downloads another.
nim="$(nim --version | sed -n '1s/.*Version \([0-9.]*\).*/\1/p')"
printf '[{"version":"%s"}]\n' "$nim" > "$dir/official-nim-releases.json"

sep='['
while read -r name url; do
  printf '%s{"name":"%s","url":"%s","method":"git","tags":[],"description":"-","license":"-"}' \
    "$sep" "$name" "$url"
  sep=',
'
done > "$dir/packages_official.json" <<'PACKAGES'
nimcrypto https://github.com/cheatfate/nimcrypto
checksums https://github.com/nim-lang/checksums
chronos https://github.com/status-im/nim-chronos
bearssl https://github.com/status-im/nim-bearssl
httputils https://github.com/status-im/nim-http-utils
results https://github.com/arnetheduck/nim-results
stew https://github.com/status-im/nim-stew
unittest2 https://github.com/status-im/nim-unittest2
PACKAGES
printf ']\n' >> "$dir/packages_official.json"
