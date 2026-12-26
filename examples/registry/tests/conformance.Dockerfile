# The official OCI distribution-spec conformance suites, unmodified:
#   /conformance-1.1.1  the released suite, v1.1.1
#   /conformance-next   its rewrite on the spec's main branch, not released yet,
#                       which tests more (sha512, single POST, ranges, cancel, ...)
FROM golang:1.24.11-alpine@sha256:ef75fa8822a4c0fb53a390548b3dc1c39639339ec3373c58f5441117e1ff46ae
RUN set -eu; while read -r name commit sum; do \
      mkdir "/$name"; cd "/$name"; \
      wget -q -O spec.tar.gz "https://github.com/opencontainers/distribution-spec/archive/$commit.tar.gz"; \
      echo "$sum  spec.tar.gz" | sha256sum -c -; \
      tar -xzf spec.tar.gz --strip-components=1; \
    done <<'SUITES'
released a139cc423184af6078077b9b7ee336eddbd03f8f e69fbe28c2eb4b2ef5a12c76b21c32d959ee97a646afe7704577b14c295641d2
next     97274622c11112caa21efb8c52acca3c6b8fa7f1 3a605eac0c5ce22807ab0f9272fcaa1c2912790f8230db3b6b0b686c63ba5b8d
SUITES
RUN cd /released/conformance && CGO_ENABLED=0 go test -c \
      -ldflags="-X github.com/opencontainers/distribution-spec/conformance.Version=v1.1.1" \
      -o /conformance-1.1.1 . && \
    cd /next/conformance && CGO_ENABLED=0 go build -o /conformance-next .
WORKDIR /results
