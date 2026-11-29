# Pinned bases (verified 2026-11-29):
#   node:22.23.5-trixie-slim   sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6  (OpenSSL 3.5.9)
#   node:22.23.5-bookworm-slim sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb  (OpenSSL 3.0.22)
#   node:24.22.3-trixie-slim   sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4  (stable control)
#   node:24.22.3-bookworm-slim sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
ARG BASE=node:22.23.5-trixie-slim
FROM ${BASE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /repro
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY *.mjs ./
COPY certs ./certs
