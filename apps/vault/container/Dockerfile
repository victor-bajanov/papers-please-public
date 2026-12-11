# SPDX-License-Identifier: BUSL-1.1
# The vault's Connect image: the api and sync servers in ONE image, for
# Cloudflare Containers (one image per instance; A7 README finding 1). The
# vendor images are distroless (no shell), so the two binaries are copied onto
# debian:bookworm-slim (glibc 2.36; the binaries need GLIBC_2.34) and run under
# a small bash supervisor. The credentials reach the processes through the
# environment the Durable Object passes at start: nothing secret is in the
# image or in any layer.
#
# Every FROM is pinned by digest (N8). A version bump is one PR changing these
# digests (C10). All three are multi-arch index digests (the top `Digest:` of
# `docker buildx imagetools inspect <image>:<tag>`), and --platform picks the
# linux/amd64 image under each; a monthly check compares against that top digest.
FROM --platform=linux/amd64 1password/connect-api:1.8.4@sha256:0f74924c55c9156b8116f59f485223b2c2d30a5148d362562aa27838159bdffa AS api
FROM --platform=linux/amd64 1password/connect-sync:1.8.4@sha256:ca34850f2a20ca302e688a9347cdb696f29ce3bfc011d2554eff338e315c9089 AS sync

FROM --platform=linux/amd64 debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# ca-certificates is the one unpinned input (TLS to 1Password; plan section 5).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 999 opuser \
 && useradd --uid 999 --gid 999 --home-dir /home/opuser --create-home --shell /usr/sbin/nologin opuser \
 && mkdir -p /home/opuser/.op/data \
 && chown -R opuser:opuser /home/opuser/.op \
 && chmod 700 /home/opuser/.op /home/opuser/.op/data
COPY --from=api /usr/bin/connect-api /usr/local/bin/connect-api
COPY --from=sync /usr/bin/connect-sync /usr/local/bin/connect-sync
COPY --chmod=755 supervise.sh /usr/local/bin/supervise
USER opuser
WORKDIR /home/opuser
ENV XDG_DATA_HOME=/home/opuser/.op/data \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/supervise"]
