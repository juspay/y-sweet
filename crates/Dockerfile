# google-cloud-storage requires rustc >= 1.88; aws-smithy-xml (locked) requires >= 1.91.1;
# the aws-sdk-s3 1.166 line (locked, for the rustls 0.21 CVE fixes) requires >= 1.94.1
FROM rust:1.99-slim-trixie AS chef
RUN cargo install cargo-chef --locked
WORKDIR /build

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /build/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked
# Distroless has no mkdir; pre-create the default data dir so it can be owned
# by the nonroot user (an empty named volume mounted here inherits it).
RUN mkdir -p /data

# Distroless runtime: no shell, package manager or coreutils, so an RCE can't
# spawn a shell or pull tools. cc-debian13 ships glibc, libgcc and the system CA
# trust store (the GCS/AWS SDK clients load TLS roots from it); TLS itself is
# rustls, so no OpenSSL is needed (the base still ships libssl3; the binary does
# not link it). :nonroot runs as UID/GID 65532. Kept on the same Debian release
# as the builder, and on trixie rather than bookworm: the bookworm base carries
# fixed-upstream HIGHs in libc6 and libssl3 that distroless has not picked up.
# NOTE: no shell means shell-based healthchecks don't work; use an HTTP probe.
# The default CMD is `serve-doc`, whose router (Server::single_doc_routes) only
# serves /ws/:doc_id, /as-update and /update -- GET /ready is a 404 there and
# only exists under `serve` (Server::routes). Probe GET /as-update for
# serve-doc, GET /ready for serve.
# For a debug shell, temporarily use :debug-nonroot.
FROM gcr.io/distroless/cc-debian13:nonroot

COPY --from=builder /build/target/release/y-sweet /usr/local/bin/y-sweet
COPY --from=builder --chown=65532:65532 /data /data

USER nonroot
# distroless :nonroot defaults to /home/nonroot; keep the old image's / so
# relative store paths (e.g. `serve ./data`) still resolve to the /data mount.
WORKDIR /

CMD ["y-sweet", "serve-doc", "--host=0.0.0.0"]
