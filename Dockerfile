# syntax=docker/dockerfile:1
# check=error=true

# Production image for the Rust/Topcoat FrankMega server.
#   docker build -t frank_mega .
#   docker run -d -p 80:80 --env-file .env.production -v ...:/rails/storage frank_mega
#
# Drop-in replacement for the former Rails image: same UID/GID (1000:1000), port 80,
# working directory /rails, and volume layout (/rails/storage, /rails/storage/uploads).

# Pinned 2026-12-10 from Docker Hub manifests.
ARG RUST_IMAGE=docker.io/library/rust:1.100-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
ARG RUNTIME_IMAGE=docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${RUST_IMAGE} AS build
WORKDIR /src

# `topcoat asset bundle` builds the binary and writes the hashed asset bundle
# (app.js, tailwind.css, manifest.toml) that the server loads from ./assets next to itself.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install topcoat-cli --version 0.12.1 --locked

# build.rs downloads the Tailwind CLI (checksum-verified by topcoat-tailwind).
COPY Cargo.toml Cargo.lock build.rs rustfmt.toml ./
COPY src ./src
COPY frontend ./frontend
COPY l10n ./l10n
COPY public ./public

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    topcoat asset bundle --release --bin frank_mega && \
    install -D -m 0755 target/release/frank_mega /out/frank_mega && \
    cp -r target/release/assets /out/assets && \
    test -f /out/assets/manifest.toml

FROM ${RUNTIME_IMAGE}

# Run as the same non-root UID/GID that owns the existing Rails volumes.
RUN groupadd --system --gid 1000 rails && \
    useradd rails --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin && \
    mkdir -p /rails/storage/uploads /rails/tmp && \
    chown -R 1000:1000 /rails

WORKDIR /rails
COPY --from=build /out/frank_mega /usr/local/bin/frank_mega
COPY --from=build /out/assets /usr/local/bin/assets

# The server bootstraps the SQLite schema and default MIME types on start, enforces
# MAX_REQUEST_BODY itself, and never logs request paths (capability URLs).
ENV RAILS_ENV="production" \
    STORAGE_PATH="/rails/storage/uploads" \
    TMP_CHUNK_DIR="/rails/tmp/chunked_uploads"

USER 1000:1000
EXPOSE 80
CMD ["/usr/local/bin/frank_mega"]
