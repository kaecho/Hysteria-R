# Multi-stage image for Hysteria-R.
#
# Build:
#   docker build -t hysteria-r:local .
# Smoke test:
#   docker run --rm hysteria-r:local version
# Run a server with a deployment directory mounted at /etc/hysteria-r
# (server.yaml, certificate and key; the default config path is config.yaml):
#   docker run --rm -p 443:443/udp -v "$PWD/deploy:/etc/hysteria-r:ro" \
#     hysteria-r:local server -c /etc/hysteria-r/server.yaml
#
# The builder uses the same stable Rust release as CI and the release builds.
# aws-lc-sys (pulled in by rustls/quinn/rcgen) compiles C and assembly sources
# with the system toolchain; non-FIPS AWS-LC needs no CMake or NASM on Linux.
#
# Release images are built from natively cross-compiled Linux binaries by
# Dockerfile.release instead, which avoids emulating the Rust build under QEMU
# for linux/arm64.

FROM rust:1.101-slim-trixie AS builder

ENV CARGO_TERM_COLOR=always

# Package versions are intentionally not pinned: the base image is rebuilt
# regularly and pinning apt versions would break builds when Debian rotates
# them. Only the minimum toolchain needed by aws-lc-sys (cc, ar, make) and
# findutils (used below to refresh source mtimes) is added.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential findutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Compile dependencies first in their own layer so source-only changes do not
# rebuild the whole dependency graph (including AWS-LC). Cargo.toml patches
# rustls and quinn-proto to the in-tree crates under vendor/, so the vendored
# sources must be present for the dependency build as well.
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
RUN mkdir src \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs \
    && cargo build --release --locked --bin hysteria-r \
    && rm -rf src

COPY src ./src

# The source files copied from the build context may carry older mtimes than
# the dummy binary built above. Cargo's fingerprinting would then reuse the
# stub and produce an empty image binary, so refresh every source mtime first.
# This must cover subdirectories too (src/realm, src/tun, ...).
RUN find src -type f -exec touch {} + \
    && cargo build --release --locked --bin hysteria-r

# Runtime image: only the binary, CA certificates (for outbound TLS such as
# HTTP auth callbacks and upstream targets) and timezone data.
FROM debian:trixie-slim AS runtime

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/hysteria-r /usr/local/bin/hysteria-r

LABEL org.opencontainers.image.title="Hysteria-R" \
      org.opencontainers.image.description="Independent Rust implementation of Hysteria 2" \
      org.opencontainers.image.source="https://github.com/kaecho/Hysteria-R"

# The server listens on :443/udp by default, and Linux TProxy/redirect support
# needs extra privileges, so the image keeps root as the default user (like the
# upstream Hysteria image). Pass --user or drop capabilities when only high
# ports are used.
WORKDIR /etc/hysteria-r

# Default server port, example server port, local proxy ports and example
# forwarding ports. The management API port is deployment-specific.
EXPOSE 443/udp 8443/udp 1080/tcp 1080/udp 19000/tcp 19000/udp

ENTRYPOINT ["hysteria-r"]
