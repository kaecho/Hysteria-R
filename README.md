# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-kaecho%2Fhysteria-r-2496ED?logo=docker&logoColor=white)](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)
[![Docs](https://img.shields.io/badge/docs-kaecho.github.io%2FHysteria--R-4f46e5?logo=readthedocs&logoColor=white)](https://kaecho.github.io/Hysteria-R/)
[![Rust](https://img.shields.io/badge/rust-1.101.0-orange?logo=rust&logoColor=white)](https://kaecho.github.io/Hysteria-R/getting-started/installation)

**English** | [简体中文](README.zh-CN.md)

Independent Rust implementation of [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) — a client, a server, and a library. Current version **0.4.2**, aligned with official [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2).

**Documentation:** [English](https://kaecho.github.io/Hysteria-R/) · [简体中文](https://kaecho.github.io/Hysteria-R/zh/) · [Changelog](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md) · [Releases](https://github.com/kaecho/Hysteria-R/releases/latest)

**Get started:** [Installation](https://kaecho.github.io/Hysteria-R/getting-started/installation) · [Quick start](https://kaecho.github.io/Hysteria-R/getting-started/quick-start) · [Examples](https://kaecho.github.io/Hysteria-R/getting-started/examples) · [Deploy a server](https://kaecho.github.io/Hysteria-R/getting-started/server-deployment) · [Set up a client](https://kaecho.github.io/Hysteria-R/getting-started/client-setup)

## Features

- **Protocol-compatible** — tracks official Hysteria v2.14.2 configuration, wire format, and structured logs, with interoperability tests against the official binary. [Compatibility & test records](https://kaecho.github.io/Hysteria-R/reference/compatibility)
- **Flexible network modes** — SOCKS5/HTTP proxies, TCP/UDP forwarding, TUN, and Linux transparent proxy (TPROXY/Redirect) with optional auto firewall. [Advanced guides](https://kaecho.github.io/Hysteria-R/guides/tun)
- **Censorship resistance** — ChromeParrot (default), Gecko/Salamander, ECH (client and server), Realms, port hopping, and optional eBPF Mimic. [ECH](https://kaecho.github.io/Hysteria-R/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/guides/realm) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/guides/chrome-parrot)
- **Routing & DNS** — expression or legacy ACLs, `direct`/`socks5`/`http` outbounds, custom DNS resolvers, HTTP/TLS/QUIC sniffing, GeoIP/GeoSite, and masquerade. [ACL & outbounds](https://kaecho.github.io/Hysteria-R/guides/acl)
- **Performance** — BBR `standard`/`conservative`/`aggressive`, Brutal-compatible fixed rate, and weak-network benchmarks. [BBR & Brutal](https://kaecho.github.io/Hysteria-R/guides/bbr)
- **Operations & library** — ACME (HTTP-01/TLS-ALPN-01/DNS-01), SNI Guard, certificate hot reload, traffic stats, CLI tools, and a Rust library API. [Deploy a server](https://kaecho.github.io/Hysteria-R/getting-started/server-deployment) · [Library API](https://kaecho.github.io/Hysteria-R/reference/library)
- **One binary, three roles** — client, server, and library; one QUIC connection multiplexes TCP and UDP flows.

## Installation

Prebuilt archives for Linux (glibc/musl, x86_64/aarch64), macOS (x86_64/arm64), and Windows (x86_64) are published on [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest). Multi-arch container images (`linux/amd64`, `linux/arm64`) are published on [GHCR](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r).

```sh
# Prebuilt archive (Linux)
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r

# Container image
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version

# From source (Rust 1.101.0 and a C toolchain; Go is not required)
cargo build --release --locked
```

See [Installation](https://kaecho.github.io/Hysteria-R/getting-started/installation) for checksums, static musl builds, Docker usage, and platform notes.

## Project status

Linux x86_64 is the primary platform with full feature validation; macOS (arm64/x86_64) and Windows (x86_64) run the test suite and runtime smoke tests in CI (Linux-only features are skipped there). Configuration fields, CLI commands, limitations, test records, and release workflows live in the [documentation](https://kaecho.github.io/Hysteria-R/):

- [Configuration](https://kaecho.github.io/Hysteria-R/reference/configuration) · [CLI reference](https://kaecho.github.io/Hysteria-R/reference/cli) · [Library API](https://kaecho.github.io/Hysteria-R/reference/library)
- [Limitations & differences](https://kaecho.github.io/Hysteria-R/reference/limitations) · [Compatibility & test records](https://kaecho.github.io/Hysteria-R/reference/compatibility) · [Development & release](https://kaecho.github.io/Hysteria-R/reference/development)
- [Examples](https://kaecho.github.io/Hysteria-R/getting-started/examples) — all 24 example configurations

The documentation source lives in [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs) and is built with VitePress (`npm ci && npm run docs:build`).

## License and upstream

Hysteria-R is an independent reimplementation of the Hysteria 2 protocol; it contains no Go source code or bindings, and official binaries are used only as peers in interoperability tests. See [LICENSE.upstream.md](LICENSE.upstream.md) and [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md).
