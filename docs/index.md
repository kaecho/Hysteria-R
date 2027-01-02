---
layout: home
title: Hysteria-R
titleTemplate: false

hero:
  name: Hysteria-R
  text: Independent Rust implementation of Hysteria 2
  tagline: A client, server, and library built in Rust on QUIC, TLS 1.3, and HTTP/3 — protocol-compatible with official Hysteria v2.14.2, with strong censorship resistance, flexible routing, and reproducible cross-platform releases.
  image:
    src: /hero.svg
    alt: Hysteria-R
  actions:
    - theme: brand
      text: Get started
      link: /getting-started/installation
    - theme: alt
      text: Quick start
      link: /getting-started/quick-start
    - theme: alt
      text: GitHub
      link: https://github.com/kaecho/Hysteria-R

features:
  - icon:
      src: /icons/compat.svg
      alt: ''
    title: Protocol-compatible
    details: Tracks the behavior of official Hysteria v2.14.2 — configuration schema, wire format, and structured logs — with interoperability tests against the official binary.
    link: /reference/compatibility
    linkText: Compatibility & test records
  - icon:
      src: /icons/package.svg
      alt: ''
    title: One binary, three roles
    details: Ships as a client, a server, and a Rust library. One QUIC connection multiplexes TCP and UDP flows, and the CLI covers certificates, ECH keys, ACLs, share links, ping, and speed tests.
    link: /reference/library
    linkText: Library API
  - icon:
      src: /icons/stealth.svg
      alt: ''
    title: Censorship resistance
    details: ChromeParrot handshake mimicry, Gecko and Salamander obfuscation, ECH, Realms UDP hole punching, port hopping, and optional eBPF Mimic integration.
    link: /guides/ech
    linkText: Explore the guides
  - icon:
      src: /icons/network.svg
      alt: ''
    title: Flexible network modes
    details: SOCKS5 and HTTP proxies sharing one port, TCP/UDP forwarding, TUN with a user-space stack, and Linux transparent proxy (TPROXY/Redirect) with optional auto firewall.
    link: /guides/tun
    linkText: TUN, TPROXY & forwarding
  - icon:
      src: /icons/routing.svg
      alt: ''
    title: Routing, DNS & sniffing
    details: Expression or legacy ACLs, custom outbounds, per-request DNS resolvers, HTTP/TLS/QUIC sniffing, GeoIP/GeoSite with automatic updates, and masquerade sites.
    link: /guides/acl
    linkText: ACL & routing
  - icon:
      src: /icons/ops.svg
      alt: ''
    title: Operations-ready
    details: ACME (HTTP-01, TLS-ALPN-01, DNS-01), SNI Guard, certificate hot reload, traffic stats, speed tests, structured logs, graceful shutdown, and reproducible releases.
    link: /getting-started/server-deployment
    linkText: Deploy a server
---

<p class="home-lead">Hysteria-R is an independent implementation of the <a href="https://v2.hysteria.network/docs/developers/Protocol/" target="_blank" rel="noreferrer">Hysteria 2 protocol</a> written in Rust. It does not contain, wrap, or embed the Go implementation: it builds on Tokio, Quinn, h3, and rustls, and is validated against official <code>app/v2.14.2</code> binaries in interoperability tests.</p>

## Quick start

Build from source and run a loopback client/server pair. For release archives, Docker, and platform notes, see [Installation](/getting-started/installation); for a guided walkthrough, see [Quick start](/getting-started/quick-start).

::: code-group

```sh [Build]
cargo build --release --locked
./target/release/hysteria-r cert --host localhost
```

```sh [Server]
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r server -c examples/server.yaml
```

```sh [Client]
./target/release/hysteria-r check -c examples/client.yaml
./target/release/hysteria-r client -c examples/client.yaml
```

```sh [Test]
# SOCKS5 and HTTP share 127.0.0.1:1080
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/
./target/release/hysteria-r ping -c examples/client.yaml
```

:::

## Explore the documentation

<div class="home-grid">
  <a class="home-card" href="getting-started/installation">
    <strong>Getting started</strong>
    <span>Install from a release archive, Docker, or source; run the loopback demo; deploy a server and configure a client.</span>
  </a>
  <a class="home-card" href="guides/tun">
    <strong>Guides</strong>
    <span>Task-oriented documentation for TUN, transparent proxy, port hopping, ACLs, ECH, Realms, ACME, masquerade, BBR, ChromeParrot, Gecko, and Mimic.</span>
  </a>
  <a class="home-card" href="reference/cli">
    <strong>Reference</strong>
    <span>CLI commands, configuration fields, the library API, known limitations, compatibility and test records, and development/release workflows.</span>
  </a>
  <a class="home-card" href="zh/">
    <strong>简体中文文档</strong>
    <span>完整的中文文档：快速上手、使用指南与参考手册，与英文版一一对应。</span>
  </a>
</div>

## Project status

**Version 0.4.2** is the current release, aligned with official Hysteria **app/v2.14.2**. Linux x86_64 is the primary platform with full feature validation, including TUN, transparent proxy, auto firewall, and Realms. macOS (arm64/x86_64) and Windows (x86_64) run the full test suite and runtime smoke tests in CI; Linux-only features are skipped there.

- **Interoperability:** verified against the official v2.14.2 client and server, including ECH, ChromeParrot, Gecko, port hopping, Realms, TUN, transparent proxy, and ACME+ECH.
- **Known differences:** strict configuration parsing, a few platform and proxy-protocol boundaries, and explicitly documented deviations. See [Limitations & differences](/reference/limitations) and [Compatibility & test records](/reference/compatibility).
- **Releases:** seven archives (Linux glibc/musl, macOS, Windows) with `SHA256SUMS`, plus multi-arch container images at `ghcr.io/kaecho/hysteria-r`. See [Development & release](/reference/development).
- **License & history:** see the [upstream license notice](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md) and the [changelog](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md).
