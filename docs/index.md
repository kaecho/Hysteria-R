---
layout: home
title: Hysteria-R
titleTemplate: false

hero:
  name: Hysteria-R
  text: Independent Rust implementation of Hysteria 2
  tagline: A protocol-compatible client, server, and library built on QUIC, TLS 1.3, and HTTP/3 — aligned with official Hysteria v2.14.2.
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
    details: Tracks official Hysteria v2.14.2 configuration, wire format, and structured logs, with interoperability tests against the official binary.
    link: /reference/compatibility
    linkText: Compatibility & test records
  - icon:
      src: /icons/package.svg
      alt: ''
    title: One binary, three roles
    details: Client, server, and Rust library in one project; a single QUIC connection multiplexes TCP and UDP flows.
    link: /reference/library
    linkText: Library API
  - icon:
      src: /icons/stealth.svg
      alt: ''
    title: Censorship resistance
    details: ChromeParrot handshake mimicry, Gecko and Salamander obfuscation, ECH, Realms UDP hole punching, port hopping, and optional eBPF Mimic.
    link: /guides/ech
    linkText: Explore advanced guides
  - icon:
      src: /icons/network.svg
      alt: ''
    title: Flexible network modes
    details: SOCKS5 and HTTP proxies, TCP/UDP forwarding, TUN, and Linux transparent proxy with optional auto firewall.
    link: /guides/tun
    linkText: TUN, TPROXY & forwarding
  - icon:
      src: /icons/routing.svg
      alt: ''
    title: Routing, DNS & sniffing
    details: Expression or legacy ACLs, custom outbounds, per-request DNS resolvers, HTTP/TLS/QUIC sniffing, GeoIP/GeoSite, and masquerade.
    link: /guides/acl
    linkText: ACL & routing
  - icon:
      src: /icons/ops.svg
      alt: ''
    title: Operations-ready
    details: ACME, SNI Guard, certificate hot reload, traffic stats, speed tests, structured logs, and reproducible cross-platform releases.
    link: /getting-started/server-deployment
    linkText: Deploy a server
---

<p class="home-lead">Hysteria-R is an independent implementation of the <a href="https://v2.hysteria.network/docs/developers/Protocol/" target="_blank" rel="noreferrer">Hysteria 2 protocol</a> written in Rust. It does not contain, wrap, or embed the Go implementation: it builds on Tokio, Quinn, h3, and rustls, and is validated against official <code>app/v2.14.2</code> binaries. <strong>v0.4.2</strong> is the current release; see the <a href="reference/compatibility">compatibility record</a> for test results and known differences.</p>

## Get connected

<div class="home-grid">
  <a class="home-card" href="getting-started/installation">
    <strong>Getting started</strong>
    <span>Install from a release archive, Docker, or source; run the loopback demo; deploy a server and configure a client.</span>
  </a>
  <a class="home-card" href="getting-started/examples">
    <strong>Examples</strong>
    <span>24 example configurations covering TUN, Realms, ECH, ACL, port hopping, masquerade, and more.</span>
  </a>
  <a class="home-card" href="reference/compatibility">
    <strong>Compatibility &amp; test records</strong>
    <span>Test matrix, official interoperability results, weak-network benchmarks, and known differences.</span>
  </a>
  <a class="home-card" href="https://github.com/kaecho/Hysteria-R">
    <strong>GitHub</strong>
    <span>Source code, issues, discussions, and release archives.</span>
  </a>
  <a class="home-card" href="https://github.com/kaecho/Hysteria-R/releases/latest">
    <strong>Releases</strong>
    <span>Prebuilt archives for Linux (glibc/musl), macOS, and Windows, with SHA256SUMS.</span>
  </a>
  <a class="home-card" href="zh/">
    <strong>简体中文文档</strong>
    <span>完整的中文文档：快速上手、进阶指南与参考手册，与英文版一一对应。</span>
  </a>
</div>
