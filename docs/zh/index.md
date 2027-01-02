---
layout: home
title: Hysteria-R
titleTemplate: false

hero:
  name: Hysteria-R
  text: Hysteria 2 的独立 Rust 实现
  tagline: 基于 QUIC、TLS 1.3 与 HTTP/3 的客户端、服务端与库，协议兼容官方 Hysteria v2.14.2。
  image:
    src: /hero.svg
    alt: Hysteria-R
  actions:
    - theme: brand
      text: 快速上手
      link: /zh/getting-started/installation
    - theme: alt
      text: 快速开始
      link: /zh/getting-started/quick-start
    - theme: alt
      text: GitHub
      link: https://github.com/kaecho/Hysteria-R

features:
  - icon:
      src: /icons/compat.svg
      alt: ''
    title: 协议兼容
    details: 对齐官方 Hysteria v2.14.2 的配置结构、线格式与结构化日志，并与官方二进制完成互通测试。
    link: /zh/reference/compatibility
    linkText: 兼容性与测试记录
  - icon:
      src: /icons/package.svg
      alt: ''
    title: 一个项目，三种角色
    details: 同时提供客户端、服务端与 Rust 库；一条 QUIC 连接复用多个 TCP/UDP 流。
    link: /zh/reference/library
    linkText: 库接口
  - icon:
      src: /icons/stealth.svg
      alt: ''
    title: 抗审查能力
    details: ChromeParrot 握手指纹模仿、Gecko 与 Salamander 混淆、ECH、Realms UDP 打洞、端口跳跃，以及可选的外部 eBPF Mimic 集成。
    link: /zh/guides/ech
    linkText: 浏览进阶指南
  - icon:
      src: /icons/network.svg
      alt: ''
    title: 灵活的网络模式
    details: SOCKS5 与 HTTP 代理、TCP/UDP 转发、TUN，以及支持自动防火墙的 Linux 透明代理。
    link: /zh/guides/tun
    linkText: TUN、TPROXY 与转发
  - icon:
      src: /icons/routing.svg
      alt: ''
    title: 路由、DNS 与嗅探
    details: 表达式或 legacy ACL、自定义出站、按请求解析的自定义 DNS、HTTP/TLS/QUIC 嗅探、GeoIP/GeoSite，以及伪装站点。
    link: /zh/guides/acl
    linkText: ACL 与路由
  - icon:
      src: /icons/ops.svg
      alt: ''
    title: 面向运维
    details: ACME、SNI Guard、证书热更新、流量统计、测速、结构化日志与可复现的跨平台发布。
    link: /zh/getting-started/server-deployment
    linkText: 部署服务端
---

<p class="home-lead">Hysteria-R 是用 Rust 独立实现的 <a href="https://v2.hysteria.network/zh/docs/developers/Protocol/" target="_blank" rel="noreferrer">Hysteria 2 协议</a>。工程不包含、不封装也不嵌入 Go 实现：它基于 Tokio、Quinn、h3 与 rustls 构建，并在互通测试中与官方 <code>app/v2.14.2</code> 二进制逐项验证。当前版本为 <strong>0.4.2</strong>；测试结果与已知差异见<a href="reference/compatibility">兼容性与测试记录</a>。</p>

## 相关链接

<div class="home-grid">
  <a class="home-card" href="getting-started/installation">
    <strong>快速上手</strong>
    <span>从发布归档、Docker 或源码安装；运行回环示例；部署服务端并配置客户端。</span>
  </a>
  <a class="home-card" href="getting-started/examples">
    <strong>示例配置</strong>
    <span>24 个示例配置，覆盖 TUN、Realms、ECH、ACL、端口跳跃、Masquerade 等。</span>
  </a>
  <a class="home-card" href="reference/compatibility">
    <strong>兼容性与测试记录</strong>
    <span>测试矩阵、官方互通结果、弱网基准与已知差异。</span>
  </a>
  <a class="home-card" href="https://github.com/kaecho/Hysteria-R">
    <strong>GitHub</strong>
    <span>源码、Issue、讨论与发布归档。</span>
  </a>
  <a class="home-card" href="https://github.com/kaecho/Hysteria-R/releases/latest">
    <strong>Releases</strong>
    <span>Linux（glibc/musl）、macOS 与 Windows 预编译归档及 SHA256SUMS。</span>
  </a>
  <a class="home-card" href="../">
    <strong>English documentation</strong>
    <span>Full English documentation: getting started, guides, and reference pages, mirrored one-to-one with the Chinese version.</span>
  </a>
</div>
