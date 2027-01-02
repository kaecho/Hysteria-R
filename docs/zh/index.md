---
layout: home
title: Hysteria-R
titleTemplate: false

hero:
  name: Hysteria-R
  text: Hysteria 2 的独立 Rust 实现
  tagline: 基于 QUIC、TLS 1.3 与 HTTP/3 的客户端、服务端与库，协议兼容官方 Hysteria v2.14.2，内置强大的抗审查能力、灵活路由与可复现的跨平台发布。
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
    title: 一个二进制，三种角色
    details: 同时提供客户端、服务端与 Rust 库；一条 QUIC 连接复用多个 TCP/UDP 流，CLI 覆盖证书、ECH 密钥、ACL、分享链接、ping 与测速。
    link: /zh/reference/library
    linkText: 库接口
  - icon:
      src: /icons/stealth.svg
      alt: ''
    title: 抗审查能力
    details: ChromeParrot 握手指纹模仿、Gecko 与 Salamander 混淆、ECH、Realms UDP 打洞、端口跳跃，以及可选的外部 eBPF Mimic 集成。
    link: /zh/guides/ech
    linkText: 浏览使用指南
  - icon:
      src: /icons/network.svg
      alt: ''
    title: 灵活的网络模式
    details: SOCKS5 与 HTTP 共端口、TCP/UDP 转发、带用户态协议栈的 TUN，以及支持自动防火墙的 Linux 透明代理（TPROXY/Redirect）。
    link: /zh/guides/tun
    linkText: TUN、TPROXY 与转发
  - icon:
      src: /icons/routing.svg
      alt: ''
    title: 路由、DNS 与嗅探
    details: 表达式或 legacy ACL、自定义出站、按请求解析的自定义 DNS、HTTP/TLS/QUIC 嗅探、自动更新的 GeoIP/GeoSite，以及伪装站点。
    link: /zh/guides/acl
    linkText: ACL 与路由
  - icon:
      src: /icons/ops.svg
      alt: ''
    title: 面向运维
    details: ACME（HTTP-01、TLS-ALPN-01、DNS-01）、SNI Guard、证书热更新、流量统计、测速、结构化日志、优雅关闭与可复现发布。
    link: /zh/getting-started/server-deployment
    linkText: 部署服务端
---

<p class="home-lead">Hysteria-R 是用 Rust 独立实现的 <a href="https://v2.hysteria.network/zh/docs/developers/Protocol/" target="_blank" rel="noreferrer">Hysteria 2 协议</a>。工程不包含、不封装也不嵌入 Go 实现：它基于 Tokio、Quinn、h3 与 rustls 构建，并在互通测试中与官方 <code>app/v2.14.2</code> 二进制逐项验证。</p>

## 快速开始

从源码构建并运行回环客户端/服务端。发布归档、Docker 与平台说明见[安装](/zh/getting-started/installation)；完整引导见[快速开始](/zh/getting-started/quick-start)。

::: code-group

```sh [构建]
cargo build --release --locked
./target/release/hysteria-r cert --host localhost
```

```sh [服务端]
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r server -c examples/server.yaml
```

```sh [客户端]
./target/release/hysteria-r check -c examples/client.yaml
./target/release/hysteria-r client -c examples/client.yaml
```

```sh [测试]
# SOCKS5 与 HTTP 共用 127.0.0.1:1080
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/
./target/release/hysteria-r ping -c examples/client.yaml
```

:::

## 浏览文档

<div class="home-grid">
  <a class="home-card" href="getting-started/installation">
    <strong>快速上手</strong>
    <span>从发布归档、Docker 或源码安装；运行回环示例；部署服务端并配置客户端。</span>
  </a>
  <a class="home-card" href="guides/tun">
    <strong>使用指南</strong>
    <span>面向具体任务的文档：TUN、透明代理、端口跳跃、ACL、ECH、Realms、ACME、Masquerade、BBR、ChromeParrot、Gecko 与 Mimic。</span>
  </a>
  <a class="home-card" href="reference/cli">
    <strong>参考文档</strong>
    <span>CLI 命令、配置字段、库接口、已知限制、兼容性与测试记录，以及开发与发布流程。</span>
  </a>
  <a class="home-card" href="../">
    <strong>English documentation</strong>
    <span>Full English documentation: getting started, guides, and reference pages, mirrored one-to-one with the Chinese version.</span>
  </a>
</div>

## 项目状态

当前版本 **0.4.2**，兼容性基准为官方 Hysteria **app/v2.14.2**。Linux x86_64 是完整功能验证的主要平台，包含 TUN、透明代理、自动防火墙与 Realms。macOS（arm64/x86_64）与 Windows（x86_64）在 CI 中运行完整测试与运行时冒烟；仅 Linux 的特性会在这些平台跳过。

- **互通性：** 已与官方 v2.14.2 客户端和服务端完成互通验证，覆盖 ECH、ChromeParrot、Gecko、端口跳跃、Realms、TUN、透明代理与 ACME+ECH。
- **已知差异：** 严格配置解析、少量平台与代理协议边界，以及明确记录的偏差。见[限制与未实现](/zh/reference/limitations)与[兼容性与测试记录](/zh/reference/compatibility)。
- **发布：** 7 个归档（Linux glibc/musl、macOS、Windows）与 `SHA256SUMS`，以及 `ghcr.io/kaecho/hysteria-r` 多架构容器镜像。见[开发、测试与发布](/zh/reference/development)。
- **许可与历史：** 见[上游许可声明](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md)与[更新日志](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)。
