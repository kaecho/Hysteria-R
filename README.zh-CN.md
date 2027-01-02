# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-kaecho%2Fhysteria-r-2496ED?logo=docker&logoColor=white)](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)
[![Docs](https://img.shields.io/badge/docs-kaecho.github.io%2FHysteria--R-4f46e5?logo=readthedocs&logoColor=white)](https://kaecho.github.io/Hysteria-R/zh/)
[![Rust](https://img.shields.io/badge/rust-1.101.0-orange?logo=rust&logoColor=white)](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation)

[English](README.md) | **简体中文**

独立实现 [Hysteria 2](https://v2.hysteria.network/zh/docs/developers/Protocol/) 的 Rust 客户端、服务端与库。当前版本 **0.4.2**，兼容性基准为官方 [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2)。

**文档：** [English](https://kaecho.github.io/Hysteria-R/) · [简体中文](https://kaecho.github.io/Hysteria-R/zh/) · [更新日志](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md) · [发布归档](https://github.com/kaecho/Hysteria-R/releases/latest)

**快速上手：** [安装](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation) · [快速开始](https://kaecho.github.io/Hysteria-R/zh/getting-started/quick-start) · [示例配置](https://kaecho.github.io/Hysteria-R/zh/getting-started/examples) · [部署服务端](https://kaecho.github.io/Hysteria-R/zh/getting-started/server-deployment) · [配置客户端](https://kaecho.github.io/Hysteria-R/zh/getting-started/client-setup)

## 功能概览

- **协议兼容**——对齐官方 Hysteria v2.14.2 的配置结构、线格式与结构化日志，并与官方二进制完成互通测试。[兼容性与测试记录](https://kaecho.github.io/Hysteria-R/zh/reference/compatibility)
- **灵活的网络模式**——SOCKS5/HTTP 代理、TCP/UDP 转发、TUN，以及支持自动防火墙的 Linux 透明代理（TPROXY/Redirect）。[进阶指南](https://kaecho.github.io/Hysteria-R/zh/guides/tun)
- **抗审查能力**——ChromeParrot（默认启用）、Gecko/Salamander、ECH（客户端与服务端）、Realms、端口跳跃，以及可选的外部 eBPF Mimic。[ECH](https://kaecho.github.io/Hysteria-R/zh/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/zh/guides/realm) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/zh/guides/chrome-parrot)
- **路由与 DNS**——表达式或 legacy ACL、`direct`/`socks5`/`http` 出站、自定义 DNS resolver、HTTP/TLS/QUIC 嗅探、GeoIP/GeoSite 与 masquerade。[ACL 与出站](https://kaecho.github.io/Hysteria-R/zh/guides/acl)
- **性能**——BBR `standard`/`conservative`/`aggressive`、兼容 Brutal 的固定速率与弱网基准。[BBR 与 Brutal](https://kaecho.github.io/Hysteria-R/zh/guides/bbr)
- **运维与库**——ACME（HTTP-01/TLS-ALPN-01/DNS-01）、SNI Guard、证书热更新、流量统计、CLI 工具与 Rust 库接口。[部署服务端](https://kaecho.github.io/Hysteria-R/zh/getting-started/server-deployment) · [库接口](https://kaecho.github.io/Hysteria-R/zh/reference/library)
- **一个二进制，三种角色**——客户端、服务端与库；一条 QUIC 连接复用多个 TCP/UDP 流。

## 安装

Linux（glibc/musl，x86_64/aarch64）、macOS（x86_64/arm64）与 Windows（x86_64）的预编译归档发布在 [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest)；多架构镜像（`linux/amd64`、`linux/arm64`）发布在 [GHCR](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)。

```sh
# 预编译归档（Linux）
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r

# 容器镜像
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version

# 从源码构建（需要 Rust 1.101.0 与 C 构建工具；不需要 Go）
cargo build --release --locked
```

校验和、静态 musl 产物、Docker 用法与平台说明见[安装](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation)。

## 项目状态

Linux x86_64 为完整功能验证的主要平台；macOS（arm64/x86_64）与 Windows（x86_64）在 CI 中运行测试与运行时冒烟（仅 Linux 的特性在这些平台跳过）。配置字段、CLI 命令、限制、测试记录与发布流程均在[文档](https://kaecho.github.io/Hysteria-R/zh/)中：

- [配置说明](https://kaecho.github.io/Hysteria-R/zh/reference/configuration) · [CLI 命令](https://kaecho.github.io/Hysteria-R/zh/reference/cli) · [库接口](https://kaecho.github.io/Hysteria-R/zh/reference/library)
- [限制与未实现](https://kaecho.github.io/Hysteria-R/zh/reference/limitations) · [兼容性与测试记录](https://kaecho.github.io/Hysteria-R/zh/reference/compatibility) · [开发、测试与发布](https://kaecho.github.io/Hysteria-R/zh/reference/development)
- [示例配置](https://kaecho.github.io/Hysteria-R/zh/getting-started/examples)——全部 24 个示例

文档源文件位于 [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs)，使用 VitePress 构建（`npm ci && npm run docs:build`）。

## 许可与上游

Hysteria-R 是 Hysteria 2 协议的独立重实现，不包含 Go 源码或绑定；官方二进制只在互通测试中充当对端。见 [LICENSE.upstream.md](LICENSE.upstream.md) 与 [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)。
