# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-kaecho%2Fhysteria-r-2496ED?logo=docker&logoColor=white)](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)
[![Docs](https://img.shields.io/badge/docs-kaecho.github.io%2FHysteria--R-4f46e5?logo=readthedocs&logoColor=white)](https://kaecho.github.io/Hysteria-R/zh/)
[![Rust](https://img.shields.io/badge/rust-1.101.0-orange?logo=rust&logoColor=white)](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation)

[English](README.md) | **简体中文**

独立实现 [Hysteria 2](https://v2.hysteria.network/zh/docs/developers/Protocol/) 的 Rust 客户端、服务端与库。当前版本 **0.4.2**，兼容性基准为官方 [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2)。

Hysteria-R 不包含、不封装也不链接 Go 实现。它基于 Tokio、Quinn、h3 与 rustls 构建，官方二进制只在互通测试中充当协议对端。可在一条 QUIC 连接上复用转发多个 TCP、UDP 目标，并提供 SOCKS5/HTTP 代理、TCP/UDP 转发、TUN、Linux 透明代理、Realms UDP 打洞、端口跳跃、Gecko/Salamander 混淆、ChromeParrot、Mimic、客户端与服务端 ECH、ACME、masquerade、表达式 ACL/出站/自定义 DNS/嗅探、BBR 三档与 Brutal 调优，以及 `ech`、`acl`、`share`、`ping`、`speedtest` 等 CLI 工具。

**文档：** [English](https://kaecho.github.io/Hysteria-R/) · [简体中文](https://kaecho.github.io/Hysteria-R/zh/) · [更新日志](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)

**状态：** Linux x86_64 为完整功能验证的主要平台；macOS（arm64/x86_64）与 Windows（x86_64）在 CI 中运行完整测试与运行时冒烟。完整功能矩阵、已知差异与实测记录见[兼容性与测试记录](https://kaecho.github.io/Hysteria-R/zh/reference/compatibility)。

## 功能概览

| 模块 | 能力 | 文档 |
| --- | --- | --- |
| 核心协议 | QUIC/TLS 1.3/HTTP/3；密码、多用户、HTTP 回调与命令认证；TCP/UDP 多目标转发；SOCKS5/HTTP 共端口；管理 API；测速；证书生成；分享 URI/QR | [配置](https://kaecho.github.io/Hysteria-R/zh/reference/configuration) · [CLI](https://kaecho.github.io/Hysteria-R/zh/reference/cli) |
| 网络模式 | 带用户态 TCP/UDP/ICMP 协议栈的 TUN；支持 `autoFirewall` 的 Linux TPROXY/Redirect；TCP/UDP 转发；端口跳跃与服务端端口段 | [TUN](https://kaecho.github.io/Hysteria-R/zh/guides/tun) · [透明代理](https://kaecho.github.io/Hysteria-R/zh/guides/transparent) · [端口跳跃](https://kaecho.github.io/Hysteria-R/zh/guides/port-hopping) |
| 抗审查 | ChromeParrot（默认启用）、Gecko/Salamander、ECH（客户端与服务端终止）、Realms、Mimic、SNI Guard | [ECH](https://kaecho.github.io/Hysteria-R/zh/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/zh/guides/realm) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/zh/guides/chrome-parrot) · [Gecko](https://kaecho.github.io/Hysteria-R/zh/guides/gecko) · [Mimic](https://kaecho.github.io/Hysteria-R/zh/guides/mimic) |
| 路由与 DNS | 表达式/legacy ACL、`direct`/`socks5`/`http` 出站、system/udp/tcp/tls/https resolver、HTTP/TLS/QUIC 嗅探、GeoIP/GeoSite 自动更新、masquerade 反向代理与 HTTP/HTTPS 监听 | [ACL](https://kaecho.github.io/Hysteria-R/zh/guides/acl) · [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/zh/guides/geoip) · [Masquerade](https://kaecho.github.io/Hysteria-R/zh/guides/masq) |
| 性能 | BBR `standard`/`conservative`/`aggressive`、Brutal 兼容固定速率、丢包补偿、弱网基准 | [BBR 与 Brutal](https://kaecho.github.io/Hysteria-R/zh/guides/bbr) |
| 运维 | ACME HTTP-01/TLS-ALPN-01/DNS-01（通配符、ZeroSSL、EAB）、静态证书热更新、流量统计、zap 兼容结构化日志、优雅关闭、Docker/GHCR、7 个发布归档 | [ACME](https://kaecho.github.io/Hysteria-R/zh/guides/acme) · [部署服务端](https://kaecho.github.io/Hysteria-R/zh/getting-started/server-deployment) · [开发与发布](https://kaecho.github.io/Hysteria-R/zh/reference/development) |
| 库与 CLI | `Client`、`Server`、`TunServer`、出站引擎、ECH 密钥生成、ACL 转换；`client`、`server`、`check`、`share`、`ping`、`speedtest`、`cert`、`ech`、`acl`、`check-update`、`version` | [库接口](https://kaecho.github.io/Hysteria-R/zh/reference/library) · [CLI](https://kaecho.github.io/Hysteria-R/zh/reference/cli) |
| HTTP 代理增强 | HTTP/1.1 与 HTTP/2 h2c prior knowledge、HTTP/1.1 Upgrade、HTTP/2 extended CONNECT（WebSocket）——超出上游 v2.14.2 | [配置客户端](https://kaecho.github.io/Hysteria-R/zh/getting-started/client-setup) · [限制](https://kaecho.github.io/Hysteria-R/zh/reference/limitations) |

## 安装

**预编译归档**——从 [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest) 下载并校验 `SHA256SUMS`：

```sh
# Linux（glibc 2.39+）；旧发行版或 Alpine 请使用 *-musl 归档
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r
hysteria-r version
```

提供 Linux x86_64/aarch64（glibc 与静态 musl）、macOS x86_64/arm64、Windows x86_64 归档。每个归档包含二进制、`README.md`、`LICENSE.upstream.md` 以及 `examples/server.yaml` 与 `examples/client.yaml` 示例。

**Docker / GHCR**——多架构镜像（`linux/amd64`、`linux/arm64`）：

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version
```

**从源码构建**——需要 Rust 1.101.0、Cargo 与 C 构建工具（`cc`、`ar`、`make`）；不需要 Go 工具链：

```sh
cargo build --release --locked
./target/release/hysteria-r version
```

构建使用仓库内的 `vendor/rustls` 与 `vendor/quinn-proto` 补丁（通过 `[patch.crates-io]`），请保留 `vendor/` 目录。平台细节、Docker 用法与验证步骤见[安装](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation)。

## 快速开始

回环示例在 `127.0.0.1:8443` 启动服务端，客户端在 `127.0.0.1:1080` 提供 SOCKS5/HTTP 代理，并在 `127.0.0.1:19000` 提供 TCP/UDP 转发。以下命令在仓库根目录执行：

```sh
cargo build --release --locked

# 为 localhost 生成自签证书（打印 pinSHA256 与示例 TLS 配置）
./target/release/hysteria-r cert --host localhost

# 校验两份示例配置（不绑定端口、不访问网络）
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml

# 终端 1：启动服务端
./target/release/hysteria-r server -c examples/server.yaml
```

在第二个终端启动目标服务（`127.0.0.1:9000`，示例服务端只允许该目标），然后启动客户端：

```sh
python3 -m http.server 9000 --bind 127.0.0.1

./target/release/hysteria-r client -c examples/client.yaml
```

在第三个终端测试隧道：

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/
curl http://127.0.0.1:19000/

# 认证后 QUIC RTT，以及经代理的 TCP connect 时间
./target/release/hysteria-r ping -c examples/client.yaml
./target/release/hysteria-r ping -c examples/client.yaml 127.0.0.1:9000

# 测速（examples/server.yaml 开启了 speedTest）
./target/release/hysteria-r speedtest -c examples/client.yaml --duration 2s
```

示例口令、自签证书、`sniGuard: disable` 与仅限本地的 ACL 只用于回环测试。对外提供服务前请替换这些配置；见[部署服务端](https://kaecho.github.io/Hysteria-R/zh/getting-started/server-deployment)与[快速开始](https://kaecho.github.io/Hysteria-R/zh/getting-started/quick-start)。

## 示例配置

所有示例位于 [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples)，均不含真实凭据。

| 示例 | 用途 | 指南 |
| --- | --- | --- |
| [`client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) / [`server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) | 回环基线配置 | [快速开始](https://kaecho.github.io/Hysteria-R/zh/getting-started/quick-start) |
| [`tun.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tun.yaml) | TUN 模式 | [TUN 模式](https://kaecho.github.io/Hysteria-R/zh/guides/tun) |
| [`realm-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-client.yaml) / [`realm-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-server.yaml) | Realms UDP 打洞 | [Realms](https://kaecho.github.io/Hysteria-R/zh/guides/realm) |
| [`ech-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-client.yaml) / [`ech-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-server.yaml) | 客户端 ECH / 服务端 ECH 终止 | [ECH](https://kaecho.github.io/Hysteria-R/zh/guides/ech) |
| [`mimic.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/mimic.yaml) | 外部 eBPF Mimic 集成 | [Mimic](https://kaecho.github.io/Hysteria-R/zh/guides/mimic) |
| [`chrome-parrot.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/chrome-parrot.yaml) | 关闭 ChromeParrot（默认启用） | [ChromeParrot](https://kaecho.github.io/Hysteria-R/zh/guides/chrome-parrot) |
| [`bbr-profile.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/bbr-profile.yaml) | BBR 三档 / Brutal 带宽 | [BBR 与 Brutal](https://kaecho.github.io/Hysteria-R/zh/guides/bbr) |
| [`acl-rules.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acl-rules.yaml) / [`outbounds.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/outbounds.yaml) | 表达式 ACL / resolver + 嗅探 + 出站 | [ACL](https://kaecho.github.io/Hysteria-R/zh/guides/acl) |
| [`geoip.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml) | GeoIP/GeoSite ACL | [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/zh/guides/geoip) |
| [`masq-proxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/masq-proxy.yaml) | 反向代理 masquerade + HTTP/HTTPS 监听 | [Masquerade](https://kaecho.github.io/Hysteria-R/zh/guides/masq) |
| [`sni-guard.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/sni-guard.yaml) | SNI Guard `strict` | [TLS 与 SNI Guard](https://kaecho.github.io/Hysteria-R/zh/guides/tls) |
| [`port-hopping.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/port-hopping.yaml) / [`server-port-range.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server-port-range.yaml) | 客户端端口跳跃 / 服务端端口段与自动防火墙 | [端口跳跃](https://kaecho.github.io/Hysteria-R/zh/guides/port-hopping) |
| [`gecko.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko.yaml) / [`gecko-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko-server.yaml) | Gecko 混淆 | [Gecko](https://kaecho.github.io/Hysteria-R/zh/guides/gecko) |
| [`tproxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tproxy.yaml) / [`transparent-auto.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/transparent-auto.yaml) / [`redirect.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/redirect.yaml) | 手动 TProxy / 自动防火墙 TProxy / TCP Redirect | [透明代理](https://kaecho.github.io/Hysteria-R/zh/guides/transparent) |
| [`acme.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme.yaml) / [`acme-dns01.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme-dns01.yaml) | ACME HTTP-01 / DNS-01 通配符 | [ACME](https://kaecho.github.io/Hysteria-R/zh/guides/acme) |

## 文档

完整文档通过 GitHub Pages 发布：**[English](https://kaecho.github.io/Hysteria-R/)** · **[简体中文](https://kaecho.github.io/Hysteria-R/zh/)**。Markdown 源文件位于 [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs)。

- **快速上手：** [安装](https://kaecho.github.io/Hysteria-R/zh/getting-started/installation) · [快速开始](https://kaecho.github.io/Hysteria-R/zh/getting-started/quick-start) · [部署服务端](https://kaecho.github.io/Hysteria-R/zh/getting-started/server-deployment) · [配置客户端](https://kaecho.github.io/Hysteria-R/zh/getting-started/client-setup)
- **使用指南：** [TUN](https://kaecho.github.io/Hysteria-R/zh/guides/tun) · [透明代理](https://kaecho.github.io/Hysteria-R/zh/guides/transparent) · [端口跳跃](https://kaecho.github.io/Hysteria-R/zh/guides/port-hopping) · [ACL 与出站](https://kaecho.github.io/Hysteria-R/zh/guides/acl) · [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/zh/guides/geoip) · [ECH](https://kaecho.github.io/Hysteria-R/zh/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/zh/guides/realm) · [Masquerade](https://kaecho.github.io/Hysteria-R/zh/guides/masq) · [TLS 与 SNI Guard](https://kaecho.github.io/Hysteria-R/zh/guides/tls) · [ACME](https://kaecho.github.io/Hysteria-R/zh/guides/acme) · [BBR 与 Brutal](https://kaecho.github.io/Hysteria-R/zh/guides/bbr) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/zh/guides/chrome-parrot) · [Gecko](https://kaecho.github.io/Hysteria-R/zh/guides/gecko) · [Mimic](https://kaecho.github.io/Hysteria-R/zh/guides/mimic) · [传输、Socket 选项与认证](https://kaecho.github.io/Hysteria-R/zh/guides/network-options)
- **参考文档：** [CLI](https://kaecho.github.io/Hysteria-R/zh/reference/cli) · [配置](https://kaecho.github.io/Hysteria-R/zh/reference/configuration) · [库接口](https://kaecho.github.io/Hysteria-R/zh/reference/library) · [限制与未实现](https://kaecho.github.io/Hysteria-R/zh/reference/limitations) · [兼容性与测试记录](https://kaecho.github.io/Hysteria-R/zh/reference/compatibility) · [开发、测试与发布](https://kaecho.github.io/Hysteria-R/zh/reference/development) · [可行性调查（历史）](https://kaecho.github.io/Hysteria-R/zh/reference/feasibility)
- **项目：** [更新日志](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md) · [上游许可声明](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md)

## 配置要点

使用 ACME 的最小公网服务端配置（替换 `vpn.example.com` 与口令）：

```yaml
listen: :443
acme:
  domains:
    - vpn.example.com
  email: admin@example.com
  ca: letsencrypt
  dir: /var/lib/hysteria-r/acme
  type: http                 # TCP 80 上的 HTTP-01；通配符证书请用 type: dns
auth:
  type: password
  password: "replace-with-a-long-random-password"
acl:
  inline:
    - direct(all)
```

在同一端口提供 SOCKS5 与 HTTP 的最小客户端配置：

```yaml
server: vpn.example.com:443
auth: "user:password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

关键行为：

- **配置文件：** 支持 YAML 与 JSON。未指定 `-c` 时按顺序查找 `./config.yaml`、`./config.yml`、`$HOME/.hysteria/config.yaml|yml`、`/etc/hysteria/config.yaml|yml`。
- **严格解析：** 字段名与官方 Hysteria v2.14.2 一致且区分大小写。未知字段会报错并给出相近字段建议（如 `sniff.enabled` → `did you mean sniff.enable?`），而官方 viper 会静默忽略。官方开关字段是 `sniff.enable`、`mimic.enabled` 与 `realm.portMapping.enabled`。
- **SNI Guard：** `tls.sniGuard` 默认 `dns-san`，要求客户端 SNI 匹配证书 DNS SAN。`strict` 更严格；`disable` 仅用于 IP/无 SNI 的测试环境。
- **路径：** 相对路径（证书、ACL/Geo 数据、ECH 密钥、ACME 缓存）按进程工作目录解析。
- **ACME 与静态证书：** `acme` 与 `tls.cert`/`tls.key` 二选一，不能同时配置。静态证书按文件 mtime 热更新。

完整字段表、约束与示例见[配置](https://kaecho.github.io/Hysteria-R/zh/reference/configuration)、[CLI](https://kaecho.github.io/Hysteria-R/zh/reference/cli)与各专题指南。

## 验证

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
python3 scripts/runtime_smoke.py --binary target/release/hysteria-r
```

本机最新结果（Linux x86_64，v0.4.2）：全量 **557 passed + 37 ignored**（0 failed）。官方 v2.14.2 互通：`interop` 9/9、`ech` 11/11、`interop_ech` 4/4、`chrome_parrot` 4/4、`realm` 3/3、`interop_netops` 7/7、`interop_v04` 8/8；ACME Pebble 套件 15 + 6 个用例通过。CI 覆盖 Linux、macOS（arm64/x86_64）、Windows、musl 静态构建、Docker 与发布工具测试；Release 发布 7 个归档、`SHA256SUMS` 与多架构 GHCR 镜像。

完整矩阵、弱网基准与真实公网部署结果见[兼容性与测试记录](https://kaecho.github.io/Hysteria-R/zh/reference/compatibility)；命令与工作流细节见[开发、测试与发布](https://kaecho.github.io/Hysteria-R/zh/reference/development)。

## 限制与未实现

Hysteria-R 以兼容 Hysteria v2.14.2 为目标，同时保留少量有意差异。要点如下（完整列表见[限制与未实现](https://kaecho.github.io/Hysteria-R/zh/reference/limitations)）：

- **严格配置：** 未知字段直接报错（官方 viper 会忽略）；官方字段是 `sniff.enable`，不是 `sniff.enabled`。部分校验比上游更严格（例如 `trafficStats.secret` 必须非空）。
- **平台：** 透明代理与 Mimic 仅支持 Linux。TUN 在 Linux 完整支持、macOS 实验性、Windows 仅 IPv4/手动路由。Realms 需要外部 rendezvous 服务与 STUN，本仓库不包含 rendezvous 服务端。Mimic 依赖外部 eBPF 程序，尚未对真实 Mimic 做端到端验证。
- **代理边界：** 本地 HTTP 代理不支持非 CONNECT 的 `https://` 绝对 URI；CONNECT 必须显式写端口。HTTP/2 h2c、HTTP/1.1 Upgrade 与 HTTP/2 extended CONNECT 是 Hysteria-R 超出上游的增强。不提供本地 HTTP/3 代理；SOCKS5 BIND/UDP 分片与上游一致地不支持。
- **ECH 与 ACME：** ECH 仅在 QUIC 端点终止，密钥在启动时加载（不热重载）；`masquerade.listenHTTPS` 不启用 ECH。ACME 使用单张证书，通配符仅 DNS-01 支持，首次签发在启动时同步完成。`dns-san`/`strict` 下无 SNI 的连接会被拒绝。
- **BBR/Brutal：** BBR 是适配 Quinn 控制器回调的移植，而非逐包移植；Brutal 未逐字节复现 Go 的包级调度。回环基准数据不代表公网表现。
- **发布：** Linux glibc 归档要求 glibc 2.39+，旧发行版请使用静态 musl 归档。部分跨特性组合（Mimic+ChromeParrot、TUN+Realms、ECH+Gecko、ACME+mTLS 端到端）尚未验证。

## 库接口

本 crate 未发布到 crates.io（`publish = false`），请以 path 或 git 依赖方式使用。[`Client`](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) 可克隆；TCP 隧道实现 Tokio 的异步读写接口；每个 UDP 关联由 [`UdpSession`](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs) 管理。服务端提供 `Server::bind(config).await?.run().await` 与 `run_with_shutdown(shutdown)`；嵌入已有监听器时可使用 `serve_proxy`。

```rust
use hysteria_r::{Client, config};
use std::path::Path;

async fn open() -> anyhow::Result<hysteria_r::Tunnel> {
    let cfg = config::load(Path::new("examples/client.yaml"))?;
    let client = Client::new(cfg).await?;
    client.tcp("127.0.0.1:9000").await
}
```

v0.4.0 还公开了 `tun::TunServer`、`outbound::Engine`（Resolver → ACL → Outbound 管线与 `acl_test`）、`ech::{generate,load_keys}`、`policy::translate_legacy_acl` 以及 `firewall`/`transparent` 辅助接口。详见[库接口](https://kaecho.github.io/Hysteria-R/zh/reference/library)。

## 开发

| 路径 | 内容 |
| --- | --- |
| [`src/`](https://github.com/kaecho/Hysteria-R/tree/main/src) | 客户端、服务端、传输、ACL/出站、TUN、Realms、ECH、ACME、masquerade 等模块 |
| [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples) | 覆盖上述功能的 24 个示例配置 |
| [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs) | 双语 VitePress 文档（英文在 `docs/`，中文在 `docs/zh/`） |
| [`tests/`](https://github.com/kaecho/Hysteria-R/tree/main/tests) | 单元/集成、回环、互通、TUN、透明代理与发布测试 |
| [`scripts/`](https://github.com/kaecho/Hysteria-R/tree/main/scripts) · [`tools/`](https://github.com/kaecho/Hysteria-R/tree/main/tools) | 发布打包/校验、运行时冒烟、弱网基准与指纹夹具 |
| [`vendor/`](https://github.com/kaecho/Hysteria-R/tree/main/vendor) | rustls 与 quinn-proto 的最小仓库内补丁 |

本地构建文档：

```sh
npm ci
npm run docs:build      # 输出到 docs/.vitepress/dist
npm run docs:dev        # 本地预览
```

文档变更在推送到 `main` 后由 [`.github/workflows/docs.yml`](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/docs.yml) 自动部署到 GitHub Pages。代码检查、发布自动化与发布工具见[开发、测试与发布](https://kaecho.github.io/Hysteria-R/zh/reference/development)。

## 许可与上游

Hysteria-R 是 Hysteria 2 协议的独立重实现，不包含 Go 源码或绑定；官方 Hysteria 二进制只在互通测试中充当对端。上游许可声明见 [LICENSE.upstream.md](LICENSE.upstream.md)，仓库内 vendored crate 的许可见各自目录。版本历史见 [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)。
