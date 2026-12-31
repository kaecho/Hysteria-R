# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)

独立实现 [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) 的 Rust 客户端、服务端和库。当前版本 **0.3.0**，兼容性基准为官方 [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)。同一个 QUIC 连接可复用转发多个 TCP、UDP 目标，并提供 SOCKS5/HTTP 代理、端口跳跃、Gecko 混淆、客户端 ECH、ACME 自动证书、Linux 透明代理和 GeoIP/GeoSite ACL。

应用和协议代码由 Rust 编写。工程不包含 Go 源码、Go 绑定或现成的 Hysteria 实现；常规构建、运行和测试都不需要官方程序，官方二进制只在互通测试中充当协议对端。使用 Tokio、Quinn、h3、rustls 等通用库；TLS 的 AWS-LC 后端含原生代码，需要可用的本机 C 构建工具。

**当前仍在重写中。** 已在 Linux x86_64 上验证；透明代理（TProxy/Redirect）仅支持 Linux。功能对照、限制和实测记录见[兼容性记录](docs/compatibility.md)，未完成项见[限制与未实现](#限制与未实现)。

## v0.3.0 功能概览

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| 核心协议 | 可用 | QUIC/TLS 1.3/HTTP/3、多用户与 HTTP/命令认证、TCP/UDP 多目标转发、SOCKS5/HTTP 共端口、Salamander、ACL、管理 API、测速、证书生成、分享 URI |
| [端口跳跃](docs/port-hopping.md) | 新增，可用 | 客户端 `server: host:20000-50000` 或逗号并集，`transport.udp.hopInterval` / `minHopInterval` / `maxHopInterval`；服务端需防火墙重定向到监听端口；已与官方 v2.14.1 双向互通 |
| [Gecko 混淆](docs/gecko.md) | 新增，可用 | `obfs.type: gecko`，在 Salamander 之上拆分/填充 QUIC 握手包；客户端与服务端均已实现，已与官方双向互通 |
| [客户端 ECH](docs/ech.md) | 新增，可用 | `tls.ech` 支持内联 base64、base64 文件与官方 `ech.pem`；已与官方 ECH 服务端互通；**Rust 服务端不支持 ECH 终止** |
| [Linux 透明代理](docs/transparent.md) | 新增，仅 Linux | `tcpTProxy`、`udpTProxy`、`tcpRedirect`；iptables/nftables 规则由运维配置；含 netns 端到端测试 |
| [GeoIP / GeoSite ACL](docs/geoip.md) | 新增，可用 | `acl.geoip`、`acl.geosite` 数据文件 + legacy 规则 `geoip:cn`、`geoip:private`、`geosite:google[@attr]`；v2fly `.dat` 格式，不自动下载 |
| [ACME 自动证书](docs/acme.md) | 新增，可用 | 服务端 `acme` 配置，支持 HTTP-01 与 TLS-ALPN-01、Let's Encrypt/staging/自定义 directory、`dir` 缓存；已用 Pebble 端到端验证；不支持 DNS-01/通配符/ZeroSSL |
| 弱网 / Brutal 调优 | 改进 | 固定速率发送、pacing 分块与高码率窗口上限调整；与官方双端对照数据见[兼容性记录](docs/compatibility.md#本地弱网实验) |
| CI/CD 与发布 | 新增 | GitHub Actions CI（fmt/clippy/test/Docker）；推送 `v*` tag 构建 5 个平台并发布 latest release 与 `SHA256SUMS`；Dockerfile、Makefile、发布脚本 |

尚未实现：TUN、Realms、服务端 ECH、Mimic/ChromeParrot、完整 Brutal 包级调度、DNS 出站/自定义 resolver、HTTP 反向代理等，完整列表见[限制与未实现](#限制与未实现)。

## 快速开始

需要 Rust 1.101.0、Cargo 和 C 构建工具。若本机 rustup 没有默认工具链且 Rust 安装在 `/usr/bin`，先在当前终端执行 `export PATH="/usr/bin:$PATH"`。

```sh
cargo build --release --locked

# 生成自签证书（不覆盖已有文件，并打印证书 SHA-256 指纹）
./target/release/hysteria-r cert --host localhost

# 校验示例配置
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml

# 终端 1：启动服务端（127.0.0.1:8443）
./target/release/hysteria-r server -c examples/server.yaml
```

在第二个终端运行：

```sh
# 测速直接连接服务端，不需要另设回显服务
./target/release/hysteria-r ping -c examples/client.yaml
./target/release/hysteria-r speedtest -c examples/client.yaml --data-size 1048576

# 启动本地代理：SOCKS5 与 HTTP 共用 127.0.0.1:1080，TCP/UDP 转发 127.0.0.1:19000
./target/release/hysteria-r client -c examples/client.yaml
```

[服务端示例](examples/server.yaml)在 `127.0.0.1:8443` 接收 QUIC，[客户端示例](examples/client.yaml)在 `127.0.0.1:1080` 同时接受 SOCKS5 和 HTTP 请求，在 `127.0.0.1:19000` 接受 TCP 和 UDP 转发；示例仅允许访问服务端所在机器的 `127.0.0.1:9000`。可在本机启动一个只监听该地址的 HTTP 服务，从以下三个入口访问：

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/
curl http://127.0.0.1:19000/
```

示例密码只供回环测试。迁移到其他机器前请更换凭据、核对监听地址和 ACL，并配置可验证的证书。配置中的相对路径按进程工作目录解析；证书生成命令不会覆盖已有文件。

### 功能示例

`examples/` 下提供可直接修改的示例配置（均不含真实凭据）。`client.yaml`/`server.yaml`、`gecko*.yaml`、`port-hopping.yaml`、`tproxy.yaml`/`redirect.yaml`、`ech-client.yaml` 在生成 `server.crt`/`server.key` 后可通过 `check`；`geoip.yaml` 还需先下载数据文件；`acme.yaml` 不需要证书但应替换为真实域名。

| 示例 | 用途 | 文档 |
| --- | --- | --- |
| [client.yaml](examples/client.yaml) / [server.yaml](examples/server.yaml) | 默认回环配置 | 本页 |
| [port-hopping.yaml](examples/port-hopping.yaml) | 客户端端口跳跃（20000-20002 → 8443） | [端口跳跃](docs/port-hopping.md) |
| [gecko.yaml](examples/gecko.yaml) / [gecko-server.yaml](examples/gecko-server.yaml) | Gecko 混淆客户端与服务端 | [Gecko](docs/gecko.md) |
| [ech-client.yaml](examples/ech-client.yaml) | 客户端 ECH（连接官方 ECH 服务端） | [ECH](docs/ech.md) |
| [tproxy.yaml](examples/tproxy.yaml) / [redirect.yaml](examples/redirect.yaml) | Linux TProxy（TCP+UDP）/ TCP Redirect | [透明代理](docs/transparent.md) |
| [geoip.yaml](examples/geoip.yaml) | GeoIP/GeoSite ACL（需先下载数据文件） | [GeoIP/GeoSite](docs/geoip.md) |
| [acme.yaml](examples/acme.yaml) | ACME 自动证书（HTTP-01，需替换为真实域名） | [ACME](docs/acme.md) |

## 命令

支持 YAML 和 JSON 配置。省略子命令时进入客户端模式，省略 `-c` 时读取 `config.yaml`。遇到尚未实现的字段会报错。完整字段见 [config.rs](src/config.rs)。

| 命令 | 用途 |
| --- | --- |
| `client -c client.yaml` | 运行所有本地监听器（SOCKS5/HTTP/转发/TProxy/Redirect）。`lazy: true` 在首次请求时连接；`fastOpen: true` 在首次读取时确认目标连接结果 |
| `server -c server.yaml` | 启动服务端，默认监听 `:443`；无 ACL 时对已认证用户默认直连 |
| `check [--server] -c config.yaml` | 解析配置并检查证书、参数、ACL/Geo 数据与 ECH 配置；不绑定端口、不连接远端 |
| `share -c client.yaml` | 生成含口令的分享 URI；输出应视为敏感信息，CA 和私钥不会嵌入 |
| `ping -c client.yaml` | 报告认证后 QUIC 的 RTT 估计 |
| `speedtest -c client.yaml` | 需服务端开启 `speedTest`；支持 `--data-size`、`--skip-upload`、`--skip-download`、`--use-bytes` |
| `cert --host localhost --cert server.crt --key server.key` | 生成自签名证书、私钥（0600）及 SHA-256 指纹；`--host` 可用逗号指定多个 SAN |
| `version` | 输出版本（`hysteria-r 0.3.0`） |

`client` 至少需要一个本地监听器：`socks5`、`http`、`tcpForwarding`、`udpForwarding`、`tcpTProxy`、`udpTProxy` 或 `tcpRedirect`。`check` 会加载证书和 ACL 数据文件，但不发起网络连接；`check --server` 不验证端口是否被占用。

两端也保留原型阶段的固定目标参数模式，使用 `HYSTERIA_AUTH` 环境变量，不与配置文件混用：

```sh
./target/release/hysteria-r server --listen 127.0.0.1:8443 \
  --cert server.crt --key server.key --target 127.0.0.1:9000 --udp
./target/release/hysteria-r client --server 127.0.0.1:8443 --sni localhost \
  --ca server.crt --listen 127.0.0.1:19000 --target 127.0.0.1:9000 --udp
```

## 配置要点

配置字段区分大小写，未知字段会导致启动失败；字段由 [config.rs](src/config.rs) 定义，相对路径按进程工作目录解析。

### 客户端

- `server`：`host:port`、`host`（默认 443）、端口段/并集（如 `host:20000-50000`、`host:443,8443,9000-9100`），或 `hy2://` / `hysteria2://` 分享 URI。支持 `sni`、`pinSHA256`、`insecure`、`obfs`、`obfs-password`、`ech` 查询参数。
- `auth`：密码或 `用户名:密码`。`tls.sni` 省略时取 `server` 主机名；默认验证证书链与服务器名称，`tls.insecure: true` 会跳过这两项，已配置的指纹仍会检查；`tls.ca` 指定自定义 CA；`tls.clientCertificate`/`clientKey` 用于 mTLS。
- `socks5` / `http`：`listen`、`username`、`password`、`realm`（HTTP）、`disableUDP`（SOCKS5）；`listen` 相同则共端口。支持 SOCKS5 CONNECT、UDP ASSOCIATE、HTTP/1 转发与 CONNECT、逐请求 Basic 认证。
- `tcpForwarding` / `udpForwarding`：`listen`、`remote`、`timeout`（UDP 默认 60s，1s–86400s）。
- `tcpTProxy` / `udpTProxy` / `tcpRedirect`：Linux 透明代理入口，见[透明代理](docs/transparent.md)。
- `obfs`：`type` 为 `salamander`、`gecko` 或 `plain`；对应密码至少 4 字节，两端必须一致。Gecko 额外支持 `minPacketSize`/`maxPacketSize`（默认 512/1200，≤2048）。
- `transport.udp`：`hopInterval` 或 `minHopInterval`+`maxHopInterval`（5s–3600s），见[端口跳跃](docs/port-hopping.md)。
- `quic`：`maxIdleTimeout`（默认 30s，4s–120s）、`keepAlivePeriod`（客户端默认 10s，2s–60s）、`disablePathMTUDiscovery`、`maxIncomingStreams`（默认 1024，8–1000000）、接收窗口（流默认 8 MiB、连接默认 20 MiB；`init*` 必须 ≤ `max*` 且 ≥16 KiB）。
- `bandwidth`：`up`、`down`、`disableLossCompensation`；整数表示字节/秒，`10 Mbps` 等字符串表示比特/秒，非零速率最低 65536 字节/秒。`congestion.type` 可选 `bbr`（默认）或 `reno`。
- `lazy`、`fastOpen`：延迟连接与快速打开。

### 服务端

- `listen`：单个监听地址，默认 `:443`（当前解析为 `0.0.0.0:443`）；不支持端口范围。
- `tls`：`cert`、`key`、`clientCA`（mTLS）。不支持的字段（如 `sniGuard`、`ech`）会报错。启用 `acme` 时 `tls.cert`/`tls.key` 必须留空；未启用 `acme` 时二者必填。
- `acme`：`domains`、`email`、`ca`、`dir`、`type`（`http`/`tls`）、`listenHost`、`http.altPort`、`tls.altPort`、`insecure`、`caFile`；见 [ACME](docs/acme.md)。
- `auth`：`password`、`userpass`（`用户名:密码`，用户名不区分大小写）、`http`（`url`）、`command`（程序路径）。
  - HTTP 回调向 `auth.http.url` POST 包含 `addr`、`auth`、`tx` 的 JSON，期望 HTTP 200 与 `{"ok":true,"id":"alice"}`；8 秒超时，不跟随重定向。
  - 命令认证依次传入地址、凭据、速率，退出码为 0 且 stdout（≤1024 字节）作为用户 ID；命令行参数可能被本机其他进程看到。
- `acl`：`file` 或 `inline`（互斥），按顺序匹配首条规则；`geoip`/`geosite` 数据文件见 [GeoIP/GeoSite](docs/geoip.md)。支持 `direct`、`default`、`reject`，地址可为 IP、CIDR、域名、通配符、`suffix:example.org`、`all`、`geoip:*`、`geosite:*`；可选 `tcp/80-90`、`udp/53`；第三个参数可为直连目标重写 IP（仅非 geo 的 direct/default）。未命中默认直连；白名单需用 `reject(all)` 收尾。
- `obfs`、`quic`、`congestion`、`bandwidth`：与客户端相同；`ignoreClientBandwidth: true` 忽略客户端带宽声明并改用自适应拥塞控制；`disableUDP: true` 关闭 UDP。
- `udpIdleTimeout`（默认 60s，2s–600s）、`speedTest`、`trafficStats`、`masquerade`（`string` 或 `file`，文件上限 8 MiB）。
- `trafficStats`：`listen` 与独立的 `secret`（必须非空）；通过 HTTP `Authorization` 头直接提供密钥。支持 `GET /online`、`GET /traffic`、`GET /traffic?clear=1`、`POST /kick`（请求体为用户 ID 的 JSON 数组）、`GET /`。管理端口为明文 HTTP，建议只在受控本地网络访问。
- 认证前有 10 秒初始化/认证期限；每个服务端进程最多 64 个 QUIC 连接，每连接最多 128 个并行代理流及 128 个 UDP 会话；每个本地代理监听器最多 256 个连接。

## 端口跳跃

客户端在 `server` 中写端口范围或并集，并用 `transport.udp` 控制切换间隔：

```yaml
server: example.com:20000-50000
transport:
  udp:
    minHopInterval: 15s
    maxHopInterval: 45s
```

服务端仍只监听单个端口（Rust 服务端不支持 `listen: :20000-50000` 内置端口范围），需要把端口段重定向到监听端口：

```sh
sudo iptables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443
```

Rust 客户端初始使用第一个端口，之后随机切换到不同端口；官方客户端初始端口随机。完整规则、nftables 示例、验证与限制见[端口跳跃](docs/port-hopping.md)。

## Gecko 混淆

客户端与服务端配置相同的 `obfs.type: gecko` 与密码：

```yaml
obfs:
  type: gecko
  gecko:
    password: "replace-with-a-strong-password"
    minPacketSize: 512
    maxPacketSize: 1200
```

Gecko 在 Salamander 之上把 QUIC 长头部包拆成 2–8 个随机填充分片，短头部包保持原样；密码至少 4 字节，范围 `minPacketSize ≤ maxPacketSize ≤ 2048`。线格式、重组限制、与端口跳跃/ECH 的关系见[Gecko 混淆](docs/gecko.md)。

## 客户端 ECH

Rust 客户端可用 `tls.ech` 隐藏真实 SNI：

```yaml
tls:
  sni: real.example.com
  ca: server.crt
  ech: AEX+DQBBKgAgACBr...AAA=
```

- 取值可以是内联 base64、base64 文件（单行或折行），或官方 `hysteria ech --public-name ...` 生成的 `ech.pem`（读取 `ECH CONFIGS` 块）；分享 URI 支持 `ech=`。
- 服务端需要支持 ECH 终止（如官方 Hysteria v2.14.1 的 `ech.keyPath`）；**Rust 服务端未实现 ECH**，配置 `ech` 会报 `unsupported field ech`。
- ECH 为 fail-closed：配置不匹配、密钥已轮换或服务端未启用时连接直接失败，`tls.insecure` 也不能绕过；当前客户端不会自动使用服务端返回的 retry config。
- 生成密钥、官方服务端配置、互通与排障见 [ECH](docs/ech.md)。

## Linux 透明代理

```yaml
tcpTProxy:
  listen: :2500
udpTProxy:
  listen: :2500
  timeout: 60s
# 或只代理 TCP：
tcpRedirect:
  listen: :3500
```

- 仅 Linux；配置/修改防火墙需要 root 或 `CAP_NET_ADMIN`，绑定 TProxy 监听本身也需要 `CAP_NET_ADMIN`（TCP Redirect 监听不需要）；TProxy 还需要 mangle `TPROXY` 规则和 `fwmark` 策略路由，Redirect 只需要 nat `REDIRECT`/DNAT。
- 三个入口是独立监听器，可只启用其一；`:port` 仅 IPv4，`[::]:port` 对 TCP TProxy/TCP Redirect 为双栈、对 UDP TProxy 为 IPv6-only（UDP 双栈需分别运行两个配置/进程）。
- 不自动配置 iptables/nftables、策略路由或 IP 转发；不实现 TUN。
- 完整 iptables/nftables 规则、环路避免、回滚与测试见[透明代理](docs/transparent.md)。

## GeoIP / GeoSite

```yaml
acl:
  geoip: geoip.dat
  geosite: geosite.dat
  inline:
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - reject(geoip:cn)
    - direct(all)
```

数据文件为 v2fly `geoip.dat` / `geosite.dat` 格式（protobuf），仓库不内置也不自动下载；`geoip:private` 在无数据文件时使用内置私有网段。规则按顺序首条命中，支持协议/端口、`@attr` 属性过滤（AND）；`geoip:`/`geosite:` 与 IP 重写互斥。数据来源、完整语义、错误信息与限制见 [GeoIP/GeoSite](docs/geoip.md)。

## ACME 自动证书

服务端可配置 ACME 自动申请并续期证书，无需预置 `tls.cert`/`tls.key`：

```yaml
listen: :443
acme:
  domains:
    - example.com
    - www.example.com
  email: admin@example.com
  ca: letsencrypt        # letsencrypt（默认）/ staging / 自定义 ACME directory URL
  dir: acme              # 账号与证书缓存目录，默认 acme
  type: http             # http（HTTP-01）或 tls（TLS-ALPN-01）
  http:
    altPort: 80
```

- 支持 HTTP-01（默认 TCP 80）与 TLS-ALPN-01（默认 TCP 443，可与 QUIC UDP 443 共存）；挑战监听独立于 QUIC `listen`，由 `listenHost` 与 `altPort` 控制。
- 不支持 DNS-01、通配符证书、ZeroSSL/EAB；`acme` 与静态 `tls.cert`/`tls.key` 互斥，没有静态证书兜底。
- `check --server` 只做纯配置校验，不联网、不绑定端口；证书申请与续期在 `server` 启动后由后台任务完成，事件输出到 stderr。首次签发是异步的：`server ready` 不代表证书已就绪，无缓存首次启动时客户端需稍后重试（有缓存则启动即加载）。
- Pebble 端到端验证与完整字段说明见 [ACME](docs/acme.md)。

## 验证

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo test --release --locked --test network -- --ignored --nocapture
```

- 常规测试使用临时证书和动态端口；`tests/features.rs` 覆盖 Gecko 与端口跳跃；`tests/acl_geo.rs` 覆盖 GeoIP/GeoSite；`tests/transparent.rs` 在私有 netns 中运行（无权限时自动 skip）；`tests/acme.rs` 覆盖配置校验与可选 Pebble 端到端（无 Pebble 时跳过）。
- 弱网实验在回环网络模拟延迟和丢包，不改动系统路由或防火墙；结果见[兼容性记录](docs/compatibility.md#本地弱网实验)。
- 官方 v2.14.1 互通测试默认 ignored，需要 `HYSTERIA_OFFICIAL`：

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop -- --ignored --nocapture
```

互通矩阵（默认 QUIC、Salamander、Gecko、端口跳跃、ECH 客户端）与限制见[兼容性记录](docs/compatibility.md)。

## CI/CD 与发布

仓库：[kaecho/Hysteria-R](https://github.com/kaecho/Hysteria-R)。

### CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) 在分支 push、Pull Request 和手动触发时运行，权限只读、同一 ref 的旧运行会取消：

- `fmt`：`cargo fmt --check`
- `clippy`：`cargo clippy --locked --all-targets -- -D warnings`
- `test`：`cargo test --release --locked`
- `docker`：构建 [Dockerfile](Dockerfile) 并在本地冒烟测试镜像（不推送仓库）

工具链固定为 Rust 1.101.0，action 版本固定；依赖更新由 [.github/dependabot.yml](.github/dependabot.yml) 每周分组提交。

### Release

[.github/workflows/release.yml](.github/workflows/release.yml) 在推送 `v*` tag 或手动 `workflow_dispatch` 时运行：

1. `prepare`：校验 tag 与 `Cargo.toml` 版本、`Cargo.lock` 一致（tag 必须是 `v<version>`，例如 `v0.3.0`），并拒绝 tag 指向非当前提交的情况；预发布版本（如 `0.4.0-rc.1`）发布为 pre-release 且不替换 latest。
2. `build`：在 5 个平台构建并打包：Linux x86_64（Ubuntu 24.04，glibc 2.39 基线）、Linux aarch64、macOS x86_64、macOS arm64、Windows x86_64。
3. `publish`：生成 `SHA256SUMS`，校验所有产物，发布 GitHub Release 并设为 latest（稳定版）。

发布资产命名：

```text
hysteria-r_0.3.0_linux_x86_64.tar.gz
hysteria-r_0.3.0_linux_aarch64.tar.gz
hysteria-r_0.3.0_macos_x86_64.tar.gz
hysteria-r_0.3.0_macos_aarch64.tar.gz
hysteria-r_0.3.0_windows_x86_64.zip
SHA256SUMS
```

压缩包内包含 `hysteria-r`（Windows 为 `hysteria-r.exe`）、`README.md`、`LICENSE.upstream.md` 以及 `examples/server.yaml`、`examples/client.yaml`。下载后校验：

```sh
sha256sum -c SHA256SUMS        # Linux
shasum -a 256 -c SHA256SUMS    # macOS
```

Linux 二进制在 Ubuntu 24.04 上构建，要求 glibc 2.39+；更旧的发行版请使用 Docker 或自行构建。

### Docker 与本地发布辅助

```sh
docker build -t hysteria-r:local .
docker run --rm hysteria-r:local version
docker run --rm -p 443:443/udp -v "$PWD/examples:/etc/hysteria-r:ro" \
  hysteria-r:local server -c /etc/hysteria-r/server.yaml
```

镜像为多阶段构建，运行时包含 `ca-certificates` 与 `tzdata`，入口为 `hysteria-r`，默认以 root 运行（TProxy/低端口需要；仅用高端口时可用 `--user` 或降权）。[Makefile](Makefile) 提供 `make check`、`make build`、`make package`、`make release-local`、`make test-network`、`make docker` 等本地辅助目标，发布脚本在 [scripts/](scripts/)。

## 限制与未实现

以下功能尚未实现或仅部分实现，请勿按上游完整能力预期：

- **传输与混淆**：TUN、Realms、Mimic、ChromeParrot（QUIC 指纹模仿）、服务端 ECH、完整 Brutal 包级调度与定制 BBR 三档参数；Salamander/Gecko 之外的混淆类型。
- **代理与系统集成**：HTTP 反向代理、SOCKS5 BIND、SOCKS 层分片、HTTP/2 入站、HTTP Upgrade；Windows/macOS 的透明代理；FD 控制（`fdControlUnixSocket`）、`bindInterface`/`fwmark` 等出站 socket 选项；自动防火墙/路由管理。
- **ACL 与 DNS**：表达式 ACL（`acl.rules`）、`acl test`/`acl translate`、出站列表（SOCKS5/HTTP outbounds）、协议嗅探；自定义 DNS/resolver 与 DNS 出站；GeoIP/GeoSite 自动下载与更新。
- **TLS/证书**：DNS-01/通配符证书、ZeroSSL/EAB、静态证书热更新、SNI Guard；服务端 ECH；ECH 客户端不会自动使用 retry config。ACME 的证书缓存目录不做多进程协调。
- **协议与传输细节**：服务端内置端口范围与自动防火墙；UDP TProxy 的 `[::]:port` 仅 IPv6（UDP 双栈需两个配置/进程）且单包上限 4096 字节；官方客户端关闭 ChromeParrot 后与 Rust 服务端的 UDP 协商例外（见[兼容性记录](docs/compatibility.md)）。
- **CLI**：`ech`、`acl`、`qr` 等上游子命令；`--qr` 分享；完整上游参数覆盖；配置字段严格区分大小写且拒绝未知字段。
- **平台与发布**：仅在 Linux x86_64 上做过完整功能验证；macOS/Windows 仅参与编译与发布矩阵，未做运行测试；Linux 发布包要求 glibc 2.39+。

## 文档

- [兼容性记录与测试结果](docs/compatibility.md)
- [端口跳跃](docs/port-hopping.md)
- [Gecko 混淆](docs/gecko.md)
- [客户端 ECH](docs/ech.md)
- [Linux 透明代理](docs/transparent.md)
- [GeoIP / GeoSite ACL](docs/geoip.md)
- [ACME 自动证书](docs/acme.md)
- [可行性调查（历史）](docs/feasibility.md)
- [更新日志](CHANGELOG.md)
- [示例配置](examples/)

## 库接口

[Client](src/client.rs) 可克隆。TCP 隧道实现 Tokio 的异步读写接口；每个 UDP 关联由 [UdpSession](src/udp.rs) 管理，释放对象即移除会话。服务端使用 `Server::bind(config).await?.run().await`；嵌入已有监听器时可调用 `serve_proxy`。

```rust
use hysteria_r::{Client, config};
use std::path::Path;

async fn open() -> anyhow::Result<hysteria_r::Tunnel> {
    let cfg = config::load(Path::new("examples/client.yaml"))?;
    let client = Client::new(cfg).await?;
    client.tcp("127.0.0.1:9000").await
}
```

上游许可声明见 [LICENSE.upstream.md](LICENSE.upstream.md)。前期调查与工作量评估见[可行性报告](docs/feasibility.md)。
