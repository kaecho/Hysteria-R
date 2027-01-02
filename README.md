# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-kaecho%2Fhysteria-r-2496ED?logo=docker&logoColor=white)](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)

独立实现 [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) 的 Rust 客户端、服务端和库。当前版本 **0.4.2**，兼容性基准为官方 [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2)。同一个 QUIC 连接可复用转发多个 TCP、UDP 目标，并提供 SOCKS5/HTTP 代理、TUN、Realms（UDP 打洞）、端口跳跃、Salamander/Gecko 混淆、ChromeParrot、Mimic、客户端与服务端 ECH、ACME 自动证书（HTTP-01/TLS-ALPN-01/DNS-01）、masquerade 反向代理、表达式 ACL/出站/自定义 DNS/嗅探、Linux 透明代理与自动防火墙、BBR 三档与 Brutal 调优，以及 `ech`/`acl`/`qr` 等 CLI 工具。

应用和协议代码由 Rust 编写。工程不包含 Go 源码、Go 绑定或现成的 Hysteria 实现；常规构建、运行和测试都不需要官方程序，官方二进制只在互通测试中充当协议对端。使用 Tokio、Quinn、h3、rustls 等通用库；TLS 的 AWS-LC 后端含原生代码，需要可用的本机 C 构建工具。为支持服务端 ECH 终止与 ChromeParrot，仓库内以 `[patch.crates-io]` 方式维护了 `vendor/rustls` 与 `vendor/quinn-proto` 的最小补丁。

**当前仍在完善中。** Linux x86_64 上完成全部功能验证；macOS（arm64/x86_64）与 Windows（x86_64）的运行时测试矩阵与运行时冒烟已在 v0.4.0 CI 中通过。透明代理与 TUN 的平台差异见各专题文档；完整功能对照、限制和实测记录见[兼容性记录](docs/compatibility.md)。

## v0.4.2 功能概览

v0.4.2 为对齐官方 v2.14.2 的行为修复版本：服务端关闭/重启时通知已连接客户端（立即重连）、BBR 在“只发 ACK”时保持 STARTUP（修复下载后上传起步慢）、ChromeParrot 客户端不再发送 ECN 标记，并补充 Mimic + 分享链接回归测试与测试解析修复；功能范围与 v0.4.0/v0.4.1 相同，详见 [CHANGELOG](CHANGELOG.md)。

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| 核心协议 | 可用 | QUIC/TLS 1.3/HTTP/3、多用户与 HTTP/命令认证、TCP/UDP 多目标转发、SOCKS5/HTTP 共端口、管理 API、测速、证书生成、分享 URI/QR |
| [TUN 模式](docs/tun.md) | 新增 | 客户端虚拟网卡 + 用户态 TCP/UDP/ICMP；Linux 完整支持并端到端验证；macOS 实验性；Windows 仅 IPv4/手动路由 |
| [Realms](docs/realm.md) | 新增 | `realm://`/`realm+http://` rendezvous、STUN、UDP 打洞、心跳/重注册、NAT-PMP/PCP/UPnP 端口映射；与官方 v2.14.2 双向互通 |
| [ECH](docs/ech.md) | 完善 | 客户端 + **服务端 ECH 终止**、`ech` 生成命令、retry configs 自动重试一次、密钥轮换、官方密钥兼容、ACME+ECH |
| [Mimic](docs/mimic.md) | 新增 | 集成外部 eBPF Mimic：过滤器推导、子进程/就绪/清理、复用已有实例；仅 Linux，不能与端口跳跃/Realms/服务端端口范围同用 |
| [ChromeParrot](docs/chrome-parrot.md) | 新增/修复 | 客户端默认启用 Chrome 形状的 QUIC 传输参数、Initial 包与 TLS ClientHello；`quic.disableChromeParrot` 关闭；与官方结构对齐；v0.4.2 起客户端不再发送 ECN 标记 |
| [BBR 三档与 Brutal](docs/bbr.md) | 新增/改进 | `congestion.bbrProfile: standard/conservative/aggressive`；Brutal 按包 ACK 采样、无上限窗口、令牌桶 pacer；v0.4.2 起“只发 ACK”时保持 STARTUP；基准数据见文档 |
| [ACL/出站/DNS/嗅探](docs/acl.md) | 新增 | 表达式 ACL（`acl.rules`/`rulesFile`、`let`/`in`/`..`/matcher/hijack）、legacy 兼容、`direct`/`socks5`/`http` outbounds、system/udp/tcp/tls/https resolver、HTTP/TLS/QUIC 嗅探、Geo 自动下载与定时刷新 |
| [Masquerade](docs/masq.md) | 新增 | `type: proxy` 反向代理（HTTP/HTTPS/Unix socket、`rewriteHost`/`xForwarded`/`insecure`）、`listenHTTP`/`listenHTTPS`/`forceHTTPS`、`Alt-Svc` |
| [TLS/SNI Guard](docs/tls.md) | 新增 | `tls.sniGuard: dns-san`（默认）/`strict`/`disable`；静态证书 mtime 热更新；ACME/HTTPS 监听共用 Guard |
| [传输/Socket 选项](docs/network-options.md) | 新增 | `quic.sockopts`（`bindInterface`/`fwmark`/`fdControlUnixSocket`）、`quic.disableStatelessReset`、`auth.http.insecure`、QUIC 窗口/流参数 |
| [ACME](docs/acme.md) | 完善 | HTTP-01/TLS-ALPN-01/DNS-01（通配符）、ZeroSSL/EAB、缓存锁与多进程共享、同步首次签发、`HYSTERIA_ACME_DIR`、legacy 字段 |
| [服务端端口段/自动防火墙](docs/port-hopping.md) | 新增 | `listen: :20000-50000` 绑定首端口并自动安装 nftables/iptables 重定向；退出清理；官方双向互通 |
| [透明代理](docs/transparent.md) | 完善 | `tcpTProxy`/`udpTProxy`/`tcpRedirect` + `autoFirewall`；UDP TProxy `[::]` 双栈；与 Gecko/ECH/端口跳跃组合验证 |
| 代理增强 | 新增 | 本地 HTTP 代理支持 HTTP/2（h2c prior knowledge）、HTTP/1.1 Upgrade、HTTP/2 extended CONNECT（websocket）；**超出上游的增强** |
| [CLI](docs/compatibility.md) | 完善 | `ech`、`acl translate/test`、`ping [ADDRESS]`、`speedtest --duration/--data-size`、`cert --valid-for/--overwrite`、`share --notext/--qr`、`check-update`、`--log-level/--log-format`、配置搜索路径 |
| [CI/CD 与发布](#cicd-与发布) | 完善 | CI：Linux/macOS/Windows 运行时测试与冒烟、musl 静态构建、发布工具自测、Docker；Release：7 个归档 + `SHA256SUMS` + 多架构 GHCR 镜像 |
| 已有能力（v0.2/v0.3） | 可用 | 端口跳跃、Salamander/Gecko、ACME、TProxy/Redirect、GeoIP/GeoSite、管理 API、测速、Dockerfile/Makefile |

## 快速开始

需要 Rust 1.101.0、Cargo 和 C 构建工具。若本机 rustup 没有默认工具链且 Rust 安装在 `/usr/bin`，先在当前终端执行 `export PATH="/usr/bin:$PATH"`。

```sh
cargo build --release --locked

# 生成自签证书（SAN 为 localhost；打印 pinSHA256 与示例 TLS 配置）
./target/release/hysteria-r cert --host localhost

# 校验示例配置
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml

# 终端 1：启动服务端（127.0.0.1:8443）
./target/release/hysteria-r server -c examples/server.yaml
```

在第二个终端运行：

```sh
# 报告认证后 QUIC 的 RTT（或 TCP ping：ping -c examples/client.yaml 127.0.0.1:9000）
./target/release/hysteria-r ping -c examples/client.yaml

# 测速：默认每个方向 10 秒；--data-size 切到按大小模式；服务端需 speedTest: true
./target/release/hysteria-r speedtest -c examples/client.yaml --duration 2s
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

示例密码只供回环测试。迁移到其他机器前请更换凭据、核对监听地址和 ACL，并配置可验证的证书。配置中的相对路径按进程工作目录解析；证书生成命令默认不覆盖已有文件。

> **SNI Guard 默认值**：服务端 `tls.sniGuard` 默认 `dns-san`（与上游一致），要求客户端 SNI 匹配证书 DNS SAN；无 SNI 的连接会被拒绝。自签回环示例（如 `examples/server.yaml`）显式设置 `sniGuard: disable` 以便用任意 SNI/IP 测试；生产环境建议使用默认 `dns-san` 或 `strict`，并确保证书 SAN 覆盖客户端 `tls.sni`（见 [TLS/SNI Guard](docs/tls.md)）。

### 功能示例

`examples/` 下提供可直接修改的示例配置（均不含真实凭据）。除特别说明外，生成 `server.crt`/`server.key` 后可通过 `check`/`check --server`；`ech-server.yaml` 还需生成 `ech.pem`；`geoip.yaml` 使用显式数据文件（可删除 `geoip`/`geosite` 两行改用自动下载）；`acme*.yaml` 不需要证书但应替换为真实域名/凭据；`realm*.yaml` 需替换 rendezvous 地址与 token；`mimic.yaml` 运行前需安装 Mimic（`check --server` 不启动它）。

| 示例 | 用途 | 文档 |
| --- | --- | --- |
| [client.yaml](examples/client.yaml) / [server.yaml](examples/server.yaml) | 默认回环配置 | 本页 |
| [tun.yaml](examples/tun.yaml) | TUN 模式（Linux 完整支持） | [TUN](docs/tun.md) |
| [realm-client.yaml](examples/realm-client.yaml) / [realm-server.yaml](examples/realm-server.yaml) | Realms UDP 打洞 | [Realms](docs/realm.md) |
| [ech-client.yaml](examples/ech-client.yaml) / [ech-server.yaml](examples/ech-server.yaml) | 客户端 ECH / 服务端 ECH 终止 | [ECH](docs/ech.md) |
| [mimic.yaml](examples/mimic.yaml) | 外部 eBPF Mimic 集成 | [Mimic](docs/mimic.md) |
| [chrome-parrot.yaml](examples/chrome-parrot.yaml) | 关闭 ChromeParrot（默认开启） | [ChromeParrot](docs/chrome-parrot.md) |
| [bbr-profile.yaml](examples/bbr-profile.yaml) | BBR 三档 / Brutal 带宽 | [BBR 与 Brutal](docs/bbr.md) |
| [acl-rules.yaml](examples/acl-rules.yaml) / [outbounds.yaml](examples/outbounds.yaml) | 表达式 ACL / resolver + sniff + outbounds | [ACL](docs/acl.md) |
| [masq-proxy.yaml](examples/masq-proxy.yaml) | 反向代理 masquerade + HTTP/HTTPS 监听 | [Masquerade](docs/masq.md) |
| [sni-guard.yaml](examples/sni-guard.yaml) | SNI Guard strict | [TLS](docs/tls.md) |
| [port-hopping.yaml](examples/port-hopping.yaml) / [server-port-range.yaml](examples/server-port-range.yaml) | 客户端端口跳跃 / 服务端端口段与自动防火墙 | [端口跳跃](docs/port-hopping.md) |
| [gecko.yaml](examples/gecko.yaml) / [gecko-server.yaml](examples/gecko-server.yaml) | Gecko 混淆 | [Gecko](docs/gecko.md) |
| [tproxy.yaml](examples/tproxy.yaml) / [transparent-auto.yaml](examples/transparent-auto.yaml) / [redirect.yaml](examples/redirect.yaml) | 手动 TProxy / 自动防火墙 TProxy / TCP Redirect | [透明代理](docs/transparent.md) |
| [geoip.yaml](examples/geoip.yaml) | GeoIP/GeoSite ACL | [GeoIP/GeoSite](docs/geoip.md) |
| [acme.yaml](examples/acme.yaml) / [acme-dns01.yaml](examples/acme-dns01.yaml) | ACME HTTP-01 / DNS-01 通配符 | [ACME](docs/acme.md) |

## 命令

支持 YAML 和 JSON 配置。未指定 `-c` 时按顺序查找 `./config.yaml`、`./config.yml`、`$HOME/.hysteria/config.yaml|yml`、`/etc/hysteria/config.yaml|yml`；都没有时回退报错 `reading config.yaml`。遇到未实现的字段会报错（字段严格区分大小写）。完整字段见 [config.rs](src/config.rs) 与各专题文档。

| 命令 | 用途 |
| --- | --- |
| `client -c client.yaml` | 运行所有本地监听器（SOCKS5/HTTP/转发/TProxy/Redirect/TUN）。`lazy: true` 首次请求时连接；`fastOpen: true` 首次读取时确认目标连接；`--qr` 已废弃（打印 URI 日志与 QR 到 stdout） |
| `server -c server.yaml` | 启动服务端，默认监听 `:443`；无 ACL 时对已认证用户默认直连；支持端口范围/自动防火墙、Realms、Mimic、masquerade HTTP/HTTPS 监听 |
| `check [--server] -c config.yaml` | 解析并校验配置、证书、ACL/Geo 数据、ECH/ACME/出站/resolver/sniff、TUN/透明代理/Mimic 字段；不绑定端口、不联网（`--server` 为服务端配置） |
| `share [-c client.yaml] [--notext] [--qr]` | 生成含口令的分享 URI；`--qr` 在终端显示二维码；`--notext --qr` 只显示二维码；输出应视为敏感信息 |
| `ping [ADDRESS] -c client.yaml` | 无地址：报告认证后 QUIC 的 RTT（`RTT X.XX ms`）；有地址：经代理对目标做 TCP ping（`TCP connect X.XX ms`） |
| `speedtest -c client.yaml` | 需服务端开启 `speedTest`；默认每方向按时间 10 秒（`--duration` 可改）；`--data-size N`（非零）切换按大小模式；支持 `--skip-upload`、`--skip-download`、`--use-bytes`（输出 MB/s） |
| `cert [--host a,b] [--cert server.crt] [--key server.key] [--valid-for 365d] [--overwrite]` | 生成自签证书（P-256）、私钥（0600）及 SHA-256 指纹与示例 TLS 配置；`--host` 支持逗号分隔 DNS/IPv4/IPv6；默认 host 为系统主机名（失败回退 localhost）；默认拒绝覆盖 |
| `ech --public-name NAME [--config-id N] [--max-name-length N] [--aead LIST]... [-o ech.pem] [--overwrite]` | 生成 X25519/HKDF-SHA256 ECH 密钥（`ECH KEYS` + `ECH CONFIGS`，0600）并打印服务端/客户端示例配置；输出与官方 `hysteria ech` 一致（随机密钥除外）；`--aead` 可重复或逗号分隔 |
| `acl translate [FILE|-]` | 把 legacy ACL 文本转换为等价的 `acl.rules` YAML；`-` 或省略从 stdin 读取；输出与官方逐字节一致（已测用例） |
| `acl test <host:port> [-c server.yaml] [--proto tcp\|udp] [--auth ID] [--client IP[:port]] [--ipv4 IP] [--ipv6 IP] [--no-resolve]` | 模拟服务端解析/ACL/出站选择，输出 `Request/Resolved/Rule/Outbound[/Hijacked]`；不连接目标；会 `warm_geo`（可能下载 Geo 数据） |
| `check-update` | 查询 GitHub Releases API 并报告是否有新版本；失败非零退出 |
| `version` | 输出版本（`hysteria-r 0.4.2`） |

全局选项：`-l/--log-level`（`HYSTERIA_LOG_LEVEL`；debug/info/warn/error，默认 info）、`-f/--log-format`（`HYSTERIA_LOG_FORMAT`；console/text/json，默认 console）、`--disable-update-check`（`HYSTERIA_DISABLE_UPDATE_CHECK=1/true/yes`）。日志输出到 stderr，格式与官方 Hysteria v2.14.2（zap）一致：

- `console`：`RFC3339 本地时间<TAB>彩色大写级别<TAB>消息<TAB>{"字段": 值}`（INFO 蓝、DEBUG 品红、WARN 黄、ERROR/FATAL 红；字段为带空格 JSON，如 `2027-01-01T12:15:51+08:00	INFO	connected to server	{"addr": "1.2.3.4:443", "udpEnabled": true, "tx": 0, "count": 1}`）。
- `json`：紧凑 JSON，键顺序 `level`、`time`（epoch 毫秒浮点数）、`msg`、字段；如 `{"level":"info","time":1798776951033.3164,"msg":"server up and running","listen":"0.0.0.0:443"}`。
- `FATAL` 始终输出（配置/启动/命令失败等顶层错误，退出码 1）；`--log-level error` 仍显示 FATAL。
- `--log-level info` 输出官方生命周期事件：`client mode`、`connected to server`、`SOCKS5 server listening` / `HTTP proxy server listening` / `TCP|UDP forwarding listening` / `TCP|UDP transparent proxy listening` / `TCP redirect listening` / `TUN listening`、`server mode`、`server up and running`、`client connected` / `client disconnected`、`realm registered` / `realm deregistered`、`ECH enabled ...`、`masquerade HTTP(S) server up and running`、`traffic stats server up and running`、`received signal, shutting down gracefully`、`server stopped`、`update available` 等。
- `--log-level debug` 额外输出 `SOCKS5 TCP/UDP request|closed|error`、`HTTP CONNECT|HTTP request|closed|error`、`TCP|UDP request|closed|error`、`TUN TCP/UDP ...`、透明代理/Realm 请求与关闭事件等。
- 不再输出旧的裸 `server ready ...`、`client ready ...`、`TUN listening on ...` 行；脚本/测试改为解析 `server up and running` 的 `listen` 字段、各监听器 `... listening` 的 `addr` 或 `interface` 字段（`server up and running` 与监听器日志报告实际绑定地址，便于 `listen: ...:0`）。
- `HYSTERIA_BRUTAL_DEBUG`/`HYSTERIA_BBR_DEBUG`/`HYSTERIA_REALM_DEBUG`/`HYSTERIA_TUN_DEBUG` 在未显式指定日志级别时会把默认级别提升为 debug；其中 BBR/Brutal/TUN 调试输出经统一 logger 输出（console/json 均生效）。

`client` 至少需要一个本地监听器：`socks5`、`http`、`tcpForwarding`、`udpForwarding`、`tcpTProxy`、`udpTProxy`、`tcpRedirect` 或 `tun`。`check` 会加载证书、ACL/Geo 数据与 ECH 密钥，但不发起网络连接；`check --server` 不验证端口是否被占用。

两端也保留原型阶段的固定目标参数模式，使用 `HYSTERIA_AUTH` 环境变量，不与配置文件混用：

```sh
./target/release/hysteria-r server --listen 127.0.0.1:8443 \
  --cert server.crt --key server.key --target 127.0.0.1:9000 --udp
./target/release/hysteria-r client --server 127.0.0.1:8443 --sni localhost \
  --ca server.crt --listen 127.0.0.1:19000 --target 127.0.0.1:9000 --udp
```

## 配置要点

字段由 [config.rs](src/config.rs) 定义，相对路径按进程工作目录解析。配置语法与官方 Hysteria v2.14.2 对齐；完整字段对照见[官方 v2.14.2 配置字段兼容矩阵](docs/compatibility.md#官方-v2142-配置字段兼容矩阵)，各专题文档见下。

- **严格解析**：字段名与官方一致且区分大小写；未知字段报错并给出最相近字段建议（如 `sniff.enabled` → `did you mean sniff.enable?`、`tls.sni_guard` → `tls.sniGuard`），错误信息不回显配置值。官方 viper 会静默忽略未知字段，拼写错误可能被掩盖。
- **官方开关字段**：`sniff.enable` 是官方字段（**不是** `enabled`）；`mimic.enabled`、`realm.portMapping.enabled` 使用 `enabled`。
- **类型选择器与零值**：`obfs.type`、`transport.type`、`auth.type`、`congestion.type`、`tls.sniGuard` 等大小写不敏感并接受上游别名（`auth.type: cmd`/`https`、`obfs.type` 空=`plain` 等）；`0` 与 YAML `null`/空值按上游默认值处理。

### 客户端

- `server`：`host:port`、`host`（默认 443）、端口段/并集（`host:20000-50000`、`host:443,8443,9000-9100`）、`hy2://`/`hysteria2://` 分享 URI（支持 `sni`、`pinSHA256`、`insecure`、`obfs`、`obfs-password`、`ech` 参数；`obfs=plain` 不要求 `obfs-password`），或 Realms URI `realm://`/`realm+http://`（见 [Realms](docs/realm.md)）。
- `auth`：密码或 `用户名:密码`。
- `tls`：`sni`、`ca`、`pinSHA256`、`insecure`、`clientCertificate`/`clientKey`（mTLS）、`ech`（内联 base64/base64 文件/`ech.pem`）；`insecure` 不能绕过 ECH 拒绝；见 [TLS](docs/tls.md)、[ECH](docs/ech.md)。
- `socks5` / `http`：`listen`、`username`、`password`、`realm`（HTTP）、`disableUDP`（SOCKS5）；同地址共端口。SOCKS5 CONNECT/UDP ASSOCIATE；HTTP/1.1 转发/CONNECT/Upgrade + HTTP/2 h2c（见[代理与限制](#限制与未实现)）。
- `tcpForwarding` / `udpForwarding`：`listen`、`remote`、`timeout`（UDP 默认 60s，1s–86400s）。
- `tcpTProxy` / `udpTProxy` / `tcpRedirect`：Linux 透明代理；`autoFirewall: true` 自动安装/清理规则；UDP TProxy `[::]` 为双栈；见[透明代理](docs/transparent.md)。
- `tun`：TUN 模式（`name`、`mtu`、`timeout`、`address`、`route`）；见 [TUN](docs/tun.md)。
- `realm`：`stunServers`、`stunTimeout`、`punchTimeout`、`heartbeatInterval`、`insecure`、`ipMode`、`portMapping`；见 [Realms](docs/realm.md)。
- `mimic`：`enabled`、`interface`、`xdpMode`、`path`、`extraArgs`；见 [Mimic](docs/mimic.md)。
- `obfs`：`type` 为 `salamander`、`gecko` 或 `plain`（省略/空等价 `plain`）；Gecko 支持 `minPacketSize`/`maxPacketSize`（默认 512/1200，≤2048）；见 [Gecko](docs/gecko.md)。
- `transport.udp`：`hopInterval` 或 `minHopInterval`+`maxHopInterval`（≥5s，无上限；`0s` 视为未设置）；见[端口跳跃](docs/port-hopping.md)。
- `quic`：`maxIdleTimeout`（默认 30s，4s–120s）、`keepAlivePeriod`（客户端默认 10s，2s–60s）、`disablePathMTUDiscovery`、`maxIncomingStreams`（默认 1024，8–1000000）、接收窗口（流默认 8 MiB、连接默认 20 MiB；`init*` ≤ `max*` 且 ≥16 KiB）、`disableChromeParrot`（默认 false = 启用 ChromeParrot）、`sockopts.{bindInterface,fwmark,fdControlUnixSocket}`（仅 Linux 客户端）；见 [ChromeParrot](docs/chrome-parrot.md)、[传输与 Socket 选项](docs/network-options.md)。
- `congestion`：`type` 为 `bbr`（默认）或 `reno`；`bbrProfile` 为 `standard`（默认）/`conservative`/`aggressive`；见 [BBR 与 Brutal](docs/bbr.md)。
- `bandwidth`：`up`、`down`、`disableLossCompensation`；整数为字节/秒，`10 Mbps` 等字符串为比特/秒，非零速率最低 65536 字节/秒。
- `lazy`、`fastOpen`：延迟连接与快速打开。

### 服务端

- `listen`：`IP:port`、`:port`、`[::]:port`，支持端口范围/并集（`:20000-50000`、`[::]:20000-50000`、逗号并集）并自动安装防火墙重定向（Linux），或 Realms URI `realm://...`（见 [Realms](docs/realm.md)）。默认 `:443`；主机名会被拒绝；`mimic` 不能与端口范围同用。
- `tls`：`cert`、`key`、`clientCA`（mTLS）、`sniGuard`（`dns-san` 默认 / `strict` / `disable`）；静态证书支持热更新；见 [TLS](docs/tls.md)。启用 `acme` 时 `tls.cert`/`tls.key` 必须留空；未启用 `acme` 时二者必填。
- `acme`：HTTP-01/TLS-ALPN-01/DNS-01、通配符（DNS-01）、Let's Encrypt/staging/ZeroSSL/自定义 directory、EAB、`dir`（未设置时可用 `HYSTERIA_ACME_DIR`，默认 `acme`）、`listenHost`、`http.altPort`/`tls.altPort`、`caFile`/`insecure`；`type` 省略时为 legacy 模式（HTTP-01+TLS-ALPN-01 同时启用，可用 `disableHTTP`/`disableTLSALPN`/`altHTTPPort`/`altTLSALPNPort`），只想用 HTTP-01 请显式写 `type: http`；见 [ACME](docs/acme.md)。
- `ech`：`keyPath`（`ECH KEYS` 文件）；见 [ECH](docs/ech.md)。
- `mimic`：外部 Mimic 集成；见 [Mimic](docs/mimic.md)。
- `auth`：`password`、`userpass`（`用户名:密码`，用户名不区分大小写）、`http`（`url`、`insecure`）、`command`（程序路径）；`type` 大小写不敏感并接受上游别名 `cmd`/`https`；HTTP 回调 POST `{"addr","auth","tx"}` 期望 200 + `{"ok":true,"id":"..."}`（8 秒超时、不跟随重定向）；命令认证参数为地址、凭据、速率，stdout ≤1024 字节作为用户 ID；见 [传输与认证](docs/network-options.md)。
- `acl` / `outbounds` / `resolver` / `sniff`：表达式或 legacy ACL、`direct`/`socks5`/`http` 出站、自定义 DNS、HTTP/TLS/QUIC 嗅探、Geo 自动下载；`sniff` 开关为官方字段 `sniff.enable`（不是 `enabled`；`mimic.enabled`、`realm.portMapping.enabled` 才用 `enabled`）；见 [ACL](docs/acl.md)、[GeoIP/GeoSite](docs/geoip.md)。
- `masquerade`：`type` 为 `404`/`string`/`file`/`proxy`，`listenHTTP`/`listenHTTPS`/`forceHTTPS`；`string.statusCode: 0` 按默认 200；见 [Masquerade](docs/masq.md)。
- `obfs`、`quic`、`congestion`、`bandwidth`：与客户端相同；`ignoreClientBandwidth: true` 忽略客户端带宽声明并改用自适应控制；`disableUDP: true` 关闭 UDP；`quic.disableStatelessReset` 关闭 stateless reset。
- `udpIdleTimeout`（默认 60s，2s–600s）、`speedTest`、`trafficStats`。
- `trafficStats`：`listen` 与独立 `secret`（必须非空）；HTTP `Authorization` 头直接提供密钥；支持 `GET /online`、`GET /traffic`、`GET /traffic?clear=1`、`POST /kick`（用户 ID 的 JSON 数组）、`GET /`。管理端口为明文 HTTP，建议只在受控本地网络访问。
- 认证前有 10 秒初始化/认证期限；每个服务端进程最多 64 个 QUIC 连接，每连接最多 128 个并行代理流及 128 个 UDP 会话；每个本地代理监听器最多 256 个 TCP 连接；详见 [传输与认证](docs/network-options.md#连接与会话上限)。

## 新功能专题

### TUN 模式

客户端 `tun` 段创建虚拟网卡，把 TCP/UDP/ICMP echo 接入 Hysteria 隧道。Linux 完整支持（`ip` 配置地址/MTU/策略路由表 2022 与优先级 9000/9001，清理/冲突检测，端到端测试）；macOS 实验性；Windows 仅 IPv4/手动路由。示例见 [examples/tun.yaml](examples/tun.yaml)，完整字段、路由与限制见 [TUN](docs/tun.md)。

### Realms（UDP 打洞）

`server`/`listen` 使用 `realm://token@rendezvous/realmID`（HTTPS）或 `realm+http://`（HTTP），通过外部 rendezvous 交换地址、STUN 发现、`HYRLMv1` 打洞后把 socket 交给 QUIC。Rust 客户端 ↔ Rust 服务端、官方客户端 ↔ Rust 服务端、Rust 客户端 ↔ 官方服务端均通过（含 Salamander）。需要外部 rendezvous 服务与 STUN；不支持端口跳跃/Mimic；见 [Realms](docs/realm.md)。

### ECH（客户端与服务端）

`hysteria-r ech --public-name ...` 生成密钥；服务端 `ech.keyPath` 终止 ECH，客户端 `tls.ech` 发送 ECH 并在被拒时用服务端 retry configs 自动重试一次；支持密钥轮换、ACME+ECH、ChromeParrot+ECH、官方 `hysteria ech` 密钥。详见 [ECH](docs/ech.md)。

### Mimic 与 ChromeParrot

- Mimic 是外部 eBPF 程序：`mimic.enabled` 时 Hysteria-R 生成过滤器、启动/等待/停止 `mimic`；仅 Linux，不能与端口跳跃/Realms/服务端端口范围同用；未做真实 Mimic 端到端验证；见 [Mimic](docs/mimic.md)。
- ChromeParrot 是客户端默认启用的 QUIC/TLS 握手指纹模仿，`quic.disableChromeParrot: true` 关闭；与官方结构对齐并有 fixtures/对比工具；见 [ChromeParrot](docs/chrome-parrot.md)。

### 拥塞控制与弱网

`congestion.bbrProfile` 三档、`bandwidth` 固定速率与 `disableLossCompensation`、`ignoreClientBandwidth`；BBR 三档回环数据与固定速率弱网矩阵见 [BBR 与 Brutal](docs/bbr.md)。

### ACL、出站、DNS 与嗅探

表达式规则（`acl.rules`/`rulesFile`）与 legacy 规则统一编译；`geoip()`/`geosite()`/`cidr()`/`domain()`/`suffix()`/`legacy()`、`let`/`in`/`..`/`hijack`；`outbounds` 支持 `direct`/`socks5`/`http`；`resolver` 支持 system/udp/tcp/tls/https；`sniff` 从 HTTP/TLS/QUIC 恢复域名；Geo 数据自动下载并按 `geoUpdateInterval` 刷新。见 [ACL](docs/acl.md)、[GeoIP/GeoSite](docs/geoip.md)。

### Masquerade 与 HTTP/HTTPS 监听

`type: proxy` 反向代理（`rewriteHost`/`xForwarded`/`insecure`/Unix socket）、`listenHTTP`/`listenHTTPS`/`forceHTTPS`、`Alt-Svc`；HTTPS 监听复用静态热更新/ACME 证书与 SNI Guard。见 [Masquerade](docs/masq.md)。

### TLS、SNI Guard 与证书热更新

`tls.sniGuard` 默认 `dns-san`（空值等价），支持 `strict`/`disable`；静态证书按 mtime 热更新，失败保留旧证书；ACME 续期/HTTPS 监听同步生效。见 [TLS](docs/tls.md)。

### Socket 选项与认证

`quic.sockopts`（`bindInterface`/`fwmark`/`fdControlUnixSocket`，仅 Linux 客户端）、`quic.disableStatelessReset`（服务端）、`auth.http.insecure`、QUIC 窗口/流参数与连接上限见 [传输与 Socket 选项](docs/network-options.md)。

### 服务端端口段与透明代理自动防火墙

- 服务端 `listen: :20000-50000` 绑定首个端口并自动安装 nftables/iptables 重定向（退出清理；`HYSTERIA_FIREWALL_BACKEND` 可强制后端）；官方双向互通；见[端口跳跃](docs/port-hopping.md)。
- `tcpTProxy`/`udpTProxy`/`tcpRedirect` 支持 `autoFirewall: true`（通配监听、Linux、排除服务端地址/端口与私有网段、清理）；UDP TProxy `[::]` 双栈；与 Gecko/ECH/端口跳跃组合验证；见[透明代理](docs/transparent.md)。

### 代理增强（HTTP/2 与 Upgrade）

本地 HTTP 代理在明文 TCP 单监听上自动识别 HTTP/1.1 与 HTTP/2（仅 h2c prior knowledge）：支持 CONNECT、普通转发、HTTP/1.1 Upgrade（101 双向桥接）、HTTP/2 extended CONNECT（仅 websocket 映射为 HTTP/1.1 Upgrade）；逐请求 Basic 认证，h2 407 后连接可继续使用。**这些是 Hysteria-R 超出上游 v2.14.2 的增强**（上游 HTTP 代理仅 HTTP/1.1 且剥离 Upgrade）；限制与差异见[限制与未实现](#限制与未实现)。

## 验证

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo test --release --locked --test network -- --ignored --nocapture
```

- 常规测试使用临时证书与动态端口；Linux 专属测试（`transparent`、`tun`、`mimic`、`interop_netops`）在 macOS/Windows 通过 `#![cfg(target_os = "linux")]` 编译为空；`interop*` 在未设置 `HYSTERIA_OFFICIAL` 时自动跳过；ACME 的 Pebble 用例在无 Pebble 时自动跳过。
- 官方 v2.14.2 互通（需要 `HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2`，可从 `app/v2.14.2` 源码构建；netns 用例需要 `unshare -Urn` 与 `nft`/`iptables`）：

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_ech -- --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test chrome_parrot -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test realm -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_netops -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
```

- ACME Pebble 端到端（自动发现 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble test 目录；不存在时跳过）：

```sh
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
```

- 本机验证结果：全量 **557 passed + 37 ignored**（0 failed）；`config_compat` **12/12**、`shutdown` **2/2**、`mimic` **3/3**；官方 v2.14.2 互通 interop **9/9**、ech **11/11**、interop_ech **4/4**、chrome_parrot 官方 **4/4**、realm 官方 **3/3**、interop_netops 官方 **7/7**（含 3 helper）、interop_v04 **8/8**（7 官方 + 1 helper）、ACME Pebble **15 + 6**、TUN **6 + 1**、transparent **16 + 1**、network **3 + 2**；详细矩阵与弱网数据见[兼容性记录](docs/compatibility.md)。24 个示例配置已用构建出的二进制逐个 `check`/`check --server` 校验通过（自签证书、`ech` 生成的 `ech.pem` 与 Geo 数据放在临时目录，不提交）。
- 运行时冒烟（无需 root/外部服务）：`python3 scripts/runtime_smoke.py --binary target/release/hysteria-r`；发布脚本自测：`python3 scripts/test_release_tooling.py`。

## CI/CD 与发布

仓库：[kaecho/Hysteria-R](https://github.com/kaecho/Hysteria-R)。v0.4.0 的 CI 与发布工作流已在 GitHub 实际运行通过：Linux/macOS（arm64、x86_64）/Windows 运行时测试与冒烟、musl 静态构建、Docker、发布工具自测全部成功；Release 已发布 7 个归档 + `SHA256SUMS`，GHCR 多架构镜像 `ghcr.io/kaecho/hysteria-r:0.4.0`（含 `latest`）已推送并公开。v0.4.1 的 Release（[run 53145532438](https://github.com/kaecho/Hysteria-R/actions/runs/53145532438)）与 GHCR 镜像 `ghcr.io/kaecho/hysteria-r:0.4.1`（含 `latest`）已同样发布，CI 记录与 macOS 测试修复见[兼容性记录](docs/compatibility.md)。v0.4.2 的 CI（[run 53270353427](https://github.com/kaecho/Hysteria-R/actions/runs/53270353427)）全部 job 通过（含 macOS arm64/x86_64、Windows、musl、Docker），Release（[run 53271715269](https://github.com/kaecho/Hysteria-R/actions/runs/53271715269)）与 GHCR 镜像 `ghcr.io/kaecho/hysteria-r:0.4.2`（含 `latest`）已发布；v0.4.2 的测试与发布验证见[兼容性记录](docs/compatibility.md)。以下为配置与验证记录。

### CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) 在分支 push、Pull Request 与手动触发时运行（只读权限，同 ref 取消旧运行）：

- `fmt`：`cargo fmt --check`；`clippy`：`cargo clippy --locked --all-targets -- -D warnings`；
- `test`：Linux `cargo test --release --locked` + 构建 release 二进制 + `scripts/runtime_smoke.py` 运行时冒烟；
- `runtime-macos`：`macos-26`（arm64）与 `macos-26-intel`（x86_64）跑完整测试 + 运行时冒烟；
- `runtime-windows`：`windows-2025`（x86_64）跑完整测试 + 运行时冒烟；
- `musl`：在 `ubuntu-24.04` 与 `ubuntu-24.04-arm` 上用 `musl-tools` 构建静态 `x86_64-unknown-linux-musl`/`aarch64-unknown-linux-musl`，校验无 `PT_INTERP`、打包/校验并跑运行时冒烟；
- `tooling`：`scripts/test_release_tooling.py` 自测发布工具（ELF/Mach-O/PE 格式、打包、校验和）+ 元数据/打包冒烟；
- `docker`：构建源码 [Dockerfile](Dockerfile) 并冒烟；用 stub 校验 [Dockerfile.release](Dockerfile.release) 布局。

工具链固定为 Rust 1.101.0，action 版本固定；[.github/dependabot.yml](.github/dependabot.yml) 每周分组更新 GitHub Actions（工具链与基础镜像刻意不自动升级）。

### Release

[.github/workflows/release.yml](.github/workflows/release.yml) 在推送 `v*` tag 或手动 `workflow_dispatch` 时运行：

1. `prepare`：校验 tag 与 `Cargo.toml`/`Cargo.lock` 一致（tag 必须是 `v<version>`，如 `v0.4.2`）；预发布版本（如 `0.4.0-rc.1`）发布为 pre-release 且不替换 latest。
2. `build`：构建 7 个目标并打包：Linux x86_64/aarch64（glibc，Ubuntu 24.04 基线，要求 glibc 2.39+）、Linux x86_64/aarch64（静态 musl，无 glibc 依赖）、macOS x86_64/arm64、Windows x86_64。
3. `publish`：生成 `SHA256SUMS`、校验全部归档（格式/架构/musl 静态链接，并实际运行 Linux x86_64 的 glibc 与 musl 二进制及运行时冒烟），发布 GitHub Release 并设为 latest（稳定版）。
4. `image`：在 Release 校验通过后，用原生 Linux 二进制组装并推送多架构镜像 `ghcr.io/kaecho/hysteria-r`（`linux/amd64`、`linux/arm64`；仅该 job 有 `packages: write`）。

发布资产（7 个归档 + `SHA256SUMS`）：

```text
hysteria-r_0.4.2_linux_x86_64.tar.gz        # glibc 2.39+
hysteria-r_0.4.2_linux_x86_64-musl.tar.gz   # 静态 musl
hysteria-r_0.4.2_linux_aarch64.tar.gz       # glibc 2.39+
hysteria-r_0.4.2_linux_aarch64-musl.tar.gz  # 静态 musl
hysteria-r_0.4.2_macos_x86_64.tar.gz
hysteria-r_0.4.2_macos_aarch64.tar.gz
hysteria-r_0.4.2_windows_x86_64.zip
SHA256SUMS
```

归档内包含 `hysteria-r`（Windows 为 `hysteria-r.exe`）、`README.md`、`LICENSE.upstream.md` 以及 `examples/server.yaml`、`examples/client.yaml`。下载后校验：

```sh
sha256sum -c SHA256SUMS        # Linux
shasum -a 256 -c SHA256SUMS    # macOS
```

Linux 旧发行版（glibc < 2.39、Alpine 等）请使用 `linux_*_musl` 静态产物。

### GHCR 镜像

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker pull ghcr.io/kaecho/hysteria-r:latest      # 仅稳定版更新 latest
```

镜像由各平台原生 Linux 二进制组装（[Dockerfile.release](Dockerfile.release)，运行时 `debian:trixie-slim` + `ca-certificates`/`tzdata`，入口 `hysteria-r`，默认工作目录 `/etc/hysteria-r`）。标签：`0.4.2`、`v0.4.2`，稳定版额外更新 `latest`；预发布只推版本标签，不移动 `latest`。镜像发布在 GitHub Release 校验通过之后。

### Docker 与本地发布辅助

```sh
docker build -t hysteria-r:local .          # 从源码构建（Dockerfile）
docker run --rm hysteria-r:local version
docker run --rm -p 443:443/udp -v "$PWD/examples:/etc/hysteria-r:ro" \
  hysteria-r:local server -c /etc/hysteria-r/server.yaml
```

[Makefile](Makefile) 提供 `make check`、`make build`、`make package`、`make package-musl`、`make release-local`、`make release-local-musl`、`make verify-all`（校验 7 个归档）、`make runtime-smoke`、`make test-tooling`、`make test-network`、`make docker` 等本地辅助目标；发布脚本在 [scripts/](scripts/)。

**本地已验证（ci-dev2）**：`scripts/runtime_smoke.py` 在 Linux 上对 glibc 二进制与本地交叉构建的 x86_64 musl 静态二进制均通过（ping/speedtest/TCP/UDP）；本地用 Rust 1.101 + musl 交叉工具链构建 x86_64-musl、aarch64-musl 均成功（静态 ELF、无解释器；aarch64 仅格式校验）；`scripts/test_release_tooling.py` 9 项通过；stub 打包/校验 7 资产通过。GitHub 上的 macOS/Windows/musl CI、Release 7 资产与 GHCR 多架构镜像均已在 v0.4.0 实际验证通过；真实公网部署记录见[兼容性记录](docs/compatibility.md#v040-发布与真实公网部署验证)。

## 限制与未实现

以下为 v0.4.2 已知限制、与上游的差异或未验证项，请勿按上游完整能力预期：

- **配置解析**：
  - 字段名与官方 v2.14.2 一致且严格解析；未知字段报错并给出相近字段建议（如 `sniff.enabled` → `did you mean sniff.enable?`），错误不回显配置值。官方 viper 会静默忽略未知字段，`sniff.enabled: true` 在官方服务端不会报错但嗅探实际关闭；Hysteria-R 会明确报错。官方字段是 `sniff.enable`，而 `mimic.enabled`、`realm.portMapping.enabled` 保持 `enabled`。
  - 官方 `hysteria2+realm://` 分享 URI 仅在官网文档中出现，`app/v2.14.2` 源码未实现；Hysteria-R 对齐 v2.14.2（支持 `realm://`/`realm+http://`）。
  - Hysteria-R 保留的严格校验：`trafficStats.secret` 非空、`quic.sockopts` 仅客户端、`socks5`/`http` 用户名与密码成对、`tls.clientCertificate`/`clientKey` 成对、监听地址需 IP 或 `:port`、`resolver.*.timeout` 100ms–60s、`sniff.timeout` 1ms–24h、`quic.init* ≤ max*` 等；完整列表见[兼容性记录](docs/compatibility.md#已知差异与限制)。
- **代理协议边界**：
  - 本地 HTTP 代理的非 CONNECT `https://` 绝对 URI 不支持（请使用 CONNECT）；CONNECT 目标必须显式写 `host:port`（上游无端口默认 80）。
  - HTTP/1.1 Upgrade、HTTP/2 h2c（prior knowledge）、HTTP/2 extended CONNECT（仅 websocket）是 Hysteria-R 的**增强**，超出上游 v2.14.2（上游仅 HTTP/1.1 且剥离 Upgrade）；本地代理无 TLS/ALPN h2，`Upgrade: h2c` 不升级（按普通 HTTP/1.1 处理）。
  - SOCKS5 BIND 返回 code 7、UDP 分片（FRAG≠0）丢弃且不重组——与上游一致的不支持项；SOCKS5 UDP ASSOCIATE 正常。
  - 不支持本地代理的 HTTP/3；HTTP/2 仅 h2c prior knowledge；不提供 WebSocket 之外的 extended CONNECT 协议。
- **平台与系统集成**：
  - 完整功能验证主要在 Linux x86_64；macOS/Windows 的运行时测试与冒烟已在 v0.4.0 CI 实际通过（Linux 专属的 netns/TProxy/TUN 等用例在这些平台按 cfg 跳过）。
  - 透明代理仅 Linux；Windows/macOS 不支持透明代理；UDP TProxy 单包上限 4096 字节；不代理 ICMP。
  - TUN：Linux 完整支持；macOS 实验性（未在 CI 验证）；Windows 仅 IPv4/手动路由（无 IPv6/自动路由）；不重组 IP 分片；UDP >4096 丢弃；最多 256 TCP 流/128 UDP 会话。
  - Mimic 仅 Linux，依赖外部二进制/内核 eBPF，未做真实 Mimic 端到端验证；与端口跳跃/Realms/服务端端口范围互斥。
- **Realms**：仅 UDP 打洞、单对端地址、无中继回退；依赖外部 rendezvous 服务与 STUN；不支持端口跳跃/Mimic；NAT 类型不兼容时可能失败；`portMapping` 尽力而为；Realms 与 TUN/透明代理等组合未验证。
- **ECH/TLS**：
  - 服务端 ECH 仅在 QUIC 端点终止；`masquerade.listenHTTPS` 不启用 ECH；ECH 密钥不热重载（轮换需合并旧/新密钥并重启）；HRR 路径未自动化覆盖；ECH+Gecko 未验证。
  - SNI Guard 默认 `dns-san`；无 SNI 连接在 `dns-san`/`strict` 下被拒绝（上游会回退本机 IP 匹配）；IP/无 SNI 自签场景需 `sniGuard: disable`。
  - 静态证书热更新按 mtime 判断；ACME 不使用静态热更新。
- **ACME**：单证书（不按 SNI 分证书）；通配符仅 DNS-01；不支持 `namedotcom`；无静态证书兜底；首次签发在启动时同步等待（默认最多 120s）；DNS 传播检查依赖解析器与提供商 API；ACME+ECH 的 Pebble 端到端结果见兼容性记录。
- **ACL/DNS/Geo**：表达式为 expr-lang 子集（无闭包/谓词/`if` 块/时间函数）；`matches` 用 Rust regex；GeoSite 仅匹配域名（IP 字面量需配合嗅探）；Geo 自动下载默认访问 `cdn.jsdelivr.net`；显式路径不自动更新；`acl test` 不模拟嗅探；`acl test` 拒绝 port 0/空 host（上游接受）且错误文案为 Rust 风格。
- **BBR/Brutal**：BBR 是适配 Quinn 回调的移植，非逐包/逐字节复现上游（`on_sent` 现携带 `ack_eliciting`，但以每个数据报而非每个 QUIC 包计数；ACK-only 报文仍进入带宽采样）；Brutal 未逐字节复现 Go 包级调度；1 MB 短传输在 250 ms/5% 下方差大；v0.4.0 未重跑完整官方弱网对照与 10 Gbps 级测试；回环 profile 数据不代表公网。
- **代理增强的兼容性**：HTTP/2/Upgrade 仅本地代理增强；`masquerade.listenHTTPS` 仅 HTTP/1.1；HTTP/3 伪装站点不处理 `CONNECT`。
- **CLI 与上游差异**：`ping` 无地址时输出 `RTT X.XX ms`（fork 兼容；有地址为 TCP connect 时间）；`speedtest` 默认按时间 10 秒（`--data-size 0` 仍按时间）；`cert` 默认 host 为系统主机名（失败回退 localhost），`--valid-for` 支持 humantime（含 `d`）；`check-update` 使用 GitHub Releases API（上游更新 API 不同），结果仍同时打印到 stdout；`acl test` 拒绝 port 0/空 host；日志格式与上游 zap 对齐（console/json、本地 RFC3339、epoch 毫秒浮点、FATAL），但 `connected to server` 省略官方 `ech` 字段（Quinn 未暴露 ECH 接受状态），`server up and running` 与监听器日志报告实际绑定地址而非配置字符串，`mimic stopped` 记为 ERROR 而不退出进程；服务端收到 SIGINT/SIGTERM 后会通知客户端并记录 `server stopped`，但 Hysteria-R 客户端退出时仍不等待 QUIC CONNECTION_CLOSE 发送；调试 env 在未显式指定日志级别时提升默认级别。未实现的上游 CLI 细节以最终帮助为准。
- **服务端/管理**：管理 API 为明文 HTTP，缺少 `/dump/streams`；无每用户带宽配额；`trafficStats` 需独立密钥；`auth.command` 参数在进程列表可见；`auth.http` 超时 8 秒（上游 10 秒）。
- **未实现/未覆盖**：本地代理的 HTTP/2/Upgrade 为超出上游的扩展（上游仅 HTTP/1.1 且剥离 Upgrade）；SOCKS5 BIND/UDP 分片与上游一致地不支持/忽略；无 DNS 出站（仅 ACL 前置 resolver）；无 TUN 服务端；Windows/macOS 不支持透明代理；10 Gbps 级基准与完整官方弱网矩阵未重跑；部分跨特性组合（如 Mimic+ChromeParrot、TUN+Realms、ECH+Gecko、ACME+mTLS 端到端）未验证。
- **发布**：GitHub Actions 的 macOS/Windows/musl 运行、Release 7 资产与 GHCR 多架构镜像已在 v0.4.0 实际验证通过；Linux glibc 产物要求 glibc 2.39+（旧发行版用 musl 静态产物）。

## 文档

- [兼容性记录与测试结果](docs/compatibility.md)
- [TUN 模式](docs/tun.md)
- [Realms](docs/realm.md)
- [ECH（客户端与服务端）](docs/ech.md)
- [Mimic](docs/mimic.md)
- [ChromeParrot](docs/chrome-parrot.md)
- [BBR 三档与 Brutal 调优](docs/bbr.md)
- [ACL、出站、DNS 与嗅探](docs/acl.md)
- [GeoIP / GeoSite](docs/geoip.md)
- [Masquerade 与 HTTP/HTTPS 监听](docs/masq.md)
- [TLS、SNI Guard 与证书热更新](docs/tls.md)
- [传输、Socket 选项与认证](docs/network-options.md)
- [端口跳跃](docs/port-hopping.md)
- [Gecko 混淆](docs/gecko.md)
- [Linux 透明代理](docs/transparent.md)
- [ACME 自动证书](docs/acme.md)
- [可行性调查（历史）](docs/feasibility.md)
- [更新日志](CHANGELOG.md)
- [示例配置](examples/)

## 库接口

[Client](src/client.rs) 可克隆。TCP 隧道实现 Tokio 的异步读写接口；每个 UDP 关联由 [UdpSession](src/udp.rs) 管理，释放对象即移除会话。服务端使用 `Server::bind(config).await?.run().await`（需要优雅关闭/通知客户端时用 `run_with_shutdown(shutdown)`）；嵌入已有监听器时可调用 `serve_proxy`。v0.4.0 还公开了 `tun::TunServer`、`outbound::Engine`（Resolver→ACL→Outbound 管线与 `acl_test`）、`ech::{generate,load_keys}`、`policy::translate_legacy_acl`、`firewall` 与 `transparent` 辅助接口。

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
