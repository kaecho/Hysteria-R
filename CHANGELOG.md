# 更新日志

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。完整功能对照、限制与实测记录见[兼容性记录](docs/compatibility.md)。

## [0.3.0] - 2026-12-31

本版本在 v0.2.0 的双端核心之上，补齐端口跳跃、Gecko 混淆、客户端 ECH、ACME 自动证书、Linux 透明代理与 GeoIP/GeoSite ACL，并加入完整 CI/CD 与跨平台发布流程。兼容性基准仍为官方 Hysteria [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)。

### 新增

- **端口跳跃**：客户端 `server` 支持 `host:port`、`host:20000-50000`、逗号并集与 IPv6；`transport.udp` 支持 `hopInterval`、`minHopInterval`、`maxHopInterval`（5s–3600s）。跳跃时绑定新本地 socket、保留旧 socket 接收在途回包，并以逻辑服务端地址交给 Quinn 完成路径迁移，已有连接/流/UDP 会话不中断。Rust 客户端 ↔ 官方服务端、官方客户端 ↔ Rust 服务端均互通；服务端需通过 iptables/nftables 将端口段重定向到监听端口。见 [docs/port-hopping.md](docs/port-hopping.md)。
- **Gecko 混淆**：客户端与服务端支持 `obfs.type: gecko` 与 `obfs.gecko.{password,minPacketSize,maxPacketSize}`（默认 512/1200，上限 2048）。在 Salamander 之上将 QUIC 长头部包拆分为 2–8 个随机填充分片，带 8s 重组 TTL、全局/按来源/单包大小限制与队列上限；短头部包原样通过。已与官方双向互通。见 [docs/gecko.md](docs/gecko.md)。
- **客户端 ECH**：`tls.ech` 支持内联 base64、base64 文件（单行或折行）与官方 `hysteria ech` 生成的 `ech.pem`（读取 `ECH CONFIGS` 块）；分享 URI 支持 `ech=`。Rust 客户端 → 官方 v2.14.1 ECH 服务端已通过 TCP/UDP、`ping` 与 `speedtest`；不匹配的 ECH 配置 fail-closed。**Rust 服务端不支持 ECH 终止**。见 [docs/ech.md](docs/ech.md)。
- **ACME 自动证书**：服务端新增 `acme` 配置，支持 HTTP-01 与 TLS-ALPN-01、Let's Encrypt / staging / 自定义 ACME directory、`dir` 缓存复用、`listenHost`、`http.altPort`/`tls.altPort`、`caFile`/`insecure`（私有 Pebble）。通过动态 resolver 交给 QUIC，后台自动续期；`check --server` 只做纯配置校验。已用 Pebble 端到端验证（含缓存复用）。不支持 DNS-01/通配符/ZeroSSL(EAB)。见 [docs/acme.md](docs/acme.md)。
- **Linux 透明代理**：新增 `tcpTProxy`、`udpTProxy`、`tcpRedirect` 入口，接入 `client` 运行流程。TCP TProxy 使用 `IP_TRANSPARENT` 与 `local_addr()`；UDP TProxy 使用 `IP_RECVORIGDSTADDR` 并按 `(源, 目标)` 建立会话与回包 socket；TCP Redirect 使用 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST`。`[::]:port` 对 TCP 双栈、对 UDP TProxy 为 IPv6-only；TCP 最多 128 并发流、UDP 最多 128 会话、UDP 单包上限 4096 字节。见 [docs/transparent.md](docs/transparent.md)。
- **ACL GeoIP / GeoSite**：`acl.geoip`、`acl.geosite` 加载 v2fly `geoip.dat`/`geosite.dat`（protobuf）；legacy 规则新增 `geoip:<code>`、`geosite:<name>[@attr...]`，支持协议/端口组合与多属性 AND；实现 `inverse_match`、IPv4-mapped 归一化、`Full`/`RootDomain`/`Plain`/`Regex` 匹配；`geoip:private` 在无数据库或数据库缺 `PRIVATE` 时回退内置私有网段。数据文件缺失/为空/损坏、未知代码/站点、非法正则均在启动/`check` 时报清晰错误。见 [docs/geoip.md](docs/geoip.md)。
- **弱网 / Brutal 调优**：固定速率控制器移除 256 MiB cwnd 上限、将应用层 pacing 分块固定为 8192 字节、`pacing_rate` 指标反映丢包补偿后的线速；`Pacer::reserve` 拆分为可测试的 `Clock::reserve_at`（行为不变）；新增 6 个单元测试。`tests/network.rs` 增加 `NET_RTTS`/`NET_LOSSES`/`NET_LEN`/`NET_REPEATS`/`NET_BW`/`NET_VERBOSE` 与 server 端上传口径、wire/pkt/drop 统计；新增 `scripts/bench_weak_network.py` 用于 Rust/官方对照。实测 1 MB@250 ms/5% Rust 下载约 6.5 Mbps（官方约 6.47），4 MB 稳态约 7.3/7.1 Mbps（官方 7.50/6.96）；短传输主要受尾部丢包/PTO 影响，默认 8 Mbps 行为与基线一致。数据见[兼容性记录](docs/compatibility.md#本地弱网实验)。
- **CI/CD 与发布**：新增 `.github/workflows/ci.yml`（fmt、clippy `-D warnings`、release 测试、Docker 构建与冒烟）、`.github/workflows/release.yml`（推送 `v*` tag 或手动触发，校验 tag 与 `Cargo.toml`/`Cargo.lock` 一致，5 平台构建、`SHA256SUMS`、发布 latest release、预发布不替换 latest）、`Dockerfile`、`.dockerignore`、`Makefile`、`scripts/`（打包、校验、发布元数据、弱网基准）与 `.github/dependabot.yml`。
- **文档与示例**：重写 `README.md`，新增 [docs/port-hopping.md](docs/port-hopping.md)、[docs/gecko.md](docs/gecko.md)、[docs/ech.md](docs/ech.md)、[docs/transparent.md](docs/transparent.md)、[docs/geoip.md](docs/geoip.md)、[docs/acme.md](docs/acme.md) 与本文件；更新 [docs/compatibility.md](docs/compatibility.md)、[docs/feasibility.md](docs/feasibility.md)；`examples/` 新增端口跳跃、Gecko（客户端/服务端）、ECH、TProxy、Redirect、GeoIP、ACME 示例。
- **测试**：新增 `tests/features.rs`（Gecko、端口跳跃）、`tests/acl_geo.rs`（GeoIP/GeoSite）、`tests/transparent.rs`（IPv4/IPv6 TProxy 与 Redirect，私有 netns 自动 skip）、`tests/acme.rs`（配置校验 + 可选 Pebble 端到端）、`tests/interop.rs`（官方 v2.14.1 互通，`#[ignore]`）；`src/geo.rs`、`src/hop.rs`、`src/transparent.rs`、`src/acme.rs` 等新增单元测试。

### 变更

- `Cargo.toml` 版本升至 `0.3.0`；新增依赖 `regex`、`libc`（仅 Linux）、`rustls-acme`、`tokio-rustls`、`futures-util`。
- 客户端配置新增 `tcpTProxy`、`udpTProxy`、`tcpRedirect`（显式 camelCase 字段名与上游一致）；`main.rs` 的 listener 校验允许仅配置透明代理入口。
- `Client::run` 接入透明代理监听；`Server::bind` 在启用 `acme` 时改用动态证书 resolver，未启用时行为不变；`tls.cert`/`tls.key` 与 `acme` 互斥。
- 传输层新增 `HopSocket` 与 `Gecko` 封装；`obfs` 与端口跳跃可叠加，已验证 Rust 客户端（Gecko + 端口段）→ 官方服务端在 netns iptables `REDIRECT` 下跳前/跳后 TCP 通过；官方客户端组合未纳入自动化测试。
- `check` 现在同时校验 ECHConfigList、Geo 数据文件与 ACME 配置；`share` 可输出 `ech` 参数。
- `README` 从 v0.2.0 的单页说明扩展为完整用户文档；`docs/compatibility.md` 更新至 0.3.0 并保留历史测试记录。

### 修复

- `tls.ech` 文件路径此前逐行解码 base64，无法读取官方 `ech.pem` 中折行的 `ECH CONFIGS` 块；现支持 PEM 块、折行 base64 文件与内联 base64。
- `tcpTProxy`/`udpTProxy` 字段名与上游不一致（serde 自动转换得到 `tcpTproxy`/`udpTproxy`）；现显式重命名为 `tcpTProxy`/`udpTProxy`。
- 仅配置透明代理入口时 `client` 误报 `no listeners configured`；已放宽 listener 校验。
- 固定速率窗口上限在 10 Gbps/250 ms 等高带宽时限制吞吐（256 MiB 上限）；已移除，与 Go Brutal 的无上限行为对齐。

### 测试与验证

- `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --release --locked` 通过：共 138 个测试，**126 passed + 12 ignored**（ignored = 官方互通 9、弱网 1、透明代理 helper 1、Geo 真实数据 1；详见[兼容性记录](docs/compatibility.md#验证记录)）。
- 官方 v2.14.1 互通：默认 QUIC 双向、Salamander 双向、Gecko 双向、端口跳跃双向、Rust 客户端 → 官方 ECH 服务端，共 9 个 `tests/interop.rs` 用例全部通过；另手工验证 Rust 客户端 Gecko + 端口跳跃 → 官方服务端。
- 透明代理：`tests/transparent.rs` 6 个端到端用例（IPv4/IPv6）通过；无 netns/权限时自动 skip。
- ACME：`tests/acme.rs` 11 个用例通过（8 个配置校验 + 3 个 Pebble 端到端：HTTP-01、TLS-ALPN-01、缓存复用）。
- 弱网实验：Rust 双端与官方双端对照、交叉互通与自适应模式数据见[兼容性记录](docs/compatibility.md#本地弱网实验)。

### 已知限制与未实现

- 未实现：TUN、Realms、服务端 ECH、Mimic、ChromeParrot、完整 Brutal 包级调度与定制 BBR 预设、DNS 出站/自定义 resolver、HTTP 反向代理、表达式 ACL、出站列表、协议嗅探、`acl test`/`acl translate`/`ech`/`qr` 等上游子命令、FD 控制与 `bindInterface`/`fwmark` 等 socket 选项。
- 服务端不提供内置端口范围/自动防火墙；透明代理不自动配置 iptables/nftables/策略路由；UDP TProxy `[::]` 为 IPv6-only；ACME 不支持 DNS-01/通配符/ZeroSSL(EAB)；Geo 数据不自动下载。
- 仅在 Linux x86_64 上完成完整功能验证；macOS/Windows 仅参与编译与发布矩阵。
- 官方客户端关闭 ChromeParrot 后不声明 QUIC DATAGRAM 能力，Rust 服务端会返回 UDP 不可用（详见[兼容性记录](docs/compatibility.md)）。

## [0.2.0] - 2026-12-31

首个可用的双端重写版本：Rust 客户端、服务端和库可独立完成认证、TCP/UDP 多目标转发与本地代理，兼容性基准为官方 v2.14.1。

### 新增

- 客户端库与服务端：单 QUIC 连接复用、延迟连接（`lazy`）、Fast Open、按需重连、TCP 半关闭；服务端 TLS 1.3、HTTP/3 认证（`password`、`userpass`、`http`、`command`）、多用户。
- 代理入口：SOCKS5（CONNECT、UDP ASSOCIATE、用户名密码）、HTTP/1（转发、CONNECT、逐请求 Basic 认证）、共端口监听；TCP/UDP 转发（多监听器、多目标、按会话分发、分片重组、过期回收）。
- 传输与混淆：标准 QUIC、Salamander（一次接收多个数据报）；TLS SNI、自定义 CA、`pinSHA256`、`insecure`、客户端证书/mTLS。
- 服务端能力：有序 ACL（`direct`/`default`/`reject`、IP/CIDR/域名/通配符/`suffix:`/`all`、协议/端口、IP 重写）、`masquerade` 字符串/文件响应、管理 API（`/online`、`/traffic`、`/kick`）、`speedTest`、`udpIdleTimeout`。
- 带宽与拥塞：`bandwidth.up/down` 协商、`ignoreClientBandwidth`、`disableLossCompensation`、BBR（默认）/NewReno、固定速率与实验性丢包补偿。
- CLI：`client`、`server`、`check`、`share`、`ping`、`speedtest`、`cert`、`version`；YAML/JSON 配置、分享 URI、自签证书生成；保留固定目标原型参数模式（`HYSTERIA_AUTH`）。
- 文档与测试：README、`docs/compatibility.md`、`docs/feasibility.md`；52 个常规测试与官方 v2.14.1 互通（默认/Salamander/固定带宽）、本地弱网实验记录。

### 已知限制

- 未实现端口跳跃、Gecko、ECH、透明代理、GeoIP/GeoSite、ACME、TUN、Realms、Mimic/ChromeParrot、DNS 出站/自定义 resolver、HTTP 反向代理、CI/CD 与跨平台发布。
- 固定速率发送仍受 Quinn 内置 pacing 影响，未逐字节复现 Go Brutal；250 ms/5% 丢包下 1 MB 短传输吞吐明显低于目标。
- 服务端与客户端配置字段严格校验，未知字段报错；部分上游配置字段（如 `sniGuard`、`sockopts`、`bbrProfile`）尚不支持。
