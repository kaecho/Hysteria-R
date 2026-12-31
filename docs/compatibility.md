# Hysteria-R 0.3.0 兼容性与测试记录

验证日期为 2026-12-31，环境为 Linux x86_64、Rust 1.101.0。对照版本固定为 [Hysteria app/v2.14.1](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0)。本文记录这次实际交付的范围、实测结果与限制；初版调查和长期预算见[可行性报告](feasibility.md)，各功能用法见 [README](../README.md) 与对应专题文档。

## 支持范围

| 模块 | 已实现 | 限制 |
| --- | --- | --- |
| [客户端库](../src/client.rs) | 单连接复用、延迟连接、Fast Open、按需重连、TCP 半关闭 | 断线不重放已发请求，原有流需要应用重新建立 |
| [服务端](../src/server.rs) | TLS 1.3、HTTP/3 认证、密码、多用户、HTTP 回调和外部命令、可选 ACME | 管理凭据和证书仍由操作者维护；ACME 不支持 DNS-01/通配符/ZeroSSL(EAB) |
| [HTTP/3 分派](../src/mux.rs) | 认证后普通站点请求和代理流可交替运行，支持字符串与文件响应 | 文件上限 8 MiB，未实现反向代理，认证前有 10 秒初始化和认证期限 |
| [TLS](../src/transport.rs) | SNI、自定义 CA、证书 SHA-256 指纹、客户端证书、mTLS、客户端 ECH、ACME 动态证书 | 服务端 ECH、SNI Guard、静态证书热更新未实现；ECH 客户端不会自动使用 retry config |
| [本地代理](../src/proxy.rs) | SOCKS5 CONNECT、UDP ASSOCIATE、用户名密码、HTTP/1 转发、CONNECT、逐请求 Basic 认证、共端口 | 不支持 SOCKS BIND、SOCKS 层分片、HTTP Upgrade 和 HTTP/2 入站 |
| [透明代理](../src/transparent.rs) | Linux `tcpTProxy`、`udpTProxy`、`tcpRedirect`；IPv4 与 IPv6；私有 netns 端到端测试 | 仅 Linux；不自动配置防火墙/策略路由；不实现 TUN；UDP TProxy `[::]` 仅 IPv6；TCP 128 并发流、UDP 128 会话、UDP 单包上限 4096 字节 |
| [UDP](../src/udp.rs) | 多监听器、多目标、按会话分发、分片重组、过期回收 | 只接收已访问地址的响应，发送时封装后不超过 4096 字节，丢弃空报文 |
| [出站与 ACL](../src/policy.rs) / [Geo](../src/geo.rs) | 系统 DNS、IPv4/IPv6、直连、拒绝、IP 重定向、域名与 CIDR、`geoip:`/`geosite:`、`@attr` 过滤、`geoip:private` 回退 | 尚无表达式 ACL、出站列表、自定义 DNS、协议嗅探；Geo 数据不自动下载；`geoip:`/`geosite:` 与重写互斥 |
| [带宽](../src/bandwidth.rs) | BBR、NewReno、上下行协商、按连接共享的发送节奏、丢包补偿、固定速率；移除 256 MiB cwnd 上限、8192 字节 pacing 分块 | 未逐字节复现官方 Brutal 的包级调度和定制 BBR 三档参数；1 MB 短传输受尾部丢包/PTO 方差影响 |
| [传输](../src/obfs.rs) / [端口跳跃](../src/hop.rs) | 标准 QUIC、Salamander、Gecko、客户端端口跳跃（范围/并集、固定/随机间隔）；已验证 Rust 客户端 Gecko+端口跳跃 → 官方服务端 | 服务端不内置端口范围/自动防火墙；Realms、Mimic、ChromeParrot 未实现；官方客户端 Gecko+端口跳跃组合未纳入自动化 |
| [ACME](../src/acme.rs) | HTTP-01、TLS-ALPN-01、Let's Encrypt/staging/自定义 directory、`dir` 缓存、`listenHost`、`altPort`、`caFile`/`insecure` | 不支持 DNS-01、通配符、ZeroSSL(EAB)；与静态 `tls.cert`/`tls.key` 互斥；单证书 |
| [管理 API](../src/stats.rs) | 在线数、累计流量、读后清零、断开用户连接、`GET /` | 强制设置管理密钥，暂缺 `/dump/streams`；明文 HTTP |
| [CLI](../src/main.rs) | YAML/JSON、分享链接（含 `ech`）、配置校验、固定数据量测速、RTT、生成证书 | 尚未覆盖上游 `ech`/`acl`/`qr` 等子命令；配置字段区分大小写 |
| 系统与发布 | Linux 透明代理、GitHub Actions CI、5 平台 release、`SHA256SUMS`、Dockerfile、Makefile、发布脚本 | TUN、FD 控制、平台防火墙管理、Windows/macOS 运行时验证未完成；Linux 发布包要求 glibc 2.39+ |

## 配置要点

- 先用 [server.yaml](../examples/server.yaml) 和 [client.yaml](../examples/client.yaml) 验证。配置文件支持的字段由 [config.rs](../src/config.rs) 定义，未知字段会导致启动失败。原版完整配置应先通过 `check`。
- 客户端可填 `server: example.org:443`、`hy2://`、`hysteria2://` 分享 URI，或端口段/并集（`host:20000-50000`、`host:443,8443,9000-9100`）。支持 `sni`、`pinSHA256`、`insecure`、`obfs`、`obfs-password`、`ech`。分享 URI 包含敏感信息。默认验证证书链和服务器名称，`tls.insecure: true` 会跳过这两项，已配置的指纹仍会检查。
- 认证支持 `auth.type` 为 `password`、`userpass`、`http` 和 `command`。多用户凭据采用 `用户名:密码`，用户名忽略大小写。HTTP 回调向 `auth.http.url` 发送包含 `addr`、`auth`、`tx` 的 JSON，期望 HTTP 200 和 `{"ok":true,"id":"alice"}`。命令认证直接启动配置的程序，按顺序传入地址、凭据、速率。命令行参数可能被本机其他进程看到。
- 服务端可选 `acl.inline` 字符串数组或 `acl.file`，按顺序匹配首条规则。支持 `direct`、`default`、`reject`，地址可以是 IP、CIDR、域名、通配符、`suffix:example.org`、`all`、`geoip:<code>`、`geosite:<name>[@attr]`。可选协议和端口，如 `tcp/80-90`、`udp/53`。第三个参数可为直连目标重写 IP（仅非 geo 的 `direct`/`default`）。未命中默认直连，白名单需用 `reject(all)` 收尾。GeoIP/GeoSite 数据文件由 `acl.geoip`、`acl.geosite` 指定，见 [geoip.md](geoip.md)。
- 客户端和服务端均可配置 `bandwidth.up`、`bandwidth.down`。整数表示字节每秒，`10 Mbps` 等字符串表示比特每秒。非零速率最低 65536 字节每秒。服务端 `ignoreClientBandwidth: true` 可切换至自动控制。设置 `bandwidth.disableLossCompensation: true` 可关闭窗口补偿。
- 两端的 `obfs.type` 设为 `salamander` 时还需配置相同的 `obfs.salamander.password`，至少 4 字节。设为 `gecko` 时配置 `obfs.gecko.password`（至少 4 字节）及可选 `minPacketSize`/`maxPacketSize`（默认 512/1200，≤2048），见 [gecko.md](gecko.md)。此层不承担 TLS 身份验证。
- 端口跳跃通过 `server` 多端口地址和 `transport.udp.hopInterval` 或 `minHopInterval`+`maxHopInterval`（5s–3600s）配置；服务端需用 iptables/nftables 将端口段重定向到监听端口，见 [port-hopping.md](port-hopping.md)。
- 客户端 ECH 通过 `tls.ech` 配置，支持内联 base64、base64 文件与官方 `ech.pem`（`ECH CONFIGS` 块）；Rust 服务端不支持 ECH 终止，见 [ech.md](ech.md)。
- 服务端 ACME 通过 `acme` 配置；启用时 `tls.cert`/`tls.key` 必须留空，`check --server` 只做纯配置校验；见 [acme.md](acme.md)。
- 透明代理通过 `tcpTProxy`、`udpTProxy`、`tcpRedirect` 配置，独立监听；`:port` 仅 IPv4，`[::]:port` 对 TCP 双栈、对 UDP TProxy 仅 IPv6；见 [transparent.md](transparent.md)。
- 启用管理 API 时配置 `trafficStats.listen` 与独立的 `trafficStats.secret`。通过 HTTP `Authorization` 头直接提供密钥。支持 `GET /online`、`GET /traffic`、`GET /traffic?clear=1`、`POST /kick`、`GET /`。踢出请求体为用户 ID 的 JSON 数组。管理端口使用明文 HTTP，建议仅在受控本地网络访问。即使绑定回环地址也需要认证。
- 每个服务端进程最多同时处理 64 个 QUIC 连接，每连接最多处理 128 个并行代理流及 128 个 UDP 会话。每个本地代理监听器同时处理最多 256 个连接。UDP 会话默认 60 秒失效，分片有效期 5 秒。单独的 `maxIncomingStreams` 可以调节 QUIC 流上限，应用层任务数上限保持不变。

## 验证记录

依赖缓存后，使用 Rust 1.101.0 构建并运行测试。`cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings` 与 `cargo test --release --locked` 通过；`tests/interop.rs` 在提供官方 v2.14.1 二进制时 9/9 通过；`tests/acme.rs` 在提供 Pebble 时 11/11 通过。本次实测环境为 Linux 7.3.11 x86_64（非 root）、iptables v1.8.13（nf_tables 后端）、`unshare -Urn` 可用、Pebble 位于 `/tmp/gobin/pebble`、官方二进制位于 `/tmp/hysteria-official`。

### 测试分类与数量

共 **138** 个测试：最新一次 `cargo test --release --locked` 为 **126 passed + 12 ignored**（ignored = 官方互通 9、弱网实验 1、透明代理 netns 辅助函数 1、Geo 真实数据测试 1）。部分测试按环境自动跳过：透明代理端到端需要非特权 user+netns 与 netfilter 目标；ACME 的 3 个 Pebble 用例需要 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble test 目录；Geo 真实数据测试为 `#[ignore]`，需 `/tmp/hysteria-upstream` 下的数据文件。

| 测试集 | 数量 | 覆盖内容 |
| --- | ---: | --- |
| 库单元测试（[src/](../src/)） | 70（69 执行 + 1 ignored） | 帧、地址、认证、路径限制、ACL/Geo、UDP 分片、聚合接收、速率与 pacer、端口跳跃、Gecko 帧/重组、代理协议、透明代理 sockaddr/cmsg、ACME 配置校验；1 个真实数据测试（`#[ignore]`，需 `/tmp/hysteria-upstream`） |
| [acl_geo.rs](../tests/acl_geo.rs) | 10 | GeoIP/GeoSite 数据解析、IPv4-mapped、协议/端口、`@attr`、`inverse_match`、`geoip:private` 回退、缺失/损坏/空数据与非法规则、rewrite 互斥、`check --server` |
| [acme.rs](../tests/acme.rs) | 11 | ACME 字段/互斥/`check` 纯校验（8 个）；Pebble HTTP-01（always-valid、真实校验+缓存复用）与 TLS-ALPN-01（3 个，无 Pebble 自动跳过） |
| [commands.rs](../tests/commands.rs) | 3 | 证书不覆盖、分享链接、示例配置校验 |
| [features.rs](../tests/features.rs) | 2 | Gecko 下 TCP/UDP 双向；端口跳跃迁移后同一连接/流继续可用 |
| [http3.rs](../tests/http3.rs) | 2 | 错误口令、同连接分派、控制流阻塞超时 |
| [loopback.rs](../tests/loopback.rs) | 15 | mTLS、证书指纹、速率协商、重连、多路 UDP、空闲回收、访问限制、取消与半关闭、统计、测速、Salamander |
| [proxy.rs](../tests/proxy.rs) | 8 | 共端口、CONNECT 早到数据、逐请求认证、分块上传、凭据过滤、SOCKS5 UDP |
| [transparent.rs](../tests/transparent.rs) | 7 | 6 个 netns 端到端（IPv4/IPv6 × TCP TProxy/UDP TProxy/TCP Redirect）；1 个 ignored 辅助函数 |
| [network.rs](../tests/network.rs) | 1 | 回环弱网实验（`#[ignore]`） |
| [interop.rs](../tests/interop.rs) | 9 | 官方 v2.14.1 互通（全部 `#[ignore]`，需 `HYSTERIA_OFFICIAL`） |

### 跨语言对照（官方 v2.14.1）

`tests/interop.rs` 的 9 个用例在提供官方二进制时全部通过（interop 最终完整运行 `9 passed; 0 failed; finished in 15.29s`；本机复跑 5.40s，耗时取决于官方客户端随机端口切换时机）：

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop -- --ignored --nocapture
```

| 测试名 | 服务端 → 客户端 | 覆盖 | 结果 |
| --- | --- | --- | --- |
| `default_quic_rust_server_official_client` | Rust → 官方 | TCP 128 KiB、UDP 32 B/3000 B、官方 speedtest | 通过 |
| `default_quic_official_server_rust_client` | 官方 → Rust | TCP 128 KiB、UDP 32 B/3000 B、Rust speedtest | 通过 |
| `salamander_rust_server_official_client` | Rust → 官方 | TCP、UDP 32 B/3000 B、官方 speedtest | 通过 |
| `salamander_official_server_rust_client` | 官方 → Rust | TCP、UDP 32 B/3000 B、Rust speedtest | 通过 |
| `gecko_rust_server_official_client` | Rust → 官方 | TCP、UDP 32 B/3000 B（`minPacketSize: 512`、`maxPacketSize: 1200`） | 通过 |
| `gecko_official_server_rust_client` | 官方 → Rust | TCP、UDP 32 B/3000 B（同上） | 通过 |
| `ech_rust_client_official_server` | 官方 ECH 服务端 → Rust 客户端 | 负向 ECH 拒绝、内联 base64 ping、官方 `ech.pem` ping、TCP、UDP、speedtest | 通过 |
| `port_hopping_rust_client_official_server` | 官方服务端 → Rust 客户端（netns） | 跳前 TCP/UDP、跨跳后 TCP 64 KiB/UDP 3000 B、iptables 计数 | 通过 |
| `port_hopping_official_client_rust_server` | Rust 服务端 → 官方客户端（netns） | 同上 | 通过 |

汇总（`v0.3.0` 实测；固定带宽为 v0.2.0 手工记录，未在 v0.3.0 自动化回归）：

| 客户端 → 服务端 | 默认 QUIC | Salamander | Gecko | 端口跳跃 | 客户端 ECH | 固定带宽（v0.2.0） |
| --- | --- | --- | --- | --- | --- | --- |
| Rust → Rust | 通过 | 通过 | 通过 | 通过（`features.rs`） | 不适用（无服务端 ECH） | 通过 |
| Rust → 官方 | 通过 | 通过 | 通过 | 通过 | 通过（官方 ECH 服务端） | 通过 |
| 官方 → Rust | 通过 | 通过 | 通过 | 通过 | 不支持（Rust 服务端无 ECH） | 通过 |

补充说明：

- **官方客户端初始端口**：官方客户端在端口并集中随机选择初始端口，之后每 5s 随机选择（可能重复当前端口，但仍更换本地源端口）；Rust 客户端固定使用第一个端口，之后保证切换到不同端口。端口跳跃用例在 netns 内用 `iptables -t nat -A OUTPUT -p udp --dport 20000:20002 -j REDIRECT --to-ports <server_port>`（外加三条逐端口计数规则）验证，服务端始终单端口监听；Rust 客户端约 5.1s 观测到端口切换，官方客户端 5–15s 不等，测试轮询上限 30s。
- **ECH**：证书 SAN 同时包含真实域名 `inner.example.com` 与公开域名 `public.example.com`；客户端 `tls.sni: inner.example.com`、`tls.ca` 指向该证书。不匹配的 ECH 配置下 `ping` 非零退出并报 `ServerRejectedEncryptedClientHello`（rustls 错误中包含服务端 retry config），未回退明文 SNI；`tls.insecure: true` 同样不能绕过（单独实测）。自动化测试覆盖内联 base64 与官方 `ech.pem` 文件路径两种形式。Rust 服务端配置 `ech` 会报 `unsupported field ech`，因此矩阵不含 Rust 服务端 ECH。
- **官方客户端 ChromeParrot 例外**：官方客户端设置 `quic.disableChromeParrot: true` 时不声明 QUIC DATAGRAM 能力，Rust 服务端返回 UDP 不可用（TCP 正常）；互通测试均使用默认 ChromeParrot，UDP 正常。原因见[初期调查](feasibility.md)。
- **未覆盖组合**：Rust 服务端 ECH、官方客户端 ECH、ECH 与 Gecko/端口跳跃组合、官方客户端与 Rust 服务端的 Gecko + 端口跳跃组合、官方服务端内置 `listen: :20000-50000` 端口范围、`disableChromeParrot: true` 组合。**已验证**：Rust 客户端（Gecko + 端口段）→ 官方服务端，在 netns iptables `REDIRECT` 下跳前/跳后 TCP 通过（lead 手工验证；未纳入 `tests/interop.rs`）。
- **跳过/失败行为**：`HYSTERIA_OFFICIAL` 未设置或为空时，每个互通用例打印 `SKIP <test>: ...` 并返回成功；指向不存在/不可执行文件时明确报错。端口跳跃用例需要 `unshare -Urn`、`ip`、`iptables`，缺失时 preflight 明确失败，不会回退到宿主网络。
- **环境说明**：本机 `/tmp/hysteria-official` 构建时未带 ldflags，`version` 显示 `Unknown`，无法从二进制断言版本号，只能按来源视为 v2.14.1；互通结果仅适用于该实测二进制与上述配置组合。

### 透明代理测试

`tests/transparent.rs` 在 `unshare -Urn` 创建的私有 netns 中运行，每个用例使用独立 veth 对、第二个 netns 和 iptables/ip6tables 规则，结束后清理；不触碰宿主网络。本机实测 **6 passed**（IPv4 3 个 + IPv6 3 个；另有 1 个 ignored 辅助函数），耗时约 2.3s：

```sh
cargo test --release --locked --test transparent -- --nocapture
```

- TCP TProxy IPv6 用例还验证了 `[::]:15001` 双栈监听可接受 IPv4-mapped 流量；UDP TProxy `[::]:15003` 仅 IPv6。
- 无 `unshare`/veth/TPROXY/REDIRECT 目标时自动 `skipping ...`；IPv6 用例额外要求 `ip6tables` 与 IPv6 地址配置。
- 5 个单元测试（`sockaddr` v4/v6 解析、截断/未知 family 拒绝、`cmsg` 原始目标、忽略无关 `cmsg`、IPv4-mapped 归一化）计入库单元测试。

### ACME 测试

`tests/acme.rs` 共 11 个用例：8 个配置/校验测试（不联网）与 3 个 Pebble 端到端测试（自动检测 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble test 目录；不存在时跳过）。本机实测：

```sh
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
# 11 passed; 0 failed（约 10.4s，默认并行；HTTP-01 always-valid、HTTP-01 真实校验 + 缓存复用、TLS-ALPN-01 真实校验）
```

- Pebble 测试在进程内通过异步互斥锁串行，避免并行分配端口冲突；每个测试使用独立临时目录、Pebble 配置、日志与缓存目录，结束时清理子进程。修复前并行运行曾因端口碰撞失败；修复后默认并行稳定通过。
- Pebble 要求 ACME 请求带 `User-Agent`，测试已处理。
- 真实校验测试使用 IP 标识符 `127.0.0.1`，Pebble VA 直接拨号，不依赖 DNS；`localhost` 的真实 HTTP-01 与 TLS-ALPN-01 另行手工验证通过。
- 缓存复用测试第二次启动服务端后等待 250ms 再连接，并断言 Pebble 订单数不增加。
- lead 手工验证：Rust 服务端经 Pebble HTTP-01 获取证书，QUIC 客户端连接并 `speedtest` 成功。
- `check --server` 不联网、不绑定端口；测试覆盖 `acme` 与 `tls.cert`/`tls.key` 互斥、非法字段、`caFile`/`insecure`、端口占用与不可达 CA 启动行为。

### 本地弱网实验

运行 `cargo test --release --locked --test network -- --ignored --nocapture`。[测试代码](../tests/network.rs)使用用户态 UDP 中继，在两个方向分别加入一半的目标延迟，按固定种子随机丢包。Rust 双端每组新建连接，上下行目标均为 8 Mbps，各传输 1,000,000 字节。下表为 v0.2.0 的一次发布构建实测（保留作历史记录），单位 Mbps，各单元格按下载 / 上传排列。

| 附加往返时延 | 0% 丢包 | 1% 丢包 | 5% 丢包 |
| --- | --- | --- | --- |
| 20 ms | 8.01 / 7.81 | 7.99 / 7.83 | 7.95 / 7.68 |
| 100 ms | 8.00 / 7.25 | 8.00 / 7.24 | 7.21 / 6.74 |
| 250 ms | 7.99 / 6.39 | 7.74 / 6.31 | 4.54 / 5.34 |

> **v0.3.0 说明**：上表 250 ms/5% 的 4.54 是尾部/控制包丢失导致的坏样本；v0.3.0 基线（改动前）250 ms/5% 约 6.51/5.36 Mbps，本次也偶发过 3.30 Mbps 的单次坏样本。官方在 250 ms/5% 同样有 5.25–8.69 Mbps 的方差。v0.3.0 的最终数据见下方「v0.3.0 弱网对照」。

#### v0.3.0 弱网对照

环境与条件：回环用户态 UDP 中继（固定 FIFO 延迟 + 独立丢包，不含公网抖动/乱序/突发/带宽瓶颈）；1 MB/方向、8 Mbps；每格新建连接。默认单次矩阵约 28s；多重复与 4 MB 稳态另计。下载均为客户端观测；官方 `speedtest` 上传为服务端观测，Rust CLI 上传为客户端观测；`tests/network.rs` 同时输出 `upload_server_mbps`（服务端口径）供严格同口径比较。

**Rust 双端（1 MB；均值，Mbps；下载 / 上传(client) / 上传(server)）**

| 附加往返时延 | 0% 丢包 | 1% 丢包 | 5% 丢包 |
| --- | --- | --- | --- |
| 20 ms | 7.99 / 7.81 / 7.82 (n=3) | 7.99 / 7.82 / 7.82 (n=3) | 7.95 / 7.55 / 7.36 (n=5) |
| 100 ms | 8.00 / 7.24 / 7.26 (n=3) | 7.99 / 7.25 / 7.26 (n=3) | 7.24 / 6.38 / 6.39 (n=5) |
| 250 ms | 8.00 / 6.37 / 6.38 (n=3) | 7.76 / 6.02 / 6.03 (n=3) | 6.52 / 5.15 / 4.87 (n=5) |

**官方 v2.14.1 双端（1 MB；均值，Mbps；下载 / 上传(server)）**

| 附加往返时延 | 0% 丢包 | 1% 丢包 | 5% 丢包 |
| --- | --- | --- | --- |
| 20 ms | 7.90 / 7.78 (n=2) | 7.89 / 7.75 (n=3) | 7.85 / 7.52 (n=5) |
| 100 ms | 7.88 / 7.19 (n=2) | 7.45 / 6.87 (n=3) | 7.19 / 6.45 (n=5) |
| 250 ms | 7.91 / 6.34 (n=2) | 7.04 / 5.62 (n=3) | 6.47 / 5.09 (n=5) |

- 官方 250 ms/5% 下载范围 5.25–8.69 Mbps（含一次 8.69 的过冲：早期丢包样本放大 pacing rate）；Rust 250 ms/5% 下载范围 6.49–6.56 Mbps，更稳定。官方 250 ms/5% 上传均值 5.09 Mbps（2 次全表样本为 4.98/4.02 Mbps），Rust 为 4.87 Mbps（server 口径，5 次均值）。
- 单次默认矩阵（Rust，下载 / 上传(client)，Mbps）：20 ms 8.00/7.82、8.00/7.82、7.98/7.71；100 ms 8.00/7.24、8.00/7.24、6.78/6.63；250 ms 7.99/6.37、7.75/6.03、6.51/5.34。
- 改动前基线（3 次均值）：250 ms/5% 6.51/5.36、100 ms/5% 7.18/6.62、250 ms/1% 7.75/6.03。v0.2.0 表中的 4.54 属于尾部/控制包丢失的坏样本；本次 250 ms/5% 也偶发过 3.30 的单次坏样本。改动后 8 Mbps 行为与基线统计一致，未显著抬高 250 ms/5%。

**4 MB 稳态（5% 丢包，n=3 均值，Mbps；下载 / 上传(server)）**

| 附加往返时延 | Rust 双端 | 官方双端 |
| --- | --- | --- |
| 100 ms | 7.52（7.02–7.82）/ 7.63 | 7.73（7.56–7.88）/ 7.53 |
| 250 ms | 7.31（7.15–7.43）/ 7.12 | 7.50（7.41–7.62）/ 6.96 |

Rust 线速包数更少（约 3100–3140 包 vs 官方约 4400–4550 包，MTU 探测更大），丢包数也更少（约 150 vs 约 210）。

**交叉互通（1 MB，5% 丢包，单次，Mbps；下载 / 上传）**：官方服务端 + Rust 客户端 100 ms 6.64/6.67、250 ms 6.17/5.43；Rust 服务端 + 官方客户端 100 ms 7.20/6.92、250 ms 5.57/5.31。四组均成功，与同实现结果同量级。

**自适应模式**（`--bandwidth auto`，1 MB）：rust/rust、official/official、official→rust、rust→official 在 20/100 ms × 0/1% 均成功；例如 100 ms/1%：rust 13.04/10.10、official 12.57/11.08、official→rust 12.89/10.20、rust→official 11.08/10.97（Mbps，下载 / 上传）。

**改动摘要（`src/bandwidth.rs`）**

- 取消固定 256 MiB cwnd 上限（与 Go Brutal 无上限一致；旧上限会把 10 Gbps/250 ms 的约 625 MB 窗口截到 256 MiB ≈ 4.3 Gbps），保留 10×MTU 下限；新增高码率窗口单测。
- 固化 pacing 分块为 8192 字节（约 7 个 1200 B 包，接近 Go pacer 的 10 包突发）；250 ms/5% 1 MB×5 次实测中 8 KiB 均值 6.60，优于 1.2/2/4/16/32/64 KiB。
- `Pacer::reserve` 拆出可测试的 `Clock::reserve_at`（行为不变）；qlog `pacing_rate` 反映丢包补偿后的线速；窗口/补偿算法（2×rate×RTT、5 秒 5 槽、0.8 clamp、50 包最小样本）与 Go Brutal 一致，未改默认行为。
- 新增 6 个带宽单元测试（补偿阈值/clamp/禁用、高码率窗口与下限、pacer 调度与 1 MB 用时、空闲后 reserve、rate=0 无 pacer），原 2 个保留。
- 默认行为变化仅限高码率（窗口 >256 MiB，约 >4.1 Gbps@250 ms）不再被截断；8 Mbps 及常见码率行为不变。

结论与原因：

- 1 MB @ 250 ms/5% 的吞吐下降主因不是窗口或限速：调试显示窗口约 515 KB、在途峰值约 270 KB，从未撞窗；4 MB 稳态可达约 7.3/7.1 Mbps。
- 短传输下降来自尾部丢包恢复（约 1.5 RTT，250 ms 下 0.25–0.4 s）和请求/ack 等小控制包丢失触发 PTO（实测 250 ms 下 ack 阶段 0.25 s → 0.78–0.91 s）；官方同样受影响且方差更大。剩余差距是 QUIC 尾部/控制包恢复的固有开销与短传输方差，应用层 Pacer/窗口无法消除；未发现可显著提升 1 MB@250 ms/5% 且不违背 8 Mbps 语义的改动。
- 实验未覆盖真实公网、长时间运行、CPU/内存或与 Go 版本的逐包对比；结果只代表本机回环条件。

复验命令：

```sh
# Rust 双端默认矩阵（约 28s）
cargo test --release --locked --test network -- --ignored --nocapture

# 5% 丢包 5 次重复 / 4MB 稳态
NET_RTTS=20,100,250 NET_LOSSES=5 NET_REPEATS=5 cargo test --release --locked --test network -- --ignored --nocapture
NET_LEN=4000000 NET_RTTS=250 NET_LOSSES=5 NET_REPEATS=3 cargo test --release --locked --test network -- --ignored --nocapture

# 官方对照 / 交叉互通 / 自适应（需要官方二进制）
python3 scripts/bench_weak_network.py --targets official --rtts 20,100,250 --losses 0,1,5 --repeats 5
python3 scripts/bench_weak_network.py --pairs official:rust,rust:official --rtts 100,250 --losses 5
python3 scripts/bench_weak_network.py --bandwidth auto --rtts 20,100 --losses 0,1
```

## 已知差异与限制

- **服务端 ECH**：Rust 服务端未实现 ECH 终止，配置 `ech` 会报 `unsupported field ech`；Rust 客户端可与官方 ECH 服务端互通。
- **ECH 轮换**：当前客户端不会自动使用服务端返回的 retry config；密钥轮换后需重新分发 `tls.ech`。fail-closed，`tls.insecure` 不能绕过。
- **官方 ChromeParrot**：官方客户端关闭 ChromeParrot 后不声明 QUIC DATAGRAM，Rust 服务端返回 UDP 不可用（见[初期调查](feasibility.md)）。
- **端口跳跃服务端**：Rust 服务端只监听单地址，不内置端口范围或自动防火墙；官方服务端的内置 `listen: :20000-50000` 未纳入本次互通矩阵。
- **透明代理**：仅 Linux；不自动配置 iptables/nftables/策略路由；`[::]:port` 对 TCP 双栈、对 UDP TProxy 仅 IPv6；不实现 TUN；UDP TProxy 单包上限 4096 字节；未与端口跳跃/Gecko/ECH 组合验证。
- **ACME**：仅 HTTP-01/TLS-ALPN-01；不支持 DNS-01、通配符、ZeroSSL(EAB)；与静态证书互斥；单证书。Rust 服务端不支持 ECH 终止，因此 ACME 与 ECH 终止无法在 Rust 服务端组合；客户端 ECH 针对官方 ECH 服务端验证。
- **Geo**：不自动下载/更新数据文件；只支持 legacy ACL，无表达式 ACL、出站列表、协议嗅探或自定义 DNS；`geoip:`/`geosite:` 与 IP 重写互斥。
- **Brutal**：未逐字节复现官方包级调度；1 MB 短传输方差大；高码率下已移除 256 MiB cwnd 上限，但未做 10 Gbps 级别实测。
- **平台**：完整功能验证仅在 Linux x86_64；macOS/Windows 只参与编译与发布矩阵；TProxy/Redirect 仅 Linux。
