# 更新日志

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。完整功能对照、限制与实测记录见[兼容性记录](docs/zh/reference/compatibility.md)。

## [Unreleased]

### 文档

- 重写双语 README：[README.md](README.md)（English，默认）与 [README.zh-CN.md](README.zh-CN.md)（简体中文），精简为项目入口页；配置字段、CLI、限制、测试与发布细节统一指向文档站。
- 文档站改用 VitePress 双语站点（English 默认 / 简体中文），布局参考 [Hysteria 官方文档](https://v2.hysteria.network/)（首页特性卡片与链接、Getting Started / Advanced / Reference 侧边栏），通过 GitHub Pages 发布：<https://kaecho.github.io/Hysteria-R/>。新增安装、快速开始、示例配置、部署服务端、配置客户端教程；现有专题文档整理为进阶指南与参考文档并补齐英文版本；新增 [`.github/workflows/docs.yml`](.github/workflows/docs.yml) 自动构建与部署（PR 仅构建校验）。

## [0.4.2] - 2027-01-02

本版本在 v0.4.1 基础上对齐官方 Hysteria [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2) 的行为修复：服务端关闭/重启时通知已连接客户端、BBR 在“只发 ACK”时保持 STARTUP、ChromeParrot 客户端不再发送 ECN 标记，并补充 Mimic + 分享链接回归测试。官方 v2.14.2 中其余修复（每包内存分配、本地 IP 变化后的 `sendmsg: invalid argument`）属于 2.14.0 引入的 Go/quic-go 回归，Hysteria-R 使用 Quinn/rustls，不存在对应代码路径；Go 依赖与 quic-go 版本更新也不适用于本仓库。

### 修复

- **服务端关闭通知客户端**：新增 `Server::run_with_shutdown`（`Server::run` 保持原语义）；CLI 收到 SIGINT/SIGTERM 后停止接受新连接、向所有已连接客户端发送 QUIC `CONNECTION_CLOSE`（HTTP/3 `NO_ERROR` 0x100），等待会话结束与连接排空（上限 2s）后再清理 Mimic/Realm/防火墙，并记录与上游一致的 `server stopped` 日志。客户端可立即重连，不再等待 30s 空闲超时。见 `src/server.rs`、`src/main.rs`、`tests/shutdown.rs`。
- **BBR ACK-only STARTUP 修复（上游 #1764）**：`vendor/quinn-proto` 的 `Controller::on_sent` 增加 `ack_eliciting` 参数；Hysteria-R BBR 按上游 v2.14.2 记录最近两轮 ACK-only/ACK-eliciting 发送计数，在 `maybe_app_limited` 中识别“以接收为主、只发 ACK”的场景，避免 STARTUP 在 ACK 速率处提前结束导致下载后上传起步慢；ACK-only 报文不再计入 BBR 的 `bytes_in_flight`。新增 3 个移植自上游 `bbr_startup_test.go` 的测试（ACK 流保持 STARTUP、满带宽退出、丢包退出）。
- **ChromeParrot 不再发送 ECN 标记**：`vendor/quinn-proto` 中 ChromeParrot 客户端连接（含路径迁移后）禁用出站 ECN（`sending_ecn = false`），与上游 v2.14.2 / quic-go v0.67.0 一致；`disableChromeParrot: true` 的普通客户端仍发送 ECT(0)。新增库单元测试（通过记录 `Transmit.ecn` 验证实际出站标记）与 vendored quinn-proto 测试。
- **Mimic + 分享链接**：确认 `Client::new` 在启动 Mimic 前完成 `hysteria2://`/`hy2://` 展开（`normalize`），覆盖上游 #1768 对应场景；新增 `tests/mimic.rs::client_starts_mimic_with_share_uri_server` 与配置测试（`hysteria2:4443` 等主机名不被误判为 URI、URI 重复 normalize 保持主机/端口）。
- **测试修复**：`tests/interop_v04.rs::start_rust_server` 改为精确匹配 `server up and running`，避免在启用 masquerade 监听时误取 `masquerade HTTP server up and running` 的地址（v0.4.1 日志对齐后遗留的测试解析问题）。

### 变更

- `Cargo.toml`/`Cargo.lock` 版本升至 `0.4.2`；无新增依赖。
- 兼容性基准更新为官方 `app/v2.14.2`（commit `a9dfca7`）；README、兼容性记录与专题文档同步更新。

### 测试与验证

- `cargo test --release --locked` 全量 **557 passed + 37 ignored**（0 failed；本机未设置 `HYSTERIA_OFFICIAL`/`PEBBLE_BIN`）：库单元测试 334 + 1 ignored（含新增 BBR 3、ChromeParrot ECN 1、配置 1）、`shutdown.rs` 2、`mimic.rs` 3、`config_compat` 12、`chrome_parrot` 5 + 4 ignored、`loopback` 15、`commands` 13、`outbound` 16、`realm` 10 + 3 ignored、`sniff` 8、`transparent` 16 + 1 helper、`tun` 6 + 1 helper、`interop_netops` 3 + 7 ignored、`interop_ech` 4、`ech` 11、`acme` 15、`acme_dns` 6 等；`cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo build --release --locked` 通过；`vendor/quinn-proto` 328 tests + 3 doc-tests 通过。
- 官方 v2.14.2 互通（本机从 `app/v2.14.2` 构建的 `/tmp/hysteria-official-v2.14.2`）：`interop` 9/9、`interop_ech` 4/4、`ech` 11/11、`chrome_parrot` 官方 4/4、`realm` 官方 3/3、`interop_netops` 7/7、`interop_v04` 8/8（7 官方 + 1 helper；ACME+ECH 因未安装 Pebble 按预期跳过）均通过。
- 关闭通知实测：库级用例中客户端在服务端触发关闭后约 0.1ms 观察到连接关闭、服务端约 83ms 完成排空；同地址重启后原 `Client` 约 3–10ms 完成重连；CLI SIGTERM 用例客户端约 1.6ms 观察到关闭、服务端正常退出并输出 `received signal, shutting down gracefully` 与 `server stopped`。

## [0.4.1] - 2027-01-01

本版本为兼容性与稳定性修复版本，在 v0.4.0 基础上修复与官方 Hysteria v2.14.1 的配置兼容、日志格式、ChromeParrot 接收窗口、流重组 gap 上限与 Realm 客户端日志地址问题；兼容性基准仍为官方 [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)。

### 修复

- **配置兼容官方 v2.14.1**：`sniff` 开关保持官方字段 `sniff.enable`（不是 `enabled`；`mimic.enabled`、`realm.portMapping.enabled` 仍为 `enabled`）；严格解析现在对未知字段给出字段路径与相近字段提示（如 `sniff.enabled` → `did you mean sniff.enable?`），且不回显配置值。补齐官方类型选择器大小写不敏感与别名（`auth.type` 的 `cmd`/`https`、`obfs.type` 空→`plain`、`congestion`/`sniGuard` 等）、`0`/YAML `null` 按上游默认值处理、`hopInterval` 仅要求 ≥5s、`sniff.timeout` 1ms–24h、URI `obfs=plain` 无需 `obfs-password` 等差异。新增 `tests/config_compat.rs`（12 项）与官方全字段夹具，字段对照见 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md#官方-v2142-配置字段兼容矩阵)。
- **日志对齐官方 Hysteria（zap）**：`console` 为 `RFC3339 本地时间<TAB>彩色大写级别<TAB>消息<TAB>带空格 JSON 字段`，`json` 为紧凑 JSON（`level`、epoch 毫秒浮点 `time`、`msg`、字段）；新增 `FATAL` 与顶层错误日志；补齐 `client mode`、`connected to server`、监听器、`server mode`、`server up and running`、`realm registered`、`client connected`/`client disconnected`、TCP/UDP/代理/Realm 事件等官方消息与字段；移除旧裸 `server ready`/`client ready`/`TUN listening on` 行，测试与脚本改为解析结构化字段。详见 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md)。
- **ChromeParrot 接收窗口**：传输参数仍通告 Chrome 固定初始窗口（6,291,456 / 15,728,640 字节），本地有效窗口改为 `max(配置 max, Chrome 初始值)`，并按读取进度通过 `MAX_DATA`/`MAX_STREAM_DATA` 放大（对齐 quic-go 的 `max(config, initial)` 自动调优上限）；流控更新阈值同时考虑已通告初始信用，避免大窗口配置下对端先耗尽初始额度而卡住。
- **流重组 gap 上限**：quinn-proto 流重组上限从 1,024 提升到 20,000（对齐 quic-go `MaxStreamFrameSorterGaps`），同时保留小分片洪泛的 1,024 防护；修复高丢包/高 BDP 路径（如 Realm + 高延迟链路）上 Hysteria-R 客户端因 `too many gaps in stream buffer` 主动断连、反复重连导致下载崩溃的问题。仅当真实 gap 数超过上限时才关闭连接。
- **Realm 客户端日志地址**：`connected to server` 对双栈 Realm socket 的 IPv4 对端输出 `1.2.3.4:port`（不再显示 `[::ffff:1.2.3.4]:port`），与官方一致。

### 变更

- `Cargo.toml`/`Cargo.lock` 版本升至 `0.4.1`；无新增依赖。
- 日志格式改为与官方 Hysteria（zap）一致，并移除旧的裸 `server ready`/`client ready`/`TUN listening on` 行；依赖这些旧行的脚本需改为读取结构化字段（`server up and running` 的 `listen`、各监听器的 `addr`/`interface` 等，见 [README](README.zh-CN.md) 与 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md)）。

### 测试与验证

- `cargo test --release --locked` 全量 **549 passed + 37 ignored**（0 failed；本机未设置 `HYSTERIA_OFFICIAL`/`PEBBLE_BIN`，官方互通与 Pebble 用例按预期跳过）：库单元测试 329 + 1 ignored、新增 `tests/config_compat.rs` 12、`tests/chrome_parrot.rs` 5 + 4 ignored、`loopback` 15、`commands` 13、`outbound` 16、`realm` 10 + 3 ignored、`sniff` 8、`transparent` 16 + 1 helper、`tun` 6 + 1 helper 等全部通过。
- `cargo build --release --locked --bin hysteria-r`、`cargo fmt --check`、`scripts/test_release_tooling.py` 通过；`vendor/quinn-proto` 327 tests 通过（31 个 assembler 用例，含 20,000 gap 上限/小分片防护/连续分片合并）。
- 真实链路与日志/配置核对、官方 v2.14.1 对照数据见 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md)。

## [0.4.0] - 2027-01-01

本版本在 v0.3.0 之上补齐 TUN、Realms、服务端 ECH、Mimic、ChromeParrot、BBR 三档与 Brutal 调优、表达式 ACL/出站/DNS/嗅探、masquerade 反向代理、SNI Guard/证书热更新、socket 选项、ACME DNS-01/ZeroSSL/EAB、服务端端口段与自动防火墙、TProxy 自动防火墙/UDP 双栈，以及更完整的 CLI、跨平台 CI 与发布工程。兼容性基准仍为官方 Hysteria [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)。

### 新增

- **TUN 模式**：客户端 `tun` 段（`name`、`mtu`、`timeout`、`address`、`route`）创建虚拟网卡，用户态 TCP/UDP 协议栈接入 Hysteria，ICMP echo 本地回复；Linux 完整支持（`ip` 配置地址/MTU/策略路由表 2022 与优先级 9000/9001、冲突检测、遗留规则清理、退出清理），macOS 实验性（`ifconfig`/`route`，未在 CI 验证），Windows 仅 IPv4/手动路由。见 [docs/zh/guides/tun.md](docs/zh/guides/tun.md)。
- **Realms**：客户端 `server` 与服务端 `listen` 支持 `realm://`（HTTPS）与 `realm+http://` rendezvous URI；实现 rendezvous 客户端/服务端运行时（注册、心跳、SSE 事件、connect、重注册）、STUN 发现、`HYRLMv1` 打洞、`lport`、`ipMode`（v4/v6/dual）、NAT-PMP/PCP/UPnP 端口映射（尽力而为）；Rust 双端与官方 v2.14.1 双向互通（含 Salamander）。见 [docs/zh/guides/realm.md](docs/zh/guides/realm.md)。
- **服务端 ECH 终止**：`ech.keyPath` 加载 `ECH KEYS`，通过 vendored rustls 补丁在 QUIC/TLS 1.3 上解密 ClientHelloInner、写入接受确认、拒绝时返回 retry configs；支持多密钥/轮换；`hysteria-r ech` 生成与官方 `hysteria ech` 兼容的密钥文件；客户端 `tls.ech` 支持内联 base64/base64 文件/`ech.pem`，被拒时用 retry configs 自动重试一次；支持 ACME+ECH、ChromeParrot+ECH、官方客户端/服务端双向互通。见 [docs/zh/guides/ech.md](docs/zh/guides/ech.md)。
- **Mimic 集成**：`mimic.{enabled,interface,xdpMode,path,extraArgs}`；按客户端/服务端地址生成过滤器，启动/等待/复用/停止外部 `mimic` 进程；仅 Linux；与端口跳跃、Realms、服务端端口范围互斥。见 [docs/zh/guides/mimic.md](docs/zh/guides/mimic.md)。
- **ChromeParrot**：客户端默认启用 Chrome 形状的 QUIC 传输参数（30s idle、1472 payload、Chrome 窗口/流数、version_information、google_connection_options、GREASE 参数、随机顺序）、零长度 SCID、1250 字节 Initial、包号从 1 开始、CRYPTO chaos 保护，以及 Chrome ClientHello（密码套件/组/签名算法/key_share/ALPS/trust_anchors/compress_certificate/ECH 或 GREASE ECH）；`quic.disableChromeParrot: true` 回退普通 Quinn/rustls；与官方 v2.14.1 结构对齐并附 fixtures/对比工具。见 [docs/zh/guides/chrome-parrot.md](docs/zh/guides/chrome-parrot.md)。
- **BBR 三档与 Brutal 调优**：`congestion.bbrProfile: standard`（默认）/`conservative`/`aggressive`，实现 profile 感知的 BBR 控制器（增益、startup RTT、overshoot 检测、ACK 聚合等）；固定速率控制器按包数采样 ACK rate（5×1s 槽、50 包最小样本、0.8 clamp）、无上限 cwnd（`2*bps*RTT/ackRate`，下限 10*MTU）、8192 字节 pacing 分块与令牌桶 pacer；`HYSTERIA_BBR_DEBUG`/`HYSTERIA_BRUTAL_DEBUG`；弱网基准数据见 [docs/zh/guides/bbr.md](docs/zh/guides/bbr.md)。
- **表达式 ACL 与出站管线**：`acl.rules`/`acl.rulesFile`（表达式规则与 `legacy`/`legacyFile` 片段）、`let`/`in`/`..`/可选链/`?:`/管道、`domain`/`suffix`/`cidr`/`geoip`/`geosite`/`legacy` matcher、`hijack` IP 重写、编译期检查与带来源定位的错误；`outbounds` 支持 `direct`（auto/4/6/46/64、bindIPv4/bindIPv6/bindDevice/fastOpen）、`socks5`（CONNECT+UDP ASSOCIATE+认证）、`http`（HTTP/HTTPS CONNECT+Basic 认证+insecure）；`resolver` 支持 system/udp/tcp/tls/https；`sniff` 支持 HTTP Host、TLS SNI 与 QUIC Initial SNI；Geo 数据自动下载（Loyalsoldier 默认 URL，可用 `HYSTERIA_GEOIP_URL`/`HYSTERIA_GEOSITE_URL` 覆盖）、按 `acl.geoUpdateInterval` 定时刷新、离线 `check` 不下载。见 [docs/zh/guides/acl.md](docs/zh/guides/acl.md)、[docs/zh/guides/geoip.md](docs/zh/guides/geoip.md)。
- **Masquerade 反向代理与 HTTP/HTTPS 监听**：`masquerade.type: proxy`（`url` 支持 HTTP/HTTPS/Unix socket、`rewriteHost`/`xForwarded`/`insecure`）、`listenHTTP`/`listenHTTPS`/`forceHTTPS`、`Alt-Svc`；HTTPS 监听复用静态热更新/ACME 证书与 SNI Guard。见 [docs/zh/guides/masq.md](docs/zh/guides/masq.md)。
- **SNI Guard 与静态证书热更新**：`tls.sniGuard: dns-san`（默认，空值等价）/`strict`/`disable`（YAML 键为 camelCase）；按证书 SAN 校验 SNI（通配符/IP/IPv4-mapped）；静态 `tls.cert`/`tls.key` 按 mtime 热更新，重载失败保留旧证书；ACME 与 `masquerade.listenHTTPS` 共用 Guard/resolver。见 [docs/zh/guides/tls.md](docs/zh/guides/tls.md)。
- **Socket 选项与认证**：`quic.sockopts.{bindInterface,fwmark,fdControlUnixSocket}`（Linux 客户端）、`quic.disableStatelessReset`（服务端，vendored quinn-proto endpoint 开关）、`auth.http.insecure`（跳过 HTTP 认证回调的 TLS 校验）、QUIC 窗口/流参数校验。见 [docs/zh/guides/network-options.md](docs/zh/guides/network-options.md)。
- **ACME 增强**：新增 DNS-01（通配符 + apex）、ZeroSSL 自动/显式 EAB、自定义 CA 的 EAB、`acme.dns` 提供商（Cloudflare/DuckDNS/Gandi/GoDaddy/Namecheap/Njalla/Porkbun/Vultr，以及 `webhook`/`exec` 扩展）、传播检查与调优键、`acme.dir` 协作式文件锁（多进程共享缓存/订单）、同步首次签发（`server ready` 时证书已可用）、`HYSTERIA_ACME_DIR`、legacy `disableHTTP`/`disableTLSALPN`/`altHTTPPort`/`altTLSALPNPort`、`HYSTERIA_ACME_ISSUE_TIMEOUT` 等。实现切换为 `instant-acme`，兼容旧 `rustls-acme` 缓存。见 [docs/zh/guides/acme.md](docs/zh/guides/acme.md)。
- **服务端端口段与自动防火墙**：`listen` 支持 `:20000-50000`、`[::]:20000-50000` 与逗号并集；绑定首个端口并自动安装 nftables（优先）或 iptables 重定向规则（通配绑定只匹配本地目的地址，覆盖 PREROUTING/OUTPUT，退出清理；`HYSTERIA_FIREWALL_BACKEND` 可强制后端）；官方服务端端口段双向互通。见 [docs/zh/guides/port-hopping.md](docs/zh/guides/port-hopping.md)。
- **透明代理增强**：`tcpTProxy`/`udpTProxy`/`tcpRedirect` 支持 `autoFirewall: true`（通配监听、Linux、自动策略路由 fwmark 0x1/表 100、排除私有/特殊地址与服务端地址/端口、清理与回滚）；UDP TProxy `[::]:port` 改为双栈（IPv6-only + IPv4 socket）；与 Gecko/ECH/端口跳跃组合验证；`interop_netops` 覆盖官方 ECH/Gecko+端口段+透明代理。见 [docs/zh/guides/transparent.md](docs/zh/guides/transparent.md)。
- **代理增强（超出上游）**：本地 HTTP 代理支持 HTTP/2（h2c prior knowledge）、HTTP/1.1 Upgrade（101 双向桥接，含提前数据）、HTTP/2 extended CONNECT（仅 `websocket` 映射为 HTTP/1.1 Upgrade）、h2 407 后连接复用、h2 多路复用；SOCKS5 BIND/FRAG 保持与上游一致的不支持/忽略。见 [README](README.zh-CN.md) 与 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md)。
- **CLI**：新增 `ech`、`acl translate`、`acl test`、`check-update`、`ping [ADDRESS]`（TCP ping）、`speedtest --duration`（默认按时间 10 秒，`--data-size` 非零切按大小）、`cert --valid-for/--overwrite` 与示例 TLS 配置输出、`share --notext/--qr`、`client --qr`（deprecated）、`--log-level/--log-format`（`HYSTERIA_LOG_LEVEL`/`HYSTERIA_LOG_FORMAT`）与 `--disable-update-check`（`HYSTERIA_DISABLE_UPDATE_CHECK`）、配置搜索路径（`./config.yaml|yml`、`$HOME/.hysteria/`、`/etc/hysteria/`）。`ech`/`acl translate`/`acl test` 输出与官方逐字节一致（已测用例）；见 [CLI 参考](docs/zh/reference/cli.md)。
- **CI/CD 与发布**：CI 新增 macOS arm64/x86_64 与 Windows x86_64 完整测试 + `scripts/runtime_smoke.py` 运行时冒烟、Linux musl 静态构建（x86_64/aarch64，校验无 `PT_INTERP`）、`scripts/test_release_tooling.py` 自测、Docker 源码镜像与 `Dockerfile.release` 布局校验；Release 构建 7 个归档（Linux glibc/musl x86_64+aarch64、macOS x86_64+aarch64、Windows x86_64）+ `SHA256SUMS`，校验通过后推送多架构镜像 `ghcr.io/kaecho/hysteria-r`（`linux/amd64`、`linux/arm64`，稳定版更新 `latest`）；Makefile 新增 `test-tooling`、`runtime-smoke`、`package-musl`、`release-local-musl`、`verify-all`。
- **文档与示例**：重写 `README.md`；新增 [docs/zh/guides/tun.md](docs/zh/guides/tun.md)、[docs/zh/guides/realm.md](docs/zh/guides/realm.md)、[docs/zh/guides/acl.md](docs/zh/guides/acl.md)、[docs/zh/guides/masq.md](docs/zh/guides/masq.md)、[docs/zh/guides/chrome-parrot.md](docs/zh/guides/chrome-parrot.md)、[docs/zh/guides/mimic.md](docs/zh/guides/mimic.md)、[docs/zh/guides/bbr.md](docs/zh/guides/bbr.md)、[docs/zh/guides/tls.md](docs/zh/guides/tls.md)、[docs/zh/guides/network-options.md](docs/zh/guides/network-options.md)；更新 ECH/ACME/透明代理/端口跳跃/GeoIP/Gecko/兼容性/可行性文档；`examples/` 扩展至 24 个示例（TUN、Realms、ECH 服务端、Mimic、ChromeParrot、BBR、表达式 ACL、outbounds、masquerade、SNI Guard、服务端端口段、透明自动防火墙、ACME DNS-01 等）。

### 变更

- `Cargo.toml` 版本升至 `0.4.0`；新增依赖 `fs2`、`http-body`、`hickory-proto`、`instant-acme`、`qrcode`、`socket2`、`time`、`tun`、`netstack-smoltcp`、`x509-parser`，并为 `clap` 启用 `env`、`hyper-util` 启用 `server-auto`、`reqwest` 启用 `stream`/`http2`/`query`/`form`；`vendor/rustls` 增加服务端 ECH 与 Chrome ClientHello 补丁，`vendor/quinn-proto` 增加 ChromeParrot 传输参数/Initial 包与 `disableStatelessReset` 支持。
- `tls.sniGuard` 键改为 camelCase 的 `sniGuard`，默认值从“关闭”改为上游一致的 `dns-san`；无 SNI 连接在 `dns-san`/`strict` 下被拒绝（上游回退本机 IP）；自签回环示例显式 `sniGuard: disable`。
- 服务端 `listen` 不再接受主机名；支持端口范围/并集与 Realms URI；`mimic` 与端口范围/Realms 互斥。
- UDP TProxy `[::]:port` 从 IPv6-only 改为双栈；TCP TProxy/TCP Redirect 保持双栈。
- ACME 首次签发从异步改为在 `Server::bind` 内同步完成；实现从 `rustls-acme` 切换为 `instant-acme`，缓存布局兼容旧 `rustls-acme`。
- `speedtest` 默认行为从固定 10 MiB 改为按时间 10 秒；`--data-size` 非零切按大小；`cert` 默认 host 改为系统主机名（失败回退 localhost）；`ping` 支持可选地址参数；`--qr` 从 `client` 移至 `share --qr`（`client --qr` 保留并提示 deprecated）。
- `--log-level`/`--log-format` 全局生效（含 env 默认）；`server ready`/`client ready`/`TUN listening on ...` 保持裸 stderr 行。
- 本地 HTTP 代理由 hyper HTTP/1 改为 `hyper-util` auto（HTTP/1.1 + h2c prior knowledge），CONNECT/普通转发/认证行为保持兼容。
- CI Release 矩阵从 5 平台扩展为 7 目标（新增 Linux musl x86_64/aarch64），Linux glibc 基线保持 Ubuntu 24.04/glibc 2.39+；新增 GHCR 发布 job。

### 修复

- 官方客户端 `quic.disableChromeParrot: true` 时不声明 `max_datagram_frame_size` 导致 Rust 服务端 UDP 不可用的问题已修复：服务端按上游 `AssumePeerMaxDatagramFrameSize` 行为对未声明的对端假定 1200 字节上限；`interop_v04` 验证双向 TCP+UDP（默认与关闭 ChromeParrot）均通过。详见[兼容性记录](docs/zh/reference/compatibility.md)。
- `auth.http.insecure` 与 `quic.disableStatelessReset` 从仅解析字段改为实际生效（前者跳过 HTTP 认证回调 TLS 校验，后者由服务端 endpoint 关闭 stateless reset）。
- `acl translate`/`acl test` 与官方输出对齐（含 YAML scalar、IPv6 hijack、空输入、rulesFile/legacyFile、错误定位）；Geo 自动下载/刷新在 `check` 离线与 `server` 在线路径分离。
- 透明代理 UDP 双栈、`autoFirewall` 规则回滚/清理、服务端端口段在 nftables/iptables 两种后端下的重定向与清理。
- ACME 缓存复用、多进程共享订单/缓存锁、首次签发就绪时序（`server ready` 前证书已部署）与错误报告。
- 静态证书热更新在写入无效私钥/证书时保留旧证书并可自动恢复；SNI Guard 与 ACME/masquerade HTTPS 监听共用。
- 多项细节修复：`cert` 不覆盖已有文件、`ech` 拒绝覆盖（需 `--overwrite`）、`--config-id` 范围校验、日志 JSON 转义、QR 输出等。

### 测试与验证

- 全量测试 **528 passed + 37 ignored**（ignored = 库真实 Geo 数据 1、chrome_parrot 官方 4、interop 9、interop_netops 7、interop_v04 8、network 2、realm 官方 3、resolver 1、transparent helper 1、tun helper 1）；官方互通：interop 9/9、ech 11/11、interop_ech 4/4、chrome_parrot 官方 4/4、realm 官方 3/3、interop_netops 7/7、interop_v04 8/8；ACME Pebble 15 + 6、TUN 6 + 1、transparent 16 + 1、network 3 + 2。命令、矩阵与弱网数据详见[兼容性记录](docs/zh/reference/compatibility.md)。
- 新增测试集：`tests/tun.rs`（TUN 6 + 1 helper）、`tests/realm.rs`（10 + 3 官方）、`tests/ech.rs`（11）、`tests/interop_ech.rs`（4）、`tests/chrome_parrot.rs`（5 + 4 官方）、`tests/interop_v04.rs`（8 ignored：SNI Guard/热更新/masquerade/ChromeParrot 模式/ACME+ECH/TUN+官方）、`tests/acl_expr.rs`（19）、`tests/outbound.rs`（16）、`tests/resolver.rs`（9）、`tests/sniff.rs`（8）、`tests/masq.rs`（1）、`tests/mimic.rs`（2）、`tests/acme_dns.rs`（6）、`tests/commands.rs`（13）、`tests/ech_cli.rs`（5）、`tests/acl_cli.rs`（6）、`tests/proxy.rs`（21）等；`tests/transparent.rs` 扩展至 16 + 1 helper，`tests/interop_netops.rs` 3 + 7 ignored。
- 示例配置已用构建出的二进制逐个 `check`/`check --server` 验证；发布脚本自测与 Linux/musl 运行时冒烟通过（见 [开发、测试与发布](docs/zh/reference/development.md)）。

### 已知限制与未实现

- 代理：本地 HTTP 代理非 CONNECT `https://` 绝对 URI 不支持（需 CONNECT）；CONNECT 必须显式 `host:port`；HTTP/2 h2c/Upgrade/extended CONNECT 为超出上游的增强；SOCKS5 BIND/UDP 分片与上游一致地不支持/忽略；本地代理无 TLS/ALPN h2、无 HTTP/3；`masquerade.listenHTTPS` 仅 HTTP/1.1。
- 平台：完整功能验证主要在 Linux x86_64；macOS/Windows 运行时 CI 已在 v0.4.0 实际通过；透明代理仅 Linux；TUN macOS 实验性/Windows 仅 IPv4 手动路由；Mimic 仅 Linux 且未做真实端到端验证。
- Realms 仅 UDP 打洞、单对端、无中继回退，依赖外部 rendezvous/STUN，与端口跳跃/Mimic 互斥。
- ECH 仅 QUIC 端点、密钥不热重载、HRR 未自动化、ECH+Gecko 未验证；SNI-less 在 dns-san/strict 下被拒绝；ACME 单证书、通配符仅 DNS-01、无静态兜底、不支持 namedotcom；ACME+ECH 等组合端到端覆盖见兼容性记录。
- BBR/Brutal 非逐字节/逐包复现上游；短传输方差大；未重跑完整官方弱网对照与 10 Gbps 级测试。
- CLI 与上游存在细微差异（`ping` 无地址输出 `RTT`、`speedtest` 默认按时间、`cert` 默认 host 与 humantime、`check-update` 用 GitHub API、`acl test` 拒绝 port 0/空 host、日志 ready 行不受格式影响等）。
- GitHub Actions 的 macOS/Windows/musl 运行与 GHCR 首次发布尚未在 GitHub 实际执行；Linux glibc 产物要求 glibc 2.39+（旧发行版用 musl 静态产物）。

## [0.3.0] - 2026-12-31

本版本在 v0.2.0 的双端核心之上，补齐端口跳跃、Gecko 混淆、客户端 ECH、ACME 自动证书、Linux 透明代理与 GeoIP/GeoSite ACL，并加入完整 CI/CD 与跨平台发布流程。兼容性基准仍为官方 Hysteria [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)。

### 新增

- **端口跳跃**：客户端 `server` 支持 `host:port`、`host:20000-50000`、逗号并集与 IPv6；`transport.udp` 支持 `hopInterval`、`minHopInterval`、`maxHopInterval`（5s–3600s）。跳跃时绑定新本地 socket、保留旧 socket 接收在途回包，并以逻辑服务端地址交给 Quinn 完成路径迁移，已有连接/流/UDP 会话不中断。Rust 客户端 ↔ 官方服务端、官方客户端 ↔ Rust 服务端均互通；服务端需通过 iptables/nftables 将端口段重定向到监听端口。见 [docs/zh/guides/port-hopping.md](docs/zh/guides/port-hopping.md)。
- **Gecko 混淆**：客户端与服务端支持 `obfs.type: gecko` 与 `obfs.gecko.{password,minPacketSize,maxPacketSize}`（默认 512/1200，上限 2048）。在 Salamander 之上将 QUIC 长头部包拆分为 2–8 个随机填充分片，带 8s 重组 TTL、全局/按来源/单包大小限制与队列上限；短头部包原样通过。已与官方双向互通。见 [docs/zh/guides/gecko.md](docs/zh/guides/gecko.md)。
- **客户端 ECH**：`tls.ech` 支持内联 base64、base64 文件（单行或折行）与官方 `hysteria ech` 生成的 `ech.pem`（读取 `ECH CONFIGS` 块）；分享 URI 支持 `ech=`。Rust 客户端 → 官方 v2.14.1 ECH 服务端已通过 TCP/UDP、`ping` 与 `speedtest`；不匹配的 ECH 配置 fail-closed。**Rust 服务端不支持 ECH 终止**。见 [docs/zh/guides/ech.md](docs/zh/guides/ech.md)。
- **ACME 自动证书**：服务端新增 `acme` 配置，支持 HTTP-01 与 TLS-ALPN-01、Let's Encrypt / staging / 自定义 ACME directory、`dir` 缓存复用、`listenHost`、`http.altPort`/`tls.altPort`、`caFile`/`insecure`（私有 Pebble）。通过动态 resolver 交给 QUIC，后台自动续期；`check --server` 只做纯配置校验。已用 Pebble 端到端验证（含缓存复用）。不支持 DNS-01/通配符/ZeroSSL(EAB)。见 [docs/zh/guides/acme.md](docs/zh/guides/acme.md)。
- **Linux 透明代理**：新增 `tcpTProxy`、`udpTProxy`、`tcpRedirect` 入口，接入 `client` 运行流程。TCP TProxy 使用 `IP_TRANSPARENT` 与 `local_addr()`；UDP TProxy 使用 `IP_RECVORIGDSTADDR` 并按 `(源, 目标)` 建立会话与回包 socket；TCP Redirect 使用 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST`。`[::]:port` 对 TCP 双栈、对 UDP TProxy 为 IPv6-only；TCP 最多 128 并发流、UDP 最多 128 会话、UDP 单包上限 4096 字节。见 [docs/zh/guides/transparent.md](docs/zh/guides/transparent.md)。
- **ACL GeoIP / GeoSite**：`acl.geoip`、`acl.geosite` 加载 v2fly `geoip.dat`/`geosite.dat`（protobuf）；legacy 规则新增 `geoip:<code>`、`geosite:<name>[@attr...]`，支持协议/端口组合与多属性 AND；实现 `inverse_match`、IPv4-mapped 归一化、`Full`/`RootDomain`/`Plain`/`Regex` 匹配；`geoip:private` 在无数据库或数据库缺 `PRIVATE` 时回退内置私有网段。数据文件缺失/为空/损坏、未知代码/站点、非法正则均在启动/`check` 时报清晰错误。见 [docs/zh/guides/geoip.md](docs/zh/guides/geoip.md)。
- **弱网 / Brutal 调优**：固定速率控制器移除 256 MiB cwnd 上限、将应用层 pacing 分块固定为 8192 字节、`pacing_rate` 指标反映丢包补偿后的线速；`Pacer::reserve` 拆分为可测试的 `Clock::reserve_at`（行为不变）；新增 6 个单元测试。`tests/network.rs` 增加 `NET_RTTS`/`NET_LOSSES`/`NET_LEN`/`NET_REPEATS`/`NET_BW`/`NET_VERBOSE` 与 server 端上传口径、wire/pkt/drop 统计；新增 `scripts/bench_weak_network.py` 用于 Rust/官方对照。实测 1 MB@250 ms/5% Rust 下载约 6.5 Mbps（官方约 6.47），4 MB 稳态约 7.3/7.1 Mbps（官方 7.50/6.96）；短传输主要受尾部丢包/PTO 影响，默认 8 Mbps 行为与基线一致。数据见[兼容性记录](docs/zh/reference/compatibility.md#本地弱网基准v040)。
- **CI/CD 与发布**：新增 `.github/workflows/ci.yml`（fmt、clippy `-D warnings`、release 测试、Docker 构建与冒烟）、`.github/workflows/release.yml`（推送 `v*` tag 或手动触发，校验 tag 与 `Cargo.toml`/`Cargo.lock` 一致，5 平台构建、`SHA256SUMS`、发布 latest release、预发布不替换 latest）、`Dockerfile`、`.dockerignore`、`Makefile`、`scripts/`（打包、校验、发布元数据、弱网基准）与 `.github/dependabot.yml`。
- **文档与示例**：重写 `README.md`，新增 [docs/zh/guides/port-hopping.md](docs/zh/guides/port-hopping.md)、[docs/zh/guides/gecko.md](docs/zh/guides/gecko.md)、[docs/zh/guides/ech.md](docs/zh/guides/ech.md)、[docs/zh/guides/transparent.md](docs/zh/guides/transparent.md)、[docs/zh/guides/geoip.md](docs/zh/guides/geoip.md)、[docs/zh/guides/acme.md](docs/zh/guides/acme.md) 与本文件；更新 [docs/zh/reference/compatibility.md](docs/zh/reference/compatibility.md)、[docs/zh/reference/feasibility.md](docs/zh/reference/feasibility.md)；`examples/` 新增端口跳跃、Gecko（客户端/服务端）、ECH、TProxy、Redirect、GeoIP、ACME 示例。
- **测试**：新增 `tests/features.rs`（Gecko、端口跳跃）、`tests/acl_geo.rs`（GeoIP/GeoSite）、`tests/transparent.rs`（IPv4/IPv6 TProxy 与 Redirect，私有 netns 自动 skip）、`tests/acme.rs`（配置校验 + 可选 Pebble 端到端）、`tests/interop.rs`（官方 v2.14.1 互通，`#[ignore]`）；`src/geo.rs`、`src/hop.rs`、`src/transparent.rs`、`src/acme.rs` 等新增单元测试。

### 变更

- `Cargo.toml` 版本升至 `0.3.0`；新增依赖 `regex`、`libc`（仅 Linux）、`rustls-acme`、`tokio-rustls`、`futures-util`。
- 客户端配置新增 `tcpTProxy`、`udpTProxy`、`tcpRedirect`（显式 camelCase 字段名与上游一致）；`main.rs` 的 listener 校验允许仅配置透明代理入口。
- `Client::run` 接入透明代理监听；`Server::bind` 在启用 `acme` 时改用动态证书 resolver，未启用时行为不变；`tls.cert`/`tls.key` 与 `acme` 互斥。
- 传输层新增 `HopSocket` 与 `Gecko` 封装；`obfs` 与端口跳跃可叠加，已验证 Rust 客户端（Gecko + 端口段）→ 官方服务端在 netns iptables `REDIRECT` 下跳前/跳后 TCP 通过；官方客户端组合未纳入自动化测试。
- `check` 现在同时校验 ECHConfigList、Geo 数据文件与 ACME 配置；`share` 可输出 `ech` 参数。
- `README` 从 v0.2.0 的单页说明扩展为完整用户文档；`docs/zh/reference/compatibility.md` 更新至 0.3.0 并保留历史测试记录。

### 修复

- `tls.ech` 文件路径此前逐行解码 base64，无法读取官方 `ech.pem` 中折行的 `ECH CONFIGS` 块；现支持 PEM 块、折行 base64 文件与内联 base64。
- `tcpTProxy`/`udpTProxy` 字段名与上游不一致（serde 自动转换得到 `tcpTproxy`/`udpTproxy`）；现显式重命名为 `tcpTProxy`/`udpTProxy`。
- 仅配置透明代理入口时 `client` 误报 `no listeners configured`；已放宽 listener 校验。
- 固定速率窗口上限在 10 Gbps/250 ms 等高带宽时限制吞吐（256 MiB 上限）；已移除，与 Go Brutal 的无上限行为对齐。

### 测试与验证

- `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --release --locked` 通过：共 138 个测试，**126 passed + 12 ignored**（ignored = 官方互通 9、弱网 1、透明代理 helper 1、Geo 真实数据 1；详见[兼容性记录](docs/zh/reference/compatibility.md#验证记录)）。
- 官方 v2.14.1 互通：默认 QUIC 双向、Salamander 双向、Gecko 双向、端口跳跃双向、Rust 客户端 → 官方 ECH 服务端，共 9 个 `tests/interop.rs` 用例全部通过；另手工验证 Rust 客户端 Gecko + 端口跳跃 → 官方服务端。
- 透明代理：`tests/transparent.rs` 6 个端到端用例（IPv4/IPv6）通过；无 netns/权限时自动 skip。
- ACME：`tests/acme.rs` 11 个用例通过（8 个配置校验 + 3 个 Pebble 端到端：HTTP-01、TLS-ALPN-01、缓存复用）。
- 弱网实验：Rust 双端与官方双端对照、交叉互通与自适应模式数据见[兼容性记录](docs/zh/reference/compatibility.md#本地弱网基准v040)。

### 已知限制与未实现

- 未实现：TUN、Realms、服务端 ECH、Mimic、ChromeParrot、完整 Brutal 包级调度与定制 BBR 预设、DNS 出站/自定义 resolver、HTTP 反向代理、表达式 ACL、出站列表、协议嗅探、`acl test`/`acl translate`/`ech`/`qr` 等上游子命令、FD 控制与 `bindInterface`/`fwmark` 等 socket 选项。
- 服务端不提供内置端口范围/自动防火墙；透明代理不自动配置 iptables/nftables/策略路由；UDP TProxy `[::]` 为 IPv6-only；ACME 不支持 DNS-01/通配符/ZeroSSL(EAB)；Geo 数据不自动下载。
- 仅在 Linux x86_64 上完成完整功能验证；macOS/Windows 仅参与编译与发布矩阵。
- 官方客户端关闭 ChromeParrot 后不声明 QUIC DATAGRAM 能力，Rust 服务端会返回 UDP 不可用（详见[兼容性记录](docs/zh/reference/compatibility.md)）。

## [0.2.0] - 2026-12-31

首个可用的双端重写版本：Rust 客户端、服务端和库可独立完成认证、TCP/UDP 多目标转发与本地代理，兼容性基准为官方 v2.14.1。

### 新增

- 客户端库与服务端：单 QUIC 连接复用、延迟连接（`lazy`）、Fast Open、按需重连、TCP 半关闭；服务端 TLS 1.3、HTTP/3 认证（`password`、`userpass`、`http`、`command`）、多用户。
- 代理入口：SOCKS5（CONNECT、UDP ASSOCIATE、用户名密码）、HTTP/1（转发、CONNECT、逐请求 Basic 认证）、共端口监听；TCP/UDP 转发（多监听器、多目标、按会话分发、分片重组、过期回收）。
- 传输与混淆：标准 QUIC、Salamander（一次接收多个数据报）；TLS SNI、自定义 CA、`pinSHA256`、`insecure`、客户端证书/mTLS。
- 服务端能力：有序 ACL（`direct`/`default`/`reject`、IP/CIDR/域名/通配符/`suffix:`/`all`、协议/端口、IP 重写）、`masquerade` 字符串/文件响应、管理 API（`/online`、`/traffic`、`/kick`）、`speedTest`、`udpIdleTimeout`。
- 带宽与拥塞：`bandwidth.up/down` 协商、`ignoreClientBandwidth`、`disableLossCompensation`、BBR（默认）/NewReno、固定速率与实验性丢包补偿。
- CLI：`client`、`server`、`check`、`share`、`ping`、`speedtest`、`cert`、`version`；YAML/JSON 配置、分享 URI、自签证书生成；保留固定目标原型参数模式（`HYSTERIA_AUTH`）。
- 文档与测试：README、`docs/zh/reference/compatibility.md`、`docs/zh/reference/feasibility.md`；52 个常规测试与官方 v2.14.1 互通（默认/Salamander/固定带宽）、本地弱网实验记录。

### 已知限制

- 未实现端口跳跃、Gecko、ECH、透明代理、GeoIP/GeoSite、ACME、TUN、Realms、Mimic/ChromeParrot、DNS 出站/自定义 resolver、HTTP 反向代理、CI/CD 与跨平台发布。
- 固定速率发送仍受 Quinn 内置 pacing 影响，未逐字节复现 Go Brutal；250 ms/5% 丢包下 1 MB 短传输吞吐明显低于目标。
- 服务端与客户端配置字段严格校验，未知字段报错；部分上游配置字段（如 `sniGuard`、`sockopts`、`bbrProfile`）尚不支持。
