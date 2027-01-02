# Hysteria-R 0.4.2 兼容性与测试记录

验证日期为 2027-01-02，环境为 Linux x86_64（7.3.11）、Rust 1.101.0。对照版本固定为 [Hysteria app/v2.14.2](https://github.com/HyNetworks/hysteria/tree/a9dfca791f2eaa5ea8e7e15b16ceb84d24769241)。本文记录 v0.4.2 实际交付范围、实测结果、与上游的差异和限制（v0.4.2 在 v0.4.1 基础上对齐上游 v2.14.2：服务端关闭通知客户端、BBR ACK-only STARTUP 修复、ChromeParrot 客户端不再发送 ECN 标记、Mimic + 分享链接回归与测试解析修复）；初版调查与长期预算见[可行性报告](feasibility.md)，各功能用法见 [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md) 与专题文档。

## 支持范围

| 模块 | 已实现 | 限制/差异 |
| --- | --- | --- |
| [客户端库](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) | 单连接复用、延迟连接、Fast Open、按需重连、TCP 半关闭、Realm 会话、Mimic 启动（分享 URI 先展开）、ECH retry configs | 断线不重放已发请求，原有流需应用重建 |
| [服务端](https://github.com/kaecho/Hysteria-R/blob/main/src/server.rs) | TLS 1.3、HTTP/3 认证、密码/多用户/HTTP/回调/命令认证、端口范围与自动防火墙、Realms、Mimic、masquerade HTTP/HTTPS 监听、管理 API、测速、关闭时向客户端发 CONNECTION_CLOSE（`run_with_shutdown`） | 认证前 10s 期限；管理 API 明文；无每用户带宽配额；关闭排空等待上限 2s |
| [TLS/证书](https://github.com/kaecho/Hysteria-R/blob/main/src/transport.rs) / [certloader](https://github.com/kaecho/Hysteria-R/blob/main/src/certloader.rs) | 静态证书热更新、mTLS、SNI Guard（`dns-san` 默认/`strict`/`disable`）、服务端 ECH、ACME 动态证书 | 无 SNI 连接在 dns-san/strict 下被拒绝（上游回退本机 IP）；ECH 仅 QUIC 端点；`masquerade.listenHTTPS` 不启用 ECH |
| [ECH](https://github.com/kaecho/Hysteria-R/blob/main/src/ech.rs) | 客户端与服务端 ECH、`ech` 生成命令、retry configs 自动重试一次、多密钥/轮换、官方密钥兼容、ACME+ECH、ChromeParrot+ECH | 密钥不热重载（轮换需合并并重启）；HRR 未自动化覆盖；ECH+Gecko 未验证 |
| [TUN](https://github.com/kaecho/Hysteria-R/blob/main/src/tun.rs) | Linux 完整（虚拟网卡、用户态 TCP/UDP、ICMP echo、策略路由表 2022、冲突/清理、端到端测试）；macOS 实验性；Windows 仅 IPv4/手动路由 | 不重组 IP 分片；UDP >4096 丢弃；最多 256 TCP 流/128 UDP 会话；仅客户端；macOS/Windows 未在 CI 验证 |
| [Realms](https://github.com/kaecho/Hysteria-R/blob/main/src/realm.rs) | `realm://`/`realm+http://`、rendezvous 注册/心跳/SSE/connect、STUN、`HYRLMv1` 打洞、`lport`、`ipMode`、NAT-PMP/PCP/UPnP 端口映射、重注册 | 仅 UDP 打洞、单对端、无中继回退；依赖外部 rendezvous/STUN；不支持端口跳跃/Mimic；NAT 不兼容时失败 |
| [Mimic](https://github.com/kaecho/Hysteria-R/blob/main/src/mimic.rs) | 外部 `mimic` 子进程启动/就绪/复用/停止、过滤器推导、stderr 转发、失败回滚；`hysteria2://`/`hy2://` 分享链接先展开再推导过滤器（v0.4.2） | 仅 Linux；依赖外部二进制与 eBPF/权限；未做真实 Mimic 端到端验证；与端口跳跃/Realms/服务端端口范围互斥 |
| [ChromeParrot](https://github.com/kaecho/Hysteria-R/blob/main/src/chrome.rs) | 客户端默认启用 Chrome QUIC 传输参数/Initial 包/ClientHello 指纹；`disableChromeParrot` 回退；客户端不发送 ECN 标记（v0.4.2）；fixtures 与结构对比工具；官方双向互通 | 仅客户端握手；会话恢复/early data 禁用；随机值不逐字节一致；不跟随未来 Chrome 变化 |
| [本地代理](https://github.com/kaecho/Hysteria-R/blob/main/src/proxy.rs) | SOCKS5 CONNECT/UDP ASSOCIATE、HTTP/1.1 转发/CONNECT/Upgrade、HTTP/2 h2c prior knowledge、h2 extended CONNECT（websocket）、逐请求 Basic 认证、共端口 | 非 CONNECT `https://` 绝对 URI 不支持（需 CONNECT）；CONNECT 必须显式端口；HTTP/2/Upgrade 为超出上游的增强；SOCKS5 BIND/UDP 分片与上游一致地不支持/忽略；本地代理无 TLS/ALPN h2/HTTP/3 |
| [透明代理](https://github.com/kaecho/Hysteria-R/blob/main/src/transparent.rs) / [firewall](https://github.com/kaecho/Hysteria-R/blob/main/src/firewall.rs) | `tcpTProxy`/`udpTProxy`/`tcpRedirect`、`autoFirewall`、UDP TProxy `[::]` 双栈、策略路由/规则清理、netns 端到端与组合测试 | 仅 Linux；`autoFirewall` 要求通配监听与 root/CAP_NET_ADMIN；与 Realms 互斥；UDP 单包 4096 字节；不代理 ICMP |
| [端口跳跃/服务端端口段](https://github.com/kaecho/Hysteria-R/blob/main/src/hop.rs) | 客户端范围/并集/固定或随机间隔；服务端 `listen` 端口范围/并集 + nftables/iptables 自动重定向与清理 | 客户端初始端口固定为首个；服务端自动防火墙仅 Linux；云安全组需另行放行 |
| [ACL/出站/DNS/嗅探](https://github.com/kaecho/Hysteria-R/blob/main/src/policy.rs) / [outbound](https://github.com/kaecho/Hysteria-R/blob/main/src/outbound.rs) / [resolver](https://github.com/kaecho/Hysteria-R/blob/main/src/resolver.rs) / [sniff](https://github.com/kaecho/Hysteria-R/blob/main/src/sniff.rs) | 表达式与 legacy ACL、`hijack`、`direct`/`socks5`/`http` outbounds、system/udp/tcp/tls/https resolver（DoH 协商 h2）、HTTP/TLS/QUIC 嗅探、Geo 自动下载/刷新 | 表达式为 expr-lang 子集（无闭包/`if`/时间函数）；GeoSite 仅匹配域名；Geo 自动下载依赖 jsdelivr；显式路径不更新；`acl test` 不模拟嗅探 |
| [Masquerade](https://github.com/kaecho/Hysteria-R/blob/main/src/masq.rs) | `404`/`string`/`file`/`proxy` 反向代理（HTTP/HTTPS/Unix socket、`rewriteHost`/`xForwarded`/`insecure`）、`listenHTTP`/`listenHTTPS`/`forceHTTPS`、`Alt-Svc` | 普通监听仅 HTTP/1.1；请求体/文件上限 8 MiB；不跟随重定向；HTTPS 监听不启用 ECH；与 ACME TLS-ALPN 可能争用 443 |
| [ACME](https://github.com/kaecho/Hysteria-R/blob/main/src/acme.rs) / [dns_provider](https://github.com/kaecho/Hysteria-R/blob/main/src/dns_provider.rs) | HTTP-01/TLS-ALPN-01/DNS-01、通配符、LE/staging/ZeroSSL/自定义 directory、EAB、8 个 DNS 提供商 + webhook/exec、传播检查、缓存锁/多进程共享、同步首签、legacy 字段、`HYSTERIA_ACME_DIR` | 单证书；通配符仅 DNS-01；无静态兜底；namedotcom 移除；首次签发启动时等待（默认≤120s）；ACME+ECH 端到端见下 |
| [带宽/拥塞](https://github.com/kaecho/Hysteria-R/blob/main/src/bbr.rs) / [bandwidth](https://github.com/kaecho/Hysteria-R/blob/main/src/bandwidth.rs) | BBR 三档（standard/conservative/aggressive，v0.4.2 起 ACK-only 时保持 STARTUP）、固定速率 Brutal 兼容（按包 ACK 采样、无上限 cwnd、令牌桶 pacer、8192 分块）、`disableLossCompensation`、`ignoreClientBandwidth` | 非逐包/逐字节复现 Go BBR/Brutal；短传输 250ms/5% 方差大；未重跑完整官方弱网矩阵与 10 Gbps 级 |
| [管理 API](https://github.com/kaecho/Hysteria-R/blob/main/src/stats.rs) | 在线数、累计流量、读后清零、断开用户连接、`GET /` | 强制独立密钥；明文 HTTP；缺少 `/dump/streams` |
| [CLI](https://github.com/kaecho/Hysteria-R/blob/main/src/main.rs) | `client/server/check/share/ping/speedtest/cert/ech/acl/check-update/version`；QR、`--log-level/--log-format`（env 默认）、配置搜索路径、`ping [ADDRESS]`、`speedtest --duration`、`cert --valid-for/--overwrite`、`ech --aead` 可重复 | 与上游细微差异见[已知差异](#已知差异与限制)（`acl test` 拒绝 port 0/空 host、`check-update` 用 GitHub API、`cert` 默认 host/humantime、`speedtest` 默认按时间、日志已对齐官方 zap 格式等） |
| 系统与发布 | CI：Linux/macOS/Windows 运行时测试+冒烟、musl 静态构建、发布工具自测、Docker；Release：7 个归档 + `SHA256SUMS` + GHCR 多架构；`Dockerfile`/`Dockerfile.release`/Makefile/scripts | GitHub 上的 macOS/Windows/musl CI、Release 的 7 个资产与 GHCR 多架构镜像已在 v0.4.0 实际通过；glibc 产物要求 2.39+ |

## 配置要点

- 先用 [server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) 与 [client.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) 验证。字段由 [config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs) 定义，完整字段与示例见 [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md#配置要点) 与各专题文档。
- **严格解析**：字段名与官方一致且区分大小写；未知字段报错并给出最相近字段建议（如 `sniff.enabled` → `did you mean sniff.enable?`、`tls.sni_guard` → `tls.sniGuard`），错误信息不回显配置值。官方 viper 会静默忽略未知字段，因此官方配置中的拼写错误可能被掩盖。
- **官方开关字段**：`sniff.enable` 是官方字段（**不是** `enabled`）；`mimic.enabled`、`realm.portMapping.enabled` 才使用 `enabled`。线上 134/107 服务端配置原先写成 `sniff.enabled: true`，官方实际未启用嗅探；Hysteria-R 严格解析会直接报错并提示改为 `sniff.enable`。
- **类型选择器**：`obfs.type`、`transport.type`、`auth.type`、`congestion.type`、`tls.sniGuard` 等按上游规则大小写不敏感，并接受上游别名（`auth.type: cmd`→`command`、`https`→`http`；`resolver.type` 的 `tcp-tls`/`http`；`outbounds.direct.mode` 的 `auto`/`4`/`6`/`46`/`64`；`obfs.type` 省略/空→`plain`）。
- **零值与 YAML null**：按上游语义处理——`quic` 窗口/`maxIncomingStreams`/`maxIdleTimeout`/`keepAlivePeriod`、`udpIdleTimeout`、`sniff.timeout`、`resolver.*.timeout`、`acme.*.altPort`、`masquerade.string.statusCode`、`transport.udp.hopInterval` 等的 `0` 或 `null` 使用默认值；`key: null`/`key: ~`/空 `key:` 不会变成字符串 `"null"`。
- 客户端 `server` 支持 `host[:port]`、端口段/并集、`hy2://`/`hysteria2://` 分享 URI 与 `realm://`/`realm+http://`；默认 SNI 取主机名（Realms 取 rendezvous 主机名）。URI 中 `obfs=plain` 不再要求 `obfs-password`，`insecure` 接受 Go `strconv.ParseBool` 形式（`1`/`0`/`true`/`false`/`t`/`f`）。
- 服务端 `listen` 支持单地址、端口段/并集（Linux 自动防火墙）与 realm URI；主机名会被拒绝。
- `tls.sniGuard` 为 camelCase，默认 `dns-san`（空值等价）；`disable`/`strict` 显式；自签回环示例显式 `sniGuard: disable`。
- 认证：`password`、`userpass`、`http`（`url`/`insecure`；8s 超时）、`command`；详见 [network-options.md](../guides/network-options.md)。
- 客户端与服务端均可配置 `bandwidth.up/down`（整数字节/秒或 `10 Mbps` 字符串，非零最低 65536 B/s）；`ignoreClientBandwidth: true` 切换自适应；`congestion.bbrProfile` 仅在 `bbr` 下生效。
- `obfs.type` 为 `salamander`/`gecko`/`plain`；Gecko 密码≥4 字节、`minPacketSize≤maxPacketSize≤2048`（默认 512/1200）。
- `transport.udp` 跳跃间隔 ≥5s（与上游一致，无上限；`0s` 视为未设置）；多端口未配置时默认 30s；Realms 下禁止端口跳跃。
- 客户端 ECH：`tls.ech` 支持内联 base64、base64 文件、`ech.pem`（`ECH CONFIGS`）；服务端 `ech.keyPath` 读取 `ECH KEYS`（可含多密钥）；`check` 校验 ECHConfigList/密钥结构。
- ACME：`acme.domains` 必填；`type` 省略/空值为 legacy 模式（HTTP-01+TLS-ALPN-01 同时启用，可 `disableHTTP`/`disableTLSALPN`），显式 `type: http`/`tls`/`dns` 选择单一挑战；`dir` 未设置时读 `HYSTERIA_ACME_DIR`，默认 `acme`；`ca` 支持 `letsencrypt`/`le`/`zerossl`/`zero`/`staging`/URL；`altPort: 0` 使用默认 80/443。
- `quic.sockopts` 仅 Linux 客户端；服务端配置会报错；`quic.disableStatelessReset` 仅服务端生效；`auth.http.insecure` 已生效。
- 管理 API 需 `trafficStats.listen` + 独立非空 `trafficStats.secret`；通过 `Authorization` 头直接提供密钥；明文 HTTP，建议仅本地/受控网络访问。
- 连接/会话上限：服务端 64 QUIC 连接、每连接 128 代理流/128 UDP 会话、每本地代理监听器 256 TCP 连接；UDP 数据报 ≤4096 字节；UDP 会话默认 60s；认证前 10s；详见 [network-options.md](../guides/network-options.md#连接与会话上限)。
- 相对路径按进程工作目录解析；`check --server` 不绑定端口、不联网、不安装防火墙；`server` 启动时会 `warm_geo`（可能自动下载 Geo 数据）、同步完成 ACME 首签（若启用）、安装端口段/autoFirewall 规则（若启用）。

### 官方 v2.14.2 配置字段兼容矩阵

官方 v2.14.1→v2.14.2 未修改配置字段；字段集合以官方 `app/v2.14.2`（`app/cmd/server.go`、`app/cmd/client.go`、`core/*/config.go`、`extras/*`）为准；全部官方字段名、嵌套结构与类型选择器均已实现。回归测试见 [tests/config_compat.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/config_compat.rs)：使用官方 `app/cmd/server_test.yaml` 与 `client_test.yaml` 全字段夹具，以及线上 134/107 服务端和路由器客户端配置的脱敏副本。

| 配置段 | 官方 v2.14.2 字段 | Hysteria-R | 动作/说明 |
| --- | --- | --- | --- |
| `sniff` | `enable`、`timeout`、`rewriteDomain`、`tcpPorts`、`udpPorts` | 同名；`enable` 为开关 | **关键差异**：官方用 `enable`；`enabled` 被官方静默忽略。线上 134/107 配置改为 `sniff.enable`；Hysteria-R 对 `enabled` 报错并提示 `did you mean sniff.enable?` |
| `mimic` | `enabled`、`interface`、`xdpMode`、`path`、`extraArgs` | 同名 | 官方即 `enabled`，保持不变 |
| `realm` | `stunServers`、`stunTimeout`、`punchTimeout`、`heartbeatInterval`（仅服务端）、`insecure`、`ipMode`、`portMapping.{enabled,timeout,lifetime}` | 同名；客户端额外接受并忽略 `heartbeatInterval` | `portMapping.enabled` 与官方一致；0 时长使用默认 |
| `tls` / `ech` | `cert`、`key`、`sniGuard`、`clientCA`；`ech.keyPath` | 同名；`sniGuard` 大小写不敏感 | 默认 `dns-san`；`strict`/`disable` |
| `acme` | `domains`、`email`、`ca`、`listenHost`、`dir`、`type`、`http.altPort`、`tls.altPort`、`dns.{name,config}`、legacy `disableHTTP`/`disableTLSALPN`/`altHTTPPort`/`altTLSALPNPort` | 同名；扩展 `eab`、`insecure`、`caFile` | `ca` 支持 LE/ZeroSSL/staging/目录 URL；`altPort: 0` 按默认 |
| `obfs` | `type`（空/`plain`/`salamander`/`gecko`）、`salamander.password`、`gecko.{password,minPacketSize,maxPacketSize}` | 同名；`type` 大小写不敏感，省略/空=plain | 密码≥4 字节；Gecko 默认 512/1200、≤2048 |
| `quic` | 服务端：`initStreamReceiveWindow`、`maxStreamReceiveWindow`、`initConnReceiveWindow`、`maxConnReceiveWindow`、`maxIdleTimeout`、`maxIncomingStreams`、`disablePathMTUDiscovery`、`disableStatelessReset`；客户端另有 `keepAlivePeriod`、`disableChromeParrot`、`sockopts.{bindInterface,fwmark,fdControlUnixSocket}` | 同名；0 值按默认；`maxIdleTimeout` 4s–120s、`keepAlivePeriod` 2s–60s、窗口≥16 KiB、`maxIncomingStreams`≥8 与上游一致 | `sockopts` 仅客户端；Hysteria-R 额外要求 `init* ≤ max*`、`maxIncomingStreams ≤ 1000000` |
| `congestion` | `type`（`bbr`/`reno`，空=bbr）、`bbrProfile`（`standard`/`conservative`/`aggressive`） | 同名；大小写不敏感 | 不支持 `type: brutal`（官方由 `bandwidth` 选择 Brutal） |
| `bandwidth` | `up`、`down`、`disableLossCompensation` | 同名；单位与最低 65536 B/s 一致 | 整数 `0` 表示不限速 |
| `auth` | `type`（`password`/`userpass`/`http`/`https`/`command`/`cmd`）、`password`、`userpass`、`http.{url,insecure}`、`command` | 同名；大小写不敏感；`https`→`http`、`cmd`→`command` | 用户名大小写不敏感；命令参数与官方一致 |
| `resolver` | `type`（空/`system`/`udp`/`tcp`/`tls`/`tcp-tls`/`https`/`http`）、`tcp`/`udp.{addr,timeout}`、`tls`/`https.{addr,timeout,sni,insecure}` | 同名；`timeout: 0` 使用默认 | Hysteria-R 校验超时 100ms–60s（上游无范围校验） |
| `acl` | `file`、`inline`、`rules[]{outbound,match,hijack,legacy,legacyFile}`、`rulesFile`、`geoip`、`geosite`、`geoUpdateInterval` | 同名；四种来源互斥；`rulesFile` 拒绝未知字段（与上游一致） | `geoUpdateInterval: 0` 使用默认 7 天 |
| `outbounds` | `name`、`type`（`direct`/`socks5`/`http`）、`direct.{mode,bindIPv4,bindIPv6,bindDevice,fastOpen}`、`socks5.{addr,username,password}`、`http.{url,insecure}` | 同名；`mode` 大小写不敏感；未加引号的 `mode: 4` 按字符串读取 | `default` = 首个自定义出站；内置 `direct`/`reject` |
| `masquerade` | `type`（空/`404`/`string`/`file`/`proxy`）、`file.dir`、`proxy.{url,rewriteHost,xForwarded,insecure}`、`string.{content,headers,statusCode}`、`listenHTTP`、`listenHTTPS`、`forceHTTPS` | 同名；`statusCode: 0` 按默认 200 | 支持 `unix://` 与绝对路径形式的上游；`listenHTTP` 需同时配置 `listenHTTPS` |
| `trafficStats` | `listen`、`secret` | 同名 | Hysteria-R 要求 `secret` 非空（上游允许空=无鉴权） |
| `transport`（客户端） | `type`（空/`udp`）、`udp.{hopInterval,minHopInterval,maxHopInterval}` | 同名；大小写不敏感；0 值视为未设置 | 间隔≥5s（上游仅此下限）；多端口默认 30s |
| 客户端模式 | `socks5`、`http`、`tcpForwarding`、`udpForwarding`、`tcpTProxy`、`udpTProxy`、`tcpRedirect`、`tun` | 同名 | `autoFirewall`、`tcpForwarding.timeout` 为 Hysteria-R 扩展 |
| 顶层其它 | `listen`、`ignoreClientBandwidth`、`speedTest`、`disableUDP`、`udpIdleTimeout`、`fastOpen`、`lazy` | 同名 | 服务端 `listen` 支持端口范围/并集与 realm URI；`udpIdleTimeout` 2s–600s 与上游一致 |

**解析行为差异**：官方使用 viper/mapstructure，未知字段被静默忽略、`type` 选择器与枚举值大小写不敏感、YAML null 按零值处理；Hysteria-R 严格拒绝未知字段（带相近字段建议）、对 `type` 值与 null/零值已对齐上游。Hysteria-R 仍保留的严格校验差异：`trafficStats.secret` 必须非空；`quic.sockopts` 服务端报错；`socks5`/`http` 的用户名与密码必须成对；`tls.clientCertificate`/`clientKey` 必须成对；`masquerade.string.headers` 禁止 `transfer-encoding`/`connection`/`content-length`；服务端/本地监听地址要求 IP 或 `:port`（上游允许主机名）；`resolver.*.timeout` 限 100ms–60s；`sniff.timeout` 限 1ms–24h；`tcpTProxy`/`udpTProxy`/`tcpRedirect` 的 `timeout` 限 1s–86400s。

## 验证记录

依赖缓存后，使用 Rust 1.101.0 构建并运行测试。`cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings` 与 `cargo test --release --locked` 通过（最终全量数字见下）。实测环境：Linux 7.3.11 x86_64（非 root）、iptables v1.8.13（nf_tables 后端）、`nft`、`unshare -Urn` 可用、`/dev/net/tun` 与 veth 可用、Pebble 位于 `/tmp/gobin/pebble`、官方二进制位于 `/tmp/hysteria-official-v2.14.2`（由 `app/v2.14.2` 源码按官方 release 参数构建，`version` 显示 `v2.14.2`，quic-go `v0.67.1-0.20261229013026-da3c4c8ccae4`）。

### 测试分类与数量

> 说明：以下为 v0.4.2 冻结后的最终全量运行分项统计（`cargo test --release --locked`；本机未设置 `HYSTERIA_OFFICIAL`/`PEBBLE_BIN`，官方互通与 Pebble 用例按预期跳过，忽略数见各行）。

| 测试集 | 数量 | 覆盖内容 |
| --- | ---: | --- |
| 库单元测试（[src/](https://github.com/kaecho/Hysteria-R/tree/main/src)） | 334 + 1 ignored | 帧/地址/认证/路径限制、ACL/表达式/Geo、UDP 分片、聚合接收、速率与 pacer、BBR（含 v2.14.2 ACK-only STARTUP 3 项）、端口跳跃、Gecko、代理（含 HTTP/2/Upgrade）、透明代理 sockaddr/cmsg、防火墙规则生成、ACME 配置/缓存锁/续期、TLS certloader/SNI Guard、ECH 密钥、Realms、TUN 配置/ICMP/路由、出站/解析器/嗅探、日志、sockopts、masquerade、Mimic、ChromeParrot ECN 出站标记、分享 URI/主机名区分等；1 个真实 v2fly 数据测试（`#[ignore]`，需 `/tmp/hysteria-upstream`） |
| [acl_cli.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/acl_cli.rs) | 6 | `acl translate` 文件/stdin/`-`/边界/错误、`acl test` 输出/rulesFile/legacyFile/解析失败/错误 |
| [acl_expr.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/acl_expr.rs) | 19 | 表达式语义/编译错误、matcher 形式、legacy 与表达式一致、`acl translate`/`acl test` 与官方一致、`rules`/`rulesFile`/`legacy`/`legacyFile`、Geo 属性/自动下载/离线校验、配置校验 |
| [acl_geo.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/acl_geo.rs) | 10 | GeoIP/GeoSite 解析与匹配、IPv4-mapped、协议/端口、`@attr`、`inverse_match`、`geoip:private` 回退、缺失/损坏/空数据、非法规则、rewrite 互斥、`check --server` |
| [acme.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/acme.rs) | 15 | 10 个配置/CLI 校验（不联网）+ 5 个 Pebble 端到端（HTTP-01 always-valid、HTTP-01 真实校验+缓存复用、TLS-ALPN-01、legacy 模式、`server up and running` 仅在证书可用后）；无 Pebble 时 5 个自动跳过 |
| [acme_dns.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/acme_dns.rs) | 6 | Pebble DNS-01 通配符+apex、缓存复用、同进程并发 bind 共享订单、多进程共享缓存锁、ZeroSSL EAB+DNS-01 通配符、显式 EAB 自定义 CA 的 HTTP-01/TLS-ALPN-01；无 Pebble 时跳过 |
| [chrome_parrot.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/chrome_parrot.rs) | 5 + 4 ignored | 5 个常规（Initial 线形、Rust 往返、ECH+Chrome 往返、fixtures 结构比对、关闭回退）+ 4 个官方互通（ignored） |
| [commands.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/commands.rs) | 13 | share/QR、`client --qr`、cert SAN/有效期/pin/覆盖/错误、help、日志级别/格式/env、配置搜索、`check-update` mock、ping 地址、speedtest 按时间/按大小 E2E |
| [config_compat.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/config_compat.rs) | 12 | 官方 `server_test.yaml`/`client_test.yaml` 全字段夹具加载、线上 134/107 服务端与路由器客户端配置形状校验（`sniff.enable`）、`sniff.enabled` 提示与位置、`mimic.enabled`/`portMapping.enabled` 保持、类型选择器大小写与别名、零值/YAML null 语义、sniff 超时与跳跃间隔边界、`obfs=plain` URI、错误路径与敏感值不回显 |
| [ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/ech.rs) | 11 | 密钥生成/加载/校验、ACME+ECH 校验、密钥轮换 PEM、Rust ECH TCP/UDP/speedtest、ChromeParrot disabled ECH、轮换重试、fail-closed、错误密钥、AEAD 套件/PEM 输入、仅重试一次、官方客户端 ECH→Rust 服务端与官方密钥兼容 |
| [ech_cli.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/ech_cli.rs) | 5 | `ech` 生成/0600/输出格式/config-id/aead/覆盖/错误、`check --server` 加载、重复 `--aead` |
| [features.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/features.rs) | 2 | Gecko 下 TCP/UDP 双向；端口跳跃迁移后同一连接/流继续可用 |
| [http3.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/http3.rs) | 2 | 认证后普通 HTTP/3 与代理流交替、控制流阻塞超时 |
| [interop.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop.rs) | 9 ignored | 官方 v2.14.2 互通（全部 `#[ignore]`，需 `HYSTERIA_OFFICIAL`） |
| [interop_ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_ech.rs) | 4 | Rust 客户端 → 官方 ECH 服务端：正常、retry、无 ECH 密钥 fail-closed、官方密钥轮换 |
| [interop_netops.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_netops.rs) | 3 + 7 ignored | 3 个 netns 常规（防火墙矩阵、Rust 服务端端口段+Rust 客户端 nftables/iptables）；7 ignored（3 辅助 + 4 官方：端口段双向、透明+官方 ECH、透明+官方 Gecko+端口段） |
| [interop_v04.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_v04.rs) | 8 ignored（7 官方 + 1 辅助） | 7 个官方互通（SNI Guard 双向、证书热更新、masquerade+HTTP/HTTPS、ChromeParrot 模式 TCP+UDP、ACME+ECH、TUN+官方服务端）+ 1 个 netns 辅助 |
| [loopback.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/loopback.rs) | 15 | mTLS、证书指纹、速率协商、重连、多路 UDP、空闲回收、访问限制、取消/半关闭、统计、测速、Salamander |
| [masq.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/masq.rs) | 1 | 反向代理 + HTTP/HTTPS 监听、`Alt-Svc`、`X-Forwarded-Proto`、`forceHTTPS` |
| [mimic.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/mimic.rs) | 3 | 假 mimic：过滤器/锁等待/停止清理；缺失二进制报错；`hysteria2://`/`hy2://` 分享链接作为 `server` 时客户端启动并推导过滤器 |
| [network.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/network.rs) | 3 + 2 ignored | 3 个常规（BBR profile 选择/配置/自适应传输）+ 2 个 ignored（固定速率弱网矩阵、自适应 BBR profile 实验） |
| [outbound.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/outbound.rs) | 16 | 直连模式/绑定、SOCKS5/HTTP 代理（认证/HTTPS/insecure）、Engine 路由、UDP、规则文件、resolver+ACL+outbound E2E、嗅探 TCP HTTP 与 UDP QUIC E2E |
| [proxy.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/proxy.rs) | 21 | 共端口、CONNECT 提前数据、逐请求认证、分块上传、SOCKS5 UDP、HTTP/1.1 Upgrade、Upgrade 被拒/带体 400/非预期 101→502、h2c 回退、h2 prior knowledge（普通/上传/CONNECT/多路复用/407/失败后可用）、extended CONNECT websocket、SOCKS BIND=7、UDP FRAG 丢弃 |
| [realm.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/realm.rs) | 10 + 3 ignored | HTTP/HTTPS rendezvous、IPv4/IPv6/dual、Salamander、lport、重注册、超时/错误；3 个官方互通（ignored） |
| [resolver.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/resolver.rs) | 8 + 1 ignored | system/udp/tcp/DoT/DoH、CNAME、超时/重试、配置解析；1 个 ignored（真实/外部解析相关） |
| [shutdown.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/shutdown.rs) | 2 | 库级 `Server::run_with_shutdown` 通知客户端并立即重连；Unix CLI SIGTERM 端到端（客户端快速观察到关闭、日志含 `received signal, shutting down gracefully`/`server stopped`） |
| [sniff.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/sniff.rs) | 8 | 规则/端口并集、TCP HTTP/TLS、QUIC Initial、超时/上限、UDP 仅改写域名 |
| [transparent.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/transparent.rs) | 16 + 1 ignored | IPv4/IPv6 TCP TProxy/UDP TProxy/TCP Redirect、UDP 双栈、autoFirewall（nftables/iptables/双栈）、Gecko/ECH/端口跳跃组合；1 个 netns 辅助 |
| [tun.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/tun.rs) | 6 + 1 ignored | 配置校验、TCP/UDP/ICMP、路由/排除/清理、手动路由、`Client::run`；1 个 netns 辅助 |
| Doc-tests | 1 | `src/tun.rs` 文档示例编译 |

**汇总（最终实测）**：**557 passed + 37 ignored**（0 failed；ignored = 库 1、chrome_parrot 4、interop 9、interop_netops 7、interop_v04 8、network 2、realm 3、resolver 1、transparent 1、tun 1）。部分测试按环境自动跳过，或需要显式加 `--ignored` 运行：

- `interop*` / `interop_v04` / `chrome_parrot`（4 个官方）/ `realm`（3 个官方）需要 `HYSTERIA_OFFICIAL`；未设置时 `interop*` 打印 `SKIP` 并通过，`#[ignore]` 用例不会运行。
- `interop_ech.rs`、`ech.rs` 的官方用例、`chrome_parrot` 官方用例需要官方二进制；`interop_v04::acme_ech_official_client` 还需 Pebble。
- `acme.rs` 的 5 个与 `acme_dns.rs` 的 6 个 Pebble 用例需要 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble test 目录；无则跳过。
- `transparent`/`tun`/`interop_netops` 的 netns 用例需要非特权 `unshare -Urn`、veth、`ip`、`iptables`/`nft`（TUN 还需 `/dev/net/tun`）；不满足时打印跳过并返回成功。
- `resolver.rs` 的 ignored 用例与库的 `parses_upstream_v2fly_databases` 为可选环境测试。
- 并行负载下曾观察到 `transparent` 个别用例与 `realm` 竞态偶发失败（高负载编译时）；realm 启动竞态已由 lead 修复，单独与全量重跑均稳定。

### 官方 v2.14.2 互通矩阵

官方二进制位于 `/tmp/hysteria-official-v2.14.2`（从 `app/v2.14.2` 源码构建并写入 release ldflags，`version` 显示 `v2.14.2`、CommitHash `a9dfca7`、quic-go `v0.67.1-0.20261229013026-da3c4c8ccae4`）；端口跳跃/透明代理/TUN/端口段用例在独立 `unshare -Urn` netns 中运行，不触碰宿主网络。建议各文件加 `--test-threads=1` 串行执行以避免端口/负载干扰。

| 测试文件 | 用例数 | 覆盖 | 结果 |
| --- | ---: | --- | --- |
| [interop.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop.rs) | 9 | 默认 QUIC 双向、Salamander 双向、Gecko 双向、Rust 客户端 ECH → 官方 ECH 服务端、端口跳跃双向（netns+iptables） | **9/9**（约 18s） |
| [interop_ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_ech.rs) | 4 | Rust 客户端 → 官方 ECH 服务端：正常/retry/无密钥 fail-closed/官方密钥轮换 | **4/4** |
| [ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/ech.rs) 官方用例 | 1 | 官方客户端 ECH → Rust 服务端、官方 `ech` 密钥兼容、ChromeParrot disabled、负向拒绝 | **11/11**（含 10 个 Rust 用例） |
| [chrome_parrot.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/chrome_parrot.rs) ignored | 4 | 官方 Chrome 客户端 → Rust 服务端（默认/关闭）、Rust Chrome 客户端 → 官方服务端（默认/关闭）、ECH+ChromeParrot 双向 | **4/4**（Rust 客户端不再发 ECN 后仍通过） |
| [realm.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/realm.rs) ignored | 3 | 官方客户端 → Rust 服务端、Rust 客户端 → 官方服务端、官方客户端+Salamander → Rust 服务端 | **3/3** |
| [interop_netops.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_netops.rs) ignored | 4 + 3 helper | 官方服务端端口段+Rust 客户端跳、Rust 服务端端口段+官方客户端跳、透明代理+官方 ECH 服务端、透明代理+官方 Gecko+端口段；3 个 netns helper | **7/7**（4 官方 + 3 helper；约 20s） |
| [interop_v04.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop_v04.rs) | 7 + 1 helper | SNI Guard strict/default/disable 双向、静态证书热重载、masquerade proxy+HTTP/HTTPS 监听+官方客户端、ChromeParrot 模式双向 TCP+UDP、ACME+ECH（Pebble）、TUN+官方服务端；1 个 netns helper | **8/8**（7 官方 + 1 helper；ACME+ECH 因未安装 Pebble 按预期 SKIP；约 3s） |

命令示例：

```sh
export HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2
cargo test --release --locked --test interop -- --ignored --nocapture --test-threads=1
cargo test --release --locked --test interop_ech -- --nocapture --test-threads=1
cargo test --release --locked --test chrome_parrot -- --ignored --nocapture --test-threads=1
cargo test --release --locked --test realm -- --ignored --nocapture --test-threads=1
cargo test --release --locked --test interop_netops -- --ignored \
  --skip netns_echo_helper --skip netns_udp_probe_helper --skip netns_client_helper --nocapture
cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
```

覆盖矩阵汇总：

| 能力 | Rust ↔ Rust | Rust → 官方 | 官方 → Rust |
| --- | --- | --- | --- |
| 默认 QUIC（TCP/UDP/speedtest） | 通过 | 通过 | 通过 |
| Salamander | 通过 | 通过 | 通过 |
| Gecko | 通过 | 通过 | 通过 |
| 端口跳跃（netns+iptables） | 通过（features/interop_netops） | 通过 | 通过 |
| ECH（客户端/服务端） | 通过（ech.rs） | 通过（interop_ech） | 通过（ech.rs） |
| ChromeParrot 默认/关闭 | 通过（chrome_parrot） | 通过 | 通过 |
| Realms | 通过（realm.rs） | 通过 | 通过 |
| 服务端端口段 + 自动防火墙 | 通过（interop_netops） | 通过 | 通过 |
| 透明代理（TProxy/Redirect） | 通过（transparent） | 透明 + 官方 ECH / 官方 Gecko+端口段 | — |
| SNI Guard（strict/default/disable） | 通过（库/示例） | 官方服务端 strict/default/disable + Rust 客户端 | 官方客户端 → Rust 服务端 strict/default/disable |
| 静态证书热更新 | 通过（库单测） | — | 官方客户端观察轮换/坏 key/恢复 |
| Masquerade proxy + HTTP/HTTPS 监听 | 通过（masq） | — | 官方客户端 + HTTP(S) 请求（interop_v04） |
| ACME+ECH | 通过（配置校验；Pebble E2E） | — | 官方 ECH 客户端 → Rust ACME+ECH 服务端（interop_v04） |
| TUN | 通过（tun.rs） | Rust TUN → 官方服务端（interop_v04） | — |

补充说明：

- **ChromeParrot 关闭时的 UDP（已修复）**：官方客户端 `disableChromeParrot: true` 时不声明 `max_datagram_frame_size`；v0.4.0 服务端按上游 `AssumePeerMaxDatagramFrameSize` 行为假定 1200 字节上限，`interop_v04::chrome_parrot_modes_tcp_udp_forwarding` 验证双向 TCP+UDP（默认与关闭）均正常。该例外在 v0.3.0 曾存在，v0.4.0 已不再适用。
- **SNI Guard**：`interop_v04` 验证官方客户端在 Rust 服务端 `strict`/默认 `dns-san` 下匹配 SNI 通过、不匹配拒绝、`disable` 放行；官方服务端三种模式与 Rust 客户端行为一致。无 SNI 连接在 Rust 侧 dns-san/strict 下被拒绝（上游回退本机 IP，差异见 [TLS](../guides/tls.md)）。
- **官方服务端就绪竞态**：上游官方服务端在 `go s.Serve()` 之前就打印 `server up and running`，存在就绪竞态；Realm 用例已改为等待日志后再连接，`interop_netops::transparent_official_ech_server` 增加了 `Client::new` 重试（5 次/200ms）。此前偶发 `Remote reset: H3_NO_ERROR`；修复后 realm 3/3、interop_netops 官方 4/4 稳定。
- **ACME+ECH**：`interop_v04::acme_ech_official_client` 使用 Pebble HTTP-01 签发证书 + 服务端 ECH 密钥，验证官方 ECH 客户端与 Rust ECH 客户端均可连接；Pebble 不可用时自动 SKIP。
- **TUN+官方**：`interop_v04::tun_official_server` 在嵌套 netns 中运行官方服务端与 Rust TUN 客户端，验证 TCP/UDP 与 SIGTERM 后路由清理；需要 `/dev/net/tun`、veth、策略路由。
- **透明代理+官方**：`interop_netops` 验证 Rust 客户端 `autoFirewall` + 官方 ECH 服务端（TCP/UDP、转发与本机流量）以及官方 Gecko 服务端 + 端口段 + Rust Gecko+端口跳跃+透明代理。
- **官方 ACL UDP hijack**：上游官方服务端对 UDP hijack 无回包（lead 记录）；netops 测试已避开该组合。
- **官方二进制**：`/tmp/hysteria-official-v2.14.2` 从 `app/v2.14.2` 源码构建（带 release ldflags，`version` 显示 `v2.14.2`）；互通结果仅适用于该实测二进制与上述配置组合。
- **v0.4.2 测试解析修复**：`interop_v04::start_rust_server` 原先用子串 `server up and running` 匹配就绪日志，启用 masquerade 监听时会误取 `masquerade HTTP server up and running` 的地址；v0.4.2 改为精确匹配消息名，`masquerade_proxy_and_http_listeners_official_client` 恢复通过。
- **负载下偶发**：一次并行编译高负载时 `transparent` 2 个用例失败，随后单独与全量重跑均 16/16；测试建议在稳定负载下运行。`interop_netops` 官方 ECH 用例的官方服务端就绪竞态已用重试处理（见上）。

### ACME 测试

`tests/acme.rs` 15 个（10 配置/CLI + 5 Pebble），`tests/acme_dns.rs` 6 个（Pebble DNS-01）。本机实测：

```sh
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
# 15 passed; 0 failed（约 6s）
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
# 6 passed; 0 failed（约 8s）
```

- Pebble 测试在进程内串行（全局互斥），每个测试独立临时目录、Pebble 配置、日志与缓存目录，结束清理子进程；默认并行运行 `cargo test` 时非 Pebble 用例仍并行。
- 真实校验使用 IP 标识符 `127.0.0.1`（Pebble VA 直接拨号，不依赖 DNS）；mock DNS + `webhook` 提供商用于 DNS-01 通配符/apex、传播检查与清理；ZeroSSL EAB 用例使用本地 mock directory/EAB 端点。
- 并发缓存锁：`pebble_dns01_concurrent_binds_share_one_order`（同进程并发 bind）与 `pebble_dns01_concurrent_processes_share_one_order`（多进程）验证共享缓存/订单。
- `acme_ech_official_client`（interop_v04）覆盖 ACME+ECH 端到端；`acme` 与 `tls.cert`/`tls.key` 互斥、`check --server` 纯校验、端口占用与不可达 CA 启动错误均有测试。

### TUN 测试

`tests/tun.rs` 在嵌套 netns 中运行（6 passed + 1 helper；约 2.5s）：

```sh
cargo test --release --locked --test tun -- --nocapture
```

覆盖配置校验、IPv4/IPv6 TCP（128 KiB + 半关闭）、UDP、ICMP echo、MTU 1400、策略路由表 2022/规则 9000/9001、排除项、手动路由、遗留规则清理、`Client::run` 仅 TUN 监听与退出清理；无 netns/`/dev/net/tun` 等时自动跳过。官方互通见 `interop_v04::tun_official_server`。

### 透明代理与自动防火墙测试

`tests/transparent.rs` **16 passed + 1 ignored**（约 7.6s，netns）：

```sh
cargo test --release --locked --test transparent -- --nocapture
```

覆盖 IPv4/IPv6 三种入口、UDP TProxy `[::]` 双栈、`autoFirewall`（TCP TProxy nftables/iptables、双栈、UDP 双栈、TCP Redirect 含双栈）、透明 + Gecko、透明 + ECH（Rust ECH 服务端）、透明 + 端口跳跃。`tests/interop_netops.rs` 常规 **3 passed**：`firewall_redirect_matrix`（nftables/iptables、通配/IPv4/IPv6、本地与转发探测、远端不误伤、清理）+ `server_port_range_rust_hop_nftables`/`_iptables`；官方 4 个见互通矩阵。

### 代理测试（HTTP/2、Upgrade、SOCKS5）

`tests/proxy.rs` **21 passed**，库内 `proxy::` 单元测试 11 个：

```sh
cargo test --release --locked --test proxy -- --nocapture
```

新增覆盖：HTTP/1.1 Upgrade 双向桥接（含两侧提前数据）、Upgrade 被拒回退普通响应、带体 Upgrade 400、非预期 101→502、`Upgrade: h2c` 不升级（按普通 HTTP/1.1 处理）、h2 prior knowledge 普通请求/上传/CONNECT/多路复用/失败后连接可用/407 后可用、h2 extended CONNECT websocket 映射与拒绝（未知协议 501、origin 非 101 的 403 原样/2xx→502）、SOCKS5 BIND 返回 7、UDP FRAG 丢弃且未分片流量正常。

### CLI 测试

`tests/commands.rs` **13**、`tests/ech_cli.rs` **5**、`tests/acl_cli.rs` **6**（共 24）。覆盖 share/QR、`client --qr`、cert SAN/有效期/pin/覆盖/错误、help、日志级别/格式/env、配置搜索、`check-update` mock（`HYSTERIA_R_UPDATE_URL`）、`ping` 地址与 `speedtest` 按时间/按大小 E2E、`ech` 生成/0600/输出/`--config-id`/`--aead`/覆盖/错误/`check --server`、`acl translate`（文件/stdin/`-`/空输入/IPv6/特殊字符/CRLF/错误）与 `acl test`（输出/rulesFile/legacyFile/解析失败/错误）。

### 示例配置校验

24 个示例均使用构建出的二进制在临时目录验证（自签证书含 `localhost,server.example.com,inner.example.com,public.example.com`、`ech.pem`、v2fly `geoip.dat`/`geosite.dat` 放在临时目录；未提交任何证书/密钥/数据文件）：

```sh
# 在临时目录中：
hysteria-r cert --host "localhost,server.example.com,inner.example.com,public.example.com"
hysteria-r ech --public-name public.example.com -o ech.pem
# 客户端示例：check -c examples/<file>.yaml
# 服务端示例：check --server -c examples/<file>.yaml
```

结果：**24/24 通过**（客户端 10：client、port-hopping、gecko、ech-client、tproxy、transparent-auto、redirect、tun、realm-client、chrome-parrot；服务端 14：server、gecko-server、ech-server、geoip、acme、acme-dns01、server-port-range、realm-server、acl-rules、outbounds、masq-proxy、bbr-profile、sni-guard、mimic）。另外验证：

- `acl-rules.yaml` 在**没有** `geosite.dat` 的干净目录中 `check --server` 通过（离线校验不下载自动 Geo 数据库）；`server` 启动时才下载。
- `geoip.yaml` 显式路径缺少数据文件时 `check --server` 按预期报 `loading acl.geoip ... No such file or directory`。
- `mimic.yaml` 在未安装 Mimic 的机器上 `check --server` 通过（只校验字段）；实际启动才会要求 `mimic` 二进制。
- 示例校验后已清理临时目录；仓库中未留下证书/密钥/Geo 数据/ECH 密钥。

### 本地弱网基准

v0.4.0 固定速率与自适应 BBR 三档数据、命令与限制详见 [BBR 与 Brutal](../guides/bbr.md#本地弱网基准-v0-4-0)。摘要（Linux 回环用户态 UDP 中继，1 MB/方向，8 Mbps 固定速率；单次/5 次重复）：

- 固定 8 Mbps、5% 丢包（5 次均值）：100 ms 下载 7.32 Mbps（6.91–7.51）/上传 6.37；250 ms 下载 6.32（5.34–6.97）/上传 client 5.22 /上传 server 4.72。
- 自适应 BBR profile（1 MB，无带宽上限）：20 ms/0% 下 standard 60.38、conservative 50.81、aggressive 64.69 Mbps 下载；排序 `aggressive > standard > conservative`。仅代表回环、无队列瓶颈条件。
- 与 v0.3.0 数据同量级；短传输 250 ms/5% 受尾部丢包/PTO 方差主导。v0.4.0 未重跑完整官方弱网对照矩阵（可用 `scripts/bench_weak_network.py` 复验）。

### CI/CD 与发布验证

**GitHub Actions 实测（v0.4.0）**：

- CI 运行 [53052774202](https://github.com/kaecho/Hysteria-R/actions/runs/53052774202)（commit `45c7a7c`，tag `v0.4.0`）全部 job 成功：`fmt`、`clippy`、`test`（Linux release 全量测试 + 运行时冒烟）、`runtime-macos`（arm64 + x86_64）、`runtime-windows`（x86_64）、`musl`（x86_64 + aarch64 静态构建与冒烟）、`tooling`、`docker`。
- Release 工作流 [53055457008](https://github.com/kaecho/Hysteria-R/actions/runs/53055457008) 全部 job 成功：7 个原生构建、`SHA256SUMS` 生成与 `verify_release.py --run-native`、发布前对 glibc/musl x86_64 产物运行 `runtime_smoke.py`、GitHub Release 发布、GHCR 多架构镜像构建推送与 `imagetools`/容器运行验证。
- Release [v0.4.0](https://github.com/kaecho/Hysteria-R/releases/tag/v0.4.0) 为 Latest，包含 7 个归档 + `SHA256SUMS`；GHCR `ghcr.io/kaecho/hysteria-r` 为 public，tags `0.4.0`、`v0.4.0`、`latest`，平台 `linux/amd64`、`linux/arm64`。
- 本地验证（ci-dev2 及 lead）：`scripts/runtime_smoke.py` 对 glibc 与 musl x86_64 二进制通过；`scripts/test_release_tooling.py` 9 项通过；stub 打包/校验 7 个归档通过；`actionlint`/`hadolint`/`py_compile`/`bash -n` 通过。

**GitHub Actions 实测（v0.4.1）**：

- Release 工作流 [53145532438](https://github.com/kaecho/Hysteria-R/actions/runs/53145532438)（tag `v0.4.1`，commit `12dc12e`）全部 job 成功：`prepare`、7 个原生构建、`SHA256SUMS` 生成与 `verify_release.py` 校验、发布前对 Linux glibc/musl x86_64 产物运行 `runtime_smoke.py`、GitHub Release 发布、GHCR 多架构镜像构建推送与验证。
- Release [v0.4.1](https://github.com/kaecho/Hysteria-R/releases/tag/v0.4.1) 为 Latest，包含 7 个归档 + `SHA256SUMS`；`hysteria-r_0.4.1_linux_x86_64-musl.tar.gz` SHA256 `395c7677b94099480f20511152b5cf7e3603300c0150d78866bb926f069dfe0b`，`hysteria-r_0.4.1_linux_aarch64-musl.tar.gz` SHA256 `0cef1a5d1f79843b2988f823a354191b2e403cc5bfddc33a706a51474dfcb2a4`（发布后重新下载并用 `sha256sum -c` 校验通过；x86_64 运行输出 `hysteria-r 0.4.1`，aarch64 为静态 ELF 且无 `PT_INTERP`）。GHCR `ghcr.io/kaecho/hysteria-r` tags `0.4.1`、`v0.4.1`、`latest`，index digest `sha256:b9bcf587ec22c53ec517692f935d1cdfb256e19e972bb023be9f40e1002eb`，平台 `linux/amd64`、`linux/arm64`。
- CI 运行 [53145519184](https://github.com/kaecho/Hysteria-R/actions/runs/53145519184)（commit `12dc12e`）：`fmt`、`clippy`、`test`（Linux release 全量测试 + 运行时冒烟）、`musl`（x86_64 + aarch64）、`tooling`、`docker` 与 Windows 运行时全部通过；macOS arm64/x86_64 因新增 `config_compat` 用例使用 TUN 名 `hytun0`（macOS 要求 `utunN`）失败，已由后续提交改为 `utun8`（Linux/macOS/Windows 均有效，本地 `config_compat` 12/12 通过）。

**GitHub Actions 实测（v0.4.2）**：

- CI 运行 [53270353427](https://github.com/kaecho/Hysteria-R/actions/runs/53270353427)（commit `24dc2e4`）全部 10 个 job 成功：`fmt`、`clippy`、`test`（Linux release 全量测试 + 运行时冒烟）、`runtime-macos`（arm64 + x86_64）、`runtime-windows`（x86_64）、`musl`（x86_64 + aarch64 静态构建与冒烟）、`tooling`、`docker`。新增的 `shutdown`（含 macOS CLI SIGTERM）、ChromeParrot ECN、BBR ACK-only 与 Mimic 分享 URI 用例均在 macOS/Windows/Linux 上通过。
- Release 工作流 [53271715269](https://github.com/kaecho/Hysteria-R/actions/runs/53271715269)（tag `v0.4.2`，commit `24dc2e4`）全部 job 成功：`prepare`、7 个原生构建、`SHA256SUMS` 生成与 `verify_release.py` 校验、发布前对 Linux glibc/musl x86_64 产物运行 `runtime_smoke.py`、GitHub Release 发布、GHCR 多架构镜像构建推送与 `imagetools`/容器运行验证（容器输出 `hysteria-r 0.4.2`）。
- Release [v0.4.2](https://github.com/kaecho/Hysteria-R/releases/tag/v0.4.2) 为 Latest，包含 7 个归档 + `SHA256SUMS`；发布后重新下载并用 `sha256sum -c SHA256SUMS` 校验全部 7 项通过：`hysteria-r_0.4.2_linux_x86_64-musl.tar.gz` SHA256 `1e5125961fd90d506b91285b16491a19d945d04792d53768c86a9949d19c5969`，`hysteria-r_0.4.2_linux_aarch64-musl.tar.gz` SHA256 `34d8828fa38a2c37697ec66f9783105f179b983453a0a379ecb8b4568ba83e93`；x86_64 musl 运行输出 `hysteria-r 0.4.2` 且 `scripts/runtime_smoke.py` 通过，aarch64 为静态 ELF 且无 `PT_INTERP`。GHCR `ghcr.io/kaecho/hysteria-r` tags `0.4.2`、`v0.4.2`、`latest`，index digest `sha256:3e6dff82198555b38aefaa0888870f12ea932d4afade1ac2d77a16f3270ba973`，平台 `linux/amd64`、`linux/arm64`。

### v0.4.0 发布与真实公网部署验证

在 Oracle Cloud `SanJose02-amd`（`129.159.44.80`，Ubuntu 18.04.6 LTS，glibc 2.27，kernel 5.4）上用 **Release 的 musl 静态产物**部署服务端，验证发布资产与真实公网链路（不使用本地回环或官方服务端）：

- 部署包：`hysteria-r_0.4.0_linux_x86_64-musl.tar.gz`（`SHA256SUMS` 校验通过）；服务端二进制 SHA256 `545df9a090811fcf83e1990c8c5db0b87b9e2f217de540084b9b227addad118e`，`hysteria-r 0.4.0`，systemd 常驻（`/opt/hysteria-r/`，`server.yaml` 权限 0600，`hysteria-r.service` 已 enable）。
- 自签证书：`hysteria-r cert --host "129.159.44.80.sslip.io,129.159.44.80,www.cloudflare.com" --valid-for 90d`；`tls.sniGuard: dns-san`；客户端用 `ca: server.crt` + `pinSHA256`（另测 `insecure: true` + `pinSHA256`）。自签场景下 `ca`、`pinSHA256`、`curl --cacert` 均验证通过；错误 pin 被拒绝（`certificate pin mismatch`）；错误 SNI/无 SNI 被 `dns-san` 拒绝。
- 服务端配置：`listen: :443`（UDP 443；TCP 443 由服务器既有 Docker 服务占用，未触碰）、`speedTest: true`、`acl.inline: direct(all)`、`ech.keyPath`（ECH 公网名 `www.cloudflare.com`）、`masquerade.type: string` + `listenHTTP: :8080` + `listenHTTPS: :8443`（TCP 8080/8443）。
- 本地客户端（`129.159.44.80.sslip.io:443`，SNI 与证书 SAN 匹配）实测：
  - `ping`（QUIC RTT）约 265–359 ms；`ping 127.0.0.1:19011`（经代理 TCP connect）约 204–307 ms。
  - `speedtest --duration 5s`：下载 93.44 Mbps / 上传 65.83 Mbps（另一次 100.11/68.83）；`--data-size 8388608` 通过。
  - SOCKS5 与 HTTP 代理（CONNECT 与非 CONNECT）出口 IP 均为 `129.159.44.80`；HTTP 代理非 CONNECT 访问 `http://129.159.44.80:8080/` 与直连 masquerade HTTP/HTTPS 均返回测试站点 200；`Alt-Svc` 正确。
  - TCP 转发 64 KiB 回显 SHA256 一致；UDP 转发 5/5 回显。
  - `tls.ech` 客户端（服务端 ECH 终止）出口 IP、ping、HTTP 代理与 3s speedtest（109.32/70.23 Mbps）均通过；`quic.disableChromeParrot: true` + `insecure` + pin 客户端通过。
  - 官方 Hysteria v2.14.1 客户端（自签 `insecure` + pin）实测：默认模式、ECH 模式（日志 `ech: true`）、`disableChromeParrot: true` 模式均 `udpEnabled: true` 并成功连接；SOCKS5 出口 IP 正确；`ping` 约 283 ms；3s speedtest 下载 52.82 Mbps / 上传 70.15 Mbps；`disableChromeParrot` 下 UDP 转发 5/5 通过（验证 `AssumePeerMaxDatagramFrameSize` 修复）。
  - 端口跳跃：另起 `listen: :20000-20010` 实例，自动安装 `HYSTERIA-PR-*` iptables REDIRECT 规则；客户端 `server: ...:20000-20010`、`hopInterval: 5s` 下 12s speedtest 下载 114.28 Mbps / 上传 58.26 Mbps（首次尝试遇 QUIC `too many gaps in stream buffer`，重试通过）；停止服务后 iptables 规则与监听清理干净，原有服务器规则未受影响。
- 说明：真实测试使用的临时 TCP/UDP echo 辅助服务（127.0.0.1:19011/19012）与端口跳跃测试实例已在测试后停止并移除；主服务仅保留 `hysteria-r.service`（UDP 443 + masquerade TCP 8080/8443）。测试凭据未写入仓库，仅保存在服务端 0600 配置与本机测试目录（`~/hysteria-real-test/`，0700）。

### v0.4.1 配置/日志/ChromeParrot/流重组修复验证（2027-01-01）

- **测试**：`cargo test --release --locked` 全量 **549 passed + 37 ignored**（0 failed；本机未设置 `HYSTERIA_OFFICIAL`/`PEBBLE_BIN`，官方互通与 Pebble 用例按预期跳过）：lib 329 + 1 ignored、`config_compat` 12、`chrome_parrot` 5 + 4 ignored、`loopback` 15、`commands` 13、`outbound` 16、`realm` 10 + 3 ignored、`sniff` 8、`transparent` 16 + 1 helper、`tun` 6 + 1 helper、`interop_netops` 3 + 7 ignored、`interop_ech` 4、`ech` 11、`acme` 15、`acme_dns` 6 等；`cargo fmt --check`、`cargo build --release --locked`、`scripts/test_release_tooling.py`、`scripts/runtime_smoke.py` 通过；`vendor/quinn-proto` 327 tests 通过（31 个 assembler 用例，含 20,000 gap 上限/小分片防护/连续分片合并）。
- **配置**：官方 v2.14.1 `sniff.enable` 语义与线上 134/107 配置核对；`sniff.enabled` 在 Hysteria-R 报 `unsupported field sniff.enabled (did you mean sniff.enable?)`，官方则静默忽略（实测 `sniff.enabled: "garbage"` 仍可启动，`sniff.enable: "garbage"` 报 FATAL）。
- **真实链路（OpenWrt 路由器 192.168.2.2，Realm → a-image-yilinhughes 18.118.85.144，官方服务端 v2.14.1）**：
  - 路径实测：134→路由器下载上限约 8–10 Mbps（官方 v2.14.1 10/44 约 8.2 Mbps、30/44 约 8.4–9.1 Mbps；220/44 时官方也跌到 0.1–1.6 Mbps）；上传约 43–60 Mbps。
  - 旧 Hysteria-R 0.4.0（`down: 220mbps`）下载 20 MB 在 2.5–5 KB 即因 `too many gaps in stream buffer` 断开；服务端日志出现 144 条 gap 错误。
  - 修复后（gap 上限 20,000 + ChromeParrot 有效窗口 + 初始信用阈值）在 10/44、30/44、220/44、220/44+6.29/15.73 MB、220/44+80/160 MB、30/44+6.29/15.73 MB 全部 **0 次 gap 断连**（服务端日志无新增 gap 错误）。
  - 推荐配置 `bandwidth: {down: 10mbps, up: 44mbps}`：修复后客户端 20 MB 下载 1.05 MB/s（约 8.4 Mbps）、10 MB 上传 3.87 MB/s，与官方 10/44（1.09 MB/s / 3.92 MB/s）接近；`speedtest` 下载 4.8–7.9 Mbps、上传 42.9–43.7 Mbps（路径波动）。
  - 极端超额声明（30/44、220/44）修复后不再断连，但持续 goodput 仍低于官方（30/44 12s speedtest 4.3–4.5 Mbps vs 官方 5.0；220/44 curl 2.5–3.0 Mbps vs 官方 4.6–7.4 Mbps）；根因是有效窗口一次性放大到配置上限、以及 quinn 与 quic-go 的丢包恢复/PTO 差异，不影响按实际带宽配置的推荐场景。
- **日志**：`--log-format console|json` 与官方 zap 输出逐字段核对（时间/颜色/级别/字段空格/JSON 时间浮点/错误字段/`FATAL`）；真实 Realm 客户端日志输出 `client mode`、`connected to server {"addr": "18.118.85.144:34515", "udpEnabled": true, "tx": 5500000, "count": 1}`、`SOCKS5 server listening {"addr": "127.0.0.1:30910"}`。
- **服务端配置**：134 已由 `sniff.enabled` 改为 `sniff.enable` 并重启验证；107 的当前 `/etc/web/config.yaml` 已修正，但其 `/app/start.sh` 会从 `config.dat` 重新生成配置，需在 Modal 应用源中同步修改才能持久化。

### v0.4.2 对齐上游 v2.14.2 验证（2027-01-02）

- **上游差异清单**：`app/v2.14.1..app/v2.14.2` 共 7 个提交（`a9dfca7` 服务端关闭通知、`a352ce2` BBR ACK-only STARTUP、`8dcf134` Mimic + 分享 URI、`74e551a`/`3615048` quic-go 更新、`36dcfd4` gandi、`7363dbe` brotli）；逐项对照见 [CHANGELOG](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)。
- **Go/quic-go 专属项**：每包内存分配与本地 IP 变化后的 `sendmsg: invalid argument` 是 2.14.0 引入的 Go/quic-go 回归；Hysteria-R 使用 Quinn/rustls，客户端不设置源地址，也没有对应代码路径。quic-go v0.67.0 中影响客户端指纹的 ECN 行为已移植；Go 依赖更新不适用于本仓库。
- **测试**：`cargo test --release --locked` 全量 **557 passed + 37 ignored**；`cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo build --release --locked`、`scripts/runtime_smoke.py`、`scripts/test_release_tooling.py` 通过；`vendor/quinn-proto` **328 tests + 3 doc-tests** 通过；24 个示例配置均用构建出的二进制逐个 `check`/`check --server` 通过。CI 在 Linux/macOS（arm64、x86_64）/Windows 全量测试通过（见[CI/CD 与发布验证](#ci-cd-与发布验证)）。
- **服务端关闭通知**：`tests/shutdown.rs` **2/2**；库级用例中客户端约 0.1ms 观察到关闭、服务端约 83ms 完成排空；同地址重启后原 `Client` 约 3–10ms 重连；CLI SIGTERM 用例客户端约 1.6ms 观察到关闭，服务端正常退出并输出 `received signal, shutting down gracefully` 与 `server stopped`。
- **BBR ACK-only**：移植上游 `bbr_startup_test.go` 3 项（0.5/5 Mbps ACK 流 × 三档 profile 保持 STARTUP；满路径退出；丢包退出）；临时禁用 `only_acking` 条件时 ACK 流测试会失败，确认测试有效。
- **ChromeParrot ECN**：库单元测试记录实际出站 `Transmit.ecn`（ChromeParrot 全为 `None`，`disableChromeParrot: true` 有 ECT(0)）；vendored quinn-proto `chrome_parrot_client_disables_ecn` 通过；官方 v2.14.2 ChromeParrot 双向互通仍通过。
- **Mimic + 分享链接**：`client_starts_mimic_with_share_uri_server` 验证 `hysteria2://`/`hy2://` 作为 `server` 时客户端启动 Mimic 并推导 `remote=127.0.0.1:58000`；配置测试覆盖 `hysteria2:4443`/`hy2:4443` 不被误判为 URI，以及重复 `normalize` 的幂等性。
- **官方 v2.14.2 互通**：interop 9/9、interop_ech 4/4、ech 11/11、chrome_parrot 官方 4/4、realm 官方 3/3、interop_netops 7/7、interop_v04 8/8（ACME+ECH 因未安装 Pebble 按预期 SKIP）；详见上方矩阵。
- **未重跑**：完整弱网矩阵（`network.rs --ignored`）与 10 Gbps 级；官方 v2.14.2 的 Go 专属内存/系统调用回归不适用于 Rust 实现。

## 已知差异与限制

- **配置解析**：
  - 官方 viper 静默忽略未知字段；Hysteria-R 严格拒绝未知字段并给出相近字段建议（错误不回显配置值）。因此 `sniff.enabled` 这类官方会被静默忽略的拼写错误在 Hysteria-R 中会直接报错；**正确字段是 `sniff.enable`**（`mimic.enabled`、`realm.portMapping.enabled` 保持 `enabled`）。
  - 官方 `hysteria2+realm://` 分享 URI 出现在官网文档中，但 `app/v2.14.2` 源码尚未实现（仅 `realm://`/`realm+http://`）；Hysteria-R 对齐 v2.14.2，不支持 `hysteria2+realm://` 分享/解析。
  - Hysteria-R 保留的严格校验：`trafficStats.secret` 非空；`quic.sockopts` 服务端报错；`socks5`/`http` 用户名与密码成对；`tls.clientCertificate`/`clientKey` 成对；`masquerade.string.headers` 禁止逐跳头；监听地址需 IP 或 `:port`（上游接受主机名）；`resolver.*.timeout` 100ms–60s；`sniff.timeout` 1ms–24h；`tcpTProxy`/`udpTProxy`/`tcpRedirect.timeout` 1s–86400s；`quic.init* ≤ max*` 且 `maxIncomingStreams ≤ 1000000`。
  - Hysteria-R 接受的扩展字段（官方会忽略）：`acme.eab`/`insecure`/`caFile`、`tcpForwarding.timeout`、`autoFirewall`、`socks5.realm`、`http.disableUDP`、客户端 `quic.maxIncomingStreams`/`disableStatelessReset`、客户端 `realm.heartbeatInterval`。
- **传输/流重组**：
  - ChromeParrot 客户端不再发送 ECN 标记（v0.4.2，对齐上游 v2.14.2/quic-go v0.67.0）；`disableChromeParrot: true` 的普通客户端仍发送 ECT(0)。服务端仍按正常 QUIC 行为发送/处理 ECN。
  - BBR 在“以接收为主、只发 ACK”时把连接视为 app-limited，不再在 ACK 速率处提前结束 STARTUP（v0.4.2，对齐上游 #1764）。Quinn 以数据报（可能 GSO 合并）为单位报告 `on_sent`，ACK-only/ACK-eliciting 计数按数据报而非逐 QUIC 包统计；ACK-only 报文仍会进入带宽采样（与上游 sampler 跳过非重传报文的既有差异）。
  - 服务端关闭时向已连接客户端发送 `CONNECTION_CLOSE`（0x100，HTTP/3 `NO_ERROR`），等待排空最多 2s；客户端可立即重连。`Server::run()` 保持不主动关闭的旧语义，CLI 使用 `run_with_shutdown`。
  - ChromeParrot 传输参数仍通告 Chrome 固定初始窗口（6,291,456 / 15,728,640 字节），有效接收窗口为 `max(配置 max, 初始值)` 并通过 `MAX_DATA`/`MAX_STREAM_DATA` 放大（对齐 quic-go 的 `max(config, initial)` 自动调优上限）；流控更新阈值参考已通告初始信用，大窗口配置不会在初始额度耗尽前卡住。
  - quinn-proto 流重组 gap 上限为 20,000（对齐 quic-go `MaxStreamFrameSorterGaps`），平均分片过小的异常流量仍限制 1,024；修复高丢包/高 BDP 路径上因旧 1,024 上限触发 `too many gaps in stream buffer` 断连的问题。超过 20,000 仍按 QUIC 规范关闭连接，与上游一致。
  - 已知残留：极端超额声明带宽（如 30 Mbps 以上灌入约 9 Mbps 路径）时，Hysteria-R 不再断连但持续 goodput 仍可能低于官方 quic-go（窗口增长/丢包恢复/PTO 差异）；按实际带宽设置 `bandwidth.down` 时两者接近（见 [验证记录](#验证记录)）。
- **代理**：
  - 本地 HTTP 代理的非 CONNECT `https://` 绝对 URI 不支持（需 CONNECT）；CONNECT 必须显式 `host:port`（上游无端口默认 80）。
  - HTTP/2 h2c、HTTP/1.1 Upgrade、h2 extended CONNECT（websocket）是 Hysteria-R 超出上游的增强；上游 HTTP 代理仅 HTTP/1.1 且剥离 Upgrade。
  - 本地代理无 TLS/ALPN h2、无 HTTP/3；`Upgrade: h2c` 不升级；SOCKS5 BIND 返回 7、UDP FRAG 丢弃（与上游一致的不支持/忽略）；不支持 SOCKS5 分片重组。
- **TLS/ECH**：
  - 默认 `tls.sniGuard: dns-san`；无 SNI 连接被 dns-san/strict 拒绝（上游回退本机 IP）；IP/无 SNI 自签场景需 `sniGuard: disable`。
  - ECH 仅在 QUIC 端点终止；`masquerade.listenHTTPS` 不启用 ECH；ECH 密钥不热重载（轮换需合并旧/新密钥并重启）；HRR 未自动化覆盖；ECH+Gecko 未验证。
  - 静态证书热更新按 mtime；写入无效私钥/证书时保留旧证书并记录警告；ACME 不使用静态热更新。
- **TUN**：macOS 实验性、Windows 仅 IPv4/手动路由；不重组 IP 分片；UDP >4096 丢弃；最多 256 TCP 流/128 UDP 会话；仅客户端；与 Mimic/Realms/端口跳跃/透明代理的组合未纳入自动化测试。
- **Realms**：仅 UDP 打洞、单对端地址、无中继回退；依赖外部 rendezvous 与 STUN；不支持端口跳跃/Mimic；NAT 不兼容时失败；`portMapping` 尽力而为；与 TUN/透明代理/ACME+ECH 等组合未验证。
- **Mimic**：仅 Linux；依赖外部二进制/内核 eBPF/权限；未做真实 Mimic 端到端验证；与端口跳跃/Realms/服务端端口范围互斥；DNS/地址变化不更新过滤器。
- **ACME**：单证书；通配符仅 DNS-01；`namedotcom` 移除；无静态证书兜底；首次签发同步等待（默认≤120s）；DNS 传播检查依赖解析器/提供商；`HYSTERIA_ACME_DIR` 仅在 `acme.dir` 未设置时生效；ACME+mTLS 未做端到端；ACME+ECH 端到端见 interop_v04。
- **ACL/DNS/Geo**：表达式为子集（无闭包/谓词/`if` 块/时间函数）；`matches` 用 Rust regex；`$env` 为 struct-like；`dst.ipv4`/`dst.ipv6` 未解析为空字符串；`client?.ip` 未知为空字符串；GeoSite 仅匹配域名；Geo 自动下载默认访问 `cdn.jsdelivr.net`；显式路径不自动更新；`acl test` 不模拟嗅探；`acl test` 拒绝 port 0/空 host（上游接受）且错误文案为 Rust 风格；`check --server` 离线，缺失自动 Geo 数据库延迟到启动解析。
- **BBR/Brutal**：BBR 为适配 Quinn 回调的移植，丢失批次/带宽采样/无独立 pacing 与上游有差异；`on_sent` 自 v0.4.2 起携带 `ack_eliciting`，但按数据报而非逐包计数，ACK-only 报文仍进入采样；Brutal 未逐字节复现 Go 包级调度；1 MB@250ms/5% 方差大；未重跑完整官方弱网对照与 10 Gbps 级测试；回环 profile 数据不代表公网。
- **CLI**：`ping` 无地址输出 `RTT`（fork 兼容；有地址为 TCP connect 时间）；`speedtest` 默认按时间 10s（`--data-size 0` 仍按时间）；`cert` 默认 host 为系统主机名（失败回退 localhost）、`--valid-for` 用 humantime（含 `d`）；`check-update` 用 GitHub Releases API（非上游更新 API），结果仍同时打印到 stdout；`client --qr` 已弃用（用 `share --qr`）。
- **日志**：与上游 v2.14.2（zap）对齐：`console` 为 `RFC3339 本地时间<TAB>彩色大写级别<TAB>消息<TAB>带空格 JSON 字段`（DEBUG 品红、INFO 蓝、WARN 黄、ERROR/FATAL 红，始终带 ANSI），`json` 为紧凑 JSON（`level`、`time` 为 epoch 毫秒浮点、`msg`、字段按调用顺序）；`FATAL` 始终输出，顶层错误由 `main` 记录为 `FATAL <context> {"error": "<anyhow 链>"}` 并以 1 退出；`error` 为 `None` 时字段省略（如干净断开的 `client disconnected`）；`--log-level` 仍只接受 debug/info/warn/error；本地偏移在 Linux/macOS（64 位 Unix）通过 `localtime_r` 获取，Windows 与 32 位 Unix 暂回退 UTC（`Z`）。与上游的差异：`connected to server` 省略 `ech` 字段（Quinn 未暴露 ECH 接受状态）；`server up and running` 与客户端监听器日志报告实际绑定地址（便于 `:0`，上游报告配置字符串）；`mimic stopped` 记为 ERROR 而不退出进程；服务端收到 SIGINT/SIGTERM 时记录 `received signal, shutting down gracefully`，向已连接客户端发送 CONNECTION_CLOSE 并在排空后记录 `server stopped`（与上游一致；排空等待上限 2s）；Hysteria-R 客户端退出时仍不等待 QUIC CONNECTION_CLOSE 发送；服务端在关闭/重启时不再等待空闲超时才记录 `client disconnected`；`--log-level/--log-format` 不再有裸 ready 行（`server ready`/`client ready`/`TUN listening on` 已移除，脚本改解析 `server up and running` 的 `listen` 与监听器 `addr`/`interface` 字段）；调试 env 在未显式指定级别时提升默认级别。
- **平台与发布**：完整功能验证主要在 Linux x86_64；macOS/Windows 运行时 CI 已在 v0.4.0 实际通过（Linux 专属的 netns/TProxy/TUN 等用例在这些平台按 cfg 跳过）；透明代理仅 Linux；TUN macOS/Windows 限制见上；Linux glibc 产物要求 glibc 2.39+（旧发行版用 musl 静态产物）；GitHub Actions 的 macOS/Windows/musl 运行、Release 的 7 个资产与 GHCR 多架构镜像均已在 v0.4.0 实际验证。
- **其它**：管理 API 明文、缺 `/dump/streams`；无每用户带宽配额；`auth.http` 超时 8s（上游 10s）；`auth.command` 参数在进程列表可见；无 DNS 出站（仅 ACL 前置 resolver）；无 10 Gbps 级基准；部分跨特性组合（Mimic+ChromeParrot、TUN+Realms、ECH+Gecko、ACME+mTLS）未做端到端验证。
