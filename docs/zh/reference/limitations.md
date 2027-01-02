# 限制与未实现

以下是 v0.4.2 已知的限制、与上游的差异或尚未验证的项目。不要期待完整的上游功能集。字段级参考见[配置说明](configuration.md)；实测结果与测试细节见[兼容性与测试记录](compatibility.md)。

## 配置解析

- 字段名与官方 v2.14.2 一致且严格解析；未知字段会报错并给出相近字段建议（如 `sniff.enabled` → `did you mean sniff.enable?`），且错误信息不回显配置值。官方 viper 会静默忽略未知字段，因此 `sniff.enabled: true` 在官方服务端不会报错，但嗅探实际并未启用；Hysteria-R 会明确报错。官方字段是 `sniff.enable`，而 `mimic.enabled` 与 `realm.portMapping.enabled` 保留 `enabled`。
- 官方 `hysteria2+realm://` 分享 URI 仅出现在官方文档中，`app/v2.14.2` 源码并未实现；Hysteria-R 对齐 v2.14.2（支持 `realm://`/`realm+http://`）。
- Hysteria-R 保留的严格校验：`trafficStats.secret` 必须非空，`quic.sockopts` 仅限客户端，`socks5`/`http` 的用户名与密码必须成对，`tls.clientCertificate`/`clientKey` 必须成对，监听地址必须是 IP 或 `:port`，`resolver.*.timeout` 必须为 100ms–60s，`sniff.timeout` 必须为 1ms–24h，`quic.init* ≤ max*` 等；完整列表见[兼容性与测试记录](compatibility.md#已知差异与限制)。

## 代理协议边界

- 本地 HTTP 代理不支持非 CONNECT 的 `https://` 绝对 URI（需使用 CONNECT）；CONNECT 目标必须显式包含 `host:port`（上游未指定端口时默认使用 80 端口）。
- HTTP/1.1 Upgrade、HTTP/2 h2c（prior knowledge）与 HTTP/2 extended CONNECT（仅 WebSocket）是 Hysteria-R **超出上游 v2.14.2 的增强**（上游仅支持 HTTP/1.1 且会剥离 Upgrade）；本地代理无 TLS/ALPN h2，`Upgrade: h2c` 不会升级（按普通 HTTP/1.1 处理）。
- SOCKS5 BIND 返回码 7，UDP 分片（FRAG≠0）直接丢弃且不重组——这些不支持项与上游一致；SOCKS5 UDP ASSOCIATE 正常工作。
- 本地代理不支持 HTTP/3；HTTP/2 仅支持 h2c prior knowledge；不提供 WebSocket 之外的 extended CONNECT 协议。

## 平台与系统集成

- 完整功能验证主要在 Linux x86_64 上进行；macOS/Windows 运行时测试与冒烟已在 v0.4.0 CI 中实际通过（Linux 专属的 netns/TProxy/TUN 用例在这些平台按 cfg 跳过）。
- 透明代理仅支持 Linux；Windows/macOS 不支持透明代理；UDP TProxy 单包上限为 4096 字节；不代理 ICMP。见[透明代理](../guides/transparent.md)。
- TUN：Linux 完整支持；macOS 为实验性（未在 CI 验证）；Windows 仅 IPv4/手动路由（不支持 IPv6/自动路由）；不重组 IP 分片；UDP >4096 丢弃；最多 256 TCP 流/128 UDP 会话。见 [TUN](../guides/tun.md)。
- Mimic 仅支持 Linux，依赖外部二进制/内核 eBPF，未对真实 Mimic 做端到端验证，且与端口跳跃/Realms/服务端端口段互斥。见 [Mimic](../guides/mimic.md)。

## Realms

- 仅支持 UDP 打洞、单对端地址，且无中继回退；依赖外部 rendezvous 服务与 STUN；不支持端口跳跃/Mimic；NAT 类型不兼容时可能失败；`portMapping` 为尽力而为；Realms 与 TUN/透明代理等组合尚未验证。见 [Realms](../guides/realm.md)。

## ECH 与 TLS

- 服务端 ECH 仅在 QUIC 端点终止；`masquerade.listenHTTPS` 不启用 ECH；ECH 密钥不热重载（轮换需合并旧/新密钥并重启）；HRR 路径未纳入自动化覆盖；ECH+Gecko 未验证。
- SNI Guard 默认 `dns-san`；无 SNI 的连接在 `dns-san`/`strict` 下被拒绝（上游会回退到本机 IP 匹配）；IP/无 SNI 的自签场景需设置 `sniGuard: disable`。
- 静态证书热更新按 mtime 判断；ACME 不使用静态热更新。

见 [ECH](../guides/ech.md) 与 [TLS](../guides/tls.md)。

## ACME

- 仅使用单张证书（不支持按 SNI 选择证书）；通配符仅支持 DNS-01；不支持 `namedotcom`；无静态证书兜底；首次签发在启动时同步阻塞（默认最长 120s）；DNS 传播检查依赖解析器与提供商 API；ACME+ECH 的 Pebble 端到端结果见[兼容性与测试记录](compatibility.md)。见 [ACME](../guides/acme.md)。

## ACL、DNS 与 Geo

- 表达式语言是 expr-lang 的子集（不支持闭包/谓词/`if` 块/时间函数）；`matches` 使用 Rust regex；GeoSite 仅匹配域名（IP 字面量需借助嗅探）；Geo 自动下载默认访问 `cdn.jsdelivr.net`；显式路径不会自动更新；`acl test` 不模拟嗅探；`acl test` 拒绝 port 0/空 host（上游接受），且错误文案为 Rust 风格。见 [ACL](../guides/acl.md) 与 [GeoIP/GeoSite](../guides/geoip.md)。

## BBR 与 Brutal

- BBR 是适配 Quinn 回调的移植，并非逐包/逐字节复现上游（`on_sent` 现携带 `ack_eliciting`，但按数据报而非逐 QUIC 包计数；ACK-only 数据报仍会进入带宽采样）；Brutal 未逐字节复现 Go 的包级调度；1 MB 短传输在 250 ms/5% 下方差大；v0.4.0 未重跑完整的官方弱网对照或 10 Gbps 级测试；回环 profile 数据不代表公网表现。见 [BBR 与 Brutal](../guides/bbr.md)。

## 代理增强的兼容性

- HTTP/2/Upgrade 仅为本地代理的增强；`masquerade.listenHTTPS` 仅支持 HTTP/1.1；HTTP/3 伪装站点不处理 `CONNECT`。见 [Masquerade](../guides/masq.md)。

## 与上游的 CLI 差异

- `ping` 不带地址时输出 `RTT X.XX ms`（fork 兼容；带地址时输出 TCP connect 时间）；`speedtest` 默认按时间运行 10 秒（`--data-size 0` 仍按时间）；`cert` 默认使用系统主机名（失败时回退 localhost），`--valid-for` 支持 humantime（含 `d`）；`check-update` 使用 GitHub Releases API（与上游更新 API 不同），结果仍会同时打印到 stdout；`acl test` 拒绝 port 0/空 host；日志格式已对齐上游 zap（console/json、本地时间 RFC3339、epoch 毫秒浮点、FATAL），但 `connected to server` 省略官方的 `ech` 字段（Quinn 未暴露 ECH 接受状态），`server up and running` 与监听器日志报告实际绑定地址而非配置字符串，`mimic stopped` 记为 ERROR 但不退出进程；服务端收到 SIGINT/SIGTERM 后会通知客户端并记录 `server stopped`，但 Hysteria-R 客户端退出时仍不等待 QUIC CONNECTION_CLOSE 发送；未显式指定日志级别时，调试环境变量会提升默认级别。上游 CLI 中未实现的细节，以最终 help 输出为准。见 [CLI 命令](cli.md)。

## 服务端与管理

- 管理 API 为明文 HTTP，缺少 `/dump/streams`；无每用户带宽配额；`trafficStats` 需要独立密钥；`auth.command` 参数在进程列表中可见；`auth.http` 超时为 8 秒（上游为 10 秒）。

## 未实现与未覆盖

- 本地代理的 HTTP/2/Upgrade 是超出上游的扩展（上游仅支持 HTTP/1.1 且会剥离 Upgrade）；SOCKS5 BIND/UDP 分片不支持/被忽略，与上游一致；无 DNS 出站（仅有 ACL 前置 resolver）；无 TUN 服务端；Windows/macOS 不支持透明代理；未重跑 10 Gbps 级基准与完整官方弱网矩阵；部分跨特性组合（如 Mimic+ChromeParrot、TUN+Realms、ECH+Gecko、ACME+mTLS 端到端）尚未验证。

## 发布

- GitHub Actions 的 macOS/Windows/musl 运行、Release 的 7 个资产与 GHCR 多架构镜像均已在 v0.4.0 实际验证；Linux glibc 产物要求 glibc 2.39+（旧发行版请使用 musl 静态产物）。见[开发、测试与发布](development.md)。

## 相关页面

- [配置说明](configuration.md)
- [CLI 命令](cli.md)
- [开发、测试与发布](development.md)
- [兼容性与测试记录](compatibility.md)
