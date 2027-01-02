# 从零重写 Hysteria 2 的可行性

> **状态更新（v0.4.2，2027-01-02）**：本文是 0.1 原型阶段的调查与工作量评估，保留作历史记录；当前实现范围、限制与实测结果以 [v0.4.2 兼容性记录](compatibility.md) 为准。立项时列出的基础能力已在 v0.2.0/v0.3.0/v0.4.0 落地：QUIC/TLS 1.3/HTTP/3 双端、多用户与 HTTP/命令认证、TCP/UDP 多目标转发、SOCKS5/HTTP 共端口、Salamander、ACL、管理 API、测速、证书生成、分享 URI（v0.2.0）；端口跳跃、Gecko、客户端 ECH、ACME 自动证书、Linux TProxy/Redirect、GeoIP/GeoSite ACL、弱网调优、CI/CD 与跨平台发布（v0.3.0）；TUN、Realms、服务端 ECH 与 ECH 重试/轮换、Mimic、ChromeParrot、BBR 三档与 Brutal 调优、表达式 ACL/出站/自定义 resolver/嗅探/Geo 自动更新、masquerade 反向代理与 HTTP/HTTPS 监听、SNI Guard 与静态证书热更新、socket 选项与 `disableStatelessReset`/`auth.http.insecure`、ACME DNS-01/通配符/ZeroSSL/EAB/缓存锁/同步首签、服务端端口段与自动防火墙、TProxy autoFirewall 与 UDP 双栈、`ech`/`acl`/`qr`/`ping`/`speedtest`/`cert`/`check-update`/日志/配置搜索等 CLI、HTTP/2 h2c + HTTP/1.1 Upgrade 代理增强、macOS/Windows 运行时 CI、musl 静态产物与 GHCR 镜像（v0.4.0）。仍与上游存在差异或未覆盖：SOCKS5 BIND/UDP 分片（与上游一致地不支持/忽略）、非 CONNECT `https://` 绝对 URI、CONNECT 端口默认值、`masquerade.listenHTTPS` 仅 HTTP/1.1、ECH 仅 QUIC 端点、TUN macOS/Windows 平台限制、部分跨特性组合与真实 Mimic/公网弱网/10 Gbps 级验证。下文“实测证据”“功能差距”等为 0.1 原型阶段的历史结论，部分条目已被后续版本覆盖。
>
> 历史结论（0.1 原型阶段）：功能清单和测试结果已随重写推进。当前状态见 [v0.4.2 兼容性记录](compatibility.md)。

**建议立项。** Rust 客户端和服务端已能独立完成认证、TCP 转发和 UDP 分片传输。整仓功能覆盖在工程上可行，默认 QUIC 库能否复现上游所有传输行为及弱网性能仍需专项验证。当前成果是可执行的原型，距离生产替换还有多个里程碑。

调查日期为 2026-12-31。基准为 [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)，三个 Go 模块的标签均指向 [9e099131](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0)。调查时 master 在此基础上还有 [4 个提交](https://github.com/HyNetworks/hysteria/compare/9e099131c474a699d2c310bab676d0d717c497f0...8dcf134363dfbb333ad7c312a745d463aa8f5218)，互通结果仅对应上述稳定版。目标范围是 Hysteria 2，旧版 1.x 不在此次评估范围内。

## 独立实现的边界

- 在 Rust 中实现 Hysteria 的协议、会话、拥塞策略、代理模式、扩展、配置和命令行。保留线上协议和配置行为，重建测试、构建、打包和发布流程。Go 调用方需改用新的 Rust 接口，无法原样导入 Rust 库。
- 阅读了[协议规范](https://v2.hysteria.network/zh/docs/developers/Protocol/)和上游源码以核对行为。Rust 工程没有复制 Go 源文件、链接原库、调用官方可执行文件或使用其他 Hysteria 协议库。官方程序只在工作区外充当互通测试对端。
- 采用通用库 Tokio、Quinn、h3、h3-quinn 和 rustls。加密后端 [AWS-LC](https://docs.rs/aws-lc-rs/latest/aws_lc_rs/) 含原生代码。若将范围扩大到要求所有传递依赖也必须为纯 Rust，则需要重新选型并验证加密后端和系统接口。
- 上游使用 [MIT 许可](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/LICENSE.md)。保留的 [上游声明](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md) 用于来源说明。项目未导入上游图标、发布脚本或测试代码。

## 实测证据

测试环境为 Linux x86_64、Rust 1.101.0 和本地 IPv4 回环。使用临时证书、相同口令和本机 TCP/UDP 回显服务。除标明的选项外，官方端采用默认 QUIC 配置，不设置固定带宽。每组运行 4 路并发 TCP 回显，每路传输 65536 至 65539 字节，再发送并检查两个不同大小的 UDP 包。3000 字节用例需要在 QUIC DATAGRAM 层之上分片和重组。

| 客户端 → 服务端 | 认证 | TCP | UDP 32 字节 | UDP 3000 字节 |
| --- | --- | --- | --- | --- |
| Rust → Rust | 通过 | 通过 | 通过 | 通过 |
| Rust → 官方 v2.14.1 | 通过 | 通过 | 通过 | 通过 |
| 官方 v2.14.1 → Rust | 通过 | 通过 | 通过 | 通过 |
| 官方关闭 ChromeParrot → Rust | 通过 | 通过 | 未协商 | 未协商，未发大包 |

**UDP 例外有明确原因。** [官方客户端](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/client/client.go#L79-L97)请求省略 `max_datagram_frame_size`，其 [QUIC 分支](https://github.com/apernet/quic-go/blob/2895f039137a/config.go#L114-L123) 在默认启用 ChromeParrot 时又会发送该参数。设 `quic.disableChromeParrot: true` 后，官方客户端日志显示 `udpEnabled: false`。按 [RFC 9221 §3](https://datatracker.ietf.org/doc/html/rfc9221#section-3)，缺失参数时不能向对方发 DATAGRAM。[Quinn](https://docs.rs/quinn/0.11.12/quinn/struct.Connection.html#method.max_datagram_size) 此时报告无法发送，Rust 服务端明确返回 UDP 不可用。上游服务端会为缺失参数的对端假定一个数据报上限。完整兼容方案需单独评估这一差异。

**可复验的独立性。** 缓存依赖后，使用仅包含 Rust 和本机构建工具的 PATH，在 Go 不可用的条件下执行离线 release 构建和测试。8 个单元测试、3 个 Rust 进程间测试通过。测试覆盖长度边界、乱序与重复分片、失效分片、不同 UDP 来源、半关闭、证书名称、错误口令、UDP 不可用和目标限制。复验方法见 [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md)。跨语言对照实验与常规 Cargo 测试分开进行。

这里尚未测量公网吞吐、延迟、CPU、内存、丢包恢复或长时间稳定性，不能据此断言 Rust 更快。

## 整仓工作量

基于标签中的 Git 跟踪文件统计。非测试列排除 `*_test.go`，保留注释和空行。最后一列另外排除 mock 文件、mocks 目录、utils_test 目录和生成的 protobuf 文件。行数只用于识别范围。

| 模块 | 非测试 Go 文件 | 测试文件 | 非测试行数 | 进一步排除生成物与辅助文件后 |
| --- | ---: | ---: | ---: | ---: |
| [core](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/core) | 38 | 20 | 7,817 | 5,531 |
| [extras](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/extras) | 54 | 33 | 9,143 | 8,001 |
| [app](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/app) | 54 | 26 | 11,115 | 10,397 |
| 合计 | 146 | 79 | 28,075 | 23,929 |

另有外部定制 QUIC 实现、平台集成、构建脚本及发布流程。上游 [构建清单](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/platforms.txt) 列出 27 个目标组合，包含 CPU 变体。单机通过测试只覆盖其中一种环境。

## 功能差距和技术路线

以官方[客户端配置](https://v2.hysteria.network/zh/docs/advanced/Full-Client-Config/)和[服务端配置](https://v2.hysteria.network/zh/docs/advanced/Full-Server-Config/)为功能核对表。

| 范围 | 当前验证 | 仍需独立实现或验证 | 风险 |
| --- | --- | --- | --- |
| QUIC、TLS、HTTP/3 | 双端 TLS 1.3、名称验证、口令认证、HTTP 233 和 404 | 认证后 HTTP/3 与代理流并存、完整站点与反向代理、证书热更新、mTLS、ECH、ACME 与 DNS 提供商 | 高 |
| TCP、UDP 和连接管理 | 固定 IP 目标、并发流、会话隔离、分片与有界重组 | 域名和多目标、UDP 回包地址策略、自动重连、Fast Open、取消、限流和长稳测试 | 中 |
| 拥塞与带宽 | Quinn 的 BBR 和 NewReno 可选，支持自适应模式 | Brutal、上下行速率协商、丢包补偿、上游三档 BBR 及弱网基准 | 高 |
| 常用客户端入口 | 一条 TCP 和可选 UDP 转发规则 | SOCKS5、HTTP/CONNECT、共端口识别、多个监听器及并发关闭行为 | 中 |
| 服务端策略 | 固定口令及单目标限制 | 用户密码、HTTP/命令认证、流量统计 API、ACL 表达式与旧规则、Geo 数据、DNS、出站代理和协议识别 | 中高 |
| 传输扩展 | 标准 QUIC 数据报 | Salamander、Gecko、端口跳跃、Realms、STUN、端口映射、ChromeParrot 行为及 Mimic 集成 | 高 |
| 系统集成 | 本机普通套接字 | TUN、TProxy、Redirect、路由与防火墙回滚、FD 控制、平台套接字选项 | 高 |
| 应用及分发 | Rust CLI、锁定依赖和独立测试 | YAML 等配置兼容、分享链接、二维码、测速、诊断、升级、容器、服务脚本、发布矩阵及文档 | 中高 |

### 三个影响立项的技术点

1. **拥塞控制。** [上游 Brutal](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/internal/congestion/brutal/brutal.go) 同时管理窗口、丢包补偿和发包节奏。[Quinn 的控制器接口](https://docs.rs/quinn/0.11.12/quinn/congestion/trait.Controller.html) 可调整窗口，但 [quinn-proto 的发包调度](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/pacing.rs) 还会独立计算发送时机。要复现相同速率曲线，可能需要扩展 Rust 传输库。先做发送速率与丢包反馈实验，再决定是否维护 Rust 分支。
2. **同一连接的流分派。** [上游服务端](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/server/server.go#L118-L137) 在 HTTP/3 服务中分派代理流。原型认证后保留 HTTP/3 对象，后续双向流交给 Rust 转发器。完整版本需要统一分派入口，继续处理控制流、普通请求和异常流。应覆盖并发请求、未认证访问、超时和断开。
3. **底层传输和平台。** [Quinn 的 UDP 接口](https://docs.rs/quinn/0.11.12/quinn/trait.AsyncUdpSocket.html) 能接入自定义收发逻辑，仍要验证路径 MTU、批量收发和地址变化。[tun-rs](https://docs.rs/tun-rs/latest/tun_rs/) 可作为设备层候选。还要独立处理网络栈、路由、权限和异常退出后的恢复，并逐项验证不同 CPU 架构能否编译及运行。

## 里程碑与预算

以下为熟悉 Rust、QUIC 和系统网络的工程师全职投入估算，含测试和集成。目标为上述稳定版的功能覆盖。硬件可用性、QUIC 库维护及各平台调试会显著影响工期。

| 阶段 | 验收条件 | 估计投入 |
| --- | --- | ---: |
| 1. 传输库验证 | 明确 Brutal 发包调度、数据报协商及混合流处理的可行方案，完成首轮弱网对照 | 3–5 人周 |
| 2. 核心和常用入口 | 可复用的 Rust 核心库、连接恢复、多目标、SOCKS5、HTTP 和基础配置通过双向互通 | 6–10 人周 |
| 3. 服务端及工具 | ACL、DNS、认证、流量、证书、站点、CLI 和配置行为通过用例对照 | 8–14 人周 |
| 4. 传输与高级功能 | 拥塞策略、带宽、扩展传输与 Realms 等在目标网络环境下通过验收 | 10–18 人周 |
| 5. 系统及发布 | TUN 与透明代理完成系统级测试，逐项验证构建矩阵、升级、回滚、稳定性及文档 | 12–24 人周 |
| 总计 | 完整功能替换的早期估算 | **39–71 人周** |

建议先在相同机器、证书和链路条件下，对照官方双端、Rust 双端和两个交叉方向。分别测试 0%、1%、5% 丢包，20、100、250 毫秒 RTT 及单流和多流。记录有效吞吐、延迟分位数、CPU、峰值内存、连接恢复和实际发送速率。以此决定 QUIC 库选型，再确定完整迁移排期。
