# Gecko 混淆

Gecko 是 Hysteria 2 的实验性混淆层（上游自 v2.9.2 起提供），在 [Salamander](https://v2.hysteria.network/zh/docs/advanced/Full-Client-Config/#_4) 的基础上进一步打乱 QUIC 握手的报文大小：Salamander 负责把每个 UDP 数据报变成无特征随机字节，Gecko 则把 QUIC 长头部（握手）包拆成 2–8 个随机大小、随机填充的分片，短头部（数据）包保持原样。它用于对抗按握手包大小做统计指纹的 DPI。

Hysteria-R 的 Gecko 实现与上游 v2.14.2 的线格式一致，客户端和服务端均已实现并完成双向互通（见[兼容性记录](../reference/compatibility.md)）。Gecko 不承担 TLS 身份验证；TLS 证书校验与认证仍由上层完成。

示例：[examples/gecko.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko.yaml)（客户端）与 [examples/gecko-server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko-server.yaml)（服务端）。

## 配置

客户端和服务端使用相同结构，`password` 必须一致：

```yaml
# 客户端
obfs:
  type: gecko
  gecko:
    password: "replace-with-a-strong-password"
    minPacketSize: 512    # 可选，默认 512
    maxPacketSize: 1200   # 可选，默认 1200
```

```yaml
# 服务端
obfs:
  type: gecko
  gecko:
    password: "replace-with-a-strong-password"
    minPacketSize: 512
    maxPacketSize: 1200
```

字段与校验：

| 字段 | 默认 | 约束 |
| --- | --- | --- |
| `obfs.type` | 无 | `gecko`、`salamander` 或 `plain`（也接受省略 `obfs`） |
| `obfs.gecko.password` | 无 | 必填，至少 4 字节；两端必须一致 |
| `obfs.gecko.minPacketSize` | `512` | 必须 `> 0`，且 `minPacketSize <= maxPacketSize` |
| `obfs.gecko.maxPacketSize` | `1200` | 必须 `<= 2048` |

`obfs.type: gecko` 但缺少 `obfs.gecko`、密码过短或范围非法时，`check`/启动会报错。`minPacketSize`/`maxPacketSize` 是发送端行为，接收端可以解出任意合法分片（单包重组上限 4096 字节）；仍建议两端配置相同范围，便于排查和保持一致。

### 分享 URI

`hysteria-r share` 会在 URI 中写入 `obfs=gecko&obfs-password=...`，但**不包含** `minPacketSize`/`maxPacketSize`；导入方未配置时使用默认值 512/1200。URI 含混淆密码，应视为敏感信息。

## 线格式与行为

Gecko 在 Salamander 之外再包一层帧。每个 QUIC 长头部包（首字节最高位为 1）被拆成 `2..=8` 个分片；每个分片按以下帧头发送，再经 Salamander 加盐混淆：

| 偏移 | 长度 | 含义 |
| --- | ---: | --- |
| 0 | 1 | 固定 `0x80`（分片标记） |
| 1 | 1 | `msgID`，同一原始包的分片共用，发送端递增 |
| 2 | 1 | 高 4 位 `chunkIdx`，低 4 位 `totalChunks` |
| 3 | 2 | `padLen`（大端 u16） |
| 5 | `padLen` | 随机填充字节，接收端忽略 |
| 5+`padLen` | 剩余 | 分片负载 |

发送端会尽量让每个 UDP 数据报（含 8 字节 Salamander salt）落在 `[minPacketSize, maxPacketSize]` 内；如果分片本身已超过上限，则不再填充。短头部包（首字节最高位为 0）直接交给 Salamander，不拆分。

接收端行为：

- 按 `(来源地址, msgID)` 重组；分片可乱序到达，重复分片或 `chunkIdx >= totalChunks` 会被丢弃。
- 重组条目有效期 8 秒；全局最多 4096 个待重组条目，每个来源最多 8 个，单个原始包重组后上限 4096 字节；待交付队列上限 1024 个数据报。超限时丢弃最旧条目/数据报，防止内存被放大攻击耗尽。
- 非法帧（过短、`totalChunks` 不在 2–8、`padLen` 越界、索引越界等）静默丢弃，不会断开连接。
- 分片帧与短头部包通过首字节 `0x80` 位区分：发送端只对首字节最高位为 1 的 QUIC 长头部包分片，接收端看到最高位为 1 的帧按分片解析、否则按普通数据包交给 Quinn。

## 与其它功能的关系

- **端口跳跃**：Gecko 层包裹在跳跃 socket 之上，实现上可以叠加（每个分片仍按当前端口发送）。已验证 Rust 客户端（Gecko + 端口段）→ 官方服务端在 netns `REDIRECT` 下跳前/跳后 TCP 通过；`interop_netops` 还验证了官方 Gecko 服务端（端口段 + 自动防火墙）+ Rust 客户端（Gecko + 端口跳跃 + 透明 `autoFirewall`）组合。
- **ECH**：ECH 只加密 TLS ClientHello 中的 SNI；开启 Gecko 后整条连接已不再呈现标准 QUIC 特征，官方文档认为 ECH 不会带来额外收益。两者可同时配置，但组合未单独做自动化验证。
- **ChromeParrot**：ChromeParrot 修改 QUIC/TLS 握手结构，Gecko 修改 UDP 分片/填充；两者可同时配置（ChromeParrot 默认开启，Gecko 互通测试实际上已同时覆盖 ChromeParrot 默认路径），未做指纹级组合验证。
- **Mimic**：Mimic 在内核 eBPF 层把 UDP 流伪装成 TCP；与 Gecko 相互独立，可同时配置，但未做自动化验证。Mimic 与端口跳跃/Realms 互斥（见 [Mimic](mimic.md)）。
- **透明代理**：`tests/transparent.rs::transparent_gecko_end_to_end` 验证透明 TProxy（`autoFirewall`）+ Gecko 的 TCP/UDP 端到端；`interop_netops` 验证官方 Gecko 服务端 + 端口段 + 透明代理组合。
- **TUN / Realms**：Gecko 与 TUN、Realms 可同时配置（Realms 下 Gecko 已由 `tests/realm.rs::rust_client_server_with_obfs` 验证），TUN 组合未验证。
- **Salamander**：两者互斥，`obfs.type` 只能选其一；密码不同或类型不匹配时连接表现为超时/失败，通常如同服务端未运行。
- **服务端**：Rust 服务端与官方服务端均支持 Gecko；Rust 客户端与官方客户端双向互通已实测（TCP、UDP，含 3000 字节 UDP 分片）。

## 验证

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/gecko-server.yaml
./target/release/hysteria-r check -c examples/gecko.yaml
./target/release/hysteria-r server -c examples/gecko-server.yaml
./target/release/hysteria-r client -c examples/gecko.yaml
```

进程内测试覆盖 Gecko 下的 TCP/UDP 双向传输：

```sh
cargo test --release --locked --test features -- --nocapture
```

与官方 v2.14.2 的互通测试见 [tests/interop.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop.rs) 和[兼容性记录](../reference/compatibility.md)。

## 限制

- 上游将 Gecko 标为实验性功能；Hysteria-R 的帧处理与参数范围按 v2.14.2 实现，不保证与更早或未来版本互通。
- 只对 QUIC 长头部（握手）包做分片；短头部数据包仅经 Salamander 混淆。它不会把流量伪装成 TCP，也不改变 QUIC 的版本或 ALPN。
- 不提供 `obfs.gecko` 的逐包调试输出；排障时请先核对两端密码、类型与版本。
- 若网络完全阻断 UDP，Gecko 也无能为力；若 DPI 检查 TCP 外观或 QUIC 握手指纹，可考虑 [Mimic](mimic.md) 或 [ChromeParrot](chrome-parrot.md)（两者与 Gecko 的组合未做端到端验证）。
