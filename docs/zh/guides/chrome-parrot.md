# ChromeParrot（QUIC 指纹模仿）

ChromeParrot 让客户端的 QUIC/TLS 握手在结构上看起来像 Google Chrome 的 QUIC 连接。上游 Hysteria v2.14.2 默认启用该行为；Hysteria-R 的客户端同样**默认启用**，并把 QUIC 传输参数、Initial 包布局与 TLS ClientHello 调整到与官方 ChromeParrot 一致的结构。服务端不需要（也不）模仿 Chrome，可同时接受 Chrome 指纹与普通 Quinn/rustls 客户端。

若不需要该行为，设置：

```yaml
quic:
  disableChromeParrot: true
```

示例：[examples/chrome-parrot.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/chrome-parrot.yaml)（显式关闭 ChromeParrot 的客户端配置）。

## 模仿范围

客户端在 `quic.disableChromeParrot` 为 `false`（默认）时启用以下行为：

### QUIC 传输参数与 Initial 包

- 传输参数值固定为 Chrome 的取值：
  - `max_idle_timeout = 30000` ms、`max_udp_payload_size = 1472`；
  - `initial_max_data = 15728640`、三个 `initial_max_stream_data_* = 6291456`；
  - `initial_max_streams_bidi = 100`、`initial_max_streams_uni = 103`、`max_datagram_frame_size = 65536`；
  - 省略 `ack_delay_exponent`、`max_ack_delay`、`disable_active_migration`、`active_connection_id_limit`；
  - 携带 `version_information`（0x11，chosen=1 且带 GREASE 版本）、`google_connection_options`（0x3128，值为 `ORIG`）；
  - 额外带一个 GREASE 传输参数（大保留 ID、随机长度 ≤15、ID 满足 `31*N+27`）；参数顺序随机。
- 客户端源连接 ID 长度为 0，Initial 的 DCID 为 8 字节；包号从 1 开始（而非 0）；Initial 数据报填充到 1250 字节；CRYPTO 数据做 chaos 保护（PING/PADDING 打乱）；不合并多个 QUIC 包到一个数据报。
- 不进行 QUIC fixed-bit greasing。
- **不发送 ECN 标记（v0.4.2，对齐上游 v2.14.2 / quic-go v0.67.0）**：ChromeParrot 客户端出站数据包不设置 ECN（连接建立及路径迁移后 `sending_ecn = false`）；`quic.disableChromeParrot: true` 的普通客户端仍发送 ECT(0)。服务端不受影响，仍按正常 QUIC ECN 处理。
- **接收窗口**：传输参数始终通告 Chrome 的初始窗口（`initial_max_data = 15728640`、`initial_max_stream_data_* = 6291456`）；本地有效接收窗口取 `max(配置的 maxStreamReceiveWindow/maxConnReceiveWindow, Chrome 初始值)`，应用读取后通过 `MAX_DATA`/`MAX_STREAM_DATA` 放大到配置上限（对齐 quic-go 的 `max(config, initial)` 自动调优上限）。流控更新阈值同时参考已通告的初始信用（`min(有效窗口/8, 初始信用/2)`），因此把 max 窗口配到 80/160 MB 这类远大于初始信用的值时也不会在对端耗尽初始额度前卡住。
- **流重组 gap 上限**：quinn-proto 的流重组上限为 20,000 个不连续片段（对齐 quic-go `MaxStreamFrameSorterGaps`）；对平均分片过小的异常流量仍保留 1,024 的防 DoS 上限。高丢包/高 BDP 路径上不再因为 1,024 的旧上限误触发 `too many gaps in stream buffer` 断连。

### TLS ClientHello

- 密码套件固定为 `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384`、`TLS_CHACHA20_POLY1305_SHA256`（0x1301/0x1302/0x1303）。
- 支持组（supported_groups）顺序为 `X25519MLKEM768`、`X25519`、`secp256r1`、`secp384r1`（0x11EC/0x001D/0x0017/0x0018）；key_share 发送 `X25519MLKEM768`（1216 字节）与 `X25519`（32 字节）。
- 签名算法列表为 Chrome 顺序：`0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201`。
- 扩展集合：SNI、supported_groups、signature_algorithms、ALPN（`h3`）、compress_certificate（brotli，`02 00 02`）、supported_versions（仅 TLS 1.3）、psk_key_exchange_modes（DHE）、key_share、quic_transport_parameters、ALPS（0x44CD，`h3`）、trust_anchors（0xCA34，Chrome 的 28 个固定锚点）、ECH（0xFE0D，真实 ECH 或 GREASE ECH）；扩展顺序随机。
- 禁用会话恢复与 0-RTT early data（与上游 ChromeParrot 一致）；`legacy_version = 0x0303`、空 session_id。
- 配置了 `tls.ech` 时发送真实 ECH；未配置时发送 Chrome 形状的 GREASE ECH。

## 与官方 v2.14.2 的对照

Hysteria-R 的结构检查与官方捕获结果逐项对齐（见 [tools/compare_fingerprint.py](https://github.com/kaecho/Hysteria-R/blob/main/tools/compare_fingerprint.py) 与 [tests/chrome_parrot.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/chrome_parrot.rs)）：

- `tools/fixtures/official_chrome_parrot.json` / `rust_chrome_parrot.json`：普通 ChromeParrot 客户端；
- `tools/fixtures/official_chrome_parrot_ech.json` / `rust_chrome_parrot_ech.json`：启用 ECH 的 ChromeParrot 客户端；
- `tools/fixtures/rust_disable_chrome_parrot.json`：`disableChromeParrot: true` 的普通 Quinn/rustls 回退（1200 字节 Initial、非零 CID、无 ALPS/trust_anchors/ECH 扩展）。

比对覆盖：Initial 数据报数量/大小/DCID/SCID/包号/头部长度、帧类型（PING/CRYPTO/PADDING）、ClientHello 密码套件/扩展集合/组/签名算法/key_share/ALPN/ALPS/compress_certificate/supported_versions/psk 模式/trust anchors、传输参数 ID 集合与固定值、GREASE 参数与 version_information、`google_connection_options`。随机值（DCID、key share、GREASE ID、扩展顺序、ECH 载荷长度、传输参数 GREASE 长度）每次连接不同，不要求逐字节一致。

### 已知差异

- 只模仿**客户端握手**；服务端不模仿 Chrome 的 ServerHello/传输参数，服务端仍可接受普通客户端。
- 只覆盖 QUIC 上的 Hysteria 握手；Hysteria 没有 TLS/TCP 客户端入口，因此不涉及 TCP ClientHello 指纹。
- 会话恢复与 early data 被禁用（上游 ChromeParrot 同样如此），重连时不会复用 TLS session。
- 指纹结构对齐的是上游 v2.14.2 / 其 quic-go fork 所模仿的 Chrome 版本；v2.14.2 的指纹改进（客户端不发送 ECN 标记）不影响 QUIC 载荷与 ClientHello 结构；Chrome 未来改变握手结构时不会自动跟随。
- 随机值、扩展顺序、GREASE 值与官方不会逐字节相同；`ECH` 的真实密钥内容与 ECHConfig 由配置决定。

## 与其它功能的关系

- **ECH**：ChromeParrot 与真实 ECH 可同时使用；官方客户端/服务端与 Rust 客户端/服务端的 ECH+ChromeParrot 组合均已互通（见[ECH](ech.md)）。
- **`disableChromeParrot: true`**：回退到普通 Quinn/rustls 握手（1200 字节 Initial、非零 CID、无 Chrome 专属扩展），与官方关闭 ChromeParrot 的客户端/服务端均可互通。
- **Mimic**：Mimic 是内核 eBPF 层把 UDP 流伪装成 TCP 连接，与 ChromeParrot 独立；两者同时启用未纳入自动化测试。
- **端口跳跃 / Gecko / Realms / 透明代理**：只影响 QUIC 之上或 UDP 路由层，不改变 ChromeParrot 的握手结构；ChromeParrot 默认开启，因此端口跳跃、Gecko、ECH 的互通测试实际上都同时覆盖了 ChromeParrot 组合；ECH+ChromeParrot 另有专门的指纹级测试。
- **官方客户端关闭 ChromeParrot 的 UDP 行为（v0.4.0 已修复）**：官方客户端在 `quic.disableChromeParrot: true` 时不声明 QUIC DATAGRAM 能力（`OmitMaxDatagramFrameSize`），上游服务端通过 `AssumePeerMaxDatagramFrameSize` 假定 1200 字节；Rust 服务端在 v0.4.0 同样对未声明该参数的对端假定 1200 字节，因此官方客户端 `disableChromeParrot: true` 时 TCP 与 UDP 均可正常转发（`interop_v04` 的双向 TCP+UDP 用例覆盖）。

## 工具与验证

```sh
# 结构检查：运行 Rust 侧指纹测试（含官方 fixtures 比对，不需要官方二进制）
cargo test --release --locked --test chrome_parrot -- --nocapture

# 官方 v2.14.2 互通（4 个 ignored；需要 HYSTERIA_OFFICIAL）
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 \
  cargo test --release --locked --test chrome_parrot -- --ignored --nocapture

# 重新捕获并对比（示例；{port} 由工具替换）
python3 tools/capture_initial.py --out tools/fixtures/official_chrome_parrot.json \
  --write-config /tmp/official-client.yaml \
  --config 'server: 127.0.0.1:{port}
auth: test
tls:
  sni: localhost
  insecure: true
' --spawn "/tmp/hysteria-official client -c /tmp/official-client.yaml"
python3 tools/capture_initial.py --out tools/fixtures/rust_chrome_parrot.json \
  --write-config /tmp/rust-client.yaml \
  --config 'server: 127.0.0.1:{port}
auth: test
tls:
  sni: localhost
  insecure: true
' --spawn "target/release/hysteria-r client -c /tmp/rust-client.yaml"
python3 tools/compare_fingerprint.py \
  --official tools/fixtures/official_chrome_parrot.json \
  --candidate tools/fixtures/rust_chrome_parrot.json
```

本机实测（v0.4.2，官方二进制为从 `app/v2.14.2` 构建的 `/tmp/hysteria-official-v2.14.2`）：

- `tests/chrome_parrot.rs` 常规 **5 passed**（Initial 线形、Rust 服务端往返、ECH+Chrome 往返、fixtures 结构比对、关闭 ChromeParrot 回退）；官方互通 **4 passed**（官方 Chrome 客户端 → Rust 服务端（默认/关闭 ChromeParrot）、Rust Chrome 客户端 → 官方服务端（默认/关闭）、ECH+ChromeParrot 双向）。
- 库单元测试 `chrome::tests::chrome_parrot_client_sends_no_ecn_marks` 记录实际出站 `Transmit.ecn`：ChromeParrot 客户端全为 `None`，`disableChromeParrot: true` 有 ECT(0)；vendored `quinn-proto` 测试 `chrome_parrot_client_disables_ecn` 同时验证 `using_ecn()`。
- `tests/interop_v04.rs::chrome_parrot_modes_tcp_udp_forwarding` 进一步验证双向 TCP 64 KiB 与 UDP（32 B / 3000 B 分片）在默认与 `disableChromeParrot: true` 两种模式下均通过（`interop_v04` 为 ignored，需要官方二进制）。
- `tools/compare_fingerprint.py` 对官方/候选 fixtures 的结构检查全部通过（`PASS: all ... structural checks passed`）。

## 限制

- 仅客户端握手指纹；不模仿 Chrome 的 HTTP/2、TLS 扩展行为之外的浏览器特性（如 TLS session ticket、HTTP 缓存、UA 等）。
- 不保证与任意 Chrome 版本或任意 DPI 规则匹配；DPI 若检查其它特征（包时序、流量模式、QUIC 版本协商细节）仍可能识别。
- 关闭 ChromeParrot 后是普通 Quinn/rustls 指纹，与官方关闭后的普通 quic-go 指纹也不相同；需要与官方默认客户端一致时保持开启。
- 会话恢复/0-RTT 被禁用，频繁重连会增加一次完整握手开销。
- 与服务端 `masquerade`、ACME、TUN、透明代理等无直接冲突，但组合行为未逐一做指纹级验证。
