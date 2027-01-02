# 拥塞控制：BBR 三档与 Brutal 调优

Hysteria 有两条带宽/拥塞路径：

1. **固定速率（Brutal 兼容）**：客户端与服务端在认证时协商 `bandwidth.up`/`bandwidth.down`，发送端按固定速率 + 丢包补偿 + ACK 速率反馈控制窗口与节奏；服务端可设 `ignoreClientBandwidth: true` 改用自适应控制。
2. **自适应拥塞控制**：`congestion.type: bbr`（默认）或 `reno`；BBR 支持 `congestion.bbrProfile: standard`（默认）、`conservative`、`aggressive` 三档。

示例：[examples/bbr-profile.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/bbr-profile.yaml)。弱网基准脚本：[scripts/bench_weak_network.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/bench_weak_network.py)。

## 配置

```yaml
congestion:
  type: bbr            # bbr（默认）或 reno
  bbrProfile: standard # standard（默认）/ conservative / aggressive；type=reno 时忽略
bandwidth:
  up: 50 Mbps          # 客户端上行 / 服务端下行（按方向协商）；固定速率
  down: 100 Mbps       # 客户端下行 / 服务端上行
  disableLossCompensation: false
```

- `congestion.type` 可选 `bbr` 或 `reno`；未知值在配置解析时报错。
- `congestion.bbrProfile` 仅在 `type: bbr` 时生效；`reno` 会忽略该值（规范化后为空）。未知 profile 在 `check`/启动时报 `unsupported BBR profile "<name>"`。
- 固定速率模式下，`bandwidth.up/down` 为 0 或省略时使用自适应控制器；两端都会协商，`ignoreClientBandwidth: true`（服务端）忽略客户端声明。
- 速率单位：整数表示字节/秒；`10 Mbps` 等字符串表示比特/秒；非零速率最低 65536 字节/秒。

## BBR 三档（`congestion.bbrProfile`）

实现位于 [src/bbr.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/bbr.rs)，状态机与参数来自上游 Hysteria v2.14.2 的 `core/internal/congestion/bbr`（`configForProfile`/`applyProfile`、`onlyAcking`），并适配 Quinn 的 `Controller` 回调。

| 参数 | `standard`（默认） | `conservative` | `aggressive` |
| --- | ---: | ---: | ---: |
| `highGain` | 2.885 | 2.25 | 3.0 |
| `highCwndGain` | 2.0 | 1.75 | 2.25 |
| `cwndGainConst` | 2.0 | 1.75 | 2.5 |
| Startup RTTs（无增长退出） | 3 | 2 | 4 |
| `drainToTarget` | 否 | 是 | 否 |
| `detectOvershooting` | 否 | 是 | 否 |
| `bytesLostMultiplier` | 2 | 1 | 2 |
| `ackAggregationStartup` | 否 | 否 | 是 |
| `ackAggregationExpire` | 否 | 否 | 是 |
| `overestimateAvoid` | 否 | 是 | 否 |
| `reduceExtraAcked` | 否 | 是 | 否 |

- `standard`：上游默认，均衡启动与稳态增益。
- `conservative`：较低增益、更短 startup、开启 overshoot 检测与保守 ACK 聚合，用峰值吞吐换取更低排队/丢包；适合有队列瓶颈或对丢包敏感的链路。
- `aggressive`：更高增益、更长 startup、开启 ACK 聚合，用排队/丢包换取高 BDP 链路上的更快爬升。

实现说明与已知差异（详见 `src/bbr.rs` 模块文档）：

- **ACK-only STARTUP 修复（v0.4.2，上游 #1764）**：`vendor/quinn-proto` 的 `Controller::on_sent` 增加 `ack_eliciting` 参数；BBR 记录最近两轮 ACK-only 与 ACK-eliciting 发送次数/字节数，在 `maybe_app_limited` 中当 `!is_at_full_bandwidth && in_flight < cwnd && only_acking()` 时也标记 app-limited，避免“以接收为主、只发 ACK”时在 ACK 速率处提前结束 STARTUP，从而修复下载后紧接着上传起步慢的问题。ACK-only 报文不再计入 BBR 的 `bytes_in_flight`。
- 状态机与参数按上游移植；Quinn 0.11 的 `Controller` 接口不提供逐包丢失列表与 pacing 控制，因此：
  - `on_acked`/`on_loss` 的丢失信息是批次总量 + 最大丢失包发送时间，带宽采样按发送时间匹配记录；上游的包号索引 map 未逐包复现；
  - `highGain` 会反映在控制器报告的 `pacing_rate` 与 startup/drain 增益状态中，但实际线速 pacing 仍由 Quinn 基于 cwnd 的 pacer 决定（无独立 pacing 钩子）；
  - 丢失在 ACK 检测到时立即按 loss-only 事件处理（不与该 ACK 合并），恢复进入更即时；
  - 初始窗口 `32 * MTU`，最小 `4 * MTU`，最大 `20000 * MTU`（上游 quic-go 常量，使用 Quinn 当前 MTU）；MTU 降低（黑洞检测）时按比例缩放而非报错；
  - `overestimateAvoid` 的 `a0` 候选队列上限 256（上游无界）；
  - Quinn 以数据报（可能 GSO 合并）为单位调用 `on_sent`，`onlyAcking` 的 ACK-only/ACK-eliciting 计数按数据报而非逐 QUIC 包统计；ACK-only 报文仍会进入带宽采样（上游 sampler 会跳过非重传报文，这是既有差异）。
- 设置 `HYSTERIA_BBR_DEBUG=1` 可输出 profile、阶段、MTU 与带宽状态变化（对应上游 `HYSTERIA_BBR_DEBUG`）。
- qlog 指标包含 cwnd/pacing_rate 等；`tests/network.rs::bbr_profiles_select_distinct_controllers` 验证三档在相同初始条件下给出不同 pacing rate（`conservative < standard < aggressive`），并验证未知 profile 报错。

## Brutal 固定速率与包级调度

实现位于 [src/bandwidth.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/bandwidth.rs)。在协商了固定速率时，控制器复现 Go Brutal 的窗口与丢包补偿规则，并在应用层对连接级发送做 pacing：

- **ACK 速率采样**：按**包数**在 5 个 1 秒槽中采样，使用最近 5 秒样本；样本数少于 50 时 ACK rate 保持 1.0；低于 1.0 时下限 clamp 到 0.8。
- **窗口**：`cwnd = 2 * bps * smoothedRTT / ackRate`，下限 `10 * MTU`，**不设上限**（Go Brutal 同样无上限；固定上限会限制高码率链路）。首个 RTT 样本之前为 10240 字节（与 Go 一致）。
- **丢包补偿**：`bandwidth.disableLossCompensation: true` 将 ACK rate 固定为 1.0；否则按上述采样调整窗口，并反映在 qlog `pacing_rate` 中。
- **应用层 Pacer**：令牌桶，突发额度 `max(4ms * bps, 10 * MTU)`，按 `bps` 补充，空闲额度不超过突发额度；每次写入分块固定为 8192 字节（约 7 个 1200 B 包，接近 Go pacer 的 10 包突发）。Quinn 内置 pacer 保留作为安全网（速率约 `1.25 * cwnd / RTT`，在 `cwnd = 2*rate*RTT` 时只限制重传突发）。
- **重传**：由 Quinn 在应用层 `Pacer` 之外调度，因此配置的速率是**负载速率**；总线上速率收敛到 `rate / ack_rate`，与 Go Brutal 一致。ACK rate 反馈会扩大窗口并体现在 qlog `pacing_rate`，但不会再次施加到应用层 pacer（否则会把 Quinn 已计入的重传重复计算，导致有效吞吐超过协商速率）。
- **调试**：`HYSTERIA_BRUTAL_DEBUG=1` 每最多 2 秒打印 ACK rate 更新（对应上游 `HYSTERIA_BRUTAL_DEBUG`）。

与 Go Brutal 的已知差异：

- Quinn 以丢失批次总字节数（+ 最大丢失包发送时间）报告丢包，丢失包数按 `ceil(lost_bytes / MTU)` 估算；对全尺寸包精确，对多个小控制包组成的批次可能低估。
- Go pacer 看到每个包（含重传）并按 `bps / ackRate` 调度；Hysteria-R 的应用层 pacer 只看到新负载写入（按 `bps`），重传由 Quinn 调度。
- 未逐字节复现 Go 的包级调度；1 MB 短传输在 250 ms/5% 下受尾部丢包/PTO 与方差影响明显（见下）。

## 本地弱网基准（v0.4.0）

环境：Linux x86_64、release 构建；用户态 UDP 中继在回环上为两个方向各加一半目标 RTT，并按固定种子独立丢包；每格新建连接，1,000,000 字节/方向。固定速率测试上下行均为 8 Mbps；自适应测试不设带宽上限（`bandwidth` 省略，使用 BBR profile）。下载为客户端观测；上传同时给出客户端观测（client）与服务端口径（server）。

### 固定速率 8 Mbps（默认矩阵，单次）

| 附加 RTT | 0% 丢包（下载 / 上传 client / 上传 server） | 1% 丢包 | 5% 丢包 |
| --- | --- | --- | --- |
| 20 ms | 8.11 / 7.93 / 7.93 | 8.11 / 7.93 / 7.94 | 7.98 / 7.93 / 7.94 |
| 100 ms | 8.11 / 7.35 / 7.35 | 8.10 / 7.35 / 7.35 | 7.52 / 6.71 / 6.72 |
| 250 ms | 8.11 / 6.46 / 6.46 | 7.79 / 6.07 / 6.07 | 5.13 / 5.40 / 5.40 |

### 固定速率 8 Mbps，5% 丢包（5 次重复，均值，Mbps）

| 附加 RTT | 下载（范围） | 上传 client | 上传 server |
| --- | --- | --- | --- |
| 100 ms | 7.32（6.91–7.51） | 6.37 | 6.37 |
| 250 ms | 6.32（5.34–6.97） | 5.22 | 4.72（3.54–5.39） |

- 250 ms/5% 单次下载出现 5.13 的低样本（尾部/控制包丢失导致）；5 次重复均值 6.32 Mbps，范围 5.34–6.97，方差明显。上传 5 次中有 2 次触发 `session ended: timed out`，server 口径均值受 3.54/3.95 两个低样本影响。
- 与 v0.3.0 的 1 MB@250 ms/5% 数据（下载约 6.52，上传 client 5.15、server 4.87）相比处于同一量级；v0.4.0 的 BBR/Brutal 改动未显著改变短传输的尾部丢包主导特性。v0.3.0 的 4 MB 稳态数据（250 ms/5% 约 7.31/7.12 Mbps，官方约 7.50/6.96）仍可作为长传输参考；v0.4.0 未重跑官方对照。

### 自适应 BBR profile（1 MB，单次，无带宽上限）

| Profile | 20 ms / 0%（下载 / 上传 client / 上传 server） | 20 ms / 1% | 100 ms / 0% | 100 ms / 1% |
| --- | --- | --- | --- | --- |
| `standard` | 60.38 / 52.74 / 52.98 | 50.42 / 45.89 / 45.98 | 14.18 / 12.57 / 12.56 | 14.36 / 10.80 / 10.81 |
| `conservative` | 50.81 / 43.90 / 43.96 | 45.69 / 39.55 / 39.60 | 12.78 / 10.92 / 10.94 | 11.34 / 9.58 / 9.59 |
| `aggressive` | 64.69 / 55.35 / 55.94 | 56.35 / 52.59 / 52.98 | 15.89 / 13.47 / 13.47 | 13.29 / 10.34 / 10.35 |

- 回环无带宽瓶颈时，三档按增益排序：`aggressive > standard > conservative`；低 RTT 下回环吞吐可达数十 Mbps，明显高于固定 8 Mbps 限速。
- 这些数据只反映回环、无队列瓶颈、固定 FIFO 延迟 + 独立丢包的条件；真实 WAN 的队列、突发丢包、抖动、BDP 与 CPU 会显著改变三档的相对收益，**不能据此断言某档在公网更快**。`conservative` 的设计目标是降低排队/丢包而非峰值吞吐。

### 复验命令

```sh
# 默认矩阵：固定 8 Mbps（20/100/250 ms × 0/1/5%）+ 自适应 BBR 三档（20/100 ms × 0/1%），约 30s
cargo test --release --locked --test network -- --ignored --nocapture

# 仅固定速率或仅自适应
cargo test --release --locked --test network fixed_rate_over_lossy_links -- --ignored --nocapture
cargo test --release --locked --test network adaptive_bbr_profiles_over_lossy_links -- --ignored --nocapture

# 5% 丢包 5 次重复（约 40s）
NET_RTTS=100,250 NET_LOSSES=5 NET_REPEATS=5 \
  cargo test --release --locked --test network fixed_rate_over_lossy_links -- --ignored --nocapture

# 官方二进制对照/交叉互通（需要 /tmp/hysteria-official）
python3 scripts/bench_weak_network.py --targets official --rtts 100,250 --losses 5 --repeats 3
python3 scripts/bench_weak_network.py --pairs official:rust,rust:official --rtts 250 --losses 5
python3 scripts/bench_weak_network.py --congestion bbr --bbr-profile aggressive --bandwidth auto --rtts 20,100 --losses 0,1
```

`scripts/bench_weak_network.py` 支持 `--bandwidth 8 Mbps`/`auto`、`--congestion bbr|reno`、`--bbr-profile standard|conservative|aggressive`、`--pairs`、`--json`；官方 `speedtest` 上传为服务端口径，Rust CLI 上传为客户端口径。

## 测试

- `tests/network.rs` 共 5 个用例：3 个常规（`bbr_profiles_select_distinct_controllers`、`congestion_config_accepts_bbr_profile`、`bbr_profiles_validate_and_transfer_adaptively`）+ 2 个 ignored（固定速率弱网矩阵、自适应 BBR profile 实验）。
- 库单元测试覆盖 BBR profile 解析/增益、窗口/补偿、ACK rate 采样、pacer 调度、高码率窗口无上限等（见 `src/bbr.rs`、`src/bandwidth.rs` 内 `#[cfg(test)]`）；v0.4.2 新增 3 个移植自上游 `bbr_startup_test.go` 的用例：`startup_survives_ack_only_stream`（0.5/5 Mbps ACK 流 × 三档 profile 保持 STARTUP）、`startup_ends_when_path_is_full`、`startup_ends_when_path_drops_packets`。
- 本机实测：`cargo test --release --locked --test network` 常规 **3 passed**；`--ignored` **2 passed**（约 28s 并发或约 42s 串行）。

## 限制

- BBR 是对上游 Go BBR 的 Rust 适配，不是逐字节/逐包移植；Quinn 的控制器回调限制导致带宽采样、丢失处理与 pacing 与上游存在差异（见上）。
- Brutal 未逐字节复现 Go 的包级调度与 pacer；固定速率为负载速率，重传由 Quinn 调度。
- 1 MB 短传输在 250 ms/5% 下方差大，单次结果不可作为稳定吞吐结论；长传输/真实公网未在 v0.4.0 重新全面测试。
- 自适应 BBR profile 的回环数据不能代表公网队列行为；未做 10 Gbps 级或高 BDP 实测。
- 官方对照/交叉互通数据部分沿用 v0.3.0 记录；v0.4.0 未重跑完整官方弱网矩阵（可用上面的 `bench_weak_network.py` 命令复验）。
- `HYSTERIA_BBR_DEBUG`/`HYSTERIA_BRUTAL_DEBUG` 在未显式指定日志级别时把默认级别提升为 debug，并通过统一 logger 输出到 stderr（`--log-format json` 时为 JSON 行；消息仍以 `[BBRSender]`/`[BrutalSender]` 文本内嵌指标）。
