# Congestion control: BBR profiles and Brutal tuning

Hysteria has two bandwidth/congestion paths:

1. **Fixed rate (Brutal-compatible)**: the client and server negotiate `bandwidth.up`/`bandwidth.down` during authentication; the sender controls the window and pacing using a fixed rate + loss compensation + ACK rate feedback. The server can set `ignoreClientBandwidth: true` to switch to adaptive control.
2. **Adaptive congestion control**: `congestion.type: bbr` (default) or `reno`; BBR supports three profiles: `congestion.bbrProfile: standard` (default), `conservative`, and `aggressive`.

Example: [examples/bbr-profile.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/bbr-profile.yaml). Weak-network benchmark script: [scripts/bench_weak_network.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/bench_weak_network.py).

## Configuration

```yaml
congestion:
  type: bbr            # bbr (default) or reno
  bbrProfile: standard # standard (default) / conservative / aggressive; ignored when type=reno
bandwidth:
  up: 50 Mbps          # client upload / server download (negotiated per direction); fixed rate
  down: 100 Mbps       # client download / server upload
  disableLossCompensation: false
```

- `congestion.type` accepts `bbr` or `reno`; unknown values produce an error during configuration parsing.
- `congestion.bbrProfile` only takes effect when `type: bbr`; `reno` ignores the value (normalized to empty). An unknown profile reports `unsupported BBR profile "<name>"` during `check`/startup.
- In fixed-rate mode, a `bandwidth.up/down` of 0 or omitted uses the adaptive controller; both sides negotiate, and `ignoreClientBandwidth: true` (server) ignores the client's declaration.
- Rate units: integers are bytes/second; strings such as `10 Mbps` are bits/second; the minimum non-zero rate is 65536 bytes/second.

## BBR profiles (`congestion.bbrProfile`)

The implementation is in [src/bbr.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/bbr.rs). The state machine and parameters come from upstream Hysteria v2.14.2's `core/internal/congestion/bbr` (`configForProfile`/`applyProfile`, `onlyAcking`) and are adapted to Quinn's `Controller` callbacks.

| Parameter | `standard` (default) | `conservative` | `aggressive` |
| --- | ---: | ---: | ---: |
| `highGain` | 2.885 | 2.25 | 3.0 |
| `highCwndGain` | 2.0 | 1.75 | 2.25 |
| `cwndGainConst` | 2.0 | 1.75 | 2.5 |
| Startup RTTs (exit without growth) | 3 | 2 | 4 |
| `drainToTarget` | No | Yes | No |
| `detectOvershooting` | No | Yes | No |
| `bytesLostMultiplier` | 2 | 1 | 2 |
| `ackAggregationStartup` | No | No | Yes |
| `ackAggregationExpire` | No | No | Yes |
| `overestimateAvoid` | No | Yes | No |
| `reduceExtraAcked` | No | Yes | No |

- `standard`: upstream default; balances startup and steady-state gains.
- `conservative`: lower gains, shorter startup, overshoot detection, and conservative ACK aggregation; trades peak throughput for lower queueing/loss; suited to links with queue bottlenecks or loss sensitivity.
- `aggressive`: higher gains, longer startup, and ACK aggregation; trades queueing/loss for faster ramp-up on high-BDP links.

Implementation notes and known differences (see the `src/bbr.rs` module documentation for details):

- **ACK-only STARTUP fix (v0.4.2, upstream #1764)**: `Controller::on_sent` in `vendor/quinn-proto` gains an `ack_eliciting` parameter. BBR records the send counts/bytes of ACK-only and ACK-eliciting packets over the last two rounds, and in `maybe_app_limited` also marks app-limited when `!is_at_full_bandwidth && in_flight < cwnd && only_acking()`. This avoids ending STARTUP prematurely at the ACK rate when the connection is mostly receiving and only sending ACKs, fixing slow startup when an upload immediately follows a download. ACK-only packets are no longer counted in BBR's `bytes_in_flight`.
- The state machine and parameters are ported from upstream; Quinn 0.11's `Controller` interface does not provide per-packet loss lists or pacing control, so:
  - `on_acked`/`on_loss` loss information is the batch total plus the send time of the largest lost packet; bandwidth sampling matches records by send time, and the upstream packet-number-indexed map is not replicated per packet;
  - `highGain` is reflected in the controller's reported `pacing_rate` and the startup/drain gain state, but actual wire pacing is still determined by Quinn's cwnd-based pacer (there is no separate pacing hook);
  - losses detected by an ACK are processed immediately as loss-only events (not merged with that ACK), so recovery starts sooner;
  - initial window `32 * MTU`, minimum `4 * MTU`, maximum `20000 * MTU` (upstream quic-go constants, using Quinn's current MTU); when the MTU decreases (black-hole detection), the window is scaled proportionally instead of returning an error;
  - the `a0` candidate queue for `overestimateAvoid` is capped at 256 entries (unbounded upstream);
  - Quinn calls `on_sent` per datagram (possibly GSO-batched), so `onlyAcking`'s ACK-only/ACK-eliciting counts are per datagram rather than per QUIC packet; ACK-only datagrams still enter bandwidth sampling (the upstream sampler skips non-retransmitted packets; this is a pre-existing difference).
- Setting `HYSTERIA_BBR_DEBUG=1` prints profile, phase, MTU, and bandwidth state changes (matching upstream `HYSTERIA_BBR_DEBUG`).
- qlog metrics include cwnd/pacing_rate and similar values; `tests/network.rs::bbr_profiles_select_distinct_controllers` verifies that the three profiles produce different pacing rates under identical initial conditions (`conservative < standard < aggressive`), and that an unknown profile produces an error.

## Brutal fixed rate and packet-level scheduling

The implementation is in [src/bandwidth.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/bandwidth.rs). When a fixed rate is negotiated, the controller reproduces Go Brutal's window and loss compensation rules and paces connection-level sends at the application layer:

- **ACK rate sampling**: sampled by **packet count** in 5 slots of 1 second each, using the most recent 5 seconds of samples; when there are fewer than 50 samples, the ACK rate stays at 1.0; values below 1.0 are clamped to a lower bound of 0.8.
- **Window**: `cwnd = 2 * bps * smoothedRTT / ackRate`, with a lower bound of `10 * MTU` and **no upper bound** (Go Brutal is also unbounded; a fixed cap would limit high-bitrate links). Before the first RTT sample, it is 10240 bytes (matching Go).
- **Loss compensation**: `bandwidth.disableLossCompensation: true` fixes the ACK rate at 1.0; otherwise the window is adjusted according to the sampling above and reflected in qlog `pacing_rate`.
- **Application-layer pacer**: a token bucket with burst allowance `max(4ms * bps, 10 * MTU)`, refilled at `bps`, with idle allowance capped at the burst allowance; each write is chunked at a fixed 8192 bytes (about 7 1200-byte packets, close to the Go pacer's 10-packet burst). Quinn's built-in pacer is retained as a safety net (rate about `1.25 * cwnd / RTT`; with `cwnd = 2*rate*RTT` it only limits retransmission bursts).
- **Retransmissions**: scheduled by Quinn outside the application-layer `Pacer`, so the configured rate is a **payload rate**; the on-wire rate converges to `rate / ack_rate`, matching Go Brutal. ACK rate feedback widens the window and is reflected in qlog `pacing_rate`, but is not applied again to the application-layer pacer (otherwise retransmissions already accounted for by Quinn would be double-counted, pushing effective throughput above the negotiated rate).
- **Debugging**: `HYSTERIA_BRUTAL_DEBUG=1` prints ACK rate updates at most once every 2 seconds (matching upstream `HYSTERIA_BRUTAL_DEBUG`).

Known differences from Go Brutal:

- Quinn reports losses as the total lost bytes of a batch (plus the send time of the largest lost packet); the lost packet count is estimated as `ceil(lost_bytes / MTU)`. This is exact for full-size packets and may underestimate batches composed of several small control packets.
- The Go pacer sees every packet (including retransmissions) and schedules at `bps / ackRate`; Hysteria-R's application-layer pacer only sees new payload writes (at `bps`), with retransmissions scheduled by Quinn.
- Go's packet-level scheduling is not replicated byte-for-byte; 1 MB short transfers at 250 ms/5% are noticeably affected by tail loss/PTO and variance (see below).

## Local weak-network benchmarks (v0.4.0)

Environment: Linux x86_64, release build; a userspace UDP relay on loopback adds half the target RTT to each direction and drops packets independently using a fixed seed; each cell uses a fresh connection and 1,000,000 bytes per direction. Fixed-rate tests use 8 Mbps in both directions; adaptive tests set no bandwidth cap (`bandwidth` omitted, using BBR profiles). Downloads are client-observed; uploads report both client-observed (client) and server-side (server) figures.

### Fixed rate 8 Mbps (default matrix, single run)

| Added RTT | 0% loss (download / upload client / upload server) | 1% loss | 5% loss |
| --- | --- | --- | --- |
| 20 ms | 8.11 / 7.93 / 7.93 | 8.11 / 7.93 / 7.94 | 7.98 / 7.93 / 7.94 |
| 100 ms | 8.11 / 7.35 / 7.35 | 8.10 / 7.35 / 7.35 | 7.52 / 6.71 / 6.72 |
| 250 ms | 8.11 / 6.46 / 6.46 | 7.79 / 6.07 / 6.07 | 5.13 / 5.40 / 5.40 |

### Fixed rate 8 Mbps, 5% loss (5 repetitions, mean, Mbps)

| Added RTT | Download (range) | Upload client | Upload server |
| --- | --- | --- | --- |
| 100 ms | 7.32 (6.91–7.51) | 6.37 | 6.37 |
| 250 ms | 6.32 (5.34–6.97) | 5.22 | 4.72 (3.54–5.39) |

- The single-run 250 ms/5% download produced a low sample of 5.13 (caused by tail/control packet loss); the 5-run mean is 6.32 Mbps with a range of 5.34–6.97, showing clear variance. 2 of the 5 upload runs triggered `session ended: timed out`, and the server-side mean is affected by the two low samples 3.54/3.95.
- The results are in the same range as the v0.3.0 1 MB@250 ms/5% data (download about 6.52, upload client 5.15, server 4.87); the v0.4.0 BBR/Brutal changes did not significantly alter the tail-loss-dominated behavior of short transfers. The v0.3.0 4 MB steady-state data (about 7.31/7.12 Mbps at 250 ms/5%, official about 7.50/6.96) remains a reference for long transfers; the official comparison was not rerun for v0.4.0.

### Adaptive BBR profiles (1 MB, single run, no bandwidth cap)

| Profile | 20 ms / 0% (download / upload client / upload server) | 20 ms / 1% | 100 ms / 0% | 100 ms / 1% |
| --- | --- | --- | --- | --- |
| `standard` | 60.38 / 52.74 / 52.98 | 50.42 / 45.89 / 45.98 | 14.18 / 12.57 / 12.56 | 14.36 / 10.80 / 10.81 |
| `conservative` | 50.81 / 43.90 / 43.96 | 45.69 / 39.55 / 39.60 | 12.78 / 10.92 / 10.94 | 11.34 / 9.58 / 9.59 |
| `aggressive` | 64.69 / 55.35 / 55.94 | 56.35 / 52.59 / 52.98 | 15.89 / 13.47 / 13.47 | 13.29 / 10.34 / 10.35 |

- With no bandwidth bottleneck on loopback, the profiles rank by gain: `aggressive > standard > conservative`; at low RTT, loopback throughput reaches tens of Mbps, well above the fixed 8 Mbps limit.
- These data only reflect loopback with no queue bottleneck, fixed FIFO delay + independent loss; real WAN queueing, burst loss, jitter, BDP, and CPU significantly change the relative benefit of the three profiles, so **this cannot be used to claim that any profile is faster on the public internet**. `conservative` is designed to reduce queueing/loss, not to maximize peak throughput.

### Re-verification commands

```sh
# Default matrix: fixed 8 Mbps (20/100/250 ms × 0/1/5%) + adaptive BBR profiles (20/100 ms × 0/1%), about 30s
cargo test --release --locked --test network -- --ignored --nocapture

# Fixed rate only or adaptive only
cargo test --release --locked --test network fixed_rate_over_lossy_links -- --ignored --nocapture
cargo test --release --locked --test network adaptive_bbr_profiles_over_lossy_links -- --ignored --nocapture

# 5% loss, 5 repetitions (about 40s)
NET_RTTS=100,250 NET_LOSSES=5 NET_REPEATS=5 \
  cargo test --release --locked --test network fixed_rate_over_lossy_links -- --ignored --nocapture

# Official binary comparison / cross-interop (requires /tmp/hysteria-official)
python3 scripts/bench_weak_network.py --targets official --rtts 100,250 --losses 5 --repeats 3
python3 scripts/bench_weak_network.py --pairs official:rust,rust:official --rtts 250 --losses 5
python3 scripts/bench_weak_network.py --congestion bbr --bbr-profile aggressive --bandwidth auto --rtts 20,100 --losses 0,1
```

`scripts/bench_weak_network.py` supports `--bandwidth 8 Mbps`/`auto`, `--congestion bbr|reno`, `--bbr-profile standard|conservative|aggressive`, `--pairs`, and `--json`; official `speedtest` upload figures are server-side, while Rust CLI upload figures are client-side.

## Tests

- `tests/network.rs` contains 5 test cases: 3 regular (`bbr_profiles_select_distinct_controllers`, `congestion_config_accepts_bbr_profile`, `bbr_profiles_validate_and_transfer_adaptively`) + 2 ignored (fixed-rate weak-network matrix, adaptive BBR profile experiments).
- Library unit tests cover BBR profile parsing/gains, window/compensation, ACK rate sampling, pacer scheduling, the unbounded window at high bitrates, and more (see `#[cfg(test)]` in `src/bbr.rs` and `src/bandwidth.rs`); v0.4.2 adds 3 cases ported from upstream `bbr_startup_test.go`: `startup_survives_ack_only_stream` (0.5/5 Mbps ACK stream × three profiles staying in STARTUP), `startup_ends_when_path_is_full`, and `startup_ends_when_path_drops_packets`.
- Measured locally: `cargo test --release --locked --test network` regular **3 passed**; `--ignored` **2 passed** (about 28s concurrent or about 42s serial).

## Limitations

- BBR is a Rust adaptation of upstream Go BBR, not a byte-for-byte/per-packet port; Quinn's controller callback limitations cause differences from upstream in bandwidth sampling, loss handling, and pacing (see above).
- Brutal does not replicate Go's packet-level scheduling and pacer byte-for-byte; the fixed rate is a payload rate, and retransmissions are scheduled by Quinn.
- 1 MB short transfers at 250 ms/5% show high variance, so single-run results cannot support stable throughput conclusions; long transfers and the real public internet were not comprehensively retested in v0.4.0.
- Loopback data for adaptive BBR profiles does not represent public-internet queueing behavior; no 10 Gbps-class or high-BDP measurements were performed.
- Some official comparison/cross-interop data is carried over from v0.3.0 records; the full official weak-network matrix was not rerun for v0.4.0 (it can be re-verified with the `bench_weak_network.py` commands above).
- When no log level is explicitly specified, `HYSTERIA_BBR_DEBUG`/`HYSTERIA_BRUTAL_DEBUG` raise the default level to debug and output through the unified logger to stderr (JSON lines with `--log-format json`; messages still embed metrics as text with `[BBRSender]`/`[BrutalSender]`).
