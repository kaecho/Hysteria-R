//! Hysteria receive-rate negotiation and fixed-rate transmission.
//!
//! With a negotiated rate the controller reproduces the window and loss
//! compensation rules of the Go Brutal sender:
//!
//! * ACK rate is sampled by **packet counts** in five one-second slots, using
//!   the last five seconds of samples. Fewer than 50 samples keep the ACK rate
//!   at 1.0; a lower ratio is clamped to 0.8.
//! * The congestion window is `2 * bps * smoothedRTT / ackRate`, floored at
//!   10 * MTU and intentionally uncapped (Go Brutal leaves cwnd unbounded; a
//!   fixed cap would throttle high-rate links). Before the first RTT sample it
//!   is 10240 bytes, as in Go.
//! * `bandwidth.disableLossCompensation` pins the ACK rate at 1.0.
//!
//! Transmission of new stream data and datagrams is paced by the
//! connection-wide [`Pacer`] on the application side using a token bucket
//! modelled on Go's `common.Pacer`: the burst allowance is
//! `max(4ms * bps, 10 * MTU)`, the bucket refills at `bps`, and idle credit is
//! capped at the burst allowance. Quinn's built-in pacer stays enabled as a
//! safety net: its rate is derived from the congestion window
//! (`1.25 * window / RTT`), so with a window of `2 * rate * RTT` it only
//! limits retransmit bursts rather than the configured rate.
//!
//! Retransmitted packets are scheduled by Quinn outside [`Pacer`], which is why
//! the configured rate is a payload rate: total wire rate converges to
//! `rate / ack_rate`, matching Go Brutal. The ACK-rate feedback therefore
//! widens the congestion window and is reported through the qlog
//! `pacing_rate` metric, but is deliberately not applied to the application
//! pacer; doing so would count the retransmissions Quinn already adds a second
//! time and let goodput exceed the negotiated rate.
//!
//! Known differences from upstream Go Brutal:
//!
//! * Quinn reports a loss batch as total lost bytes (plus the largest lost
//!   send time), not as a packet list. The lost packet count is estimated as
//!   `ceil(lost_bytes / MTU)`, which is exact for full-size packets and may
//!   undercount batches of several small control packets.
//! * Go's pacer sees every packet (including retransmissions) and paces at
//!   `bps / ackRate`; here the application pacer only sees new payload writes
//!   at `bps` and Quinn schedules retransmissions.
//! * `HYSTERIA_BRUTAL_DEBUG=1` prints ACK-rate updates at most every two
//!   seconds, mirroring upstream's `HYSTERIA_BRUTAL_DEBUG`.
use anyhow::{Context as _, Result, ensure};
use quinn_proto::{
    RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics},
};
use serde::{Deserialize, Deserializer, de::Error};
use std::{
    any::Any,
    fmt, io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWrite,
    time::{Sleep, sleep_until},
};

/// Bytes reserved per paced write. Roughly seven 1200-byte packets, close to
/// the ten-packet burst of the Go pacer. Measured at 250 ms RTT / 5% loss,
/// 8 KiB outperformed 1.2-4 KiB chunks (fewer timer wakeups) and 16-64 KiB
/// chunks (whose larger bursts expose more packets to tail loss).
const PACER_CHUNK: usize = 8192;

// Go quic-go / Brutal pacer constants.
const MAX_BURST_PACKETS: u64 = 10;
const MAX_BURST_PACING_DELAY: Duration = Duration::from_millis(4); // 4 * MinPacingDelay (1ms)

// Go Brutal ACK-rate sampling constants.
const PKT_INFO_SLOT_COUNT: u64 = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const CONGESTION_WINDOW_MULTIPLIER: f64 = 2.0;
const INITIAL_CWND_NO_RTT: u64 = 10240;
const MIN_CWND_PACKETS: u64 = 10;
const DEBUG_ENV: &str = "HYSTERIA_BRUTAL_DEBUG";
const DEBUG_PRINT_INTERVAL_SECS: u64 = 2;

fn rate<'de, D: Deserializer<'de>>(input: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Number(u64),
        Text(String),
    }
    let n = match Value::deserialize(input)? {
        Value::Number(n) => n,
        Value::Text(text) => {
            let s = text.trim().to_ascii_lowercase();
            let split = s
                .find(|c: char| !c.is_ascii_digit())
                .ok_or_else(|| D::Error::custom("expected a bitrate with units"))?;
            let value = s[..split].parse::<u64>().map_err(D::Error::custom)?;
            let unit = match s[split..].trim() {
                "b" | "bps" => 1u128,
                "k" | "kb" | "kbps" => 1_000,
                "m" | "mb" | "mbps" => 1_000_000,
                "g" | "gb" | "gbps" => 1_000_000_000,
                "t" | "tb" | "tbps" => 1_000_000_000_000,
                _ => return Err(D::Error::custom("invalid bitrate unit")),
            };
            let n = u64::try_from(u128::from(value) * unit / 8).map_err(D::Error::custom)?;
            if n == 0 && value != 0 {
                return Err(D::Error::custom("rate too small"));
            }
            n
        }
    };
    if n != 0 && n < 65536 {
        return Err(D::Error::custom("rate below 65536 bytes/s"));
    }
    Ok(n)
}

#[derive(Default, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Bandwidth {
    #[serde(deserialize_with = "rate")]
    pub up: u64,
    #[serde(deserialize_with = "rate")]
    pub down: u64,
    pub disable_loss_compensation: bool,
}

// A zero target selects adaptive congestion control. A zero cap is unlimited.
pub fn bounded(target: u64, cap: u64) -> u64 {
    if cap == 0 { target } else { target.min(cap) }
}

fn parse_debug_env(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "t" | "true"
        )
    })
}

fn clock_string() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = secs % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// Go pacer burst allowance: `max(4ms * bps, 10 * maxDatagramSize)`.
fn max_burst_bytes(rate: u64, mtu: u64) -> f64 {
    let delay_burst = u128::from(rate) * MAX_BURST_PACING_DELAY.as_nanos() / 1_000_000_000u128;
    let packet_burst = u128::from(MAX_BURST_PACKETS) * u128::from(mtu);
    delay_burst.max(packet_burst).min(u128::from(u64::MAX)) as f64
}

/// The controller is installed before the TLS handshake. The authenticated rate
/// is published only to that connection through its shared atomic handle.
pub struct Factory {
    pub adaptive: Arc<dyn ControllerFactory + Send + Sync>,
    pub compensate: bool,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Hybrid {
            adaptive: self.adaptive.clone().build(now, mtu),
            rate: Arc::new(AtomicU64::new(0)),
            samples: [(0, 0, 0); PKT_INFO_SLOT_COUNT as usize],
            epoch: now,
            compensate: self.compensate,
            mtu: Arc::new(AtomicU16::new(mtu)),
            rtt: Duration::ZERO,
            ack_rate: 1.0,
            debug: parse_debug_env(std::env::var(DEBUG_ENV).ok().as_deref()),
            last_debug_print_sec: None,
        })
    }
}

struct Hybrid {
    adaptive: Box<dyn Controller>,
    rate: Arc<AtomicU64>,
    /// `(second, acked_packets, lost_packets)` slots, indexed by second % 5.
    samples: [(u64, u64, u64); PKT_INFO_SLOT_COUNT as usize],
    epoch: Instant,
    compensate: bool,
    mtu: Arc<AtomicU16>,
    rtt: Duration,
    ack_rate: f64,
    debug: bool,
    last_debug_print_sec: Option<u64>,
}

impl Hybrid {
    fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    fn mtu(&self) -> u64 {
        u64::from(self.mtu.load(Ordering::Relaxed))
    }

    fn debug_log(&self, args: fmt::Arguments<'_>) {
        if self.debug {
            crate::log_debug!("[BrutalSender] [{}] {args}", clock_string());
        }
    }

    /// Record `acked_packets` and `lost_packets` in the current one-second
    /// slot and refresh the ACK rate from the five-second window.
    fn sample(&mut self, now: Instant, acked_packets: u64, lost_packets: u64) {
        if !self.compensate {
            self.ack_rate = 1.0;
            return;
        }
        let current = now.saturating_duration_since(self.epoch).as_secs();
        let slot = &mut self.samples[(current % PKT_INFO_SLOT_COUNT) as usize];
        if slot.0 == current {
            slot.1 = slot.1.saturating_add(acked_packets);
            slot.2 = slot.2.saturating_add(lost_packets);
        } else {
            // Uninitialized or stale slot: start a new one-second sample.
            *slot = (current, acked_packets, lost_packets);
        }
        self.update_ack_rate(current);
    }

    fn update_ack_rate(&mut self, current: u64) {
        if !self.compensate {
            self.ack_rate = 1.0;
            return;
        }
        // Go uses `minTimestamp = currentTimestamp - pktInfoSlotCount` and
        // includes slots with `timestamp >= minTimestamp`.
        let min_timestamp = current.saturating_sub(PKT_INFO_SLOT_COUNT);
        let (mut acked, mut lost) = (0u64, 0u64);
        for &(timestamp, acked_packets, lost_packets) in &self.samples {
            if timestamp < min_timestamp {
                continue;
            }
            acked = acked.saturating_add(acked_packets);
            lost = lost.saturating_add(lost_packets);
        }
        let total = acked.saturating_add(lost);
        let rtt_ms = self.rtt.as_millis();
        if total < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            if self.can_print_ack_rate(current) {
                self.last_debug_print_sec = Some(current);
                self.debug_log(format_args!(
                    "Not enough samples (total={total}, ack={acked}, loss={lost}, rtt={rtt_ms})"
                ));
            }
            return;
        }
        let ratio = acked as f64 / total as f64;
        if ratio < MIN_ACK_RATE {
            self.ack_rate = MIN_ACK_RATE;
            if self.can_print_ack_rate(current) {
                self.last_debug_print_sec = Some(current);
                self.debug_log(format_args!(
                    "ACK rate too low: {ratio:.2}, clamped to {MIN_ACK_RATE:.2} (total={total}, ack={acked}, loss={lost}, rtt={rtt_ms})"
                ));
            }
            return;
        }
        self.ack_rate = ratio;
        if self.can_print_ack_rate(current) {
            self.last_debug_print_sec = Some(current);
            self.debug_log(format_args!(
                "ACK rate: {ratio:.2} (total={total}, ack={acked}, loss={lost}, rtt={rtt_ms})"
            ));
        }
    }

    fn can_print_ack_rate(&self, current: u64) -> bool {
        self.debug
            && self
                .last_debug_print_sec
                .is_none_or(|last| current.saturating_sub(last) >= DEBUG_PRINT_INTERVAL_SECS)
    }

    fn sample_ack(&mut self, now: Instant) {
        self.sample(now, 1, 0);
    }

    /// Record a loss batch reported by Quinn. ECN-only congestion events carry
    /// no lost packets and are ignored, as upstream Brutal only handles
    /// `OnCongestionEventEx` (quic-go reports ECN through `OnCongestionEvent`).
    fn sample_loss(&mut self, now: Instant, lost_bytes: u64) {
        if lost_bytes == 0 {
            return;
        }
        // Quinn does not expose the number of packets in a loss batch. For
        // full-size packets `ceil(lost_bytes / MTU)` is exact; a single small
        // control packet counts as one packet.
        let mtu = self.mtu().max(1);
        let lost_packets = lost_bytes.div_ceil(mtu).max(1);
        self.sample(now, 0, lost_packets);
    }

    /// Configured rate divided by the recent ACK rate (clamped to 0.8), as in
    /// Go Brutal.
    fn adjusted(&self, rate: u64) -> f64 {
        if !self.compensate {
            return rate as f64;
        }
        rate as f64 / self.ack_rate
    }
}

impl Controller for Hybrid {
    fn on_sent(&mut self, now: Instant, bytes: u64, n: u64, ack_eliciting: bool) {
        if self.rate() == 0 {
            self.adaptive.on_sent(now, bytes, n, ack_eliciting);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        if self.rate() == 0 {
            self.adaptive.on_ack(now, sent, bytes, limited, rtt);
        } else {
            self.sample_ack(now);
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, largest: Option<u64>) {
        if self.rate() == 0 {
            self.adaptive.on_end_acks(now, in_flight, limited, largest);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.rate() == 0 {
            self.adaptive
                .on_congestion_event(now, sent, persistent, lost);
        } else {
            self.sample_loss(now, lost);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        if self.debug && self.rate() != 0 {
            self.debug_log(format_args!("SetMaxDatagramSize: {mtu}"));
        }
        self.mtu.store(mtu, Ordering::Relaxed);
        self.adaptive.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        let n = self.rate();
        if n == 0 {
            return self.adaptive.window();
        }
        if self.rtt.is_zero() {
            return INITIAL_CWND_NO_RTT;
        }
        let size = CONGESTION_WINDOW_MULTIPLIER * self.adjusted(n) * self.rtt.as_secs_f64();
        // Allow an initial flight even at low rates. With only two MTUs the
        // delayed ACK timer can dominate short paths. There is intentionally no
        // upper cap: Go Brutal leaves cwnd unbounded, and a fixed cap would
        // throttle high-rate links (10 Gbps at 250 ms RTT needs ~625 MB).
        (size as u64).max(self.mtu() * MIN_CWND_PACKETS)
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.rate() == 0 {
            return self.adaptive.metrics();
        }
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        // Match the effective wire rate of Go Brutal's pacer (bps / ackRate).
        m.pacing_rate = Some((self.adjusted(self.rate()) * 8.0) as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            adaptive: self.adaptive.clone_box(),
            rate: self.rate.clone(),
            samples: self.samples,
            epoch: self.epoch,
            compensate: self.compensate,
            mtu: self.mtu.clone(),
            rtt: self.rtt,
            ack_rate: self.ack_rate,
            debug: self.debug,
            last_debug_print_sec: self.last_debug_print_sec,
        })
    }

    fn initial_window(&self) -> u64 {
        self.adaptive.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct Bucket {
    /// Available bytes. When a reservation is queued, `last` is moved to the
    /// future instant at which the reservation becomes due and the budget is
    /// reset to zero.
    budget: f64,
    last: Instant,
}

struct PacerState {
    bucket: Mutex<Bucket>,
    rate: u64,
    mtu: Arc<AtomicU16>,
}

/// One token-bucket transmit clock shared by all streams and datagrams on the
/// connection.
#[derive(Clone, Default)]
pub struct Pacer(Option<Arc<PacerState>>);
impl Pacer {
    fn new(rate: u64, mtu: Arc<AtomicU16>, now: Instant) -> Self {
        let max_burst = max_burst_bytes(rate, u64::from(mtu.load(Ordering::Relaxed)).max(1));
        Self(Some(Arc::new(PacerState {
            bucket: Mutex::new(Bucket {
                budget: max_burst,
                last: now,
            }),
            rate,
            mtu,
        })))
    }

    pub fn activate(conn: &quinn::Connection, rate: u64) -> Result<Self> {
        if rate == 0 {
            return Ok(Self::default());
        }
        ensure!(rate >= 65536, "invalid advertised rate");
        let cc = conn
            .congestion_state()
            .into_any()
            .downcast::<Hybrid>()
            .ok()
            .context("missing congestion controller")?;
        cc.rate.store(rate, Ordering::Relaxed);
        Ok(Self::new(rate, cc.mtu.clone(), Instant::now()))
    }

    /// Reserve `n` bytes at or after `now`. The returned instant is the time
    /// to wait before writing; `None` means the token bucket already has
    /// enough budget.
    fn reserve_at(&self, now: Instant, n: usize) -> Option<Instant> {
        let state = self.0.as_ref()?;
        let mtu = u64::from(state.mtu.load(Ordering::Relaxed)).max(1);
        let max_burst = max_burst_bytes(state.rate, mtu);
        let rate = state.rate as f64;
        let mut bucket = state.bucket.lock().unwrap();
        let when = now.max(bucket.last);
        let elapsed = when.saturating_duration_since(bucket.last);
        bucket.budget = (bucket.budget + elapsed.as_secs_f64() * rate).min(max_burst);
        bucket.last = when;
        let n = n as f64;
        if bucket.budget >= n {
            bucket.budget -= n;
            None
        } else {
            let wait = Duration::from_secs_f64((n - bucket.budget) / rate);
            let ready = when + wait;
            // Queue the reservation at `ready`; a later reservation sees the
            // future `last` and queues behind it.
            bucket.budget = 0.0;
            bucket.last = ready;
            Some(ready)
        }
    }

    fn reserve(&self, n: usize) -> Option<Instant> {
        self.reserve_at(Instant::now(), n)
    }

    pub async fn wait(&self, n: usize) {
        if let Some(t) = self.reserve(n) {
            sleep_until(t.into()).await;
        }
    }

    pub fn writer<W>(&self, writer: W) -> Paced<W> {
        Paced {
            inner: writer,
            pacer: self.clone(),
            slot: None,
        }
    }
}

pub struct Paced<W> {
    inner: W,
    pacer: Pacer,
    slot: Option<(usize, Option<Pin<Box<Sleep>>>)>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Paced<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pacer.0.is_none() || data.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, data);
        }
        let this = &mut *self;
        let (size, delay) = this.slot.get_or_insert_with(|| {
            let n = data.len().min(PACER_CHUNK);
            let delay = this
                .pacer
                .reserve(n)
                .map(|t| Box::pin(sleep_until(t.into())));
            (n, delay)
        });
        if let Some(wait) = delay {
            std::task::ready!(wait.as_mut().poll(cx));
            *delay = None;
        }
        let n = data.len().min(*size);
        let result = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &data[..n]));
        this.slot = None;
        Poll::Ready(result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_state(start: Instant, compensate: bool) -> Box<Hybrid> {
        let factory = Arc::new(Factory {
            adaptive: Arc::new(quinn::congestion::NewRenoConfig::default()),
            compensate,
        });
        let cc = factory.build(start, 1200);
        cc.into_any().downcast::<Hybrid>().unwrap()
    }

    fn pacer_at(rate: u64, mtu: u16, now: Instant) -> Pacer {
        Pacer::new(rate, Arc::new(AtomicU16::new(mtu)), now)
    }

    #[test]
    fn config_units_and_negotiation() {
        let config: Bandwidth = serde_yaml_ng::from_str("up: 10 Mbps\ndown: 65536").unwrap();
        assert_eq!(config.up, 1_250_000);
        assert_eq!(bounded(0, config.up), 0);
        assert_eq!(bounded(config.up, 0), config.up);
        assert_eq!(bounded(config.up, config.down), 65536);
        for invalid in [
            "up: 9000",
            "up: 1",
            "down: 9000 z",
            "up: 18446744073709551615 tbps",
        ] {
            assert!(serde_yaml_ng::from_str::<Bandwidth>(invalid).is_err());
        }
        assert!(parse_debug_env(Some("1")));
        assert!(parse_debug_env(Some("TRUE")));
        assert!(parse_debug_env(Some(" true ")));
        assert!(!parse_debug_env(Some("0")));
        assert!(!parse_debug_env(None));
    }

    #[test]
    fn per_connection_switch_and_loss_window() {
        let start = Instant::now();
        let factory = Arc::new(Factory {
            adaptive: Arc::new(quinn::congestion::NewRenoConfig::default()),
            compensate: true,
        });
        let cc = factory.clone().build(start, 1200);
        let mut state = cc.clone_box().into_any().downcast::<Hybrid>().unwrap();
        state.rate.store(1_000_000, Ordering::Relaxed);
        assert_eq!(cc.metrics().pacing_rate, Some(8_000_000));
        assert_eq!(factory.build(start, 1200).metrics().pacing_rate, None);
        state.rtt = Duration::from_millis(100);
        assert_eq!(state.window(), 200_000);
        // 50 acked and 50 lost packets: 50% loss clamps the ACK rate to 0.8.
        for _ in 0..50 {
            state.sample_ack(start);
        }
        for _ in 0..50 {
            state.sample_loss(start, 1200);
        }
        assert_eq!(state.ack_rate, 0.8);
        assert_eq!(state.window(), 250_000);
        // The 50% loss sample also raises the reported wire pacing rate.
        assert_eq!(state.metrics().pacing_rate, Some(10_000_000));
        // A clean sample more than five seconds later ages the loss out.
        state.sample_ack(start + Duration::from_secs(6));
        assert_eq!(state.ack_rate, 1.0);
        assert_eq!(state.window(), 200_000);
    }

    #[test]
    fn loss_compensation_thresholds_clamp_and_disable() {
        let start = Instant::now();
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);

        // Fewer than 50 packets of samples: no compensation yet.
        for _ in 0..20 {
            state.sample_ack(start);
        }
        for _ in 0..20 {
            state.sample_loss(start, 1200);
        }
        assert_eq!(state.ack_rate, 1.0);
        assert_eq!(state.window(), 200_000);

        // Cross the 50-sample threshold with 50% loss: ACK rate clamps to 0.8.
        for _ in 0..20 {
            state.sample_ack(start);
        }
        for _ in 0..20 {
            state.sample_loss(start, 1200);
        }
        assert_eq!(state.ack_rate, 0.8);
        assert_eq!(state.window(), 250_000);

        // A later clean second ages the lossy samples out of the 5 s window.
        for sec in 1..=6 {
            state.sample_ack(start + Duration::from_secs(sec));
        }
        assert_eq!(state.ack_rate, 1.0);
        assert_eq!(state.window(), 200_000);

        let mut disabled = fixed_state(start, false);
        disabled.rate.store(1_000_000, Ordering::Relaxed);
        disabled.rtt = Duration::from_millis(100);
        for _ in 0..50 {
            disabled.sample_ack(start);
        }
        for _ in 0..50 {
            disabled.sample_loss(start, 1200);
        }
        assert_eq!(disabled.ack_rate, 1.0);
        assert_eq!(disabled.window(), 200_000);
        assert_eq!(disabled.metrics().pacing_rate, Some(8_000_000));
    }

    #[test]
    fn ack_rate_is_sampled_by_packet_counts() {
        let start = Instant::now();
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);

        // 49 full packets plus one small lost packet: 50 packets total, so the
        // packet-count sampler triggers (49/50 = 0.98) even though the byte
        // total (58,900) is below the old 50 * MTU threshold.
        for _ in 0..49 {
            state.sample_ack(start);
        }
        state.sample_loss(start, 100);
        assert_eq!(state.ack_rate, 0.98);
        assert_eq!(state.window(), 204_081);

        // A 1300-byte loss batch counts as two lost packets (ceil(1300/1200)).
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);
        for _ in 0..48 {
            state.sample_ack(start);
        }
        state.sample_loss(start, 1300);
        assert_eq!(state.ack_rate, 0.96);
        assert_eq!(state.window(), 208_333);

        // Exactly 49 samples stay below the 50-packet minimum.
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);
        for _ in 0..48 {
            state.sample_ack(start);
        }
        state.sample_loss(start, 1200);
        assert_eq!(state.ack_rate, 1.0);
    }

    #[test]
    fn ack_rate_uses_five_one_second_slots() {
        let start = Instant::now();
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);

        // Second 0: 40 acked + 20 lost (rate 2/3, clamped to 0.8).
        for _ in 0..40 {
            state.sample_ack(start);
        }
        for _ in 0..20 {
            state.sample_loss(start, 1200);
        }
        assert_eq!(state.ack_rate, 0.8);
        // Seconds 1..=4: 20 clean acks each. At second 4 the lossy second 0
        // is still inside the five-slot window: 120 acked / 140 total.
        for sec in 1..=4 {
            for _ in 0..20 {
                state.sample_ack(start + Duration::from_secs(sec));
            }
        }
        assert_eq!(state.ack_rate, 120.0 / 140.0);
        assert_eq!(state.window(), 233_333);
        // At second 5 the ring overwrites second 0: 100 acked / 100 total.
        for _ in 0..20 {
            state.sample_ack(start + Duration::from_secs(5));
        }
        assert_eq!(state.ack_rate, 1.0);
        assert_eq!(state.window(), 200_000);
    }

    #[test]
    fn ecn_zero_loss_and_mtu_floor() {
        let start = Instant::now();
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);
        // ECN-only congestion events carry no lost packets and are ignored.
        for _ in 0..49 {
            state.sample_ack(start);
        }
        state.sample_loss(start, 0);
        assert_eq!(state.ack_rate, 1.0);

        // Lost packet estimation uses the current MTU and the cwnd floor is
        // 10 * MTU.
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);
        state.on_mtu_update(1452);
        for _ in 0..48 {
            state.sample_ack(start);
        }
        state.sample_loss(start, 1452 * 2);
        assert_eq!(state.ack_rate, 0.96);
        state.rate.store(65_536, Ordering::Relaxed);
        state.rtt = Duration::from_millis(1);
        assert_eq!(state.window(), 10 * 1452);
    }

    #[test]
    fn window_has_no_low_high_rate_cap_and_keeps_floor() {
        let start = Instant::now();
        let mut state = fixed_state(start, false);
        state.rate.store(1_250_000_000, Ordering::Relaxed); // 10 Gbps
        state.rtt = Duration::from_millis(250);
        assert_eq!(state.window(), 625_000_000);
        assert!(state.window() > (256 << 20));

        // Low rate / tiny RTT still allows one initial flight of 10 MTUs.
        let mut low = fixed_state(start, false);
        low.rate.store(65_536, Ordering::Relaxed);
        low.rtt = Duration::from_millis(1);
        assert_eq!(low.window(), 12_000);

        // Before any RTT sample, cwnd matches Go Brutal's 10240-byte fallback.
        let no_rtt = fixed_state(start, false);
        no_rtt.rate.store(1_000_000, Ordering::Relaxed);
        assert_eq!(no_rtt.window(), 10240);
    }

    #[test]
    fn pacer_bursts_then_paces_and_caps_idle_credit() {
        let t0 = Instant::now();
        let pacer = pacer_at(1_000_000, 1200, t0);
        // max burst = max(4 ms * 1 MB/s = 4000, 10 * 1200 = 12000) = 12000.
        assert_eq!(pacer.reserve_at(t0, 8192), None);
        let second = pacer.reserve_at(t0, 8192).unwrap();
        assert_eq!(
            second.saturating_duration_since(t0),
            Duration::from_secs_f64((8192. - 3808.) / 1e6)
        );
        let third = pacer.reserve_at(t0, 8192).unwrap();
        assert_eq!(
            third.saturating_duration_since(t0),
            Duration::from_secs_f64((4384. + 8192.) / 1e6)
        );

        // After an idle period the bucket refills up to the burst cap only, so
        // the next 12,000 bytes are immediate and nothing more is carried over.
        let idle = t0 + Duration::from_secs(10);
        assert_eq!(pacer.reserve_at(idle, 12_000), None);
        let after_idle = pacer.reserve_at(idle, 1000).unwrap();
        assert_eq!(
            after_idle.saturating_duration_since(idle),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn pacer_high_rate_burst_uses_four_ms_window() {
        let t0 = Instant::now();
        let pacer = pacer_at(100_000_000, 1200, t0);
        // max burst = max(4 ms * 100 MB/s = 400000, 12000) = 400000.
        let mut immediate = 0u64;
        let mut wait = None;
        for _ in 0..100 {
            match pacer.reserve_at(t0, PACER_CHUNK) {
                None => immediate += 1,
                Some(ready) => {
                    wait = Some(ready);
                    break;
                }
            }
        }
        assert_eq!(immediate, 48); // 48 * 8192 = 393216 <= 400000
        let wait = wait.unwrap();
        assert_eq!(
            wait.saturating_duration_since(t0),
            Duration::from_secs_f64((8192. - (400_000. - 393_216.)) / 100e6)
        );
    }

    #[test]
    fn pacer_queues_concurrent_reservations() {
        let t0 = Instant::now();
        let pacer = pacer_at(1_000_000, 1200, t0);
        assert_eq!(pacer.reserve_at(t0, 12_000), None); // exhaust initial burst
        let first = pacer.reserve_at(t0, 1000).unwrap();
        let second = pacer.reserve_at(t0, 1000).unwrap();
        assert_eq!(
            first.saturating_duration_since(t0),
            Duration::from_millis(1)
        );
        assert_eq!(
            second.saturating_duration_since(t0),
            Duration::from_millis(2)
        );
    }

    #[test]
    fn pacer_mtu_update_changes_burst_cap() {
        let t0 = Instant::now();
        let mtu = Arc::new(AtomicU16::new(1200));
        let pacer = Pacer::new(1_000_000, mtu.clone(), t0);
        assert_eq!(pacer.reserve_at(t0, 12_000), None);
        mtu.store(1452, Ordering::Relaxed);
        // 10 * 1452 = 14520 burst after an idle period.
        let idle = t0 + Duration::from_secs(10);
        assert_eq!(pacer.reserve_at(idle, 14_520), None);
        assert!(pacer.reserve_at(idle, 1000).is_some());
    }

    #[test]
    fn pacer_absent_when_rate_is_zero() {
        let pacer = Pacer::default();
        assert!(pacer.0.is_none());
        assert_eq!(pacer.reserve(8192), None);
    }
}
