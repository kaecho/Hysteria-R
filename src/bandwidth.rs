//! Hysteria receive-rate negotiation and fixed-rate transmission.
//!
//! With a negotiated rate the controller reproduces the window and loss
//! compensation rules of the Go Brutal sender, while transmission is paced by
//! the connection-wide [`Pacer`] on the application side. Quinn's built-in
//! pacer stays enabled as a safety net: its rate is derived from the
//! congestion window, which is 2 * rate * RTT, so it only limits retransmit
//! bursts rather than the configured rate. Retransmitted packets are scheduled
//! by Quinn outside [`Pacer`], which is why the configured rate is a payload
//! rate and loss compensation only needs to widen the congestion window: total
//! wire rate already converges to `rate / ack_rate`, matching Go Brutal.
use anyhow::{Context as _, Result, ensure};
use quinn_proto::{
    RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics},
};
use serde::{Deserialize, Deserializer, de::Error};
use std::{
    any::Any,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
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
            samples: [(0, 0, 0); 5],
            epoch: now,
            compensate: self.compensate,
            mtu,
            rtt: Duration::ZERO,
        })
    }
}

struct Hybrid {
    adaptive: Box<dyn Controller>,
    rate: Arc<AtomicU64>,
    samples: [(u64, u64, u64); 5],
    epoch: Instant,
    compensate: bool,
    mtu: u16,
    rtt: Duration,
}
impl Hybrid {
    fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }
    fn sample(&mut self, now: Instant, acked: u64, lost: u64) {
        if !self.compensate {
            return;
        }
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let bucket = &mut self.samples[(sec % 5) as usize];
        if bucket.0 != sec {
            *bucket = (sec, 0, 0);
        }
        bucket.1 = bucket.1.saturating_add(acked);
        bucket.2 = bucket.2.saturating_add(lost);
    }
    /// Configured rate divided by the recent ACK rate (clamped to 0.8), as in
    /// Go Brutal. The 5-slot window is keyed by the latest sample second, so
    /// idle periods do not silently mix in stale samples.
    fn adjusted(&self, rate: u64) -> f64 {
        if !self.compensate {
            return rate as f64;
        }
        let sec = self.samples.iter().map(|s| s.0).max().unwrap_or_default();
        let (mut ok, mut lost) = (0f64, 0f64);
        for &(s, a, l) in &self.samples {
            if sec - s < 5 {
                ok += a as f64;
                lost += l as f64;
            }
        }
        let ratio = if ok + lost < 50. * f64::from(self.mtu) {
            1.
        } else {
            (ok / (ok + lost)).max(0.8)
        };
        rate as f64 / ratio
    }
}

impl Controller for Hybrid {
    fn on_sent(&mut self, now: Instant, bytes: u64, n: u64) {
        if self.rate() == 0 {
            self.adaptive.on_sent(now, bytes, n);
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
            self.sample(now, bytes, 0);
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
            self.sample(now, 0, lost);
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.adaptive.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 {
        let n = self.rate();
        if n == 0 {
            return self.adaptive.window();
        }
        if self.rtt.is_zero() {
            return self.initial_window();
        }
        let size = 2.0 * self.adjusted(n) * self.rtt.as_secs_f64();
        // Allow an initial flight even at low rates. With only two MTUs the
        // delayed ACK timer can dominate short paths. There is intentionally no
        // upper cap: Go Brutal leaves cwnd unbounded, and a fixed cap would
        // throttle high-rate links (10 Gbps at 250 ms RTT needs ~625 MB).
        (size as u64).max(u64::from(self.mtu) * 10)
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
            ..*self
        })
    }
    fn initial_window(&self) -> u64 {
        self.adaptive.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct Clock {
    next: Mutex<Instant>,
    rate: u64,
}
impl Clock {
    /// Reserve `n` bytes at or after `now`. The returned instant is the delay
    /// to wait before writing; `None` means the slot is already available.
    fn reserve_at(&self, now: Instant, n: usize) -> Option<Instant> {
        let mut next = self.next.lock().unwrap();
        let when = now.max(*next);
        *next = when + Duration::from_secs_f64(n as f64 / self.rate as f64);
        (when > now).then_some(when)
    }
}

/// One transmit clock shared by all streams and datagrams on the connection.
#[derive(Clone, Default)]
pub struct Pacer(Option<Arc<Clock>>);
impl Pacer {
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
        Ok(Self(Some(Arc::new(Clock {
            next: Mutex::new(Instant::now()),
            rate,
        }))))
    }
    fn reserve(&self, n: usize) -> Option<Instant> {
        self.0.as_ref()?.reserve_at(Instant::now(), n)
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
        state.sample(start, 50_000, 50_000);
        assert_eq!(state.window(), 250_000);
        // The 50% loss sample also raises the reported wire pacing rate.
        assert_eq!(state.metrics().pacing_rate, Some(10_000_000));
        state.sample(start + Duration::from_secs(6), 80_000, 0);
        assert_eq!(state.window(), 200_000);
    }

    #[test]
    fn loss_compensation_thresholds_clamp_and_disable() {
        let start = Instant::now();
        let mut state = fixed_state(start, true);
        state.rate.store(1_000_000, Ordering::Relaxed);
        state.rtt = Duration::from_millis(100);

        // Fewer than 50 packets of samples: no compensation yet.
        state.sample(start, 20_000, 20_000);
        assert_eq!(state.window(), 200_000);

        // Cross the threshold with 50% loss: ACK rate clamps to 0.8.
        state.sample(start, 20_000, 20_000);
        assert_eq!(state.window(), 250_000);

        // A later clean second ages the lossy samples out of the 5 s window.
        for sec in 1..=6 {
            state.sample(start + Duration::from_secs(sec), 10_000, 0);
        }
        assert_eq!(state.window(), 200_000);

        let mut disabled = fixed_state(start, false);
        disabled.rate.store(1_000_000, Ordering::Relaxed);
        disabled.rtt = Duration::from_millis(100);
        disabled.sample(start, 50_000, 50_000);
        assert_eq!(disabled.window(), 200_000);
        assert_eq!(disabled.metrics().pacing_rate, Some(8_000_000));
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
    }

    #[test]
    fn pacer_schedule_does_not_accumulate_backlog() {
        let t0 = Instant::now();
        let clock = Clock {
            next: Mutex::new(t0),
            rate: 1_000_000,
        };
        assert_eq!(clock.reserve_at(t0, PACER_CHUNK), None);
        let second = clock.reserve_at(t0, PACER_CHUNK).unwrap();
        assert_eq!(
            second.saturating_duration_since(t0),
            Duration::from_secs_f64(PACER_CHUNK as f64 / 1e6)
        );

        // After an idle period the next write is immediate and old budget is
        // not carried forward as a burst or a debt.
        let idle = t0 + Duration::from_millis(100);
        assert_eq!(clock.reserve_at(idle, PACER_CHUNK), None);
        let after_idle = clock.reserve_at(idle, PACER_CHUNK).unwrap();
        assert_eq!(
            after_idle.saturating_duration_since(idle),
            Duration::from_secs_f64(PACER_CHUNK as f64 / 1e6)
        );

        // Pacing 1 MB at 1 MB/s spreads the bytes over ~1.008 s.
        let clock = Clock {
            next: Mutex::new(t0),
            rate: 1_000_000,
        };
        let mut left = 1_000_000usize;
        while left > 0 {
            let n = left.min(PACER_CHUNK);
            clock.reserve_at(t0, n);
            left -= n;
        }
        let total = clock.next.lock().unwrap().saturating_duration_since(t0);
        let expected = Duration::from_secs_f64(1_000_000. / 1e6);
        assert!(total >= expected, "{total:?} should cover {expected:?}");
        assert!(
            total <= expected + Duration::from_millis(10),
            "{total:?} overshot {expected:?}"
        );
    }

    #[test]
    fn pacer_reserve_reports_wait_only_when_behind() {
        let t0 = Instant::now();
        let clock = Clock {
            next: Mutex::new(t0 + Duration::from_millis(5)),
            rate: 1_000_000,
        };
        assert_eq!(
            clock.reserve_at(t0, 1000),
            Some(t0 + Duration::from_millis(5))
        );
        // The reservation starts at the scheduled time, not at `now`.
        assert_eq!(
            *clock.next.lock().unwrap(),
            t0 + Duration::from_millis(5) + Duration::from_millis(1)
        );
    }

    #[test]
    fn pacer_absent_when_rate_is_zero() {
        let pacer = Pacer::default();
        assert!(pacer.0.is_none());
        assert_eq!(pacer.reserve(8192), None);
    }
}
