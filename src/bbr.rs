//! Profile-aware BBR congestion controller for Hysteria-R.
//!
//! The state machine and profile tunables follow Hysteria v2.14.1's
//! `core/internal/congestion/bbr` (`bbr_sender.go`, `bandwidth_sampler.go`,
//! `configForProfile`/`applyProfile`). The code is a Rust port adapted to
//! Quinn's `Controller` callbacks; it is derived from quinn-proto 0.11.19's
//! `congestion::bbr` (MIT/Apache-2.0), which in turn is based on Google's
//! quiche BBR.
//!
//! Profiles are selected with `congestion.bbrProfile`:
//!
//! | profile        | highGain | highCwndGain | cwndGainConst | startup RTTs | drainToTarget | detectOvershooting | bytesLostMult | ackAggStartup | expireAckAgg | overestimateAvoid | reduceExtraAcked |
//! |----------------|----------|--------------|---------------|--------------|---------------|--------------------|---------------|---------------|--------------|-------------------|------------------|
//! | `standard`     | 2.885    | 2.0          | 2.0           | 3            | no            | no                 | 2             | no            | no           | no                | no               |
//! | `conservative` | 2.25     | 1.75         | 1.75          | 2            | yes           | yes                | 1             | no            | no           | yes               | yes              |
//! | `aggressive`   | 3.0      | 2.25         | 2.5           | 4            | no            | no                 | 2             | yes           | yes          | no                | no               |
//!
//! Known differences from upstream Go BBR, all caused by Quinn's callback
//! model (Quinn 0.11 does not expose per-packet loss lists or a pacing hook):
//!
//! * `on_sent` reports a (possibly GSO-batched) datagram, `on_ack` reports one
//!   acked packet and `on_congestion_event` reports a loss batch with only the
//!   total lost bytes and the send time of the largest lost packet. The
//!   bandwidth sampler therefore matches send records by send time and treats
//!   a batch as one record; the upstream packet-number-indexed map is not
//!   replicated. Quinn also reports ACK-only datagrams through `on_sent`
//!   (upstream's sampler skips non-ack-eliciting packets), so they are
//!   included in send-rate samples here.
//! * Quinn calls `on_end_acks` before `on_congestion_event` for losses
//!   detected by the same ACK. Losses are processed immediately as a
//!   loss-only event instead of being combined with the ACK event. This makes
//!   recovery entry immediate; pacing/cwnd updates run once more for the loss
//!   event.
//! * `highGain` is applied to the controller's reported `pacing_rate` and the
//!   startup/drain gain state, but Quinn's `Controller` trait has no pacing
//!   control: wire pacing remains Quinn's cwnd-derived pacer. Startup cwnd
//!   growth, cwnd gains, startup exit, overshooting detection and ack
//!   aggregation behave as upstream.
//! * The initial window is `32 * MTU`, the minimum `4 * MTU` and the maximum
//!   `20000 * MTU` (upstream quic-go constants, using Quinn's current MTU).
//!   MTU decreases (black-hole detection) are rescaled rather than rejected.
//! * The `a0` candidate queue used by overestimate avoidance is capped at 256
//!   entries; the upstream ring buffer grows without bound.
//!
//! Set `HYSTERIA_BBR_DEBUG=1` to print profile, phase, MTU and bandwidth state
//! changes (matching upstream's `HYSTERIA_BBR_DEBUG`).

use std::{
    any::Any,
    cmp::Ordering,
    collections::VecDeque,
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use quinn_proto::{
    RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics},
};

const INITIAL_CONGESTION_WINDOW_PACKETS: u64 = 32;
const MIN_CONGESTION_WINDOW_PACKETS: u64 = 4;
const MAX_CONGESTION_WINDOW_PACKETS: u64 = 20_000;

const STARTUP_GROWTH_TARGET: f64 = 1.25;
const ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u64 = 3;
const STARTUP_FULL_LOSS_COUNT: u64 = 8;
const STARTUP_LOSS_THRESHOLD: f64 = 0.02;

const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_WINDOW_SIZE: u64 = PACING_GAIN.len() as u64 + 2;

const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const MAX_PACKET_BUFFER_SIZE: u64 = 1452;
const DEFAULT_MIN_RTT: Duration = Duration::from_millis(100);

const DEFAULT_HIGH_GAIN: f64 = 2.885;
const DERIVED_HIGH_CWND_GAIN: f64 = 2.0;

const DEBUG_ENV: &str = "HYSTERIA_BBR_DEBUG";
const MAX_SEND_RECORDS: usize = 32_768;
const MAX_SEND_RECORD_AGE: Duration = Duration::from_secs(10);
const MAX_A0_CANDIDATES: usize = 256;

/// BBR variant selected by `congestion.bbrProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// Upstream default: balanced startup and steady-state gains.
    #[default]
    Standard,
    /// Lower gains, shorter startup, overshoot detection and conservative ack
    /// aggregation; trades peak throughput for lower queueing and loss.
    Conservative,
    /// Higher gains and a longer startup; trades queueing and loss for faster
    /// ramp-up on high-BDP links.
    Aggressive,
}

impl Profile {
    /// Canonical config value (`standard`, `conservative`, `aggressive`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Conservative => "conservative",
            Self::Aggressive => "aggressive",
        }
    }

    /// Parse a profile name case-insensitively. An empty string selects
    /// `standard`, matching upstream's `ParseProfile`.
    pub fn parse(profile: &str) -> Result<Self> {
        match profile.to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "conservative" => Ok(Self::Conservative),
            "aggressive" => Ok(Self::Aggressive),
            _ => bail!("unsupported BBR profile {profile:?}"),
        }
    }

    /// Tunables from upstream `configForProfile`.
    pub const fn config(self) -> ProfileConfig {
        match self {
            Self::Conservative => ProfileConfig {
                high_gain: 2.25,
                high_cwnd_gain: 1.75,
                congestion_window_gain_constant: 1.75,
                num_startup_rtts: 2,
                drain_to_target: true,
                detect_overshooting: true,
                bytes_lost_multiplier: 1,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: true,
                reduce_extra_acked_on_bandwidth_increase: true,
            },
            Self::Aggressive => ProfileConfig {
                high_gain: 3.0,
                high_cwnd_gain: 2.25,
                congestion_window_gain_constant: 2.5,
                num_startup_rtts: 4,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: true,
                expire_ack_aggregation_startup: true,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            },
            Self::Standard => ProfileConfig {
                high_gain: DEFAULT_HIGH_GAIN,
                high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
                congestion_window_gain_constant: 2.0,
                num_startup_rtts: ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            },
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Profile {
    type Err = anyhow::Error;

    fn from_str(profile: &str) -> Result<Self> {
        Self::parse(profile)
    }
}

/// Parse a `congestion.bbrProfile` value. Convenience wrapper around
/// [`Profile::parse`].
pub fn parse_profile(profile: &str) -> Result<Profile> {
    Profile::parse(profile)
}

/// Validate a `congestion.bbrProfile` value without constructing a controller.
pub fn validate_profile(profile: &str) -> Result<()> {
    Profile::parse(profile).map(|_| ())
}

/// Profile tunables, matching upstream `profileConfig` / `configForProfile`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProfileConfig {
    pub high_gain: f64,
    pub high_cwnd_gain: f64,
    pub congestion_window_gain_constant: f64,
    pub num_startup_rtts: u64,
    pub drain_to_target: bool,
    pub detect_overshooting: bool,
    pub bytes_lost_multiplier: u8,
    pub enable_ack_aggregation_startup: bool,
    pub expire_ack_aggregation_startup: bool,
    pub enable_overestimate_avoidance: bool,
    pub reduce_extra_acked_on_bandwidth_increase: bool,
}

/// Factory for the profile-aware BBR controller, usable as Quinn's
/// `congestion_controller_factory`.
#[derive(Debug, Clone, Copy)]
pub struct Factory {
    profile: Profile,
    seed: Option<u64>,
}

impl Factory {
    pub const fn new(profile: Profile) -> Self {
        Self {
            profile,
            seed: None,
        }
    }

    /// Build controllers with a fixed gain-cycle RNG seed (deterministic
    /// tests). Production uses a random seed per connection.
    pub const fn with_seed(profile: Profile, seed: u64) -> Self {
        Self {
            profile,
            seed: Some(seed),
        }
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let seed = self.seed.unwrap_or_else(|| fastrand::u64(..));
        Box::new(Bbr::new(
            self.profile,
            current_mtu,
            seed,
            env_flag(DEBUG_ENV),
        ))
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| {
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

fn bandwidth_from_delta(bytes: u64, delta: Duration) -> u64 {
    let ns = delta.as_nanos();
    if ns == 0 {
        return 0;
    }
    ((bytes as u128 * 1_000_000_000u128) / ns).min(u128::from(u64::MAX)) as u64
}

fn bdp_from_rtt_and_bandwidth(rtt: Duration, bandwidth: u64) -> u64 {
    let bytes = rtt.as_nanos().saturating_mul(u128::from(bandwidth)) / 1_000_000_000u128;
    bytes.min(u128::from(u64::MAX)) as u64
}

fn bytes_from_bandwidth_and_time_delta(bandwidth: u64, delta: Duration) -> u64 {
    let bytes = delta.as_nanos().saturating_mul(u128::from(bandwidth)) / 1_000_000_000u128;
    bytes.min(u128::from(u64::MAX)) as u64
}

fn scale_window(window: u64, old_mtu: u64, new_mtu: u64) -> u64 {
    if old_mtu == 0 || old_mtu == new_mtu {
        return window;
    }
    let scaled = u128::from(window) * u128::from(new_mtu) / u128::from(old_mtu);
    scaled.min(u128::from(u64::MAX)) as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryState {
    NotInRecovery,
    Conservation,
    Growth,
}

impl RecoveryState {
    fn in_recovery(self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct FilterEntry<T: Copy + Default> {
    sample: T,
    time: u64,
}

/// Kathleen Nichols' windowed max filter, ported from upstream
/// `windowed_filter.go`. Keeps the best, second-best and third-best samples in
/// the last `window_length` rounds.
#[derive(Debug, Clone)]
struct WindowedFilter<T: Copy + Default> {
    window_length: u64,
    estimates: [FilterEntry<T>; 3],
    compare: fn(&T, &T) -> Ordering,
}

impl<T: Copy + Default> WindowedFilter<T> {
    fn new(window_length: u64, compare: fn(&T, &T) -> Ordering) -> Self {
        Self {
            window_length,
            estimates: [FilterEntry::default(); 3],
            compare,
        }
    }

    fn get_best(&self) -> T {
        self.estimates[0].sample
    }

    fn get_best_entry(&self) -> FilterEntry<T> {
        self.estimates[0]
    }

    fn get_second_best_entry(&self) -> FilterEntry<T> {
        self.estimates[1]
    }

    fn get_third_best_entry(&self) -> FilterEntry<T> {
        self.estimates[2]
    }

    fn update(&mut self, new_sample: T, new_time: u64) {
        let zero = T::default();
        if (self.compare)(&self.estimates[0].sample, &zero) == Ordering::Equal
            || (self.compare)(&new_sample, &self.estimates[0].sample) != Ordering::Less
            || new_time.saturating_sub(self.estimates[2].time) > self.window_length
        {
            self.reset(new_sample, new_time);
            return;
        }

        if (self.compare)(&new_sample, &self.estimates[1].sample) != Ordering::Less {
            self.estimates[1] = FilterEntry {
                sample: new_sample,
                time: new_time,
            };
            self.estimates[2] = self.estimates[1];
        } else if (self.compare)(&new_sample, &self.estimates[2].sample) != Ordering::Less {
            self.estimates[2] = FilterEntry {
                sample: new_sample,
                time: new_time,
            };
        }

        if new_time.saturating_sub(self.estimates[0].time) > self.window_length {
            self.estimates[0] = self.estimates[1];
            self.estimates[1] = self.estimates[2];
            self.estimates[2] = FilterEntry {
                sample: new_sample,
                time: new_time,
            };
            if new_time.saturating_sub(self.estimates[0].time) > self.window_length {
                self.estimates[0] = self.estimates[1];
                self.estimates[1] = self.estimates[2];
            }
            return;
        }
        if (self.compare)(&self.estimates[1].sample, &self.estimates[0].sample) == Ordering::Equal
            && new_time.saturating_sub(self.estimates[1].time) > self.window_length / 4
        {
            self.estimates[1] = FilterEntry {
                sample: new_sample,
                time: new_time,
            };
            self.estimates[2] = self.estimates[1];
            return;
        }
        if (self.compare)(&self.estimates[2].sample, &self.estimates[1].sample) == Ordering::Equal
            && new_time.saturating_sub(self.estimates[2].time) > self.window_length / 2
        {
            self.estimates[2] = FilterEntry {
                sample: new_sample,
                time: new_time,
            };
        }
    }

    fn reset(&mut self, sample: T, time: u64) {
        let entry = FilterEntry { sample, time };
        self.estimates = [entry; 3];
    }

    fn clear(&mut self) {
        self.estimates = [FilterEntry::default(); 3];
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckEvent {
    extra_acked: u64,
    bytes_acked: u64,
    time_delta: Duration,
    round: u64,
}

fn ack_event_compare(a: &AckEvent, b: &AckEvent) -> Ordering {
    a.extra_acked.cmp(&b.extra_acked)
}

/// Tracks the maximum bytes delivered faster than the bandwidth estimate
/// ("ack height"), matching upstream `maxAckHeightTracker`.
#[derive(Debug, Clone)]
struct MaxAckHeightTracker {
    filter: WindowedFilter<AckEvent>,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
    ack_aggregation_bandwidth_threshold: f64,
    reduce_extra_acked_on_bandwidth_increase: bool,
}

impl MaxAckHeightTracker {
    fn new(window_length: u64) -> Self {
        Self {
            filter: WindowedFilter::new(window_length, ack_event_compare),
            aggregation_epoch_start_time: None,
            aggregation_epoch_bytes: 0,
            ack_aggregation_bandwidth_threshold: 1.0,
            reduce_extra_acked_on_bandwidth_increase: false,
        }
    }

    fn get(&self) -> u64 {
        self.filter.get_best().extra_acked
    }

    fn set_ack_aggregation_bandwidth_threshold(&mut self, threshold: f64) {
        self.ack_aggregation_bandwidth_threshold = threshold;
    }

    fn set_reduce_extra_acked_on_bandwidth_increase(&mut self, enabled: bool) {
        self.reduce_extra_acked_on_bandwidth_increase = enabled;
    }

    fn update(
        &mut self,
        bandwidth_estimate: u64,
        is_new_max_bandwidth: bool,
        round: u64,
        ack_time: Instant,
        bytes_acked: u64,
    ) -> u64 {
        if self.reduce_extra_acked_on_bandwidth_increase && is_new_max_bandwidth {
            let entries = [
                self.filter.get_best_entry(),
                self.filter.get_second_best_entry(),
                self.filter.get_third_best_entry(),
            ];
            self.filter.clear();
            for mut entry in entries {
                let expected = bytes_from_bandwidth_and_time_delta(
                    bandwidth_estimate,
                    entry.sample.time_delta,
                );
                if expected < entry.sample.bytes_acked {
                    entry.sample.extra_acked = entry.sample.bytes_acked - expected;
                    entry.sample.round = entry.time;
                    self.filter.update(entry.sample, entry.time);
                }
            }
        }

        let Some(start) = self.aggregation_epoch_start_time else {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = Some(ack_time);
            return 0;
        };
        let delta = ack_time.saturating_duration_since(start);
        let expected = bytes_from_bandwidth_and_time_delta(bandwidth_estimate, delta);
        let threshold = (self.ack_aggregation_bandwidth_threshold * expected as f64) as u64;
        if self.aggregation_epoch_bytes <= threshold {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = Some(ack_time);
            return 0;
        }
        self.aggregation_epoch_bytes = self.aggregation_epoch_bytes.saturating_add(bytes_acked);
        let extra = self.aggregation_epoch_bytes.saturating_sub(expected);
        let event = AckEvent {
            extra_acked: extra,
            bytes_acked: self.aggregation_epoch_bytes,
            time_delta: delta,
            round,
        };
        self.filter.update(event, round);
        extra
    }

    fn reset(&mut self, new_height: u64, new_round: u64) {
        let event = AckEvent {
            extra_acked: new_height,
            ..Default::default()
        };
        self.filter.reset(event, new_round);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckPoint {
    ack_time: Option<Instant>,
    total_bytes_acked: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct RecentAckPoints {
    points: [AckPoint; 2],
}

impl RecentAckPoints {
    fn update(&mut self, ack_time: Instant, total_bytes_acked: u64) {
        match self.points[1].ack_time {
            Some(previous) if ack_time < previous => {
                self.points[1].ack_time = Some(ack_time);
            }
            Some(previous) if ack_time > previous => {
                self.points[0] = self.points[1];
                self.points[1].ack_time = Some(ack_time);
            }
            None => {
                self.points[0] = self.points[1];
                self.points[1].ack_time = Some(ack_time);
            }
            _ => {}
        }
        self.points[1].total_bytes_acked = total_bytes_acked;
    }

    fn clear(&mut self) {
        self.points = [AckPoint::default(); 2];
    }

    fn most_recent_point(&self) -> AckPoint {
        self.points[1]
    }

    fn less_recent_point(&self) -> AckPoint {
        if self.points[0].total_bytes_acked != 0 {
            self.points[0]
        } else {
            self.points[1]
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SendTimeState {
    is_valid: bool,
    is_app_limited: bool,
    bytes_in_flight: u64,
}

#[derive(Debug, Clone)]
struct SendRecord {
    sent: Instant,
    remaining_packets: u64,
    total_bytes_sent: u64,
    total_bytes_acked_at_send: u64,
    bytes_in_flight_at_send: u64,
    is_app_limited: bool,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    total_bytes_sent_at_last_acked_packet: u64,
}

impl SendRecord {
    fn state_at_send(&self) -> SendTimeState {
        SendTimeState {
            is_valid: true,
            is_app_limited: self.is_app_limited,
            bytes_in_flight: self.bytes_in_flight_at_send,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BandwidthSample {
    bandwidth: u64,
    rtt: Duration,
    state_at_send: SendTimeState,
}

/// Bandwidth sampler adapted from upstream `bandwidthSampler`.
///
/// Records are keyed by send time instead of packet number because Quinn's
/// controller callbacks do not expose packet numbers on acknowledgement or
/// loss. A GSO batch shares one send record; `remaining_packets` (derived from
/// consecutive packet numbers reported by `on_sent`) retires the record once
/// all of its packets have been acknowledged.
#[derive(Debug, Clone)]
struct BandwidthSampler {
    total_bytes_sent: u64,
    total_bytes_acked: u64,
    total_bytes_sent_at_last_acked_packet: u64,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    last_sent_packet_number: Option<u64>,
    last_sent_time: Option<Instant>,
    is_app_limited: bool,
    end_of_app_limited_phase: Option<Instant>,
    records: VecDeque<SendRecord>,
    recent_ack_points: RecentAckPoints,
    a0_candidates: VecDeque<AckPoint>,
    overestimate_avoidance: bool,
    max_ack_height: MaxAckHeightTracker,
    total_bytes_acked_after_last_ack_event: u64,
}

impl BandwidthSampler {
    fn new() -> Self {
        Self {
            total_bytes_sent: 0,
            total_bytes_acked: 0,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: None,
            last_acked_packet_ack_time: None,
            last_sent_packet_number: None,
            last_sent_time: None,
            is_app_limited: false,
            end_of_app_limited_phase: None,
            records: VecDeque::new(),
            recent_ack_points: RecentAckPoints::default(),
            a0_candidates: VecDeque::new(),
            overestimate_avoidance: false,
            max_ack_height: MaxAckHeightTracker::new(BANDWIDTH_WINDOW_SIZE),
            total_bytes_acked_after_last_ack_event: 0,
        }
    }

    fn set_overestimate_avoidance(&mut self, enabled: bool) {
        self.overestimate_avoidance = enabled;
        if enabled {
            self.max_ack_height
                .set_ack_aggregation_bandwidth_threshold(2.0);
        }
    }

    fn set_reduce_extra_acked_on_bandwidth_increase(&mut self, enabled: bool) {
        self.max_ack_height
            .set_reduce_extra_acked_on_bandwidth_increase(enabled);
    }

    fn total_bytes_acked(&self) -> u64 {
        self.total_bytes_acked
    }

    fn max_ack_height(&self) -> u64 {
        self.max_ack_height.get()
    }

    fn reset_max_ack_height(&mut self, round: u64) {
        self.max_ack_height.reset(0, round);
    }

    fn on_app_limited(&mut self) {
        self.is_app_limited = true;
        self.end_of_app_limited_phase = self.last_sent_time;
    }

    fn on_sent(
        &mut self,
        now: Instant,
        bytes: u64,
        bytes_in_flight_before: u64,
        last_packet_number: u64,
    ) {
        let batch_packets = match self.last_sent_packet_number {
            Some(previous) if last_packet_number > previous => {
                (last_packet_number - previous).clamp(1, 256)
            }
            _ => 1,
        };
        self.last_sent_packet_number = Some(last_packet_number);
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(bytes);
        self.last_sent_time = Some(now);

        if bytes_in_flight_before == 0 {
            self.last_acked_packet_ack_time = Some(now);
            self.total_bytes_sent_at_last_acked_packet = self.total_bytes_sent;
            self.last_acked_packet_sent_time = Some(now);
            if self.overestimate_avoidance {
                self.recent_ack_points.clear();
                self.recent_ack_points.update(now, self.total_bytes_acked);
                self.a0_candidates.clear();
                self.a0_candidates
                    .push_back(self.recent_ack_points.most_recent_point());
            }
        }

        let record = SendRecord {
            sent: now,
            remaining_packets: batch_packets,
            total_bytes_sent: self.total_bytes_sent,
            total_bytes_acked_at_send: self.total_bytes_acked,
            bytes_in_flight_at_send: bytes_in_flight_before.saturating_add(bytes),
            is_app_limited: self.is_app_limited,
            last_acked_packet_sent_time: self.last_acked_packet_sent_time,
            last_acked_packet_ack_time: self.last_acked_packet_ack_time,
            total_bytes_sent_at_last_acked_packet: self.total_bytes_sent_at_last_acked_packet,
        };
        self.records.push_back(record);
        self.prune_records(now);
    }

    fn prune_records(&mut self, now: Instant) {
        while self
            .records
            .front()
            .is_some_and(|record| now.saturating_duration_since(record.sent) > MAX_SEND_RECORD_AGE)
        {
            self.records.pop_front();
        }
        while self.records.len() > MAX_SEND_RECORDS {
            self.records.pop_front();
        }
    }

    fn choose_a0_point(&mut self, total_bytes_acked_at_send: u64) -> Option<AckPoint> {
        if self.a0_candidates.is_empty() {
            return None;
        }
        if self.a0_candidates.len() == 1 {
            return self.a0_candidates.front().copied();
        }
        for i in 1..self.a0_candidates.len() {
            if self.a0_candidates[i].total_bytes_acked > total_bytes_acked_at_send {
                let a0 = self.a0_candidates[i - 1];
                for _ in 0..i.saturating_sub(1) {
                    self.a0_candidates.pop_front();
                }
                return Some(a0);
            }
        }
        let a0 = *self.a0_candidates.back()?;
        let pops = self.a0_candidates.len().saturating_sub(1);
        for _ in 0..pops {
            self.a0_candidates.pop_front();
        }
        Some(a0)
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64) -> Option<BandwidthSample> {
        let index = self
            .records
            .iter()
            .rposition(|record| record.sent == sent && record.remaining_packets > 0)
            .or_else(|| {
                self.records
                    .iter()
                    .rposition(|record| record.sent <= sent && record.remaining_packets > 0)
            });
        let record = index.map(|index| {
            let record = self.records[index].clone();
            self.records[index].remaining_packets =
                self.records[index].remaining_packets.saturating_sub(1);
            if self.records[index].remaining_packets == 0 {
                self.records.remove(index);
            }
            record
        });

        let fallback_state = SendTimeState {
            is_valid: true,
            is_app_limited: self.is_app_limited,
            bytes_in_flight: bytes,
        };
        let state_at_send = record
            .as_ref()
            .map_or(fallback_state, SendRecord::state_at_send);

        let new_total_acked = self.total_bytes_acked.saturating_add(bytes);
        self.total_bytes_acked = new_total_acked;
        if self.overestimate_avoidance {
            self.recent_ack_points.update(now, self.total_bytes_acked);
        }

        if self.is_app_limited && self.end_of_app_limited_phase.is_none_or(|end| sent > end) {
            self.is_app_limited = false;
        }

        let mut a0 = match &record {
            Some(record) => AckPoint {
                ack_time: Some(record.last_acked_packet_ack_time.unwrap_or(record.sent)),
                total_bytes_acked: record.total_bytes_acked_at_send,
            },
            None => AckPoint {
                ack_time: Some(sent),
                total_bytes_acked: new_total_acked.saturating_sub(bytes),
            },
        };
        if self.overestimate_avoidance {
            let at_send = record.as_ref().map_or(a0.total_bytes_acked, |record| {
                record.total_bytes_acked_at_send
            });
            if let Some(candidate) = self.choose_a0_point(at_send) {
                a0 = candidate;
            }
        }
        let ack_time = a0.ack_time?;
        if now <= ack_time {
            return None;
        }
        let ack_rate = bandwidth_from_delta(
            new_total_acked.saturating_sub(a0.total_bytes_acked),
            now.saturating_duration_since(ack_time),
        );

        let send_rate = match &record {
            Some(record) => {
                let last_sent = record.last_acked_packet_sent_time.unwrap_or(record.sent);
                if record.sent > last_sent {
                    bandwidth_from_delta(
                        record
                            .total_bytes_sent
                            .saturating_sub(record.total_bytes_sent_at_last_acked_packet),
                        record.sent.saturating_duration_since(last_sent),
                    )
                } else {
                    u64::MAX
                }
            }
            None => u64::MAX,
        };
        let bandwidth = send_rate.min(ack_rate);

        match &record {
            Some(record) => {
                self.last_acked_packet_sent_time = Some(record.sent);
                self.last_acked_packet_ack_time = Some(now);
                self.total_bytes_sent_at_last_acked_packet = record.total_bytes_sent;
            }
            None => {
                self.last_acked_packet_sent_time = Some(sent);
                self.last_acked_packet_ack_time = Some(now);
                self.total_bytes_sent_at_last_acked_packet = self.total_bytes_sent;
            }
        }

        let rtt = now.saturating_duration_since(record.as_ref().map_or(sent, |record| record.sent));
        Some(BandwidthSample {
            bandwidth,
            rtt,
            state_at_send,
        })
    }

    fn on_loss(&mut self, _lost_bytes: u64, largest_lost_sent: Instant) -> Option<SendTimeState> {
        self.records
            .iter()
            .rev()
            .find(|record| record.sent <= largest_lost_sent)
            .map(SendRecord::state_at_send)
    }

    fn on_ack_event_end(
        &mut self,
        bandwidth_estimate: u64,
        is_new_max_bandwidth: bool,
        round: u64,
        ack_time: Instant,
    ) -> u64 {
        let newly_acked = self
            .total_bytes_acked
            .saturating_sub(self.total_bytes_acked_after_last_ack_event);
        if newly_acked == 0 {
            return 0;
        }
        self.total_bytes_acked_after_last_ack_event = self.total_bytes_acked;
        let extra_acked = self.max_ack_height.update(
            bandwidth_estimate,
            is_new_max_bandwidth,
            round,
            ack_time,
            newly_acked,
        );
        if self.overestimate_avoidance && extra_acked == 0 {
            if self.a0_candidates.len() >= MAX_A0_CANDIDATES {
                self.a0_candidates.pop_front();
            }
            self.a0_candidates
                .push_back(self.recent_ack_points.less_recent_point());
        }
        extra_acked
    }
}

/// Profile-aware BBR controller.
#[derive(Clone)]
pub struct Bbr {
    profile: Profile,
    config: ProfileConfig,

    current_mtu: u64,
    init_cwnd: u64,
    min_cwnd: u64,
    max_cwnd: u64,
    cwnd: u64,

    mode: Mode,
    recovery_state: RecoveryState,
    recovery_window: u64,
    end_recovery_at: Option<u64>,

    high_gain: f64,
    high_cwnd_gain: f64,
    drain_gain: f64,
    pacing_gain: f64,
    cwnd_gain: f64,
    pacing_rate: u64,

    is_at_full_bandwidth: bool,
    rounds_without_bandwidth_gain: u64,
    bandwidth_at_last_round: u64,
    max_bandwidth: WindowedFilter<u64>,

    min_rtt: Duration,
    min_rtt_timestamp: Option<Instant>,
    rtt_min: Duration,

    last_cycle_start: Option<Instant>,
    current_cycle_offset: usize,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_round_passed: bool,
    exiting_quiescence: bool,

    round_count: u64,
    max_sent_packet_number: u64,
    max_acked_packet_number: u64,
    current_round_trip_end: Option<u64>,
    num_loss_events_in_round: u64,
    bytes_lost_in_round: u64,

    /// ACK-only transmissions, ACK-eliciting transmissions and bytes in
    /// ACK-eliciting transmissions in the current and previous round. Matches
    /// upstream `acksSent`/`packetsSent`/`bytesSent` (v2.14.2 BBR). Quinn
    /// reports one `on_sent` per datagram, so these count transmissions rather
    /// than individual coalesced/GSO packets.
    acks_sent: [u64; 2],
    packets_sent: [u64; 2],
    bytes_sent: [u64; 2],

    bytes_in_flight: u64,
    last_sample_is_app_limited: bool,
    has_no_app_limited_sample: bool,
    last_acked_send_state: Option<SendTimeState>,
    last_lost_send_state: Option<SendTimeState>,
    bytes_lost_while_detecting_overshooting: u64,
    detect_overshooting: bool,

    sampler: BandwidthSampler,

    event_acked_bytes: u64,
    event_bw_sample: Option<(u64, bool)>,
    event_min_rtt: Option<Duration>,
    event_acked_state: Option<SendTimeState>,

    rng: fastrand::Rng,
    debug: bool,
}

impl Bbr {
    fn new(profile: Profile, current_mtu: u16, seed: u64, debug: bool) -> Self {
        let config = profile.config();
        let mtu = u64::from(current_mtu);
        let init_cwnd = INITIAL_CONGESTION_WINDOW_PACKETS * mtu;
        let min_cwnd = MIN_CONGESTION_WINDOW_PACKETS * mtu;
        let max_cwnd = MAX_CONGESTION_WINDOW_PACKETS * mtu;
        let mut sampler = BandwidthSampler::new();
        sampler.set_overestimate_avoidance(config.enable_overestimate_avoidance);
        sampler.set_reduce_extra_acked_on_bandwidth_increase(
            config.reduce_extra_acked_on_bandwidth_increase,
        );
        let mut bbr = Self {
            profile,
            config,
            current_mtu: mtu,
            init_cwnd,
            min_cwnd,
            max_cwnd,
            cwnd: init_cwnd,
            mode: Mode::Startup,
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: max_cwnd,
            end_recovery_at: None,
            high_gain: config.high_gain,
            high_cwnd_gain: config.high_cwnd_gain,
            drain_gain: 1.0 / config.high_gain,
            pacing_gain: config.high_gain,
            cwnd_gain: config.high_cwnd_gain,
            pacing_rate: 0,
            is_at_full_bandwidth: false,
            rounds_without_bandwidth_gain: 0,
            bandwidth_at_last_round: 0,
            max_bandwidth: WindowedFilter::new(BANDWIDTH_WINDOW_SIZE, u64::cmp),
            min_rtt: Duration::ZERO,
            min_rtt_timestamp: None,
            rtt_min: Duration::ZERO,
            last_cycle_start: None,
            current_cycle_offset: 0,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            exiting_quiescence: false,
            round_count: 0,
            max_sent_packet_number: 0,
            max_acked_packet_number: 0,
            current_round_trip_end: None,
            num_loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            acks_sent: [0; 2],
            packets_sent: [0; 2],
            bytes_sent: [0; 2],
            bytes_in_flight: 0,
            last_sample_is_app_limited: false,
            has_no_app_limited_sample: false,
            last_acked_send_state: None,
            last_lost_send_state: None,
            bytes_lost_while_detecting_overshooting: 0,
            detect_overshooting: config.detect_overshooting,
            sampler,
            event_acked_bytes: 0,
            event_bw_sample: None,
            event_min_rtt: None,
            event_acked_state: None,
            rng: fastrand::Rng::with_seed(seed),
            debug,
        };
        if bbr.debug {
            bbr.debug_log(format_args!("Profile: {}", profile.as_str()));
        }
        bbr.enter_startup_mode();
        bbr
    }

    /// The profile used by this controller.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The profile's tunables.
    pub fn tunables(&self) -> ProfileConfig {
        self.config
    }

    fn debug_log(&self, args: fmt::Arguments<'_>) {
        if self.debug {
            crate::log_debug!("[BBRSender] [{}] {args}", clock_string());
        }
    }

    fn bandwidth_estimate(&self) -> u64 {
        self.max_bandwidth.get_best()
    }

    fn get_min_rtt(&self) -> Duration {
        if !self.min_rtt.is_zero() {
            self.min_rtt
        } else if !self.rtt_min.is_zero() {
            self.rtt_min
        } else {
            DEFAULT_MIN_RTT
        }
    }

    fn probe_rtt_cwnd(&self) -> u64 {
        self.min_cwnd
    }

    fn get_target_cwnd(&self, gain: f64) -> u64 {
        let bdp = bdp_from_rtt_and_bandwidth(self.get_min_rtt(), self.bandwidth_estimate());
        let mut cwnd = (gain * bdp as f64) as u64;
        if cwnd == 0 {
            cwnd = (gain * self.init_cwnd as f64) as u64;
        }
        cwnd.max(self.min_cwnd)
    }

    fn pacing_rate_bytes(&self) -> u64 {
        if self.pacing_rate != 0 {
            return self.pacing_rate;
        }
        let base = bandwidth_from_delta(self.init_cwnd, self.get_min_rtt());
        (self.high_gain * base as f64) as u64
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
        self.debug_log(format_args!("Phase: STARTUP"));
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = self.config.congestion_window_gain_constant;
        let mut rand_index = (self.rng.u64(..) % (PACING_GAIN.len() as u64 - 1)) as usize;
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.last_cycle_start = Some(now);
        self.pacing_gain = PACING_GAIN[rand_index];
        self.debug_log(format_args!(
            "Phase: PROBE_BW (pacing gain {:.2})",
            self.pacing_gain
        ));
    }

    fn update_round_trip_counter(&mut self, last_acked_packet: u64) -> bool {
        if self
            .current_round_trip_end
            .is_none_or(|end| last_acked_packet > end)
        {
            self.round_count += 1;
            self.current_round_trip_end = Some(self.max_sent_packet_number);
            true
        } else {
            false
        }
    }

    fn maybe_update_min_rtt(&mut self, now: Instant, sample_min_rtt: Duration) -> bool {
        let min_rtt_expired = !self.min_rtt.is_zero()
            && self
                .min_rtt_timestamp
                .is_some_and(|timestamp| now > timestamp + MIN_RTT_EXPIRY);
        if min_rtt_expired || sample_min_rtt < self.min_rtt || self.min_rtt.is_zero() {
            self.min_rtt = sample_min_rtt;
            self.min_rtt_timestamp = Some(now);
        }
        min_rtt_expired
    }

    /// Whether the peer is the one sending: over the last two rounds this side
    /// sent mostly ACKs, plus the PINGs and window updates that go with them.
    /// That steady trickle fills its own tiny BDP, but it says nothing about
    /// the path, so it must not end STARTUP (upstream Hysteria v2.14.2
    /// `onlyAcking`).
    fn only_acking(&self) -> bool {
        let packets = self.packets_sent[0].saturating_add(self.packets_sent[1]);
        self.acks_sent[0].saturating_add(self.acks_sent[1]) > packets
            && self.bytes_sent[0].saturating_add(self.bytes_sent[1])
                < packets.saturating_mul(self.current_mtu) / 2
    }

    fn maybe_app_limited(&mut self, prior_in_flight: u64) {
        if prior_in_flight < self.get_target_cwnd(1.0)
            || (!self.is_at_full_bandwidth && prior_in_flight < self.cwnd && self.only_acking())
        {
            self.sampler.on_app_limited();
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, prior_in_flight: u64, has_losses: bool) {
        let mut should_advance_gain_cycling = self
            .last_cycle_start
            .is_some_and(|last| now > last + self.get_min_rtt());
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }
        if self.pacing_gain < 1.0 && self.bytes_in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }
        if should_advance_gain_cycling {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % PACING_GAIN.len();
            self.last_cycle_start = Some(now);
            if self.config.drain_to_target
                && self.pacing_gain < 1.0
                && PACING_GAIN[self.current_cycle_offset] == 1.0
                && self.bytes_in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = PACING_GAIN[self.current_cycle_offset];
        }
    }

    fn update_recovery_state(
        &mut self,
        last_acked_packet: u64,
        has_losses: bool,
        is_round_start: bool,
    ) {
        if !self.is_at_full_bandwidth {
            return;
        }
        if has_losses {
            self.end_recovery_at = Some(self.max_sent_packet_number);
        }
        match self.recovery_state {
            RecoveryState::NotInRecovery => {
                if has_losses {
                    self.recovery_state = RecoveryState::Conservation;
                    self.recovery_window = 0;
                    self.current_round_trip_end = Some(self.max_sent_packet_number);
                }
            }
            RecoveryState::Conservation => {
                if is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                if !has_losses
                    && self
                        .end_recovery_at
                        .is_some_and(|end| last_acked_packet > end)
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            RecoveryState::Growth => {
                if !has_losses
                    && self
                        .end_recovery_at
                        .is_some_and(|end| last_acked_packet > end)
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
            self.debug_log(format_args!("Phase: DRAIN"));
        }
        if self.mode == Mode::Drain && self.bytes_in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        min_rtt_expired: bool,
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
            self.debug_log(format_args!("Phase: PROBE_RTT"));
        }
        if self.mode == Mode::ProbeRtt {
            if self.exit_probe_rtt_at.is_none() {
                if self.bytes_in_flight < self.probe_rtt_cwnd() + MAX_PACKET_BUFFER_SIZE {
                    self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                    self.probe_rtt_round_passed = false;
                }
            } else {
                if is_round_start {
                    self.probe_rtt_round_passed = true;
                }
                if self.exit_probe_rtt_at.is_some_and(|exit_at| now >= exit_at)
                    && self.probe_rtt_round_passed
                {
                    self.min_rtt_timestamp = Some(now);
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn check_if_full_bw_reached(&mut self) {
        if self.last_sample_is_app_limited {
            return;
        }
        let target = (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH_TARGET) as u64;
        let estimate = self.bandwidth_estimate();
        if estimate >= target {
            self.bandwidth_at_last_round = estimate;
            self.rounds_without_bandwidth_gain = 0;
            if self.config.expire_ack_aggregation_startup {
                self.sampler.reset_max_ack_height(self.round_count);
            }
            return;
        }
        self.rounds_without_bandwidth_gain += 1;
        if self.rounds_without_bandwidth_gain >= self.config.num_startup_rtts
            || self.should_exit_startup_due_to_loss()
        {
            self.is_at_full_bandwidth = true;
            self.debug_log(format_args!(
                "Full bandwidth reached (rounds without gain {}, startup rtts {})",
                self.rounds_without_bandwidth_gain, self.config.num_startup_rtts
            ));
        }
    }

    fn should_exit_startup_due_to_loss(&self) -> bool {
        if self.num_loss_events_in_round < STARTUP_FULL_LOSS_COUNT {
            return false;
        }
        let Some(state) = self.last_acked_send_state.or(self.last_lost_send_state) else {
            return false;
        };
        if !state.is_valid || state.bytes_in_flight == 0 || self.bytes_lost_in_round == 0 {
            return false;
        }
        self.bytes_lost_in_round > (state.bytes_in_flight as f64 * STARTUP_LOSS_THRESHOLD) as u64
    }

    fn calculate_pacing_rate(&mut self, bytes_lost: u64) {
        let bandwidth = self.bandwidth_estimate();
        if bandwidth == 0 {
            return;
        }
        let target_rate = (self.pacing_gain * bandwidth as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }
        if self.pacing_rate == 0 && !self.rtt_min.is_zero() {
            self.pacing_rate = bandwidth_from_delta(self.init_cwnd, self.rtt_min);
            return;
        }
        if self.detect_overshooting {
            self.bytes_lost_while_detecting_overshooting = self
                .bytes_lost_while_detecting_overshooting
                .saturating_add(bytes_lost);
            if self.pacing_rate > target_rate && self.bytes_lost_while_detecting_overshooting > 0 {
                let lost_scaled = self
                    .bytes_lost_while_detecting_overshooting
                    .saturating_mul(u64::from(self.config.bytes_lost_multiplier));
                if self.has_no_app_limited_sample || lost_scaled > self.init_cwnd {
                    let min_rate = bandwidth_from_delta(self.init_cwnd, self.get_min_rtt());
                    self.pacing_rate = target_rate.max(min_rate);
                    self.bytes_lost_while_detecting_overshooting = 0;
                    self.detect_overshooting = false;
                    self.debug_log(format_args!(
                        "Overshooting detected; pacing rate clamped to {} B/s",
                        self.pacing_rate
                    ));
                }
            }
        }
        self.pacing_rate = self.pacing_rate.max(target_rate);
    }

    fn calculate_congestion_window(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            target_window = target_window.saturating_add(self.sampler.max_ack_height());
        } else if self.config.enable_ack_aggregation_startup {
            target_window = target_window.saturating_add(excess_acked);
        }

        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd.saturating_add(bytes_acked));
        } else if self.cwnd < target_window || self.sampler.total_bytes_acked() < self.init_cwnd {
            self.cwnd = self.cwnd.saturating_add(bytes_acked);
        }
        self.cwnd = self.cwnd.max(self.min_cwnd).min(self.max_cwnd);
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = self
                .bytes_in_flight
                .saturating_add(bytes_acked)
                .max(self.min_cwnd);
            return;
        }
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            self.recovery_window = self.current_mtu;
        }
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window = self.recovery_window.saturating_add(bytes_acked);
        }
        self.recovery_window = self
            .recovery_window
            .max(self.bytes_in_flight.saturating_add(bytes_acked))
            .max(self.min_cwnd);
    }

    fn sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64, ack_eliciting: bool) {
        let prior_in_flight = self.bytes_in_flight;
        if prior_in_flight == 0 {
            self.exiting_quiescence = true;
        }
        self.max_sent_packet_number = last_packet_number;
        if ack_eliciting {
            self.packets_sent[0] = self.packets_sent[0].saturating_add(1);
            self.bytes_sent[0] = self.bytes_sent[0].saturating_add(bytes);
            self.bytes_in_flight = prior_in_flight.saturating_add(bytes);
        } else {
            self.acks_sent[0] = self.acks_sent[0].saturating_add(1);
        }
        // Quinn reports every datagram, including ACK-only ones. The sampler
        // still records them (documented difference from upstream's sampler),
        // while `acks_sent`/`packets_sent`/`bytes_sent` track the ACK stream for
        // `only_acking`.
        self.sampler
            .on_sent(now, bytes, prior_in_flight, last_packet_number);
    }

    fn ack(&mut self, now: Instant, sent: Instant, bytes: u64, rtt_min: Duration) {
        if !rtt_min.is_zero() {
            self.rtt_min = rtt_min;
        }
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.event_acked_bytes = self.event_acked_bytes.saturating_add(bytes);
        if let Some(sample) = self.sampler.on_ack(now, sent, bytes) {
            match &mut self.event_bw_sample {
                Some((best, best_app_limited)) => {
                    if sample.bandwidth > *best {
                        *best = sample.bandwidth;
                        *best_app_limited = sample.state_at_send.is_app_limited;
                    }
                }
                None => {
                    self.event_bw_sample =
                        Some((sample.bandwidth, sample.state_at_send.is_app_limited));
                }
            }
            self.event_acked_state = Some(sample.state_at_send);
            self.event_min_rtt = Some(
                self.event_min_rtt
                    .map_or(sample.rtt, |current| current.min(sample.rtt)),
            );
        }
    }

    fn end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = self.event_acked_bytes;
        let prior_in_flight = in_flight.saturating_add(bytes_acked);
        self.bytes_in_flight = in_flight;
        let acked_state = self.event_acked_state.take();
        if bytes_acked == 0 {
            self.event_bw_sample = None;
            self.event_min_rtt = None;
            return;
        }
        self.maybe_app_limited(prior_in_flight);
        if let Some(state) = acked_state {
            self.last_acked_send_state = Some(state);
        }

        let mut is_round_start = false;
        if let Some(largest) = largest_packet_num_acked {
            self.max_acked_packet_number = largest;
            is_round_start = self.update_round_trip_counter(largest);
            self.update_recovery_state(largest, false, is_round_start);
        }

        let mut bandwidth_estimate = self.bandwidth_estimate();
        let mut is_new_max_bandwidth = false;
        if let Some((sample_bw, sample_app_limited)) = self.event_bw_sample.take() {
            let is_new = sample_bw > bandwidth_estimate;
            if !sample_app_limited || is_new {
                self.max_bandwidth.update(sample_bw, self.round_count);
                is_new_max_bandwidth = is_new;
            }
            self.last_sample_is_app_limited = sample_app_limited;
            self.has_no_app_limited_sample |= !sample_app_limited;
            bandwidth_estimate = self.bandwidth_estimate();
        }

        let mut min_rtt_expired = false;
        if let Some(sample_rtt) = self.event_min_rtt.take() {
            min_rtt_expired = self.maybe_update_min_rtt(now, sample_rtt);
        }

        let excess_acked = self.sampler.on_ack_event_end(
            bandwidth_estimate,
            is_new_max_bandwidth,
            self.round_count,
            now,
        );

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, prior_in_flight, false);
        }
        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached();
        }
        self.maybe_exit_startup_or_drain(now);
        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, min_rtt_expired);

        self.calculate_pacing_rate(0);
        self.calculate_congestion_window(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, 0);

        if is_round_start {
            self.num_loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
            self.acks_sent = [0, self.acks_sent[0]];
            self.packets_sent = [0, self.packets_sent[0]];
            self.bytes_sent = [0, self.bytes_sent[0]];
        }
        self.event_acked_bytes = 0;
    }

    fn loss_event(&mut self, now: Instant, sent: Instant, _is_persistent: bool, lost_bytes: u64) {
        if lost_bytes == 0 {
            return;
        }
        let prior_in_flight = self.bytes_in_flight;
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        self.maybe_app_limited(prior_in_flight);
        self.num_loss_events_in_round += 1;
        self.bytes_lost_in_round = self.bytes_lost_in_round.saturating_add(lost_bytes);
        if let Some(state) = self.sampler.on_loss(lost_bytes, sent) {
            self.last_lost_send_state = Some(state);
        }
        self.update_recovery_state(self.max_acked_packet_number, true, false);
        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, prior_in_flight, true);
        }
        self.maybe_exit_startup_or_drain(now);
        self.maybe_enter_or_exit_probe_rtt(now, false, false);
        self.calculate_pacing_rate(lost_bytes);
        self.calculate_congestion_window(0, 0);
        self.calculate_recovery_window(0, lost_bytes);
    }

    fn mtu_update(&mut self, new_mtu: u16) {
        let new_mtu = u64::from(new_mtu);
        let old_mtu = self.current_mtu;
        if old_mtu == new_mtu {
            return;
        }
        let old_min = self.min_cwnd;
        let old_init = self.init_cwnd;
        self.current_mtu = new_mtu;
        self.min_cwnd = MIN_CONGESTION_WINDOW_PACKETS * new_mtu;
        self.init_cwnd = scale_window(self.init_cwnd, old_mtu, new_mtu);
        self.max_cwnd = scale_window(self.max_cwnd, old_mtu, new_mtu);
        self.cwnd = if self.cwnd == old_min {
            self.min_cwnd
        } else if self.cwnd == old_init {
            self.init_cwnd
        } else {
            self.max_cwnd.min(self.cwnd.max(self.min_cwnd))
        };
        self.recovery_window = self.max_cwnd.min(self.recovery_window.max(self.min_cwnd));
        self.debug_log(format_args!("Max Datagram Size: {new_mtu}"));
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64, ack_eliciting: bool) {
        self.sent(now, bytes, last_packet_number, ack_eliciting);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.ack(now, sent, bytes, rtt.min());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.probe_rtt_cwnd();
        }
        if self.recovery_state.in_recovery() {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.pacing_rate_bytes().saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.init_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const TEST_MTU: u16 = 1200;
    const TEST_PACKET: u64 = 1200;

    /// Minimal driver that feeds packets through the same callbacks Quinn
    /// uses (one ACK event per batch of in-flight packets).
    struct TestHarness {
        bbr: Bbr,
        now: Instant,
        in_flight: u64,
        next_packet: u64,
        sent: VecDeque<(Instant, u64, u64)>,
        largest_acked: Option<u64>,
    }

    impl TestHarness {
        fn new(profile: Profile) -> Self {
            Self {
                bbr: Bbr::new(profile, TEST_MTU, 0x5eed, false),
                now: Instant::now(),
                in_flight: 0,
                next_packet: 0,
                sent: VecDeque::new(),
                largest_acked: None,
            }
        }

        fn send(&mut self, packets: u64, bytes: u64) {
            for _ in 0..packets {
                let packet = self.next_packet;
                self.next_packet += 1;
                self.bbr.sent(self.now, bytes, packet, true);
                self.in_flight += bytes;
                self.sent.push_back((self.now, bytes, packet));
            }
        }

        fn ack_all(&mut self, rtt: Duration) {
            self.now += rtt;
            let now = self.now;
            while let Some((sent, bytes, packet)) = self.sent.pop_front() {
                self.bbr.ack(now, sent, bytes, rtt);
                self.largest_acked = Some(packet);
                self.in_flight -= bytes;
            }
            self.bbr
                .end_acks(now, self.in_flight, false, self.largest_acked);
        }

        fn round(&mut self, packets: u64, rtt: Duration) {
            self.send(packets, TEST_PACKET);
            self.ack_all(rtt);
        }
    }

    #[derive(Clone, Copy)]
    struct PacketInFlight {
        number: u64,
        size: u64,
        sent: Instant,
        due: Instant,
        lost: bool,
    }

    /// Port of upstream v2.14.2 `bbr_startup_test.go` `testPath`: feeds the
    /// controller the same sequence of ACK-only and data packets that quic-go
    /// reports, including out-of-order ACK/loss delivery after each RTT.
    struct StartupHarness {
        bbr: Bbr,
        now: Instant,
        next_packet: u64,
        bytes_in_flight: u64,
        in_flight: VecDeque<PacketInFlight>,
    }

    impl StartupHarness {
        fn new(profile: Profile, min_rtt: Duration) -> Self {
            let now = Instant::now();
            let mut bbr = Bbr::new(profile, TEST_MTU, 0x5eed, false);
            // Mirror upstream's constantRTT RTTStatsProvider: MinRTT() is
            // available from the start.
            bbr.min_rtt = min_rtt;
            bbr.rtt_min = min_rtt;
            bbr.min_rtt_timestamp = Some(now);
            Self {
                bbr,
                now,
                next_packet: 0,
                bytes_in_flight: 0,
                in_flight: VecDeque::new(),
            }
        }

        fn send_ack_only(&mut self) {
            let packet = self.next_packet;
            self.next_packet += 1;
            self.bbr.sent(self.now, 40, packet, false);
        }

        fn send(&mut self, size: u64, rtt: Duration, lost: bool) {
            let packet = self.next_packet;
            self.next_packet += 1;
            self.bytes_in_flight += size;
            self.bbr.sent(self.now, size, packet, true);
            self.in_flight.push_back(PacketInFlight {
                number: packet,
                size,
                sent: self.now,
                due: self.now + rtt,
                lost,
            });
        }

        fn wait(&mut self, duration: Duration) {
            let end = self.now + duration;
            while let Some(packet) = self.in_flight.front().copied() {
                if packet.due > end {
                    break;
                }
                self.in_flight.pop_front();
                self.now = packet.due;
                if packet.lost {
                    self.bytes_in_flight -= packet.size;
                    self.bbr
                        .loss_event(self.now, packet.sent, false, packet.size);
                } else {
                    let remaining = self.bytes_in_flight - packet.size;
                    self.bbr
                        .ack(self.now, packet.sent, packet.size, self.bbr.min_rtt);
                    self.bbr
                        .end_acks(self.now, remaining, false, Some(packet.number));
                    self.bytes_in_flight = remaining;
                }
            }
            self.now = end;
        }
    }

    fn for_each_profile(mut test: impl FnMut(Profile)) {
        for profile in [
            Profile::Standard,
            Profile::Conservative,
            Profile::Aggressive,
        ] {
            test(profile);
        }
    }

    /// The receiving side of a transfer sends ACKs, a PING with every 20th of
    /// them, and window updates. If that trickle ended STARTUP, a later transfer
    /// in this direction would have to start from its rate (upstream #1764).
    #[test]
    fn startup_survives_ack_only_stream() {
        for (name, every, size) in [
            ("0.5 Mbps", Duration::from_millis(1), 60u64),
            ("5 Mbps", Duration::from_micros(250), 150),
        ] {
            for_each_profile(|profile| {
                let mut path = StartupHarness::new(profile, Duration::from_millis(100));
                let start = path.now;
                while path.now.saturating_duration_since(start) < Duration::from_secs(4) {
                    for _ in 0..19 {
                        path.send_ack_only();
                    }
                    let rtt =
                        if path.now.saturating_duration_since(start) > Duration::from_millis(300) {
                            Duration::from_millis(120)
                        } else {
                            Duration::from_millis(100)
                        };
                    path.send(size, rtt, false);
                    path.wait(every);
                }
                assert_eq!(
                    path.bbr.mode,
                    Mode::Startup,
                    "{name} {profile:?}: STARTUP ended while only ACKing"
                );
                assert!(
                    !path.bbr.is_at_full_bandwidth,
                    "{name} {profile:?}: full bandwidth detected while only ACKing"
                );
            });
        }
    }

    /// A sender with unlimited data must leave STARTUP once the path is full.
    #[test]
    fn startup_ends_when_path_is_full() {
        for_each_profile(|profile| {
            let mut path = StartupHarness::new(profile, Duration::from_millis(50));
            let mut path_free = path.now;
            for _ in 0..2000 {
                while path.bytes_in_flight < path.bbr.window() {
                    if path_free < path.now {
                        path_free = path.now;
                    }
                    path_free += Duration::from_millis(1); // 9.6 Mbps
                    let rtt =
                        path_free.saturating_duration_since(path.now) + Duration::from_millis(50);
                    path.send(TEST_PACKET, rtt, false);
                }
                path.wait(Duration::from_millis(1));
            }
            assert!(
                path.bbr.is_at_full_bandwidth,
                "{profile:?}: STARTUP did not end on a full path"
            );
        });
    }

    /// So must one that sends more than the path can carry, even if it never
    /// fills its congestion window: nothing else reacts to loss in STARTUP.
    #[test]
    fn startup_ends_when_path_drops_packets() {
        for (name, size, acks) in [
            ("messages", TEST_PACKET, 0usize),
            ("small datagrams", TEST_PACKET / 4, 0),
            ("upload during a download", TEST_PACKET, 19),
        ] {
            for_each_profile(|profile| {
                let mut path = StartupHarness::new(profile, Duration::from_millis(100));
                let every = Duration::from_millis(4) * (size as u32) / (TEST_PACKET as u32);
                for i in 0..1000 {
                    for _ in 0..acks {
                        path.send_ack_only();
                    }
                    path.send(size, Duration::from_millis(100), i % 3 == 2);
                    path.wait(every);
                }
                assert!(
                    path.bbr.is_at_full_bandwidth,
                    "{name} {profile:?}: STARTUP did not end under loss"
                );
            });
        }
    }

    #[test]
    fn parses_profiles_and_matches_upstream_tunables() {
        assert_eq!(Profile::parse("").unwrap(), Profile::Standard);
        assert_eq!(Profile::parse("standard").unwrap(), Profile::Standard);
        assert_eq!(Profile::parse("Standard").unwrap(), Profile::Standard);
        assert_eq!(
            Profile::parse("CONSERVATIVE").unwrap(),
            Profile::Conservative
        );
        assert_eq!(Profile::parse("Aggressive").unwrap(), Profile::Aggressive);
        assert_eq!(Profile::default(), Profile::Standard);
        assert_eq!(Profile::Aggressive.as_str(), "aggressive");
        assert_eq!(
            Profile::parse("turbo").unwrap_err().to_string(),
            "unsupported BBR profile \"turbo\""
        );
        assert_eq!(
            "turbo".parse::<Profile>().unwrap_err().to_string(),
            "unsupported BBR profile \"turbo\""
        );
        assert!(validate_profile("bogus").is_err());
        assert!(validate_profile("conservative").is_ok());
        assert_eq!(parse_profile("aggressive").unwrap(), Profile::Aggressive);

        assert_eq!(
            Profile::Standard.config(),
            ProfileConfig {
                high_gain: 2.885,
                high_cwnd_gain: 2.0,
                congestion_window_gain_constant: 2.0,
                num_startup_rtts: 3,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            }
        );
        assert_eq!(
            Profile::Conservative.config(),
            ProfileConfig {
                high_gain: 2.25,
                high_cwnd_gain: 1.75,
                congestion_window_gain_constant: 1.75,
                num_startup_rtts: 2,
                drain_to_target: true,
                detect_overshooting: true,
                bytes_lost_multiplier: 1,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: true,
                reduce_extra_acked_on_bandwidth_increase: true,
            }
        );
        assert_eq!(
            Profile::Aggressive.config(),
            ProfileConfig {
                high_gain: 3.0,
                high_cwnd_gain: 2.25,
                congestion_window_gain_constant: 2.5,
                num_startup_rtts: 4,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: true,
                expire_ack_aggregation_startup: true,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            }
        );
    }

    #[test]
    fn factory_initial_metrics_reflect_profile() {
        let now = Instant::now();
        let cases = [
            (Profile::Standard, "standard", 8_862_720u64),
            (Profile::Conservative, "conservative", 6_912_000),
            (Profile::Aggressive, "aggressive", 9_216_000),
        ];
        for (profile, name, pacing_rate) in cases {
            let factory = Arc::new(Factory::with_seed(profile, 1));
            let controller = factory.build(now, TEST_MTU);
            let metrics = controller.metrics();
            assert_eq!(metrics.congestion_window, 32 * 1200);
            assert_eq!(metrics.pacing_rate, Some(pacing_rate));
            assert_eq!(controller.initial_window(), 32 * 1200);
            let bbr = controller.into_any().downcast::<Bbr>().unwrap();
            assert_eq!(bbr.profile(), profile);
            assert_eq!(bbr.profile().as_str(), name);
            assert_eq!(bbr.tunables(), profile.config());
        }
    }

    #[test]
    fn profile_startup_exit_cwnd_and_pacing() {
        let rtt = Duration::from_millis(100);

        // Standard: 3 rounds without bandwidth growth, 2.0 cwnd gains.
        let mut h = TestHarness::new(Profile::Standard);
        for _ in 0..3 {
            h.round(32, rtt);
        }
        assert_eq!(h.bbr.mode, Mode::Startup);
        assert!(!h.bbr.is_at_full_bandwidth);
        assert_eq!(h.bbr.cwnd, 76_800);
        assert_eq!(h.bbr.pacing_rate, 1_107_840); // 2.885 * 384000
        h.round(32, rtt);
        assert_eq!(h.bbr.mode, Mode::ProbeBw);
        assert!(h.bbr.is_at_full_bandwidth);
        assert_eq!(h.bbr.window(), 76_800); // 2.0 * BDP

        // Conservative: 2 startup RTTs, 1.75 cwnd gains.
        let mut h = TestHarness::new(Profile::Conservative);
        for _ in 0..2 {
            h.round(32, rtt);
        }
        assert_eq!(h.bbr.mode, Mode::Startup);
        assert_eq!(h.bbr.cwnd, 76_800);
        assert_eq!(h.bbr.pacing_rate, 864_000); // 2.25 * 384000
        h.round(32, rtt);
        assert_eq!(h.bbr.mode, Mode::ProbeBw);
        assert!(h.bbr.is_at_full_bandwidth);
        assert_eq!(h.bbr.window(), 67_200); // 1.75 * BDP

        // Aggressive: 4 startup RTTs, 2.25 startup cwnd gain, 2.5 constant gain.
        let mut h = TestHarness::new(Profile::Aggressive);
        for _ in 0..4 {
            h.round(32, rtt);
        }
        assert_eq!(h.bbr.mode, Mode::Startup);
        assert_eq!(h.bbr.cwnd, 115_200);
        assert_eq!(h.bbr.pacing_rate, 1_152_000); // 3.0 * 384000
        h.round(32, rtt);
        assert_eq!(h.bbr.mode, Mode::ProbeBw);
        assert!(h.bbr.is_at_full_bandwidth);
        assert_eq!(h.bbr.window(), 96_000); // 2.5 * BDP
    }

    #[test]
    fn profile_ack_aggregation_and_expiry() {
        let mut standard = TestHarness::new(Profile::Standard);
        let mut conservative = TestHarness::new(Profile::Conservative);
        let mut aggressive = TestHarness::new(Profile::Aggressive);
        for h in [&mut standard, &mut conservative, &mut aggressive] {
            // Establish a 3.84 MB/s estimate, then deliver 32 packets in 10 ms.
            h.round(64, Duration::from_millis(20));
            h.round(32, Duration::from_millis(10));
        }
        assert_eq!(standard.bbr.sampler.max_ack_height(), 76_800);
        // Conservative enables overestimate avoidance: the ack aggregation
        // epoch threshold is 2.0x, so the same burst is not counted as excess.
        assert_eq!(conservative.bbr.sampler.max_ack_height(), 0);
        assert_eq!(aggressive.bbr.sampler.max_ack_height(), 76_800);
        assert_eq!(standard.bbr.cwnd, 115_200);
        // Aggressive adds excess acked bytes to the startup cwnd target.
        assert_eq!(aggressive.bbr.cwnd, 153_600);

        // Bandwidth grows to 7.68 MB/s: aggressive expires the ack height
        // measurement in STARTUP, standard keeps it.
        standard.round(32, Duration::from_millis(10));
        aggressive.round(32, Duration::from_millis(10));
        standard.round(64, Duration::from_millis(10));
        aggressive.round(64, Duration::from_millis(10));
        assert_eq!(standard.bbr.bandwidth_estimate(), 7_680_000);
        assert_eq!(aggressive.bbr.bandwidth_estimate(), 7_680_000);
        assert_eq!(standard.bbr.sampler.max_ack_height(), 76_800);
        assert_eq!(aggressive.bbr.sampler.max_ack_height(), 0);
    }

    #[test]
    fn overshoot_detection_is_conservative_only() {
        for (profile, expected_pacing) in [
            (Profile::Standard, 1_000_000u64),
            (Profile::Conservative, 450_000),
            (Profile::Aggressive, 1_000_000),
        ] {
            let mut bbr = Bbr::new(profile, TEST_MTU, 1, false);
            bbr.min_rtt = Duration::from_millis(100);
            bbr.max_bandwidth.reset(200_000, 1);
            bbr.pacing_rate = 1_000_000;
            bbr.has_no_app_limited_sample = true;
            bbr.calculate_pacing_rate(1_200);
            assert_eq!(bbr.pacing_rate, expected_pacing, "{profile:?}");
            assert!(!bbr.detect_overshooting, "{profile:?}");
        }

        // Conservative requires a non-app-limited sample or > initial window of
        // lost bytes (bytesLostMultiplier = 1).
        let mut bbr = Bbr::new(Profile::Conservative, TEST_MTU, 1, false);
        bbr.min_rtt = Duration::from_millis(100);
        bbr.max_bandwidth.reset(200_000, 1);
        bbr.pacing_rate = 1_000_000;
        bbr.calculate_pacing_rate(1_200);
        assert_eq!(bbr.pacing_rate, 1_000_000);
        assert!(bbr.detect_overshooting);
        bbr.calculate_pacing_rate(40_000);
        assert_eq!(bbr.pacing_rate, 450_000);
        assert!(!bbr.detect_overshooting);
    }

    #[test]
    fn drain_to_target_is_conservative_only() {
        let now = Instant::now();
        for (profile, expected_gain) in [
            (Profile::Standard, 1.0),
            (Profile::Conservative, 0.75),
            (Profile::Aggressive, 1.0),
        ] {
            let mut bbr = Bbr::new(profile, TEST_MTU, 1, false);
            bbr.mode = Mode::ProbeBw;
            bbr.max_bandwidth.reset(384_000, 1);
            bbr.min_rtt = Duration::from_millis(100);
            bbr.bytes_in_flight = 100_000; // above BDP (38_400)
            bbr.pacing_gain = 0.75;
            bbr.current_cycle_offset = 1; // next gain is PACING_GAIN[2] == 1.0
            bbr.last_cycle_start = Some(now - Duration::from_secs(1));
            bbr.update_gain_cycle_phase(now, 100_000, false);
            assert_eq!(bbr.pacing_gain, expected_gain, "{profile:?}");
        }
    }

    #[test]
    fn probe_rtt_expiry_window_and_exit() {
        let mut bbr = Bbr::new(Profile::Standard, TEST_MTU, 1, false);
        let now = Instant::now();
        bbr.min_rtt = Duration::from_millis(50);
        bbr.rtt_min = Duration::from_millis(50);
        bbr.min_rtt_timestamp = Some(now - Duration::from_secs(11));
        assert!(bbr.maybe_update_min_rtt(now, Duration::from_millis(60)));
        assert_eq!(bbr.min_rtt, Duration::from_millis(60));
        assert_eq!(bbr.min_rtt_timestamp, Some(now));
        assert!(!bbr.maybe_update_min_rtt(now + Duration::from_secs(1), Duration::from_millis(70)));
        assert_eq!(bbr.min_rtt, Duration::from_millis(60));

        bbr.exiting_quiescence = false;
        bbr.bytes_in_flight = 0;
        bbr.maybe_enter_or_exit_probe_rtt(now, true, true);
        assert_eq!(bbr.mode, Mode::ProbeRtt);
        assert_eq!(bbr.window(), bbr.min_cwnd); // 4 * MTU
        let exit_at = bbr.exit_probe_rtt_at.expect("probe RTT exit scheduled");
        bbr.maybe_enter_or_exit_probe_rtt(exit_at + Duration::from_millis(1), true, false);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(
            bbr.min_rtt_timestamp,
            Some(exit_at + Duration::from_millis(1))
        );
    }

    #[test]
    fn recovery_window_and_exit() {
        let mut h = TestHarness::new(Profile::Standard);
        let rtt = Duration::from_millis(100);
        for _ in 0..4 {
            h.round(32, rtt);
        }
        assert!(h.bbr.is_at_full_bandwidth);
        h.send(16, TEST_PACKET);
        let max_sent_before_loss = h.bbr.max_sent_packet_number;
        let mut lost_bytes = 0;
        let mut largest_lost_sent = h.now;
        for _ in 0..4 {
            let (sent, bytes, _) = h.sent.pop_front().unwrap();
            lost_bytes += bytes;
            largest_lost_sent = sent;
        }
        h.in_flight -= lost_bytes;
        h.bbr
            .loss_event(h.now, largest_lost_sent, false, lost_bytes);
        assert_eq!(h.bbr.recovery_state, RecoveryState::Conservation);
        assert_eq!(h.bbr.end_recovery_at, Some(max_sent_before_loss));
        assert_eq!(h.bbr.window(), h.bbr.cwnd.min(h.bbr.recovery_window));
        assert!(h.bbr.window() <= h.bbr.cwnd);

        // Ack the remaining in-flight packets and new packets sent after the
        // loss; a round with no new losses exits recovery.
        h.send(8, TEST_PACKET);
        h.ack_all(rtt);
        assert_eq!(h.bbr.recovery_state, RecoveryState::NotInRecovery);
        assert_eq!(h.bbr.window(), h.bbr.cwnd);
    }

    #[test]
    fn startup_exit_on_heavy_loss() {
        let mut bbr = Bbr::new(Profile::Standard, TEST_MTU, 1, false);
        bbr.bandwidth_at_last_round = 1_000_000;
        bbr.max_bandwidth.reset(100_000, 1);
        bbr.last_acked_send_state = Some(SendTimeState {
            is_valid: true,
            is_app_limited: false,
            bytes_in_flight: 40_000,
        });
        bbr.num_loss_events_in_round = STARTUP_FULL_LOSS_COUNT;
        bbr.bytes_lost_in_round = 801; // > 2% of 40_000
        bbr.check_if_full_bw_reached();
        assert!(bbr.is_at_full_bandwidth);

        // Exactly 2% loss does not exit startup.
        let mut bbr = Bbr::new(Profile::Standard, TEST_MTU, 1, false);
        bbr.bandwidth_at_last_round = 1_000_000;
        bbr.max_bandwidth.reset(100_000, 1);
        bbr.last_acked_send_state = Some(SendTimeState {
            is_valid: true,
            is_app_limited: false,
            bytes_in_flight: 40_000,
        });
        bbr.num_loss_events_in_round = STARTUP_FULL_LOSS_COUNT;
        bbr.bytes_lost_in_round = 800;
        bbr.check_if_full_bw_reached();
        assert!(!bbr.is_at_full_bandwidth);

        // Fewer than 8 loss events does not exit startup either.
        let mut bbr = Bbr::new(Profile::Standard, TEST_MTU, 1, false);
        bbr.bandwidth_at_last_round = 1_000_000;
        bbr.max_bandwidth.reset(100_000, 1);
        bbr.last_acked_send_state = Some(SendTimeState {
            is_valid: true,
            is_app_limited: false,
            bytes_in_flight: 40_000,
        });
        bbr.num_loss_events_in_round = STARTUP_FULL_LOSS_COUNT - 1;
        bbr.bytes_lost_in_round = 10_000;
        bbr.check_if_full_bw_reached();
        assert!(!bbr.is_at_full_bandwidth);
    }

    #[test]
    fn mtu_update_rescales_windows() {
        let mut bbr = Bbr::new(Profile::Standard, 1000, 1, false);
        assert_eq!(bbr.init_cwnd, 32_000);
        assert_eq!(bbr.min_cwnd, 4_000);
        assert_eq!(bbr.max_cwnd, 20_000_000);
        bbr.mtu_update(1400);
        assert_eq!(bbr.init_cwnd, 32 * 1400);
        assert_eq!(bbr.min_cwnd, 4 * 1400);
        assert_eq!(bbr.max_cwnd, 20_000 * 1400);
        assert_eq!(bbr.cwnd, 32 * 1400);

        // A non-boundary cwnd is clamped to the new range.
        let mut bbr = Bbr::new(Profile::Standard, 1000, 1, false);
        bbr.cwnd = bbr.min_cwnd + 1000;
        bbr.recovery_window = bbr.min_cwnd + 1000;
        bbr.mtu_update(1400);
        assert_eq!(bbr.cwnd, bbr.min_cwnd);
        assert_eq!(bbr.recovery_window, bbr.min_cwnd);

        // MTU decrease (black-hole detection) is clamped rather than panicking.
        let mut bbr = Bbr::new(Profile::Standard, 1400, 1, false);
        bbr.cwnd = 56_000;
        bbr.mtu_update(1200);
        assert_eq!(bbr.init_cwnd, 38_400);
        assert_eq!(bbr.min_cwnd, 4_800);
        assert_eq!(bbr.cwnd, 56_000);
    }

    #[test]
    fn bandwidth_sampler_samples_and_app_limited_phase() {
        let t0 = Instant::now();
        let mut sampler = BandwidthSampler::new();
        sampler.on_sent(t0, 1200, 0, 0);
        let sample = sampler
            .on_ack(t0 + Duration::from_millis(100), t0, 1200)
            .unwrap();
        assert_eq!(sample.bandwidth, 12_000);
        assert_eq!(sample.rtt, Duration::from_millis(100));
        assert!(!sample.state_at_send.is_app_limited);

        sampler.on_sent(t0 + Duration::from_millis(100), 1200, 1200, 1);
        let sample = sampler
            .on_ack(
                t0 + Duration::from_millis(200),
                t0 + Duration::from_millis(100),
                1200,
            )
            .unwrap();
        assert_eq!(sample.bandwidth, 12_000);

        sampler.on_app_limited();
        sampler.on_sent(t0 + Duration::from_millis(200), 1200, 0, 2);
        let sample = sampler
            .on_ack(
                t0 + Duration::from_millis(300),
                t0 + Duration::from_millis(200),
                1200,
            )
            .unwrap();
        assert!(sample.state_at_send.is_app_limited);
        assert!(!sampler.is_app_limited);

        sampler.on_sent(t0 + Duration::from_millis(300), 1200, 0, 3);
        let state = sampler
            .on_loss(1200, t0 + Duration::from_millis(300))
            .unwrap();
        assert!(state.is_valid);
        assert_eq!(state.bytes_in_flight, 1200);
    }

    #[test]
    fn overestimate_avoidance_a0_selection() {
        let t = Instant::now();
        let mut sampler = BandwidthSampler::new();
        sampler.a0_candidates.push_back(AckPoint {
            ack_time: Some(t),
            total_bytes_acked: 100,
        });
        sampler.a0_candidates.push_back(AckPoint {
            ack_time: Some(t + Duration::from_millis(10)),
            total_bytes_acked: 200,
        });
        sampler.a0_candidates.push_back(AckPoint {
            ack_time: Some(t + Duration::from_millis(20)),
            total_bytes_acked: 300,
        });
        let a0 = sampler.choose_a0_point(250).unwrap();
        assert_eq!(a0.total_bytes_acked, 200);
        assert_eq!(sampler.a0_candidates.len(), 2);
        let a0 = sampler.choose_a0_point(500).unwrap();
        assert_eq!(a0.total_bytes_acked, 300);
        assert_eq!(sampler.a0_candidates.len(), 1);
        let a0 = sampler.choose_a0_point(0).unwrap();
        assert_eq!(a0.total_bytes_acked, 300);
    }

    #[test]
    fn max_ack_height_reduces_on_bandwidth_increase() {
        let t0 = Instant::now();
        let mut tracker = MaxAckHeightTracker::new(BANDWIDTH_WINDOW_SIZE);
        tracker.set_reduce_extra_acked_on_bandwidth_increase(true);
        assert_eq!(tracker.update(1_000_000, false, 1, t0, 100_000), 0);
        let extra = tracker.update(1_000_000, false, 2, t0 + Duration::from_millis(10), 100_000);
        assert_eq!(extra, 190_000);
        assert_eq!(tracker.get(), 190_000);
        // With a much larger bandwidth estimate the stored event's expected
        // bytes (300_000) exceed its acked bytes (200_000), so it is dropped.
        let _ = tracker.update(30_000_000, true, 3, t0 + Duration::from_millis(100), 0);
        assert_eq!(tracker.get(), 0);

        // Without the option the stored ack height is kept.
        let mut tracker = MaxAckHeightTracker::new(BANDWIDTH_WINDOW_SIZE);
        assert_eq!(tracker.update(1_000_000, false, 1, t0, 100_000), 0);
        assert_eq!(
            tracker.update(1_000_000, false, 2, t0 + Duration::from_millis(10), 100_000),
            190_000
        );
        let _ = tracker.update(30_000_000, true, 3, t0 + Duration::from_millis(100), 0);
        assert_eq!(tracker.get(), 190_000);
    }

    #[test]
    fn windowed_filter_tracks_max() {
        let mut filter = WindowedFilter::new(10, u64::cmp);
        let round = 25;
        filter.update(100, round + 1);
        assert_eq!(filter.get_best(), 100);
        filter.update(120, round + 3);
        assert_eq!(filter.get_best(), 120);
        filter.update(160, round + 5);
        assert_eq!(filter.get_best(), 160);
        filter.update(100, round + 7);
        assert_eq!(filter.get_best(), 160);
        filter.update(100, round + 10);
        assert_eq!(filter.get_best(), 160);
        filter.update(100, round + 14);
        assert_eq!(filter.get_best(), 160);
        filter.update(100, round + 16);
        assert_eq!(filter.get_best(), 100);
        filter.update(130, round + 18);
        assert_eq!(filter.get_best(), 130);
    }

    #[test]
    fn ecn_only_congestion_event_is_ignored() {
        let mut bbr = Bbr::new(Profile::Standard, TEST_MTU, 1, false);
        bbr.is_at_full_bandwidth = true;
        let now = Instant::now();
        bbr.loss_event(now, now, false, 0);
        assert_eq!(bbr.recovery_state, RecoveryState::NotInRecovery);
        assert_eq!(bbr.num_loss_events_in_round, 0);
        assert_eq!(bbr.bytes_lost_in_round, 0);
    }

    #[test]
    fn clone_box_preserves_profile_and_metrics() {
        let factory = Arc::new(Factory::with_seed(Profile::Conservative, 7));
        let controller = factory.build(Instant::now(), TEST_MTU);
        let cloned = controller.clone_box();
        assert_eq!(controller.window(), cloned.window());
        assert_eq!(
            controller.metrics().pacing_rate,
            cloned.metrics().pacing_rate
        );
        assert_eq!(
            controller.metrics().congestion_window,
            cloned.metrics().congestion_window
        );
        let bbr = cloned.into_any().downcast::<Bbr>().unwrap();
        assert_eq!(bbr.profile(), Profile::Conservative);
    }
}
