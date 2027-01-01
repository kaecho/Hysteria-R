//! Chrome-parroting QUIC Initial packet shaping.
//!
//! The apernet quic-go fork's `ChromeParrot` mode reproduces the Initial packet
//! layout Google Chrome emits:
//!
//! * the first Initial packet carries the head and the tail of a ClientHello
//!   that does not fit in one packet, with the middle left for later packets;
//! * every Initial packet's CRYPTO data is cut into several frames, PING frames
//!   are mixed in, padding is broken into runs, and the whole payload is
//!   shuffled;
//! * all Initial datagrams are padded to 1250 bytes.
//!
//! This module implements those wire-shaping steps. It is only used for client
//! connections when [`crate::TransportConfig::chrome_parrot`] is enabled, and
//! only for the Initial packet number space.

use rand::{Rng, RngExt};

use super::spaces::PacketSpace;
use crate::{coding::BufMutExt, frame, packet::SpaceId};

/// Bounds for the chaos protection applied to Initial packets.
const CHAOS_MIN_ADDED_CRYPTO_FRAMES: usize = 2;
const CHAOS_MAX_ADDED_CRYPTO_FRAMES: usize = 10;
const CHAOS_MIN_PING_FRAMES: usize = 2;
const CHAOS_MAX_PING_FRAMES: usize = 10;

/// Length of the leading CRYPTO frame when a ClientHello is spread over several
/// Initials.
const CHAOS_MIN_FIRST_FRAME_LEN: usize = 55;
const CHAOS_FIRST_FRAME_LEN_RANDOM: usize = 32;

/// The encoded size of a varint.
fn varint_len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// The encoded size of a CRYPTO frame header carrying the given offset and
/// data length: type byte plus two varints.
fn crypto_frame_header_len(offset: u64, data_len: u64) -> usize {
    1 + varint_len(offset) + varint_len(data_len)
}

/// The encoded size of a CRYPTO frame.
fn crypto_frame_len(offset: u64, data_len: u64) -> usize {
    crypto_frame_header_len(offset, data_len) + data_len as usize
}

/// The maximum data length a CRYPTO frame at `offset` can carry in `max_size`
/// bytes. Mirrors quic-go's `CryptoFrame.MaxDataLen`.
fn max_data_len(max_size: usize, offset: u64) -> usize {
    let header_len = 1 + varint_len(offset) + 1;
    if header_len > max_size {
        return 0;
    }
    let mut max_data = max_size - header_len;
    if varint_len(max_data as u64) != 1 {
        max_data -= 1;
    }
    max_data
}

/// How a ClientHello too large for one Initial is laid out.
///
/// Returns the length of the leading frame and of the trailing frame, which the
/// first packet carries together: the head of the ClientHello and its very end,
/// with the middle left for the packets that follow. Zero means the data fits
/// in one packet and no split is needed.
///
/// This is a direct port of the upstream `chromeCryptoSplit`.
pub(super) fn chrome_crypto_split(
    pending: u64,
    offset: u64,
    available: u64,
    rng: &mut impl Rng,
) -> (u64, u64) {
    if pending == 0 || available == 0 {
        return (0, 0);
    }
    let min_frame = crypto_frame_header_len(offset + pending - 1, pending) as u64;
    if available < 2 * min_frame {
        return (0, 0);
    }
    let max_first = available - 2 * min_frame;
    let max_other = available - min_frame;
    if pending <= max_first {
        return (0, 0);
    }
    let occupied = max_other - max_first;
    let num_packets = (pending + occupied + max_other - 1) / max_other;
    let data_other = (pending + occupied + num_packets - 1) / num_packets;
    if data_other < occupied {
        return (0, 0);
    }
    let data_first = data_other - occupied;
    let first =
        CHAOS_MIN_FIRST_FRAME_LEN as u64 + rng.random_range(0..CHAOS_FIRST_FRAME_LEN_RANDOM as u64);
    if pending <= first || data_first <= first {
        return (0, 0);
    }
    (first, data_first - first)
}

/// One element of the shuffled packet payload: a frame or a run of padding.
enum Item {
    Crypto(frame::Crypto),
    Ping,
    Padding(usize),
}

/// What a Chrome-shaped Initial packet put on the wire.
pub(super) struct ChromeCryptoOutcome {
    /// The CRYPTO frames as logically sent (before chaos shredding), for the
    /// retransmission queue. Retransmissions are re-shredded on the next send,
    /// matching quic-go, which queues the original frames.
    pub(super) frames: Vec<frame::Crypto>,
    /// Number of PING frames mixed into the payload.
    pub(super) pings: usize,
    /// Number of PADDING bytes in the payload, which Chrome feeds into the
    /// packet-number length rule for the next datagram.
    pub(super) padding: usize,
}

/// Pack pending Initial-space CRYPTO data into `buf` the way Chrome does,
/// padding the datagram to `max_size` (the payload capacity before the AEAD
/// tag).
///
/// `buf` may already contain the long header and, for an ACK-only or bundled
/// packet, other frames written before this call.
pub(super) fn populate_initial_crypto(
    space: &mut PacketSpace,
    buf: &mut Vec<u8>,
    max_size: usize,
    rng: &mut impl Rng,
) -> ChromeCryptoOutcome {
    let payload_start = buf.len();
    let available = max_size.saturating_sub(payload_start);
    let mut outcome = ChromeCryptoOutcome {
        frames: Vec::new(),
        pings: 0,
        padding: 0,
    };
    if available == 0 || space.pending.crypto.is_empty() {
        return outcome;
    }

    // A fresh ClientHello that does not fit in one packet: the first packet
    // carries its head and its tail. Only applies while the stream is still at
    // offset zero, i.e. before any part of the ClientHello has been sent.
    let fresh_hello = space.pending.crypto.len() == 1
        && space.pending.crypto.front().is_some_and(|f| f.offset == 0);
    if fresh_hello {
        let pending_len = space
            .pending
            .crypto
            .front()
            .map_or(0, |f| f.data.len() as u64);
        let (first, last) = chrome_crypto_split(pending_len, 0, available as u64, rng);
        if first > 0 && last > 0 {
            let frame = space.pending.crypto.pop_front().unwrap();
            let data = frame.data;
            let total = data.len();
            let first = first as usize;
            let last = last as usize;
            let head = data.slice(..first);
            let tail = data.slice(total - last..);
            let middle = data.slice(first..total - last);
            outcome.frames.push(frame::Crypto {
                offset: 0,
                data: head,
            });
            outcome.frames.push(frame::Crypto {
                offset: (total - last) as u64,
                data: tail,
            });
            if !middle.is_empty() {
                space.pending.crypto.push_front(frame::Crypto {
                    offset: first as u64,
                    data: middle,
                });
            }
        }
    }

    // Otherwise take as many pending frames (or pieces of a frame) as fit.
    if outcome.frames.is_empty() {
        let mut frames_len = 0usize;
        loop {
            let remaining = available - frames_len;
            let Some(front) = space.pending.crypto.front() else {
                break;
            };
            let offset = front.offset;
            let data_len = front.data.len();
            if data_len == 0 {
                space.pending.crypto.pop_front();
                continue;
            }
            let whole_len = crypto_frame_len(offset, data_len as u64);
            if whole_len <= remaining {
                let frame = space.pending.crypto.pop_front().unwrap();
                frames_len += whole_len;
                outcome.frames.push(frame);
                continue;
            }
            let n = max_data_len(remaining, offset).min(data_len);
            if n == 0 {
                break;
            }
            let front = space.pending.crypto.front_mut().unwrap();
            let data = front.data.split_to(n);
            let frame = frame::Crypto {
                offset: front.offset,
                data,
            };
            front.offset += n as u64;
            frames_len += crypto_frame_len(frame.offset, n as u64);
            outcome.frames.push(frame);
        }
        if outcome.frames.is_empty() {
            return outcome;
        }
    }

    let frames_len: usize = outcome
        .frames
        .iter()
        .map(|f| crypto_frame_len(f.offset, f.data.len() as u64))
        .sum();
    let padding = available.saturating_sub(frames_len);
    outcome.padding = padding;
    if padding == 0 {
        // Nothing to spread the extra frames and PINGs into; send plainly.
        for frame in &outcome.frames {
            frame.encode(buf);
        }
        return outcome;
    }

    encode_chaos(buf, &outcome.frames, padding, &mut outcome.pings, rng);
    debug_assert_eq!(buf.len(), payload_start + available);
    outcome
}

/// Write a chaos-protected payload: CRYPTO frames shredded, PING frames mixed
/// in, padding broken into runs, and the lot shuffled. The encoded size is
/// exactly `frames_len + padding`, matching quic-go's
/// `appendChaosProtectedPayload`.
fn encode_chaos(
    buf: &mut Vec<u8>,
    frames: &[frame::Crypto],
    padding: usize,
    pings: &mut usize,
    rng: &mut impl Rng,
) {
    let mut crypto: Vec<frame::Crypto> = frames.to_vec();
    let mut budget = padding as i64;

    // Ceiling on what one more frame header can cost over the whole CRYPTO
    // range, computed once so the stop condition doesn't drift as we split.
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for f in &crypto {
        lo = lo.min(f.offset);
        hi = hi.max(f.offset + f.data.len() as u64);
    }
    let max_overhead = crypto_frame_header_len(hi, hi - lo) as i64;

    let attempts = CHAOS_MIN_ADDED_CRYPTO_FRAMES
        + rng.random_range(0..=CHAOS_MAX_ADDED_CRYPTO_FRAMES - CHAOS_MIN_ADDED_CRYPTO_FRAMES);
    for _ in 0..attempts {
        if budget < max_overhead {
            break;
        }
        let idx = rng.random_range(0..crypto.len());
        let cf = &crypto[idx];
        if cf.data.len() <= 1 {
            continue;
        }
        let cut = 1 + rng.random_range(0..cf.data.len() - 1);
        let a = frame::Crypto {
            offset: cf.offset,
            data: cf.data.slice(..cut),
        };
        let b = frame::Crypto {
            offset: cf.offset + cut as u64,
            data: cf.data.slice(cut..),
        };
        budget += crypto_frame_header_len(cf.offset, cf.data.len() as u64) as i64;
        budget -= crypto_frame_header_len(a.offset, a.data.len() as u64) as i64;
        budget -= crypto_frame_header_len(b.offset, b.data.len() as u64) as i64;
        budget = budget.max(0);
        crypto[idx] = a;
        crypto.push(b);
    }
    let mut budget = budget as usize;

    let num_pings = (CHAOS_MIN_PING_FRAMES
        + rng.random_range(0..=CHAOS_MAX_PING_FRAMES - CHAOS_MIN_PING_FRAMES))
    .min(budget);
    budget -= num_pings;
    *pings = num_pings;

    let mut items: Vec<Item> = Vec::with_capacity(crypto.len() + num_pings + 1);
    for cf in crypto {
        items.push(Item::Crypto(cf));
    }
    for _ in 0..num_pings {
        items.push(Item::Ping);
    }

    // Break the remaining padding into runs, each position in turn taking a
    // random share of what is left.
    let positions = items.len();
    let mut runs = Vec::new();
    for _ in 0..positions {
        if budget == 0 {
            break;
        }
        let n = rng.random_range(0..=budget);
        if n == 0 {
            continue;
        }
        runs.push(n);
        budget -= n;
    }
    if budget > 0 {
        runs.push(budget);
    }
    for run in runs {
        items.push(Item::Padding(run));
    }

    // Fisher-Yates shuffle.
    for i in (1..items.len()).rev() {
        let j = rng.random_range(0..=i);
        items.swap(i, j);
    }

    for item in items {
        match item {
            Item::Crypto(frame) => frame.encode(buf),
            Item::Ping => buf.write(frame::FrameType::PING),
            Item::Padding(len) => buf.resize(buf.len() + len, 0),
        }
    }
}

/// The chrome client's Initial packet number space starts at packet number 1,
/// unlike quinn's default of 0. Returns the packet number to use for a newly
/// created Initial space.
pub(super) fn initial_packet_number(chrome_parrot: bool, is_client: bool) -> u64 {
    if chrome_parrot && is_client {
        1
    } else {
        0
    }
}

/// Whether the given space uses Chrome's Initial shaping.
pub(super) fn shapes_initial(space: SpaceId, chrome_parrot: bool, is_client: bool) -> bool {
    space == SpaceId::Initial && chrome_parrot && is_client
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn varint_lengths() {
        assert_eq!(varint_len(0), 1);
        assert_eq!(varint_len(63), 1);
        assert_eq!(varint_len(64), 2);
        assert_eq!(varint_len(16383), 2);
        assert_eq!(varint_len(16384), 4);
        assert_eq!(varint_len(1 << 30), 8);
    }

    #[test]
    fn crypto_split_matches_upstream_example() {
        // Upstream capture: 1906-byte ClientHello, 1215 bytes of payload space.
        // With first=76 the split is head 76, tail 875, middle 955.
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        for _ in 0..64 {
            let (first, last) = chrome_crypto_split(1906, 0, 1215, &mut rng);
            assert!((55..87).contains(&first), "first={first}");
            assert_eq!(first + last, 951, "dataFirst must be 951");
            assert_eq!(1906 - 951, 955);
        }
    }

    #[test]
    fn crypto_split_does_not_split_small_hello() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        assert_eq!(chrome_crypto_split(800, 0, 1215, &mut rng), (0, 0));
    }
}
