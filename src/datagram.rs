//! QUIC DATAGRAM payloads, with bounded reassembly per authenticated connection.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes};
use quinn_proto::{VarInt, coding::Codec};

use crate::wire::{MAX_ADDRESS, put_field};

// The reference implementation uses a 4096-byte serialization buffer.
pub const MAX_PACKET: usize = 4096;
const MAX_PENDING: usize = 128;
const LIFETIME: Duration = Duration::from_secs(5);

pub fn encode(
    session: u32,
    packet: u16,
    target: &str,
    data: &[u8],
    mtu: usize,
) -> Option<Vec<Bytes>> {
    let mut header = Vec::new();
    session.encode(&mut header);
    packet.encode(&mut header);
    header.extend_from_slice(&[0, 0]);
    if target.is_empty() || target.len() > MAX_ADDRESS {
        return None;
    }
    put_field(&mut header, target.as_bytes()).ok()?;
    if data.is_empty() || data.len() > MAX_PACKET - header.len() || mtu <= header.len() {
        return None;
    }
    let capacity = mtu - header.len();
    let count = u8::try_from(data.len().div_ceil(capacity)).ok()?;
    header[7] = count;
    let mut frames = Vec::with_capacity(count as usize);
    for (index, chunk) in data.chunks(capacity).enumerate() {
        let mut frame = Vec::with_capacity(header.len() + chunk.len());
        frame.extend_from_slice(&header);
        frame[6] = index as u8;
        frame.extend_from_slice(chunk);
        frames.push(Bytes::from(frame));
    }
    Some(frames)
}

struct PartialPacket {
    target: String,
    started: Instant,
    parts: Vec<Option<Bytes>>,
    size: usize,
    received: usize,
}

#[derive(Default)]
pub struct Decoder {
    pending: HashMap<(u32, u16), PartialPacket>,
}

impl Decoder {
    pub fn push(&mut self, mut frame: Bytes) -> Option<(u32, String, Bytes)> {
        let frame_len = frame.len();
        let session = u32::decode(&mut frame).ok()?;
        let packet = u16::decode(&mut frame).ok()?;
        let index = usize::from(u8::decode(&mut frame).ok()?);
        let count = usize::from(u8::decode(&mut frame).ok()?);
        let len = usize::try_from(VarInt::decode(&mut frame).ok()?.into_inner()).ok()?;
        if frame_len > MAX_PACKET || len > MAX_ADDRESS || len >= frame.len() || count == 0 {
            return None;
        }
        let target = std::str::from_utf8(&frame[..len]).ok()?.to_owned();
        crate::config::host_port(&target, None).ok()?;
        frame.advance(len);
        if count == 1 {
            return Some((session, target, frame));
        }
        if index >= count {
            return None;
        }

        let key = (session, packet);
        let now = Instant::now();
        self.pending
            .retain(|_, state| now.duration_since(state.started) < LIFETIME);
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&key) {
            return None;
        }
        let partial = self.pending.entry(key).or_insert_with(|| PartialPacket {
            target: target.clone(),
            started: now,
            parts: vec![None; count],
            size: 0,
            received: 0,
        });
        if partial.target != target
            || partial.parts.len() != count
            || partial.parts[index].is_some()
        {
            return None;
        }
        partial.size += frame.len();
        if partial.size > MAX_PACKET {
            self.pending.remove(&key);
            return None;
        }
        // Don't retain a whole QUIC receive buffer for a tiny fragment.
        partial.parts[index] = Some(Bytes::copy_from_slice(&frame));
        partial.received += 1;
        if partial.received != count {
            return None;
        }
        let complete = self.pending.remove(&key)?;
        let mut data = Vec::with_capacity(complete.size);
        for part in complete.parts {
            data.extend_from_slice(&part?);
        }
        Some((session, target, Bytes::from(data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target() -> &'static str {
        "127.0.0.1:53"
    }

    #[test]
    fn header_is_big_endian() {
        let frames = encode(0x01020304, 0x0506, target(), b"data", 1200).unwrap();
        assert_eq!(
            frames[0].as_ref(),
            b"\x01\x02\x03\x04\x05\x06\0\x01\x0c127.0.0.1:53data"
        );
    }

    #[test]
    fn out_of_order_duplicates_and_independent_sessions() {
        let mut decoder = Decoder::default();
        let a = encode(1, 7, target(), &[11; 3000], 1100).unwrap();
        let b = encode(2, 7, target(), &[22; 3000], 1100).unwrap();
        for frame in [&a[1], &a[1], &b[1], &a[0], &b[2]] {
            assert!(decoder.push(frame.clone()).is_none());
        }
        assert_eq!(
            decoder.push(a[2].clone()),
            Some((1, target().into(), Bytes::from(vec![11; 3000])))
        );
        assert_eq!(
            decoder.push(b[0].clone()),
            Some((2, target().into(), Bytes::from(vec![22; 3000])))
        );
        assert!(decoder.pending.is_empty());
    }

    #[test]
    fn invalid_frames_cannot_reach_another_destination() {
        let mut decoder = Decoder::default();
        let frame = encode(1, 1, target(), b"x", 1200).unwrap().remove(0);
        for i in 0..frame.len() {
            assert!(decoder.push(frame.slice(..i)).is_none());
        }
        let a = encode(1, 1, "a.example:123", &[45; 100], 80).unwrap();
        let b = encode(1, 1, "b.example:123", &[99; 100], 80).unwrap();
        assert!(decoder.push(a[0].clone()).is_none());
        assert!(decoder.push(b[1].clone()).is_none());
        assert_eq!(decoder.push(a[1].clone()).unwrap().1, "a.example:123");
        assert!(encode(1, 1, target(), &[1; 256], 22).is_none());
        assert!(encode(1, 1, target(), b"x", 5).is_none());
        assert!(encode(1, 1, target(), &[], 1200).is_none());
    }

    #[test]
    fn bounds_and_expires_unfinished_packets() {
        let mut decoder = Decoder::default();
        for i in 0..=MAX_PENDING {
            let frames = encode(i as u32, 1, target(), &[42; 100], 80).unwrap();
            assert!(decoder.push(frames[0].clone()).is_none());
        }
        assert_eq!(decoder.pending.len(), MAX_PENDING);
        for state in decoder.pending.values_mut() {
            state.started -= LIFETIME;
        }
        let tail = encode(0, 1, target(), &[42; 100], 80)
            .unwrap()
            .pop()
            .unwrap();
        assert!(decoder.push(tail).is_none());
        assert_eq!(decoder.pending.len(), 1);
    }
}
