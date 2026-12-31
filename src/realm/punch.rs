//! Punch packet encoding, obfuscation and metadata.
//!
//! Plain payload layout (before wire obfuscation):
//!
//! ```text
//! 8-byte magic "HYRLMv1\0" | 1-byte type | 16-byte nonce | 0..=1024 random padding
//! ```
//!
//! On the wire an 8-byte random salt is prepended and the plain payload is
//! XORed with a SHA-256 keystream derived from `SHA256(obfs_key || salt)`.

use sha2::{Digest, Sha256};

use super::error::PunchError;

pub const MAX_PUNCH_PADDING: usize = 1024;
pub const PUNCH_NONCE_SIZE: usize = 16;
pub const PUNCH_OBFS_KEY_SIZE: usize = 32;

const PUNCH_SALT_LEN: usize = 8;
const PUNCH_HEADER_LEN: usize = 25;
const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN;
const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING;

const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";

/// Packet type of a punch packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

impl PunchPacketType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::Ack),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Ack => "ack",
        }
    }
}

/// Decoded punch packet metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchPacket {
    pub packet_type: PunchPacketType,
    pub padding_length: usize,
}

/// Punch metadata exchanged through the rendezvous server.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PunchMetadata {
    pub nonce: String,
    pub obfs: String,
}

impl PunchMetadata {
    /// Short nonce prefix used for log lines.
    pub fn short_attempt(&self) -> String {
        self.nonce.chars().take(8).collect()
    }
}

/// Generate fresh random punch metadata (16-byte nonce, 32-byte obfs key).
pub fn new_punch_metadata() -> Result<PunchMetadata, PunchError> {
    let mut nonce = [0u8; PUNCH_NONCE_SIZE];
    let mut obfs = [0u8; PUNCH_OBFS_KEY_SIZE];
    getrandom::fill(&mut nonce)
        .map_err(|_| PunchError::InvalidConfig("random nonce unavailable".into()))?;
    getrandom::fill(&mut obfs)
        .map_err(|_| PunchError::InvalidConfig("random obfs key unavailable".into()))?;
    Ok(PunchMetadata {
        nonce: hex_encode(&nonce),
        obfs: hex_encode(&obfs),
    })
}

/// Encode a punch packet (hello or ack) for the given metadata.
pub fn encode_punch_packet(
    packet_type: PunchPacketType,
    meta: &PunchMetadata,
) -> Result<Vec<u8>, PunchError> {
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let padding_length = random_padding_length();
    let mut plain = vec![0u8; PUNCH_HEADER_LEN + padding_length];
    plain[..PUNCH_MAGIC.len()].copy_from_slice(&PUNCH_MAGIC);
    plain[PUNCH_MAGIC.len()] = packet_type.as_u8();
    plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN].copy_from_slice(&nonce);
    if padding_length > 0 {
        getrandom::fill(&mut plain[PUNCH_HEADER_LEN..])
            .map_err(|_| PunchError::InvalidConfig("random padding unavailable".into()))?;
    }
    let mut packet = vec![0u8; PUNCH_SALT_LEN + plain.len()];
    getrandom::fill(&mut packet[..PUNCH_SALT_LEN])
        .map_err(|_| PunchError::InvalidConfig("random salt unavailable".into()))?;
    packet[PUNCH_SALT_LEN..].copy_from_slice(&plain);
    let (salt, body) = packet.split_at_mut(PUNCH_SALT_LEN);
    xor_punch_packet(body, &obfs_key, salt);
    Ok(packet)
}

/// Decode and verify a punch packet against the expected metadata.
pub fn decode_punch_packet(packet: &[u8], meta: &PunchMetadata) -> Result<PunchPacket, PunchError> {
    if packet.len() < PUNCH_MIN_WIRE_LEN {
        return Err(PunchError::InvalidPacket("packet too short".into()));
    }
    if packet.len() > PUNCH_MAX_WIRE_LEN {
        return Err(PunchError::InvalidPacket("packet too long".into()));
    }
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let (salt, body) = packet.split_at(PUNCH_SALT_LEN);
    let mut plain = body.to_vec();
    xor_punch_packet(&mut plain, &obfs_key, salt);
    if plain[..PUNCH_MAGIC.len()] != PUNCH_MAGIC {
        return Err(PunchError::InvalidPacket("bad magic".into()));
    }
    let packet_type = PunchPacketType::from_u8(plain[PUNCH_MAGIC.len()])
        .ok_or_else(|| PunchError::InvalidPacket("unknown packet type".into()))?;
    if plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN] != nonce {
        return Err(PunchError::InvalidPacket("nonce mismatch".into()));
    }
    Ok(PunchPacket {
        packet_type,
        padding_length: plain.len() - PUNCH_HEADER_LEN,
    })
}

/// Minimum and maximum wire lengths of a valid punch packet.
pub const fn wire_len_bounds() -> (usize, usize) {
    (PUNCH_MIN_WIRE_LEN, PUNCH_MAX_WIRE_LEN)
}

/// Validate punch metadata without encoding a packet.
pub(crate) fn validate_punch_metadata(meta: &PunchMetadata) -> Result<(), PunchError> {
    decode_punch_metadata(meta).map(|_| ())
}

fn decode_punch_metadata(
    meta: &PunchMetadata,
) -> Result<([u8; PUNCH_NONCE_SIZE], [u8; PUNCH_OBFS_KEY_SIZE]), PunchError> {
    let nonce = decode_hex_size("nonce", &meta.nonce, PUNCH_NONCE_SIZE)?;
    let obfs = decode_hex_size("obfs", &meta.obfs, PUNCH_OBFS_KEY_SIZE)?;
    Ok((nonce, obfs))
}

fn decode_hex_size<const N: usize>(
    name: &str,
    value: &str,
    size: usize,
) -> Result<[u8; N], PunchError> {
    let bytes =
        hex_decode(value).ok_or_else(|| PunchError::InvalidPacket(format!("invalid {name}")))?;
    if bytes.len() != size || N != size {
        return Err(PunchError::InvalidPacket(format!("invalid {name} length")));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn random_padding_length() -> usize {
    fastrand::usize(..=MAX_PUNCH_PADDING)
}

fn xor_punch_packet(packet: &mut [u8], obfs_key: &[u8], salt: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(obfs_key);
    hasher.update(salt);
    let mask = hasher.finalize();
    for (i, byte) in packet.iter_mut().enumerate() {
        *byte ^= mask[i % mask.len()];
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

pub(crate) fn hex_decode(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_meta() -> PunchMetadata {
        PunchMetadata {
            nonce: "00112233445566778899aabbccddeeff".into(),
            obfs: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let meta = test_meta();
        for packet_type in [PunchPacketType::Hello, PunchPacketType::Ack] {
            let packet = encode_punch_packet(packet_type, &meta).unwrap();
            let (min, max) = wire_len_bounds();
            assert!(packet.len() >= min && packet.len() <= max);
            assert!(!packet.windows(PUNCH_MAGIC.len()).any(|w| w == PUNCH_MAGIC));
            let decoded = decode_punch_packet(&packet, &meta).unwrap();
            assert_eq!(decoded.packet_type, packet_type);
            assert_eq!(decoded.padding_length, packet.len() - min);
        }
    }

    #[test]
    fn rejects_wrong_metadata() {
        let meta = test_meta();
        let packet = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        let wrong_nonce = PunchMetadata {
            nonce: "ffffffffffffffffffffffffffffffff".into(),
            ..meta.clone()
        };
        assert!(matches!(
            decode_punch_packet(&packet, &wrong_nonce),
            Err(PunchError::InvalidPacket(_))
        ));
        let wrong_obfs = PunchMetadata {
            obfs: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            ..meta.clone()
        };
        assert!(matches!(
            decode_punch_packet(&packet, &wrong_obfs),
            Err(PunchError::InvalidPacket(_))
        ));
    }

    #[test]
    fn salt_varies_wire_bytes() {
        let meta = test_meta();
        let a = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        let b = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        assert_ne!(a[..PUNCH_SALT_LEN], b[..PUNCH_SALT_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_corrupted_packet() {
        let meta = test_meta();
        let mut packet = encode_punch_packet(PunchPacketType::Ack, &meta).unwrap();
        packet[0] ^= 0xff;
        assert!(matches!(
            decode_punch_packet(&packet, &meta),
            Err(PunchError::InvalidPacket(_))
        ));
    }

    #[test]
    fn rejects_bad_lengths() {
        let meta = test_meta();
        let (min, max) = wire_len_bounds();
        assert!(matches!(
            decode_punch_packet(&vec![0u8; min - 1], &meta),
            Err(PunchError::InvalidPacket(_))
        ));
        assert!(matches!(
            decode_punch_packet(&vec![0u8; max + 1], &meta),
            Err(PunchError::InvalidPacket(_))
        ));
    }

    #[test]
    fn rejects_unknown_type() {
        let meta = test_meta();
        let (nonce, obfs_key) = decode_punch_metadata(&meta).unwrap();
        let mut packet = vec![0u8; PUNCH_MIN_WIRE_LEN];
        packet[..PUNCH_SALT_LEN].copy_from_slice(b"12345678");
        let plain = &mut packet[PUNCH_SALT_LEN..];
        plain[..PUNCH_MAGIC.len()].copy_from_slice(&PUNCH_MAGIC);
        plain[PUNCH_MAGIC.len()] = 0xff;
        plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN].copy_from_slice(&nonce);
        let (salt, body) = packet.split_at_mut(PUNCH_SALT_LEN);
        xor_punch_packet(body, &obfs_key, salt);
        assert!(matches!(
            decode_punch_packet(&packet, &meta),
            Err(PunchError::InvalidPacket(_))
        ));
    }

    #[test]
    fn rejects_bad_metadata() {
        let good = test_meta();
        assert!(
            encode_punch_packet(
                PunchPacketType::Hello,
                &PunchMetadata {
                    nonce: "not-hex".into(),
                    obfs: good.obfs.clone(),
                }
            )
            .is_err()
        );
        assert!(
            encode_punch_packet(
                PunchPacketType::Hello,
                &PunchMetadata {
                    nonce: good.nonce.clone(),
                    obfs: "not-hex".into(),
                }
            )
            .is_err()
        );
    }

    #[test]
    fn padding_varies() {
        let meta = test_meta();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let packet = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
            let decoded = decode_punch_packet(&packet, &meta).unwrap();
            assert!(decoded.padding_length <= MAX_PUNCH_PADDING);
            seen.insert(decoded.padding_length);
        }
        assert!(seen.len() > 1);
    }

    #[test]
    fn new_metadata_has_expected_shape() {
        let meta = new_punch_metadata().unwrap();
        assert_eq!(meta.nonce.len(), PUNCH_NONCE_SIZE * 2);
        assert_eq!(meta.obfs.len(), PUNCH_OBFS_KEY_SIZE * 2);
        assert!(meta.nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(meta.obfs.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(meta.short_attempt(), meta.nonce[..8]);
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(hex_encode(&bytes), "000fa5ff");
        assert_eq!(hex_decode("000fA5ff").unwrap(), bytes);
        assert!(hex_decode("0").is_none());
        assert!(hex_decode("zz").is_none());
    }
}
