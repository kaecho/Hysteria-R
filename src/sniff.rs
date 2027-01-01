//! Protocol sniffing for server requests (TLS SNI, HTTP `Host`, QUIC SNI).
//!
//! Mirrors upstream `extras/sniff`:
//! - [`Sniffer::check`] decides whether a request should be sniffed based on
//!   protocol, destination port unions and `rewriteDomain`.
//! - [`Sniffer::sniff_tcp`] reads from a stream until it has an HTTP request
//!   header or a TLS ClientHello (or can tell it is neither), returns every
//!   byte read so the caller can forward it intact, and rewrites the host of
//!   `req_addr` when a domain was found.
//! - [`Sniffer::sniff_udp`] decrypts QUIC Initial packets (RFC 9001 / RFC 9369)
//!   to recover the ClientHello SNI, including ClientHellos split across
//!   multiple packets. Callers hold the first packets of a session and feed
//!   them until the function returns `true`.
//!
//! The QUIC path needs AES-128-GCM, AES-ECB (header protection) and
//! HKDF-SHA256. Since the workspace only has `sha2` (no `aes`/`hkdf` crates),
//! small self-contained implementations live at the bottom of this file and
//! are checked against FIPS-197 / GCM test vectors in unit tests.

use std::{net::IpAddr, time::Duration};

use anyhow::{Result, anyhow};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::config;

/// Default sniff timeout.
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_TCP_BYTES: usize = 64 * 1024;
const MAX_UDP_PACKETS: usize = 8;

/// A set of inclusive port ranges parsed from a `tcpPorts`/`udpPorts` string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortUnion {
    ranges: Vec<(u16, u16)>,
}

impl PortUnion {
    /// Parse `all`, `*`, or a comma-separated list of ports and `start-end`
    /// ranges. Returns `None` on invalid input. Ranges are sorted and merged.
    pub fn parse(s: &str) -> Option<Self> {
        if s == "all" || s == "*" {
            return Some(Self {
                ranges: vec![(0, 65535)],
            });
        }
        let mut ranges = Vec::new();
        for part in s.split(',') {
            if part.contains('-') {
                let mut pieces = part.split('-');
                let start = pieces.next()?;
                let end = pieces.next()?;
                if pieces.next().is_some() {
                    return None;
                }
                let mut start: u16 = start.parse().ok()?;
                let mut end: u16 = end.parse().ok()?;
                if start > end {
                    std::mem::swap(&mut start, &mut end);
                }
                ranges.push((start, end));
            } else {
                let port: u16 = part.parse().ok()?;
                ranges.push((port, port));
            }
        }
        if ranges.is_empty() {
            return None;
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && u32::from(start) <= u32::from(last.1) + 1
            {
                last.1 = last.1.max(end);
                continue;
            }
            merged.push((start, end));
        }
        Some(Self { ranges: merged })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|&(start, end)| port >= start && port <= end)
    }
}

/// Server-side protocol sniffer.
#[derive(Clone, Debug)]
pub struct Sniffer {
    /// Maximum time to wait for sniffable bytes on a TCP stream.
    pub timeout: Duration,
    /// Rewrite the destination host even when it is already a domain.
    pub rewrite_domain: bool,
    /// Ports to sniff for TCP, or `None` for all ports.
    pub tcp_ports: Option<PortUnion>,
    /// Ports to sniff for UDP, or `None` for all ports.
    pub udp_ports: Option<PortUnion>,
}

impl Default for Sniffer {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_SNIFF_TIMEOUT,
            rewrite_domain: false,
            tcp_ports: None,
            udp_ports: None,
        }
    }
}

impl Sniffer {
    /// Build a sniffer from the `sniff` config section.
    pub fn from_config(cfg: &config::Sniff) -> Result<Self> {
        // Upstream accepts any timeout (zero uses the 4s default). Keep a wide
        // range instead of upstream's old 1s–60s bound so official configs with
        // sub-second or long timeouts still work.
        let timeout = match cfg.timeout.as_deref() {
            None => DEFAULT_SNIFF_TIMEOUT,
            Some(raw) => {
                let duration =
                    config::duration_or_zero(raw).map_err(|err| anyhow!("sniff.timeout: {err}"))?;
                if duration.is_zero() {
                    DEFAULT_SNIFF_TIMEOUT
                } else {
                    if !(Duration::from_millis(1)..=Duration::from_secs(86_400)).contains(&duration)
                    {
                        return Err(anyhow!("sniff.timeout: must be between 1ms and 24h"));
                    }
                    duration
                }
            }
        };
        let parse_ports = |raw: &str, field: &str| -> Result<Option<PortUnion>> {
            if raw.trim().is_empty() {
                return Ok(None);
            }
            PortUnion::parse(raw)
                .map(Some)
                .ok_or_else(|| anyhow!("{field}: invalid port union {raw:?}"))
        };
        Ok(Self {
            timeout,
            rewrite_domain: cfg.rewrite_domain,
            tcp_ports: parse_ports(&cfg.tcp_ports, "sniff.tcpPorts")?,
            udp_ports: parse_ports(&cfg.udp_ports, "sniff.udpPorts")?,
        })
    }

    /// Whether a request to `req_addr` should be sniffed.
    ///
    /// Internal destinations (`@...`) are never sniffed. Unless
    /// `rewrite_domain` is enabled, requests whose host is already a domain are
    /// left alone.
    pub fn check(&self, is_udp: bool, req_addr: &str) -> bool {
        if req_addr.starts_with('@') {
            return false;
        }
        let Some((host, port_str)) = req_addr.rsplit_once(':') else {
            return false;
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !self.rewrite_domain && host.parse::<IpAddr>().is_err() {
            return false;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        let ports = if is_udp {
            &self.udp_ports
        } else {
            &self.tcp_ports
        };
        ports.as_ref().is_none_or(|u| u.contains(port))
    }

    /// Sniff a TCP stream for an HTTP request or TLS ClientHello.
    ///
    /// Reads at most 64 KiB or until `timeout`, rewrites `req_addr` when a
    /// domain is found, and returns all bytes consumed so they can be
    /// forwarded to the destination unchanged.
    pub async fn sniff_tcp<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        req_addr: &mut String,
    ) -> Vec<u8> {
        let timeout = if self.timeout.is_zero() {
            DEFAULT_SNIFF_TIMEOUT
        } else {
            self.timeout
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match analyze_tcp(&buf) {
                TcpState::Done(host) => {
                    if let Some(host) = host {
                        rewrite_addr(req_addr, &host);
                    }
                    break;
                }
                TcpState::NeedMore => {
                    if buf.len() >= MAX_TCP_BYTES {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let want = (MAX_TCP_BYTES - buf.len()).min(chunk.len());
                    match tokio::time::timeout(remaining, stream.read(&mut chunk[..want])).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                        Ok(Err(_)) => break,
                    }
                }
            }
        }
        buf
    }

    /// Feed the first packets of a UDP session to the QUIC sniffer.
    ///
    /// Returns `false` when more packets are needed (the ClientHello spans
    /// multiple QUIC Initial packets), `true` when sniffing is finished. When
    /// the ClientHello contains a domain name, the host of `req_addr` is
    /// rewritten (the port is preserved).
    pub fn sniff_udp(&self, packets: &[Vec<u8>], req_addr: &mut String) -> bool {
        if packets.is_empty() {
            return true;
        }
        let mut crypto = QuicCrypto::default();
        for (i, packet) in packets.iter().enumerate() {
            if !crypto.feed(packet) && i == 0 {
                // Not a QUIC Initial packet.
                return true;
            }
        }
        match client_hello(&crypto.stream()) {
            Hello::NeedMore if packets.len() < MAX_UDP_PACKETS => false,
            Hello::NeedMore => true,
            Hello::Invalid => true,
            Hello::Complete(body) => {
                if let Some(host) = server_name(&body) {
                    rewrite_addr(req_addr, &host);
                }
                true
            }
        }
    }

    /// Sniff a single in-memory TCP payload (useful for tests and tools).
    pub fn sniff_tcp_bytes(&self, data: &[u8], req_addr: &mut String) -> Option<String> {
        match analyze_tcp(data) {
            TcpState::Done(host) => {
                if let Some(host) = &host {
                    rewrite_addr(req_addr, host);
                }
                host
            }
            TcpState::NeedMore => None,
        }
    }
}

fn rewrite_addr(req_addr: &mut String, host: &str) {
    let host = strip_host_port(host);
    let Some((_, port)) = req_addr.rsplit_once(':') else {
        return;
    };
    if !is_domain(host) {
        return;
    }
    *req_addr = format!("{host}:{port}");
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some((inner, _)) = rest.split_once("]:")
    {
        return inner;
    }
    if host.matches(':').count() == 1 {
        return host.split_once(':').unwrap().0;
    }
    host
}

fn is_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.parse::<IpAddr>().is_ok() {
        return false;
    }
    s.bytes().all(|c| {
        c.is_ascii_lowercase()
            || c.is_ascii_uppercase()
            || c.is_ascii_digit()
            || c == b'-'
            || c == b'.'
            || c == b'_'
    })
}

// ---------------------------------------------------------------------------
// TCP analysis
// ---------------------------------------------------------------------------

enum TcpState {
    NeedMore,
    Done(Option<String>),
}

fn analyze_tcp(buf: &[u8]) -> TcpState {
    let Some(&first) = buf.first() else {
        return TcpState::NeedMore;
    };
    if first == 0x16 {
        return analyze_tls_stream(buf);
    }
    match http_prefix(buf) {
        HttpPrefix::No => TcpState::Done(None),
        HttpPrefix::NeedMore => TcpState::NeedMore,
        HttpPrefix::Yes => analyze_http(buf),
    }
}

enum HttpPrefix {
    Yes,
    No,
    NeedMore,
}

fn http_prefix(buf: &[u8]) -> HttpPrefix {
    for (i, &c) in buf.iter().enumerate() {
        if c == b' ' {
            return if i > 0 {
                HttpPrefix::Yes
            } else {
                HttpPrefix::No
            };
        }
        if !(c.is_ascii_uppercase() || c == b'-' || c == b'_') {
            return HttpPrefix::No;
        }
    }
    HttpPrefix::NeedMore
}

fn analyze_http(buf: &[u8]) -> TcpState {
    let Some(end) = find_header_end(buf) else {
        return if buf.len() >= MAX_TCP_BYTES {
            TcpState::Done(None)
        } else {
            TcpState::NeedMore
        };
    };
    let head = &buf[..end];
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let Some(request_line) = lines.next() else {
        return TcpState::Done(None);
    };
    let mut parts = request_line.split_whitespace();
    let _method = parts.next();
    let target = parts.next().unwrap_or("");
    let mut host: Option<String> = None;
    // A Host header takes precedence over the absolute-form request target,
    // matching Go's net/http ReadRequest.
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let value = value.trim();
            if !value.is_empty() {
                host = Some(value.to_owned());
            }
            break;
        }
    }
    // Absolute-form request target: GET http://example.com/path HTTP/1.1
    if host.is_none()
        && let Some(rest) = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.is_empty() {
            host = Some(authority.to_owned());
        }
    }
    TcpState::Done(host)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some(i);
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some(i);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// TLS ClientHello parsing (shared by TLS-over-TCP and QUIC)
// ---------------------------------------------------------------------------

enum Hello {
    NeedMore,
    Invalid,
    Complete(Vec<u8>),
}

/// TLS-over-TCP: collect handshake records until a complete ClientHello.
fn analyze_tls_stream(buf: &[u8]) -> TcpState {
    let mut offset = 0usize;
    let mut handshake: Vec<u8> = Vec::new();
    loop {
        if buf.len() < offset + 5 {
            return TcpState::NeedMore;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 {
            return TcpState::Done(None);
        }
        let len = usize::from(u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]));
        if buf.len() < offset + 5 + len {
            return TcpState::NeedMore;
        }
        handshake.extend_from_slice(&buf[offset + 5..offset + 5 + len]);
        offset += 5 + len;
        match client_hello(&handshake) {
            Hello::NeedMore => continue,
            Hello::Invalid => return TcpState::Done(None),
            Hello::Complete(body) => return TcpState::Done(server_name(&body)),
        }
    }
}

/// Parse the handshake message at the start of `stream`.
fn client_hello(stream: &[u8]) -> Hello {
    if stream.len() < 4 {
        return Hello::NeedMore;
    }
    if stream[0] != 1 {
        return Hello::Invalid;
    }
    let len =
        (usize::from(stream[1]) << 16) | (usize::from(stream[2]) << 8) | usize::from(stream[3]);
    if stream.len() < 4 + len {
        return Hello::NeedMore;
    }
    Hello::Complete(stream[4..4 + len].to_vec())
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn u8(&mut self) -> Option<u8> {
        let v = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn u8_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn u16_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn empty(&self) -> bool {
        self.pos >= self.data.len()
    }
}

/// Extract the `host_name` from a ClientHello body.
fn server_name(hello: &[u8]) -> Option<String> {
    let mut s = Cursor::new(hello);
    // legacy_version (2) + random (32)
    s.skip(2 + 32)?;
    s.u8_prefixed()?; // legacy_session_id
    s.u16_prefixed()?; // cipher_suites
    s.u8_prefixed()?; // legacy_compression_methods
    if s.empty() {
        return None;
    }
    let mut exts = Cursor::new(s.u16_prefixed()?);
    while !exts.empty() {
        let typ = exts.u16()?;
        let ext = exts.u16_prefixed()?;
        if typ != 0 {
            continue;
        }
        let mut names = Cursor::new(Cursor::new(ext).u16_prefixed()?);
        while !names.empty() {
            let name_type = names.u8()?;
            let name = names.u16_prefixed()?;
            if name_type == 0 {
                return Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        return None;
    }
    None
}

// ---------------------------------------------------------------------------
// QUIC Initial decryption
// ---------------------------------------------------------------------------

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

struct QuicVersion {
    salt: &'static [u8; 20],
    initial_type: u8,
    label_prefix: &'static str,
}

fn quic_version(version: u32) -> Option<QuicVersion> {
    match version {
        0x0000_0001 => Some(QuicVersion {
            salt: &QUIC_V1_SALT,
            initial_type: 0b00,
            label_prefix: "quic ",
        }),
        0x6b33_43cf => Some(QuicVersion {
            salt: &QUIC_V2_SALT,
            initial_type: 0b01,
            label_prefix: "quicv2 ",
        }),
        _ => None,
    }
}

#[derive(Default)]
struct QuicCrypto {
    dcid: Option<Vec<u8>>,
    frames: Vec<(u64, Vec<u8>)>,
}

impl QuicCrypto {
    /// Collect CRYPTO frames from the Initial packets coalesced in a datagram.
    fn feed(&mut self, datagram: &[u8]) -> bool {
        let mut found = false;
        let mut rest = datagram;
        while !rest.is_empty() {
            let Some(first) = rest.first().copied() else {
                break;
            };
            if first & 0x80 == 0 {
                break;
            }
            let mut pos = 1usize;
            let Some(version) = read_u32(rest, &mut pos) else {
                break;
            };
            let Some(&dcid_len) = rest.get(pos) else {
                break;
            };
            pos += 1;
            let Some(dcid) = rest.get(pos..pos + usize::from(dcid_len)) else {
                break;
            };
            let dcid = dcid.to_vec();
            pos += usize::from(dcid_len);
            let Some(&scid_len) = rest.get(pos) else {
                break;
            };
            pos += 1;
            if rest.len() < pos + usize::from(scid_len) {
                break;
            }
            pos += usize::from(scid_len);
            let Some(v) = quic_version(version) else {
                break;
            };
            let initial = (first >> 4) & 0b11 == v.initial_type;
            if initial {
                let Some((token_len, n)) = read_varint(&rest[pos..]) else {
                    break;
                };
                pos += n;
                if rest.len() < pos + token_len as usize {
                    break;
                }
                pos += token_len as usize;
            }
            let Some((length, n)) = read_varint(&rest[pos..]) else {
                break;
            };
            pos += n;
            let pn_offset = pos;
            if rest.len() < pn_offset + length as usize {
                break;
            }
            let packet = &rest[..pn_offset + length as usize];
            rest = &rest[pn_offset + length as usize..];
            if !initial {
                continue;
            }
            if self.dcid.as_ref().is_some_and(|d| d != &dcid) {
                continue;
            }
            if let Some(payload) = decrypt_initial(packet, pn_offset, &dcid, &v) {
                self.dcid = Some(dcid);
                append_crypto_frames(&mut self.frames, &payload);
                found = true;
            }
        }
        found
    }

    /// The contiguous CRYPTO stream starting at offset 0.
    fn stream(&self) -> Vec<u8> {
        let mut frames = self.frames.clone();
        frames.sort_by_key(|(offset, _)| *offset);
        let mut stream: Vec<u8> = Vec::new();
        for (offset, data) in frames {
            let have = stream.len() as u64;
            if offset > have {
                break;
            }
            let end = offset + data.len() as u64;
            if end > have {
                stream.extend_from_slice(&data[(have - offset) as usize..]);
            }
        }
        stream
    }
}

fn read_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let bytes = data.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a QUIC variable-length integer; returns `(value, bytes_consumed)`.
fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &b in &data[1..len] {
        value = (value << 8) | u64::from(b);
    }
    Some((value, len))
}

fn append_crypto_frames(frames: &mut Vec<(u64, Vec<u8>)>, payload: &[u8]) {
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some((typ, n)) = read_varint(&payload[pos..]) else {
            break;
        };
        pos += n;
        match typ {
            0x00 | 0x01 => {}
            0x06 => {
                let Some((offset, n)) = read_varint(&payload[pos..]) else {
                    return;
                };
                pos += n;
                let Some((len, n)) = read_varint(&payload[pos..]) else {
                    return;
                };
                pos += n;
                let Some(data) = payload.get(pos..pos + len as usize) else {
                    return;
                };
                pos += len as usize;
                frames.push((offset, data.to_vec()));
            }
            _ => return,
        }
    }
}

fn decrypt_initial(
    packet: &[u8],
    pn_offset: usize,
    dcid: &[u8],
    version: &QuicVersion,
) -> Option<Vec<u8>> {
    if packet.len() < pn_offset + 4 + 16 {
        return None;
    }
    let initial_secret = hkdf_extract(version.salt, dcid);
    let client_secret = hkdf_expand_label(&initial_secret, b"client in", 32);
    let hp_key: [u8; 16] = hkdf_expand_label(
        &client_secret,
        format!("{}hp", version.label_prefix).as_bytes(),
        16,
    )
    .try_into()
    .ok()?;
    let key: [u8; 16] = hkdf_expand_label(
        &client_secret,
        format!("{}key", version.label_prefix).as_bytes(),
        16,
    )
    .try_into()
    .ok()?;
    let iv: [u8; 12] = hkdf_expand_label(
        &client_secret,
        format!("{}iv", version.label_prefix).as_bytes(),
        12,
    )
    .try_into()
    .ok()?;

    // Header protection: AES-ECB(hp_key, sample) -> mask.
    let sample: [u8; 16] = packet
        .get(pn_offset + 4..pn_offset + 4 + 16)?
        .try_into()
        .ok()?;
    let mask = aes128_encrypt_block(&hp_key, &sample);
    let mut header = packet[..pn_offset + 4].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(header[0] & 0x03) + 1;
    header.truncate(pn_offset + pn_len);
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }

    let ciphertext = packet.get(pn_offset + pn_len..packet.len().checked_sub(16)?)?;
    let tag = packet.get(packet.len() - 16..)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for i in 0..8 {
        nonce[4 + i] ^= (pn >> (8 * (7 - i))) as u8;
    }
    aes128_gcm_decrypt(&key, &nonce, &header, ciphertext, tag)
}

// ---------------------------------------------------------------------------
// Crypto primitives (HKDF-SHA256, HMAC-SHA256, AES-128, GCM)
// ---------------------------------------------------------------------------

use sha2::{Digest, Sha256};

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
        input.extend_from_slice(&previous);
        input.extend_from_slice(info);
        input.push(counter);
        let block = hmac_sha256(prk, &input);
        previous = block.to_vec();
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], len: usize) -> Vec<u8> {
    let full_label = b"tls13 ";
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + label.len() + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((full_label.len() + label.len()) as u8);
    info.extend_from_slice(full_label);
    info.extend_from_slice(label);
    info.push(0);
    hkdf_expand(secret, &info, len)
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut round_keys = [[0u8; 16]; 11];
    round_keys[0] = *key;
    for r in 1..=10 {
        let prev = round_keys[r - 1];
        let mut temp = [prev[12], prev[13], prev[14], prev[15]];
        temp.rotate_left(1);
        for b in &mut temp {
            *b = AES_SBOX[usize::from(*b)];
        }
        temp[0] ^= AES_RCON[r - 1];
        for i in 0..4 {
            round_keys[r][i] = prev[i] ^ temp[i];
        }
        for i in 4..16 {
            round_keys[r][i] = prev[i] ^ round_keys[r][i - 4];
        }
    }
    round_keys
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0 })
}

fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let round_keys = aes128_expand_key(key);
    let mut state = *block;
    for i in 0..16 {
        state[i] ^= round_keys[0][i];
    }
    for (round, rk) in round_keys.iter().enumerate().skip(1) {
        for b in &mut state {
            *b = AES_SBOX[usize::from(*b)];
        }
        // ShiftRows
        let s = state;
        state = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        if round != 10 {
            // MixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
                state[i] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
                state[i + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
                state[i + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
                state[i + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
            }
        }
        for i in 0..16 {
            state[i] ^= rk[i];
        }
    }
    state
}

fn ghash_mul(x: [u8; 16], h: [u8; 16]) -> [u8; 16] {
    // Multiplication in GF(2^128) with the GCM bit ordering.
    let mut z = [0u8; 16];
    let mut v = h;
    for byte in x {
        for bit in 0..8 {
            if (byte >> (7 - bit)) & 1 == 1 {
                for i in 0..16 {
                    z[i] ^= v[i];
                }
            }
            let lsb = v[15] & 1;
            for i in (1..16).rev() {
                v[i] = (v[i] >> 1) | ((v[i - 1] & 1) << 7);
            }
            v[0] >>= 1;
            if lsb == 1 {
                v[0] ^= 0xe1;
            }
        }
    }
    z
}

fn ghash(h: [u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut feed = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for i in 0..16 {
                y[i] ^= block[i];
            }
            y = ghash_mul(y, h);
        }
    };
    feed(aad);
    feed(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        y[i] ^= lengths[i];
    }
    ghash_mul(y, h)
}

fn gctr(key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        // inc32
        let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
            .wrapping_add(1);
        counter[12..].copy_from_slice(&c.to_be_bytes());
        let stream = aes128_encrypt_block(key, &counter);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ stream[i]);
        }
    }
    out
}

fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    if tag.len() != 16 {
        return None;
    }
    let h = aes128_encrypt_block(key, &[0u8; 16]);
    let s = ghash(h, aad, ciphertext);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let e_j0 = aes128_encrypt_block(key, &j0);
    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = s[i] ^ e_j0[i];
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    Some(gctr(key, nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_fips197_vector() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let out = aes128_encrypt_block(&key, &block);
        assert_eq!(out.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn aes128_gcm_vectors() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        // Empty plaintext, empty AAD -> tag only.
        let tag = hex("58e2fccefa7e3061367f1d57a4e7455a");
        let out = aes128_gcm_decrypt(&key, &nonce, &[], &[], &tag).unwrap();
        assert!(out.is_empty());
        // 16 zero bytes plaintext, empty AAD.
        let ct = hex("0388dace60b6a392f328c2b971b2fe78");
        let tag = hex("ab6e47d42cec13bdf53a67b21257bddf");
        let out = aes128_gcm_decrypt(&key, &nonce, &[], &ct, &tag).unwrap();
        assert_eq!(out, vec![0u8; 16]);
        // Corrupt tag is rejected.
        let mut bad = tag.clone();
        bad[0] ^= 1;
        assert!(aes128_gcm_decrypt(&key, &nonce, &[], &ct, &bad).is_none());
    }

    #[test]
    fn hkdf_sha256_rfc5869_case1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            prk.to_vec(),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let okm = hkdf_expand(&prk, &info, 42);
        assert_eq!(
            okm,
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    #[test]
    fn port_union_parsing() {
        let u = PortUnion::parse("80,443,1000-2000").unwrap();
        assert!(u.contains(80));
        assert!(u.contains(443));
        assert!(u.contains(1500));
        assert!(!u.contains(81));
        assert!(!u.contains(2001));
        let u = PortUnion::parse("2000-1000,443").unwrap();
        assert!(u.contains(1000) && u.contains(2000) && u.contains(443));
        let u = PortUnion::parse("all").unwrap();
        assert!(u.contains(0) && u.contains(65535));
        let u = PortUnion::parse("*").unwrap();
        assert!(u.contains(1234));
        assert!(PortUnion::parse("").is_none());
        assert!(PortUnion::parse("80,").is_none());
        assert!(PortUnion::parse("80-90-100").is_none());
        assert!(PortUnion::parse("70000").is_none());
    }

    #[test]
    fn check_port_unions_and_domains() {
        let sniffer = Sniffer {
            timeout: Duration::from_secs(1),
            rewrite_domain: false,
            tcp_ports: None,
            udp_ports: None,
        };
        assert!(sniffer.check(false, "1.1.1.1:80"));
        assert!(!sniffer.check(false, "example.com:443"));
        assert!(!sniffer.check(false, "@SpeedTest:0"));
        assert!(!sniffer.check(false, "invalid"));
        let sniffer = Sniffer {
            rewrite_domain: true,
            tcp_ports: Some(PortUnion::parse("80").unwrap()),
            udp_ports: Some(PortUnion::parse("443").unwrap()),
            ..sniffer
        };
        assert!(sniffer.check(false, "example.com:80"));
        assert!(!sniffer.check(false, "example.com:443"));
        assert!(sniffer.check(true, "example.com:443"));
        assert!(!sniffer.check(true, "example.com:80"));
        assert!(sniffer.check(false, "[2001:db8::1]:80"));
    }

    #[test]
    fn rewrite_rules() {
        let cases = [
            ("example.com", "example.com:443"),
            ("example.com:8443", "example.com:443"),
            ("under_score.example.com.", "under_score.example.com.:443"),
            ("", "1.2.3.4:443"),
            ("5.6.7.8", "1.2.3.4:443"),
            ("[2001:db8::1]:80", "1.2.3.4:443"),
            ("evil.com/path", "1.2.3.4:443"),
            ("evil.com\0", "1.2.3.4:443"),
            ("evil.com:443", "evil.com:443"),
        ];
        for (host, want) in cases {
            let mut addr = "1.2.3.4:443".to_owned();
            rewrite_addr(&mut addr, host);
            assert_eq!(addr, want, "host {host:?}");
        }
        let mut addr = "1.2.3.4:443".to_owned();
        rewrite_addr(&mut addr, &"a".repeat(254));
        assert_eq!(addr, "1.2.3.4:443");
    }

    #[test]
    fn tls_server_name_parsing() {
        // Minimal ClientHello with SNI "example.com".
        let name = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hello.extend_from_slice(&[1, 0]); // compression
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        assert_eq!(server_name(&hello).as_deref(), Some("example.com"));
    }
}
