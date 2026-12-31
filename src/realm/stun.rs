//! Minimal STUN (RFC 5389) binding discovery over UDP.
//!
//! Implements just what Hysteria Realms needs: building binding requests,
//! parsing binding success responses (XOR-MAPPED-ADDRESS with MAPPED-ADDRESS
//! fallback), resolving multiple STUN servers and gathering external addresses
//! for the exact socket that will later carry QUIC traffic.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::time::{Instant, timeout_at};

use super::{
    conn::PunchPacketConn,
    error::StunError,
    socket::{AddrFamily, BoundSocket, SocketKind, unmap_addr},
};

pub const DEFAULT_STUN_PORT: u16 = 3478;
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(4);

const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAGIC_COOKIE_BYTES: [u8; 4] = MAGIC_COOKIE.to_be_bytes();
const HEADER_LEN: usize = 20;
const TRANSACTION_ID_LEN: usize = 12;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Legacy XOR-MAPPED-ADDRESS codepoint used by some older servers.
const ATTR_XOR_MAPPED_ADDRESS_LEGACY: u16 = 0x8020;

/// STUN discovery configuration.
#[derive(Debug, Clone, Default)]
pub struct StunConfig {
    /// STUN servers as `host[:port]`; port defaults to 3478. An empty list is
    /// invalid.
    pub servers: Vec<String>,
    /// Overall deadline for resolution, requests and responses. Zero selects
    /// the default of 4 seconds.
    pub timeout: Duration,
    /// Address family restriction. `Any` uses the socket's capabilities.
    pub family: AddrFamily,
}

impl StunConfig {
    fn effective_timeout(&self) -> Result<Duration, StunError> {
        if self.servers.is_empty() {
            return Err(StunError::InvalidConfig(
                "at least one STUN server is required".into(),
            ));
        }
        if self.timeout.is_zero() {
            Ok(DEFAULT_STUN_TIMEOUT)
        } else {
            Ok(self.timeout)
        }
    }
}

/// A parsed STUN binding success response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunBindingResponse {
    pub transaction_id: [u8; TRANSACTION_ID_LEN],
    pub mapped: SocketAddr,
}

/// True if `packet` looks like a STUN message (header checks only).
pub fn is_stun_message(packet: &[u8]) -> bool {
    packet.len() >= HEADER_LEN && packet[0] & 0xc0 == 0 && packet[4..8] == MAGIC_COOKIE_BYTES
}

/// Build a STUN binding request with the given transaction ID.
pub fn build_binding_request(transaction_id: [u8; TRANSACTION_ID_LEN]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN);
    packet.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE_BYTES);
    packet.extend_from_slice(&transaction_id);
    packet
}

/// Build a STUN binding success response containing XOR-MAPPED-ADDRESS.
pub fn build_binding_response(
    transaction_id: [u8; TRANSACTION_ID_LEN],
    mapped: SocketAddr,
) -> Vec<u8> {
    build_binding_response_attrs(transaction_id, Some(mapped), None)
}

/// Build a STUN binding success response containing MAPPED-ADDRESS only.
pub fn build_binding_response_with_mapped(
    transaction_id: [u8; TRANSACTION_ID_LEN],
    mapped: SocketAddr,
) -> Vec<u8> {
    build_binding_response_attrs(transaction_id, None, Some(mapped))
}

/// Build a STUN binding success response containing both attributes.
pub fn build_binding_response_both(
    transaction_id: [u8; TRANSACTION_ID_LEN],
    mapped: SocketAddr,
    xor_mapped: SocketAddr,
) -> Vec<u8> {
    build_binding_response_attrs(transaction_id, Some(xor_mapped), Some(mapped))
}

fn build_binding_response_attrs(
    transaction_id: [u8; TRANSACTION_ID_LEN],
    xor_mapped: Option<SocketAddr>,
    mapped: Option<SocketAddr>,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    if let Some(addr) = xor_mapped {
        push_attr(
            &mut attrs,
            ATTR_XOR_MAPPED_ADDRESS,
            &encode_xor_mapped(addr, &transaction_id),
        );
    }
    if let Some(addr) = mapped {
        push_attr(&mut attrs, ATTR_MAPPED_ADDRESS, &encode_mapped(addr));
    }
    let mut packet = Vec::with_capacity(HEADER_LEN + attrs.len());
    packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    packet.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE_BYTES);
    packet.extend_from_slice(&transaction_id);
    packet.extend_from_slice(&attrs);
    packet
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn encode_xor_mapped(addr: SocketAddr, transaction_id: &[u8; TRANSACTION_ID_LEN]) -> Vec<u8> {
    let x_port = addr.port() ^ 0x2112;
    let mut out = Vec::with_capacity(20);
    out.push(0);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&x_port.to_be_bytes());
            for (b, m) in v4.octets().iter().zip(MAGIC_COOKIE_BYTES.iter()) {
                out.push(b ^ m);
            }
        }
        IpAddr::V6(v6) => {
            out.push(2);
            out.extend_from_slice(&x_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE_BYTES);
            mask[4..].copy_from_slice(transaction_id);
            for (b, m) in v6.octets().iter().zip(mask.iter()) {
                out.push(b ^ m);
            }
        }
    }
    out
}

fn encode_mapped(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&addr.port().to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(2);
            out.extend_from_slice(&addr.port().to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    out
}

/// Parse a STUN binding success response and extract the mapped address.
///
/// XOR-MAPPED-ADDRESS takes precedence over MAPPED-ADDRESS, matching upstream.
pub fn parse_binding_response(packet: &[u8]) -> Result<StunBindingResponse, StunError> {
    if packet.len() < HEADER_LEN {
        return Err(StunError::InvalidPacket("packet too short".into()));
    }
    if !is_stun_message(packet) {
        return Err(StunError::InvalidPacket("not a STUN message".into()));
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != BINDING_SUCCESS {
        return Err(StunError::InvalidPacket(
            "not a STUN binding success response".into(),
        ));
    }
    let msg_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let end = HEADER_LEN
        .checked_add(msg_len)
        .filter(|end| *end <= packet.len())
        .ok_or_else(|| StunError::InvalidPacket("truncated STUN message".into()))?;
    let mut transaction_id = [0u8; TRANSACTION_ID_LEN];
    transaction_id.copy_from_slice(&packet[8..20]);

    let mut xor_mapped = None;
    let mut mapped = None;
    let mut pos = HEADER_LEN;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]));
        let value_start = pos + 4;
        let value_end = match value_start.checked_add(attr_len) {
            Some(v) if v <= end => v,
            _ => break,
        };
        let value = &packet[value_start..value_end];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_LEGACY if xor_mapped.is_none() => {
                if let Some(addr) = parse_xor_mapped(value, &transaction_id) {
                    xor_mapped = Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS if mapped.is_none() => {
                if let Some(addr) = parse_mapped(value) {
                    mapped = Some(addr);
                }
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        pos = match value_start.checked_add(padded) {
            Some(next) if next <= end => next,
            _ => break,
        };
    }

    let mapped = xor_mapped
        .or(mapped)
        .ok_or_else(|| StunError::InvalidPacket("STUN mapped address not found".into()))?;
    Ok(StunBindingResponse {
        transaction_id,
        mapped,
    })
}

fn parse_xor_mapped(value: &[u8], transaction_id: &[u8; TRANSACTION_ID_LEN]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
    if port == 0 {
        return None;
    }
    match family {
        1 => {
            if value.len() < 8 {
                return None;
            }
            let mut octets = [0u8; 4];
            for (i, b) in octets.iter_mut().enumerate() {
                *b = value[4 + i] ^ MAGIC_COOKIE_BYTES[i];
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        2 => {
            if value.len() < 20 {
                return None;
            }
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE_BYTES);
            mask[4..].copy_from_slice(transaction_id);
            let mut octets = [0u8; 16];
            for (i, b) in octets.iter_mut().enumerate() {
                *b = value[4 + i] ^ mask[i];
            }
            Some(unmap_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        _ => None,
    }
}

fn parse_mapped(value: &[u8]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]);
    if port == 0 {
        return None;
    }
    match family {
        1 => {
            if value.len() < 8 {
                return None;
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&value[4..8]);
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        2 => {
            if value.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            Some(unmap_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        _ => None,
    }
}

/// Split a `host[:port]` STUN server specification, defaulting the port to
/// 3478 and accepting bare IPv4/IPv6 literals.
pub fn split_stun_server(server: &str) -> Result<(String, u16), StunError> {
    if server.is_empty() {
        return Err(StunError::InvalidConfig("STUN server is empty".into()));
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok((ip.to_string(), DEFAULT_STUN_PORT));
    }
    let (host, port_str) = if let Some(rest) = server.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| StunError::InvalidConfig("invalid STUN server address".into()))?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| StunError::InvalidConfig("invalid STUN server address".into()))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| StunError::InvalidConfig("invalid STUN server address".into()))?;
        (host.to_string(), port.to_string())
    } else if let Some((host, port)) = server.rsplit_once(':') {
        if host.contains(':') || host.is_empty() {
            return Err(StunError::InvalidConfig(
                "invalid STUN server address".into(),
            ));
        }
        (host.to_string(), port.to_string())
    } else {
        (server.to_string(), DEFAULT_STUN_PORT.to_string())
    };
    if host.is_empty() {
        return Err(StunError::InvalidConfig(
            "STUN server host is required".into(),
        ));
    }
    let port: u32 = port_str
        .parse()
        .map_err(|_| StunError::InvalidConfig("invalid STUN server port".into()))?;
    if !(1..=65535).contains(&port) {
        return Err(StunError::InvalidConfig("invalid STUN server port".into()));
    }
    Ok((host, port as u16))
}

fn allowed_families(kind: SocketKind, family: AddrFamily) -> (bool, bool) {
    let (v4_cap, v6_cap) = match kind {
        SocketKind::V4 => (true, false),
        SocketKind::V6Only => (false, true),
        SocketKind::Dual => (true, true),
    };
    match family {
        AddrFamily::Any => (v4_cap, v6_cap),
        AddrFamily::V4 => (v4_cap, false),
        AddrFamily::V6 => (false, v6_cap),
    }
}

async fn resolve_stun_servers(
    servers: &[String],
    family: AddrFamily,
    kind: SocketKind,
) -> Result<Vec<SocketAddr>, StunError> {
    let (allow_v4, allow_v6) = allowed_families(kind, family);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for server in servers {
        let (host, port) = split_stun_server(server)?;
        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| {
                StunError::InvalidConfig(format!("failed to resolve STUN server {server}: {e}"))
            })?;
        for addr in resolved {
            let addr = unmap_addr(addr);
            let allowed = match addr.ip() {
                IpAddr::V4(_) => allow_v4,
                IpAddr::V6(_) => allow_v6,
            };
            if !allowed {
                continue;
            }
            let key = addr.to_string();
            if seen.insert(key) {
                out.push(addr);
            }
        }
    }
    if out.is_empty() {
        return Err(StunError::InvalidConfig(
            "no STUN server addresses match the local socket family".into(),
        ));
    }
    Ok(out)
}

fn finish_stun_results(
    results: HashSet<SocketAddr>,
    timed_out: bool,
) -> Result<Vec<SocketAddr>, StunError> {
    if results.is_empty() {
        return Err(if timed_out {
            StunError::Timeout
        } else {
            StunError::NoResponses
        });
    }
    let mut addrs: Vec<SocketAddr> = results.into_iter().collect();
    addrs.sort_by_key(|a| a.to_string());
    Ok(addrs)
}

fn random_transaction_id() -> Result<[u8; TRANSACTION_ID_LEN], StunError> {
    let mut txid = [0u8; TRANSACTION_ID_LEN];
    getrandom::fill(&mut txid)
        .map_err(|_| StunError::InvalidConfig("random transaction id unavailable".into()))?;
    Ok(txid)
}

/// Discover the external addresses of `socket` by querying the configured STUN
/// servers directly on the socket.
pub(crate) async fn discover(
    socket: &BoundSocket,
    config: StunConfig,
) -> Result<Vec<SocketAddr>, StunError> {
    let timeout = config.effective_timeout()?;
    let servers = resolve_stun_servers(&config.servers, config.family, socket.kind()).await?;

    let mut transactions: HashMap<[u8; TRANSACTION_ID_LEN], SocketAddr> =
        HashMap::with_capacity(servers.len());
    for addr in servers {
        let txid = random_transaction_id()?;
        let request = build_binding_request(txid);
        if socket.send_to(&request, addr).await.is_ok() {
            transactions.insert(txid, addr);
        }
    }
    if transactions.is_empty() {
        return Err(StunError::InvalidConfig(
            "failed to send STUN binding requests".into(),
        ));
    }

    let deadline = Instant::now() + timeout;
    let mut results = HashSet::new();
    let mut buf = [0u8; 1500];
    let mut timed_out = false;
    while !transactions.is_empty() {
        let received = timeout_at(deadline, socket.recv_from(&mut buf)).await;
        match received {
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Ok(Err(e)) => return Err(StunError::Io(e)),
            Ok(Ok((n, _))) => {
                if let Ok(resp) = parse_binding_response(&buf[..n])
                    && transactions.remove(&resp.transaction_id).is_some()
                {
                    results.insert(resp.mapped);
                }
            }
        }
    }
    finish_stun_results(results, timed_out)
}

/// Discover the external addresses of a server socket that is already handed
/// to Quinn. STUN responses are intercepted by the socket's demultiplexer and
/// delivered through its STUN event channel.
pub async fn discover_with_demux(
    demux: &Arc<PunchPacketConn>,
    config: StunConfig,
) -> Result<Vec<SocketAddr>, StunError> {
    let timeout = config.effective_timeout()?;
    let servers = resolve_stun_servers(&config.servers, config.family, demux.kind()).await?;

    // Subscribe before sending so a fast response cannot be missed.
    let mut events = demux.subscribe_stun();
    let mut transactions: HashMap<[u8; TRANSACTION_ID_LEN], SocketAddr> =
        HashMap::with_capacity(servers.len());
    for addr in servers {
        let txid = random_transaction_id()?;
        let request = build_binding_request(txid);
        if demux.send_raw(&request, addr).await.is_ok() {
            transactions.insert(txid, addr);
        }
    }
    if transactions.is_empty() {
        return Err(StunError::InvalidConfig(
            "failed to send STUN binding requests".into(),
        ));
    }

    let deadline = Instant::now() + timeout;
    let mut results = HashSet::new();
    let mut timed_out = false;
    while !transactions.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }
        match tokio::time::timeout(remaining, events.recv()).await {
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            Ok(Ok(ev)) => {
                if transactions.remove(&ev.transaction_id).is_some() {
                    results.insert(ev.mapped);
                }
            }
        }
    }
    finish_stun_results(results, timed_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Sockopts;
    use crate::realm::conn::PunchPacketConn;
    use quinn::AsyncUdpSocket;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    struct FakeStun {
        socket: Arc<UdpSocket>,
        requests: Arc<AtomicUsize>,
    }

    impl FakeStun {
        async fn start(responses: Vec<SocketAddr>) -> Self {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let requests = Arc::new(AtomicUsize::new(0));
            let task_responses = responses.clone();
            let s = Self {
                socket: socket.clone(),
                requests: requests.clone(),
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                loop {
                    let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                        return;
                    };
                    let Ok(req) = parse_binding_request(&buf[..n]) else {
                        continue;
                    };
                    requests.fetch_add(1, Ordering::Relaxed);
                    for response in &task_responses {
                        let _ = socket
                            .send_to(&build_binding_response(req, *response), from)
                            .await;
                    }
                }
            });
            s
        }

        fn addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }
    }

    fn parse_binding_request(packet: &[u8]) -> Result<[u8; 12], StunError> {
        if packet.len() != HEADER_LEN
            || !is_stun_message(packet)
            || u16::from_be_bytes([packet[0], packet[1]]) != BINDING_REQUEST
        {
            return Err(StunError::InvalidPacket("bad request".into()));
        }
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&packet[8..20]);
        Ok(txid)
    }

    #[tokio::test]
    async fn discovers_ipv4_address() {
        let mapped: SocketAddr = "203.0.113.10:4433".parse().unwrap();
        let server = FakeStun::start(vec![mapped]).await;
        let conn = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let addrs = discover(
            &conn,
            StunConfig {
                servers: vec![server.addr().to_string()],
                timeout: Duration::from_secs(1),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap();
        assert_eq!(addrs, vec![mapped]);
        assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn deduplicates_responses() {
        let mapped: SocketAddr = "203.0.113.10:4433".parse().unwrap();
        let server = FakeStun::start(vec![mapped, mapped]).await;
        let conn = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let addrs = discover(
            &conn,
            StunConfig {
                servers: vec![server.addr().to_string()],
                timeout: Duration::from_secs(1),
                family: AddrFamily::Any,
            },
        )
        .await
        .unwrap();
        assert_eq!(addrs, vec![mapped]);
    }

    #[tokio::test]
    async fn discovers_multiple_servers_sorted() {
        let a: SocketAddr = "203.0.113.10:4433".parse().unwrap();
        let b: SocketAddr = "198.51.100.20:4433".parse().unwrap();
        let s1 = FakeStun::start(vec![a]).await;
        let s2 = FakeStun::start(vec![b]).await;
        let conn = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let addrs = discover(
            &conn,
            StunConfig {
                servers: vec![s1.addr().to_string(), s2.addr().to_string()],
                timeout: Duration::from_secs(1),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap();
        assert_eq!(addrs, vec![b, a]);
    }

    #[tokio::test]
    async fn times_out_without_responses() {
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let conn = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let err = discover(
            &conn,
            StunConfig {
                servers: vec![dead_addr.to_string()],
                timeout: Duration::from_millis(80),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StunError::Timeout), "{err:?}");
    }

    #[tokio::test]
    async fn discover_with_demux_intercepts_response() {
        let mapped: SocketAddr = "203.0.113.10:4433".parse().unwrap();
        let server = FakeStun::start(vec![mapped]).await;
        let bound = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let kind = bound.kind();
        let socket = bound.into_quinn().unwrap();
        let (demux, _events) = PunchPacketConn::new(socket, kind);
        let pump = {
            let demux = demux.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                let mut metas = [quinn::udp::RecvMeta::default()];
                loop {
                    let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
                    let ready =
                        std::future::poll_fn(|cx| demux.poll_recv(cx, &mut bufs, &mut metas)).await;
                    match ready {
                        Ok(0) => continue,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
        };
        let addrs = discover_with_demux(
            &demux,
            StunConfig {
                servers: vec![server.addr().to_string()],
                timeout: Duration::from_secs(1),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap();
        pump.abort();
        assert_eq!(addrs, vec![mapped]);
    }

    #[test]
    fn prefers_xor_mapped_address() {
        let mut txid = [0u8; 12];
        txid.copy_from_slice(b"abcdefghijkl");
        let want: SocketAddr = "[2001:db8::20]:5555".parse().unwrap();
        let mapped: SocketAddr = "192.0.2.10:4444".parse().unwrap();
        let packet = build_binding_response_both(txid, mapped, want);
        let parsed = parse_binding_response(&packet).unwrap();
        assert_eq!(parsed.transaction_id, txid);
        assert_eq!(parsed.mapped, want);
    }

    #[test]
    fn falls_back_to_mapped_address() {
        let txid = [7u8; 12];
        let mapped: SocketAddr = "192.0.2.10:4444".parse().unwrap();
        let packet = build_binding_response_with_mapped(txid, mapped);
        assert_eq!(parse_binding_response(&packet).unwrap().mapped, mapped);
    }

    #[test]
    fn rejects_non_success_and_truncated() {
        let txid = [1u8; 12];
        let mut packet = build_binding_response(txid, "127.0.0.1:1234".parse().unwrap());
        packet[1] = 0x11;
        assert!(matches!(
            parse_binding_response(&packet),
            Err(StunError::InvalidPacket(_))
        ));
        let packet = build_binding_response(txid, "127.0.0.1:1234".parse().unwrap());
        assert!(parse_binding_response(&packet[..10]).is_err());
        assert!(parse_binding_response(&packet[..packet.len() - 4]).is_err());
    }

    #[test]
    fn parses_stun_server_specs() {
        assert_eq!(
            split_stun_server("stun.example.com").unwrap(),
            ("stun.example.com".to_string(), 3478)
        );
        assert_eq!(
            split_stun_server("stun.example.com:19302").unwrap(),
            ("stun.example.com".to_string(), 19302)
        );
        assert_eq!(
            split_stun_server("2001:db8::1").unwrap(),
            ("2001:db8::1".to_string(), 3478)
        );
        assert_eq!(
            split_stun_server("[2001:db8::1]:19302").unwrap(),
            ("2001:db8::1".to_string(), 19302)
        );
        for bad in ["", "host:0", "host:70000", "host:abc", "[::1]", "::1:xyz"] {
            assert!(split_stun_server(bad).is_err(), "{bad}");
        }
    }
}
