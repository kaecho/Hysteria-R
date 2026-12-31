//! Hole punching state machines and candidate address selection.
//!
//! The client side ([`punch`]) owns socket reads until it returns; the server
//! side ([`ServerPuncher`]) runs on top of the [`PunchPacketConn`]
//! demultiplexer so QUIC can use the same socket concurrently.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, sleep_until},
};

use super::{
    conn::{PunchPacketConn, PunchPacketEvent},
    error::PunchError,
    punch::{
        PunchMetadata, PunchPacket, PunchPacketType, decode_punch_packet, encode_punch_packet,
        validate_punch_metadata, wire_len_bounds,
    },
    socket::{AddrFamily, BoundSocket, SocketKind, unmap_addr},
};

pub const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PUNCH_INTERVAL: Duration = Duration::from_millis(100);

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

/// Punch configuration. Zero timeout/interval select the upstream defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct PunchConfig {
    pub timeout: Duration,
    pub interval: Duration,
    pub family: AddrFamily,
}

impl PunchConfig {
    fn effective(&self) -> (Duration, Duration) {
        let timeout = if self.timeout.is_zero() {
            DEFAULT_PUNCH_TIMEOUT
        } else {
            self.timeout
        };
        let interval = if self.interval.is_zero() {
            DEFAULT_PUNCH_INTERVAL
        } else {
            self.interval
        };
        (timeout, interval)
    }
}

/// Result of a successful punch: the peer address and the packet that proved
/// reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchResult {
    pub peer_addr: SocketAddr,
    pub packet: PunchPacket,
}

/// Client-side UDP hole punching.
///
/// Sends hello packets to all candidate peer addresses every `interval` until
/// a valid packet with the expected metadata arrives. Hello packets are
/// acknowledged once. The caller must not concurrently read from `socket`.
pub(crate) async fn punch(
    socket: &BoundSocket,
    local_addrs: &[SocketAddr],
    peer_addrs: &[SocketAddr],
    meta: &PunchMetadata,
    config: PunchConfig,
) -> Result<PunchResult, PunchError> {
    validate_punch_metadata(meta)?;
    let (timeout, interval) = config.effective();
    let family = effective_family(config.family, socket.kind());
    let candidates = candidate_punch_addrs(local_addrs, peer_addrs, family);
    if candidates.is_empty() {
        return Err(PunchError::InvalidConfig(
            "no compatible peer addresses".into(),
        ));
    }

    let deadline = Instant::now() + timeout;
    let mut next_send = Instant::now();
    let mut buf = vec![0u8; wire_len_bounds().1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(PunchError::Timeout);
        }
        if now >= next_send {
            for addr in &candidates {
                send_punch_packet_bound(socket, *addr, meta, PunchPacketType::Hello).await;
            }
            next_send = now + interval;
        }
        let wake = next_send.min(deadline);
        tokio::select! {
            _ = sleep_until(wake) => {}
            received = socket.recv_from(&mut buf) => {
                let (n, from) = received.map_err(PunchError::Io)?;
                let from = unmap_addr(from);
                let Ok(packet) = decode_punch_packet(&buf[..n], meta) else {
                    continue;
                };
                if packet.packet_type == PunchPacketType::Hello {
                    send_punch_packet_bound(socket, from, meta, PunchPacketType::Ack).await;
                }
                return Ok(PunchResult { peer_addr: from, packet });
            }
        }
    }
}

/// Server-side punch responder.
///
/// Runs alongside QUIC on the server socket: the demultiplexer routes matching
/// punch packets to the attempt registered by [`ServerPuncher::respond`].
pub struct ServerPuncher {
    conn: Arc<PunchPacketConn>,
    attempts: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<PunchPacketEvent>>>>,
    dispatcher: JoinHandle<()>,
}

impl std::fmt::Debug for ServerPuncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerPuncher")
            .field(
                "attempts",
                &self.attempts.lock().map(|m| m.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for ServerPuncher {
    fn drop(&mut self) {
        self.dispatcher.abort();
    }
}

impl ServerPuncher {
    /// Create a puncher that consumes punch events from `events` (the receiver
    /// returned by [`PunchPacketConn::new`]).
    pub fn new(
        conn: Arc<PunchPacketConn>,
        mut events: mpsc::UnboundedReceiver<PunchPacketEvent>,
    ) -> Arc<Self> {
        let attempts: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<PunchPacketEvent>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let dispatch_attempts = attempts.clone();
        let dispatcher = tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                let tx = dispatch_attempts
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&ev.attempt_id).cloned());
                if let Some(tx) = tx {
                    let _ = tx.send(ev);
                }
            }
        });
        Arc::new(Self {
            conn,
            attempts,
            dispatcher,
        })
    }

    fn add_attempt(
        &self,
        id: &str,
        meta: &PunchMetadata,
    ) -> Result<mpsc::UnboundedReceiver<PunchPacketEvent>, PunchError> {
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut map = self
                .attempts
                .lock()
                .map_err(|_| PunchError::InvalidAttempt("attempts lock poisoned".into()))?;
            if map.contains_key(id) {
                return Err(PunchError::InvalidAttempt("duplicate id".into()));
            }
            map.insert(id.to_string(), tx);
        }
        if let Err(err) = self.conn.add_attempt(id, meta) {
            if let Ok(mut map) = self.attempts.lock() {
                map.remove(id);
            }
            return Err(err);
        }
        Ok(rx)
    }

    fn remove_attempt(&self, id: &str) {
        self.conn.remove_attempt(id);
        if let Ok(mut map) = self.attempts.lock() {
            map.remove(id);
        }
    }

    /// Run the server side of a punch attempt.
    ///
    /// Sends hello packets to the peer candidates, acknowledges inbound hellos,
    /// and returns as soon as a valid punch packet arrives. Times out with
    /// [`PunchError::Timeout`] otherwise.
    pub async fn respond(
        &self,
        attempt_id: &str,
        local_addrs: &[SocketAddr],
        peer_addrs: &[SocketAddr],
        meta: &PunchMetadata,
        config: PunchConfig,
    ) -> Result<PunchResult, PunchError> {
        if attempt_id.is_empty() {
            return Err(PunchError::InvalidAttempt("id is required".into()));
        }
        validate_punch_metadata(meta)?;
        let (timeout, interval) = config.effective();
        let family = effective_family(config.family, self.conn.kind());
        let candidates = candidate_punch_addrs(local_addrs, peer_addrs, family);
        if candidates.is_empty() {
            return Err(PunchError::InvalidConfig(
                "no compatible peer addresses".into(),
            ));
        }

        let mut events = self.add_attempt(attempt_id, meta)?;
        let result = self
            .respond_loop(&mut events, &candidates, meta, timeout, interval)
            .await;
        self.remove_attempt(attempt_id);
        result
    }

    async fn respond_loop(
        &self,
        events: &mut mpsc::UnboundedReceiver<PunchPacketEvent>,
        candidates: &[SocketAddr],
        meta: &PunchMetadata,
        timeout: Duration,
        interval: Duration,
    ) -> Result<PunchResult, PunchError> {
        let deadline = Instant::now() + timeout;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick fires immediately; send the initial round explicitly
        // and consume that tick so subsequent rounds follow the interval.
        send_hellos_conn(&self.conn, candidates, meta).await;
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = sleep_until(deadline) => return Err(PunchError::Timeout),
                _ = ticker.tick() => {
                    send_hellos_conn(&self.conn, candidates, meta).await;
                }
                ev = events.recv() => {
                    let Some(ev) = ev else {
                        return Err(PunchError::InvalidAttempt(
                            "puncher dispatcher stopped".into(),
                        ));
                    };
                    if ev.packet.packet_type == PunchPacketType::Hello {
                        send_punch_packet_conn(&self.conn, ev.from, meta, PunchPacketType::Ack).await;
                    }
                    return Ok(PunchResult {
                        peer_addr: ev.from,
                        packet: ev.packet,
                    });
                }
            }
        }
    }
}

async fn send_hellos_conn(
    conn: &Arc<PunchPacketConn>,
    candidates: &[SocketAddr],
    meta: &PunchMetadata,
) {
    for addr in candidates {
        send_punch_packet_conn(conn, *addr, meta, PunchPacketType::Hello).await;
    }
}

async fn send_punch_packet_conn(
    conn: &Arc<PunchPacketConn>,
    addr: SocketAddr,
    meta: &PunchMetadata,
    packet_type: PunchPacketType,
) {
    if let Ok(packet) = encode_punch_packet(packet_type, meta) {
        let _ = conn.send_raw(&packet, addr).await;
    }
}

async fn send_punch_packet_bound(
    socket: &BoundSocket,
    addr: SocketAddr,
    meta: &PunchMetadata,
    packet_type: PunchPacketType,
) {
    if let Ok(packet) = encode_punch_packet(packet_type, meta) {
        let _ = socket.send_to(&packet, addr).await;
    }
}

fn effective_family(family: AddrFamily, kind: SocketKind) -> AddrFamily {
    match family {
        AddrFamily::Any => match kind {
            SocketKind::V4 => AddrFamily::V4,
            SocketKind::V6Only => AddrFamily::V6,
            SocketKind::Dual => AddrFamily::Any,
        },
        other => other,
    }
}

/// Select peer punch candidates: filter by family, deduplicate, expand
/// predictable symmetric-NAT port groups on IPv4, and sort by textual address.
pub fn candidate_punch_addrs(
    local_addrs: &[SocketAddr],
    peer_addrs: &[SocketAddr],
    family: AddrFamily,
) -> Vec<SocketAddr> {
    let families = punch_families(local_addrs, family);
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for addr in peer_addrs {
        let addr = unmap_addr(*addr);
        if addr.port() == 0 || !families.allows(addr.ip()) {
            continue;
        }
        if seen.insert(addr) {
            candidates.push(addr);
        }
    }
    expand_symmetric_nat_candidates(&mut candidates, &mut seen);
    candidates.sort_by_key(|a| a.to_string());
    candidates
}

fn expand_symmetric_nat_candidates(
    candidates: &mut Vec<SocketAddr>,
    seen: &mut HashSet<SocketAddr>,
) {
    let mut ports_by_ip: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for addr in candidates.iter() {
        if let SocketAddr::V4(v4) = addr {
            ports_by_ip.entry(*v4.ip()).or_default().push(v4.port());
        }
    }
    let mut groups: Vec<(Ipv4Addr, Vec<u16>)> = ports_by_ip.into_iter().collect();
    groups.sort_by_key(|(ip, _)| *ip);
    for (ip, mut ports) in groups {
        ports.sort_unstable();
        ports.dedup();
        if !predictable_port_group(&ports) {
            continue;
        }
        let start = u32::from(ports[0]);
        let end =
            (u32::from(*ports.last().unwrap()) + u32::from(SYMMETRIC_NAT_EXTRA_PORTS)).min(65535);
        let mut added = 0;
        let mut port = start;
        while port <= end && added < SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
            let addr = SocketAddr::new(IpAddr::V4(ip), port as u16);
            if seen.insert(addr) {
                candidates.push(addr);
                added += 1;
            }
            port += 1;
        }
    }
}

fn predictable_port_group(ports: &[u16]) -> bool {
    if ports.len() < 2 {
        return false;
    }
    ports
        .windows(2)
        .all(|pair| pair[1] - pair[0] <= SYMMETRIC_NAT_PORT_GAP)
}

struct FamilySet {
    v4: bool,
    v6: bool,
}

impl FamilySet {
    fn allows(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(self.v6, |_| self.v4),
        }
    }
}

fn punch_families(local_addrs: &[SocketAddr], family: AddrFamily) -> FamilySet {
    match family {
        AddrFamily::V4 => FamilySet {
            v4: true,
            v6: false,
        },
        AddrFamily::V6 => FamilySet {
            v4: false,
            v6: true,
        },
        AddrFamily::Any => {
            let mut set = FamilySet {
                v4: false,
                v6: false,
            };
            for addr in local_addrs {
                match unmap_addr(*addr).ip() {
                    IpAddr::V4(_) => set.v4 = true,
                    IpAddr::V6(_) => set.v6 = true,
                }
            }
            if !set.v4 && !set.v6 {
                set.v4 = true;
                set.v6 = true;
            }
            set
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Sockopts;
    use crate::realm::{conn::PunchPacketConn, socket::AddrFamily};
    use quinn::AsyncUdpSocket;
    use std::io::IoSliceMut;
    use tokio::net::UdpSocket;

    fn test_meta() -> PunchMetadata {
        PunchMetadata {
            nonce: "00112233445566778899aabbccddeeff".into(),
            obfs: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        }
    }

    fn listen_v4() -> BoundSocket {
        BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap()
    }

    fn addr_of(socket: &BoundSocket) -> SocketAddr {
        let addr = socket.local_addr().unwrap();
        match addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                v4.port(),
            ),
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                v6.port(),
            ),
            other => other,
        }
    }

    #[tokio::test]
    async fn punch_between_two_peers() {
        let meta = test_meta();
        let a = listen_v4();
        let b = listen_v4();
        let a_addr = addr_of(&a);
        let b_addr = addr_of(&b);
        let a_addrs = [a_addr];
        let b_addrs = [b_addr];
        let config = PunchConfig {
            timeout: Duration::from_secs(1),
            interval: Duration::from_millis(10),
            family: AddrFamily::V4,
        };
        let (ra, rb) = tokio::join!(
            punch(&a, &a_addrs, &b_addrs, &meta, config),
            punch(&b, &b_addrs, &a_addrs, &meta, config)
        );
        let ra = ra.unwrap();
        let rb = rb.unwrap();
        assert_eq!(ra.peer_addr, b_addr);
        assert_eq!(rb.peer_addr, a_addr);
        assert!(matches!(
            ra.packet.packet_type,
            PunchPacketType::Hello | PunchPacketType::Ack
        ));
        assert!(matches!(
            rb.packet.packet_type,
            PunchPacketType::Hello | PunchPacketType::Ack
        ));
    }

    #[tokio::test]
    async fn punch_returns_on_ack() {
        let meta = test_meta();
        let client = listen_v4();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let client_addr = addr_of(&client);
        let responder_meta = meta.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            let packet = decode_punch_packet(&buf[..n], &responder_meta).unwrap();
            assert_eq!(packet.packet_type, PunchPacketType::Hello);
            let ack = encode_punch_packet(PunchPacketType::Ack, &responder_meta).unwrap();
            peer.send_to(&ack, from).await.unwrap();
        });
        let result = punch(
            &client,
            &[client_addr],
            &[peer_addr],
            &meta,
            PunchConfig {
                timeout: Duration::from_secs(1),
                interval: Duration::from_millis(10),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap();
        assert_eq!(result.peer_addr, peer_addr);
        assert_eq!(result.packet.packet_type, PunchPacketType::Ack);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn punch_times_out() {
        let meta = test_meta();
        let client = listen_v4();
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let err = punch(
            &client,
            &[addr_of(&client)],
            &[dead.local_addr().unwrap()],
            &meta,
            PunchConfig {
                timeout: Duration::from_millis(60),
                interval: Duration::from_millis(10),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap_err();
        assert!(err.is_timeout(), "{err:?}");
    }

    #[tokio::test]
    async fn punch_rejects_bad_metadata() {
        let client = listen_v4();
        let peer = listen_v4();
        let err = punch(
            &client,
            &[addr_of(&client)],
            &[addr_of(&peer)],
            &PunchMetadata {
                nonce: "not-hex".into(),
                obfs: test_meta().obfs,
            },
            PunchConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PunchError::InvalidPacket(_)), "{err:?}");
    }

    #[tokio::test]
    async fn punch_ignores_wrong_metadata() {
        let meta = test_meta();
        let client = listen_v4();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong = PunchMetadata {
            nonce: "ffffffffffffffffffffffffffffffff".into(),
            ..meta.clone()
        };
        let packet = encode_punch_packet(PunchPacketType::Ack, &wrong).unwrap();
        let client_addr = addr_of(&client);
        let peer_addr = peer.local_addr().unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = peer.send_to(&packet, client_addr).await;
            // Keep the socket open while `punch` is still probing. If the peer
            // closes first, Windows surfaces the resulting ICMP port-unreachable
            // as WSAECONNRESET instead of a timeout.
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let err = punch(
            &client,
            &[client_addr],
            &[peer_addr],
            &meta,
            PunchConfig {
                timeout: Duration::from_millis(80),
                interval: Duration::from_millis(10),
                family: AddrFamily::V4,
            },
        )
        .await
        .unwrap_err();
        assert!(err.is_timeout(), "{err:?}");
    }

    #[test]
    fn candidate_filters_by_family() {
        let local = vec!["192.0.2.10:1234".parse().unwrap()];
        let peer = vec![
            "[2001:db8::1]:4433".parse().unwrap(),
            "198.51.100.20:4433".parse().unwrap(),
            "198.51.100.20:4433".parse().unwrap(),
        ];
        let candidates = candidate_punch_addrs(&local, &peer, AddrFamily::Any);
        assert_eq!(candidates, vec!["198.51.100.20:4433".parse().unwrap()]);
    }

    #[test]
    fn candidate_explicit_family_is_authoritative() {
        let local = vec![
            "192.0.2.10:1234".parse().unwrap(),
            "[2001:db8::10]:1234".parse().unwrap(),
        ];
        let peer = vec![
            "198.51.100.20:4433".parse().unwrap(),
            "[2001:db8::1]:4433".parse().unwrap(),
        ];
        assert_eq!(
            candidate_punch_addrs(&local, &peer, AddrFamily::V4),
            vec!["198.51.100.20:4433".parse().unwrap()]
        );
        assert_eq!(
            candidate_punch_addrs(&local, &peer, AddrFamily::V6),
            vec!["[2001:db8::1]:4433".parse().unwrap()]
        );
    }

    #[test]
    fn candidate_expands_predictable_ipv4_ports() {
        let local = vec!["192.0.2.10:1234".parse().unwrap()];
        let peer = vec![
            "198.51.100.20:40000".parse().unwrap(),
            "198.51.100.20:40003".parse().unwrap(),
        ];
        let candidates = candidate_punch_addrs(&local, &peer, AddrFamily::Any);
        let expected: Vec<SocketAddr> = (40000..=40007)
            .map(|p| format!("198.51.100.20:{p}").parse().unwrap())
            .collect();
        assert_eq!(candidates, expected);
    }

    #[test]
    fn candidate_does_not_expand_large_gaps() {
        let local = vec!["192.0.2.10:1234".parse().unwrap()];
        let peer = vec![
            "198.51.100.20:40000".parse().unwrap(),
            "198.51.100.20:40010".parse().unwrap(),
        ];
        assert_eq!(candidate_punch_addrs(&local, &peer, AddrFamily::Any), peer);
    }

    #[test]
    fn candidate_does_not_expand_ipv6() {
        let local = vec!["[2001:db8::10]:1234".parse().unwrap()];
        let peer = vec![
            "[2001:db8::20]:40000".parse().unwrap(),
            "[2001:db8::20]:40001".parse().unwrap(),
        ];
        assert_eq!(candidate_punch_addrs(&local, &peer, AddrFamily::Any), peer);
    }

    #[test]
    fn candidate_expansion_handles_port_bounds() {
        let local = vec!["192.0.2.10:1234".parse().unwrap()];
        let peer = vec![
            "198.51.100.20:65534".parse().unwrap(),
            "198.51.100.20:65535".parse().unwrap(),
        ];
        assert_eq!(candidate_punch_addrs(&local, &peer, AddrFamily::Any), peer);
    }

    // --- ServerPuncher tests ---

    struct ServerHarness {
        peer: UdpSocket,
        server_addr: SocketAddr,
        puncher: Arc<ServerPuncher>,
        pump: JoinHandle<()>,
    }

    impl Drop for ServerHarness {
        fn drop(&mut self) {
            self.pump.abort();
        }
    }

    async fn server_harness() -> ServerHarness {
        let bound = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let kind = bound.kind();
        let server_addr = addr_of(&bound);
        let socket = bound.into_quinn().unwrap();
        let (conn, events) = PunchPacketConn::new(socket, kind);
        let puncher = ServerPuncher::new(conn.clone(), events);
        let pump = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut metas = [quinn::udp::RecvMeta::default()];
            loop {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                match std::future::poll_fn(|cx| conn.poll_recv(cx, &mut bufs, &mut metas)).await {
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        });
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ServerHarness {
            peer,
            server_addr,
            puncher,
            pump,
        }
    }

    async fn read_punch_packet(
        peer: &UdpSocket,
        meta: &PunchMetadata,
        want: PunchPacketType,
    ) -> PunchPacket {
        let mut buf = [0u8; 2048];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let (n, _) = tokio::time::timeout_at(deadline, peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if let Ok(packet) = decode_punch_packet(&buf[..n], meta)
                && packet.packet_type == want
            {
                return packet;
            }
        }
    }

    #[tokio::test]
    async fn server_puncher_responds_to_hello() {
        let meta = test_meta();
        let h = server_harness().await;
        let client_addr = h.peer.local_addr().unwrap();
        let server_addr = h.server_addr;
        let puncher = h.puncher.clone();
        let responder_meta = meta.clone();
        let handle = tokio::spawn(async move {
            puncher
                .respond(
                    "attempt-1",
                    &[server_addr],
                    &[client_addr],
                    &responder_meta,
                    PunchConfig {
                        timeout: Duration::from_millis(500),
                        interval: Duration::from_millis(10),
                        family: AddrFamily::V4,
                    },
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let hello = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        h.peer.send_to(&hello, server_addr).await.unwrap();
        let ack = read_punch_packet(&h.peer, &meta, PunchPacketType::Ack).await;
        assert_eq!(ack.packet_type, PunchPacketType::Ack);
        let result = handle.await.unwrap().unwrap();
        assert_eq!(result.peer_addr, client_addr);
        assert_eq!(result.packet.packet_type, PunchPacketType::Hello);
    }

    #[tokio::test]
    async fn server_puncher_sends_hello_and_sees_ack() {
        let meta = test_meta();
        let h = server_harness().await;
        let client_addr = h.peer.local_addr().unwrap();
        let server_addr = h.server_addr;
        let puncher = h.puncher.clone();
        let responder_meta = meta.clone();
        let handle = tokio::spawn(async move {
            puncher
                .respond(
                    "attempt-1",
                    &[server_addr],
                    &[client_addr],
                    &responder_meta,
                    PunchConfig {
                        timeout: Duration::from_millis(500),
                        interval: Duration::from_millis(10),
                        family: AddrFamily::V4,
                    },
                )
                .await
        });
        let hello = read_punch_packet(&h.peer, &meta, PunchPacketType::Hello).await;
        assert_eq!(hello.packet_type, PunchPacketType::Hello);
        let ack = encode_punch_packet(PunchPacketType::Ack, &meta).unwrap();
        h.peer.send_to(&ack, server_addr).await.unwrap();
        let result = handle.await.unwrap().unwrap();
        assert_eq!(result.peer_addr, client_addr);
        assert_eq!(result.packet.packet_type, PunchPacketType::Ack);
    }

    #[tokio::test]
    async fn server_puncher_times_out() {
        let meta = test_meta();
        let h = server_harness().await;
        let client_addr = h.peer.local_addr().unwrap();
        let err = h
            .puncher
            .respond(
                "attempt-1",
                &[h.server_addr],
                &[client_addr],
                &meta,
                PunchConfig {
                    timeout: Duration::from_millis(40),
                    interval: Duration::from_millis(10),
                    family: AddrFamily::V4,
                },
            )
            .await
            .unwrap_err();
        assert!(err.is_timeout(), "{err:?}");
    }

    #[tokio::test]
    async fn server_puncher_concurrent_attempts() {
        let h = server_harness().await;
        let meta_a = test_meta();
        let meta_b = PunchMetadata {
            nonce: "11112233445566778899aabbccddeeff".into(),
            obfs: "11112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        };
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = peer_a.local_addr().unwrap();
        let addr_b = peer_b.local_addr().unwrap();
        let server_addr = h.server_addr;
        let puncher = h.puncher.clone();
        let puncher_b = puncher.clone();
        let meta_a2 = meta_a.clone();
        let meta_b2 = meta_b.clone();
        let task_a = tokio::spawn(async move {
            puncher
                .respond(
                    "attempt-a",
                    &[server_addr],
                    &[addr_a],
                    &meta_a2,
                    PunchConfig {
                        timeout: Duration::from_millis(500),
                        interval: Duration::from_millis(10),
                        family: AddrFamily::V4,
                    },
                )
                .await
        });
        let task_b = tokio::spawn(async move {
            puncher_b
                .respond(
                    "attempt-b",
                    &[server_addr],
                    &[addr_b],
                    &meta_b2,
                    PunchConfig {
                        timeout: Duration::from_millis(500),
                        interval: Duration::from_millis(10),
                        family: AddrFamily::V4,
                    },
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let hello_a = encode_punch_packet(PunchPacketType::Hello, &meta_a).unwrap();
        let hello_b = encode_punch_packet(PunchPacketType::Hello, &meta_b).unwrap();
        peer_a.send_to(&hello_a, server_addr).await.unwrap();
        peer_b.send_to(&hello_b, server_addr).await.unwrap();
        read_punch_packet(&peer_a, &meta_a, PunchPacketType::Ack).await;
        read_punch_packet(&peer_b, &meta_b, PunchPacketType::Ack).await;
        let res_a = task_a.await.unwrap().unwrap();
        let res_b = task_b.await.unwrap().unwrap();
        assert_eq!(res_a.peer_addr, addr_a);
        assert_eq!(res_b.peer_addr, addr_b);
    }

    #[tokio::test]
    async fn server_puncher_rejects_duplicate_attempt() {
        let meta = test_meta();
        let h = server_harness().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _rx = h.puncher.add_attempt("attempt-1", &meta).unwrap();
        let err = h
            .puncher
            .respond(
                "attempt-1",
                &[h.server_addr],
                &[peer.local_addr().unwrap()],
                &meta,
                PunchConfig {
                    timeout: Duration::from_millis(10),
                    interval: Duration::from_millis(10),
                    family: AddrFamily::V4,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PunchError::InvalidAttempt(_)), "{err:?}");
        h.puncher.remove_attempt("attempt-1");
    }
}
