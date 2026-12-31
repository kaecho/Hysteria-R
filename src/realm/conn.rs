//! Packet demultiplexer that sits between the raw UDP socket and QUIC on the
//! realm server side.
//!
//! All inbound datagrams pass through [`PunchPacketConn::poll_recv`]. Valid
//! STUN binding responses and registered punch packets are intercepted and
//! delivered through event channels; everything else is passed through to
//! Quinn unchanged.

use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::sync::{broadcast, mpsc};

use super::{
    error::PunchError,
    punch::{PunchMetadata, PunchPacket, decode_punch_packet, validate_punch_metadata},
    socket::{SocketKind, unmap_addr, unmap_ip},
    stun::{StunBindingResponse, parse_binding_response},
};

const DEFAULT_EVENT_BUFFER: usize = 64;

/// Event emitted when a registered punch packet is intercepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchPacketEvent {
    pub attempt_id: String,
    pub from: SocketAddr,
    pub packet: PunchPacket,
}

/// Event emitted when a STUN binding response is intercepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunPacketEvent {
    pub transaction_id: [u8; 12],
    pub mapped: SocketAddr,
    pub from: SocketAddr,
}

/// A [`AsyncUdpSocket`] wrapper that demultiplexes STUN and punch traffic from
/// QUIC datagrams.
pub struct PunchPacketConn {
    inner: Arc<dyn AsyncUdpSocket>,
    kind: SocketKind,
    attempts: RwLock<HashMap<String, PunchMetadata>>,
    punch_tx: mpsc::UnboundedSender<PunchPacketEvent>,
    stun_tx: broadcast::Sender<StunPacketEvent>,
}

impl fmt::Debug for PunchPacketConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PunchPacketConn")
            .field("kind", &self.kind)
            .field(
                "attempts",
                &self.attempts.read().map(|a| a.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl PunchPacketConn {
    /// Wrap an existing Quinn socket. Returns the wrapper and the receiver for
    /// punch events.
    pub(crate) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        kind: SocketKind,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<PunchPacketEvent>) {
        let (punch_tx, punch_rx) = mpsc::unbounded_channel();
        let (stun_tx, _) = broadcast::channel(DEFAULT_EVENT_BUFFER);
        let conn = Arc::new(Self {
            inner,
            kind,
            attempts: RwLock::new(HashMap::new()),
            punch_tx,
            stun_tx,
        });
        (conn, punch_rx)
    }

    pub(crate) fn kind(&self) -> SocketKind {
        self.kind
    }

    /// Subscribe to STUN response events. Each caller receives its own copy of
    /// every event emitted after subscribing.
    pub fn subscribe_stun(&self) -> broadcast::Receiver<StunPacketEvent> {
        self.stun_tx.subscribe()
    }

    /// Register a punch attempt so packets matching its metadata are
    /// intercepted for the given id.
    pub fn add_attempt(&self, id: &str, meta: &PunchMetadata) -> Result<(), PunchError> {
        if id.is_empty() {
            return Err(PunchError::InvalidAttempt("id is required".into()));
        }
        validate_punch_metadata(meta)?;
        self.attempts
            .write()
            .map_err(|_| PunchError::InvalidAttempt("attempts lock poisoned".into()))?
            .insert(id.to_string(), meta.clone());
        Ok(())
    }

    /// Stop intercepting packets for the given attempt id.
    pub fn remove_attempt(&self, id: &str) {
        if let Ok(mut attempts) = self.attempts.write() {
            attempts.remove(id);
        }
    }

    /// Send a raw datagram outside Quinn's state machine (STUN refreshes and
    /// punch packets on the server side).
    pub async fn send_raw(&self, data: &[u8], dest: SocketAddr) -> io::Result<()> {
        super::socket::send_raw(&self.inner, data, dest).await
    }

    fn intercept(&self, packet: &[u8], from: SocketAddr) -> bool {
        if let Ok(StunBindingResponse {
            transaction_id,
            mapped,
        }) = parse_binding_response(packet)
        {
            let _ = self.stun_tx.send(StunPacketEvent {
                transaction_id,
                mapped,
                from,
            });
            return true;
        }
        let Ok(attempts) = self.attempts.read() else {
            return false;
        };
        for (id, meta) in attempts.iter() {
            if let Ok(punch) = decode_punch_packet(packet, meta) {
                let _ = self.punch_tx.send(PunchPacketEvent {
                    attempt_id: id.clone(),
                    from,
                    packet: punch,
                });
                return true;
            }
        }
        false
    }
}

struct OutputGroup {
    src_buf: usize,
    len: usize,
    stride: usize,
    addr: SocketAddr,
    ecn: Option<quinn::udp::EcnCodepoint>,
    dst_ip: Option<std::net::IpAddr>,
}

impl AsyncUdpSocket for PunchPacketConn {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let n = n.min(bufs.len()).min(meta.len());
        crate::realm::realm_debug!("demux poll_recv n={} first={:?}", n, meta.first());
        let mut groups: Vec<OutputGroup> = Vec::with_capacity(n);
        for i in 0..n {
            let m = meta[i];
            if m.len == 0 || m.len > bufs[i].len() {
                continue;
            }
            let stride = if m.stride == 0 { m.len } else { m.stride };
            let addr = unmap_addr(m.addr);
            let mut start = 0;
            let mut write = 0;
            let mut first_len: Option<usize> = None;
            while start < m.len {
                let end = (start + stride).min(m.len);
                if !self.intercept(&bufs[i][start..end], addr) {
                    if write != start {
                        bufs[i].copy_within(start..end, write);
                    }
                    if first_len.is_none() {
                        first_len = Some(end - start);
                    }
                    write += end - start;
                }
                start = end;
            }
            if let Some(first) = first_len {
                groups.push(OutputGroup {
                    src_buf: i,
                    len: write,
                    stride: first,
                    addr,
                    ecn: m.ecn,
                    dst_ip: m.dst_ip.map(unmap_ip),
                });
            }
        }
        let count = groups.len();
        crate::realm::realm_debug!("demux passthrough count={count}");
        for (out, group) in groups.into_iter().enumerate() {
            if group.src_buf != out {
                // Output indices are always <= input indices because only whole
                // buffers can be dropped.
                let (left, right) = bufs.split_at_mut(group.src_buf);
                left[out][..group.len].copy_from_slice(&right[0][..group.len]);
            }
            meta[out] = RecvMeta {
                addr: group.addr,
                len: group.len,
                stride: group.stride,
                ecn: group.ecn,
                dst_ip: group.dst_ip,
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Sockopts;
    use crate::realm::{
        punch::{PunchPacketType, encode_punch_packet, new_punch_metadata},
        socket::{AddrFamily, BoundSocket},
        stun::build_binding_response,
    };
    use std::time::Duration;
    use tokio::net::UdpSocket;

    /// `BoundSocket` binds wildcard addresses; sending to 0.0.0.0/:: fails on
    /// some platforms (macOS returns EHOSTUNREACH), so tests target loopback.
    fn loopback_addr(addr: SocketAddr) -> SocketAddr {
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

    struct Harness {
        peer: UdpSocket,
        demux: Arc<PunchPacketConn>,
        punch_rx: mpsc::UnboundedReceiver<PunchPacketEvent>,
        stun_rx: broadcast::Receiver<StunPacketEvent>,
        _keepalive: tokio::task::JoinHandle<()>,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self._keepalive.abort();
        }
    }

    async fn harness() -> Harness {
        let bound = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let kind = bound.kind();
        let local = loopback_addr(bound.local_addr().unwrap());
        let socket = bound.into_quinn().unwrap();
        let (demux, punch_rx) = PunchPacketConn::new(socket, kind);
        let stun_rx = demux.subscribe_stun();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = peer.connect(local).await;
        let pump_demux = demux.clone();
        let keepalive = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut metas = [RecvMeta::default()];
            loop {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let ready =
                    std::future::poll_fn(|cx| pump_demux.poll_recv(cx, &mut bufs, &mut metas))
                        .await;
                match ready {
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        });
        Harness {
            peer,
            demux,
            punch_rx,
            stun_rx,
            _keepalive: keepalive,
        }
    }

    #[tokio::test]
    async fn passes_through_non_punch_packets() {
        let mut h = harness().await;
        h.peer.send(b"not a punch packet").await.unwrap();
        // The pump task is consuming packets; verify it did not produce events.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(h.punch_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn intercepts_registered_punch_packets() {
        let mut h = harness().await;
        let meta = new_punch_metadata().unwrap();
        h.demux.add_attempt("attempt-1", &meta).unwrap();
        let packet = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        h.peer.send(&packet).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(1), h.punch_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.attempt_id, "attempt-1");
        assert_eq!(ev.packet.packet_type, PunchPacketType::Hello);
        assert_eq!(ev.from, h.peer.local_addr().unwrap());
    }

    #[tokio::test]
    async fn remove_attempt_stops_interception() {
        let mut h = harness().await;
        let meta = new_punch_metadata().unwrap();
        h.demux.add_attempt("attempt-1", &meta).unwrap();
        h.demux.remove_attempt("attempt-1");
        let packet = encode_punch_packet(PunchPacketType::Ack, &meta).unwrap();
        h.peer.send(&packet).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(h.punch_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn rejects_bad_attempts() {
        let h = harness().await;
        assert!(matches!(
            h.demux.add_attempt("", &new_punch_metadata().unwrap()),
            Err(PunchError::InvalidAttempt(_))
        ));
        let bad = PunchMetadata {
            nonce: "not-hex".into(),
            obfs: new_punch_metadata().unwrap().obfs,
        };
        assert!(matches!(
            h.demux.add_attempt("attempt-1", &bad),
            Err(PunchError::InvalidPacket(_))
        ));
    }

    #[tokio::test]
    async fn intercepts_stun_packets() {
        let mut h = harness().await;
        let txid = [9u8; 12];
        let mapped: SocketAddr = "203.0.113.10:4433".parse().unwrap();
        let response = build_binding_response(txid, mapped);
        h.peer.send(&response).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(1), h.stun_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.transaction_id, txid);
        assert_eq!(ev.mapped, mapped);
    }

    #[tokio::test]
    async fn send_raw_reaches_peer() {
        let h = harness().await;
        let peer_addr = h.peer.local_addr().unwrap();
        // The peer is connected; read on it after send_raw.
        h.demux.send_raw(b"raw-bytes", peer_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(1), h.peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"raw-bytes");
    }

    #[tokio::test]
    async fn payload_passes_through_and_is_not_confused_with_punch() {
        let bound = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let kind = bound.kind();
        let local = loopback_addr(bound.local_addr().unwrap());
        let socket = bound.into_quinn().unwrap();
        let (demux, _punch_rx) = PunchPacketConn::new(socket, kind);
        let meta = new_punch_metadata().unwrap();
        demux.add_attempt("attempt-1", &meta).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let punch = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
        peer.send_to(&punch, local).await.unwrap();
        peer.send_to(b"quic packet", local).await.unwrap();

        let mut payloads = Vec::new();
        let mut buf = [0u8; 2048];
        let mut metas = [RecvMeta::default()];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while payloads.is_empty() {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            let n = tokio::time::timeout_at(
                deadline,
                std::future::poll_fn(|cx| demux.poll_recv(cx, &mut bufs, &mut metas)),
            )
            .await
            .unwrap()
            .unwrap();
            for m in metas.iter().take(n) {
                let mut data = &buf[..m.len];
                while !data.is_empty() {
                    let chunk = &data[..m.stride.min(data.len())];
                    payloads.push(chunk.to_vec());
                    data = &data[chunk.len()..];
                }
            }
        }
        assert_eq!(payloads, vec![b"quic packet".to_vec()]);
    }
}
