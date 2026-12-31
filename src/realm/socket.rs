//! UDP socket helpers shared by STUN discovery, hole punching and QUIC handoff.
//!
//! Realm sockets are bound before STUN discovery so the discovered external
//! address corresponds to the exact socket later handed to QUIC. On dual-stack
//! sockets (`ipMode: dual`, the default) IPv4 peers are addressed through
//! IPv4-mapped IPv6 addresses, matching Go's `net` package behaviour.

use std::{
    fmt, io,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::Sockopts;

/// Address family selection for realm sockets and STUN/punch candidates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddrFamily {
    /// Use a dual-stack socket when available, otherwise IPv4.
    #[default]
    Any,
    V4,
    V6,
}

impl AddrFamily {
    /// Parse the `realm.ipMode` configuration value.
    pub fn parse(mode: &str) -> Result<Self, String> {
        match mode.trim().to_ascii_lowercase().as_str() {
            "" | "dual" => Ok(Self::Any),
            "v4" => Ok(Self::V4),
            "v6" => Ok(Self::V6),
            other => Err(format!(
                "invalid ipMode {other:?} (expected v4, v6, or dual)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketKind {
    V4,
    V6Only,
    Dual,
}

impl SocketKind {
    pub(crate) fn allows(self, addr: &SocketAddr) -> bool {
        match self {
            Self::V4 => addr.is_ipv4(),
            Self::V6Only => matches!(addr.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none()),
            Self::Dual => true,
        }
    }
}

/// Convert an IPv4-mapped IPv6 address back to IPv4.
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Convert an IPv4-mapped IPv6 socket address back to IPv4.
pub fn unmap_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn map_dest(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        v6 => v6,
    }
}

fn map_src_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        v6 => v6,
    }
}

fn bind_std(domain: Domain, addr: SocketAddr, only_v6: bool) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Windows defaults IPv6 sockets to IPV6_V6ONLY=1, so explicitly set the
    // flag for both dual-stack (false) and v6-only (true) sockets.
    if matches!(addr, SocketAddr::V6(_)) {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// A UDP socket bound in the requested family, before QUIC handoff.
#[derive(Debug)]
pub(crate) struct BoundSocket {
    socket: Arc<tokio::net::UdpSocket>,
    kind: SocketKind,
}

impl BoundSocket {
    /// Bind a non-blocking UDP socket in the requested family and port, applying
    /// the configured client socket options.
    pub(crate) fn bind(family: AddrFamily, port: u16, sockopts: &Sockopts) -> io::Result<Self> {
        let (std, kind) = match family {
            AddrFamily::V4 => (
                bind_std(
                    Domain::IPV4,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    false,
                )?,
                SocketKind::V4,
            ),
            AddrFamily::V6 => (
                bind_std(
                    Domain::IPV6,
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
                    true,
                )?,
                SocketKind::V6Only,
            ),
            AddrFamily::Any => match bind_std(
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
                false,
            ) {
                Ok(std) => (std, SocketKind::Dual),
                Err(_) => (
                    bind_std(
                        Domain::IPV4,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                        false,
                    )?,
                    SocketKind::V4,
                ),
            },
        };
        crate::sockopts::apply(&std, sockopts)?;
        let socket = tokio::net::UdpSocket::from_std(std)?;
        Ok(Self {
            socket: Arc::new(socket),
            kind,
        })
    }

    pub(crate) fn kind(&self) -> SocketKind {
        self.kind
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn local_port(&self) -> io::Result<u16> {
        Ok(self.local_addr()?.port())
    }

    /// Send a datagram, mapping IPv4 destinations on dual-stack sockets.
    pub(crate) async fn send_to(&self, data: &[u8], dest: SocketAddr) -> io::Result<usize> {
        if !self.kind.allows(&dest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination family does not match local socket family",
            ));
        }
        let dest = if self.kind == SocketKind::Dual {
            map_dest(dest)
        } else {
            dest
        };
        self.socket.send_to(data, dest).await
    }

    /// Receive a datagram, unmapping IPv4-mapped IPv6 sources.
    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, from) = self.socket.recv_from(buf).await?;
        Ok((n, unmap_addr(from)))
    }

    /// Convert this socket into a Quinn [`AsyncUdpSocket`] suitable for handoff.
    pub(crate) fn into_quinn(self) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let socket = Arc::try_unwrap(self.socket)
            .map_err(|_| io::Error::other("realm socket is still shared"))?;
        let std = socket.into_std()?;
        let inner = TokioRuntime.wrap_udp_socket(std)?;
        if self.kind == SocketKind::Dual {
            Ok(Arc::new(MappedSocket::new(inner)))
        } else {
            Ok(inner)
        }
    }
}

/// Adapter over a dual-stack Quinn socket that maps IPv4 destinations to
/// IPv4-mapped IPv6 addresses. Received IPv4-mapped addresses are left as-is
/// so they match Quinn's IPv6 remote address representation.
struct MappedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
}

impl MappedSocket {
    fn new(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self { inner }
    }
}

impl fmt::Debug for MappedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MappedSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for MappedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let destination = map_dest(transmit.destination);
        // On Windows, supplying an IPv4-mapped source address via IPV6_PKTINFO
        // together with IP_ECN for an IPv4-mapped destination can make
        // WSASendMsg fail. Let the OS pick the IPv4 source instead; the socket
        // is bound to the wildcard address in dual-stack mode.
        #[cfg(windows)]
        let src_ip = if destination.is_ipv4()
            || matches!(destination.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        {
            None
        } else {
            transmit.src_ip.map(map_src_ip)
        };
        #[cfg(not(windows))]
        let src_ip = transmit.src_ip.map(map_src_ip);
        let mapped = Transmit {
            destination,
            src_ip,
            ..*transmit
        };
        let result = self.inner.try_send(&mapped);
        crate::realm::realm_debug!(
            "mapped try_send dest={} mapped_dest={} src_ip={:?} len={} -> {:?}",
            transmit.destination,
            destination,
            src_ip,
            transmit.contents.len(),
            result.as_ref().map(|_| "ok")
        );
        result
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Keep IPv4-mapped IPv6 addresses here: Quinn's endpoint records the
        // remote address in IPv6 form when local_addr is IPv6 (see
        // `Endpoint::connect_with`), and incoming packets must match it. The
        // realm demultiplexer unmaps addresses before exposing them to QUIC on
        // the server side, where the remote address is chosen from the first
        // inbound packet.
        self.inner.poll_recv(cx, bufs, meta)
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

/// Send a raw datagram through a Quinn socket from outside the QUIC state
/// machine (STUN refreshes and punch packets on the server side).
pub(crate) async fn send_raw(
    socket: &Arc<dyn AsyncUdpSocket>,
    data: &[u8],
    dest: SocketAddr,
) -> io::Result<()> {
    let transmit = Transmit {
        destination: dest,
        ecn: None,
        contents: data,
        segment_size: None,
        src_ip: None,
    };
    for _ in 0..200 {
        match socket.try_send(&transmit) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "UDP send would block",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_mode() {
        assert_eq!(AddrFamily::parse("").unwrap(), AddrFamily::Any);
        assert_eq!(AddrFamily::parse("dual").unwrap(), AddrFamily::Any);
        assert_eq!(AddrFamily::parse(" v4 ").unwrap(), AddrFamily::V4);
        assert_eq!(AddrFamily::parse("V6").unwrap(), AddrFamily::V6);
        assert!(AddrFamily::parse("ipv4").is_err());
    }

    #[test]
    fn maps_and_unmaps_addresses() {
        let v4: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let mapped = map_dest(v4);
        assert!(mapped.is_ipv6());
        assert_eq!(unmap_addr(mapped), v4);
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(map_dest(v6), v6);
        assert_eq!(unmap_addr(v6), v6);
    }

    #[tokio::test]
    async fn v4_socket_roundtrip() {
        let a = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let b = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let a_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            a.local_addr().unwrap().port(),
        );
        let b_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            b.local_addr().unwrap().port(),
        );
        a.send_to(b"hello", b_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, a_addr);
    }

    #[tokio::test]
    async fn dual_socket_talks_to_v4_and_v6() {
        let dual = match BoundSocket::bind(AddrFamily::Any, 0, &Sockopts::default()) {
            Ok(s) => s,
            Err(_) => return,
        };
        if dual.kind() != SocketKind::Dual {
            return;
        }
        let v4 = BoundSocket::bind(AddrFamily::V4, 0, &Sockopts::default()).unwrap();
        let v4_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            v4.local_addr().unwrap().port(),
        );
        dual.send_to(b"v4", v4_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = v4.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"v4");
        // Reply to the dual-stack sender (v4 source address seen by v4 socket).
        v4.send_to(b"reply", from).await.unwrap();
        let (n, from2) = dual.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply");
        assert_eq!(from2, v4_addr);
    }

    #[tokio::test]
    async fn v6_socket_roundtrip() {
        let a = match BoundSocket::bind(AddrFamily::V6, 0, &Sockopts::default()) {
            Ok(s) => s,
            Err(_) => return,
        };
        let b = BoundSocket::bind(AddrFamily::V6, 0, &Sockopts::default()).unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let dest = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), b_addr.port());
        let src = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), a_addr.port());
        let _ = (src, dest);
        a.send_to(b"v6", dest).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"v6");
        assert_eq!(from.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
}
