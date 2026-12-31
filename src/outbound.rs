//! Outbounds and the server request pipeline: Resolver -> ACL -> Outbound.
//!
//! Mirrors upstream `extras/outbounds`:
//! - [`DirectOutbound`]: direct connections with mode `auto` (happy-eyeballs
//!   for TCP, prefer IPv4 for UDP), `4`, `6`, `46`, `64`, `bindIPv4`,
//!   `bindIPv6`, `bindDevice` (Linux) and `fastOpen` (Linux
//!   `TCP_FASTOPEN_CONNECT`).
//! - [`Socks5Outbound`]: SOCKS5 CONNECT and UDP ASSOCIATE with optional
//!   username/password authentication; hostnames are passed through to the
//!   proxy.
//! - [`HttpOutbound`]: HTTP/HTTPS proxy CONNECT (TCP only; UDP is rejected),
//!   with optional basic auth from the URL and `insecure` for HTTPS proxies.
//! - Built-in `direct` (auto mode) and `reject` outbounds, plus `default`
//!   (first configured outbound, or `direct`). User-defined outbounds with
//!   these names override the built-ins.
//!
//! [`Engine`] builds the pipeline from a [`ServerConfig`] and is what the
//! server relay uses. `Engine::from_config` is synchronous and never touches
//! the network: it validates configuration, compiles ACL rules, and defers
//! missing auto-downloaded geo databases. Call [`Engine::warm_geo`] (async)
//! before serving traffic to download/refresh geo databases and start the
//! background refresh task.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::Notify,
};
use tokio_rustls::client::TlsStream;

use crate::{
    config::{self, Outbound as OutboundConfig, ServerConfig, format_addr, host_port},
    policy::{MatchResult, MatchedRule, Policy, Protocol, Request, acl_configured},
    resolver::{ResolveInfo, Resolver, tls_connect},
    sniff::Sniffer,
};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_PROXY_HEADER: usize = 64 * 1024;
const MAX_UDP_DATAGRAM: usize = 65535;

// ---------------------------------------------------------------------------
// Stream abstraction
// ---------------------------------------------------------------------------

/// A bidirectional byte stream: direct TCP, SOCKS5, HTTP CONNECT (optionally
/// over TLS), or a wrapped stream with buffered bytes.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// A boxed connection returned by outbounds.
pub struct TcpConnection {
    inner: Box<dyn AsyncStream>,
}

impl TcpConnection {
    pub fn new(inner: impl AsyncStream + 'static) -> Self {
        Self {
            inner: Box::new(inner),
        }
    }

    fn from_boxed(inner: Box<dyn AsyncStream>) -> Self {
        Self { inner }
    }
}

impl fmt::Debug for TcpConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpConnection").finish_non_exhaustive()
    }
}

impl AsyncRead for TcpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// A stream that yields buffered bytes first, then reads from the inner stream.
struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Request address type
// ---------------------------------------------------------------------------

/// Per-connection identity passed to outbounds and ACL expressions.
#[derive(Clone, Debug, Default)]
pub struct RequestInfo {
    pub auth_id: Arc<str>,
    pub client_addr: Option<SocketAddr>,
}

impl RequestInfo {
    pub fn new(auth_id: impl Into<Arc<str>>, client_addr: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            auth_id: auth_id.into(),
            client_addr,
        })
    }
}

/// A destination request flowing through the pipeline.
#[derive(Clone, Debug)]
pub struct AddrEx {
    /// Destination host: a domain name or an IP literal (without brackets).
    pub host: String,
    pub port: u16,
    /// Resolved addresses from the resolver stage, if any.
    pub resolve: Option<ResolveInfo>,
    pub info: Arc<RequestInfo>,
}

impl AddrEx {
    pub fn new(host: impl Into<String>, port: u16, info: Arc<RequestInfo>) -> Self {
        Self {
            host: host.into(),
            port,
            resolve: None,
            info,
        }
    }

    /// Parse a `host:port` destination string.
    pub fn parse(target: &str, info: Arc<RequestInfo>) -> Result<Self> {
        let (host, port) = host_port(target, None)?;
        Ok(Self::new(host, port, info))
    }

    pub fn with_resolve(mut self, resolve: ResolveInfo) -> Self {
        self.resolve = Some(resolve);
        self
    }

    /// `host:port` with IPv6 brackets.
    pub fn address(&self) -> String {
        format_addr(&self.host, self.port)
    }

    /// The host as an IP literal, if it is one.
    pub fn ip_literal(&self) -> Option<IpAddr> {
        self.host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()
    }

    fn resolved_ips(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        match &self.resolve {
            Some(info) => (info.ipv4, info.ipv6),
            None => (None, None),
        }
    }
}

impl fmt::Display for AddrEx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.address())
    }
}

// ---------------------------------------------------------------------------
// Direct outbound
// ---------------------------------------------------------------------------

/// Address family selection for the direct outbound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DirectMode {
    /// Dual-stack: race IPv4 and IPv6 for TCP, prefer IPv4 for UDP.
    #[default]
    Auto,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Prefer IPv4, fall back to IPv6.
    V46,
    /// Prefer IPv6, fall back to IPv4.
    V64,
}

impl DirectMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "4" => Ok(Self::V4),
            "6" => Ok(Self::V6),
            "46" => Ok(Self::V46),
            "64" => Ok(Self::V64),
            other => bail!("invalid outbound mode {other:?} (want auto, 4, 6, 46 or 64)"),
        }
    }
}

/// Direct outbound connecting to the target over the local network.
#[derive(Clone, Debug)]
pub struct DirectOutbound {
    mode: DirectMode,
    bind_ipv4: Option<Ipv4Addr>,
    bind_ipv6: Option<Ipv6Addr>,
    bind_device: Option<String>,
    fast_open: bool,
    connect_timeout: Duration,
}

impl DirectOutbound {
    /// Built-in direct outbound: auto mode, no bindings.
    pub fn auto() -> Self {
        Self {
            mode: DirectMode::Auto,
            bind_ipv4: None,
            bind_ipv6: None,
            bind_device: None,
            fast_open: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn from_config(cfg: &config::OutboundDirect) -> Result<Self> {
        let mode = DirectMode::parse(&cfg.mode).context("direct.mode")?;
        let bind_ipv4 = if cfg.bind_ipv4.trim().is_empty() {
            None
        } else {
            Some(cfg.bind_ipv4.trim().parse::<Ipv4Addr>().map_err(|_| {
                anyhow!("direct.bindIPv4: invalid IPv4 address {:?}", cfg.bind_ipv4)
            })?)
        };
        let bind_ipv6 = if cfg.bind_ipv6.trim().is_empty() {
            None
        } else {
            Some(cfg.bind_ipv6.trim().parse::<Ipv6Addr>().map_err(|_| {
                anyhow!("direct.bindIPv6: invalid IPv6 address {:?}", cfg.bind_ipv6)
            })?)
        };
        let bind_device = if cfg.bind_device.trim().is_empty() {
            None
        } else {
            Some(cfg.bind_device.trim().to_owned())
        };
        if let Some(device) = &bind_device {
            validate_device(device)?;
        }
        if cfg.fast_open && !cfg!(target_os = "linux") {
            bail!("direct.fastOpen is only supported on Linux");
        }
        Ok(Self {
            mode,
            bind_ipv4,
            bind_ipv6,
            bind_device,
            fast_open: cfg.fast_open,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        })
    }

    pub fn mode(&self) -> DirectMode {
        self.mode
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Resolve `req` with the system resolver if it has no resolve info yet.
    async fn ensure_resolved(&self, req: &mut AddrEx) {
        if req.resolve.is_some() {
            return;
        }
        if let Some(ip) = req.ip_literal() {
            req.resolve = Some(ResolveInfo::from_ip(ip));
            return;
        }
        req.resolve = Some(Resolver::system().resolve(&req.host).await);
    }

    async fn dial_tcp(&self, ip: IpAddr, port: u16) -> Result<TcpStream> {
        tokio::time::timeout(self.connect_timeout, self.dial_tcp_inner(ip, port))
            .await
            .map_err(|_| {
                anyhow!(
                    "TCP connect to {} timed out",
                    format_addr(&ip.to_string(), port)
                )
            })?
    }

    async fn dial_tcp_inner(&self, ip: IpAddr, port: u16) -> Result<TcpStream> {
        use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
        let domain = if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(SockProtocol::TCP))
            .context("creating TCP socket")?;
        socket
            .set_nonblocking(true)
            .context("setting nonblocking")?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            if let Some(device) = &self.bind_device {
                set_bind_device(socket.as_raw_fd(), device)?;
            }
            if self.fast_open {
                set_tcp_fastopen_connect(socket.as_raw_fd())?;
            }
        }
        let bind_ip = match ip {
            IpAddr::V4(_) => self.bind_ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.bind_ipv6.map(IpAddr::V6),
        };
        if let Some(bind_ip) = bind_ip {
            socket
                .bind(&SocketAddr::new(bind_ip, 0).into())
                .with_context(|| format!("binding local address {bind_ip}"))?;
        }
        let target = SocketAddr::new(ip, port);
        match socket.connect(&target.into()) {
            Ok(()) => {}
            Err(err) if is_connect_in_progress(&err) => {}
            Err(err) => return Err(err).with_context(|| format!("connecting to {target}")),
        }
        let std_stream: std::net::TcpStream = socket.into();
        let stream = TcpStream::from_std(std_stream).context("registering TCP socket")?;
        stream.writable().await.context("waiting for TCP connect")?;
        if let Some(err) = stream.take_error().context("checking TCP connect")? {
            return Err(err).with_context(|| format!("connecting to {target}"));
        }
        stream
            .peer_addr()
            .with_context(|| format!("connecting to {target}"))?;
        Ok(stream)
    }

    async fn dial_tcp_auto(&self, ipv4: Ipv4Addr, ipv6: Ipv6Addr, port: u16) -> Result<TcpStream> {
        let f4 = self.dial_tcp(IpAddr::V4(ipv4), port);
        let f6 = self.dial_tcp(IpAddr::V6(ipv6), port);
        tokio::pin!(f4);
        tokio::pin!(f6);
        let mut done4 = false;
        let mut done6 = false;
        let mut err4: Option<anyhow::Error> = None;
        let mut err6: Option<anyhow::Error> = None;
        loop {
            tokio::select! {
                result = &mut f4, if !done4 => {
                    done4 = true;
                    match result {
                        Ok(stream) => return Ok(stream),
                        Err(err) => err4 = Some(err),
                    }
                }
                result = &mut f6, if !done6 => {
                    done6 = true;
                    match result {
                        Ok(stream) => return Ok(stream),
                        Err(err) => err6 = Some(err),
                    }
                }
                else => break,
            }
            if done4 && done6 {
                break;
            }
        }
        Err(err4
            .or(err6)
            .unwrap_or_else(|| anyhow!("no IPv4 or IPv6 address available")))
    }

    /// Open a TCP connection to `req`.
    pub async fn tcp(&self, req: &mut AddrEx) -> Result<TcpConnection> {
        self.ensure_resolved(req).await;
        let (ipv4, ipv6) = req.resolved_ips();
        if ipv4.is_none() && ipv6.is_none() {
            let err = req
                .resolve
                .as_ref()
                .map(ResolveInfo::error_text)
                .unwrap_or_else(|| "no IPv4 or IPv6 address available".into());
            bail!("resolve error: {err}");
        }
        let port = req.port;
        let stream = match self.mode {
            DirectMode::Auto => match (ipv4, ipv6) {
                (Some(v4), Some(v6)) => self.dial_tcp_auto(v4, v6, port).await?,
                (Some(v4), None) => self.dial_tcp(IpAddr::V4(v4), port).await?,
                (None, Some(v6)) => self.dial_tcp(IpAddr::V6(v6), port).await?,
                (None, None) => unreachable!(),
            },
            DirectMode::V64 => {
                if let Some(v6) = ipv6 {
                    self.dial_tcp(IpAddr::V6(v6), port).await?
                } else if let Some(v4) = ipv4 {
                    self.dial_tcp(IpAddr::V4(v4), port).await?
                } else {
                    bail!("no IPv4 or IPv6 address available");
                }
            }
            DirectMode::V46 => {
                if let Some(v4) = ipv4 {
                    self.dial_tcp(IpAddr::V4(v4), port).await?
                } else if let Some(v6) = ipv6 {
                    self.dial_tcp(IpAddr::V6(v6), port).await?
                } else {
                    bail!("no IPv4 or IPv6 address available");
                }
            }
            DirectMode::V6 => match ipv6 {
                Some(v6) => self.dial_tcp(IpAddr::V6(v6), port).await?,
                None => bail!("no IPv6 address available"),
            },
            DirectMode::V4 => match ipv4 {
                Some(v4) => self.dial_tcp(IpAddr::V4(v4), port).await?,
                None => bail!("no IPv4 address available"),
            },
        };
        Ok(TcpConnection::new(stream))
    }

    /// Create a UDP outbound session. Sockets are bound lazily per family.
    pub async fn udp(&self, req: &mut AddrEx) -> Result<UdpOutbound> {
        self.ensure_resolved(req).await;
        Ok(UdpOutbound::Direct(DirectUdp {
            outbound: self.clone(),
            v4: None,
            v6: None,
        }))
    }

    pub async fn check_udp(&self, req: &mut AddrEx) -> Result<()> {
        // Resolve so the UDP relay can tell which remote addresses are
        // legitimate response sources for this target.
        self.ensure_resolved(req).await;
        Ok(())
    }
}

fn is_connect_in_progress(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || matches!(err.raw_os_error(), Some(115 | 36 | 10035 | 10036))
}

#[cfg(target_os = "linux")]
fn set_bind_device(fd: std::os::fd::RawFd, device: &str) -> Result<()> {
    let cstr =
        std::ffi::CString::new(device).map_err(|_| anyhow!("invalid bindDevice {device:?}"))?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            cstr.as_ptr().cast(),
            cstr.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("binding socket to device {device:?}"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_tcp_fastopen_connect(fd: std::os::fd::RawFd) -> Result<()> {
    const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
    let value: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_FASTOPEN_CONNECT,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("enabling TCP fast open (TCP_FASTOPEN_CONNECT)");
    }
    Ok(())
}

fn validate_device(device: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let cstr = std::ffi::CString::new(device)
            .map_err(|_| anyhow!("direct.bindDevice: invalid device name {device:?}"))?;
        let index = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        ensure!(
            index != 0,
            "direct.bindDevice: interface {device:?} not found"
        );
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = device;
        bail!("direct.bindDevice is only supported on Linux")
    }
}

fn select_udp_ip(mode: DirectMode, resolve: &ResolveInfo) -> Result<IpAddr> {
    let (ipv4, ipv6) = (resolve.ipv4, resolve.ipv6);
    if ipv4.is_none() && ipv6.is_none() {
        bail!("resolve error: {}", resolve.error_text());
    }
    match mode {
        // For UDP a single socket must pick one address; prefer IPv4 for
        // maximum compatibility (upstream behaviour).
        DirectMode::Auto | DirectMode::V46 => Ok(ipv4
            .map(IpAddr::V4)
            .or(ipv6.map(IpAddr::V6))
            .expect("checked non-empty")),
        DirectMode::V64 => Ok(ipv6
            .map(IpAddr::V6)
            .or(ipv4.map(IpAddr::V4))
            .expect("checked non-empty")),
        DirectMode::V4 => ipv4
            .map(IpAddr::V4)
            .ok_or_else(|| anyhow!("no IPv4 address available")),
        DirectMode::V6 => ipv6
            .map(IpAddr::V6)
            .ok_or_else(|| anyhow!("no IPv6 address available")),
    }
}

/// A direct UDP session. Supports sending to multiple destinations; sockets
/// are created lazily for the address families actually used.
pub struct DirectUdp {
    outbound: DirectOutbound,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl DirectUdp {
    fn bind_udp(ip: IpAddr, bind: Option<IpAddr>, device: Option<&str>) -> Result<UdpSocket> {
        use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
        let domain = if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(SockProtocol::UDP))
            .context("creating UDP socket")?;
        #[cfg(target_os = "linux")]
        if let Some(device) = device {
            use std::os::fd::AsRawFd;
            set_bind_device(socket.as_raw_fd(), device)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = device;
        let bind_addr = SocketAddr::new(
            bind.unwrap_or(match ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }),
            0,
        );
        socket
            .bind(&bind_addr.into())
            .with_context(|| format!("binding UDP socket to {bind_addr}"))?;
        socket
            .set_nonblocking(true)
            .context("setting nonblocking")?;
        let std_socket: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(std_socket).context("registering UDP socket")
    }

    async fn socket_for(&mut self, ip: IpAddr) -> Result<&UdpSocket> {
        match ip {
            IpAddr::V4(_) => {
                if self.v4.is_none() {
                    let bind = self.outbound.bind_ipv4.map(IpAddr::V4);
                    self.v4 = Some(Self::bind_udp(
                        ip,
                        bind,
                        self.outbound.bind_device.as_deref(),
                    )?);
                }
                Ok(self.v4.as_ref().unwrap())
            }
            IpAddr::V6(_) => {
                if self.v6.is_none() {
                    let bind = self.outbound.bind_ipv6.map(IpAddr::V6);
                    self.v6 = Some(Self::bind_udp(
                        ip,
                        bind,
                        self.outbound.bind_device.as_deref(),
                    )?);
                }
                Ok(self.v6.as_ref().unwrap())
            }
        }
    }

    pub async fn send(&mut self, req: &AddrEx, data: &[u8]) -> Result<()> {
        let resolve = match &req.resolve {
            Some(info) => info.clone(),
            None => {
                if let Some(ip) = req.ip_literal() {
                    ResolveInfo::from_ip(ip)
                } else {
                    Resolver::system().resolve(&req.host).await
                }
            }
        };
        let ip = select_udp_ip(self.outbound.mode, &resolve)?;
        let socket = self.socket_for(ip).await?;
        socket
            .send_to(data, SocketAddr::new(ip, req.port))
            .await
            .with_context(|| {
                format!(
                    "sending UDP datagram to {}",
                    format_addr(&ip.to_string(), req.port)
                )
            })?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<(Vec<u8>, AddrEx)> {
        let (data, from) = match (&self.v4, &self.v6) {
            (Some(s4), Some(s6)) => {
                let mut buf4 = [0u8; MAX_UDP_DATAGRAM];
                let mut buf6 = [0u8; MAX_UDP_DATAGRAM];
                tokio::select! {
                    result = s4.recv_from(&mut buf4) => {
                        let (n, from) = result.context("receiving UDP datagram")?;
                        (buf4[..n].to_vec(), from)
                    }
                    result = s6.recv_from(&mut buf6) => {
                        let (n, from) = result.context("receiving UDP datagram")?;
                        (buf6[..n].to_vec(), from)
                    }
                }
            }
            (Some(s), None) => {
                let mut buf = [0u8; MAX_UDP_DATAGRAM];
                let (n, from) = s
                    .recv_from(&mut buf)
                    .await
                    .context("receiving UDP datagram")?;
                (buf[..n].to_vec(), from)
            }
            (None, Some(s)) => {
                let mut buf = [0u8; MAX_UDP_DATAGRAM];
                let (n, from) = s
                    .recv_from(&mut buf)
                    .await
                    .context("receiving UDP datagram")?;
                (buf[..n].to_vec(), from)
            }
            (None, None) => bail!("no UDP socket available"),
        };
        let addr = AddrEx::new(
            from.ip().to_canonical().to_string(),
            from.port(),
            Arc::new(RequestInfo::default()),
        );
        Ok((data, addr))
    }
}

// ---------------------------------------------------------------------------
// SOCKS5 outbound
// ---------------------------------------------------------------------------

/// SOCKS5 proxy outbound (CONNECT + UDP ASSOCIATE).
#[derive(Clone, Debug)]
pub struct Socks5Outbound {
    addr: String,
    username: String,
    password: String,
    connect_timeout: Duration,
}

impl Socks5Outbound {
    pub fn from_config(cfg: &config::OutboundSocks5) -> Result<Self> {
        let raw = cfg.addr.trim();
        ensure!(!raw.is_empty(), "socks5.addr: empty proxy address");
        let (host, port) = host_port(raw, None).context("socks5.addr")?;
        ensure!(
            (cfg.username.is_empty()) == (cfg.password.is_empty()),
            "socks5.username and socks5.password must be set together"
        );
        Ok(Self {
            addr: format_addr(&host, port),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    async fn connect_and_negotiate(&self) -> Result<TcpStream> {
        let fut = async {
            let mut stream = TcpStream::connect(&self.addr)
                .await
                .with_context(|| format!("connecting to SOCKS5 proxy {}", self.addr))?;
            let _ = stream.set_nodelay(true);
            self.negotiate(&mut stream).await?;
            Ok::<_, anyhow::Error>(stream)
        };
        tokio::time::timeout(self.connect_timeout, fut)
            .await
            .map_err(|_| anyhow!("SOCKS5 proxy negotiation timed out"))?
    }

    async fn negotiate(&self, stream: &mut TcpStream) -> Result<()> {
        let mut methods = vec![0x00u8];
        if !self.username.is_empty() && !self.password.is_empty() {
            methods.push(0x02);
        }
        let mut greeting = vec![0x05u8, methods.len() as u8];
        greeting.extend_from_slice(&methods);
        stream
            .write_all(&greeting)
            .await
            .context("sending SOCKS5 greeting")?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .await
            .context("reading SOCKS5 greeting response")?;
        ensure!(
            resp[0] == 0x05,
            "invalid SOCKS5 version in greeting response: {}",
            resp[0]
        );
        match resp[1] {
            0x00 => Ok(()),
            0x02 => {
                if self.username.is_empty() || self.password.is_empty() {
                    bail!("unsupported SOCKS5 authentication method: 2");
                }
                ensure!(
                    self.username.len() <= 255 && self.password.len() <= 255,
                    "SOCKS5 username/password too long"
                );
                let mut auth = Vec::with_capacity(3 + self.username.len() + self.password.len());
                auth.push(0x01);
                auth.push(self.username.len() as u8);
                auth.extend_from_slice(self.username.as_bytes());
                auth.push(self.password.len() as u8);
                auth.extend_from_slice(self.password.as_bytes());
                stream
                    .write_all(&auth)
                    .await
                    .context("sending SOCKS5 username/password")?;
                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .await
                    .context("reading SOCKS5 auth response")?;
                if auth_resp[1] != 0x00 {
                    bail!("SOCKS5 authentication failed");
                }
                Ok(())
            }
            method => bail!("unsupported SOCKS5 authentication method: {method}"),
        }
    }

    async fn request(&self, stream: &mut TcpStream, request: &[u8]) -> Result<Socks5Reply> {
        let fut = async {
            stream
                .write_all(request)
                .await
                .context("sending SOCKS5 request")?;
            read_socks5_reply(stream).await
        };
        let reply = tokio::time::timeout(PROXY_REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| anyhow!("SOCKS5 request timed out"))??;
        if reply.rep != 0x00 {
            bail!(
                "SOCKS5 request failed: {} ({})",
                socks5_rep_message(reply.rep),
                reply.rep
            );
        }
        Ok(reply)
    }

    /// Open a TCP connection through the SOCKS5 proxy. The hostname is passed
    /// to the proxy unchanged (proxy-side DNS resolution).
    pub async fn tcp(&self, req: &mut AddrEx) -> Result<TcpConnection> {
        let mut stream = self.connect_and_negotiate().await?;
        let (atyp, addr) = socks5_target(&req.host, req.port)?;
        let mut request = vec![0x05, 0x01, 0x00, atyp];
        request.extend_from_slice(&addr);
        request.extend_from_slice(&req.port.to_be_bytes());
        self.request(&mut stream, &request).await?;
        Ok(TcpConnection::new(stream))
    }

    /// Create a UDP association through the SOCKS5 proxy.
    pub async fn udp(&self, _req: &mut AddrEx) -> Result<UdpOutbound> {
        let mut stream = self.connect_and_negotiate().await?;
        let request = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let reply = self.request(&mut stream, &request).await?;
        let relay = socks5_relay_addr(&reply, &self.addr).await?;
        let bind = if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp = UdpSocket::bind(bind)
            .await
            .with_context(|| format!("binding SOCKS5 UDP socket for {bind}"))?;
        udp.connect(relay)
            .await
            .with_context(|| format!("connecting SOCKS5 UDP socket to {relay}"))?;
        let (read_half, write_half) = stream.into_split();
        let shared = Arc::new(Socks5UdpShared {
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        let hold_shared = shared.clone();
        let hold = tokio::spawn(async move {
            let mut read_half: OwnedReadHalf = read_half;
            let mut buf = [0u8; 64];
            loop {
                match read_half.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            hold_shared.closed.store(true, Ordering::SeqCst);
            hold_shared.notify.notify_waiters();
        });
        Ok(UdpOutbound::Socks5(Socks5Udp {
            udp,
            write_half,
            shared,
            hold,
        }))
    }

    pub async fn check_udp(&self, _req: &mut AddrEx) -> Result<()> {
        Ok(())
    }
}

struct Socks5Reply {
    rep: u8,
    atyp: u8,
    addr: Vec<u8>,
    port: u16,
}

async fn read_socks5_reply(stream: &mut TcpStream) -> Result<Socks5Reply> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("reading SOCKS5 reply")?;
    ensure!(head[0] == 0x05, "invalid SOCKS5 reply version: {}", head[0]);
    let rep = head[1];
    let atyp = head[3];
    let addr_len = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .context("reading SOCKS5 reply domain length")?;
            usize::from(len[0])
        }
        other => bail!("unsupported SOCKS5 address type: {other}"),
    };
    let mut addr = vec![0u8; addr_len];
    stream
        .read_exact(&mut addr)
        .await
        .context("reading SOCKS5 reply address")?;
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .context("reading SOCKS5 reply port")?;
    Ok(Socks5Reply {
        rep,
        atyp,
        addr,
        port: u16::from_be_bytes(port),
    })
}

fn socks5_rep_message(rep: u8) -> &'static str {
    match rep {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "Network unreachable",
        0x04 => "Host unreachable",
        0x05 => "Connection refused",
        0x06 => "TTL expired",
        0x07 => "Command not supported",
        0x08 => "Address type not supported",
        _ => "undefined",
    }
}

fn socks5_target(host: &str, port: u16) -> Result<(u8, Vec<u8>)> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(match ip.to_canonical() {
            IpAddr::V4(v4) => (0x01, v4.octets().to_vec()),
            IpAddr::V6(v6) => (0x04, v6.octets().to_vec()),
        });
    }
    ensure!(!host.is_empty(), "empty SOCKS5 target host");
    ensure!(host.len() <= 255, "SOCKS5 target host too long");
    let mut out = Vec::with_capacity(1 + host.len());
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    let _ = port;
    Ok((0x03, out))
}

fn socks5_reply_host(atyp: u8, addr: &[u8]) -> Result<String> {
    match atyp {
        0x01 => {
            let bytes: [u8; 4] = addr
                .try_into()
                .map_err(|_| anyhow!("invalid SOCKS5 IPv4 address"))?;
            Ok(Ipv4Addr::from(bytes).to_string())
        }
        0x04 => {
            let bytes: [u8; 16] = addr
                .try_into()
                .map_err(|_| anyhow!("invalid SOCKS5 IPv6 address"))?;
            Ok(Ipv6Addr::from(bytes).to_string())
        }
        0x03 => Ok(String::from_utf8_lossy(addr).into_owned()),
        other => bail!("unsupported SOCKS5 address type: {other}"),
    }
}

async fn socks5_relay_addr(reply: &Socks5Reply, proxy_addr: &str) -> Result<SocketAddr> {
    let host = socks5_reply_host(reply.atyp, &reply.addr)?;
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if ip.is_unspecified() {
        // Some servers return 0.0.0.0:port; use the proxy's address instead.
        let proxy: SocketAddr = tokio::net::lookup_host(proxy_addr)
            .await
            .with_context(|| format!("resolving SOCKS5 proxy {proxy_addr}"))?
            .next()
            .ok_or_else(|| anyhow!("resolving SOCKS5 proxy {proxy_addr}: no address"))?;
        return Ok(SocketAddr::new(proxy.ip(), reply.port));
    }
    Ok(SocketAddr::new(ip, reply.port))
}

struct Socks5UdpShared {
    closed: AtomicBool,
    notify: Notify,
}

/// A SOCKS5 UDP association. Datagrams are encapsulated per RFC 1928.
pub struct Socks5Udp {
    udp: UdpSocket,
    write_half: OwnedWriteHalf,
    shared: Arc<Socks5UdpShared>,
    hold: tokio::task::JoinHandle<()>,
}

impl Drop for Socks5Udp {
    fn drop(&mut self) {
        self.hold.abort();
        let _ = &self.write_half;
    }
}

impl Socks5Udp {
    pub async fn send(&mut self, req: &AddrEx, data: &[u8]) -> Result<()> {
        let (atyp, addr) = socks5_target(&req.host, req.port)?;
        let header_len = 3 + 1 + addr.len() + 2;
        ensure!(
            header_len + data.len() <= MAX_UDP_DATAGRAM,
            "UDP datagram too large for SOCKS5 ({} bytes)",
            header_len + data.len()
        );
        let mut packet = Vec::with_capacity(header_len + data.len());
        packet.extend_from_slice(&[0x00, 0x00, 0x00, atyp]);
        packet.extend_from_slice(&addr);
        packet.extend_from_slice(&req.port.to_be_bytes());
        packet.extend_from_slice(data);
        self.udp
            .send(&packet)
            .await
            .context("sending SOCKS5 UDP datagram")?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<(Vec<u8>, AddrEx)> {
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        if self.shared.closed.load(Ordering::SeqCst) {
            bail!("SOCKS5 UDP association closed");
        }
        let mut buf = [0u8; MAX_UDP_DATAGRAM];
        let n = tokio::select! {
            _ = &mut notified => bail!("SOCKS5 UDP association closed"),
            result = self.udp.recv(&mut buf) => result.context("receiving SOCKS5 UDP datagram")?,
        };
        if n < 4 {
            bail!("invalid SOCKS5 UDP datagram");
        }
        let atyp = buf[3];
        let (addr_len, offset) = match atyp {
            0x01 => (4usize, 4usize),
            0x04 => (16usize, 4usize),
            0x03 => {
                let len = usize::from(
                    *buf.get(4)
                        .ok_or_else(|| anyhow!("invalid SOCKS5 UDP datagram"))?,
                );
                (len, 5usize)
            }
            other => bail!("unsupported SOCKS5 UDP address type: {other}"),
        };
        let addr_end = offset + addr_len;
        let port_end = addr_end + 2;
        if n < port_end {
            bail!("invalid SOCKS5 UDP datagram");
        }
        let host = socks5_reply_host(atyp, &buf[offset..addr_end])?;
        let port = u16::from_be_bytes([buf[addr_end], buf[addr_end + 1]]);
        let data = buf[port_end..n].to_vec();
        Ok((
            data,
            AddrEx::new(host, port, Arc::new(RequestInfo::default())),
        ))
    }
}

// ---------------------------------------------------------------------------
// HTTP proxy outbound
// ---------------------------------------------------------------------------

/// HTTP/HTTPS proxy outbound (CONNECT method, TCP only).
#[derive(Clone, Debug)]
pub struct HttpOutbound {
    addr: String,
    host: String,
    https: bool,
    insecure: bool,
    basic_auth: Option<String>,
    timeout: Duration,
}

impl HttpOutbound {
    pub fn from_config(cfg: &config::OutboundHttp) -> Result<Self> {
        let raw = cfg.url.trim();
        ensure!(!raw.is_empty(), "http.url: empty http address");
        let parsed = url::Url::parse(raw).context("http.url: invalid URL")?;
        let https = match parsed.scheme() {
            "http" => false,
            "https" => true,
            other => bail!("http.url: unsupported scheme {other:?} (use http:// or https://)"),
        };
        let host = parsed
            .host_str()
            .context("http.url: missing host")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if https { 443 } else { 80 });
        let basic_auth = if !parsed.username().is_empty() || parsed.password().is_some() {
            let username = parsed.username();
            let password = parsed.password().unwrap_or("");
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{username}:{password}").as_bytes());
            Some(format!("Basic {encoded}"))
        } else {
            None
        };
        Ok(Self {
            addr: format_addr(&host, port),
            host,
            https,
            insecure: cfg.insecure,
            basic_auth,
            timeout: DEFAULT_CONNECT_TIMEOUT,
        })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    async fn dial_proxy(&self) -> Result<Box<dyn AsyncStream>> {
        let tcp = TcpStream::connect(&self.addr)
            .await
            .with_context(|| format!("connecting to HTTP proxy {}", self.addr))?;
        let _ = tcp.set_nodelay(true);
        if self.https {
            let tls: TlsStream<TcpStream> =
                tls_connect(tcp, &self.host, "", self.insecure, &[b"http/1.1"]).await?;
            Ok(Box::new(tls))
        } else {
            Ok(Box::new(tcp))
        }
    }

    /// Open a TCP tunnel through the HTTP proxy with CONNECT.
    pub async fn tcp(&self, req: &mut AddrEx) -> Result<TcpConnection> {
        let target = format_addr(&req.host, req.port);
        let mut request = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some(auth) = &self.basic_auth {
            request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        request.push_str("\r\n");
        let mut stream = self.dial_proxy().await?;
        let fut = async {
            stream
                .write_all(request.as_bytes())
                .await
                .context("sending CONNECT request")?;
            stream.flush().await.context("sending CONNECT request")?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream
                    .read(&mut chunk)
                    .await
                    .context("reading CONNECT response")?;
                if n == 0 {
                    bail!("HTTP proxy closed connection before responding");
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                    let head = &buf[..pos];
                    let rest = buf[pos + 4..].to_vec();
                    let status = parse_connect_status(head)?;
                    if status != 200 {
                        bail!("HTTP request failed: {status}");
                    }
                    return Ok::<_, anyhow::Error>(rest);
                }
                if buf.len() > MAX_HTTP_PROXY_HEADER {
                    bail!("HTTP proxy response headers too large");
                }
            }
        };
        let rest = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| anyhow!("HTTP proxy CONNECT timed out"))??;
        let stream: Box<dyn AsyncStream> = if rest.is_empty() {
            stream
        } else {
            Box::new(Prefixed::new(rest, stream))
        };
        Ok(TcpConnection::from_boxed(stream))
    }

    pub async fn udp(&self, _req: &mut AddrEx) -> Result<UdpOutbound> {
        bail!("UDP not supported by HTTP proxy")
    }

    pub async fn check_udp(&self, _req: &mut AddrEx) -> Result<()> {
        bail!("UDP not supported by HTTP proxy")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_connect_status(head: &[u8]) -> Result<u16> {
    let text = String::from_utf8_lossy(head);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    ensure!(
        version.starts_with("HTTP/"),
        "invalid HTTP proxy response: {first_line:?}"
    );
    let code = parts
        .next()
        .ok_or_else(|| anyhow!("invalid HTTP proxy response: {first_line:?}"))?;
    code.parse::<u16>()
        .map_err(|_| anyhow!("invalid HTTP proxy status code: {code:?}"))
}

// ---------------------------------------------------------------------------
// Outbound dispatch and UDP session enum
// ---------------------------------------------------------------------------

/// A UDP outbound session.
pub enum UdpOutbound {
    Direct(DirectUdp),
    Socks5(Socks5Udp),
}

impl fmt::Debug for UdpOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpOutbound")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl UdpOutbound {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Socks5(_) => "socks5",
        }
    }

    pub async fn send(&mut self, req: &AddrEx, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(inner) => inner.send(req, data).await,
            Self::Socks5(inner) => inner.send(req, data).await,
        }
    }

    pub async fn recv(&mut self) -> Result<(Vec<u8>, AddrEx)> {
        match self {
            Self::Direct(inner) => inner.recv().await,
            Self::Socks5(inner) => inner.recv().await,
        }
    }

    /// Close the session (also happens on drop).
    pub fn close(self) {}
}

/// A configured outbound implementation.
pub enum Outbound {
    Direct(DirectOutbound),
    Socks5(Socks5Outbound),
    Http(HttpOutbound),
    Reject,
}

impl fmt::Debug for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbound")
            .field("kind", &self.kind_name())
            .finish_non_exhaustive()
    }
}

impl Outbound {
    pub fn from_config(entry: &OutboundConfig) -> Result<Self> {
        match entry.kind.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct(DirectOutbound::from_config(&entry.direct)?)),
            "socks5" => Ok(Self::Socks5(Socks5Outbound::from_config(&entry.socks5)?)),
            "http" => Ok(Self::Http(HttpOutbound::from_config(&entry.http)?)),
            "" => bail!("outbounds.type: empty outbound type"),
            other => bail!("outbounds.type: unsupported outbound type {other:?}"),
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Socks5(_) => "socks5",
            Self::Http(_) => "http",
            Self::Reject => "reject",
        }
    }

    pub async fn tcp(&self, req: &mut AddrEx) -> Result<TcpConnection> {
        match self {
            Self::Direct(inner) => inner.tcp(req).await,
            Self::Socks5(inner) => inner.tcp(req).await,
            Self::Http(inner) => inner.tcp(req).await,
            Self::Reject => bail!("rejected"),
        }
    }

    pub async fn udp(&self, req: &mut AddrEx) -> Result<UdpOutbound> {
        match self {
            Self::Direct(inner) => inner.udp(req).await,
            Self::Socks5(inner) => inner.udp(req).await,
            Self::Http(inner) => inner.udp(req).await,
            Self::Reject => bail!("rejected"),
        }
    }

    pub async fn check_udp(&self, req: &mut AddrEx) -> Result<()> {
        match self {
            Self::Direct(inner) => inner.check_udp(req).await,
            Self::Socks5(inner) => inner.check_udp(req).await,
            Self::Http(inner) => inner.check_udp(req).await,
            Self::Reject => bail!("rejected"),
        }
    }
}

struct OutboundEntry {
    outbound: Outbound,
    display_name: String,
    built_in: bool,
}

impl fmt::Debug for OutboundEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundEntry")
            .field("display_name", &self.display_name)
            .field("built_in", &self.built_in)
            .finish_non_exhaustive()
    }
}

impl OutboundEntry {
    fn display(&self) -> String {
        if self.built_in {
            format!("{} (built-in)", self.display_name)
        } else {
            self.display_name.clone()
        }
    }
}

type OutboundBuild = (
    HashMap<String, Arc<OutboundEntry>>,
    Arc<OutboundEntry>,
    Vec<String>,
);

fn build_outbounds(configs: &[OutboundConfig]) -> Result<OutboundBuild> {
    let mut map: HashMap<String, Arc<OutboundEntry>> = HashMap::new();
    let mut entries: Vec<Arc<OutboundEntry>> = Vec::new();
    let mut custom_names: Vec<String> = Vec::new();
    for (i, cfg) in configs.iter().enumerate() {
        let name = cfg.name.trim();
        ensure!(!name.is_empty(), "outbounds[{i}].name: empty outbound name");
        let key = name.to_ascii_lowercase();
        ensure!(
            !map.contains_key(&key),
            "outbounds[{i}].name: duplicate outbound name {name:?}"
        );
        let outbound = Outbound::from_config(cfg).with_context(|| format!("outbounds[{i}]"))?;
        let entry = Arc::new(OutboundEntry {
            outbound,
            display_name: name.to_owned(),
            built_in: false,
        });
        map.insert(key, entry.clone());
        entries.push(entry);
        custom_names.push(name.to_owned());
    }
    // Built-in outbounds, unless overridden by the user.
    let direct = map
        .entry("direct".into())
        .or_insert_with(|| {
            Arc::new(OutboundEntry {
                outbound: Outbound::Direct(DirectOutbound::auto()),
                display_name: "direct".into(),
                built_in: true,
            })
        })
        .clone();
    map.entry("reject".into()).or_insert_with(|| {
        Arc::new(OutboundEntry {
            outbound: Outbound::Reject,
            display_name: "reject".into(),
            built_in: true,
        })
    });
    let default = match map.get("default") {
        Some(entry) => entry.clone(),
        None => {
            let entry = entries.first().cloned().unwrap_or_else(|| direct.clone());
            map.insert("default".into(), entry.clone());
            entry
        }
    };
    Ok((map, default, custom_names))
}

fn build_resolver(cfg: &config::Resolver, has_acl: bool) -> Result<Option<Resolver>> {
    let kind = cfg.kind.trim().to_ascii_lowercase();
    match kind.as_str() {
        "" | "system" => {
            if has_acl {
                Ok(Some(Resolver::system()))
            } else {
                Ok(None)
            }
        }
        _ => Ok(Some(Resolver::from_config(cfg)?)),
    }
}

// ---------------------------------------------------------------------------
// Pipeline engine
// ---------------------------------------------------------------------------

/// Result of resolving and matching a request, before the outbound connects.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// Outbound name from the config (or built-in name).
    pub outbound_name: String,
    pub built_in: bool,
    pub rule: Option<MatchedRule>,
    pub hijack: Option<IpAddr>,
    pub resolved: Option<ResolveInfo>,
    entry: Arc<OutboundEntry>,
}

impl Prepared {
    pub fn outbound_display(&self) -> String {
        self.entry.display()
    }
}

/// The server request pipeline: Resolver -> ACL -> Outbound, plus the protocol
/// sniffer and geo database lifecycle.
pub struct Engine {
    fixed: Option<SocketAddr>,
    resolver: Option<Resolver>,
    policy: Option<Arc<Policy>>,
    outbounds: HashMap<String, Arc<OutboundEntry>>,
    default_outbound: Arc<OutboundEntry>,
    sniffer: Option<Sniffer>,
    refresh_spawned: AtomicBool,
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("fixed", &self.fixed)
            .field("resolver", &self.resolver.as_ref().map(Resolver::kind_name))
            .field("acl", &self.policy.is_some())
            .field("sniffer", &self.sniffer.is_some())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Build the pipeline from a server config. This is synchronous and never
    /// touches the network: missing auto-downloaded geo databases are deferred
    /// (validated at [`Self::warm_geo`] time).
    pub fn from_config(cfg: &ServerConfig) -> Result<Self> {
        let sniffer = if cfg.sniff.enable {
            Some(Sniffer::from_config(&cfg.sniff)?)
        } else {
            None
        };
        let (outbounds, default_outbound, custom_names) = build_outbounds(&cfg.outbounds)?;
        let geo = Arc::new(crate::geo::GeoLoader::from_acl_validate(&cfg.acl)?);
        let policy = if acl_configured(&cfg.acl) {
            Some(Arc::new(Policy::compile(
                &cfg.acl,
                geo.clone(),
                &custom_names,
            )?))
        } else {
            // Validate explicitly configured databases even without ACL rules,
            // matching the historical Policy::new behaviour.
            if cfg.acl.geoip.is_some() {
                geo.load_geoip().context("loading acl.geoip")?;
            }
            if cfg.acl.geosite.is_some() {
                geo.load_geosite().context("loading acl.geosite")?;
            }
            None
        };
        let has_acl = policy.is_some();
        let resolver = build_resolver(&cfg.resolver, has_acl)?;
        Ok(Self {
            fixed: cfg.target,
            resolver,
            policy,
            outbounds,
            default_outbound,
            sniffer,
            refresh_spawned: AtomicBool::new(false),
        })
    }

    /// The configured protocol sniffer, if `sniff.enable` is true.
    pub fn sniffer(&self) -> Option<&Sniffer> {
        self.sniffer.as_ref()
    }

    pub fn policy(&self) -> Option<&Arc<Policy>> {
        self.policy.as_ref()
    }

    pub fn resolver(&self) -> Option<&Resolver> {
        self.resolver.as_ref()
    }

    pub fn has_acl(&self) -> bool {
        self.policy.is_some()
    }

    /// Complete geo database setup for serving traffic: switch to online mode,
    /// load/download the auto databases referenced by the rules, recompile and
    /// swap the rule set, and start the background refresh task.
    pub async fn warm_geo(&self) -> Result<()> {
        if let Some(policy) = &self.policy {
            let policy_for_task = policy.clone();
            tokio::task::spawn_blocking(move || policy_for_task.warm_geo())
                .await
                .context("geo warm-up task failed")??;
            if !self.refresh_spawned.swap(true, Ordering::SeqCst) {
                policy.spawn_geo_refresh();
            }
        }
        Ok(())
    }

    /// Resolve the request and select an outbound. Mutates `req`: fills
    /// `resolve` and applies any hijack IP (rewriting `host` and `resolve`).
    pub async fn prepare(&self, req: &mut AddrEx, proto: Protocol) -> Result<Prepared> {
        if let Some(fixed) = self.fixed {
            let target = req.ip_literal().map(|ip| SocketAddr::new(ip, req.port));
            ensure!(target == Some(fixed), "destination denied");
            req.resolve = Some(ResolveInfo::from_ip(fixed.ip()));
            return Ok(Prepared {
                outbound_name: self.default_outbound.display_name.clone(),
                built_in: self.default_outbound.built_in,
                rule: None,
                hijack: None,
                resolved: req.resolve.clone(),
                entry: self.default_outbound.clone(),
            });
        }
        if req.resolve.is_none() {
            if let Some(ip) = req.ip_literal() {
                req.resolve = Some(ResolveInfo::from_ip(ip));
            } else if let Some(resolver) = &self.resolver {
                let info = resolver.resolve(&req.host).await;
                req.resolve = Some(info);
            }
        }
        let matched: Option<MatchResult> = self.policy.as_ref().map(|policy| {
            let request = Request {
                proto,
                host: req.host.clone(),
                port: req.port,
                ipv4: req.resolve.as_ref().and_then(|r| r.ipv4),
                ipv6: req.resolve.as_ref().and_then(|r| r.ipv6),
                auth_id: req.info.auth_id.to_string(),
                client_addr: req.info.client_addr,
            };
            policy.match_request(&request)
        });
        let (entry, rule, hijack) = match matched {
            Some(result) if result.rule.is_some() => {
                let entry = self
                    .outbounds
                    .get(&result.outbound)
                    .with_context(|| format!("outbound {} not found", result.outbound))?
                    .clone();
                (entry, result.rule, result.hijack)
            }
            _ => (self.default_outbound.clone(), None, None),
        };
        if let Some(ip) = hijack {
            req.host = ip.to_string();
            req.resolve = Some(ResolveInfo::from_ip(ip));
        }
        Ok(Prepared {
            outbound_name: entry.display_name.clone(),
            built_in: entry.built_in,
            rule,
            hijack,
            resolved: req.resolve.clone(),
            entry,
        })
    }

    /// Resolve, match the ACL and open a TCP connection.
    pub async fn open_tcp(&self, req: &mut AddrEx) -> Result<TcpConnection> {
        let prepared = self.prepare(req, Protocol::Tcp).await?;
        prepared.entry.outbound.tcp(req).await
    }

    /// Resolve, match the ACL and create a UDP outbound session.
    pub async fn open_udp(&self, req: &mut AddrEx) -> Result<UdpOutbound> {
        let prepared = self.prepare(req, Protocol::Udp).await?;
        prepared.entry.outbound.udp(req).await
    }

    /// Resolve and match the ACL for an additional UDP target in an existing
    /// session, without opening a new outbound. Mutates `req` (hijack).
    pub async fn check_udp(&self, req: &mut AddrEx) -> Result<()> {
        let prepared = self.prepare(req, Protocol::Udp).await?;
        prepared.entry.outbound.check_udp(req).await
    }

    /// Simulate `hysteria acl test`: load the config, resolve (unless manual
    /// IPs / `--no-resolve`), run the ACL and report the chosen rule/outbound.
    pub async fn acl_test(
        cfg: &ServerConfig,
        target: &str,
        opts: &AclTestOptions,
    ) -> Result<AclTestReport> {
        let engine = Self::from_config(cfg)?;
        engine.warm_geo().await?;
        ensure!(
            engine.policy.is_some(),
            "no ACL configured (acl.file, acl.inline, acl.rules or acl.rulesFile)"
        );
        let (raw_host, raw_port) = split_host_port(target)?;
        let port: u16 = raw_port
            .parse()
            .map_err(|_| anyhow!("invalid port {raw_port:?}"))?;
        ensure!(port != 0, "invalid port {raw_port:?}");
        // Validate the destination the same way the server does.
        let normalized_target = format_addr(&raw_host, port);
        let _ = host_port(&normalized_target, None)?;
        let proto = Protocol::parse(&opts.proto)
            .ok_or_else(|| anyhow!("invalid protocol {:?} (want tcp or udp)", opts.proto))?;
        let client_addr = parse_test_client(&opts.client)?;
        let ipv4 = parse_test_ipv4(opts.ipv4.as_deref())?;
        let ipv6 = parse_test_ipv6(opts.ipv6.as_deref())?;
        let manual_ips = ipv4.is_some() || ipv6.is_some() || opts.no_resolve;
        let mut req = AddrEx::new(
            raw_host.clone(),
            port,
            RequestInfo::new(opts.auth_id.clone(), client_addr),
        );
        if manual_ips {
            req.resolve = Some(ResolveInfo {
                ipv4,
                ipv6,
                err: None,
            });
        } else if let Some(resolver) = engine.resolver() {
            // Resolve before ACL, like the server pipeline does, so the
            // reported addresses are the ones the ACL saw (before hijack).
            let info = resolver.resolve(&req.host).await;
            req.resolve = Some(info);
        }
        let resolved_before = req.resolve.clone();
        let prepared = engine.prepare(&mut req, proto).await?;
        let resolved_text = if manual_ips {
            format!("{} (given)", format_test_ips(resolved_before.as_ref()))
        } else {
            match resolved_before.as_ref() {
                Some(info) if info.err.is_some() && info.is_empty() => {
                    format!("failed: {}", info.err.as_deref().unwrap_or_default())
                }
                Some(info) => format_test_ips(Some(info)),
                None => "no addresses".to_owned(),
            }
        };
        let mut request_text = format!("{} {}", proto.as_str(), format_addr(&raw_host, port));
        if !opts.auth_id.is_empty() {
            request_text.push_str(&format!(", auth.id {:?}", opts.auth_id));
        }
        if let Some(addr) = client_addr {
            request_text.push_str(&format!(", client {addr}"));
        }
        let rule_text = match &prepared.rule {
            Some(rule) => format!(
                "{}: {}, match: {}",
                rule.source, rule.outbound, rule.match_text
            ),
            None => "none matched, using the default outbound".to_owned(),
        };
        let hijacked = prepared.hijack.map(|ip| format_addr(&ip.to_string(), port));
        Ok(AclTestReport {
            request: request_text,
            resolved: resolved_text,
            rule: rule_text,
            outbound: prepared.outbound_display(),
            hijacked,
        })
    }
}

/// Options for [`Engine::acl_test`].
#[derive(Clone, Debug)]
pub struct AclTestOptions {
    /// `tcp` (default) or `udp`.
    pub proto: String,
    /// Value for `auth.id`.
    pub auth_id: String,
    /// Client address: IP or IP:port.
    pub client: Option<String>,
    /// Use this as the resolved IPv4 address instead of resolving.
    pub ipv4: Option<String>,
    /// Use this as the resolved IPv6 address instead of resolving.
    pub ipv6: Option<String>,
    /// Don't resolve the host (no IP addresses).
    pub no_resolve: bool,
}

impl Default for AclTestOptions {
    fn default() -> Self {
        Self {
            proto: "tcp".into(),
            auth_id: String::new(),
            client: None,
            ipv4: None,
            ipv6: None,
            no_resolve: false,
        }
    }
}

/// Result of [`Engine::acl_test`], formatted like upstream `hysteria acl test`.
#[derive(Clone, Debug)]
pub struct AclTestReport {
    pub request: String,
    pub resolved: String,
    pub rule: String,
    pub outbound: String,
    pub hijacked: Option<String>,
}

impl AclTestReport {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("{:<10} {}\n", "Request:", self.request));
        out.push_str(&format!("{:<10} {}\n", "Resolved:", self.resolved));
        out.push_str(&format!("{:<10} {}\n", "Rule:", self.rule));
        out.push_str(&format!("{:<10} {}\n", "Outbound:", self.outbound));
        if let Some(hijacked) = &self.hijacked {
            out.push_str(&format!("{:<10} {}\n", "Hijacked:", hijacked));
        }
        out
    }
}

fn format_test_ips(info: Option<&ResolveInfo>) -> String {
    let mut parts = Vec::new();
    if let Some(info) = info {
        if let Some(ip) = info.ipv4 {
            parts.push(format!("ipv4 {ip}"));
        }
        if let Some(ip) = info.ipv6 {
            parts.push(format!("ipv6 {ip}"));
        }
    }
    if parts.is_empty() {
        "no addresses".to_owned()
    } else {
        parts.join(", ")
    }
}

fn split_host_port(target: &str) -> Result<(String, String)> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("invalid target {target:?}"))?;
        ensure!(
            host.parse::<Ipv6Addr>().is_ok(),
            "invalid IPv6 address {host:?}"
        );
        return Ok((host.to_owned(), port.to_owned()));
    }
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid target {target:?}: missing port"))?;
    ensure!(!host.is_empty(), "invalid target {target:?}");
    ensure!(!port.is_empty(), "invalid target {target:?}");
    Ok((host.to_owned(), port.to_owned()))
}

fn parse_test_client(s: &Option<String>) -> Result<Option<SocketAddr>> {
    let Some(raw) = s.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 0)));
    }
    bail!("invalid client address {raw:?} (want IP or IP:port)")
}

fn parse_test_ipv4(raw: Option<&str>) -> Result<Option<Ipv4Addr>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<Ipv4Addr>()
        .map(Some)
        .map_err(|_| anyhow!("invalid IPv4 address {raw:?}"))
}

fn parse_test_ipv6(raw: Option<&str>) -> Result<Option<Ipv6Addr>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<Ipv6Addr>()
        .map(Some)
        .map_err(|_| anyhow!("invalid IPv6 address {raw:?}"))
}

// Re-export commonly used config types for CLI code.
pub use crate::config::{OutboundDirect, OutboundHttp, OutboundSocks5};
