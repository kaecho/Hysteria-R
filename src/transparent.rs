//! Linux transparent proxy listeners: TPROXY (TCP and UDP) and TCP REDIRECT.
//!
//! On Linux, [`bind`] creates the configured listeners and [`Listeners::run`]
//! serves them. Interception itself (iptables/nftables rules and policy
//! routing) is configured by the operator, as with upstream Hysteria.
//!
//! TPROXY TCP: the listening socket sets `IP_TRANSPARENT`/`IPV6_TRANSPARENT`;
//! after `accept`, `local_addr()` is the original destination.
//!
//! UDP TPROXY: the listening socket also sets
//! `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`; the original destination comes
//! from the `recvmsg` control message. Each `(source, destination)` pair gets
//! a connected socket bound to the original destination so replies keep the
//! original source address.
//!
//! TCP REDIRECT: a plain listener; `SO_ORIGINAL_DST` (IPv4) or
//! `IP6T_SO_ORIGINAL_DST` (IPv6) recovers the pre-redirect destination.
//!
//! Other platforms compile this module but reject configured transparent
//! listeners with "not supported on this platform".

use anyhow::{Result, bail};
use std::net::SocketAddr;

use crate::{Client, config::ClientConfig};

/// Bound transparent listeners.
///
/// [`Listeners::addresses`] reports the local addresses before running so
/// [`crate::Client::run`] can announce them like ordinary listeners.
pub struct Listeners {
    addresses: Vec<SocketAddr>,
    #[cfg(target_os = "linux")]
    entries: Vec<linux::Entry>,
}

impl Listeners {
    /// Local addresses the configured listeners are bound to.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Whether any transparent listener is configured.
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }

    /// Serve all bound listeners until one stops or fails.
    pub async fn run(self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut tasks = tokio::task::JoinSet::new();
            for entry in self.entries {
                tasks.spawn(entry.run());
            }
            return match tasks.join_next().await {
                Some(result) => result?,
                None => bail!("no transparent listeners"),
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            bail!("transparent proxy is not supported on this platform")
        }
    }
}

/// Bind the transparent proxy listeners configured in `cfg`.
///
/// Must be called from inside a Tokio runtime. Every configured listener is
/// bound before this returns, so a failure leaves no partially running
/// service behind.
pub fn bind(client: Client, cfg: &ClientConfig) -> Result<Listeners> {
    #[cfg(target_os = "linux")]
    {
        let (entries, addresses) = linux::bind(client, cfg)?;
        Ok(Listeners { addresses, entries })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = client;
        if cfg.tcp_tproxy.is_some() || cfg.udp_tproxy.is_some() || cfg.tcp_redirect.is_some() {
            bail!("transparent proxy is not supported on this platform");
        }
        Ok(Listeners {
            addresses: Vec::new(),
        })
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::{Context, Result};
    use bytes::Bytes;
    use std::{
        collections::HashMap,
        io,
        mem::{size_of, zeroed},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        time::Duration,
    };
    use tokio::{
        io::Interest,
        net::{TcpListener, UdpSocket},
        sync::mpsc,
        task::JoinSet,
        time::{Instant, sleep_until},
    };

    use crate::{
        Client,
        config::{ClientConfig, listen_addr, seconds},
        datagram::MAX_PACKET,
        tcp,
    };

    const MAX_SESSIONS: usize = 128;
    const MAX_STREAMS: usize = 128;
    const CONTROL_WORDS: usize = 32;

    pub(super) enum Entry {
        TcpTProxy {
            listener: TcpListener,
            client: Client,
        },
        UdpTProxy {
            socket: UdpSocket,
            client: Client,
            idle: Duration,
        },
        TcpRedirect {
            listener: TcpListener,
            client: Client,
        },
    }

    impl Entry {
        pub(super) async fn run(self) -> Result<()> {
            match self {
                Self::TcpTProxy { listener, client } => tcp_tproxy(listener, client).await,
                Self::UdpTProxy {
                    socket,
                    client,
                    idle,
                } => udp_tproxy(socket, client, idle).await,
                Self::TcpRedirect { listener, client } => tcp_redirect(listener, client).await,
            }
        }
    }

    pub(super) fn bind(
        client: Client,
        cfg: &ClientConfig,
    ) -> Result<(Vec<Entry>, Vec<SocketAddr>)> {
        let mut entries = Vec::new();
        let mut addresses = Vec::new();
        if let Some(t) = &cfg.tcp_tproxy {
            let addr = listen_addr(&t.listen)?;
            let listener =
                tcp_listener(addr, true).with_context(|| format!("binding tcpTProxy on {addr}"))?;
            addresses.push(listener.local_addr()?);
            entries.push(Entry::TcpTProxy {
                listener,
                client: client.clone(),
            });
        }
        if let Some(t) = &cfg.udp_tproxy {
            let addr = listen_addr(&t.listen)?;
            let idle = seconds(t.timeout.as_deref(), 60, 1, 86400)?;
            let socket = udp_tproxy_listener(addr)
                .with_context(|| format!("binding udpTProxy on {addr}"))?;
            addresses.push(socket.local_addr()?);
            entries.push(Entry::UdpTProxy {
                socket,
                client: client.clone(),
                idle,
            });
        }
        if let Some(t) = &cfg.tcp_redirect {
            let addr = listen_addr(&t.listen)?;
            let listener = tcp_listener(addr, false)
                .with_context(|| format!("binding tcpRedirect on {addr}"))?;
            addresses.push(listener.local_addr()?);
            entries.push(Entry::TcpRedirect { listener, client });
        }
        Ok((entries, addresses))
    }

    fn family(addr: SocketAddr) -> libc::c_int {
        if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        }
    }

    fn new_socket(domain: libc::c_int, ty: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: `socket` either returns a fresh descriptor we own or -1.
        let fd = unsafe { libc::socket(domain, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn set_opt(
        fd: RawFd,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `fd` is valid and `value` stays alive for the duration of the call.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                std::ptr::from_ref(&value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: all-zero is a valid initial value for sockaddr_storage.
        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
                let sin = unsafe {
                    &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            SocketAddr::V6(v6) => {
                // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in6.
                let sin6 = unsafe {
                    &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    }

    fn bind_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
        let (storage, len) = sockaddr(addr);
        // SAFETY: `storage` holds a valid sockaddr of length `len` and `fd` is valid.
        let rc = unsafe {
            libc::bind(
                fd,
                std::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn connect_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
        let (storage, len) = sockaddr(addr);
        // SAFETY: `storage` holds a valid sockaddr of length `len` and `fd` is valid.
        let rc = unsafe {
            libc::connect(
                fd,
                std::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn listen_fd(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fd` is a bound TCP socket.
        let rc = unsafe { libc::listen(fd, 1024) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn set_v6only(fd: RawFd, family: libc::c_int, only: bool) -> io::Result<()> {
        if family == libc::AF_INET6 {
            set_opt(fd, libc::SOL_IPV6, libc::IPV6_V6ONLY, i32::from(only))?;
        }
        Ok(())
    }

    fn set_transparent(fd: RawFd, family: libc::c_int, v6only: bool) -> io::Result<()> {
        match family {
            libc::AF_INET => set_opt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1),
            libc::AF_INET6 => {
                set_v6only(fd, family, v6only)?;
                set_opt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
                // Some kernels also consult the IPv4 flag on IPv6 sockets.
                let _ = set_opt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported address family",
            )),
        }
    }

    fn tcp_listener(addr: SocketAddr, transparent: bool) -> io::Result<TcpListener> {
        let family = family(addr);
        let fd = new_socket(family, libc::SOCK_STREAM)?;
        let raw = fd.as_raw_fd();
        set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        if transparent {
            // TCP TPROXY uses a dual-stack IPv6 socket for `[::]:port` so
            // IPv4-mapped connections are accepted too. `:port` stays IPv4.
            set_transparent(raw, family, false)?;
        } else {
            // TCP REDIRECT is a plain listener; `[::]:port` is dual-stack.
            set_v6only(raw, family, false)?;
        }
        bind_addr(raw, addr)?;
        listen_fd(raw)?;
        let listener = std::net::TcpListener::from(fd);
        TcpListener::from_std(listener)
    }

    fn udp_tproxy_listener(addr: SocketAddr) -> io::Result<UdpSocket> {
        let family = family(addr);
        let fd = new_socket(family, libc::SOCK_DGRAM)?;
        let raw = fd.as_raw_fd();
        set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        if family == libc::AF_INET {
            set_opt(raw, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
            set_opt(raw, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        } else {
            // The kernel's IPv4 TPROXY UDP lookup does not match dual-stack
            // IPv6 sockets, so `[::]:port` is deliberately IPv6-only here.
            set_transparent(raw, family, true)?;
            set_opt(raw, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
        }
        bind_addr(raw, addr)?;
        let socket = std::net::UdpSocket::from(fd);
        UdpSocket::from_std(socket)
    }

    /// Connected reply socket for one intercepted UDP pair: bound to the
    /// original destination and connected to the local client.
    fn pair_socket(dst: SocketAddr, src: SocketAddr) -> io::Result<UdpSocket> {
        let family = family(dst);
        let fd = new_socket(family, libc::SOCK_DGRAM)?;
        let raw = fd.as_raw_fd();
        set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        set_transparent(raw, family, true)?;
        bind_addr(raw, dst)?;
        connect_addr(raw, src)?;
        let socket = std::net::UdpSocket::from(fd);
        UdpSocket::from_std(socket)
    }

    fn normalize_target(addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, v6.port())),
                None => addr,
            },
            SocketAddr::V4(_) => addr,
        }
    }

    /// Parse a raw `sockaddr_in`/`sockaddr_in6` byte buffer. The address
    /// family is stored in host byte order, the port and address in network
    /// byte order.
    fn parse_sockaddr_bytes(data: &[u8]) -> Option<SocketAddr> {
        if data.len() < size_of::<libc::sa_family_t>() {
            return None;
        }
        let family = u16::from_ne_bytes([data[0], data[1]]) as libc::c_int;
        match family {
            libc::AF_INET => {
                if data.len() < size_of::<libc::sockaddr_in>() {
                    return None;
                }
                // SAFETY: the buffer is at least sockaddr_in-sized and may be unaligned.
                let sin =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::sockaddr_in>()) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                Some(SocketAddr::V4(SocketAddrV4::new(
                    ip,
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                if data.len() < size_of::<libc::sockaddr_in6>() {
                    return None;
                }
                // SAFETY: the buffer is at least sockaddr_in6-sized and may be unaligned.
                let sin6 =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::sockaddr_in6>()) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// Extract `IP_ORIGDSTADDR`/`IPV6_ORIGDSTADDR` from a `recvmsg` control
    /// buffer.
    ///
    /// # Safety
    ///
    /// `msg` must be a `msghdr` filled by `recvmsg` whose `msg_control` points
    /// to at least `msg_controllen` initialized bytes.
    unsafe fn parse_orig_dst_msg(msg: &libc::msghdr) -> Option<SocketAddr> {
        // SAFETY: the caller guarantees `msg` is a valid recvmsg result.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` points inside the valid control buffer.
            let (level, kind, len) = unsafe {
                (
                    (*cmsg).cmsg_level,
                    (*cmsg).cmsg_type,
                    (*cmsg).cmsg_len as usize,
                )
            };
            if (level == libc::SOL_IP && kind == libc::IP_RECVORIGDSTADDR)
                || (level == libc::SOL_IPV6 && kind == libc::IPV6_RECVORIGDSTADDR)
            {
                // SAFETY: `CMSG_LEN(0)` is the constant header size.
                let header = unsafe { libc::CMSG_LEN(0) } as usize;
                if len >= header {
                    // SAFETY: `cmsg_len` covers the header plus `len - header` payload bytes.
                    let data =
                        unsafe { std::slice::from_raw_parts(libc::CMSG_DATA(cmsg), len - header) };
                    if let Some(addr) = parse_sockaddr_bytes(data) {
                        return Some(addr);
                    }
                }
            }
            // SAFETY: `cmsg` belongs to `msg`; CMSG_NXTHDR stays inside msg_control.
            cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
        }
        None
    }

    struct Datagram {
        len: usize,
        src: SocketAddr,
        dst: SocketAddr,
    }

    fn recv_orig_dst(
        fd: RawFd,
        buf: &mut [u8],
        control: &mut [u64; CONTROL_WORDS],
    ) -> io::Result<Option<Datagram>> {
        // SAFETY: all-zero is a valid initial value for sockaddr_storage and msghdr.
        let mut name: libc::sockaddr_storage = unsafe { zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = std::ptr::from_mut(&mut name).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = std::ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(control);
        // SAFETY: `msg` references valid writable buffers for the duration of the call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Ok(None);
        }
        let name_len = msg.msg_namelen as usize;
        if name_len == 0 || name_len > size_of::<libc::sockaddr_storage>() {
            return Ok(None);
        }
        // SAFETY: the kernel wrote `name_len` bytes into `name`.
        let name_bytes =
            unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&name).cast::<u8>(), name_len) };
        let Some(src) = parse_sockaddr_bytes(name_bytes) else {
            return Ok(None);
        };
        // SAFETY: `msg` is a valid recvmsg result.
        let Some(dst) = (unsafe { parse_orig_dst_msg(&msg) }) else {
            return Ok(None);
        };
        Ok(Some(Datagram {
            len: n as usize,
            src,
            dst,
        }))
    }

    async fn recv_datagram(
        socket: &UdpSocket,
        buf: &mut [u8],
        control: &mut [u64; CONTROL_WORDS],
    ) -> io::Result<Option<Datagram>> {
        let fd = socket.as_raw_fd();
        socket
            .async_io(Interest::READABLE, || recv_orig_dst(fd, buf, control))
            .await
    }

    fn getsockopt_original_dst(
        fd: RawFd,
        level: libc::c_int,
        name: libc::c_int,
    ) -> io::Result<Option<SocketAddr>> {
        // SAFETY: all-zero is a valid initial value for sockaddr_storage.
        let mut buf: libc::sockaddr_storage = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `buf` and `len` are valid for the duration of the call.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                std::ptr::from_mut(&mut buf).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len == 0 || len > size_of::<libc::sockaddr_storage>() {
            return Ok(None);
        }
        // SAFETY: the kernel wrote `len` bytes into `buf`.
        let bytes =
            unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&buf).cast::<u8>(), len) };
        Ok(parse_sockaddr_bytes(bytes))
    }

    fn original_dst(fd: RawFd) -> io::Result<SocketAddr> {
        let mut last = None;
        for (level, name) in [
            (libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST),
            (libc::SOL_IP, libc::SO_ORIGINAL_DST),
        ] {
            match getsockopt_original_dst(fd, level, name) {
                Ok(Some(addr)) => return Ok(addr),
                Ok(None) => {
                    last = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid original destination",
                    ));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "SO_ORIGINAL_DST unavailable")
        }))
    }

    async fn tcp_tproxy(listener: TcpListener, client: Client) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(done) = tasks.join_next() => done?,
                incoming = tcp::accept(&listener), if tasks.len() < MAX_STREAMS => {
                    let (mut local, peer) = incoming?;
                    // With TPROXY the accepted socket's local address is the
                    // destination the client originally connected to.
                    let target = normalize_target(local.local_addr()?);
                    let client = client.clone();
                    tasks.spawn(async move {
                        match client.tcp(&target.to_string()).await {
                            Ok(mut tunnel) => {
                                if let Err(e) = tokio::io::copy_bidirectional(&mut local, &mut tunnel).await {
                                    eprintln!("TCP TPROXY {peer} -> {target}: {e}");
                                }
                            }
                            Err(e) => eprintln!("TCP TPROXY {peer} -> {target}: {e}"),
                        }
                    });
                }
            }
        }
    }

    async fn tcp_redirect(listener: TcpListener, client: Client) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(done) = tasks.join_next() => done?,
                incoming = tcp::accept(&listener), if tasks.len() < MAX_STREAMS => {
                    let (mut local, peer) = incoming?;
                    let client = client.clone();
                    tasks.spawn(async move {
                        let target = match original_dst(local.as_raw_fd()) {
                            Ok(addr) => normalize_target(addr),
                            Err(e) => {
                                eprintln!("TCP redirect {peer}: cannot get original destination: {e}");
                                return;
                            }
                        };
                        match client.tcp(&target.to_string()).await {
                            Ok(mut tunnel) => {
                                if let Err(e) = tokio::io::copy_bidirectional(&mut local, &mut tunnel).await {
                                    eprintln!("TCP redirect {peer} -> {target}: {e}");
                                }
                            }
                            Err(e) => eprintln!("TCP redirect {peer} -> {target}: {e}"),
                        }
                    });
                }
            }
        }
    }

    async fn udp_tproxy(socket: UdpSocket, client: Client, idle: Duration) -> Result<()> {
        let mut tasks = JoinSet::new();
        let mut sessions: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Bytes>> = HashMap::new();
        let mut buf = vec![0u8; MAX_PACKET + 1];
        let mut control = [0u64; CONTROL_WORDS];
        loop {
            let datagram = match recv_datagram(&socket, &mut buf, &mut control).await {
                Ok(Some(datagram)) => datagram,
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(done) = tasks.try_join_next() {
                done?;
            }
            sessions.retain(|_, tx| !tx.is_closed());
            if datagram.len == 0 || datagram.len > MAX_PACKET {
                continue;
            }
            let key = (datagram.src, datagram.dst);
            if let Some(tx) = sessions.get(&key) {
                // The kernel normally delivers follow-up packets to the
                // connected pair socket, but keep this path for races.
                let _ = tx.try_send(Bytes::copy_from_slice(&buf[..datagram.len]));
                continue;
            }
            if sessions.len() >= MAX_SESSIONS {
                continue;
            }
            let (tx, rx) = mpsc::channel(16);
            sessions.insert(key, tx);
            let init = Bytes::copy_from_slice(&buf[..datagram.len]);
            let client = client.clone();
            let target = datagram.dst.to_string();
            let (src, dst) = (datagram.src, datagram.dst);
            tasks.spawn(async move {
                if let Err(e) = udp_session(client, src, dst, target, idle, rx, init).await {
                    eprintln!("UDP TPROXY {src} -> {dst}: {e}");
                }
            });
        }
    }

    async fn udp_session(
        client: Client,
        src: SocketAddr,
        dst: SocketAddr,
        target: String,
        idle: Duration,
        mut rx: mpsc::Receiver<Bytes>,
        init: Bytes,
    ) -> Result<()> {
        let pair = pair_socket(dst, src)?;
        let mut udp = client.udp().await?;
        udp.send(&target, &init).await?;
        let mut buf = vec![0u8; MAX_PACKET + 1];
        let mut expires = Instant::now() + idle;
        loop {
            tokio::select! {
                Some(data) = rx.recv() => {
                    udp.send(&target, &data).await?;
                    expires = Instant::now() + idle;
                }
                result = pair.recv(&mut buf) => {
                    let n = result?;
                    if n == 0 || n > MAX_PACKET {
                        continue;
                    }
                    udp.send(&target, &buf[..n]).await?;
                    expires = Instant::now() + idle;
                }
                result = udp.recv() => {
                    let (_from, data) = result?;
                    pair.send(&data).await?;
                    expires = Instant::now() + idle;
                }
                _ = sleep_until(expires) => return Ok(()),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn ipv4_sockaddr(port: u16, ip: [u8; 4]) -> [u8; size_of::<libc::sockaddr_in>()] {
            let mut bytes = [0u8; size_of::<libc::sockaddr_in>()];
            bytes[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            bytes[2..4].copy_from_slice(&port.to_be_bytes());
            bytes[4..8].copy_from_slice(&ip);
            bytes
        }

        fn ipv6_sockaddr(port: u16, ip: [u8; 16]) -> [u8; size_of::<libc::sockaddr_in6>()] {
            let mut bytes = [0u8; size_of::<libc::sockaddr_in6>()];
            bytes[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            bytes[2..4].copy_from_slice(&port.to_be_bytes());
            bytes[8..24].copy_from_slice(&ip);
            bytes
        }

        #[test]
        fn parses_ipv4_and_ipv6_sockaddr_bytes() {
            let v4 = ipv4_sockaddr(18080, [198, 51, 100, 10]);
            assert_eq!(
                parse_sockaddr_bytes(&v4),
                Some("198.51.100.10:18080".parse().unwrap())
            );

            let mut ip = [0u8; 16];
            ip[..15].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            ip[15] = 1;
            let v6 = ipv6_sockaddr(443, ip);
            assert_eq!(
                parse_sockaddr_bytes(&v6),
                Some("[2001:db8::1]:443".parse().unwrap())
            );
        }

        #[test]
        fn rejects_truncated_or_unknown_sockaddrs() {
            assert_eq!(parse_sockaddr_bytes(&[]), None);
            assert_eq!(parse_sockaddr_bytes(&[0x02, 0x00]), None);
            let mut unknown = ipv4_sockaddr(80, [127, 0, 0, 1]);
            unknown[..2].copy_from_slice(&99u16.to_ne_bytes());
            assert_eq!(parse_sockaddr_bytes(&unknown), None);
            let v6 = ipv6_sockaddr(443, [0; 16]);
            assert_eq!(parse_sockaddr_bytes(&v6[..20]), None);
        }

        #[test]
        fn parses_original_destination_cmsg() {
            let sockaddr = ipv4_sockaddr(18080, [198, 51, 100, 10]);
            let mut control = [0u64; CONTROL_WORDS];
            // SAFETY: `control` is 8-byte aligned and large enough for the cmsg.
            unsafe {
                let cmsg = control.as_mut_ptr().cast::<libc::cmsghdr>();
                (*cmsg).cmsg_len = libc::CMSG_LEN(sockaddr.len() as u32) as _;
                (*cmsg).cmsg_level = libc::SOL_IP;
                (*cmsg).cmsg_type = libc::IP_RECVORIGDSTADDR;
                std::ptr::copy_nonoverlapping(
                    sockaddr.as_ptr(),
                    libc::CMSG_DATA(cmsg),
                    sockaddr.len(),
                );
                let mut msg: libc::msghdr = zeroed();
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(sockaddr.len() as u32) as _;
                assert_eq!(
                    parse_orig_dst_msg(&msg),
                    Some("198.51.100.10:18080".parse().unwrap())
                );
            }
        }

        #[test]
        fn ignores_unrelated_cmsg() {
            let sockaddr = ipv4_sockaddr(18080, [198, 51, 100, 10]);
            let mut control = [0u64; CONTROL_WORDS];
            // SAFETY: `control` is 8-byte aligned and large enough for the cmsg.
            unsafe {
                let cmsg = control.as_mut_ptr().cast::<libc::cmsghdr>();
                (*cmsg).cmsg_len = libc::CMSG_LEN(sockaddr.len() as u32) as _;
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SO_TIMESTAMP;
                std::ptr::copy_nonoverlapping(
                    sockaddr.as_ptr(),
                    libc::CMSG_DATA(cmsg),
                    sockaddr.len(),
                );
                let mut msg: libc::msghdr = zeroed();
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(sockaddr.len() as u32) as _;
                assert_eq!(parse_orig_dst_msg(&msg), None);
            }
        }

        #[test]
        fn normalizes_v4_mapped_targets() {
            assert_eq!(
                normalize_target("[::ffff:198.51.100.10]:80".parse().unwrap()),
                "198.51.100.10:80".parse().unwrap()
            );
            assert_eq!(
                normalize_target("[2001:db8::1]:80".parse().unwrap()),
                "[2001:db8::1]:80".parse().unwrap()
            );
        }
    }
}
