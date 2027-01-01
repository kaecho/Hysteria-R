use anyhow::{Context, Result, bail, ensure};
use quinn::{Connection, RecvStream, SendStream};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, UdpSocket},
    sync::Mutex,
    task::JoinSet,
    time::timeout,
};

use crate::{
    auth,
    config::{ClientConfig, host_port, listen_addr, seconds},
    mimic::{self, Instance as MimicInstance},
    proxy, realm, transport, udp, wire,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Cloneable client. All local listeners use a single authenticated connection.
/// After a disconnect, the next request obtains a new connection under one lock.
#[derive(Clone)]
pub struct Client(Arc<Inner>);

struct Inner {
    cfg: ClientConfig,
    /// Updated in place if the server rejects ECH and advertises retry configs.
    crypto: RwLock<quinn::ClientConfig>,
    realm_addr: Option<realm::Addr>,
    /// Mimic child process, when `mimic.enabled` is set.
    _mimic: Option<MimicInstance>,
    current: Mutex<Option<Arc<Session>>>,
    /// Successful connection count, reported in `connected to server`.
    connects: AtomicU64,
}

pub(crate) struct Session {
    pub conn: Connection,
    pub udp: Option<udp::Router>,
    _drivers: JoinSet<()>,
    pub pacer: crate::bandwidth::Pacer,
    _endpoint: quinn::Endpoint,
    /// Keeps an optional realm gateway port mapping alive with the session.
    _realm: Option<realm::PortMapGuard>,
    retired: AtomicBool,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0x100u32.into(), b"");
    }
}

impl Client {
    pub async fn new(mut cfg: ClientConfig) -> Result<Self> {
        cfg.normalize()?;
        let realm_addr = realm::parse_client_addr(&cfg.server)?;
        if let Some(addr) = &realm_addr {
            realm::validate_client(&cfg.realm, addr)?;
            if cfg.tls.sni.is_empty() {
                cfg.tls.sni = addr.host.clone();
            }
            ensure!(
                cfg.transport.udp.hop_interval.is_none()
                    && cfg.transport.udp.min_hop_interval.is_none()
                    && cfg.transport.udp.max_hop_interval.is_none(),
                "port hopping is not supported with realms"
            );
        }
        if let Some(tun) = &cfg.tun {
            crate::tun::validate_config(tun)?;
        }
        let mimic = if cfg.mimic.enabled {
            let port = *cfg.server_ports.first().context("no server port")?;
            let addrs: Vec<std::net::SocketAddr> = if let Ok(ip) = cfg.server_host.parse::<IpAddr>()
            {
                vec![std::net::SocketAddr::new(ip, port)]
            } else {
                timeout(
                    CONNECT_TIMEOUT,
                    tokio::net::lookup_host((cfg.server_host.as_str(), port)),
                )
                .await??
                .collect()
            };
            ensure!(!addrs.is_empty(), "no server addresses for mimic");
            mimic::start(&cfg.mimic, mimic::Role::Client, &addrs).await?
        } else {
            None
        };
        let crypto = transport::client_config(&cfg)?;
        let client = Self(Arc::new(Inner {
            cfg,
            crypto: RwLock::new(crypto),
            realm_addr,
            _mimic: mimic,
            current: Mutex::new(None),
            connects: AtomicU64::new(0),
        }));
        if !client.0.cfg.lazy {
            client.session().await?;
        }
        Ok(client)
    }

    async fn session(&self) -> Result<Arc<Session>> {
        let mut guard = self.0.current.lock().await;
        if let Some(s) = guard.as_ref()
            && !s.retired.load(Ordering::Relaxed)
            && s.conn.close_reason().is_none()
        {
            return Ok(s.clone());
        }
        *guard = None;
        let cfg = &self.0.cfg;
        if let Some(addr) = &self.0.realm_addr {
            let mut ech_retried = false;
            loop {
                let prepared = realm::prepare_client(cfg, addr).await?;
                let socket = crate::obfs::wrap_obfs(prepared.socket, &cfg.obfs)
                    .context("realm obfuscation setup failed")?;
                let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
                    crate::chrome::endpoint_config_for(cfg),
                    None,
                    socket,
                    Arc::new(quinn::TokioRuntime),
                )
                .context("realm QUIC endpoint setup failed")?;
                endpoint.set_default_client_config(self.crypto());
                let conn = match timeout(
                    CONNECT_TIMEOUT,
                    endpoint.connect(prepared.peer_addr, &cfg.tls.sni)?,
                )
                .await
                {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => {
                        let err = anyhow::Error::from(e);
                        if self.prepare_ech_retry(&err, &mut ech_retried)? {
                            continue;
                        }
                        return Err(if ech_retried {
                            err.context("ECH retry with the server-provided config failed")
                        } else {
                            err
                        });
                    }
                    Err(e) => return Err(e.into()),
                };
                let session = self.establish(endpoint, conn, prepared.guard).await?;
                *guard = Some(session.clone());
                return Ok(session);
            }
        }
        let port = cfg
            .server_ports
            .first()
            .copied()
            .context("no server port")?;
        let addrs = timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((cfg.server_host.as_str(), port)),
        )
        .await??;
        let mut last_error = None;
        let mut ech_retried = false;
        for addr in addrs.take(4) {
            loop {
                let endpoint = transport::client_endpoint(addr, self.crypto(), cfg)?;
                let conn =
                    match timeout(CONNECT_TIMEOUT, endpoint.connect(addr, &cfg.tls.sni)?).await {
                        Ok(Ok(conn)) => conn,
                        Ok(Err(e)) => {
                            let err = anyhow::Error::from(e);
                            if self.prepare_ech_retry(&err, &mut ech_retried)? {
                                continue;
                            }
                            last_error = Some(if ech_retried {
                                err.context("ECH retry with the server-provided config failed")
                            } else {
                                err
                            });
                            break;
                        }
                        Err(e) => {
                            last_error = Some(e.into());
                            break;
                        }
                    };
                let session = self.establish(endpoint, conn, None).await?;
                *guard = Some(session.clone());
                return Ok(session);
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no server addresses")))
    }

    /// Current QUIC client configuration (including any ECH retry configs
    /// learned from the server).
    fn crypto(&self) -> quinn::ClientConfig {
        self.0
            .crypto
            .read()
            .expect("client crypto lock poisoned")
            .clone()
    }

    /// If `err` is an ECH rejection carrying retry configs, install a client
    /// config built from those configs and return `Ok(true)` so the caller
    /// retries once. Only one retry is allowed per connection attempt.
    fn prepare_ech_retry(&self, err: &anyhow::Error, retried: &mut bool) -> Result<bool> {
        if *retried {
            return Ok(false);
        }
        let Some(list) = transport::ech_retry_configs(err) else {
            return Ok(false);
        };
        *retried = true;
        match transport::client_config_with_ech(&self.0.cfg, &list) {
            Ok(crypto) => {
                *self.0.crypto.write().expect("client crypto lock poisoned") = crypto;
                Ok(true)
            }
            Err(build) => Err(anyhow::anyhow!(
                "ECH was rejected and the server's retry configs are unusable: {build:#} (rejection: {err:#})"
            )),
        }
    }

    /// Authenticate a freshly connected QUIC endpoint and wrap it into a
    /// session. Realm sessions keep their optional port-mapping guard alive.
    async fn establish(
        &self,
        endpoint: quinn::Endpoint,
        conn: Connection,
        realm_guard: Option<realm::PortMapGuard>,
    ) -> Result<Arc<Session>> {
        let cfg = &self.0.cfg;
        let secret = http::HeaderValue::from_bytes(cfg.auth.as_bytes())?;
        let (mut driver, sender, udp_enabled, pacer, tx) = timeout(
            CONNECT_TIMEOUT,
            auth::login(&conn, secret, cfg.require_udp, cfg.bandwidth),
        )
        .await??;
        let count = self.0.connects.fetch_add(1, Ordering::Relaxed) + 1;
        // Dual-stack realm sockets report IPv4 peers as IPv4-mapped IPv6; show
        // the same plain address upstream Hysteria logs.
        let peer = crate::realm::unmap_addr(conn.remote_address());
        crate::log_info!(
            "connected to server",
            "addr" => peer,
            "udpEnabled" => udp_enabled,
            "tx" => tx,
            "count" => count
        );
        let mut drivers = JoinSet::new();
        let c = conn.clone();
        drivers.spawn(async move {
            let _sender = sender;
            driver.wait_idle().await;
            c.close(0x100u32.into(), b"");
        });
        let udp = udp_enabled.then(|| udp::Router::start(&conn, &mut drivers));
        Ok(Arc::new(Session {
            conn,
            udp,
            _drivers: drivers,
            pacer,
            _endpoint: endpoint,
            _realm: realm_guard,
            retired: AtomicBool::new(false),
        }))
    }

    /// Open a bidirectional stream. A target name is resolved by the remote server.
    pub async fn tcp(&self, target: &str) -> Result<Tunnel> {
        if target != "@SpeedTest:0" {
            host_port(target, None)?;
        }
        let request = wire::request(target)?;
        let session = self.session().await?;
        let (mut send, recv) = timeout(CONNECT_TIMEOUT, session.conn.open_bi()).await??;
        timeout(CONNECT_TIMEOUT, send.write_all(&request)).await??;
        let current = session.clone();
        let response = async move {
            let mut recv = recv;
            match timeout(
                CONNECT_TIMEOUT + Duration::from_secs(2),
                wire::read_response(&mut recv),
            )
            .await
            {
                Ok(Ok(())) => Ok(recv),
                Ok(Err(e)) => Err(io::Error::other(e)),
                Err(_) => {
                    // Do not replay a potentially delivered request.
                    // Replace this session for future dials without interrupting
                    // healthy streams or associations that still hold a reference.
                    current.retired.store(true, Ordering::Relaxed);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TCP response timeout",
                    ))
                }
            }
        };
        let reader = if self.0.cfg.fast_open {
            Reader::Pending(Box::pin(response))
        } else {
            Reader::Ready(response.await?)
        };
        Ok(Tunnel {
            stream: tokio::io::join(reader, session.pacer.writer(send)),
            _session: session,
        })
    }

    /// Allocate an independent UDP association on the current connection.
    pub async fn udp(&self) -> Result<udp::UdpSession> {
        let s = self.session().await?;
        s.udp
            .as_ref()
            .context("UDP unavailable")?
            .register(s.clone())
    }

    pub async fn rtt(&self) -> Result<Duration> {
        Ok(self.session().await?.conn.rtt())
    }

    /// Run all configured listeners until cancellation or a listener failure.
    pub async fn run(&self) -> Result<()> {
        let cfg = &self.0.cfg;
        let mut listeners = JoinSet::new();
        let mut addresses = Vec::new();
        for f in &cfg.tcp_forwarding {
            let listener = TcpListener::bind(listen_addr(&f.listen)?).await?;
            let bound = listener.local_addr()?;
            addresses.push(bound);
            crate::log_info!("TCP forwarding listening", "addr" => bound, "remote" => &f.remote);
            let client = self.clone();
            let remote = f.remote.clone();
            listeners.spawn(async move { crate::tcp::forward(client, listener, remote).await });
        }
        for f in &cfg.udp_forwarding {
            let mut addr = listen_addr(&f.listen)?;
            // Legacy --listen :0 must bind TCP and UDP to the same assigned port.
            if cfg.require_udp
                && addr.port() == 0
                && let Some(tcp) = addresses.first()
            {
                addr.set_port(tcp.port());
            }
            let socket = UdpSocket::bind(addr).await?;
            let bound = socket.local_addr()?;
            addresses.push(bound);
            crate::log_info!("UDP forwarding listening", "addr" => bound, "remote" => &f.remote);
            let idle = seconds(f.timeout.as_deref(), 60, 1, 86400)?;
            let client = self.clone();
            let remote = f.remote.clone();
            listeners.spawn(async move { udp::forward(client, socket, remote, idle).await });
        }
        let mut proxies = Vec::new();
        if let Some(socks) = &cfg.socks5 {
            proxies.push((listen_addr(&socks.listen)?, Some(socks.clone()), None));
        }
        if let Some(http) = &cfg.http {
            let addr = listen_addr(&http.listen)?;
            if let Some(pair) = proxies.iter_mut().find(|p| p.0 == addr) {
                pair.2 = Some(http.clone());
            } else {
                proxies.push((addr, None, Some(http.clone())));
            }
        }
        for (addr, socks, http) in proxies {
            let listener = TcpListener::bind(addr).await?;
            let bound = listener.local_addr()?;
            addresses.push(bound);
            if socks.is_some() {
                crate::log_info!("SOCKS5 server listening", "addr" => bound);
            }
            if http.is_some() {
                crate::log_info!("HTTP proxy server listening", "addr" => bound);
            }
            listeners.spawn(proxy::serve(listener, self.clone(), socks, http));
        }
        let transparent = crate::transparent::bind(self.clone(), cfg)?;
        addresses.extend_from_slice(transparent.addresses());
        for (kind, bound) in transparent.named_addresses() {
            crate::log_info!(format!("{kind} listening"), "addr" => *bound);
        }
        if !transparent.is_empty() {
            listeners.spawn(async move { transparent.run().await });
        }
        let mut tun_name = None;
        if let Some(tun) = &cfg.tun {
            let server = crate::tun::TunServer::new(self.clone(), tun)?;
            tun_name = Some(server.config().name.clone());
            listeners.spawn(async move { server.run().await });
        }
        ensure!(
            !addresses.is_empty() || tun_name.is_some(),
            "no client listeners configured"
        );
        match listeners.join_next().await {
            Some(result) => result?,
            None => bail!("no listeners"),
        }
    }
}

type Handshake = Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>;
enum Reader {
    Pending(Handshake),
    Ready(RecvStream),
    Failed,
}
impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Self::Pending(f) = &mut *self {
            match std::task::ready!(f.as_mut().poll(cx)) {
                Ok(stream) => *self = Self::Ready(stream),
                Err(e) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(e));
                }
            }
        }
        match &mut *self {
            Self::Ready(r) => AsyncRead::poll_read(Pin::new(r), cx, buf),
            _ => Poll::Ready(Err(io::Error::other("TCP handshake failed"))),
        }
    }
}

/// Tokio duplex stream. Holding it keeps its authenticated QUIC session alive.
pub struct Tunnel {
    stream: tokio::io::Join<Reader, crate::bandwidth::Paced<SendStream>>,
    _session: Arc<Session>,
}
impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
}
