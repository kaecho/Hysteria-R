use anyhow::{Context, Result, bail, ensure};
use quinn::{Connection, RecvStream, SendStream};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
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
    proxy, transport, udp, wire,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Cloneable client. All local listeners use a single authenticated connection.
/// After a disconnect, the next request obtains a new connection under one lock.
#[derive(Clone)]
pub struct Client(Arc<Inner>);

struct Inner {
    cfg: ClientConfig,
    crypto: quinn::ClientConfig,
    current: Mutex<Option<Arc<Session>>>,
}

pub(crate) struct Session {
    pub conn: Connection,
    pub udp: Option<udp::Router>,
    _drivers: JoinSet<()>,
    pub pacer: crate::bandwidth::Pacer,
    _endpoint: quinn::Endpoint,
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
        let crypto = transport::client_config(&cfg)?;
        let client = Self(Arc::new(Inner {
            cfg,
            crypto,
            current: Mutex::new(None),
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
        for addr in addrs.take(4) {
            let endpoint = transport::client_endpoint(addr, self.0.crypto.clone(), cfg)?;
            let conn = match timeout(CONNECT_TIMEOUT, endpoint.connect(addr, &cfg.tls.sni)?).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => {
                    last_error = Some(anyhow::Error::from(e));
                    continue;
                }
                Err(e) => {
                    last_error = Some(e.into());
                    continue;
                }
            };
            let secret = http::HeaderValue::from_bytes(cfg.auth.as_bytes())?;
            let (mut driver, sender, udp_enabled, pacer) = timeout(
                CONNECT_TIMEOUT,
                auth::login(&conn, secret, cfg.require_udp, cfg.bandwidth),
            )
            .await??;
            let mut drivers = JoinSet::new();
            let c = conn.clone();
            drivers.spawn(async move {
                let _sender = sender;
                driver.wait_idle().await;
                c.close(0x100u32.into(), b"");
            });
            let udp = udp_enabled.then(|| udp::Router::start(&conn, &mut drivers));
            let session = Arc::new(Session {
                conn,
                udp,
                _drivers: drivers,
                pacer,
                _endpoint: endpoint,
                retired: AtomicBool::new(false),
            });
            *guard = Some(session.clone());
            return Ok(session);
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no server addresses")))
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
            addresses.push(listener.local_addr()?);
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
            addresses.push(socket.local_addr()?);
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
            addresses.push(listener.local_addr()?);
            listeners.spawn(proxy::serve(listener, self.clone(), socks, http));
        }
        let transparent = crate::transparent::bind(self.clone(), cfg)?;
        addresses.extend_from_slice(transparent.addresses());
        if !transparent.is_empty() {
            listeners.spawn(async move { transparent.run().await });
        }
        ensure!(!addresses.is_empty(), "no client listeners configured");
        for address in addresses {
            eprintln!("client ready {address}");
        }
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
