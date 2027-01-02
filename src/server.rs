use anyhow::{Result, ensure};
use quinn::Endpoint;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

/// HTTP/3 `NO_ERROR`, matching upstream `closeErrCodeOK`.
const SHUTDOWN_CLOSE_CODE: u32 = 0x100;
/// Upper bound on waiting for `CONNECTION_CLOSE` to be transmitted and active
/// sessions to finish when shutting down.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

use crate::{
    acme::AcmeRuntime,
    auth::{self, Authenticator, Site},
    certloader::{self, LocalCertLoader, SniGuard},
    config::{ServerConfig, listen_addr, seconds},
    firewall::{self, Cleanup, ListenSpec},
    masq,
    mimic::{self, Instance as MimicInstance},
    outbound::Engine,
    realm,
    stats::{Stats, Traffic},
    tcp, transport, udp,
};

pub struct Server {
    endpoint: Endpoint,
    state: Arc<State>,
    api: Option<(TcpListener, String, Stats)>,
    /// Kept alive for as long as the server runs; dropping it stops ACME tasks.
    acme: Option<AcmeRuntime>,
    /// Realm registration/heartbeat/events runtime; `None` for regular servers.
    realm: Option<Arc<realm::RealmServerRuntime>>,
    /// Auto UDP port-range redirect rules; dropped with the server.
    firewall: Option<Cleanup>,
    /// Optional Mimic child process; dropped with the server.
    mimic: Option<MimicInstance>,
    /// Optional masquerade TCP listeners (`listenHTTP`/`listenHTTPS`).
    masq_http: Option<TcpListener>,
    masq_https: Option<TcpListener>,
    masq_acceptor: Option<tokio_rustls::TlsAcceptor>,
    masq_https_port: u16,
    masq_quic_port: u16,
    masq_force_https: bool,
}

struct State {
    auth: Authenticator,
    site: Arc<Site>,
    engine: Arc<Engine>,
    stats: Option<Stats>,
    speed: bool,
    udp: bool,
    idle: Duration,
    bw: crate::bandwidth::Bandwidth,
    ignore: bool,
}

#[derive(Clone)]
pub(crate) struct Peer {
    pub engine: Arc<Engine>,
    pub auth_id: Arc<str>,
    pub client_addr: SocketAddr,
    pub traffic: Arc<Traffic>,
    pub speed: bool,
    pub pacer: crate::bandwidth::Pacer,
}

impl State {
    fn from_config(cfg: &ServerConfig) -> Result<Self> {
        if let Some(obfs) = &cfg.obfs {
            obfs.validate()?;
        }
        let auth = Authenticator::new(&cfg.auth)?;
        let engine = Arc::new(Engine::from_config(cfg)?);
        let site = Site::new(cfg.masquerade.as_ref())?;
        if let Some(api) = &cfg.traffic_stats {
            listen_addr(&api.listen)?;
            ensure!(
                !api.secret.trim().is_empty() && http::HeaderValue::from_str(&api.secret).is_ok(),
                "trafficStats requires a nonempty secret even on loopback"
            );
        }
        let stats = cfg.traffic_stats.as_ref().map(|_| Stats::default());
        let idle = seconds(cfg.udp_idle_timeout.as_deref(), 60, 2, 600)?;
        Ok(Self {
            auth,
            site: Arc::new(site),
            engine,
            stats,
            speed: cfg.speed_test,
            udp: !cfg.disable_udp,
            idle,
            bw: cfg.bandwidth,
            ignore: cfg.ignore_client_bandwidth,
        })
    }

    async fn session(&self, incoming: quinn::Incoming) -> Result<()> {
        let conn = timeout(Duration::from_secs(10), incoming).await??;
        let udp = self.udp && conn.max_datagram_size().is_some();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let (mut http, tx) =
            tokio::time::timeout_at(deadline, crate::mux::channel(&conn)).await??;
        // Until the auth response has been issued, only the real HTTP/3 stack
        // receives streams. Never hand unauthenticated streams to the TCP relay.
        let (id, pacer, tx_rate) = {
            let login = tokio::time::timeout_at(
                deadline,
                auth::accept(
                    &mut http,
                    &conn,
                    &self.auth,
                    &self.site,
                    udp,
                    self.bw,
                    self.ignore,
                ),
            );
            tokio::pin!(login);
            loop {
                tokio::select! {
                    biased;
                    result=&mut login=>break result??,
                    pair=conn.accept_bi()=>{
                        let (send,recv)=pair?;
                        tx.try_send(crate::mux::HttpStream::new(send,recv,bytes::Bytes::new())).map_err(|_|anyhow::anyhow!("HTTP queue full"))?;
                    }
                }
            }
        };
        let addr = conn.remote_address();
        crate::log_info!("client connected", "addr" => addr, "id" => &id, "tx" => tx_rate);
        let peer = Peer {
            engine: self.engine.clone(),
            auth_id: id.clone().into(),
            client_addr: addr,
            traffic: Arc::new(Traffic::new(self.stats.clone(), id.clone(), &conn)),
            speed: self.speed,
            pacer,
        };
        let result = tokio::select! {
            result=tcp::serve(&conn,&peer,tx)=>result,
            result=auth::serve(&mut http,&self.site)=>result,
            result=udp::serve(&conn,&peer,self.idle),if udp=>result,
            _=conn.closed()=>Ok(()),
        };
        match &result {
            Ok(()) => crate::log_info!("client disconnected", "addr" => addr, "id" => &id),
            Err(error) => {
                crate::log_info!("client disconnected", "addr" => addr, "id" => &id, "error" => error)
            }
        }
        result
    }
}

fn endpoint_config(cfg: &ServerConfig) -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    if cfg.quic.disable_stateless_reset {
        endpoint.disable_stateless_reset();
    }
    // Upstream Hysteria assumes peers support 1200-byte datagrams even when
    // they omit `max_datagram_frame_size` (the official client omits it when
    // ChromeParrot is disabled). Match that behaviour so UDP stays available.
    endpoint.assume_peer_max_datagram_frame_size(1200);
    endpoint
}

fn listen(cfg: &ServerConfig) -> Result<ListenSpec> {
    firewall::parse_listen(if cfg.listen.is_empty() {
        ":443"
    } else {
        &cfg.listen
    })
}

fn validate_tls(cfg: &ServerConfig) -> Result<()> {
    if cfg.acme.is_some() {
        ensure!(
            cfg.tls.cert.as_os_str().is_empty() && cfg.tls.key.as_os_str().is_empty(),
            "tls.cert and tls.key must be empty when acme is configured"
        );
    } else {
        ensure!(
            !cfg.tls.cert.as_os_str().is_empty() && !cfg.tls.key.as_os_str().is_empty(),
            "tls.cert and tls.key are required when acme is not configured"
        );
    }
    Ok(())
}

/// Placeholder resolver used only to validate transport/TLS settings in ACME
/// mode; `Server::validate` never serves a handshake with it.
#[derive(Debug)]
struct NoCertificate;

impl rustls::server::ResolvesServerCert for NoCertificate {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

impl Server {
    pub fn validate(cfg: &ServerConfig) -> Result<()> {
        cfg.validate_common()?;
        State::from_config(cfg)?;
        validate_tls(cfg)?;
        let realm_addr = realm::parse_server_addr(&cfg.listen)?;
        if let Some(addr) = &realm_addr {
            realm::validate_server(&cfg.realm, addr)?;
        }
        if let Some(acme) = &cfg.acme {
            // Pure configuration validation: no sockets, no ACME requests.
            crate::acme::validate(acme)?;
            // Still validate QUIC transport settings and `tls.clientCA`.
            transport::server_config_with_resolver(cfg, Arc::new(NoCertificate))?;
        } else {
            transport::server_config(cfg)?;
        }
        if realm_addr.is_none() {
            listen(cfg)?;
        }
        if realm_addr.is_some() && cfg.mimic.enabled {
            anyhow::bail!("mimic cannot be used with realms");
        }
        if let Some(ech) = transport::ech_config_list(cfg)? {
            let _ = ech;
        }
        if cfg.acme.is_none() {
            LocalCertLoader::new(&cfg.tls)?;
        }
        Ok(())
    }

    pub async fn bind(cfg: ServerConfig) -> Result<Self> {
        cfg.validate_common()?;
        let state = Arc::new(State::from_config(&cfg)?);
        state.engine.warm_geo().await?;
        validate_tls(&cfg)?;
        let realm_addr = realm::parse_server_addr(&cfg.listen)?;
        if let Some(addr) = &realm_addr {
            realm::validate_server(&cfg.realm, addr)?;
        }
        let guard = SniGuard::parse(&cfg.tls.sni_guard)?;
        let (transport, acme, resolver) = match AcmeRuntime::prepare(&cfg).await? {
            Some(runtime) => {
                let resolver = certloader::guard_resolver(runtime.resolver(), guard);
                let transport = transport::server_config_with_resolver(&cfg, resolver.clone())?;
                (transport, Some(runtime), resolver)
            }
            None => {
                let loader = Arc::new(LocalCertLoader::new(&cfg.tls)?);
                let resolver = certloader::guard_resolver(loader, guard);
                let transport = transport::server_config_with_resolver(&cfg, resolver.clone())?;
                (transport, None, resolver)
            }
        };
        if let Some(list) = transport::ech_config_list(&cfg)? {
            crate::log_info!(
                "ECH enabled, set the following config list on clients (tls.ech)",
                "configList" => crate::ech::config_list_base64(&list)
            );
        }
        let (endpoint, realm_runtime, firewall) = if let Some(addr) = realm_addr {
            let prepared = realm::prepare_server(&cfg, &addr).await?;
            let socket = match crate::obfs::wrap_obfs(prepared.conn.clone(), &cfg.obfs) {
                Ok(socket) => socket,
                Err(err) => {
                    prepared.runtime.close().await;
                    return Err(err.into());
                }
            };
            let endpoint = match Endpoint::new_with_abstract_socket(
                endpoint_config(&cfg),
                Some(transport),
                socket,
                Arc::new(quinn::TokioRuntime),
            ) {
                Ok(endpoint) => endpoint,
                Err(err) => {
                    prepared.runtime.close().await;
                    return Err(err.into());
                }
            };
            (endpoint, Some(prepared.runtime), None)
        } else {
            let spec = listen(&cfg)?;
            let endpoint = crate::obfs::endpoint_with_config(
                spec.addr,
                Some(transport),
                &cfg.obfs,
                endpoint_config(&cfg),
            )?;
            let firewall = firewall::setup_udp_redirect(spec.addr, &spec.ports)?;
            (endpoint, None, firewall)
        };
        let quic_port = endpoint.local_addr()?.port();
        let (masq_http, masq_https, masq_acceptor, masq_https_port, masq_force_https) =
            if let Some(m) = &cfg.masquerade
                && !m.listen_https.is_empty()
            {
                let http = if m.listen_http.is_empty() {
                    None
                } else {
                    Some(TcpListener::bind(listen_addr(&m.listen_http)?).await?)
                };
                let https = TcpListener::bind(listen_addr(&m.listen_https)?).await?;
                let https_port = https.local_addr()?.port();
                let acceptor = masq::tls_acceptor(resolver.clone())?;
                (http, Some(https), Some(acceptor), https_port, m.force_https)
            } else {
                (None, None, None, 443, false)
            };
        let mimic = if cfg.mimic.enabled {
            mimic::start(&cfg.mimic, mimic::Role::Server, &[endpoint.local_addr()?]).await?
        } else {
            None
        };
        let api = if let (Some(settings), Some(stats)) = (cfg.traffic_stats, &state.stats) {
            let addr = listen_addr(&settings.listen)?;
            Some((
                TcpListener::bind(addr).await?,
                settings.secret,
                stats.clone(),
            ))
        } else {
            None
        };
        Ok(Self {
            endpoint,
            state,
            api,
            acme,
            realm: realm_runtime,
            firewall,
            mimic,
            masq_http,
            masq_https,
            masq_acceptor,
            masq_https_port,
            masq_quic_port: quic_port,
            masq_force_https,
        })
    }
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown(std::future::pending()).await
    }

    /// Like [`run`](Self::run), but also shuts down cleanly when `shutdown`
    /// resolves.
    ///
    /// On shutdown the server stops accepting new connections and sends a QUIC
    /// `CONNECTION_CLOSE` (HTTP/3 `NO_ERROR`, 0x100) to every connected client
    /// before closing the endpoint, matching upstream Hysteria v2.14.2. Clients
    /// can then reconnect immediately after a server restart instead of waiting
    /// for the QUIC idle timeout.
    pub async fn run_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let Self {
            endpoint,
            state,
            api,
            // Held until `run` returns so ACME listeners and renewal stay alive.
            acme: _acme,
            realm,
            firewall: _firewall,
            mimic,
            masq_http,
            masq_https,
            masq_acceptor,
            masq_https_port,
            masq_quic_port,
            masq_force_https,
        } = self;
        if let Some(runtime) = &realm {
            runtime.start();
        }
        if let Some(listener) = &masq_http
            && let Ok(addr) = listener.local_addr()
        {
            crate::log_info!("masquerade HTTP server up and running", "listen" => addr);
        }
        if let Some(listener) = &masq_https
            && let Ok(addr) = listener.local_addr()
        {
            crate::log_info!("masquerade HTTPS server up and running", "listen" => addr);
        }
        if let Some((listener, _, _)) = &api
            && let Ok(addr) = listener.local_addr()
        {
            crate::log_info!("traffic stats server up and running", "listen" => addr);
        }
        // Announce readiness from inside `run` so callers only observe the
        // ready line once the endpoint is about to be polled for connections.
        // The actual bound address is reported so `listen: ...:0` callers can
        // discover the assigned port; the message and field match upstream.
        if let Ok(addr) = endpoint.local_addr() {
            crate::log_info!("server up and running", "listen" => addr);
        }
        let mut graceful_shutdown = false;
        let result = async {
            let mut tasks = JoinSet::new();
            let mut masq_tasks = JoinSet::new();
            if let Some(listener) = masq_http {
                masq_tasks.spawn(masq::serve_http(
                    listener,
                    state.site.clone(),
                    masq_quic_port,
                    masq_https_port,
                    masq_force_https,
                ));
            }
            if let (Some(listener), Some(acceptor)) = (masq_https, masq_acceptor) {
                masq_tasks.spawn(masq::serve_https(
                    listener,
                    state.site.clone(),
                    acceptor,
                    masq_quic_port,
                ));
            }
            let stats = async move {
                match api {
                    Some((listener, secret, stats)) => stats.run(listener, &secret).await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(stats);
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    result=&mut stats=>return result,
                    Some(done)=masq_tasks.join_next(), if !masq_tasks.is_empty()=>done??,
                    Some(done)=tasks.join_next()=>done?,
                    incoming=endpoint.accept()=>{
                        let Some(incoming)=incoming else{return Ok(())};
                        if tasks.len()>=64 {incoming.refuse();continue;}
                        let state=state.clone();
                        tasks.spawn(async move{
                            if let Err(e)=state.session(incoming).await{crate::log_debug!("session ended", "error" => e);}
                        });
                    }
                    _=&mut shutdown=>{
                        // Closing the endpoint sends CONNECTION_CLOSE to every
                        // live connection; wait for those frames to go out and
                        // for sessions to observe the close before returning.
                        endpoint.close(SHUTDOWN_CLOSE_CODE.into(), b"");
                        let drain_tasks = async {
                            while let Some(done) = tasks.join_next().await {
                                if let Err(error) = done
                                    && !error.is_cancelled()
                                {
                                    crate::log_debug!(
                                        "session task ended",
                                        "error" => error.to_string()
                                    );
                                }
                            }
                        };
                        let drain_idle = endpoint.wait_idle();
                        if timeout(SHUTDOWN_GRACE, async {
                            tokio::join!(drain_tasks, drain_idle);
                        })
                        .await
                        .is_err()
                        {
                            crate::log_debug!("timed out waiting for clients to drain on shutdown");
                        }
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        graceful_shutdown = true;
                        return Ok(());
                    }
                }
            }
        }
        .await;
        if let Some(mut mimic) = mimic {
            mimic.close().await;
        }
        if let Some(runtime) = &realm {
            runtime.close().await;
        }
        if graceful_shutdown {
            // Match upstream's post-close lifecycle log (quic-go's Serve
            // returns ErrServerClosed once the listener is closed).
            crate::log_info!("server stopped", "error" => "quic: server closed");
        }
        result
    }
}
