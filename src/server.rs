use anyhow::{Result, ensure};
use quinn::Endpoint;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

use crate::{
    acme::AcmeRuntime,
    auth::{self, Authenticator, Site},
    config::{ServerConfig, listen_addr, seconds},
    policy::Policy,
    stats::{Stats, Traffic},
    tcp, transport, udp,
};

pub struct Server {
    endpoint: Endpoint,
    state: Arc<State>,
    api: Option<(TcpListener, String, Stats)>,
    /// Kept alive for as long as the server runs; dropping it stops ACME tasks.
    acme: Option<AcmeRuntime>,
}

struct State {
    auth: Authenticator,
    site: Arc<Site>,
    policy: Arc<Policy>,
    stats: Option<Stats>,
    speed: bool,
    udp: bool,
    idle: Duration,
    bw: crate::bandwidth::Bandwidth,
    ignore: bool,
}

#[derive(Clone)]
pub(crate) struct Peer {
    pub policy: Arc<Policy>,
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
        let policy = Arc::new(Policy::new(cfg.target, &cfg.acl)?);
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
            policy,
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
        let (id, pacer) = {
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
        let peer = Peer {
            policy: self.policy.clone(),
            traffic: Arc::new(Traffic::new(self.stats.clone(), id, &conn)),
            speed: self.speed,
            pacer,
        };
        tokio::select! {
            result=tcp::serve(&conn,&peer,tx)=>result,
            result=auth::serve(&mut http,&self.site)=>result,
            result=udp::serve(&conn,&peer,self.idle),if udp=>result,
            _=conn.closed()=>Ok(()),
        }
    }
}

fn address(cfg: &ServerConfig) -> Result<SocketAddr> {
    listen_addr(if cfg.listen.is_empty() {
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
        State::from_config(cfg)?;
        validate_tls(cfg)?;
        if let Some(acme) = &cfg.acme {
            // Pure configuration validation: no sockets, no ACME requests.
            crate::acme::validate(acme)?;
            // Still validate QUIC transport settings and `tls.clientCA`.
            transport::server_config_with_resolver(cfg, Arc::new(NoCertificate))?;
        } else {
            transport::server_config(cfg)?;
        }
        address(cfg)?;
        Ok(())
    }

    pub async fn bind(cfg: ServerConfig) -> Result<Self> {
        let state = Arc::new(State::from_config(&cfg)?);
        validate_tls(&cfg)?;
        let addr = address(&cfg)?;
        let (transport, acme) = match AcmeRuntime::prepare(&cfg).await? {
            Some(runtime) => {
                let transport = transport::server_config_with_resolver(&cfg, runtime.resolver())?;
                (transport, Some(runtime))
            }
            None => (transport::server_config(&cfg)?, None),
        };
        let endpoint = crate::obfs::endpoint(addr, Some(transport), &cfg.obfs)?;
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
        })
    }
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn run(self) -> Result<()> {
        let Self {
            endpoint,
            state,
            api,
            // Held until `run` returns so ACME listeners and renewal stay alive.
            acme: _acme,
        } = self;
        let mut tasks = JoinSet::new();
        let stats = async move {
            match api {
                Some((listener, secret, stats)) => stats.run(listener, &secret).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(stats);
        loop {
            tokio::select! {
                result=&mut stats=>return result,
                Some(done)=tasks.join_next()=>done?,
                incoming=endpoint.accept()=>{
                    let Some(incoming)=incoming else{return Ok(())};
                    if tasks.len()>=64 {incoming.refuse();continue;}
                    let state=state.clone();
                    tasks.spawn(async move{
                        if let Err(e)=state.session(incoming).await{eprintln!("session ended: {e}");}
                    });
                }
            }
        }
    }
}
