//! Server-side realm runtime: rendezvous registration, heartbeat, SSE event
//! stream, re-registration on session loss, and punch responses.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

use crate::config::ServerConfig;

use super::{
    addr::Addr,
    client::{Client, HeartbeatRequest, PunchEvent},
    conn::PunchPacketConn,
    engine::{PunchConfig, ServerPuncher},
    error::{ClientError, StunError},
    log_duration,
    portmap::{PortMapConfig, PortMapGuard, PortMapper, merge_mapped_addr},
    realm_debug,
    settings::{RealmSettings, addr_strings, parse_addr_ports, server_settings},
    socket::BoundSocket,
    stun,
};

const CONNECT_STUN_CACHE_TTL: Duration = Duration::from_secs(10);
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(60);
const REGISTER_BACKOFF_MIN: Duration = Duration::from_secs(1);
const REGISTER_BACKOFF_MAX: Duration = Duration::from_secs(30);
const CONNECT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(4);
const DEREGISTER_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
struct Session {
    id: String,
    ttl: i64,
}

struct RuntimeState {
    session: Option<Session>,
    addrs: Option<Vec<SocketAddr>>,
    addrs_at: Option<Instant>,
}

/// Server socket + runtime prepared before the QUIC endpoint is created.
pub struct PreparedServer {
    /// Demultiplexing socket to wrap with obfs and hand to Quinn.
    pub conn: Arc<PunchPacketConn>,
    /// Runtime to start when the server begins serving and close on shutdown.
    pub runtime: Arc<RealmServerRuntime>,
}

/// Server-side realm runtime.
pub struct RealmServerRuntime {
    client: Client,
    realm_id: String,
    conn: Arc<PunchPacketConn>,
    puncher: Arc<ServerPuncher>,
    settings: RealmSettings,
    state: Mutex<RuntimeState>,
    refresh_lock: tokio::sync::Mutex<()>,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    mapper: Option<Arc<PortMapper>>,
    map_guard: Mutex<Option<PortMapGuard>>,
    started: AtomicBool,
    closed: AtomicBool,
}

impl std::fmt::Debug for RealmServerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmServerRuntime")
            .field("realm_id", &self.realm_id)
            .field("session", &self.current_session().map(|s| s.id))
            .finish_non_exhaustive()
    }
}

/// Bind the realm UDP socket, run initial STUN discovery and registration, and
/// return the demultiplexing socket plus the runtime that should be started
/// once the QUIC endpoint is being driven.
pub async fn prepare_server(cfg: &ServerConfig, addr: &Addr) -> Result<PreparedServer> {
    let settings = server_settings(&cfg.realm, addr)?;
    crate::log_debug!(
        "realm server mode detected",
        "realm" => &addr.realm_id,
        "realmServer" => &addr.host_port,
        "scheme" => &addr.rendezvous_scheme
    );

    let bound = BoundSocket::bind(settings.family, addr.local_port, &cfg.quic.sockopts)
        .with_context(|| {
            format!(
                "realm: failed to open UDP socket (lport={}, family={:?})",
                addr.local_port, settings.family
            )
        })?;
    crate::log_debug!(
        "realm server UDP socket opened",
        "realm" => &addr.realm_id,
        "local" => bound.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );

    let mut mapper: Option<Arc<PortMapper>> = None;
    let mut guard: Option<PortMapGuard> = None;
    if let Some(map_cfg) = settings.port_mapping {
        let local_port = bound
            .local_port()
            .context("realm: local UDP port unavailable for port mapping")?;
        crate::log_debug!(
            "realm port mapping started",
            "realm" => &addr.realm_id,
            "port" => local_port
        );
        let started = std::time::Instant::now();
        match PortMapper::new(
            local_port,
            PortMapConfig {
                timeout: map_cfg.timeout,
                lifetime: map_cfg.lifetime,
            },
        )
        .await
        {
            Ok(m) => {
                let m = Arc::new(m);
                guard = Some(PortMapGuard::spawn(m.clone(), addr.realm_id.clone()));
                crate::log_debug!(
                    "realm port mapping added",
                    "realm" => &addr.realm_id,
                    "gateway" => m.gateway_type(),
                    "port" => local_port,
                    "external" => m.external_addr().map(|a| a.to_string()).unwrap_or_default(),
                    "duration" => log_duration(started.elapsed())
                );
                mapper = Some(m);
            }
            Err(err) => {
                crate::log_warn!(
                    "realm port mapping failed; continuing without it",
                    "realm" => &addr.realm_id,
                    "error" => format!("{err}")
                );
            }
        }
    }

    crate::log_debug!(
        "realm server STUN discovery started",
        "realm" => &addr.realm_id,
        "stunServers" => &settings.stun_servers
    );
    let stun_start = std::time::Instant::now();
    let discovered = stun::discover(&bound, settings.stun_config())
        .await
        .context("realm.stun discovery failed")?;
    crate::log_debug!(
        "realm server STUN discovery completed",
        "realm" => &addr.realm_id,
        "addresses" => addr_strings(&discovered),
        "changed" => true,
        "duration" => log_duration(stun_start.elapsed())
    );
    let local_addrs =
        merge_mapped_addr(&discovered, mapper.as_ref().and_then(|m| m.external_addr()));

    let kind = bound.kind();
    let raw = bound
        .into_quinn()
        .context("realm: failed to hand server socket to QUIC")?;
    let (conn, events) = PunchPacketConn::new(raw, kind);
    let puncher = ServerPuncher::new(conn.clone(), events);

    let rclient = Client::from_addr(addr, settings.insecure).context("realm rendezvous client")?;
    let published = addr_strings(&local_addrs);
    crate::log_debug!(
        "realm registration started",
        "realm" => &addr.realm_id,
        "addresses" => &published
    );
    let register_start = std::time::Instant::now();
    let register_resp = rclient
        .register(&addr.realm_id, &published)
        .await
        .context("realm.register failed")?;
    let initial_session = Session {
        id: register_resp.session_id,
        ttl: register_resp.ttl,
    };
    crate::log_debug!(
        "realm registration completed",
        "realm" => &addr.realm_id,
        "ttl" => initial_session.ttl,
        "duration" => log_duration(register_start.elapsed())
    );
    crate::log_info!(
        "realm registered",
        "realm" => &addr.realm_id,
        "addresses" => &published,
        "ttl" => initial_session.ttl
    );

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let runtime = Arc::new(RealmServerRuntime {
        client: rclient,
        realm_id: addr.realm_id.clone(),
        conn: conn.clone(),
        puncher,
        settings,
        state: Mutex::new(RuntimeState {
            session: Some(initial_session),
            addrs: Some(discovered),
            addrs_at: Some(Instant::now()),
        }),
        refresh_lock: tokio::sync::Mutex::new(()),
        cancel_tx,
        cancel_rx,
        tasks: Mutex::new(Vec::new()),
        mapper,
        map_guard: Mutex::new(guard),
        started: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    });

    Ok(PreparedServer { conn, runtime })
}

impl RealmServerRuntime {
    /// Start background heartbeat/events/re-registration tasks. Idempotent.
    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        realm_debug!("server runtime starting");
        let this = self.clone();
        let handle = tokio::spawn(async move {
            this.run().await;
        });
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.push(handle);
        }
    }

    /// Cancel background tasks, deregister the session and remove any port
    /// mapping. Safe to call multiple times.
    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.cancel_tx.send(true);
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        let session = self.current_session();
        if let Some(session) = session {
            crate::log_debug!("realm deregister started", "realm" => &self.realm_id);
            match timeout(
                DEREGISTER_TIMEOUT,
                self.client.deregister(&self.realm_id, &session.id),
            )
            .await
            {
                Ok(Ok(())) => {
                    crate::log_info!("realm deregistered", "realm" => &self.realm_id)
                }
                Ok(Err(err)) => crate::log_debug!(
                    "realm deregister failed",
                    "realm" => &self.realm_id,
                    "error" => format!("{err}")
                ),
                Err(_) => crate::log_debug!(
                    "realm deregister failed",
                    "realm" => &self.realm_id,
                    "error" => "timed out"
                ),
            }
        }
        let guard = self.map_guard.lock().ok().and_then(|mut g| g.take());
        if let Some(guard) = guard {
            guard.close().await;
        }
    }

    fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    fn set_session(&self, session: Option<Session>) {
        if let Ok(mut state) = self.state.lock() {
            state.session = session;
        }
    }

    fn current_session(&self) -> Option<Session> {
        self.state.lock().ok().and_then(|s| s.session.clone())
    }

    fn with_mapped_addr(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        merge_mapped_addr(&addrs, self.mapper.as_ref().and_then(|m| m.external_addr()))
    }

    fn current_addrs(&self) -> Vec<SocketAddr> {
        let raw = self
            .state
            .lock()
            .ok()
            .and_then(|s| s.addrs.clone())
            .unwrap_or_default();
        self.with_mapped_addr(raw)
    }

    fn cached_addrs(&self) -> Option<Vec<SocketAddr>> {
        let state = self.state.lock().ok()?;
        let addrs = state.addrs.as_ref()?;
        let at = state.addrs_at?;
        if at.elapsed() < CONNECT_STUN_CACHE_TTL {
            let addrs = addrs.clone();
            drop(state);
            Some(self.with_mapped_addr(addrs))
        } else {
            None
        }
    }

    async fn run(self: Arc<Self>) {
        let mut session = self.current_session();
        while !self.is_cancelled() {
            if let Some(sess) = session.clone()
                && let Err(err) = self.clone().run_session(sess).await
                && !self.is_cancelled()
            {
                crate::log_warn!(
                    "realm session lost",
                    "realm" => &self.realm_id,
                    "error" => format!("{err}")
                );
            }
            if self.is_cancelled() {
                break;
            }
            match self.register_with_backoff().await {
                Some(sess) => {
                    self.set_session(Some(sess.clone()));
                    session = Some(sess);
                }
                None => break,
            }
        }
    }

    async fn run_session(self: Arc<Self>, sess: Session) -> Result<(), ClientError> {
        let mut set = JoinSet::new();
        let hb = self.clone();
        let hb_sess = sess.clone();
        set.spawn(async move { hb.heartbeat_loop(&hb_sess).await });
        let ev = self.clone();
        set.spawn(async move { ev.events_loop(&sess).await });
        let result = match set.join_next().await {
            Some(Ok(result)) => result,
            Some(Err(err)) => Err(ClientError::Protocol(format!(
                "realm session task failed: {err}"
            ))),
            None => Err(ClientError::Protocol("realm session ended".into())),
        };
        // Dropping the JoinSet aborts the sibling task.
        drop(set);
        result
    }

    async fn heartbeat_loop(&self, sess: &Session) -> Result<(), ClientError> {
        let mut cancel = self.cancel_rx.clone();
        let mut interval = self.settings.heartbeat_interval.unwrap_or_else(|| {
            let half = session_ttl_duration(sess.ttl) / 2;
            if half.is_zero() {
                Duration::from_secs(15)
            } else {
                half
            }
        });
        let mut last_ok = Instant::now();
        let mut last_published = self.current_addrs();
        loop {
            if *cancel.borrow() {
                crate::log_debug!("realm heartbeat loop stopped", "realm" => &self.realm_id);
                return Err(cancelled_error());
            }
            tokio::select! {
                _ = cancel.changed() => {
                    crate::log_debug!("realm heartbeat loop stopped", "realm" => &self.realm_id);
                    return Err(cancelled_error());
                }
                _ = tokio::time::sleep(interval) => {}
            }
            if *cancel.borrow() {
                crate::log_debug!("realm heartbeat loop stopped", "realm" => &self.realm_id);
                return Err(cancelled_error());
            }
            crate::log_debug!("realm heartbeat started", "realm" => &self.realm_id);
            let start = Instant::now();
            let current = self.current_addrs();
            let mut req = HeartbeatRequest::default();
            if current != last_published {
                req.addresses = addr_strings(&current);
                last_published = current;
                crate::log_debug!(
                    "realm addresses changed",
                    "realm" => &self.realm_id,
                    "addresses" => &req.addresses
                );
            }
            let addresses_updated = !req.addresses.is_empty();
            match self.client.heartbeat(&self.realm_id, &sess.id, req).await {
                Ok(resp) => {
                    last_ok = Instant::now();
                    crate::log_debug!(
                        "realm heartbeat completed",
                        "realm" => &self.realm_id,
                        "ttl" => resp.ttl,
                        "addressesUpdated" => addresses_updated,
                        "duration" => log_duration(start.elapsed())
                    );
                    if self.settings.heartbeat_interval.is_none() && resp.ttl > 0 {
                        let next = Duration::from_secs(resp.ttl as u64) / 2;
                        if !next.is_zero() {
                            interval = next;
                        }
                    }
                }
                Err(err) => {
                    if err.is_session_invalid() {
                        return Err(err);
                    }
                    crate::log_warn!(
                        "realm heartbeat failed",
                        "realm" => &self.realm_id,
                        "error" => format!("{err}")
                    );
                    if Instant::now().duration_since(last_ok) > session_ttl_duration(sess.ttl) {
                        return Err(err);
                    }
                }
            }
        }
    }

    async fn events_loop(self: &Arc<Self>, sess: &Session) -> Result<(), ClientError> {
        let mut cancel = self.cancel_rx.clone();
        let mut backoff = REGISTER_BACKOFF_MIN;
        let mut last_ok = Instant::now();
        loop {
            if *cancel.borrow() {
                crate::log_debug!("realm events loop stopped", "realm" => &self.realm_id);
                return Err(cancelled_error());
            }
            crate::log_debug!("realm events stream connecting", "realm" => &self.realm_id);
            let result = tokio::select! {
                _ = cancel.changed() => {
                    crate::log_debug!("realm events loop stopped", "realm" => &self.realm_id);
                    return Err(cancelled_error());
                }
                res = self.client.events(&self.realm_id, &sess.id) => res,
            };
            let mut stream = match result {
                Ok(stream) => stream,
                Err(err) => {
                    if err.is_session_invalid() {
                        return Err(err);
                    }
                    crate::log_warn!(
                        "realm events stream failed",
                        "realm" => &self.realm_id,
                        "error" => format!("{err}")
                    );
                    if Instant::now().duration_since(last_ok) > session_ttl_duration(sess.ttl) {
                        return Err(err);
                    }
                    crate::log_debug!(
                        "realm events stream reconnect scheduled",
                        "realm" => &self.realm_id,
                        "backoff" => log_duration(backoff)
                    );
                    if sleep_or_cancel(backoff, &mut cancel).await {
                        return Err(cancelled_error());
                    }
                    backoff = (backoff * 2).min(REGISTER_BACKOFF_MAX);
                    continue;
                }
            };
            last_ok = Instant::now();
            backoff = REGISTER_BACKOFF_MIN;
            crate::log_debug!("realm events stream connected", "realm" => &self.realm_id);
            loop {
                let next = tokio::select! {
                    _ = cancel.changed() => {
                        crate::log_debug!("realm events loop stopped", "realm" => &self.realm_id);
                        return Err(cancelled_error());
                    }
                    ev = stream.next() => ev,
                };
                match next {
                    Ok(Some(ev)) => {
                        last_ok = Instant::now();
                        crate::log_debug!(
                            "realm punch event received",
                            "realm" => &self.realm_id,
                            "attempt" => ev.punch_metadata.short_attempt(),
                            "addresses" => &ev.addresses
                        );
                        let this = self.clone();
                        tokio::spawn(async move {
                            this.respond(ev).await;
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        crate::log_warn!(
                            "realm events stream dropped",
                            "realm" => &self.realm_id,
                            "error" => format!("{err}")
                        );
                        break;
                    }
                }
            }
        }
    }

    async fn register_with_backoff(self: &Arc<Self>) -> Option<Session> {
        let mut cancel = self.cancel_rx.clone();
        let mut backoff = REGISTER_BACKOFF_MIN;
        while !*cancel.borrow() {
            if let Err(err) = self.refresh_addrs().await {
                crate::log_warn!(
                    "realm STUN refresh before re-register failed",
                    "realm" => &self.realm_id,
                    "error" => format!("{err}")
                );
            }
            match self.register().await {
                Ok(sess) => {
                    self.set_session(Some(sess.clone()));
                    return Some(sess);
                }
                Err(err) => {
                    if err.is_register_fatal() {
                        crate::log_error!(
                            "realm re-register rejected; giving up",
                            "realm" => &self.realm_id,
                            "error" => format!("{err}")
                        );
                        return None;
                    }
                    crate::log_warn!(
                        "realm re-register failed",
                        "realm" => &self.realm_id,
                        "error" => format!("{err}")
                    );
                    crate::log_debug!(
                        "realm re-register scheduled",
                        "realm" => &self.realm_id,
                        "backoff" => log_duration(backoff)
                    );
                    if sleep_or_cancel(backoff, &mut cancel).await {
                        return None;
                    }
                    backoff = (backoff * 2).min(REGISTER_BACKOFF_MAX);
                }
            }
        }
        None
    }

    async fn register(&self) -> Result<Session, ClientError> {
        let addrs = self.current_addrs();
        let published = addr_strings(&addrs);
        crate::log_debug!(
            "realm registration started",
            "realm" => &self.realm_id,
            "addresses" => &published
        );
        let start = Instant::now();
        let resp = self.client.register(&self.realm_id, &published).await?;
        let session = Session {
            id: resp.session_id,
            ttl: resp.ttl,
        };
        crate::log_debug!(
            "realm registration completed",
            "realm" => &self.realm_id,
            "ttl" => session.ttl,
            "duration" => log_duration(start.elapsed())
        );
        crate::log_info!(
            "realm registered",
            "realm" => &self.realm_id,
            "addresses" => &published,
            "ttl" => session.ttl
        );
        Ok(session)
    }

    async fn refresh_addrs(&self) -> Result<Vec<SocketAddr>, StunError> {
        crate::log_debug!(
            "realm server STUN discovery started",
            "realm" => &self.realm_id,
            "stunServers" => &self.settings.stun_servers
        );
        let start = Instant::now();
        let raw = stun::discover_with_demux(&self.conn, self.settings.stun_config()).await?;
        let mut changed = false;
        if let Ok(mut state) = self.state.lock() {
            changed = state.addrs.as_deref() != Some(raw.as_slice());
            if changed {
                state.addrs = Some(raw.clone());
            }
            state.addrs_at = Some(Instant::now());
        }
        let current = self.with_mapped_addr(raw);
        crate::log_debug!(
            "realm server STUN discovery completed",
            "realm" => &self.realm_id,
            "addresses" => addr_strings(&current),
            "changed" => changed,
            "duration" => log_duration(start.elapsed())
        );
        Ok(current)
    }

    async fn connect_addrs(&self) -> (Vec<SocketAddr>, Option<StunError>) {
        if let Some(cached) = self.cached_addrs() {
            return (cached, None);
        }
        let _guard = self.refresh_lock.lock().await;
        if let Some(cached) = self.cached_addrs() {
            return (cached, None);
        }
        match self.refresh_addrs().await {
            Ok(addrs) => (addrs, None),
            Err(err) => {
                let fallback = self.current_addrs();
                (fallback, Some(err))
            }
        }
    }

    async fn respond(self: &Arc<Self>, ev: PunchEvent) {
        let attempt = ev.punch_metadata.short_attempt();
        let peer_addrs = match parse_addr_ports(&ev.addresses) {
            Ok(addrs) => addrs,
            Err(err) => {
                crate::log_warn!(
                    "invalid realm punch addresses",
                    "realm" => &self.realm_id,
                    "attempt" => &attempt,
                    "error" => err.to_string()
                );
                return;
            }
        };
        let (fresh_addrs, stun_err) = self.connect_addrs().await;
        if let Some(err) = stun_err {
            crate::log_warn!(
                "realm connect STUN failed; using last-known addresses",
                "realm" => &self.realm_id,
                "attempt" => &attempt,
                "error" => format!("{err}")
            );
        }
        if let Some(sess) = self.current_session()
            && !fresh_addrs.is_empty()
        {
            let nonce = ev.punch_metadata.nonce.clone();
            let addrs = addr_strings(&fresh_addrs);
            match timeout(
                CONNECT_RESPONSE_TIMEOUT,
                self.client
                    .connect_response(&self.realm_id, &sess.id, &nonce, &addrs),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => crate::log_warn!(
                    "realm connect-response post failed",
                    "realm" => &self.realm_id,
                    "attempt" => &attempt,
                    "error" => format!("{err}")
                ),
                Err(_) => crate::log_warn!(
                    "realm connect-response post failed",
                    "realm" => &self.realm_id,
                    "attempt" => &attempt,
                    "error" => "timed out"
                ),
            }
        }
        crate::log_debug!(
            "realm punch response started",
            "realm" => &self.realm_id,
            "attempt" => &attempt,
            "candidates" => &ev.addresses
        );
        let start = Instant::now();
        let result = self
            .puncher
            .respond(
                &ev.punch_metadata.nonce,
                &fresh_addrs,
                &peer_addrs,
                &ev.punch_metadata,
                PunchConfig {
                    timeout: self.settings.punch_timeout,
                    interval: Duration::ZERO,
                    family: self.settings.family,
                },
            )
            .await;
        match &result {
            Ok(res) => crate::log_debug!(
                "realm punch completed",
                "realm" => &self.realm_id,
                "attempt" => &attempt,
                "peer" => res.peer_addr,
                "packet" => res.packet.packet_type.name(),
                "duration" => log_duration(start.elapsed())
            ),
            Err(err) if !self.is_cancelled() => crate::log_warn!(
                "realm punch failed",
                "realm" => &self.realm_id,
                "attempt" => &attempt,
                "error" => format!("{err}")
            ),
            Err(_) => {}
        }
    }
}

impl Drop for RealmServerRuntime {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        if !self.closed.load(Ordering::SeqCst)
            && let Some(sess) = self.current_session()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let client = self.client.clone();
            let realm_id = self.realm_id.clone();
            handle.spawn(async move {
                let _ = timeout(DEREGISTER_TIMEOUT, client.deregister(&realm_id, &sess.id)).await;
            });
        }
    }
}

fn cancelled_error() -> ClientError {
    ClientError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "realm runtime cancelled",
    ))
}

fn session_ttl_duration(ttl: i64) -> Duration {
    if ttl <= 0 {
        DEFAULT_SESSION_TTL
    } else {
        Duration::from_secs(ttl as u64)
    }
}

async fn sleep_or_cancel(duration: Duration, cancel: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = cancel.changed() => true,
        _ = tokio::time::sleep(duration) => *cancel.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ttl_defaults_to_one_minute() {
        assert_eq!(session_ttl_duration(0), Duration::from_secs(60));
        assert_eq!(session_ttl_duration(-5), Duration::from_secs(60));
        assert_eq!(session_ttl_duration(10), Duration::from_secs(10));
    }
}
