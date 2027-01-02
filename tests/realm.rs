//! End-to-end tests for Hysteria Realms.
//!
//! Most tests run entirely in-process: a local rendezvous HTTP(S) server, one
//! or two STUN servers and echo targets are started on loopback, then a Rust
//! `Server` and `Client` are wired together through a realm URI.
//!
//! Official interop tests are `#[ignore]`d and require `HYSTERIA_OFFICIAL`
//! pointing at the official Hysteria v2.14.2 binary:
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official \
//!     cargo test --release --test realm -- --ignored --nocapture
//! ```

use std::{
    collections::{HashMap, VecDeque},
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{
        Auth, ClientConfig, ClientTls, Gecko, Obfs, PortMapping, Realm, Salamander, ServerConfig,
        ServerTls,
    },
    realm::{
        ConnectRequest, ConnectResponse, HeartbeatRequest, HeartbeatResponse, PunchEvent,
        RegisterResponse, build_binding_response, is_stun_message,
    },
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

const AUTH: &str = "realm-test-secret";
const TOKEN: &str = "realm-token";
const SESSION_TTL: i64 = 30;
const RV_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

// ---------------------------------------------------------------------------
// Local rendezvous server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Counters {
    register: usize,
    heartbeat: usize,
    deregister: usize,
    connect: usize,
    connect_response: usize,
    events: usize,
}

struct SessionEntry {
    session_id: String,
    addresses: Vec<String>,
    expires_at: Instant,
    events_tx: Option<mpsc::UnboundedSender<String>>,
    pending_events: VecDeque<String>,
}

struct AttemptEntry {
    tx: oneshot::Sender<Vec<String>>,
}

#[derive(Default)]
struct RvState {
    ignore_punches: bool,
    drop_connects: bool,
    sessions: HashMap<String, SessionEntry>,
    attempts: HashMap<(String, String), AttemptEntry>,
    counters: HashMap<String, Counters>,
    last_register: HashMap<String, Vec<String>>,
    last_connect: HashMap<String, Vec<String>>,
    last_connect_response: HashMap<String, Vec<String>>,
}

impl RvState {
    fn counters_mut(&mut self, realm: &str) -> &mut Counters {
        self.counters.entry(realm.to_string()).or_default()
    }

    fn session_valid(&mut self, realm: &str, session_id: &str) -> bool {
        let expired = match self.sessions.get(realm) {
            Some(entry) => entry.session_id != session_id || Instant::now() >= entry.expires_at,
            None => return false,
        };
        if expired {
            self.sessions.remove(realm);
            false
        } else {
            true
        }
    }
}

#[derive(Clone)]
struct RendezvousServer {
    addr: SocketAddr,
    scheme: &'static str,
    state: Arc<Mutex<RvState>>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl Drop for RendezvousServer {
    fn drop(&mut self) {
        if let Ok(mut task) = self.task.lock()
            && let Some(task) = task.take()
        {
            task.abort();
        }
    }
}

impl RendezvousServer {
    async fn start(tls: Option<(PathBuf, PathBuf)>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = match tls {
            Some((cert, key)) => Some(tokio_rustls::TlsAcceptor::from(Arc::new(
                tls_server_config(&cert, &key)?,
            ))),
            None => None,
        };
        let scheme = if acceptor.is_some() {
            "realm"
        } else {
            "realm+http"
        };
        let state = Arc::new(Mutex::new(RvState::default()));
        let accept_state = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let state = accept_state.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = acceptor {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            let _ = handle_connection(stream, state).await;
                        }
                    } else {
                        let _ = handle_connection(stream, state).await;
                    }
                });
            }
        });
        Ok(Self {
            addr,
            scheme,
            state,
            task: Arc::new(Mutex::new(Some(task))),
        })
    }

    fn realm_uri(&self, realm: &str, stun: &[SocketAddr], lport: Option<u16>) -> String {
        let mut query = Vec::new();
        if let Some(port) = lport {
            query.push(format!("lport={port}"));
        }
        for server in stun {
            query.push(format!("stun={}", encode_addr_for_query(*server)));
        }
        let base = format!(
            "{}://{}@{}:{}/{}",
            self.scheme,
            TOKEN,
            self.addr.ip(),
            self.addr.port(),
            realm
        );
        if query.is_empty() {
            base
        } else {
            format!("{base}?{}", query.join("&"))
        }
    }

    fn counters(&self, realm: &str) -> Counters {
        self.state
            .lock()
            .unwrap()
            .counters
            .get(realm)
            .cloned()
            .unwrap_or_default()
    }

    fn session_id(&self, realm: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .sessions
            .get(realm)
            .map(|s| s.session_id.clone())
    }

    fn last_register_addresses(&self, realm: &str) -> Option<Vec<String>> {
        self.state.lock().unwrap().last_register.get(realm).cloned()
    }

    fn last_connect_addresses(&self, realm: &str) -> Option<Vec<String>> {
        self.state.lock().unwrap().last_connect.get(realm).cloned()
    }

    fn last_connect_response_addresses(&self, realm: &str) -> Option<Vec<String>> {
        self.state
            .lock()
            .unwrap()
            .last_connect_response
            .get(realm)
            .cloned()
    }

    fn remove_session(&self, realm: &str) {
        self.state.lock().unwrap().sessions.remove(realm);
    }

    fn set_ignore_punches(&self, value: bool) {
        self.state.lock().unwrap().ignore_punches = value;
    }

    fn set_drop_connects(&self, value: bool) {
        self.state.lock().unwrap().drop_connects = value;
    }

    async fn wait_registered(&self, realm: &str, timeout_dur: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout_dur;
        loop {
            if self.session_id(realm).is_some() && self.counters(realm).register > 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for realm {realm:?} registration");
            }
            sleep(Duration::from_millis(20)).await;
        }
    }
}

fn encode_addr_for_query(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => v4.to_string(),
        SocketAddr::V6(v6) => format!("%5B{}%5D:{}", v6.ip(), v6.port()),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).expect("random bytes");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct HttpRequest {
    method: String,
    segments: Vec<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<HttpRequest>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        ensure!(buf.len() <= 64 * 1024, "request headers too large");
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);
    let segments: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .map(percent_decode)
        .collect();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    ensure!(content_length <= 1024 * 1024, "request body too large");
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok(Some(HttpRequest {
        method,
        segments,
        headers,
        body,
    }))
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_json<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    value: &serde_json::Value,
) -> io::Result<()> {
    write_response(
        stream,
        status,
        "application/json",
        &serde_json::to_vec(value).unwrap_or_default(),
    )
    .await
}

async fn write_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    code: &str,
    message: &str,
) -> io::Result<()> {
    write_json(
        stream,
        status,
        &serde_json::json!({"error": code, "message": message}),
    )
    .await
}

fn bearer(headers: &HashMap<String, String>) -> &str {
    headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: S,
    state: Arc<Mutex<RvState>>,
) -> Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };
    if req.segments.first().map(String::as_str) != Some("v1") || req.segments.len() < 2 {
        write_error(&mut stream, 404, "not_found", "unknown path").await?;
        return Ok(());
    }
    let realm = req.segments[1].clone();
    let token = bearer(&req.headers).to_string();
    match (
        req.method.as_str(),
        req.segments.len(),
        req.segments.get(2).map(String::as_str),
    ) {
        ("POST", 2, None) => handle_register(&mut stream, &state, &realm, &token, &req.body).await,
        ("DELETE", 2, None) => handle_deregister(&mut stream, &state, &realm, &token).await,
        ("POST", 3, Some("heartbeat")) => {
            handle_heartbeat(&mut stream, &state, &realm, &token, &req.body).await
        }
        ("POST", 3, Some("connect")) => {
            handle_connect(&mut stream, &state, &realm, &token, &req.body).await
        }
        ("GET", 3, Some("events")) => handle_events(&mut stream, &state, &realm, &token).await,
        ("POST", 4, Some("connects")) => {
            let nonce = req.segments[3].clone();
            handle_connect_response(&mut stream, &state, &realm, &token, &nonce, &req.body).await
        }
        _ => {
            write_error(&mut stream, 404, "not_found", "unknown route").await?;
            Ok(())
        }
    }
}

async fn handle_register<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    token: &str,
    body: &[u8],
) -> Result<()> {
    if token != TOKEN {
        write_error(stream, 401, "unauthorized", "invalid realm token").await?;
        return Ok(());
    }
    #[derive(serde::Deserialize)]
    struct AddressBody {
        #[serde(default)]
        addresses: Vec<String>,
    }
    let Ok(body) = serde_json::from_slice::<AddressBody>(body) else {
        write_error(stream, 400, "bad_request", "invalid JSON body").await?;
        return Ok(());
    };
    if body
        .addresses
        .iter()
        .any(|a| a.parse::<SocketAddr>().is_err())
    {
        write_error(stream, 400, "bad_request", "invalid address").await?;
        return Ok(());
    }
    let session_id = {
        let mut st = state.lock().unwrap();
        if st
            .sessions
            .get(realm)
            .is_some_and(|entry| Instant::now() < entry.expires_at)
        {
            None
        } else {
            st.sessions.remove(realm);
            let session_id = random_hex(16);
            st.sessions.insert(
                realm.to_string(),
                SessionEntry {
                    session_id: session_id.clone(),
                    addresses: body.addresses.clone(),
                    expires_at: Instant::now() + Duration::from_secs(SESSION_TTL as u64),
                    events_tx: None,
                    pending_events: VecDeque::new(),
                },
            );
            st.counters_mut(realm).register += 1;
            st.last_register.insert(realm.to_string(), body.addresses);
            Some(session_id)
        }
    };
    let Some(session_id) = session_id else {
        write_error(stream, 409, "realm_taken", "realm already registered").await?;
        return Ok(());
    };
    let response = RegisterResponse {
        session_id,
        ttl: SESSION_TTL,
    };
    write_json(
        stream,
        200,
        &serde_json::to_value(response).expect("serialize register response"),
    )
    .await?;
    Ok(())
}

async fn handle_deregister<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    session_id: &str,
) -> Result<()> {
    let valid = {
        let mut st = state.lock().unwrap();
        if st.session_valid(realm, session_id) {
            st.counters_mut(realm).deregister += 1;
            st.sessions.remove(realm);
            true
        } else {
            false
        }
    };
    if !valid {
        write_error(stream, 401, "session_not_found", "invalid session").await?;
        return Ok(());
    }
    write_response(stream, 204, "text/plain", b"").await?;
    Ok(())
}

async fn handle_heartbeat<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    session_id: &str,
    body: &[u8],
) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<HeartbeatRequest>(body) else {
        write_error(stream, 400, "bad_request", "invalid JSON body").await?;
        return Ok(());
    };
    let valid = {
        let mut st = state.lock().unwrap();
        if st.session_valid(realm, session_id) {
            st.counters_mut(realm).heartbeat += 1;
            if let Some(entry) = st.sessions.get_mut(realm) {
                if !req.addresses.is_empty() {
                    entry.addresses = req.addresses;
                }
                entry.expires_at = Instant::now() + Duration::from_secs(SESSION_TTL as u64);
            }
            true
        } else {
            false
        }
    };
    if !valid {
        write_error(stream, 401, "session_not_found", "invalid session").await?;
        return Ok(());
    }
    let response = HeartbeatResponse { ttl: SESSION_TTL };
    write_json(
        stream,
        200,
        &serde_json::to_value(response).expect("serialize heartbeat response"),
    )
    .await?;
    Ok(())
}

async fn handle_connect<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    token: &str,
    body: &[u8],
) -> Result<()> {
    if token != TOKEN {
        write_error(stream, 401, "unauthorized", "invalid realm token").await?;
        return Ok(());
    }
    let Ok(req) = serde_json::from_slice::<ConnectRequest>(body) else {
        write_error(stream, 400, "bad_request", "invalid connect body").await?;
        return Ok(());
    };
    if req
        .addresses
        .iter()
        .any(|a| a.parse::<SocketAddr>().is_err())
    {
        write_error(stream, 400, "bad_request", "invalid client address").await?;
        return Ok(());
    }
    let nonce = req.punch_metadata.nonce.clone();
    let obfs = req.punch_metadata.obfs.clone();
    if nonce.len() != 32
        || obfs.len() != 64
        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || !obfs.bytes().all(|b| b.is_ascii_hexdigit())
    {
        write_error(stream, 400, "bad_request", "invalid punch metadata").await?;
        return Ok(());
    }
    let outcome = {
        let mut st = state.lock().unwrap();
        let expired = match st.sessions.get(realm) {
            Some(entry) => Instant::now() >= entry.expires_at,
            None => true,
        };
        if expired {
            st.sessions.remove(realm);
            None
        } else {
            st.counters_mut(realm).connect += 1;
            st.last_connect
                .insert(realm.to_string(), req.addresses.clone());
            let ignore = st.ignore_punches;
            let drop_connect = st.drop_connects;
            let event = PunchEvent {
                addresses: req.addresses.clone(),
                punch_metadata: req.punch_metadata.clone(),
            };
            let frame = format!(
                "event: punch\ndata: {}\n\n",
                serde_json::to_string(&event).expect("serialize punch event")
            );
            if !ignore
                && !drop_connect
                && let Some(entry) = st.sessions.get_mut(realm)
            {
                match &entry.events_tx {
                    Some(tx) => {
                        let _ = tx.send(frame);
                    }
                    None => entry.pending_events.push_back(frame),
                }
            }
            let rx = if ignore || drop_connect {
                None
            } else {
                let (tx, rx) = oneshot::channel();
                st.attempts
                    .insert((realm.to_string(), nonce.clone()), AttemptEntry { tx });
                Some(rx)
            };
            Some((ignore, drop_connect, rx))
        }
    };
    let Some((ignore, drop_connect, attempt_rx)) = outcome else {
        write_error(stream, 404, "realm_not_found", "realm is not registered").await?;
        return Ok(());
    };
    if drop_connect {
        write_error(stream, 504, "connect_timeout", "server did not respond").await?;
        return Ok(());
    }
    if ignore {
        let addresses = state
            .lock()
            .unwrap()
            .sessions
            .get(realm)
            .map(|s| s.addresses.clone())
            .unwrap_or_default();
        let response = ConnectResponse {
            addresses,
            punch_metadata: req.punch_metadata,
        };
        write_json(
            stream,
            200,
            &serde_json::to_value(response).expect("serialize connect response"),
        )
        .await?;
        return Ok(());
    }
    let Some(attempt_rx) = attempt_rx else {
        write_error(stream, 500, "internal_error", "missing attempt").await?;
        return Ok(());
    };
    match timeout(RV_CONNECT_TIMEOUT, attempt_rx).await {
        Ok(Ok(addresses)) => {
            let response = ConnectResponse {
                addresses,
                punch_metadata: req.punch_metadata,
            };
            write_json(
                stream,
                200,
                &serde_json::to_value(response).expect("serialize connect response"),
            )
            .await?;
        }
        _ => {
            state
                .lock()
                .unwrap()
                .attempts
                .remove(&(realm.to_string(), nonce.clone()));
            write_error(stream, 504, "connect_timeout", "server did not respond").await?;
        }
    }
    Ok(())
}

async fn handle_connect_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    session_id: &str,
    nonce: &str,
    body: &[u8],
) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct AddressBody {
        #[serde(default)]
        addresses: Vec<String>,
    }
    let Ok(body) = serde_json::from_slice::<AddressBody>(body) else {
        write_error(stream, 400, "bad_request", "invalid JSON body").await?;
        return Ok(());
    };
    enum Outcome {
        InvalidSession,
        NoAttempt,
        Delivered(oneshot::Sender<Vec<String>>),
    }
    let outcome = {
        let mut st = state.lock().unwrap();
        if !st.session_valid(realm, session_id) {
            Outcome::InvalidSession
        } else {
            st.counters_mut(realm).connect_response += 1;
            let key = (realm.to_string(), nonce.to_string());
            match st.attempts.remove(&key) {
                Some(attempt) => {
                    st.last_connect_response
                        .insert(realm.to_string(), body.addresses.clone());
                    Outcome::Delivered(attempt.tx)
                }
                None => Outcome::NoAttempt,
            }
        }
    };
    match outcome {
        Outcome::InvalidSession => {
            write_error(stream, 401, "session_not_found", "invalid session").await?;
        }
        Outcome::NoAttempt => {
            write_error(
                stream,
                404,
                "attempt_not_found",
                "no pending attempt for nonce",
            )
            .await?;
        }
        Outcome::Delivered(tx) => {
            let _ = tx.send(body.addresses);
            write_response(stream, 204, "text/plain", b"").await?;
        }
    }
    Ok(())
}

async fn handle_events<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    state: &Arc<Mutex<RvState>>,
    realm: &str,
    session_id: &str,
) -> Result<()> {
    let queued = {
        let mut st = state.lock().unwrap();
        if !st.session_valid(realm, session_id) {
            None
        } else {
            st.counters_mut(realm).events += 1;
            let (tx, rx) = mpsc::unbounded_channel::<String>();
            st.sessions.get_mut(realm).map(|entry| {
                entry.events_tx = Some(tx);
                (entry.pending_events.drain(..).collect::<Vec<_>>(), rx)
            })
        }
    };
    let Some((queued, mut rx)) = queued else {
        write_error(stream, 401, "session_not_found", "invalid session").await?;
        return Ok(());
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(b": connected\n\n").await?;
    stream.flush().await?;
    for frame in queued {
        if stream.write_all(frame.as_bytes()).await.is_err() {
            return Ok(());
        }
        let _ = stream.flush().await;
    }
    while let Some(frame) = rx.recv().await {
        if stream.write_all(frame.as_bytes()).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
    }
    let mut st = state.lock().unwrap();
    if let Some(entry) = st.sessions.get_mut(realm)
        && entry.session_id == session_id
    {
        entry.events_tx = None;
    }
    Ok(())
}

fn tls_server_config(cert: &Path, key: &Path) -> Result<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(cert)?.collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// Local STUN server
// ---------------------------------------------------------------------------

struct StunServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for StunServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StunServer {
    async fn start(bind: &str) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind).await?);
        let addr = socket.local_addr()?;
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if n < 20 || !is_stun_message(&buf[..n]) || buf[0] != 0 || buf[1] != 1 {
                    continue;
                }
                let mut txid = [0u8; 12];
                txid.copy_from_slice(&buf[8..20]);
                let response = build_binding_response(txid, from);
                let _ = socket.send_to(&response, from).await;
            }
        });
        Ok(Self { addr, task })
    }

    async fn start_v4() -> Result<Self> {
        Self::start("127.0.0.1:0").await
    }

    async fn start_v6() -> Result<Self> {
        Self::start("[::1]:0").await
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

// ---------------------------------------------------------------------------
// Test lab helpers
// ---------------------------------------------------------------------------

struct Lab {
    dir: TempDir,
    cert: PathBuf,
    key: PathBuf,
    rv: RendezvousServer,
    stun_v4: StunServer,
    stun_v6: Option<StunServer>,
    echo: SocketAddr,
    echo_task: JoinHandle<()>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.echo_task.abort();
    }
}

impl Lab {
    async fn start(tls_rendezvous: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        fs::write(&cert, pair.cert.pem())?;
        fs::write(&key, pair.signing_key.serialize_pem())?;
        let rv = if tls_rendezvous {
            RendezvousServer::start(Some((cert.clone(), key.clone()))).await?
        } else {
            RendezvousServer::start(None).await?
        };
        let stun_v4 = StunServer::start_v4().await?;
        let stun_v6 = StunServer::start_v6().await.ok();
        let (echo, echo_task) = spawn_tcp_echo().await?;
        Ok(Self {
            dir,
            cert,
            key,
            rv,
            stun_v4,
            stun_v6,
            echo,
            echo_task,
        })
    }

    fn v4_stun(&self) -> Vec<SocketAddr> {
        vec![self.stun_v4.addr()]
    }

    fn v6_stun(&self) -> Option<Vec<SocketAddr>> {
        self.stun_v6.as_ref().map(|s| vec![s.addr()])
    }

    fn realm(&self, ip_mode: &str) -> Realm {
        Realm {
            stun_servers: Vec::new(),
            stun_timeout: Some("2s".into()),
            punch_timeout: Some("5s".into()),
            heartbeat_interval: Some("300ms".into()),
            insecure: false,
            ip_mode: ip_mode.into(),
            port_mapping: PortMapping::default(),
        }
    }

    fn server_config(&self, listen: &str, ip_mode: &str, obfs: Option<Obfs>) -> ServerConfig {
        ServerConfig {
            listen: listen.into(),
            auth: Auth {
                kind: "password".into(),
                password: AUTH.into(),
                ..Default::default()
            },
            tls: ServerTls {
                cert: self.cert.clone(),
                key: self.key.clone(),
                ..Default::default()
            },
            obfs,
            realm: self.realm(ip_mode),
            ..Default::default()
        }
    }

    fn client_config(&self, server: &str, ip_mode: &str, obfs: Option<Obfs>) -> ClientConfig {
        ClientConfig {
            server: server.into(),
            auth: AUTH.into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(self.cert.clone()),
                ..Default::default()
            },
            obfs,
            realm: self.realm(ip_mode),
            ..Default::default()
        }
    }

    async fn spawn_server(&self, cfg: ServerConfig) -> Result<(SocketAddr, JoinHandle<()>)> {
        let server = Server::bind(cfg).await?;
        let addr = server.local_addr()?;
        let task = tokio::spawn(async move {
            if let Err(err) = server.run().await {
                eprintln!("realm test server ended: {err:#}");
            }
        });
        // Let the accept loop start before the first handshake.
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok((addr, task))
    }
}

async fn spawn_tcp_echo() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok((addr, task))
}

async fn spawn_udp_echo() -> Result<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    Ok((addr, task))
}

async fn tcp_echo_roundtrip(addr: SocketAddr, payload: &[u8]) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    let mut received = vec![0u8; payload.len()];
    stream.read_exact(&mut received).await?;
    ensure!(received == payload, "TCP echo payload mismatch");
    Ok(())
}

async fn wait_until<F: FnMut() -> bool>(timeout_dur: Duration, mut predicate: F) -> bool {
    let deadline = Instant::now() + timeout_dur;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TCP port");
    listener.local_addr().expect("local addr").port()
}

fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind UDP port");
    socket.local_addr().expect("local addr").port()
}

fn salamander() -> Obfs {
    Obfs {
        kind: "salamander".into(),
        salamander: Some(Salamander {
            password: "realm-salamander-pass".into(),
        }),
        gecko: None,
    }
}

fn gecko() -> Obfs {
    Obfs {
        kind: "gecko".into(),
        salamander: None,
        gecko: Some(Gecko {
            password: "realm-gecko-pass".into(),
            min_packet_size: Some(512),
            max_packet_size: Some(1200),
        }),
    }
}

// ---------------------------------------------------------------------------
// Rust <-> Rust end-to-end tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_server_over_http_rendezvous() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(false).await?;
        let uri = lab.rv.realm_uri("realm", &lab.v4_stun(), None);
        let (server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v4", None))
            .await?;
        ensure!(server_addr.port() != 0, "realm server has no UDP port");
        lab.rv
            .wait_registered("realm", Duration::from_secs(3))
            .await?;

        let client = Client::new(lab.client_config(&uri, "v4", None)).await?;
        let server_connect_addrs = lab
            .rv
            .last_connect_response_addresses("realm")
            .context("server never posted a connect response")?;
        ensure!(
            server_connect_addrs
                .iter()
                .any(|a| a.starts_with("127.0.0.1:")),
            "unexpected server connect-response addresses: {server_connect_addrs:?}"
        );
        let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(&payload).await?;
        tunnel.flush().await?;
        let mut received = vec![0u8; payload.len()];
        tunnel.read_exact(&mut received).await?;
        ensure!(received == payload, "realm TCP payload mismatch");

        // QUIC datagrams also travel over the punched socket.
        let (udp_echo, udp_task) = spawn_udp_echo().await?;
        let mut association = client.udp().await?;
        let datagram = vec![0x5au8; 3000];
        association.send(&udp_echo.to_string(), &datagram).await?;
        let (_, echoed) = timeout(Duration::from_secs(5), association.recv()).await??;
        ensure!(echoed.as_ref() == datagram.as_slice(), "realm UDP mismatch");
        udp_task.abort();

        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_server_dual_stack_ip_mode() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(false).await?;
        let uri = lab.rv.realm_uri("dual-realm", &lab.v4_stun(), None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "dual", None))
            .await?;
        lab.rv
            .wait_registered("dual-realm", Duration::from_secs(3))
            .await?;

        let client = Client::new(lab.client_config(&uri, "dual", None)).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"through dual").await?;
        let mut received = [0u8; 12];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"through dual");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_server_ipv6_ip_mode() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(false).await?;
        let Some(v6_stun) = lab.v6_stun() else {
            eprintln!("SKIP ipv6 realm test: IPv6 loopback unavailable");
            return Ok(());
        };
        let uri = lab.rv.realm_uri("v6-realm", &v6_stun, None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v6", None))
            .await?;
        lab.rv
            .wait_registered("v6-realm", Duration::from_secs(3))
            .await?;
        let registered = lab
            .rv
            .last_register_addresses("v6-realm")
            .unwrap_or_default();
        ensure!(
            registered.iter().any(|a| a.starts_with("[::1]:")),
            "v6 server did not register an IPv6 address: {registered:?}"
        );

        let client = Client::new(lab.client_config(&uri, "v6", None)).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"v6 realm").await?;
        let mut received = [0u8; 8];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"v6 realm");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_server_over_https_rendezvous() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(true).await?;
        let uri = lab.rv.realm_uri("tls-realm", &lab.v4_stun(), None);
        ensure!(uri.starts_with("realm://"), "{uri}");
        let mut server_cfg = lab.server_config(&uri, "v4", None);
        server_cfg.realm.insecure = true;
        let (_server_addr, server_task) = lab.spawn_server(server_cfg).await?;
        lab.rv
            .wait_registered("tls-realm", Duration::from_secs(3))
            .await?;

        let mut client_cfg = lab.client_config(&uri, "v4", None);
        client_cfg.realm.insecure = true;
        let client = Client::new(client_cfg).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"https rendezvous").await?;
        let mut received = [0u8; 16];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"https rendezvous");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_server_with_obfs() -> Result<()> {
    timeout(Duration::from_secs(25), async {
        for (name, obfs) in [("salamander", salamander()), ("gecko", gecko())] {
            let lab = Lab::start(false).await?;
            let uri = lab.rv.realm_uri("obfs-realm", &lab.v4_stun(), None);
            let (_server_addr, server_task) = lab
                .spawn_server(lab.server_config(&uri, "v4", Some(obfs.clone())))
                .await?;
            lab.rv
                .wait_registered("obfs-realm", Duration::from_secs(3))
                .await?;

            let client = Client::new(lab.client_config(&uri, "v4", Some(obfs))).await?;
            let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
            let payload = vec![7u8; 32 * 1024];
            tunnel.write_all(&payload).await?;
            let mut received = vec![0u8; payload.len()];
            tunnel.read_exact(&mut received).await?;
            ensure!(received == payload, "{name} realm payload mismatch");
            drop(client);
            server_task.abort();
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn client_lport_is_used_for_stun_and_punch() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(false).await?;
        let mut chosen = None;
        let mut last_err = None;
        for _ in 0..10 {
            let local_port = free_udp_port();
            let server_uri = lab.rv.realm_uri("lport-realm", &lab.v4_stun(), None);
            let client_uri = lab
                .rv
                .realm_uri("lport-realm", &lab.v4_stun(), Some(local_port));
            let (_server_addr, server_task) = lab
                .spawn_server(lab.server_config(&server_uri, "v4", None))
                .await?;
            lab.rv
                .wait_registered("lport-realm", Duration::from_secs(3))
                .await?;
            match Client::new(lab.client_config(&client_uri, "v4", None)).await {
                Ok(client) => {
                    chosen = Some((client, local_port, server_task));
                    break;
                }
                Err(err) if format!("{err:#}").contains("Address already in use") => {
                    // Another parallel test grabbed the probed port first.
                    server_task.abort();
                    lab.rv.remove_session("lport-realm");
                    last_err = Some(err);
                }
                Err(err) => {
                    server_task.abort();
                    return Err(err);
                }
            }
        }
        let Some((client, local_port, server_task)) = chosen else {
            bail!("could not reserve an lport: {last_err:?}");
        };
        let connect_addrs = lab
            .rv
            .last_connect_addresses("lport-realm")
            .context("no connect request recorded")?;
        ensure!(
            connect_addrs
                .iter()
                .any(|a| a == &format!("127.0.0.1:{local_port}")),
            "client STUN address did not use lport {local_port}: {connect_addrs:?}"
        );
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"lport").await?;
        let mut received = [0u8; 5];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"lport");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn server_lport_is_used_for_registration() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::start(false).await?;
        let mut chosen = None;
        let mut last_err = None;
        for _ in 0..10 {
            let local_port = free_udp_port();
            let server_uri = lab
                .rv
                .realm_uri("server-lport", &lab.v4_stun(), Some(local_port));
            match lab
                .spawn_server(lab.server_config(&server_uri, "v4", None))
                .await
            {
                Ok((_addr, server_task)) => {
                    chosen = Some((local_port, server_task));
                    break;
                }
                Err(err) if format!("{err:#}").contains("Address already in use") => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        let Some((local_port, server_task)) = chosen else {
            bail!("could not reserve a server lport: {last_err:?}");
        };
        lab.rv
            .wait_registered("server-lport", Duration::from_secs(3))
            .await?;
        let registered = lab
            .rv
            .last_register_addresses("server-lport")
            .context("no register request recorded")?;
        ensure!(
            registered
                .iter()
                .any(|a| a == &format!("127.0.0.1:{local_port}")),
            "server STUN address did not use lport {local_port}: {registered:?}"
        );
        let client_uri = lab.rv.realm_uri("server-lport", &lab.v4_stun(), None);
        let client = Client::new(lab.client_config(&client_uri, "v4", None)).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"server-lport").await?;
        let mut received = [0u8; 12];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"server-lport");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn server_reregisters_after_session_loss() -> Result<()> {
    timeout(Duration::from_secs(25), async {
        let lab = Lab::start(false).await?;
        let uri = lab.rv.realm_uri("rereg-realm", &lab.v4_stun(), None);
        let mut server_cfg = lab.server_config(&uri, "v4", None);
        server_cfg.realm.heartbeat_interval = Some("100ms".into());
        let (_server_addr, server_task) = lab.spawn_server(server_cfg).await?;
        lab.rv
            .wait_registered("rereg-realm", Duration::from_secs(3))
            .await?;
        let first_session = lab.rv.session_id("rereg-realm").context("no session")?;
        ensure!(
            wait_until(Duration::from_secs(3), || {
                lab.rv.counters("rereg-realm").heartbeat >= 1
            })
            .await,
            "heartbeat did not run"
        );

        // Simulate rendezvous losing the session (e.g. restart/expiry).
        lab.rv.remove_session("rereg-realm");
        let re_registered = wait_until(Duration::from_secs(8), || {
            lab.rv.counters("rereg-realm").register >= 2
                && lab
                    .rv
                    .session_id("rereg-realm")
                    .is_some_and(|id| id != first_session)
        })
        .await;
        ensure!(
            re_registered,
            "server did not re-register: {:?}",
            lab.rv.counters("rereg-realm")
        );

        // A new client can connect through the re-registered session.
        let client = Client::new(lab.client_config(&uri, "v4", None)).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        tunnel.write_all(b"after re-register").await?;
        let mut received = [0u8; 17];
        tunnel.read_exact(&mut received).await?;
        ensure!(&received == b"after re-register");
        drop(client);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn client_punch_timeout_is_reported() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let lab = Lab::start(false).await?;
        let uri = lab.rv.realm_uri("punch-timeout", &lab.v4_stun(), None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v4", None))
            .await?;
        lab.rv
            .wait_registered("punch-timeout", Duration::from_secs(3))
            .await?;
        // Rendezvous answers with the server address without notifying the
        // server, so the client keeps sending hellos until punchTimeout.
        lab.rv.set_ignore_punches(true);
        let mut client_cfg = lab.client_config(&uri, "v4", None);
        client_cfg.realm.punch_timeout = Some("300ms".into());
        let started = Instant::now();
        let err = match Client::new(client_cfg).await {
            Ok(_) => bail!("client unexpectedly succeeded without punch response"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();
        let message = format!("{err:#}");
        ensure!(
            message.contains("realm.punch") || message.to_lowercase().contains("punch"),
            "unexpected error: {message}"
        );
        ensure!(
            elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(5),
            "unexpected punch timeout duration: {elapsed:?}"
        );
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn client_connect_error_is_reported() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let lab = Lab::start(false).await?;
        let uri = lab.rv.realm_uri("connect-error", &lab.v4_stun(), None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v4", None))
            .await?;
        lab.rv
            .wait_registered("connect-error", Duration::from_secs(3))
            .await?;
        lab.rv.set_drop_connects(true);
        let err = match Client::new(lab.client_config(&uri, "v4", None)).await {
            Ok(_) => bail!("client unexpectedly succeeded with failing rendezvous"),
            Err(err) => err,
        };
        let message = format!("{err:#}");
        ensure!(
            message.contains("realm.connect"),
            "unexpected error: {message}"
        );
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

// ---------------------------------------------------------------------------
// Official v2.14.2 interop tests
// ---------------------------------------------------------------------------

fn official_bin(test: &str) -> Result<Option<PathBuf>> {
    match std::env::var("HYSTERIA_OFFICIAL") {
        Ok(value) if !value.trim().is_empty() => {
            let path = PathBuf::from(value);
            ensure!(path.is_file(), "HYSTERIA_OFFICIAL is not a file: {path:?}");
            Ok(Some(path))
        }
        _ => {
            eprintln!("SKIP {test}: HYSTERIA_OFFICIAL is not set");
            Ok(None)
        }
    }
}

struct ChildGuard {
    child: Child,
    stderr: Arc<Mutex<String>>,
}

impl ChildGuard {
    fn spawn(mut cmd: Command, name: &str) -> Result<Self> {
        let mut child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawn {name}"))?;
        let stderr = Arc::new(Mutex::new(String::new()));
        if let Some(mut pipe) = child.stderr.take() {
            let sink = stderr.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    match pipe.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let mut guard = sink.lock().unwrap();
                            if guard.len() < 32 * 1024 {
                                guard.push_str(&String::from_utf8_lossy(&buf[..n]));
                            }
                        }
                    }
                }
            });
        }
        Ok(Self { child, stderr })
    }

    fn stderr_text(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn write_official_server_config(path: &Path, listen: &str, cert: &Path, key: &Path) -> Result<()> {
    let yaml = format!(
        "listen: {listen:?}\nauth:\n  type: password\n  password: {AUTH:?}\ntls:\n  cert: {cert:?}\n  key: {key:?}\nrealm:\n  stunTimeout: 2s\n  punchTimeout: 5s\n  ipMode: v4\n"
    );
    fs::write(path, yaml)?;
    Ok(())
}

fn write_official_client_config(
    path: &Path,
    server: &str,
    cert: &Path,
    forward_port: u16,
    remote: SocketAddr,
    stun: &[SocketAddr],
) -> Result<()> {
    let stun_yaml: String = stun
        .iter()
        .map(|a| format!("    - {:?}\n", a.to_string()))
        .collect();
    let yaml = format!(
        "server: {server:?}\nauth: {AUTH:?}\ntls:\n  sni: localhost\n  ca: {cert:?}\nrealm:\n  stunServers:\n{stun_yaml}  stunTimeout: 2s\n  punchTimeout: 5s\n  ipMode: v4\ntcpForwarding:\n  - listen: 127.0.0.1:{forward_port}\n    remote: {remote:?}\n"
    );
    fs::write(path, yaml)?;
    Ok(())
}

async fn wait_log_contains(guard: &ChildGuard, needle: &str, timeout_dur: Duration) -> bool {
    let deadline = Instant::now() + timeout_dur;
    loop {
        if guard.stderr_text().contains(needle) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_port_open(addr: SocketAddr, timeout_dur: Duration) -> bool {
    let deadline = Instant::now() + timeout_dur;
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn official_client_to_rust_server_realm() -> Result<()> {
    let Some(official) = official_bin("official_client_to_rust_server_realm")? else {
        return Ok(());
    };
    timeout(Duration::from_secs(40), async {
        let lab = Lab::start(false).await?;
        let uri = lab
            .rv
            .realm_uri("interop-official-client", &lab.v4_stun(), None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v4", None))
            .await?;
        lab.rv
            .wait_registered("interop-official-client", Duration::from_secs(3))
            .await?;

        let forward_port = free_tcp_port();
        let config_path = lab.dir.path().join("official-client.yaml");
        write_official_client_config(
            &config_path,
            &uri,
            &lab.cert,
            forward_port,
            lab.echo,
            &lab.v4_stun(),
        )?;
        let mut cmd = Command::new(&official);
        cmd.arg("client").arg("-c").arg(&config_path);
        let guard = ChildGuard::spawn(cmd, "official client")?;
        let forward_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), forward_port);
        let ready = wait_port_open(forward_addr, Duration::from_secs(20)).await;
        ensure!(
            ready,
            "official client did not open forwarding listener; stderr:\n{}",
            guard.stderr_text()
        );
        let payload = vec![0x42u8; 64 * 1024];
        tcp_echo_roundtrip(forward_addr, &payload).await?;
        drop(guard);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn rust_client_to_official_server_realm() -> Result<()> {
    let Some(official) = official_bin("rust_client_to_official_server_realm")? else {
        return Ok(());
    };
    timeout(Duration::from_secs(40), async {
        let lab = Lab::start(false).await?;
        let uri = lab
            .rv
            .realm_uri("interop-official-server", &lab.v4_stun(), None);
        let config_path = lab.dir.path().join("official-server.yaml");
        write_official_server_config(&config_path, &uri, &lab.cert, &lab.key)?;
        let mut cmd = Command::new(&official);
        cmd.arg("server").arg("-c").arg(&config_path);
        let guard = ChildGuard::spawn(cmd, "official server")?;
        let registered = lab
            .rv
            .wait_registered("interop-official-server", Duration::from_secs(20))
            .await;
        if let Err(err) = registered {
            bail!("{err}; official server stderr:\n{}", guard.stderr_text());
        }
        // The official server registers with the rendezvous before it starts
        // accepting QUIC connections; wait for its ready log to avoid a race
        // between registration and the first handshake.
        let _ = wait_log_contains(&guard, "server up and running", Duration::from_secs(5)).await;

        let client = Client::new(lab.client_config(&uri, "v4", None)).await?;
        let mut tunnel = client.tcp(&lab.echo.to_string()).await?;
        let payload = vec![0x24u8; 64 * 1024];
        tunnel.write_all(&payload).await?;
        let mut received = vec![0u8; payload.len()];
        tunnel.read_exact(&mut received).await?;
        ensure!(received == payload, "interop payload mismatch");
        drop(client);
        drop(guard);
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn official_client_to_rust_server_realm_salamander() -> Result<()> {
    let Some(official) = official_bin("official_client_to_rust_server_realm_salamander")? else {
        return Ok(());
    };
    timeout(Duration::from_secs(40), async {
        let lab = Lab::start(false).await?;
        let uri = lab
            .rv
            .realm_uri("interop-official-client-obfs", &lab.v4_stun(), None);
        let (_server_addr, server_task) = lab
            .spawn_server(lab.server_config(&uri, "v4", Some(salamander())))
            .await?;
        lab.rv
            .wait_registered("interop-official-client-obfs", Duration::from_secs(3))
            .await?;

        let forward_port = free_tcp_port();
        let config_path = lab.dir.path().join("official-client-obfs.yaml");
        write_official_client_config(
            &config_path,
            &uri,
            &lab.cert,
            forward_port,
            lab.echo,
            &lab.v4_stun(),
        )?;
        // Add Salamander obfs to the official client profile.
        let mut yaml = fs::read_to_string(&config_path)?;
        yaml.push_str(
            "obfs:\n  type: salamander\n  salamander:\n    password: \"realm-salamander-pass\"\n",
        );
        fs::write(&config_path, yaml)?;
        let mut cmd = Command::new(&official);
        cmd.arg("client").arg("-c").arg(&config_path);
        let guard = ChildGuard::spawn(cmd, "official client (salamander)")?;
        let forward_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), forward_port);
        let ready = wait_port_open(forward_addr, Duration::from_secs(20)).await;
        ensure!(
            ready,
            "official client did not open forwarding listener; stderr:\n{}",
            guard.stderr_text()
        );
        tcp_echo_roundtrip(forward_addr, b"salamander realm interop").await?;
        drop(guard);
        server_task.abort();
        anyhow::Ok(())
    })
    .await?
}
