//! End-to-end DNS-01, wildcard, ZeroSSL/EAB and multi-process cache tests.
//!
//! A Rust mock DNS server is passed to Pebble via `-dnsserver`; a mock webhook
//! provider (`acme.dns.name: webhook`) publishes/removes TXT records in that DNS
//! server. This exercises the real ACME DNS-01 flow (record naming, TXT values,
//! propagation checks, wildcard + apex, cleanup) without external services.
//!
//! Tests are skipped when Pebble is unavailable. All tests in this file share a
//! global mutex because they allocate explicit ports and some set environment
//! overrides for ZeroSSL/EAB.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::{
    op::Message,
    rr::{RData, Record, RecordType, rdata::TXT},
};
use hysteria_r::{
    Client, Server,
    config::{Acme, AcmeDns, AcmeHttp, AcmeTls, Auth, ClientConfig, ClientTls, ServerConfig},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    net::{SocketAddr, TcpListener as StdTcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

// ---------------------------------------------------------------------------
// Mock DNS server + webhook provider
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DnsState {
    /// TXT records by lower-case FQDN without trailing dot.
    records: HashMap<String, Vec<String>>,
    /// Webhook calls: (action, fqdn, values).
    calls: Vec<(String, String, Vec<String>)>,
    /// Number of TXT queries answered by the mock DNS server.
    txt_queries: usize,
}

type SharedState = Arc<Mutex<DnsState>>;

fn build_dns_response(query_bytes: &[u8], state: &SharedState) -> Option<Vec<u8>> {
    let query = Message::from_vec(query_bytes).ok()?;
    let question = query.queries.first()?.clone();
    let name = question
        .name
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.add_query(question.clone());
    response.metadata.recursion_available = true;
    if question.query_type == RecordType::TXT {
        let values = {
            let mut state = state.lock().unwrap();
            state.txt_queries += 1;
            state.records.get(&name).cloned().unwrap_or_default()
        };
        // One TXT RR per value: wildcard + apex challenges publish two values
        // under the same name, and both Pebble and our propagation check treat
        // multiple character-strings inside one RR as a single concatenated value.
        for value in values {
            if let Ok(txt) = TXT::try_new(std::iter::once(value.into_bytes())) {
                response.add_answer(Record::from_rdata(
                    question.name.clone(),
                    60,
                    RData::TXT(txt),
                ));
            }
        }
    }
    response.to_vec().ok()
}

/// Mock DNS server serving TXT records over UDP (used by our propagation
/// checks) and TCP (Pebble's `-dnsserver` client uses TCP).
struct MockDns {
    addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl MockDns {
    async fn start(state: SharedState) -> Self {
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind mock DNS UDP");
        let addr = udp.local_addr().expect("mock DNS address");
        let tcp = TcpListener::bind(addr)
            .await
            .expect("bind mock DNS TCP on the same port");
        let udp_state = state.clone();
        let udp_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            loop {
                let Ok((read, peer)) = udp.recv_from(&mut buffer).await else {
                    return;
                };
                if let Some(response) = build_dns_response(&buffer[..read], &udp_state) {
                    let _ = udp.send_to(&response, peer).await;
                }
            }
        });
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    return;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if let Some(response) = build_dns_response(&body, &state)
                        && let Ok(length) = u16::try_from(response.len())
                    {
                        let _ = stream.write_all(&length.to_be_bytes()).await;
                        let _ = stream.write_all(&response).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            tasks: vec![udp_task, tcp_task],
        }
    }
}

impl Drop for MockDns {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct WebhookMock {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl WebhookMock {
    async fn start(state: SharedState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock webhook");
        let addr = listener.local_addr().expect("mock webhook address");
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let Some(body) = read_http_body(&mut stream).await else {
                        return;
                    };
                    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    let action = value["action"].as_str().unwrap_or("").to_string();
                    let fqdn = value["fqdn"]
                        .as_str()
                        .unwrap_or("")
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    let values: Vec<String> = value["values"]
                        .as_array()
                        .map(|values| {
                            values
                                .iter()
                                .filter_map(|value| value.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let status = if fqdn.is_empty() {
                        "400 Bad Request"
                    } else {
                        let mut state = state.lock().unwrap();
                        match action.as_str() {
                            "present" => {
                                let entry = state.records.entry(fqdn.clone()).or_default();
                                for value in &values {
                                    if !entry.contains(value) {
                                        entry.push(value.clone());
                                    }
                                }
                            }
                            "cleanup" => {
                                if let Some(entry) = state.records.get_mut(&fqdn) {
                                    entry.retain(|value| !values.contains(value));
                                    if entry.is_empty() {
                                        state.records.remove(&fqdn);
                                    }
                                }
                            }
                            _ => {}
                        }
                        state.calls.push((action, fqdn, values));
                        "200 OK"
                    };
                    let payload = r#"{"ok":true}"#;
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { addr, task }
    }

    fn url(&self) -> String {
        format!("http://{}/hook", self.addr)
    }
}

impl Drop for WebhookMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_body(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end;
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            head_end = position + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0);
    while buffer.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Some(
        String::from_utf8_lossy(&buffer[head_end..(head_end + length).min(buffer.len())])
            .to_string(),
    )
}

// ---------------------------------------------------------------------------
// Mock ZeroSSL EAB endpoint
// ---------------------------------------------------------------------------

struct EabMock {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl EabMock {
    async fn start(kid: &'static str, hmac_key: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock EAB");
        let addr = listener.local_addr().expect("mock EAB address");
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let Some(body) = read_http_body(&mut stream).await else {
                        return;
                    };
                    if !body.contains("email=") {
                        let payload =
                            r#"{"success":false,"error":{"code":1,"type":"missing_email"}}"#;
                        let response = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let payload = json!({
                        "success": true,
                        "eab_kid": kid,
                        "eab_hmac_key": hmac_key,
                    })
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { addr, task }
    }

    fn url(&self) -> String {
        format!("http://{}/eab-credentials-email", self.addr)
    }
}

impl Drop for EabMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------
// Environment override guard (tests in this file are serialized)
// ---------------------------------------------------------------------------

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn new() -> Self {
        Self { saved: Vec::new() }
    }

    fn set(&mut self, key: &str, value: &str) {
        self.saved.push((key.to_string(), std::env::var(key).ok()));
        // SAFETY: every test in this integration test binary holds
        // `TEST_LOCK` while modifying or reading these variables.
        unsafe { std::env::set_var(key, value) };
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            // SAFETY: see `EnvGuard::set`.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(&key, value),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pebble helper (with custom DNS server and optional EAB)
// ---------------------------------------------------------------------------

fn free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP port");
    listener.local_addr().expect("ephemeral address").port()
}

fn free_ports() -> [u16; 4] {
    let mut ports = [0u16; 4];
    for index in 0..ports.len() {
        loop {
            let port = free_port();
            if port != 0 && !ports[..index].contains(&port) {
                ports[index] = port;
                break;
            }
        }
    }
    ports
}

fn pebble_available() -> Option<(PathBuf, PathBuf)> {
    let bin = match std::env::var_os("PEBBLE_BIN") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from("/tmp/gobin/pebble"),
    };
    if !bin.is_file() {
        return None;
    }
    let test_dir = match std::env::var_os("PEBBLE_TEST_DIR") {
        Some(path) => PathBuf::from(path),
        None => find_pebble_test_dir()?,
    };
    test_dir.is_dir().then_some((bin, test_dir))
}

fn find_pebble_test_dir() -> Option<PathBuf> {
    let gopath = std::process::Command::new("go")
        .args(["env", "GOPATH"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|path| PathBuf::from(path.trim()))
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join("go")))?;
    let module_root = gopath.join("pkg/mod/github.com/letsencrypt/pebble");
    let mut found = None;
    for entry in fs::read_dir(module_root).ok()?.flatten() {
        if entry.file_name().to_string_lossy().starts_with("v2@") {
            let test = entry.path().join("test");
            if test.is_dir() {
                found = Some(test);
            }
        }
    }
    found
}

struct Pebble {
    child: std::process::Child,
    dir: tempfile::TempDir,
    listen_port: u16,
    mgmt_port: u16,
    http_port: u16,
    tls_port: u16,
    minica: PathBuf,
    root_cert: PathBuf,
}

impl Pebble {
    async fn start(
        bin: &Path,
        test_dir: &Path,
        dns_server: SocketAddr,
        eab: Option<(&str, &str)>,
    ) -> Result<Self> {
        let mut last_error = None;
        for _attempt in 0..3 {
            match Self::try_start(bin, test_dir, dns_server, eab).await {
                Ok(pebble) => return Ok(pebble),
                Err(error) => {
                    last_error = Some(error);
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("pebble failed to start")))
    }

    async fn try_start(
        bin: &Path,
        test_dir: &Path,
        dns_server: SocketAddr,
        eab: Option<(&str, &str)>,
    ) -> Result<Self> {
        let test_dir = fs::canonicalize(test_dir)?;
        let dir = tempfile::tempdir()?;
        let [listen_port, mgmt_port, http_port, tls_port] = free_ports();
        let mut pebble_config = json!({
            "listenAddress": format!("127.0.0.1:{listen_port}"),
            "managementListenAddress": format!("127.0.0.1:{mgmt_port}"),
            "certificate": test_dir.join("certs/localhost/cert.pem"),
            "privateKey": test_dir.join("certs/localhost/key.pem"),
            "httpPort": http_port,
            "tlsPort": tls_port,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": eab.is_some(),
            "domainBlocklist": [],
            "retryAfter": { "authz": 1, "order": 1 },
            "keyAlgorithm": "ecdsa"
        });
        if let Some((kid, key)) = eab {
            let mut keys = serde_json::Map::new();
            keys.insert(kid.to_string(), json!(key));
            pebble_config["externalAccountMACKeys"] = Value::Object(keys);
        }
        let config = json!({ "pebble": pebble_config });
        let config_path = dir.path().join("pebble.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        let log_path = dir.path().join("pebble.log");
        let log = fs::File::create(&log_path)?;
        let log_err = log.try_clone()?;
        let mut command = std::process::Command::new(bin);
        command
            .arg("-config")
            .arg(&config_path)
            .arg("-dnsserver")
            .arg(dns_server.to_string())
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .env_remove("PEBBLE_VA_ALWAYS_VALID")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        let child = command
            .spawn()
            .with_context(|| format!("starting pebble at {}", bin.display()))?;
        let mut pebble = Self {
            child,
            dir,
            listen_port,
            mgmt_port,
            http_port,
            tls_port,
            minica: test_dir.join("certs/pebble.minica.pem"),
            root_cert: PathBuf::new(),
        };
        pebble.root_cert = pebble.dir.path().join("root.pem");
        pebble.wait_ready().await?;
        pebble.fetch_root().await?;
        Ok(pebble)
    }

    fn directory_url(&self) -> String {
        format!("https://127.0.0.1:{}/dir", self.listen_port)
    }

    fn root_cert(&self) -> PathBuf {
        self.root_cert.clone()
    }

    fn minica_path(&self) -> PathBuf {
        self.minica.clone()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("pebble.log")).unwrap_or_default()
    }

    fn log_tail(&self) -> String {
        let log = self.log();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    fn order_count(&self) -> usize {
        self.log().matches("Added order").count()
    }

    async fn wait_ready(&mut self) -> Result<()> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(2))
            .build()?;
        let url = self.directory_url();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut last_error;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                bail!("pebble exited early with {status}:\n{}", self.log_tail());
            }
            match client
                .get(&url)
                .header("User-Agent", "hysteria-r-acme-test")
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => {
                    let status = response.status();
                    let body = response.text().await.unwrap_or_default();
                    last_error = format!("HTTP {status}: {body}");
                }
                Err(error) => last_error = error.to_string(),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "pebble did not become ready at {url} ({last_error:?}):\n{}",
                    self.log_tail()
                );
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn fetch_root(&self) -> Result<()> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(5))
            .build()?;
        let url = format!("https://127.0.0.1:{}/roots/0", self.mgmt_port);
        let response = client
            .get(&url)
            .header("User-Agent", "hysteria-r-acme-test")
            .send()
            .await
            .with_context(|| format!("fetching {url}"))?;
        ensure!(
            response.status().is_success(),
            "pebble root endpoint returned {}",
            response.status()
        );
        let pem = response.text().await?;
        ensure!(
            pem.contains("BEGIN CERTIFICATE"),
            "pebble root endpoint did not return a PEM certificate"
        );
        fs::write(&self.root_cert, pem)?;
        Ok(())
    }
}

impl Drop for Pebble {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Server/client helpers
// ---------------------------------------------------------------------------

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn base_acme(cache: &Path) -> Acme {
    Acme {
        domains: vec!["example.test".into()],
        email: "admin@example.test".into(),
        ca: "staging".into(),
        dir: Some(cache.to_path_buf()),
        kind: "dns".into(),
        listen_host: "127.0.0.1".into(),
        http: AcmeHttp::default(),
        tls: AcmeTls::default(),
        dns: AcmeDns::default(),
        eab: None,
        disable_http: false,
        disable_tls_alpn: false,
        alt_http_port: None,
        alt_tls_alpn_port: None,
        insecure: false,
        ca_file: None,
    }
}

fn dns_server_config(
    domains: &[&str],
    pebble: &Pebble,
    cache: &Path,
    webhook_url: &str,
    dns_port: u16,
    ca_file: Option<&Path>,
) -> ServerConfig {
    let mut acme = base_acme(cache);
    acme.domains = domains.iter().map(|domain| (*domain).to_string()).collect();
    acme.ca = pebble.directory_url();
    acme.ca_file = ca_file.map(Path::to_path_buf);
    acme.dns.name = "webhook".into();
    acme.dns.config = [
        ("webhook_url".to_string(), webhook_url.to_string()),
        ("propagation_timeout".to_string(), "20s".to_string()),
        ("propagation_interval".to_string(), "100ms".to_string()),
        ("resolvers".to_string(), format!("127.0.0.1:{dns_port}")),
    ]
    .into_iter()
    .collect();
    ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "acme-test".into(),
            ..Default::default()
        },
        acme: Some(acme),
        ..Default::default()
    }
}

struct RunningServer {
    handle: JoinHandle<Result<()>>,
}

impl RunningServer {
    fn new(server: Server) -> Self {
        Self {
            handle: tokio::spawn(server.run()),
        }
    }

    async fn stop(mut self) {
        self.handle.abort();
        let _ = (&mut self.handle).await;
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn client_config(addr: SocketAddr, sni: &str, ca: &Path) -> ClientConfig {
    ClientConfig {
        server: addr.to_string(),
        auth: "acme-test".into(),
        tls: ClientTls {
            sni: sni.into(),
            ca: Some(ca.to_path_buf()),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn cached_cert(cache: &Path) -> Result<PathBuf> {
    let entries =
        fs::read_dir(cache).with_context(|| format!("reading cache {}", cache.display()))?;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("cached_cert_")
        {
            return Ok(entry.path());
        }
    }
    bail!("no cached certificate in {}", cache.display())
}

fn skip_without_pebble() -> Option<(PathBuf, PathBuf)> {
    let available = pebble_available();
    if available.is_none() {
        eprintln!(
            "skipping Pebble DNS-01 test: set PEBBLE_BIN/PEBBLE_TEST_DIR or install /tmp/gobin/pebble"
        );
    }
    available
}

async fn start_mock_services() -> (SharedState, SocketAddr, WebhookMock, MockDns) {
    let state: SharedState = Arc::new(Mutex::new(DnsState::default()));
    let mock_dns = MockDns::start(state.clone()).await;
    let dns_addr = mock_dns.addr;
    let webhook = WebhookMock::start(state.clone()).await;
    (state, dns_addr, webhook, mock_dns)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pebble_dns01_wildcard_and_apex_issues_certificate() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let (state, dns_addr, webhook, _mock_dns) = start_mock_services().await;
    let pebble = Pebble::start(&bin, &test_dir, dns_addr, None).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let cfg = dns_server_config(
        &["example.test", "*.example.test"],
        &pebble,
        &cache,
        &webhook.url(),
        dns_addr.port(),
        Some(&pebble.minica_path()),
    );
    let server = Server::bind(cfg).await?;
    let addr = server.local_addr()?;
    let run = RunningServer::new(server);

    // First issuance is synchronous: cache and resolver are ready at bind time.
    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let root = pebble.root_cert();
    // A wildcard certificate must validate both a subdomain and the apex.
    let wildcard_client = Client::new(client_config(addr, "foo.example.test", &root))
        .await
        .context("client could not connect with a wildcard SNI immediately after bind")?;
    let _ = wildcard_client.rtt().await?;
    let apex_client = Client::new(client_config(addr, "example.test", &root))
        .await
        .context("client could not connect with the apex SNI")?;
    let _ = apex_client.rtt().await?;

    let log = pebble.log();
    assert!(
        log.contains("Using custom DNS resolver for ACME challenges"),
        "pebble was not configured with our mock DNS server:\n{log}"
    );
    assert!(log.contains("Issued certificate"), "{log}");
    assert!(
        log.matches("set VALID by completed challenge").count() >= 2,
        "expected both apex and wildcard authorizations to be validated:\n{log}"
    );
    assert!(
        !log.contains("set INVALID"),
        "a DNS-01 authorization failed:\n{log}"
    );
    assert!(
        !log.contains("always returns valid"),
        "real DNS validation was unexpectedly skipped:\n{log}"
    );
    assert_eq!(pebble.order_count(), 1, "expected one order:\n{log}");

    // The webhook saw a single present with both TXT values at the same name,
    // followed by cleanup; the mock DNS server was actually queried by Pebble.
    {
        let state = state.lock().unwrap();
        let present: Vec<&(String, String, Vec<String>)> = state
            .calls
            .iter()
            .filter(|(action, _, _)| action == "present")
            .collect();
        assert_eq!(
            present.len(),
            1,
            "unexpected webhook calls: {:?}",
            state.calls
        );
        assert_eq!(present[0].1, "_acme-challenge.example.test");
        assert_eq!(
            present[0].2.len(),
            2,
            "apex and wildcard need two TXT values"
        );
        assert_ne!(present[0].2[0], present[0].2[1]);
        let cleanup: Vec<&(String, String, Vec<String>)> = state
            .calls
            .iter()
            .filter(|(action, _, _)| action == "cleanup")
            .collect();
        assert_eq!(
            cleanup.len(),
            1,
            "unexpected webhook calls: {:?}",
            state.calls
        );
        assert_eq!(cleanup[0].2, present[0].2);
        assert!(
            state.records.is_empty(),
            "TXT records were not cleaned up: {:?}",
            state.records
        );
        assert!(state.txt_queries >= 1, "mock DNS server was never queried");
    }

    drop(wildcard_client);
    drop(apex_client);
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_dns01_cache_reuse_creates_no_new_order() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let (state, dns_addr, webhook, _mock_dns) = start_mock_services().await;
    let pebble = Pebble::start(&bin, &test_dir, dns_addr, None).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let cfg = dns_server_config(
        &["example.test"],
        &pebble,
        &cache,
        &webhook.url(),
        dns_addr.port(),
        Some(&pebble.minica_path()),
    );
    let server = Server::bind(cfg.clone()).await?;
    let addr = server.local_addr()?;
    let run = RunningServer::new(server);
    let cached = cached_cert(&cache)?;
    let first_bytes = fs::read(&cached)?;
    let root = pebble.root_cert();
    let client = Client::new(client_config(addr, "example.test", &root)).await?;
    let _ = client.rtt().await?;
    let orders_before = pebble.order_count();
    let presents_before = state
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter(|(action, _, _)| action == "present")
        .count();
    assert_eq!(orders_before, 1);
    assert_eq!(presents_before, 1);
    drop(client);
    run.stop().await;

    // Second bind with the same cache: immediate cache hit, no order, no DNS
    // changes, and the cached certificate is deployed for first-try clients.
    let server = Server::bind(cfg).await?;
    let addr = server.local_addr()?;
    let run = RunningServer::new(server);
    assert_eq!(
        fs::read(&cached)?,
        first_bytes,
        "cached certificate changed"
    );
    assert_eq!(
        pebble.order_count(),
        orders_before,
        "cache hit created an order"
    );
    assert_eq!(
        state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(action, _, _)| action == "present")
            .count(),
        presents_before,
        "cache hit contacted the DNS provider"
    );
    let client = Client::new(client_config(addr, "example.test", &root))
        .await
        .context("client could not connect immediately after cache-hit bind")?;
    let _ = client.rtt().await?;
    drop(client);
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_dns01_concurrent_binds_share_one_order() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let (state, dns_addr, webhook, _mock_dns) = start_mock_services().await;
    let pebble = Pebble::start(&bin, &test_dir, dns_addr, None).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let cfg = dns_server_config(
        &["example.test"],
        &pebble,
        &cache,
        &webhook.url(),
        dns_addr.port(),
        Some(&pebble.minica_path()),
    );

    // Two servers sharing one cache directory start at the same time. The file
    // lock in acme.dir must ensure only one ACME order is created; the second
    // process waits, then reuses the certificate written by the first.
    let (first, second) = tokio::join!(Server::bind(cfg.clone()), Server::bind(cfg));
    let first = first.context("first concurrent bind failed")?;
    let second = second.context("second concurrent bind failed")?;
    let first_addr = first.local_addr()?;
    let second_addr = second.local_addr()?;
    let first_run = RunningServer::new(first);
    let second_run = RunningServer::new(second);

    let root = pebble.root_cert();
    let first_client = Client::new(client_config(first_addr, "example.test", &root))
        .await
        .context("first server did not serve the certificate immediately")?;
    let second_client = Client::new(client_config(second_addr, "example.test", &root))
        .await
        .context("second server did not serve the certificate immediately")?;
    let _ = first_client.rtt().await?;
    let _ = second_client.rtt().await?;

    assert_eq!(
        pebble.order_count(),
        1,
        "concurrent servers created duplicate ACME orders:\n{}",
        pebble.log()
    );
    {
        let state = state.lock().unwrap();
        assert_eq!(
            state
                .calls
                .iter()
                .filter(|(action, _, _)| action == "present")
                .count(),
            1,
            "concurrent servers duplicated DNS challenge records: {:?}",
            state.calls
        );
        assert!(
            state.records.is_empty(),
            "DNS records were not cleaned up: {:?}",
            state.records
        );
    }

    drop(first_client);
    drop(second_client);
    first_run.stop().await;
    second_run.stop().await;
    Ok(())
}

struct SpawnedServer {
    child: tokio::process::Child,
    addr: SocketAddr,
    log: Arc<Mutex<String>>,
}

impl SpawnedServer {
    async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }

    fn output(&self) -> String {
        self.log.lock().unwrap().clone()
    }
}

async fn spawn_server_binary(config_path: &Path) -> Result<SpawnedServer> {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hysteria-r"))
        .args(["-c", config_path.to_str().context("config path")?, "server"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("spawning hysteria-r server")?;
    let stderr = child.stderr.take().context("server stderr missing")?;
    let log = Arc::new(Mutex::new(String::new()));
    let writer = log.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Option<SocketAddr>>();
    // Keep draining stderr for the lifetime of the child: closing the read end
    // would make later log writes fail with EPIPE.
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut ready_tx = Some(ready_tx);
        while let Ok(Some(line)) = lines.next_line().await {
            {
                let mut log = writer.lock().unwrap();
                log.push_str(&line);
                log.push('\n');
            }
            if line.contains("server up and running")
                && let Some(tx) = ready_tx.take()
            {
                let addr = line
                    .rsplit('\t')
                    .next()
                    .and_then(|fields| serde_json::from_str::<serde_json::Value>(fields).ok())
                    .and_then(|value| {
                        value
                            .get("listen")
                            .and_then(|listen| listen.as_str())
                            .and_then(|listen| listen.parse::<SocketAddr>().ok())
                    });
                let _ = tx.send(addr);
            }
        }
    });
    let addr = match timeout(Duration::from_secs(25), ready_rx).await {
        Ok(Ok(Some(addr))) => addr,
        Ok(Ok(None)) => bail!(
            "server reported readiness without an address; output:\n{}",
            log.lock().unwrap()
        ),
        Ok(Err(_)) => bail!(
            "server exited before reporting readiness; output:\n{}",
            log.lock().unwrap()
        ),
        Err(_) => bail!(
            "server did not report readiness in time; output:\n{}",
            log.lock().unwrap()
        ),
    };
    Ok(SpawnedServer { child, addr, log })
}

#[tokio::test]
async fn pebble_dns01_concurrent_processes_share_one_order() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let (state, dns_addr, webhook, _mock_dns) = start_mock_services().await;
    let pebble = Pebble::start(&bin, &test_dir, dns_addr, None).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let minica = pebble.minica_path();
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains: [example.test]
  email: admin@example.test
  ca: {}
  dir: {}
  type: dns
  listenHost: 127.0.0.1
  caFile: {}
  dns:
    name: webhook
    config:
      webhook_url: {}
      propagation_timeout: 20s
      propagation_interval: 100ms
      resolvers: 127.0.0.1:{}
"#,
        pebble.directory_url(),
        cache.display(),
        minica.display(),
        webhook.url(),
        dns_addr.port(),
    );
    let config_path = dir.path().join("server.yaml");
    fs::write(&config_path, yaml)?;

    // Two independent server processes share one cache directory. The file lock
    // in acme.dir must serialise issuance: exactly one ACME order and one DNS
    // challenge presentation, with both processes serving the certificate.
    let (first, second) = tokio::try_join!(
        spawn_server_binary(&config_path),
        spawn_server_binary(&config_path)
    )?;
    let first_addr = first.addr;
    let second_addr = second.addr;
    let root = pebble.root_cert();
    let first_client = match Client::new(client_config(first_addr, "example.test", &root)).await {
        Ok(client) => client,
        Err(error) => bail!(
            "first server process did not serve the certificate: {error:#}\nfirst output:\n{}\nsecond output:\n{}",
            first.output(),
            second.output()
        ),
    };
    let second_client = match Client::new(client_config(second_addr, "example.test", &root)).await {
        Ok(client) => client,
        Err(error) => bail!(
            "second server process did not serve the certificate: {error:#}\nfirst output:\n{}\nsecond output:\n{}",
            first.output(),
            second.output()
        ),
    };
    let _ = first_client.rtt().await?;
    let _ = second_client.rtt().await?;

    assert_eq!(
        pebble.order_count(),
        1,
        "concurrent server processes created duplicate ACME orders:\n{}",
        pebble.log()
    );
    {
        let state = state.lock().unwrap();
        assert_eq!(
            state
                .calls
                .iter()
                .filter(|(action, _, _)| action == "present")
                .count(),
            1,
            "concurrent processes duplicated DNS challenge records: {:?}",
            state.calls
        );
        assert!(
            state.records.is_empty(),
            "DNS records were not cleaned up: {:?}",
            state.records
        );
    }

    drop(first_client);
    drop(second_client);
    first.stop().await;
    second.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_zerossl_eab_dns01_wildcard() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let eab_kid = "kid-zerossl";
    let eab_key = URL_SAFE_NO_PAD.encode(b"0123456789abcdef0123456789abcdef");
    let eab_key_static: &'static str = Box::leak(eab_key.clone().into_boxed_str());
    let eab = EabMock::start(eab_kid, eab_key_static).await;
    let (state, dns_addr, webhook, _mock_dns) = start_mock_services().await;
    let pebble =
        Pebble::start(&bin, &test_dir, dns_addr, Some((eab_kid, eab_key.as_str()))).await?;

    let mut env = EnvGuard::new();
    env.set("HYSTERIA_ACME_ZEROSSL_DIRECTORY", &pebble.directory_url());
    env.set("HYSTERIA_ACME_ZEROSSL_EAB_URL", &eab.url());

    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let mut cfg = dns_server_config(
        &["example.test", "*.example.test"],
        &pebble,
        &cache,
        &webhook.url(),
        dns_addr.port(),
        Some(&pebble.minica_path()),
    );
    {
        let acme = cfg.acme.as_mut().context("acme config missing")?;
        acme.ca = "zerossl".into();
        acme.email = "admin@example.test".into();
    }
    let server = Server::bind(cfg).await?;
    let addr = server.local_addr()?;
    let run = RunningServer::new(server);

    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let accounts: Vec<PathBuf> = fs::read_dir(&cache)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().starts_with("acme_account_"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(accounts.len(), 1, "ACME account cache was not written");

    let root = pebble.root_cert();
    let client = Client::new(client_config(addr, "www.example.test", &root))
        .await
        .context("client could not connect with the ZeroSSL/EAB-issued wildcard certificate")?;
    let _ = client.rtt().await?;

    let log = pebble.log();
    assert!(
        log.contains("Successful newAccount Binding with CA using kid \"kid-zerossl\""),
        "Pebble did not accept the ZeroSSL EAB binding:\n{log}"
    );
    assert!(log.contains("Issued certificate"), "{log}");
    assert!(
        log.matches("set VALID by completed challenge").count() >= 2,
        "expected both domains to be validated via DNS-01:\n{log}"
    );
    {
        let state = state.lock().unwrap();
        assert_eq!(
            state
                .calls
                .iter()
                .filter(|(action, _, _)| action == "present")
                .count(),
            1
        );
        assert!(state.records.is_empty());
    }

    drop(client);
    run.stop().await;
    drop(env);
    drop(eab);
    Ok(())
}

#[tokio::test]
async fn pebble_eab_explicit_custom_ca_http01_and_tls_alpn01() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _serial = TEST_LOCK.lock().await;
    let eab_kid = "kid-env";
    let eab_key = URL_SAFE_NO_PAD.encode(b"fedcba9876543210fedcba9876543210");
    let mut env = EnvGuard::new();
    env.set("HYSTERIA_ACME_EAB_KID", eab_kid);
    env.set("HYSTERIA_ACME_EAB_HMAC_KEY", &eab_key);

    // A DNS server is still passed to Pebble; HTTP-01/TLS-ALPN-01 use IP
    // identifiers and never query it.
    let (state, dns_addr, _webhook, _mock_dns) = start_mock_services().await;
    let pebble =
        Pebble::start(&bin, &test_dir, dns_addr, Some((eab_kid, eab_key.as_str()))).await?;
    let root = pebble.root_cert();
    let dir = tempfile::tempdir()?;

    for kind in ["http", "tls"] {
        let cache = dir.path().join(format!("cache-{kind}"));
        let mut acme = base_acme(&cache);
        acme.domains = vec!["127.0.0.1".into()];
        acme.ca = pebble.directory_url();
        acme.email = String::new();
        acme.kind = kind.into();
        acme.http.alt_port = Some(pebble.http_port);
        acme.tls.alt_port = Some(pebble.tls_port);
        acme.ca_file = Some(pebble.minica_path());
        let cfg = ServerConfig {
            listen: "127.0.0.1:0".into(),
            auth: Auth {
                kind: "password".into(),
                password: "acme-test".into(),
                ..Default::default()
            },
            acme: Some(acme),
            ..Default::default()
        };
        let server = Server::bind(cfg)
            .await
            .with_context(|| format!("bind failed for explicit-EAB {kind} server"))?;
        let addr = server.local_addr()?;
        let run = RunningServer::new(server);
        let client = Client::new(client_config(addr, "127.0.0.1", &root))
            .await
            .with_context(|| format!("client could not connect to {kind} server"))?;
        let _ = client.rtt().await?;
        drop(client);
        run.stop().await;
    }

    let log = pebble.log();
    assert!(
        log.matches("Successful newAccount Binding with CA using kid \"kid-env\"")
            .count()
            >= 2,
        "expected explicit EAB to be used for both challenge types:\n{log}"
    );
    assert!(
        log.matches("Issued certificate").count() >= 2,
        "expected certificates for both HTTP-01 and TLS-ALPN-01:\n{log}"
    );
    assert!(
        log.contains("Attempting to validate w/ HTTP"),
        "HTTP-01 was not exercised:\n{log}"
    );
    {
        let state = state.lock().unwrap();
        assert!(
            state.calls.is_empty() && state.records.is_empty(),
            "DNS provider must not be used for HTTP/TLS challenges: {:?}",
            state.calls
        );
    }
    drop(env);
    Ok(())
}
