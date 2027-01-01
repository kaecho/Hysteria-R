//! ACME configuration validation and end-to-end tests against Pebble.
//!
//! The Pebble tests start a private ACME server on ephemeral ports. They are
//! skipped automatically when neither `PEBBLE_BIN` nor `/tmp/gobin/pebble` and
//! the Pebble test assets are available.
//!
//! DNS-01, wildcard, EAB and multi-process cache tests live in
//! `tests/acme_dns.rs`.

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{Acl, Acme, AcmeEab, AcmeHttp, AcmeTls, Auth, ClientConfig, ClientTls, ServerConfig},
};
use std::{
    fs,
    net::{SocketAddr, TcpListener as StdTcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
    time::{sleep, timeout},
};

fn base_acme(cache: &Path) -> Acme {
    Acme {
        domains: vec!["example.test".into()],
        email: "admin@example.test".into(),
        ca: "staging".into(),
        dir: Some(cache.to_path_buf()),
        kind: "http".into(),
        listen_host: "127.0.0.1".into(),
        http: AcmeHttp::default(),
        tls: AcmeTls::default(),
        dns: Default::default(),
        eab: None,
        disable_http: false,
        disable_tls_alpn: false,
        alt_http_port: None,
        alt_tls_alpn_port: None,
        insecure: false,
        ca_file: None,
    }
}

fn dns_acme(cache: &Path) -> Acme {
    let mut acme = base_acme(cache);
    acme.kind = "dns".into();
    acme.domains = vec!["example.test".into(), "*.example.test".into()];
    acme.dns.name = "cloudflare".into();
    acme.dns.config = [("cloudflare_api_token".to_string(), "token".to_string())]
        .into_iter()
        .collect();
    acme
}

fn server_config(acme: Acme) -> ServerConfig {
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

#[test]
fn validate_accepts_acme_http_tls_dns_and_eab_configurations() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");

    Server::validate(&server_config(base_acme(&cache))).expect("HTTP-01 should be valid");

    let mut tls = base_acme(&cache);
    tls.kind = "tls".into();
    tls.tls.alt_port = Some(5443);
    Server::validate(&server_config(tls)).expect("TLS-ALPN-01 should be valid");

    // Empty `type` keeps the legacy switches: both HTTP-01 and TLS-ALPN-01 are
    // enabled by default.
    let mut legacy = base_acme(&cache);
    legacy.kind = String::new();
    legacy.alt_http_port = Some(5002);
    legacy.alt_tls_alpn_port = Some(5001);
    Server::validate(&server_config(legacy)).expect("legacy default should be valid");

    let mut legacy_tls = base_acme(&cache);
    legacy_tls.kind = String::new();
    legacy_tls.disable_http = true;
    legacy_tls.alt_tls_alpn_port = Some(5001);
    Server::validate(&server_config(legacy_tls)).expect("legacy TLS-ALPN-01 should be valid");

    let mut legacy_http = base_acme(&cache);
    legacy_http.kind = String::new();
    legacy_http.disable_tls_alpn = true;
    legacy_http.alt_http_port = Some(5002);
    Server::validate(&server_config(legacy_http)).expect("legacy HTTP-01 should be valid");

    Server::validate(&server_config(dns_acme(&cache)))
        .expect("DNS-01 with wildcard should be valid");

    let mut zerossl = base_acme(&cache);
    zerossl.ca = "zerossl".into();
    Server::validate(&server_config(zerossl.clone())).expect("ZeroSSL with email should be valid");

    let mut zerossl_zero = base_acme(&cache);
    zerossl_zero.ca = "zero".into();
    Server::validate(&server_config(zerossl_zero)).expect("ZeroSSL alias should be valid");

    // Explicit EAB overrides ZeroSSL auto-fetch (and does not require email).
    let mut explicit = zerossl.clone();
    explicit.email = String::new();
    explicit.eab = Some(AcmeEab {
        kid: "kid-1".into(),
        hmac_key: "c2VjcmV0".into(),
    });
    Server::validate(&server_config(explicit)).expect("explicit EAB should be valid");

    let mut custom_eab = base_acme(&cache);
    custom_eab.ca = "https://acme.example.test/dir".into();
    custom_eab.eab = Some(AcmeEab {
        kid: "kid-1".into(),
        hmac_key: "c2VjcmV0".into(),
    });
    Server::validate(&server_config(custom_eab))
        .expect("custom CA with explicit EAB should be valid");
}

#[test]
fn validate_rejects_invalid_acme_fields() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");

    let reject = |mutate: &dyn Fn(&mut Acme), needle: &str| {
        let mut acme = base_acme(&cache);
        mutate(&mut acme);
        let error = Server::validate(&server_config(acme))
            .expect_err("invalid ACME configuration should be rejected");
        let message = format!("{error:#}");
        assert!(
            message.contains(needle),
            "expected error containing {needle:?}, got: {message}"
        );
    };

    reject(
        &|acme| acme.domains.clear(),
        "acme.domains must not be empty",
    );
    reject(&|acme| acme.kind = "dns".into(), "acme.dns.name");
    reject(
        &|acme| {
            acme.kind = "dns".into();
            acme.dns.name = "cloudflare".into();
        },
        "acme.dns.config",
    );
    reject(
        &|acme| {
            acme.kind = "dns".into();
            acme.dns.name = "unsupported-provider".into();
            acme.dns.config = [("key".to_string(), "value".to_string())]
                .into_iter()
                .collect();
        },
        "unsupported DNS provider",
    );
    reject(
        &|acme| {
            acme.kind = "dns".into();
            acme.domains = vec!["example.test".into()];
            acme.dns.name = "cloudflare".into();
            acme.dns.config = [
                ("cloudflare_api_token".to_string(), "token".to_string()),
                ("wrong_key".to_string(), "value".to_string()),
            ]
            .into_iter()
            .collect();
        },
        "not a recognized option",
    );
    reject(&|acme| acme.kind = "bogus".into(), "acme.type");
    reject(
        &|acme| {
            acme.kind = String::new();
            acme.disable_http = true;
            acme.disable_tls_alpn = true;
        },
        "disableHTTP",
    );
    reject(
        &|acme| {
            acme.ca = "zerossl".into();
            acme.email = String::new();
        },
        "acme.email",
    );
    reject(
        &|acme| {
            acme.ca = "zero".into();
            acme.email = String::new();
        },
        "acme.email",
    );
    reject(&|acme| acme.ca = "bogus".into(), "acme.ca");
    reject(&|acme| acme.ca = "https://".into(), "acme.ca");
    reject(
        &|acme| {
            acme.ca = "https://acme.example.test/dir".into();
            acme.eab = Some(AcmeEab {
                kid: "kid".into(),
                hmac_key: "not base64!".into(),
            });
        },
        "hmacKey",
    );
    reject(
        &|acme| {
            acme.ca = "https://acme.example.test/dir".into();
            acme.eab = Some(AcmeEab {
                kid: " ".into(),
                hmac_key: "c2VjcmV0".into(),
            });
        },
        "acme.eab.kid",
    );
    reject(&|acme| acme.http.alt_port = Some(0), "altPort");
    reject(&|acme| acme.tls.alt_port = Some(0), "altPort");
    reject(
        &|acme| acme.domains = vec!["*.example.test".into()],
        "DNS-01",
    );
    reject(
        &|acme| {
            acme.kind = "tls".into();
            acme.domains = vec!["*.example.test".into()];
        },
        "DNS-01",
    );
    reject(
        &|acme| {
            acme.kind = "dns".into();
            acme.domains = vec!["127.0.0.1".into()];
            acme.dns.name = "cloudflare".into();
            acme.dns.config = [("cloudflare_api_token".to_string(), "token".to_string())]
                .into_iter()
                .collect();
        },
        "DNS-01",
    );
    reject(
        &|acme| acme.domains = vec!["example.test".into(), "EXAMPLE.test".into()],
        "duplicate",
    );
    reject(&|acme| acme.listen_host = "bad host".into(), "listenHost");
    reject(&|acme| acme.email = "not-an-email".into(), "acme.email");
    reject(
        &|acme| acme.ca_file = Some(cache.join("missing.pem")),
        "caFile",
    );
}

#[test]
fn validate_requires_matching_tls_and_acme_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");

    // ACME and static certificate files are mutually exclusive.
    let mut cfg = server_config(base_acme(&cache));
    cfg.tls.cert = PathBuf::from("server.crt");
    cfg.tls.key = PathBuf::from("server.key");
    let error = Server::validate(&cfg).expect_err("acme with tls files must fail");
    assert!(format!("{error:#}").contains("must be empty"));

    // Without ACME, static certificate files remain required.
    let cfg = ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "acme-test".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let error = Server::validate(&cfg).expect_err("missing tls files must fail");
    assert!(format!("{error:#}").contains("required"));
}

#[test]
fn validate_does_not_contact_the_ca() {
    let dir = tempfile::tempdir().unwrap();
    let mut acme = base_acme(&dir.path().join("cache"));
    // Nothing listens on this port; validation must still succeed because it is
    // a pure configuration check.
    acme.ca = format!("https://127.0.0.1:{}/dir", free_port());
    Server::validate(&server_config(acme)).expect("validation must not contact the CA");

    // ZeroSSL EAB auto-fetch must not happen during validation either.
    let mut zerossl = base_acme(&dir.path().join("cache"));
    zerossl.ca = "zerossl".into();
    Server::validate(&server_config(zerossl)).expect("ZeroSSL validation must not contact the API");
}

#[test]
fn yaml_acme_section_deserializes_and_validates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains:
    - example.test
    - www.example.test
  email: admin@example.test
  ca: staging
  dir: {}
  type: tls
  listenHost: 127.0.0.1
  tls:
    altPort: 5443
  insecure: true
"#,
        cache.display()
    );
    let path = dir.path().join("server.yaml");
    fs::write(&path, yaml)?;
    let cfg: ServerConfig = hysteria_r::config::load(&path)?;
    let acme = cfg.acme.as_ref().context("acme section missing")?;
    assert_eq!(acme.domains, ["example.test", "www.example.test"]);
    assert_eq!(acme.kind, "tls");
    assert_eq!(acme.tls.alt_port, Some(5443));
    assert_eq!(acme.http.alt_port, None);
    assert_eq!(acme.listen_host, "127.0.0.1");
    assert!(acme.insecure);
    assert_eq!(acme.dir.as_deref(), Some(cache.as_path()));
    Server::validate(&cfg)?;
    Ok(())
}

#[test]
fn yaml_acme_dns_zerossl_eab_and_legacy_fields_deserialize() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains:
    - example.test
    - "*.example.test"
  email: admin@example.test
  ca: zerossl
  dir: {}
  type: dns
  listenHost: 127.0.0.1
  dns:
    name: cloudflare
    config:
      cloudflare_api_token: cf-token
      propagation_timeout: 30s
      resolvers: 127.0.0.1:5353
  eab:
    kid: kid-1
    hmacKey: c2VjcmV0
  disableHTTP: true
  disableTLSALPN: false
  altHTTPPort: 8080
  altTLSALPNPort: 8443
  insecure: true
"#,
        cache.display()
    );
    let path = dir.path().join("server.yaml");
    fs::write(&path, yaml)?;
    let cfg: ServerConfig = hysteria_r::config::load(&path)?;
    let acme = cfg.acme.as_ref().context("acme section missing")?;
    assert_eq!(acme.kind, "dns");
    assert_eq!(acme.ca, "zerossl");
    assert_eq!(acme.domains, ["example.test", "*.example.test"]);
    assert_eq!(acme.dns.name, "cloudflare");
    assert_eq!(
        acme.dns
            .config
            .get("cloudflare_api_token")
            .map(String::as_str),
        Some("cf-token")
    );
    let eab = acme.eab.as_ref().context("eab section missing")?;
    assert_eq!(eab.kid, "kid-1");
    assert_eq!(eab.hmac_key, "c2VjcmV0");
    assert!(acme.disable_http);
    assert!(!acme.disable_tls_alpn);
    assert_eq!(acme.alt_http_port, Some(8080));
    assert_eq!(acme.alt_tls_alpn_port, Some(8443));
    Server::validate(&cfg)?;
    Ok(())
}

#[test]
fn cli_check_server_accepts_acme_config_without_network() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains: [example.test]
  ca: https://127.0.0.1:{}/dir
  dir: {}
  type: http
  http:
    altPort: 5002
"#,
        free_port(),
        cache.display()
    );
    let path = dir.path().join("server.yaml");
    fs::write(&path, yaml)?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hysteria-r"))
        .args([
            "-c",
            path.to_str().context("config path")?,
            "check",
            "--server",
        ])
        .output()
        .context("running hysteria-r check --server")?;
    ensure!(
        output.status.success(),
        "check --server failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("configuration valid"));
    Ok(())
}

#[test]
fn cli_check_server_accepts_dns_wildcard_config_without_network() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains: [example.test, "*.example.test"]
  email: admin@example.test
  ca: zerossl
  dir: {}
  type: dns
  dns:
    name: webhook
    config:
      webhook_url: http://127.0.0.1:9/hook
"#,
        cache.display()
    );
    let path = dir.path().join("server.yaml");
    fs::write(&path, yaml)?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hysteria-r"))
        .args([
            "-c",
            path.to_str().context("config path")?,
            "check",
            "--server",
        ])
        .output()
        .context("running hysteria-r check --server")?;
    ensure!(
        output.status.success(),
        "check --server failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("configuration valid"));
    Ok(())
}

#[tokio::test]
async fn bind_fails_when_challenge_port_is_busy() -> Result<()> {
    let _ports = PORT_TESTS.lock().await;
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let mut acme = base_acme(&dir.path().join("cache"));
    acme.http.alt_port = Some(port);
    let error = Server::bind(server_config(acme))
        .await
        .err()
        .context("bind should fail when the challenge port is busy")?;
    let message = format!("{error:#}");
    assert!(
        message.contains("failed to bind HTTP-01 listener"),
        "unexpected error: {message}"
    );
    drop(listener);
    Ok(())
}

#[tokio::test]
async fn bind_fails_clearly_when_ca_is_unreachable() -> Result<()> {
    let _ports = PORT_TESTS.lock().await;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let mut acme = base_acme(&cache);
    // Nothing listens on this port; initial issuance must fail clearly instead
    // of reporting the server up and running without a certificate.
    acme.ca = format!("https://127.0.0.1:{}/dir", free_port());
    acme.http.alt_port = Some(free_port());
    let started = tokio::time::Instant::now();
    let error = timeout(Duration::from_secs(15), Server::bind(server_config(acme)))
        .await
        .context("Server::bind waited too long for an unreachable CA")?
        .err()
        .context("bind should fail when the CA is unreachable")?;
    let elapsed = started.elapsed();
    let message = format!("{error:#}");
    assert!(
        message.contains("acme:") && message.contains("ACME account"),
        "unexpected error: {message}"
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "bind took too long to fail: {elapsed:?}"
    );
    assert!(
        !fs::read_dir(&cache)
            .map(|entries| entries.flatten().any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("cached_cert_")))
            .unwrap_or(false),
        "no certificate should be cached after a failed bind"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Pebble end-to-end tests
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

/// Serializes tests that allocate explicit ports or run Pebble inside one test
/// process. Pebble's challenge ports are configured explicitly and are not bound
/// until the Rust server starts, so parallel tests could otherwise pick and
/// steal each other's ports between allocation and use.
static PORT_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Pebble {
    async fn start(bin: &Path, test_dir: &Path, always_valid: bool) -> Result<Self> {
        let mut last_error = None;
        for _attempt in 0..3 {
            match Self::try_start(bin, test_dir, always_valid).await {
                Ok(pebble) => return Ok(pebble),
                Err(error) => {
                    last_error = Some(error);
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("pebble failed to start")))
    }

    async fn try_start(bin: &Path, test_dir: &Path, always_valid: bool) -> Result<Self> {
        let test_dir = fs::canonicalize(test_dir)?;
        let dir = tempfile::tempdir()?;
        let [listen_port, mgmt_port, http_port, tls_port] = free_ports();
        let config = serde_json::json!({
            "pebble": {
                "listenAddress": format!("127.0.0.1:{listen_port}"),
                "managementListenAddress": format!("127.0.0.1:{mgmt_port}"),
                "certificate": test_dir.join("certs/localhost/cert.pem"),
                "privateKey": test_dir.join("certs/localhost/key.pem"),
                "httpPort": http_port,
                "tlsPort": tls_port,
                "ocspResponderURL": "",
                "externalAccountBindingRequired": false,
                "domainBlocklist": [],
                "retryAfter": { "authz": 1, "order": 1 },
                "keyAlgorithm": "ecdsa"
            }
        });
        let config_path = dir.path().join("pebble.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        let log_path = dir.path().join("pebble.log");
        let log = fs::File::create(&log_path)?;
        let log_err = log.try_clone()?;
        let mut command = std::process::Command::new(bin);
        command
            .arg("-config")
            .arg(&config_path)
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        if always_valid {
            command.env("PEBBLE_VA_ALWAYS_VALID", "1");
        } else {
            command.env_remove("PEBBLE_VA_ALWAYS_VALID");
        }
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

    fn minica(&self) -> PathBuf {
        self.minica.clone()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("pebble.log")).unwrap_or_default()
    }

    fn log_tail(&self) -> String {
        let log = self.log();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(30)..].join("\n")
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

async fn start_server(cfg: ServerConfig) -> Result<(SocketAddr, RunningServer)> {
    let server = Server::bind(cfg).await?;
    let addr = server.local_addr()?;
    Ok((addr, RunningServer::new(server)))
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

async fn echo_server() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(read) = socket.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 || socket.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok((addr, task))
}

/// Look up the certificate cache file written by the ACME engine. `Server::bind`
/// only returns after the first certificate is deployed, so this must succeed
/// immediately after bind for both new issuance and cache hits.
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

fn pebble_server_config(
    domains: &[&str],
    kind: &str,
    pebble: &Pebble,
    cache: &Path,
    ca_file: Option<&Path>,
    insecure: bool,
) -> ServerConfig {
    let mut acme = base_acme(cache);
    acme.domains = domains.iter().map(|domain| (*domain).to_string()).collect();
    acme.ca = pebble.directory_url();
    acme.kind = kind.into();
    acme.http.alt_port = Some(pebble.http_port);
    acme.tls.alt_port = Some(pebble.tls_port);
    acme.ca_file = ca_file.map(Path::to_path_buf);
    acme.insecure = insecure;
    ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "acme-test".into(),
            ..Default::default()
        },
        acme: Some(acme),
        speed_test: true,
        acl: Acl {
            inline: vec!["direct(all)".into()],
            ..Default::default()
        },
        ..Default::default()
    }
}

fn skip_without_pebble() -> Option<(PathBuf, PathBuf)> {
    let available = pebble_available();
    if available.is_none() {
        eprintln!(
            "skipping Pebble test: set PEBBLE_BIN/PEBBLE_TEST_DIR or install /tmp/gobin/pebble"
        );
    }
    available
}

#[tokio::test]
async fn pebble_http01_always_valid_issues_certificate_and_serves_quic() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _ports = PORT_TESTS.lock().await;
    let pebble = Pebble::start(&bin, &test_dir, true).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    // `insecure: true` exercises the private-directory TLS bypass; the client
    // still verifies the issued certificate against Pebble's root CA. Two
    // domains verify that a single certificate covers every configured SAN.
    let cfg = pebble_server_config(
        &["example.test", "www.example.test"],
        "http",
        &pebble,
        &cache,
        None,
        true,
    );
    let (addr, run) = start_server(cfg).await?;
    // First issuance is synchronous: the certificate must already be cached and
    // deployed the moment bind returns, so the first QUIC handshake succeeds.
    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let root = pebble.root_cert();
    let client_cfg = client_config(addr, "www.example.test", &root);
    let client = Client::new(client_cfg)
        .await
        .context("client could not connect immediately after Server::bind")?;

    let rtt = client.rtt().await?;
    assert!(rtt < Duration::from_secs(5), "unexpected RTT {rtt:?}");

    let (echo_addr, echo_task) = echo_server().await?;
    let mut tunnel = client.tcp(&echo_addr.to_string()).await?;
    let payload = vec![0x5Au8; 64 * 1024];
    tunnel.write_all(&payload).await?;
    let mut received = vec![0u8; payload.len()];
    tunnel.read_exact(&mut received).await?;
    assert_eq!(received, payload);

    let elapsed = client.speed_test(false, 64 * 1024).await?;
    assert!(
        elapsed < Duration::from_secs(10),
        "slow speed test: {elapsed:?}"
    );

    let log = pebble.log();
    assert!(
        log.contains("PEBBLE_VA_ALWAYS_VALID is enabled"),
        "pebble did not run in ALWAYS_VALID mode:\n{log}"
    );
    assert!(log.contains("Issued certificate"), "{log}");
    assert!(
        log.matches("set VALID by completed challenge").count() >= 2,
        "expected both domains to be authorized:\n{log}"
    );

    drop(tunnel);
    drop(client);
    echo_task.abort();
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_http01_real_validation_and_cache_reuse() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _ports = PORT_TESTS.lock().await;
    let pebble = Pebble::start(&bin, &test_dir, false).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let minica = pebble.minica();
    let cfg = pebble_server_config(
        &["127.0.0.1"],
        "http",
        &pebble,
        &cache,
        Some(&minica),
        false,
    );
    let (addr, run) = start_server(cfg.clone()).await?;
    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let root = pebble.root_cert();
    let client_cfg = client_config(addr, "127.0.0.1", &root);
    let client = Client::new(client_cfg.clone())
        .await
        .context("client could not connect immediately after Server::bind")?;
    let _ = client.rtt().await?;

    // Pebble's VA actually fetched the challenge from our HTTP-01 listener:
    // without ALWAYS_VALID, a valid authorization requires a 200 response with
    // the exact key authorization.
    let log = pebble.log();
    let expected = format!(
        "Attempting to validate w/ HTTP: http://127.0.0.1:{}/.well-known/acme-challenge/",
        pebble.http_port
    );
    assert!(
        log.contains(&expected),
        "pebble did not fetch the HTTP-01 challenge:\n{log}"
    );
    assert!(log.contains("set VALID by completed challenge"), "{log}");
    assert!(
        !log.contains("PEBBLE_VA_ALWAYS_VALID is enabled"),
        "real validation was unexpectedly skipped:\n{log}"
    );
    assert!(log.contains("Issued certificate"), "{log}");
    let orders_before = pebble.order_count();
    assert_eq!(orders_before, 1, "expected a single order:\n{log}");

    drop(client);
    run.stop().await;

    // Restart with the same cache directory: bind returns immediately with the
    // cached certificate and no new ACME order is created.
    let mut second = None;
    let mut last_error = None;
    for _ in 0..50 {
        match Server::bind(cfg.clone()).await {
            Ok(server) => {
                second = Some(server);
                break;
            }
            Err(error) => {
                last_error = Some(error);
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    let server = second.with_context(|| {
        format!(
            "second server did not bind: {}",
            last_error.map(|e| format!("{e:#}")).unwrap_or_default()
        )
    })?;
    let addr = server.local_addr()?;
    let run = RunningServer::new(server);
    assert!(cached.exists(), "cached certificate disappeared on restart");
    assert_eq!(
        pebble.order_count(),
        orders_before,
        "restart created a new ACME order instead of reusing the cached certificate:\n{}",
        pebble.log()
    );
    let client_cfg = client_config(addr, "127.0.0.1", &root);
    let client = Client::new(client_cfg)
        .await
        .context("client could not connect immediately after cache-hit bind")?;
    let _ = client.rtt().await?;

    drop(client);
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_tls_alpn01_real_validation_issues_certificate() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _ports = PORT_TESTS.lock().await;
    let pebble = Pebble::start(&bin, &test_dir, false).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let minica = pebble.minica();
    let cfg = pebble_server_config(&["127.0.0.1"], "tls", &pebble, &cache, Some(&minica), false);
    let (addr, run) = start_server(cfg).await?;
    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let root = pebble.root_cert();
    let client_cfg = client_config(addr, "127.0.0.1", &root);
    let client = Client::new(client_cfg)
        .await
        .context("client could not connect immediately after Server::bind")?;
    let _ = client.rtt().await?;

    let log = pebble.log();
    // A TLS-ALPN-01 authorization only becomes valid after Pebble completed the
    // TLS handshake with the acme-tls/1 ALPN protocol and verified the
    // acmeIdentifier extension.
    assert!(log.contains("set VALID by completed challenge"), "{log}");
    assert!(log.contains("Issued certificate"), "{log}");
    assert!(
        !log.contains("Attempting to validate w/ HTTP"),
        "TLS-ALPN-01 configuration unexpectedly used HTTP-01:\n{log}"
    );
    assert!(
        !log.contains("PEBBLE_VA_ALWAYS_VALID is enabled"),
        "real validation was unexpectedly skipped:\n{log}"
    );

    drop(client);
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn pebble_legacy_default_mode_issues_certificate() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _ports = PORT_TESTS.lock().await;
    let pebble = Pebble::start(&bin, &test_dir, false).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let minica = pebble.minica();
    // Empty `type` is upstream's legacy compatibility mode: both HTTP-01 and
    // TLS-ALPN-01 are enabled unless disableHTTP/disableTLSALPN say otherwise,
    // and altHTTPPort/altTLSALPNPort select the listeners.
    let mut acme = base_acme(&cache);
    acme.domains = vec!["127.0.0.1".into()];
    acme.ca = pebble.directory_url();
    acme.kind = String::new();
    acme.alt_http_port = Some(pebble.http_port);
    acme.alt_tls_alpn_port = Some(pebble.tls_port);
    acme.ca_file = Some(minica);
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
    let (addr, run) = start_server(cfg).await?;
    let cached = cached_cert(&cache)?;
    assert!(cached.exists());
    let root = pebble.root_cert();
    let client = Client::new(client_config(addr, "127.0.0.1", &root))
        .await
        .context("client could not connect immediately in legacy mode")?;
    let _ = client.rtt().await?;
    let log = pebble.log();
    assert!(log.contains("Issued certificate"), "{log}");
    assert!(log.contains("set VALID by completed challenge"), "{log}");
    assert!(
        !log.contains("PEBBLE_VA_ALWAYS_VALID is enabled"),
        "real validation was unexpectedly skipped:\n{log}"
    );

    drop(client);
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn binary_reports_server_ready_only_after_certificate_is_available() -> Result<()> {
    let Some((bin, test_dir)) = skip_without_pebble() else {
        return Ok(());
    };
    let _ports = PORT_TESTS.lock().await;
    let pebble = Pebble::start(&bin, &test_dir, false).await?;
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let minica = pebble.minica();
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
auth:
  type: password
  password: acme-test
acme:
  domains: [127.0.0.1]
  email: admin@example.test
  ca: {}
  dir: {}
  type: http
  listenHost: 127.0.0.1
  http:
    altPort: {}
  caFile: {}
"#,
        pebble.directory_url(),
        cache.display(),
        pebble.http_port,
        minica.display()
    );
    let path = dir.path().join("server.yaml");
    fs::write(&path, yaml)?;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hysteria-r"))
        .args(["-c", path.to_str().context("config path")?, "server"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("spawning hysteria-r server")?;
    let stderr = child.stderr.take().context("server stderr missing")?;
    let mut lines = BufReader::new(stderr).lines();
    let mut log = String::new();
    let mut ready_addr: Option<SocketAddr> = None;
    let wait_ready = async {
        while let Some(line) = lines.next_line().await? {
            log.push_str(&line);
            log.push('\n');
            if line.contains("server up and running")
                && let Some(fields) = line.rsplit('\t').next()
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(fields)
            {
                ready_addr = value
                    .get("listen")
                    .and_then(|listen| listen.as_str())
                    .and_then(|listen| listen.parse::<SocketAddr>().ok());
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    match timeout(Duration::from_secs(20), wait_ready).await {
        Ok(result) => result?,
        Err(_) => bail!(
            "server binary did not report readiness in time; output:\n{log}\npebble log:\n{}",
            pebble.log_tail()
        ),
    }
    let addr = ready_addr.with_context(|| format!("no listen address in server output:\n{log}"))?;
    // Keep draining stderr so later log writes cannot fail with EPIPE.
    let drain = tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    assert!(
        log.contains("acme: obtained certificate"),
        "certificate was not obtained before readiness:\n{log}"
    );
    assert!(
        cached_cert(&cache).is_ok(),
        "certificate cache missing when server reported ready:\n{log}"
    );
    // Connect on the first attempt, without any retry loop.
    let root = pebble.root_cert();
    let client = Client::new(client_config(addr, "127.0.0.1", &root))
        .await
        .context("client could not connect immediately after `server up and running`")?;
    let _ = client.rtt().await?;
    drop(client);
    let _ = child.kill().await;
    let _ = child.wait().await;
    drain.abort();
    Ok(())
}
