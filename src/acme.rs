//! Automatic certificate management through ACME (RFC 8555).
//!
//! ACME is opt-in through the `acme` section of a server profile. When enabled,
//! the server obtains and renews certificates for `acme.domains` with either
//! HTTP-01 or TLS-ALPN-01, serves the challenge on a dedicated TCP listener,
//! and hands the certificates to QUIC through a dynamic rustls resolver.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::StreamExt;
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    server::ResolvesServerCert,
};
use rustls_acme::{
    AcmeConfig, CertEventOk, Event, EventOk, ResolvesServerCertAcme, UseChallenge,
    acme::{LETS_ENCRYPT_PRODUCTION_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY},
    caches::DirCache,
    is_tls_alpn_challenge,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};

use crate::config::{Acme, ServerConfig, format_addr};

const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_CHALLENGE_TOKEN_LEN: usize = 256;
const MAX_HTTP_HEAD: usize = 8 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CHALLENGE_CONNECTIONS: usize = 64;
const MAX_ACCEPT_ERRORS: u32 = 5;

type KeyAuthLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync + 'static>;

/// Validate the `acme` section without opening sockets or contacting the CA.
pub(crate) fn validate(acme: &Acme) -> Result<()> {
    AcmePlan::build(acme).map(|_| ())
}

/// Running ACME machinery: the shared certificate resolver and the background
/// tasks that drive certificate acquisition and answer challenges.
pub(crate) struct AcmeRuntime {
    resolver: Arc<ResolvesServerCertAcme>,
    tasks: Vec<JoinHandle<()>>,
}

impl AcmeRuntime {
    /// Prepare ACME for a server configuration. Returns `None` when `acme` is
    /// absent. Challenge listeners are bound before the state loop starts, so
    /// an order can never race the listener.
    pub(crate) async fn prepare(cfg: &ServerConfig) -> Result<Option<Self>> {
        let Some(acme) = &cfg.acme else {
            return Ok(None);
        };
        let plan = AcmePlan::build(acme)?;
        Ok(Some(plan.start().await?))
    }

    /// The resolver handed to `transport::server_config_with_resolver`.
    pub(crate) fn resolver(&self) -> Arc<dyn ResolvesServerCert> {
        self.resolver.clone()
    }
}

impl Drop for AcmeRuntime {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Challenge {
    Http,
    Tls,
}

impl Challenge {
    fn parse(kind: &str) -> Result<Self> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "" | "http" => Ok(Self::Http),
            "tls" => Ok(Self::Tls),
            "dns" => {
                bail!("acme.type: DNS-01 is not supported; use http (HTTP-01) or tls (TLS-ALPN-01)")
            }
            _ => bail!("acme.type: unsupported challenge type {kind:?} (expected http or tls)"),
        }
    }
}

/// Fully validated ACME settings plus the TLS client used to talk to the CA.
#[derive(Debug)]
struct AcmePlan {
    domains: Vec<String>,
    directory: String,
    challenge: Challenge,
    port: u16,
    listen_host: String,
    cache_dir: PathBuf,
    email: Option<String>,
    client_config: Arc<rustls::ClientConfig>,
}

impl AcmePlan {
    fn build(acme: &Acme) -> Result<Self> {
        let domains = normalize_domains(&acme.domains)?;
        let challenge = Challenge::parse(&acme.kind)?;
        if let Some(port) = acme.http.alt_port {
            ensure!(port != 0, "acme.http.altPort must be nonzero");
        }
        if let Some(port) = acme.tls.alt_port {
            ensure!(port != 0, "acme.tls.altPort must be nonzero");
        }
        let port = match challenge {
            Challenge::Http => acme.http.alt_port.unwrap_or(80),
            Challenge::Tls => acme.tls.alt_port.unwrap_or(443),
        };
        let listen_host = normalize_listen_host(&acme.listen_host)?;
        let directory = directory_url(&acme.ca)?;
        let cache_dir = acme.dir.clone().unwrap_or_else(|| PathBuf::from("acme"));
        ensure!(
            !cache_dir.as_os_str().is_empty(),
            "acme.dir must not be empty"
        );
        if cache_dir.exists() {
            ensure!(
                cache_dir.is_dir(),
                "acme.dir {} is not a directory",
                cache_dir.display()
            );
        }
        let email = normalize_email(&acme.email)?;
        let client_config = acme_client_config(acme)?;
        Ok(Self {
            domains,
            directory,
            challenge,
            port,
            listen_host,
            cache_dir,
            email,
            client_config,
        })
    }

    async fn start(self) -> Result<AcmeRuntime> {
        let Self {
            domains,
            directory,
            challenge,
            port,
            listen_host,
            cache_dir,
            email,
            client_config,
        } = self;
        let mut config = AcmeConfig::new_with_client_config(domains.iter(), client_config)
            .directory(&directory)
            .cache(DirCache::new(cache_dir))
            .challenge_type(match challenge {
                Challenge::Http => UseChallenge::Http01,
                Challenge::Tls => UseChallenge::TlsAlpn01,
            });
        if let Some(email) = &email {
            config = config.contact([format!("mailto:{email}")]);
        }
        let mut state = config.state();
        let resolver = state.resolver();
        let challenge_config = state.challenge_rustls_config();

        // Bind the challenge listener first: the state loop must never start an
        // order before the challenge endpoint can answer.
        let (listener_addr, listener_task, label) = match challenge {
            Challenge::Http => {
                let (addr, task) =
                    start_http01(&listen_host, port, http01_lookup(resolver.clone())).await?;
                (addr, task, "HTTP-01")
            }
            Challenge::Tls => {
                let (addr, task) = start_tls_alpn(&listen_host, port, challenge_config).await?;
                (addr, task, "TLS-ALPN-01")
            }
        };
        eprintln!("acme: {label} challenge listener on {listener_addr}");
        eprintln!("acme: ACME directory {directory}");

        let state_task = tokio::spawn(async move {
            while let Some(event) = state.next().await {
                log_event(&domains, event);
            }
        });
        Ok(AcmeRuntime {
            resolver,
            tasks: vec![listener_task, state_task],
        })
    }
}

fn normalize_domains(raw: &[String]) -> Result<Vec<String>> {
    ensure!(!raw.is_empty(), "acme.domains must not be empty");
    let mut domains = Vec::with_capacity(raw.len());
    for value in raw {
        let domain = normalize_domain(value)?;
        ensure!(
            !domains.contains(&domain),
            "acme.domains contains duplicate {domain:?}"
        );
        domains.push(domain);
    }
    Ok(domains)
}

fn normalize_domain(raw: &str) -> Result<String> {
    let domain = raw.trim();
    ensure!(!domain.is_empty(), "acme.domains contains an empty domain");
    ensure!(
        domain == raw,
        "acme.domains entry {raw:?} has surrounding whitespace"
    );
    if domain.contains('*') {
        bail!("acme.domains: wildcard {domain:?} requires DNS-01, which is not supported");
    }
    if let Ok(ip) = domain.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(domain.len() <= 253, "acme.domains: {domain:?} is too long");
    ensure!(
        !domain.starts_with('.') && !domain.ends_with('.'),
        "acme.domains: invalid domain {domain:?}"
    );
    ensure!(
        valid_hostname(domain),
        "acme.domains: invalid domain {domain:?}"
    );
    Ok(domain.to_ascii_lowercase())
}

fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn normalize_listen_host(raw: &str) -> Result<String> {
    let host = raw.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return Ok(String::new());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    ensure!(
        !host.contains(':')
            && !host.contains('/')
            && !host.contains('@')
            && !host.chars().any(char::is_whitespace)
            && valid_hostname(host),
        "acme.listenHost is invalid"
    );
    Ok(host.to_ascii_lowercase())
}

fn directory_url(raw: &str) -> Result<String> {
    let ca = raw.trim();
    match ca.to_ascii_lowercase().as_str() {
        "" | "letsencrypt" | "le" => return Ok(LETS_ENCRYPT_PRODUCTION_DIRECTORY.to_string()),
        "staging" => return Ok(LETS_ENCRYPT_STAGING_DIRECTORY.to_string()),
        "zerossl" | "zero" => {
            bail!("acme.ca: ZeroSSL is not supported (external account binding is not implemented)")
        }
        _ => {}
    }
    ensure!(
        ca.starts_with("http://") || ca.starts_with("https://"),
        "acme.ca: unsupported CA {ca:?} (expected letsencrypt, staging, or an ACME directory URL)"
    );
    let url = url::Url::parse(ca).context("acme.ca: invalid ACME directory URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "acme.ca: invalid ACME directory URL"
    );
    Ok(ca.to_string())
}

fn normalize_email(raw: &str) -> Result<Option<String>> {
    let email = raw.trim();
    if email.is_empty() {
        return Ok(None);
    }
    let email = email.strip_prefix("mailto:").unwrap_or(email);
    ensure!(
        !email.is_empty() && !email.chars().any(|c| c.is_whitespace() || c.is_control()),
        "acme.email is invalid"
    );
    let (local, domain) = email
        .split_once('@')
        .context("acme.email must be a valid address")?;
    ensure!(
        !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        "acme.email must be a valid address"
    );
    Ok(Some(email.to_string()))
}

/// Build the rustls client used for ACME directory and API requests. A private
/// CA can be trusted with `acme.caFile`, or skipped entirely with
/// `acme.insecure` (intended for test rigs such as Pebble).
fn acme_client_config(acme: &Acme) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    if let Some(path) = &acme.ca_file {
        let chain = CertificateDer::pem_file_iter(path)
            .with_context(|| format!("acme.caFile: cannot read {}", path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("acme.caFile: invalid PEM in {}", path.display()))?;
        ensure!(
            !chain.is_empty(),
            "acme.caFile {} contains no certificates",
            path.display()
        );
        for cert in chain {
            roots.add(cert).with_context(|| {
                format!("acme.caFile: invalid certificate in {}", path.display())
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("acme: cannot build TLS client configuration")?;
    let config = if acme.insecure {
        let web = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("acme: cannot build certificate verifier")?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { web }))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct InsecureVerifier {
    web: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.web.supported_verify_schemes()
    }
}

fn log_event(domains: &[String], event: Event<std::io::Error, std::io::Error>) {
    let domains = domains.join(", ");
    match event {
        Ok(EventOk::Cert(cert_type, CertEventOk::DeployedNewCert)) => {
            eprintln!("acme: obtained certificate for {domains} ({cert_type})");
        }
        Ok(EventOk::Cert(cert_type, CertEventOk::DeployedCachedCert)) => {
            eprintln!("acme: loaded cached certificate for {domains} ({cert_type})");
        }
        Ok(EventOk::Cert(cert_type, CertEventOk::CacheStore)) => {
            eprintln!("acme: stored certificate cache for {domains} ({cert_type})");
        }
        Ok(EventOk::AccountCacheStore) => eprintln!("acme: stored account cache"),
        Err(err) => eprintln!("acme: certificate error for {domains}: {err}"),
    }
}

fn http01_lookup(resolver: Arc<ResolvesServerCertAcme>) -> KeyAuthLookup {
    Arc::new(move |token| resolver.get_http_01_key_auth(token))
}

fn challenge_token(target: &str) -> Option<&str> {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let token = path.strip_prefix(CHALLENGE_PREFIX)?;
    let valid = !token.is_empty()
        && token.len() <= MAX_CHALLENGE_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    valid.then_some(token)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpMethod {
    Get,
    Head,
    Other,
}

fn parse_request_head(head: &[u8]) -> Option<(HttpMethod, &str, &str)> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.split(['\r', '\n']).next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || target.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let method = match method {
        "GET" => HttpMethod::Get,
        "HEAD" => HttpMethod::Head,
        _ => HttpMethod::Other,
    };
    Some((method, target, version))
}

fn http_response(status: u16, reason: &'static str, body: &str, head_only: bool) -> String {
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if !head_only {
        response.push_str(body);
    }
    response
}

/// Produce the HTTP-01 response for a request head. Only the active challenge
/// token is served; every other path and token is a 404.
fn http01_response(head: &[u8], lookup: &(dyn Fn(&str) -> Option<String> + Send + Sync)) -> String {
    let Some((method, target, _version)) = parse_request_head(head) else {
        return http_response(400, "Bad Request", "Bad Request\n", false);
    };
    let head_only = method == HttpMethod::Head;
    let Some(token) = challenge_token(target) else {
        return http_response(404, "Not Found", "Not Found\n", head_only);
    };
    if method == HttpMethod::Other {
        return http_response(405, "Method Not Allowed", "Method Not Allowed\n", false);
    }
    match lookup(token) {
        Some(key_auth) => http_response(200, "OK", &key_auth, head_only),
        None => http_response(404, "Not Found", "Not Found\n", head_only),
    }
}

fn head_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    buf.windows(2)
        .position(|window| window == b"\n\n")
        .map(|pos| pos + 2)
}

async fn read_request_head(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = head_end(&buf) {
            buf.truncate(end);
            return Ok(Some(buf));
        }
        if buf.len() >= MAX_HTTP_HEAD {
            return Ok(None);
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Some(buf));
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn serve_http01_connection(mut stream: TcpStream, lookup: KeyAuthLookup) {
    let exchange = async {
        let reply = match read_request_head(&mut stream).await? {
            Some(head) => http01_response(&head, lookup.as_ref()),
            None => http_response(
                431,
                "Request Header Fields Too Large",
                "Request Header Fields Too Large\n",
                false,
            ),
        };
        stream.write_all(reply.as_bytes()).await?;
        stream.shutdown().await
    };
    let _ = timeout(HTTP_IO_TIMEOUT, exchange).await;
}

async fn serve_http01(listener: TcpListener, lookup: KeyAuthLookup) {
    let permits = Arc::new(Semaphore::new(MAX_CHALLENGE_CONNECTIONS));
    let mut errors = 0u32;
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                errors = 0;
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let lookup = lookup.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_http01_connection(stream, lookup).await;
                });
            }
            Err(err) => {
                errors += 1;
                eprintln!("acme: HTTP-01 accept failed: {err}");
                if errors >= MAX_ACCEPT_ERRORS {
                    eprintln!("acme: HTTP-01 listener stopped after repeated accept failures");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_tls_alpn_connection(stream: TcpStream, config: Arc<rustls::ServerConfig>) {
    let deadline = Instant::now() + TLS_HANDSHAKE_TIMEOUT;
    let acceptor =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let Ok(Ok(start)) = timeout_at(deadline, acceptor).await else {
        return;
    };
    if !is_tls_alpn_challenge(&start.client_hello()) {
        // Regular TLS traffic belongs on the QUIC endpoint; close it without a
        // handshake so the dedicated challenge port never serves other clients.
        return;
    }
    if let Ok(Ok(mut tls)) = timeout_at(deadline, start.into_stream(config)).await {
        let _ = tls.shutdown().await;
    }
}

async fn serve_tls_alpn(listener: TcpListener, config: Arc<rustls::ServerConfig>) {
    let permits = Arc::new(Semaphore::new(MAX_CHALLENGE_CONNECTIONS));
    let mut errors = 0u32;
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                errors = 0;
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let config = config.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_tls_alpn_connection(stream, config).await;
                });
            }
            Err(err) => {
                errors += 1;
                eprintln!("acme: TLS-ALPN-01 accept failed: {err}");
                if errors >= MAX_ACCEPT_ERRORS {
                    eprintln!("acme: TLS-ALPN-01 listener stopped after repeated accept failures");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn bind_listener(host: &str, port: u16, label: &str) -> Result<TcpListener> {
    if host.is_empty() {
        // Match the Go server's ":port" default: prefer a dual-stack listener and
        // fall back to IPv4-only on hosts without IPv6.
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
        match TcpListener::bind(v6).await {
            Ok(listener) => return Ok(listener),
            Err(v6_error) => {
                let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
                return TcpListener::bind(v4).await.with_context(|| {
                    format!(
                        "acme: failed to bind {label} listener on port {port} (IPv6: {v6_error})"
                    )
                });
            }
        }
    }
    let addr = format_addr(host, port);
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return TcpListener::bind(sock)
            .await
            .with_context(|| format!("acme: failed to bind {label} listener on {sock}"));
    }
    let mut last_error = None;
    let candidates = tokio::net::lookup_host(&addr)
        .await
        .with_context(|| format!("acme: cannot resolve listenHost {host:?}"))?;
    for sock in candidates {
        match TcpListener::bind(sock).await {
            Ok(listener) => return Ok(listener),
            Err(err) => last_error = Some((sock, err)),
        }
    }
    let detail = last_error.map_or_else(
        || "no addresses resolved".to_string(),
        |(sock, err)| format!("{sock}: {err}"),
    );
    bail!("acme: failed to bind {label} listener on {addr} ({detail})")
}

async fn start_http01(
    host: &str,
    port: u16,
    lookup: KeyAuthLookup,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = bind_listener(host, port, "HTTP-01").await?;
    let addr = listener
        .local_addr()
        .context("acme: HTTP-01 listener has no local address")?;
    let task = tokio::spawn(serve_http01(listener, lookup));
    Ok((addr, task))
}

async fn start_tls_alpn(
    host: &str,
    port: u16,
    config: Arc<rustls::ServerConfig>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = bind_listener(host, port, "TLS-ALPN-01").await?;
    let addr = listener
        .local_addr()
        .context("acme: TLS-ALPN-01 listener has no local address")?;
    let task = tokio::spawn(serve_tls_alpn(listener, config));
    Ok((addr, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AcmeHttp, AcmeTls};

    fn base_acme() -> Acme {
        Acme {
            domains: vec!["example.test".into()],
            email: "admin@example.test".into(),
            ca: "staging".into(),
            dir: None,
            kind: "http".into(),
            listen_host: "127.0.0.1".into(),
            http: AcmeHttp::default(),
            tls: AcmeTls::default(),
            insecure: false,
            ca_file: None,
        }
    }

    fn token_lookup() -> KeyAuthLookup {
        Arc::new(|token: &str| (token == "token-1").then(|| "token-1.key-auth".to_string()))
    }

    async fn raw_http(addr: SocketAddr, request: &str) -> String {
        let exchange = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            String::from_utf8(response).unwrap()
        };
        timeout(Duration::from_secs(5), exchange).await.unwrap()
    }

    #[test]
    fn ca_aliases_and_directory_urls() {
        let mut acme = base_acme();
        for ca in ["", "letsencrypt", "le", "LE"] {
            acme.ca = ca.into();
            let plan = AcmePlan::build(&acme).unwrap();
            assert_eq!(plan.directory, LETS_ENCRYPT_PRODUCTION_DIRECTORY);
        }
        acme.ca = "staging".into();
        assert_eq!(
            AcmePlan::build(&acme).unwrap().directory,
            LETS_ENCRYPT_STAGING_DIRECTORY
        );
        for url in ["https://127.0.0.1:14000/dir", "http://acme.test/dir"] {
            acme.ca = url.into();
            assert_eq!(AcmePlan::build(&acme).unwrap().directory, url);
        }
        acme.ca = "zerossl".into();
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("ZeroSSL")
        );
        acme.ca = "bogus".into();
        assert!(AcmePlan::build(&acme).is_err());
        acme.ca = "https://".into();
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn challenge_types_and_ports() {
        let mut acme = base_acme();
        acme.kind = String::new();
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::Http);
        assert_eq!(plan.port, 80);

        acme.kind = "tls".into();
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::Tls);
        assert_eq!(plan.port, 443);

        acme.tls.alt_port = Some(5001);
        assert_eq!(AcmePlan::build(&acme).unwrap().port, 5001);

        acme.kind = "http".into();
        acme.http.alt_port = Some(5002);
        assert_eq!(AcmePlan::build(&acme).unwrap().port, 5002);

        acme.http.alt_port = Some(0);
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("altPort")
        );

        acme.kind = "dns".into();
        let error = AcmePlan::build(&acme).unwrap_err().to_string();
        assert!(error.contains("DNS-01") && error.contains("not supported"));

        acme.kind = "bogus".into();
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn domains_listen_host_and_email_validation() {
        let mut acme = base_acme();
        acme.domains = vec![];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec!["Example.TEST".into()];
        assert_eq!(AcmePlan::build(&acme).unwrap().domains, ["example.test"]);

        acme.domains = vec!["example.test".into(), "EXAMPLE.test".into()];
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );

        acme.domains = vec!["*.example.test".into()];
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("DNS-01")
        );

        acme.domains = vec!["bad domain.test".into()];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec![" example.test".into()];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec!["127.0.0.1".into()];
        assert_eq!(AcmePlan::build(&acme).unwrap().domains, ["127.0.0.1"]);

        acme.domains = vec!["example.test".into()];
        acme.listen_host = String::new();
        assert_eq!(AcmePlan::build(&acme).unwrap().listen_host, "");
        acme.listen_host = "[::1]".into();
        assert_eq!(AcmePlan::build(&acme).unwrap().listen_host, "::1");
        acme.listen_host = "localhost".into();
        assert_eq!(AcmePlan::build(&acme).unwrap().listen_host, "localhost");
        acme.listen_host = "bad host".into();
        assert!(AcmePlan::build(&acme).is_err());

        acme.listen_host = "127.0.0.1".into();
        acme.email = String::new();
        assert_eq!(AcmePlan::build(&acme).unwrap().email, None);
        acme.email = "mailto:admin@example.test".into();
        assert_eq!(
            AcmePlan::build(&acme).unwrap().email.as_deref(),
            Some("admin@example.test")
        );
        acme.email = "not-an-email".into();
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn cache_directory_and_ca_file_validation() {
        let dir = tempfile::tempdir().unwrap();
        let mut acme = base_acme();
        acme.dir = Some(dir.path().join("cache"));
        assert_eq!(
            AcmePlan::build(&acme).unwrap().cache_dir,
            dir.path().join("cache")
        );

        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        acme.dir = Some(file);
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("not a directory")
        );

        acme.dir = None;
        acme.ca_file = Some(dir.path().join("missing.pem"));
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("caFile")
        );

        let ca_file = dir.path().join("ca.pem");
        std::fs::write(&ca_file, b"not a certificate").unwrap();
        acme.ca_file = Some(ca_file);
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn http01_response_serves_only_active_tokens() {
        let lookup = token_lookup();
        let ok = http01_response(
            b"GET /.well-known/acme-challenge/token-1 HTTP/1.1\r\nHost: example.test\r\n\r\n",
            lookup.as_ref(),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok.ends_with("\r\n\r\ntoken-1.key-auth"));

        let with_query = http01_response(
            b"GET /.well-known/acme-challenge/token-1?x=1 HTTP/1.1\r\n\r\n",
            lookup.as_ref(),
        );
        assert!(with_query.starts_with("HTTP/1.1 200 OK\r\n"));

        let unknown = http01_response(
            b"GET /.well-known/acme-challenge/other HTTP/1.1\r\n\r\n",
            lookup.as_ref(),
        );
        assert!(unknown.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let other_path = http01_response(b"GET / HTTP/1.1\r\n\r\n", lookup.as_ref());
        assert!(other_path.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let post = http01_response(
            b"POST /.well-known/acme-challenge/token-1 HTTP/1.1\r\n\r\n",
            lookup.as_ref(),
        );
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        let malformed = http01_response(b"garbage", lookup.as_ref());
        assert!(malformed.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let head = http01_response(
            b"HEAD /.well-known/acme-challenge/token-1 HTTP/1.1\r\n\r\n",
            lookup.as_ref(),
        );
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Content-Length: 16\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn http01_listener_answers_challenge_and_rejects_other_requests() {
        let (addr, task) = start_http01("127.0.0.1", 0, token_lookup()).await.unwrap();

        let ok = raw_http(
            addr,
            "GET /.well-known/acme-challenge/token-1 HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.ends_with("token-1.key-auth"), "{ok}");

        let missing = raw_http(addr, "GET /nope HTTP/1.1\r\n\r\n").await;
        assert!(
            missing.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{missing}"
        );

        let oversized = format!("GET / HTTP/1.1\r\nX-Pad: {}\r\n", "a".repeat(MAX_HTTP_HEAD));
        let too_large = raw_http(addr, &oversized).await;
        assert!(
            too_large.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{too_large}"
        );

        task.abort();
    }

    fn test_client_config() -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth()
    }

    #[tokio::test]
    async fn tls_alpn_listener_closes_non_challenge_connections() {
        let dir = tempfile::tempdir().unwrap();
        let state =
            AcmeConfig::new_with_client_config(["example.test"], Arc::new(test_client_config()))
                .directory("https://127.0.0.1:1/dir")
                .cache(DirCache::new(dir.path().to_path_buf()))
                .challenge_type(UseChallenge::TlsAlpn01)
                .state();
        let challenge = state.challenge_rustls_config();
        assert_eq!(challenge.alpn_protocols, vec![b"acme-tls/1".to_vec()]);

        let (addr, task) = start_tls_alpn("127.0.0.1", 0, challenge).await.unwrap();

        // A regular TLS client offering "h3" is closed without completing a handshake.
        let mut client = test_client_config();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("example.test").unwrap();
        let result = timeout(Duration::from_secs(5), connector.connect(name, stream))
            .await
            .unwrap();
        assert!(result.is_err());

        // A TLS-ALPN-01 client fails while no challenge data is active.
        let mut client = test_client_config();
        client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("example.test").unwrap();
        let result = timeout(Duration::from_secs(5), connector.connect(name, stream))
            .await
            .unwrap();
        assert!(result.is_err());

        task.abort();
    }
}
