//! Automatic certificate management through ACME (RFC 8555).
//!
//! ACME is opt-in through the `acme` section of a server profile. When enabled,
//! the server obtains and renews a single certificate covering `acme.domains`
//! using HTTP-01, TLS-ALPN-01 or DNS-01 (including wildcard domains), and hands
//! the certificate to QUIC through a dynamic rustls resolver.
//!
//! Design notes:
//!
//! * Issuance is implemented on top of `instant-acme` for every challenge type,
//!   which keeps external account binding (EAB / ZeroSSL), account caching,
//!   certificate caching and multi-process locking uniform.
//! * [`AcmeRuntime::prepare`] is synchronous with respect to the first
//!   certificate: a valid cached certificate is deployed immediately, while a
//!   missing or expired certificate is issued before `Server::bind` returns.
//!   Renewal runs in the background.
//! * Account and certificate caches live under `acme.dir`. Certificate cache
//!   files use the same name and PEM layout as the previous `rustls-acme`
//!   implementation (`cached_cert_<hash>`, private key first, then chain) so
//!   existing caches keep working. Legacy `cached_account_*` keys are imported
//!   when possible.
//! * A cooperative exclusive file lock (`acme.dir/.lock`) serialises account
//!   creation, issuance and renewal across processes sharing a cache directory.
//!   The lock is released automatically by the operating system if a process
//!   crashes, so a stale `.lock` file is harmless.
//!
//! Environment overrides (primarily for tests and advanced deployments):
//!
//! * `HYSTERIA_ACME_ISSUE_TIMEOUT`: first-issuance / renewal attempt timeout
//!   (duration such as `120s` or plain seconds; default 120s).
//! * `HYSTERIA_ACME_EAB_KID` / `HYSTERIA_ACME_EAB_HMAC_KEY`: explicit EAB
//!   credentials for custom CAs, used when `acme.eab` is not configured.
//! * `HYSTERIA_ACME_ZEROSSL_EAB_URL`: override the ZeroSSL EAB API endpoint.
//! * `HYSTERIA_ACME_ZEROSSL_DIRECTORY`: override the ZeroSSL ACME directory
//!   URL (useful for private test CAs).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    ChallengeStatus, ChallengeType, Error as AcmeError, ExternalAccountKey, HttpClient, Identifier,
    Key, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_acme::is_tls_alpn_challenge;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};

use crate::{
    config::{Acme, ServerConfig, format_addr},
    dns_provider::{self, DnsOptions, DnsProvider, TxtRecordSet},
};

const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_CHALLENGE_TOKEN_LEN: usize = 256;
const MAX_HTTP_HEAD: usize = 8 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CHALLENGE_CONNECTIONS: usize = 64;
const MAX_ACCEPT_ERRORS: u32 = 5;

const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";
const ZEROSSL_PRODUCTION_DIRECTORY: &str = "https://acme.zerossl.com/v2/DV90";
const ZEROSSL_EAB_URL: &str = "https://api.zerossl.com/acme/eab-credentials-email";

const DEFAULT_ISSUE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_ISSUE_TIMEOUT: Duration = Duration::from_secs(3600);
const CERT_KEY_TYPE: &str = "ecdsa-p384";
const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const ACME_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACME_USER_AGENT: &str = "hysteria-r";

type KeyAuthLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync + 'static>;

/// Validate the `acme` section without opening sockets, creating files or
/// contacting the CA.
pub(crate) fn validate(acme: &Acme) -> Result<()> {
    AcmePlan::build(acme).map(|_| ())
}

/// Running ACME machinery: the shared certificate resolver and the background
/// tasks that drive certificate acquisition, renewal and challenges.
pub(crate) struct AcmeRuntime {
    resolver: Arc<CertResolver>,
    tasks: Vec<JoinHandle<()>>,
}

impl AcmeRuntime {
    /// Prepare ACME for a server configuration. Returns `None` when `acme` is
    /// absent. Challenge listeners are bound and the first certificate is
    /// deployed before this returns, so clients can connect as soon as the
    /// server reports readiness. A valid cached certificate is reused
    /// immediately; otherwise issuance happens synchronously (bounded by the
    /// issue timeout) and any failure is returned as a bind error.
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
    Dns,
    /// Legacy `type: ""` mode with both HTTP-01 and TLS-ALPN-01 enabled.
    HttpAndTls,
}

impl Challenge {
    fn uses_http(self) -> bool {
        matches!(self, Self::Http | Self::HttpAndTls)
    }

    fn uses_tls(self) -> bool {
        matches!(self, Self::Tls | Self::HttpAndTls)
    }

    fn uses_dns(self) -> bool {
        matches!(self, Self::Dns)
    }
}

#[derive(Debug, Clone)]
struct DnsConfig {
    name: String,
    config: BTreeMap<String, String>,
    options: DnsOptions,
}

#[derive(Debug)]
enum EabConfig {
    None,
    Explicit { kid: String, key: Vec<u8> },
    ZeroSsl { email: String, endpoint: String },
}

/// Fully validated ACME settings.
#[derive(Debug)]
struct AcmePlan {
    domains: Vec<String>,
    challenge: Challenge,
    http_port: u16,
    tls_port: u16,
    listen_host: String,
    cache_dir: PathBuf,
    email: Option<String>,
    directory: String,
    eab: EabConfig,
    insecure: bool,
    ca_file: Option<PathBuf>,
    issue_timeout: Duration,
    dns: Option<DnsConfig>,
}

impl AcmePlan {
    fn build(acme: &Acme) -> Result<Self> {
        let (challenge, http_port, tls_port) = resolve_challenge(acme)?;
        let domains = normalize_domains(&acme.domains, challenge)?;
        let listen_host = normalize_listen_host(&acme.listen_host)?;
        let (directory, is_zerossl) = ca_config(&acme.ca)?;
        let cache_dir = acme
            .dir
            .clone()
            .or_else(|| {
                std::env::var_os("HYSTERIA_ACME_DIR")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("acme"));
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
        validate_ca_file(acme)?;
        let eab = eab_config(acme, is_zerossl, email.as_deref())?;
        let issue_timeout = issue_timeout()?;
        let dns = if challenge.uses_dns() {
            let name = acme.dns.name.trim();
            ensure!(!name.is_empty(), "acme.dns.name: empty DNS provider name");
            ensure!(
                !acme.dns.config.is_empty(),
                "acme.dns.config: empty DNS provider config"
            );
            let options = dns_provider::validate(name, &acme.dns.config)?;
            Some(DnsConfig {
                name: name.to_ascii_lowercase(),
                config: acme.dns.config.clone(),
                options,
            })
        } else {
            None
        };
        Ok(Self {
            domains,
            challenge,
            http_port,
            tls_port,
            listen_host,
            cache_dir,
            email,
            directory,
            eab,
            insecure: acme.insecure,
            ca_file: acme.ca_file.clone(),
            issue_timeout,
            dns,
        })
    }

    fn domains_label(&self) -> String {
        self.domains.join(", ")
    }

    fn cert_cache_path(&self) -> PathBuf {
        self.cache_dir
            .join(cert_cache_name(&self.domains, &self.directory))
    }

    fn account_cache_path(&self) -> PathBuf {
        self.cache_dir.join(account_cache_name(&self.directory))
    }

    fn legacy_account_cache_path(&self) -> PathBuf {
        self.cache_dir.join(legacy_account_cache_name(
            self.email.as_deref(),
            &self.directory,
        ))
    }

    async fn start(self) -> Result<AcmeRuntime> {
        let plan = Arc::new(self);
        let acme_http = AcmeHttpClient::new(plan.insecure, plan.ca_file.as_deref())?;
        let provider_http = default_http_client()?;
        let dns = match &plan.dns {
            Some(config) => {
                let (provider, _options) = dns_provider::build(&config.name, &config.config)?;
                Some(provider)
            }
            None => None,
        };
        let store = Arc::new(ChallengeStore::default());
        let resolver = Arc::new(CertResolver::default());
        let engine = Arc::new(AcmeEngine {
            plan: plan.clone(),
            acme_http,
            provider_http,
            dns,
            store: store.clone(),
            resolver: resolver.clone(),
        });

        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        if plan.challenge.uses_http() {
            match start_http01(
                &plan.listen_host,
                plan.http_port,
                http01_lookup(store.clone()),
            )
            .await
            {
                Ok((addr, task)) => {
                    crate::log_info!("acme: HTTP-01 challenge listener", "addr" => addr);
                    tasks.push(task);
                }
                Err(error) => return Err(error),
            }
        }
        if plan.challenge.uses_tls() {
            let config = match tls_challenge_config(store.clone()) {
                Ok(config) => config,
                Err(error) => {
                    abort_tasks(&tasks);
                    return Err(error);
                }
            };
            match start_tls_alpn(&plan.listen_host, plan.tls_port, config).await {
                Ok((addr, task)) => {
                    crate::log_info!("acme: TLS-ALPN-01 challenge listener", "addr" => addr);
                    tasks.push(task);
                }
                Err(error) => {
                    abort_tasks(&tasks);
                    return Err(error);
                }
            }
        }
        crate::log_info!("acme: ACME directory", "directory" => &plan.directory);

        let prepared = async {
            fs::create_dir_all(&plan.cache_dir).with_context(|| {
                format!(
                    "acme: cannot create cache directory {}",
                    plan.cache_dir.display()
                )
            })?;
            engine.ensure_first_cert().await
        }
        .await;
        if let Err(error) = prepared {
            abort_tasks(&tasks);
            return Err(error);
        }
        tasks.push(tokio::spawn(renewal_loop(engine)));
        Ok(AcmeRuntime { resolver, tasks })
    }
}

fn abort_tasks(tasks: &[JoinHandle<()>]) {
    for task in tasks {
        task.abort();
    }
}

// ---------------------------------------------------------------------------
// Configuration parsing and validation
// ---------------------------------------------------------------------------

fn resolve_challenge(acme: &Acme) -> Result<(Challenge, u16, u16)> {
    let kind = acme.kind.trim().to_ascii_lowercase();
    if let Some(port) = acme.http.alt_port {
        ensure!(port != 0, "acme.http.altPort must be nonzero");
    }
    if let Some(port) = acme.tls.alt_port {
        ensure!(port != 0, "acme.tls.altPort must be nonzero");
    }
    if kind.is_empty() {
        // Legacy compatibility mode: `disableHTTP`/`disableTLSALPN` and
        // `altHTTPPort`/`altTLSALPNPort` apply when `type` is empty.
        if let Some(port) = acme.alt_http_port {
            ensure!(port != 0, "acme.altHTTPPort must be nonzero");
        }
        if let Some(port) = acme.alt_tls_alpn_port {
            ensure!(port != 0, "acme.altTLSALPNPort must be nonzero");
        }
        let http_port = acme.alt_http_port.unwrap_or(80);
        let tls_port = acme.alt_tls_alpn_port.unwrap_or(443);
        let challenge = match (acme.disable_http, acme.disable_tls_alpn) {
            (false, true) => Challenge::Http,
            (true, false) => Challenge::Tls,
            (false, false) => Challenge::HttpAndTls,
            (true, true) => bail!(
                "acme.type: no challenge type enabled (disableHTTP and disableTLSALPN are both true)"
            ),
        };
        if challenge == Challenge::HttpAndTls {
            ensure!(
                http_port != tls_port,
                "acme.altHTTPPort and acme.altTLSALPNPort must differ when both HTTP-01 and TLS-ALPN-01 are enabled"
            );
        }
        return Ok((challenge, http_port, tls_port));
    }
    match kind.as_str() {
        "http" => Ok((Challenge::Http, acme.http.alt_port.unwrap_or(80), 443)),
        "tls" => Ok((Challenge::Tls, 80, acme.tls.alt_port.unwrap_or(443))),
        "dns" => Ok((Challenge::Dns, 0, 0)),
        other => {
            bail!("acme.type: unsupported challenge type {other:?} (expected http, tls or dns)")
        }
    }
}

fn normalize_domains(raw: &[String], challenge: Challenge) -> Result<Vec<String>> {
    ensure!(!raw.is_empty(), "acme.domains must not be empty");
    let mut domains = Vec::with_capacity(raw.len());
    for value in raw {
        let domain = normalize_domain(value, challenge)?;
        ensure!(
            !domains.contains(&domain),
            "acme.domains contains duplicate {domain:?}"
        );
        domains.push(domain);
    }
    Ok(domains)
}

fn normalize_domain(raw: &str, challenge: Challenge) -> Result<String> {
    let domain = raw.trim();
    ensure!(!domain.is_empty(), "acme.domains contains an empty domain");
    ensure!(
        domain == raw,
        "acme.domains entry {raw:?} has surrounding whitespace"
    );
    if let Some(rest) = domain.strip_prefix("*.") {
        ensure!(
            challenge.uses_dns(),
            "acme.domains: wildcard {domain:?} requires acme.type: dns (DNS-01)"
        );
        ensure!(
            !rest.contains('*') && rest.parse::<IpAddr>().is_err() && valid_hostname(rest),
            "acme.domains: invalid wildcard {domain:?}"
        );
        return Ok(format!("*.{}", rest.to_ascii_lowercase()));
    }
    if domain.contains('*') {
        bail!("acme.domains: invalid wildcard {domain:?} (only a leading \"*.\" label is allowed)");
    }
    if let Ok(ip) = domain.parse::<IpAddr>() {
        ensure!(
            !challenge.uses_dns(),
            "acme.domains: DNS-01 requires domain names, not IP address {domain:?}"
        );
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

fn ca_config(raw: &str) -> Result<(String, bool)> {
    let ca = raw.trim();
    match ca.to_ascii_lowercase().as_str() {
        "" | "letsencrypt" | "le" => Ok((LETS_ENCRYPT_PRODUCTION_DIRECTORY.to_string(), false)),
        "staging" => Ok((LETS_ENCRYPT_STAGING_DIRECTORY.to_string(), false)),
        "zerossl" | "zero" => {
            let directory = env_nonempty("HYSTERIA_ACME_ZEROSSL_DIRECTORY")
                .unwrap_or_else(|| ZEROSSL_PRODUCTION_DIRECTORY.to_string());
            validate_directory_url(&directory)?;
            Ok((directory, true))
        }
        _ => {
            validate_directory_url(ca)?;
            let is_zerossl = ca.eq_ignore_ascii_case(ZEROSSL_PRODUCTION_DIRECTORY);
            Ok((ca.to_string(), is_zerossl))
        }
    }
}

fn validate_directory_url(raw: &str) -> Result<()> {
    let ca = raw.trim();
    ensure!(
        ca.starts_with("http://") || ca.starts_with("https://"),
        "acme.ca: unsupported CA {ca:?} (expected letsencrypt, staging, zerossl, or an ACME directory URL)"
    );
    let url = url::Url::parse(ca).context("acme.ca: invalid ACME directory URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "acme.ca: invalid ACME directory URL"
    );
    Ok(())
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

fn validate_ca_file(acme: &Acme) -> Result<()> {
    let Some(path) = &acme.ca_file else {
        return Ok(());
    };
    let chain = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("acme.caFile: cannot read {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("acme.caFile: invalid PEM in {}", path.display()))?;
    ensure!(
        !chain.is_empty(),
        "acme.caFile {} contains no certificates",
        path.display()
    );
    Ok(())
}

fn eab_config(acme: &Acme, is_zerossl: bool, email: Option<&str>) -> Result<EabConfig> {
    if let Some(eab) = &acme.eab {
        let kid = eab.kid.trim();
        ensure!(!kid.is_empty(), "acme.eab.kid must not be empty");
        let key = decode_hmac_key(eab.hmac_key.trim()).context("acme.eab.hmacKey")?;
        return Ok(EabConfig::Explicit {
            kid: kid.to_string(),
            key,
        });
    }
    let env_kid = env_nonempty("HYSTERIA_ACME_EAB_KID");
    let env_key = env_nonempty("HYSTERIA_ACME_EAB_HMAC_KEY");
    match (env_kid, env_key) {
        (Some(kid), Some(raw)) => {
            let key = decode_hmac_key(&raw).context("HYSTERIA_ACME_EAB_HMAC_KEY")?;
            return Ok(EabConfig::Explicit { kid, key });
        }
        (Some(_), None) | (None, Some(_)) => {
            bail!("HYSTERIA_ACME_EAB_KID and HYSTERIA_ACME_EAB_HMAC_KEY must be set together")
        }
        (None, None) => {}
    }
    if is_zerossl {
        let email = email.context(
            "acme.email is required for ZeroSSL EAB credentials (or configure acme.eab)",
        )?;
        let endpoint = env_nonempty("HYSTERIA_ACME_ZEROSSL_EAB_URL")
            .unwrap_or_else(|| ZEROSSL_EAB_URL.to_string());
        validate_endpoint_url("HYSTERIA_ACME_ZEROSSL_EAB_URL", &endpoint)?;
        return Ok(EabConfig::ZeroSsl {
            email: email.to_string(),
            endpoint,
        });
    }
    Ok(EabConfig::None)
}

fn validate_endpoint_url(name: &str, raw: &str) -> Result<()> {
    let url = url::Url::parse(raw).with_context(|| format!("{name}: invalid URL {raw:?}"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "{name} must be an http(s) URL"
    );
    Ok(())
}

fn issue_timeout() -> Result<Duration> {
    let Some(raw) = env_nonempty("HYSTERIA_ACME_ISSUE_TIMEOUT") else {
        return Ok(DEFAULT_ISSUE_TIMEOUT);
    };
    let duration = if let Ok(seconds) = raw.parse::<u64>() {
        Duration::from_secs(seconds)
    } else {
        humantime::parse_duration(&raw)
            .with_context(|| format!("HYSTERIA_ACME_ISSUE_TIMEOUT: invalid duration {raw:?}"))?
    };
    ensure!(
        !duration.is_zero() && duration <= MAX_ISSUE_TIMEOUT,
        "HYSTERIA_ACME_ISSUE_TIMEOUT must be between 1s and 1h"
    );
    Ok(duration)
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn decode_hmac_key(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim().trim_end_matches('=');
    ensure!(!trimmed.is_empty(), "HMAC key must not be empty");
    for engine in [&URL_SAFE_NO_PAD, &STANDARD_NO_PAD] {
        if let Ok(key) = engine.decode(trimmed) {
            ensure!(!key.is_empty(), "HMAC key must not be empty");
            return Ok(key);
        }
    }
    for engine in [&URL_SAFE, &STANDARD] {
        if let Ok(key) = engine.decode(raw.trim()) {
            ensure!(!key.is_empty(), "HMAC key must not be empty");
            return Ok(key);
        }
    }
    bail!("HMAC key must be base64 or base64url encoded")
}

// ---------------------------------------------------------------------------
// Cache naming (compatible with rustls-acme's DirCache where applicable)
// ---------------------------------------------------------------------------

fn sha256_b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(data))
}

fn update_leb128(ctx: &mut Sha256, mut value: usize) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            ctx.update([low]);
            break;
        }
        ctx.update([low | 0x80]);
    }
}

fn update_len_prefixed(ctx: &mut Sha256, bytes: &[u8]) {
    update_leb128(ctx, bytes.len());
    ctx.update(bytes);
}

/// Certificate cache file name matching `rustls_acme::caches::DirCache`
/// (`cached_cert_<hash>`), so existing caches remain usable.
fn cert_cache_name(domains: &[String], directory_url: &str) -> String {
    let domains: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
    let mut ctx = Sha256::new();
    update_leb128(&mut ctx, domains.len());
    for domain in domains {
        update_len_prefixed(&mut ctx, domain.as_bytes());
    }
    update_len_prefixed(&mut ctx, directory_url.as_bytes());
    update_len_prefixed(&mut ctx, CERT_KEY_TYPE.as_bytes());
    format!("cached_cert_{}", URL_SAFE_NO_PAD.encode(ctx.finalize()))
}

/// Account cache file name matching `rustls_acme::caches::DirCache`
/// (`cached_account_<hash>`), used to import legacy account keys.
fn legacy_account_cache_name(email: Option<&str>, directory_url: &str) -> String {
    let mut ctx = Sha256::new();
    if let Some(email) = email {
        ctx.update(format!("mailto:{email}").as_bytes());
        ctx.update([0]);
    }
    ctx.update(directory_url.as_bytes());
    format!("cached_account_{}", URL_SAFE_NO_PAD.encode(ctx.finalize()))
}

/// Our own account cache file name (credentials are JSON, keyed by directory).
fn account_cache_name(directory_url: &str) -> String {
    format!(
        "acme_account_{}.json",
        sha256_b64url(directory_url.as_bytes())
    )
}

// ---------------------------------------------------------------------------
// HTTP client for instant-acme and provider APIs
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AcmeHttpClient {
    client: reqwest::Client,
}

impl AcmeHttpClient {
    fn new(insecure: bool, ca_file: Option<&Path>) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .timeout(ACME_HTTP_TIMEOUT)
            .connect_timeout(ACME_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(ACME_USER_AGENT);
        if insecure {
            builder = builder.tls_danger_accept_invalid_certs(true);
        } else if let Some(path) = ca_file {
            let pem = fs::read(path)
                .with_context(|| format!("acme.caFile: cannot read {}", path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("acme.caFile: invalid PEM in {}", path.display()))?;
            ensure!(
                !certs.is_empty(),
                "acme.caFile {} contains no certificates",
                path.display()
            );
            builder = builder.tls_certs_only(certs);
        }
        let client = builder.build().context("acme: cannot build HTTP client")?;
        Ok(Self { client })
    }

    fn builder(&self) -> AccountBuilder {
        Account::builder_with_http(Box::new(self.clone()))
    }
}

impl HttpClient for AcmeHttpClient {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<BytesResponse, AcmeError>> + Send>> {
        let client = self.client.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let bytes = match body.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(never) => match never {},
            };
            let mut request = client.request(parts.method, parts.uri.to_string());
            for (name, value) in parts.headers.iter() {
                request = request.header(name, value);
            }
            let response = request
                .body(bytes)
                .send()
                .await
                .map_err(|error| AcmeError::Other(Box::new(error)))?;
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = response
                .bytes()
                .await
                .map_err(|error| AcmeError::Other(Box::new(error)))?;
            let mut out = http::Response::new(BodyWrapper::from(bytes.to_vec()));
            *out.status_mut() = status;
            *out.headers_mut() = headers;
            Ok(BytesResponse::from(out))
        })
    }
}

fn default_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(ACME_HTTP_TIMEOUT)
        .connect_timeout(ACME_CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(ACME_USER_AGENT)
        .build()
        .context("acme: cannot build HTTP client")
}

// ---------------------------------------------------------------------------
// Certificate resolver and challenge state
// ---------------------------------------------------------------------------

struct DeployedCert {
    key: Arc<CertifiedKey>,
    not_before: i64,
    not_after: i64,
}

#[derive(Default)]
struct CertResolver {
    inner: RwLock<Option<DeployedCert>>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CertResolver")
            .field("deployed", &self.inner.read().unwrap().is_some())
            .finish()
    }
}

impl CertResolver {
    fn set(&self, cert: DeployedCert) {
        *self.inner.write().unwrap() = Some(cert);
    }

    fn validity(&self) -> Option<(i64, i64)> {
        self.inner
            .read()
            .unwrap()
            .as_ref()
            .map(|cert| (cert.not_before, cert.not_after))
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.inner
            .read()
            .unwrap()
            .as_ref()
            .map(|cert| cert.key.clone())
    }
}

#[derive(Default)]
struct ChallengeStore {
    http: Mutex<HashMap<String, String>>,
    tls: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

struct TlsAlpnResolver {
    store: Arc<ChallengeStore>,
}

impl std::fmt::Debug for TlsAlpnResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsAlpnResolver")
            .field("active_challenges", &self.store.tls.lock().unwrap().len())
            .finish()
    }
}

impl ResolvesServerCert for TlsAlpnResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?;
        self.store.tls.lock().unwrap().get(sni).cloned()
    }
}

fn tls_challenge_config(store: Arc<ChallengeStore>) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("acme: cannot build TLS-ALPN-01 server configuration")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TlsAlpnResolver { store }));
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    Ok(Arc::new(config))
}

fn http01_lookup(store: Arc<ChallengeStore>) -> KeyAuthLookup {
    Arc::new(move |token| store.http.lock().unwrap().get(token).cloned())
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

struct AcmeEngine {
    plan: Arc<AcmePlan>,
    acme_http: AcmeHttpClient,
    provider_http: reqwest::Client,
    dns: Option<DnsProvider>,
    store: Arc<ChallengeStore>,
    resolver: Arc<CertResolver>,
}

#[derive(Default)]
struct ChallengeGuard {
    http_tokens: Vec<String>,
    tls_snis: Vec<String>,
    dns_sets: Vec<TxtRecordSet>,
}

struct PreparedChallenge {
    authz_index: usize,
    challenge_type: ChallengeType,
    data: PreparedData,
}

enum PreparedData {
    Http {
        token: String,
        key_auth: String,
    },
    Tls {
        sni: String,
        identifier: String,
        digest: Vec<u8>,
    },
    Dns {
        fqdn: String,
        value: String,
    },
}

impl AcmeEngine {
    fn remaining(&self, deadline: Instant) -> Result<Duration> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            remaining > Duration::from_millis(100),
            "acme: timed out after {:?} obtaining certificate for {} from {} (set HYSTERIA_ACME_ISSUE_TIMEOUT to adjust)",
            self.plan.issue_timeout,
            self.plan.domains_label(),
            self.plan.directory
        );
        Ok(remaining)
    }

    async fn ensure_first_cert(self: &Arc<Self>) -> Result<()> {
        let path = self.plan.cert_cache_path();
        if let Some(cert) = self.load_cached(&path) {
            self.deploy(cert, "loaded cached certificate");
            return Ok(());
        }
        let deadline = Instant::now() + self.plan.issue_timeout;
        let _lock = acquire_cache_lock(&self.plan.cache_dir, deadline).await?;
        if let Some(cert) = self.load_cached(&path) {
            self.deploy(cert, "loaded cached certificate");
            return Ok(());
        }
        self.issue_once(deadline).await
    }

    fn load_cached(&self, path: &Path) -> Option<DeployedCert> {
        let pem = match fs::read(path) {
            Ok(pem) => pem,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => {
                crate::log_warn!(
                    "acme: cannot read cached certificate {}: {error}",
                    path.display()
                );
                return None;
            }
        };
        match certified_key_from_bundle(&pem) {
            Ok((key, not_before, not_after)) => {
                if not_after <= unix_now() {
                    crate::log_warn!(
                        "acme: cached certificate {} has expired; re-issuing",
                        path.display()
                    );
                    return None;
                }
                Some(DeployedCert {
                    key,
                    not_before,
                    not_after,
                })
            }
            Err(error) => {
                crate::log_warn!(
                    "acme: ignoring unreadable cached certificate {}: {error:#}",
                    path.display()
                );
                None
            }
        }
    }

    fn deploy(&self, cert: DeployedCert, what: &str) {
        let remaining =
            Duration::from_secs(cert.not_after.saturating_sub(unix_now()).max(0) as u64);
        crate::log_info!(
            format!("acme: {what}"),
            "domains" => self.plan.domains_label(),
            "expiresIn" => humantime::format_duration(remaining).to_string()
        );
        self.resolver.set(cert);
    }

    async fn issue_once(&self, deadline: Instant) -> Result<()> {
        let account = self.load_or_create_account().await?;
        let identifiers: Vec<Identifier> = self
            .plan
            .domains
            .iter()
            .map(|domain| identifier_for(domain))
            .collect::<Result<Vec<_>>>()?;
        self.remaining(deadline)?;
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("acme: creating order")?;
        let pending = collect_pending(&mut order, &self.plan).await?;
        let mut guard = ChallengeGuard::default();
        if let Err(error) = self.setup_challenges(&pending, &mut guard, deadline).await {
            self.cleanup_challenges(&mut guard).await;
            return Err(error);
        }
        let result = self.complete_order(&mut order, &pending, deadline).await;
        self.cleanup_challenges(&mut guard).await;
        result
    }

    async fn setup_challenges(
        &self,
        pending: &[PreparedChallenge],
        guard: &mut ChallengeGuard,
        deadline: Instant,
    ) -> Result<()> {
        for item in pending {
            match &item.data {
                PreparedData::Http { token, key_auth } => {
                    self.store
                        .http
                        .lock()
                        .unwrap()
                        .insert(token.clone(), key_auth.clone());
                    guard.http_tokens.push(token.clone());
                }
                PreparedData::Tls {
                    sni,
                    identifier,
                    digest,
                } => {
                    let cert = tls_alpn_challenge_cert(identifier, digest)?;
                    self.store.tls.lock().unwrap().insert(sni.clone(), cert);
                    guard.tls_snis.push(sni.clone());
                }
                PreparedData::Dns { .. } => {}
            }
        }

        let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in pending {
            if let PreparedData::Dns { fqdn, value } = &item.data {
                let values = groups.entry(fqdn.clone()).or_default();
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
        }
        if groups.is_empty() {
            return Ok(());
        }
        let provider = self
            .dns
            .as_ref()
            .context("acme: DNS-01 provider is not configured")?;
        let options = self
            .plan
            .dns
            .as_ref()
            .context("acme: DNS-01 settings are missing")?
            .options
            .clone();
        let sets: Vec<TxtRecordSet> = groups
            .into_iter()
            .map(|(fqdn, values)| TxtRecordSet { fqdn, values })
            .collect();
        for set in &sets {
            // Providers that may create records one by one (Cloudflare, Vultr,
            // ...) need cleanup even after a partial failure, so record the set
            // before presenting. DuckDNS cleanup clears every TXT record for the
            // domain, so only register it after a successful present.
            let before = provider.records_before_present();
            if before {
                guard.dns_sets.push(set.clone());
            }
            provider.present(&set.fqdn, &set.values).await?;
            if !before {
                guard.dns_sets.push(set.clone());
            }
        }
        let remaining = self.remaining(deadline)?;
        let mut effective = options;
        if !effective.propagation_timeout.is_zero() {
            effective.propagation_timeout = effective.propagation_timeout.min(remaining);
        }
        timeout(
            remaining,
            dns_provider::wait_for_propagation(&sets, &effective),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "acme: timed out after {:?} waiting for DNS TXT records to propagate for {} (set acme.dns.config.propagation_timeout or HYSTERIA_ACME_ISSUE_TIMEOUT to adjust)",
                self.plan.issue_timeout,
                self.plan.domains_label()
            )
        })??;
        Ok(())
    }

    async fn cleanup_challenges(&self, guard: &mut ChallengeGuard) {
        for token in guard.http_tokens.drain(..) {
            self.store.http.lock().unwrap().remove(&token);
        }
        for sni in guard.tls_snis.drain(..) {
            self.store.tls.lock().unwrap().remove(&sni);
        }
        if let Some(provider) = &self.dns {
            for set in guard.dns_sets.drain(..).rev() {
                if let Err(error) = provider.cleanup(&set.fqdn, &set.values).await {
                    crate::log_warn!(
                        "acme: warning: failed to clean up DNS TXT record {}: {error:#}",
                        set.fqdn
                    );
                }
            }
        }
    }

    async fn complete_order(
        &self,
        order: &mut Order,
        pending: &[PreparedChallenge],
        deadline: Instant,
    ) -> Result<()> {
        {
            let mut authorizations = order.authorizations();
            let mut index = 0usize;
            while let Some(item) = authorizations.next().await {
                let mut authz = item.context("acme: fetching authorization")?;
                if let Some(pending) = pending.iter().find(|item| item.authz_index == index) {
                    let label = authz.identifier().to_string();
                    let Some(mut challenge) = authz.challenge(pending.challenge_type.clone())
                    else {
                        bail!(
                            "acme: challenge {:?} disappeared for {label}",
                            pending.challenge_type
                        );
                    };
                    if challenge.status != ChallengeStatus::Valid {
                        challenge.set_ready().await.with_context(|| {
                            format!(
                                "acme: triggering {:?} challenge for {label}",
                                pending.challenge_type
                            )
                        })?;
                    }
                }
                index += 1;
            }
        }
        let remaining = self.remaining(deadline)?;
        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_millis(500))
            .timeout(remaining.min(Duration::from_secs(90)));
        let status = order
            .poll_ready(&retry)
            .await
            .context("acme: waiting for order to become ready")?;
        ensure!(
            status == OrderStatus::Ready,
            "acme: order ended in state {status:?} instead of ready"
        );

        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .context("acme: generating certificate private key")?;
        let mut params =
            CertificateParams::new(self.plan.domains.clone()).context("acme: building CSR")?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&key)
            .context("acme: signing certificate request")?;
        order
            .finalize_csr(csr.der())
            .await
            .context("acme: finalizing order")?;

        let remaining = self.remaining(deadline)?;
        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_millis(500))
            .timeout(remaining.min(Duration::from_secs(90)));
        let cert_pem = order
            .poll_certificate(&retry)
            .await
            .context("acme: downloading issued certificate")?;
        let key_pem = key.serialize_pem();
        let mut bundle = key_pem.into_bytes();
        bundle.extend_from_slice(cert_pem.as_bytes());
        if !bundle.ends_with(b"\n") {
            bundle.push(b'\n');
        }
        let (key, not_before, not_after) =
            certified_key_from_bundle(&bundle).context("acme: parsing issued certificate")?;
        ensure!(
            not_after > unix_now(),
            "acme: CA returned an already expired certificate"
        );
        let path = self.plan.cert_cache_path();
        write_atomic(&path, &bundle)
            .with_context(|| format!("acme: cannot write certificate cache {}", path.display()))?;
        self.deploy(
            DeployedCert {
                key,
                not_before,
                not_after,
            },
            "obtained certificate",
        );
        Ok(())
    }

    async fn load_or_create_account(&self) -> Result<Account> {
        let path = self.plan.account_cache_path();
        if let Some(credentials) = self.read_account_cache(&path) {
            match self.acme_http.builder().from_credentials(credentials).await {
                Ok(account) => {
                    crate::log_info!(
                        "acme: loaded cached ACME account",
                        "directory" => &self.plan.directory
                    );
                    return Ok(account);
                }
                Err(error) => crate::log_warn!(
                    "acme: cached ACME account is unusable; creating a new account",
                    "error" => format!("{error}")
                ),
            }
        }
        if matches!(self.plan.eab, EabConfig::None)
            && let Some(account) = self.import_legacy_account().await?
        {
            return Ok(account);
        }
        let eab = match &self.plan.eab {
            EabConfig::None => None,
            EabConfig::Explicit { kid, key } => {
                crate::log_info!("acme: using explicit external account binding", "kid" => kid);
                Some(ExternalAccountKey::new(kid.clone(), key))
            }
            EabConfig::ZeroSsl { email, endpoint } => {
                let (kid, key) = fetch_zerossl_eab(&self.provider_http, endpoint, email).await?;
                crate::log_info!("acme: obtained ZeroSSL EAB credentials", "kid" => &kid);
                Some(ExternalAccountKey::new(kid, &key))
            }
        };
        let contacts: Vec<String> = self
            .plan
            .email
            .iter()
            .map(|email| format!("mailto:{email}"))
            .collect();
        let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();
        let account_input = NewAccount {
            contact: &contact_refs,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (account, credentials) = self
            .acme_http
            .builder()
            .create(&account_input, self.plan.directory.clone(), eab.as_ref())
            .await
            .context("acme: creating ACME account")?;
        self.write_account_cache(&path, credentials)?;
        crate::log_info!("acme: created ACME account", "directory" => &self.plan.directory);
        Ok(account)
    }

    fn read_account_cache(&self, path: &Path) -> Option<AccountCredentials> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => {
                crate::log_warn!(
                    "acme: cannot read ACME account cache {}: {error}",
                    path.display()
                );
                return None;
            }
        };
        match serde_json::from_slice::<AccountCacheFile>(&bytes) {
            Ok(file) => {
                if file.directory != self.plan.directory {
                    crate::log_warn!(
                        "acme: ignoring ACME account cache for {} (current directory is {})",
                        file.directory,
                        self.plan.directory
                    );
                    return None;
                }
                Some(file.credentials)
            }
            Err(error) => {
                crate::log_warn!(
                    "acme: ignoring unreadable ACME account cache {}: {error}",
                    path.display()
                );
                None
            }
        }
    }

    fn write_account_cache(&self, path: &Path, credentials: AccountCredentials) -> Result<()> {
        let file = AccountCacheFile {
            directory: self.plan.directory.clone(),
            credentials,
        };
        let data = serde_json::to_vec_pretty(&file).context("acme: encoding account cache")?;
        write_atomic(path, &data)
            .with_context(|| format!("acme: cannot write account cache {}", path.display()))
    }

    async fn import_legacy_account(&self) -> Result<Option<Account>> {
        let path = self.plan.legacy_account_cache_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                crate::log_warn!(
                    "acme: cannot read legacy account cache {}: {error}",
                    path.display()
                );
                return Ok(None);
            }
        };
        let key = match Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(bytes.clone())) {
            Ok(key) => key,
            Err(error) => {
                crate::log_warn!(
                    "acme: ignoring legacy account key {}: {error}",
                    path.display()
                );
                return Ok(None);
            }
        };
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes));
        match self
            .acme_http
            .builder()
            .from_key((key, private), self.plan.directory.clone())
            .await
        {
            Ok((account, credentials)) => {
                if let Some(email) = &self.plan.email {
                    let contact = format!("mailto:{email}");
                    let contacts = [contact.as_str()];
                    if let Err(error) = account.update_contacts(&contacts).await {
                        crate::log_warn!(
                            "acme: warning: could not update account contacts: {error}"
                        );
                    }
                }
                self.write_account_cache(&self.plan.account_cache_path(), credentials)?;
                crate::log_info!(
                    "acme: imported legacy ACME account cache",
                    "directory" => &self.plan.directory
                );
                Ok(Some(account))
            }
            Err(error) => {
                crate::log_warn!(
                    "acme: could not import legacy account key {}: {error}",
                    path.display()
                );
                Ok(None)
            }
        }
    }
}

/// JSON wrapper around `AccountCredentials` that records which directory the
/// credentials belong to.
#[derive(Serialize, Deserialize)]
struct AccountCacheFile {
    directory: String,
    credentials: AccountCredentials,
}

// ---------------------------------------------------------------------------
// Order processing helpers
// ---------------------------------------------------------------------------

fn identifier_for(domain: &str) -> Result<Identifier> {
    if let Ok(ip) = domain.parse::<IpAddr>() {
        Ok(Identifier::Ip(ip))
    } else {
        Ok(Identifier::Dns(domain.to_string()))
    }
}

async fn collect_pending(order: &mut Order, plan: &AcmePlan) -> Result<Vec<PreparedChallenge>> {
    let mut authorizations = order.authorizations();
    let mut index = 0usize;
    let mut pending = Vec::new();
    while let Some(item) = authorizations.next().await {
        let mut authz = item.context("acme: fetching authorization")?;
        let current = index;
        index += 1;
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            other => bail!(
                "acme: authorization for {} is {other:?} instead of pending",
                authz.identifier()
            ),
        }
        let identifier = authz.identifier().identifier.clone();
        let chosen = match plan.challenge {
            Challenge::Http => ChallengeType::Http01,
            Challenge::Tls => ChallengeType::TlsAlpn01,
            Challenge::Dns => ChallengeType::Dns01,
            Challenge::HttpAndTls => {
                let offers_tls = authz
                    .challenges
                    .iter()
                    .any(|challenge| challenge.r#type == ChallengeType::TlsAlpn01);
                if offers_tls {
                    ChallengeType::TlsAlpn01
                } else {
                    ChallengeType::Http01
                }
            }
        };
        let identifier_label = authz.identifier().to_string();
        let Some(challenge) = authz.challenge(chosen.clone()) else {
            bail!("acme: server offered no {chosen:?} challenge for {identifier_label}");
        };
        if challenge.status == ChallengeStatus::Valid {
            continue;
        }
        let key_auth = challenge.key_authorization();
        let data = match chosen {
            ChallengeType::Http01 => PreparedData::Http {
                token: challenge.token.clone(),
                key_auth: key_auth.as_str().to_string(),
            },
            ChallengeType::TlsAlpn01 => {
                let sni = tls_alpn_sni(&identifier)?;
                let identifier = match &identifier {
                    Identifier::Dns(domain) => domain.clone(),
                    Identifier::Ip(ip) => ip.to_string(),
                    other => bail!("acme: TLS-ALPN-01 cannot validate identifier {other:?}"),
                };
                PreparedData::Tls {
                    sni,
                    identifier,
                    digest: key_auth.digest().as_ref().to_vec(),
                }
            }
            ChallengeType::Dns01 => {
                let Identifier::Dns(domain) = &identifier else {
                    bail!("acme: DNS-01 cannot validate non-DNS identifier {identifier:?}");
                };
                PreparedData::Dns {
                    fqdn: format!("_acme-challenge.{}", domain.trim_end_matches('.')),
                    value: key_auth.dns_value(),
                }
            }
            other => bail!("acme: unsupported challenge type {other:?}"),
        };
        pending.push(PreparedChallenge {
            authz_index: current,
            challenge_type: chosen,
            data,
        });
    }
    Ok(pending)
}

fn tls_alpn_sni(identifier: &Identifier) -> Result<String> {
    match identifier {
        Identifier::Dns(domain) => Ok(domain.to_ascii_lowercase()),
        Identifier::Ip(IpAddr::V4(v4)) => {
            let [a, b, c, d] = v4.octets();
            Ok(format!("{d}.{c}.{b}.{a}.in-addr.arpa"))
        }
        Identifier::Ip(IpAddr::V6(v6)) => {
            let mut out = String::new();
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            out.push_str("ip6.arpa");
            Ok(out)
        }
        other => bail!("acme: TLS-ALPN-01 cannot validate identifier {other:?}"),
    }
}

fn tls_alpn_challenge_cert(identifier: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>> {
    let mut params = CertificateParams::new(vec![identifier.to_string()])
        .with_context(|| format!("acme: cannot build TLS-ALPN-01 certificate for {identifier}"))?;
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("acme: generating TLS-ALPN-01 challenge key")?;
    let cert = params
        .self_signed(&key)
        .context("acme: signing TLS-ALPN-01 challenge certificate")?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    // `CertifiedKey::from_der` runs webpki key matching, which rejects the
    // critical acmeIdentifier extension required by RFC 8737; load the key
    // directly for the short-lived challenge certificate instead.
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .context("acme: loading TLS-ALPN-01 challenge key")?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing_key,
    )))
}

// ---------------------------------------------------------------------------
// Account EAB fetching (ZeroSSL)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ZeroSslEabResponse {
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    error: ZeroSslEabError,
    #[serde(default)]
    eab_kid: String,
    #[serde(default)]
    eab_hmac_key: String,
}

#[derive(Default, Deserialize)]
struct ZeroSslEabError {
    #[serde(default)]
    code: i64,
    #[serde(default, rename = "type")]
    kind: String,
}

async fn fetch_zerossl_eab(
    client: &reqwest::Client,
    endpoint: &str,
    email: &str,
) -> Result<(String, Vec<u8>)> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("email", email)
        .finish();
    let response = client
        .post(endpoint)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::USER_AGENT, ACME_USER_AGENT)
        .body(body)
        .send()
        .await
        .context("acme: failed to send ZeroSSL EAB request")?;
    let status = response.status();
    let text = response
        .text()
        .await
        .context("acme: failed to read ZeroSSL EAB response")?;
    let parsed: ZeroSslEabResponse = serde_json::from_str(&text).with_context(|| {
        format!(
            "acme: failed decoding ZeroSSL EAB API response (HTTP {}): {}",
            status.as_u16(),
            text.chars().take(200).collect::<String>()
        )
    })?;
    if parsed.error.code != 0 {
        bail!(
            "acme: failed getting ZeroSSL EAB credentials: HTTP {}: {} (code {})",
            status.as_u16(),
            parsed.error.kind,
            parsed.error.code
        );
    }
    if status != reqwest::StatusCode::OK {
        bail!(
            "acme: failed getting ZeroSSL EAB credentials: HTTP {}",
            status.as_u16()
        );
    }
    if parsed.success == Some(false) {
        bail!(
            "acme: failed getting ZeroSSL EAB credentials: API reported failure (HTTP {})",
            status.as_u16()
        );
    }
    if parsed.eab_kid.trim().is_empty() || parsed.eab_hmac_key.trim().is_empty() {
        bail!("acme: ZeroSSL EAB API returned empty credentials");
    }
    let key = decode_hmac_key(&parsed.eab_hmac_key)
        .context("acme: ZeroSSL EAB HMAC key is not valid base64")?;
    Ok((parsed.eab_kid.trim().to_string(), key))
}

// ---------------------------------------------------------------------------
// Certificate parsing, validity and renewal timing
// ---------------------------------------------------------------------------

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse the PEM bundle written to the certificate cache: PKCS#8 private key
/// followed by one or more certificates (leaf first).
fn certified_key_from_bundle(pem: &[u8]) -> Result<(Arc<CertifiedKey>, i64, i64)> {
    let key = PrivateKeyDer::from_pem_slice(pem)
        .context("no PKCS#8 private key found in certificate bundle")?;
    let chain = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .context("invalid certificate PEM")?;
    ensure!(!chain.is_empty(), "no certificate found in bundle");
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = CertifiedKey::from_der(chain, key, &provider)
        .context("unsupported private key or key/certificate mismatch")?;
    let (not_before, not_after) = parse_cert_validity(certified.cert[0].as_ref())
        .context("cannot parse certificate validity")?;
    Ok((Arc::new(certified), not_before, not_after))
}

fn renewal_time(not_before: i64, not_after: i64) -> i64 {
    let validity = not_after.saturating_sub(not_before);
    if validity <= 0 {
        return not_after;
    }
    let window = if validity < 10 * 24 * 3600 {
        validity / 2
    } else {
        validity / 3
    };
    not_after - window
}

/// Minimal DER walker extracting `tbsCertificate.validity` (notBefore,
/// notAfter) as Unix timestamps. Avoids pulling in an X.509 parser for the
/// single field the renewal loop needs.
fn parse_cert_validity(der: &[u8]) -> Result<(i64, i64)> {
    let (tag, cert, _) = read_tlv(der).context("reading certificate")?;
    ensure!(tag == 0x30, "certificate is not a DER sequence");
    let (tag, tbs, _) = read_tlv(cert).context("reading tbsCertificate")?;
    ensure!(tag == 0x30, "tbsCertificate is not a DER sequence");
    let mut cursor = tbs;
    let (tag, _, rest) = read_tlv(cursor).context("reading certificate version")?;
    if tag == 0xa0 {
        cursor = rest;
    }
    let (tag, _, rest) = read_tlv(cursor).context("reading serial number")?;
    ensure!(tag == 0x02, "serial number is not an INTEGER");
    cursor = rest;
    let (tag, _, rest) = read_tlv(cursor).context("reading signature algorithm")?;
    ensure!(tag == 0x30, "signature algorithm is not a sequence");
    cursor = rest;
    let (tag, _, rest) = read_tlv(cursor).context("reading issuer")?;
    ensure!(tag == 0x30, "issuer is not a sequence");
    cursor = rest;
    let (tag, validity, _) = read_tlv(cursor).context("reading validity")?;
    ensure!(tag == 0x30, "validity is not a sequence");
    let (tag_before, not_before, rest) = read_tlv(validity).context("reading notBefore")?;
    let (tag_after, not_after, _) = read_tlv(rest).context("reading notAfter")?;
    Ok((
        parse_asn1_time(tag_before, not_before).context("parsing notBefore")?,
        parse_asn1_time(tag_after, not_after).context("parsing notAfter")?,
    ))
}

fn read_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first().context("truncated DER tag")?;
    let (&first, rest) = rest.split_first().context("truncated DER length")?;
    let (length, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        ensure!((1..=4).contains(&count), "unsupported DER length encoding");
        let (length_bytes, rest) = rest
            .split_at_checked(count)
            .context("truncated DER length")?;
        let mut length = 0usize;
        for byte in length_bytes {
            length = (length << 8) | usize::from(*byte);
        }
        (length, rest)
    };
    let (value, rest) = rest
        .split_at_checked(length)
        .context("truncated DER value")?;
    Ok((tag, value, rest))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64> {
    let text = std::str::from_utf8(bytes).context("time is not ASCII")?;
    let text = text.strip_suffix('Z').context("time is not UTC")?;
    let (year, rest) = match tag {
        0x17 => {
            ensure!(text.len() >= 12, "invalid UTCTime");
            let yy: i64 = text[..2].parse().context("invalid UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &text[2..])
        }
        0x18 => {
            ensure!(text.len() >= 14, "invalid GeneralizedTime");
            let year: i64 = text[..4].parse().context("invalid GeneralizedTime year")?;
            (year, &text[4..])
        }
        _ => bail!("unsupported ASN.1 time tag {tag:#x}"),
    };
    let month: i64 = rest[..2].parse().context("invalid time month")?;
    let day: i64 = rest[2..4].parse().context("invalid time day")?;
    let hour: i64 = rest[4..6].parse().context("invalid time hour")?;
    let minute: i64 = rest[6..8].parse().context("invalid time minute")?;
    let second: i64 = if rest.len() >= 10 {
        rest[8..10].parse().context("invalid time second")?
    } else {
        0
    };
    ensure!(
        (1..=12).contains(&month)
            && (1..=31).contains(&day)
            && (0..=23).contains(&hour)
            && (0..=59).contains(&minute)
            && (0..=60).contains(&second),
        "time fields out of range"
    );
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// Atomic cache writes and multi-process lock
// ---------------------------------------------------------------------------

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("acme");
    let tmp = dir.join(format!(
        ".{file_name}.tmp-{}-{:08x}",
        std::process::id(),
        fastrand::u32(..)
    ));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(data)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
        drop(file);
        match fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(first) => {
                // Windows cannot rename over an existing file.
                if path.exists() {
                    let _ = fs::remove_file(path);
                    if fs::rename(&tmp, path).is_ok() {
                        return Ok(());
                    }
                }
                Err(first)
                    .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))
            }
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Exclusive lock on `acme.dir/.lock`. Dropping the guard (or process death)
/// releases the lock; the file itself is intentionally left in place.
struct CacheLock {
    file: fs::File,
}

impl Drop for CacheLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

async fn acquire_cache_lock(dir: &Path, deadline: Instant) -> Result<CacheLock> {
    fs::create_dir_all(dir)
        .with_context(|| format!("acme: cannot create cache directory {}", dir.display()))?;
    let path = dir.join(".lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("acme: cannot open cache lock {}", path.display()))?;
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(CacheLock { file }),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || matches!(error.raw_os_error(), Some(11) | Some(33) | Some(35)) =>
            {
                if Instant::now() >= deadline {
                    bail!(
                        "acme: timed out waiting for cache lock {} (another process is issuing or renewing a certificate)",
                        path.display()
                    );
                }
                sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("acme: cannot lock {}", path.display()));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Background renewal
// ---------------------------------------------------------------------------

async fn renewal_loop(engine: Arc<AcmeEngine>) {
    loop {
        let Some((not_before, not_after)) = engine.resolver.validity() else {
            sleep(Duration::from_secs(60)).await;
            continue;
        };
        let renew_at = renewal_time(not_before, not_after);
        let now = unix_now();
        if now < renew_at {
            let wait = (renew_at - now).clamp(1, 6 * 3600) as u64;
            sleep(Duration::from_secs(wait)).await;
            continue;
        }
        match renew_once(&engine).await {
            Ok(()) => continue,
            Err(error) => {
                crate::log_error!(
                    "acme: certificate renewal failed",
                    "domains" => engine.plan.domains_label(),
                    "error" => &error
                );
                let remaining = not_after.saturating_sub(unix_now()).max(0) as u64;
                let retry = (remaining / 2).clamp(30, 600);
                sleep(Duration::from_secs(retry)).await;
            }
        }
    }
}

async fn renew_once(engine: &Arc<AcmeEngine>) -> Result<()> {
    let deadline = Instant::now() + engine.plan.issue_timeout;
    let _lock = acquire_cache_lock(&engine.plan.cache_dir, deadline).await?;
    let current_not_after = engine
        .resolver
        .validity()
        .map(|(_, not_after)| not_after)
        .unwrap_or(0);
    let path = engine.plan.cert_cache_path();
    if let Some(cached) = engine.load_cached(&path)
        && cached.not_after > current_not_after
    {
        engine.deploy(cached, "loaded renewed certificate from cache");
        return Ok(());
    }
    engine.issue_once(deadline).await
}

// ---------------------------------------------------------------------------
// HTTP-01 challenge listener
// ---------------------------------------------------------------------------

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
        let head = read_request_head(&mut stream).await?;
        let oversized = head.is_none();
        let reply = match head {
            Some(head) => http01_response(&head, lookup.as_ref()),
            None => http_response(
                431,
                "Request Header Fields Too Large",
                "Request Header Fields Too Large\n",
                false,
            ),
        };
        stream.write_all(reply.as_bytes()).await?;
        if oversized {
            // The client may still be writing the oversized header block.
            // Drain briefly so closing the socket does not send a TCP RST
            // that can discard the 431 response on some platforms.
            let _ = timeout(Duration::from_millis(100), async {
                let mut sink = [0u8; 4096];
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
        }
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
                crate::log_error!("acme: HTTP-01 accept failed", "error" => err);
                if errors >= MAX_ACCEPT_ERRORS {
                    crate::log_error!(
                        "acme: HTTP-01 listener stopped after repeated accept failures"
                    );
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
                crate::log_error!("acme: TLS-ALPN-01 accept failed", "error" => err);
                if errors >= MAX_ACCEPT_ERRORS {
                    crate::log_error!(
                        "acme: TLS-ALPN-01 listener stopped after repeated accept failures"
                    );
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

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AcmeEab, AcmeHttp, AcmeTls};
    use rustls::{
        DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::UnixTime,
    };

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

    fn dns_acme(name: &str, keys: &[(&str, &str)]) -> Acme {
        let mut acme = base_acme();
        acme.kind = "dns".into();
        acme.domains = vec!["example.test".into(), "*.example.test".into()];
        acme.dns.name = name.into();
        acme.dns.config = keys
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        acme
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
            assert!(matches!(plan.eab, EabConfig::None));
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
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.directory, ZEROSSL_PRODUCTION_DIRECTORY);
        match plan.eab {
            EabConfig::ZeroSsl { email, .. } => assert_eq!(email, "admin@example.test"),
            other => panic!("expected ZeroSSL EAB, got {other:?}"),
        }
        acme.ca = "zero".into();
        assert!(matches!(
            AcmePlan::build(&acme).unwrap().eab,
            EabConfig::ZeroSsl { .. }
        ));

        // ZeroSSL requires an email unless explicit EAB is configured.
        acme.email = String::new();
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("acme.email")
        );
        acme.eab = Some(AcmeEab {
            kid: "kid-1".into(),
            hmac_key: URL_SAFE_NO_PAD.encode(b"secret"),
        });
        let plan = AcmePlan::build(&acme).unwrap();
        assert!(matches!(plan.eab, EabConfig::Explicit { .. }));

        acme.ca = "bogus".into();
        assert!(AcmePlan::build(&acme).is_err());
        acme.ca = "https://".into();
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn explicit_eab_validation() {
        let mut acme = base_acme();
        acme.ca = "https://acme.test/dir".into();
        acme.eab = Some(AcmeEab {
            kid: " ".into(),
            hmac_key: URL_SAFE_NO_PAD.encode(b"secret"),
        });
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("acme.eab.kid")
        );
        acme.eab = Some(AcmeEab {
            kid: "kid".into(),
            hmac_key: "not base64!".into(),
        });
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("hmacKey")
        );
        acme.eab = Some(AcmeEab {
            kid: "kid".into(),
            hmac_key: URL_SAFE_NO_PAD.encode(b"secret"),
        });
        let plan = AcmePlan::build(&acme).unwrap();
        match plan.eab {
            EabConfig::Explicit { kid, key } => {
                assert_eq!(kid, "kid");
                assert_eq!(key, b"secret");
            }
            other => panic!("unexpected EAB config: {other:?}"),
        }
    }

    #[test]
    fn challenge_types_and_ports() {
        let mut acme = base_acme();
        // Empty type uses legacy compatibility switches (both enabled by default).
        acme.kind = String::new();
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::HttpAndTls);
        assert_eq!((plan.http_port, plan.tls_port), (80, 443));

        acme.disable_http = true;
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::Tls);
        assert_eq!(plan.tls_port, 443);

        acme.disable_http = false;
        acme.disable_tls_alpn = true;
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::Http);
        assert_eq!(plan.http_port, 80);

        acme.disable_tls_alpn = false;
        acme.alt_http_port = Some(5002);
        acme.alt_tls_alpn_port = Some(5001);
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!((plan.http_port, plan.tls_port), (5002, 5001));

        acme.alt_http_port = Some(5001);
        acme.alt_tls_alpn_port = Some(5001);
        assert!(AcmePlan::build(&acme).is_err());

        acme.disable_http = true;
        acme.disable_tls_alpn = true;
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("disableHTTP")
        );

        acme = base_acme();
        acme.kind = "tls".into();
        let plan = AcmePlan::build(&acme).unwrap();
        assert_eq!(plan.challenge, Challenge::Tls);
        assert_eq!(plan.tls_port, 443);

        acme.tls.alt_port = Some(5001);
        assert_eq!(AcmePlan::build(&acme).unwrap().tls_port, 5001);

        acme.kind = "http".into();
        acme.http.alt_port = Some(5002);
        assert_eq!(AcmePlan::build(&acme).unwrap().http_port, 5002);

        acme.http.alt_port = Some(0);
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("altPort")
        );

        acme.http.alt_port = None;
        acme.kind = "dns".into();
        acme.dns.name = "cloudflare".into();
        acme.dns.config = [("cloudflare_api_token".to_string(), "token".to_string())]
            .into_iter()
            .collect();
        assert_eq!(AcmePlan::build(&acme).unwrap().challenge, Challenge::Dns);

        acme.kind = "bogus".into();
        assert!(AcmePlan::build(&acme).is_err());
    }

    #[test]
    fn dns_provider_configuration_is_validated() {
        let mut acme = base_acme();
        acme.kind = "dns".into();
        acme.domains = vec!["example.test".into()];
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("acme.dns.name")
        );
        acme.dns.name = "cloudflare".into();
        assert!(
            AcmePlan::build(&acme)
                .unwrap_err()
                .to_string()
                .contains("acme.dns.config")
        );
        acme.dns.config = [("wrong_key".to_string(), "x".to_string())]
            .into_iter()
            .collect();
        assert!(AcmePlan::build(&acme).is_err());

        acme.dns.name = "bogus".into();
        acme.dns.config = [("cloudflare_api_token".to_string(), "token".to_string())]
            .into_iter()
            .collect();
        let error = AcmePlan::build(&acme).unwrap_err().to_string();
        assert!(error.contains("unsupported DNS provider"), "{error}");

        // A valid configuration with propagation tuning keys parses.
        let plan = AcmePlan::build(&dns_acme(
            "webhook",
            &[
                ("webhook_url", "http://127.0.0.1:8080/hook"),
                ("propagation_timeout", "15s"),
                ("propagation_delay", "1s"),
                ("propagation_interval", "500ms"),
                ("resolvers", "127.0.0.1:5353, 8.8.8.8"),
            ],
        ))
        .unwrap();
        let dns = plan.dns.unwrap();
        assert_eq!(dns.options.propagation_timeout, Duration::from_secs(15));
        assert_eq!(dns.options.propagation_delay, Duration::from_secs(1));
        assert_eq!(dns.options.propagation_interval, Duration::from_millis(500));
        assert_eq!(dns.options.resolvers.len(), 2);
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

        // Wildcards are valid with DNS-01.
        let dns = dns_acme("cloudflare", &[("cloudflare_api_token", "token")]);
        let plan = AcmePlan::build(&dns).unwrap();
        assert_eq!(plan.domains, ["example.test", "*.example.test"]);

        acme.domains = vec!["*.*.example.test".into()];
        assert!(AcmePlan::build(&acme).is_err());
        acme.domains = vec!["foo.*.example.test".into()];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec!["bad domain.test".into()];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec![" example.test".into()];
        assert!(AcmePlan::build(&acme).is_err());

        acme.domains = vec!["127.0.0.1".into()];
        assert_eq!(AcmePlan::build(&acme).unwrap().domains, ["127.0.0.1"]);

        // DNS-01 cannot validate IP identifiers.
        let mut dns_ip = dns_acme("cloudflare", &[("cloudflare_api_token", "token")]);
        dns_ip.domains = vec!["127.0.0.1".into()];
        assert!(
            AcmePlan::build(&dns_ip)
                .unwrap_err()
                .to_string()
                .contains("DNS-01")
        );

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
    fn cert_cache_names_match_rustls_acme() {
        // Same vector as rustls-acme's DirCache test: existing caches stay usable.
        let domains = vec![
            "b.example.com".to_string(),
            "a.example.com".to_string(),
            "b.example.com".to_string(),
        ];
        assert_eq!(
            cert_cache_name(&domains, LETS_ENCRYPT_PRODUCTION_DIRECTORY),
            "cached_cert_wfANazW_5j-DeIgQ-rMVWLlom25x6lQKHUTbbQTBShw"
        );
    }

    #[test]
    fn asn1_validity_parser_reads_rcgen_certificates() {
        let mut params = CertificateParams::new(vec!["example.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 2);
        params.not_after = rcgen::date_time_ymd(2026, 4, 2);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let (not_before, not_after) = parse_cert_validity(cert.der().as_ref()).unwrap();
        assert_eq!(not_before, 1_767_312_000, "2026-01-02T00:00:00Z");
        assert_eq!(not_after, 1_775_088_000, "2026-04-02T00:00:00Z");
        assert!(renewal_time(not_before, not_after) > not_before);
        assert!(renewal_time(not_before, not_after) < not_after);
    }

    #[test]
    fn renewal_time_uses_rustls_acme_window() {
        let day = 86_400;
        // 90-day certificate renews at 2/3 of its lifetime.
        let not_before = 1_000 * day;
        let not_after = not_before + 90 * day;
        assert_eq!(renewal_time(not_before, not_after), not_after - 30 * day);
        // Short-lived certificates (< 10 days) renew at half-life.
        let not_after = not_before + 6 * day;
        assert_eq!(renewal_time(not_before, not_after), not_after - 3 * day);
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
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    }

    /// Test-only verifier that accepts the self-signed TLS-ALPN-01 challenge
    /// certificate (webpki rejects its critical acmeIdentifier extension).
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            // webpki rejects the critical acmeIdentifier extension, so skip
            // signature verification in this test-only verifier.
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn challenge_client_config() -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth()
    }

    #[tokio::test]
    async fn tls_alpn_listener_closes_non_challenge_connections() {
        let store = Arc::new(ChallengeStore::default());
        let challenge = tls_challenge_config(store).unwrap();
        assert_eq!(challenge.alpn_protocols, vec![b"acme-tls/1".to_vec()]);

        let (addr, task) = start_tls_alpn("127.0.0.1", 0, challenge).await.unwrap();

        // A regular TLS client offering "h3" is closed without completing a handshake.
        let mut client = test_client_config();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("example.test").unwrap();
        let result = timeout(Duration::from_secs(5), connector.connect(name, stream))
            .await
            .unwrap();
        assert!(result.is_err());

        // A TLS-ALPN-01 client fails while no challenge data is active.
        let mut client = test_client_config();
        client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("example.test").unwrap();
        let result = timeout(Duration::from_secs(5), connector.connect(name, stream))
            .await
            .unwrap();
        assert!(result.is_err());

        task.abort();
    }

    #[tokio::test]
    async fn tls_alpn_listener_serves_active_challenge_certificate() {
        let store = Arc::new(ChallengeStore::default());
        let digest = Sha256::digest(b"token.thumbprint");
        let cert = tls_alpn_challenge_cert("example.test", digest.as_ref()).unwrap();
        store
            .tls
            .lock()
            .unwrap()
            .insert("example.test".into(), cert);
        let challenge = tls_challenge_config(store).unwrap();
        let (addr, task) = start_tls_alpn("127.0.0.1", 0, challenge).await.unwrap();

        let mut client = challenge_client_config();
        client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("example.test").unwrap();
        let tls = timeout(Duration::from_secs(5), connector.connect(name, stream))
            .await
            .unwrap()
            .expect("challenge handshake should succeed");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));
        let (_, connection) = tls.get_ref();
        let peer = connection.peer_certificates().unwrap();
        assert_eq!(peer.len(), 1);
        let (not_before, not_after) = parse_cert_validity(peer[0].as_ref()).unwrap();
        assert!(not_after > not_before);
        // The acmeIdentifier extension (OID 1.3.6.1.5.5.7.1.31) must carry the
        // SHA-256 digest of the key authorization.
        let der = peer[0].as_ref();
        let oid = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
        assert!(
            der.windows(oid.len()).any(|window| window == oid),
            "challenge certificate lacks the acmeIdentifier extension"
        );
        let mut expected = vec![0x04, 0x20];
        expected.extend_from_slice(digest.as_ref());
        assert!(
            der.windows(expected.len()).any(|window| window == expected),
            "challenge certificate lacks the acmeIdentifier digest"
        );

        task.abort();
    }

    #[tokio::test]
    async fn cache_lock_is_exclusive_and_recovers_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = acquire_cache_lock(dir.path(), deadline).await.unwrap();
        assert!(dir.path().join(".lock").exists());

        // A second lock attempt from another file handle must block and then
        // time out while the first guard is alive.
        let short_deadline = Instant::now() + Duration::from_millis(300);
        let error = acquire_cache_lock(dir.path(), short_deadline)
            .await
            .err()
            .expect("second lock must not be granted while held");
        assert!(error.to_string().contains("cache lock"), "{error:#}");

        drop(first);
        let _second = acquire_cache_lock(dir.path(), Instant::now() + Duration::from_secs(5))
            .await
            .expect("lock must be released when the guard drops");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_lock_is_released_when_holder_process_is_killed() {
        // A real second process takes the flock; killing it with SIGKILL must
        // release the lock so a stale .lock file never blocks startup.
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(".lock");
        let Ok(mut child) = std::process::Command::new("python3")
            .args([
                "-c",
                "import fcntl, sys, time; f = open(sys.argv[1], 'w'); fcntl.flock(f, fcntl.LOCK_EX); print('locked', flush=True); time.sleep(60)",
                lock_path.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        assert_eq!(line.trim(), "locked");

        let error = acquire_cache_lock(dir.path(), Instant::now() + Duration::from_millis(300))
            .await
            .err()
            .expect("lock held by another process must block");
        assert!(error.to_string().contains("cache lock"), "{error:#}");

        child.kill().unwrap();
        child.wait().unwrap();
        let _guard = acquire_cache_lock(dir.path(), Instant::now() + Duration::from_secs(5))
            .await
            .expect("OS must release the lock when the holder dies");
    }

    #[tokio::test]
    async fn write_atomic_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cached_cert_test");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files must be cleaned up");
    }

    #[tokio::test]
    async fn zerossl_eab_fetch_parses_success_and_errors() {
        use tokio::net::TcpListener;

        async fn serve(
            response: &'static str,
            status: &'static str,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
            (format!("http://{addr}/eab"), task)
        }

        let key = URL_SAFE_NO_PAD.encode(b"super-secret-key");
        let body = format!(r#"{{"success":true,"eab_kid":"kid-123","eab_hmac_key":"{key}"}}"#);
        let (url, task) = serve(Box::leak(body.into_boxed_str()), "200 OK").await;
        let client = default_http_client().unwrap();
        let (kid, decoded) = fetch_zerossl_eab(&client, &url, "admin@example.test")
            .await
            .unwrap();
        assert_eq!(kid, "kid-123");
        assert_eq!(decoded, b"super-secret-key");
        task.abort();

        let (url, task) = serve(
            r#"{"success":false,"error":{"code":101,"type":"invalid_email"}}"#,
            "200 OK",
        )
        .await;
        let error = fetch_zerossl_eab(&client, &url, "bad@example.test")
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("code 101"), "{error:#}");
        task.abort();

        let (url, task) = serve(
            r#"{"success":true,"eab_kid":"kid","eab_hmac_key":""}"#,
            "200 OK",
        )
        .await;
        assert!(
            fetch_zerossl_eab(&client, &url, "admin@example.test")
                .await
                .is_err()
        );
        task.abort();
    }
}
