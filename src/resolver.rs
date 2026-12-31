//! DNS resolver used in front of the ACL engine.
//!
//! Mirrors upstream `extras/outbounds` resolvers:
//! - `system`: the OS resolver (`tokio::net::lookup_host`).
//! - `udp` / `tcp`: plain DNS over UDP or TCP (hickory-proto wire format).
//! - `tls` (`tcp-tls`): DNS-over-TLS (RFC 7858).
//! - `https` (`http`): DNS-over-HTTPS (RFC 8484, POST `application/dns-message`).
//!
//! Custom resolvers send A and AAAA queries concurrently, follow CNAME chains
//! (up to 16 hops), retry UDP/TCP/DoT queries twice, and return the first IPv4
//! and IPv6 address plus any error. A host that is already an IP literal is
//! returned as-is without a query.
//!
//! Notes:
//! - DoH uses `reqwest` (HTTP/2 negotiated via ALPN when available, HTTP/1.1
//!   otherwise). `sni` overrides the TLS server name while connecting to the
//!   configured address.
//! - `insecure: true` skips TLS certificate verification (for private DoT/DoH
//!   servers); otherwise the webpki root store is used.
//! - A DoH address may be a full `http://`/`https://` URL; a bare `host[:port]`
//!   becomes `https://host[:port]/dns-query`. Plain `http://` URLs are accepted
//!   for local/private endpoints (upstream only accepts HTTPS).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Once},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinEncodable},
};
use rustls::{
    RootCertStore,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::TlsConnector;

use crate::config::{self, format_addr, host_port};

/// Default timeout for a single DNS exchange.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(2);
const STANDARD_RETRIES: usize = 2;
const MAX_CNAME_DEPTH: usize = 16;

/// Resolved addresses for a host name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolveInfo {
    /// First resolved IPv4 address, if any.
    pub ipv4: Option<Ipv4Addr>,
    /// First resolved IPv6 address, if any.
    pub ipv6: Option<Ipv6Addr>,
    /// Last resolution error, if any. May be set even when one family resolved.
    pub err: Option<String>,
}

impl ResolveInfo {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self {
                ipv4: Some(v4),
                ipv6: None,
                err: None,
            },
            IpAddr::V6(v6) => Self {
                ipv4: None,
                ipv6: Some(v6),
                err: None,
            },
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none()
    }

    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if let Some(v4) = self.ipv4 {
            out.push(IpAddr::V4(v4));
        }
        if let Some(v6) = self.ipv6 {
            out.push(IpAddr::V6(v6));
        }
        out
    }

    pub fn error_text(&self) -> String {
        match &self.err {
            Some(err) => err.clone(),
            None if self.is_empty() => "no IPv4 or IPv6 address available".into(),
            None => String::new(),
        }
    }
}

#[derive(Clone, Debug)]
enum ResolverKind {
    System,
    Udp {
        addr: String,
    },
    Tcp {
        addr: String,
    },
    Tls {
        addr: String,
        sni: String,
        insecure: bool,
    },
    Https {
        url: String,
        sni: String,
        insecure: bool,
    },
}

/// A DNS resolver.
#[derive(Clone, Debug)]
pub struct Resolver {
    kind: ResolverKind,
    timeout: Duration,
}

impl Resolver {
    /// System resolver (OS DNS configuration).
    pub fn system() -> Self {
        Self {
            kind: ResolverKind::System,
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }

    pub fn udp(addr: &str, timeout: Option<Duration>) -> Result<Self> {
        Ok(Self {
            kind: ResolverKind::Udp {
                addr: normalize_dns_addr(addr, 53).context("resolver.udp.addr")?,
            },
            timeout: timeout.unwrap_or(DEFAULT_DNS_TIMEOUT),
        })
    }

    pub fn tcp(addr: &str, timeout: Option<Duration>) -> Result<Self> {
        Ok(Self {
            kind: ResolverKind::Tcp {
                addr: normalize_dns_addr(addr, 53).context("resolver.tcp.addr")?,
            },
            timeout: timeout.unwrap_or(DEFAULT_DNS_TIMEOUT),
        })
    }

    pub fn tls(addr: &str, timeout: Option<Duration>, sni: &str, insecure: bool) -> Result<Self> {
        Ok(Self {
            kind: ResolverKind::Tls {
                addr: normalize_dns_addr(addr, 853).context("resolver.tls.addr")?,
                sni: sni.trim().to_owned(),
                insecure,
            },
            timeout: timeout.unwrap_or(DEFAULT_DNS_TIMEOUT),
        })
    }

    pub fn https(addr: &str, timeout: Option<Duration>, sni: &str, insecure: bool) -> Result<Self> {
        Ok(Self {
            kind: ResolverKind::Https {
                url: normalize_doh_url(addr).context("resolver.https.addr")?,
                sni: sni.trim().to_owned(),
                insecure,
            },
            timeout: timeout.unwrap_or(DEFAULT_DNS_TIMEOUT),
        })
    }

    /// Build a resolver from the server config. `type` may be empty/`system`,
    /// `udp`, `tcp`, `tls`/`tcp-tls`, or `https`/`http`.
    pub fn from_config(cfg: &config::Resolver) -> Result<Self> {
        let kind = cfg.kind.trim().to_ascii_lowercase();
        match kind.as_str() {
            "" | "system" => Ok(Self::system()),
            "udp" => {
                ensure!(
                    !cfg.udp.addr.trim().is_empty(),
                    "resolver.udp.addr: empty resolver address"
                );
                let timeout = parse_timeout(cfg.udp.timeout.as_deref(), "resolver.udp.timeout")?;
                Self::udp(&cfg.udp.addr, Some(timeout))
            }
            "tcp" => {
                ensure!(
                    !cfg.tcp.addr.trim().is_empty(),
                    "resolver.tcp.addr: empty resolver address"
                );
                let timeout = parse_timeout(cfg.tcp.timeout.as_deref(), "resolver.tcp.timeout")?;
                Self::tcp(&cfg.tcp.addr, Some(timeout))
            }
            "tls" | "tcp-tls" => {
                ensure!(
                    !cfg.tls.addr.trim().is_empty(),
                    "resolver.tls.addr: empty resolver address"
                );
                let timeout = parse_timeout(cfg.tls.timeout.as_deref(), "resolver.tls.timeout")?;
                Self::tls(&cfg.tls.addr, Some(timeout), &cfg.tls.sni, cfg.tls.insecure)
            }
            "https" | "http" => {
                ensure!(
                    !cfg.https.addr.trim().is_empty(),
                    "resolver.https.addr: empty resolver address"
                );
                let timeout =
                    parse_timeout(cfg.https.timeout.as_deref(), "resolver.https.timeout")?;
                Self::https(
                    &cfg.https.addr,
                    Some(timeout),
                    &cfg.https.sni,
                    cfg.https.insecure,
                )
            }
            other => bail!("resolver.type: unsupported resolver type {other:?}"),
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            ResolverKind::System => "system",
            ResolverKind::Udp { .. } => "udp",
            ResolverKind::Tcp { .. } => "tcp",
            ResolverKind::Tls { .. } => "tls",
            ResolverKind::Https { .. } => "https",
        }
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Resolve `host` into IPv4/IPv6 addresses. Never returns an error type:
    /// failures are reported through [`ResolveInfo::err`]. IP literals resolve
    /// to themselves without a DNS query.
    pub async fn resolve(&self, host: &str) -> ResolveInfo {
        let host = host.trim();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ResolveInfo::from_ip(ip);
        }
        match &self.kind {
            ResolverKind::System => resolve_system(host, self.timeout).await,
            ResolverKind::Udp { addr } => {
                let addr = addr.clone();
                let timeout = self.timeout;
                resolve_custom(host, move |q, want_v4| {
                    let addr = addr.clone();
                    async move {
                        let mut last_err = None;
                        for _ in 0..STANDARD_RETRIES {
                            match exchange_udp(&addr, &q, timeout, want_v4).await {
                                Ok(msg) => return Ok(msg),
                                Err(err) => last_err = Some(err),
                            }
                        }
                        Err(last_err.unwrap_or_else(|| "DNS query failed".into()))
                    }
                })
                .await
            }
            ResolverKind::Tcp { addr } => {
                let addr = addr.clone();
                let timeout = self.timeout;
                resolve_custom(host, move |q, want_v4| {
                    let addr = addr.clone();
                    async move {
                        let mut last_err = None;
                        for _ in 0..STANDARD_RETRIES {
                            match exchange_stream(&addr, &q, timeout, None, want_v4).await {
                                Ok(msg) => return Ok(msg),
                                Err(err) => last_err = Some(err),
                            }
                        }
                        Err(last_err.unwrap_or_else(|| "DNS query failed".into()))
                    }
                })
                .await
            }
            ResolverKind::Tls {
                addr,
                sni,
                insecure,
            } => {
                let addr = addr.clone();
                let sni = sni.clone();
                let insecure = *insecure;
                let timeout = self.timeout;
                resolve_custom(host, move |q, want_v4| {
                    let addr = addr.clone();
                    let sni = sni.clone();
                    async move {
                        let tls = (sni, insecure);
                        let mut last_err = None;
                        for _ in 0..STANDARD_RETRIES {
                            match exchange_stream(&addr, &q, timeout, Some(&tls), want_v4).await {
                                Ok(msg) => return Ok(msg),
                                Err(err) => last_err = Some(err),
                            }
                        }
                        Err(last_err.unwrap_or_else(|| "DNS query failed".into()))
                    }
                })
                .await
            }
            ResolverKind::Https { url, sni, insecure } => {
                let url = url.clone();
                let sni = sni.clone();
                let insecure = *insecure;
                let timeout = self.timeout;
                resolve_custom(host, move |q, _want_v4| {
                    let url = url.clone();
                    let sni = sni.clone();
                    async move { exchange_doh(&url, &sni, insecure, timeout, &q).await }
                })
                .await
            }
        }
    }
}

fn parse_timeout(raw: Option<&str>, field: &str) -> Result<Duration> {
    match raw {
        None => Ok(DEFAULT_DNS_TIMEOUT),
        Some(raw) => {
            let parsed = humantime::parse_duration(raw)
                .with_context(|| format!("{field}: invalid duration {raw:?}"))?;
            ensure!(
                parsed >= Duration::from_millis(100) && parsed <= Duration::from_secs(60),
                "{field}: timeout must be between 100ms and 60s"
            );
            Ok(parsed)
        }
    }
}

/// Add a default port to a DNS server address (`host`, `host:port`,
/// `[v6]`, `[v6]:port`, `v6`).
fn normalize_dns_addr(addr: &str, default_port: u16) -> Result<String> {
    let addr = addr.trim();
    ensure!(!addr.is_empty(), "empty resolver address");
    if addr.parse::<SocketAddr>().is_ok() {
        return Ok(addr.to_owned());
    }
    if let Ok((host, port)) = host_port(addr, None) {
        return Ok(format_addr(&host, port));
    }
    let unbracketed = addr
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(format_addr(&ip.to_string(), default_port));
    }
    let (host, port) = host_port(addr, Some(default_port))?;
    Ok(format_addr(&host, port))
}

fn normalize_doh_url(raw: &str) -> Result<String> {
    let raw = raw.trim();
    ensure!(!raw.is_empty(), "empty resolver address");
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        ("https", raw)
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    let default_port = if scheme == "http" { 80 } else { 443 };
    let normalized = normalize_dns_addr(authority, default_port)?;
    let path = if path.is_empty() {
        "/dns-query".to_owned()
    } else {
        path
    };
    Ok(format!("{scheme}://{normalized}{path}"))
}

async fn resolve_system(host: &str, timeout: Duration) -> ResolveInfo {
    // Run the blocking OS resolver on a detached thread. Tokio's blocking
    // pool waits for tasks during runtime shutdown, so a hung mDNSResponder
    // lookup (seen on macOS CI) would otherwise hang the process even after
    // the timeout below fires.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let owned = host.to_owned();
    std::thread::spawn(move || {
        let result = (owned.as_str(), 0u16)
            .to_socket_addrs()
            .map(|addrs| addrs.collect::<Vec<_>>());
        let _ = tx.send(result);
    });
    let result = match tokio::time::timeout(timeout, rx).await {
        Err(_) => {
            return ResolveInfo {
                err: Some(format!(
                    "system DNS lookup timed out after {}ms",
                    timeout.as_millis()
                )),
                ..Default::default()
            };
        }
        Ok(Err(_)) => {
            return ResolveInfo {
                err: Some("system resolver thread stopped".into()),
                ..Default::default()
            };
        }
        Ok(Ok(result)) => result,
    };
    match result {
        Ok(addrs) => {
            let mut info = ResolveInfo::default();
            for addr in addrs {
                match addr.ip().to_canonical() {
                    IpAddr::V4(v4) if info.ipv4.is_none() => info.ipv4 = Some(v4),
                    IpAddr::V6(v6) if info.ipv6.is_none() => info.ipv6 = Some(v6),
                    _ => {}
                }
                if info.ipv4.is_some() && info.ipv6.is_some() {
                    break;
                }
            }
            if info.is_empty() {
                info.err = Some("no IPv4 or IPv6 address available".into());
            }
            info
        }
        Err(err) => ResolveInfo {
            err: Some(err.to_string()),
            ..Default::default()
        },
    }
}

async fn resolve_custom<F, Fut>(host: &str, exchange: F) -> ResolveInfo
where
    F: Fn(Vec<u8>, bool) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Message, String>> + Send + 'static,
{
    let host_a = host.to_owned();
    let host_aaaa = host.to_owned();
    let ex_a = exchange.clone();
    let ex_aaaa = exchange;
    let lookup_a = async move { lookup_one(&host_a, RecordType::A, ex_a).await };
    let lookup_aaaa = async move { lookup_one(&host_aaaa, RecordType::AAAA, ex_aaaa).await };
    let (res4, res6) = tokio::join!(lookup_a, lookup_aaaa);
    let mut info = ResolveInfo::default();
    match res4 {
        Ok(Some(IpAddr::V4(v4))) => info.ipv4 = Some(v4),
        Ok(_) => {}
        Err(err) => info.err = Some(err),
    }
    match res6 {
        Ok(Some(IpAddr::V6(v6))) => info.ipv6 = Some(v6),
        Ok(_) => {}
        Err(err) => {
            if info.err.is_none() {
                info.err = Some(err);
            }
        }
    }
    info
}

/// Resolve one record type, following CNAME chains.
async fn lookup_one<F, Fut>(
    host: &str,
    record_type: RecordType,
    exchange: F,
) -> Result<Option<IpAddr>, String>
where
    F: Fn(Vec<u8>, bool) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Message, String>> + Send + 'static,
{
    let want_v4 = record_type == RecordType::A;
    let mut current = host.trim_end_matches('.').to_owned();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..=MAX_CNAME_DEPTH {
        let key = current.to_ascii_lowercase();
        if !seen.insert(key) {
            return Err("CNAME chain too long".into());
        }
        let query = build_query(&current, record_type)?;
        // Each exchange enforces its own per-attempt timeout, so retries can
        // run multiple attempts without an outer deadline cutting them short.
        let response = exchange(query, want_v4).await?;
        if response.metadata.response_code != ResponseCode::NoError
            && response.metadata.response_code != ResponseCode::NXDomain
        {
            return Err(format!(
                "DNS server returned {}",
                response.metadata.response_code
            ));
        }
        let mut last_cname: Option<String> = None;
        for record in &response.answers {
            match &record.data {
                RData::A(a) if want_v4 => return Ok(Some(IpAddr::V4(a.0))),
                RData::AAAA(a) if !want_v4 => return Ok(Some(IpAddr::V6(a.0))),
                RData::CNAME(c) => {
                    let owner = record.name.to_ascii();
                    let target = c.0.to_ascii();
                    match &last_cname {
                        None => last_cname = Some(target),
                        Some(prev) if prev.eq_ignore_ascii_case(&owner) => {
                            last_cname = Some(target)
                        }
                        Some(_) => break,
                    }
                }
                _ => {}
            }
        }
        let Some(target) = last_cname else {
            return Ok(None);
        };
        current = target.trim_end_matches('.').to_owned();
    }
    Err("CNAME chain too long".into())
}

fn build_query(host: &str, record_type: RecordType) -> Result<Vec<u8>, String> {
    let fqdn = format!("{}.", host.trim_end_matches('.'));
    let name = Name::from_utf8(&fqdn)
        .or_else(|_| Name::from_ascii(&fqdn))
        .map_err(|err| format!("invalid DNS name {host:?}: {err}"))?;
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    let mut query = Query::new();
    query.set_name(name);
    query.set_query_type(record_type);
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);
    msg.to_bytes().map_err(|err| err.to_string())
}

async fn resolve_server_addr(addr: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = addr.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr)
        .await
        .map_err(|err| format!("resolving DNS server {addr}: {err}"))?
        .collect();
    // Prefer IPv4 for compatibility with DNS servers listening on 127.0.0.1.
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("resolving DNS server {addr}: no address"))
}

async fn exchange_udp(
    addr: &str,
    query: &[u8],
    timeout: Duration,
    _want_v4: bool,
) -> Result<Message, String> {
    let target = resolve_server_addr(addr).await?;
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|err| format!("binding UDP socket: {err}"))?;
    socket
        .connect(target)
        .await
        .map_err(|err| format!("connecting UDP socket: {err}"))?;
    socket
        .send(query)
        .await
        .map_err(|err| format!("sending DNS query: {err}"))?;
    let expected_id = query_id(query);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("DNS query timed out".into());
        }
        let n = tokio::time::timeout(remaining, socket.recv(&mut buf))
            .await
            .map_err(|_| "DNS query timed out".to_owned())?
            .map_err(|err| format!("receiving DNS response: {err}"))?;
        if n < 12 || query_id(&buf[..n]) != expected_id {
            // Ignore stray or malformed datagrams and keep waiting.
            continue;
        }
        return Message::from_bytes(&buf[..n])
            .map_err(|err| format!("invalid DNS response: {err}"));
    }
}

fn query_id(query: &[u8]) -> u16 {
    if query.len() >= 2 {
        u16::from_be_bytes([query[0], query[1]])
    } else {
        0
    }
}

trait IoStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> IoStream for T {}

async fn exchange_stream(
    addr: &str,
    query: &[u8],
    timeout: Duration,
    tls: Option<&(String, bool)>,
    _want_v4: bool,
) -> Result<Message, String> {
    let target = resolve_server_addr(addr).await?;
    let server_name = tls.map(|_| {
        addr.trim_start_matches('[')
            .rsplit_once(']')
            .map(|(h, _)| h.to_owned())
            .unwrap_or_else(|| {
                addr.rsplit_once(':')
                    .map(|(h, _)| h.to_owned())
                    .unwrap_or_else(|| addr.to_owned())
            })
    });
    let fut = async {
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|err| format!("connecting DNS server {addr}: {err}"))?;
        let _ = tcp.set_nodelay(true);
        let mut stream: Box<dyn IoStream> = match tls {
            None => Box::new(tcp),
            Some((sni, insecure)) => {
                let config = tls_client_config(*insecure, &[])
                    .map_err(|err| format!("building TLS config: {err:#}"))?;
                let connector = TlsConnector::from(config);
                let name = if sni.is_empty() {
                    server_name.unwrap_or_else(|| addr.to_owned())
                } else {
                    sni.clone()
                };
                let name = ServerName::try_from(name)
                    .map_err(|err| format!("invalid DNS-over-TLS server name: {err}"))?;
                let tls_stream = connector
                    .connect(name, tcp)
                    .await
                    .map_err(|err| format!("TLS handshake with {addr}: {err}"))?;
                Box::new(tls_stream)
            }
        };
        let len = u16::try_from(query.len()).map_err(|_| "DNS query too large")?;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        stream
            .write_all(&framed)
            .await
            .map_err(|err| format!("sending DNS query: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("sending DNS query: {err}"))?;
        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|err| format!("reading DNS response length: {err}"))?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len < 12 {
            return Err("invalid DNS response length".into());
        }
        let mut resp = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|err| format!("reading DNS response: {err}"))?;
        Message::from_bytes(&resp).map_err(|err| format!("invalid DNS response: {err}"))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "DNS query timed out".to_owned())?
}

async fn exchange_doh(
    url: &str,
    sni: &str,
    insecure: bool,
    timeout: Duration,
    query: &[u8],
) -> Result<Message, String> {
    install_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let mut request_url = url.to_owned();
    if !sni.is_empty() {
        let parsed =
            url::Url::parse(url).map_err(|err| format!("invalid DoH URL {url:?}: {err}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("DoH URL {url:?} has no host"))?
            .to_owned();
        if host != sni {
            let port = parsed.port_or_known_default().unwrap_or(443);
            let connect_ip = if let Ok(ip) = host.parse::<IpAddr>() {
                ip
            } else {
                tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|err| format!("resolving DoH host {host}: {err}"))?
                    .next()
                    .ok_or_else(|| format!("resolving DoH host {host}: no address"))?
                    .ip()
            };
            let mut rewritten = parsed.clone();
            let sni_host = if sni.contains(':') && !sni.starts_with('[') {
                format!("[{sni}]")
            } else {
                sni.to_owned()
            };
            rewritten
                .set_host(Some(&sni_host))
                .map_err(|_| format!("invalid DoH sni {sni:?}"))?;
            builder = builder.resolve(sni, SocketAddr::new(connect_ip, port));
            request_url = rewritten.to_string();
        }
    }
    let client = builder
        .build()
        .map_err(|err| format!("building DoH client: {err}"))?;
    let response = client
        .post(&request_url)
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|err| format!("DoH request failed: {:#}", anyhow::Error::new(err)))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("DoH server returned HTTP {status}"));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|err| format!("reading DoH response: {err}"))?;
    Message::from_bytes(&bytes).map_err(|err| format!("invalid DNS response: {err}"))
}

static CRYPTO_PROVIDER: Once = Once::new();

pub(crate) fn install_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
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
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.web.supported_verify_schemes()
    }
}

/// Build a rustls client config for DoT / HTTPS proxies. Uses the webpki root
/// store; `insecure` skips certificate verification.
pub(crate) fn tls_client_config(
    insecure: bool,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>> {
    install_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut config = if insecure {
        let web = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("building certificate verifier")?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { web }))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Build a TLS connector for a host with optional SNI override. Shared with the
/// HTTP proxy outbound.
pub(crate) async fn tls_connect(
    tcp: TcpStream,
    host: &str,
    sni: &str,
    insecure: bool,
    alpn: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = tls_client_config(insecure, alpn)?;
    let connector = TlsConnector::from(config);
    let name = if sni.trim().is_empty() {
        host.to_owned()
    } else {
        sni.trim().to_owned()
    };
    let server_name =
        ServerName::try_from(name).map_err(|err| anyhow!("invalid TLS server name: {err}"))?;
    connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_addresses() {
        assert_eq!(normalize_dns_addr("1.1.1.1", 53).unwrap(), "1.1.1.1:53");
        assert_eq!(
            normalize_dns_addr("1.1.1.1:5353", 53).unwrap(),
            "1.1.1.1:5353"
        );
        assert_eq!(
            normalize_dns_addr("dns.example", 53).unwrap(),
            "dns.example:53"
        );
        assert_eq!(
            normalize_dns_addr("[2001:db8::1]", 53).unwrap(),
            "[2001:db8::1]:53"
        );
        assert_eq!(
            normalize_dns_addr("[2001:db8::1]:5353", 53).unwrap(),
            "[2001:db8::1]:5353"
        );
        assert_eq!(
            normalize_dns_addr("2001:db8::1", 53).unwrap(),
            "[2001:db8::1]:53"
        );
        assert!(normalize_dns_addr("", 53).is_err());
    }

    #[test]
    fn normalize_doh_urls() {
        assert_eq!(
            normalize_doh_url("1.1.1.1").unwrap(),
            "https://1.1.1.1:443/dns-query"
        );
        assert_eq!(
            normalize_doh_url("dns.google:443").unwrap(),
            "https://dns.google:443/dns-query"
        );
        assert_eq!(
            normalize_doh_url("https://dns.google/dns-query").unwrap(),
            "https://dns.google:443/dns-query"
        );
        assert_eq!(
            normalize_doh_url("http://127.0.0.1:8080/dns-query").unwrap(),
            "http://127.0.0.1:8080/dns-query"
        );
        assert_eq!(
            normalize_doh_url("https://dns.google/custom?x=1").unwrap(),
            "https://dns.google:443/custom?x=1"
        );
        assert!(normalize_doh_url("").is_err());
    }

    #[test]
    fn config_validation() {
        let cfg = config::Resolver::default();
        assert_eq!(Resolver::from_config(&cfg).unwrap().kind_name(), "system");
        let cfg = config::Resolver {
            kind: "udp".into(),
            ..Default::default()
        };
        let err = format!("{:#}", Resolver::from_config(&cfg).unwrap_err());
        assert!(err.contains("resolver.udp.addr"), "{err}");
        let cfg = config::Resolver {
            kind: "tcp".into(),
            tcp: config::ResolverTcp {
                addr: "127.0.0.1:5353".into(),
                timeout: Some("500ms".into()),
            },
            ..Default::default()
        };
        let r = Resolver::from_config(&cfg).unwrap();
        assert_eq!(r.kind_name(), "tcp");
        assert_eq!(r.timeout(), Duration::from_millis(500));
        let cfg = config::Resolver {
            kind: "bogus".into(),
            ..Default::default()
        };
        let err = format!("{:#}", Resolver::from_config(&cfg).unwrap_err());
        assert!(err.contains("unsupported resolver type"), "{err}");
        let cfg = config::Resolver {
            kind: "tls".into(),
            tls: config::ResolverTls {
                addr: "dns.example".into(),
                timeout: Some("999h".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(Resolver::from_config(&cfg).is_err());
        let cfg = config::Resolver {
            kind: "https".into(),
            https: config::ResolverHttps {
                addr: "https://dns.example/dns-query".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(Resolver::from_config(&cfg).unwrap().kind_name(), "https");
    }

    #[tokio::test]
    async fn ip_literals_resolve_without_network() {
        let resolver = Resolver::udp("192.0.2.1:53", None).unwrap();
        let info = resolver.resolve("192.0.2.7").await;
        assert_eq!(info.ipv4, Some("192.0.2.7".parse().unwrap()));
        assert!(info.err.is_none());
        let info = resolver.resolve("2001:db8::1").await;
        assert_eq!(info.ipv6, Some("2001:db8::1".parse().unwrap()));
        let info = resolver.resolve("::ffff:192.0.2.7").await;
        assert_eq!(info.ipv4, Some("192.0.2.7".parse().unwrap()));
    }
}
