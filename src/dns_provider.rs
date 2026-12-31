//! DNS-01 TXT record providers and propagation checks.
//!
//! Provider names and configuration keys mirror the upstream Hysteria server
//! (`acme.dns.name` / `acme.dns.config`): Cloudflare, DuckDNS, Gandi, GoDaddy,
//! Namecheap, Njalla, Porkbun and Vultr. Two additional generic providers are
//! available for self-hosted setups and testing: `webhook` (HTTP JSON callback)
//! and `exec` (run a command).
//!
//! All providers implement the same two operations, grouped by record name:
//! `present` ensures every TXT value exists at `_acme-challenge.<domain>`, and
//! `cleanup` removes exactly the values this process added. Where the provider
//! API replaces whole record sets (GoDaddy, Namecheap, Gandi) existing records
//! are read first and preserved.
//!
//! Optional tuning keys accepted in `acme.dns.config` for every provider:
//!
//! * `propagation_timeout`: how long to wait for the TXT records to become
//!   visible (default `120s`; `0`/`off` disables propagation checks).
//! * `propagation_delay`: delay before the first propagation check (default `0`).
//! * `propagation_interval`: poll interval (default `2s`).
//! * `resolvers`: comma-separated DNS resolver addresses (`ip:port`, `[v6]:port`
//!   or `ip`) used for propagation checks; defaults to `/etc/resolv.conf`.
//!
//! `api_endpoint` (and `namecheap_api_endpoint`) override the provider API base
//! URL. These keys are extensions for proxies, self-hosted mocks and tests; they
//! are not part of the upstream configuration schema.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use regex::Regex;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    process::Command,
    time::{Instant, sleep, timeout},
};

const DEFAULT_TTL: u32 = 300;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_PROPAGATION_INTERVAL: Duration = Duration::from_secs(2);

/// A group of TXT values that must all exist under one record name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TxtRecordSet {
    pub(crate) fqdn: String,
    pub(crate) values: Vec<String>,
}

/// Propagation-related settings parsed from the generic `acme.dns.config` keys.
#[derive(Debug, Clone)]
pub(crate) struct DnsOptions {
    pub(crate) propagation_timeout: Duration,
    pub(crate) propagation_delay: Duration,
    pub(crate) propagation_interval: Duration,
    pub(crate) resolvers: Vec<SocketAddr>,
}

impl Default for DnsOptions {
    fn default() -> Self {
        Self {
            propagation_timeout: DEFAULT_PROPAGATION_TIMEOUT,
            propagation_delay: Duration::ZERO,
            propagation_interval: DEFAULT_PROPAGATION_INTERVAL,
            resolvers: Vec::new(),
        }
    }
}

const GENERIC_KEYS: &[&str] = &[
    "api_endpoint",
    "propagation_timeout",
    "propagation_delay",
    "propagation_interval",
    "resolvers",
];

/// Validated provider configuration (pure: no sockets or HTTP clients yet).
#[derive(Debug)]
enum ProviderConfig {
    Cloudflare {
        token: String,
        endpoint: Option<String>,
    },
    DuckDns {
        token: String,
        override_domain: Option<String>,
        endpoint: Option<String>,
    },
    Gandi {
        token: String,
        endpoint: Option<String>,
    },
    GoDaddy {
        token: String,
        endpoint: Option<String>,
    },
    Namecheap {
        api_key: String,
        api_user: String,
        endpoint: Option<String>,
        client_ip: Option<String>,
    },
    Njalla {
        token: String,
        endpoint: Option<String>,
    },
    Porkbun {
        api_key: String,
        secret_key: String,
        endpoint: Option<String>,
    },
    Vultr {
        token: String,
        endpoint: Option<String>,
    },
    Webhook {
        url: String,
        token: Option<String>,
    },
    Exec {
        command: PathBuf,
        args: Vec<String>,
    },
}

impl ProviderConfig {
    fn parse(name: &str, config: &BTreeMap<String, String>) -> Result<(Self, DnsOptions)> {
        let name = name.trim().to_ascii_lowercase();
        ensure!(!name.is_empty(), "acme.dns.name: empty DNS provider name");
        ensure!(
            !config.is_empty(),
            "acme.dns.config: empty DNS provider config for {name:?}"
        );
        let options = parse_options(config)?;
        let endpoint = |upstream: Option<&str>| -> Result<Option<String>> {
            let key = upstream
                .filter(|key| config.contains_key(*key))
                .unwrap_or("api_endpoint");
            match config.get(key).map(|value| value.trim()) {
                Some("") => bail!("acme.dns.config.{key} must not be empty"),
                Some(raw) => Ok(Some(validate_endpoint(key, raw)?)),
                None => Ok(None),
            }
        };
        let allowed: &[&str] = match name.as_str() {
            "cloudflare" => &["cloudflare_api_token"],
            "duckdns" => &["duckdns_api_token", "duckdns_override_domain"],
            "gandi" => &["gandi_api_token"],
            "godaddy" => &["godaddy_api_token"],
            "namecheap" => &[
                "namecheap_api_key",
                "namecheap_api_user",
                "namecheap_api_endpoint",
                "namecheap_client_ip",
            ],
            "njalla" => &["njalla_api_token"],
            "porkbun" => &["porkbun_api_key", "porkbun_api_secret_key"],
            "vultr" => &["vultr_api_token"],
            "webhook" => &["webhook_url", "webhook_token"],
            "exec" => &["exec_command", "exec_args"],
            "namedotcom" => bail!(
                "acme.dns.name: namedotcom is no longer supported (matching upstream Hysteria)"
            ),
            other => bail!(
                "acme.dns.name: unsupported DNS provider {other:?} (expected cloudflare, duckdns, gandi, godaddy, namecheap, njalla, porkbun, vultr, webhook or exec)"
            ),
        };
        let endpoint_key_allowed = !matches!(name.as_str(), "webhook" | "exec");
        let generic_allowed: Vec<&str> = GENERIC_KEYS
            .iter()
            .copied()
            .filter(|key| *key != "api_endpoint" || endpoint_key_allowed)
            .collect();
        for key in config.keys() {
            let allowed_key =
                allowed.contains(&key.as_str()) || generic_allowed.contains(&key.as_str());
            ensure!(
                allowed_key,
                "acme.dns.config.{key} is not a recognized option for DNS provider {name:?} (allowed: {})",
                allowed
                    .iter()
                    .chain(generic_allowed.iter())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let (provider, _allowed): (Self, &[&str]) = match name.as_str() {
            "cloudflare" => (
                Self::Cloudflare {
                    token: required(&name, config, "cloudflare_api_token")?,
                    endpoint: endpoint(None)?,
                },
                &["cloudflare_api_token"],
            ),
            "duckdns" => {
                let token = required(&name, config, "duckdns_api_token")?;
                ensure!(
                    token.len() == 36,
                    "acme.dns.config.duckdns_api_token must be a 36-character DuckDNS token"
                );
                let override_domain = optional(&name, config, "duckdns_override_domain")?;
                if let Some(domain) = &override_domain {
                    ensure!(
                        valid_domain(domain),
                        "acme.dns.config.duckdns_override_domain {domain:?} is not a valid domain"
                    );
                }
                (
                    Self::DuckDns {
                        token,
                        override_domain,
                        endpoint: endpoint(None)?,
                    },
                    &["duckdns_api_token", "duckdns_override_domain"],
                )
            }
            "gandi" => (
                Self::Gandi {
                    token: required(&name, config, "gandi_api_token")?,
                    endpoint: endpoint(None)?,
                },
                &["gandi_api_token"],
            ),
            "godaddy" => (
                Self::GoDaddy {
                    token: required(&name, config, "godaddy_api_token")?,
                    endpoint: endpoint(None)?,
                },
                &["godaddy_api_token"],
            ),
            "namecheap" => {
                let api_key = required(&name, config, "namecheap_api_key")?;
                let api_user = required(&name, config, "namecheap_api_user")?;
                let endpoint = endpoint(Some("namecheap_api_endpoint"))?;
                let client_ip = optional(&name, config, "namecheap_client_ip")?;
                if let Some(ip) = &client_ip {
                    ensure!(
                        ip.parse::<IpAddr>().is_ok(),
                        "acme.dns.config.namecheap_client_ip {ip:?} is not an IP address"
                    );
                }
                (
                    Self::Namecheap {
                        api_key,
                        api_user,
                        endpoint,
                        client_ip,
                    },
                    &[
                        "namecheap_api_key",
                        "namecheap_api_user",
                        "namecheap_api_endpoint",
                        "namecheap_client_ip",
                    ],
                )
            }
            "njalla" => (
                Self::Njalla {
                    token: required(&name, config, "njalla_api_token")?,
                    endpoint: endpoint(None)?,
                },
                &["njalla_api_token"],
            ),
            "porkbun" => (
                Self::Porkbun {
                    api_key: required(&name, config, "porkbun_api_key")?,
                    secret_key: required(&name, config, "porkbun_api_secret_key")?,
                    endpoint: endpoint(None)?,
                },
                &["porkbun_api_key", "porkbun_api_secret_key"],
            ),
            "vultr" => (
                Self::Vultr {
                    token: required(&name, config, "vultr_api_token")?,
                    endpoint: endpoint(None)?,
                },
                &["vultr_api_token"],
            ),
            "webhook" => {
                let url = validate_endpoint(
                    "webhook_url",
                    config
                        .get("webhook_url")
                        .map(|value| value.trim())
                        .unwrap_or(""),
                )?;
                let token = optional(&name, config, "webhook_token")?;
                (
                    Self::Webhook { url, token },
                    &["webhook_url", "webhook_token"],
                )
            }
            "exec" => {
                let command = required(&name, config, "exec_command")?;
                let args = optional(&name, config, "exec_args")?
                    .map(|args| args.split_whitespace().map(str::to_string).collect())
                    .unwrap_or_default();
                (
                    Self::Exec {
                        command: PathBuf::from(command),
                        args,
                    },
                    &["exec_command", "exec_args"],
                )
            }
            "namedotcom" => bail!(
                "acme.dns.name: namedotcom is no longer supported (matching upstream Hysteria)"
            ),
            other => bail!(
                "acme.dns.name: unsupported DNS provider {other:?} (expected cloudflare, duckdns, gandi, godaddy, namecheap, njalla, porkbun, vultr, webhook or exec)"
            ),
        };
        Ok((provider, options))
    }

    fn build(self, _options: DnsOptions) -> Result<DnsProvider> {
        let client = http_client()?;
        Ok(match self {
            Self::Cloudflare { token, endpoint } => DnsProvider::Cloudflare(Cloudflare {
                client,
                base: endpoint.unwrap_or_else(|| "https://api.cloudflare.com/client/v4".into()),
                token,
            }),
            Self::DuckDns {
                token,
                override_domain,
                endpoint,
            } => DnsProvider::DuckDns(DuckDns {
                client,
                update_url: endpoint.unwrap_or_else(|| "https://www.duckdns.org/update".into()),
                token,
                override_domain,
            }),
            Self::Gandi { token, endpoint } => DnsProvider::Gandi(Gandi {
                client,
                base: endpoint.unwrap_or_else(|| "https://api.gandi.net/v5/livedns".into()),
                token,
            }),
            Self::GoDaddy { token, endpoint } => DnsProvider::GoDaddy(GoDaddy {
                client,
                base: endpoint.unwrap_or_else(|| "https://api.godaddy.com".into()),
                token,
            }),
            Self::Namecheap {
                api_key,
                api_user,
                endpoint,
                client_ip,
            } => DnsProvider::Namecheap(Namecheap {
                client,
                endpoint: endpoint
                    .unwrap_or_else(|| "https://api.namecheap.com/xml.response".into()),
                api_key,
                api_user,
                client_ip,
                tlds: Mutex::new(None),
            }),
            Self::Njalla { token, endpoint } => DnsProvider::Njalla(Njalla {
                client,
                base: endpoint.unwrap_or_else(|| "https://njal.la/api/1/".into()),
                token,
            }),
            Self::Porkbun {
                api_key,
                secret_key,
                endpoint,
            } => DnsProvider::Porkbun(Porkbun {
                client,
                base: endpoint.unwrap_or_else(|| "https://api.porkbun.com/api/json/v3".into()),
                api_key,
                secret_key,
            }),
            Self::Vultr { token, endpoint } => DnsProvider::Vultr(Vultr {
                client,
                base: endpoint.unwrap_or_else(|| "https://api.vultr.com/v2".into()),
                token,
            }),
            Self::Webhook { url, token } => DnsProvider::Webhook(Webhook { client, url, token }),
            Self::Exec { command, args } => DnsProvider::Exec(Exec { command, args }),
        })
    }
}

fn parse_options(config: &BTreeMap<String, String>) -> Result<DnsOptions> {
    let mut options = DnsOptions::default();
    if let Some(raw) = config.get("propagation_timeout") {
        let raw = raw.trim();
        let duration = if raw.eq_ignore_ascii_case("off")
            || raw.eq_ignore_ascii_case("none")
            || raw.eq_ignore_ascii_case("disabled")
        {
            Duration::ZERO
        } else {
            parse_duration("propagation_timeout", raw)?
        };
        ensure!(
            duration <= Duration::from_secs(3600),
            "acme.dns.config.propagation_timeout must be at most 1h"
        );
        options.propagation_timeout = duration;
    }
    if let Some(raw) = config.get("propagation_delay") {
        options.propagation_delay = parse_duration("propagation_delay", raw.trim())?;
        ensure!(
            options.propagation_delay <= Duration::from_secs(300),
            "acme.dns.config.propagation_delay must be at most 5m"
        );
    }
    if let Some(raw) = config.get("propagation_interval") {
        options.propagation_interval = parse_duration("propagation_interval", raw.trim())?;
        ensure!(
            !options.propagation_interval.is_zero(),
            "acme.dns.config.propagation_interval must be greater than zero"
        );
    }
    if let Some(raw) = config.get("resolvers") {
        for entry in raw.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let addr = parse_resolver_addr(entry).with_context(|| {
                format!("acme.dns.config.resolvers: invalid resolver address {entry:?}")
            })?;
            if !options.resolvers.contains(&addr) {
                options.resolvers.push(addr);
            }
        }
        ensure!(
            !options.resolvers.is_empty(),
            "acme.dns.config.resolvers must list at least one resolver"
        );
    }
    Ok(options)
}

fn parse_duration(key: &str, raw: &str) -> Result<Duration> {
    ensure!(!raw.is_empty(), "acme.dns.config.{key} must not be empty");
    if let Ok(seconds) = raw.parse::<u64>() {
        return Ok(Duration::from_secs(seconds));
    }
    humantime::parse_duration(raw)
        .with_context(|| format!("acme.dns.config.{key}: invalid duration {raw:?}"))
}

fn required(provider: &str, config: &BTreeMap<String, String>, key: &str) -> Result<String> {
    match config.get(key).map(|value| value.trim()) {
        Some("") => bail!("acme.dns.config.{key} must not be empty for provider {provider:?}"),
        Some(value) => Ok(value.to_string()),
        None => bail!("acme.dns.config.{key} is required for provider {provider:?}"),
    }
}

fn optional(
    provider: &str,
    config: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<String>> {
    match config.get(key).map(|value| value.trim()) {
        None | Some("") => Ok(None),
        Some(value) => {
            let _ = provider;
            Ok(Some(value.to_string()))
        }
    }
}

fn validate_endpoint(key: &str, raw: &str) -> Result<String> {
    ensure!(!raw.is_empty(), "acme.dns.config.{key} must not be empty");
    let url = url::Url::parse(raw)
        .with_context(|| format!("acme.dns.config.{key}: invalid URL {raw:?}"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "acme.dns.config.{key} must be an http(s) URL"
    );
    Ok(raw.trim_end_matches('/').to_string())
}

fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn http_client() -> Result<Client> {
    Client::builder()
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("hysteria-r")
        .build()
        .context("acme.dns: cannot build HTTP client")
}

/// Validate the DNS provider configuration without building clients or touching
/// the network. Returns the parsed propagation options.
pub(crate) fn validate(name: &str, config: &BTreeMap<String, String>) -> Result<DnsOptions> {
    ProviderConfig::parse(name, config).map(|(_, options)| options)
}

/// Build a ready-to-use DNS provider from validated configuration.
pub(crate) fn build(
    name: &str,
    config: &BTreeMap<String, String>,
) -> Result<(DnsProvider, DnsOptions)> {
    let (parsed, options) = ProviderConfig::parse(name, config)?;
    let provider = parsed.build(options.clone())?;
    Ok((provider, options))
}

#[derive(Debug)]
pub(crate) enum DnsProvider {
    Cloudflare(Cloudflare),
    DuckDns(DuckDns),
    Gandi(Gandi),
    GoDaddy(GoDaddy),
    Namecheap(Namecheap),
    Njalla(Njalla),
    Porkbun(Porkbun),
    Vultr(Vultr),
    Webhook(Webhook),
    Exec(Exec),
}

impl DnsProvider {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::DuckDns(_) => "duckdns",
            Self::Gandi(_) => "gandi",
            Self::GoDaddy(_) => "godaddy",
            Self::Namecheap(_) => "namecheap",
            Self::Njalla(_) => "njalla",
            Self::Porkbun(_) => "porkbun",
            Self::Vultr(_) => "vultr",
            Self::Webhook(_) => "webhook",
            Self::Exec(_) => "exec",
        }
    }

    /// Whether cleanup must be registered before `present` can succeed
    /// (providers that create records one by one). DuckDNS is the exception:
    /// its cleanup clears all TXT records for the domain.
    pub(crate) fn records_before_present(&self) -> bool {
        !matches!(self, Self::DuckDns(_))
    }

    pub(crate) async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        ensure!(!values.is_empty(), "no TXT values to present");
        let fqdn = normalize_fqdn(fqdn);
        let result = match self {
            Self::Cloudflare(p) => p.present(&fqdn, values).await,
            Self::DuckDns(p) => p.present(&fqdn, values).await,
            Self::Gandi(p) => p.present(&fqdn, values).await,
            Self::GoDaddy(p) => p.present(&fqdn, values).await,
            Self::Namecheap(p) => p.present(&fqdn, values).await,
            Self::Njalla(p) => p.present(&fqdn, values).await,
            Self::Porkbun(p) => p.present(&fqdn, values).await,
            Self::Vultr(p) => p.present(&fqdn, values).await,
            Self::Webhook(p) => p.present(&fqdn, values).await,
            Self::Exec(p) => p.present(&fqdn, values).await,
        };
        result.with_context(|| {
            format!(
                "acme.dns: {}: failed to present TXT record {fqdn}",
                self.name()
            )
        })
    }

    pub(crate) async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let fqdn = normalize_fqdn(fqdn);
        let result = match self {
            Self::Cloudflare(p) => p.cleanup(&fqdn, values).await,
            Self::DuckDns(p) => p.cleanup(&fqdn, values).await,
            Self::Gandi(p) => p.cleanup(&fqdn, values).await,
            Self::GoDaddy(p) => p.cleanup(&fqdn, values).await,
            Self::Namecheap(p) => p.cleanup(&fqdn, values).await,
            Self::Njalla(p) => p.cleanup(&fqdn, values).await,
            Self::Porkbun(p) => p.cleanup(&fqdn, values).await,
            Self::Vultr(p) => p.cleanup(&fqdn, values).await,
            Self::Webhook(p) => p.cleanup(&fqdn, values).await,
            Self::Exec(p) => p.cleanup(&fqdn, values).await,
        };
        result.with_context(|| {
            format!(
                "acme.dns: {}: failed to clean up TXT record {fqdn}",
                self.name()
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn normalize_fqdn(fqdn: &str) -> String {
    fqdn.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_relative(name: &str) -> String {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() { "@".into() } else { name }
}

/// Relative record name for APIs that use `@` for the zone apex.
fn relative_name(fqdn: &str, zone: &str) -> String {
    let fqdn = normalize_fqdn(fqdn);
    let zone = normalize_fqdn(zone);
    if fqdn == zone {
        return "@".into();
    }
    match fqdn.strip_suffix(&format!(".{zone}")) {
        Some(relative) => relative.to_string(),
        None => fqdn,
    }
}

/// Candidate zones for an ACME challenge record name, longest first.
/// Labels starting with `_` (`_acme-challenge`) are skipped.
fn zone_candidates(fqdn: &str) -> Vec<String> {
    let fqdn = normalize_fqdn(fqdn);
    let labels: Vec<&str> = fqdn.split('.').collect();
    let mut candidates = Vec::new();
    for (index, label) in labels.iter().enumerate() {
        if label.starts_with('_') || index + 1 >= labels.len() {
            continue;
        }
        candidates.push(labels[index..].join("."));
    }
    candidates
}

fn unquote_txt(content: &str) -> String {
    let content = content.trim();
    if content.len() >= 2 && content.starts_with('"') && content.ends_with('"') {
        let inner = &content[1..content.len() - 1];
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        content.to_string()
    }
}

fn quote_txt(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn truncate(text: &str, max: usize) -> String {
    let compact: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let compact = compact.trim();
    if compact.chars().count() <= max {
        compact.to_string()
    } else {
        let mut out: String = compact.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

fn ensure_status(
    provider: &str,
    action: &str,
    status: StatusCode,
    body: &str,
    expected: &[u16],
) -> Result<()> {
    if expected.contains(&status.as_u16()) {
        return Ok(());
    }
    bail!(
        "acme.dns: {provider}: {action} failed: HTTP {}: {}",
        status.as_u16(),
        truncate(body, 300)
    )
}

async fn read_body(
    provider: &str,
    action: &str,
    response: reqwest::Response,
) -> Result<(StatusCode, String)> {
    let status = response.status();
    let body = response
        .text()
        .await
        .with_context(|| format!("acme.dns: {provider}: {action}: reading response body"))?;
    Ok((status, body))
}

/// Append URL-encoded query parameters to a URL. Built manually because the
/// workspace enables reqwest without its `query`/`form` convenience features.
fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().map(|(key, value)| (*key, *value)))
        .finish();
    if query.is_empty() {
        base.to_string()
    } else if base.contains('?') {
        format!("{base}&{query}")
    } else {
        format!("{base}?{query}")
    }
}

fn form_body(params: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            params
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .finish()
}

// ---------------------------------------------------------------------------
// Cloudflare
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Cloudflare {
    client: Client,
    base: String,
    token: String,
}

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    #[serde(default)]
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<CfError>,
    result_info: Option<CfResultInfo>,
}

#[derive(Debug, Deserialize)]
struct CfError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct CfResultInfo {
    #[serde(default)]
    total_pages: u64,
}

#[derive(Debug, Deserialize)]
struct CfZone {
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct CfRecord {
    id: String,
    #[serde(default)]
    content: String,
}

impl Cloudflare {
    fn check<T: for<'de> Deserialize<'de>>(
        action: &str,
        status: StatusCode,
        body: &str,
    ) -> Result<CfEnvelope<T>> {
        let envelope: CfEnvelope<T> = serde_json::from_str(body).with_context(|| {
            format!(
                "acme.dns: cloudflare: {action}: invalid JSON response: {}",
                truncate(body, 200)
            )
        })?;
        if status.as_u16() == 401 || status.as_u16() == 403 {
            bail!(
                "acme.dns: cloudflare: {action}: authentication failed (HTTP {}): {}",
                status.as_u16(),
                truncate(body, 200)
            );
        }
        if !envelope.success || status.as_u16() >= 400 || !envelope.errors.is_empty() {
            let details = envelope
                .errors
                .iter()
                .map(|error| format!("{}: {}", error.code, error.message))
                .collect::<Vec<_>>()
                .join("; ");
            bail!(
                "acme.dns: cloudflare: {action} failed: HTTP {}: {}",
                status.as_u16(),
                if details.is_empty() {
                    truncate(body, 200)
                } else {
                    details
                }
            );
        }
        Ok(envelope)
    }

    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        for candidate in &candidates {
            let url = with_query(
                &format!("{}/zones", self.base),
                &[("name", candidate.as_str())],
            );
            let response = self
                .client
                .get(url)
                .bearer_auth(&self.token)
                .send()
                .await
                .context("acme.dns: cloudflare: querying zones")?;
            let (status, body) = read_body("cloudflare", "list zones", response).await?;
            let envelope = Self::check::<Vec<CfZone>>("list zones", status, &body)?;
            if let Some(zones) = envelope.result
                && let Some(zone) = zones
                    .into_iter()
                    .find(|zone| zone.name.eq_ignore_ascii_case(candidate))
            {
                return Ok(zone.id);
            }
        }
        bail!(
            "acme.dns: cloudflare: cannot find a zone for {fqdn} (tried {})",
            candidates.join(", ")
        )
    }

    async fn list_txt(&self, zone_id: &str, fqdn: &str) -> Result<Vec<CfRecord>> {
        let mut records = Vec::new();
        for page in 1..=100u64 {
            let page_string = page.to_string();
            let url = with_query(
                &format!("{}/zones/{zone_id}/dns_records", self.base),
                &[
                    ("type", "TXT"),
                    ("name", fqdn),
                    ("per_page", "100"),
                    ("page", page_string.as_str()),
                ],
            );
            let response = self
                .client
                .get(url)
                .bearer_auth(&self.token)
                .send()
                .await
                .context("acme.dns: cloudflare: listing DNS records")?;
            let (status, body) = read_body("cloudflare", "list records", response).await?;
            let envelope = Self::check::<Vec<CfRecord>>("list records", status, &body)?;
            let count = envelope.result.as_ref().map_or(0, Vec::len);
            records.extend(envelope.result.unwrap_or_default());
            let total_pages = envelope
                .result_info
                .map(|info| info.total_pages)
                .unwrap_or(1);
            if page >= total_pages || count == 0 {
                break;
            }
        }
        Ok(records)
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone_id = self.zone(fqdn).await?;
        let existing = self.list_txt(&zone_id, fqdn).await?;
        for value in values {
            if existing
                .iter()
                .any(|record| unquote_txt(&record.content) == *value)
            {
                continue;
            }
            let response = self
                .client
                .post(format!("{}/zones/{zone_id}/dns_records", self.base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "type": "TXT",
                    "name": fqdn,
                    "content": quote_txt(value),
                    "ttl": 60,
                }))
                .send()
                .await
                .context("acme.dns: cloudflare: creating DNS record")?;
            let (status, body) = read_body("cloudflare", "create record", response).await?;
            Self::check::<CfRecord>("create record", status, &body)?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone_id = self.zone(fqdn).await?;
        let existing = self.list_txt(&zone_id, fqdn).await?;
        for record in existing {
            let content = unquote_txt(&record.content);
            if !values.contains(&content) {
                continue;
            }
            let response = self
                .client
                .delete(format!(
                    "{}/zones/{zone_id}/dns_records/{}",
                    self.base, record.id
                ))
                .bearer_auth(&self.token)
                .send()
                .await
                .context("acme.dns: cloudflare: deleting DNS record")?;
            let (status, body) = read_body("cloudflare", "delete record", response).await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            Self::check::<Value>("delete record", status, &body)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DuckDNS
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct DuckDns {
    client: Client,
    update_url: String,
    token: String,
    override_domain: Option<String>,
}

impl DuckDns {
    fn main_domain(&self, fqdn: &str) -> Result<String> {
        if let Some(domain) = &self.override_domain {
            return Ok(normalize_fqdn(domain));
        }
        let fqdn = normalize_fqdn(fqdn);
        let labels: Vec<&str> = fqdn.split('.').collect();
        if fqdn.ends_with(".duckdns.org") || fqdn == "duckdns.org" {
            if labels.len() < 3 {
                bail!("acme.dns: duckdns: cannot derive a DuckDNS subdomain from {fqdn}");
            }
            return Ok(labels[labels.len() - 3..].join("."));
        }
        // Match upstream libdns/duckdns: custom domains must set
        // `duckdns_override_domain`; without it the last label is used.
        labels
            .last()
            .map(|label| (*label).to_string())
            .context("acme.dns: duckdns: cannot derive domain")
    }

    async fn update(&self, domain: &str, params: &[(&str, &str)]) -> Result<()> {
        let mut query: Vec<(&str, &str)> = vec![("domains", domain), ("token", &self.token)];
        query.extend_from_slice(params);
        let url = with_query(&self.update_url, &query);
        let response = self
            .client
            .get(url)
            .send()
            .await
            .context("acme.dns: duckdns: sending update request")?;
        let (status, body) = read_body("duckdns", "update", response).await?;
        ensure_status("duckdns", "update", status, &body, &[200])?;
        let first = body.lines().next().unwrap_or("").trim();
        ensure!(
            first == "OK",
            "acme.dns: duckdns: update failed: {}",
            truncate(&body, 200)
        );
        Ok(())
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        ensure!(
            values.len() == 1,
            "acme.dns: duckdns: only one TXT value per domain is supported (wildcard and apex cannot be validated together with DuckDNS)"
        );
        let domain = self.main_domain(fqdn)?;
        self.update(&domain, &[("txt", &values[0]), ("verbose", "true")])
            .await
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let domain = self.main_domain(fqdn)?;
        // DuckDNS clears all TXT records for the domain (`clear=true`); match
        // upstream by also sending the value we created.
        let value = values.first().map(String::as_str).unwrap_or("");
        self.update(
            &domain,
            &[("txt", value), ("clear", "true"), ("verbose", "true")],
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Gandi LiveDNS
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Gandi {
    client: Client,
    base: String,
    token: String,
}

impl Gandi {
    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        for candidate in &candidates {
            let response = self
                .client
                .get(format!("{}/domains/{candidate}", self.base))
                .bearer_auth(&self.token)
                .header("Accept", "application/json")
                .send()
                .await
                .context("acme.dns: gandi: querying domain")?;
            let (status, body) = read_body("gandi", "get domain", response).await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            if status.as_u16() == 401 || status.as_u16() == 403 {
                bail!(
                    "acme.dns: gandi: authentication failed (HTTP {}): {}",
                    status.as_u16(),
                    truncate(&body, 200)
                );
            }
            ensure_status("gandi", "get domain", status, &body, &[200])?;
            return Ok(candidate.clone());
        }
        bail!(
            "acme.dns: gandi: cannot find a LiveDNS domain for {fqdn} (tried {})",
            candidates.join(", ")
        )
    }

    async fn get_rrset(&self, zone: &str, name: &str) -> Result<Option<Vec<String>>> {
        let response = self
            .client
            .get(format!("{}/domains/{zone}/records/{name}/TXT", self.base))
            .bearer_auth(&self.token)
            .header("Accept", "application/json")
            .send()
            .await
            .context("acme.dns: gandi: getting TXT record set")?;
        let (status, body) = read_body("gandi", "get TXT record set", response).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_status("gandi", "get TXT record set", status, &body, &[200])?;
        #[derive(Deserialize)]
        struct Rrset {
            #[serde(default)]
            rrset_values: Vec<String>,
        }
        let rrset: Rrset = serde_json::from_str(&body).with_context(|| {
            format!(
                "acme.dns: gandi: invalid JSON response: {}",
                truncate(&body, 200)
            )
        })?;
        Ok(Some(
            rrset
                .rrset_values
                .into_iter()
                .map(|value| unquote_txt(&value))
                .collect(),
        ))
    }

    async fn put_rrset(&self, zone: &str, name: &str, values: &[String]) -> Result<()> {
        let quoted: Vec<String> = values.iter().map(|value| quote_txt(value)).collect();
        let response = self
            .client
            .put(format!("{}/domains/{zone}/records/{name}/TXT", self.base))
            .bearer_auth(&self.token)
            .header("Accept", "application/json")
            .json(&json!({
                "rrset_ttl": DEFAULT_TTL,
                "rrset_type": "TXT",
                "rrset_name": name,
                "rrset_values": quoted,
            }))
            .send()
            .await
            .context("acme.dns: gandi: updating TXT record set")?;
        let (status, body) = read_body("gandi", "update TXT record set", response).await?;
        ensure_status("gandi", "update TXT record set", status, &body, &[200, 201])
    }

    async fn delete_rrset(&self, zone: &str, name: &str) -> Result<()> {
        let response = self
            .client
            .delete(format!("{}/domains/{zone}/records/{name}/TXT", self.base))
            .bearer_auth(&self.token)
            .header("Accept", "application/json")
            .send()
            .await
            .context("acme.dns: gandi: deleting TXT record set")?;
        let (status, body) = read_body("gandi", "delete TXT record set", response).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        ensure_status("gandi", "delete TXT record set", status, &body, &[200, 204])
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let mut merged = self.get_rrset(&zone, &name).await?.unwrap_or_default();
        for value in values {
            if !merged.contains(value) {
                merged.push(value.clone());
            }
        }
        self.put_rrset(&zone, &name, &merged).await
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let Some(mut existing) = self.get_rrset(&zone, &name).await? else {
            return Ok(());
        };
        existing.retain(|value| !values.contains(value));
        if existing.is_empty() {
            self.delete_rrset(&zone, &name).await
        } else {
            self.put_rrset(&zone, &name, &existing).await
        }
    }
}

// ---------------------------------------------------------------------------
// GoDaddy
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct GoDaddy {
    client: Client,
    base: String,
    token: String,
}

#[derive(Debug, Deserialize)]
struct GoDaddyRecord {
    #[serde(default)]
    data: String,
    #[serde(default)]
    ttl: u32,
}

impl GoDaddy {
    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        for candidate in &candidates {
            let response = self
                .client
                .get(format!("{}/v1/domains/{candidate}", self.base))
                .header("Authorization", format!("sso-key {}", self.token))
                .header("Accept", "application/json")
                .send()
                .await
                .context("acme.dns: godaddy: querying domain")?;
            let (status, body) = read_body("godaddy", "get domain", response).await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            if status.as_u16() == 401 || status.as_u16() == 403 {
                bail!(
                    "acme.dns: godaddy: authentication failed (HTTP {}): {}",
                    status.as_u16(),
                    truncate(&body, 200)
                );
            }
            ensure_status("godaddy", "get domain", status, &body, &[200])?;
            return Ok(candidate.clone());
        }
        bail!(
            "acme.dns: godaddy: cannot find a domain for {fqdn} (tried {})",
            candidates.join(", ")
        )
    }

    async fn get_txt(&self, zone: &str, name: &str) -> Result<Vec<GoDaddyRecord>> {
        let response = self
            .client
            .get(format!(
                "{}/v1/domains/{zone}/records/TXT/{name}",
                self.base
            ))
            .header("Authorization", format!("sso-key {}", self.token))
            .header("Accept", "application/json")
            .send()
            .await
            .context("acme.dns: godaddy: getting TXT records")?;
        let (status, body) = read_body("godaddy", "get TXT records", response).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        ensure_status("godaddy", "get TXT records", status, &body, &[200])?;
        serde_json::from_str(&body).with_context(|| {
            format!(
                "acme.dns: godaddy: invalid JSON response: {}",
                truncate(&body, 200)
            )
        })
    }

    async fn put_txt(&self, zone: &str, name: &str, records: &[GoDaddyRecord]) -> Result<()> {
        let payload: Vec<Value> = records
            .iter()
            .map(|record| {
                json!({
                    "data": record.data,
                    "ttl": record.ttl.max(600),
                })
            })
            .collect();
        let response = self
            .client
            .put(format!(
                "{}/v1/domains/{zone}/records/TXT/{name}",
                self.base
            ))
            .header("Authorization", format!("sso-key {}", self.token))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
            .context("acme.dns: godaddy: updating TXT records")?;
        let (status, body) = read_body("godaddy", "update TXT records", response).await?;
        ensure_status("godaddy", "update TXT records", status, &body, &[200])?;
        Ok(())
    }

    async fn delete_txt(&self, zone: &str, name: &str) -> Result<()> {
        let response = self
            .client
            .delete(format!(
                "{}/v1/domains/{zone}/records/TXT/{name}",
                self.base
            ))
            .header("Authorization", format!("sso-key {}", self.token))
            .send()
            .await
            .context("acme.dns: godaddy: deleting TXT records")?;
        let (status, body) = read_body("godaddy", "delete TXT records", response).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        ensure_status("godaddy", "delete TXT records", status, &body, &[200, 204])
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let mut existing = self.get_txt(&zone, &name).await?;
        let mut changed = false;
        for value in values {
            if !existing.iter().any(|record| record.data == *value) {
                existing.push(GoDaddyRecord {
                    data: value.clone(),
                    ttl: 600,
                });
                changed = true;
            }
        }
        if changed || existing.is_empty() {
            self.put_txt(&zone, &name, &existing).await?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let existing = self.get_txt(&zone, &name).await?;
        let remaining: Vec<GoDaddyRecord> = existing
            .into_iter()
            .filter(|record| !values.contains(&record.data))
            .collect();
        if remaining.is_empty() {
            self.delete_txt(&zone, &name).await
        } else {
            self.put_txt(&zone, &name, &remaining).await
        }
    }
}

// ---------------------------------------------------------------------------
// Namecheap
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Namecheap {
    client: Client,
    endpoint: String,
    api_key: String,
    api_user: String,
    client_ip: Option<String>,
    tlds: Mutex<Option<Vec<String>>>,
}

#[derive(Debug, Clone)]
struct NcHost {
    name: String,
    rtype: String,
    address: String,
    mx_pref: String,
    ttl: u32,
}

fn nc_regex(pattern: &'static str) -> &'static Regex {
    static CACHE: OnceLock<Mutex<BTreeMap<&'static str, &'static Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut map = cache.lock().unwrap();
    if let Some(regex) = map.get(pattern) {
        return regex;
    }
    let regex: &'static Regex = Box::leak(Box::new(Regex::new(pattern).expect("valid regex")));
    map.insert(pattern, regex);
    regex
}

fn xml_attrs(text: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && !bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        let start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric()
                || matches!(bytes[index], b'_' | b'-' | b':' | b'.'))
        {
            index += 1;
        }
        if start == index {
            break;
        }
        let key = &text[start..index];
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || (bytes[index] != b'"' && bytes[index] != b'\'') {
            continue;
        }
        let quote = bytes[index];
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != quote {
            index += 1;
        }
        let value = &text[value_start..index];
        index = (index + 1).min(bytes.len());
        attrs.insert(key.to_string(), xml_unescape(value));
    }
    attrs
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn xml_tag_attrs(body: &str, tag: &str) -> Vec<BTreeMap<String, String>> {
    let pattern = format!(r#"<{tag}\b([^>]*)>"#);
    let regex = Regex::new(&pattern).expect("valid tag regex");
    regex
        .captures_iter(body)
        .map(|capture| xml_attrs(&capture[1]))
        .collect()
}

fn xml_error(body: &str) -> Option<String> {
    let regex = nc_regex(r#"<Error\b([^>]*)>([^<]*)</Error>"#);
    let capture = regex.captures(body)?;
    let attrs = xml_attrs(&capture[1]);
    let number = attrs.get("Number").map(String::as_str).unwrap_or("?");
    let message = capture.get(2).map_or("", |m| m.as_str()).trim();
    Some(format!("error {number}: {}", xml_unescape(message)))
}

fn nc_response_ok(body: &str) -> Result<()> {
    let response = nc_regex(r#"<ApiResponse\b([^>]*)>"#);
    let Some(capture) = response.captures(body) else {
        bail!(
            "acme.dns: namecheap: invalid XML response: {}",
            truncate(body, 200)
        );
    };
    let attrs = xml_attrs(&capture[1]);
    let status = attrs.get("Status").map(String::as_str).unwrap_or("");
    if status == "OK" {
        return Ok(());
    }
    let detail = xml_error(body).unwrap_or_else(|| truncate(body, 200));
    bail!("acme.dns: namecheap: API error: {detail}")
}

impl Namecheap {
    async fn client_ip(&self) -> Result<String> {
        if let Some(ip) = &self.client_ip {
            return Ok(ip.clone());
        }
        let response = self
            .client
            .get("https://icanhazip.com")
            .timeout(CONNECT_TIMEOUT)
            .send()
            .await
            .context(
                "acme.dns: namecheap: cannot discover public IP; set acme.dns.config.namecheap_client_ip",
            )?;
        let (status, body) = read_body("namecheap", "discover client IP", response).await?;
        ensure_status("namecheap", "discover client IP", status, &body, &[200])?;
        let ip = body.trim().to_string();
        ensure!(
            ip.parse::<IpAddr>().is_ok(),
            "acme.dns: namecheap: IP discovery returned invalid address {:?}",
            ip
        );
        Ok(ip)
    }

    async fn command(&self, command: &str, params: &[(&str, String)]) -> Result<String> {
        let client_ip = self.client_ip().await?;
        let mut form: Vec<(String, String)> = vec![
            ("ApiUser".into(), self.api_user.clone()),
            ("ApiKey".into(), self.api_key.clone()),
            ("UserName".into(), self.api_user.clone()),
            ("ClientIp".into(), client_ip),
            ("Command".into(), command.to_string()),
        ];
        form.extend(
            params
                .iter()
                .map(|(key, value)| ((*key).to_string(), value.clone())),
        );
        let body = form_body(&form);
        let response = self
            .client
            .post(&self.endpoint)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .with_context(|| format!("acme.dns: namecheap: sending {command}"))?;
        let (status, body) = read_body("namecheap", command, response).await?;
        ensure_status("namecheap", command, status, &body, &[200])?;
        nc_response_ok(&body)?;
        Ok(body)
    }

    async fn tlds(&self) -> Result<Vec<String>> {
        {
            let cached = self.tlds.lock().unwrap();
            if let Some(tlds) = cached.as_ref() {
                return Ok(tlds.clone());
            }
        }
        let body = self.command("namecheap.domains.getTldList", &[]).await?;
        let tlds: Vec<String> = xml_tag_attrs(&body, "Tld")
            .into_iter()
            .filter_map(|attrs| attrs.get("Name").cloned())
            .collect();
        ensure!(
            !tlds.is_empty(),
            "acme.dns: namecheap: getTldList returned no TLDs"
        );
        *self.tlds.lock().unwrap() = Some(tlds.clone());
        Ok(tlds)
    }

    async fn split_zone(&self, zone: &str) -> Result<(String, String)> {
        let zone = normalize_fqdn(zone);
        let tlds = self.tlds().await?;
        let tld = tlds
            .iter()
            .filter(|tld| zone == **tld || zone.ends_with(&format!(".{tld}")))
            .max_by_key(|tld| tld.len())
            .with_context(|| {
                format!(
                    "acme.dns: namecheap: zone {zone:?} does not match any TLD returned by getTldList"
                )
            })?;
        let sld = zone
            .strip_suffix(tld.as_str())
            .unwrap_or("")
            .trim_end_matches('.');
        ensure!(
            !sld.is_empty(),
            "acme.dns: namecheap: cannot split zone {zone:?} into SLD/TLD"
        );
        Ok((sld.to_string(), tld.clone()))
    }

    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        let tlds = self.tlds().await?;
        let mut last = String::new();
        for candidate in &candidates {
            match tlds
                .iter()
                .filter(|tld| candidate == *tld || candidate.ends_with(&format!(".{tld}")))
                .max_by_key(|tld| tld.len())
            {
                Some(_) => return Ok(candidate.clone()),
                None => last = candidate.clone(),
            }
        }
        bail!(
            "acme.dns: namecheap: cannot find a zone for {fqdn} (tried {}; last {last:?})",
            candidates.join(", ")
        )
    }

    async fn get_hosts(&self, zone: &str) -> Result<Vec<NcHost>> {
        let (sld, tld) = self.split_zone(zone).await?;
        let body = self
            .command(
                "namecheap.domains.dns.getHosts",
                &[("TLD", tld), ("SLD", sld)],
            )
            .await?;
        let mut hosts = Vec::new();
        for attrs in xml_tag_attrs(&body, "host") {
            let name = attrs.get("Name").cloned().unwrap_or_default();
            let rtype = attrs.get("Type").cloned().unwrap_or_default();
            let address = attrs.get("Address").cloned().unwrap_or_default();
            let mx_pref = attrs.get("MXPref").cloned().unwrap_or_default();
            let ttl = attrs
                .get("TTL")
                .and_then(|ttl| ttl.parse::<u32>().ok())
                .unwrap_or(1800);
            hosts.push(NcHost {
                name,
                rtype,
                address,
                mx_pref,
                ttl,
            });
        }
        Ok(hosts)
    }

    async fn set_hosts(&self, zone: &str, hosts: &[NcHost]) -> Result<()> {
        let (sld, tld) = self.split_zone(zone).await?;
        let mut params: Vec<(&str, String)> = vec![("TLD", tld), ("SLD", sld)];
        let mut dynamic: Vec<(String, String)> = Vec::new();
        for (index, host) in hosts.iter().enumerate() {
            let number = index + 1;
            dynamic.push((format!("HostName{number}"), host.name.clone()));
            dynamic.push((format!("RecordType{number}"), host.rtype.clone()));
            dynamic.push((format!("Address{number}"), host.address.clone()));
            dynamic.push((
                format!("TTL{number}"),
                host.ttl.clamp(60, 60_000).to_string(),
            ));
            if !host.mx_pref.is_empty() && host.mx_pref != "0" {
                dynamic.push((format!("MXPref{number}"), host.mx_pref.clone()));
            }
        }
        for (key, value) in &dynamic {
            params.push((key.as_str(), value.clone()));
        }
        let body = self
            .command("namecheap.domains.dns.setHosts", &params)
            .await?;
        let result = nc_regex(r#"<DomainDNSSetHostsResult\b([^>]*)>"#);
        if let Some(capture) = result.captures(&body) {
            let attrs = xml_attrs(&capture[1]);
            if attrs.get("IsSuccess").map(String::as_str) == Some("false") {
                bail!(
                    "acme.dns: namecheap: setHosts reported IsSuccess=false: {}",
                    truncate(&body, 200)
                );
            }
        }
        Ok(())
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let mut hosts = self.get_hosts(&zone).await?;
        let mut changed = false;
        for value in values {
            let exists = hosts.iter().any(|host| {
                host.rtype.eq_ignore_ascii_case("TXT")
                    && normalize_relative(&host.name) == name
                    && unquote_txt(&host.address) == *value
            });
            if !exists {
                hosts.push(NcHost {
                    name: name.clone(),
                    rtype: "TXT".into(),
                    address: value.clone(),
                    mx_pref: String::new(),
                    ttl: DEFAULT_TTL,
                });
                changed = true;
            }
        }
        if changed {
            self.set_hosts(&zone, &hosts).await?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let hosts = self.get_hosts(&zone).await?;
        let (remaining, removed): (Vec<NcHost>, Vec<NcHost>) =
            hosts.into_iter().partition(|host| {
                !(host.rtype.eq_ignore_ascii_case("TXT")
                    && normalize_relative(&host.name) == name
                    && values
                        .iter()
                        .any(|value| unquote_txt(&host.address) == *value))
            });
        if !removed.is_empty() {
            self.set_hosts(&zone, &remaining).await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Njalla
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Njalla {
    client: Client,
    base: String,
    token: String,
}

impl Njalla {
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let response = self
            .client
            .post(&self.base)
            .header("Authorization", format!("Njalla {}", self.token))
            .header("Accept", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
                "id": "1",
            }))
            .send()
            .await
            .with_context(|| format!("acme.dns: njalla: calling {method}"))?;
        let (status, body) = read_body("njalla", method, response).await?;
        ensure_status("njalla", method, status, &body, &[200])?;
        let value: Value = serde_json::from_str(&body).with_context(|| {
            format!(
                "acme.dns: njalla: invalid JSON response: {}",
                truncate(&body, 200)
            )
        })?;
        if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
            let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            bail!("acme.dns: njalla: {method} failed: {code}: {message}");
        }
        Ok(value.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        let mut last = String::new();
        for candidate in &candidates {
            match self
                .rpc("list-records", json!({ "domain": candidate }))
                .await
            {
                Ok(_) => return Ok(candidate.clone()),
                Err(error) => last = format!("{error:#}"),
            }
        }
        bail!(
            "acme.dns: njalla: cannot find a zone for {fqdn} (tried {}; last error: {last})",
            candidates.join(", ")
        )
    }

    async fn list(&self, zone: &str) -> Result<Vec<Value>> {
        let result = self.rpc("list-records", json!({ "domain": zone })).await?;
        Ok(result
            .get("records")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    fn record_matches(record: &Value, name: &str, values: &[String]) -> bool {
        let rtype = record.get("type").and_then(Value::as_str).unwrap_or("");
        let rname = record.get("name").and_then(Value::as_str).unwrap_or("");
        let content = record.get("content").and_then(Value::as_str).unwrap_or("");
        rtype.eq_ignore_ascii_case("TXT")
            && normalize_relative(rname) == name
            && values.iter().any(|value| unquote_txt(content) == *value)
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let existing = self.list(&zone).await?;
        for value in values {
            if existing
                .iter()
                .any(|record| Self::record_matches(record, &name, std::slice::from_ref(value)))
            {
                continue;
            }
            self.rpc(
                "add-record",
                json!({
                    "domain": zone,
                    "type": "TXT",
                    "name": name,
                    "content": value,
                    "ttl": DEFAULT_TTL,
                }),
            )
            .await?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        for record in self.list(&zone).await? {
            if !Self::record_matches(&record, &name, values) {
                continue;
            }
            let Some(id) = record.get("id").and_then(Value::as_str) else {
                continue;
            };
            self.rpc("remove-record", json!({ "domain": zone, "id": id }))
                .await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Porkbun
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Porkbun {
    client: Client,
    base: String,
    api_key: String,
    secret_key: String,
}

impl Porkbun {
    async fn post(&self, path: &str, mut payload: Value) -> Result<Value> {
        if let Some(object) = payload.as_object_mut() {
            object.insert("apikey".into(), json!(self.api_key));
            object.insert("secretapikey".into(), json!(self.secret_key));
        }
        let response = self
            .client
            .post(format!("{}{}", self.base, path))
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("acme.dns: porkbun: calling {path}"))?;
        let (status, body) = read_body("porkbun", path, response).await?;
        ensure_status("porkbun", path, status, &body, &[200])?;
        let value: Value = serde_json::from_str(&body).with_context(|| {
            format!(
                "acme.dns: porkbun: invalid JSON response: {}",
                truncate(&body, 200)
            )
        })?;
        let status_text = value.get("status").and_then(Value::as_str).unwrap_or("");
        if status_text != "SUCCESS" {
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            bail!("acme.dns: porkbun: {path} failed: status {status_text:?}: {message}");
        }
        Ok(value)
    }

    async fn zone(&self, fqdn: &str) -> Result<String> {
        let result = self.post("/domain/listAll", json!({})).await?;
        let domains: Vec<String> = result
            .get("domains")
            .and_then(Value::as_array)
            .map(|domains| {
                domains
                    .iter()
                    .filter_map(|domain| domain.get("domain").and_then(Value::as_str))
                    .map(normalize_fqdn)
                    .collect()
            })
            .unwrap_or_default();
        let fqdn = normalize_fqdn(fqdn);
        domains
            .into_iter()
            .filter(|domain| fqdn == *domain || fqdn.ends_with(&format!(".{domain}")))
            .max_by_key(String::len)
            .with_context(|| format!("acme.dns: porkbun: cannot find a domain for {fqdn}"))
    }

    async fn retrieve(&self, zone: &str) -> Result<Vec<Value>> {
        let result = self
            .post(&format!("/dns/retrieve/{zone}"), json!({}))
            .await?;
        Ok(result
            .get("records")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    fn record_matches(record: &Value, name: &str, values: &[String]) -> bool {
        let rtype = record.get("type").and_then(Value::as_str).unwrap_or("");
        let rname = record.get("name").and_then(Value::as_str).unwrap_or("");
        let content = record.get("content").and_then(Value::as_str).unwrap_or("");
        rtype.eq_ignore_ascii_case("TXT")
            && normalize_relative(rname) == name
            && values.iter().any(|value| unquote_txt(content) == *value)
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let existing = self.retrieve(&zone).await?;
        let api_name = if name == "@" { "" } else { name.as_str() };
        for value in values {
            if existing
                .iter()
                .any(|record| Self::record_matches(record, &name, std::slice::from_ref(value)))
            {
                continue;
            }
            self.post(
                &format!("/dns/create/{zone}"),
                json!({
                    "name": api_name,
                    "type": "TXT",
                    "content": value,
                    "ttl": "600",
                }),
            )
            .await?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        for record in self.retrieve(&zone).await? {
            if !Self::record_matches(&record, &name, values) {
                continue;
            }
            let Some(id) = record.get("id").and_then(Value::as_str) else {
                continue;
            };
            self.post(&format!("/dns/delete/{zone}/{id}"), json!({}))
                .await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Vultr
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Vultr {
    client: Client,
    base: String,
    token: String,
}

impl Vultr {
    async fn zone(&self, fqdn: &str) -> Result<String> {
        let candidates = zone_candidates(fqdn);
        for candidate in &candidates {
            let response = self
                .client
                .get(format!("{}/domains/{candidate}", self.base))
                .bearer_auth(&self.token)
                .header("Accept", "application/json")
                .send()
                .await
                .context("acme.dns: vultr: querying domain")?;
            let (status, body) = read_body("vultr", "get domain", response).await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            if status.as_u16() == 401 || status.as_u16() == 403 {
                bail!(
                    "acme.dns: vultr: authentication failed (HTTP {}): {}",
                    status.as_u16(),
                    truncate(&body, 200)
                );
            }
            ensure_status("vultr", "get domain", status, &body, &[200])?;
            return Ok(candidate.clone());
        }
        bail!(
            "acme.dns: vultr: cannot find a domain for {fqdn} (tried {})",
            candidates.join(", ")
        )
    }

    async fn list(&self, zone: &str) -> Result<Vec<Value>> {
        let mut records = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..100 {
            let mut params: Vec<(&str, &str)> = vec![("per_page", "500")];
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str()));
            }
            let url = with_query(&format!("{}/domains/{zone}/records", self.base), &params);
            let response = self
                .client
                .get(url)
                .bearer_auth(&self.token)
                .send()
                .await
                .context("acme.dns: vultr: listing DNS records")?;
            let (status, body) = read_body("vultr", "list records", response).await?;
            ensure_status("vultr", "list records", status, &body, &[200])?;
            let value: Value = serde_json::from_str(&body).with_context(|| {
                format!(
                    "acme.dns: vultr: invalid JSON response: {}",
                    truncate(&body, 200)
                )
            })?;
            records.extend(
                value
                    .get("records")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            let next = value
                .pointer("/meta/links/next")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if next.is_empty() {
                break;
            }
            cursor = Some(next);
        }
        Ok(records)
    }

    fn record_matches(record: &Value, name: &str, values: &[String]) -> bool {
        let rtype = record.get("type").and_then(Value::as_str).unwrap_or("");
        let rname = record.get("name").and_then(Value::as_str).unwrap_or("");
        let data = record.get("data").and_then(Value::as_str).unwrap_or("");
        rtype.eq_ignore_ascii_case("TXT")
            && normalize_relative(rname) == name
            && values.iter().any(|value| *value == data)
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        let existing = self.list(&zone).await?;
        let api_name = if name == "@" { "" } else { name.as_str() };
        for value in values {
            if existing
                .iter()
                .any(|record| Self::record_matches(record, &name, std::slice::from_ref(value)))
            {
                continue;
            }
            let response = self
                .client
                .post(format!("{}/domains/{zone}/records", self.base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "name": api_name,
                    "type": "TXT",
                    "data": value,
                    "ttl": DEFAULT_TTL,
                }))
                .send()
                .await
                .context("acme.dns: vultr: creating DNS record")?;
            let (status, body) = read_body("vultr", "create record", response).await?;
            ensure_status("vultr", "create record", status, &body, &[200, 201])?;
        }
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let zone = self.zone(fqdn).await?;
        let name = relative_name(fqdn, &zone);
        for record in self.list(&zone).await? {
            if !Self::record_matches(&record, &name, values) {
                continue;
            }
            let Some(id) = record.get("id").and_then(Value::as_str) else {
                continue;
            };
            let response = self
                .client
                .delete(format!("{}/domains/{zone}/records/{id}", self.base))
                .bearer_auth(&self.token)
                .send()
                .await
                .context("acme.dns: vultr: deleting DNS record")?;
            let (status, body) = read_body("vultr", "delete record", response).await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            ensure_status("vultr", "delete record", status, &body, &[200, 204])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Webhook (extension)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Webhook {
    client: Client,
    url: String,
    token: Option<String>,
}

impl Webhook {
    async fn send(&self, action: &str, fqdn: &str, values: &[String]) -> Result<()> {
        let mut request = self.client.post(&self.url).json(&json!({
            "action": action,
            "fqdn": fqdn,
            "values": values,
        }));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("acme.dns: webhook: sending {action} request"))?;
        let (status, body) = read_body("webhook", action, response).await?;
        if status.is_success() {
            return Ok(());
        }
        bail!(
            "acme.dns: webhook: {action} failed: HTTP {}: {}",
            status.as_u16(),
            truncate(&body, 300)
        )
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        self.send("present", fqdn, values).await
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        self.send("cleanup", fqdn, values).await
    }
}

// ---------------------------------------------------------------------------
// Exec (extension)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Exec {
    command: PathBuf,
    args: Vec<String>,
}

impl Exec {
    async fn run(&self, action: &str, fqdn: &str, values: &[String]) -> Result<()> {
        let mut command = Command::new(&self.command);
        command
            .args(&self.args)
            .env("HYSTERIA_DNS_ACTION", action)
            .env("HYSTERIA_DNS_FQDN", fqdn)
            .env("HYSTERIA_DNS_VALUES", values.join("\n"))
            .env("HYSTERIA_DNS_TTL", DEFAULT_TTL.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let output = timeout(EXEC_TIMEOUT, command.output())
            .await
            .with_context(|| {
                format!(
                    "acme.dns: exec: {:?} timed out after {:?}",
                    self.command, EXEC_TIMEOUT
                )
            })?
            .with_context(|| format!("acme.dns: exec: failed to run {:?}", self.command))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "acme.dns: exec: {:?} exited with {}: {}",
            self.command,
            output.status,
            truncate(&stderr, 300)
        )
    }

    async fn present(&self, fqdn: &str, values: &[String]) -> Result<()> {
        self.run("present", fqdn, values).await
    }

    async fn cleanup(&self, fqdn: &str, values: &[String]) -> Result<()> {
        self.run("cleanup", fqdn, values).await
    }
}

// ---------------------------------------------------------------------------
// Propagation checks
// ---------------------------------------------------------------------------

fn parse_resolver_addr(raw: &str) -> Result<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    bail!("expected ip:port, [ipv6]:port or ip, got {raw:?}")
}

fn system_resolvers() -> Vec<SocketAddr> {
    let mut resolvers = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some(rest) = line.strip_prefix("nameserver") else {
                continue;
            };
            let raw = rest.split_whitespace().next().unwrap_or("");
            if let Ok(addr) = parse_resolver_addr(raw)
                && !resolvers.contains(&addr)
            {
                resolvers.push(addr);
            }
        }
    }
    if resolvers.is_empty() {
        resolvers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        resolvers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    }
    resolvers
}

/// Wait until every TXT value in `sets` is visible through the configured
/// resolvers (or the system resolver when none are configured).
pub(crate) async fn wait_for_propagation(
    sets: &[TxtRecordSet],
    options: &DnsOptions,
) -> Result<()> {
    if sets.is_empty() {
        return Ok(());
    }
    if !options.propagation_delay.is_zero() {
        sleep(options.propagation_delay).await;
    }
    if options.propagation_timeout.is_zero() {
        crate::log_info!("acme: DNS propagation checks disabled");
        return Ok(());
    }
    let resolvers = if options.resolvers.is_empty() {
        system_resolvers()
    } else {
        options.resolvers.clone()
    };
    ensure!(
        !resolvers.is_empty(),
        "acme.dns: no resolvers available for propagation checks; set acme.dns.config.resolvers"
    );
    crate::log_info!(
        "acme: waiting for DNS TXT propagation of {} record(s) via {}",
        sets.len(),
        resolvers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let deadline = Instant::now() + options.propagation_timeout;
    loop {
        let mut failures = Vec::new();
        for set in sets {
            if let Err(error) = check_propagation(set, &resolvers).await {
                failures.push(format!("{}: {error:#}", set.fqdn));
            }
        }
        if failures.is_empty() {
            crate::log_info!(
                "acme: DNS propagation confirmed for {}",
                sets.iter()
                    .map(|set| set.fqdn.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "acme: timed out after {:?} waiting for DNS TXT records to propagate: {} (set acme.dns.config.propagation_timeout or acme.dns.config.resolvers to adjust)",
                options.propagation_timeout,
                failures.join("; ")
            );
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        sleep(options.propagation_interval.min(remaining)).await;
    }
}

async fn check_propagation(set: &TxtRecordSet, resolvers: &[SocketAddr]) -> Result<()> {
    let mut observations = Vec::new();
    for resolver in resolvers {
        let observed = query_txt(*resolver, &set.fqdn)
            .await
            .with_context(|| format!("querying {resolver}"))?;
        let missing: Vec<&String> = set
            .values
            .iter()
            .filter(|value| !observed.contains(value))
            .collect();
        if missing.is_empty() {
            continue;
        }
        observations.push(format!(
            "resolver {resolver} sees [{}], missing [{}]",
            observed.join(", "),
            missing
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if observations.is_empty() {
        Ok(())
    } else {
        bail!("{}", observations.join("; "))
    }
}

async fn query_txt(resolver: SocketAddr, fqdn: &str) -> Result<Vec<String>> {
    let name = Name::from_ascii(format!("{}.", fqdn.trim_end_matches('.')))
        .with_context(|| format!("invalid DNS name {fqdn:?}"))?;
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, RecordType::TXT));
    let query = message.to_vec().context("encoding DNS query")?;
    let bind = if resolver.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind)
        .await
        .with_context(|| format!("binding UDP socket for DNS query to {resolver}"))?;
    socket
        .send_to(&query, resolver)
        .await
        .with_context(|| format!("sending DNS query to {resolver}"))?;
    let mut buffer = vec![0u8; 4096];
    let (read, _) = timeout(DNS_QUERY_TIMEOUT, socket.recv_from(&mut buffer))
        .await
        .with_context(|| format!("DNS query to {resolver} timed out"))?
        .with_context(|| format!("receiving DNS response from {resolver}"))?;
    let response = Message::from_vec(&buffer[..read]).context("decoding DNS response")?;
    if response.metadata.id != message.metadata.id {
        bail!("DNS response ID mismatch from {resolver}");
    }
    if response.metadata.truncation {
        return query_txt_tcp(resolver, &query, fqdn).await;
    }
    extract_txt(&response, fqdn)
}

async fn query_txt_tcp(resolver: SocketAddr, query: &[u8], fqdn: &str) -> Result<Vec<String>> {
    let exchange = async {
        let mut stream = TcpStream::connect(resolver)
            .await
            .with_context(|| format!("connecting to {resolver} over TCP"))?;
        let len = u16::try_from(query.len()).context("DNS query too large")?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        stream.read_exact(&mut body).await?;
        Ok::<_, anyhow::Error>(body)
    };
    let body = timeout(DNS_QUERY_TIMEOUT, exchange)
        .await
        .with_context(|| format!("DNS TCP query to {resolver} timed out"))??;
    let response = Message::from_vec(&body).context("decoding DNS response")?;
    extract_txt(&response, fqdn)
}

fn extract_txt(response: &Message, fqdn: &str) -> Result<Vec<String>> {
    match response.metadata.response_code {
        ResponseCode::NoError | ResponseCode::NXDomain => {}
        code => bail!("DNS query for {fqdn} failed with response code {code:?}"),
    }
    let mut values = Vec::new();
    for record in &response.answers {
        let RData::TXT(txt) = &record.data else {
            continue;
        };
        let mut value = String::new();
        for chunk in txt.txt_data.iter() {
            value.push_str(&String::from_utf8_lossy(chunk));
        }
        values.push(value);
    }
    Ok(values)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Record, rdata::TXT};
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    fn config(keys: &[(&str, &str)]) -> BTreeMap<String, String> {
        keys.iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[derive(Debug, Clone)]
    struct MockRequest {
        method: String,
        target: String,
        headers: BTreeMap<String, String>,
        body: String,
    }

    impl MockRequest {
        fn path(&self) -> &str {
            self.target.split('?').next().unwrap_or(&self.target)
        }

        fn query(&self) -> BTreeMap<String, String> {
            let raw = self.target.split_once('?').map_or("", |(_, query)| query);
            url::form_urlencoded::parse(raw.as_bytes())
                .into_owned()
                .collect()
        }

        fn json(&self) -> Value {
            serde_json::from_str(&self.body)
                .unwrap_or_else(|error| panic!("invalid JSON body {:?}: {error}", self.body))
        }

        fn form(&self) -> BTreeMap<String, String> {
            url::form_urlencoded::parse(self.body.as_bytes())
                .into_owned()
                .collect()
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }
    }

    type MockHandler = Arc<dyn Fn(&MockRequest) -> (u16, String, String) + Send + Sync>;

    struct MockServer {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<MockRequest>>>,
        task: JoinHandle<()>,
    }

    impl MockServer {
        async fn start(
            handler: impl Fn(&MockRequest) -> (u16, String, String) + Send + Sync + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let requests: Arc<Mutex<Vec<MockRequest>>> = Arc::new(Mutex::new(Vec::new()));
            let handler: MockHandler = Arc::new(handler);
            let recorded = requests.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        return;
                    };
                    let handler = handler.clone();
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        let Some(request) = read_mock_request(&mut stream).await else {
                            return;
                        };
                        recorded.lock().unwrap().push(request.clone());
                        let (status, content_type, body) = handler(&request);
                        let reason = match status {
                            200 => "OK",
                            201 => "Created",
                            204 => "No Content",
                            400 => "Bad Request",
                            401 => "Unauthorized",
                            403 => "Forbidden",
                            404 => "Not Found",
                            422 => "Unprocessable Entity",
                            500 => "Internal Server Error",
                            _ => "Status",
                        };
                        let response = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            Self {
                addr,
                requests,
                task,
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn requests(&self) -> Vec<MockRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn read_mock_request(stream: &mut TcpStream) -> Option<MockRequest> {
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
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split_whitespace();
        let method = first.next()?.to_string();
        let target = first.next()?.to_string();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        let length: usize = headers
            .get("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        while buffer.len() < head_end + length {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body =
            String::from_utf8_lossy(&buffer[head_end..(head_end + length).min(buffer.len())])
                .to_string();
        Some(MockRequest {
            method,
            target,
            headers,
            body,
        })
    }

    fn json_ok(value: Value) -> (u16, String, String) {
        (200, "application/json".into(), value.to_string())
    }

    fn not_found() -> (u16, String, String) {
        (
            404,
            "application/json".into(),
            r#"{"error":"not found"}"#.into(),
        )
    }

    // -- configuration validation -------------------------------------------

    #[test]
    fn config_validation_reports_clear_errors() {
        let error = validate("cloudflare", &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains("empty DNS provider config"), "{error}");

        let error = validate("cloudflare", &config(&[("wrong", "x")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a recognized option"), "{error}");

        let error = validate("cloudflare", &config(&[("cloudflare_api_token", " ")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cloudflare_api_token"), "{error}");

        let error = validate("duckdns", &config(&[("duckdns_api_token", "short")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("36-character"), "{error}");

        let error = validate("gandi", &config(&[("propagation_timeout", "10s")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("gandi_api_token"), "{error}");

        let error = validate("godaddy", &config(&[("godaddy_api_token", "")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("godaddy_api_token"), "{error}");

        // `namecheap_client_ip` is optional (auto-discovered at runtime).
        validate(
            "namecheap",
            &config(&[("namecheap_api_key", "key"), ("namecheap_api_user", "user")]),
        )
        .expect("namecheap client IP is optional");

        let error = validate(
            "namecheap",
            &config(&[
                ("namecheap_api_key", "key"),
                ("namecheap_api_user", "user"),
                ("namecheap_client_ip", "not-an-ip"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("namecheap_client_ip"), "{error}");

        let error = validate("njalla", &config(&[("propagation_timeout", "10s")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("njalla_api_token"), "{error}");

        let error = validate("porkbun", &config(&[("porkbun_api_key", "key")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("porkbun_api_secret_key"), "{error}");

        let error = validate("vultr", &config(&[("propagation_timeout", "10s")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("vultr_api_token"), "{error}");

        let error = validate("namedotcom", &config(&[("namedotcom_api_token", "x")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("no longer supported"), "{error}");

        let error = validate("gomommy", &config(&[("key", "value")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported DNS provider"), "{error}");

        let error = validate(
            "cloudflare",
            &config(&[
                ("cloudflare_api_token", "token"),
                ("api_endpoint", "ftp://bad"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("api_endpoint"), "{error}");

        let error = validate("webhook", &config(&[("webhook_url", "not a url")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("webhook_url"), "{error}");

        let error = validate("exec", &config(&[("exec_args", "--flag")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("exec_command"), "{error}");

        let error = validate(
            "cloudflare",
            &config(&[
                ("cloudflare_api_token", "token"),
                ("propagation_timeout", "soon"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("propagation_timeout"), "{error}");

        let error = validate(
            "cloudflare",
            &config(&[
                ("cloudflare_api_token", "token"),
                ("resolvers", "not-an-address"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("resolvers"), "{error}");

        // Generic keys are not accepted by the extension providers.
        let error = validate(
            "webhook",
            &config(&[
                ("webhook_url", "http://127.0.0.1/hook"),
                ("api_endpoint", "http://127.0.0.1"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("not a recognized option"), "{error}");

        // Every upstream provider accepts exactly the upstream configuration
        // keys (plus optional tuning/proxy keys).
        let token = "00000000-0000-0000-0000-000000000000";
        let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            ("cloudflare", vec![("cloudflare_api_token", "token")]),
            (
                "duckdns",
                vec![
                    ("duckdns_api_token", token),
                    ("duckdns_override_domain", "example.duckdns.org"),
                ],
            ),
            ("gandi", vec![("gandi_api_token", "token")]),
            ("godaddy", vec![("godaddy_api_token", "key:secret")]),
            (
                "namecheap",
                vec![
                    ("namecheap_api_key", "key"),
                    ("namecheap_api_user", "user"),
                    (
                        "namecheap_api_endpoint",
                        "https://api.sandbox.namecheap.com/xml.response",
                    ),
                    ("namecheap_client_ip", "203.0.113.7"),
                ],
            ),
            ("njalla", vec![("njalla_api_token", "token")]),
            (
                "porkbun",
                vec![
                    ("porkbun_api_key", "key"),
                    ("porkbun_api_secret_key", "secret"),
                ],
            ),
            ("vultr", vec![("vultr_api_token", "token")]),
        ];
        for (name, keys) in cases {
            validate(name, &config(&keys))
                .unwrap_or_else(|error| panic!("{name} config should validate: {error:#}"));
        }
    }

    #[test]
    fn zone_helpers_cover_wildcards_and_subdomains() {
        assert_eq!(
            zone_candidates("_acme-challenge.example.com"),
            ["example.com"]
        );
        assert_eq!(
            zone_candidates("_acme-challenge.sub.example.co.uk"),
            ["sub.example.co.uk", "example.co.uk", "co.uk"]
        );
        assert_eq!(
            relative_name("_acme-challenge.example.com", "example.com"),
            "_acme-challenge"
        );
        assert_eq!(
            relative_name("_acme-challenge.sub.example.com", "example.com"),
            "_acme-challenge.sub"
        );
        assert_eq!(relative_name("example.com", "example.com"), "@");
        assert_eq!(
            normalize_fqdn("_ACME-Challenge.Example.COM."),
            "_acme-challenge.example.com"
        );
        assert_eq!(unquote_txt("\"abc\""), "abc");
        assert_eq!(unquote_txt("abc"), "abc");
        assert_eq!(quote_txt("abc"), "\"abc\"");
    }

    // -- Cloudflare ---------------------------------------------------------

    #[tokio::test]
    async fn cloudflare_present_and_cleanup() {
        #[derive(Default)]
        struct State {
            records: Vec<(String, String)>,
            next_id: usize,
        }
        let state = Arc::new(Mutex::new(State::default()));
        let state_clone = state.clone();
        let server = MockServer::start(move |request| {
            let path = request.path();
            if path == "/zones" && request.method == "GET" {
                let name = request.query().get("name").cloned().unwrap_or_default();
                let zones: Vec<Value> = if name == "example.com" {
                    vec![json!({"id": "zone-1", "name": "example.com"})]
                } else {
                    Vec::new()
                };
                return json_ok(json!({"success": true, "result": zones}));
            }
            if path == "/zones/zone-1/dns_records" {
                let mut state = state_clone.lock().unwrap();
                match request.method.as_str() {
                    "GET" => {
                        let records: Vec<Value> = state
                            .records
                            .iter()
                            .map(|(id, content)| json!({"id": id, "content": content}))
                            .collect();
                        return json_ok(json!({
                            "success": true,
                            "result": records,
                            "result_info": {"total_pages": 1},
                        }));
                    }
                    "POST" => {
                        let body = request.json();
                        let content = body["content"].as_str().unwrap().to_string();
                        state.next_id += 1;
                        let id = format!("rec-{}", state.next_id);
                        state.records.push((id.clone(), content));
                        return json_ok(json!({"success": true, "result": {"id": id}}));
                    }
                    _ => return (405, "application/json".into(), "{}".into()),
                }
            }
            if let Some(id) = path.strip_prefix("/zones/zone-1/dns_records/")
                && request.method == "DELETE"
            {
                state_clone
                    .lock()
                    .unwrap()
                    .records
                    .retain(|(rec_id, _)| rec_id != id);
                return json_ok(json!({"success": true, "result": {"id": id}}));
            }
            not_found()
        })
        .await;

        let cfg = config(&[
            ("cloudflare_api_token", "cf-token"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("cloudflare", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let state = state.lock().unwrap();
            let contents: Vec<&str> = state
                .records
                .iter()
                .map(|(_, content)| content.as_str())
                .collect();
            assert_eq!(contents, ["\"value-1\"", "\"value-2\""]);
        }
        // Presenting the same values again is idempotent.
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(state.lock().unwrap().records.len(), 2);
        assert!(
            server
                .requests()
                .iter()
                .all(|request| request.header("authorization") == Some("Bearer cf-token"))
        );

        provider.cleanup(fqdn, &["value-1".into()]).await.unwrap();
        {
            let state = state.lock().unwrap();
            assert_eq!(state.records.len(), 1);
            assert_eq!(state.records[0].1, "\"value-2\"");
        }
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert!(state.lock().unwrap().records.is_empty());

        // Unknown zone is reported clearly.
        let error = provider
            .present("_acme-challenge.other.test", &["v".into()])
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot find a zone"),
            "{error:#}"
        );
    }

    // -- DuckDNS ------------------------------------------------------------

    #[tokio::test]
    async fn duckdns_present_and_cleanup() {
        let server = MockServer::start(|request| {
            assert_eq!(request.path(), "/update");
            (200, "text/plain".into(), "OK\n".into())
        })
        .await;
        let cfg = config(&[
            ("duckdns_api_token", "00000000-0000-0000-0000-000000000000"),
            ("duckdns_override_domain", "myhost.duckdns.org"),
            ("api_endpoint", &format!("{}/update", server.url())),
        ]);
        let (provider, _) = build("duckdns", &cfg).unwrap();
        let fqdn = "_acme-challenge.myhost.duckdns.org";
        provider
            .present(fqdn, &["token-value".into()])
            .await
            .unwrap();
        provider
            .cleanup(fqdn, &["token-value".into()])
            .await
            .unwrap();

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        let present = requests[0].query();
        assert_eq!(
            present.get("domains").map(String::as_str),
            Some("myhost.duckdns.org")
        );
        assert_eq!(
            present.get("token").map(String::as_str),
            Some("00000000-0000-0000-0000-000000000000")
        );
        assert_eq!(present.get("txt").map(String::as_str), Some("token-value"));
        let cleanup = requests[1].query();
        assert_eq!(cleanup.get("clear").map(String::as_str), Some("true"));
        assert_eq!(cleanup.get("txt").map(String::as_str), Some("token-value"));

        // DuckDNS cannot hold two TXT values for one name (apex + wildcard).
        let error = provider
            .present(fqdn, &["a".into(), "b".into()])
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("only one TXT value"),
            "{error:#}"
        );

        // Non-duckdns domains derive the main domain from the last label
        // unless duckdns_override_domain is set (matching upstream libdns).
        let cfg = config(&[
            ("duckdns_api_token", "00000000-0000-0000-0000-000000000000"),
            ("api_endpoint", &format!("{}/update", server.url())),
        ]);
        let (provider, _) = build("duckdns", &cfg).unwrap();
        let DnsProvider::DuckDns(provider) = provider else {
            panic!("expected duckdns provider");
        };
        assert_eq!(
            provider.main_domain("_acme-challenge.example.com").unwrap(),
            "com"
        );
        assert_eq!(
            provider
                .main_domain("_acme-challenge.sub.myhost.duckdns.org")
                .unwrap(),
            "myhost.duckdns.org"
        );
    }

    // -- Gandi --------------------------------------------------------------

    #[tokio::test]
    async fn gandi_present_and_cleanup_preserves_existing_records() {
        let records: Arc<Mutex<BTreeMap<String, Vec<String>>>> = Arc::new(Mutex::new(
            BTreeMap::from([("_acme-challenge".to_string(), vec!["existing".to_string()])]),
        ));
        let records_clone = records.clone();
        let server = MockServer::start(move |request| {
            let path = request.path();
            if path == "/domains/example.com" && request.method == "GET" {
                return json_ok(json!({"fqdn": "example.com"}));
            }
            if path == "/domains/other.test" && request.method == "GET" {
                return not_found();
            }
            if let Some(name) = path
                .strip_prefix("/domains/example.com/records/")
                .and_then(|rest| rest.strip_suffix("/TXT"))
            {
                let name = name.to_string();
                match request.method.as_str() {
                    "GET" => {
                        let records = records_clone.lock().unwrap();
                        return match records.get(&name) {
                            Some(values) => json_ok(json!({
                                "rrset_values": values.iter().map(|value| quote_txt(value)).collect::<Vec<_>>()
                            })),
                            None => not_found(),
                        };
                    }
                    "PUT" => {
                        let body = request.json();
                        let values: Vec<String> = body["rrset_values"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|value| unquote_txt(value.as_str().unwrap()))
                            .collect();
                        records_clone.lock().unwrap().insert(name, values);
                        return (201, "application/json".into(), String::new());
                    }
                    "DELETE" => {
                        records_clone.lock().unwrap().remove(&name);
                        return (204, "application/json".into(), String::new());
                    }
                    _ => {}
                }
            }
            not_found()
        })
        .await;

        let cfg = config(&[
            ("gandi_api_token", "gandi-token"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("gandi", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(
            records.lock().unwrap().get("_acme-challenge").unwrap(),
            &vec![
                "existing".to_string(),
                "value-1".to_string(),
                "value-2".to_string()
            ]
        );
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(
            records.lock().unwrap().get("_acme-challenge").unwrap(),
            &vec!["existing".to_string()]
        );
        // Removing the last value deletes the rrset.
        provider.cleanup(fqdn, &["existing".into()]).await.unwrap();
        assert!(!records.lock().unwrap().contains_key("_acme-challenge"));
        assert!(
            server
                .requests()
                .iter()
                .all(|request| request.header("authorization") == Some("Bearer gandi-token"))
        );
    }

    // -- GoDaddy ------------------------------------------------------------

    #[tokio::test]
    async fn godaddy_present_and_cleanup_preserves_existing_records() {
        let records: Arc<Mutex<Vec<(String, u32)>>> =
            Arc::new(Mutex::new(vec![("existing".to_string(), 3600)]));
        let records_clone = records.clone();
        let server = MockServer::start(move |request| {
            let path = request.path();
            if path == "/v1/domains/example.com" && request.method == "GET" {
                return json_ok(json!({"domain": "example.com"}));
            }
            if path == "/v1/domains/example.com/records/TXT/_acme-challenge" {
                match request.method.as_str() {
                    "GET" => {
                        let records = records_clone.lock().unwrap();
                        if records.is_empty() {
                            return not_found();
                        }
                        return json_ok(
                            records
                                .iter()
                                .map(|(data, ttl)| json!({"data": data, "ttl": ttl}))
                                .collect(),
                        );
                    }
                    "PUT" => {
                        let body = request.json();
                        let updated: Vec<(String, u32)> = body
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|record| {
                                (
                                    record["data"].as_str().unwrap().to_string(),
                                    record["ttl"].as_u64().unwrap() as u32,
                                )
                            })
                            .collect();
                        *records_clone.lock().unwrap() = updated;
                        return json_ok(json!({}));
                    }
                    "DELETE" => {
                        records_clone.lock().unwrap().clear();
                        return (204, "application/json".into(), String::new());
                    }
                    _ => {}
                }
            }
            not_found()
        })
        .await;

        let cfg = config(&[
            ("godaddy_api_token", "key:secret"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("godaddy", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let records = records.lock().unwrap();
            assert_eq!(records.len(), 3);
            assert_eq!(records[0], ("existing".to_string(), 3600));
            assert_eq!(records[1], ("value-1".to_string(), 600));
            assert_eq!(records[2], ("value-2".to_string(), 600));
        }
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(
            records.lock().unwrap().as_slice(),
            &[("existing".to_string(), 3600)]
        );
        provider.cleanup(fqdn, &["existing".into()]).await.unwrap();
        assert!(records.lock().unwrap().is_empty());
        assert!(
            server
                .requests()
                .iter()
                .all(|request| request.header("authorization") == Some("sso-key key:secret"))
        );
    }

    // -- Namecheap ----------------------------------------------------------

    #[tokio::test]
    async fn namecheap_present_and_cleanup_preserves_existing_hosts() {
        let hosts: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::new(Mutex::new(vec![
            BTreeMap::from([
                ("Name".into(), "@".into()),
                ("Type".into(), "A".into()),
                ("Address".into(), "1.2.3.4".into()),
                ("TTL".into(), "1800".into()),
            ]),
            BTreeMap::from([
                ("Name".into(), "www".into()),
                ("Type".into(), "CNAME".into()),
                ("Address".into(), "example.test.".into()),
                ("TTL".into(), "1800".into()),
            ]),
        ]));
        let hosts_clone = hosts.clone();
        let server = MockServer::start(move |request| {
            assert_eq!(request.method, "POST");
            let form = request.form();
            assert_eq!(form.get("ApiUser").map(String::as_str), Some("nc-user"));
            assert_eq!(form.get("ApiKey").map(String::as_str), Some("nc-key"));
            assert_eq!(form.get("ClientIp").map(String::as_str), Some("203.0.113.7"));
            match form.get("Command").map(String::as_str) {
                Some("namecheap.domains.getTldList") => (
                    200,
                    "application/xml".into(),
                    r#"<?xml version="1.0"?><ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK"><CommandResponse><Tlds><Tld Name="test"/><Tld Name="com"/></Tlds></CommandResponse></ApiResponse>"#.into(),
                ),
                Some("namecheap.domains.dns.getHosts") => {
                    assert_eq!(form.get("TLD").map(String::as_str), Some("test"));
                    assert_eq!(form.get("SLD").map(String::as_str), Some("example"));
                    let hosts = hosts_clone.lock().unwrap();
                    let mut xml = String::from(r#"<?xml version="1.0"?><ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK"><CommandResponse><DomainDNSGetHostsResult Domain="example.test" IsUsingOurDNS="true">"#);
                    for (index, host) in hosts.iter().enumerate() {
                        xml.push_str(&format!(
                            r#"<host HostId="{}" Name="{}" Type="{}" Address="{}" MXPref="" TTL="{}"/>"#,
                            index + 1,
                            host.get("Name").map(String::as_str).unwrap_or(""),
                            host.get("Type").map(String::as_str).unwrap_or(""),
                            host.get("Address").map(String::as_str).unwrap_or(""),
                            host.get("TTL").map(String::as_str).unwrap_or("1800"),
                        ));
                    }
                    xml.push_str("</DomainDNSGetHostsResult></CommandResponse></ApiResponse>");
                    (200, "application/xml".into(), xml)
                }
                Some("namecheap.domains.dns.setHosts") => {
                    let mut updated = Vec::new();
                    let mut index = 1;
                    while let Some(name) = form.get(&format!("HostName{index}")) {
                        updated.push(BTreeMap::from([
                            ("Name".into(), name.clone()),
                            (
                                "Type".into(),
                                form.get(&format!("RecordType{index}")).cloned().unwrap_or_default(),
                            ),
                            (
                                "Address".into(),
                                form.get(&format!("Address{index}")).cloned().unwrap_or_default(),
                            ),
                            (
                                "TTL".into(),
                                form.get(&format!("TTL{index}")).cloned().unwrap_or_default(),
                            ),
                        ]));
                        index += 1;
                    }
                    *hosts_clone.lock().unwrap() = updated;
                    (
                        200,
                        "application/xml".into(),
                        r#"<?xml version="1.0"?><ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK"><CommandResponse Type="namecheap.domains.dns.setHosts"><DomainDNSSetHostsResult Domain="example.test" IsSuccess="true"/></CommandResponse></ApiResponse>"#.into(),
                    )
                }
                other => panic!("unexpected Namecheap command {other:?}"),
            }
        })
        .await;

        let cfg = config(&[
            ("namecheap_api_key", "nc-key"),
            ("namecheap_api_user", "nc-user"),
            ("namecheap_client_ip", "203.0.113.7"),
            (
                "namecheap_api_endpoint",
                &format!("{}/xml.response", server.url()),
            ),
        ]);
        let (provider, _) = build("namecheap", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.test";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let hosts = hosts.lock().unwrap();
            assert_eq!(hosts.len(), 4);
            let txt: Vec<&str> = hosts
                .iter()
                .filter(|host| host.get("Type").map(String::as_str) == Some("TXT"))
                .map(|host| host.get("Address").unwrap().as_str())
                .collect();
            assert_eq!(txt, ["value-1", "value-2"]);
            assert_eq!(hosts[0].get("Address").unwrap(), "1.2.3.4");
        }
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let hosts = hosts.lock().unwrap();
            assert_eq!(hosts.len(), 2);
            assert_eq!(hosts[1].get("Name").unwrap(), "www");
        }
    }

    // -- Njalla -------------------------------------------------------------

    #[tokio::test]
    async fn njalla_present_and_cleanup() {
        let records: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let records_clone = records.clone();
        let next_id = Arc::new(AtomicUsize::new(0));
        let next_id_clone = next_id.clone();
        let server = MockServer::start(move |request| {
            assert_eq!(request.header("authorization"), Some("Njalla njalla-token"));
            let body = request.json();
            let method = body["method"].as_str().unwrap();
            let params = &body["params"];
            match method {
                "list-records" => {
                    if params["domain"] != "example.com" {
                        return json_ok(json!({"jsonrpc": "2.0", "error": {"code": 404, "message": "no such domain"}, "id": "1"}));
                    }
                    let records = records_clone.lock().unwrap().clone();
                    json_ok(json!({"jsonrpc": "2.0", "result": {"records": records}, "id": "1"}))
                }
                "add-record" => {
                    let id = format!("rec-{}", next_id_clone.fetch_add(1, Ordering::SeqCst) + 1);
                    let record = json!({
                        "id": id,
                        "domain": params["domain"],
                        "type": params["type"],
                        "name": params["name"],
                        "content": params["content"],
                        "ttl": params["ttl"],
                    });
                    records_clone.lock().unwrap().push(record.clone());
                    json_ok(json!({"jsonrpc": "2.0", "result": record, "id": "1"}))
                }
                "remove-record" => {
                    let id = params["id"].as_str().unwrap().to_string();
                    records_clone
                        .lock()
                        .unwrap()
                        .retain(|record| record["id"].as_str() != Some(id.as_str()));
                    json_ok(json!({"jsonrpc": "2.0", "result": {}, "id": "1"}))
                }
                other => panic!("unexpected Njalla method {other}"),
            }
        })
        .await;

        let cfg = config(&[
            ("njalla_api_token", "njalla-token"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("njalla", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let records = records.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["name"], "_acme-challenge");
            assert_eq!(records[0]["type"], "TXT");
            assert_eq!(records[0]["domain"], "example.com");
        }
        // Idempotent present.
        provider.present(fqdn, &["value-1".into()]).await.unwrap();
        assert_eq!(records.lock().unwrap().len(), 2);
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert!(records.lock().unwrap().is_empty());
    }

    // -- Porkbun ------------------------------------------------------------

    #[tokio::test]
    async fn porkbun_present_and_cleanup() {
        let records: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let records_clone = records.clone();
        let next_id = Arc::new(AtomicUsize::new(0));
        let next_id_clone = next_id.clone();
        let server = MockServer::start(move |request| {
            let body = request.json();
            assert_eq!(body["apikey"], "pb-key");
            assert_eq!(body["secretapikey"], "pb-secret");
            let path = request.path();
            if path == "/domain/listAll" {
                return json_ok(json!({
                    "status": "SUCCESS",
                    "domains": [{"domain": "example.com"}, {"domain": "other.com"}],
                }));
            }
            if path == "/dns/retrieve/example.com" {
                let records = records_clone.lock().unwrap().clone();
                return json_ok(json!({"status": "SUCCESS", "records": records}));
            }
            if path == "/dns/create/example.com" {
                let id = format!("{}", next_id_clone.fetch_add(1, Ordering::SeqCst) + 1);
                records_clone.lock().unwrap().push(json!({
                    "id": id,
                    "name": body["name"],
                    "type": body["type"],
                    "content": body["content"],
                }));
                return json_ok(json!({"status": "SUCCESS", "id": id}));
            }
            if let Some(id) = path.strip_prefix("/dns/delete/example.com/") {
                let id = id.to_string();
                records_clone
                    .lock()
                    .unwrap()
                    .retain(|record| record["id"].as_str() != Some(id.as_str()));
                return json_ok(json!({"status": "SUCCESS"}));
            }
            json_ok(json!({"status": "ERROR", "message": "not found"}))
        })
        .await;

        let cfg = config(&[
            ("porkbun_api_key", "pb-key"),
            ("porkbun_api_secret_key", "pb-secret"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("porkbun", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let records = records.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["name"], "_acme-challenge");
            assert_eq!(records[0]["type"], "TXT");
            assert_eq!(records[0]["content"], "value-1");
        }
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(records.lock().unwrap().len(), 2);
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert!(records.lock().unwrap().is_empty());
    }

    // -- Vultr --------------------------------------------------------------

    #[tokio::test]
    async fn vultr_present_and_cleanup() {
        let records: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let records_clone = records.clone();
        let next_id = Arc::new(AtomicUsize::new(0));
        let next_id_clone = next_id.clone();
        let server = MockServer::start(move |request| {
            assert_eq!(request.header("authorization"), Some("Bearer vultr-token"));
            let path = request.path();
            if path == "/domains/example.com" && request.method == "GET" {
                return json_ok(json!({"domain": "example.com"}));
            }
            if path == "/domains/other.test" {
                return not_found();
            }
            if path == "/domains/example.com/records" {
                match request.method.as_str() {
                    "GET" => {
                        let records = records_clone.lock().unwrap().clone();
                        return json_ok(json!({
                            "records": records,
                            "meta": {"links": {"next": ""}},
                        }));
                    }
                    "POST" => {
                        let body = request.json();
                        let id =
                            format!("rec-{}", next_id_clone.fetch_add(1, Ordering::SeqCst) + 1);
                        let record = json!({
                            "id": id,
                            "name": body["name"],
                            "type": body["type"],
                            "data": body["data"],
                        });
                        records_clone.lock().unwrap().push(record.clone());
                        return (
                            201,
                            "application/json".into(),
                            json!({"record": record}).to_string(),
                        );
                    }
                    _ => {}
                }
            }
            if let Some(id) = path.strip_prefix("/domains/example.com/records/")
                && request.method == "DELETE"
            {
                records_clone
                    .lock()
                    .unwrap()
                    .retain(|record| record["id"].as_str() != Some(id));
                return (204, "application/json".into(), String::new());
            }
            not_found()
        })
        .await;

        let cfg = config(&[
            ("vultr_api_token", "vultr-token"),
            ("api_endpoint", &server.url()),
        ]);
        let (provider, _) = build("vultr", &cfg).unwrap();
        let fqdn = "_acme-challenge.example.com";
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        {
            let records = records.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["name"], "_acme-challenge");
            assert_eq!(records[0]["type"], "TXT");
            assert_eq!(records[0]["data"], "value-1");
        }
        provider
            .present(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert_eq!(records.lock().unwrap().len(), 2);
        provider
            .cleanup(fqdn, &["value-1".into(), "value-2".into()])
            .await
            .unwrap();
        assert!(records.lock().unwrap().is_empty());
    }

    // -- webhook / exec extensions -----------------------------------------

    #[tokio::test]
    async fn webhook_present_and_cleanup() {
        let server = MockServer::start(|request| {
            let body = request.json();
            if body["action"] == "cleanup" {
                return (500, "text/plain".into(), "boom".into());
            }
            json_ok(json!({"ok": true}))
        })
        .await;
        let cfg = config(&[
            ("webhook_url", &format!("{}/hook", server.url())),
            ("webhook_token", "hook-secret"),
        ]);
        let (provider, _) = build("webhook", &cfg).unwrap();
        provider
            .present("_acme-challenge.example.com", &["v1".into(), "v2".into()])
            .await
            .unwrap();
        let error = provider
            .cleanup("_acme-challenge.example.com", &["v1".into()])
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("HTTP 500"), "{error:#}");

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        let present = requests[0].json();
        assert_eq!(present["action"], "present");
        assert_eq!(present["fqdn"], "_acme-challenge.example.com");
        assert_eq!(present["values"], json!(["v1", "v2"]));
        assert_eq!(
            requests[0].header("authorization"),
            Some("Bearer hook-secret")
        );
        assert_eq!(requests[1].json()["action"], "cleanup");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_present_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls.log");
        let script = dir.path().join("hook.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n{{ printf '%s|%s|%s\\n' \"$HYSTERIA_DNS_ACTION\" \"$HYSTERIA_DNS_FQDN\" \"$HYSTERIA_DNS_VALUES\"; }} >> '{}'\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = config(&[
            ("exec_command", script.to_str().unwrap()),
            ("exec_args", "--flag value"),
        ]);
        let (provider, _) = build("exec", &cfg).unwrap();
        provider
            .present("_acme-challenge.example.com", &["v1".into(), "v2".into()])
            .await
            .unwrap();
        provider
            .cleanup("_acme-challenge.example.com", &["v1".into(), "v2".into()])
            .await
            .unwrap();
        let text = fs::read_to_string(&log).unwrap();
        assert!(
            text.contains("present|_acme-challenge.example.com|v1\nv2\n"),
            "{text}"
        );
        assert!(
            text.contains("cleanup|_acme-challenge.example.com|v1\nv2\n"),
            "{text}"
        );

        // A failing command is reported with its stderr.
        let failing = dir.path().join("fail.sh");
        fs::write(&failing, "#!/bin/sh\necho nope >&2\nexit 3\n").unwrap();
        fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = config(&[("exec_command", failing.to_str().unwrap())]);
        let (provider, _) = build("exec", &cfg).unwrap();
        let error = provider
            .present("_acme-challenge.example.com", &["v1".into()])
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("nope"), "{error:#}");
    }

    // -- propagation checks -------------------------------------------------

    async fn start_mock_dns(
        records: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    ) -> (SocketAddr, JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = Message::from_vec(&buffer[..read]) else {
                    continue;
                };
                let Some(question) = query.queries.first() else {
                    continue;
                };
                let name = question
                    .name
                    .to_ascii()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                response.add_query(question.clone());
                response.metadata.recursion_available = true;
                let values = records
                    .lock()
                    .unwrap()
                    .get(&name)
                    .cloned()
                    .unwrap_or_default();
                for value in values {
                    let txt = TXT::try_new(std::iter::once(value.into_bytes())).expect("valid TXT");
                    response.add_answer(Record::from_rdata(
                        question.name.clone(),
                        60,
                        RData::TXT(txt),
                    ));
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn propagation_waits_for_txt_records_to_appear() {
        let records: Arc<Mutex<BTreeMap<String, Vec<String>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let (dns_addr, dns_task) = start_mock_dns(records.clone()).await;
        let records_writer = records.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(250)).await;
            records_writer.lock().unwrap().insert(
                "_acme-challenge.example.com".into(),
                vec!["value-1".into(), "value-2".into()],
            );
        });
        let sets = vec![TxtRecordSet {
            fqdn: "_acme-challenge.example.com".into(),
            values: vec!["value-1".into(), "value-2".into()],
        }];
        let options = DnsOptions {
            propagation_timeout: Duration::from_secs(5),
            propagation_delay: Duration::ZERO,
            propagation_interval: Duration::from_millis(50),
            resolvers: vec![dns_addr],
        };
        let started = Instant::now();
        wait_for_propagation(&sets, &options).await.unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "propagation check returned before the record existed"
        );
        dns_task.abort();
    }

    #[tokio::test]
    async fn propagation_times_out_and_can_be_disabled() {
        let records: Arc<Mutex<BTreeMap<String, Vec<String>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let (dns_addr, dns_task) = start_mock_dns(records).await;
        let sets = vec![TxtRecordSet {
            fqdn: "_acme-challenge.example.com".into(),
            values: vec!["missing".into()],
        }];
        let options = DnsOptions {
            propagation_timeout: Duration::from_millis(250),
            propagation_delay: Duration::ZERO,
            propagation_interval: Duration::from_millis(50),
            resolvers: vec![dns_addr],
        };
        let error = wait_for_propagation(&sets, &options).await.unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");

        let disabled = DnsOptions {
            propagation_timeout: Duration::ZERO,
            propagation_delay: Duration::ZERO,
            propagation_interval: Duration::from_millis(50),
            resolvers: vec![dns_addr],
        };
        wait_for_propagation(&sets, &disabled).await.unwrap();
        dns_task.abort();
    }
}
