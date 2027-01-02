//! Strict configuration for the CLI and embedders. Secret-bearing types do not implement Debug.
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};

pub use crate::bandwidth::Bandwidth;
pub use crate::transport::Congestion;

pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    // YAML is also a superset of JSON. Do not include values or the source line in errors.
    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(&bytes).map_err(|e| config_error(path, &e, true))?;
    if contains_null(&value) {
        // Upstream Hysteria decodes with viper/mapstructure, where YAML nulls
        // (`key: null`, `key: ~`, or a blank `key:`) decode to zero values.
        // serde either rejects them (bool/struct/Vec) or turns them into the
        // literal strings "null"/"~", so drop null mapping entries and treat
        // null sequence items as empty strings, then re-parse the normalized
        // document. Error locations are omitted because the document was
        // rewritten; configs without nulls keep their original locations.
        let normalized = strip_nulls(value);
        if let Ok(text) = serde_yaml_ng::to_string(&normalized) {
            return serde_yaml_ng::from_str::<T>(&text).map_err(|e| config_error(path, &e, false));
        }
    }
    serde_yaml_ng::from_slice::<T>(&bytes).map_err(|e| config_error(path, &e, true))
}

fn contains_null(value: &serde_yaml_ng::Value) -> bool {
    match value {
        serde_yaml_ng::Value::Null => true,
        serde_yaml_ng::Value::Sequence(items) => items.iter().any(contains_null),
        serde_yaml_ng::Value::Mapping(map) => map.values().any(contains_null),
        serde_yaml_ng::Value::Tagged(tagged) => contains_null(&tagged.value),
        _ => false,
    }
}

fn strip_nulls(value: serde_yaml_ng::Value) -> serde_yaml_ng::Value {
    use serde_yaml_ng::{Mapping, Value};
    match value {
        Value::Mapping(map) => {
            let mut out = Mapping::new();
            for (key, value) in map {
                if value.is_null() {
                    continue;
                }
                out.insert(strip_nulls(key), strip_nulls(value));
            }
            Value::Mapping(out)
        }
        Value::Sequence(items) => Value::Sequence(
            items
                .into_iter()
                .map(|item| {
                    if item.is_null() {
                        Value::String(String::new())
                    } else {
                        strip_nulls(item)
                    }
                })
                .collect(),
        ),
        Value::Tagged(tagged) => {
            let mut tagged = *tagged;
            tagged.value = strip_nulls(tagged.value);
            Value::Tagged(Box::new(tagged))
        }
        other => other,
    }
}

fn config_error(
    path: &Path,
    error: &serde_yaml_ng::Error,
    include_location: bool,
) -> anyhow::Error {
    let location = if include_location {
        error
            .location()
            .map(|p| format!(":{}:{}", p.line(), p.column()))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let detail = config_error_detail(&error.to_string());
    if detail.is_empty() {
        anyhow::anyhow!("invalid configuration at {}{location}", path.display())
    } else {
        anyhow::anyhow!(
            "invalid configuration at {}{location}: {detail}",
            path.display()
        )
    }
}

/// Turn a serde/serde_yaml error into a value-free hint (field names only).
/// This deliberately never echoes scalar values, which may contain secrets.
fn config_error_detail(raw: &str) -> String {
    let message = strip_trailing_location(raw.trim());
    let (path, body) = split_yaml_path(message);

    if let Some(rest) = body.strip_prefix("unknown field `")
        && let Some((field, tail)) = rest.split_once('`')
    {
        let full = join_path(path, field);
        let mut detail = format!("unsupported field `{full}`");
        let expected = expected_names(tail);
        if let Some(candidate) = closest_field(field, &expected) {
            detail.push_str(&format!(
                " (did you mean `{}`?)",
                join_path(path, candidate)
            ));
        }
        return detail;
    }
    if let Some(rest) = body.strip_prefix("missing field `")
        && let Some((field, _)) = rest.split_once('`')
    {
        return format!("missing field `{}`", join_path(path, field));
    }
    if let Some(rest) = body.strip_prefix("duplicate field `")
        && let Some((field, _)) = rest.split_once('`')
    {
        return format!("duplicate field `{}`", join_path(path, field));
    }
    // serde_yaml_ng's Value parser reports duplicate keys in this form.
    if let Some(rest) = body.strip_prefix("duplicate entry with key \"")
        && let Some((field, _)) = rest.split_once('"')
    {
        return format!("duplicate field `{}`", join_path(path, field));
    }
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(rest) = body.strip_prefix(prefix) {
            let detail = if let Some((actual, expected)) = rest.split_once(", expected ") {
                let actual = strip_quoted_segments(actual);
                if actual.is_empty() {
                    format!("{prefix}{expected}")
                } else {
                    format!("{prefix}{actual}, expected {expected}")
                }
            } else {
                format!("{prefix}{}", strip_quoted_segments(rest))
            };
            return with_path(path, detail);
        }
    }
    if let Some(rest) = body.strip_prefix("unknown variant `")
        && let Some((_, tail)) = rest.split_once('`')
    {
        // Never echo the user-supplied variant value.
        let expected = expected_names(tail);
        let detail = if expected.is_empty() {
            "unsupported value".to_owned()
        } else {
            format!(
                "unsupported value (expected {})",
                expected
                    .iter()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        return with_path(path, detail);
    }
    with_path(path, strip_quoted_segments(body))
}

fn with_path(path: &str, detail: String) -> String {
    if path.is_empty() || detail.is_empty() {
        detail
    } else {
        format!("{path}: {detail}")
    }
}

/// Remove a trailing ` at line N column M` suffix added by serde_yaml_ng.
fn strip_trailing_location(message: &str) -> &str {
    if let Some((prefix, suffix)) = message.rsplit_once(" at line ")
        && let Some((line, column)) = suffix.split_once(" column ")
        && !line.is_empty()
        && !column.is_empty()
        && line.bytes().all(|b| b.is_ascii_digit())
        && column.bytes().all(|b| b.is_ascii_digit())
    {
        return prefix.trim_end();
    }
    message
}

/// Split the `sniff: ` path prefix serde_yaml_ng puts in front of errors.
fn split_yaml_path(message: &str) -> (&str, &str) {
    if let Some((prefix, rest)) = message.split_once(": ")
        && !prefix.is_empty()
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-[]?".contains(c))
        && [
            "unknown field `",
            "missing field `",
            "duplicate field `",
            "invalid type: ",
            "invalid value: ",
            "unknown variant `",
            "data did not match",
            "expected ",
        ]
        .iter()
        .any(|start| rest.starts_with(start))
    {
        return (prefix, rest);
    }
    ("", message)
}

fn join_path(path: &str, field: &str) -> String {
    if path.is_empty() {
        field.to_owned()
    } else {
        format!("{path}.{field}")
    }
}

/// Extract backtick-quoted field names from a serde `expected ...` clause.
fn expected_names(tail: &str) -> Vec<&str> {
    let Some((_, expected)) = tail.split_once("expected ") else {
        return Vec::new();
    };
    let expected = expected.strip_prefix("one of ").unwrap_or(expected);
    expected
        .split('`')
        .enumerate()
        .filter_map(|(i, part)| (i % 2 == 1 && !part.is_empty()).then_some(part))
        .collect()
}

fn normalize_field_name(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (prev[j + 1] + 1).min(current[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut current);
    }
    prev[b.len()]
}

fn closest_field<'a>(field: &str, expected: &[&'a str]) -> Option<&'a str> {
    let target = normalize_field_name(field);
    let mut best: Option<(&str, usize)> = None;
    for &candidate in expected {
        let distance = edit_distance(&target, &normalize_field_name(candidate));
        let limit = if candidate.len() >= 4 { 2 } else { 1 };
        if distance <= limit && best.is_none_or(|(_, best_distance)| distance < best_distance) {
            best = Some((candidate, distance));
        }
    }
    best.map(|(candidate, _)| candidate)
}

/// Remove quoted/backticked scalar values so error hints never leak secrets.
fn strip_quoted_segments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    for ch in text.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None if ch == '"' || ch == '`' => quote = Some(ch),
            None => out.push(ch),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn lowercase_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    Ok(value.trim().to_ascii_lowercase())
}

fn auth_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = lowercase_string(deserializer)?;
    Ok(match value.as_str() {
        // Upstream accepts these aliases (case-insensitively).
        "cmd" => "command".to_owned(),
        "https" => "http".to_owned(),
        _ => value,
    })
}

fn obfs_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = lowercase_string(deserializer)?;
    Ok(if value.is_empty() {
        "plain".to_owned()
    } else {
        value
    })
}

fn plain_kind() -> String {
    "plain".to_owned()
}

fn congestion_kind<'de, D>(deserializer: D) -> Result<Congestion, D::Error>
where
    D: Deserializer<'de>,
{
    let value = lowercase_string(deserializer)?;
    match value.as_str() {
        "" | "bbr" => Ok(Congestion::Bbr),
        "reno" => Ok(Congestion::Reno),
        _ => Err(serde::de::Error::custom(
            "unsupported congestion type (expected bbr or reno)",
        )),
    }
}

fn nonzero_u16<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u16>::deserialize(deserializer)?.filter(|&value| value != 0))
}

fn nonzero_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.filter(|&value| value != 0))
}

fn nonzero_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u64>::deserialize(deserializer)?.filter(|&value| value != 0))
}

/// Upstream treats a zero duration as "use the default". Accept bare `0`
/// (YAML integer zero) in addition to `0s`/`0ms`.
pub(crate) fn duration_or_zero(value: &str) -> Result<Duration, humantime::DurationError> {
    if value.trim() == "0" {
        Ok(Duration::ZERO)
    } else {
        humantime::parse_duration(value)
    }
}

/// Upstream treats a zero duration as "use the default".
fn zero_duration_as_none<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(match raw {
        Some(text) => match duration_or_zero(&text) {
            Ok(duration) if duration.is_zero() => None,
            _ => Some(text),
        },
        None => None,
    })
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obfs {
    #[serde(
        default = "plain_kind",
        rename = "type",
        deserialize_with = "obfs_kind"
    )]
    pub kind: String,
    #[serde(default)]
    pub salamander: Option<Salamander>,
    #[serde(default)]
    pub gecko: Option<Gecko>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Salamander {
    pub password: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Gecko {
    pub password: String,
    pub min_packet_size: Option<u16>,
    pub max_packet_size: Option<u16>,
}

impl Obfs {
    pub fn validate(&self) -> Result<()> {
        match self.kind.as_str() {
            "" | "plain" => {}
            "salamander" => {
                let cfg = self
                    .salamander
                    .as_ref()
                    .context("missing obfs.salamander")?;
                ensure!(cfg.password.len() >= 4, "Salamander password too short");
            }
            "gecko" => {
                let cfg = self.gecko.as_ref().context("missing obfs.gecko")?;
                ensure!(cfg.password.len() >= 4, "Gecko password too short");
                let min = cfg.min_packet_size.unwrap_or(512);
                let max = cfg.max_packet_size.unwrap_or(1200);
                ensure!(
                    min > 0 && min <= max && max <= 2048,
                    "invalid Gecko packet size range"
                );
            }
            _ => bail!("unsupported obfs type"),
        }
        Ok(())
    }

    pub fn password(&self) -> Option<&str> {
        match self.kind.as_str() {
            "salamander" => self.salamander.as_ref().map(|s| s.password.as_str()),
            "gecko" => self.gecko.as_ref().map(|g| g.password.as_str()),
            _ => None,
        }
    }
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientConfig {
    pub server: String,
    pub auth: String,
    pub tls: ClientTls,
    pub quic: Quic,
    pub obfs: Option<Obfs>,
    pub transport: Transport,
    pub congestion: CongestionConfig,
    pub bandwidth: Bandwidth,
    pub socks5: Option<Proxy>,
    pub http: Option<Proxy>,
    pub tcp_forwarding: Vec<Forward>,
    pub udp_forwarding: Vec<Forward>,
    #[serde(rename = "tcpTProxy")]
    pub tcp_tproxy: Option<TcpTProxy>,
    #[serde(rename = "udpTProxy")]
    pub udp_tproxy: Option<UdpTProxy>,
    #[serde(rename = "tcpRedirect")]
    pub tcp_redirect: Option<TcpRedirect>,
    pub tun: Option<Tun>,
    pub mimic: Mimic,
    pub realm: Realm,
    pub lazy: bool,
    pub fast_open: bool,
    #[serde(skip)]
    pub require_udp: bool,
    /// Normalized host name or IP literal without brackets.
    #[serde(skip)]
    pub server_host: String,
    /// All ports parsed from the server address, including port-hopping ranges.
    #[serde(skip)]
    pub server_ports: Vec<u16>,
    /// Effective port-hopping interval range, set only when multiple server ports exist.
    #[serde(skip)]
    pub hop_min: Option<Duration>,
    #[serde(skip)]
    pub hop_max: Option<Duration>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Transport {
    #[serde(rename = "type", deserialize_with = "lowercase_string")]
    pub kind: String,
    pub udp: TransportUdp,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct TransportUdp {
    pub hop_interval: Option<String>,
    pub min_hop_interval: Option<String>,
    pub max_hop_interval: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct TcpTProxy {
    pub listen: String,
    /// Opt-in Linux firewall/policy-routing setup for this listener.
    pub auto_firewall: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct UdpTProxy {
    pub listen: String,
    pub timeout: Option<String>,
    /// Opt-in Linux firewall/policy-routing setup for this listener.
    pub auto_firewall: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct TcpRedirect {
    pub listen: String,
    /// Opt-in Linux firewall setup for this listener.
    pub auto_firewall: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientTls {
    pub sni: String,
    pub ca: Option<PathBuf>,
    #[serde(rename = "pinSHA256")]
    pub pin_sha256: String,
    pub insecure: bool,
    pub client_certificate: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Base64 ECHConfigList or a path to a file containing one.
    pub ech: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct CongestionConfig {
    #[serde(rename = "type", deserialize_with = "congestion_kind")]
    pub kind: Congestion,
    /// BBR variant: `standard` (default), `conservative` or `aggressive`.
    #[serde(deserialize_with = "lowercase_string")]
    pub bbr_profile: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Quic {
    pub max_idle_timeout: Option<String>,
    pub keep_alive_period: Option<String>,
    #[serde(rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: bool,
    /// Zero means the default (1024), matching upstream.
    #[serde(deserialize_with = "nonzero_u32")]
    pub max_incoming_streams: Option<u32>,
    /// Zero values mean the defaults (8 MiB stream / 20 MiB connection), matching upstream.
    #[serde(deserialize_with = "nonzero_u64")]
    pub init_stream_receive_window: Option<u64>,
    #[serde(deserialize_with = "nonzero_u64")]
    pub max_stream_receive_window: Option<u64>,
    #[serde(deserialize_with = "nonzero_u64")]
    pub init_conn_receive_window: Option<u64>,
    #[serde(deserialize_with = "nonzero_u64")]
    pub max_conn_receive_window: Option<u64>,
    /// Client-only: disable the default Chrome-like QUIC fingerprint.
    pub disable_chrome_parrot: bool,
    /// Server-only: do not send stateless reset tokens.
    pub disable_stateless_reset: bool,
    pub sockopts: Sockopts,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Sockopts {
    pub bind_interface: Option<String>,
    pub fwmark: Option<u32>,
    pub fd_control_unix_socket: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Mimic {
    pub enabled: bool,
    pub interface: String,
    pub xdp_mode: String,
    pub path: String,
    pub extra_args: Vec<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Realm {
    pub stun_servers: Vec<String>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub stun_timeout: Option<String>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub punch_timeout: Option<String>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub heartbeat_interval: Option<String>,
    pub insecure: bool,
    pub ip_mode: String,
    pub port_mapping: PortMapping,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct PortMapping {
    pub enabled: bool,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub lifetime: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Tun {
    pub name: String,
    pub mtu: Option<u32>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
    pub address: TunAddress,
    pub route: Option<TunRoute>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct TunAddress {
    pub ipv4: String,
    pub ipv6: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct TunRoute {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub ipv4_exclude: Vec<String>,
    pub ipv6_exclude: Vec<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Resolver {
    #[serde(rename = "type")]
    pub kind: String,
    pub tcp: ResolverTcp,
    pub udp: ResolverUdp,
    pub tls: ResolverTls,
    pub https: ResolverHttps,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolverTcp {
    pub addr: String,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolverUdp {
    pub addr: String,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolverTls {
    pub addr: String,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
    pub sni: String,
    pub insecure: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolverHttps {
    pub addr: String,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub timeout: Option<String>,
    pub sni: String,
    pub insecure: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Sniff {
    pub enable: bool,
    pub timeout: Option<String>,
    pub rewrite_domain: bool,
    pub tcp_ports: String,
    pub udp_ports: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Outbound {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub direct: OutboundDirect,
    pub socks5: OutboundSocks5,
    pub http: OutboundHttp,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct OutboundDirect {
    pub mode: String,
    #[serde(rename = "bindIPv4")]
    pub bind_ipv4: String,
    #[serde(rename = "bindIPv6")]
    pub bind_ipv6: String,
    pub bind_device: String,
    pub fast_open: bool,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct OutboundSocks5 {
    pub addr: String,
    pub username: String,
    pub password: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct OutboundHttp {
    pub url: String,
    pub insecure: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Proxy {
    pub listen: String,
    pub username: String,
    pub password: String,
    pub realm: String,
    #[serde(rename = "disableUDP")]
    pub disable_udp: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub listen: String,
    pub remote: String,
    pub timeout: Option<String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ServerConfig {
    pub listen: String,
    pub auth: Auth,
    pub tls: ServerTls,
    pub acme: Option<Acme>,
    pub ech: Option<ServerEch>,
    pub mimic: Mimic,
    pub realm: Realm,
    pub quic: Quic,
    pub obfs: Option<Obfs>,
    pub congestion: CongestionConfig,
    pub bandwidth: Bandwidth,
    #[serde(rename = "disableUDP")]
    pub disable_udp: bool,
    pub udp_idle_timeout: Option<String>,
    pub resolver: Resolver,
    pub sniff: Sniff,
    pub acl: Acl,
    pub outbounds: Vec<Outbound>,
    pub traffic_stats: Option<Stats>,
    pub masquerade: Option<Masquerade>,
    pub speed_test: bool,
    pub ignore_client_bandwidth: bool,
    /// The legacy CLI requires an exact IP and port. File-based configs use ACL rules.
    #[serde(skip)]
    pub target: Option<SocketAddr>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Acme {
    pub domains: Vec<String>,
    pub email: String,
    /// `letsencrypt` (default), `staging`, or an explicit ACME directory URL.
    pub ca: String,
    /// Certificate/account cache directory. Defaults to `acme`.
    pub dir: Option<PathBuf>,
    /// `http` (HTTP-01) or `tls` (TLS-ALPN-01). Defaults to `http`.
    #[serde(rename = "type")]
    pub kind: String,
    pub listen_host: String,
    pub http: AcmeHttp,
    pub tls: AcmeTls,
    pub dns: AcmeDns,
    /// Explicit external account binding for CAs that require EAB (ZeroSSL is
    /// auto-fetched when `ca: zerossl` and an email are configured).
    pub eab: Option<AcmeEab>,
    /// Legacy compatibility switches used when `type` is empty.
    #[serde(rename = "disableHTTP")]
    pub disable_http: bool,
    #[serde(rename = "disableTLSALPN")]
    pub disable_tls_alpn: bool,
    #[serde(rename = "altHTTPPort", deserialize_with = "nonzero_u16")]
    pub alt_http_port: Option<u16>,
    #[serde(rename = "altTLSALPNPort", deserialize_with = "nonzero_u16")]
    pub alt_tls_alpn_port: Option<u16>,
    /// Skip ACME directory certificate verification (for private test CAs).
    pub insecure: bool,
    /// Extra root certificate(s) for a private ACME directory.
    pub ca_file: Option<PathBuf>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct AcmeEab {
    pub kid: String,
    pub hmac_key: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct AcmeDns {
    pub name: String,
    pub config: BTreeMap<String, String>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ServerEch {
    pub key_path: PathBuf,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct AcmeHttp {
    /// Zero means the default (80), matching upstream.
    #[serde(deserialize_with = "nonzero_u16")]
    pub alt_port: Option<u16>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct AcmeTls {
    /// Zero means the default (443), matching upstream.
    #[serde(deserialize_with = "nonzero_u16")]
    pub alt_port: Option<u16>,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(rename = "clientCA")]
    pub client_ca: Option<PathBuf>,
    /// `dns-san` (default), `strict` or `disable`.
    #[serde(rename = "sniGuard", deserialize_with = "lowercase_string")]
    pub sni_guard: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Auth {
    #[serde(rename = "type", deserialize_with = "auth_kind")]
    pub kind: String,
    pub password: String,
    pub userpass: BTreeMap<String, String>,
    pub command: Option<PathBuf>,
    pub http: Option<HttpAuth>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpAuth {
    pub url: String,
    pub insecure: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Acl {
    pub file: Option<PathBuf>,
    pub inline: Vec<String>,
    pub rules: Vec<AclRule>,
    pub rules_file: Option<PathBuf>,
    pub geoip: Option<PathBuf>,
    pub geosite: Option<PathBuf>,
    #[serde(deserialize_with = "zero_duration_as_none")]
    pub geo_update_interval: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct AclRule {
    pub outbound: String,
    #[serde(rename = "match")]
    pub match_expr: String,
    pub hijack: String,
    pub legacy: String,
    pub legacy_file: Option<PathBuf>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub listen: String,
    #[serde(default)]
    pub secret: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Masquerade {
    #[serde(rename = "type")]
    pub kind: String,
    pub string: Option<StaticPage>,
    pub file: Option<FileRoot>,
    pub proxy: Option<MasqueradeProxy>,
    #[serde(rename = "listenHTTP")]
    pub listen_http: String,
    #[serde(rename = "listenHTTPS")]
    pub listen_https: String,
    #[serde(rename = "forceHTTPS")]
    pub force_https: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct MasqueradeProxy {
    pub url: String,
    pub rewrite_host: bool,
    pub x_forwarded: bool,
    pub insecure: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StaticPage {
    pub content: String,
    /// Zero means the default (200), matching upstream.
    #[serde(default, deserialize_with = "nonzero_u16")]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRoot {
    pub dir: PathBuf,
}

pub(crate) fn listen_addr(value: &str) -> Result<SocketAddr> {
    if let Some(port) = value.strip_prefix(':')
        && !port.contains(':')
    {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port.parse()?)));
    }
    value.parse().context("expected IP:port or :port")
}

pub(crate) fn seconds(value: Option<&str>, default: u64, min: u64, max: u64) -> Result<Duration> {
    let d = value
        .map(duration_or_zero)
        .transpose()?
        .unwrap_or(Duration::from_secs(default));
    // Upstream treats a zero duration as "use the default".
    if d.is_zero() {
        return Ok(Duration::from_secs(default));
    }
    ensure!(
        (Duration::from_secs(min)..=Duration::from_secs(max)).contains(&d),
        "timeout must be between {min}s and {max}s"
    );
    Ok(d)
}

/// Validate a destination once and resolve the exact same host and port for ACL and dialing.
pub(crate) fn host_port(value: &str, default: Option<u16>) -> Result<(String, u16)> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((ip.to_string(), default.context("missing port")?));
    }
    ensure!(!value.contains('@') && !value.contains('%'), "invalid host");
    let authority = value
        .parse::<http::uri::Authority>()
        .context("invalid destination")?;
    let mut host = authority.host();
    let suffix = &value[host.len()..];
    let port = if suffix.is_empty() {
        default.context("missing port")?
    } else {
        suffix
            .strip_prefix(':')
            .context("invalid port")?
            .parse::<u16>()?
    };
    ensure!(port != 0, "port must be nonzero");
    if host.starts_with('[') {
        host = host.trim_start_matches('[').trim_end_matches(']');
        host.parse::<std::net::Ipv6Addr>()?;
    } else {
        ensure!(
            !host.is_empty()
                && host.len() <= 254
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
            "invalid host name"
        );
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    ensure!(
        host.split('.').all(|label| !label.is_empty()),
        "empty host label"
    );
    Ok((host.to_ascii_lowercase(), port))
}

pub(crate) fn format_addr(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_server(host: &str, ports: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{ports}")
    } else {
        format!("{host}:{ports}")
    }
}

/// Split a server address into a normalized host and an unparsed port specification.
/// The port specification may be a single port, a range, or a comma-separated union.
fn split_server(value: &str, default: Option<u16>) -> Result<(String, String)> {
    let value = value.trim();
    ensure!(!value.is_empty(), "empty server address");
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .context("invalid IPv6 server address")?;
        host.parse::<Ipv6Addr>()?;
        let ports = if tail.is_empty() {
            default.context("missing server port")?.to_string()
        } else {
            tail.strip_prefix(':')
                .context("invalid server port")?
                .to_string()
        };
        ensure!(!ports.is_empty(), "missing server port");
        return Ok((host.to_ascii_lowercase(), ports));
    }
    if let Ok(ip) = value.parse::<Ipv6Addr>() {
        return Ok((
            ip.to_string(),
            default.context("missing server port")?.to_string(),
        ));
    }
    let (host, ports) = match value.rsplit_once(':') {
        Some((host, ports)) => (host, ports.to_string()),
        None => (value, default.context("missing server port")?.to_string()),
    };
    // Reuse the regular host validator with a placeholder port.
    let (host, _) = host_port(&format_addr(host, 1), None)?;
    Ok((host, ports))
}

/// Parse a port specification accepted by Hysteria: `443`, `20000-50000`, or a comma union.
pub(crate) fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    ensure!(!spec.is_empty(), "missing port");
    let mut seen = vec![false; 65536];
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        ensure!(!part.is_empty(), "empty port");
        if let Some((start, end)) = part.split_once('-') {
            ensure!(!end.contains('-'), "invalid port range");
            let start: u16 = start.parse().context("invalid port range")?;
            let end: u16 = end.parse().context("invalid port range")?;
            ensure!(start != 0 && start <= end, "invalid port range");
            for port in start..=end {
                if !seen[usize::from(port)] {
                    seen[usize::from(port)] = true;
                    ports.push(port);
                }
            }
        } else {
            let port: u16 = part.parse().context("invalid port")?;
            ensure!(port != 0, "port must be nonzero");
            if !seen[usize::from(port)] {
                seen[usize::from(port)] = true;
                ports.push(port);
            }
        }
    }
    ensure!(!ports.is_empty(), "missing port");
    Ok(ports)
}

fn hop_range(udp: &TransportUdp) -> Result<Option<(Duration, Duration)>> {
    // Upstream treats a zero interval as unset and only requires at least 5s.
    let parse = |value: &str| -> Result<Option<Duration>> {
        let duration = duration_or_zero(value)?;
        if duration.is_zero() {
            return Ok(None);
        }
        ensure!(
            duration >= Duration::from_secs(5),
            "hop interval must be at least 5s"
        );
        Ok(Some(duration))
    };
    let single = udp
        .hop_interval
        .as_deref()
        .map(parse)
        .transpose()?
        .flatten();
    let min = udp
        .min_hop_interval
        .as_deref()
        .map(parse)
        .transpose()?
        .flatten();
    let max = udp
        .max_hop_interval
        .as_deref()
        .map(parse)
        .transpose()?
        .flatten();
    if let Some(single) = single {
        ensure!(
            min.is_none() && max.is_none(),
            "hopInterval cannot be used together with minHopInterval or maxHopInterval"
        );
        return Ok(Some((single, single)));
    }
    match (min, max) {
        (None, None) => Ok(None),
        (Some(min), Some(max)) => {
            ensure!(
                min <= max,
                "minHopInterval must not be greater than maxHopInterval"
            );
            Ok(Some((min, max)))
        }
        _ => bail!("minHopInterval and maxHopInterval must both be set"),
    }
}

/// Parse an ECHConfigList from inline base64 or a file path, and validate its framing.
pub(crate) fn parse_ech(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let value = value.trim();
    ensure!(!value.is_empty(), "empty ECH config list");
    fn validate(list: &[u8]) -> bool {
        fn u16_prefix(data: &[u8]) -> Option<(&[u8], &[u8])> {
            let len = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
            let rest = data.get(2..)?;
            (rest.len() >= len).then(|| (&rest[..len], &rest[len..]))
        }
        let Some((mut body, rest)) = u16_prefix(list) else {
            return false;
        };
        if !rest.is_empty() || body.is_empty() {
            return false;
        }
        let mut count = 0;
        while !body.is_empty() {
            if body.len() < 4 {
                return false;
            }
            let Some((_, next)) = u16_prefix(&body[2..]) else {
                return false;
            };
            body = next;
            count += 1;
        }
        count > 0
    }
    fn decode(text: &str) -> Option<Vec<u8>> {
        // Base64 files and PEM blocks are commonly wrapped at 64 columns.
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(&compact)
                && validate(&bytes)
            {
                return Some(bytes);
            }
        }
        None
    }
    fn pem_block<'a>(text: &'a str, label: &str) -> Option<&'a str> {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let start = text.find(&begin)? + begin.len();
        let rest = &text[start..];
        let finish = rest.find(&end)?;
        Some(&rest[..finish])
    }
    if let Some(block) = pem_block(value, "ECH CONFIGS") {
        return decode(block).context("invalid ECH config list in PEM block");
    }
    if let Some(bytes) = decode(value) {
        return Ok(bytes);
    }
    let data = fs::read(value)
        .with_context(|| "ECH config is neither valid base64 nor a readable file")?;
    let text = String::from_utf8(data).context("ECH config file is not UTF-8")?;
    if let Some(block) = pem_block(&text, "ECH CONFIGS") {
        return decode(block).context("invalid ECH config list in PEM block");
    }
    decode(&text).context("file does not contain a valid ECH config list")
}

impl Proxy {
    pub fn validate(&self, socks: bool) -> Result<()> {
        ensure!(
            self.password.is_empty() == self.username.is_empty(),
            "proxy username and password must be paired"
        );
        if socks {
            ensure!(
                self.username.len() <= 255 && self.password.len() <= 255,
                "SOCKS credentials too long"
            );
        } else {
            ensure!(!self.username.contains(':'), "invalid HTTP username");
        }
        Ok(())
    }
}

fn uri_port_spec(raw: &str) -> Option<String> {
    let scheme_end = raw.find("://")? + 3;
    let rest = &raw[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let port = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split_once(']')
            .and_then(|(_, tail)| tail.strip_prefix(':'))
    } else {
        hostport.rsplit_once(':').map(|(_, p)| p)
    };
    port.filter(|p| p.contains('-') || p.contains(','))
        .map(str::to_owned)
}

fn uri_with_placeholder_port(raw: &str) -> String {
    let scheme_end = raw.find("://").unwrap() + 3;
    let rest = &raw[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, _) = rest.split_once(']').unwrap();
        format!("[{h}]")
    } else {
        hostport
            .rsplit_once(':')
            .map_or_else(|| hostport.to_string(), |(h, _)| h.to_string())
    };
    let auth = userinfo.map_or_else(String::new, |u| format!("{u}@"));
    format!(
        "{}://{auth}{host}:443{}",
        &raw[..scheme_end - 3],
        &rest[authority_end..]
    )
}

impl ServerConfig {
    /// Validate fields that are shared by `check --server`, `Server::validate`
    /// and `Server::bind`. Feature-specific validation (ACL, resolver, ACME,
    /// ECH, realm, port ranges) is performed by the respective modules.
    pub fn validate_common(&self) -> Result<()> {
        crate::mimic::validate(&self.mimic)?;
        crate::certloader::SniGuard::parse(&self.tls.sni_guard)?;
        if self.quic.sockopts.bind_interface.is_some()
            || self.quic.sockopts.fwmark.is_some()
            || self.quic.sockopts.fd_control_unix_socket.is_some()
        {
            bail!("quic.sockopts is only supported for clients");
        }
        if self.mimic.enabled && (self.listen.contains('-') || self.listen.contains(',')) {
            bail!("mimic cannot be used with a server port range");
        }
        if let Some(masquerade) = &self.masquerade {
            crate::masq::validate(masquerade)?;
        }
        if matches!(self.congestion.kind, Congestion::Bbr) {
            crate::bbr::Profile::parse(&self.congestion.bbr_profile)?;
        }
        Ok(())
    }
}

impl ClientConfig {
    pub fn normalize(&mut self) -> Result<()> {
        let realm_addr = crate::realm::parse_client_addr(&self.server)?;
        if let Some(addr) = &realm_addr {
            crate::realm::validate_client(&self.realm, addr)?;
            if self.tls.sni.is_empty() {
                self.tls.sni = addr.host.clone();
            }
            self.server_host = addr.host.clone();
            self.server_ports.clear();
            self.hop_min = None;
            self.hop_max = None;
            ensure!(
                hop_range(&self.transport.udp)?.is_none(),
                "port hopping is not supported with realms"
            );
        }
        if realm_addr.is_none() && self.server.contains("://") {
            let raw = self.server.trim().to_string();
            let range = uri_port_spec(&raw);
            let parsed = if range.is_some() {
                uri_with_placeholder_port(&raw)
            } else {
                raw
            };
            let uri = url::Url::parse(&parsed).context("invalid Hysteria URI")?;
            ensure!(
                matches!(uri.scheme(), "hysteria2" | "hy2") && matches!(uri.path(), "" | "/"),
                "invalid Hysteria URI"
            );
            let name = uri.host_str().context("missing server")?;
            let host = name.trim_start_matches('[').trim_end_matches(']');
            let port_spec = range
                .or_else(|| uri.port().map(|p| p.to_string()))
                .unwrap_or_else(|| "443".into());
            self.server = format_server(host, &port_spec);
            let mut auth = percent_decode_str(uri.username())
                .decode_utf8()?
                .into_owned();
            if let Some(pass) = uri.password() {
                auth.push(':');
                auth.push_str(&percent_decode_str(pass).decode_utf8()?);
            }
            if !auth.is_empty() {
                self.auth = auth;
            }
            let mut kind = None;
            let mut password = None;
            for (k, v) in uri.query_pairs() {
                match k.as_ref() {
                    "obfs" => kind = Some(v.into_owned()),
                    "obfs-password" => password = Some(v.into_owned()),
                    "sni" => self.tls.sni = v.into_owned(),
                    "insecure" => {
                        // Match Go's strconv.ParseBool (upstream accepts all of these).
                        self.tls.insecure = match v.to_ascii_lowercase().as_str() {
                            "1" | "t" | "true" => true,
                            "0" | "f" | "false" => false,
                            _ => bail!("invalid insecure value"),
                        }
                    }
                    "pinSHA256" => self.tls.pin_sha256 = v.into_owned(),
                    "ech" => self.tls.ech = v.into_owned(),
                    _ => bail!("unsupported Hysteria URI parameter"),
                }
            }
            if let Some(kind) = kind {
                let kind = kind.trim().to_ascii_lowercase();
                match kind.as_str() {
                    // Upstream treats an empty obfs type as plain and does not
                    // require obfs-password for plain obfuscation.
                    "" | "plain" => {
                        self.obfs = Some(Obfs {
                            kind: "plain".into(),
                            salamander: None,
                            gecko: None,
                        });
                    }
                    "salamander" | "gecko" => {
                        let password = password.context("missing obfs-password")?;
                        self.obfs = Some(match kind.as_str() {
                            "salamander" => Obfs {
                                kind,
                                salamander: Some(Salamander { password }),
                                gecko: None,
                            },
                            _ => Obfs {
                                kind,
                                salamander: None,
                                gecko: Some(Gecko {
                                    password,
                                    min_packet_size: None,
                                    max_packet_size: None,
                                }),
                            },
                        });
                    }
                    _ => bail!("unsupported obfs type"),
                }
            } else if password.is_some() {
                bail!("missing obfs type");
            }
        }
        if let Some(obfs) = &self.obfs {
            obfs.validate()?;
        }
        if realm_addr.is_none() {
            let (host, port_spec) = split_server(&self.server, Some(443))?;
            let ports = parse_ports(&port_spec)?;
            self.server = format_server(&host, &port_spec);
            self.server_host = host.clone();
            self.server_ports = ports;
            if self.tls.sni.is_empty() {
                self.tls.sni = host;
            }
        }
        ensure!(
            !self.auth.is_empty()
                && self.auth.trim() == self.auth
                && http::HeaderValue::from_bytes(self.auth.as_bytes()).is_ok(),
            "invalid auth"
        );
        ensure!(
            self.tls.client_certificate.is_some() == self.tls.client_key.is_some(),
            "clientCertificate and clientKey must be paired"
        );
        if !self.tls.ech.is_empty() {
            parse_ech(&self.tls.ech)?;
        }
        ensure!(
            matches!(self.transport.kind.as_str(), "" | "udp"),
            "unsupported transport type"
        );
        if realm_addr.is_none() {
            let hop = hop_range(&self.transport.udp)?;
            if self.server_ports.len() > 1 {
                let (min, max) = hop.unwrap_or((Duration::from_secs(30), Duration::from_secs(30)));
                self.hop_min = Some(min);
                self.hop_max = Some(max);
            } else {
                self.hop_min = None;
                self.hop_max = None;
            }
        }
        if let Some(s) = &self.socks5 {
            s.validate(true)?;
            listen_addr(&s.listen)?;
        }
        if let Some(h) = &self.http {
            h.validate(false)?;
            listen_addr(&h.listen)?;
        }
        for f in self.tcp_forwarding.iter().chain(&self.udp_forwarding) {
            listen_addr(&f.listen)?;
            host_port(&f.remote, None)?;
            seconds(f.timeout.as_deref(), 60, 1, 86400)?;
        }
        if let Some(t) = &self.tcp_tproxy {
            ensure_linux("tcpTProxy")?;
            listen_addr(&t.listen)?;
        }
        if let Some(t) = &self.udp_tproxy {
            ensure_linux("udpTProxy")?;
            listen_addr(&t.listen)?;
            seconds(t.timeout.as_deref(), 60, 1, 86400)?;
        }
        if let Some(t) = &self.tcp_redirect {
            ensure_linux("tcpRedirect")?;
            listen_addr(&t.listen)?;
        }
        crate::transparent::validate(self)?;
        if let Some(tun) = &self.tun {
            crate::tun::validate_config(tun)?;
        }
        crate::sockopts::validate(&self.quic.sockopts)?;
        crate::mimic::validate(&self.mimic)?;
        self.congestion.bbr_profile = match self.congestion.kind {
            Congestion::Bbr => crate::bbr::Profile::parse(&self.congestion.bbr_profile)?
                .as_str()
                .to_owned(),
            Congestion::Reno => String::new(),
        };
        if self.mimic.enabled && self.server_ports.len() > 1 {
            bail!("mimic cannot be used with port hopping");
        }
        if self.mimic.enabled && realm_addr.is_some() {
            bail!("mimic cannot be used with realms");
        }
        Ok(())
    }

    pub fn share_uri(&self) -> Result<String> {
        use base64::Engine;
        let mut c = self.clone();
        c.normalize()?;
        ensure!(
            crate::realm::parse_client_addr(&c.server)?.is_none(),
            "realm profiles cannot be shared as hysteria2:// URIs"
        );
        let secret = utf8_percent_encode(&c.auth, NON_ALPHANUMERIC);
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.append_pair("sni", &c.tls.sni);
        if c.tls.insecure {
            q.append_pair("insecure", "1");
        }
        if !c.tls.pin_sha256.is_empty() {
            q.append_pair("pinSHA256", &c.tls.pin_sha256);
        }
        if !c.tls.ech.is_empty() {
            let bytes = parse_ech(&c.tls.ech)?;
            q.append_pair(
                "ech",
                &base64::engine::general_purpose::STANDARD.encode(bytes),
            );
        }
        if let Some(obfs) = &c.obfs {
            match obfs.kind.as_str() {
                "salamander" | "gecko" => {
                    q.append_pair("obfs", &obfs.kind);
                    if let Some(password) = obfs.password() {
                        q.append_pair("obfs-password", password);
                    }
                }
                "plain" => {
                    q.append_pair("obfs", "plain");
                }
                _ => {}
            }
        }
        Ok(format!("hysteria2://{secret}@{}/?{}", c.server, q.finish()))
    }
}

#[cfg(target_os = "linux")]
fn ensure_linux(_field: &str) -> Result<()> {
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn ensure_linux(field: &str) -> Result<()> {
    bail!("{field} is only supported on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_roundtrip_ipv6_and_escaped_secrets() {
        let c = ClientConfig {
            server: "[::1]".into(),
            auth: "a:b#c %/界".into(),
            ..Default::default()
        };
        let mut d = ClientConfig {
            server: c.share_uri().unwrap(),
            ..Default::default()
        };
        d.normalize().unwrap();
        assert_eq!(d.server, "[::1]:443");
        assert_eq!(c.auth, d.auth);
    }

    #[test]
    fn reject_invalid_endpoints() {
        for addr in [
            "x:0",
            "x:99999",
            ":123",
            "bad host:1",
            "a@b:443",
            "a:12/path",
            "host:",
        ] {
            assert!(host_port(addr, Some(443)).is_err(), "{addr}");
        }
    }

    #[test]
    fn parses_port_unions_and_ranges() {
        assert_eq!(parse_ports("443").unwrap(), vec![443]);
        assert_eq!(
            parse_ports("20000-20002").unwrap(),
            vec![20000, 20001, 20002]
        );
        assert_eq!(
            parse_ports("443,8443-8444,443").unwrap(),
            vec![443, 8443, 8444]
        );
        for invalid in ["", "0", "5-4", "65536", "1-2-3", "x", "443,"] {
            assert!(parse_ports(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn port_hopping_profile_and_share_roundtrip() {
        let mut c = ClientConfig {
            server: "example.com:20000-20002".into(),
            auth: "secret".into(),
            transport: Transport {
                kind: "udp".into(),
                udp: TransportUdp {
                    hop_interval: Some("7s".into()),
                    ..Default::default()
                },
            },
            ..Default::default()
        };
        c.normalize().unwrap();
        assert_eq!(c.server_host, "example.com");
        assert_eq!(c.server_ports, vec![20000, 20001, 20002]);
        assert_eq!(c.hop_min, Some(Duration::from_secs(7)));
        assert_eq!(c.hop_max, Some(Duration::from_secs(7)));
        assert_eq!(c.server, "example.com:20000-20002");
        assert_eq!(c.tls.sni, "example.com");

        let uri = c.share_uri().unwrap();
        assert!(
            uri.starts_with("hysteria2://secret@example.com:20000-20002/?"),
            "{uri}"
        );
        let mut d = ClientConfig {
            server: uri,
            ..Default::default()
        };
        d.normalize().unwrap();
        assert_eq!(d.server, "example.com:20000-20002");
        assert_eq!(d.server_ports, vec![20000, 20001, 20002]);
        assert_eq!(d.hop_min, Some(Duration::from_secs(30)));
    }

    #[test]
    fn share_uri_host_names_are_not_mistaken_for_uris() {
        // Upstream #1768: `hysteria2:4443` is a plain host:port, not a URI.
        for (input, host, port, auth) in [
            ("hysteria2://pw@127.0.0.1:8443/", "127.0.0.1", 8443, "pw"),
            ("hysteria2://pw@hysteria2:8443/", "hysteria2", 8443, "pw"),
            ("hy2://pw@hy2:8443/", "hy2", 8443, "pw"),
            ("hysteria2:4443", "hysteria2", 4443, "pw"),
            ("hy2:4443", "hy2", 4443, "pw"),
        ] {
            let mut c = ClientConfig {
                server: input.into(),
                auth: "pw".into(),
                ..Default::default()
            };
            c.normalize().unwrap();
            assert_eq!(c.server_host, host, "{input}");
            assert_eq!(c.server_ports, vec![port], "{input}");
            assert_eq!(c.auth, auth, "{input}");
        }

        // Re-normalizing an expanded URI (as mimic setup used to do) must keep
        // the same host and port.
        for input in [
            "hysteria2://pw@127.0.0.1:8443/",
            "hysteria2://pw@hysteria2:8443/",
            "hy2://pw@hy2:8443/",
        ] {
            let mut c = ClientConfig {
                server: input.into(),
                auth: "pw".into(),
                ..Default::default()
            };
            c.normalize().unwrap();
            let first = (c.server_host.clone(), c.server_ports.clone());
            c.normalize().unwrap();
            assert_eq!(
                (c.server_host.clone(), c.server_ports.clone()),
                first,
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_invalid_hop_intervals() {
        let base = |udp: TransportUdp| ClientConfig {
            server: "example.com:20000-20001".into(),
            auth: "secret".into(),
            transport: Transport {
                kind: "udp".into(),
                udp,
            },
            ..Default::default()
        };
        for udp in [
            TransportUdp {
                hop_interval: Some("4s".into()),
                ..Default::default()
            },
            TransportUdp {
                hop_interval: Some("30s".into()),
                min_hop_interval: Some("10s".into()),
                ..Default::default()
            },
            TransportUdp {
                min_hop_interval: Some("10s".into()),
                ..Default::default()
            },
            TransportUdp {
                min_hop_interval: Some("20s".into()),
                max_hop_interval: Some("10s".into()),
                ..Default::default()
            },
        ] {
            assert!(base(udp).normalize().is_err());
        }
        let mut c = base(TransportUdp {
            min_hop_interval: Some("5s".into()),
            max_hop_interval: Some("9s".into()),
            ..Default::default()
        });
        c.normalize().unwrap();
        assert_eq!(c.hop_min, Some(Duration::from_secs(5)));
        assert_eq!(c.hop_max, Some(Duration::from_secs(9)));
    }

    #[test]
    fn gecko_profile_and_share_uri() {
        let c: ClientConfig = serde_yaml_ng::from_str(
            "server: example.com:443\nauth: secret\nobfs:\n  type: gecko\n  gecko:\n    password: g3cko-pass\n    minPacketSize: 600\n    maxPacketSize: 1400\n",
        )
        .unwrap();
        c.obfs.as_ref().unwrap().validate().unwrap();
        let uri = c.share_uri().unwrap();
        assert!(
            uri.contains("obfs=gecko") && uri.contains("obfs-password=g3cko-pass"),
            "{uri}"
        );
        let mut d = ClientConfig {
            server: uri,
            ..Default::default()
        };
        d.normalize().unwrap();
        let gecko = d.obfs.as_ref().unwrap().gecko.as_ref().unwrap();
        assert_eq!(gecko.password, "g3cko-pass");
        assert!(gecko.min_packet_size.is_none());

        for yaml in [
            "obfs: {type: gecko, gecko: {password: abc}}",
            "obfs: {type: gecko, gecko: {password: g3cko, minPacketSize: 900, maxPacketSize: 800}}",
            "obfs: {type: gecko, gecko: {password: g3cko, maxPacketSize: 4096}}",
            "obfs: {type: salamander, gecko: {password: g3cko}}",
            "obfs: {type: unknown}",
        ] {
            let cfg: std::result::Result<ClientConfig, _> =
                serde_yaml_ng::from_str(&format!("server: example.com\nauth: secret\n{yaml}\n"));
            if let Ok(mut cfg) = cfg {
                assert!(cfg.normalize().is_err(), "{yaml}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transparent_proxy_fields_match_upstream_names() {
        let c: ClientConfig = serde_yaml_ng::from_str(
            "server: example.com:443\nauth: secret\ntcpTProxy: {listen: ':2500'}\nudpTProxy: {listen: ':2500', timeout: 30s}\ntcpRedirect: {listen: '127.0.0.1:2501'}\n",
        )
        .unwrap();
        assert!(c.tcp_tproxy.is_some());
        assert!(c.udp_tproxy.is_some());
        assert!(c.tcp_redirect.is_some());
        let mut c = c;
        c.normalize().unwrap();
        assert!(c.tcp_tproxy.is_some() && c.udp_tproxy.is_some() && c.tcp_redirect.is_some());
        // Upstream spelling is case-sensitive; the common wrong spelling must fail.
        assert!(
            serde_yaml_ng::from_str::<ClientConfig>(
                "server: example.com:443\nauth: secret\ntcpTproxy: {listen: ':2500'}\n"
            )
            .is_err()
        );
    }

    #[test]
    fn ipv6_uri_with_port_range_roundtrips() {
        let c = ClientConfig {
            server: "hy2://secret@[2001:db8::1]:20000-20001/?sni=example.com".into(),
            ..Default::default()
        };
        let uri = c.share_uri().unwrap();
        assert!(
            uri.starts_with("hysteria2://secret@[2001:db8::1]:20000-20001/?"),
            "{uri}"
        );
        let mut d = ClientConfig {
            server: uri,
            ..Default::default()
        };
        d.normalize().unwrap();
        assert_eq!(d.server, "[2001:db8::1]:20000-20001");
        assert_eq!(d.server_host, "2001:db8::1");
        assert_eq!(d.server_ports, vec![20000, 20001]);
    }

    #[test]
    fn ech_config_list_is_validated() {
        let list = "AD7+DQA6ugAgACD5Zcsbbcro+3UORI3KXeesU55NhyuU9xRqZmEc3BuiMQAEAAEAAQALZXhhbXBsZS5jb20AAA==";
        let bytes = parse_ech(list).unwrap();
        assert!(!bytes.is_empty());
        assert!(parse_ech("not-base64").is_err());
        assert!(parse_ech("AAAA").is_err());

        let dir = tempfile::tempdir().unwrap();
        let wrapped = list
            .as_bytes()
            .chunks(24)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let b64_file = dir.path().join("ech.b64");
        fs::write(&b64_file, format!("{wrapped}\n")).unwrap();
        assert_eq!(parse_ech(b64_file.to_str().unwrap()).unwrap(), bytes);

        // Official `hysteria ech` output contains ECH KEYS and ECH CONFIGS PEM blocks.
        let pem = dir.path().join("ech.pem");
        fs::write(
            &pem,
            format!(
                "-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----\n-----BEGIN ECH CONFIGS-----\n{wrapped}\n-----END ECH CONFIGS-----\n"
            ),
        )
        .unwrap();
        assert_eq!(parse_ech(pem.to_str().unwrap()).unwrap(), bytes);
        fs::write(
            &pem,
            "-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----\n",
        )
        .unwrap();
        assert!(parse_ech(pem.to_str().unwrap()).is_err());
    }
}
