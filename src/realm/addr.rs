//! Parsing of Hysteria Realms rendezvous addresses.
//!
//! Supported forms:
//! - `realm://token@host[:port]/realmID[?lport=N&stun=host:port...]`
//! - `realm+http://token@host[:port]/realmID[?lport=N&stun=host:port...]`
//!
//! `realm` contacts the rendezvous server over HTTPS (default port 443) and
//! `realm+http` over plain HTTP (default port 80).

use std::fmt;
use std::net::Ipv6Addr;

use percent_encoding::percent_decode_str;

pub const SCHEME_HTTPS: &str = "realm";
pub const SCHEME_HTTP: &str = "realm+http";

const DEFAULT_HTTPS_PORT: &str = "443";
const DEFAULT_HTTP_PORT: &str = "80";

/// Errors produced while parsing a realm address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrError {
    /// The URI scheme is neither `realm` nor `realm+http`.
    InvalidScheme,
    /// The URI is a realm address but malformed.
    InvalidAddr(String),
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScheme => f.write_str("invalid realm address scheme"),
            Self::InvalidAddr(msg) => write!(f, "invalid realm address: {msg}"),
        }
    }
}

impl std::error::Error for AddrError {}

/// A parsed Hysteria Realms rendezvous address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    /// Original URI scheme: `realm` or `realm+http`.
    pub scheme: String,
    /// HTTP scheme used to contact the rendezvous server: `https` or `http`.
    pub rendezvous_scheme: String,
    pub token: String,
    /// Rendezvous host without IPv6 brackets.
    pub host: String,
    /// Rendezvous port as a decimal string (never empty).
    pub port: String,
    /// `host:port`, with IPv6 hosts wrapped in brackets.
    pub host_port: String,
    /// Single path segment identifying the realm.
    pub realm_id: String,
    /// Requested local UDP source port from `?lport=`; 0 means unset.
    pub local_port: u16,
    /// Decoded query parameters in order of appearance.
    pub params: Vec<(String, String)>,
}

impl Addr {
    /// Base URL for the rendezvous server, without trailing slash.
    pub fn base_url(&self) -> String {
        format!("{}://{}", self.rendezvous_scheme, self.host_port)
    }

    /// All values for a query parameter, in order.
    pub fn param_values(&self, key: &str) -> Vec<&str> {
        self.params
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// First value for a query parameter, if present.
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a `realm://` or `realm+http://` address.
pub fn parse(raw: &str) -> Result<Addr, AddrError> {
    let u = url::Url::parse(raw).map_err(|e| AddrError::InvalidAddr(e.to_string()))?;
    let (rendezvous_scheme, default_port) = match u.scheme() {
        SCHEME_HTTPS => ("https", DEFAULT_HTTPS_PORT),
        SCHEME_HTTP => ("http", DEFAULT_HTTP_PORT),
        _ => return Err(AddrError::InvalidScheme),
    };

    // `realm:token@host/realm` (opaque, no `//`) has no host.
    let host_raw = u
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AddrError::InvalidAddr("rendezvous host is required".into()))?;

    // Go treats `u.User == nil` and an empty userinfo string as a missing token.
    let mut userinfo = u.username().to_string();
    if let Some(password) = u.password() {
        userinfo.push(':');
        userinfo.push_str(password);
    }
    let token = percent_decode_str(&userinfo)
        .decode_utf8()
        .map_err(|_| AddrError::InvalidAddr("realm token is not valid UTF-8".into()))?
        .into_owned();
    if token.is_empty() {
        return Err(AddrError::InvalidAddr("realm token is required".into()));
    }

    if u.fragment().is_some_and(|f| !f.is_empty()) {
        return Err(AddrError::InvalidAddr("fragment is not supported".into()));
    }

    let realm_id = parse_realm_id(&u)?;

    let host = parse_host(host_raw)?;
    let port = match u.port() {
        Some(0) => return Err(AddrError::InvalidAddr("invalid rendezvous port".into())),
        Some(p) => p.to_string(),
        None => default_port.to_string(),
    };
    let host_port = format_host_port(&host, &port);

    let mut params = Vec::new();
    for (k, v) in u.query_pairs() {
        params.push((k.into_owned(), v.into_owned()));
    }
    let local_port = parse_local_port(&params)?;

    Ok(Addr {
        scheme: u.scheme().to_string(),
        rendezvous_scheme: rendezvous_scheme.to_string(),
        token,
        host,
        port,
        host_port,
        realm_id,
        local_port,
        params,
    })
}

/// Parse a server/listen address that may be a realm URI.
///
/// Mirrors upstream `parseRealmAddr`: returns `Ok(None)` when the input is not
/// a realm URI at all (including other URI schemes), `Ok(Some(addr))` for a
/// valid realm URI, and `Err` when the input starts with a realm scheme but is
/// malformed. This lets callers fall back to regular `host:port` parsing.
pub fn parse_optional(raw: &str) -> Result<Option<Addr>, AddrError> {
    match parse(raw) {
        Ok(addr) => Ok(Some(addr)),
        Err(AddrError::InvalidScheme) => Ok(None),
        Err(err) => {
            if raw.starts_with("realm:") || raw.starts_with("realm+http:") {
                Err(err)
            } else {
                Ok(None)
            }
        }
    }
}

fn parse_realm_id(u: &url::Url) -> Result<String, AddrError> {
    let path = u.path();
    if path.is_empty() || path == "/" {
        return Err(AddrError::InvalidAddr("realm id is required".into()));
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if trimmed.is_empty() || trimmed.contains('/') {
        return Err(AddrError::InvalidAddr(
            "realm id must be a single path segment".into(),
        ));
    }
    let realm_id = percent_decode_str(trimmed)
        .decode_utf8()
        .map_err(|_| AddrError::InvalidAddr("realm id must be a single path segment".into()))?
        .into_owned();
    if realm_id.is_empty() || realm_id.contains('/') {
        return Err(AddrError::InvalidAddr(
            "realm id must be a single path segment".into(),
        ));
    }
    Ok(realm_id)
}

fn parse_host(raw: &str) -> Result<String, AddrError> {
    let host = if let Some(rest) = raw.strip_prefix('[') {
        let inner = rest
            .strip_suffix(']')
            .ok_or_else(|| AddrError::InvalidAddr("invalid rendezvous host".into()))?;
        inner
            .parse::<Ipv6Addr>()
            .map_err(|_| AddrError::InvalidAddr("invalid rendezvous host".into()))?;
        inner.to_string()
    } else {
        if raw.contains(['[', ']', ':', '/', '@', '?', '#', '%']) {
            return Err(AddrError::InvalidAddr("invalid rendezvous host".into()));
        }
        let valid = !raw.is_empty()
            && raw.len() <= 253
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid {
            return Err(AddrError::InvalidAddr("invalid rendezvous host".into()));
        }
        raw.to_string()
    };
    if host.is_empty() {
        return Err(AddrError::InvalidAddr("rendezvous host is required".into()));
    }
    Ok(host)
}

fn format_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_local_port(params: &[(String, String)]) -> Result<u16, AddrError> {
    let values: Vec<&str> = params
        .iter()
        .filter(|(k, _)| k == "lport")
        .map(|(_, v)| v.as_str())
        .collect();
    match values.as_slice() {
        [] => Ok(0),
        [value] => {
            let port: u32 = value.parse().map_err(|_| {
                AddrError::InvalidAddr("lport must be an integer in 1-65535".into())
            })?;
            if !(1..=65535).contains(&port) {
                return Err(AddrError::InvalidAddr(
                    "lport must be an integer in 1-65535".into(),
                ));
            }
            Ok(port as u16)
        }
        _ => Err(AddrError::InvalidAddr(
            "lport must be specified at most once".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_default_port() {
        let addr = parse("realm://secret@example.com/my-realm?stun=stun.example.com:3478")
            .expect("valid realm address");
        assert_eq!(addr.scheme, "realm");
        assert_eq!(addr.rendezvous_scheme, "https");
        assert_eq!(addr.host, "example.com");
        assert_eq!(addr.port, "443");
        assert_eq!(addr.host_port, "example.com:443");
        assert_eq!(addr.token, "secret");
        assert_eq!(addr.realm_id, "my-realm");
        assert_eq!(addr.param("stun"), Some("stun.example.com:3478"));
        assert_eq!(addr.base_url(), "https://example.com:443");
        assert_eq!(addr.local_port, 0);
    }

    #[test]
    fn parses_http_default_port() {
        let addr = parse("realm+http://secret@example.com/my-realm").unwrap();
        assert_eq!(addr.rendezvous_scheme, "http");
        assert_eq!(addr.port, "80");
        assert_eq!(addr.host_port, "example.com:80");
        assert_eq!(addr.base_url(), "http://example.com:80");
    }

    #[test]
    fn parses_explicit_ipv6_port() {
        let addr = parse("realm://s3cr3t@[2001:db8::1]:8443/realm").unwrap();
        assert_eq!(addr.host, "2001:db8::1");
        assert_eq!(addr.port, "8443");
        assert_eq!(addr.host_port, "[2001:db8::1]:8443");
        assert_eq!(addr.base_url(), "https://[2001:db8::1]:8443");
    }

    #[test]
    fn parses_escaped_token_and_realm() {
        let addr = parse("realm://token%3Avalue@example.com/realm%20id").unwrap();
        assert_eq!(addr.token, "token:value");
        assert_eq!(addr.realm_id, "realm id");
    }

    #[test]
    fn parses_local_port_and_repeated_stun() {
        let addr = parse(
            "realm+http://token@example.com/realm?lport=4433&stun=a.example.com:3478&stun=b.example.com",
        )
        .unwrap();
        assert_eq!(addr.local_port, 4433);
        assert_eq!(
            addr.param_values("stun"),
            vec!["a.example.com:3478", "b.example.com"]
        );
    }

    #[test]
    fn rejects_invalid_addresses() {
        let cases: &[(&str, AddrError)] = &[
            (
                "hysteria2://secret@example.com/realm",
                AddrError::InvalidScheme,
            ),
            (
                "realm://example.com/realm",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@/realm",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm/extra",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm%2Fextra",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com:70000/realm",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm#frag",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm?lport=abc",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm?lport=0",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm?lport=65536",
                AddrError::InvalidAddr(String::new()),
            ),
            (
                "realm://secret@example.com/realm?lport=1234&lport=2345",
                AddrError::InvalidAddr(String::new()),
            ),
        ];
        for (raw, expected) in cases {
            let err = parse(raw).expect_err(raw);
            match expected {
                AddrError::InvalidScheme => assert_eq!(err, AddrError::InvalidScheme, "{raw}"),
                AddrError::InvalidAddr(_) => {
                    assert!(matches!(err, AddrError::InvalidAddr(_)), "{raw}: {err}")
                }
            }
        }
    }

    #[test]
    fn parse_optional_only_claims_realm_prefixes() {
        assert!(
            parse_optional("realm+http://token@example.com/realm")
                .unwrap()
                .is_some()
        );
        assert!(parse_optional("example.com:443").unwrap().is_none());
        assert!(
            parse_optional("hysteria2://token@example.com/realm")
                .unwrap()
                .is_none()
        );
        assert!(parse_optional("realm://example.com/realm").is_err());
        assert!(parse_optional("realm+http://example.com/realm").is_err());
    }
}
