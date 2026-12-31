//! Realm configuration validation and normalized runtime settings.

use std::{net::SocketAddr, time::Duration};

use anyhow::{Result, anyhow, ensure};

use crate::config::Realm;

use super::{addr::Addr, socket::AddrFamily, stun};

/// Upstream default STUN servers (used when neither the URI `stun` parameter
/// nor `realm.stunServers` is set).
pub const DEFAULT_STUN_SERVERS: [&str; 3] = [
    "stun.nextcloud.com:3478",
    "stun.sip.us:3478",
    "global.stun.twilio.com:3478",
];

pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PORT_MAP_LIFETIME: Duration = Duration::from_secs(10 * 60);

const MIN_DURATION: Duration = Duration::from_millis(1);
const MAX_STUN_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_PUNCH_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3600);
const MAX_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_PORT_MAP_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Normalized gateway port mapping settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMapSettings {
    pub timeout: Duration,
    pub lifetime: Duration,
}

/// Normalized realm settings shared by the client and server runtimes.
#[derive(Debug, Clone)]
pub struct RealmSettings {
    pub family: AddrFamily,
    pub stun_servers: Vec<String>,
    pub stun_timeout: Duration,
    pub punch_timeout: Duration,
    /// Explicit heartbeat interval (server only). `None` derives it from the
    /// session TTL reported by the rendezvous server.
    pub heartbeat_interval: Option<Duration>,
    pub insecure: bool,
    /// Present only when `realm.portMapping.enabled` is true.
    pub port_mapping: Option<PortMapSettings>,
}

impl RealmSettings {
    pub fn stun_config(&self) -> stun::StunConfig {
        stun::StunConfig {
            servers: self.stun_servers.clone(),
            timeout: self.stun_timeout,
            family: self.family,
        }
    }
}

/// Parse a realm URI from a client `server` value.
///
/// Returns `Ok(None)` for non-realm addresses, `Ok(Some(addr))` for valid realm
/// URIs, and an error when the value starts with `realm:`/`realm+http:` but is
/// malformed (mirrors upstream `parseRealmAddr`).
pub fn parse_client_addr(server: &str) -> Result<Option<Addr>> {
    super::addr::parse_optional(server).map_err(|e| anyhow!(e))
}

/// Parse a realm URI from a server `listen` value.
pub fn parse_server_addr(listen: &str) -> Result<Option<Addr>> {
    super::addr::parse_optional(listen).map_err(|e| anyhow!(e))
}

/// Validate client realm configuration against a parsed realm URI.
pub fn validate_client(realm: &Realm, addr: &Addr) -> Result<()> {
    client_settings(realm, addr).map(|_| ())
}

/// Validate server realm configuration against a parsed realm URI.
pub fn validate_server(realm: &Realm, addr: &Addr) -> Result<()> {
    server_settings(realm, addr).map(|_| ())
}

/// Validate and normalize client realm settings.
pub fn client_settings(realm: &Realm, addr: &Addr) -> Result<RealmSettings> {
    parse_settings(realm, addr, false)
}

/// Validate and normalize server realm settings.
pub fn server_settings(realm: &Realm, addr: &Addr) -> Result<RealmSettings> {
    parse_settings(realm, addr, true)
}

fn parse_settings(realm: &Realm, addr: &Addr, server: bool) -> Result<RealmSettings> {
    let family = AddrFamily::parse(&realm.ip_mode).map_err(|e| anyhow!("realm.ipMode: {e}"))?;

    let from_addr: Vec<String> = addr
        .param_values("stun")
        .into_iter()
        .map(str::to_string)
        .collect();
    let stun_servers = if !from_addr.is_empty() {
        from_addr
    } else if !realm.stun_servers.is_empty() {
        realm.stun_servers.clone()
    } else {
        DEFAULT_STUN_SERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    for server_spec in &stun_servers {
        stun::split_stun_server(server_spec)
            .map_err(|e| anyhow!("realm.stunServers: {server_spec:?}: {e}"))?;
    }

    let stun_timeout = parse_duration_field(
        realm.stun_timeout.as_deref(),
        "realm.stunTimeout",
        DEFAULT_STUN_TIMEOUT,
        MIN_DURATION,
        MAX_STUN_TIMEOUT,
    )?;
    let punch_timeout = parse_duration_field(
        realm.punch_timeout.as_deref(),
        "realm.punchTimeout",
        DEFAULT_PUNCH_TIMEOUT,
        MIN_DURATION,
        MAX_PUNCH_TIMEOUT,
    )?;
    let heartbeat_interval = match realm.heartbeat_interval.as_deref() {
        None => None,
        Some(raw) => {
            let parsed = humantime::parse_duration(raw)
                .map_err(|e| anyhow!("realm.heartbeatInterval: {e}"))?;
            if parsed.is_zero() {
                None
            } else {
                ensure!(
                    (MIN_DURATION..=MAX_HEARTBEAT_INTERVAL).contains(&parsed),
                    "realm.heartbeatInterval must be between 1ms and 3600s"
                );
                Some(parsed)
            }
        }
    };

    let map_timeout = parse_duration_field(
        realm.port_mapping.timeout.as_deref(),
        "realm.portMapping.timeout",
        DEFAULT_PORT_MAP_TIMEOUT,
        MIN_DURATION,
        MAX_PORT_MAP_TIMEOUT,
    )?;
    let map_lifetime = parse_duration_field(
        realm.port_mapping.lifetime.as_deref(),
        "realm.portMapping.lifetime",
        DEFAULT_PORT_MAP_LIFETIME,
        MIN_DURATION,
        MAX_PORT_MAP_LIFETIME,
    )?;
    let port_mapping = realm.port_mapping.enabled.then_some(PortMapSettings {
        timeout: map_timeout,
        lifetime: map_lifetime,
    });

    let _ = server;
    Ok(RealmSettings {
        family,
        stun_servers,
        stun_timeout,
        punch_timeout,
        heartbeat_interval,
        insecure: realm.insecure,
        port_mapping,
    })
}

fn parse_duration_field(
    raw: Option<&str>,
    field: &str,
    default: Duration,
    min: Duration,
    max: Duration,
) -> Result<Duration> {
    let Some(raw) = raw else {
        return Ok(default);
    };
    let parsed = humantime::parse_duration(raw).map_err(|e| anyhow!("{field}: {e}"))?;
    if parsed.is_zero() {
        return Ok(default);
    }
    ensure!(
        (min..=max).contains(&parsed),
        "{field} must be between {min:?} and {max:?}"
    );
    Ok(parsed)
}

pub(crate) fn addr_strings(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

pub(crate) fn parse_addr_ports(addrs: &[String]) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        let addr: SocketAddr = raw
            .parse()
            .map_err(|e| format!("invalid address {raw:?}: {e}"))?;
        out.push(addr);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PortMapping, Realm};

    fn addr(raw: &str) -> Addr {
        super::super::addr::parse(raw).unwrap()
    }

    fn base_realm() -> Realm {
        Realm {
            ip_mode: "v4".into(),
            ..Default::default()
        }
    }

    #[test]
    fn defaults_are_normalized() {
        let a = addr("realm://token@example.com/realm");
        let settings = client_settings(&base_realm(), &a).unwrap();
        assert_eq!(settings.family, AddrFamily::V4);
        assert_eq!(
            settings.stun_servers,
            DEFAULT_STUN_SERVERS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(settings.stun_timeout, DEFAULT_STUN_TIMEOUT);
        assert_eq!(settings.punch_timeout, DEFAULT_PUNCH_TIMEOUT);
        assert_eq!(settings.heartbeat_interval, None);
        assert!(!settings.insecure);
        assert!(settings.port_mapping.is_none());
    }

    #[test]
    fn uri_stun_param_overrides_config() {
        let a = addr("realm+http://token@example.com/realm?stun=127.0.0.1:1&stun=127.0.0.1:2");
        let mut realm = base_realm();
        realm.stun_servers = vec!["stun.example.com:3478".into()];
        let settings = client_settings(&realm, &a).unwrap();
        assert_eq!(settings.stun_servers, vec!["127.0.0.1:1", "127.0.0.1:2"]);

        let a = addr("realm+http://token@example.com/realm");
        let settings = client_settings(&realm, &a).unwrap();
        assert_eq!(settings.stun_servers, vec!["stun.example.com:3478"]);
    }

    #[test]
    fn parses_durations_and_port_mapping() {
        let a = addr("realm://token@example.com/realm");
        let realm = Realm {
            stun_timeout: Some("6s".into()),
            punch_timeout: Some("12s".into()),
            heartbeat_interval: Some("25s".into()),
            insecure: true,
            ip_mode: "v6".into(),
            port_mapping: PortMapping {
                enabled: true,
                timeout: Some("3s".into()),
                lifetime: Some("2h".into()),
            },
            ..Default::default()
        };
        let settings = server_settings(&realm, &a).unwrap();
        assert_eq!(settings.stun_timeout, Duration::from_secs(6));
        assert_eq!(settings.punch_timeout, Duration::from_secs(12));
        assert_eq!(settings.heartbeat_interval, Some(Duration::from_secs(25)));
        assert!(settings.insecure);
        assert_eq!(settings.family, AddrFamily::V6);
        assert_eq!(
            settings.port_mapping,
            Some(PortMapSettings {
                timeout: Duration::from_secs(3),
                lifetime: Duration::from_secs(2 * 60 * 60),
            })
        );
    }

    #[test]
    fn zero_durations_use_defaults() {
        let a = addr("realm://token@example.com/realm");
        let realm = Realm {
            stun_timeout: Some("0s".into()),
            punch_timeout: Some("0s".into()),
            heartbeat_interval: Some("0s".into()),
            ..base_realm()
        };
        let settings = client_settings(&realm, &a).unwrap();
        assert_eq!(settings.stun_timeout, DEFAULT_STUN_TIMEOUT);
        assert_eq!(settings.punch_timeout, DEFAULT_PUNCH_TIMEOUT);
        assert_eq!(settings.heartbeat_interval, None);
    }

    #[test]
    fn rejects_invalid_fields() {
        let a = addr("realm://token@example.com/realm");
        let cases = [
            Realm {
                ip_mode: "ipv4".into(),
                ..Default::default()
            },
            Realm {
                stun_servers: vec!["".into()],
                ..Default::default()
            },
            Realm {
                stun_servers: vec!["host:99999".into()],
                ..Default::default()
            },
            Realm {
                stun_timeout: Some("nope".into()),
                ..Default::default()
            },
            Realm {
                stun_timeout: Some("100us".into()),
                ..Default::default()
            },
            Realm {
                punch_timeout: Some("601s".into()),
                ..Default::default()
            },
            Realm {
                heartbeat_interval: Some("-1s".into()),
                ..Default::default()
            },
            Realm {
                port_mapping: PortMapping {
                    enabled: true,
                    timeout: Some("0.000000001s".into()),
                    lifetime: None,
                },
                ..Default::default()
            },
        ];
        for realm in cases {
            assert!(
                client_settings(&realm, &a).is_err(),
                "invalid realm config accepted"
            );
        }
    }

    #[test]
    fn parses_address_lists() {
        let addrs = addr_strings(&[
            "203.0.113.10:4433".parse().unwrap(),
            "[2001:db8::1]:4433".parse().unwrap(),
        ]);
        assert_eq!(addrs, vec!["203.0.113.10:4433", "[2001:db8::1]:4433"]);
        let parsed = parse_addr_ports(&addrs).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parse_addr_ports(&["nope".into()]).is_err());
    }
}
