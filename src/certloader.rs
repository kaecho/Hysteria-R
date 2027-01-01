//! Static certificate loading with hot reload and SNI guard.
//!
//! Upstream Hysteria reloads `tls.cert`/`tls.key` when their modification
//! times change and can reject ClientHellos whose SNI does not match the
//! certificate (`tls.sniGuard`). This module provides both behaviours for the
//! rustls server configuration. ACME certificates can be wrapped with the same
//! SNI guard through [`guard_resolver`].

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::SystemTime,
};

use anyhow::{Context, Result, bail, ensure};
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

use crate::config::ServerTls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniGuard {
    Disable,
    DnsSan,
    Strict,
}

impl SniGuard {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "dns-san" | "dnssan" => Ok(Self::DnsSan),
            "disable" | "off" => Ok(Self::Disable),
            "strict" => Ok(Self::Strict),
            other => bail!(
                "tls.sniGuard: unsupported value {other:?} (expected disable, dns-san or strict)"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::DnsSan => "dns-san",
            Self::Strict => "strict",
        }
    }
}

struct Names {
    dns: Vec<String>,
    ips: Vec<IpAddr>,
}

impl Names {
    fn from_cert(cert: &CertificateDer<'_>) -> Result<Self> {
        let (_, parsed) = parse_x509_certificate(cert.as_ref())
            .map_err(|e| anyhow::anyhow!("invalid certificate: {e}"))?;
        let mut dns = Vec::new();
        let mut ips = Vec::new();
        for ext in parsed.extensions() {
            if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
                ext.parsed_extension()
            {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(name) => dns.push(name.to_ascii_lowercase()),
                        GeneralName::IPAddress(bytes) => {
                            if bytes.len() == 4 {
                                ips.push(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]));
                            } else if bytes.len() == 16 {
                                let mut raw = [0u8; 16];
                                raw.copy_from_slice(bytes);
                                ips.push(IpAddr::from(raw));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(Self { dns, ips })
    }

    fn matches(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            if self.ips.contains(&ip) {
                return true;
            }
            // An IPv4-mapped IPv6 literal may be matched by an IPv4 SAN.
            if let IpAddr::V6(v6) = ip
                && let Some(v4) = v6.to_ipv4_mapped()
                && self.ips.contains(&IpAddr::V4(v4))
            {
                return true;
            }
        }
        self.dns.iter().any(|pattern| dns_matches(&host, pattern))
    }
}

fn dns_matches(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Wildcards match exactly one left-most label (RFC 6125).
        let suffix = format!(".{suffix}");
        return host
            .strip_suffix(&suffix)
            .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.'));
    }
    host == pattern
}

fn check_guard(guard: SniGuard, names: &Names, sni: Option<&str>) -> Result<()> {
    match guard {
        SniGuard::Disable => Ok(()),
        SniGuard::DnsSan => {
            if names.dns.is_empty() {
                // Upstream SNIGuardDNSSAN allows certificates without DNS SANs
                // (for example IP-only certificates).
                return Ok(());
            }
            check_strict(names, sni)
        }
        SniGuard::Strict => check_strict(names, sni),
    }
}

fn check_strict(names: &Names, sni: Option<&str>) -> Result<()> {
    let Some(sni) = sni else {
        // Upstream falls back to the connection's local IP when SNI is absent.
        // rustls does not expose the local address to certificate resolvers, so
        // reject SNI-less connections when a guard is explicitly enabled.
        bail!("sni guard: missing SNI");
    };
    ensure!(
        names.matches(sni),
        "sni guard: certificate does not cover {sni:?}"
    );
    Ok(())
}

/// Wrap any certificate resolver with an SNI guard. Used for ACME as well as
/// static certificates.
#[derive(Debug)]
pub struct GuardedResolver {
    inner: Arc<dyn ResolvesServerCert>,
    guard: SniGuard,
}

impl GuardedResolver {
    pub fn new(inner: Arc<dyn ResolvesServerCert>, guard: SniGuard) -> Self {
        Self { inner, guard }
    }
}

impl ResolvesServerCert for GuardedResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name().map(str::to_owned);
        let key = self.inner.resolve(hello)?;
        if self.guard == SniGuard::Disable {
            return Some(key);
        }
        let names = match key.end_entity_cert().and_then(|cert| {
            Names::from_cert(cert).map_err(|_| rustls::Error::General("invalid certificate".into()))
        }) {
            Ok(names) => names,
            Err(e) => {
                crate::log_warn!("sni guard error", "error" => format!("{e}"));
                return None;
            }
        };
        match check_guard(self.guard, &names, sni.as_deref()) {
            Ok(()) => Some(key),
            Err(e) => {
                crate::log_warn!("sni guard rejected connection", "error" => format!("{e}"));
                None
            }
        }
    }
}

pub fn guard_resolver(
    inner: Arc<dyn ResolvesServerCert>,
    guard: SniGuard,
) -> Arc<dyn ResolvesServerCert> {
    if guard == SniGuard::Disable {
        inner
    } else {
        Arc::new(GuardedResolver::new(inner, guard))
    }
}

struct Cache {
    key: Arc<CertifiedKey>,
    names: Names,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
}

/// Certificate loader that watches the cert/key files and reloads them when
/// their modification times change.
pub struct LocalCertLoader {
    cert: PathBuf,
    key: PathBuf,
    guard: SniGuard,
    cache: RwLock<Arc<Cache>>,
}

impl std::fmt::Debug for LocalCertLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCertLoader")
            .field("cert", &self.cert)
            .field("key", &self.key)
            .field("guard", &self.guard)
            .finish()
    }
}

impl LocalCertLoader {
    pub fn new(cfg: &ServerTls) -> Result<Self> {
        ensure!(
            !cfg.cert.as_os_str().is_empty() && !cfg.key.as_os_str().is_empty(),
            "tls.cert and tls.key are required"
        );
        let guard = SniGuard::parse(&cfg.sni_guard)?;
        let cache = Arc::new(load_cache(&cfg.cert, &cfg.key)?);
        Ok(Self {
            cert: cfg.cert.clone(),
            key: cfg.key.clone(),
            guard,
            cache: RwLock::new(cache),
        })
    }

    pub fn guard(&self) -> SniGuard {
        self.guard
    }

    pub fn current(&self) -> Arc<CertifiedKey> {
        self.cache.read().unwrap().key.clone()
    }

    fn refresh(&self) -> Arc<Cache> {
        let current = self.cache.read().unwrap().clone();
        let cert_mtime = std::fs::metadata(&self.cert)
            .and_then(|m| m.modified())
            .ok();
        let key_mtime = std::fs::metadata(&self.key).and_then(|m| m.modified()).ok();
        if cert_mtime.is_some()
            && key_mtime.is_some()
            && cert_mtime == current.cert_mtime
            && key_mtime == current.key_mtime
        {
            return current;
        }
        // A file may be briefly missing or partially written while rotating.
        // Keep serving the previous certificate in that case.
        match load_cache(&self.cert, &self.key) {
            Ok(cache) => {
                let cache = Arc::new(cache);
                *self.cache.write().unwrap() = cache.clone();
                cache
            }
            Err(e) => {
                crate::log_warn!(
                    "certificate reload failed; keeping previous certificate",
                    "cert" => &self.cert,
                    "key" => &self.key,
                    "error" => &e
                );
                current
            }
        }
    }
}

impl ResolvesServerCert for LocalCertLoader {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let cache = self.refresh();
        if self.guard != SniGuard::Disable
            && let Err(e) = check_guard(self.guard, &cache.names, hello.server_name())
        {
            crate::log_warn!("sni guard rejected connection", "error" => format!("{e}"));
            return None;
        }
        Some(cache.key.clone())
    }
}

fn load_cache(cert: &Path, key: &Path) -> Result<Cache> {
    let cert_mtime = std::fs::metadata(cert).and_then(|m| m.modified()).ok();
    let key_mtime = std::fs::metadata(key).and_then(|m| m.modified()).ok();
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    ensure!(
        !chain.is_empty(),
        "no PEM certificates found in {}",
        cert.display()
    );
    let private = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("reading private key {}", key.display()))?;
    let signing = any_supported_type(&private).context("unsupported private key type")?;
    let names = Names::from_cert(&chain[0])?;
    let key = CertifiedKey::new(chain, signing);
    key.keys_match()
        .context("certificate and private key do not match")?;
    Ok(Cache {
        key: Arc::new(key),
        names,
        cert_mtime,
        key_mtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dns: &[&str], ips: &[&str]) -> Names {
        Names {
            dns: dns.iter().map(|s| s.to_string()).collect(),
            ips: ips.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn wildcard_and_ip_matching() {
        let n = names(
            &["example.com", "*.example.org"],
            &["192.0.2.1", "2001:db8::1"],
        );
        assert!(n.matches("example.com"));
        assert!(n.matches("EXAMPLE.COM."));
        assert!(n.matches("a.example.org"));
        assert!(!n.matches("a.b.example.org"));
        assert!(!n.matches("example.org"));
        assert!(n.matches("192.0.2.1"));
        assert!(n.matches("2001:db8::1"));
        assert!(n.matches("::ffff:192.0.2.1"));
        assert!(!n.matches("192.0.2.2"));
    }

    #[test]
    fn guard_parsing_and_default() {
        assert_eq!(SniGuard::parse("").unwrap(), SniGuard::DnsSan);
        assert_eq!(SniGuard::parse("dns-san").unwrap(), SniGuard::DnsSan);
        assert_eq!(SniGuard::parse("disable").unwrap(), SniGuard::Disable);
        assert_eq!(SniGuard::parse("strict").unwrap(), SniGuard::Strict);
        assert!(SniGuard::parse("bogus").is_err());
    }

    #[test]
    fn hot_reload_swaps_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        let write = |host: &str| {
            let pair = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
            std::fs::write(&cert_path, pair.cert.pem()).unwrap();
            std::fs::write(&key_path, pair.signing_key.serialize_pem()).unwrap();
            pair.cert.der().clone()
        };
        let first = write("first.example");
        let cfg = ServerTls {
            cert: cert_path.clone(),
            key: key_path.clone(),
            ..Default::default()
        };
        let loader = LocalCertLoader::new(&cfg).unwrap();
        let cache = loader.refresh();
        assert_eq!(cache.key.cert[0], first);
        let second = write("second.example");
        let cache = loader.refresh();
        assert_eq!(cache.key.cert[0], second);
        assert!(cache.names.matches("second.example"));
    }

    #[test]
    fn guarded_resolver_rejects_mismatched_sni() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        let pair = rcgen::generate_simple_self_signed(vec!["good.example".into()]).unwrap();
        std::fs::write(&cert_path, pair.cert.pem()).unwrap();
        std::fs::write(&key_path, pair.signing_key.serialize_pem()).unwrap();
        let cfg = ServerTls {
            cert: cert_path,
            key: key_path,
            sni_guard: "strict".into(),
            ..Default::default()
        };
        let loader = Arc::new(LocalCertLoader::new(&cfg).unwrap());
        // `resolve` requires a ClientHello, which we cannot construct directly;
        // exercise the guard logic through the helper instead.
        let names = Names::from_cert(&loader.current().cert[0]).unwrap();
        assert!(names.matches("good.example"));
        assert!(!names.matches("bad.example"));
        assert_eq!(loader.guard(), SniGuard::Strict);
    }
}
