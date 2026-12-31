//! Ordered direct/reject rules. Resolve once and dial only vetted IP addresses.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::Path,
    sync::Arc,
};

use crate::{
    config::{Acl, host_port},
    geo::{GeoIpDb, GeoIpMatcher, GeoSiteDb, GeoSiteMatcher, normalize_host, parse_geosite_spec},
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;

#[derive(Debug)]
pub struct Policy {
    fixed: Option<SocketAddr>,
    rules: Vec<Rule>,
}

#[derive(Debug)]
enum Matcher {
    Any,
    Network(IpNet),
    Domain(String),
    Suffix(String),
    GeoIp(Arc<GeoIpMatcher>),
    GeoSite(Arc<GeoSiteMatcher>),
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    proto: String,
    ports: RangeInclusive<u16>,
    accept: bool,
    rewrite: Option<IpAddr>,
}

/// Loads GeoIP/GeoSite databases and caches matchers shared by rules.
struct GeoResolver {
    ip: Option<GeoIpDb>,
    site: Option<GeoSiteDb>,
    ip_cache: HashMap<String, Arc<GeoIpMatcher>>,
    site_cache: HashMap<(String, Vec<String>), Arc<GeoSiteMatcher>>,
}

impl GeoResolver {
    fn load(geoip: Option<&Path>, geosite: Option<&Path>) -> Result<Self> {
        let ip = geoip
            .map(GeoIpDb::load)
            .transpose()
            .context("loading acl.geoip")?;
        let site = geosite
            .map(GeoSiteDb::load)
            .transpose()
            .context("loading acl.geosite")?;
        Ok(Self {
            ip,
            site,
            ip_cache: HashMap::new(),
            site_cache: HashMap::new(),
        })
    }

    /// Resolver without databases, used when parsing a rule in isolation.
    #[cfg(test)]
    fn empty() -> Self {
        Self {
            ip: None,
            site: None,
            ip_cache: HashMap::new(),
            site_cache: HashMap::new(),
        }
    }

    fn geoip(&mut self, code: &str) -> Result<Arc<GeoIpMatcher>> {
        let code = code.trim().to_ascii_lowercase();
        ensure!(!code.is_empty(), "empty GeoIP country code");
        ensure!(!code.contains('@'), "GeoIP rules do not support attributes");
        if let Some(matcher) = self.ip_cache.get(&code) {
            return Ok(Arc::clone(matcher));
        }
        let matcher = match &self.ip {
            Some(db) => match db.entry(&code) {
                Some(entry) => GeoIpMatcher::from_entry(entry),
                // Private address space is always available, even if a custom
                // database does not include a PRIVATE entry.
                None if code == "private" => GeoIpMatcher::private(),
                None => bail!(
                    "GeoIP country code {code} not found in {}",
                    db.source().unwrap_or("GeoIP database")
                ),
            },
            None if code == "private" => GeoIpMatcher::private(),
            None => bail!("GeoIP database not available; configure acl.geoip"),
        };
        let matcher = Arc::new(matcher);
        self.ip_cache.insert(code, Arc::clone(&matcher));
        Ok(matcher)
    }

    fn geosite(&mut self, spec: &str) -> Result<Arc<GeoSiteMatcher>> {
        let (name, attrs) = parse_geosite_spec(spec)?;
        let key = (name, attrs);
        if let Some(matcher) = self.site_cache.get(&key) {
            return Ok(Arc::clone(matcher));
        }
        let matcher = match &self.site {
            Some(db) => db.matcher_for(&key.0, &key.1)?,
            None => bail!("GeoSite database not available; configure acl.geosite"),
        };
        let matcher = Arc::new(matcher);
        self.site_cache.insert(key, Arc::clone(&matcher));
        Ok(matcher)
    }
}

fn wildcard(host: &str, pattern: &str) -> bool {
    let (h, p) = (host.as_bytes(), pattern.as_bytes());
    let (mut x, mut y, mut retry) = (0, 0, None);
    while x < h.len() {
        match p.get(y) {
            Some(b'*') => {
                y += 1;
                retry = Some((x, y));
            }
            Some(&c) if c == h[x] => {
                x += 1;
                y += 1;
            }
            _ => {
                if let Some((start, next)) = retry {
                    x = start + 1;
                    y = next;
                    retry = Some((x, y));
                } else {
                    return false;
                }
            }
        }
    }
    p[y..].iter().all(|&c| c == b'*')
}

fn parse_matcher(addr: &str, geo: &mut GeoResolver) -> Result<Matcher> {
    let addr = addr.trim().trim_end_matches('.');
    if addr == "*" || addr == "all" {
        return Ok(Matcher::Any);
    }
    if let Some(code) = addr.strip_prefix("geoip:") {
        return Ok(Matcher::GeoIp(geo.geoip(code)?));
    }
    if let Some(spec) = addr.strip_prefix("geosite:") {
        return Ok(Matcher::GeoSite(geo.geosite(spec)?));
    }
    if let Some(name) = addr.strip_prefix("suffix:") {
        ensure!(!name.is_empty(), "empty domain suffix");
        ensure!(!name.contains('*'), "wildcard in suffix rule");
        ensure!(
            name.split('.').all(|label| !label.is_empty()),
            "empty label in ACL rule"
        );
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.*".contains(&b)),
            "unsupported ACL address"
        );
        return Ok(Matcher::Suffix(name.to_owned()));
    }
    if addr.contains('/') {
        return Ok(Matcher::Network(
            addr.parse().context("invalid CIDR address")?,
        ));
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Ok(Matcher::Network(ip.into()));
    }
    ensure!(!addr.is_empty(), "empty ACL address");
    ensure!(
        addr.split('.').all(|label| !label.is_empty()),
        "empty label in ACL rule"
    );
    ensure!(
        addr.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.*".contains(&b)),
        "unsupported ACL address"
    );
    Ok(Matcher::Domain(addr.to_owned()))
}

impl Rule {
    #[cfg(test)]
    fn parse(line: &str) -> Result<Self> {
        let mut geo = GeoResolver::empty();
        Self::parse_with(line, &mut geo)
    }

    fn parse_with(line: &str, geo: &mut GeoResolver) -> Result<Self> {
        let line = line.trim().to_ascii_lowercase();
        let (action, body) = line
            .strip_suffix(')')
            .and_then(|s| s.split_once('('))
            .context("expected action(address, protocol/port)")?;
        let accept = match action.trim() {
            "direct" | "default" => true,
            "reject" => false,
            _ => bail!("unsupported outbound"),
        };
        let mut args = body.split(',').map(str::trim);
        let addr = args.next().unwrap_or_default();
        let protocol = args.next().unwrap_or("*");
        let (proto, port) = protocol.split_once('/').unwrap_or((protocol, "*"));
        ensure!(matches!(proto, "udp" | "tcp" | "*"), "unsupported protocol");
        let ports = match port {
            "*" => 0..=u16::MAX,
            _ => {
                let (a, b) = port.split_once('-').unwrap_or((port, port));
                let start: u16 = a.parse().context("invalid port")?;
                let end: u16 = b.parse().context("invalid port")?;
                ensure!(start <= end, "inverted port range");
                start..=end
            }
        };
        let rewrite: Option<IpAddr> = args
            .next()
            .map(|value| value.parse().context("invalid rewrite address"))
            .transpose()?;
        ensure!(args.next().is_none(), "too many rule arguments");
        if rewrite.is_some() {
            ensure!(
                accept,
                "rewrite address is only supported for direct/default rules"
            );
            let normalized = addr.trim_end_matches('.');
            ensure!(
                !normalized.starts_with("geoip:") && !normalized.starts_with("geosite:"),
                "rewrite address is not supported with geoip/geosite rules"
            );
        }
        let matcher = parse_matcher(addr, geo)?;
        Ok(Self {
            matcher,
            proto: proto.into(),
            ports,
            accept,
            rewrite,
        })
    }

    fn matches(&self, host: &str, addr: SocketAddr, protocol: &str) -> bool {
        if !self.ports.contains(&addr.port()) || (self.proto != "*" && self.proto != protocol) {
            return false;
        }
        match &self.matcher {
            Matcher::Any => true,
            Matcher::Network(net) => {
                net.contains(&addr.ip()) || net.contains(&addr.ip().to_canonical())
            }
            Matcher::Suffix(name) => {
                let host = normalize_host(host);
                host.as_ref() == name.as_str()
                    || host
                        .strip_suffix(name.as_str())
                        .is_some_and(|s| s.ends_with('.'))
            }
            Matcher::Domain(pattern) => {
                let host = normalize_host(host);
                wildcard(&host, pattern)
            }
            Matcher::GeoIp(matcher) => matcher.matches(addr.ip()),
            Matcher::GeoSite(matcher) => matcher.matches(host),
        }
    }
}

impl Policy {
    pub fn new(fixed: Option<SocketAddr>, acl: &Acl) -> Result<Self> {
        ensure!(
            acl.file.is_none() || acl.inline.is_empty(),
            "choose acl.file or acl.inline"
        );
        let source = match &acl.file {
            Some(file) => std::fs::read_to_string(file).context("reading ACL file")?,
            None => acl.inline.join("\n"),
        };
        let mut geo = GeoResolver::load(acl.geoip.as_deref(), acl.geosite.as_deref())?;
        let mut rules = vec![];
        for (i, line) in source.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if !line.is_empty() {
                rules.push(
                    Rule::parse_with(line, &mut geo)
                        .with_context(|| format!("ACL line {}", i + 1))?,
                );
            }
        }
        Ok(Self { fixed, rules })
    }

    pub async fn resolve(&self, target: &str, protocol: &str) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = self.fixed {
            ensure!(target.parse() == Ok(addr), "destination denied");
            return Ok(vec![addr]);
        }
        let (host, port) = host_port(target, None)?;
        let mut addresses = vec![];
        for mut addr in tokio::net::lookup_host((host.as_str(), port))
            .await?
            .take(32)
        {
            if let Some(rule) = self.rules.iter().find(|r| r.matches(&host, addr, protocol)) {
                if !rule.accept {
                    continue;
                }
                if let Some(ip) = rule.rewrite {
                    addr.set_ip(ip);
                }
            }
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        ensure!(!addresses.is_empty(), "destination denied or unresolved");
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::test_util::{fixture_geoip, fixture_geosite};
    use std::path::PathBuf;

    fn write_acl(dir: &Path, inline: &[&str], geoip: Option<&[u8]>, geosite: Option<&[u8]>) -> Acl {
        let write = |name: &str, bytes: Option<&[u8]>| -> Option<PathBuf> {
            bytes.map(|bytes| {
                let path = dir.join(name);
                std::fs::write(&path, bytes).unwrap();
                path
            })
        };
        let geoip = write("geoip.dat", geoip);
        let geosite = write("geosite.dat", geosite);
        Acl {
            inline: inline.iter().map(|line| (*line).to_owned()).collect(),
            geoip,
            geosite,
            ..Default::default()
        }
    }

    fn err_text(err: anyhow::Error) -> String {
        format!("{err:#}")
    }

    #[tokio::test]
    async fn check_protocol_ranges_and_v4_mapped_addresses() {
        let acl = Acl {
            file: None,
            inline: vec![
                "direct(127.0.0.1, tcp/123-130)".into(),
                "reject(127.0.0.0/8)".into(),
            ],
            ..Default::default()
        };
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("127.0.0.1:123", "tcp").await.is_ok());
        assert!(policy.resolve("127.0.0.1:123", "udp").await.is_err());
        assert!(
            policy
                .resolve("[::ffff:127.0.0.1]:443", "tcp")
                .await
                .is_err()
        );
        assert!(Rule::parse("direct(all,tcp/8-4)").is_err());
        assert!(Rule::parse("reject(geoip:xx)").is_err());
    }

    #[test]
    fn patterns() {
        assert!(Rule::parse("reject(suffix:*.example.org)").is_err());
        assert!(Rule::parse("reject(suffix:example.org.)").unwrap().matches(
            "a.example.org",
            "127.0.0.1:1".parse().unwrap(),
            "tcp"
        ));
        assert!(Rule::parse("reject(example.org.)").unwrap().matches(
            "example.org",
            "127.0.0.1:1".parse().unwrap(),
            "udp"
        ));
        assert!(Rule::parse("reject(a..b)").is_err());
        assert!(wildcard("foo.bar.example.org", "*.example.*"));
        assert!(!wildcard("foo.example.org.invalid", "*.example.org"));
        let a = "127.0.0.1:90".parse().unwrap();
        let r = Rule::parse("reject(suffix:site.test)").unwrap();
        assert!(!r.matches("subsite.test", a, "udp"));
        assert!(r.matches("sub.site.test", a, "udp"));
        assert!(r.matches("SUB.SITE.TEST.", a, "udp"));
        // Uppercase host names and trailing dots are normalized for domains.
        let r = Rule::parse("reject(Example.ORG)").unwrap();
        assert!(r.matches("EXAMPLE.org.", a, "tcp"));
    }

    #[test]
    fn geo_rule_parsing_and_rewrite_exclusion() {
        let private = Rule::parse("direct(geoip:private)").unwrap();
        assert!(private.matches("127.0.0.1", "127.0.0.1:443".parse().unwrap(), "tcp"));
        assert!(!private.matches("127.0.0.1", "8.8.8.8:443".parse().unwrap(), "tcp"));

        let scoped = Rule::parse("reject(geoip:private, tcp/443)").unwrap();
        assert!(scoped.matches("127.0.0.1", "127.0.0.1:443".parse().unwrap(), "tcp"));
        assert!(!scoped.matches("127.0.0.1", "127.0.0.1:443".parse().unwrap(), "udp"));
        assert!(!scoped.matches("127.0.0.1", "127.0.0.1:80".parse().unwrap(), "tcp"));

        // Missing databases and malformed geo specs fail with clear messages.
        let err = err_text(Rule::parse("reject(geoip:cn)").unwrap_err());
        assert!(err.contains("GeoIP database not available"), "{err}");
        let err = err_text(Rule::parse("direct(geosite:google)").unwrap_err());
        assert!(err.contains("GeoSite database not available"), "{err}");
        let err = err_text(Rule::parse("direct(geoip:)").unwrap_err());
        assert!(err.contains("empty GeoIP country code"), "{err}");
        let err = err_text(Rule::parse("direct(geoip:private@cn)").unwrap_err());
        assert!(err.contains("do not support attributes"), "{err}");
        let err = err_text(Rule::parse("direct(geosite:)").unwrap_err());
        assert!(err.contains("empty GeoSite name"), "{err}");
        let err = err_text(Rule::parse("direct(geosite:google@)").unwrap_err());
        assert!(err.contains("empty GeoSite attribute"), "{err}");
        let err = err_text(Rule::parse("direct(geosite:google@cn@)").unwrap_err());
        assert!(err.contains("empty GeoSite attribute"), "{err}");

        // Rewrites are incompatible with geo rules, and reject rules never take one.
        let err = err_text(Rule::parse("direct(geoip:private, tcp/443, 10.0.0.1)").unwrap_err());
        assert!(
            err.contains("rewrite address is not supported with geoip/geosite rules"),
            "{err}"
        );
        // The geo/rewrite conflict is detected before database lookup, so it is
        // reported even when the database is not configured.
        for rule in [
            "direct(geoip:cn, tcp/443, 10.0.0.1)",
            "direct(geosite:google, tcp/443, 10.0.0.1)",
        ] {
            let err = err_text(Rule::parse(rule).unwrap_err());
            assert!(
                err.contains("rewrite address is not supported with geoip/geosite rules"),
                "{rule}: {err}"
            );
        }
        for rule in [
            "reject(geoip:private, tcp/443, 10.0.0.1)",
            "reject(geosite:google, tcp/443, 10.0.0.1)",
        ] {
            let err = err_text(Rule::parse(rule).unwrap_err());
            assert!(
                err.contains("rewrite address is only supported for direct/default rules"),
                "{rule}: {err}"
            );
        }
        // Non-geo rules keep supporting rewrites.
        let rewrite = Rule::parse("direct(127.0.0.1, tcp/443, 10.0.0.1)").unwrap();
        assert_eq!(rewrite.rewrite, Some("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn geosite_rewrite_exclusion_with_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        std::fs::write(&path, fixture_geosite()).unwrap();
        let mut geo = GeoResolver::load(None, Some(&path)).unwrap();
        let err = err_text(
            Rule::parse_with("direct(geosite:test, tcp/443, 10.0.0.1)", &mut geo).unwrap_err(),
        );
        assert!(
            err.contains("rewrite address is not supported with geoip/geosite rules"),
            "{err}"
        );
        let err = err_text(
            Rule::parse_with("reject(geosite:test, tcp/443, 10.0.0.1)", &mut geo).unwrap_err(),
        );
        assert!(
            err.contains("rewrite address is only supported for direct/default rules"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn geoip_rules_apply_to_resolved_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let geoip = fixture_geoip();
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:cn)", "direct(all)"],
            Some(&geoip),
            None,
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_err());
        assert!(policy.resolve("1.0.1.7:443", "udp").await.is_err());
        assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_ok());
        // IPv4-mapped IPv6 targets are matched as IPv4.
        assert!(policy.resolve("[::ffff:1.0.1.7]:443", "tcp").await.is_err());

        // IPv6 entries match IPv6 addresses and are independent from IPv4.
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:v6)", "direct(all)"],
            Some(&geoip),
            None,
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("[2001:db8::1]:443", "tcp").await.is_err());
        assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_ok());

        // Protocol/port scoping combines with geoip.
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:cn, tcp/80)", "direct(all)"],
            Some(&geoip),
            None,
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("1.0.1.7:80", "tcp").await.is_err());
        assert!(policy.resolve("1.0.1.7:80", "udp").await.is_ok());
        assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_ok());

        // inverse_match flips the match result.
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:not)", "direct(all)"],
            Some(&geoip),
            None,
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("10.1.2.3:443", "tcp").await.is_ok());
        assert!(policy.resolve("11.1.2.3:443", "tcp").await.is_err());
    }

    #[tokio::test]
    async fn geosite_rules_apply_to_host_names() {
        let dir = tempfile::tempdir().unwrap();
        let geosite = fixture_geosite();
        let geoip = fixture_geoip();
        let acl = write_acl(
            dir.path(),
            &["direct(geosite:test@cn)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        );
        let policy = Policy::new(None, &acl).unwrap();
        // "localhost" only matches the LOCAL/LOCALADS/LOCALROOT fixture entries.
        assert!(policy.resolve("localhost:443", "tcp").await.is_err());
        assert!(policy.resolve("127.0.0.1:443", "tcp").await.is_err());

        let acl = write_acl(
            dir.path(),
            &["direct(geosite:local@cn)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(
            !policy
                .resolve("localhost:443", "tcp")
                .await
                .unwrap()
                .is_empty()
        );

        let acl = write_acl(
            dir.path(),
            &["direct(geosite:local@ads)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("localhost:443", "tcp").await.is_err());

        let acl = write_acl(
            dir.path(),
            &["direct(geosite:localroot)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(
            !policy
                .resolve("localhost:443", "tcp")
                .await
                .unwrap()
                .is_empty()
        );

        // Port/protocol scoping combines with geosite.
        let acl = write_acl(
            dir.path(),
            &["direct(geosite:local@cn, tcp/443)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(
            !policy
                .resolve("localhost:443", "tcp")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(policy.resolve("localhost:443", "udp").await.is_err());
        assert!(policy.resolve("localhost:80", "tcp").await.is_err());
    }

    #[test]
    fn geosite_domain_semantics_through_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        std::fs::write(&path, fixture_geosite()).unwrap();
        let mut geo = GeoResolver::load(None, Some(&path)).unwrap();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let cases = [
            ("direct(geosite:test)", "full.example", true),
            ("direct(geosite:test)", "sub.full.example", false),
            ("direct(geosite:test)", "root.example", true),
            ("direct(geosite:test)", "a.b.root.example", true),
            ("direct(geosite:test)", "notroot.example", false),
            ("direct(geosite:test)", "my-plainword-site.example", true),
            ("direct(geosite:test)", "cdn12.regex.example", true),
            ("direct(geosite:test)", "cdn.regex.example", false),
            ("direct(geosite:test)", "sub.tracker7.example.org", true),
            ("direct(geosite:test)", "tracker.example", false),
            ("direct(geosite:test@cn)", "attributed.example", true),
            ("direct(geosite:test@cn)", "cn-only.example", true),
            ("direct(geosite:test@cn@ads)", "attributed.example", true),
            ("direct(geosite:test@cn@ads)", "cn-only.example", false),
            ("direct(geosite:test@!cn)", "not-cn.example", true),
            ("direct(geosite:test@cn)", "false-attr.example", false),
            ("direct(geosite:test@cn)", "bare-attr.example", true),
            ("direct(geosite:test@cn)", "root.example", false),
        ];
        for (line, host, expected) in cases {
            let rule = Rule::parse_with(line, &mut geo).unwrap();
            assert_eq!(
                rule.matches(host, addr, "tcp"),
                expected,
                "{line} vs {host}"
            );
        }
    }

    #[test]
    fn geo_errors_are_clear() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.dat");
        let acl = Acl {
            inline: vec!["direct(all)".into()],
            geoip: Some(missing.clone()),
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("loading acl.geoip"), "{err}");
        assert!(err.contains("reading GeoIP database"), "{err}");
        assert!(err.contains(&missing.display().to_string()), "{err}");

        let acl = Acl {
            inline: vec!["direct(all)".into()],
            geosite: Some(missing),
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("loading acl.geosite"), "{err}");
        assert!(err.contains("reading GeoSite database"), "{err}");

        let corrupt = dir.path().join("corrupt.dat");
        std::fs::write(&corrupt, b"not a protobuf").unwrap();
        let acl = Acl {
            inline: vec!["direct(all)".into()],
            geoip: Some(corrupt),
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("parsing GeoIP database"), "{err}");

        // Unknown code and invalid regex are reported at rule parse time.
        let geoip = fixture_geoip();
        let geosite = fixture_geosite();
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:zz)"],
            Some(&geoip),
            Some(&geosite),
        );
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("ACL line 1"), "{err}");
        assert!(err.contains("GeoIP country code zz not found"), "{err}");

        let acl = write_acl(
            dir.path(),
            &["reject(geosite:missing)"],
            Some(&geoip),
            Some(&geosite),
        );
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("ACL line 1"), "{err}");
        assert!(err.contains("GeoSite name missing not found"), "{err}");

        let acl = write_acl(
            dir.path(),
            &["reject(geosite:badregex)"],
            Some(&geoip),
            Some(&geosite),
        );
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("invalid GeoSite regex"), "{err}");
    }

    #[tokio::test]
    async fn private_fallback_without_and_with_database() {
        let acl = Acl {
            inline: vec!["reject(geoip:private)".into(), "direct(all)".into()],
            ..Default::default()
        };
        let policy = Policy::new(None, &acl).unwrap();
        for denied in [
            "127.0.0.1:443",
            "10.1.2.3:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.1.1:443",
            "[::1]:443",
            "[fc00::1]:443",
            "[fe80::1]:443",
            "[::ffff:127.0.0.1]:443",
        ] {
            assert!(policy.resolve(denied, "tcp").await.is_err(), "{denied}");
        }
        for allowed in ["8.8.8.8:443", "[2001:4860:4860::8888]:443"] {
            assert!(policy.resolve(allowed, "tcp").await.is_ok(), "{allowed}");
        }
        // Host names are resolved first; every localhost address is private.
        assert!(policy.resolve("localhost:443", "tcp").await.is_err());

        // A configured database without PRIVATE still falls back for private.
        let dir = tempfile::tempdir().unwrap();
        let geoip = crate::geo::test_util::geoip_list(&[crate::geo::test_util::geoip_entry(
            "CN",
            &[crate::geo::test_util::cidr(&[1, 0, 1, 0], 24)],
            false,
        )]);
        let acl = write_acl(
            dir.path(),
            &["reject(geoip:private)", "direct(all)"],
            Some(&geoip),
            None,
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("127.0.0.1:443", "tcp").await.is_err());
        assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_ok());
    }
}
