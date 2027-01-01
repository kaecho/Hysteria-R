//! Parsing and matching for v2fly `geoip.dat` / `geosite.dat` databases.
//!
//! The databases are protobuf messages (`GeoIPList` / `GeoSiteList`) defined in
//! upstream `extras/outbounds/acl/v2geo/v2geo.proto`. Only the fields used by
//! the legacy ACL are decoded; unknown fields are skipped like a regular
//! protobuf parser would. Decoding the wire format by hand keeps the build free
//! of a protobuf code generator for these two small messages.
//!
//! Matching mirrors Hysteria v2.14.1:
//! - GeoIP entries are lists of CIDRs with an optional `inverse_match` flag.
//! - GeoSite domains are `Full`, `RootDomain`, `Plain` or `Regex`, optionally
//!   carrying boolean attributes that can be filtered with `name@attr`.
//! - IPv4-mapped IPv6 addresses are matched against IPv4 entries.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ipnet::IpNet;
use regex::Regex;

const WIRE_VARINT: u8 = 0;
const WIRE_64BIT: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_32BIT: u8 = 5;

/// Built-in `geoip:private` CIDRs used when no `geoip.dat` is configured (or
/// the configured database has no `private` entry). This is the same list as
/// the `PRIVATE` entry in v2fly's `geoip.dat` shipped with Hysteria v2.14.1.
const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Lower-case a host name and strip trailing dots, mirroring upstream
/// `normalizeHost`.
pub(crate) fn normalize_host(host: &str) -> Cow<'_, str> {
    let host = host.trim_end_matches('.');
    if host.chars().any(char::is_uppercase) {
        Cow::Owned(host.to_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

/// Split a `geosite:` value into its lower-cased site name and attribute
/// filters (`name@attr1@attr2`). Empty names and attributes are rejected.
pub(crate) fn parse_geosite_spec(spec: &str) -> Result<(String, Vec<String>)> {
    let mut parts = spec.trim().split('@');
    let name = parts
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.');
    ensure!(!name.is_empty(), "empty GeoSite name");
    let mut attrs = Vec::new();
    for attr in parts {
        let attr = attr.trim();
        ensure!(!attr.is_empty(), "empty GeoSite attribute in {spec:?}");
        attrs.push(attr.to_ascii_lowercase());
    }
    Ok((name.to_ascii_lowercase(), attrs))
}

/// A decoded `GeoIP` entry.
#[derive(Debug, Clone)]
pub struct GeoIpEntry {
    /// Country or category code exactly as stored in the database.
    pub code: String,
    /// Networks belonging to this entry.
    pub cidrs: Vec<IpNet>,
    /// When true, addresses *not* covered by `cidrs` match.
    pub inverse: bool,
}

/// A decoded `GeoSite` entry.
#[derive(Debug, Clone)]
pub struct GeoSiteEntry {
    /// Site name exactly as stored in the database.
    pub code: String,
    /// Domains belonging to this entry.
    pub domains: Vec<GeoSiteDomain>,
}

/// Domain matching mode of a `GeoSite` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainKind {
    /// Substring match.
    Plain,
    /// Regular expression match (RE2-style, unanchored like Go's `regexp`).
    Regex,
    /// Match the domain itself and any subdomain.
    RootDomain,
    /// Exact match.
    Full,
}

impl DomainKind {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Plain),
            1 => Some(Self::Regex),
            2 => Some(Self::RootDomain),
            3 => Some(Self::Full),
            _ => None,
        }
    }
}

/// A decoded `Domain` message.
#[derive(Debug, Clone)]
pub struct GeoSiteDomain {
    pub kind: DomainKind,
    pub value: String,
    /// Attribute keys attached to this domain (lower-cased).
    pub attrs: BTreeSet<String>,
}

/// Parsed `geoip.dat` keyed by lower-cased country code.
#[derive(Debug, Clone, Default)]
pub struct GeoIpDb {
    entries: HashMap<String, GeoIpEntry>,
    source: Option<String>,
}

impl GeoIpDb {
    /// Parse `GeoIPList` bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let mut entries = HashMap::new();
        while let Some((field, wire)) = reader.next_field()? {
            match field {
                1 => {
                    expect_wire(wire, WIRE_LEN, "GeoIPList.entry")?;
                    let entry = parse_geoip_entry(reader.read_len()?)?;
                    entries.insert(entry.code.to_ascii_lowercase(), entry);
                }
                _ => reader.skip(wire)?,
            }
        }
        Ok(Self {
            entries,
            source: None,
        })
    }

    /// Read and parse a `geoip.dat` file.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading GeoIP database {}", path.display()))?;
        ensure!(
            !bytes.is_empty(),
            "GeoIP database {} is empty",
            path.display()
        );
        let mut db = Self::parse(&bytes)
            .with_context(|| format!("parsing GeoIP database {}", path.display()))?;
        db.source = Some(path.display().to_string());
        Ok(db)
    }

    /// Where this database was loaded from, for error messages.
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }

    /// Look up an entry by case-insensitive country code.
    pub fn entry(&self, code: &str) -> Option<&GeoIpEntry> {
        self.entries.get(&code.to_ascii_lowercase())
    }

    /// Build a matcher for a country code, with a clear error when missing.
    pub fn matcher(&self, code: &str) -> Result<GeoIpMatcher> {
        let code = code.trim().trim_end_matches('.').to_ascii_lowercase();
        ensure!(!code.is_empty(), "empty GeoIP country code");
        let entry = self
            .entry(&code)
            .with_context(|| format!("GeoIP country code {code} not found{}", self.location()))?;
        Ok(GeoIpMatcher::from_entry(entry))
    }

    pub fn entries(&self) -> impl Iterator<Item = &GeoIpEntry> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn location(&self) -> String {
        match &self.source {
            Some(source) => format!(" in {source}"),
            None => String::new(),
        }
    }
}

/// Parsed `geosite.dat` keyed by lower-cased site name.
#[derive(Debug, Clone, Default)]
pub struct GeoSiteDb {
    entries: HashMap<String, GeoSiteEntry>,
    source: Option<String>,
}

impl GeoSiteDb {
    /// Parse `GeoSiteList` bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let mut entries = HashMap::new();
        while let Some((field, wire)) = reader.next_field()? {
            match field {
                1 => {
                    expect_wire(wire, WIRE_LEN, "GeoSiteList.entry")?;
                    let entry = parse_geosite_entry(reader.read_len()?)?;
                    entries.insert(entry.code.to_ascii_lowercase(), entry);
                }
                _ => reader.skip(wire)?,
            }
        }
        Ok(Self {
            entries,
            source: None,
        })
    }

    /// Read and parse a `geosite.dat` file.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading GeoSite database {}", path.display()))?;
        ensure!(
            !bytes.is_empty(),
            "GeoSite database {} is empty",
            path.display()
        );
        let mut db = Self::parse(&bytes)
            .with_context(|| format!("parsing GeoSite database {}", path.display()))?;
        db.source = Some(path.display().to_string());
        Ok(db)
    }

    /// Where this database was loaded from, for error messages.
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }

    /// Look up an entry by case-insensitive site name.
    pub fn entry(&self, name: &str) -> Option<&GeoSiteEntry> {
        self.entries.get(&name.to_ascii_lowercase())
    }

    /// Build a matcher for a `name[@attr...]` specification.
    pub fn matcher(&self, spec: &str) -> Result<GeoSiteMatcher> {
        let (name, attrs) = parse_geosite_spec(spec)?;
        self.matcher_for(&name, &attrs)
    }

    /// Build a matcher for an already parsed site name and attribute filters.
    pub fn matcher_for(&self, name: &str, attrs: &[String]) -> Result<GeoSiteMatcher> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        ensure!(!name.is_empty(), "empty GeoSite name");
        let entry = self
            .entry(&name)
            .with_context(|| format!("GeoSite name {name} not found{}", self.location()))?;
        GeoSiteMatcher::new(entry, attrs).with_context(|| format!("compiling GeoSite {name}"))
    }

    pub fn entries(&self) -> impl Iterator<Item = &GeoSiteEntry> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn location(&self) -> String {
        match &self.source {
            Some(source) => format!(" in {source}"),
            None => String::new(),
        }
    }
}

/// Matcher for a GeoIP entry. CIDRs are merged into sorted disjoint ranges so
/// matching is a binary search instead of a linear scan over the whole list.
#[derive(Debug, Clone)]
pub struct GeoIpMatcher {
    ranges4: Vec<(u128, u128)>,
    ranges6: Vec<(u128, u128)>,
    inverse: bool,
}

impl GeoIpMatcher {
    /// Build a matcher from an entry.
    pub fn from_entry(entry: &GeoIpEntry) -> Self {
        Self::from_cidrs(&entry.cidrs, entry.inverse)
    }

    /// Build a matcher from CIDRs and an inverse flag.
    pub fn from_cidrs(cidrs: &[IpNet], inverse: bool) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(net) => v4.push((
                    u128::from(u32::from(net.network())),
                    u128::from(u32::from(net.broadcast())),
                )),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            }
        }
        Self {
            ranges4: merge_ranges(v4),
            ranges6: merge_ranges(v6),
            inverse,
        }
    }

    /// Matcher for the built-in private address space.
    pub fn private() -> Self {
        let cidrs: Vec<IpNet> = PRIVATE_CIDRS
            .iter()
            .map(|cidr| cidr.parse().expect("valid built-in private CIDR"))
            .collect();
        Self::from_cidrs(&cidrs, false)
    }

    pub fn inverse(&self) -> bool {
        self.inverse
    }

    /// Whether the address is inside the entry's CIDRs, ignoring `inverse`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => contains_range(&self.ranges4, u128::from(u32::from(v4))),
            IpAddr::V6(v6) => contains_range(&self.ranges6, u128::from(v6)),
        }
    }

    /// Match an address. IPv4-mapped IPv6 addresses are treated as IPv4.
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.contains(ip) != self.inverse
    }

    /// Match a host that may have both an IPv4 and an IPv6 address. Mirrors
    /// upstream `geoipMatcher.Match`: if either address is in the entry, the
    /// result is `!inverse`; otherwise it is `inverse`.
    pub fn matches_host(
        &self,
        ipv4: Option<std::net::Ipv4Addr>,
        ipv6: Option<std::net::Ipv6Addr>,
    ) -> bool {
        let hit = ipv4.is_some_and(|ip| self.contains(IpAddr::V4(ip)))
            || ipv6.is_some_and(|ip| self.contains(IpAddr::V6(ip)));
        hit != self.inverse
    }
}

/// Matcher for a `GeoSite` entry, optionally filtered by attributes.
#[derive(Debug, Clone)]
pub struct GeoSiteMatcher {
    domains: Vec<CompiledDomain>,
    attrs: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledDomain {
    kind: DomainKind,
    value: String,
    /// Pre-computed `.<value>` suffix for `RootDomain` entries.
    suffix: Option<String>,
    regex: Option<Regex>,
    attrs: BTreeSet<String>,
}

impl GeoSiteMatcher {
    /// Compile an entry. All attributes in `attrs` must be present on a domain
    /// (AND semantics); an empty filter matches domains regardless of
    /// attributes.
    pub fn new(entry: &GeoSiteEntry, attrs: &[String]) -> Result<Self> {
        let mut domains = Vec::with_capacity(entry.domains.len());
        for domain in &entry.domains {
            let regex = if domain.kind == DomainKind::Regex {
                Some(
                    Regex::new(&domain.value)
                        .with_context(|| format!("invalid GeoSite regex {:?}", domain.value))?,
                )
            } else {
                None
            };
            let suffix =
                (domain.kind == DomainKind::RootDomain).then(|| format!(".{}", domain.value));
            domains.push(CompiledDomain {
                kind: domain.kind,
                value: domain.value.clone(),
                suffix,
                regex,
                attrs: domain.attrs.clone(),
            });
        }
        Ok(Self {
            domains,
            attrs: attrs.iter().map(|a| a.to_ascii_lowercase()).collect(),
        })
    }

    /// Match a host name. Host names are compared case-insensitively.
    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_host(host);
        let host = host.as_ref();
        self.domains.iter().any(|domain| {
            if !self.attrs.is_empty()
                && (domain.attrs.is_empty()
                    || !self.attrs.iter().all(|attr| domain.attrs.contains(attr)))
            {
                return false;
            }
            match domain.kind {
                DomainKind::Plain => host.contains(domain.value.as_str()),
                DomainKind::Regex => domain
                    .regex
                    .as_ref()
                    .is_some_and(|regex| regex.is_match(host)),
                DomainKind::RootDomain => {
                    host == domain.value
                        || domain
                            .suffix
                            .as_deref()
                            .is_some_and(|suffix| host.ends_with(suffix))
                }
                DomainKind::Full => host == domain.value,
            }
        })
    }
}

fn merge_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn contains_range(ranges: &[(u128, u128)], value: u128) -> bool {
    let index = ranges.partition_point(|&(start, _)| start <= value);
    index > 0 && ranges[index - 1].1 >= value
}

fn parse_geoip_entry(bytes: &[u8]) -> Result<GeoIpEntry> {
    let mut reader = Reader::new(bytes);
    let mut code: Option<String> = None;
    let mut cidrs = Vec::new();
    let mut inverse = false;
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                expect_wire(wire, WIRE_LEN, "GeoIP.country_code")?;
                code = Some(reader.read_string("GeoIP.country_code")?);
            }
            2 => {
                expect_wire(wire, WIRE_LEN, "GeoIP.cidr")?;
                let data = reader.read_len()?;
                let entry = code
                    .as_deref()
                    .map(|code| format!("GeoIP entry {code}"))
                    .unwrap_or_else(|| "GeoIP entry".into());
                cidrs.push(parse_cidr(data).with_context(|| entry)?);
            }
            3 => {
                expect_wire(wire, WIRE_VARINT, "GeoIP.inverse_match")?;
                inverse = reader.read_varint()? != 0;
            }
            _ => reader.skip(wire)?,
        }
    }
    let code = code.context("GeoIP entry is missing country_code")?;
    ensure!(!code.is_empty(), "GeoIP entry has an empty country_code");
    Ok(GeoIpEntry {
        code,
        cidrs,
        inverse,
    })
}

fn parse_cidr(bytes: &[u8]) -> Result<IpNet> {
    let mut reader = Reader::new(bytes);
    let mut ip: Option<&[u8]> = None;
    let mut prefix: u32 = 0;
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                expect_wire(wire, WIRE_LEN, "CIDR.ip")?;
                ip = Some(reader.read_len()?);
            }
            2 => {
                expect_wire(wire, WIRE_VARINT, "CIDR.prefix")?;
                prefix = u32::try_from(reader.read_varint()?)
                    .context("CIDR prefix does not fit in u32")?;
            }
            _ => reader.skip(wire)?,
        }
    }
    let ip = ip.context("CIDR is missing ip")?;
    cidr_to_net(ip, prefix)
}

fn cidr_to_net(ip: &[u8], prefix: u32) -> Result<IpNet> {
    match ip.len() {
        4 => {
            ensure!(prefix <= 32, "invalid IPv4 CIDR prefix /{prefix}");
            let addr = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            IpNet::new(IpAddr::V4(addr), prefix as u8)
                .map_err(|_| anyhow!("invalid IPv4 CIDR prefix /{prefix}"))
        }
        16 => {
            ensure!(prefix <= 128, "invalid IPv6 CIDR prefix /{prefix}");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip);
            let addr = Ipv6Addr::from(octets);
            // Normalize IPv4-mapped IPv6 networks (::ffff:0:0/96 and longer) to
            // IPv4 so they match addresses that were canonicalized to IPv4.
            if prefix >= 96
                && let Some(v4) = addr.to_ipv4_mapped()
            {
                return IpNet::new(IpAddr::V4(v4), (prefix - 96) as u8)
                    .map_err(|_| anyhow!("invalid IPv4-mapped CIDR prefix /{prefix}"));
            }
            IpNet::new(IpAddr::V6(addr), prefix as u8)
                .map_err(|_| anyhow!("invalid IPv6 CIDR prefix /{prefix}"))
        }
        len => bail!("invalid CIDR IP length {len} (expected 4 or 16 bytes)"),
    }
}

fn parse_geosite_entry(bytes: &[u8]) -> Result<GeoSiteEntry> {
    let mut reader = Reader::new(bytes);
    let mut code: Option<String> = None;
    let mut domains = Vec::new();
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                expect_wire(wire, WIRE_LEN, "GeoSite.country_code")?;
                code = Some(reader.read_string("GeoSite.country_code")?);
            }
            2 => {
                expect_wire(wire, WIRE_LEN, "GeoSite.domain")?;
                let data = reader.read_len()?;
                let entry = code
                    .as_deref()
                    .map(|code| format!("GeoSite entry {code}"))
                    .unwrap_or_else(|| "GeoSite entry".into());
                domains.push(parse_domain(data).with_context(|| entry)?);
            }
            _ => reader.skip(wire)?,
        }
    }
    let code = code.context("GeoSite entry is missing country_code")?;
    ensure!(!code.is_empty(), "GeoSite entry has an empty country_code");
    Ok(GeoSiteEntry { code, domains })
}

fn parse_domain(bytes: &[u8]) -> Result<GeoSiteDomain> {
    let mut reader = Reader::new(bytes);
    let mut kind = DomainKind::Plain;
    let mut value = String::new();
    let mut attrs = BTreeSet::new();
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                expect_wire(wire, WIRE_VARINT, "Domain.type")?;
                let raw = reader.read_varint()?;
                kind = DomainKind::from_u64(raw)
                    .with_context(|| format!("unsupported Domain.type {raw}"))?;
            }
            2 => {
                expect_wire(wire, WIRE_LEN, "Domain.value")?;
                value = reader.read_string("Domain.value")?;
            }
            3 => {
                expect_wire(wire, WIRE_LEN, "Domain.attribute")?;
                let data = reader.read_len()?;
                if let Some(key) = parse_attribute(data)? {
                    attrs.insert(key);
                }
            }
            _ => reader.skip(wire)?,
        }
    }
    Ok(GeoSiteDomain { kind, value, attrs })
}

/// Decode a `Domain.Attribute`. Returns `Some(key)` when the attribute is
/// active and `None` when an explicit `false`/`0` typed value disables it.
/// Attributes without a typed value count as present, like upstream.
fn parse_attribute(bytes: &[u8]) -> Result<Option<String>> {
    let mut reader = Reader::new(bytes);
    let mut key: Option<String> = None;
    let mut active: Option<bool> = None;
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                expect_wire(wire, WIRE_LEN, "Attribute.key")?;
                key = Some(reader.read_string("Attribute.key")?);
            }
            2 => {
                expect_wire(wire, WIRE_VARINT, "Attribute.bool_value")?;
                active = Some(reader.read_varint()? != 0);
            }
            3 => {
                expect_wire(wire, WIRE_VARINT, "Attribute.int_value")?;
                active = Some(reader.read_varint()? != 0);
            }
            _ => reader.skip(wire)?,
        }
    }
    let key = key.context("GeoSite attribute is missing key")?;
    ensure!(!key.is_empty(), "GeoSite attribute has an empty key");
    Ok(active.unwrap_or(true).then(|| key.to_ascii_lowercase()))
}

fn expect_wire(wire: u8, expected: u8, what: &str) -> Result<()> {
    if wire == expected {
        Ok(())
    } else {
        bail!("invalid protobuf wire type {wire} for {what} (expected {expected})")
    }
}

/// Minimal protobuf wire reader: just enough for the v2geo messages.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn next_field(&mut self) -> Result<Option<(u32, u8)>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let start = self.pos;
        let tag = self.read_varint()?;
        let field = tag >> 3;
        let wire = (tag & 0x07) as u8;
        if field == 0 || field > 0x1fff_ffff {
            bail!("invalid protobuf field number {field} at offset {start}");
        }
        Ok(Some((field as u32, wire)))
    }

    fn read_varint(&mut self) -> Result<u64> {
        let start = self.pos;
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let Some(&byte) = self.data.get(self.pos) else {
                bail!("truncated protobuf varint at offset {start}");
            };
            self.pos += 1;
            if shift == 63 && byte > 1 {
                bail!("protobuf varint overflows u64 at offset {start}");
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("protobuf varint is too long at offset {start}")
    }

    fn read_len(&mut self) -> Result<&'a [u8]> {
        let start = self.pos;
        let len = self.read_varint()?;
        let len = usize::try_from(len)
            .map_err(|_| anyhow!("protobuf length does not fit in usize at offset {start}"))?;
        let remaining = self.data.len() - self.pos;
        if len > remaining {
            bail!(
                "truncated protobuf field at offset {start}: declared length {len} exceeds {remaining} remaining bytes"
            );
        }
        let end = self.pos + len;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn read_string(&mut self, what: &str) -> Result<String> {
        let start = self.pos;
        let bytes = self.read_len()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|err| anyhow!("invalid UTF-8 in {what} at offset {start}: {err}"))
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            WIRE_VARINT => {
                self.read_varint()?;
            }
            WIRE_64BIT => self.skip_bytes(8)?,
            WIRE_LEN => {
                self.read_len()?;
            }
            WIRE_32BIT => self.skip_bytes(4)?,
            other => bail!(
                "unsupported protobuf wire type {other} at offset {}",
                self.pos
            ),
        }
        Ok(())
    }

    fn skip_bytes(&mut self, len: usize) -> Result<()> {
        let remaining = self.data.len() - self.pos;
        if len > remaining {
            bail!(
                "truncated protobuf field at offset {}: need {len} bytes, {remaining} remaining",
                self.pos
            );
        }
        self.pos += len;
        Ok(())
    }
}

/// Default URL for the GeoIP database (Loyalsoldier v2ray-rules-dat).
pub const DEFAULT_GEOIP_URL: &str =
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat";
/// Default URL for the GeoSite database (Loyalsoldier v2ray-rules-dat).
pub const DEFAULT_GEOSITE_URL: &str =
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat";
/// Default refresh interval for auto-downloaded databases.
pub const DEFAULT_GEO_UPDATE_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Default file name for an auto-downloaded GeoIP database.
pub const DEFAULT_GEOIP_FILE: &str = "geoip.dat";
/// Default file name for an auto-downloaded GeoSite database.
pub const DEFAULT_GEOSITE_FILE: &str = "geosite.dat";

const MAX_GEO_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
enum GeoSource {
    /// No database configured: geo rules fail with "not available" (legacy
    /// `Policy::new` behaviour).
    Disabled,
    /// Explicit user-provided file; never downloaded or refreshed.
    Explicit(PathBuf),
    /// Auto-downloaded file, refreshed when older than the update interval.
    Auto { path: PathBuf, url: String },
}

/// Loads GeoIP/GeoSite databases, optionally downloading and refreshing them
/// from the built-in Loyalsoldier URLs.
///
/// Behaviour mirrors upstream `utils.GeoLoader`:
/// - Explicit paths are loaded as-is; missing/corrupt files are errors.
/// - Empty paths (auto mode) use `geoip.dat`/`geosite.dat` in the working
///   directory. The file is downloaded when missing, empty, unparseable, or
///   older than `geoUpdateInterval` (default 7 days). Downloads go to a
///   temporary file, are checked by parsing them, and are renamed into place.
///   If a download or check fails, an existing file is used as a fallback.
/// - `HYSTERIA_GEOIP_URL` / `HYSTERIA_GEOSITE_URL` override the download URLs
///   (useful for mirrors and tests).
///
/// The `offline` flag is used by configuration validation (`check --server`):
/// auto mode then loads an existing file if possible but never touches the
/// network.
pub struct GeoLoader {
    geoip: GeoSource,
    geosite: GeoSource,
    update_interval: Duration,
    offline: AtomicBool,
    geoip_cache: Mutex<Option<Arc<GeoIpDb>>>,
    geosite_cache: Mutex<Option<Arc<GeoSiteDb>>>,
}

impl std::fmt::Debug for GeoLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoLoader")
            .field("geoip", &self.geoip)
            .field("geosite", &self.geosite)
            .field("update_interval", &self.update_interval)
            .field("offline", &self.is_offline())
            .finish_non_exhaustive()
    }
}

impl GeoLoader {
    /// Legacy mode: explicit paths only; missing paths make geo rules fail with
    /// "not available" (no auto-download).
    pub fn legacy(geoip: Option<PathBuf>, geosite: Option<PathBuf>) -> Self {
        Self {
            geoip: geoip.map_or(GeoSource::Disabled, GeoSource::Explicit),
            geosite: geosite.map_or(GeoSource::Disabled, GeoSource::Explicit),
            update_interval: DEFAULT_GEO_UPDATE_INTERVAL,
            offline: AtomicBool::new(false),
            geoip_cache: Mutex::new(None),
            geosite_cache: Mutex::new(None),
        }
    }

    /// Auto mode with default file names and URLs.
    pub fn auto() -> Self {
        Self {
            geoip: GeoSource::Auto {
                path: PathBuf::from(DEFAULT_GEOIP_FILE),
                url: DEFAULT_GEOIP_URL.to_owned(),
            },
            geosite: GeoSource::Auto {
                path: PathBuf::from(DEFAULT_GEOSITE_FILE),
                url: DEFAULT_GEOSITE_URL.to_owned(),
            },
            update_interval: DEFAULT_GEO_UPDATE_INTERVAL,
            offline: AtomicBool::new(false),
            geoip_cache: Mutex::new(None),
            geosite_cache: Mutex::new(None),
        }
    }

    /// Build a loader from an ACL configuration for normal server operation.
    /// Explicit paths are used as-is; empty paths enable auto-download.
    pub fn from_acl(acl: &crate::config::Acl) -> Result<Self> {
        Self::from_acl_mode(acl, false)
    }

    /// Build a loader for configuration validation: auto-download is disabled
    /// and existing files are used when present.
    pub fn from_acl_validate(acl: &crate::config::Acl) -> Result<Self> {
        Self::from_acl_mode(acl, true)
    }

    fn from_acl_mode(acl: &crate::config::Acl, offline: bool) -> Result<Self> {
        let interval = match acl.geo_update_interval.as_deref() {
            None => DEFAULT_GEO_UPDATE_INTERVAL,
            Some(raw) => {
                let parsed = humantime::parse_duration(raw)
                    .with_context(|| format!("invalid acl.geoUpdateInterval {raw:?}"))?;
                if parsed.is_zero() {
                    DEFAULT_GEO_UPDATE_INTERVAL
                } else {
                    parsed
                }
            }
        };
        let geoip_url = std::env::var("HYSTERIA_GEOIP_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GEOIP_URL.to_owned());
        let geosite_url = std::env::var("HYSTERIA_GEOSITE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GEOSITE_URL.to_owned());
        Ok(Self {
            geoip: match &acl.geoip {
                Some(path) => GeoSource::Explicit(path.clone()),
                None => GeoSource::Auto {
                    path: PathBuf::from(DEFAULT_GEOIP_FILE),
                    url: geoip_url,
                },
            },
            geosite: match &acl.geosite {
                Some(path) => GeoSource::Explicit(path.clone()),
                None => GeoSource::Auto {
                    path: PathBuf::from(DEFAULT_GEOSITE_FILE),
                    url: geosite_url,
                },
            },
            update_interval: interval,
            offline: AtomicBool::new(offline),
            geoip_cache: Mutex::new(None),
            geosite_cache: Mutex::new(None),
        })
    }

    /// Override the target paths used by auto-download (mainly for tests).
    pub fn with_auto_paths(mut self, geoip: PathBuf, geosite: PathBuf) -> Self {
        self.geoip = match self.geoip {
            GeoSource::Auto { url, .. } => GeoSource::Auto { path: geoip, url },
            other => other,
        };
        self.geosite = match self.geosite {
            GeoSource::Auto { url, .. } => GeoSource::Auto { path: geosite, url },
            other => other,
        };
        self
    }

    /// Override the download URLs.
    pub fn with_urls(mut self, geoip_url: &str, geosite_url: &str) -> Self {
        if let GeoSource::Auto { path, .. } = &self.geoip {
            self.geoip = GeoSource::Auto {
                path: path.clone(),
                url: geoip_url.to_owned(),
            };
        }
        if let GeoSource::Auto { path, .. } = &self.geosite {
            self.geosite = GeoSource::Auto {
                path: path.clone(),
                url: geosite_url.to_owned(),
            };
        }
        self
    }

    /// Override the refresh interval.
    pub fn with_update_interval(mut self, interval: Duration) -> Self {
        self.update_interval = interval;
        self
    }

    /// Set offline (validate-only) mode.
    pub fn with_offline(self, offline: bool) -> Self {
        self.set_offline(offline);
        self
    }

    /// Toggle offline (validate-only) mode.
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    pub fn update_interval(&self) -> Duration {
        self.update_interval
    }

    pub fn is_offline(&self) -> bool {
        self.offline.load(Ordering::SeqCst)
    }

    /// True when GeoIP uses auto-download (path was empty in the config).
    pub fn auto_geoip(&self) -> bool {
        matches!(self.geoip, GeoSource::Auto { .. })
    }

    /// True when GeoSite uses auto-download (path was empty in the config).
    pub fn auto_geosite(&self) -> bool {
        matches!(self.geosite, GeoSource::Auto { .. })
    }

    pub fn geoip_path(&self) -> Option<&Path> {
        match &self.geoip {
            GeoSource::Explicit(path) | GeoSource::Auto { path, .. } => Some(path),
            GeoSource::Disabled => None,
        }
    }

    pub fn geosite_path(&self) -> Option<&Path> {
        match &self.geosite {
            GeoSource::Explicit(path) | GeoSource::Auto { path, .. } => Some(path),
            GeoSource::Disabled => None,
        }
    }

    pub fn cached_geoip(&self) -> Option<Arc<GeoIpDb>> {
        self.geoip_cache.lock().unwrap().clone()
    }

    pub fn cached_geosite(&self) -> Option<Arc<GeoSiteDb>> {
        self.geosite_cache.lock().unwrap().clone()
    }

    /// Load the GeoIP database, downloading/refreshing it in auto mode.
    pub fn load_geoip(&self) -> Result<Arc<GeoIpDb>> {
        if let Some(db) = self.cached_geoip() {
            return Ok(db);
        }
        let db = match &self.geoip {
            GeoSource::Disabled => bail!("GeoIP database not available; configure acl.geoip"),
            GeoSource::Explicit(path) => Arc::new(GeoIpDb::load(path)?),
            GeoSource::Auto { path, url } => {
                if self.is_offline() {
                    match GeoIpDb::load(path) {
                        Ok(db) => Arc::new(db),
                        Err(err) => {
                            bail!("GeoIP database not available (auto-download deferred): {err:#}")
                        }
                    }
                } else {
                    ensure_auto_geoip(path, url, self.update_interval)
                        .context("GeoIP database not available")?
                }
            }
        };
        *self.geoip_cache.lock().unwrap() = Some(db.clone());
        Ok(db)
    }

    /// Load the GeoSite database, downloading/refreshing it in auto mode.
    pub fn load_geosite(&self) -> Result<Arc<GeoSiteDb>> {
        if let Some(db) = self.cached_geosite() {
            return Ok(db);
        }
        let db = match &self.geosite {
            GeoSource::Disabled => bail!("GeoSite database not available; configure acl.geosite"),
            GeoSource::Explicit(path) => Arc::new(GeoSiteDb::load(path)?),
            GeoSource::Auto { path, url } => {
                if self.is_offline() {
                    match GeoSiteDb::load(path) {
                        Ok(db) => Arc::new(db),
                        Err(err) => bail!(
                            "GeoSite database not available (auto-download deferred): {err:#}"
                        ),
                    }
                } else {
                    ensure_auto_geosite(path, url, self.update_interval)
                        .context("GeoSite database not available")?
                }
            }
        };
        *self.geosite_cache.lock().unwrap() = Some(db.clone());
        Ok(db)
    }

    /// Reload the GeoIP database from disk, downloading it in auto mode when
    /// stale or missing. On error the previous cache entry is kept.
    pub fn refresh_geoip(&self) -> Result<Arc<GeoIpDb>> {
        let db = match &self.geoip {
            GeoSource::Disabled => bail!("GeoIP database not available; configure acl.geoip"),
            GeoSource::Explicit(path) => Arc::new(GeoIpDb::load(path)?),
            GeoSource::Auto { path, url } => {
                if self.is_offline() {
                    Arc::new(GeoIpDb::load(path)?)
                } else {
                    ensure_auto_geoip(path, url, self.update_interval)
                        .context("GeoIP database not available")?
                }
            }
        };
        *self.geoip_cache.lock().unwrap() = Some(db.clone());
        Ok(db)
    }

    /// Reload the GeoSite database; see [`Self::refresh_geoip`].
    pub fn refresh_geosite(&self) -> Result<Arc<GeoSiteDb>> {
        let db = match &self.geosite {
            GeoSource::Disabled => bail!("GeoSite database not available; configure acl.geosite"),
            GeoSource::Explicit(path) => Arc::new(GeoSiteDb::load(path)?),
            GeoSource::Auto { path, url } => {
                if self.is_offline() {
                    Arc::new(GeoSiteDb::load(path)?)
                } else {
                    ensure_auto_geosite(path, url, self.update_interval)
                        .context("GeoSite database not available")?
                }
            }
        };
        *self.geosite_cache.lock().unwrap() = Some(db.clone());
        Ok(db)
    }
}

fn should_download(path: &Path, interval: Duration) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return true;
    };
    if meta.len() == 0 {
        return true;
    }
    match meta.modified() {
        Ok(modified) => SystemTime::now()
            .duration_since(modified)
            .map(|age| age > interval)
            .unwrap_or(false),
        Err(_) => true,
    }
}

fn ensure_auto_geoip(path: &Path, url: &str, interval: Duration) -> Result<Arc<GeoIpDb>> {
    if !should_download(path, interval) {
        match GeoIpDb::load(path) {
            Ok(db) => return Ok(Arc::new(db)),
            Err(_) => {
                // Existing file is broken; fall through to download it again.
            }
        }
    }
    let download = download_and_check(path, url, "GeoIP", |tmp| GeoIpDb::load(tmp).map(|_| ()));
    if let Err(err) = download {
        if path.exists() {
            // Fall back to the previous database file.
            return Ok(Arc::new(GeoIpDb::load(path)?));
        }
        return Err(err);
    }
    Ok(Arc::new(GeoIpDb::load(path)?))
}

fn ensure_auto_geosite(path: &Path, url: &str, interval: Duration) -> Result<Arc<GeoSiteDb>> {
    if !should_download(path, interval) {
        match GeoSiteDb::load(path) {
            Ok(db) => return Ok(Arc::new(db)),
            Err(_) => {
                // Existing file is broken; fall through to download it again.
            }
        }
    }
    let download = download_and_check(path, url, "GeoSite", |tmp| GeoSiteDb::load(tmp).map(|_| ()));
    if let Err(err) = download {
        if path.exists() {
            crate::log_warn!("failed to download database", "error" => &err);
            return Ok(Arc::new(GeoSiteDb::load(path)?));
        }
        return Err(err);
    }
    Ok(Arc::new(GeoSiteDb::load(path)?))
}

fn download_and_check(
    path: &Path,
    url: &str,
    label: &str,
    check: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    crate::log_info!(
        "downloading database",
        "filename" => path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| label.to_owned()),
        "url" => url
    );
    let bytes = block_on(download_bytes(url))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".hysteria-geoloader.dlpart.{}.{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    let result = (|| -> Result<()> {
        std::fs::write(&tmp, &bytes)
            .with_context(|| format!("writing temporary database {}", tmp.display()))?;
        check(&tmp).context("integrity check failed")?;
        std::fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

async fn download_bytes(url: &str) -> Result<Vec<u8>> {
    install_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .context("building HTTP client")?;
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("downloading {url}: HTTP status {status}");
    }
    if let Some(len) = response.content_length()
        && len > MAX_GEO_DOWNLOAD_BYTES
    {
        bail!("downloading {url}: database too large ({len} bytes)");
    }
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("reading response from {url}"))?;
    if bytes.len() as u64 > MAX_GEO_DOWNLOAD_BYTES {
        bail!(
            "downloading {url}: database too large ({} bytes)",
            bytes.len()
        );
    }
    Ok(bytes.to_vec())
}

static CRYPTO_PROVIDER: Once = Once::new();

fn install_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Run a future to completion, even when called from inside a Tokio runtime
/// (the download runs on its own thread with its own runtime).
fn block_on<F>(future: F) -> F::Output
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("build geo download runtime");
                    rt.block_on(future)
                })
                .join()
                .expect("geo download thread panicked")
        })
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build geo download runtime");
        rt.block_on(future)
    }
}

/// Tiny protobuf encoders used by unit tests in this crate.
#[cfg(test)]
pub(crate) mod test_util {
    use super::WIRE_LEN;

    pub(crate) fn varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    pub(crate) fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
        varint(u64::from(field) << 3, out);
        varint(value, out);
    }

    pub(crate) fn field_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | u64::from(WIRE_LEN), out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    pub(crate) fn cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, ip, &mut out);
        field_varint(2, u64::from(prefix), &mut out);
        out
    }

    pub(crate) fn geoip_entry(code: &str, cidrs: &[Vec<u8>], inverse: bool) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, code.as_bytes(), &mut out);
        for cidr in cidrs {
            field_bytes(2, cidr, &mut out);
        }
        if inverse {
            field_varint(3, 1, &mut out);
        }
        out
    }

    pub(crate) fn geoip_list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            field_bytes(1, entry, &mut out);
        }
        out
    }

    pub(crate) fn domain(kind: u64, value: &str, attrs: &[(&str, Option<u64>)]) -> Vec<u8> {
        let mut out = Vec::new();
        field_varint(1, kind, &mut out);
        field_bytes(2, value.as_bytes(), &mut out);
        for (key, bool_value) in attrs {
            let mut attr = Vec::new();
            field_bytes(1, key.as_bytes(), &mut attr);
            if let Some(value) = bool_value {
                field_varint(2, *value, &mut attr);
            }
            field_bytes(3, &attr, &mut out);
        }
        out
    }

    pub(crate) fn geosite_entry(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, code.as_bytes(), &mut out);
        for domain in domains {
            field_bytes(2, domain, &mut out);
        }
        out
    }

    pub(crate) fn geosite_list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            field_bytes(1, entry, &mut out);
        }
        out
    }

    pub(crate) fn fixture_geoip() -> Vec<u8> {
        geoip_list(&[
            geoip_entry(
                "CN",
                &[cidr(&[1, 0, 1, 0], 24), cidr(&[240, 0, 0, 0], 4)],
                false,
            ),
            geoip_entry("PRIVATE", &[cidr(&[127, 0, 0, 0], 8)], false),
            geoip_entry("NOT", &[cidr(&[10, 0, 0, 0], 8)], true),
            geoip_entry(
                "V6",
                &[cidr(
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                )],
                false,
            ),
            geoip_entry(
                "MAPPED",
                &[cidr(
                    &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 0, 0],
                    112,
                )],
                false,
            ),
        ])
    }

    pub(crate) fn fixture_geosite() -> Vec<u8> {
        geosite_list(&[
            geosite_entry(
                "TEST",
                &[
                    domain(3, "full.example", &[]),
                    domain(2, "root.example", &[]),
                    domain(0, "plainword", &[]),
                    domain(1, r"^cdn[0-9]+\.regex\.example$", &[]),
                    domain(1, r"tracker[0-9]+\.example", &[]),
                    domain(
                        2,
                        "attributed.example",
                        &[("cn", Some(1)), ("ads", Some(1))],
                    ),
                    domain(2, "cn-only.example", &[("cn", Some(1))]),
                    domain(2, "not-cn.example", &[("!cn", Some(1))]),
                    domain(2, "false-attr.example", &[("cn", Some(0))]),
                    domain(2, "bare-attr.example", &[("cn", None)]),
                ],
            ),
            geosite_entry("BADREGEX", &[domain(1, "(unclosed", &[])]),
            geosite_entry("LOCAL", &[domain(3, "localhost", &[("cn", Some(1))])]),
            geosite_entry("LOCALADS", &[domain(3, "localhost", &[("ads", Some(1))])]),
            geosite_entry("LOCALROOT", &[domain(2, "localhost", &[])]),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{test_util::*, *};

    #[test]
    fn parses_geoip_entries_and_matches() {
        let db = GeoIpDb::parse(&fixture_geoip()).unwrap();
        assert_eq!(db.len(), 5);
        assert_eq!(db.entry("cn").unwrap().code, "CN");
        assert_eq!(db.entry("CN").unwrap().cidrs.len(), 2);
        assert!(db.entry("not").unwrap().inverse);
        assert!(db.entry("missing").is_none());

        let cn = db.matcher("CN").unwrap();
        assert!(cn.matches("1.0.1.7".parse().unwrap()));
        assert!(cn.matches("240.1.2.3".parse().unwrap()));
        assert!(!cn.matches("1.0.2.7".parse().unwrap()));
        assert!(!cn.matches("8.8.8.8".parse().unwrap()));
        assert!(!cn.matches("2001:db8::1".parse().unwrap()));
        assert!(cn.matches("::ffff:1.0.1.7".parse().unwrap()));

        let v6 = db.matcher("v6").unwrap();
        assert!(v6.matches("2001:db8::1".parse().unwrap()));
        assert!(v6.matches("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.matches("2001:db9::1".parse().unwrap()));
        assert!(!v6.matches("1.0.1.7".parse().unwrap()));

        let inverse = db.matcher("not").unwrap();
        assert!(!inverse.matches("10.1.2.3".parse().unwrap()));
        assert!(inverse.matches("11.1.2.3".parse().unwrap()));

        let mapped = db.matcher("mapped").unwrap();
        assert!(mapped.matches("192.168.1.9".parse().unwrap()));
        assert!(mapped.matches("::ffff:192.168.1.9".parse().unwrap()));
        assert!(!mapped.matches("192.169.1.9".parse().unwrap()));
    }

    #[test]
    fn parses_geosite_entries_and_matches() {
        let db = GeoSiteDb::parse(&fixture_geosite()).unwrap();
        assert_eq!(db.len(), 5);
        let entry = db.entry("test").unwrap();
        assert_eq!(entry.code, "TEST");
        assert_eq!(entry.domains.len(), 10);

        let m = db.matcher("TEST").unwrap();
        // Full
        assert!(m.matches("full.example"));
        assert!(m.matches("FULL.EXAMPLE"));
        assert!(m.matches("full.example."));
        assert!(!m.matches("sub.full.example"));
        assert!(!m.matches("full.example.evil"));
        // RootDomain
        assert!(m.matches("root.example"));
        assert!(m.matches("a.root.example"));
        assert!(m.matches("a.b.root.example"));
        assert!(!m.matches("notroot.example"));
        assert!(!m.matches("root.example.evil"));
        // Plain
        assert!(m.matches("my-plainword-site.example"));
        assert!(m.matches("plainword"));
        assert!(!m.matches("plain.example"));
        // Regex (unanchored, like Go's regexp.MatchString)
        assert!(m.matches("cdn12.regex.example"));
        assert!(!m.matches("cdn.regex.example"));
        assert!(!m.matches("xcdn12.regex.example"));
        assert!(m.matches("sub.tracker7.example.org"));
        assert!(!m.matches("tracker.example"));
        // Attributes
        let cn = db.matcher("test@cn").unwrap();
        assert!(cn.matches("attributed.example"));
        assert!(cn.matches("cn-only.example"));
        assert!(cn.matches("bare-attr.example"));
        assert!(!cn.matches("not-cn.example"));
        assert!(!cn.matches("false-attr.example"));
        assert!(!cn.matches("root.example"));
        let cn_ads = db.matcher("test@cn@ads").unwrap();
        assert!(cn_ads.matches("attributed.example"));
        assert!(!cn_ads.matches("cn-only.example"));
        let not_cn = db.matcher("test@!cn").unwrap();
        assert!(not_cn.matches("not-cn.example"));
        assert!(!not_cn.matches("cn-only.example"));
    }

    #[test]
    fn parses_ipv4_mapped_cidrs_and_skips_unknown_fields() {
        // Unknown top-level and nested fields (including fixed32/fixed64 and
        // length-delimited) must be skipped without breaking decoding.
        let mut entry = Vec::new();
        field_bytes(1, b"XX", &mut entry);
        let mut cidr = Vec::new();
        field_bytes(1, &[10, 0, 0, 0], &mut cidr);
        field_varint(2, 8, &mut cidr);
        field_varint(99, 12345, &mut cidr);
        field_bytes(2, &cidr, &mut entry);
        field_bytes(4, &[1, 2, 3, 4], &mut entry); // resource_hash
        field_bytes(5, b"XX-CODE", &mut entry); // code
        let mut list = Vec::new();
        field_bytes(1, &entry, &mut list);
        field_varint(7, 9, &mut list);
        field_bytes(8, b"ignored", &mut list);
        let db = GeoIpDb::parse(&list).unwrap();
        assert!(
            db.matcher("xx")
                .unwrap()
                .matches("10.1.2.3".parse().unwrap())
        );
    }

    #[test]
    fn rejects_corrupt_protobuf() {
        for (bytes, needle) in [
            (vec![0x80u8], "truncated protobuf varint"),
            (vec![0x00u8], "invalid protobuf field number"),
            (vec![0x0au8, 0x05, 0x01, 0x02], "truncated protobuf field"),
            (vec![0x0bu8], "invalid protobuf wire type"),
            (vec![0x16u8], "unsupported protobuf wire type"),
            (b"not a protobuf".to_vec(), "unsupported protobuf wire type"),
        ] {
            let err = GeoIpDb::parse(&bytes).unwrap_err();
            assert!(format!("{err:#}").contains(needle), "{bytes:?}: {err:#}");
        }
        // A varint that would overflow u64.
        let err = GeoIpDb::parse(&[
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
        ])
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("protobuf varint overflows u64"),
            "{err:#}"
        );
    }

    #[test]
    fn rejects_invalid_geoip_entries() {
        // CIDR with a 5-byte IP.
        let bad = geoip_list(&[geoip_entry("XX", &[cidr(&[1, 2, 3, 4, 5], 24)], false)]);
        let err = GeoIpDb::parse(&bad).unwrap_err();
        assert!(
            format!("{err:#}").contains("invalid CIDR IP length 5"),
            "{err:#}"
        );

        // IPv4 prefix out of range.
        let bad = geoip_list(&[geoip_entry("XX", &[cidr(&[1, 2, 3, 4], 33)], false)]);
        let err = GeoIpDb::parse(&bad).unwrap_err();
        assert!(
            format!("{err:#}").contains("invalid IPv4 CIDR prefix /33"),
            "{err:#}"
        );

        // IPv6 prefix out of range.
        let bad = geoip_list(&[geoip_entry("XX", &[cidr(&[0; 16], 129)], false)]);
        let err = GeoIpDb::parse(&bad).unwrap_err();
        assert!(
            format!("{err:#}").contains("invalid IPv6 CIDR prefix /129"),
            "{err:#}"
        );

        // Missing CIDR ip.
        let mut c = Vec::new();
        field_varint(2, 8, &mut c);
        let bad = geoip_list(&[geoip_entry("XX", &[c], false)]);
        let err = GeoIpDb::parse(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("CIDR is missing ip"), "{err:#}");

        // Missing/empty country code.
        let bad = geoip_list(&[geoip_entry("", &[], false)]);
        let err = GeoIpDb::parse(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("empty country_code"), "{err:#}");
        let mut no_code = Vec::new();
        field_bytes(2, &cidr(&[1, 2, 3, 4], 32), &mut no_code);
        let err = GeoIpDb::parse(&geoip_list(&[no_code])).unwrap_err();
        assert!(
            format!("{err:#}").contains("missing country_code"),
            "{err:#}"
        );

        // Invalid UTF-8 in country code.
        let mut entry = Vec::new();
        field_bytes(1, &[0xff], &mut entry);
        let err = GeoIpDb::parse(&geoip_list(&[entry])).unwrap_err();
        assert!(format!("{err:#}").contains("invalid UTF-8"), "{err:#}");
    }

    #[test]
    fn rejects_invalid_geosite_entries() {
        let bad = geosite_list(&[geosite_entry("XX", &[domain(9, "x", &[])])]);
        let err = GeoSiteDb::parse(&bad).unwrap_err();
        assert!(
            format!("{err:#}").contains("unsupported Domain.type 9"),
            "{err:#}"
        );

        let bad = geosite_list(&[geosite_entry("XX", &[domain(0, "x", &[("", Some(1))])])]);
        let err = GeoSiteDb::parse(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("empty key"), "{err:#}");

        let mut attr = Vec::new();
        field_varint(2, 1, &mut attr);
        let mut dom = Vec::new();
        field_bytes(2, b"x", &mut dom);
        field_bytes(3, &attr, &mut dom);
        let bad = geosite_list(&[geosite_entry("XX", &[dom])]);
        let err = GeoSiteDb::parse(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("missing key"), "{err:#}");

        let bad = geosite_list(&[geosite_entry("", &[domain(0, "x", &[])])]);
        let err = GeoSiteDb::parse(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("empty country_code"), "{err:#}");

        let mut no_code = Vec::new();
        field_bytes(2, &domain(0, "x", &[]), &mut no_code);
        let err = GeoSiteDb::parse(&geosite_list(&[no_code])).unwrap_err();
        assert!(
            format!("{err:#}").contains("missing country_code"),
            "{err:#}"
        );
    }

    #[test]
    fn reports_unknown_codes_and_bad_regexes() {
        let ipdb = GeoIpDb::parse(&fixture_geoip()).unwrap();
        let err = ipdb.matcher("zz").unwrap_err();
        assert!(
            format!("{err:#}").contains("GeoIP country code zz not found"),
            "{err:#}"
        );
        assert!(ipdb.matcher("").is_err());

        let sitedb = GeoSiteDb::parse(&fixture_geosite()).unwrap();
        let err = sitedb.matcher("missing").unwrap_err();
        assert!(
            format!("{err:#}").contains("GeoSite name missing not found"),
            "{err:#}"
        );
        let err = sitedb.matcher("").unwrap_err();
        assert!(format!("{err:#}").contains("empty GeoSite name"), "{err:#}");
        let err = sitedb.matcher("test@").unwrap_err();
        assert!(
            format!("{err:#}").contains("empty GeoSite attribute"),
            "{err:#}"
        );
        let err = sitedb.matcher("badregex").unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("compiling GeoSite badregex"), "{text}");
        assert!(text.contains("invalid GeoSite regex"), "{text}");
    }

    #[test]
    fn builtin_private_fallback() {
        let m = GeoIpMatcher::private();
        for addr in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(m.matches(addr.parse().unwrap()), "{addr} should be private");
        }
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "2001:4860:4860::8888",
            "2400:cb00::1",
        ] {
            assert!(!m.matches(addr.parse().unwrap()), "{addr} should be public");
        }
        assert!(m.matches("::ffff:127.0.0.1".parse().unwrap()));
        assert!(m.matches("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!m.matches("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn merges_ranges_and_handles_inverse() {
        let cidrs: Vec<IpNet> = ["10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/9", "11.0.0.0/8"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let m = GeoIpMatcher::from_cidrs(&cidrs, false);
        for addr in [
            "10.0.0.0",
            "10.1.2.3",
            "10.255.255.255",
            "11.0.0.0",
            "11.255.255.255",
        ] {
            assert!(m.matches(addr.parse().unwrap()), "{addr}");
        }
        assert!(!m.matches("9.255.255.255".parse().unwrap()));
        assert!(!m.matches("12.0.0.0".parse().unwrap()));

        let inverse = GeoIpMatcher::from_cidrs(&cidrs, true);
        assert!(!inverse.matches("10.1.2.3".parse().unwrap()));
        assert!(inverse.matches("12.0.0.0".parse().unwrap()));

        let empty = GeoIpMatcher::from_cidrs(&[], false);
        assert!(!empty.matches("1.2.3.4".parse().unwrap()));
        let empty_inverse = GeoIpMatcher::from_cidrs(&[], true);
        assert!(empty_inverse.matches("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn attribute_values_are_respected() {
        // bool false and int 0 disable an attribute; absent typed value enables it.
        let mut int_attr = Vec::new();
        field_bytes(1, b"cn", &mut int_attr);
        field_varint(3, 0, &mut int_attr);
        let mut dom = Vec::new();
        field_varint(1, 2, &mut dom);
        field_bytes(2, b"int-zero.example", &mut dom);
        field_bytes(3, &int_attr, &mut dom);

        // Parse the int-zero domain to make sure it is dropped.
        let mut site = Vec::new();
        field_bytes(1, b"T", &mut site);
        field_bytes(2, &dom, &mut site);
        let db = GeoSiteDb::parse(&geosite_list(&[site])).unwrap();
        assert!(db.entry("t").unwrap().domains[0].attrs.is_empty());
        assert!(!db.matcher("t@cn").unwrap().matches("int-zero.example"));

        // int nonzero and bare key count as present.
        let mut int_attr = Vec::new();
        field_bytes(1, b"ads", &mut int_attr);
        field_varint(3, 7, &mut int_attr);
        let mut dom2 = Vec::new();
        field_varint(1, 2, &mut dom2);
        field_bytes(2, b"int-seven.example", &mut dom2);
        field_bytes(3, &int_attr, &mut dom2);
        let mut bare = Vec::new();
        field_bytes(1, b"ads", &mut bare);
        let mut dom3 = Vec::new();
        field_varint(1, 2, &mut dom3);
        field_bytes(2, b"bare.example", &mut dom3);
        field_bytes(3, &bare, &mut dom3);
        let mut site = Vec::new();
        field_bytes(1, b"T", &mut site);
        field_bytes(2, &dom2, &mut site);
        field_bytes(2, &dom3, &mut site);
        let db = GeoSiteDb::parse(&geosite_list(&[site])).unwrap();
        let m = db.matcher("t@ads").unwrap();
        assert!(m.matches("int-seven.example"));
        assert!(m.matches("bare.example"));
    }

    #[test]
    #[ignore = "requires v2fly data under /tmp/hysteria-upstream"]
    fn parses_upstream_v2fly_databases() {
        let dir = Path::new("/tmp/hysteria-upstream/extras/outbounds/acl/v2geo");
        let ipdb = GeoIpDb::load(&dir.join("geoip.dat")).unwrap();
        assert_eq!(ipdb.len(), 252);
        let cn = ipdb.matcher("cn").unwrap();
        assert!(cn.matches("1.0.1.1".parse().unwrap()));
        assert!(!cn.matches("8.8.8.8".parse().unwrap()));
        let us = ipdb.matcher("us").unwrap();
        assert!(us.matches("73.222.1.100".parse().unwrap()));
        assert!(!us.matches("123.123.123.123".parse().unwrap()));
        assert!(us.matches("2607:f8b0:4005:80c::2004".parse().unwrap()));
        let private = ipdb.matcher("private").unwrap();
        assert!(private.matches("127.0.0.1".parse().unwrap()));
        assert!(private.matches("::1".parse().unwrap()));
        assert!(!private.matches("8.8.8.8".parse().unwrap()));

        let sitedb = GeoSiteDb::load(&dir.join("geosite.dat")).unwrap();
        assert_eq!(sitedb.len(), 1204);
        // Every regex in the shipped database must compile with the `regex`
        // crate (Go's RE2 syntax is compatible for all shipped patterns).
        let mut regexes = 0;
        for entry in sitedb.entries() {
            let matcher = GeoSiteMatcher::new(entry, &[]).unwrap();
            regexes += entry
                .domains
                .iter()
                .filter(|domain| domain.kind == DomainKind::Regex)
                .count();
            drop(matcher);
        }
        assert_eq!(regexes, 407);
        let google = sitedb.matcher("google").unwrap();
        assert!(google.matches("www.google.com"));
        assert!(google.matches("adservice.google.co.uk"));
        assert!(!google.matches("example.com"));
        let apple = sitedb.matcher("apple").unwrap();
        assert!(apple.matches("poop.i-book.com"));
        assert!(apple.matches("cdn4.apple-mapkit.com"));
        assert!(apple.matches("courier-push-apple.com.akadns.net"));
        let apple_cn = sitedb.matcher("apple@cn").unwrap();
        assert!(apple_cn.matches("bag.itunes.apple.com"));
        assert!(!apple_cn.matches("mr-apple.com.tw"));
        let netflix = sitedb.matcher("netflix").unwrap();
        assert!(netflix.matches("dualstack.apiproxy-123.amazonaws.com"));
        assert!(!netflix.matches("www.netflix.com.evil"));
        let cn = sitedb.matcher("cn").unwrap();
        assert!(cn.matches("www.baidu.com"));
        assert!(!cn.matches("www.google.com"));
        let geolocation = sitedb.matcher("geolocation-!cn").unwrap();
        assert!(geolocation.matches("www.google.com"));
    }

    // -----------------------------------------------------------------------
    // GeoLoader auto-download tests
    // -----------------------------------------------------------------------

    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    struct MockHttp {
        url: String,
        hits: Arc<AtomicUsize>,
        body: Arc<Mutex<(u16, Vec<u8>)>>,
    }

    impl MockHttp {
        fn start(body: Vec<u8>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let body = Arc::new(Mutex::new((200u16, body)));
            let hits2 = hits.clone();
            let body2 = body.clone();
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    let hits = hits2.clone();
                    let body = body2.clone();
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        let mut req = Vec::new();
                        loop {
                            let Ok(n) = stream.read(&mut buf) else { return };
                            if n == 0 {
                                return;
                            }
                            req.extend_from_slice(&buf[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        let (status, payload) = body.lock().unwrap().clone();
                        let head = format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&payload);
                        let _ = stream.flush();
                    });
                }
            });
            Self {
                url: format!("http://{addr}/geoip.dat"),
                hits,
                body,
            }
        }

        fn set(&self, status: u16, body: Vec<u8>) {
            *self.body.lock().unwrap() = (status, body);
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    fn auto_loader(dir: &Path, url: &str, interval: Duration) -> GeoLoader {
        GeoLoader::auto()
            .with_auto_paths(dir.join("geoip.dat"), dir.join("geosite.dat"))
            .with_urls(url, url)
            .with_update_interval(interval)
    }

    #[test]
    fn geoloader_downloads_auto_geoip_and_caches() {
        let dir = tempfile::tempdir().unwrap();
        let server = MockHttp::start(fixture_geoip());
        let loader = auto_loader(dir.path(), &server.url, DEFAULT_GEO_UPDATE_INTERVAL);
        let db = loader.load_geoip().unwrap();
        assert!(db.entry("cn").is_some());
        assert_eq!(server.hits(), 1);
        assert!(dir.path().join("geoip.dat").exists());
        // Cached on the second load: no extra request.
        let db2 = loader.load_geoip().unwrap();
        assert!(Arc::ptr_eq(&db, &db2));
        assert_eq!(server.hits(), 1);
        // No temporary download files are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("dlpart"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn geoloader_downloads_geosite_and_refreshes() {
        let dir = tempfile::tempdir().unwrap();
        let server = MockHttp::start(fixture_geosite());
        let loader = auto_loader(dir.path(), &server.url, Duration::ZERO);
        let db = loader.load_geosite().unwrap();
        assert!(db.entry("local").is_some());
        assert_eq!(server.hits(), 1);
        // A newer database is picked up on refresh.
        let newer = geosite_list(&[geosite_entry("NEW", &[domain(3, "new.example", &[])])]);
        server.set(200, newer);
        let db2 = loader.refresh_geosite().unwrap();
        assert!(db2.entry("new").is_some());
        assert_eq!(server.hits(), 2);
        assert!(loader.cached_geosite().unwrap().entry("new").is_some());
    }

    #[test]
    fn geoloader_integrity_failure_falls_back_to_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geoip.dat");
        std::fs::write(&path, fixture_geoip()).unwrap();
        let server = MockHttp::start(b"not a protobuf".to_vec());
        let loader = auto_loader(dir.path(), &server.url, Duration::ZERO);
        // Existing file is stale (interval zero) so a download is attempted,
        // but the corrupt download is rejected and the old file is used.
        let db = loader.load_geoip().unwrap();
        assert!(db.entry("cn").is_some());
        assert_eq!(server.hits(), 1);
        // Existing file was not replaced by the corrupt payload.
        assert_eq!(std::fs::read(&path).unwrap(), fixture_geoip());
    }

    #[test]
    fn geoloader_failed_download_without_file_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let server = MockHttp::start(b"nope".to_vec());
        server.set(404, b"missing".to_vec());
        let loader = auto_loader(dir.path(), &server.url, DEFAULT_GEO_UPDATE_INTERVAL);
        let err = format!("{:#}", loader.load_geoip().unwrap_err());
        assert!(err.contains("GeoIP database not available"), "{err}");
        assert!(err.contains("404"), "{err}");
        assert!(!dir.path().join("geoip.dat").exists());
    }

    #[test]
    fn geoloader_offline_mode_defers_missing_and_loads_existing() {
        let dir = tempfile::tempdir().unwrap();
        let loader = GeoLoader::auto()
            .with_auto_paths(dir.path().join("geoip.dat"), dir.path().join("geosite.dat"))
            .with_urls(
                "http://127.0.0.1:1/geoip.dat",
                "http://127.0.0.1:1/geosite.dat",
            )
            .with_offline(true);
        let err = format!("{:#}", loader.load_geoip().unwrap_err());
        assert!(err.contains("auto-download deferred"), "{err}");
        assert!(err.contains("GeoIP database not available"), "{err}");
        // Once the file exists, offline validation loads it without network.
        std::fs::write(dir.path().join("geoip.dat"), fixture_geoip()).unwrap();
        let loader = GeoLoader::auto()
            .with_auto_paths(dir.path().join("geoip.dat"), dir.path().join("geosite.dat"))
            .with_urls(
                "http://127.0.0.1:1/geoip.dat",
                "http://127.0.0.1:1/geosite.dat",
            )
            .with_offline(true);
        assert!(loader.load_geoip().unwrap().entry("cn").is_some());
    }

    #[test]
    fn geoloader_legacy_explicit_paths() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.dat");
        let loader = GeoLoader::legacy(Some(missing.clone()), None);
        let err = format!("{:#}", loader.load_geoip().unwrap_err());
        assert!(err.contains("reading GeoIP database"), "{err}");
        assert!(err.contains("missing.dat"), "{err}");
        let err = format!("{:#}", loader.load_geosite().unwrap_err());
        assert!(err.contains("GeoSite database not available"), "{err}");
        // Explicit files are loaded as-is.
        let path = dir.path().join("geoip.dat");
        std::fs::write(&path, fixture_geoip()).unwrap();
        let loader = GeoLoader::legacy(Some(path), None);
        assert!(loader.load_geoip().unwrap().entry("cn").is_some());
        assert!(!loader.auto_geoip());
    }

    #[test]
    fn geoloader_from_acl_parses_interval_and_env_urls() {
        let acl = crate::config::Acl {
            geo_update_interval: Some("3h".into()),
            ..Default::default()
        };
        let loader = GeoLoader::from_acl(&acl).unwrap();
        assert_eq!(loader.update_interval(), Duration::from_secs(3 * 3600));
        assert!(loader.auto_geoip() && loader.auto_geosite());
        let acl = crate::config::Acl {
            geo_update_interval: Some("0s".into()),
            ..Default::default()
        };
        assert_eq!(
            GeoLoader::from_acl(&acl).unwrap().update_interval(),
            DEFAULT_GEO_UPDATE_INTERVAL
        );
        let acl = crate::config::Acl {
            geo_update_interval: Some("nonsense".into()),
            ..Default::default()
        };
        let err = format!("{:#}", GeoLoader::from_acl(&acl).unwrap_err());
        assert!(err.contains("acl.geoUpdateInterval"), "{err}");
        let acl = crate::config::Acl {
            geoip: Some(PathBuf::from("custom-ip.dat")),
            geosite: Some(PathBuf::from("custom-site.dat")),
            ..Default::default()
        };
        let loader = GeoLoader::from_acl(&acl).unwrap();
        assert!(!loader.auto_geoip() && !loader.auto_geosite());
        assert_eq!(loader.geoip_path(), Some(Path::new("custom-ip.dat")));
    }
}
