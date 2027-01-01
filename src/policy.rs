//! Unified ACL engine: legacy rule translation, expr rules, matchers, GeoIP /
//! GeoSite, hijack and outbound selection.
//!
//! The engine mirrors Hysteria v2.14.1 `extras/outbounds/acl`:
//! - Legacy rules (`acl.file` / `acl.inline`) are parsed and translated into
//!   expr rules, then compiled by the same evaluator as `acl.rules`.
//! - `acl.rules` entries are either expr rules (`outbound`, optional `match`,
//!   optional `hijack`) or inline/file legacy rules spliced in place.
//! - Matchers (`domain`, `suffix`, `cidr`, `geoip`, `geosite`, `legacy`) are
//!   compiled once at rule-compile time and shared through a cache.
//! - First matching rule wins; a rule's `hijack` IP rewrites the destination
//!   host (the port is preserved).
//! - Compile errors include the rule source (`line N`, `rules[i]`, ...).
//!
//! `Policy::new` retains the pre-expr API used by the existing tests
//! (`Policy::new(fixed, &acl)` + `Policy::resolve`), including the old
//! `ACL line N` error prefixes and no auto-download when `acl.geoip` is unset.
//! The server pipeline uses [`Policy::compile`] with a [`GeoLoader`] built from
//! the full server config (auto-download + hot refresh).
//!
//! Legacy-syntax quirks preserved for backwards compatibility:
//! - A third (hijack) argument on a legacy rule is only accepted for
//!   `direct`/`default` outbounds and not for `geoip:`/`geosite:` rules.
//! - `geoip:` does not accept `@attributes`.
//! - `geoip:private` falls back to a built-in private CIDR list when no
//!   database (or no `PRIVATE` entry) is available.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ipnet::IpNet;

use crate::{
    config::{Acl, AclRule, format_addr, host_port},
    expr::{CompiledExpr, HostInfo, Matcher, MatcherFactory, MatcherKind, MatcherRef, RequestEnv},
    geo::{GeoIpMatcher, GeoLoader, GeoSiteMatcher, normalize_host, parse_geosite_spec},
};

// ---------------------------------------------------------------------------
// Request / match result types
// ---------------------------------------------------------------------------

/// Transport protocol of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Input to ACL matching, matching upstream `acl.Request`.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub proto: Protocol,
    /// Requested host, which may be a domain or an IP literal.
    pub host: String,
    pub port: u16,
    /// Resolved IPv4 address, if any.
    pub ipv4: Option<Ipv4Addr>,
    /// Resolved IPv6 address, if any.
    pub ipv6: Option<Ipv6Addr>,
    /// Authentication ID of the client.
    pub auth_id: String,
    /// Client address (IP and port), if known.
    pub client_addr: Option<SocketAddr>,
}

impl Request {
    pub fn new(proto: Protocol, host: impl Into<String>, port: u16) -> Self {
        Self {
            proto,
            host: host.into(),
            port,
            ..Default::default()
        }
    }

    pub fn with_ipv4(mut self, ip: Ipv4Addr) -> Self {
        self.ipv4 = Some(ip);
        self
    }

    pub fn with_ipv6(mut self, ip: Ipv6Addr) -> Self {
        self.ipv6 = Some(ip);
        self
    }

    pub fn with_auth(mut self, auth_id: impl Into<String>) -> Self {
        self.auth_id = auth_id.into();
        self
    }

    pub fn with_client(mut self, addr: SocketAddr) -> Self {
        self.client_addr = Some(addr);
        self
    }

    pub fn with_client_ip_port(mut self, ip: impl Into<IpAddr>, port: u16) -> Self {
        self.client_addr = Some(SocketAddr::new(ip.into(), port));
        self
    }

    fn client_ip_port(&self) -> (Option<IpAddr>, u16) {
        match self.client_addr {
            Some(addr) => (Some(addr.ip().to_canonical()), addr.port()),
            None => (None, 0),
        }
    }

    fn to_env(&self, host: &str) -> RequestEnv {
        let (client_ip, client_port) = self.client_ip_port();
        RequestEnv {
            proto: self.proto.as_str().to_owned(),
            host: host.to_owned(),
            port: self.port,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            auth_id: self.auth_id.clone(),
            client_ip,
            client_port,
        }
    }
}

/// A matched rule, for `acl test` and diagnostics.
#[derive(Clone, Debug)]
pub struct MatchedRule {
    pub index: usize,
    pub source: String,
    /// Outbound name as written in the rule.
    pub outbound: String,
    pub match_text: String,
    pub hijack: Option<IpAddr>,
}

/// Result of matching a request against the ACL.
#[derive(Clone, Debug, Default)]
pub struct MatchResult {
    /// Canonical (lower-case) outbound name; empty when no rule matched.
    pub outbound: String,
    pub hijack: Option<IpAddr>,
    pub rule: Option<MatchedRule>,
}

/// A rule in compiled (expr) form.
#[derive(Clone, Debug, Default)]
pub struct Rule {
    pub outbound: String,
    pub match_expr: String,
    pub hijack: String,
    pub source: String,
    /// True for rules translated from the legacy syntax.
    #[doc(hidden)]
    pub legacy: bool,
}

/// A parsed legacy text rule (`outbound(address[, protoPort[, hijack]])`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextRule {
    pub outbound: String,
    pub address: String,
    pub proto_port: String,
    pub hijack: String,
    pub line: usize,
}

// ---------------------------------------------------------------------------
// Legacy syntax parsing and translation
// ---------------------------------------------------------------------------

fn parse_text_line(line: &str, line_num: usize) -> Option<TextRule> {
    let open = line.find('(')?;
    let without_close = line.strip_suffix(')')?;
    let action = line[..open].trim();
    if action.is_empty()
        || !action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    if open + 1 > without_close.len() {
        return None;
    }
    let body = &without_close[open + 1..];
    let parts: Vec<&str> = body.split(',').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    // Upstream's regex requires each comma-separated field to be non-empty.
    if parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let address = parts[0].trim().to_owned();
    let proto_port = parts.get(1).map(|s| s.trim()).unwrap_or("").to_owned();
    let hijack = parts.get(2).map(|s| s.trim()).unwrap_or("").to_owned();
    Some(TextRule {
        outbound: action.to_owned(),
        address,
        proto_port,
        hijack,
        line: line_num,
    })
}

/// Parse the legacy ACL text syntax. Comments (`#`) and blank lines are
/// ignored; syntax errors report the line number and offending text.
pub fn parse_text_rules(text: &str) -> Result<Vec<TextRule>> {
    let mut rules = Vec::new();
    for (i, raw) in text.split('\n').enumerate() {
        let line_num = i + 1;
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let Some(rule) = parse_text_line(line, line_num) else {
            bail!("invalid syntax at line {line_num}: {line}");
        };
        rules.push(rule);
    }
    Ok(rules)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProtoPort {
    proto: Option<Protocol>,
    ports: Option<(u16, u16)>,
}

/// Parse a legacy protocol/port field:
/// `proto/port`, `proto/start-end`, `proto/*`, `proto`, `*/port`, `*/*`, `*`,
/// or empty (all protocols and ports).
fn parse_proto_port(raw: &str) -> Option<ProtoPort> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "*" || s == "*/*" {
        return Some(ProtoPort {
            proto: None,
            ports: None,
        });
    }
    let (proto_part, port_part) = match s.split_once('/') {
        Some((p, rest)) => (p, Some(rest)),
        None => (s.as_str(), None),
    };
    let proto = match proto_part {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        "*" => None,
        _ => return None,
    };
    let Some(port_part) = port_part else {
        return Some(ProtoPort { proto, ports: None });
    };
    let port_part = port_part.trim();
    if port_part == "*" {
        return Some(ProtoPort { proto, ports: None });
    }
    let (start_raw, end_raw) = match port_part.split_once('-') {
        Some((a, b)) => (a, b),
        None => (port_part, port_part),
    };
    let start: u16 = start_raw.trim().parse().ok()?;
    let end: u16 = end_raw.trim().parse().ok()?;
    if start > end {
        return None;
    }
    Some(ProtoPort {
        proto,
        ports: Some((start, end)),
    })
}

/// Approximation of Go's `unicode.IsPrint` (letters, marks, numbers,
/// punctuation, symbols and ASCII space) used by `strconv.Quote`.
fn go_is_print(c: char) -> bool {
    let u = c as u32;
    if u < 0x80 {
        return (0x20..=0x7e).contains(&u);
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    if matches!(
        u,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE000..=0xF8FF
            | 0xFDD0..=0xFDEF
            | 0xFFFE
            | 0xFFFF
            | 0xF0000..=0xFFFFD
            | 0x100000..=0x10FFFD
    ) {
        return false;
    }
    // Noncharacters U+nFFFE and U+nFFFF in supplementary planes.
    !(u >= 0x10000 && (u & 0xFFFE) == 0xFFFE)
}

/// Quote a string the way Go's `strconv.Quote` does for the characters that
/// can appear in ACL patterns, producing an expr string literal.
fn quote_expr_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if (c as u32) >= 0x80 && !go_is_print(c) => {
                let u = c as u32;
                if u <= 0xFFFF {
                    out.push_str(&format!("\\u{u:04x}"));
                } else {
                    out.push_str(&format!("\\U{u:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn translate_text_rule(tr: TextRule, source: String, restrict_hijack: bool) -> Result<Rule> {
    let pp = parse_proto_port(&tr.proto_port).ok_or_else(|| {
        anyhow!(
            "error at {source}: invalid protocol/port: {}",
            tr.proto_port
        )
    })?;
    if restrict_hijack && !tr.hijack.is_empty() {
        let outbound = tr.outbound.to_ascii_lowercase();
        if outbound != "direct" && outbound != "default" {
            bail!("error at {source}: rewrite address is only supported for direct/default rules");
        }
        let addr = normalize_host(tr.address.trim());
        if addr.starts_with("geoip:") || addr.starts_with("geosite:") {
            bail!("error at {source}: rewrite address is not supported with geoip/geosite rules");
        }
    }
    let mut conds: Vec<String> = Vec::new();
    let addr = normalize_host(tr.address.trim());
    if addr != "*" && addr != "all" {
        conds.push(format!("legacy({})", quote_expr_string(&tr.address)));
    }
    match pp.proto {
        Some(Protocol::Tcp) => conds.push("proto == \"tcp\"".into()),
        Some(Protocol::Udp) => conds.push("proto == \"udp\"".into()),
        None => {}
    }
    if let Some((start, end)) = pp.ports {
        if start == end {
            conds.push(format!("dst.port == {start}"));
        } else {
            conds.push(format!("dst.port >= {start} && dst.port <= {end}"));
        }
    }
    let match_expr = if conds.is_empty() {
        "true".to_owned()
    } else {
        conds.join(" && ")
    };
    Ok(Rule {
        outbound: tr.outbound,
        match_expr,
        hijack: tr.hijack,
        source,
        legacy: true,
    })
}

fn translate_text_with(
    text: &str,
    base: &str,
    line_prefix: &str,
    restrict_hijack: bool,
) -> Result<Vec<Rule>> {
    let parsed = parse_text_rules(text).map_err(|err| {
        if base.is_empty() {
            err
        } else {
            anyhow!("{base}: {err:#}")
        }
    })?;
    let mut out = Vec::with_capacity(parsed.len());
    for tr in parsed {
        let source = if base.is_empty() {
            format!("{line_prefix} {}", tr.line)
        } else {
            format!("{base} {line_prefix} {}", tr.line)
        };
        out.push(translate_text_rule(tr, source, restrict_hijack)?);
    }
    Ok(out)
}

/// Translate legacy ACL text into expr rules (no outbound/geo validation, like
/// upstream `acl.TranslateText`). `source` is prepended to error messages.
pub fn translate_text(text: &str, source: &str) -> Result<Vec<Rule>> {
    translate_text_with(text, source, "line", false)
}

/// True when `go.yaml.in/yaml/v3` (used by upstream `acl translate`) would
/// resolve an unquoted scalar to a non-string (bool, null, number or
/// timestamp), forcing the encoder to double-quote it.
fn yaml_resolves_non_string(s: &str) -> bool {
    let hint = match s.as_bytes().first().copied() {
        Some(b'+' | b'-') => 'S',
        Some(b'0'..=b'9') => 'D',
        Some(b'y' | b'Y' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'o' | b'O' | b'~') => 'M',
        Some(b'.') => '.',
        _ => return false,
    };
    if matches!(
        s,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | "~"
            | "null"
            | "Null"
            | "NULL"
            | ".nan"
            | ".NaN"
            | ".NAN"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
    ) {
        return true;
    }
    match hint {
        'M' => false,
        '.' => yaml_float(s),
        'D' | 'S' => {
            if yaml_timestamp(s) {
                return true;
            }
            let plain = s.replace('_', "");
            yaml_int(&plain) || yaml_float(&plain) || yaml_base60_float(s)
        }
        _ => false,
    }
}

/// Go's `yamlStyleFloat` (underscores are removed by the caller).
fn yaml_float(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        i += 1;
    }
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    let mut frac_digits = 0;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        frac_digits = i - start;
    }
    if int_digits == 0 && frac_digits == 0 {
        return false;
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == bytes.len()
}

/// Go's `strconv.ParseInt(plain, 0, 64)` / `ParseUint` subset: optional sign,
/// decimal digits, or `0x`/`0b`/`0o` prefixed integers.
fn yaml_int(s: &str) -> bool {
    let digits = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    if digits.is_empty() {
        return false;
    }
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(bin) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        return !bin.is_empty() && bin.bytes().all(|b| matches!(b, b'0' | b'1'));
    }
    if let Some(oct) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        return !oct.is_empty() && oct.bytes().all(|b| matches!(b, b'0'..=b'7'));
    }
    digits.bytes().all(|b| b.is_ascii_digit())
}

/// Go's `isBase60Float` (YAML 1.1 sexagesimal floats), which the encoder also
/// quotes for backwards compatibility.
fn yaml_base60_float(s: &str) -> bool {
    let mut bytes = s.as_bytes();
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        bytes = &bytes[1..];
    }
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }
    let mut groups = 0;
    while i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let start = i;
        let mut value = 0u32;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            value = value * 10 + u32::from(bytes[i] - b'0');
            i += 1;
        }
        let len = i - start;
        if len == 0 || len > 2 || value > 59 {
            return false;
        }
        groups += 1;
    }
    if groups == 0 {
        return false;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }
    i == bytes.len()
}

/// Go's `parseTimestamp` subset: `YYYY-M-D` and RFC3339-ish date-time forms.
fn yaml_timestamp(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 8 || !bytes[..4].iter().all(u8::is_ascii_digit) || bytes[4] != b'-' {
        return false;
    }
    let year: u32 = s[..4].parse().unwrap_or(0);
    let rest = &s[5..];
    let (date, time) = match rest.find(['T', 't', ' ']) {
        Some(pos) => (&rest[..pos], Some((&rest[pos..pos + 1], &rest[pos + 1..]))),
        None => (rest, None),
    };
    let mut parts = date.split('-');
    let (Some(month), Some(day), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if month.is_empty() || month.len() > 2 || day.is_empty() || day.len() > 2 {
        return false;
    }
    let (Ok(month), Ok(day)) = (month.parse::<u32>(), day.parse::<u32>()) else {
        return false;
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > max_day {
        return false;
    }
    let Some((sep, time)) = time else {
        return true;
    };
    // HH:MM:SS[.fraction] with an optional timezone for the T/t forms.
    let bytes = time.as_bytes();
    if bytes.len() < 8
        || !bytes[0..2].iter().all(u8::is_ascii_digit)
        || bytes[2] != b':'
        || !bytes[3..5].iter().all(u8::is_ascii_digit)
        || bytes[5] != b':'
        || !bytes[6..8].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mut i = 8;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i == bytes.len() {
        return sep == " ";
    }
    if sep == " " {
        return false;
    }
    let zone = &time[i..];
    if zone == "Z" {
        return true;
    }
    let zb = zone.as_bytes();
    zb.len() == 6
        && matches!(zb[0], b'+' | b'-')
        && zb[1..3].iter().all(u8::is_ascii_digit)
        && zb[3] == b':'
        && zb[4..6].iter().all(u8::is_ascii_digit)
}

/// Go's `is_printable` (only the BMP subset, so astral characters count as
/// special and get escaped).
fn yaml_printable(c: char) -> bool {
    let u = c as u32;
    if u == 0x0A || (0x20..=0x7E).contains(&u) {
        return true;
    }
    if (0xA0..=0xD7FF).contains(&u) {
        return true;
    }
    if (0xE000..=0xFFFD).contains(&u) {
        return u != 0xFEFF;
    }
    false
}

fn yaml_special_char(c: char) -> bool {
    c == '\t' || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') || !yaml_printable(c)
}

/// True when Go's YAML emitter can write `s` as a plain scalar in block
/// context (no leading/trailing whitespace, no indicator conflicts).
fn yaml_plain_allowed(s: &str) -> bool {
    if s.is_empty() || s.starts_with("---") || s.starts_with("...") {
        return false;
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.first() == Some(&' ') || chars.last() == Some(&' ') {
        return false;
    }
    for (i, &c) in chars.iter().enumerate() {
        if yaml_special_char(c) {
            return false;
        }
        if i == 0 {
            match c {
                '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"'
                | '%' | '@' | '`' => return false,
                '?' | ':' | '-' => {
                    let next = chars.get(1).copied();
                    if next.is_none() || next.is_some_and(|n| n == ' ' || n == '\t') {
                        return false;
                    }
                }
                _ => {}
            }
        } else {
            match c {
                ':' => {
                    let next = chars.get(i + 1).copied();
                    if next.is_none() || next.is_some_and(|n| n == ' ' || n == '\t') {
                        return false;
                    }
                }
                '#' => {
                    if matches!(chars[i - 1], ' ' | '\t') {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    true
}

/// Escape one character the way Go's YAML emitter does inside a
/// double-quoted scalar (forced escape).
fn yaml_double_escape(c: char) -> String {
    match c {
        '\0' => "\\0".to_owned(),
        '\u{7}' => "\\a".to_owned(),
        '\u{8}' => "\\b".to_owned(),
        '\t' => "\\t".to_owned(),
        '\n' => "\\n".to_owned(),
        '\u{b}' => "\\v".to_owned(),
        '\u{c}' => "\\f".to_owned(),
        '\r' => "\\r".to_owned(),
        '\u{1b}' => "\\e".to_owned(),
        '"' => "\\\"".to_owned(),
        '\\' => "\\\\".to_owned(),
        '\u{85}' => "\\N".to_owned(),
        '\u{a0}' => "\\_".to_owned(),
        '\u{2028}' => "\\L".to_owned(),
        '\u{2029}' => "\\P".to_owned(),
        c => {
            let u = c as u32;
            if u <= 0xFF {
                format!("\\x{u:02X}")
            } else if u <= 0xFFFF {
                format!("\\u{u:04X}")
            } else {
                format!("\\U{u:08X}")
            }
        }
    }
}

fn yaml_double_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    // Go's emitter checks `is_bom(value, 0)` for every position, so a scalar
    // starting with a BOM has all of its characters escaped. Mirror that so
    // the output stays byte-identical.
    let bom_start = s.starts_with('\u{feff}');
    for c in s.chars() {
        if bom_start {
            out.push_str(&yaml_double_escape(c));
            continue;
        }
        let needs_escape =
            !yaml_printable(c) || matches!(c, '"' | '\\' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if needs_escape {
            out.push_str(&yaml_double_escape(c));
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn yaml_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn yaml_scalar(s: &str) -> String {
    if s.is_empty() || yaml_resolves_non_string(s) || s.chars().any(yaml_special_char) {
        return yaml_double_quote(s);
    }
    if yaml_plain_allowed(s) {
        s.to_owned()
    } else {
        yaml_single_quote(s)
    }
}

/// Translate legacy ACL text into an `acl.rules` YAML snippet, matching
/// upstream `hysteria acl translate`.
pub fn translate_legacy_acl(text: &str) -> Result<String> {
    let rules = translate_text(text, "")?;
    if rules.is_empty() {
        return Ok("acl:\n  rules: []\n".to_owned());
    }
    let mut out = String::from("acl:\n  rules:\n");
    for rule in rules {
        out.push_str(&format!(
            "    - outbound: {}\n",
            yaml_scalar(&rule.outbound)
        ));
        if rule.match_expr.trim() != "true" {
            out.push_str(&format!("      match: {}\n", yaml_scalar(&rule.match_expr)));
        }
        if !rule.hijack.trim().is_empty() {
            out.push_str(&format!("      hijack: {}\n", yaml_scalar(&rule.hijack)));
        }
    }
    Ok(out)
}

fn load_acl_rules_file(path: &Path) -> Result<Vec<AclRule>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading acl.rulesFile {}", path.display()))?;
    let entries: Vec<AclRule> = serde_yaml_ng::from_slice(&bytes)
        .with_context(|| format!("parsing acl.rulesFile {}", path.display()))?;
    if entries.is_empty() {
        bail!("no rules in file");
    }
    Ok(entries)
}

fn convert_acl_rules(entries: &[AclRule], line_prefix: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let src = format!("rules[{i}]");
        let is_rule =
            !entry.outbound.is_empty() || !entry.match_expr.is_empty() || !entry.hijack.is_empty();
        let forms = [
            is_rule,
            !entry.legacy.is_empty(),
            entry.legacy_file.is_some(),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        if forms != 1 {
            bail!("{src}: exactly one of outbound, legacy and legacyFile must be set");
        }
        if is_rule {
            if entry.outbound.is_empty() {
                bail!("{src}: outbound is required");
            }
            rules.push(Rule {
                outbound: entry.outbound.clone(),
                match_expr: entry.match_expr.clone(),
                hijack: entry.hijack.clone(),
                source: src,
                legacy: false,
            });
        } else if !entry.legacy.is_empty() {
            rules.extend(translate_text_with(&entry.legacy, &src, line_prefix, true)?);
        } else if let Some(file) = &entry.legacy_file {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("{src}: reading legacy ACL file {}", file.display()))?;
            let base = format!("{src} ({})", file.display());
            rules.extend(translate_text_with(&text, &base, line_prefix, true)?);
        }
    }
    Ok(rules)
}

fn load_rules(acl: &Acl, line_prefix: &str) -> Result<Vec<Rule>> {
    let set = [
        acl.file.is_some(),
        !acl.inline.is_empty(),
        !acl.rules.is_empty(),
        acl.rules_file.is_some(),
    ]
    .into_iter()
    .filter(|b| *b)
    .count();
    ensure!(
        set <= 1,
        "only one of acl.file, acl.inline, acl.rules and acl.rulesFile can be set"
    );
    if let Some(file) = &acl.file {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("reading acl.file {}", file.display()))?;
        return translate_text_with(&text, "", line_prefix, true);
    }
    if !acl.inline.is_empty() {
        return translate_text_with(&acl.inline.join("\n"), "", line_prefix, true);
    }
    if !acl.rules.is_empty() {
        return convert_acl_rules(&acl.rules, line_prefix);
    }
    if let Some(file) = &acl.rules_file {
        let entries = load_acl_rules_file(file)?;
        return convert_acl_rules(&entries, line_prefix);
    }
    Ok(Vec::new())
}

/// Name of the configured ACL source, or `None` when no ACL is configured.
pub fn acl_field(acl: &Acl) -> Option<&'static str> {
    if acl.file.is_some() {
        Some("acl.file")
    } else if !acl.inline.is_empty() {
        Some("acl.inline")
    } else if !acl.rules.is_empty() {
        Some("acl.rules")
    } else if acl.rules_file.is_some() {
        Some("acl.rulesFile")
    } else {
        None
    }
}

/// True when any ACL source is configured.
pub fn acl_configured(acl: &Acl) -> bool {
    acl_field(acl).is_some()
}

// ---------------------------------------------------------------------------
// Matchers
// ---------------------------------------------------------------------------

struct AnyMatcher;

impl Matcher for AnyMatcher {
    fn matches(&self, _host: &HostInfo) -> bool {
        true
    }
}

struct IpMatcher(IpAddr);

impl Matcher for IpMatcher {
    fn matches(&self, host: &HostInfo) -> bool {
        let target = self.0.to_canonical();
        host.ipv4.is_some_and(|ip| target == IpAddr::V4(ip))
            || host.ipv6.is_some_and(|ip| target == IpAddr::V6(ip))
    }
}

struct CidrMatcher(IpNet);

impl CidrMatcher {
    fn contains_ip(&self, ip: IpAddr) -> bool {
        match (self.0, ip.to_canonical()) {
            (IpNet::V4(net), IpAddr::V4(addr)) => net.contains(&addr),
            (IpNet::V6(net), IpAddr::V6(addr)) => net.contains(&addr),
            _ => false,
        }
    }
}

impl Matcher for CidrMatcher {
    fn matches(&self, host: &HostInfo) -> bool {
        host.ipv4.is_some_and(|ip| self.contains_ip(IpAddr::V4(ip)))
            || host.ipv6.is_some_and(|ip| self.contains_ip(IpAddr::V6(ip)))
    }
}

/// Normalize an IPv4-mapped IPv6 CIDR (`::ffff:0:0/96` or longer) to IPv4 so
/// it matches addresses that are canonicalized to IPv4.
fn normalize_cidr(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
    {
        let prefix = v6.prefix_len() - 96;
        if let Ok(converted) = IpNet::new(IpAddr::V4(v4), prefix) {
            return converted;
        }
    }
    net
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DomainMode {
    Exact,
    Wildcard,
    Suffix,
}

struct DomainMatcher {
    pattern: String,
    mode: DomainMode,
}

impl Matcher for DomainMatcher {
    fn matches(&self, host: &HostInfo) -> bool {
        let raw = normalize_host(&host.name);
        let name = idna_to_unicode(&raw);
        let name = name.to_lowercase();
        match self.mode {
            DomainMode::Exact => name == self.pattern,
            DomainMode::Wildcard => wildcard_match(&name, &self.pattern),
            DomainMode::Suffix => {
                name == self.pattern
                    || name
                        .strip_suffix(self.pattern.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }
}

fn wildcard_match(host: &str, pattern: &str) -> bool {
    let h: Vec<char> = host.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let mut dp = vec![vec![false; p.len() + 1]; h.len() + 1];
    dp[0][0] = true;
    for j in 0..p.len() {
        if p[j] == '*' {
            dp[0][j + 1] = dp[0][j];
        }
    }
    for i in 1..=h.len() {
        for j in 1..=p.len() {
            dp[i][j] = if p[j - 1] == '*' {
                dp[i][j - 1] || dp[i - 1][j]
            } else {
                dp[i - 1][j - 1] && h[i - 1] == p[j - 1]
            };
        }
    }
    dp[h.len()][p.len()]
}

/// Decode punycode labels (`xn--...`) to Unicode, approximating Go's
/// `idna.ToUnicode` used by upstream domain matchers.
fn idna_to_unicode(host: &str) -> String {
    if !host.contains("xn--") {
        return host.to_owned();
    }
    host.split('.')
        .map(|label| {
            if let Some(rest) = label.strip_prefix("xn--") {
                punycode_decode(rest).unwrap_or_else(|| label.to_owned())
            } else {
                label.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn punycode_digit(c: char) -> Option<u32> {
    match c {
        'a'..='z' => Some(c as u32 - 'a' as u32),
        'A'..='Z' => Some(c as u32 - 'A' as u32),
        '0'..='9' => Some(c as u32 - '0' as u32 + 26),
        _ => None,
    }
}

fn punycode_adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / 700 } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > 455 {
        delta /= 35;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

fn punycode_decode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;
    let mut output: Vec<char> = Vec::new();
    if input.is_empty() {
        return None;
    }
    let mut rest = input;
    if let Some(delim) = input.rfind('-') {
        if delim + 1 == input.len() {
            // Trailing delimiter with no encoded part is invalid.
            return None;
        }
        output.extend(input[..delim].chars());
        rest = &input[delim + 1..];
    }
    let chars: Vec<char> = rest.chars().collect();
    let mut idx = 0usize;
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    while idx < chars.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            if idx >= chars.len() {
                return None;
            }
            let digit = punycode_digit(chars[idx])?;
            idx += 1;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let out_len = output.len() as u32 + 1;
        bias = punycode_adapt(i - old_i, out_len, old_i == 0);
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let c = char::from_u32(n)?;
        output.insert(i as usize, c);
        i += 1;
    }
    Some(output.into_iter().collect())
}

struct GeoIpMatcherRef(Arc<GeoIpMatcher>);

impl Matcher for GeoIpMatcherRef {
    fn matches(&self, host: &HostInfo) -> bool {
        self.0.matches_host(host.ipv4, host.ipv6)
    }
}

struct GeoSiteMatcherRef(Arc<GeoSiteMatcher>);

impl Matcher for GeoSiteMatcherRef {
    fn matches(&self, host: &HostInfo) -> bool {
        self.0.matches(&host.name)
    }
}

struct DeferredMatcher;

impl Matcher for DeferredMatcher {
    fn matches(&self, _host: &HostInfo) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoUsage {
    geoip: bool,
    geosite: bool,
}

struct GeoFactory {
    geo: Arc<GeoLoader>,
    cache: HashMap<(MatcherKind, String), MatcherRef>,
    used: GeoUsage,
    defer_missing_auto: bool,
}

impl GeoFactory {
    fn new(geo: Arc<GeoLoader>, defer_missing_auto: bool) -> Self {
        Self {
            geo,
            cache: HashMap::new(),
            used: GeoUsage::default(),
            defer_missing_auto,
        }
    }

    fn cached(&self, kind: MatcherKind, pattern: &str) -> Option<MatcherRef> {
        self.cache.get(&(kind, pattern.to_owned())).map(Arc::clone)
    }

    fn store(&mut self, kind: MatcherKind, pattern: &str, matcher: MatcherRef) -> MatcherRef {
        self.cache
            .insert((kind, pattern.to_owned()), Arc::clone(&matcher));
        matcher
    }

    fn domain(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        let normalized = normalize_host(pattern);
        if normalized.is_empty() {
            return Err("empty domain".into());
        }
        let mode = if normalized.contains('*') {
            DomainMode::Wildcard
        } else {
            DomainMode::Exact
        };
        Ok(Arc::new(DomainMatcher {
            pattern: normalized.into_owned(),
            mode,
        }))
    }

    fn suffix(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        let normalized = normalize_host(pattern);
        if normalized.is_empty() {
            return Err("empty domain suffix".into());
        }
        Ok(Arc::new(DomainMatcher {
            pattern: normalized.into_owned(),
            mode: DomainMode::Suffix,
        }))
    }

    fn cidr(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        let pattern = pattern.trim();
        if pattern.contains('/') {
            let net: IpNet = pattern
                .parse()
                .map_err(|_| format!("invalid CIDR address: {pattern}"))?;
            return Ok(Arc::new(CidrMatcher(normalize_cidr(net))));
        }
        if let Ok(ip) = pattern.parse::<IpAddr>() {
            return Ok(Arc::new(IpMatcher(ip)));
        }
        Err(format!("invalid CIDR or IP address: {pattern}"))
    }

    fn geoip(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        self.used.geoip = true;
        let code = normalize_host(pattern.trim());
        if code.is_empty() {
            return Err("empty GeoIP country code".into());
        }
        if code.contains('@') {
            return Err("GeoIP rules do not support attributes".into());
        }
        let db = match self.geo.load_geoip() {
            Ok(db) => db,
            Err(err) => {
                if code == "private" {
                    return Ok(Arc::new(GeoIpMatcherRef(Arc::new(GeoIpMatcher::private()))));
                }
                if self.defer_missing_auto && self.geo.auto_geoip() {
                    return Ok(Arc::new(DeferredMatcher));
                }
                return Err(format!("{err:#}"));
            }
        };
        let matcher = if code == "private" && db.entry("private").is_none() {
            GeoIpMatcher::private()
        } else {
            db.matcher(&code).map_err(|err| format!("{err:#}"))?
        };
        Ok(Arc::new(GeoIpMatcherRef(Arc::new(matcher))))
    }

    fn geosite(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        self.used.geosite = true;
        let (name, attrs) = parse_geosite_spec(pattern).map_err(|err| format!("{err:#}"))?;
        let db = match self.geo.load_geosite() {
            Ok(db) => db,
            Err(err) => {
                if self.defer_missing_auto && self.geo.auto_geosite() {
                    return Ok(Arc::new(DeferredMatcher));
                }
                return Err(format!("{err:#}"));
            }
        };
        let matcher = db
            .matcher_for(&name, &attrs)
            .map_err(|err| format!("{err:#}"))?;
        Ok(Arc::new(GeoSiteMatcherRef(Arc::new(matcher))))
    }

    fn legacy(&mut self, pattern: &str) -> Result<MatcherRef, String> {
        let addr = normalize_host(pattern.trim());
        if addr == "*" || addr == "all" {
            return Ok(Arc::new(AnyMatcher));
        }
        if let Some(code) = addr.strip_prefix("geoip:") {
            return self.compile_matcher(MatcherKind::GeoIp, code);
        }
        if let Some(spec) = addr.strip_prefix("geosite:") {
            return self.compile_matcher(MatcherKind::GeoSite, spec);
        }
        if let Some(suffix) = addr.strip_prefix("suffix:") {
            return self.compile_matcher(MatcherKind::Suffix, suffix);
        }
        if addr.contains('/') {
            return self.compile_matcher(MatcherKind::Cidr, &addr);
        }
        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Ok(Arc::new(IpMatcher(ip)));
        }
        self.compile_matcher(MatcherKind::Domain, &addr)
    }
}

impl MatcherFactory for GeoFactory {
    fn compile_matcher(&mut self, kind: MatcherKind, pattern: &str) -> Result<MatcherRef, String> {
        if let Some(matcher) = self.cached(kind, pattern) {
            return Ok(matcher);
        }
        let matcher = match kind {
            MatcherKind::Domain => self.domain(pattern)?,
            MatcherKind::Suffix => self.suffix(pattern)?,
            MatcherKind::Cidr => self.cidr(pattern)?,
            MatcherKind::GeoIp => self.geoip(pattern)?,
            MatcherKind::GeoSite => self.geosite(pattern)?,
            MatcherKind::Legacy => self.legacy(pattern)?,
        };
        Ok(self.store(kind, pattern, matcher))
    }
}

// ---------------------------------------------------------------------------
// Compiled rules and policy
// ---------------------------------------------------------------------------

struct CompiledRule {
    /// Canonical (lower-case) outbound name.
    outbound: String,
    /// Outbound name as written in the rule, for display.
    outbound_display: String,
    match_text: String,
    source: String,
    hijack: Option<IpAddr>,
    matcher: Option<CompiledExpr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RequestKey {
    proto: Protocol,
    host: String,
    port: u16,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    auth_id: String,
    client_ip: Option<IpAddr>,
    client_port: u16,
}

impl RequestKey {
    fn from_request(req: &Request) -> Self {
        let (client_ip, client_port) = req.client_ip_port();
        Self {
            proto: req.proto,
            host: normalize_host(&req.host).into_owned(),
            port: req.port,
            ipv4: req.ipv4,
            ipv6: req.ipv6,
            auth_id: req.auth_id.clone(),
            client_ip,
            client_port,
        }
    }
}

const MATCH_CACHE_SIZE: usize = 1024;

struct CompiledRules {
    rules: Vec<CompiledRule>,
    cache: Mutex<HashMap<RequestKey, MatchResult>>,
}

impl CompiledRules {
    fn new(rules: Vec<CompiledRule>) -> Self {
        Self {
            rules,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn match_request(&self, req: &Request) -> MatchResult {
        let key = RequestKey::from_request(req);
        if let Some(result) = self.cache.lock().unwrap().get(&key) {
            return result.clone();
        }
        let result = self.match_uncached(req);
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= MATCH_CACHE_SIZE {
            cache.clear();
        }
        cache.insert(key, result.clone());
        result
    }

    fn match_uncached(&self, req: &Request) -> MatchResult {
        let host = normalize_host(&req.host);
        let env = req.to_env(&host);
        for (index, rule) in self.rules.iter().enumerate() {
            let matched = match &rule.matcher {
                None => true,
                Some(expr) => expr.eval(&env),
            };
            if matched {
                return MatchResult {
                    outbound: rule.outbound.clone(),
                    hijack: rule.hijack,
                    rule: Some(MatchedRule {
                        index,
                        source: rule.source.clone(),
                        outbound: rule.outbound_display.clone(),
                        match_text: rule.match_text.clone(),
                        hijack: rule.hijack,
                    }),
                };
            }
        }
        MatchResult::default()
    }
}

#[derive(Clone)]
struct BuildSpec {
    acl: Acl,
    outbounds: Vec<String>,
    legacy_line_prefix: &'static str,
    geo: Arc<GeoLoader>,
}

fn compile_rule(
    rule: &Rule,
    outbounds: &[String],
    factory: &mut GeoFactory,
) -> Result<CompiledRule> {
    let canonical = rule.outbound.to_ascii_lowercase();
    if !outbounds.iter().any(|name| name == &canonical) {
        bail!(
            "error at {}: outbound {} not found",
            rule.source,
            rule.outbound
        );
    }
    let hijack = if rule.hijack.trim().is_empty() {
        None
    } else {
        Some(rule.hijack.trim().parse::<IpAddr>().map_err(|_| {
            anyhow!(
                "error at {}: invalid hijack address (must be an IP address): {}",
                rule.source,
                rule.hijack
            )
        })?)
    };
    let trimmed = rule.match_expr.trim();
    let (matcher, match_text) = if trimmed.is_empty() || trimmed == "true" {
        (None, "true".to_owned())
    } else {
        let expr = CompiledExpr::compile(trimmed, factory)
            .map_err(|err| anyhow!("error at {}: {err}", rule.source))?;
        (Some(expr), trimmed.to_owned())
    };
    Ok(CompiledRule {
        outbound: canonical,
        outbound_display: rule.outbound.clone(),
        match_text,
        source: rule.source.clone(),
        hijack,
        matcher,
    })
}

fn compile_rules(spec: &BuildSpec, strict: bool) -> Result<(Vec<CompiledRule>, GeoUsage)> {
    // Explicitly configured databases are loaded and validated eagerly, even
    // when no rule uses them (matches the pre-expr behaviour).
    if spec.acl.geoip.is_some() {
        spec.geo.load_geoip().context("loading acl.geoip")?;
    }
    if spec.acl.geosite.is_some() {
        spec.geo.load_geosite().context("loading acl.geosite")?;
    }
    let rules = load_rules(&spec.acl, spec.legacy_line_prefix)?;
    let mut factory = GeoFactory::new(spec.geo.clone(), strict);
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in &rules {
        compiled.push(compile_rule(rule, &spec.outbounds, &mut factory)?);
    }
    Ok((compiled, factory.used))
}

/// Compiled ACL rule set with GeoIP/GeoSite support, hijack and outbound
/// selection.
pub struct Policy {
    fixed: Option<SocketAddr>,
    inner: RwLock<Arc<CompiledRules>>,
    spec: BuildSpec,
    used: Mutex<GeoUsage>,
    strict: AtomicBool,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("fixed", &self.fixed)
            .field("rules", &self.rule_count())
            .finish_non_exhaustive()
    }
}

impl Policy {
    /// Legacy-compatible constructor used by existing code and tests: explicit
    /// `acl.geoip`/`acl.geosite` paths are loaded, empty paths disable geo
    /// databases (`geoip:private` still works), and rule errors use the
    /// historical `ACL line N` prefix.
    pub fn new(fixed: Option<SocketAddr>, acl: &Acl) -> Result<Self> {
        let geo = Arc::new(GeoLoader::legacy(acl.geoip.clone(), acl.geosite.clone()));
        let spec = BuildSpec {
            acl: acl.clone(),
            outbounds: vec!["direct".into(), "reject".into(), "default".into()],
            legacy_line_prefix: "ACL line",
            geo,
        };
        Self::build(fixed, spec)
    }

    /// Compile ACL rules against `outbounds` (custom names; built-ins `direct`,
    /// `reject` and `default` are always accepted). `geo` controls database
    /// loading, auto-download and validation behaviour.
    pub fn compile(acl: &Acl, geo: Arc<GeoLoader>, outbounds: &[String]) -> Result<Self> {
        let mut names = vec![
            "direct".to_owned(),
            "reject".to_owned(),
            "default".to_owned(),
        ];
        for name in outbounds {
            let canonical = name.to_ascii_lowercase();
            if !names.contains(&canonical) {
                names.push(canonical);
            }
        }
        let spec = BuildSpec {
            acl: acl.clone(),
            outbounds: names,
            legacy_line_prefix: "line",
            geo,
        };
        Self::build(None, spec)
    }

    fn build(fixed: Option<SocketAddr>, spec: BuildSpec) -> Result<Self> {
        let strict = spec.geo.is_offline();
        let (rules, used) = compile_rules(&spec, strict)?;
        Ok(Self {
            fixed,
            inner: RwLock::new(Arc::new(CompiledRules::new(rules))),
            spec,
            used: Mutex::new(used),
            strict: AtomicBool::new(strict),
        })
    }

    pub fn fixed(&self) -> Option<SocketAddr> {
        self.fixed
    }

    pub fn geo(&self) -> &Arc<GeoLoader> {
        &self.spec.geo
    }

    /// Whether GeoIP / GeoSite databases were referenced by the rules.
    pub fn geo_usage(&self) -> (bool, bool) {
        let used = *self.used.lock().unwrap();
        (used.geoip, used.geosite)
    }

    pub fn rule_count(&self) -> usize {
        self.inner.read().unwrap().rules.len()
    }

    /// Match a request against the compiled rules. Results are cached.
    pub fn match_request(&self, req: &Request) -> MatchResult {
        let rules = self.inner.read().unwrap().clone();
        rules.match_request(req)
    }

    /// Switch the policy to online mode and load/download the auto databases
    /// actually referenced by the rules, then recompile and swap the rule set.
    /// Used by the server after validation and before serving traffic.
    pub fn warm_geo(&self) -> Result<()> {
        self.spec.geo.set_offline(false);
        self.strict.store(false, Ordering::SeqCst);
        self.refresh_geo()
    }

    /// Refresh auto-downloaded databases referenced by the rules and atomically
    /// replace the compiled rule set. On error the previous rule set is kept.
    pub fn refresh_geo(&self) -> Result<()> {
        let used = *self.used.lock().unwrap();
        let mut refreshed = false;
        if used.geoip && self.spec.geo.auto_geoip() {
            self.spec
                .geo
                .refresh_geoip()
                .context("refreshing GeoIP database")?;
            refreshed = true;
        }
        if used.geosite && self.spec.geo.auto_geosite() {
            self.spec
                .geo
                .refresh_geosite()
                .context("refreshing GeoSite database")?;
            refreshed = true;
        }
        if !refreshed {
            return Ok(());
        }
        let strict = self.strict.load(Ordering::SeqCst);
        let (rules, used) = compile_rules(&self.spec, strict)?;
        let compiled = Arc::new(CompiledRules::new(rules));
        *self.used.lock().unwrap() = used;
        *self.inner.write().unwrap() = compiled;
        Ok(())
    }

    /// Spawn a background task that refreshes auto-downloaded databases every
    /// `geoUpdateInterval`. Does nothing when no auto database is referenced or
    /// when not inside a Tokio runtime. The task stops when the policy is
    /// dropped.
    pub fn spawn_geo_refresh(self: &Arc<Self>) {
        let used = *self.used.lock().unwrap();
        let auto_used = (used.geoip && self.spec.geo.auto_geoip())
            || (used.geosite && self.spec.geo.auto_geosite());
        if !auto_used || self.spec.geo.is_offline() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let interval = self.spec.geo.update_interval().max(Duration::from_secs(1));
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(policy) = weak.upgrade() else {
                    break;
                };
                let result = tokio::task::spawn_blocking(move || policy.refresh_geo()).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        crate::log_warn!("geo database refresh failed", "error" => &err)
                    }
                    Err(err) => crate::log_warn!(
                        "geo database refresh task failed",
                        "error" => err.to_string()
                    ),
                }
            }
        });
    }

    /// Legacy resolution helper: resolve `target` with the system resolver and
    /// filter addresses through the rules (used by existing tests and
    /// `Policy::new` callers). `fixed` bypasses the rules and only allows the
    /// exact configured destination.
    pub async fn resolve(&self, target: &str, protocol: &str) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = self.fixed {
            ensure!(
                target.parse::<SocketAddr>() == Ok(addr),
                "destination denied"
            );
            return Ok(vec![addr]);
        }
        let proto = Protocol::parse(protocol).context("unsupported protocol")?;
        let (host, port) = host_port(target, None)?;
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await?
            .take(32)
            .collect();
        let mut addresses = Vec::new();
        for mut addr in resolved {
            let req = Request {
                proto,
                host: host.clone(),
                port,
                ipv4: match addr.ip().to_canonical() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                },
                ipv6: match addr.ip().to_canonical() {
                    IpAddr::V6(v6) => Some(v6),
                    IpAddr::V4(_) => None,
                },
                auth_id: String::new(),
                client_addr: None,
            };
            let result = self.match_request(&req);
            if !result.outbound.is_empty() && result.outbound == "reject" {
                continue;
            }
            if let Some(ip) = result.hijack {
                addr.set_ip(ip);
            }
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        ensure!(!addresses.is_empty(), "destination denied or unresolved");
        Ok(addresses)
    }
}

/// Format a host and port with IPv6 brackets.
pub fn join_host_port(host: &str, port: u16) -> String {
    format_addr(host, port)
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

    fn req(proto: Protocol, host: &str, port: u16) -> Request {
        Request::new(proto, host, port)
    }

    #[test]
    fn parse_proto_port_variants() {
        let pp = parse_proto_port("").unwrap();
        assert_eq!(pp.proto, None);
        assert_eq!(pp.ports, None);
        assert_eq!(parse_proto_port("*").unwrap(), pp);
        assert_eq!(parse_proto_port("*/*").unwrap(), pp);
        let pp = parse_proto_port("tcp").unwrap();
        assert_eq!(pp.proto, Some(Protocol::Tcp));
        assert_eq!(pp.ports, None);
        let pp = parse_proto_port("UDP/53").unwrap();
        assert_eq!(pp.proto, Some(Protocol::Udp));
        assert_eq!(pp.ports, Some((53, 53)));
        let pp = parse_proto_port("*/1000-2000").unwrap();
        assert_eq!(pp.proto, None);
        assert_eq!(pp.ports, Some((1000, 2000)));
        assert_eq!(parse_proto_port("tcp/0").unwrap().ports, Some((0, 0)));
        assert!(parse_proto_port("sctp/1").is_none());
        assert!(parse_proto_port("tcp/2-1").is_none());
        assert!(parse_proto_port("tcp/70000").is_none());
        assert!(parse_proto_port("tcp/a").is_none());
    }

    #[test]
    fn translate_text_matches_upstream() {
        let cases = [
            ("reject(all)", "true", ""),
            ("reject(*)", "true", ""),
            ("reject(ALL, */*)", "true", ""),
            ("reject(geoip:cn)", "legacy(\"geoip:cn\")", ""),
            (
                "v6(suffix:google.com, tcp)",
                "legacy(\"suffix:google.com\") && proto == \"tcp\"",
                "",
            ),
            (
                "reject(all, udp/443)",
                "proto == \"udp\" && dst.port == 443",
                "",
            ),
            (
                "x(1.2.3.0/24, */1000-2000)",
                "legacy(\"1.2.3.0/24\") && dst.port >= 1000 && dst.port <= 2000",
                "",
            ),
            (
                "x(all, udp/0-100)",
                "proto == \"udp\" && dst.port >= 0 && dst.port <= 100",
                "",
            ),
            ("x(all, tcp/0)", "proto == \"tcp\" && dst.port == 0", ""),
            ("x(all, tcp/*)", "proto == \"tcp\"", ""),
            (
                "default(8.8.8.8, *, 1.1.1.1)",
                "legacy(\"8.8.8.8\")",
                "1.1.1.1",
            ),
            ("x(战狼*.中国)", "legacy(\"战狼*.中国\")", ""),
        ];
        for (line, want_match, want_hijack) in cases {
            let trs = parse_text_rules(line).unwrap();
            assert_eq!(trs.len(), 1);
            let rule = translate_text_rule(trs[0].clone(), "line 1".into(), false).unwrap();
            assert_eq!(rule.match_expr, want_match, "{line}");
            assert_eq!(rule.hijack, want_hijack, "{line}");
            assert_eq!(rule.source, "line 1");
            assert!(rule.legacy);
        }
        for bad in ["x(all, sctp/1)", "x(all, tcp/2-1)", "x(all, tcp/70000)"] {
            let trs = parse_text_rules(bad).unwrap();
            assert!(translate_text_rule(trs[0].clone(), "line 1".into(), false).is_err());
        }
    }

    #[test]
    fn parse_text_rules_syntax() {
        let rules =
            parse_text_rules("direct(all)\n# comment\n\nreject(geoip:cn, tcp/443)\n").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].line, 4);
        let err = format!("{:#}", parse_text_rules("direct(all)\nboom()").unwrap_err());
        assert_eq!(err, "invalid syntax at line 2: boom()");
        for bad in [
            "direct(all,)",
            "direct()",
            "bad action(all)",
            "direct(all, tcp/1, 1.2.3.4, x)",
        ] {
            assert!(parse_text_rules(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn translate_legacy_acl_yaml() {
        let yaml = translate_legacy_acl(
            "direct(all)\nreject(geoip:cn, tcp/443, 1.2.3.4)\nproxy(suffix:example.com, udp/1000-2000)\n",
        )
        .unwrap();
        let expected = "acl:\n  rules:\n    - outbound: direct\n    - outbound: reject\n      match: legacy(\"geoip:cn\") && proto == \"tcp\" && dst.port == 443\n      hijack: 1.2.3.4\n    - outbound: proxy\n      match: legacy(\"suffix:example.com\") && proto == \"udp\" && dst.port >= 1000 && dst.port <= 2000\n";
        assert_eq!(yaml, expected);
        // The YAML round-trips through the strict config types.
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
        assert!(parsed.get("acl").is_some());
    }

    #[test]
    fn translate_legacy_acl_empty_and_quoting() {
        // Empty input, comments and blank lines produce an empty rule list.
        for text in ["", "\n", "# only a comment\n", "\n# c\n\n"] {
            assert_eq!(
                translate_legacy_acl(text).unwrap(),
                "acl:\n  rules: []\n",
                "{text:?}"
            );
        }

        // IPv6 hijack addresses: plain unless they need quoting.
        for (rule, expected) in [
            ("direct(all, *, ::1)", "::1"),
            ("direct(all, *, ::)", "'::'"),
            ("direct(all, *, ::ffff:1.2.3.4)", "::ffff:1.2.3.4"),
            ("direct(all, *, 2001:db8::)", "'2001:db8::'"),
            ("direct(all, *, 2001:db8::1)", "2001:db8::1"),
        ] {
            let yaml = translate_legacy_acl(&format!("{rule}\n")).unwrap();
            assert!(
                yaml.ends_with(&format!("      hijack: {expected}\n")),
                "{rule} -> {yaml}"
            );
        }

        // Outbound names follow Go YAML's scalar resolution rules.
        for (name, expected) in [
            ("y", "\"y\""),
            ("n", "\"n\""),
            ("nan", "nan"),
            ("inf", "inf"),
            ("0x1f", "\"0x1f\""),
            ("0b101", "\"0b101\""),
            ("0o17", "\"0o17\""),
            ("1_000", "\"1_000\""),
            ("1e3", "\"1e3\""),
            ("2020-01-01", "\"2020-01-01\""),
            ("2020-13-45", "2020-13-45"),
            ("-all", "-all"),
            ("-", "'-'"),
            ("--", "--"),
        ] {
            let yaml = translate_legacy_acl(&format!("{name}(all)\n")).unwrap();
            assert!(
                yaml.ends_with(&format!("    - outbound: {expected}\n")),
                "{name} -> {yaml}"
            );
        }

        // Addresses are quoted with Go's strconv.Quote rules first.
        let yaml = translate_legacy_acl("x(a\u{feff}b)\n").unwrap();
        assert!(
            yaml.ends_with("      match: legacy(\"a\\ufeffb\")\n"),
            "{yaml}"
        );
        let yaml = translate_legacy_acl("x(a\u{a0}b)\n").unwrap();
        assert!(
            yaml.ends_with("      match: legacy(\"a\\u00a0b\")\n"),
            "{yaml}"
        );
        let yaml = translate_legacy_acl("x(a😀b)\n").unwrap();
        assert!(
            yaml.ends_with("      match: \"legacy(\\\"a\\U0001F600b\\\")\"\n"),
            "{yaml}"
        );
        // Go's emitter escapes every character of a scalar that starts with
        // a BOM (is_bom checks index 0 regardless of the current position).
        let yaml = translate_legacy_acl("direct(all, *, \u{feff}A)\n").unwrap();
        assert!(yaml.ends_with("      hijack: \"\\uFEFF\\x41\"\n"), "{yaml}");

        // CRLF input is handled like LF input.
        let crlf = translate_legacy_acl("direct(all)\r\nreject(all)\r\n").unwrap();
        assert_eq!(crlf.matches("- outbound:").count(), 2);
    }

    #[test]
    fn translate_text_source_and_errors() {
        let rules =
            translate_text("direct(all)\n\ndirect(geoip:xx)", "rules[3] (acl.txt)").unwrap();
        assert_eq!(rules[0].source, "rules[3] (acl.txt) line 1");
        assert_eq!(rules[1].source, "rules[3] (acl.txt) line 3");
        let err = format!(
            "{:#}",
            translate_text("direct(all)\nboom()", "rules[2]").unwrap_err()
        );
        assert_eq!(err, "rules[2]: invalid syntax at line 2: boom()");
    }

    #[test]
    fn quoting_round_trip() {
        for addr in [
            "a\"b",
            "a\\b",
            "a'b",
            "a\tb",
            "a\\\"b\\\\",
            "战狼.中国",
            "x`y",
        ] {
            let rule = translate_text_rule(
                TextRule {
                    outbound: "ob".into(),
                    address: addr.into(),
                    proto_port: String::new(),
                    hijack: String::new(),
                    line: 1,
                },
                "line 1".into(),
                false,
            )
            .unwrap();
            let acl = Acl {
                rules: vec![AclRule {
                    outbound: "direct".into(),
                    match_expr: rule.match_expr.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let geo = Arc::new(GeoLoader::legacy(None, None));
            let policy = Policy::compile(&acl, geo, &[]).unwrap();
            let m = policy.match_request(&req(Protocol::Tcp, addr, 1));
            assert_eq!(m.outbound, "direct", "{addr} -> {}", rule.match_expr);
            let m = policy.match_request(&req(Protocol::Tcp, &format!("{addr}x"), 1));
            assert!(m.rule.is_none(), "{addr}");
        }
    }

    #[test]
    fn legacy_patterns_and_matching() {
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let acl = Acl {
            inline: vec![
                "reject(suffix:example.org)".into(),
                "reject(Example.COM.)".into(),
                "reject(*.wild.test)".into(),
                "reject(1.2.3.0/24)".into(),
                "reject(1.2.3.4)".into(),
            ],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo, &[]).unwrap();
        let check = |host: &str, ip: Option<Ipv4Addr>, want: bool| {
            let mut r = req(Protocol::Tcp, host, 1);
            r.ipv4 = ip;
            assert_eq!(policy.match_request(&r).rule.is_some(), want, "{host}");
        };
        check("a.example.org", None, true);
        check("example.org", None, true);
        check("notexample.org", None, false);
        check("EXAMPLE.com.", None, true);
        check("foo.wild.test", None, true);
        check("wild.test", None, false);
        check("other.test", Some("1.2.3.9".parse().unwrap()), true);
        check("other.test", Some("1.2.4.9".parse().unwrap()), false);
        check("1.2.3.4", Some("1.2.3.4".parse().unwrap()), true);
        // trailing dots on hosts do not bypass rules
        check("EXAMPLE.com...", None, true);
        // Wildcard across labels: `*` matches any runes, including dots.
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let acl = Acl {
            inline: vec!["reject(*.example.*)".into(), "reject(*.example.org)".into()],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo, &[]).unwrap();
        assert!(
            policy
                .match_request(&req(Protocol::Tcp, "foo.bar.example.org", 1))
                .rule
                .is_some()
        );
        // `*.example.*` matches a longer TLD; a narrower pattern would not.
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let acl = Acl {
            inline: vec!["reject(*.example.org)".into()],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo, &[]).unwrap();
        assert!(
            policy
                .match_request(&req(Protocol::Tcp, "foo.bar.example.org", 1))
                .rule
                .is_some()
        );
        assert!(
            policy
                .match_request(&req(Protocol::Tcp, "foo.example.org.invalid", 1))
                .rule
                .is_none()
        );
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard_match("foo.bar.example.org", "*.example.*"));
        assert!(!wildcard_match("foo.example.org.invalid", "*.example.org"));
        assert!(wildcard_match("anything", "*"));
        assert!(wildcard_match("", "*"));
        assert!(wildcard_match("abc", "a*c"));
        assert!(!wildcard_match("abc", "a*d"));
    }

    #[test]
    fn punycode_decoding() {
        // "战狼2.中国" encoded with IDNA / punycode.
        assert_eq!(idna_to_unicode("xn--2-x14by21c.xn--fiqs8s"), "战狼2.中国");
        assert_eq!(idna_to_unicode("xn--2-xi7at22i.xn--fiqs8s"), "琤倌2.中国");
        assert_eq!(idna_to_unicode("example.com"), "example.com");
        assert_eq!(idna_to_unicode("xn--invalid--"), "xn--invalid--");
    }

    #[test]
    fn expr_rules_match_and_hijack() {
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let acl = Acl {
            rules: vec![
                AclRule {
                    outbound: "alice".into(),
                    match_expr: "auth.id == \"alice\"".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "team".into(),
                    match_expr: "auth.id in [\"bob\", \"carol\"] && proto == \"udp\"".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "hijacked".into(),
                    match_expr: "dst.port == 53 && cidr(\"8.8.8.8\")".into(),
                    hijack: "1.1.1.1".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "dst.host endsWith \".dash.test\"".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let policy = Policy::compile(
            &acl,
            geo,
            &["alice".into(), "team".into(), "hijacked".into()],
        )
        .unwrap();
        let r = req(Protocol::Tcp, "example.com", 443).with_auth("alice");
        assert_eq!(policy.match_request(&r).outbound, "alice");
        let r = req(Protocol::Udp, "example.com", 443).with_auth("bob");
        assert_eq!(policy.match_request(&r).outbound, "team");
        let r = req(Protocol::Tcp, "example.com", 443).with_auth("bob");
        assert!(policy.match_request(&r).rule.is_none());
        let mut r = req(Protocol::Udp, "dns.google", 53);
        r.ipv4 = Some("8.8.8.8".parse().unwrap());
        let m = policy.match_request(&r);
        assert_eq!(m.outbound, "hijacked");
        assert_eq!(m.hijack, Some("1.1.1.1".parse().unwrap()));
        assert_eq!(m.rule.unwrap().index, 2);
        let r = req(Protocol::Tcp, "a.dash.test", 1);
        assert_eq!(policy.match_request(&r).outbound, "direct");
        // Cached path returns the same result.
        assert_eq!(policy.match_request(&r).outbound, "direct");
    }

    #[test]
    fn expr_compile_errors_include_source() {
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let cases = [
            ("auth.idd == \"x\"", "has no field idd"),
            ("user == \"x\"", "unknown name user"),
            ("\"x\"", "expected bool"),
            ("suffix(auth.id)", "must be a string literal"),
            ("geoip()", "takes 1 or 2 arguments"),
            ("cidr(\"1.1.1.1\", \"a\", \"b\")", "takes 1 or 2 arguments"),
            ("cidr(\"1.1.1.1\", 1)", "cidr"),
            ("cidr(\"nope\")", "invalid CIDR or IP address: nope"),
            ("suffix(\"\")", "empty domain suffix"),
            ("now().Hour() > 1", "now"),
            ("auth.id ==", "unexpected token"),
        ];
        for (expr, needle) in cases {
            let acl = Acl {
                rules: vec![AclRule {
                    outbound: "direct".into(),
                    match_expr: expr.into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
            assert!(err.contains("error at rules[0]: "), "{expr}: {err}");
            assert!(err.contains(needle), "{expr}: {err}");
        }
        // Unknown outbound and bad hijack.
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "nope".into(),
                match_expr: "true".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
        assert!(
            err.contains("error at rules[0]: outbound nope not found"),
            "{err}"
        );
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                hijack: "example.com".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo, &[]).unwrap_err());
        assert!(err.contains("invalid hijack address"), "{err}");
    }

    #[test]
    fn rules_entry_forms_and_legacy_splicing() {
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let acl = Acl {
            rules: vec![
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "dst.port == 1".into(),
                    ..Default::default()
                },
                AclRule {
                    legacy: "reject(all, tcp/2)\nreject(all, udp/3)".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "dst.port == 4".into(),
                    hijack: "10.0.0.1".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo.clone(), &[]).unwrap();
        assert_eq!(policy.rule_count(), 4);
        assert_eq!(
            policy.match_request(&req(Protocol::Tcp, "x", 1)).outbound,
            "direct"
        );
        assert_eq!(
            policy.match_request(&req(Protocol::Tcp, "x", 2)).outbound,
            "reject"
        );
        assert_eq!(
            policy.match_request(&req(Protocol::Udp, "x", 3)).outbound,
            "reject"
        );
        assert_eq!(
            policy.match_request(&req(Protocol::Tcp, "x", 4)).hijack,
            Some("10.0.0.1".parse().unwrap())
        );
        // Exactly one form is required.
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                legacy: "direct(all)".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
        assert!(
            err.contains("exactly one of outbound, legacy and legacyFile"),
            "{err}"
        );
        let acl = Acl {
            rules: vec![AclRule {
                match_expr: "true".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo, &[]).unwrap_err());
        assert!(err.contains("outbound is required"), "{err}");
    }

    #[test]
    fn geo_rules_and_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let geoip = fixture_geoip();
        let geosite = fixture_geosite();
        let geo = Arc::new(GeoLoader::legacy(
            Some({
                let p = dir.path().join("geoip.dat");
                std::fs::write(&p, &geoip).unwrap();
                p
            }),
            Some({
                let p = dir.path().join("geosite.dat");
                std::fs::write(&p, &geosite).unwrap();
                p
            }),
        ));
        let acl = Acl {
            inline: vec![
                "reject(geoip:cn)".into(),
                "direct(geosite:test@cn)".into(),
                "reject(all)".into(),
            ],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo.clone(), &[]).unwrap();
        let mut r = req(Protocol::Tcp, "example.com", 443);
        r.ipv4 = Some("1.0.1.7".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "reject");
        let mut r = req(Protocol::Tcp, "attributed.example", 443);
        r.ipv4 = Some("8.8.8.8".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "direct");
        let mut r = req(Protocol::Tcp, "cn-only.example", 443);
        r.ipv4 = Some("8.8.8.8".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "direct");
        let mut r = req(Protocol::Tcp, "false-attr.example", 443);
        r.ipv4 = Some("8.8.8.8".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "reject");

        // Invalid geo specs report clear errors.
        let cases: &[(&str, &[&str])] = &[
            ("direct(geoip:)", &["empty GeoIP country code"]),
            (
                "direct(geoip:private@cn)",
                &["GeoIP rules do not support attributes"],
            ),
            ("direct(geosite:)", &["empty GeoSite name"]),
            ("direct(geosite:test@)", &["empty GeoSite attribute"]),
        ];
        for (rule, needles) in cases {
            let acl = Acl {
                inline: vec![(*rule).into()],
                ..Default::default()
            };
            let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
            for needle in *needles {
                assert!(err.contains(needle), "{rule}: {err}");
            }
        }
        let acl = Acl {
            inline: vec!["reject(geoip:zz)".into()],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
        assert!(err.contains("GeoIP country code zz not found"), "{err}");
        assert!(err.contains("geoip.dat"), "{err}");
        let acl = Acl {
            inline: vec!["reject(geosite:badregex)".into()],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
        assert!(err.contains("invalid GeoSite regex"), "{err}");
        let acl = Acl {
            inline: vec!["direct(geoip:jp)".into()],
            ..Default::default()
        };
        let err = err_text(Policy::compile(&acl, geo, &[]).unwrap_err());
        assert!(err.contains("GeoIP country code jp not found"), "{err}");
    }

    #[test]
    fn legacy_rewrite_restrictions() {
        let dir = tempfile::tempdir().unwrap();
        let geoip = fixture_geoip();
        let geosite = fixture_geosite();
        let geo = Arc::new(GeoLoader::legacy(
            Some({
                let p = dir.path().join("geoip.dat");
                std::fs::write(&p, &geoip).unwrap();
                p
            }),
            Some({
                let p = dir.path().join("geosite.dat");
                std::fs::write(&p, &geosite).unwrap();
                p
            }),
        ));
        for rule in [
            "direct(geoip:cn, tcp/443, 10.0.0.1)",
            "direct(geosite:test, tcp/443, 10.0.0.1)",
        ] {
            let acl = Acl {
                inline: vec![rule.into()],
                ..Default::default()
            };
            let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
            assert!(
                err.contains("rewrite address is not supported with geoip/geosite rules"),
                "{rule}: {err}"
            );
        }
        for rule in [
            "reject(geoip:cn, tcp/443, 10.0.0.1)",
            "reject(all, tcp/443, 10.0.0.1)",
        ] {
            let acl = Acl {
                inline: vec![rule.into()],
                ..Default::default()
            };
            let err = err_text(Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
            assert!(
                err.contains("rewrite address is only supported for direct/default rules"),
                "{rule}: {err}"
            );
        }
        // Expr rules may hijack any matcher/outbound.
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                match_expr: "geoip(\"cn\")".into(),
                hijack: "10.0.0.1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let policy = Policy::compile(&acl, geo, &[]).unwrap();
        let mut r = req(Protocol::Tcp, "example.com", 443);
        r.ipv4 = Some("1.0.1.7".parse().unwrap());
        let m = policy.match_request(&r);
        assert_eq!(m.hijack, Some("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn private_fallback_without_and_with_database() {
        let acl = Acl {
            inline: vec!["reject(geoip:private)".into(), "direct(all)".into()],
            ..Default::default()
        };
        let policy = Policy::new(None, &acl).unwrap();
        let check = |ip: &str, want_reject: bool| {
            let mut r = req(Protocol::Tcp, "x", 443);
            match ip.parse::<IpAddr>().unwrap().to_canonical() {
                IpAddr::V4(v4) => r.ipv4 = Some(v4),
                IpAddr::V6(v6) => r.ipv6 = Some(v6),
            }
            assert_eq!(
                policy.match_request(&r).outbound == "reject",
                want_reject,
                "{ip}"
            );
        };
        for denied in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            check(denied, true);
        }
        for allowed in ["8.8.8.8", "2001:4860:4860::8888"] {
            check(allowed, false);
        }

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
        let mut r = req(Protocol::Tcp, "x", 443);
        r.ipv4 = Some("127.0.0.1".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "reject");
        let mut r = req(Protocol::Tcp, "x", 443);
        r.ipv4 = Some("8.8.8.8".parse().unwrap());
        assert_eq!(policy.match_request(&r).outbound, "direct");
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

        // Missing database for a geo rule (legacy Policy::new behaviour).
        let acl = Acl {
            inline: vec!["reject(geoip:cn)".into()],
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("ACL line 1"), "{err}");
        assert!(err.contains("GeoIP database not available"), "{err}");
        let acl = Acl {
            inline: vec!["direct(geosite:google)".into()],
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("GeoSite database not available"), "{err}");
    }

    #[tokio::test]
    async fn resolve_compat_behavior() {
        let acl = Acl {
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

        // Rewrite applies to accepted addresses.
        let acl = Acl {
            inline: vec![
                "direct(127.0.0.1, tcp/443, 10.0.0.1)".into(),
                "reject(all)".into(),
            ],
            ..Default::default()
        };
        let policy = Policy::new(None, &acl).unwrap();
        assert_eq!(
            policy.resolve("127.0.0.1:443", "tcp").await.unwrap(),
            vec!["10.0.0.1:443".parse::<SocketAddr>().unwrap()]
        );
        assert!(policy.resolve("127.0.0.1:443", "udp").await.is_err());

        // Fixed destination bypasses rules and denies other targets.
        let fixed: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let policy = Policy::new(Some(fixed), &Acl::default()).unwrap();
        assert_eq!(
            policy.resolve("127.0.0.1:443", "tcp").await.unwrap(),
            vec![fixed]
        );
        assert!(policy.resolve("127.0.0.1:444", "tcp").await.is_err());
    }

    #[tokio::test]
    async fn resolve_geo_rules_per_address() {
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
        assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_ok());
        assert!(policy.resolve("[::ffff:1.0.1.7]:443", "tcp").await.is_err());
        assert!(policy.resolve("[::ffff:8.8.8.8]:443", "tcp").await.is_ok());
        assert!(policy.resolve("[2001:db8::1]:443", "tcp").await.is_ok());

        let acl = write_acl(
            dir.path(),
            &["direct(geosite:local@cn)", "reject(all)"],
            Some(&geoip),
            Some(&fixture_geosite()),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("localhost:443", "tcp").await.is_ok());
        let acl = write_acl(
            dir.path(),
            &["direct(geosite:local@ads)", "reject(all)"],
            Some(&geoip),
            Some(&fixture_geosite()),
        );
        let policy = Policy::new(None, &acl).unwrap();
        assert!(policy.resolve("localhost:443", "tcp").await.is_err());
    }

    #[test]
    fn acl_source_detection() {
        assert!(!acl_configured(&Acl::default()));
        assert_eq!(acl_field(&Acl::default()), None);
        let acl = Acl {
            inline: vec!["direct(all)".into()],
            ..Default::default()
        };
        assert_eq!(acl_field(&acl), Some("acl.inline"));
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(acl_field(&acl), Some("acl.rules"));
        // Only one source may be set.
        let acl = Acl {
            inline: vec!["direct(all)".into()],
            rules_file: Some(PathBuf::from("x.yaml")),
            ..Default::default()
        };
        let geo = Arc::new(GeoLoader::legacy(None, None));
        let err = err_text(Policy::compile(&acl, geo, &[]).unwrap_err());
        assert!(err.contains("only one of acl.file"), "{err}");
    }
}
