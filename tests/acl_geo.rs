//! Integration tests for GeoIP/GeoSite ACL support.
//!
//! All database fixtures are built in-memory as minimal v2fly protobuf
//! messages, so the tests do not depend on large checked-in `.dat` files or on
//! data under `/tmp`.

use std::{fs, net::SocketAddr, path::Path, process::Command};

use hysteria_r::{
    Server,
    config::{Acl, Auth, ServerConfig, ServerTls},
    geo::{GeoIpDb, GeoIpMatcher, GeoSiteDb, GeoSiteMatcher},
    policy::Policy,
};

const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");

// ---------------------------------------------------------------------------
// Minimal protobuf encoder for v2fly fixtures.
// ---------------------------------------------------------------------------

fn varint(mut value: u64, out: &mut Vec<u8>) {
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

fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
    varint(u64::from(field) << 3, out);
    varint(value, out);
}

fn field_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
    varint((u64::from(field) << 3) | 2, out);
    varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
    let mut out = Vec::new();
    field_bytes(1, ip, &mut out);
    field_varint(2, u64::from(prefix), &mut out);
    out
}

fn geoip_entry(code: &str, cidrs: &[Vec<u8>], inverse: bool) -> Vec<u8> {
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

fn geoip_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        field_bytes(1, entry, &mut out);
    }
    out
}

fn domain(kind: u64, value: &str, attrs: &[(&str, Option<u64>)]) -> Vec<u8> {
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

fn geosite_entry(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    field_bytes(1, code.as_bytes(), &mut out);
    for domain in domains {
        field_bytes(2, domain, &mut out);
    }
    out
}

fn geosite_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        field_bytes(1, entry, &mut out);
    }
    out
}

// Domain kinds from v2geo.proto.
const PLAIN: u64 = 0;
const REGEX: u64 = 1;
const ROOT: u64 = 2;
const FULL: u64 = 3;

fn geoip_fixture() -> Vec<u8> {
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

fn geosite_fixture() -> Vec<u8> {
    geosite_list(&[
        geosite_entry(
            "TEST",
            &[
                domain(FULL, "full.example", &[]),
                domain(ROOT, "root.example", &[]),
                domain(PLAIN, "plainword", &[]),
                domain(REGEX, r"^cdn[0-9]+\.regex\.example$", &[]),
                domain(REGEX, r"tracker[0-9]+\.example", &[]),
                domain(
                    ROOT,
                    "attributed.example",
                    &[("cn", Some(1)), ("ads", Some(1))],
                ),
                domain(ROOT, "cn-only.example", &[("cn", Some(1))]),
                domain(ROOT, "not-cn.example", &[("!cn", Some(1))]),
                domain(ROOT, "false-attr.example", &[("cn", Some(0))]),
                domain(ROOT, "bare-attr.example", &[("cn", None)]),
            ],
        ),
        geosite_entry("LOCAL", &[domain(FULL, "localhost", &[("cn", Some(1))])]),
        geosite_entry(
            "LOCALADS",
            &[domain(FULL, "localhost", &[("ads", Some(1))])],
        ),
        geosite_entry("LOCALROOT", &[domain(ROOT, "localhost", &[])]),
        geosite_entry("BADREGEX", &[domain(REGEX, "(unclosed", &[])]),
    ])
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn acl_with(dir: &Path, inline: &[&str], geoip: Option<&[u8]>, geosite: Option<&[u8]>) -> Acl {
    Acl {
        inline: inline.iter().map(|line| (*line).to_owned()).collect(),
        geoip: geoip.map(|bytes| write_fixture(dir, "geoip.dat", bytes)),
        geosite: geosite.map(|bytes| write_fixture(dir, "geosite.dat", bytes)),
        ..Default::default()
    }
}

fn err_text(err: anyhow::Error) -> String {
    format!("{err:#}")
}

// ---------------------------------------------------------------------------
// Policy-level matching.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn geoip_matches_resolved_addresses_with_protocols() {
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_fixture();

    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:cn)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_err());
    assert!(policy.resolve("1.0.1.7:443", "udp").await.is_err());
    assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_ok());
    assert!(policy.resolve("1.0.2.7:443", "tcp").await.is_ok());
    // IPv4-mapped IPv6 targets are matched against IPv4 CIDRs.
    assert!(policy.resolve("[::ffff:1.0.1.7]:443", "tcp").await.is_err());
    assert!(policy.resolve("[::ffff:8.8.8.8]:443", "tcp").await.is_ok());

    // Protocol and port constraints combine with GeoIP matchers.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:cn, tcp/80)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("1.0.1.7:80", "tcp").await.is_err());
    assert!(policy.resolve("1.0.1.7:80", "udp").await.is_ok());
    assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_ok());

    // A whitelist style rule set rejects everything else.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geoip:cn)", "reject(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_ok());
    assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_err());

    // IPv6 entries match IPv6 addresses only.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:v6)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("[2001:db8::1]:443", "tcp").await.is_err());
    assert!(policy.resolve("[2001:db9::1]:443", "tcp").await.is_ok());
    assert!(policy.resolve("1.0.1.7:443", "tcp").await.is_ok());

    // inverse_match matches addresses outside the entry's CIDRs.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:not)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("10.1.2.3:443", "tcp").await.is_ok());
    assert!(policy.resolve("11.1.2.3:443", "tcp").await.is_err());

    // IPv4-mapped CIDRs stored in the database match plain IPv4 addresses.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:mapped)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("192.168.1.9:443", "tcp").await.is_err());
    assert!(
        policy
            .resolve("[::ffff:192.168.1.9]:443", "tcp")
            .await
            .is_err()
    );
    assert!(policy.resolve("192.169.1.9:443", "tcp").await.is_ok());
}

#[tokio::test]
async fn geosite_matches_hosts_through_policy() {
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_fixture();
    let geosite = geosite_fixture();

    // Whitelist: "localhost" resolves offline via /etc/hosts.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:local@cn)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    let addresses = policy.resolve("localhost:443", "tcp").await.unwrap();
    assert!(!addresses.is_empty());
    assert!(addresses.iter().all(|addr| addr.port() == 443));

    // Different attribute filters select different entries for the same host.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:local@ads)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    assert!(policy.resolve("localhost:443", "tcp").await.is_err());

    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:localroot)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    assert!(
        !policy
            .resolve("localhost:443", "tcp")
            .await
            .unwrap()
            .is_empty()
    );

    // Multiple attributes use AND semantics: LOCAL only has "cn", not "ads".
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:local@cn@ads)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    assert!(policy.resolve("localhost:443", "tcp").await.is_err());

    // Protocol and port constraints combine with GeoSite matchers.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:local@cn, tcp/443)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    assert!(
        !policy
            .resolve("localhost:443", "tcp")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(policy.resolve("localhost:443", "udp").await.is_err());
    assert!(policy.resolve("localhost:80", "tcp").await.is_err());

    // The TEST entry does not include localhost.
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["direct(geosite:test)", "reject(all)"],
            Some(&geoip),
            Some(&geosite),
        ),
    )
    .unwrap();
    assert!(policy.resolve("localhost:443", "tcp").await.is_err());
    assert!(policy.resolve("127.0.0.1:443", "tcp").await.is_err());
}

#[tokio::test]
async fn private_fallback_without_database() {
    let acl = Acl {
        inline: vec!["reject(geoip:private)".into(), "direct(all)".into()],
        ..Default::default()
    };
    let policy = Policy::new(None, &acl).unwrap();
    for denied in [
        "127.0.0.1:443",
        "10.1.2.3:443",
        "172.16.0.1:443",
        "172.31.255.254:443",
        "192.168.1.1:443",
        "169.254.1.1:443",
        "100.64.0.1:443",
        "[::1]:443",
        "[fc00::1]:443",
        "[fe80::1]:443",
        "[::ffff:127.0.0.1]:443",
        "[::ffff:10.0.0.1]:443",
    ] {
        assert!(policy.resolve(denied, "tcp").await.is_err(), "{denied}");
    }
    for allowed in ["8.8.8.8:443", "[2001:4860:4860::8888]:443"] {
        assert!(policy.resolve(allowed, "tcp").await.is_ok(), "{allowed}");
    }
    // Host names are resolved first; every localhost address is private.
    assert!(policy.resolve("localhost:443", "tcp").await.is_err());

    // A custom database without a PRIVATE entry still falls back to built-in
    // private CIDRs.
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_list(&[geoip_entry("CN", &[cidr(&[1, 0, 1, 0], 24)], false)]);
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:private)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("127.0.0.1:443", "tcp").await.is_err());
    assert!(policy.resolve("8.8.8.8:443", "tcp").await.is_ok());

    // A PRIVATE entry in a configured database overrides the built-in list.
    let geoip = geoip_list(&[geoip_entry("PRIVATE", &[cidr(&[127, 0, 0, 0], 8)], false)]);
    let policy = Policy::new(
        None,
        &acl_with(
            dir.path(),
            &["reject(geoip:private)", "direct(all)"],
            Some(&geoip),
            None,
        ),
    )
    .unwrap();
    assert!(policy.resolve("127.0.0.1:443", "tcp").await.is_err());
    assert!(policy.resolve("10.0.0.1:443", "tcp").await.is_ok());
}

// ---------------------------------------------------------------------------
// Database parser and matcher semantics.
// ---------------------------------------------------------------------------

#[test]
fn geoip_matcher_semantics() {
    let db = GeoIpDb::parse(&geoip_fixture()).unwrap();
    assert_eq!(db.len(), 5);
    assert_eq!(db.entry("cn").unwrap().code, "CN");
    assert!(db.entry("missing").is_none());
    assert_eq!(db.source(), None);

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

    let err = err_text(db.matcher("zz").unwrap_err());
    assert!(err.contains("GeoIP country code zz not found"), "{err}");

    // Built-in private list and overlapping CIDR merging.
    let private = GeoIpMatcher::private();
    assert!(private.matches("127.0.0.1".parse().unwrap()));
    assert!(private.matches("::1".parse().unwrap()));
    assert!(private.matches("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!private.matches("8.8.8.8".parse().unwrap()));
    assert!(!private.matches("2001:4860:4860::8888".parse().unwrap()));

    let cidrs: Vec<ipnet::IpNet> = ["10.0.0.0/8", "10.1.0.0/16", "11.0.0.0/8"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let merged = GeoIpMatcher::from_cidrs(&cidrs, false);
    for addr in ["10.0.0.0", "10.1.2.3", "10.255.255.255", "11.255.255.255"] {
        assert!(merged.matches(addr.parse().unwrap()), "{addr}");
    }
    assert!(!merged.matches("12.0.0.0".parse().unwrap()));
    let inverse = GeoIpMatcher::from_cidrs(&cidrs, true);
    assert!(!inverse.matches("10.1.2.3".parse().unwrap()));
    assert!(inverse.matches("12.0.0.0".parse().unwrap()));
}

#[test]
fn geosite_matcher_semantics() {
    let db = GeoSiteDb::parse(&geosite_fixture()).unwrap();
    assert_eq!(db.len(), 5);
    assert_eq!(db.entry("test").unwrap().code, "TEST");
    assert!(db.entry("missing").is_none());

    let m = db.matcher("test").unwrap();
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
    // Plain substring
    assert!(m.matches("my-plainword-site.example"));
    assert!(m.matches("plainword"));
    assert!(!m.matches("plain.example"));
    // Regex (unanchored, like Go's regexp.MatchString)
    assert!(m.matches("cdn12.regex.example"));
    assert!(!m.matches("cdn.regex.example"));
    assert!(!m.matches("xcdn12.regex.example"));
    assert!(m.matches("sub.tracker7.example.org"));
    assert!(!m.matches("tracker.example"));

    // Attribute filters.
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

    let err = err_text(db.matcher("missing").unwrap_err());
    assert!(err.contains("GeoSite name missing not found"), "{err}");
    let err = err_text(db.matcher("badregex").unwrap_err());
    assert!(err.contains("invalid GeoSite regex"), "{err}");
    let err = err_text(db.matcher("test@").unwrap_err());
    assert!(err.contains("empty GeoSite attribute"), "{err}");
    let err = err_text(db.matcher("").unwrap_err());
    assert!(err.contains("empty GeoSite name"), "{err}");

    // Direct matcher construction with an explicit attribute filter.
    let entry = db.entry("test").unwrap();
    let direct = GeoSiteMatcher::new(entry, &["cn".into()]).unwrap();
    assert!(direct.matches("cn-only.example"));
    assert!(!direct.matches("not-cn.example"));
}

// ---------------------------------------------------------------------------
// Error handling.
// ---------------------------------------------------------------------------

#[test]
fn missing_and_corrupt_databases_report_clear_errors() {
    let dir = tempfile::tempdir().unwrap();

    // Missing GeoIP file.
    let missing = dir.path().join("missing-geoip.dat");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geoip: Some(missing.clone()),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("loading acl.geoip"), "{err}");
    assert!(err.contains("reading GeoIP database"), "{err}");
    assert!(err.contains(&missing.display().to_string()), "{err}");

    // Missing GeoSite file.
    let missing = dir.path().join("missing-geosite.dat");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geosite: Some(missing.clone()),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("loading acl.geosite"), "{err}");
    assert!(err.contains("reading GeoSite database"), "{err}");
    assert!(err.contains(&missing.display().to_string()), "{err}");

    // Empty files are broken databases, not empty data sets.
    let empty = write_fixture(dir.path(), "empty-geoip.dat", b"");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geoip: Some(empty),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("loading acl.geoip"), "{err}");
    assert!(
        err.contains("GeoIP database") && err.contains("is empty"),
        "{err}"
    );

    let empty = write_fixture(dir.path(), "empty-geosite.dat", b"");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geosite: Some(empty),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("loading acl.geosite"), "{err}");
    assert!(
        err.contains("GeoSite database") && err.contains("is empty"),
        "{err}"
    );

    // Corrupt GeoIP file.
    let corrupt = write_fixture(dir.path(), "corrupt-geoip.dat", b"not a protobuf");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geoip: Some(corrupt),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("loading acl.geoip"), "{err}");
    assert!(err.contains("parsing GeoIP database"), "{err}");

    // Truncated GeoSite file.
    let truncated = write_fixture(dir.path(), "truncated-geosite.dat", &[0x0a, 0x10, 0x0a]);
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geosite: Some(truncated),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("parsing GeoSite database"), "{err}");
    assert!(err.contains("truncated protobuf field"), "{err}");

    // Structurally invalid CIDR inside an otherwise valid GeoIP list.
    let bad_cidr = geoip_list(&[geoip_entry("XX", &[cidr(&[1, 2, 3, 4, 5], 24)], false)]);
    let path = write_fixture(dir.path(), "bad-cidr.dat", &bad_cidr);
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geoip: Some(path),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("invalid CIDR IP length 5"), "{err}");

    // Unknown domain type inside a GeoSite list.
    let bad_domain = geosite_list(&[geosite_entry("XX", &[domain(9, "x", &[])])]);
    let path = write_fixture(dir.path(), "bad-domain.dat", &bad_domain);
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geosite: Some(path),
        ..Default::default()
    };
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("unsupported Domain.type 9"), "{err}");
}

#[test]
fn invalid_geo_rules_report_clear_errors() {
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_fixture();
    let geosite = geosite_fixture();

    let cases: &[(&str, &[&str])] = &[
        ("reject(geoip:cn)", &["GeoIP database not available"]),
        (
            "direct(geosite:google)",
            &["GeoSite database not available"],
        ),
        ("direct(geoip:)", &["empty GeoIP country code"]),
        (
            "direct(geoip:private@cn)",
            &["GeoIP rules do not support attributes"],
        ),
        ("direct(geosite:)", &["empty GeoSite name"]),
        ("direct(geosite:test@)", &["empty GeoSite attribute"]),
        ("direct(geosite:test@cn@)", &["empty GeoSite attribute"]),
    ];
    for (rule, needles) in cases {
        let acl = Acl {
            inline: vec![(*rule).into()],
            ..Default::default()
        };
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(err.contains("ACL line 1"), "{rule}: {err}");
        for needle in *needles {
            assert!(err.contains(needle), "{rule}: {err}");
        }
    }

    // Unknown codes, unknown site names and invalid regexes are reported with
    // the line number and the database path.
    let acl = acl_with(
        dir.path(),
        &["reject(geoip:zz)"],
        Some(&geoip),
        Some(&geosite),
    );
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("ACL line 1"), "{err}");
    assert!(err.contains("GeoIP country code zz not found"), "{err}");
    assert!(err.contains("geoip.dat"), "{err}");

    let acl = acl_with(
        dir.path(),
        &["reject(geosite:missing)"],
        Some(&geoip),
        Some(&geosite),
    );
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("GeoSite name missing not found"), "{err}");
    assert!(err.contains("geosite.dat"), "{err}");

    let acl = acl_with(
        dir.path(),
        &["reject(geosite:badregex)"],
        Some(&geoip),
        Some(&geosite),
    );
    let err = err_text(Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("ACL line 1"), "{err}");
    assert!(err.contains("invalid GeoSite regex"), "{err}");
}

// ---------------------------------------------------------------------------
// Rewrites and rule combinations.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn geo_rules_and_rewrite_are_mutually_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_fixture();
    let geosite = geosite_fixture();

    for rule in [
        "direct(geoip:cn, tcp/443, 10.0.0.1)",
        "direct(geoip:private, tcp/443, 10.0.0.1)",
        "direct(geosite:test, tcp/443, 10.0.0.1)",
        "direct(geosite:local@cn, tcp/443, 10.0.0.1)",
    ] {
        let acl = acl_with(dir.path(), &[rule], Some(&geoip), Some(&geosite));
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(
            err.contains("rewrite address is not supported with geoip/geosite rules"),
            "{rule}: {err}"
        );
    }
    for rule in [
        "reject(geoip:cn, tcp/443, 10.0.0.1)",
        "reject(geosite:test, tcp/443, 10.0.0.1)",
    ] {
        let acl = acl_with(dir.path(), &[rule], Some(&geoip), Some(&geosite));
        let err = err_text(Policy::new(None, &acl).unwrap_err());
        assert!(
            err.contains("rewrite address is only supported for direct/default rules"),
            "{rule}: {err}"
        );
    }

    // Non-geo rules still support rewrites and protocol/port scoping.
    let acl = acl_with(
        dir.path(),
        &["direct(127.0.0.1, tcp/443, 10.0.0.1)", "reject(all)"],
        Some(&geoip),
        Some(&geosite),
    );
    let policy = Policy::new(None, &acl).unwrap();
    assert_eq!(
        policy.resolve("127.0.0.1:443", "tcp").await.unwrap(),
        vec!["10.0.0.1:443".parse::<SocketAddr>().unwrap()]
    );
    assert!(policy.resolve("127.0.0.1:443", "udp").await.is_err());
}

// ---------------------------------------------------------------------------
// Server configuration and CLI validation.
// ---------------------------------------------------------------------------

fn server_config(dir: &Path, acl: Acl) -> ServerConfig {
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = write_fixture(dir, "server.crt", certs.cert.pem().as_bytes());
    let key = write_fixture(
        dir,
        "server.key",
        certs.signing_key.serialize_pem().as_bytes(),
    );
    ServerConfig {
        listen: "127.0.0.1:8443".into(),
        auth: Auth {
            kind: "userpass".into(),
            userpass: [("demo".to_owned(), "secret".to_owned())].into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert,
            key,
            ..Default::default()
        },
        acl,
        ..Default::default()
    }
}

#[test]
fn server_validate_accepts_and_rejects_geo_acl() {
    let dir = tempfile::tempdir().unwrap();
    let geoip = geoip_fixture();
    let geosite = geosite_fixture();
    let acl = acl_with(
        dir.path(),
        &[
            "reject(geoip:cn)",
            "direct(geosite:local@cn, tcp/443)",
            "direct(geoip:private)",
            "reject(all)",
        ],
        Some(&geoip),
        Some(&geosite),
    );
    Server::validate(&server_config(dir.path(), acl)).unwrap();

    // A missing database path is reported by Server::validate (used by
    // `check --server` and startup).
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geoip: Some(dir.path().join("does-not-exist.dat")),
        ..Default::default()
    };
    let err = err_text(Server::validate(&server_config(dir.path(), acl)).unwrap_err());
    assert!(err.contains("loading acl.geoip"), "{err}");
    assert!(err.contains("reading GeoIP database"), "{err}");

    // Corrupt data is rejected too.
    let corrupt = write_fixture(dir.path(), "corrupt.dat", b"garbage");
    let acl = Acl {
        inline: vec!["direct(all)".into()],
        geosite: Some(corrupt),
        ..Default::default()
    };
    let err = err_text(Server::validate(&server_config(dir.path(), acl)).unwrap_err());
    assert!(err.contains("parsing GeoSite database"), "{err}");

    // Invalid geo rule (rewrite combination) is rejected.
    let acl = acl_with(
        dir.path(),
        &["direct(geoip:private, tcp/443, 10.0.0.1)"],
        None,
        None,
    );
    let err = err_text(Server::validate(&server_config(dir.path(), acl)).unwrap_err());
    assert!(
        err.contains("rewrite address is not supported with geoip/geosite rules"),
        "{err}"
    );
}

#[test]
fn cli_check_validates_geo_acl() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };

    // Generate a throwaway certificate for `check --server`.
    let output = run(&["cert", "--host", "localhost"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let geoip = write_fixture(dir.path(), "geoip.dat", &geoip_fixture());
    let geosite = write_fixture(dir.path(), "geosite.dat", &geosite_fixture());
    fs::write(
        dir.path().join("server.yaml"),
        "listen: 127.0.0.1:8443\n\
         auth: {type: password, password: test-secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         acl:\n\
         \x20 geoip: geoip.dat\n\
         \x20 geosite: geosite.dat\n\
         \x20 inline:\n\
         \x20   - reject(geoip:cn)\n\
         \x20   - direct(geosite:local@cn, tcp/443)\n\
         \x20   - reject(all)\n",
    )
    .unwrap();

    let output = run(&["check", "--server", "-c", "server.yaml"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid"));

    // Built-in private fallback works without any data files.
    fs::write(
        dir.path().join("private.yaml"),
        "listen: 127.0.0.1:8443\n\
         auth: {type: password, password: test-secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         acl:\n\
         \x20 inline:\n\
         \x20   - reject(geoip:private)\n\
         \x20   - reject(all)\n",
    )
    .unwrap();
    let output = run(&["check", "--server", "-c", "private.yaml"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Corrupt data file: the CLI fails with a clear message.
    fs::write(&geoip, b"not a protobuf").unwrap();
    let output = run(&["check", "--server", "-c", "server.yaml"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("parsing GeoIP database"), "{stderr}");

    // Missing data file: same.
    fs::remove_file(&geosite).unwrap();
    fs::write(&geoip, geoip_fixture()).unwrap();
    let output = run(&["check", "--server", "-c", "server.yaml"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("reading GeoSite database"), "{stderr}");
}
