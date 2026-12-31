//! Integration tests for expression ACLs, legacy translation, outbounds,
//! rules files, geo attributes, auto-download and the `acl test` / `acl
//! translate` library APIs.

use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use hysteria_r::{
    Server,
    config::{
        self, Acl, AclRule, Auth, Outbound, OutboundDirect, OutboundHttp, OutboundSocks5, Resolver,
        ResolverHttps, ResolverTcp, ResolverTls, ResolverUdp, ServerConfig, ServerTls, Sniff,
    },
    expr::{self, CompiledExpr, HostInfo, Matcher, MatcherFactory, MatcherKind, MatcherRef},
    geo::{GeoIpDb, GeoIpMatcher, GeoLoader},
    outbound::{AclTestOptions, AddrEx, Engine, RequestInfo},
    policy::{self, Policy, Protocol, Request},
};

// ---------------------------------------------------------------------------
// Minimal protobuf fixtures for geoip.dat / geosite.dat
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
                domain(
                    ROOT,
                    "attributed.example",
                    &[("cn", Some(1)), ("ads", Some(1))],
                ),
                domain(ROOT, "cn-only.example", &[("cn", Some(1))]),
                domain(ROOT, "false-attr.example", &[("cn", Some(0))]),
            ],
        ),
        geosite_entry("LOCAL", &[domain(FULL, "localhost", &[("cn", Some(1))])]),
    ])
}

fn write_geo(dir: &Path) -> (PathBuf, PathBuf) {
    let geoip = dir.join("geoip.dat");
    let geosite = dir.join("geosite.dat");
    fs::write(&geoip, geoip_fixture()).unwrap();
    fs::write(&geosite, geosite_fixture()).unwrap();
    (geoip, geosite)
}

fn explicit_geo(dir: &Path) -> Arc<GeoLoader> {
    let (geoip, geosite) = write_geo(dir);
    Arc::new(GeoLoader::legacy(Some(geoip), Some(geosite)))
}

fn info() -> Arc<RequestInfo> {
    RequestInfo::new("", None)
}

fn tcp_req(host: &str, port: u16) -> Request {
    Request::new(Protocol::Tcp, host, port)
}

// ---------------------------------------------------------------------------
// expr.rs direct tests (language semantics without matchers)
// ---------------------------------------------------------------------------

struct NoMatchers;

impl MatcherFactory for NoMatchers {
    fn compile_matcher(&mut self, kind: MatcherKind, pattern: &str) -> Result<MatcherRef, String> {
        Err(format!("unexpected matcher {} {pattern}", kind.name()))
    }
}

struct SimpleMatcher {
    kind: MatcherKind,
    pattern: String,
}

impl Matcher for SimpleMatcher {
    fn matches(&self, host: &HostInfo) -> bool {
        match self.kind {
            MatcherKind::Domain => host.name == self.pattern,
            MatcherKind::Suffix => {
                host.name == self.pattern || host.name.ends_with(&format!(".{}", self.pattern))
            }
            MatcherKind::Cidr => {
                let net: ipnet::IpNet = self.pattern.parse().unwrap();
                host.ipv4.is_some_and(|ip| net.contains(&IpAddr::V4(ip)))
            }
            _ => false,
        }
    }
}

struct SimpleFactory;

impl MatcherFactory for SimpleFactory {
    fn compile_matcher(&mut self, kind: MatcherKind, pattern: &str) -> Result<MatcherRef, String> {
        Ok(Arc::new(SimpleMatcher {
            kind,
            pattern: pattern.to_owned(),
        }))
    }
}

fn eval(src: &str, env: &expr::RequestEnv) -> bool {
    CompiledExpr::compile(src, &mut NoMatchers)
        .unwrap_or_else(|e| panic!("compile {src:?}: {e}"))
        .eval(env)
}

#[test]
fn expr_language_semantics() {
    let env = expr::RequestEnv {
        proto: "tcp".into(),
        host: "www.example.com".into(),
        port: 443,
        ipv4: Some("1.2.3.4".parse().unwrap()),
        ipv6: Some("2001:db8::1".parse().unwrap()),
        auth_id: "alice".into(),
        client_ip: Some("10.0.0.1".parse().unwrap()),
        client_port: 1234,
    };
    assert!(eval("true", &env));
    assert!(!eval("false", &env));
    assert!(eval("proto == \"tcp\" && dst.port == 443", &env));
    assert!(eval("dst.host == \"www.example.com\"", &env));
    assert!(eval(
        "dst.ipv4 == \"1.2.3.4\" && dst.ipv6 == \"2001:db8::1\"",
        &env
    ));
    assert!(eval(
        "auth.id == \"alice\" && client.ip == \"10.0.0.1\"",
        &env
    ));
    assert!(eval(
        "client.port == 1234 && client?.ip == \"10.0.0.1\"",
        &env
    ));
    assert!(eval(
        "$env.auth.id == \"alice\" && $env.proto == \"tcp\"",
        &env
    ));
    assert!(eval("let c = client; c.ip == \"10.0.0.1\"", &env));
    assert!(eval(
        "let d = dst; d.port == 443 && d.host endsWith \".example.com\"",
        &env
    ));
    assert!(eval("dst.port in 400..500 && dst.port not in 1..100", &env));
    assert!(eval("auth.id in [\"bob\", \"alice\"]", &env));
    assert!(eval(
        "dst.host startsWith \"www.\" && dst.host contains \"example\"",
        &env
    ));
    assert!(eval("dst.host matches \"^www\\\\..*\\\\.com$\"", &env));
    assert!(eval("dst.host.endsWith(\".com\")", &env));
    assert!(eval("dst.host | upper() == \"WWW.EXAMPLE.COM\"", &env));
    assert!(eval(
        "int(\"5\") > 0 && float(\"1.5\") == 1.5 && string(443) == \"443\"",
        &env
    ));
    assert!(eval("len(dst.host) == 15 && len([1, 2]) == 2", &env));
    assert!(eval("1 + 2 * 3 == 7 && 2 ** 3 == 8.0 && 7 % 3 == 1", &env));
    assert!(eval("dst.port == 443 ? true : false", &env));
    assert!(eval("nil ?? \"x\" == \"x\"", &env));
    assert!(eval("split(\"a,b\", \",\")[1] == \"b\"", &env));
    assert!(eval("fromBase64(toBase64(\"hi\")) == \"hi\"", &env));
    assert!(eval("toJSON({\"a\": 1}) == \"{\\\"a\\\":1}\"", &env));
    assert!(eval("\"port\" in dst && \"id\" in auth", &env));
    assert!(eval("proto in {\"tcp\": 1}", &env));
    // Runtime errors count as no match.
    let bad = expr::RequestEnv {
        auth_id: "not a number".into(),
        ..env.clone()
    };
    assert!(!eval("int(auth.id) > 0", &bad));
    assert!(!eval("false && int(auth.id) > 0", &bad));
    // Compile errors.
    for (src, needle) in [
        ("auth.idd == \"x\"", "has no field idd"),
        ("user == \"x\"", "unknown name user"),
        ("\"x\"", "expected bool"),
        ("auth.id == ", "unexpected token"),
        ("now().Hour() > 1", "now"),
        ("date(\"x\")", "date"),
        ("dst.port == \"443\"", "mismatched types"),
        ("all([1], true)", "all"),
        ("dst.port in \"123\"", "mismatched types"),
        ("dst.port matches \"(\"", "invalid regex"),
    ] {
        let err = CompiledExpr::compile(src, &mut NoMatchers).unwrap_err();
        assert!(err.contains(needle), "{src}: {err}");
    }
}

#[test]
fn expr_matcher_forms() {
    let env = expr::RequestEnv {
        proto: "tcp".into(),
        host: "www.example.com".into(),
        port: 443,
        ipv4: Some("8.8.8.8".parse().unwrap()),
        ipv6: None,
        auth_id: "alice".into(),
        client_ip: Some("10.1.2.3".parse().unwrap()),
        client_port: 1,
    };
    for src in [
        "suffix(\"example.com\")",
        "suffix(\"example.com\", dst)",
        "suffix(\"example.com\", dst.host)",
        "cidr(\"8.8.8.0/24\")",
        "cidr(\"8.8.8.0/24\", dst)",
        "cidr(\"8.8.8.0/24\", dst.ipv4)",
        "let d = dst; cidr(\"8.8.8.0/24\", d) && d.port == 443",
        "cidr(\"10.0.0.0/8\", client.ip) && client.port > 0",
        "domain(\"www.example.com\")",
    ] {
        let compiled = CompiledExpr::compile(src, &mut SimpleFactory)
            .unwrap_or_else(|e| panic!("compile {src:?}: {e}"));
        assert!(compiled.eval(&env), "{src}");
    }
    // Two-argument matchers use the explicit value, not the destination.
    let compiled =
        CompiledExpr::compile("cidr(\"10.0.0.0/8\", client.ip)", &mut SimpleFactory).unwrap();
    assert!(compiled.eval(&env));
    let compiled =
        CompiledExpr::compile("cidr(\"8.8.8.0/24\", client.ip)", &mut SimpleFactory).unwrap();
    assert!(!compiled.eval(&env));
    // Compile-time argument checks.
    let err = CompiledExpr::compile("suffix(auth.id)", &mut SimpleFactory).unwrap_err();
    assert!(err.contains("must be a string literal"), "{err}");
    let err = CompiledExpr::compile("geoip()", &mut SimpleFactory).unwrap_err();
    assert!(err.contains("takes 1 or 2 arguments"), "{err}");
    let err = CompiledExpr::compile("cidr(\"1.1.1.1\", 1)", &mut SimpleFactory).unwrap_err();
    assert!(err.contains("cidr"), "{err}");
}

// ---------------------------------------------------------------------------
// Legacy translation / ACL translate API
// ---------------------------------------------------------------------------

#[test]
fn acl_translate_matches_official_output() {
    let yaml = policy::translate_legacy_acl(
        "direct(all)\nreject(geoip:cn, tcp/443, 1.2.3.4)\nproxy(suffix:example.com, udp/1000-2000)\n",
    )
    .unwrap();
    let expected = "acl:\n  rules:\n    - outbound: direct\n    - outbound: reject\n      match: legacy(\"geoip:cn\") && proto == \"tcp\" && dst.port == 443\n      hijack: 1.2.3.4\n    - outbound: proxy\n      match: legacy(\"suffix:example.com\") && proto == \"udp\" && dst.port >= 1000 && dst.port <= 2000\n";
    assert_eq!(yaml, expected);

    // The output is valid `acl.rules` YAML.
    let parsed: ServerConfig = serde_yaml_ng::from_str(&yaml).unwrap();
    assert_eq!(parsed.acl.rules.len(), 3);
    assert_eq!(parsed.acl.rules[0].outbound, "direct");
    assert_eq!(parsed.acl.rules[1].hijack, "1.2.3.4");
    assert_eq!(parsed.acl.rules[2].outbound, "proxy");

    // Syntax errors are reported with the line number.
    let err = format!(
        "{:#}",
        policy::translate_legacy_acl("direct(all)\nboom()").unwrap_err()
    );
    assert_eq!(err, "invalid syntax at line 2: boom()");

    // Special characters round-trip through the quoted expr literal.
    let yaml = policy::translate_legacy_acl("direct(a\"b\\c, tcp/1)").unwrap();
    assert!(yaml.contains("legacy(\"a\\\"b\\\\c\")"), "{yaml}");
}

#[test]
fn translate_rules_round_trip_through_policy() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    let yaml = policy::translate_legacy_acl(
        "reject(geoip:cn)\ndirect(geosite:test@cn)\ndirect(all, tcp/443, 10.0.0.1)\nreject(all)\n",
    )
    .unwrap();
    let cfg: ServerConfig = serde_yaml_ng::from_str(&yaml).unwrap();
    let policy = Policy::compile(&cfg.acl, geo, &[]).unwrap();
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let mut r = tcp_req("attributed.example", 443);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    let m = policy.match_request(&r);
    assert_eq!(m.outbound, "direct");
    assert!(m.hijack.is_none());
    let r = tcp_req("other.example", 443);
    let m = policy.match_request(&r);
    assert_eq!(m.outbound, "direct");
    assert_eq!(m.hijack, Some("10.0.0.1".parse().unwrap()));
    let r = tcp_req("other.example", 80);
    assert_eq!(policy.match_request(&r).outbound, "reject");
}

#[test]
fn legacy_and_expr_engines_agree() {
    // Differential check: legacy text rules vs their translated expr rules.
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    let lines = [
        "direct(1.2.3.4)",
        "direct(1.2.3.4, tcp)",
        "direct(1.2.3.4, udp/53)",
        "direct(8.8.8.0/24, *, 1.1.1.1)",
        "direct(2606:4700::6810:85e5)",
        "direct(2606:4700::/44, */8888)",
        "direct(*.v2ex.com, udp)",
        "direct(v2ex.com)",
        "direct(crap.v2ex.com, tcp/80, 2.2.2.2)",
        "direct(*.google.*)",
        "direct(suffix:microsoft.com)",
        "direct(Example.COM.)",
        "direct(战狼*.中国)",
        "reject(geoip:cn)",
        "reject(geoip:private)",
        "reject(geosite:test)",
        "reject(geosite:test@cn)",
        "reject(all, tcp/6881-6889)",
        "reject(all, */443)",
    ];
    let legacy_acl = Acl {
        inline: lines.iter().map(|l| (*l).to_owned()).collect(),
        ..Default::default()
    };
    let legacy = Policy::compile(&legacy_acl, geo.clone(), &[]).unwrap();
    let translated = policy::translate_text(&lines.join("\n"), "").unwrap();
    let expr_acl = Acl {
        rules: translated
            .into_iter()
            .map(|r| AclRule {
                outbound: r.outbound,
                match_expr: r.match_expr,
                hijack: r.hijack,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let expr = Policy::compile(&expr_acl, geo, &[]).unwrap();

    let hosts: &[(&str, Option<&str>, Option<&str>)] = &[
        ("example.com", None, None),
        ("EXAMPLE.com.", None, None),
        ("v2ex.com", None, None),
        ("www.v2ex.com", None, None),
        ("crap.v2ex.com", Some("104.20.9.1"), None),
        ("www.google.co.jp", None, None),
        ("google.com", Some("142.250.1.1"), Some("2607:f8b0::1")),
        ("microsoft.com", None, None),
        ("notmicrosoft.com", None, None),
        ("战狼1.中国", None, None),
        ("xn--2-xi7at22i.xn--fiqs8s", None, None),
        ("attributed.example", Some("8.8.8.8"), None),
        ("root.example", Some("8.8.8.8"), None),
        ("1.2.3.4", Some("1.2.3.4"), None),
        ("8.8.8.8", Some("8.8.8.8"), None),
        ("1.0.1.7", Some("1.0.1.7"), None),
        ("10.0.0.1", Some("10.0.0.1"), None),
        ("2606:4700::6810:85e5", None, Some("2606:4700::6810:85e5")),
        ("2606:4700:1::1", None, Some("2606:4700:1::1")),
    ];
    let protos = [Protocol::Tcp, Protocol::Udp];
    let ports = [0u16, 53, 80, 443, 6881, 6889, 8888, 65535];
    for (host, v4, v6) in hosts {
        for proto in protos {
            for port in ports {
                let mut r = Request::new(proto, *host, port);
                r.ipv4 = v4.map(|ip| ip.parse::<Ipv4Addr>().unwrap());
                r.ipv6 = v6.map(|ip| ip.parse::<Ipv6Addr>().unwrap());
                let a = legacy.match_request(&r);
                let b = expr.match_request(&r);
                assert_eq!(
                    (a.outbound, a.hijack),
                    (b.outbound, b.hijack),
                    "mismatch for {host} {proto}/{port}"
                );
            }
        }
    }
}

#[test]
fn legacy_rewrite_restrictions_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    for rule in [
        "direct(geoip:cn, tcp/443, 10.0.0.1)",
        "direct(geosite:test, tcp/443, 10.0.0.1)",
    ] {
        let acl = Acl {
            inline: vec![rule.into()],
            ..Default::default()
        };
        let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
        assert!(
            err.contains("rewrite address is not supported with geoip/geosite rules"),
            "{rule}: {err}"
        );
    }
    let acl = Acl {
        inline: vec!["reject(geoip:cn, tcp/443, 10.0.0.1)".into()],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(
        err.contains("rewrite address is only supported for direct/default rules"),
        "{err}"
    );
    // Expr rules are not restricted.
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
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(
        policy.match_request(&r).hijack,
        Some("10.0.0.1".parse().unwrap())
    );
}

// ---------------------------------------------------------------------------
// Compile errors and rule sources
// ---------------------------------------------------------------------------

#[test]
fn compile_errors_and_sources() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());

    // Expression compile errors carry the rule source.
    let acl = Acl {
        rules: vec![
            AclRule {
                outbound: "direct".into(),
                match_expr: "dst.port == 1".into(),
                ..Default::default()
            },
            AclRule {
                outbound: "direct".into(),
                match_expr: "auth.idd == \"x\"".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(err.contains("error at rules[1]:"), "{err}");
    assert!(err.contains("has no field idd"), "{err}");

    // Unknown outbound, invalid hijack.
    let acl = Acl {
        rules: vec![AclRule {
            outbound: "nope".into(),
            match_expr: "true".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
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
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(err.contains("invalid hijack address"), "{err}");

    // Legacy rule sources and line numbers.
    let acl = Acl {
        inline: vec!["direct(all)".into(), "direct(geoip:zz)".into()],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(err.contains("error at line 2:"), "{err}");
    assert!(err.contains("GeoIP country code zz not found"), "{err}");

    // Nested legacy rules keep the rules[i] source.
    let acl = Acl {
        rules: vec![
            AclRule {
                outbound: "direct".into(),
                match_expr: "true".into(),
                ..Default::default()
            },
            AclRule {
                legacy: "reject(all)\nreject(geoip:zz)".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(err.contains("error at rules[1] line 2:"), "{err}");

    // Invalid syntax in inline rules.
    let acl = Acl {
        inline: vec!["direct(all)".into(), "boom()".into()],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo, &[]).unwrap_err());
    assert_eq!(err, "invalid syntax at line 2: boom()");

    // Legacy Policy::new keeps the historical "ACL line N" prefix.
    let acl = Acl {
        inline: vec!["reject(geoip:cn)".into()],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::new(None, &acl).unwrap_err());
    assert!(err.contains("ACL line 1"), "{err}");
    assert!(err.contains("GeoIP database not available"), "{err}");
}

// ---------------------------------------------------------------------------
// acl.rules / rulesFile / legacyFile / geo attributes
// ---------------------------------------------------------------------------

#[test]
fn rules_forms_rules_file_and_legacy_file() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    let legacy_file = dir.path().join("legacy.txt");
    fs::write(&legacy_file, "reject(all, udp/53)\nreject(geoip:cn)\n").unwrap();
    let rules_file = dir.path().join("rules.yaml");
    fs::write(
        &rules_file,
        format!(
            "- outbound: direct\n  match: 'auth.id == \"alice\"'\n- legacy: |\n    reject(all, tcp/25)\n- legacyFile: {}\n- outbound: reject\n  match: 'dst.port == 8080'\n  hijack: 10.9.9.9\n",
            legacy_file.display()
        ),
    )
    .unwrap();

    // Parse through the real server config (camelCase legacyFile).
    let cfg: ServerConfig =
        serde_yaml_ng::from_str(&format!("acl:\n  rulesFile: {}\n", rules_file.display())).unwrap();
    assert_eq!(cfg.acl.rules_file, Some(rules_file.clone()));
    let policy = Policy::compile(&cfg.acl, geo.clone(), &[]).unwrap();
    assert_eq!(policy.rule_count(), 5);
    let r = tcp_req("example.com", 25).with_auth("alice");
    assert_eq!(policy.match_request(&r).outbound, "direct");
    let r = tcp_req("example.com", 25);
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let r = Request::new(Protocol::Udp, "example.com", 53);
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let r = tcp_req("example.com", 8080);
    let m = policy.match_request(&r);
    assert_eq!(m.outbound, "reject");
    assert_eq!(m.hijack, Some("10.9.9.9".parse().unwrap()));

    // Inline acl.rules with legacyFile also parses (camelCase).
    let cfg: ServerConfig = serde_yaml_ng::from_str(&format!(
        "acl:\n  rules:\n    - legacyFile: {}\n",
        legacy_file.display()
    ))
    .unwrap();
    assert_eq!(cfg.acl.rules[0].legacy_file, Some(legacy_file.clone()));

    // Strict YAML: unknown keys and empty files are rejected.
    let bad = dir.path().join("bad.yaml");
    fs::write(&bad, "- outbound: direct\n  typo: 1\n").unwrap();
    let err = format!(
        "{:#}",
        Policy::compile(
            &Acl {
                rules_file: Some(bad),
                ..Default::default()
            },
            geo.clone(),
            &[]
        )
        .unwrap_err()
    );
    assert!(err.contains("parsing acl.rulesFile"), "{err}");
    let empty = dir.path().join("empty.yaml");
    fs::write(&empty, "[]\n").unwrap();
    let err = format!(
        "{:#}",
        Policy::compile(
            &Acl {
                rules_file: Some(empty),
                ..Default::default()
            },
            geo.clone(),
            &[]
        )
        .unwrap_err()
    );
    assert!(err.contains("no rules in file"), "{err}");

    // Rules entry form validation.
    let acl = Acl {
        rules: vec![AclRule {
            outbound: "direct".into(),
            legacy: "direct(all)".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo.clone(), &[]).unwrap_err());
    assert!(
        err.contains("rules[0]: exactly one of outbound, legacy and legacyFile"),
        "{err}"
    );
    let acl = Acl {
        rules: vec![AclRule {
            match_expr: "true".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = format!("{:#}", Policy::compile(&acl, geo, &[]).unwrap_err());
    assert!(err.contains("rules[0]: outbound is required"), "{err}");
}

#[test]
fn geo_matchers_with_attributes_and_inverse() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    let acl = Acl {
        rules: vec![
            AclRule {
                outbound: "reject".into(),
                match_expr: "geoip(\"cn\")".into(),
                ..Default::default()
            },
            AclRule {
                outbound: "reject".into(),
                match_expr: "geoip(\"not\", client.ip)".into(),
                ..Default::default()
            },
            AclRule {
                outbound: "direct".into(),
                match_expr: "geosite(\"test@cn\") && !geosite(\"test@ads\")".into(),
                ..Default::default()
            },
            AclRule {
                outbound: "direct".into(),
                match_expr: "geosite(\"test@cn\") && geosite(\"test@ads\")".into(),
                ..Default::default()
            },
            AclRule {
                outbound: "direct".into(),
                match_expr:
                    "geosite(\"test\") && dst.host matches \"^cdn[0-9]+\\\\.regex\\\\.example$\""
                        .into(),
                ..Default::default()
            },
            AclRule {
                outbound: "reject".into(),
                match_expr: "true".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let policy = Policy::compile(&acl, geo, &[]).unwrap();
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    // Inverse GeoIP matches client addresses outside 10.0.0.0/8.
    let mut r =
        tcp_req("example.com", 443).with_client_ip_port("11.1.2.3".parse::<IpAddr>().unwrap(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let mut r =
        tcp_req("example.com", 443).with_client_ip_port("10.1.2.3".parse::<IpAddr>().unwrap(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    // Inverse GeoIP did not match; the catch-all rule did.
    assert_eq!(policy.match_request(&r).rule.unwrap().index, 5);
    // Attribute filters: cn-only matches @cn but not @ads; attributed matches both.
    // Client 10.1.2.3 is inside 10.0.0.0/8, so the inverse GeoIP rule does not
    // match (an unknown client IP or one outside 10/8 would match inverse
    // entries, as upstream).
    let client = || "10.1.2.3".parse::<IpAddr>().unwrap();
    let mut r = tcp_req("cn-only.example", 443).with_client_ip_port(client(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "direct");
    let mut r = tcp_req("attributed.example", 443).with_client_ip_port(client(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "direct");
    let mut r = tcp_req("false-attr.example", 443).with_client_ip_port(client(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).rule.unwrap().index, 5);
    let mut r = tcp_req("cdn12.regex.example", 443).with_client_ip_port(client(), 5);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "direct");
    // Unknown codes fail at compile time.
    for (expr, needle) in [
        ("geoip(\"xx\")", "GeoIP country code xx not found"),
        ("geosite(\"missing\")", "GeoSite name missing not found"),
        ("geoip(\"\")", "empty GeoIP country code"),
        ("geosite(\"\")", "empty GeoSite name"),
    ] {
        let acl = Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                match_expr: expr.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = format!(
            "{:#}",
            Policy::compile(&acl, explicit_geo(dir.path()), &[]).unwrap_err()
        );
        assert!(err.contains(needle), "{expr}: {err}");
    }
}

// ---------------------------------------------------------------------------
// Engine: outbound selection, fixed target, acl test API
// ---------------------------------------------------------------------------

fn acl_test_config(rules_yaml: &str) -> ServerConfig {
    serde_yaml_ng::from_str(&format!(
        "listen: 127.0.0.1:8443\nauth: {{type: password, password: secret}}\nacl:\n  rules:\n{rules_yaml}"
    ))
    .unwrap()
}

#[tokio::test]
async fn acl_test_api_matches_official_format() {
    let cfg = acl_test_config(
        "    - outbound: direct\n      match: 'auth.id == \"alice\"'\n    - outbound: reject\n      match: 'proto == \"udp\" && dst.port == 53'\n    - outbound: direct\n      match: 'dst.port == 443 && cidr(\"8.8.8.0/24\")'\n      hijack: 1.1.1.1\n    - outbound: reject\n      match: 'true'\n",
    );
    let opts = AclTestOptions {
        auth_id: "alice".into(),
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "8.8.8.8:443", &opts).await.unwrap();
    assert_eq!(
        report.render(),
        "Request:   tcp 8.8.8.8:443, auth.id \"alice\"\nResolved:  ipv4 8.8.8.8\nRule:      rules[0]: direct, match: auth.id == \"alice\"\nOutbound:  direct (built-in)\n"
    );

    let opts = AclTestOptions {
        proto: "udp".into(),
        client: Some("203.0.113.7".into()),
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "1.1.1.1:53", &opts).await.unwrap();
    assert_eq!(
        report.render(),
        "Request:   udp 1.1.1.1:53, client 203.0.113.7:0\nResolved:  ipv4 1.1.1.1\nRule:      rules[1]: reject, match: proto == \"udp\" && dst.port == 53\nOutbound:  reject (built-in)\n"
    );

    let opts = AclTestOptions {
        no_resolve: true,
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "example.com:443", &opts)
        .await
        .unwrap();
    assert_eq!(
        report.render(),
        "Request:   tcp example.com:443\nResolved:  no addresses (given)\nRule:      rules[3]: reject, match: true\nOutbound:  reject (built-in)\n"
    );

    // Hijack: rule 2 matches, then the destination is rewritten.
    let opts = AclTestOptions {
        auth_id: "bob".into(),
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "8.8.8.8:443", &opts).await.unwrap();
    assert_eq!(
        report.render(),
        "Request:   tcp 8.8.8.8:443, auth.id \"bob\"\nResolved:  ipv4 8.8.8.8\nRule:      rules[2]: direct, match: dst.port == 443 && cidr(\"8.8.8.0/24\")\nOutbound:  direct (built-in)\nHijacked:  1.1.1.1:443\n"
    );

    // Manual IPv4/IPv6.
    let opts = AclTestOptions {
        ipv4: Some("8.8.8.8".into()),
        ipv6: Some("2001:db8::1".into()),
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "8.8.8.8:443", &opts).await.unwrap();
    assert_eq!(report.resolved, "ipv4 8.8.8.8, ipv6 2001:db8::1 (given)");

    // Legacy ACL rules use "line N" as the rule source.
    let cfg = acl_test_config("    - legacy: \"reject(all, tcp/80)\\ndirect(all)\"\n");
    let opts = AclTestOptions {
        no_resolve: true,
        ..Default::default()
    };
    let report = Engine::acl_test(&cfg, "example.com:80", &opts)
        .await
        .unwrap();
    assert_eq!(
        report.render(),
        "Request:   tcp example.com:80\nResolved:  no addresses (given)\nRule:      rules[0] line 1: reject, match: proto == \"tcp\" && dst.port == 80\nOutbound:  reject (built-in)\n"
    );

    // Custom outbounds and default selection.
    let cfg: ServerConfig = serde_yaml_ng::from_str(
        "acl:\n  rules:\n    - outbound: proxy\n      match: 'dst.port == 443'\noutbounds:\n  - name: proxy\n    type: direct\n    direct: {mode: \"4\"}\n  - name: other\n    type: direct\n",
    )
    .unwrap();
    let report = Engine::acl_test(&cfg, "8.8.8.8:443", &AclTestOptions::default())
        .await
        .unwrap();
    assert!(
        report
            .render()
            .contains("Rule:      rules[0]: proxy, match: dst.port == 443"),
        "{}",
        report.render()
    );
    assert!(
        report.render().contains("Outbound:  proxy\n"),
        "{}",
        report.render()
    );
    let report = Engine::acl_test(&cfg, "8.8.8.8:80", &AclTestOptions::default())
        .await
        .unwrap();
    assert!(
        report
            .render()
            .contains("Rule:      none matched, using the default outbound"),
        "{}",
        report.render()
    );
    assert!(
        report.render().contains("Outbound:  proxy\n"),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn acl_test_errors_and_resolution_failure() {
    // No ACL configured.
    let cfg: ServerConfig = serde_yaml_ng::from_str("listen: 127.0.0.1:8443\n").unwrap();
    let err = format!(
        "{:#}",
        Engine::acl_test(&cfg, "example.com:443", &AclTestOptions::default())
            .await
            .unwrap_err()
    );
    assert!(err.contains("no ACL configured"), "{err}");

    let cfg = acl_test_config("    - outbound: direct\n      match: 'true'\n");
    for (target, needle) in [
        ("nohost", "invalid target"),
        ("example.com:0", "invalid port"),
        ("example.com:abc", "invalid port"),
    ] {
        let err = format!(
            "{:#}",
            Engine::acl_test(&cfg, target, &AclTestOptions::default())
                .await
                .unwrap_err()
        );
        assert!(err.contains(needle), "{target}: {err}");
    }
    let opts = AclTestOptions {
        proto: "sctp".into(),
        ..Default::default()
    };
    let err = format!(
        "{:#}",
        Engine::acl_test(&cfg, "8.8.8.8:443", &opts)
            .await
            .unwrap_err()
    );
    assert!(err.contains("invalid protocol"), "{err}");
    let opts = AclTestOptions {
        client: Some("not-an-ip".into()),
        ..Default::default()
    };
    let err = format!(
        "{:#}",
        Engine::acl_test(&cfg, "8.8.8.8:443", &opts)
            .await
            .unwrap_err()
    );
    assert!(err.contains("invalid client address"), "{err}");
    let opts = AclTestOptions {
        ipv4: Some("::1".into()),
        ..Default::default()
    };
    let err = format!(
        "{:#}",
        Engine::acl_test(&cfg, "8.8.8.8:443", &opts)
            .await
            .unwrap_err()
    );
    assert!(err.contains("invalid IPv4 address"), "{err}");

    // Resolution failure is reported, not fatal.
    let cfg: ServerConfig = serde_yaml_ng::from_str(
        "acl:\n  rules:\n    - outbound: reject\n      match: 'dst.host endsWith \".invalid\"'\nresolver:\n  type: udp\n  udp: {addr: \"127.0.0.1:1\", timeout: 300ms}\n",
    )
    .unwrap();
    let report = Engine::acl_test(&cfg, "example.invalid:443", &AclTestOptions::default())
        .await
        .unwrap();
    assert!(
        report.resolved.starts_with("failed: "),
        "{}",
        report.resolved
    );
    assert!(report.rule.contains("rules[0]: reject"), "{}", report.rule);
}

#[tokio::test]
async fn engine_prepare_selects_outbounds_and_handles_fixed_target() {
    let dir = tempfile::tempdir().unwrap();
    let geo = explicit_geo(dir.path());
    let cfg = ServerConfig {
        acl: Acl {
            rules: vec![
                AclRule {
                    outbound: "proxy".into(),
                    match_expr: "proto == \"tcp\" && dst.port == 443".into(),
                    hijack: "10.0.0.9".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "proto == \"udp\"".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "reject".into(),
                    match_expr: "true".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        outbounds: vec![
            Outbound {
                name: "proxy".into(),
                kind: "direct".into(),
                ..Default::default()
            },
            Outbound {
                name: "unused".into(),
                kind: "direct".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    // Validate with explicit geo path; auto mode is not triggered by these rules.
    let mut cfg = cfg;
    let (geoip, geosite) = write_geo(dir.path());
    cfg.acl.geoip = Some(geoip);
    cfg.acl.geosite = Some(geosite);
    drop(geo);
    let engine = Engine::from_config(&cfg).unwrap();
    let mut req = AddrEx::parse("8.8.8.8:443", info()).unwrap();
    let prepared = engine.prepare(&mut req, Protocol::Tcp).await.unwrap();
    assert_eq!(prepared.outbound_name, "proxy");
    assert!(!prepared.built_in);
    assert_eq!(prepared.hijack, Some("10.0.0.9".parse().unwrap()));
    assert_eq!(req.host, "10.0.0.9");
    assert_eq!(prepared.rule.unwrap().index, 0);

    let mut req = AddrEx::parse("8.8.8.8:53", info()).unwrap();
    let prepared = engine.prepare(&mut req, Protocol::Udp).await.unwrap();
    assert_eq!(prepared.outbound_name, "direct");
    assert!(prepared.built_in);

    let mut req = AddrEx::parse("8.8.8.8:80", info()).unwrap();
    let prepared = engine.prepare(&mut req, Protocol::Tcp).await.unwrap();
    assert_eq!(prepared.outbound_name, "reject");
    assert!(prepared.built_in);

    // Legacy fixed-target mode: only the exact IP:port is allowed.
    let fixed: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let cfg = ServerConfig {
        target: Some(fixed),
        ..Default::default()
    };
    let engine = Engine::from_config(&cfg).unwrap();
    let mut req = AddrEx::parse("127.0.0.1:9000", info()).unwrap();
    let prepared = engine.prepare(&mut req, Protocol::Tcp).await.unwrap();
    assert_eq!(prepared.outbound_name, "direct");
    assert!(prepared.built_in);
    assert_eq!(
        req.resolve.as_ref().unwrap().ipv4,
        Some(Ipv4Addr::LOCALHOST)
    );
    for bad in ["127.0.0.1:9001", "localhost:9000", "10.0.0.1:9000"] {
        let mut req = AddrEx::parse(bad, info()).unwrap();
        let err = engine.prepare(&mut req, Protocol::Tcp).await.unwrap_err();
        assert!(
            err.to_string().contains("destination denied"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn engine_config_validation() {
    let base = |acl: Acl| ServerConfig {
        acl,
        ..Default::default()
    };
    let rules = |expr: &str| {
        base(Acl {
            rules: vec![AclRule {
                outbound: "direct".into(),
                match_expr: expr.into(),
                ..Default::default()
            }],
            ..Default::default()
        })
    };
    // Bad outbound configs.
    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: "x".into(),
        kind: "bogus".into(),
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("unsupported outbound type"), "{err}");

    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: "x".into(),
        kind: "direct".into(),
        direct: OutboundDirect {
            mode: "5".into(),
            ..Default::default()
        },
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("invalid outbound mode"), "{err}");

    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: "x".into(),
        kind: "direct".into(),
        direct: OutboundDirect {
            bind_ipv4: "::1".into(),
            ..Default::default()
        },
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("invalid IPv4 address"), "{err}");

    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: "x".into(),
        kind: "http".into(),
        http: OutboundHttp {
            url: "socks5://127.0.0.1:1080".into(),
            insecure: false,
        },
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("unsupported scheme"), "{err}");

    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: "x".into(),
        kind: "socks5".into(),
        socks5: OutboundSocks5 {
            addr: "127.0.0.1".into(),
            ..Default::default()
        },
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("socks5.addr"), "{err}");

    // Empty and duplicate names.
    let mut cfg = rules("true");
    cfg.outbounds = vec![Outbound {
        name: " ".into(),
        kind: "direct".into(),
        ..Default::default()
    }];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("empty outbound name"), "{err}");
    let mut cfg = rules("true");
    cfg.outbounds = vec![
        Outbound {
            name: "dup".into(),
            kind: "direct".into(),
            ..Default::default()
        },
        Outbound {
            name: "DUP".into(),
            kind: "direct".into(),
            ..Default::default()
        },
    ];
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("duplicate outbound name"), "{err}");

    // Bad sniff config.
    let mut cfg = rules("true");
    cfg.sniff = Sniff {
        enable: true,
        tcp_ports: "not-a-port".into(),
        ..Default::default()
    };
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("sniff.tcpPorts"), "{err}");
    let mut cfg = rules("true");
    cfg.sniff = Sniff {
        enable: true,
        timeout: Some("99h".into()),
        ..Default::default()
    };
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("sniff.timeout"), "{err}");

    // Bad resolver config.
    let mut cfg = rules("true");
    cfg.resolver = Resolver {
        kind: "udp".into(),
        udp: ResolverUdp::default(),
        ..Default::default()
    };
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("resolver.udp.addr"), "{err}");
    let mut cfg = rules("true");
    cfg.resolver = Resolver {
        kind: "bogus".into(),
        ..Default::default()
    };
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("unsupported resolver type"), "{err}");
    let mut cfg = rules("true");
    cfg.resolver = Resolver {
        kind: "tcp".into(),
        tcp: ResolverTcp {
            addr: "127.0.0.1:5353".into(),
            timeout: Some("bad".into()),
        },
        ..Default::default()
    };
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("resolver.tcp.timeout"), "{err}");

    // Bad ACL outbound.
    let mut cfg = rules("true");
    cfg.acl.rules[0].outbound = "missing".into();
    let err = format!("{:#}", Engine::from_config(&cfg).unwrap_err());
    assert!(err.contains("outbound missing not found"), "{err}");

    // Fixed-target legacy config validates without ACL.
    let cfg = ServerConfig {
        target: Some("127.0.0.1:9000".parse().unwrap()),
        ..Default::default()
    };
    assert!(Engine::from_config(&cfg).is_ok());
}

#[test]
fn server_validate_accepts_new_config_sections() {
    let dir = tempfile::tempdir().unwrap();
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    fs::write(&cert, certs.cert.pem()).unwrap();
    fs::write(&key, certs.signing_key.serialize_pem()).unwrap();
    let (geoip, geosite) = write_geo(dir.path());
    let cfg = ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "secret".into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert,
            key,
            ..Default::default()
        },
        acl: Acl {
            rules: vec![
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "geosite(\"test\") && geoip(\"private\", client.ip)".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "reject".into(),
                    match_expr: "true".into(),
                    ..Default::default()
                },
            ],
            geoip: Some(geoip),
            geosite: Some(geosite),
            ..Default::default()
        },
        sniff: Sniff {
            enable: true,
            timeout: Some("2s".into()),
            rewrite_domain: true,
            tcp_ports: "80,443".into(),
            udp_ports: "443".into(),
        },
        resolver: Resolver {
            kind: "udp".into(),
            udp: ResolverUdp {
                addr: "127.0.0.1:5353".into(),
                timeout: Some("1s".into()),
            },
            ..Default::default()
        },
        outbounds: vec![Outbound {
            name: "proxy".into(),
            kind: "socks5".into(),
            socks5: OutboundSocks5 {
                addr: "127.0.0.1:1080".into(),
                username: "u".into(),
                password: "p".into(),
            },
            ..Default::default()
        }],
        ..Default::default()
    };
    Server::validate(&cfg).unwrap();
}

// ---------------------------------------------------------------------------
// Geo auto-download through the policy layer
// ---------------------------------------------------------------------------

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

#[test]
fn geo_auto_download_and_refresh_through_policy() {
    let dir = tempfile::tempdir().unwrap();
    let geoip_path = dir.path().join("geoip.dat");
    let geosite_path = dir.path().join("geosite.dat");
    let server = MockHttp::start(geoip_fixture());
    let geo = Arc::new(
        GeoLoader::auto()
            .with_auto_paths(geoip_path.clone(), geosite_path.clone())
            .with_urls(&server.url, &server.url)
            .with_update_interval(Duration::ZERO),
    );
    let acl = Acl {
        rules: vec![AclRule {
            outbound: "reject".into(),
            match_expr: "geoip(\"cn\")".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let policy = Policy::compile(&acl, geo.clone(), &[]).unwrap();
    // Compiling the rule downloaded the database.
    assert_eq!(server.hits(), 1);
    assert!(geoip_path.exists());
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert!(policy.match_request(&r).rule.is_none());

    // A newer database is picked up by refresh_geo and the rules are swapped.
    let newer = geoip_list(&[geoip_entry("CN", &[cidr(&[9, 9, 9, 0], 24)], false)]);
    server.set(200, newer);
    policy.refresh_geo().unwrap();
    assert_eq!(server.hits(), 2);
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert!(policy.match_request(&r).rule.is_none());
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("9.9.9.9".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
}

#[test]
fn geo_offline_validation_defers_and_warm_geo_downloads() {
    let dir = tempfile::tempdir().unwrap();
    let geoip_path = dir.path().join("geoip.dat");
    let geosite_path = dir.path().join("geosite.dat");
    let server = MockHttp::start(geoip_fixture());
    // Validation mode: missing auto DB is deferred, so compile succeeds.
    let geo = Arc::new(
        GeoLoader::auto()
            .with_auto_paths(geoip_path.clone(), geosite_path.clone())
            .with_urls(&server.url, &server.url)
            .with_offline(true),
    );
    let acl = Acl {
        rules: vec![AclRule {
            outbound: "reject".into(),
            match_expr: "geoip(\"cn\")".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let policy = Arc::new(Policy::compile(&acl, geo.clone(), &[]).unwrap());
    assert_eq!(server.hits(), 0);
    assert!(!geoip_path.exists());
    // Deferred matcher never matches before warm-up.
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert!(policy.match_request(&r).rule.is_none());
    // warm_geo switches online, downloads, and recompiles.
    policy.warm_geo().unwrap();
    assert_eq!(server.hits(), 1);
    assert!(geoip_path.exists());
    assert_eq!(policy.match_request(&r).outbound, "reject");
}

#[test]
fn geo_explicit_missing_file_still_errors_without_auto_download() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.dat");
    let acl = Acl {
        rules: vec![AclRule {
            outbound: "direct".into(),
            match_expr: "true".into(),
            ..Default::default()
        }],
        geoip: Some(missing.clone()),
        ..Default::default()
    };
    let geo = Arc::new(GeoLoader::from_acl_validate(&acl).unwrap());
    let err = format!("{:#}", Policy::compile(&acl, geo, &[]).unwrap_err());
    assert!(err.contains("loading acl.geoip"), "{err}");
    assert!(err.contains("reading GeoIP database"), "{err}");
    assert!(err.contains(&missing.display().to_string()), "{err}");
}

// ---------------------------------------------------------------------------
// Misc helper sanity checks
// ---------------------------------------------------------------------------

#[test]
fn geo_fixture_and_matcher_sanity() {
    let db = GeoIpDb::parse(&geoip_fixture()).unwrap();
    assert!(
        db.matcher("cn")
            .unwrap()
            .matches("1.0.1.7".parse().unwrap())
    );
    let private = GeoIpMatcher::private();
    assert!(private.matches("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!private.matches("8.8.8.8".parse().unwrap()));
    // Legacy `Policy::new` still works with explicit geo files.
    let dir = tempfile::tempdir().unwrap();
    let (geoip, geosite) = write_geo(dir.path());
    let acl = Acl {
        inline: vec!["reject(geoip:cn)".into(), "direct(geosite:test)".into()],
        geoip: Some(geoip),
        geosite: Some(geosite),
        ..Default::default()
    };
    let policy = Policy::new(None, &acl).unwrap();
    let mut r = tcp_req("example.com", 443);
    r.ipv4 = Some("1.0.1.7".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "reject");
    let mut r = tcp_req("root.example", 443);
    r.ipv4 = Some("8.8.8.8".parse().unwrap());
    assert_eq!(policy.match_request(&r).outbound, "direct");
}

#[test]
fn config_camel_case_parsing() {
    let cfg: ServerConfig = serde_yaml_ng::from_str(
        "acl:\n  geoUpdateInterval: 1h\n  geoip: custom-ip.dat\n  geosite: custom-site.dat\n  rules:\n    - outbound: direct\n      match: 'dst.port == 443'\n      hijack: 1.2.3.4\n    - legacy: 'reject(all, udp/53)'\n    - legacyFile: legacy.txt\n",
    )
    .unwrap();
    assert_eq!(cfg.acl.geo_update_interval.as_deref(), Some("1h"));
    assert_eq!(cfg.acl.geoip, Some(PathBuf::from("custom-ip.dat")));
    assert_eq!(cfg.acl.rules.len(), 3);
    assert_eq!(cfg.acl.rules[0].hijack, "1.2.3.4");
    assert_eq!(cfg.acl.rules[1].legacy, "reject(all, udp/53)");
    assert_eq!(
        cfg.acl.rules[2].legacy_file,
        Some(PathBuf::from("legacy.txt"))
    );
    let geo = GeoLoader::from_acl(&cfg.acl).unwrap();
    assert!(!geo.auto_geoip());
    assert_eq!(geo.update_interval(), Duration::from_secs(3600));
    let cfg: ServerConfig = serde_yaml_ng::from_str("acl:\n  rulesFile: rules.yaml\n").unwrap();
    assert_eq!(cfg.acl.rules_file, Some(PathBuf::from("rules.yaml")));
}

// Keep unused imports referenced for future extension.
#[allow(dead_code)]
fn _unused(_: ResolverHttps, _: ResolverTls, _: config::Sniff) {}
