//! CLI coverage for `acl translate` and `acl test`.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(dir)
        .env_remove("HYSTERIA_LOG_LEVEL")
        .env_remove("HYSTERIA_LOG_FORMAT")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("running hysteria-r")
}

fn run_with_stdin(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(BIN)
        .current_dir(dir)
        .env_remove("HYSTERIA_LOG_LEVEL")
        .env_remove("HYSTERIA_LOG_FORMAT")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning hysteria-r");
    child
        .stdin
        .as_mut()
        .expect("stdin pipe")
        .write_all(stdin.as_bytes())
        .expect("writing stdin");
    child.wait_with_output().expect("waiting for hysteria-r")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn ok(output: &Output) -> &Output {
    assert!(
        output.status.success(),
        "command failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout(output),
        stderr(output)
    );
    output
}

const LEGACY: &str = "\
# comment
direct(all)
reject(all)
reject(*)
reject(ALL, */*)
proxy1(example.com)
proxy1(*.example.org)
proxy1(10.0.0.0/8)
proxy1(geoip:cn)
proxy1(geosite:google)
proxy1(1.2.3.4:443)
proxy1(example.com, tcp/80-90)
proxy1(all, udp/53)
default(8.8.8.8, *, 1.1.1.1)
v6(suffix:google.com, tcp)
x(1.2.3.0/24, */1000-2000)
direct(all, *, 2001:db8::1)
";

const LEGACY_YAML: &str = "\
acl:
  rules:
    - outbound: direct
    - outbound: reject
    - outbound: reject
    - outbound: reject
    - outbound: proxy1
      match: legacy(\"example.com\")
    - outbound: proxy1
      match: legacy(\"*.example.org\")
    - outbound: proxy1
      match: legacy(\"10.0.0.0/8\")
    - outbound: proxy1
      match: legacy(\"geoip:cn\")
    - outbound: proxy1
      match: legacy(\"geosite:google\")
    - outbound: proxy1
      match: legacy(\"1.2.3.4:443\")
    - outbound: proxy1
      match: legacy(\"example.com\") && proto == \"tcp\" && dst.port >= 80 && dst.port <= 90
    - outbound: proxy1
      match: proto == \"udp\" && dst.port == 53
    - outbound: default
      match: legacy(\"8.8.8.8\")
      hijack: 1.1.1.1
    - outbound: v6
      match: legacy(\"suffix:google.com\") && proto == \"tcp\"
    - outbound: x
      match: legacy(\"1.2.3.0/24\") && dst.port >= 1000 && dst.port <= 2000
    - outbound: direct
      hijack: 2001:db8::1
";

#[test]
fn acl_translate_reads_file_stdin_and_dash() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("legacy.txt"), LEGACY).unwrap();

    let from_file = run(dir.path(), &["acl", "translate", "legacy.txt"]);
    ok(&from_file);
    assert_eq!(stdout(&from_file), LEGACY_YAML);

    let from_stdin = run_with_stdin(dir.path(), &["acl", "translate"], LEGACY);
    ok(&from_stdin);
    assert_eq!(stdout(&from_stdin), LEGACY_YAML);

    let from_dash = run_with_stdin(dir.path(), &["acl", "translate", "-"], LEGACY);
    ok(&from_dash);
    assert_eq!(stdout(&from_dash), LEGACY_YAML);

    // A translated snippet loads as server config (no GeoIP rules here, so
    // no geo database is required).
    let simple = run_with_stdin(
        dir.path(),
        &["acl", "translate"],
        "direct(all)\ndirect(10.0.0.0/8, tcp/443, 1.2.3.4)\n",
    );
    ok(&simple);
    ok(&run(dir.path(), &["cert", "--host", "localhost"]));
    let cfg = format!(
        "listen: 127.0.0.1:8443\nauth: {{type: password, password: secret}}\ntls: {{cert: server.crt, key: server.key}}\n{}",
        stdout(&simple)
    );
    fs::write(dir.path().join("server.yaml"), cfg).unwrap();
    let checked = run(dir.path(), &["check", "--server", "-c", "server.yaml"]);
    ok(&checked);
    assert!(stdout(&checked).contains("configuration valid"));
}

#[test]
fn acl_translate_edge_cases_match_official_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let translate =
        |text: &str| -> Output { run_with_stdin(dir.path(), &["acl", "translate"], text) };

    // Empty input and comments produce an empty rule list.
    for text in ["", "\n", "# comment\n", "\n# c\n\n"] {
        let out = translate(text);
        ok(&out);
        assert_eq!(stdout(&out), "acl:\n  rules: []\n", "{text:?}");
    }

    // IPv6 hijack addresses and unusual outbound names follow Go YAML quoting.
    let out = translate(
        "direct(all, *, ::1)\ndirect(all, *, ::)\ndirect(all, *, 2001:db8::)\ndirect(all, *, 2001:db8::1)\n",
    );
    ok(&out);
    assert_eq!(
        stdout(&out),
        "acl:\n  rules:\n    - outbound: direct\n      hijack: ::1\n    - outbound: direct\n      hijack: '::'\n    - outbound: direct\n      hijack: '2001:db8::'\n    - outbound: direct\n      hijack: 2001:db8::1\n"
    );

    let out = translate("y(all)\n- all\n");
    // `- all` is not valid syntax (outbound names cannot contain spaces).
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("invalid syntax at line 2"),
        "{}",
        stderr(&out)
    );

    let out = translate("y(all)\n-all(all)\n-(all)\n0x1f(all)\nnan(all)\n2020-01-01(all)\n");
    ok(&out);
    assert_eq!(
        stdout(&out),
        "acl:\n  rules:\n    - outbound: \"y\"\n    - outbound: -all\n    - outbound: '-'\n    - outbound: \"0x1f\"\n    - outbound: nan\n    - outbound: \"2020-01-01\"\n"
    );

    // Special characters in legacy addresses are escaped with strconv.Quote
    // rules before YAML encoding.
    let out = translate("x(a\u{feff}b)\nx(a\u{a0}b)\nx(a😀b)\n");
    ok(&out);
    let text = stdout(&out);
    assert!(text.contains("match: legacy(\"a\\ufeffb\")"), "{text}");
    assert!(text.contains("match: legacy(\"a\\u00a0b\")"), "{text}");
    assert!(
        text.contains("match: \"legacy(\\\"a\\U0001F600b\\\")\""),
        "{text}"
    );

    // A hijack value starting with a BOM triggers Go's is_bom quoting quirk.
    let out = translate("direct(all, *, \u{feff}A)\n");
    ok(&out);
    assert!(
        stdout(&out).contains("hijack: \"\\uFEFF\\x41\""),
        "{}",
        stdout(&out)
    );

    // Syntax errors include the 1-based line number and exit non-zero.
    let out = translate("direct(all)\nboom()\n");
    assert!(!out.status.success());
    // CI enables RUST_BACKTRACE, which appends a backtrace to anyhow errors;
    // compare the error line itself.
    assert_eq!(
        stderr(&out).lines().next().unwrap_or_default(),
        "Error: invalid syntax at line 2: boom()",
        "{}",
        stderr(&out)
    );

    // A missing input file fails with the path in the error.
    let missing = run(dir.path(), &["acl", "translate", "missing.txt"]);
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("missing.txt"),
        "{}",
        stderr(&missing)
    );
}

const SERVER_YAML: &str = "\
listen: 127.0.0.1:8443
acl:
  rules:
    - outbound: direct
      match: 'dst.port == 443'
    - outbound: proxy
      match: 'dst.port == 80'
    - legacy: \"reject(10.0.0.0/8)\\ndirect(all, tcp/1000-2000)\"
    - outbound: direct
      match: 'dst.port == 8443'
      hijack: 2001:db8::1
outbounds:
  - name: proxy
    type: socks5
    socks5:
      addr: 127.0.0.1:1080
";

fn acl_test(dir: &Path, args: &[&str]) -> Output {
    let mut full = vec!["acl", "test", "-c", "server.yaml"];
    full.extend_from_slice(args);
    run(dir, &full)
}

#[test]
fn acl_test_reports_request_rule_outbound_and_hijack() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("server.yaml"), SERVER_YAML).unwrap();

    for (args, expected) in [
        (
            vec!["8.8.8.8:443", "--ipv4", "8.8.8.8"],
            "Request:   tcp 8.8.8.8:443\nResolved:  ipv4 8.8.8.8 (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec!["1.1.1.1:80", "--ipv4", "1.1.1.1"],
            "Request:   tcp 1.1.1.1:80\nResolved:  ipv4 1.1.1.1 (given)\nRule:      rules[1]: proxy, match: dst.port == 80\nOutbound:  proxy\n",
        ),
        (
            vec!["10.0.0.1:1500", "--ipv4", "10.0.0.1"],
            "Request:   tcp 10.0.0.1:1500\nResolved:  ipv4 10.0.0.1 (given)\nRule:      rules[2] line 1: reject, match: legacy(\"10.0.0.0/8\")\nOutbound:  reject (built-in)\n",
        ),
        (
            vec!["9.9.9.9:1500", "--ipv4", "9.9.9.9"],
            "Request:   tcp 9.9.9.9:1500\nResolved:  ipv4 9.9.9.9 (given)\nRule:      rules[2] line 2: direct, match: proto == \"tcp\" && dst.port >= 1000 && dst.port <= 2000\nOutbound:  direct (built-in)\n",
        ),
        (
            vec!["9.9.9.9:25", "--ipv4", "9.9.9.9"],
            "Request:   tcp 9.9.9.9:25\nResolved:  ipv4 9.9.9.9 (given)\nRule:      none matched, using the default outbound\nOutbound:  proxy\n",
        ),
        (
            vec!["9.9.9.9:53", "--proto", "udp", "--ipv4", "9.9.9.9"],
            "Request:   udp 9.9.9.9:53\nResolved:  ipv4 9.9.9.9 (given)\nRule:      none matched, using the default outbound\nOutbound:  proxy\n",
        ),
        (
            vec!["example.com:443", "--no-resolve"],
            "Request:   tcp example.com:443\nResolved:  no addresses (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec![
                "example.com:443",
                "--no-resolve",
                "--auth",
                "alice",
                "--client",
                "203.0.113.7",
            ],
            "Request:   tcp example.com:443, auth.id \"alice\", client 203.0.113.7:0\nResolved:  no addresses (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec![
                "example.com:443",
                "--no-resolve",
                "--auth",
                "alice",
                "--client",
                "203.0.113.7:1234",
            ],
            "Request:   tcp example.com:443, auth.id \"alice\", client 203.0.113.7:1234\nResolved:  no addresses (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec!["example.com:443", "--ipv6", "2001:db8::1"],
            "Request:   tcp example.com:443\nResolved:  ipv6 2001:db8::1 (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec![
                "example.com:443",
                "--ipv4",
                "1.2.3.4",
                "--ipv6",
                "2001:db8::1",
            ],
            "Request:   tcp example.com:443\nResolved:  ipv4 1.2.3.4, ipv6 2001:db8::1 (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
        (
            vec!["example.com:8443", "--no-resolve"],
            "Request:   tcp example.com:8443\nResolved:  no addresses (given)\nRule:      rules[3]: direct, match: dst.port == 8443\nOutbound:  direct (built-in)\nHijacked:  [2001:db8::1]:8443\n",
        ),
        (
            vec!["[2001:db8::1]:443", "--no-resolve"],
            "Request:   tcp [2001:db8::1]:443\nResolved:  no addresses (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n",
        ),
    ] {
        let out = acl_test(dir.path(), &args);
        ok(&out);
        assert_eq!(stdout(&out), expected, "{args:?}");
    }
}

#[test]
fn acl_test_rules_file_and_legacy_file_sources() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("server.yaml"),
        "listen: 127.0.0.1:8443\n\
         acl:\n  rulesFile: rules.yaml\n\
         outbounds:\n  - name: proxy\n    type: socks5\n    socks5: {addr: 127.0.0.1:1080}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("rules.yaml"),
        "- outbound: direct\n  match: 'dst.port == 443'\n- legacyFile: legacy.txt\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("legacy.txt"),
        "proxy(all, tcp/80)\nreject(all)\n",
    )
    .unwrap();

    let out = acl_test(dir.path(), &["1.2.3.4:443", "--ipv4", "1.2.3.4"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "Request:   tcp 1.2.3.4:443\nResolved:  ipv4 1.2.3.4 (given)\nRule:      rules[0]: direct, match: dst.port == 443\nOutbound:  direct (built-in)\n"
    );

    let out = acl_test(dir.path(), &["1.2.3.4:80", "--ipv4", "1.2.3.4"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "Request:   tcp 1.2.3.4:80\nResolved:  ipv4 1.2.3.4 (given)\nRule:      rules[1] (legacy.txt) line 1: proxy, match: proto == \"tcp\" && dst.port == 80\nOutbound:  proxy\n"
    );

    let out = acl_test(dir.path(), &["1.2.3.4:9999", "--ipv4", "1.2.3.4"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "Request:   tcp 1.2.3.4:9999\nResolved:  ipv4 1.2.3.4 (given)\nRule:      rules[1] (legacy.txt) line 2: reject, match: true\nOutbound:  reject (built-in)\n"
    );
}

#[test]
fn acl_test_resolution_failure_is_reported_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("server.yaml"),
        "acl:\n  rules:\n    - outbound: reject\n      match: 'dst.host endsWith \".invalid\"'\n\
         resolver:\n  type: udp\n  udp: {addr: \"127.0.0.1:1\", timeout: 200ms}\n",
    )
    .unwrap();
    let out = acl_test(dir.path(), &["example.invalid:443"]);
    ok(&out);
    let text = stdout(&out);
    assert!(
        text.starts_with("Request:   tcp example.invalid:443\n"),
        "{text}"
    );
    assert!(text.contains("Resolved:  failed: "), "{text}");
    assert!(
        text.contains("Rule:      rules[0]: reject, match: dst.host endsWith \".invalid\""),
        "{text}"
    );
    assert!(text.contains("Outbound:  reject (built-in)\n"), "{text}");
}

#[test]
fn acl_test_error_cases() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("server.yaml"), SERVER_YAML).unwrap();

    for (args, needle) in [
        (vec!["notaport"], "invalid target"),
        (vec!["example.com:99999", "--no-resolve"], "invalid port"),
        (vec!["example.com:abc", "--no-resolve"], "invalid port"),
        (
            vec!["example.com:443", "--no-resolve", "--proto", "sctp"],
            "invalid protocol",
        ),
        (
            vec!["example.com:443", "--no-resolve", "--client", "nope"],
            "invalid client address",
        ),
        (
            vec!["example.com:443", "--ipv4", "2001:db8::1"],
            "invalid IPv4 address",
        ),
        (
            vec!["example.com:443", "--ipv6", "1.2.3.4"],
            "invalid IPv6 address",
        ),
    ] {
        let out = acl_test(dir.path(), &args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in:\n{}",
            stderr(&out)
        );
    }

    // No ACL configured.
    fs::write(dir.path().join("noacl.yaml"), "listen: 127.0.0.1:8443\n").unwrap();
    let out = run(
        dir.path(),
        &[
            "acl",
            "test",
            "-c",
            "noacl.yaml",
            "8.8.8.8:443",
            "--ipv4",
            "8.8.8.8",
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no ACL configured"),
        "{}",
        stderr(&out)
    );

    // Malformed expr and unknown outbound.
    fs::write(
        dir.path().join("badrule.yaml"),
        "acl:\n  rules:\n    - outbound: direct\n      match: 'dst.port == '\n",
    )
    .unwrap();
    let out = run(
        dir.path(),
        &[
            "acl",
            "test",
            "-c",
            "badrule.yaml",
            "8.8.8.8:443",
            "--ipv4",
            "8.8.8.8",
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("error at rules[0]"),
        "{}",
        stderr(&out)
    );

    fs::write(
        dir.path().join("unknown.yaml"),
        "acl:\n  rules:\n    - outbound: nope\n      match: 'true'\n",
    )
    .unwrap();
    let out = run(
        dir.path(),
        &[
            "acl",
            "test",
            "-c",
            "unknown.yaml",
            "8.8.8.8:443",
            "--ipv4",
            "8.8.8.8",
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("outbound nope not found"),
        "{}",
        stderr(&out)
    );

    // Missing config file.
    let out = run(
        dir.path(),
        &[
            "acl",
            "test",
            "-c",
            "missing.yaml",
            "8.8.8.8:443",
            "--ipv4",
            "8.8.8.8",
        ],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("missing.yaml"), "{}", stderr(&out));
}
