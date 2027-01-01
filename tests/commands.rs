use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    parse_x509_certificate,
};

const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(dir)
        .env_remove("HYSTERIA_LOG_LEVEL")
        .env_remove("HYSTERIA_LOG_FORMAT")
        .env_remove("HYSTERIA_R_UPDATE_URL")
        .env_remove("HYSTERIA_DISABLE_UPDATE_CHECK")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("running hysteria-r")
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

const CLIENT_YAML: &str = "server: example.org:443\nauth: 'abc:def'\ntls:\n  sni: example.org\nsocks5:\n  listen: 127.0.0.1:1080\n";

#[test]
fn share_and_syntax_check() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("client.yaml"),
        "server: example.org\nauth: 'abc:def'\nsocks5: {listen: '127.0.0.1:1080'}\n",
    )
    .unwrap();
    for (cmd, expected) in [
        ("share", "hysteria2://abc%3Adef@example.org:443/"),
        ("check", "valid"),
    ] {
        let res = Command::new(BIN)
            .current_dir(dir.path())
            .args([cmd, "-c", "client.yaml"])
            .output()
            .unwrap();
        assert!(res.status.success(), "{:?}", res.stderr);
        assert!(String::from_utf8(res.stdout).unwrap().contains(expected));
    }
}

#[test]
fn share_qr_and_notext() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("client.yaml"), CLIENT_YAML).unwrap();

    let plain = run(dir.path(), &["share", "-c", "client.yaml"]);
    ok(&plain);
    let uri = stdout(&plain);
    assert!(uri.starts_with("hysteria2://"), "{uri}");
    assert!(uri.contains("example.org:443"), "{uri}");
    assert_eq!(uri.lines().count(), 1, "{uri}");

    // --qr prints the URI followed by a non-empty terminal QR code.
    let qr = run(dir.path(), &["share", "-c", "client.yaml", "--qr"]);
    ok(&qr);
    let qr_text = stdout(&qr);
    let lines: Vec<&str> = qr_text.lines().collect();
    assert_eq!(lines.first().copied(), Some(uri.trim()), "{qr_text}");
    assert!(lines.len() >= 10, "QR output too short:\n{qr_text}");
    assert!(
        qr_text.contains('█') || qr_text.contains('▀') || qr_text.contains('▄'),
        "QR output has no block characters:\n{qr_text}"
    );

    // --notext prints nothing unless --qr is also given.
    let notext = run(dir.path(), &["share", "-c", "client.yaml", "--notext"]);
    ok(&notext);
    assert!(stdout(&notext).is_empty(), "{}", stdout(&notext));

    // --notext --qr prints only the QR code (no URI text).
    let notext_qr = run(
        dir.path(),
        &["share", "-c", "client.yaml", "--notext", "--qr"],
    );
    ok(&notext_qr);
    let text = stdout(&notext_qr);
    assert!(!text.contains("hysteria2://"), "{text}");
    assert!(text.contains('█'), "{text}");
    assert!(text.lines().count() >= 10, "{text}");
}

#[test]
fn client_qr_warns_and_prints_uri_and_qr() {
    let dir = tempfile::tempdir().unwrap();
    // Missing CA makes the client fail fast after the QR is printed.
    fs::write(
        dir.path().join("client.yaml"),
        "server: 127.0.0.1:1\nauth: secret\nsocks5: {listen: '127.0.0.1:0'}\ntls: {ca: missing-ca.pem}\n",
    )
    .unwrap();
    let base = [
        "--disable-update-check",
        "client",
        "-c",
        "client.yaml",
        "--qr",
    ];
    let out = run(dir.path(), &base);
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains('█'), "QR missing:\n{text}");
    assert!(text.lines().count() >= 10, "{text}");
    let err = stderr(&out);
    assert!(err.contains("--qr flag is deprecated"), "{err}");
    assert!(
        err.contains("use this URI to share your server")
            && err.contains("{\"uri\": \"hysteria2://"),
        "{err}"
    );

    // JSON format applies to the warning and info lines.
    let mut args = vec!["-f", "json"];
    args.extend_from_slice(&base);
    let json = run(dir.path(), &args);
    assert!(!json.status.success());
    let err = stderr(&json);
    let mut parsed = Vec::new();
    for line in err.lines() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            parsed.push(value);
        }
    }
    assert!(parsed.len() >= 3, "expected JSON log lines:\n{err}");
    let warn = parsed
        .iter()
        .find(|value| value["level"] == "warn")
        .expect("warning log line");
    assert!(
        warn["msg"]
            .as_str()
            .unwrap()
            .contains("--qr flag is deprecated"),
        "{err}"
    );
    let info = parsed
        .iter()
        .find(|value| value["msg"] == "use this URI to share your server")
        .expect("share URI log line");
    assert!(
        info["uri"].as_str().unwrap().starts_with("hysteria2://"),
        "{err}"
    );

    // --log-level error suppresses both log lines while still printing the QR.
    let mut args = vec!["-l", "error"];
    args.extend_from_slice(&base);
    let quiet = run(dir.path(), &args);
    assert!(!quiet.status.success());
    assert!(stdout(&quiet).contains('█'));
    let err = stderr(&quiet);
    assert!(!err.contains("deprecated"), "{err}");
    assert!(!err.contains("use this URI"), "{err}");
}

#[test]
fn cert_does_not_overwrite_keys() {
    let dir = tempfile::tempdir().unwrap();
    let generate = || {
        Command::new(BIN)
            .current_dir(dir.path())
            .args([
                "cert",
                "--name",
                "localhost",
                "--cert",
                "out.crt",
                "--key",
                "out.key",
            ])
            .output()
            .unwrap()
    };
    assert!(generate().status.success());
    let original = fs::read(dir.path().join("out.key")).unwrap();
    assert!(!generate().status.success());
    assert_eq!(original, fs::read(dir.path().join("out.key")).unwrap());
}

fn cert_der(pem: &[u8]) -> Vec<u8> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem).expect("parse PEM certificate");
    parsed.contents
}

fn cert_sans(der: &[u8]) -> (Vec<String>, Vec<IpAddr>) {
    let (_, parsed) = parse_x509_certificate(der).expect("parse certificate");
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    for ext in parsed.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(name) => dns.push((*name).to_owned()),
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
    (dns, ips)
}

fn cert_validity(der: &[u8]) -> (i64, i64) {
    let (_, parsed) = parse_x509_certificate(der).expect("parse certificate");
    (
        parsed.validity().not_before.timestamp(),
        parsed.validity().not_after.timestamp(),
    )
}

fn cert_subject(der: &[u8]) -> String {
    let (_, parsed) = parse_x509_certificate(der).expect("parse certificate");
    parsed.subject().to_string()
}

#[test]
fn cert_validity_sans_pin_and_output_format() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &[
            "cert",
            "--host",
            "localhost, 127.0.0.1, ::1, [2001:db8::1]",
            "--cert",
            "server.crt",
            "--key",
            "server.key",
            "--valid-for",
            "1h",
        ],
    );
    ok(&out);
    let text = stdout(&out);
    let der = cert_der(&fs::read(dir.path().join("server.crt")).unwrap());
    let pin = format!("{:x}", Sha256::digest(&der));
    assert!(
        text.starts_with("Generated self-signed certificate:\n"),
        "{text}"
    );
    assert!(text.contains("  Certificate: server.crt\n"), "{text}");
    assert!(text.contains("  Private key: server.key\n"), "{text}");
    assert_eq!(
        text.matches(&format!("pinSHA256: {pin}")).count(),
        2,
        "{text}"
    );
    assert!(
        text.contains("Sample TLS config:\n\n# server.yaml\n"),
        "{text}"
    );
    assert!(
        text.contains("tls:\n  cert: server.crt\n  key: server.key\n  sniGuard: disable\n"),
        "{text}"
    );
    assert!(
        text.contains("# client.yaml\ntls:\n  insecure: true\n  pinSHA256: "),
        "{text}"
    );
    assert!(
        text.contains("WARNING: insecure: true is only MITM-resistant"),
        "{text}"
    );

    let (dns, ips) = cert_sans(&der);
    assert_eq!(dns, vec!["localhost".to_owned()]);
    assert!(ips.contains(&"127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(ips.contains(&"::1".parse::<IpAddr>().unwrap()));
    assert!(ips.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));
    assert_eq!(ips.len(), 3);
    assert!(
        cert_subject(&der).contains("CN=localhost"),
        "{}",
        cert_subject(&der)
    );

    let (not_before, not_after) = cert_validity(&der);
    let span = not_after - not_before;
    assert!(
        (3600..=3720).contains(&span),
        "unexpected validity span: {span}"
    );
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        not_before <= now && not_after > now,
        "certificate not currently valid"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.path().join("server.crt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }
}

#[test]
fn cert_valid_for_and_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let generate = |args: &[&str]| {
        run(
            dir.path(),
            &[
                "cert",
                "--host",
                "localhost",
                "--cert",
                "c.crt",
                "--key",
                "c.key",
            ]
            .iter()
            .copied()
            .chain(args.iter().copied())
            .collect::<Vec<_>>(),
        )
    };

    // Default validity is 365 days.
    ok(&generate(&[]));
    let der = cert_der(&fs::read(dir.path().join("c.crt")).unwrap());
    let (not_before, not_after) = cert_validity(&der);
    let span = not_after - not_before;
    let year = 365 * 24 * 3600;
    assert!((year..=year + 120).contains(&span), "default span {span}");

    // Existing files are never replaced without --overwrite.
    let cert_before = fs::read(dir.path().join("c.crt")).unwrap();
    let key_before = fs::read(dir.path().join("c.key")).unwrap();
    let refused = generate(&[]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("c.crt already exists; use --overwrite to replace it"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(fs::read(dir.path().join("c.crt")).unwrap(), cert_before);
    assert_eq!(fs::read(dir.path().join("c.key")).unwrap(), key_before);

    // --overwrite replaces both files and preserves permissions.
    let replaced = generate(&["--overwrite", "--valid-for", "1h"]);
    ok(&replaced);
    let new_cert = fs::read(dir.path().join("c.crt")).unwrap();
    let new_key = fs::read(dir.path().join("c.key")).unwrap();
    assert_ne!(new_cert, cert_before);
    assert_ne!(new_key, key_before);
    let (not_before, not_after) = cert_validity(&cert_der(&new_cert));
    assert!((3600..=3720).contains(&(not_after - not_before)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("c.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // `30d` is accepted (documented extension over Go's duration parser).
    let monthly = run(
        dir.path(),
        &[
            "cert",
            "--host",
            "localhost",
            "--cert",
            "m.crt",
            "--key",
            "m.key",
            "--valid-for",
            "30d",
        ],
    );
    ok(&monthly);
    let (not_before, not_after) =
        cert_validity(&cert_der(&fs::read(dir.path().join("m.crt")).unwrap()));
    let month = 30 * 24 * 3600;
    assert!((month..=month + 120).contains(&(not_after - not_before)));

    // Default host is the OS hostname (falling back to localhost).
    let default_host = run(dir.path(), &["cert", "--cert", "d.crt", "--key", "d.key"]);
    ok(&default_host);
    let der = cert_der(&fs::read(dir.path().join("d.crt")).unwrap());
    let (dns, _) = cert_sans(&der);
    let expected_host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .or_else(|| fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    assert_eq!(dns, vec![expected_host.clone()]);
    assert!(cert_subject(&der).contains(&format!("CN={expected_host}")));
}

#[test]
fn cert_error_cases() {
    let dir = tempfile::tempdir().unwrap();
    for (args, needle) in [
        (
            vec!["cert", "--host", "", "--cert", "x.crt", "--key", "x.key"],
            "host list contains an empty entry",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost,",
                "--cert",
                "x.crt",
                "--key",
                "x.key",
            ],
            "host list contains an empty entry",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost:443",
                "--cert",
                "x.crt",
                "--key",
                "x.key",
            ],
            "is not a valid IP address; omit ports from DNS names",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost",
                "--cert",
                "same.pem",
                "--key",
                "same.pem",
            ],
            "cert and key paths must be different",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost",
                "--cert",
                "x.crt",
                "--key",
                "x.key",
                "--valid-for",
                "nope",
            ],
            "invalid --valid-for",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost",
                "--cert",
                "x.crt",
                "--key",
                "x.key",
                "--valid-for",
                "0s",
            ],
            "--valid-for must be positive",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost",
                "--cert",
                "",
                "--key",
                "x.key",
            ],
            "cert path is empty",
        ),
        (
            vec![
                "cert",
                "--host",
                "localhost",
                "--cert",
                "x.crt",
                "--key",
                "",
            ],
            "key path is empty",
        ),
    ] {
        let out = run(dir.path(), &args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in:\n{}",
            stderr(&out)
        );
    }
    assert!(!dir.path().join("x.crt").exists());
    assert!(!dir.path().join("x.key").exists());
}

#[test]
fn help_lists_commands_and_flags() {
    let dir = tempfile::tempdir().unwrap();
    let help = run(dir.path(), &["--help"]);
    ok(&help);
    let text = stdout(&help);
    for command in [
        "client",
        "server",
        "check",
        "share",
        "ping",
        "speedtest",
        "cert",
        "ech",
        "acl",
        "check-update",
        "version",
    ] {
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with(command)),
            "command {command:?} missing from help:\n{text}"
        );
    }
    for flag in [
        "--config",
        "--log-level",
        "--log-format",
        "--disable-update-check",
    ] {
        assert!(text.contains(flag), "{flag} missing from help:\n{text}");
    }

    for (args, needles) in [
        (
            vec!["ech", "--help"],
            vec![
                "--public-name",
                "--config-id",
                "--max-name-length",
                "--aead",
                "--output",
                "--overwrite",
            ],
        ),
        (vec!["acl", "--help"], vec!["translate", "test"]),
        (
            vec!["acl", "translate", "--help"],
            vec!["legacy", "standard input", "acl.rules"],
        ),
        (
            vec!["acl", "test", "--help"],
            vec![
                "--proto",
                "--auth",
                "--client",
                "--ipv4",
                "--ipv6",
                "--no-resolve",
            ],
        ),
        (vec!["share", "--help"], vec!["--notext", "--qr"]),
        (
            vec!["cert", "--help"],
            vec!["--host", "--cert", "--key", "--valid-for", "--overwrite"],
        ),
        (
            vec!["client", "--help"],
            vec!["--qr", "--server", "--sni", "--ca"],
        ),
        (vec!["check-update", "--help"], vec!["Check for updates"]),
        (
            vec!["ping", "--help"],
            vec!["[ADDRESS]", "TCP ping", "QUIC round trip time"],
        ),
        (
            vec!["speedtest", "--help"],
            vec![
                "--data-size",
                "--duration",
                "--skip-download",
                "--skip-upload",
                "--use-bytes",
            ],
        ),
    ] {
        let out = run(dir.path(), &args);
        ok(&out);
        let text = stdout(&out);
        for needle in needles {
            assert!(
                text.contains(needle),
                "{args:?}: {needle:?} missing:\n{text}"
            );
        }
    }

    let version = run(dir.path(), &["version"]);
    ok(&version);
    assert_eq!(
        stdout(&version),
        format!("hysteria-r {}\n", env!("CARGO_PKG_VERSION"))
    );
    let version_flag = run(dir.path(), &["--version"]);
    ok(&version_flag);
    assert!(stdout(&version_flag).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn log_level_and_format_errors_and_env_defaults() {
    let dir = tempfile::tempdir().unwrap();
    for (args, needle) in [
        (
            vec!["-l", "verbose", "version"],
            "unsupported log level: verbose (expected debug, info, warn or error)",
        ),
        (
            vec!["--log-level", "trace", "version"],
            "unsupported log level: trace",
        ),
        (
            vec!["-f", "xml", "version"],
            "unsupported log format: xml (expected console or json)",
        ),
        (
            vec!["--log-format", "yaml", "version"],
            "unsupported log format: yaml",
        ),
    ] {
        let out = run(dir.path(), &args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in:\n{}",
            stderr(&out)
        );
    }

    // JSON log format emits one parseable JSON object per line.
    let json = run(
        dir.path(),
        &[
            "-f",
            "json",
            "cert",
            "--host",
            "localhost",
            "--cert",
            "j.crt",
            "--key",
            "j.key",
        ],
    );
    ok(&json);
    let err = stderr(&json);
    let line = err.lines().next().expect("log line");
    let parsed: serde_json::Value = serde_json::from_str(line).expect("valid JSON log");
    assert_eq!(parsed["level"], "info");
    assert_eq!(parsed["msg"], "certificate generation mode");
    assert!(stdout(&json).contains("Generated self-signed certificate:"));

    // --log-level error suppresses info logs; console is the default format.
    let quiet = run(
        dir.path(),
        &[
            "-l",
            "error",
            "cert",
            "--host",
            "localhost",
            "--cert",
            "q.crt",
            "--key",
            "q.key",
        ],
    );
    ok(&quiet);
    assert!(stderr(&quiet).is_empty(), "{}", stderr(&quiet));

    // Environment defaults mirror upstream; explicit flags win.
    let env_json = Command::new(BIN)
        .current_dir(dir.path())
        .env_remove("HYSTERIA_LOG_LEVEL")
        .env("HYSTERIA_LOG_FORMAT", "json")
        .args([
            "cert",
            "--host",
            "localhost",
            "--cert",
            "e.crt",
            "--key",
            "e.key",
        ])
        .output()
        .unwrap();
    ok(&env_json);
    let parsed: serde_json::Value =
        serde_json::from_str(stderr(&env_json).lines().next().unwrap()).unwrap();
    assert_eq!(parsed["level"], "info");

    let env_quiet = Command::new(BIN)
        .current_dir(dir.path())
        .env("HYSTERIA_LOG_LEVEL", "error")
        .env_remove("HYSTERIA_LOG_FORMAT")
        .args([
            "cert",
            "--host",
            "localhost",
            "--cert",
            "e2.crt",
            "--key",
            "e2.key",
        ])
        .output()
        .unwrap();
    ok(&env_quiet);
    assert!(stderr(&env_quiet).is_empty(), "{}", stderr(&env_quiet));

    let flag_wins = Command::new(BIN)
        .current_dir(dir.path())
        .env("HYSTERIA_LOG_LEVEL", "error")
        .args([
            "-l",
            "info",
            "cert",
            "--host",
            "localhost",
            "--cert",
            "e3.crt",
            "--key",
            "e3.key",
        ])
        .output()
        .unwrap();
    ok(&flag_wins);
    let flag_err = stderr(&flag_wins);
    let first = flag_err.lines().next().unwrap_or_default();
    assert!(
        first.contains("\x1b[34mINFO\x1b[0m\tcertificate generation mode"),
        "{}",
        flag_err
    );

    let bad_env = Command::new(BIN)
        .current_dir(dir.path())
        .env("HYSTERIA_LOG_LEVEL", "nope")
        .args(["version"])
        .output()
        .unwrap();
    assert!(!bad_env.status.success());
    assert!(
        stderr(&bad_env).contains("unsupported log level: nope"),
        "{}",
        stderr(&bad_env)
    );

    // `-f text` is accepted as an alias for console.
    let text = run(
        dir.path(),
        &[
            "-f",
            "text",
            "cert",
            "--host",
            "localhost",
            "--cert",
            "t.crt",
            "--key",
            "t.key",
        ],
    );
    ok(&text);
    let text_err = stderr(&text);
    let first = text_err.lines().next().unwrap_or_default();
    assert!(
        first.contains("\x1b[34mINFO\x1b[0m\tcertificate generation mode"),
        "{text_err}"
    );
}

/// Tiny one-shot HTTP server for hermetic `check-update` tests.
struct MockServer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(status: u16, body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // On Windows, accepted sockets can inherit the
                        // listener's nonblocking mode; force blocking I/O so
                        // the response is written in full.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut request = Vec::new();
                        let mut buf = [0u8; 1024];
                        loop {
                            match stream.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    request.extend_from_slice(&buf[..n]);
                                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let reason = if status == 200 {
                            "OK"
                        } else {
                            "Internal Server Error"
                        };
                        let response = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(response.as_bytes()).is_err() {
                            continue;
                        }
                        let _ = stream.flush();
                        // Half-close and briefly drain so the response is fully
                        // delivered before the socket is dropped. On Windows an
                        // immediate close can surface as a reset in reqwest.
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut sink = [0u8; 64];
                        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
                        if stop_thread.load(Ordering::Relaxed) || Instant::now() >= deadline {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_thread.load(Ordering::Relaxed) || Instant::now() >= deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}/latest"),
            stop,
            handle: Some(handle),
        }
    }

    fn run_check_update(&self, dir: &Path) -> Output {
        Command::new(BIN)
            .current_dir(dir)
            .env_remove("HYSTERIA_LOG_LEVEL")
            .env_remove("HYSTERIA_LOG_FORMAT")
            .env("HYSTERIA_R_UPDATE_URL", &self.url)
            .args(["check-update"])
            .output()
            .expect("running check-update")
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn check_update_handles_releases_and_errors_without_github() {
    let dir = tempfile::tempdir().unwrap();
    let current = env!("CARGO_PKG_VERSION");

    // Newer release.
    let newer = MockServer::start(200, r#"{"tag_name":"v999.0.0"}"#);
    let out = newer.run_check_update(dir.path());
    ok(&out);
    assert_eq!(
        stdout(&out).trim(),
        format!(
            "update available: v999.0.0 (current {current}) https://github.com/kaecho/Hysteria-R/releases/latest"
        )
    );

    // Same/older release.
    let older = MockServer::start(200, r#"{"tag_name":"v0.0.1"}"#);
    let out = older.run_check_update(dir.path());
    ok(&out);
    assert_eq!(
        stdout(&out).trim(),
        format!("no update available (current {current})")
    );

    // Non-success HTTP status.
    let server_error = MockServer::start(500, "oops");
    let out = server_error.run_check_update(dir.path());
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("GitHub API returned HTTP 500"),
        "{}",
        stderr(&out)
    );

    // Invalid JSON body.
    let bad_json = MockServer::start(200, "not json");
    let out = bad_json.run_check_update(dir.path());
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("error decoding response body"),
        "{}",
        stderr(&out)
    );

    // Connection refused (bind then drop the listener so the port is closed).
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let out = Command::new(BIN)
        .current_dir(dir.path())
        .env(
            "HYSTERIA_R_UPDATE_URL",
            format!("http://127.0.0.1:{closed_port}/latest"),
        )
        .args(["check-update"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("checking GitHub releases"),
        "{}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("Connection refused") || stderr(&out).contains("tcp connect error"),
        "{}",
        stderr(&out)
    );

    // Invalid URL override fails cleanly.
    let out = Command::new(BIN)
        .current_dir(dir.path())
        .env("HYSTERIA_R_UPDATE_URL", "not a url")
        .args(["check-update"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!stderr(&out).is_empty());
}

#[test]
fn distributed_profiles_validate_without_internet() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(BIN)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    fs::write(
        dir.path().join("client.yaml"),
        include_str!("../examples/client.yaml"),
    )
    .unwrap();
    fs::write(
        dir.path().join("server.yaml"),
        include_str!("../examples/server.yaml"),
    )
    .unwrap();
    run(&["cert", "--host", "localhost"]);
    run(&["check", "-c", "client.yaml"]);
    run(&["check", "--server", "-c", "server.yaml"]);
}

fn client_yaml_for(server: &str) -> String {
    format!("server: {server}\nauth: secret\nsocks5:\n  listen: 127.0.0.1:1080\n")
}

#[test]
fn profile_search_paths() {
    let dir = tempfile::tempdir().unwrap();
    let empty_home = tempfile::tempdir().unwrap();
    let share = |args: &[&str], home: &Path| -> Output {
        Command::new(BIN)
            .current_dir(dir.path())
            .env_remove("HYSTERIA_LOG_LEVEL")
            .env_remove("HYSTERIA_LOG_FORMAT")
            .env("HOME", home)
            .env_remove("USERPROFILE")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("running hysteria-r")
    };

    // No config anywhere: fall back to the config.yaml error message.
    let out = share(&["share"], empty_home.path());
    assert!(!out.status.success());
    assert!(stderr(&out).contains("config.yaml"), "{}", stderr(&out));

    // ./config.yml is found when config.yaml is absent.
    fs::write(
        dir.path().join("config.yml"),
        client_yaml_for("yml.example.org"),
    )
    .unwrap();
    let out = share(&["share"], empty_home.path());
    ok(&out);
    assert!(stdout(&out).contains("yml.example.org"), "{}", stdout(&out));

    // ./config.yaml takes precedence over ./config.yml.
    fs::write(
        dir.path().join("config.yaml"),
        client_yaml_for("yaml.example.org"),
    )
    .unwrap();
    let out = share(&["share"], empty_home.path());
    ok(&out);
    assert!(
        stdout(&out).contains("yaml.example.org"),
        "{}",
        stdout(&out)
    );

    // $HOME/.hysteria/config.yaml is used when the current directory has none.
    fs::remove_file(dir.path().join("config.yaml")).unwrap();
    fs::remove_file(dir.path().join("config.yml")).unwrap();
    let home_dir = empty_home.path().join(".hysteria");
    fs::create_dir_all(&home_dir).unwrap();
    fs::write(
        home_dir.join("config.yaml"),
        client_yaml_for("home.example.org"),
    )
    .unwrap();
    let out = share(&["share"], empty_home.path());
    ok(&out);
    assert!(
        stdout(&out).contains("home.example.org"),
        "{}",
        stdout(&out)
    );

    // An explicit -c always wins over the search paths.
    fs::write(
        dir.path().join("other.yaml"),
        client_yaml_for("other.example.org"),
    )
    .unwrap();
    let out = share(&["share", "-c", "other.yaml"], empty_home.path());
    ok(&out);
    assert!(
        stdout(&out).contains("other.example.org"),
        "{}",
        stdout(&out)
    );
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn parse_console_fields(line: &str) -> Option<serde_json::Value> {
    let fields = line.rsplit('\t').next()?;
    serde_json::from_str(fields).ok()
}

fn start_test_server(dir: &Path) -> (ChildGuard, SocketAddr) {
    let mut child = Command::new(BIN)
        .current_dir(dir)
        .env_remove("HYSTERIA_LOG_LEVEL")
        .env_remove("HYSTERIA_LOG_FORMAT")
        .args(["--disable-update-check", "server", "-c", "server.yaml"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning test server");
    let stderr = child.stderr.take().expect("server stderr");
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            // Surface server logs in cargo's captured test output on failure.
            eprintln!("[test server] {line}");
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let addr = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(line) => {
                if line.contains("server up and running")
                    && let Some(value) = parse_console_fields(&line)
                    && let Some(addr) = value.get("listen").and_then(|v| v.as_str())
                {
                    break addr.parse::<SocketAddr>().expect("server address");
                }
            }
            Err(error) => panic!("test server did not become ready: {error}"),
        }
    };
    (ChildGuard(child), addr)
}

fn spawn_tcp_target() -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !stop_thread.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => drop(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

#[test]
fn ping_address_and_speedtest_modes() {
    let dir = tempfile::tempdir().unwrap();
    ok(&run(dir.path(), &["cert", "--host", "localhost"]));
    fs::write(
        dir.path().join("server.yaml"),
        "listen: 127.0.0.1:0\n\
         auth: {type: password, password: test-secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         speedTest: true\n",
    )
    .unwrap();
    let (_server, server_addr) = start_test_server(dir.path());
    fs::write(
        dir.path().join("client.yaml"),
        format!(
            "server: {server_addr}\n\
             auth: test-secret\n\
             tls: {{ca: server.crt, sni: localhost}}\n\
             bandwidth: {{up: 8 mbps, down: 8 mbps}}\n"
        ),
    )
    .unwrap();

    // TCP ping to an address through the proxy.
    let (target, stop_target) = spawn_tcp_target();
    let ping = run(
        dir.path(),
        &["ping", "-c", "client.yaml", &target.to_string()],
    );
    ok(&ping);
    let text = stdout(&ping);
    let line = text.trim();
    assert!(
        line.starts_with("TCP connect ") && line.ends_with(" ms"),
        "unexpected TCP ping output: {text:?}"
    );
    let ms: f64 = line
        .trim_start_matches("TCP connect ")
        .trim_end_matches(" ms")
        .parse()
        .expect("numeric TCP ping time");
    assert!(ms >= 0.0, "{ms}");
    stop_target.store(true, Ordering::Relaxed);

    // Without an address, ping keeps reporting the authenticated QUIC RTT.
    let rtt = run(dir.path(), &["ping", "-c", "client.yaml"]);
    ok(&rtt);
    let text = stdout(&rtt);
    assert!(
        text.trim().starts_with("RTT ") && text.trim().ends_with(" ms"),
        "unexpected RTT output: {text:?}"
    );

    // Invalid TCP ping destination fails.
    let bad_ping = run(dir.path(), &["ping", "-c", "client.yaml", "notaport"]);
    assert!(!bad_ping.status.success());

    // Time-based speedtest (default mode, short duration).
    let timed = run(
        dir.path(),
        &["speedtest", "-c", "client.yaml", "--duration", "400ms"],
    );
    ok(&timed);
    let lines: Vec<String> = stdout(&timed).lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("download "), "{lines:?}");
    assert!(lines[1].starts_with("upload "), "{lines:?}");
    for line in &lines {
        assert!(line.ends_with(" Mbps"), "{line}");
        let rate: f64 = line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .expect("numeric rate");
        assert!(rate > 0.0, "{line}");
    }

    // Size-based mode via --data-size (existing behavior).
    let sized = run(
        dir.path(),
        &["speedtest", "-c", "client.yaml", "--data-size", "262144"],
    );
    ok(&sized);
    assert_eq!(
        stdout(&sized)
            .lines()
            .filter(|line| line.starts_with("download ") || line.starts_with("upload "))
            .count(),
        2,
        "{}",
        stdout(&sized)
    );

    // --use-bytes and --skip-upload.
    let bytes = run(
        dir.path(),
        &[
            "speedtest",
            "-c",
            "client.yaml",
            "--duration",
            "300ms",
            "--use-bytes",
            "--skip-upload",
        ],
    );
    ok(&bytes);
    let text = stdout(&bytes);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("download "), "{text}");
    assert!(text.trim_end().ends_with(" MB/s"), "{text}");

    // Explicit --data-size 0 stays in time-based mode.
    let zero_size = run(
        dir.path(),
        &[
            "speedtest",
            "-c",
            "client.yaml",
            "--data-size",
            "0",
            "--duration",
            "200ms",
        ],
    );
    ok(&zero_size);
    assert_eq!(
        stdout(&zero_size).lines().count(),
        2,
        "{}",
        stdout(&zero_size)
    );

    // Flag validation.
    for (args, needle) in [
        (
            vec![
                "speedtest",
                "-c",
                "client.yaml",
                "--skip-download",
                "--skip-upload",
            ],
            "both directions disabled",
        ),
        (
            vec!["speedtest", "-c", "client.yaml", "--duration", "0s"],
            "--duration must be positive",
        ),
        (
            vec!["speedtest", "-c", "client.yaml", "--duration", "nope"],
            "invalid --duration",
        ),
    ] {
        let out = run(dir.path(), &args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in:\n{}",
            stderr(&out)
        );
    }
}
