//! CLI coverage for the `ech` subcommand and its key files.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use base64::Engine;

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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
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

fn ech_config_base64(output: &Output) -> String {
    stdout(output)
        .lines()
        .find_map(|line| line.trim().strip_prefix("ech: ").map(str::to_owned))
        .expect("ech: <base64> line in stdout")
}

fn parse_ech_config_list(bytes: &[u8]) -> (u8, String) {
    assert!(bytes.len() >= 8, "ECHConfigList too short: {}", bytes.len());
    let list_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    assert_eq!(list_len, bytes.len() - 2, "ECHConfigList length prefix");
    assert_eq!(&bytes[2..4], &[0xfe, 0x0d], "ECH version");
    let config_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    assert_eq!(config_len, bytes.len() - 6, "ECHConfig length");
    let config_id = bytes[6];
    let public_name = String::from_utf8_lossy(&bytes[6..]).into_owned();
    (config_id, public_name)
}

#[test]
fn ech_generates_key_sample_config_and_server_checks() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(
        dir.path(),
        &[
            "ech",
            "--public-name",
            "example.com",
            "--config-id",
            "7",
            "--max-name-length",
            "16",
            "--aead",
            "aes-128-gcm,aes-256-gcm",
            "--output",
            "ech.pem",
        ],
    );
    ok(&output);
    let text = stdout(&output);
    assert!(text.contains("Generated ECH key file: ech.pem"), "{text}");
    assert!(
        text.contains("Keep this file private; share only the client config below."),
        "{text}"
    );
    assert!(text.contains("# server.yaml"), "{text}");
    assert!(text.contains("ech:\n  keyPath: \"ech.pem\""), "{text}");
    assert!(text.contains("# client.yaml"), "{text}");
    assert!(text.contains("tls:\n  ech: "), "{text}");
    assert!(stderr(&output).is_empty(), "{}", stderr(&output));

    let key_path = dir.path().join("ech.pem");
    let pem = fs::read_to_string(&key_path).unwrap();
    assert!(pem.contains("-----BEGIN ECH KEYS-----"), "{pem}");
    assert!(pem.contains("-----BEGIN ECH CONFIGS-----"), "{pem}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // The printed config list is base64 of the ECHConfigList and contains the
    // requested config ID and public name.
    let config = ech_config_base64(&output);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(config.trim())
        .expect("valid base64");
    let (config_id, content) = parse_ech_config_list(&decoded);
    assert_eq!(config_id, 7);
    assert!(content.contains("example.com"), "{content}");
    // Exact ECHConfig layout for two AEADs and max_name_length 16.
    assert_eq!(decoded.len(), 68, "{decoded:?}");
    assert_eq!(&decoded[43..45], &[0x00, 0x08], "cipher_suites length");
    assert_eq!(
        &decoded[45..53],
        &[0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02],
        "HKDF-SHA256 with AES-128-GCM and AES-256-GCM"
    );
    assert_eq!(decoded[53], 16, "maximum_name_length");
    assert_eq!(decoded[54], 11, "public_name length");
    assert_eq!(&decoded[55..66], b"example.com");
    assert_eq!(&decoded[66..68], &[0x00, 0x00], "extensions length");

    // The generated key loads in `check --server` through ech.keyPath.
    ok(&run(dir.path(), &["cert", "--host", "localhost"]));
    fs::write(
        dir.path().join("server.yaml"),
        "listen: 127.0.0.1:8443\n\
         auth: {type: password, password: secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         ech: {keyPath: ech.pem}\n",
    )
    .unwrap();
    let checked = run(dir.path(), &["check", "--server", "-c", "server.yaml"]);
    ok(&checked);
    assert!(stdout(&checked).contains("configuration valid"));

    // A missing or corrupt key file is rejected.
    fs::write(
        dir.path().join("bad.yaml"),
        "listen: 127.0.0.1:8443\n\
         auth: {type: password, password: secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         ech: {keyPath: missing.pem}\n",
    )
    .unwrap();
    let bad = run(dir.path(), &["check", "--server", "-c", "bad.yaml"]);
    assert!(!bad.status.success());
    assert!(stderr(&bad).contains("missing.pem"), "{}", stderr(&bad));
    fs::write(dir.path().join("corrupt.pem"), "not an ECH key file\n").unwrap();
    fs::write(
        dir.path().join("corrupt.yaml"),
        "listen: 127.0.0.1:8443\n\
         auth: {type: password, password: secret}\n\
         tls: {cert: server.crt, key: server.key}\n\
         ech: {keyPath: corrupt.pem}\n",
    )
    .unwrap();
    let corrupt = run(dir.path(), &["check", "--server", "-c", "corrupt.yaml"]);
    assert!(!corrupt.status.success());
    assert!(
        stderr(&corrupt).contains("corrupt.pem"),
        "{}",
        stderr(&corrupt)
    );
}

#[test]
fn ech_default_output_random_id_and_aead_variants() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(dir.path(), &["ech", "--public-name", "public.example.com"]);
    ok(&output);
    assert!(stdout(&output).contains("Generated ECH key file: ech.pem"));
    assert!(dir.path().join("ech.pem").is_file());
    let config = ech_config_base64(&output);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(config.trim())
        .unwrap();
    let (_config_id, content) = parse_ech_config_list(&decoded);
    assert!(content.contains("public.example.com"));
    // Only the default AEAD (AES-128-GCM) is offered.
    let config_bytes = &decoded[6..];
    assert!(config_bytes.windows(2).any(|w| w == [0x00, 0x01]));

    for aead in [
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-poly1305",
        "aes-128-gcm,chacha20-poly1305",
    ] {
        let out = run(
            dir.path(),
            &[
                "ech",
                "--public-name",
                "example.com",
                "--aead",
                aead,
                "-o",
                &format!("key-{}.pem", aead.replace(',', "-")),
            ],
        );
        ok(&out);
    }
    let chacha = run(
        dir.path(),
        &[
            "ech",
            "--public-name",
            "example.com",
            "--aead",
            "chacha20-poly1305",
            "-o",
            "chacha.pem",
        ],
    );
    ok(&chacha);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(ech_config_base64(&chacha).trim())
        .unwrap();
    assert!(
        decoded[6..].windows(2).any(|w| w == [0x00, 0x03]),
        "chacha20-poly1305 suite (0x0003) missing"
    );
}

#[test]
fn ech_overwrite_rules_and_error_cases() {
    let dir = tempfile::tempdir().unwrap();
    let first = run(
        dir.path(),
        &["ech", "--public-name", "example.com", "-o", "key.pem"],
    );
    ok(&first);
    let original = fs::read(dir.path().join("key.pem")).unwrap();

    // Refuses to overwrite without --overwrite and leaves the file intact.
    let second = run(
        dir.path(),
        &["ech", "--public-name", "example.com", "-o", "key.pem"],
    );
    assert!(!second.status.success());
    let err = stderr(&second);
    assert!(
        err.contains("write ECH keys: key.pem already exists; use --overwrite to replace it"),
        "{err}"
    );
    assert_eq!(fs::read(dir.path().join("key.pem")).unwrap(), original);

    // --overwrite replaces the key atomically and keeps mode 0600.
    let overwritten = run(
        dir.path(),
        &[
            "ech",
            "--public-name",
            "example.com",
            "-o",
            "key.pem",
            "--overwrite",
        ],
    );
    ok(&overwritten);
    let replaced = fs::read(dir.path().join("key.pem")).unwrap();
    assert_ne!(replaced, original);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Argument validation mirrors upstream messages.
    for (args, needle) in [
        (vec!["ech"], "required"),
        (
            vec!["ech", "--public-name", "example.com", "--config-id", "256"],
            "config-id must be between 0 and 255, or -1 for a random ID",
        ),
        (
            vec!["ech", "--public-name", "example.com", "--config-id", "-2"],
            "config-id must be between 0 and 255, or -1 for a random ID",
        ),
        (
            vec!["ech", "--public-name", "example.com", "--aead", "aes-999"],
            "unsupported AEAD",
        ),
        (
            vec!["ech", "--public-name", "not a name"],
            "public-name must be a DNS name",
        ),
        (
            vec!["ech", "--public-name", "example.com", "--output", ""],
            "output path is empty",
        ),
        (
            vec![
                "ech",
                "--public-name",
                "example.com",
                "-o",
                "missing/key.pem",
            ],
            "write ECH keys",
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

    // `--config-id -2` is parsed as a negative value rather than a flag.
    let neg = run(
        dir.path(),
        &["ech", "--public-name", "example.com", "--config-id", "-2"],
    );
    assert!(
        !stderr(&neg).contains("unexpected argument"),
        "{}",
        stderr(&neg)
    );

    // A random ID (-1) and explicit 0 are both accepted.
    for id in ["-1", "0", "255"] {
        let out = run(
            dir.path(),
            &[
                "ech",
                "--public-name",
                "example.com",
                "--config-id",
                id,
                "-o",
                &format!("id{id}.pem"),
            ],
        );
        ok(&out);
    }
}

#[test]
fn ech_stdin_is_not_required_and_extra_args_fail() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_with_stdin(
        dir.path(),
        &["ech", "--public-name", "example.com", "-o", "x.pem"],
        "ignored input\n",
    );
    ok(&out);
    let extra = run(
        dir.path(),
        &["ech", "--public-name", "example.com", "extra"],
    );
    assert!(!extra.status.success());
}

#[test]
fn ech_aead_flag_is_repeatable_and_comma_separated() {
    let dir = tempfile::tempdir().unwrap();
    let config_bytes = |args: &[&str]| -> Vec<u8> {
        let out = run(dir.path(), args);
        ok(&out);
        base64::engine::general_purpose::STANDARD
            .decode(ech_config_base64(&out).trim())
            .unwrap()
    };

    // A single --aead replaces the default (no implicit aes-128-gcm).
    let decoded = config_bytes(&[
        "ech",
        "--public-name",
        "example.com",
        "--aead",
        "chacha20-poly1305",
        "-o",
        "chacha.pem",
    ]);
    assert_eq!(decoded.len(), 64);
    assert_eq!(&decoded[43..45], &[0x00, 0x04], "one cipher suite");
    assert_eq!(&decoded[45..49], &[0x00, 0x01, 0x00, 0x03]);

    // Repeated flags append in order.
    let decoded = config_bytes(&[
        "ech",
        "--public-name",
        "example.com",
        "--aead",
        "aes-256-gcm",
        "--aead",
        "chacha20-poly1305",
        "-o",
        "repeated.pem",
    ]);
    assert_eq!(
        &decoded[45..53],
        &[0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03]
    );

    // Comma-separated and repeated forms combine.
    let decoded = config_bytes(&[
        "ech",
        "--public-name",
        "example.com",
        "--aead",
        "aes-128-gcm,chacha20-poly1305",
        "--aead",
        "aes-256-gcm",
        "-o",
        "combined.pem",
    ]);
    assert_eq!(
        &decoded[45..57],
        &[
            0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x03, 0x00, 0x01, 0x00, 0x02
        ]
    );
}
