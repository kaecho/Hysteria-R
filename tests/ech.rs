//! ECH key handling and end-to-end tests.
//!
//! Rust <-> Rust ECH runs unconditionally. Tests that need the official
//! Hysteria v2.14.2 binary are skipped unless `HYSTERIA_OFFICIAL` is set.
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official cargo test --test ech -- --nocapture
//! ```

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{Acme, Auth, ClientConfig, ClientTls, ServerConfig, ServerEch, ServerTls},
    ech::{self, EchKeyOptions},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Instant, sleep, timeout},
};

const PASSWORD: &str = "ech-test-secret";
const INNER_NAME: &str = "inner.example.com";
const PUBLIC_NAME: &str = "public.example.com";

struct Echo {
    tcp: SocketAddr,
    udp: SocketAddr,
}

async fn start_echo() -> Result<Echo> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = tcp.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                return;
            };
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    Ok(Echo {
        tcp: tcp_addr,
        udp: udp_addr,
    })
}

fn write_cert(dir: &Path, names: &[&str]) -> Result<(PathBuf, PathBuf)> {
    let pair = rcgen::generate_simple_self_signed(
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>(),
    )?;
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    fs::write(&cert, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    Ok((cert, key))
}

fn write_ech_key(dir: &Path, filename: &str, public_name: &str) -> Result<(PathBuf, String)> {
    write_ech_key_with(
        dir,
        filename,
        public_name,
        Some(42),
        64,
        vec!["aes-128-gcm".into()],
    )
}

fn write_ech_key_with(
    dir: &Path,
    filename: &str,
    public_name: &str,
    config_id: Option<u8>,
    max_name_length: u8,
    aeads: Vec<String>,
) -> Result<(PathBuf, String)> {
    let generated = ech::generate(&EchKeyOptions {
        public_name: public_name.to_string(),
        config_id,
        max_name_length,
        aeads,
    })?;
    let path = dir.join(filename);
    ech::write_key_file(&path, &generated.key_pem, true)?;
    let list = ech::config_list_base64(&generated.config_list);
    Ok((path, list))
}

async fn start_server(
    cert: &Path,
    key: &Path,
    ech_key: Option<&Path>,
    speed_test: bool,
) -> Result<SocketAddr> {
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: PASSWORD.into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            ..Default::default()
        },
        ech: ech_key.map(|path| ServerEch {
            key_path: path.to_path_buf(),
        }),
        speed_test,
        ..Default::default()
    })
    .await?;
    let addr = server.local_addr()?;
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    Ok(addr)
}

fn client_config(
    addr: SocketAddr,
    cert: &Path,
    sni: &str,
    ech: String,
    insecure: bool,
) -> ClientConfig {
    ClientConfig {
        server: addr.to_string(),
        auth: PASSWORD.into(),
        tls: ClientTls {
            sni: sni.into(),
            ca: (!insecure).then(|| cert.to_path_buf()),
            insecure,
            ech,
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn tcp_echo(client: &Client, echo: SocketAddr) -> Result<()> {
    let mut stream = client.tcp(&echo.to_string()).await?;
    stream.write_all(b"ECH TCP").await?;
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await?;
    ensure!(&buf == b"ECH TCP", "TCP echo payload mismatch");
    Ok(())
}

async fn udp_echo(client: &Client, echo: SocketAddr) -> Result<()> {
    let mut association = client.udp().await?;
    association.send(&echo.to_string(), b"ECH UDP").await?;
    let (_, data) = timeout(Duration::from_secs(5), association.recv()).await??;
    ensure!(data.as_ref() == b"ECH UDP", "UDP echo payload mismatch");
    Ok(())
}

// ---------------------------------------------------------------------------
// Key format / config validation
// ---------------------------------------------------------------------------

#[test]
fn generate_load_and_validate_keys() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let generated = ech::generate(&EchKeyOptions {
        public_name: PUBLIC_NAME.into(),
        config_id: Some(255),
        max_name_length: 255,
        aeads: vec!["chacha20-poly1305".into(), "aes-128-gcm".into()],
    })?;
    let path = dir.path().join("ech.pem");
    ech::write_key_file(&path, &generated.key_pem, false)?;
    let loaded = ech::load_keys(&path)?;
    assert_eq!(loaded.keys.len(), 1);
    assert!(loaded.keys[0].send_as_retry);
    assert_eq!(loaded.config_list, generated.config_list);
    assert_eq!(
        ech::config_list_base64(&loaded.config_list),
        ech::config_list_base64(&generated.config_list)
    );
    // Refuses to overwrite without --overwrite, replaces atomically with it.
    assert!(ech::write_key_file(&path, &generated.key_pem, false).is_err());
    ech::write_key_file(&path, &generated.key_pem, true)?;
    ech::validate(&path)?;

    // Server::validate loads and validates the key file too.
    let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
    let server_cfg = |ech: Option<PathBuf>| ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: PASSWORD.into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key: key.clone(),
            ..Default::default()
        },
        ech: ech.map(|key_path| ServerEch { key_path }),
        ..Default::default()
    };
    Server::validate(&server_cfg(Some(path.clone())))?;
    Server::validate(&server_cfg(None))?;
    let missing = dir.path().join("missing.pem");
    let err = Server::validate(&server_cfg(Some(missing))).unwrap_err();
    assert!(
        format!("{err:#}").to_ascii_lowercase().contains("ech"),
        "{err:#}"
    );
    let garbage = dir.path().join("garbage.pem");
    fs::write(&garbage, "not a pem file")?;
    assert!(Server::validate(&server_cfg(Some(garbage))).is_err());

    // Invalid public names are rejected by the generator.
    for name in [
        "",
        "localhost",
        "127.0.0.1",
        "example.123",
        "https://example.com",
        "a_b.com",
    ] {
        assert!(
            ech::generate(&EchKeyOptions {
                public_name: name.into(),
                ..Default::default()
            })
            .is_err(),
            "{name:?}"
        );
    }
    Ok(())
}

#[test]
fn acme_and_ech_validate_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (path, _) = write_ech_key(dir.path(), "ech.pem", PUBLIC_NAME)?;
    let cfg = ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: PASSWORD.into(),
            ..Default::default()
        },
        acme: Some(Acme {
            domains: vec!["example.test".into()],
            email: "admin@example.test".into(),
            ca: "staging".into(),
            dir: Some(dir.path().join("acme")),
            kind: "http".into(),
            listen_host: "127.0.0.1".into(),
            ..Default::default()
        }),
        ech: Some(ServerEch { key_path: path }),
        ..Default::default()
    };
    Server::validate(&cfg)?;
    Ok(())
}

#[test]
fn key_rotation_pem_roundtrip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, list_a) = write_ech_key(dir.path(), "a.pem", PUBLIC_NAME)?;
    let (_, list_b) = write_ech_key(dir.path(), "b.pem", PUBLIC_NAME)?;
    let a = ech::load_keys(&dir.path().join("a.pem"))?;
    let b = ech::load_keys(&dir.path().join("b.pem"))?;
    assert_ne!(list_a, list_b);
    let mut keys = a.keys.clone();
    keys.extend(b.keys.clone());
    let combined = ech::encode_keys_pem(&keys);
    let path = dir.path().join("combined.pem");
    fs::write(&path, combined)?;
    let loaded = ech::load_keys(&path)?;
    assert_eq!(loaded.keys.len(), 2);
    assert_eq!(loaded.config_list, ech::config_list_from_keys(&keys));
    Ok(())
}

// ---------------------------------------------------------------------------
// Rust <-> Rust ECH
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_tcp_udp_speedtest() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        // Certificate only covers the inner name: if ECH were rejected the
        // client would verify the certificate for the public name and fail.
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let (ech_path, ech_list) = write_ech_key(dir.path(), "ech.pem", PUBLIC_NAME)?;
        let server_addr = start_server(&cert, &key, Some(&ech_path), true).await?;
        let echo = start_echo().await?;

        let client = Client::new(client_config(
            server_addr,
            &cert,
            INNER_NAME,
            ech_list,
            false,
        ))
        .await?;
        tcp_echo(&client, echo.tcp).await?;
        udp_echo(&client, echo.udp).await?;
        client.speed_test(false, 64 * 1024).await?;
        client.speed_test(true, 64 * 1024).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_with_chrome_parrot_disabled() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let (ech_path, ech_list) = write_ech_key(dir.path(), "ech.pem", PUBLIC_NAME)?;
        let server_addr = start_server(&cert, &key, Some(&ech_path), false).await?;
        let echo = start_echo().await?;
        let mut cfg = client_config(server_addr, &cert, INNER_NAME, ech_list, false);
        cfg.quic.disable_chrome_parrot = true;
        let client = Client::new(cfg).await?;
        tcp_echo(&client, echo.tcp).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_retries_after_key_rotation() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        // Both names are in the certificate so the rejection handshake can
        // authenticate the public name before the client retries.
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (path_a, list_a) = write_ech_key(dir.path(), "a.pem", PUBLIC_NAME)?;
        let (path_b, list_b) = write_ech_key(dir.path(), "b.pem", PUBLIC_NAME)?;
        let (_path_c, list_c) = write_ech_key(dir.path(), "c.pem", PUBLIC_NAME)?;
        let a = ech::load_keys(&path_a)?;
        let b = ech::load_keys(&path_b)?;
        let mut keys = a.keys.clone();
        keys.extend(b.keys.clone());
        let combined = dir.path().join("combined.pem");
        fs::write(&combined, ech::encode_keys_pem(&keys))?;
        let server_addr = start_server(&cert, &key, Some(&combined), false).await?;
        let echo = start_echo().await?;

        // Both rotated keys are accepted directly.
        for list in [list_a, list_b] {
            let client =
                Client::new(client_config(server_addr, &cert, INNER_NAME, list, false)).await?;
            tcp_echo(&client, echo.tcp).await?;
        }

        // An unknown config is rejected, the server advertises both keys as
        // retry configs, and the client retries once with them.
        let client =
            Client::new(client_config(server_addr, &cert, INNER_NAME, list_c, false)).await?;
        tcp_echo(&client, echo.tcp).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_fails_closed_without_server_keys() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (_, ech_list) = write_ech_key(dir.path(), "ech.pem", PUBLIC_NAME)?;
        let server_addr = start_server(&cert, &key, None, false).await?;

        for insecure in [false, true] {
            let err = Client::new(client_config(
                server_addr,
                &cert,
                INNER_NAME,
                ech_list.clone(),
                insecure,
            ))
            .await
            .err()
            .expect("ECH must not be bypassed");
            let text = format!("{err:#}");
            ensure!(
                text.contains("server rejected ECH") || text.contains("ECH"),
                "unexpected error: {text}"
            );
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_wrong_key_with_cert_lacking_public_name_fails_closed() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let (ech_path, _) = write_ech_key(dir.path(), "server.pem", PUBLIC_NAME)?;
        let (_, wrong_list) = write_ech_key(dir.path(), "wrong.pem", PUBLIC_NAME)?;
        let server_addr = start_server(&cert, &key, Some(&ech_path), false).await?;

        // Rejection means the client authenticates the public name; the
        // certificate does not cover it, so the connection fails closed before
        // any retry can be attempted.
        let err = Client::new(client_config(
            server_addr,
            &cert,
            INNER_NAME,
            wrong_list,
            false,
        ))
        .await
        .err()
        .expect("wrong key with mismatched certificate must fail");
        let text = format!("{err:#}");
        ensure!(
            text.to_ascii_lowercase().contains("certificate")
                || text.to_ascii_lowercase().contains("name")
                || text.contains("ECH"),
            "unexpected error: {text}"
        );
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_all_aead_suites_and_pem_input() -> Result<()> {
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let echo = start_echo().await?;
        let cases: Vec<(&str, Vec<String>, Option<u8>, u8)> = vec![
            ("aes128", vec!["aes-128-gcm".into()], Some(0), 0),
            ("aes256", vec!["aes-256-gcm".into()], Some(1), 64),
            ("chacha", vec!["chacha20-poly1305".into()], Some(2), 255),
            (
                "multi",
                vec!["chacha20-poly1305".into(), "aes-256-gcm".into()],
                Some(3),
                128,
            ),
        ];
        for (name, aeads, config_id, max_name_length) in cases {
            let (ech_path, ech_list) = write_ech_key_with(
                dir.path(),
                &format!("{name}.pem"),
                PUBLIC_NAME,
                config_id,
                max_name_length,
                aeads,
            )?;
            let server_addr = start_server(&cert, &key, Some(&ech_path), false).await?;
            // Inline base64 config.
            let client = Client::new(client_config(
                server_addr,
                &cert,
                INNER_NAME,
                ech_list,
                false,
            ))
            .await?;
            tcp_echo(&client, echo.tcp).await?;
            // PEM file path config (the same official key file format).
            let client = Client::new(client_config(
                server_addr,
                &cert,
                INNER_NAME,
                ech_path.to_string_lossy().into_owned(),
                false,
            ))
            .await?;
            tcp_echo(&client, echo.tcp).await?;
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_retry_is_attempted_only_once() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (path_a, _) = write_ech_key_with(
            dir.path(),
            "a.pem",
            PUBLIC_NAME,
            Some(10),
            0,
            vec!["aes-128-gcm".into()],
        )?;
        let (path_b, list_b) = write_ech_key_with(
            dir.path(),
            "b.pem",
            PUBLIC_NAME,
            Some(11),
            0,
            vec!["aes-128-gcm".into()],
        )?;
        let a = ech::load_keys(&path_a)?;
        let b = ech::load_keys(&path_b)?;
        // Deliberately pair config B (public key B) with private key A: the
        // server advertises B as a retry config but can never decrypt it, so
        // the client's one retry fails again and must not loop.
        let mismatched = rustls::server::EchKey {
            config: b.keys[0].config.clone(),
            private_key: a.keys[0].private_key.clone(),
            send_as_retry: true,
        };
        let broken = dir.path().join("broken.pem");
        fs::write(&broken, ech::encode_keys_pem(&[mismatched]))?;
        let server_addr = start_server(&cert, &key, Some(&broken), false).await?;

        let started = Instant::now();
        let err = Client::new(client_config(server_addr, &cert, INNER_NAME, list_b, false))
            .await
            .err()
            .expect("mismatched server key must fail");
        ensure!(
            started.elapsed() < Duration::from_secs(10),
            "retry loop did not terminate promptly"
        );
        let text = format!("{err:#}");
        ensure!(
            text.contains("ECH retry with the server-provided config failed"),
            "missing retry failure context: {text}"
        );
        ensure!(
            text.contains("server rejected ECH"),
            "missing underlying rejection: {text}"
        );
        anyhow::Ok(())
    })
    .await?
}

// ---------------------------------------------------------------------------
// Official binary interop (skipped unless HYSTERIA_OFFICIAL is set)
// ---------------------------------------------------------------------------

fn official_bin(test: &str) -> Result<Option<PathBuf>> {
    let Ok(raw) = std::env::var("HYSTERIA_OFFICIAL") else {
        println!("SKIP {test}: HYSTERIA_OFFICIAL is not set");
        return Ok(None);
    };
    if raw.trim().is_empty() {
        println!("SKIP {test}: HYSTERIA_OFFICIAL is empty");
        return Ok(None);
    }
    let path = PathBuf::from(raw);
    ensure!(
        path.is_file(),
        "HYSTERIA_OFFICIAL={} is not a file",
        path.display()
    );
    Ok(Some(path))
}

async fn run_capture(program: &Path, args: &[String], wait: Duration) -> Result<Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    match timeout(wait, command.output()).await {
        Ok(output) => output.with_context(|| format!("running {}", program.display())),
        Err(_) => bail!(
            "command timed out after {wait:?}: {} {}",
            program.display(),
            args.join(" ")
        ),
    }
}

fn yaml_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str().context("non-UTF-8 path")
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn official_client_ech_to_rust_server_and_ech_key_compat() -> Result<()> {
    let name = "official_client_ech_to_rust_server_and_ech_key_compat";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir()?;

        // 1. Official `ech` output must be loadable by our server, and its
        // printed config list must match our derived list.
        let official_key = dir.path().join("official-ech.pem");
        let out = run_capture(
            &official,
            &[
                "ech".into(),
                "--public-name".into(),
                PUBLIC_NAME.into(),
                "--output".into(),
                path_str(&official_key)?.into(),
                "--overwrite".into(),
                "--disable-update-check".into(),
            ],
            Duration::from_secs(15),
        )
        .await?;
        ensure!(
            out.status.success(),
            "official ech failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let loaded = ech::load_keys(&official_key)?;
        let derived = ech::config_list_base64(&loaded.config_list);
        let stdout = String::from_utf8_lossy(&out.stdout);
        ensure!(
            stdout.contains(&derived),
            "official ech config list differs from our derived list:\n{stdout}"
        );

        // 2. Official client (ping) with ECH -> Rust server using the official
        // key file. The certificate only covers the inner name, so a rejected
        // ECH offer would fail certificate verification for the public name.
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let server_addr = start_server(&cert, &key, Some(&official_key), false).await?;
        let echo = start_echo().await?;
        let client_yaml = dir.path().join("official-client.yaml");
        fs::write(
            &client_yaml,
            format!(
                "server: {server_addr}\nauth: {}\ntls:\n  sni: {}\n  ca: {}\n  ech: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(INNER_NAME),
                yaml_quote(path_str(&cert)?),
                yaml_quote(&derived),
            ),
        )?;
        let out = run_capture(
            &official,
            &[
                "ping".into(),
                "-c".into(),
                path_str(&client_yaml)?.into(),
                echo.tcp.to_string(),
                "--disable-update-check".into(),
            ],
            Duration::from_secs(20),
        )
        .await?;
        ensure!(
            out.status.success(),
            "official client ECH ping to Rust server failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Same probe with ChromeParrot disabled.
        let plain_yaml = dir.path().join("official-client-plain.yaml");
        fs::write(
            &plain_yaml,
            format!(
                "server: {server_addr}\nauth: {}\nquic:\n  disableChromeParrot: true\ntls:\n  sni: {}\n  ca: {}\n  ech: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(INNER_NAME),
                yaml_quote(path_str(&cert)?),
                yaml_quote(&derived),
            ),
        )?;
        let out = run_capture(
            &official,
            &[
                "ping".into(),
                "-c".into(),
                path_str(&plain_yaml)?.into(),
                echo.tcp.to_string(),
                "--disable-update-check".into(),
            ],
            Duration::from_secs(20),
        )
        .await?;
        ensure!(
            out.status.success(),
            "official client ECH ping (ChromeParrot disabled) to Rust server failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // 3. Official client with a mismatched ECH config -> Rust server with
        // ECH keys. Go does not auto-retry, so it must fail closed after the
        // server rejects ECH and advertises retry configs. The certificate
        // covers both names so rejection reaches the ECH-required error.
        let (both_cert, both_key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (_, wrong_list) = write_ech_key(dir.path(), "wrong.pem", PUBLIC_NAME)?;
        let server_addr = start_server(&both_cert, &both_key, Some(&official_key), false).await?;
        let bad_yaml = dir.path().join("official-client-wrong.yaml");
        fs::write(
            &bad_yaml,
            format!(
                "server: {server_addr}\nauth: {}\ntls:\n  sni: {}\n  ca: {}\n  ech: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(INNER_NAME),
                yaml_quote(path_str(&both_cert)?),
                yaml_quote(&wrong_list),
            ),
        )?;
        let out = run_capture(
            &official,
            &[
                "ping".into(),
                "-c".into(),
                path_str(&bad_yaml)?.into(),
                echo.tcp.to_string(),
                "--disable-update-check".into(),
            ],
            Duration::from_secs(20),
        )
        .await?;
        ensure!(
            !out.status.success(),
            "official client with mismatched ECH config unexpectedly succeeded"
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        ensure!(
            combined.contains("ECH") || combined.contains("EncryptedClientHello"),
            "official client rejection lacked ECH error:\n{combined}"
        );

        // 4. Our generated key file must be accepted by the official server.
        // The official server cannot report an ephemeral port in a config; use
        // a reserved port instead.
        let (our_path, our_list) = write_ech_key(dir.path(), "our.pem", PUBLIC_NAME)?;
        let port = reserve_port()?;
        let official_server_yaml = dir.path().join("official-server.yaml");
        fs::write(
            &official_server_yaml,
            format!(
                "listen: 127.0.0.1:{port}\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nech:\n  keyPath: {}\n",
                yaml_quote(path_str(&both_cert)?),
                yaml_quote(path_str(&both_key)?),
                yaml_quote(PASSWORD),
                yaml_quote(path_str(&our_path)?),
            ),
        )?;
        let log_path = dir.path().join("official-server.log");
        let log = fs::File::create(&log_path)?;
        let stderr = log.try_clone()?;
        let child = Command::new(&official)
            .args([
                "server",
                "-c",
                path_str(&official_server_yaml)?,
                "--disable-update-check",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .spawn()
            .context("spawn official server")?;
        let mut child = ChildGuard(child);
        wait_for_log(&mut child, &log_path, "ECH enabled", Duration::from_secs(15)).await?;
        let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
        let client = Client::new(client_config(
            server_addr,
            &both_cert,
            INNER_NAME,
            our_list,
            false,
        ))
        .await?;
        tcp_echo(&client, echo.tcp).await?;
        anyhow::Ok(())
    })
    .await?
}

fn reserve_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

async fn wait_for_log(
    child: &mut ChildGuard,
    log: &Path,
    needle: &str,
    wait: Duration,
) -> Result<String> {
    let deadline = Instant::now() + wait;
    loop {
        let text = fs::read_to_string(log).unwrap_or_default();
        if text.contains(needle) {
            return Ok(text);
        }
        if let Some(status) = child.0.try_wait()? {
            bail!("process exited early with {status} while waiting for {needle:?}:\n{text}");
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for {needle:?} in log:\n{text}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}
