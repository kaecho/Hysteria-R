//! Cross-implementation ECH tests: Rust client -> official Hysteria v2.14.1 server.
//!
//! Skipped unless `HYSTERIA_OFFICIAL` points at an official v2.14.1 binary:
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official cargo test --test interop_ech -- --nocapture
//! ```
//!
//! Server-side ECH termination interop (official client -> Rust server) lives
//! in `tests/ech.rs`; both directions are covered when the env var is set.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client,
    config::{ClientConfig, ClientTls},
    ech::{self, EchKeyOptions},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Instant, sleep, timeout},
};

const PASSWORD: &str = "interop-ech-secret";
const INNER_NAME: &str = "inner.example.com";
const PUBLIC_NAME: &str = "public.example.com";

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

fn yaml_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str().context("non-UTF-8 path")
}

fn reserve_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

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

fn write_ech_key(dir: &Path, filename: &str) -> Result<(PathBuf, String)> {
    let generated = ech::generate(&EchKeyOptions {
        public_name: PUBLIC_NAME.into(),
        config_id: Some(42),
        max_name_length: 64,
        aeads: vec!["aes-128-gcm".into()],
    })?;
    let path = dir.join(filename);
    ech::write_key_file(&path, &generated.key_pem, true)?;
    let list = ech::config_list_base64(&generated.config_list);
    Ok((path, list))
}

struct OfficialServer {
    child: Child,
    addr: SocketAddr,
    log: PathBuf,
}

impl OfficialServer {
    async fn start(
        official: &Path,
        dir: &Path,
        cert: &Path,
        key: &Path,
        ech_key: Option<&Path>,
        wait_needle: &str,
    ) -> Result<Self> {
        let port = reserve_port()?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
        let mut yaml = format!(
            "listen: 127.0.0.1:{port}\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n",
            yaml_quote(path_str(cert)?),
            yaml_quote(path_str(key)?),
            yaml_quote(PASSWORD),
        );
        if let Some(path) = ech_key {
            yaml.push_str(&format!(
                "ech:\n  keyPath: {}\n",
                yaml_quote(path_str(path)?)
            ));
        }
        let config = dir.join(format!("official-server-{port}.yaml"));
        fs::write(&config, yaml)?;
        let log = dir.join(format!("official-server-{port}.log"));
        let log_file = fs::File::create(&log)?;
        let stderr = log_file.try_clone()?;
        let child = Command::new(official)
            .args(["server", "-c", path_str(&config)?, "--disable-update-check"])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr))
            .spawn()
            .context("spawn official server")?;
        let mut server = Self { child, addr, log };
        server
            .wait_log(wait_needle, Duration::from_secs(15))
            .await?;
        Ok(server)
    }

    async fn wait_log(&mut self, needle: &str, wait: Duration) -> Result<String> {
        let deadline = Instant::now() + wait;
        loop {
            let text = fs::read_to_string(&self.log).unwrap_or_default();
            if text.contains(needle) {
                return Ok(text);
            }
            if let Some(status) = self.child.try_wait()? {
                bail!("official server exited early with {status}:\n{text}");
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for {needle:?} in official server log:\n{text}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for OfficialServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
    stream.write_all(b"INTEROP ECH TCP").await?;
    let mut buf = [0u8; 15];
    stream.read_exact(&mut buf).await?;
    ensure!(&buf == b"INTEROP ECH TCP", "TCP echo payload mismatch");
    Ok(())
}

async fn udp_echo(client: &Client, echo: SocketAddr) -> Result<()> {
    let mut association = client.udp().await?;
    association
        .send(&echo.to_string(), b"INTEROP ECH UDP")
        .await?;
    let (_, data) = timeout(Duration::from_secs(5), association.recv()).await??;
    ensure!(data.as_ref() == b"INTEROP ECH UDP", "UDP echo mismatch");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_to_official_server() -> Result<()> {
    let name = "rust_client_ech_to_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir()?;
        // Certificate only covers the inner name: rejection would fail
        // certificate verification for the public name, so success proves the
        // official server accepted ECH.
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME])?;
        let (ech_path, ech_list) = write_ech_key(dir.path(), "ech.pem")?;
        let server = OfficialServer::start(
            &official,
            dir.path(),
            &cert,
            &key,
            Some(&ech_path),
            "server up and running",
        )
        .await?;
        let log = fs::read_to_string(&server.log).unwrap_or_default();
        ensure!(
            log.contains("ECH enabled") && log.contains(&ech_list),
            "official server did not load the expected ECH config:\n{log}"
        );
        let echo = start_echo().await?;
        let client = Client::new(client_config(
            server.addr,
            &cert,
            INNER_NAME,
            ech_list,
            false,
        ))
        .await?;
        tcp_echo(&client, echo.tcp).await?;
        udp_echo(&client, echo.udp).await?;
        client.speed_test(false, 64 * 1024).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_retry_against_official_server() -> Result<()> {
    let name = "rust_client_ech_retry_against_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir()?;
        // Both names are in the certificate so the rejection handshake can
        // authenticate the public name and surface retry configs.
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (ech_path, _) = write_ech_key(dir.path(), "server.pem")?;
        let (_, wrong_list) = write_ech_key(dir.path(), "wrong.pem")?;
        let server = OfficialServer::start(
            &official,
            dir.path(),
            &cert,
            &key,
            Some(&ech_path),
            "server up and running",
        )
        .await?;
        let echo = start_echo().await?;
        // Wrong config -> official server advertises its key as retry configs
        // -> Rust client retries once with them and connects.
        let client = Client::new(client_config(
            server.addr,
            &cert,
            INNER_NAME,
            wrong_list,
            false,
        ))
        .await?;
        tcp_echo(&client, echo.tcp).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_client_ech_fails_closed_without_official_ech_keys() -> Result<()> {
    let name = "rust_client_ech_fails_closed_without_official_ech_keys";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (_, ech_list) = write_ech_key(dir.path(), "client.pem")?;
        // Official server has no `ech` section: it cannot decrypt and sends no
        // retry configs, so the Rust client must fail closed.
        let server = OfficialServer::start(
            &official,
            dir.path(),
            &cert,
            &key,
            None,
            "server up and running",
        )
        .await?;
        for insecure in [false, true] {
            let err = Client::new(client_config(
                server.addr,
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
async fn official_server_key_rotation_with_rust_client() -> Result<()> {
    let name = "official_server_key_rotation_with_rust_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (path_a, list_a) = write_ech_key(dir.path(), "a.pem")?;
        let (path_b, list_b) = write_ech_key(dir.path(), "b.pem")?;
        let (_, list_c) = write_ech_key(dir.path(), "c.pem")?;
        let a = ech::load_keys(&path_a)?;
        let b = ech::load_keys(&path_b)?;
        let mut keys = a.keys.clone();
        keys.extend(b.keys.clone());
        let combined = dir.path().join("combined.pem");
        fs::write(&combined, ech::encode_keys_pem(&keys))?;
        let server = OfficialServer::start(
            &official,
            dir.path(),
            &cert,
            &key,
            Some(&combined),
            "server up and running",
        )
        .await?;
        let echo = start_echo().await?;
        // Both keys work directly; an unknown config is recovered via retry
        // configs (official server advertises every configured key).
        for list in [list_a, list_b, list_c] {
            let client =
                Client::new(client_config(server.addr, &cert, INNER_NAME, list, false)).await?;
            tcp_echo(&client, echo.tcp).await?;
        }
        anyhow::Ok(())
    })
    .await?
}
