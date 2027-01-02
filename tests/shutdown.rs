//! Server shutdown notification tests (upstream Hysteria v2.14.2).
//!
//! Closing the server must send QUIC CONNECTION_CLOSE to connected clients so
//! they can reconnect immediately after a restart instead of waiting for the
//! idle timeout. The first test drives the library `run_with_shutdown` API; the
//! second (Unix) test checks the CLI SIGTERM wiring end to end.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, ensure};
use hysteria_r::{
    Client, Server,
    config::{Auth, ClientConfig, ClientTls, ServerConfig, ServerTls},
};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, timeout},
};

struct EchoServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl EchoServer {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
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
        Ok(Self { addr, task })
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn write_cert(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    fs::write(&cert, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    Ok((cert, key))
}

fn server_config(listen: &str, cert: &Path, key: &Path) -> ServerConfig {
    ServerConfig {
        listen: listen.into(),
        auth: Auth {
            kind: "password".into(),
            password: "shutdown-secret".into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn client_config(server: SocketAddr, cert: &Path) -> ClientConfig {
    ClientConfig {
        server: server.to_string(),
        auth: "shutdown-secret".into(),
        tls: ClientTls {
            sni: "localhost".into(),
            ca: Some(cert.to_path_buf()),
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn echo_roundtrip(client: &Client, target: SocketAddr, payload: &[u8]) -> Result<()> {
    let mut tunnel = timeout(Duration::from_secs(5), client.tcp(&target.to_string())).await??;
    tunnel.write_all(payload).await?;
    let mut received = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), tunnel.read_exact(&mut received)).await??;
    ensure!(received == payload, "echo payload mismatch");
    Ok(())
}

#[tokio::test]
async fn graceful_shutdown_notifies_clients_and_allows_immediate_reconnect() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path())?;
        let echo = EchoServer::start().await?;

        let server = Server::bind(server_config("127.0.0.1:0", &cert, &key)).await?;
        let addr = server.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(server.run_with_shutdown(async move {
            let _ = shutdown_rx.await;
        }));

        let client = Client::new(client_config(addr, &cert)).await?;
        echo_roundtrip(&client, echo.addr, b"before shutdown").await?;

        // Keep an active stream open across shutdown. Without CONNECTION_CLOSE
        // the client would only notice after the 30s idle timeout.
        let mut tunnel = client.tcp(&echo.addr.to_string()).await?;
        tunnel.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(5), tunnel.read_exact(&mut buf)).await??;
        ensure!(&buf == b"ping");

        let started = Instant::now();
        shutdown_tx.send(()).expect("signal shutdown");
        let read_result = timeout(Duration::from_secs(3), tunnel.read(&mut buf)).await;
        let elapsed = started.elapsed();
        println!("client observed shutdown after {elapsed:?}");
        ensure!(
            read_result.is_ok(),
            "client did not observe CONNECTION_CLOSE within 3s (waited {elapsed:?})"
        );
        match read_result.unwrap() {
            Ok(0) => {}
            Ok(n) => anyhow::bail!("unexpected {n} bytes after server shutdown"),
            Err(_) => {}
        }
        ensure!(
            elapsed < Duration::from_secs(3),
            "client observed shutdown too slowly: {elapsed:?}"
        );

        let server_started = Instant::now();
        timeout(Duration::from_secs(5), server_task).await???;
        println!(
            "server shutdown completed after {:?}",
            server_started.elapsed()
        );
        drop(tunnel);

        // Restart on the same address; the existing Client must reconnect at
        // once instead of waiting for the old session to time out.
        let restarted = Server::bind(server_config(&addr.to_string(), &cert, &key)).await?;
        let restarted_addr = restarted.local_addr()?;
        ensure!(restarted_addr == addr);
        let restarted_task = tokio::spawn(restarted.run());
        let reconnect_started = Instant::now();
        echo_roundtrip(&client, echo.addr, b"after restart").await?;
        println!("client reconnected after {:?}", reconnect_started.elapsed());
        restarted_task.abort();
        anyhow::Ok(())
    })
    .await?
}

#[cfg(unix)]
#[tokio::test]
async fn cli_sigterm_notifies_clients_and_logs_like_upstream() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path())?;
        let echo = EchoServer::start().await?;
        let config_path = dir.path().join("server.yaml");
        fs::write(
            &config_path,
            format!(
                "listen: 127.0.0.1:0\nauth:\n  type: password\n  password: shutdown-secret\ntls:\n  cert: {}\n  key: {}\n",
                cert.display(),
                key.display()
            ),
        )?;

        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hysteria-r"))
            .current_dir(dir.path())
            .env_remove("HYSTERIA_LOG_LEVEL")
            .env_remove("HYSTERIA_LOG_FORMAT")
            .args(["--disable-update-check", "server", "-c"])
            .arg(&config_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("spawning server process")?;
        let pid = child.id().context("server pid")?;
        let stderr = child.stderr.take().context("server stderr")?;
        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("[cli-server] {line}");
                let _ = line_tx.send(line);
            }
        });

        // Wait for the bound listen address.
        let addr = timeout(Duration::from_secs(10), async {
            loop {
                let line = line_rx
                    .recv()
                    .await
                    .context("server exited before becoming ready")?;
                let mut parts = line.splitn(4, '\t');
                let _time = parts.next();
                let _level = parts.next();
                let msg = parts.next().unwrap_or("");
                let fields = parts.next().unwrap_or("{}");
                if msg == "server up and running"
                    && let Ok(value) = serde_json::from_str::<serde_json::Value>(fields)
                    && let Some(listen) = value["listen"].as_str()
                {
                    return Ok::<SocketAddr, anyhow::Error>(listen.parse::<SocketAddr>()?);
                }
            }
        })
        .await??;

        let client = Client::new(client_config(addr, &cert)).await?;
        echo_roundtrip(&client, echo.addr, b"before sigterm").await?;
        let mut tunnel = client.tcp(&echo.addr.to_string()).await?;
        tunnel.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(5), tunnel.read_exact(&mut buf)).await??;

        let started = Instant::now();
        let status = tokio::process::Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .await
            .context("sending SIGTERM")?;
        ensure!(status.success(), "kill -TERM failed: {status}");

        let read_result = timeout(Duration::from_secs(3), tunnel.read(&mut buf)).await;
        ensure!(
            read_result.is_ok(),
            "client did not observe SIGTERM shutdown within 3s"
        );
        println!("client observed CLI shutdown after {:?}", started.elapsed());

        let exit = timeout(Duration::from_secs(5), child.wait()).await??;
        ensure!(exit.success(), "server exited with {exit}");

        // Collect the remaining log lines (the reader task ends when stderr closes).
        let mut logs = Vec::new();
        while let Ok(Some(line)) =
            timeout(Duration::from_millis(200), line_rx.recv()).await
        {
            logs.push(line);
        }
        let joined = logs.join("\n");
        ensure!(
            joined.contains("received signal, shutting down gracefully"),
            "missing signal log:\n{joined}"
        );
        ensure!(
            joined.contains("server stopped"),
            "missing server stopped log:\n{joined}"
        );
        anyhow::Ok(())
    })
    .await?
}
