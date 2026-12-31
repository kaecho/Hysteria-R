//! Port hopping and Gecko obfuscation over real authenticated QUIC connections.
use anyhow::{Context, Result, ensure};
use hysteria_r::{
    Client, Server,
    config::{
        Auth, ClientConfig, ClientTls, Gecko, Obfs, ServerConfig, ServerTls, Transport,
        TransportUdp,
    },
};
use std::{
    fs,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{sleep, timeout},
};

async fn fixture() -> Result<(tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)> {
    let dir = tempfile::tempdir()?;
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    fs::write(&cert, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    Ok((dir, cert, key))
}

async fn echo_tcp(listener: TcpListener) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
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
}

async fn server(
    cert: &std::path::Path,
    key: &std::path::Path,
    obfs: Option<Obfs>,
) -> Result<Server> {
    Server::bind(ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "feature-test".into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            ..Default::default()
        },
        obfs,
        ..Default::default()
    })
    .await
}

fn gecko_obfs() -> Obfs {
    Obfs {
        kind: "gecko".into(),
        salamander: None,
        gecko: Some(Gecko {
            password: "g3cko-test-pass".into(),
            min_packet_size: Some(512),
            max_packet_size: Some(1200),
        }),
    }
}

#[tokio::test]
async fn gecko_carries_tcp_and_udp_both_ways() -> Result<()> {
    timeout(Duration::from_secs(12), async {
        let (_dir, cert, key) = fixture().await?;
        let obfs = gecko_obfs();
        let server = server(&cert, &key, Some(obfs.clone())).await?;
        let addr = server.local_addr()?;
        tokio::spawn(server.run());
        tokio::time::sleep(Duration::from_millis(50)).await;

        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let echo_addr = echo.local_addr()?;
        tokio::spawn(echo_tcp(echo));

        let client = Client::new(ClientConfig {
            server: addr.to_string(),
            auth: "feature-test".into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(cert),
                ..Default::default()
            },
            obfs: Some(obfs),
            ..Default::default()
        })
        .await?;

        // TCP stream.
        let mut stream = client.tcp(&echo_addr.to_string()).await?;
        let payload = vec![7u8; 256 * 1024];
        stream.write_all(&payload).await?;
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await?;
        ensure!(received == payload, "Gecko TCP payload mismatch");
        stream.shutdown().await?;

        // UDP association, including a packet large enough to be fragmented.
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_addr = udp.local_addr()?;
        let udp_echo = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..n], peer).await.unwrap();
        });
        let mut association = client.udp().await?;
        let large = vec![9u8; 3000];
        association.send(&udp_addr.to_string(), &large).await?;
        let (_, echoed) = timeout(Duration::from_secs(5), association.recv()).await??;
        ensure!(
            echoed.as_ref() == large.as_slice(),
            "Gecko UDP payload mismatch"
        );
        udp_echo.await?;
        anyhow::Ok(())
    })
    .await?
}

async fn nat(front: UdpSocket, backend_target: SocketAddr, hits: Arc<AtomicUsize>) {
    let Ok(backend) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let mut client: Option<SocketAddr> = None;
    let mut from_client = [0u8; 65536];
    let mut from_server = [0u8; 65536];
    loop {
        tokio::select! {
            result = front.recv_from(&mut from_client) => {
                let Ok((n, source)) = result else { return; };
                client = Some(source);
                hits.fetch_add(1, Ordering::Relaxed);
                let _ = backend.send_to(&from_client[..n], backend_target).await;
            }
            result = backend.recv_from(&mut from_server) => {
                let Ok((n, _)) = result else { return; };
                if let Some(source) = client {
                    let _ = front.send_to(&from_server[..n], source).await;
                }
            }
        }
    }
}

#[tokio::test]
async fn port_hopping_migrates_an_existing_connection() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let (_dir, cert, key) = fixture().await?;
        let server = server(&cert, &key, None).await?;
        let server_addr = server.local_addr()?;
        tokio::spawn(server.run());
        tokio::time::sleep(Duration::from_millis(50)).await;

        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let echo_addr = echo.local_addr()?;
        tokio::spawn(echo_tcp(echo));

        // Three front ports emulate a firewall redirecting a port union to the
        // real server port. Each front uses its own backend socket so a hop
        // changes both the client source port and the server-visible source.
        let mut ports = Vec::new();
        let mut hits = Vec::new();
        for _ in 0..3 {
            let front = UdpSocket::bind("127.0.0.1:0").await?;
            ports.push(front.local_addr()?.port());
            let counter = Arc::new(AtomicUsize::new(0));
            hits.push(counter.clone());
            tokio::spawn(nat(front, server_addr, counter));
        }
        let port_spec = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let client = Client::new(ClientConfig {
            server: format!("127.0.0.1:{port_spec}"),
            auth: "feature-test".into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(cert),
                ..Default::default()
            },
            transport: Transport {
                kind: "udp".into(),
                udp: TransportUdp {
                    hop_interval: Some("5s".into()),
                    ..Default::default()
                },
            },
            ..Default::default()
        })
        .await?;

        let mut stream = client.tcp(&echo_addr.to_string()).await?;
        stream.write_all(b"before-hop").await?;
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await?;
        ensure!(&buf == b"before-hop");

        // Wait for at least one hop, then send traffic on the same stream.
        sleep(Duration::from_millis(6_000)).await;
        stream.write_all(b"after-hop!").await?;
        let mut buf = [0u8; 10];
        timeout(Duration::from_secs(3), stream.read_exact(&mut buf)).await??;
        ensure!(&buf == b"after-hop!");

        // The same QUIC connection and stream must survive the migration, and
        // traffic must have reached a second front port.
        let active = hits
            .iter()
            .filter(|counter| counter.load(Ordering::Relaxed) > 0)
            .count();
        ensure!(
            active >= 2,
            "port hopping did not switch front ports ({active})"
        );
        anyhow::Ok(())
    })
    .await
    .context("port hopping test timed out")?
}
