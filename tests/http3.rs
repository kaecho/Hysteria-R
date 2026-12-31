//! Use an independent HTTP/3 client and raw streams over the same connection.
use anyhow::{Result, ensure};
use bytes::Buf;
use hysteria_r::{
    Server,
    config::{Auth, Masquerade, ServerConfig, ServerTls, StaticPage},
};
use quinn::crypto::rustls::QuicClientConfig;
use std::{fs, sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

#[tokio::test]
async fn ordinary_requests_before_and_after_proxy_traffic() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let (endpoint, conn, target, task) = connect(false).await?;
        let _endpoint = endpoint;
        let (mut driver, mut client) =
            h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
        tokio::spawn(async move {
            driver.wait_idle().await;
        });
        for pass in ["wrong", "correct"] {
            let request = http::Request::post("https://hysteria/auth")
                .header("hysteria-auth", pass)
                .body(())?;
            let mut stream = client.send_request(request).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            ensure!(response.status().as_u16() == if pass == "correct" { 233 } else { 200 });
        }
        let (mut send, mut recv) = conn.open_bi().await?;
        let dst = target.local_addr()?.to_string();
        send.write_all(&[0x44, 1, dst.len() as u8]).await?;
        send.write_all(dst.as_bytes()).await?;
        send.write_all(b"\0data").await?;
        let (mut socket, _) = target.accept().await?;
        let mut buf = [0; 4];
        socket.read_exact(&mut buf).await?;
        ensure!(&buf == b"data");
        ensure!(recv.read_u8().await? == 0);
        let mut request = client
            .send_request(http::Request::get("https://localhost/").body(())?)
            .await?;
        request.finish().await?;
        ensure!(request.recv_response().await?.status() == 200);
        let mut data = request.recv_data().await?.unwrap();
        ensure!(data.copy_to_bytes(data.remaining()) == b"hello"[..]);
        send.write_all(b"more").await?;
        socket.read_exact(&mut buf).await?;
        ensure!(&buf == b"more");
        task.abort();
        anyhow::Ok(())
    })
    .await?
}

async fn connect(
    stall: bool,
) -> Result<(
    quinn::Endpoint,
    quinn::Connection,
    TcpListener,
    tokio::task::JoinHandle<Result<()>>,
)> {
    let dir = tempfile::tempdir()?;
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    fs::write(&cert, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "correct".into(),
            ..Default::default()
        },
        target: Some(target.local_addr()?),
        tls: ServerTls {
            cert,
            key,
            ..Default::default()
        },
        masquerade: Some(Masquerade {
            kind: "string".into(),
            string: Some(StaticPage {
                content: "hello".into(),
                headers: Default::default(),
                status_code: Some(200),
            }),
            file: None,
            ..Default::default()
        }),
        ..Default::default()
    })
    .await?;
    let addr = server.local_addr()?;
    let task = tokio::spawn(server.run());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    if stall {
        let mut limits = quinn::TransportConfig::default();
        limits.max_concurrent_uni_streams(0u32.into());
        config.transport_config(Arc::new(limits));
    }
    endpoint.set_default_client_config(config);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    Ok((endpoint, conn, target, task))
}

#[tokio::test]
async fn blocked_http3_control_stream_expires() -> Result<()> {
    let (_endpoint, conn, _target, task) = connect(true).await?;
    let _ = timeout(Duration::from_secs(14), conn.closed()).await?;
    task.abort();
    Ok(())
}
