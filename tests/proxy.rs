//! Local HTTP and SOCKS traffic through a real authenticated QUIC connection.
use std::{fs, net::SocketAddr, time::Duration};

use anyhow::{Result, ensure};
use hysteria_r::{
    Client, Server,
    config::{Auth, ClientConfig, ClientTls, Proxy, ServerConfig, ServerTls},
    serve_proxy,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

const AUTH: &str = "Proxy-Authorization: Basic dTpw\r\n";

#[tokio::test]
async fn bound_listener_rejects_invalid_credentials_before_accept() -> Result<()> {
    let client = Client::new(ClientConfig {
        server: "127.0.0.1:443".into(),
        auth: "unused".into(),
        lazy: true,
        ..Default::default()
    })
    .await?;
    let long = Proxy {
        username: "a".repeat(256),
        password: "p".into(),
        ..Default::default()
    };
    let colon = Proxy {
        username: "a:b".into(),
        password: "p".into(),
        ..Default::default()
    };
    for (socks, http) in [(long, Proxy::default()), (Proxy::default(), colon)] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let serve = serve_proxy(listener, client.clone(), Some(socks), Some(http));
        assert!(timeout(Duration::from_secs(1), serve).await?.is_err());
    }
    Ok(())
}

async fn run(
    case: impl AsyncFnOnce(SocketAddr, JoinHandle<Result<()>>) -> Result<()>,
) -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir()?;
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        fs::write(&cert, signed.cert.pem())?;
        fs::write(&key, signed.signing_key.serialize_pem())?;
        let server = Server::bind(ServerConfig {
            listen: "127.0.0.1:0".into(),
            tls: ServerTls {
                cert: cert.clone(),
                key,
                ..Default::default()
            },
            auth: Auth {
                kind: "password".into(),
                password: "loopback-test".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await?;
        let config = ClientConfig {
            server: server.local_addr()?.to_string(),
            auth: "loopback-test".into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(cert),
                ..Default::default()
            },
            ..Default::default()
        };
        tokio::spawn(server.run());
        let client = Client::new(config).await?;
        let cfg = Proxy {
            username: "u".into(),
            password: "p".into(),
            realm: "please login".into(),
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(serve_proxy(listener, client, Some(cfg.clone()), Some(cfg)));
        case(addr, task).await
    })
    .await?
}

async fn headers(stream: &mut TcpStream) -> Result<String> {
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        ensure!(bytes.len() < 32768, "oversized HTTP headers");
        bytes.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8(bytes)?.to_ascii_lowercase())
}

async fn read<const N: usize>(stream: &mut TcpStream) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn socks(proxy: SocketAddr, valid: bool) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    let password = if valid { b'p' } else { b'x' };
    stream
        .write_all(&[5, 2, 0, 2, 1, 1, b'u', 1, password])
        .await?;
    assert_eq!(read::<4>(&mut stream).await?, [5, 2, 1, u8::from(!valid)]);
    Ok(stream)
}

#[tokio::test]
async fn shared_listener_preserves_early_data_for_both_tunnel_types() -> Result<()> {
    run(async |proxy, _| {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        socks(proxy, false).await?;
        for use_socks in [true, false] {
            let mut client = if use_socks {
                let mut stream = socks(proxy, true).await?;
                let mut bytes = vec![5, 1, 0, 3, 9];
                bytes.extend_from_slice(b"localhost");
                bytes.extend_from_slice(&addr.port().to_be_bytes());
                bytes.extend_from_slice(b"hello");
                stream.write_all(&bytes).await?;
                assert_eq!(read::<10>(&mut stream).await?[..4], [5, 0, 0, 1]);
                stream
            } else {
                let mut stream = TcpStream::connect(proxy).await?;
                let request = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\r\nhello");
                stream.write_all(request.as_bytes()).await?;
                assert!(headers(&mut stream).await?.starts_with("http/1.1 200"));
                stream
            };
            let (mut remote, _) = origin.accept().await?;
            assert_eq!(&read::<5>(&mut remote).await?, b"hello");
            remote.write_all(b"world").await?;
            assert_eq!(&read::<5>(&mut client).await?, b"world");
        }
        Ok(())
    })
    .await
}

async fn request(
    proxy: SocketAddr,
    build: impl FnOnce(SocketAddr) -> String,
) -> Result<(TcpStream, TcpStream, String)> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?;
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(build(addr).as_bytes()).await?;
    let (mut remote, _) = origin.accept().await?;
    let head = headers(&mut remote).await?;
    assert!(head.contains(&format!("host: {addr}\r\n")));
    assert!(!head.contains("proxy-"));
    Ok((client, remote, head))
}

#[tokio::test]
async fn http_auth_is_checked_on_each_pipelined_request() -> Result<()> {
    run(async |proxy, _| {
        let (mut client, mut remote, head) = request(proxy, |addr| format!(
            "POST http://{addr}/path?key=y HTTP/1.1\r\nHost: wrong\r\n{AUTH}\
             Authorization: real\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\nhello\
             GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n"
        )).await?;
        assert!(head.starts_with("post /path?key=y http/1.1\r\n"));
        assert!(head.contains("authorization: real"));
        assert!(!head.contains("wrong"));
        assert_eq!(&read::<5>(&mut remote).await?, b"hello");
        remote.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close, secret\r\nsecret: x\r\n\r\nworld").await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 200") && !response.contains("secret"));
        assert_eq!(&read::<5>(&mut client).await?, b"world");
        let next = headers(&mut client).await?;
        assert!(next.starts_with("http/1.1 407"));
        assert!(next.contains("proxy-authenticate: basic realm=\"please login\""));
        Ok(())
    }).await
}

#[tokio::test]
async fn chunked_upload_does_not_leak_credentials_in_trailers() -> Result<()> {
    run(async |proxy, _| {
        let (mut client, mut remote, head) = request(proxy, |addr| {
            format!(
                "POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\
                 Transfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\n\r\n\
                 1\r\nx\r\n0\r\nProxy-Authorization: secret\r\n\r\n"
            )
        })
        .await?;
        assert!(head.contains("transfer-encoding: chunked") && !head.contains("trailer"));
        // A single byte cannot be split into smaller chunks by the transport.
        assert_eq!(&read::<11>(&mut remote).await?, b"1\r\nx\r\n0\r\n\r\n");
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\ny\r\n0\r\n\r\n")
            .await?;
        assert!(headers(&mut client).await?.contains("chunked"));
        assert_eq!(&read::<11>(&mut client).await?, b"1\r\ny\r\n0\r\n\r\n");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn udp_associate_checks_sender_port_and_wraps_replies() -> Result<()> {
    run(async |proxy, _| {
        let mut control = socks(proxy, true).await?;
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut command = vec![5, 3, 0, 1, 0, 0, 0, 0];
        command.extend_from_slice(&sender.local_addr()?.port().to_be_bytes());
        control.write_all(&command).await?;
        let reply = read::<10>(&mut control).await?;
        assert_eq!(reply[..8], [5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = ("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]]));
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&origin.local_addr()?.port().to_be_bytes());
        packet.extend_from_slice(b"hello");
        other.send_to(&packet, relay).await?;
        let mut buf = [0; 512];
        assert!(
            timeout(Duration::from_millis(100), origin.recv_from(&mut buf))
                .await
                .is_err()
        );
        sender.send_to(&packet, relay).await?;
        let (n, from) = origin.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"hello");
        origin.send_to(&buf[..n], from).await?;
        let (n, _) = sender.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], &packet);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn stopping_proxy_closes_pending_origin_request() -> Result<()> {
    run(async |proxy, task| {
        let (_client, mut remote, _) = request(proxy, |addr| {
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\r\n")
        })
        .await?;
        task.abort();
        let _ = task.await;
        assert_eq!(remote.read(&mut [0]).await?, 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn uri_with_only_query_gets_root_path() -> Result<()> {
    run(async |proxy, _| {
        let (_, _, head) = request(proxy, |addr| {
            format!("GET http://{addr}?ok HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\r\n")
        })
        .await?;
        assert!(head.starts_with("get /?ok http/1.1"));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn chained_connection_fields_are_removed_together() -> Result<()> {
    run(async |proxy, _| {
        let (_, _, head) = request(proxy, |addr| format!(
            "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\
             Connection: foo, Proxy-Connection\r\nProxy-Connection: bar\r\nFoo: private\r\nBar: private\r\n\r\n"
        )).await?;
        assert!(!head.contains("private"));
        Ok(())
    }).await
}
