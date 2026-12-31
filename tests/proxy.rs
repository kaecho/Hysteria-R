//! Local HTTP and SOCKS traffic through a real authenticated QUIC connection.
use std::{fs, net::SocketAddr, time::Duration};

use anyhow::{Result, ensure};
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hysteria_r::{
    Client, Server,
    config::{Auth, ClientConfig, ClientTls, Proxy, ServerConfig, ServerTls},
    serve_proxy,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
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

async fn read<const N: usize>(stream: &mut (impl AsyncRead + Unpin)) -> Result<[u8; N]> {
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

type H2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

async fn h2(proxy: SocketAddr) -> Result<(H2Sender, JoinHandle<()>)> {
    let stream = TcpStream::connect(proxy).await?;
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, task))
}

fn h2_request(
    method: Method,
    uri: String,
    auth: bool,
    body: &'static [u8],
) -> Request<Full<Bytes>> {
    let mut builder = Request::builder().method(method).uri(uri);
    if auth {
        builder = builder.header(header::PROXY_AUTHORIZATION, "Basic dTpw");
    }
    builder.body(Full::new(Bytes::from_static(body))).unwrap()
}

#[tokio::test]
async fn http_upgrade_switches_protocols_and_bridges_both_ways() -> Result<()> {
    run(async |proxy, _| {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut client = TcpStream::connect(proxy).await?;
        let request = format!(
            "GET http://{addr}/ws?x=1 HTTP/1.1\r\nHost: wrong\r\n{AUTH}\
             Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\nearly"
        );
        client.write_all(request.as_bytes()).await?;
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("get /ws?x=1 http/1.1\r\n"));
        assert!(head.contains(&format!("host: {addr}\r\n")));
        assert!(head.contains("connection: upgrade\r\n"));
        assert!(head.contains("upgrade: websocket\r\n"));
        assert!(head.contains("sec-websocket-key: abc\r\n"));
        assert!(!head.contains("proxy-") && !head.contains("keep-alive"));
        remote
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\nSec-WebSocket-Accept: xyz\r\n\r\nbanner",
            )
            .await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 101"));
        assert!(response.contains("connection: upgrade\r\n"));
        assert!(response.contains("upgrade: websocket\r\n"));
        assert!(response.contains("sec-websocket-accept: xyz\r\n"));
        assert!(!response.contains("proxy-"));
        // Bytes the origin sent with the 101 response must survive as well.
        assert_eq!(&read::<6>(&mut client).await?, b"banner");
        // Early data sent with the upgrade request must survive the switch.
        assert_eq!(&read::<5>(&mut remote).await?, b"early");
        client.write_all(b"ping").await?;
        assert_eq!(&read::<4>(&mut remote).await?, b"ping");
        remote.write_all(b"pong").await?;
        assert_eq!(&read::<4>(&mut client).await?, b"pong");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http_upgrade_declined_falls_back_to_regular_response() -> Result<()> {
    run(async |proxy, _| {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut client = TcpStream::connect(proxy).await?;
        let first = format!(
            "GET http://{addr}/ws HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\
             Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        client.write_all(first.as_bytes()).await?;
        let (mut remote, _) = origin.accept().await?;
        let _ = headers(&mut remote).await?;
        remote
            .write_all(
                b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                  Content-Length: 4\r\n\r\nnope",
            )
            .await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 200"));
        assert!(!response.contains("upgrade:"));
        assert!(!response.contains("connection: upgrade"));
        assert_eq!(&read::<4>(&mut client).await?, b"nope");
        // A declined upgrade must leave the client connection usable.
        let second = format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\r\n");
        client.write_all(second.as_bytes()).await?;
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("get / http/1.1"));
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 200"));
        assert_eq!(&read::<2>(&mut client).await?, b"ok");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn unexpected_101_from_origin_becomes_bad_gateway() -> Result<()> {
    run(async |proxy, _| {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut client = TcpStream::connect(proxy).await?;
        let request = format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\r\n");
        client.write_all(request.as_bytes()).await?;
        let (mut remote, _) = origin.accept().await?;
        let _ = headers(&mut remote).await?;
        remote
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n",
            )
            .await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 502"));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http_upgrade_with_body_is_rejected() -> Result<()> {
    run(async |proxy, _| {
        let mut client = TcpStream::connect(proxy).await?;
        let request = format!(
            "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{AUTH}\
             Connection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 1\r\n\r\nx"
        );
        client.write_all(request.as_bytes()).await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 400"));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_prior_knowledge_regular_requests_and_connect() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;

        // 1. A regular HTTP/2 request is translated to HTTP/1.1 for the origin.
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::GET, format!("http://{addr}/h2?x=1"), true, b"");
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("get /h2?x=1 http/1.1\r\n"));
        assert!(head.contains(&format!("host: {addr}\r\n")));
        assert!(!head.contains("proxy-"));
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"hello");

        // 2. An HTTP/2 upload is framed for the origin and its response returned.
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::POST, format!("http://{addr}/up"), true, b"payload");
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("post /up http/1.1\r\n"));
        assert!(head.contains("content-length: 7\r\n"));
        assert_eq!(&read::<7>(&mut remote).await?, b"payload");
        remote
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"ok");

        // 3. HTTP/2 CONNECT becomes a raw tunnel while the h2 connection stays
        //    usable for further streams.
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::CONNECT, addr.to_string(), true, b"");
        let mut response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let upgraded = hyper::upgrade::on(&mut response).await?;
        let mut tunnel = TokioIo::new(upgraded);
        let (mut remote, _) = origin.accept().await?;
        tunnel.write_all(b"hello").await?;
        assert_eq!(&read::<5>(&mut remote).await?, b"hello");
        remote.write_all(b"world").await?;
        assert_eq!(&read::<5>(&mut tunnel).await?, b"world");

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::GET, format!("http://{addr}/again"), true, b"");
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("get /again http/1.1\r\n"));
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"ok");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_auth_is_checked_and_connection_survives_407() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;
        let request = h2_request(Method::GET, "http://example.com/".into(), false, b"");
        let response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(
            response.headers()[header::PROXY_AUTHENTICATE],
            "Basic realm=\"please login\""
        );
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::GET, format!("http://{addr}/"), true, b"");
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let _ = headers(&mut remote).await?;
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"ok");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn socks5_bind_is_rejected_like_upstream() -> Result<()> {
    run(async |proxy, _| {
        let mut stream = socks(proxy, true).await?;
        stream.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).await?;
        assert_eq!(
            read::<10>(&mut stream).await?,
            [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_extended_connect_maps_to_websocket_upgrade() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("http://{addr}/chat?room=1"))
            .header(header::PROXY_AUTHORIZATION, "Basic dTpw")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", "chat")
            .body(Full::new(Bytes::new()))?;
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        assert!(head.starts_with("get /chat?room=1 http/1.1\r\n"));
        assert!(head.contains(&format!("host: {addr}\r\n")));
        assert!(head.contains("connection: upgrade\r\n"));
        assert!(head.contains("upgrade: websocket\r\n"));
        // The helper lowercases the whole head, including header values.
        assert!(head.contains("sec-websocket-key: dghlihnhbxbszsbub25jzq==\r\n"));
        assert!(head.contains("sec-websocket-protocol: chat\r\n"));
        assert!(!head.contains("proxy-"));
        remote
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                  Sec-WebSocket-Protocol: chat\r\n\r\nwelcome",
            )
            .await?;
        let mut response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["sec-websocket-protocol"], "chat");
        assert!(!response.headers().contains_key("sec-websocket-accept"));
        let upgraded = hyper::upgrade::on(&mut response).await?;
        let mut tunnel = TokioIo::new(upgraded);
        assert_eq!(&read::<7>(&mut tunnel).await?, b"welcome");
        tunnel.write_all(b"frame").await?;
        assert_eq!(&read::<5>(&mut remote).await?, b"frame");
        remote.write_all(b"reply").await?;
        assert_eq!(&read::<5>(&mut tunnel).await?, b"reply");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_extended_connect_rejects_unknown_protocol_and_declined_upgrade() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri("http://example.com/")
            .header(header::PROXY_AUTHORIZATION, "Basic dTpw")
            .body(Full::new(Bytes::new()))?;
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("connect-udp"));
        let response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("http://{addr}/denied"))
            .header(header::PROXY_AUTHORIZATION, "Basic dTpw")
            .body(Full::new(Bytes::new()))?;
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let _ = headers(&mut remote).await?;
        remote
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"denied");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn socks_udp_fragments_are_dropped_like_upstream() -> Result<()> {
    run(async |proxy, _| {
        let mut control = socks(proxy, true).await?;
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut command = vec![5, 3, 0, 1, 0, 0, 0, 0];
        command.extend_from_slice(&sender.local_addr()?.port().to_be_bytes());
        control.write_all(&command).await?;
        let reply = read::<10>(&mut control).await?;
        assert_eq!(reply[..8], [5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = ("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]]));
        // FRAG=1 is ignored (no reassembly), matching upstream v2.14.1.
        let mut fragment = vec![0, 0, 1, 1, 127, 0, 0, 1];
        fragment.extend_from_slice(&origin.local_addr()?.port().to_be_bytes());
        fragment.extend_from_slice(b"frag");
        sender.send_to(&fragment, relay).await?;
        let mut buf = [0; 512];
        assert!(
            timeout(Duration::from_millis(100), origin.recv_from(&mut buf))
                .await
                .is_err()
        );
        // The association still works for unfragmented datagrams.
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&origin.local_addr()?.port().to_be_bytes());
        packet.extend_from_slice(b"ok");
        sender.send_to(&packet, relay).await?;
        let (n, from) = origin.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"ok");
        origin.send_to(b"ok", from).await?;
        let (n, _) = sender.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], &packet);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_multiplexes_two_connect_tunnels() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let first_addr = first.local_addr()?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        let second_addr = second.local_addr()?;

        let request = h2_request(Method::CONNECT, first_addr.to_string(), true, b"");
        let mut response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let mut first_tunnel = TokioIo::new(hyper::upgrade::on(&mut response).await?);
        let (mut first_remote, _) = first.accept().await?;

        let request = h2_request(Method::CONNECT, second_addr.to_string(), true, b"");
        let mut response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let mut second_tunnel = TokioIo::new(hyper::upgrade::on(&mut response).await?);
        let (mut second_remote, _) = second.accept().await?;

        first_tunnel.write_all(b"one").await?;
        second_tunnel.write_all(b"two").await?;
        assert_eq!(&read::<3>(&mut first_remote).await?, b"one");
        assert_eq!(&read::<3>(&mut second_remote).await?, b"two");
        second_remote.write_all(b"TWO").await?;
        first_remote.write_all(b"ONE").await?;
        assert_eq!(&read::<3>(&mut first_tunnel).await?, b"ONE");
        assert_eq!(&read::<3>(&mut second_tunnel).await?, b"TWO");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_connect_failure_keeps_connection_usable() -> Result<()> {
    run(async |proxy, _| {
        let (mut sender, _conn) = h2(proxy).await?;
        // No origin is listening on this address.
        let unused = TcpListener::bind("127.0.0.1:0").await?;
        let addr = unused.local_addr()?;
        drop(unused);
        let request = h2_request(Method::CONNECT, addr.to_string(), true, b"");
        let response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let request = h2_request(Method::GET, format!("http://{addr}/ok"), true, b"");
        let response = sender.send_request(request);
        tokio::pin!(response);
        let (mut remote, _) = origin.accept().await?;
        let _ = headers(&mut remote).await?;
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"ok");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http_h2c_upgrade_is_not_relayed_and_falls_back_to_http11() -> Result<()> {
    run(async |proxy, _| {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let addr = origin.local_addr()?;
        let mut client = TcpStream::connect(proxy).await?;
        let request = format!(
            "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{AUTH}\
             Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
             HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await?;
        let (mut remote, _) = origin.accept().await?;
        let head = headers(&mut remote).await?;
        // The proxy answers h2c upgrade attempts with a normal HTTP/1.1
        // request; HTTP/2 is available via prior knowledge only.
        assert!(head.starts_with("get / http/1.1\r\n"));
        assert!(head.contains("connection: close\r\n"));
        assert!(!head.contains("upgrade:"));
        assert!(!head.contains("http2-settings:"));
        remote
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let response = headers(&mut client).await?;
        assert!(response.starts_with("http/1.1 200"));
        assert_eq!(&read::<2>(&mut client).await?, b"ok");
        Ok(())
    })
    .await
}
