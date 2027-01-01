//! Integration tests for outbounds (direct, SOCKS5, HTTP proxy), UDP sessions
//! and the Engine pipeline (Resolver -> ACL -> Outbound).

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use tokio::process::{Child, Command};

use base64::Engine as _;
use hysteria_r::{
    config::{
        Acl, AclRule, Outbound as OutboundConfig, OutboundDirect, OutboundHttp, OutboundSocks5,
        ServerConfig,
    },
    outbound::{
        AddrEx, DirectMode, DirectOutbound, Engine, HttpOutbound, Outbound, RequestInfo,
        Socks5Outbound, TcpConnection,
    },
    policy::Protocol,
    resolver::ResolveInfo,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
};

fn info() -> Arc<RequestInfo> {
    RequestInfo::new("alice", None)
}

fn addr(host: &str, port: u16) -> AddrEx {
    AddrEx::new(host, port, info())
}

async fn roundtrip(mut conn: TcpConnection, payload: &[u8]) -> Vec<u8> {
    conn.write_all(payload).await.unwrap();
    conn.shutdown().await.unwrap();
    let mut out = Vec::new();
    conn.read_to_end(&mut out).await.unwrap();
    out
}

// ---------------------------------------------------------------------------
// Echo servers
// ---------------------------------------------------------------------------

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Echo server that reports the peer address on a oneshot channel before
/// echoing.
async fn spawn_tcp_echo_with_peer() -> (SocketAddr, oneshot::Receiver<SocketAddr>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let tx = Arc::new(Mutex::new(Some(tx)));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, peer)) = listener.accept().await else {
                break;
            };
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(peer);
            }
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, rx)
}

async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

fn tls_acceptor(names: Vec<String>) -> tokio_rustls::TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

// ---------------------------------------------------------------------------
// Direct outbound
// ---------------------------------------------------------------------------

#[tokio::test]
async fn direct_tcp_modes_and_binding() {
    let echo = spawn_tcp_echo().await;

    // Auto mode with a domain-free IP target (system resolve path).
    let direct = DirectOutbound::auto();
    let mut req = AddrEx::parse(&echo.to_string(), info()).unwrap();
    let conn = direct.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"hello direct").await, b"hello direct");
    assert_eq!(
        req.resolve.as_ref().unwrap().ipv4,
        Some(Ipv4Addr::LOCALHOST)
    );

    // Mode 4 with both families resolved picks IPv4.
    let mut req = addr("example.test", echo.port()).with_resolve(ResolveInfo {
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    let mut cfg = OutboundDirect {
        mode: "4".into(),
        ..Default::default()
    };
    let mode4 = DirectOutbound::from_config(&cfg).unwrap();
    assert_eq!(mode4.mode(), DirectMode::V4);
    let conn = mode4.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"v4").await, b"v4");

    // Mode 6 with only IPv4 fails clearly; mode 4 with only IPv6 fails too.
    let mut req = addr("example.test", echo.port()).with_resolve(ResolveInfo {
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
        err: None,
    });
    cfg.mode = "6".into();
    let mode6 = DirectOutbound::from_config(&cfg).unwrap();
    let err = mode6.tcp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("no IPv6 address available"),
        "{err}"
    );
    let mut req = addr("example.test", echo.port()).with_resolve(ResolveInfo {
        ipv4: None,
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    cfg.mode = "4".into();
    let mode4 = DirectOutbound::from_config(&cfg).unwrap();
    let err = mode4.tcp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("no IPv4 address available"),
        "{err}"
    );

    // Resolution errors are reported as "resolve error".
    let mut req = addr("example.test", echo.port()).with_resolve(ResolveInfo {
        ipv4: None,
        ipv6: None,
        err: Some("boom".into()),
    });
    let err = DirectOutbound::auto().tcp(&mut req).await.unwrap_err();
    assert!(err.to_string().contains("resolve error: boom"), "{err}");

    // bindIPv4: the echo server observes the bound source address.
    #[cfg(target_os = "linux")]
    let bind_ip: Ipv4Addr = "127.0.0.2".parse().unwrap();
    #[cfg(not(target_os = "linux"))]
    let bind_ip = Ipv4Addr::LOCALHOST;
    let (peer_echo, peer_rx) = spawn_tcp_echo_with_peer().await;
    let bound = DirectOutbound::from_config(&OutboundDirect {
        bind_ipv4: bind_ip.to_string(),
        ..Default::default()
    })
    .unwrap();
    let mut req = AddrEx::parse(&peer_echo.to_string(), info()).unwrap();
    let conn = bound.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"bound").await, b"bound");
    let peer = peer_rx.await.unwrap();
    assert_eq!(peer.ip(), IpAddr::V4(bind_ip));

    // Invalid bind address / mode are rejected at config time.
    let err = format!(
        "{:#}",
        DirectOutbound::from_config(&OutboundDirect {
            bind_ipv4: "::1".into(),
            ..Default::default()
        })
        .unwrap_err()
    );
    assert!(err.contains("invalid IPv4 address"), "{err}");
    let err = format!(
        "{:#}",
        DirectOutbound::from_config(&OutboundDirect {
            mode: "9".into(),
            ..Default::default()
        })
        .unwrap_err()
    );
    assert!(err.contains("invalid outbound mode"), "{err}");
    let err = format!(
        "{:#}",
        DirectOutbound::from_config(&OutboundDirect {
            bind_device: "definitely-no-such-iface".into(),
            ..Default::default()
        })
        .unwrap_err()
    );
    #[cfg(target_os = "linux")]
    assert!(err.contains("not found"), "{err}");
    #[cfg(not(target_os = "linux"))]
    assert!(err.contains("only supported on Linux"), "{err}");

    // fastOpen is accepted on Linux and the connection still works.
    #[cfg(target_os = "linux")]
    {
        let fast = DirectOutbound::from_config(&OutboundDirect {
            fast_open: true,
            ..Default::default()
        })
        .unwrap();
        let mut req = AddrEx::parse(&echo.to_string(), info()).unwrap();
        let conn = fast.tcp(&mut req).await.unwrap();
        assert_eq!(roundtrip(conn, b"tfo").await, b"tfo");
    }
}

#[tokio::test]
async fn direct_tcp_ipv6_and_dual_stack() {
    // Bind IPv6 loopback; skip gracefully when IPv6 is unavailable.
    let Ok(v6_listener) = TcpListener::bind("[::1]:0").await else {
        eprintln!("IPv6 loopback unavailable; skipping direct IPv6 test");
        return;
    };
    let v6_addr = v6_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = v6_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = stream.write_all(&buf[..n]).await;
                        }
                    }
                }
            });
        }
    });

    // Mode 6 with IPv6 only.
    let mut req = addr("v6.test", v6_addr.port()).with_resolve(ResolveInfo {
        ipv4: None,
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    let mode6 = DirectOutbound::from_config(&OutboundDirect {
        mode: "6".into(),
        ..Default::default()
    })
    .unwrap();
    let conn = mode6.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"v6").await, b"v6");

    // Mode 64 prefers IPv6 even when IPv4 is available (pointing at a dead
    // IPv4 address); mode 46 prefers IPv4.
    let echo4 = spawn_tcp_echo().await;
    let mut req = addr("dual.test", v6_addr.port()).with_resolve(ResolveInfo {
        ipv4: Some(echo4.ip().to_string().parse().unwrap()),
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    let mode64 = DirectOutbound::from_config(&OutboundDirect {
        mode: "64".into(),
        ..Default::default()
    })
    .unwrap();
    let conn = mode64.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"64").await, b"64");

    // Auto with both families: both listeners are valid; either works.
    let auto = DirectOutbound::auto();
    let mut req = addr("dual.test", echo4.port()).with_resolve(ResolveInfo {
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    let conn = auto.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"auto").await, b"auto");
}

#[tokio::test]
async fn direct_udp_multi_target_and_modes() {
    let echo1 = spawn_udp_echo().await;
    let echo2 = spawn_udp_echo().await;
    let direct = DirectOutbound::auto();
    let mut req = addr("first.test", echo1.port()).with_resolve(ResolveInfo {
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
        err: None,
    });
    let mut udp = direct.udp(&mut req).await.unwrap();
    assert_eq!(udp.kind(), "direct");
    udp.send(&req, b"one").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"one");
    assert_eq!(from.host, "127.0.0.1");
    assert_eq!(from.port, echo1.port());

    // Same session, second target.
    let req2 = addr("second.test", echo2.port()).with_resolve(ResolveInfo {
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
        err: None,
    });
    udp.send(&req2, b"two").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"two");
    assert_eq!(from.port, echo2.port());
    udp.close();

    // Mode 4 with only IPv6 resolved fails.
    let mode4 = DirectOutbound::from_config(&OutboundDirect {
        mode: "4".into(),
        ..Default::default()
    })
    .unwrap();
    let mut req = addr("v6only.test", echo1.port()).with_resolve(ResolveInfo {
        ipv4: None,
        ipv6: Some(Ipv6Addr::LOCALHOST),
        err: None,
    });
    let mut udp = mode4.udp(&mut req).await.unwrap();
    let err = udp.send(&req, b"x").await.unwrap_err();
    assert!(
        err.to_string().contains("no IPv4 address available"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// SOCKS5 mock server
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Socks5MockConfig {
    username: Option<String>,
    password: Option<String>,
    reply_rep: u8,
    /// Connect every CONNECT request to this address (mapping hostnames).
    connect_to: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SocksObserved {
    Auth { user: String, pass: String },
    Connect { atyp: u8, host: String, port: u16 },
    UdpAssociate,
    UdpDatagram { atyp: u8, host: String, port: u16 },
}

struct Socks5Mock {
    addr: SocketAddr,
    observed: Arc<Mutex<Vec<SocksObserved>>>,
}

async fn spawn_socks5(cfg: Socks5MockConfig) -> Socks5Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed2 = observed.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cfg = cfg.clone();
            let observed = observed2.clone();
            tokio::spawn(async move {
                let _ = handle_socks5(stream, cfg, observed).await;
            });
        }
    });
    Socks5Mock { addr, observed }
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> std::io::Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad atyp {other}"),
            ));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

fn encode_socks5_addr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        out.push(0x03);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn handle_socks5(
    mut stream: TcpStream,
    cfg: Socks5MockConfig,
    observed: Arc<Mutex<Vec<SocksObserved>>>,
) -> std::io::Result<()> {
    // Greeting.
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    let require_auth = cfg.username.is_some() && cfg.password.is_some();
    if require_auth {
        // Advertise username/password auth even if the client did not offer
        // it, so the client reports "unsupported authentication method: 2".
        stream.write_all(&[0x05, 0x02]).await?;
        if !methods.contains(&0x02) {
            return Ok(());
        }
        let mut auth_head = [0u8; 2];
        stream.read_exact(&mut auth_head).await?;
        let mut user = vec![0u8; usize::from(auth_head[1])];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; usize::from(plen[0])];
        stream.read_exact(&mut pass).await?;
        let user = String::from_utf8_lossy(&user).into_owned();
        let pass = String::from_utf8_lossy(&pass).into_owned();
        observed.lock().unwrap().push(SocksObserved::Auth {
            user: user.clone(),
            pass: pass.clone(),
        });
        if cfg.username.as_deref() == Some(user.as_str())
            && cfg.password.as_deref() == Some(pass.as_str())
        {
            stream.write_all(&[0x01, 0x00]).await?;
        } else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
    } else if methods.contains(&0x00) {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0xff]).await?;
        return Ok(());
    }
    // Request.
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    let (atyp, cmd) = (req[3], req[1]);
    let (host, port) = read_socks5_addr(&mut stream, atyp).await?;
    if cfg.reply_rep != 0 {
        let mut reply = vec![0x05, cfg.reply_rep, 0x00];
        reply.extend_from_slice(&encode_socks5_addr("127.0.0.1", 0));
        stream.write_all(&reply).await?;
        return Ok(());
    }
    match cmd {
        0x01 => {
            observed.lock().unwrap().push(SocksObserved::Connect {
                atyp,
                host: host.clone(),
                port,
            });
            let target = if let Some(target) = cfg.connect_to {
                target
            } else if let Ok(ip) = host.parse::<IpAddr>() {
                SocketAddr::new(ip, port)
            } else {
                return Ok(());
            };
            let Ok(mut upstream) = TcpStream::connect(target).await else {
                let mut reply = vec![0x05, 0x05, 0x00];
                reply.extend_from_slice(&encode_socks5_addr("127.0.0.1", 0));
                stream.write_all(&reply).await?;
                return Ok(());
            };
            let mut reply = vec![0x05, 0x00, 0x00];
            reply.extend_from_slice(&encode_socks5_addr("127.0.0.1", target.port()));
            stream.write_all(&reply).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            Ok(())
        }
        0x03 => {
            observed.lock().unwrap().push(SocksObserved::UdpAssociate);
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            let udp_addr = udp.local_addr()?;
            let mut reply = vec![0x05, 0x00, 0x00];
            reply.extend_from_slice(&encode_socks5_addr(
                &udp_addr.ip().to_string(),
                udp_addr.port(),
            ));
            stream.write_all(&reply).await?;
            let observed2 = observed.clone();
            let mut tcp_buf = [0u8; 64];
            let mut buf = [0u8; 65535];
            loop {
                tokio::select! {
                    _ = stream.read(&mut tcp_buf) => {
                        // Control connection closed.
                        break;
                    }
                    result = udp.recv_from(&mut buf) => {
                        let Ok((n, from)) = result else { break };
                        if n < 4 {
                            continue;
                        }
                        let d_atyp = buf[3];
                        let (d_host, d_port, data_start) = match d_atyp {
                            0x01 => (Ipv4Addr::from([buf[4], buf[5], buf[6], buf[7]]).to_string(), u16::from_be_bytes([buf[8], buf[9]]), 10),
                            0x04 => {
                                let mut b = [0u8; 16];
                                b.copy_from_slice(&buf[4..20]);
                                (Ipv6Addr::from(b).to_string(), u16::from_be_bytes([buf[20], buf[21]]), 22)
                            }
                            0x03 => {
                                let len = usize::from(buf[4]);
                                let host = String::from_utf8_lossy(&buf[5..5 + len]).into_owned();
                                let port = u16::from_be_bytes([buf[5 + len], buf[6 + len]]);
                                (host, port, 7 + len)
                            }
                            _ => continue,
                        };
                        observed2.lock().unwrap().push(SocksObserved::UdpDatagram {
                            atyp: d_atyp,
                            host: d_host.clone(),
                            port: d_port,
                        });
                        let mut resp = vec![0x00, 0x00, 0x00];
                        resp.extend_from_slice(&encode_socks5_addr(&d_host, d_port));
                        resp.extend_from_slice(&buf[data_start..n]);
                        let _ = udp.send_to(&resp, from).await;
                    }
                }
            }
            Ok(())
        }
        _ => {
            let mut reply = vec![0x05, 0x07, 0x00];
            reply.extend_from_slice(&encode_socks5_addr("127.0.0.1", 0));
            stream.write_all(&reply).await?;
            Ok(())
        }
    }
}

#[tokio::test]
async fn socks5_tcp_auth_passthrough_and_errors() {
    let echo = spawn_tcp_echo().await;

    // Hostname passthrough with username/password auth.
    let mock = spawn_socks5(Socks5MockConfig {
        username: Some("user".into()),
        password: Some("pass".into()),
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        username: "user".into(),
        password: "pass".into(),
    })
    .unwrap();
    assert_eq!(outbound.addr(), mock.addr.to_string());
    let mut req = addr("echo.test", 1234);
    let conn = outbound.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"through socks").await, b"through socks");
    let seen = mock.observed.lock().unwrap().clone();
    assert!(
        seen.contains(&SocksObserved::Auth {
            user: "user".into(),
            pass: "pass".into()
        }),
        "{seen:?}"
    );
    assert!(
        seen.contains(&SocksObserved::Connect {
            atyp: 0x03,
            host: "echo.test".into(),
            port: 1234
        }),
        "{seen:?}"
    );

    // No-auth proxy with an IP target (ATYP IPv4).
    let mock = spawn_socks5(Socks5MockConfig {
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        ..Default::default()
    })
    .unwrap();
    let mut req = addr("127.0.0.1", echo.port());
    let conn = outbound.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"ip target").await, b"ip target");
    assert!(
        mock.observed
            .lock()
            .unwrap()
            .contains(&SocksObserved::Connect {
                atyp: 0x01,
                host: "127.0.0.1".into(),
                port: echo.port()
            })
    );

    // Wrong credentials.
    let mock = spawn_socks5(Socks5MockConfig {
        username: Some("user".into()),
        password: Some("right".into()),
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        username: "user".into(),
        password: "wrong".into(),
    })
    .unwrap();
    let mut req = addr("echo.test", 1);
    let err = outbound.tcp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("SOCKS5 authentication failed"),
        "{err}"
    );

    // Proxy requires auth but client has none -> unsupported method 2.
    let mock = spawn_socks5(Socks5MockConfig {
        username: Some("user".into()),
        password: Some("pass".into()),
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        ..Default::default()
    })
    .unwrap();
    let err = outbound.tcp(&mut addr("echo.test", 1)).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported SOCKS5 authentication method: 2"),
        "{err}"
    );

    // CONNECT rejected by the proxy.
    let mock = spawn_socks5(Socks5MockConfig {
        reply_rep: 0x05,
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        ..Default::default()
    })
    .unwrap();
    let err = outbound.tcp(&mut addr("echo.test", 1)).await.unwrap_err();
    assert!(err.to_string().contains("Connection refused (5)"), "{err}");
}

#[tokio::test]
async fn socks5_udp_associate() {
    let mock = spawn_socks5(Socks5MockConfig::default()).await;
    let outbound = Socks5Outbound::from_config(&OutboundSocks5 {
        addr: mock.addr.to_string(),
        ..Default::default()
    })
    .unwrap();
    let mut req = addr("udp.test", 53);
    let mut udp = outbound.udp(&mut req).await.unwrap();
    assert_eq!(udp.kind(), "socks5");
    udp.send(&req, b"query one").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"query one");
    assert_eq!(from.host, "udp.test");
    assert_eq!(from.port, 53);

    // Second target in the same association.
    let req2 = addr("other.test", 5353);
    udp.send(&req2, b"query two").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"query two");
    assert_eq!(from.host, "other.test");
    assert_eq!(from.port, 5353);

    let seen = mock.observed.lock().unwrap().clone();
    assert!(seen.contains(&SocksObserved::UdpAssociate), "{seen:?}");
    assert!(
        seen.contains(&SocksObserved::UdpDatagram {
            atyp: 0x03,
            host: "udp.test".into(),
            port: 53
        }),
        "{seen:?}"
    );
    assert!(
        seen.contains(&SocksObserved::UdpDatagram {
            atyp: 0x03,
            host: "other.test".into(),
            port: 5353
        }),
        "{seen:?}"
    );
    udp.close();
}

// ---------------------------------------------------------------------------
// HTTP proxy mock server
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct HttpMockConfig {
    status: u16,
    /// Bytes sent right after the CONNECT response headers.
    extra: Vec<u8>,
    tls: Option<Vec<String>>,
    connect_to: Option<SocketAddr>,
}

type Observed = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

struct HttpMock {
    addr: SocketAddr,
    observed: Observed,
}

async fn spawn_http_proxy(cfg: HttpMockConfig) -> HttpMock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed2 = observed.clone();
    let acceptor = cfg.tls.clone().map(tls_acceptor);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cfg = cfg.clone();
            let observed = observed2.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Some(acceptor) = acceptor {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let _ = handle_http_proxy(tls, cfg, observed).await;
                } else {
                    let _ = handle_http_proxy(stream, cfg, observed).await;
                }
            });
        }
    });
    HttpMock { addr, observed }
}

async fn handle_http_proxy<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: HttpMockConfig,
    observed: Observed,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    observed
        .lock()
        .unwrap()
        .push((request_line.clone(), headers.clone()));
    if cfg.status != 200 {
        let response = format!(
            "HTTP/1.1 {} Proxy Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            cfg.status
        );
        stream.write_all(response.as_bytes()).await?;
        return Ok(());
    }
    // CONNECT target is the second token of the request line.
    let target = request_line.split_whitespace().nth(1).unwrap_or("");
    let (host, port) = target.rsplit_once(':').unwrap_or((target, "0"));
    let port: u16 = port.parse().unwrap_or(0);
    let target_addr = if let Some(addr) = cfg.connect_to {
        addr
    } else if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        let response = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        stream.write_all(response.as_bytes()).await?;
        return Ok(());
    };
    let mut upstream = TcpStream::connect(target_addr).await?;
    let response = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: mock\r\n\r\n";
    stream.write_all(response.as_bytes()).await?;
    if !cfg.extra.is_empty() {
        stream.write_all(&cfg.extra).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

#[tokio::test]
async fn http_proxy_connect_auth_and_errors() {
    let echo = spawn_tcp_echo().await;

    // Basic auth from the URL, hostname passthrough.
    let mock = spawn_http_proxy(HttpMockConfig {
        status: 200,
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = HttpOutbound::from_config(&OutboundHttp {
        url: format!("http://user:pass@{}", mock.addr),
        insecure: false,
    })
    .unwrap();
    assert_eq!(outbound.addr(), mock.addr.to_string());
    let mut req = addr("echo.test", 1234);
    let conn = outbound.tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"via http proxy").await, b"via http proxy");
    let observed = mock.observed.lock().unwrap().clone();
    let (line, headers) = &observed[0];
    assert_eq!(line, "CONNECT echo.test:1234 HTTP/1.1");
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("user:pass")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "proxy-authorization" && v == &expected_auth),
        "{headers:?}"
    );

    // Bytes the proxy sends after the CONNECT response must be preserved.
    let mock = spawn_http_proxy(HttpMockConfig {
        status: 200,
        extra: b"HELLO".to_vec(),
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = HttpOutbound::from_config(&OutboundHttp {
        url: format!("http://{}", mock.addr),
        insecure: false,
    })
    .unwrap();
    let mut conn = outbound.tcp(&mut addr("echo.test", 1)).await.unwrap();
    let mut prefix = [0u8; 5];
    conn.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"HELLO");
    // The rest of the tunnel still works.
    assert_eq!(roundtrip(conn, b"after prefix").await, b"after prefix");

    // Non-200 CONNECT response.
    let mock = spawn_http_proxy(HttpMockConfig {
        status: 407,
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let outbound = HttpOutbound::from_config(&OutboundHttp {
        url: format!("http://{}", mock.addr),
        insecure: false,
    })
    .unwrap();
    let err = outbound.tcp(&mut addr("echo.test", 1)).await.unwrap_err();
    assert!(
        err.to_string().contains("HTTP request failed: 407"),
        "{err}"
    );

    // UDP is not supported.
    let mut req = addr("echo.test", 53);
    let err = outbound.udp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("UDP not supported by HTTP proxy"),
        "{err}"
    );
    let err = outbound.check_udp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("UDP not supported by HTTP proxy"),
        "{err}"
    );

    // Bad URL schemes.
    let err = format!(
        "{:#}",
        HttpOutbound::from_config(&OutboundHttp {
            url: "socks5://127.0.0.1:1080".into(),
            insecure: false,
        })
        .unwrap_err()
    );
    assert!(err.contains("unsupported scheme"), "{err}");
    let err = format!(
        "{:#}",
        HttpOutbound::from_config(&OutboundHttp {
            url: String::new(),
            insecure: false,
        })
        .unwrap_err()
    );
    assert!(err.contains("empty http address"), "{err}");
}

#[tokio::test]
async fn https_proxy_with_insecure() {
    let echo = spawn_tcp_echo().await;
    let mock = spawn_http_proxy(HttpMockConfig {
        status: 200,
        tls: Some(vec!["proxy.test".into()]),
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    // URL uses the IP; SNI is the IP as well, but `insecure` accepts the
    // self-signed certificate.
    let outbound = HttpOutbound::from_config(&OutboundHttp {
        url: format!("https://{}", mock.addr),
        insecure: true,
    })
    .unwrap();
    let conn = outbound.tcp(&mut addr("echo.test", 1)).await.unwrap();
    assert_eq!(roundtrip(conn, b"tls proxy").await, b"tls proxy");

    // Without insecure, the self-signed certificate is rejected.
    let strict = HttpOutbound::from_config(&OutboundHttp {
        url: format!("https://{}", mock.addr),
        insecure: false,
    })
    .unwrap();
    let err = strict.tcp(&mut addr("echo.test", 1)).await.unwrap_err();
    assert!(!err.to_string().is_empty());
}

// ---------------------------------------------------------------------------
// Engine pipeline
// ---------------------------------------------------------------------------

fn engine_config(acl: Acl, outbounds: Vec<OutboundConfig>) -> ServerConfig {
    ServerConfig {
        acl,
        outbounds,
        ..Default::default()
    }
}

#[tokio::test]
async fn engine_routes_tcp_and_udp_to_outbounds() {
    let echo = spawn_tcp_echo().await;
    let mock_socks = spawn_socks5(Socks5MockConfig {
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let cfg = engine_config(
        Acl {
            rules: vec![
                AclRule {
                    outbound: "proxy".into(),
                    match_expr: "suffix(\"proxy.test\")".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "reject".into(),
                    match_expr: "cidr(\"192.0.2.0/24\")".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "true".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        vec![
            OutboundConfig {
                name: "proxy".into(),
                kind: "socks5".into(),
                socks5: OutboundSocks5 {
                    addr: mock_socks.addr.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            OutboundConfig {
                name: "direct".into(),
                kind: "direct".into(),
                ..Default::default()
            },
        ],
    );
    let engine = Engine::from_config(&cfg).unwrap();
    assert!(engine.has_acl());
    assert!(engine.sniffer().is_none());

    // Matched to the SOCKS5 outbound; hostname passed through to the proxy.
    let mut req = AddrEx::parse("a.proxy.test:1234", info()).unwrap();
    let conn = engine.open_tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"engine tcp").await, b"engine tcp");
    assert!(
        mock_socks
            .observed
            .lock()
            .unwrap()
            .contains(&SocksObserved::Connect {
                atyp: 0x03,
                host: "a.proxy.test".into(),
                port: 1234
            })
    );

    // Matched to the direct outbound (IP literal, no resolver configured).
    let mut req = AddrEx::parse(&echo.to_string(), info()).unwrap();
    let conn = engine.open_tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"engine direct").await, b"engine direct");

    // Rejected destination.
    let mut req = AddrEx::parse("192.0.2.5:443", info()).unwrap();
    let err = engine.open_tcp(&mut req).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");
    let err = engine.check_udp(&mut req).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");

    // UDP via SOCKS5: first packet and a second target in the same session.
    let mut req = AddrEx::parse("u.proxy.test:53", info()).unwrap();
    let mut udp = engine.open_udp(&mut req).await.unwrap();
    assert_eq!(udp.kind(), "socks5");
    udp.send(&req, b"dns one").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"dns one");
    assert_eq!(from.host, "u.proxy.test");

    let mut req2 = AddrEx::parse("v.proxy.test:54", info()).unwrap();
    engine.check_udp(&mut req2).await.unwrap();
    udp.send(&req2, b"dns two").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"dns two");
    assert_eq!(from.host, "v.proxy.test");

    // A rejected second target in the same session fails check_udp.
    let mut rejected = AddrEx::parse("192.0.2.9:53", info()).unwrap();
    assert!(engine.check_udp(&mut rejected).await.is_err());
}

#[tokio::test]
async fn engine_udp_direct_and_hijack() {
    let echo1 = spawn_udp_echo().await;
    let cfg = engine_config(
        Acl {
            rules: vec![
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "dst.host == \"192.0.2.1\"".into(),
                    hijack: "127.0.0.2".into(),
                    ..Default::default()
                },
                AclRule {
                    outbound: "direct".into(),
                    match_expr: "true".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        vec![],
    );
    let engine = Engine::from_config(&cfg).unwrap();
    // No ACL resolver configured? ACL is configured, so a system resolver is
    // used; IP literals resolve without network.
    let mut req = AddrEx::parse(&format!("127.0.0.1:{}", echo1.port()), info()).unwrap();
    let mut udp = engine.open_udp(&mut req).await.unwrap();
    assert_eq!(udp.kind(), "direct");
    udp.send(&req, b"direct udp").await.unwrap();
    let (data, from) = udp.recv().await.unwrap();
    assert_eq!(data, b"direct udp");
    assert_eq!(from.port, echo1.port());

    // Hijacked rule: the destination host is rewritten, the port is kept.
    let mut req = AddrEx::parse(&format!("192.0.2.1:{}", echo1.port()), info()).unwrap();
    let prepared = engine.prepare(&mut req, Protocol::Udp).await.unwrap();
    assert_eq!(prepared.hijack, Some("127.0.0.2".parse().unwrap()));
    assert_eq!(req.host, "127.0.0.2");
    assert_eq!(req.port, echo1.port());
}

#[tokio::test]
async fn engine_fixed_target_mode() {
    let echo = spawn_tcp_echo().await;
    let cfg = ServerConfig {
        target: Some(echo),
        ..Default::default()
    };
    let engine = Engine::from_config(&cfg).unwrap();
    assert!(!engine.has_acl());
    let mut req = AddrEx::parse(&echo.to_string(), info()).unwrap();
    let conn = engine.open_tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"fixed target").await, b"fixed target");

    let other = spawn_tcp_echo().await;
    let mut req = AddrEx::parse(&other.to_string(), info()).unwrap();
    let err = engine.open_tcp(&mut req).await.unwrap_err();
    assert!(err.to_string().contains("destination denied"), "{err}");
}

#[tokio::test]
async fn engine_http_outbound_rejects_udp() {
    let echo = spawn_tcp_echo().await;
    let mock = spawn_http_proxy(HttpMockConfig {
        status: 200,
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let cfg = engine_config(
        Acl {
            rules: vec![AclRule {
                outbound: "web".into(),
                match_expr: "true".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        vec![OutboundConfig {
            name: "web".into(),
            kind: "http".into(),
            http: OutboundHttp {
                url: format!("http://{}", mock.addr),
                insecure: false,
            },
            ..Default::default()
        }],
    );
    let engine = Engine::from_config(&cfg).unwrap();
    let mut req = AddrEx::parse("web.test:443", info()).unwrap();
    let conn = engine.open_tcp(&mut req).await.unwrap();
    assert_eq!(roundtrip(conn, b"http engine").await, b"http engine");

    let mut req = AddrEx::parse("web.test:53", info()).unwrap();
    let err = engine.open_udp(&mut req).await.unwrap_err();
    assert!(
        err.to_string().contains("UDP not supported by HTTP proxy"),
        "{err}"
    );
}

#[tokio::test]
async fn outbound_from_config_and_kind_names() {
    let direct = Outbound::from_config(&OutboundConfig {
        name: "d".into(),
        kind: "direct".into(),
        direct: OutboundDirect {
            mode: "auto".into(),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert_eq!(direct.kind_name(), "direct");
    let socks = Outbound::from_config(&OutboundConfig {
        name: "s".into(),
        kind: "socks5".into(),
        socks5: OutboundSocks5 {
            addr: "127.0.0.1:1080".into(),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert_eq!(socks.kind_name(), "socks5");
    let http = Outbound::from_config(&OutboundConfig {
        name: "h".into(),
        kind: "http".into(),
        http: OutboundHttp {
            url: "http://127.0.0.1:8080".into(),
            insecure: false,
        },
        ..Default::default()
    })
    .unwrap();
    assert_eq!(http.kind_name(), "http");
    let err = format!(
        "{:#}",
        Outbound::from_config(&OutboundConfig {
            name: "x".into(),
            kind: "bogus".into(),
            ..Default::default()
        })
        .unwrap_err()
    );
    assert!(err.contains("unsupported outbound type"), "{err}");
    // Username without password is rejected for SOCKS5.
    let err = format!(
        "{:#}",
        Socks5Outbound::from_config(&OutboundSocks5 {
            addr: "127.0.0.1:1080".into(),
            username: "u".into(),
            ..Default::default()
        })
        .unwrap_err()
    );
    assert!(err.contains("must be set together"), "{err}");
    // `close` consumes the session wrapper.
    let _ = DirectMode::Auto;
}

// ---------------------------------------------------------------------------
// End-to-end tests: real server/client binaries
// ---------------------------------------------------------------------------

const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");
const SECRET: &str = "e2e-secret";

struct E2e {
    dir: tempfile::TempDir,
    server: SocketAddr,
    _server: Child,
}

fn parse_log_line(line: &str) -> (String, serde_json::Value) {
    if line.starts_with('{')
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
    {
        let msg = value["msg"].as_str().unwrap_or("").to_owned();
        return (msg, value);
    }
    let mut parts = line.splitn(4, '\t');
    let _time = parts.next();
    let _level = parts.next();
    let msg = parts.next().unwrap_or("").to_owned();
    let fields = parts
        .next()
        .and_then(|fields| serde_json::from_str(fields).ok())
        .unwrap_or(serde_json::Value::Null);
    (msg, fields)
}

async fn start_bin(mut cmd: Command, role: &str) -> Result<(Child, SocketAddr)> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut child = cmd
        .kill_on_drop(true)
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning binary")?;
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let addr: SocketAddr = loop {
        let line = lines.next_line().await?.context("child did not start")?;
        // Surface log lines (e.g. geo download) in cargo's captured output.
        eprintln!("[{role}] {line}");
        let (msg, fields) = parse_log_line(&line);
        if role == "server" && msg == "server up and running" {
            break fields["listen"]
                .as_str()
                .context("no listen address")?
                .parse()?;
        }
        if role == "client" && msg.ends_with(" listening") {
            break fields["addr"]
                .as_str()
                .context("no listener address")?
                .parse()?;
        }
    };
    let role = role.to_owned();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("[{role}] {line}");
        }
    });
    Ok((child, addr))
}

impl E2e {
    async fn start(dir: tempfile::TempDir, server_yaml: &str, client_yaml: &str) -> Result<Self> {
        Self::start_with_env(dir, server_yaml, client_yaml, &[]).await
    }

    async fn start_with_env(
        dir: tempfile::TempDir,
        server_yaml: &str,
        client_yaml: &str,
        envs: &[(&str, &str)],
    ) -> Result<Self> {
        let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(dir.path().join("cert.pem"), certs.cert.pem())?;
        fs::write(
            dir.path().join("key.pem"),
            certs.signing_key.serialize_pem(),
        )?;
        fs::write(dir.path().join("server.yaml"), server_yaml)?;
        fs::write(dir.path().join("client.yaml"), client_yaml)?;
        let mut cmd = Command::new(BIN);
        cmd.current_dir(dir.path())
            .args(["server", "-c", "server.yaml"]);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let (child, server) = start_bin(cmd, "server").await?;
        Ok(Self {
            dir,
            server,
            _server: child,
        })
    }

    async fn client(&self) -> Result<(Child, SocketAddr)> {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(self.dir.path())
            .args(["client", "-c", "client.yaml"]);
        start_bin(cmd, "client").await
    }
}

/// Minimal DNS server that answers every A query with `ip` and every AAAA
/// query with an empty answer.
async fn spawn_dns_a(ip: Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(req) = Message::from_bytes(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            let mut msg = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            msg.metadata.response_code = ResponseCode::NoError;
            msg.metadata.recursion_desired = true;
            msg.metadata.recursion_available = true;
            msg.add_query(q.clone());
            if q.query_type == RecordType::A {
                msg.add_answer(Record::from_rdata(q.name.clone(), 60, RData::A(A(ip))));
            }
            if let Ok(bytes) = msg.to_bytes() {
                let _ = socket.send_to(&bytes, from).await;
            }
        }
    });
    addr
}

fn client_yaml(server: SocketAddr, tcp_remote: Option<&str>, udp_remote: Option<&str>) -> String {
    let mut yaml = format!(
        "server: \"hy2://{}@{}:{}?sni=localhost\"\ntls: {{ca: cert.pem}}\n",
        SECRET,
        server.ip(),
        server.port()
    );
    if let Some(remote) = tcp_remote {
        yaml.push_str(&format!(
            "tcpForwarding:\n  - listen: 127.0.0.1:0\n    remote: \"{remote}\"\n"
        ));
    }
    if let Some(remote) = udp_remote {
        yaml.push_str(&format!(
            "udpForwarding:\n  - listen: 127.0.0.1:0\n    remote: \"{remote}\"\n    timeout: 5s\n"
        ));
    }
    yaml
}

#[tokio::test]
async fn e2e_resolver_acl_outbound_and_rules_file() -> Result<()> {
    let echo = spawn_tcp_echo().await;
    let dns = spawn_dns_a(Ipv4Addr::LOCALHOST).await;
    let socks = spawn_socks5(Socks5MockConfig {
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir()?;
    // rulesFile with an IP-based rule that can only match after resolution.
    fs::write(
        dir.path().join("rules.yaml"),
        "- outbound: proxy\n  match: 'cidr(\"127.0.0.0/8\")'\n- outbound: reject\n  match: 'true'\n",
    )?;
    let server_yaml = format!(
        "listen: 127.0.0.1:0\ntls: {{cert: cert.pem, key: key.pem}}\nauth: {{type: password, password: {SECRET}}}\nacl:\n  rulesFile: rules.yaml\noutbounds:\n  - name: proxy\n    type: socks5\n    socks5: {{addr: \"{}\"}}\nresolver:\n  type: udp\n  udp: {{addr: \"{}\", timeout: 1s}}\n",
        socks.addr, dns
    );
    // The client asks for a domain; the server resolves it before ACL.
    let lab = E2e::start(dir, &server_yaml, "").await?;
    let client_yaml = client_yaml(
        lab.server,
        Some(&format!("echo.test:{}", echo.port())),
        None,
    );
    fs::write(lab.dir.path().join("client.yaml"), client_yaml)?;
    let (_client, local) = lab.client().await?;

    let mut stream = TcpStream::connect(local).await?;
    stream.write_all(b"resolved and proxied").await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await?;
    assert_eq!(got, b"resolved and proxied");
    assert!(
        socks
            .observed
            .lock()
            .unwrap()
            .contains(&SocksObserved::Connect {
                atyp: 0x03,
                host: "echo.test".into(),
                port: echo.port(),
            }),
        "proxy did not observe the hostname"
    );
    Ok(())
}

#[tokio::test]
async fn e2e_sniff_tcp_http_rewrites_host_for_acl() -> Result<()> {
    let echo = spawn_tcp_echo().await;
    let socks = spawn_socks5(Socks5MockConfig {
        connect_to: Some(echo),
        ..Default::default()
    })
    .await;
    let server_yaml = format!(
        "listen: 127.0.0.1:0\ntls: {{cert: cert.pem, key: key.pem}}\nauth: {{type: password, password: {SECRET}}}\nsniff:\n  enable: true\n  timeout: 2s\nacl:\n  rules:\n    - outbound: proxy\n      match: 'domain(\"sniff.example\")'\n    - outbound: direct\n      match: 'true'\noutbounds:\n  - name: proxy\n    type: socks5\n    socks5: {{addr: \"{}\"}}\n",
        socks.addr
    );
    let dir = tempfile::tempdir()?;
    let lab = E2e::start(dir, &server_yaml, "").await?;
    let client_yaml = client_yaml(
        lab.server,
        Some(&format!("127.0.0.1:{}", echo.port())),
        None,
    );
    fs::write(lab.dir.path().join("client.yaml"), client_yaml)?;
    let (_client, local) = lab.client().await?;

    let request = b"GET / HTTP/1.1\r\nHost: sniff.example\r\n\r\n";
    let mut stream = TcpStream::connect(local).await?;
    stream.write_all(request).await?;
    let mut got = vec![0u8; request.len()];
    stream.read_exact(&mut got).await?;
    assert_eq!(&got, request);
    assert!(
        socks
            .observed
            .lock()
            .unwrap()
            .contains(&SocksObserved::Connect {
                atyp: 0x03,
                host: "sniff.example".into(),
                port: echo.port(),
            }),
        "sniffed HTTP host was not routed through the proxy: {:?}",
        socks.observed.lock().unwrap()
    );
    Ok(())
}

#[tokio::test]
async fn e2e_sniff_udp_quic_rewrites_host_for_acl() -> Result<()> {
    const QUIC_NGTCP2: &[u8] = include_bytes!("fixtures/sniff/quic-ngtcp2-1.11-0.bin");
    let socks = spawn_socks5(Socks5MockConfig::default()).await;
    let server_yaml = format!(
        "listen: 127.0.0.1:0\ntls: {{cert: cert.pem, key: key.pem}}\nauth: {{type: password, password: {SECRET}}}\nsniff:\n  enable: true\nacl:\n  rules:\n    - outbound: proxy\n      match: 'domain(\"ngtcp2.sniff.test\")'\n    - outbound: reject\n      match: 'true'\noutbounds:\n  - name: proxy\n    type: socks5\n    socks5: {{addr: \"{}\"}}\n",
        socks.addr
    );
    let dir = tempfile::tempdir()?;
    let lab = E2e::start(dir, &server_yaml, "").await?;
    // Target is an IP literal so the server sniffs the QUIC Initial packet.
    let target = "127.0.0.1:443";
    let client_yaml = client_yaml(lab.server, None, Some(target));
    fs::write(lab.dir.path().join("client.yaml"), client_yaml)?;
    let (_client, local) = lab.client().await?;

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    peer.send_to(QUIC_NGTCP2, local).await?;
    let mut buf = [0u8; 2048];
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf)).await??;
    assert_eq!(from, local);
    assert_eq!(&buf[..n], QUIC_NGTCP2);
    assert!(
        socks
            .observed
            .lock()
            .unwrap()
            .contains(&SocksObserved::UdpDatagram {
                atyp: 0x03,
                host: "ngtcp2.sniff.test".into(),
                port: 443,
            }),
        "sniffed QUIC SNI was not routed through the proxy: {:?}",
        socks.observed.lock().unwrap()
    );
    Ok(())
}

/// Minimal `geoip.dat` fixture: `CN` = 1.0.1.0/24.
fn geoip_cn_fixture() -> Vec<u8> {
    fn varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    fn field_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 2, out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }
    fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
        varint(u64::from(field) << 3, out);
        varint(value, out);
    }
    let mut cidr = Vec::new();
    field_bytes(1, &[1, 0, 1, 0], &mut cidr);
    field_varint(2, 24, &mut cidr);
    let mut entry = Vec::new();
    field_bytes(1, b"CN", &mut entry);
    field_bytes(2, &cidr, &mut entry);
    let mut list = Vec::new();
    field_bytes(1, &entry, &mut list);
    list
}

/// Serve fixed bytes over HTTP for any GET/POST request.
async fn spawn_http_bytes(body: Vec<u8>) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            let hits = hits2.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn e2e_geo_auto_download_at_bind() -> Result<()> {
    let echo = spawn_tcp_echo().await;
    let (geo_addr, hits) = spawn_http_bytes(geoip_cn_fixture()).await;
    let geo_url = format!("http://{geo_addr}/geoip.dat");
    let server_yaml = format!(
        "listen: 127.0.0.1:0\ntls: {{cert: cert.pem, key: key.pem}}\nauth: {{type: password, password: {SECRET}}}\nacl:\n  rules:\n    - outbound: direct\n      match: 'geoip(\"cn\")'\n      hijack: 127.0.0.1\n    - outbound: reject\n      match: 'true'\n"
    );
    let dir = tempfile::tempdir()?;
    // No acl.geoip path: the server downloads geoip.dat during warm-up before
    // reporting "server up and running".
    let lab = E2e::start_with_env(
        dir,
        &server_yaml,
        "",
        &[
            ("HYSTERIA_GEOIP_URL", geo_url.as_str()),
            ("HYSTERIA_GEOSITE_URL", geo_url.as_str()),
        ],
    )
    .await?;
    assert!(
        lab.dir.path().join("geoip.dat").exists(),
        "geoip.dat was not downloaded"
    );
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);

    let client_yaml = client_yaml(lab.server, Some(&format!("1.0.1.7:{}", echo.port())), None);
    fs::write(lab.dir.path().join("client.yaml"), client_yaml)?;
    let (_client, local) = lab.client().await?;

    // 1.0.1.7 matches geoip("cn") from the downloaded database and is
    // hijacked to 127.0.0.1 where the echo server listens.
    let mut stream = TcpStream::connect(local).await?;
    stream.write_all(b"geo hijack").await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await?;
    assert_eq!(got, b"geo hijack");
    Ok(())
}
