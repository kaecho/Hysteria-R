//! Integration tests for the custom DNS resolvers (UDP, TCP, DoT, DoH) against
//! local mock DNS servers.

use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME},
    },
    serialize::binary::{BinDecodable, BinEncodable},
};
use hysteria_r::{
    config::{Resolver as ResolverConfig, ResolverHttps, ResolverTcp, ResolverTls, ResolverUdp},
    resolver::Resolver,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

// ---------------------------------------------------------------------------
// Mock DNS zone / response builder
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Answer {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// CNAME only; the resolver must query the target separately.
    Cname(&'static str),
    /// CNAME and an address record in the same answer packet.
    CnameWithA(&'static str, Ipv4Addr),
    NxDomain,
    /// Never answer (timeout).
    Drop,
    /// Answer with a mismatched message ID (must be ignored).
    WrongId(Ipv4Addr),
}

#[derive(Default)]
struct Zone {
    answers: HashMap<(String, RecordType), Answer>,
    /// Queries dropped once before being answered (tests retries).
    drop_first: Mutex<HashSet<(String, RecordType)>>,
    hits: AtomicUsize,
}

impl Zone {
    fn insert(&mut self, name: &str, record_type: RecordType, answer: Answer) {
        self.answers.insert(
            (name.trim_end_matches('.').to_ascii_lowercase(), record_type),
            answer,
        );
    }

    fn drop_first(&self, name: &str, record_type: RecordType) {
        self.drop_first
            .lock()
            .unwrap()
            .insert((name.trim_end_matches('.').to_ascii_lowercase(), record_type));
    }
}

fn build_response(zone: &Zone, query: &[u8]) -> Option<Vec<u8>> {
    let req = Message::from_bytes(query).ok()?;
    let q = req.queries.first()?.clone();
    let name = q.name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
    let key = (name, q.query_type);
    zone.hits.fetch_add(1, Ordering::SeqCst);
    if zone.drop_first.lock().unwrap().remove(&key) {
        return None;
    }
    let answer = zone.answers.get(&key)?;
    if matches!(answer, Answer::Drop) {
        return None;
    }
    let mut msg = Message::new(
        if matches!(answer, Answer::WrongId(_)) {
            req.metadata.id.wrapping_add(1)
        } else {
            req.metadata.id
        },
        MessageType::Response,
        OpCode::Query,
    );
    msg.metadata.response_code = if matches!(answer, Answer::NxDomain) {
        ResponseCode::NXDomain
    } else {
        ResponseCode::NoError
    };
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.add_query(q.clone());
    let record = |data: RData| Record::from_rdata(q.name.clone(), 60, data);
    match answer {
        Answer::A(ip) => {
            msg.add_answer(record(RData::A(A(*ip))));
        }
        Answer::Aaaa(ip) => {
            msg.add_answer(record(RData::AAAA(AAAA(*ip))));
        }
        Answer::Cname(target) => {
            msg.add_answer(record(RData::CNAME(CNAME(
                Name::from_ascii(format!("{target}.")).unwrap(),
            ))));
        }
        Answer::CnameWithA(target, ip) => {
            msg.add_answer(record(RData::CNAME(CNAME(
                Name::from_ascii(format!("{target}.")).unwrap(),
            ))));
            msg.add_answer(record(RData::A(A(*ip))));
        }
        Answer::WrongId(ip) => {
            msg.add_answer(record(RData::A(A(*ip))));
        }
        Answer::NxDomain | Answer::Drop => {}
    }
    msg.to_bytes().ok()
}

fn test_zone() -> Arc<Zone> {
    let mut z = Zone::default();
    z.insert(
        "example.test",
        RecordType::A,
        Answer::A("192.0.2.10".parse().unwrap()),
    );
    z.insert(
        "example.test",
        RecordType::AAAA,
        Answer::Aaaa("2001:db8::10".parse().unwrap()),
    );
    // CNAME answered in one packet: no extra query needed.
    z.insert(
        "inline.test",
        RecordType::A,
        Answer::CnameWithA("target.test", "192.0.2.30".parse().unwrap()),
    );
    z.insert(
        "inline.test",
        RecordType::AAAA,
        Answer::Aaaa("2001:db8::30".parse().unwrap()),
    );
    // CNAME chain across queries.
    z.insert("cname.test", RecordType::A, Answer::Cname("mid.test"));
    z.insert("mid.test", RecordType::A, Answer::Cname("target.test"));
    z.insert(
        "target.test",
        RecordType::A,
        Answer::A("192.0.2.20".parse().unwrap()),
    );
    z.insert("cname.test", RecordType::AAAA, Answer::Cname("target.test"));
    z.insert(
        "target.test",
        RecordType::AAAA,
        Answer::Aaaa("2001:db8::20".parse().unwrap()),
    );
    // CNAME loop.
    z.insert("loop.test", RecordType::A, Answer::Cname("loop.test"));
    // NXDOMAIN.
    z.insert("missing.test", RecordType::A, Answer::NxDomain);
    z.insert("missing.test", RecordType::AAAA, Answer::NxDomain);
    // Timeout.
    z.insert("slow.test", RecordType::A, Answer::Drop);
    z.insert("slow.test", RecordType::AAAA, Answer::Drop);
    // Retry: first A query is dropped, the retry succeeds.
    z.insert(
        "retry.test",
        RecordType::A,
        Answer::A("192.0.2.40".parse().unwrap()),
    );
    z.insert(
        "retry.test",
        RecordType::AAAA,
        Answer::Aaaa("2001:db8::40".parse().unwrap()),
    );
    z.drop_first("retry.test", RecordType::A);
    // Mismatched response ID must be ignored.
    z.insert(
        "badid.test",
        RecordType::A,
        Answer::WrongId("192.0.2.50".parse().unwrap()),
    );
    z.insert("badid.test", RecordType::AAAA, Answer::NxDomain);
    // A times out while AAAA succeeds.
    z.insert("half.test", RecordType::A, Answer::Drop);
    z.insert(
        "half.test",
        RecordType::AAAA,
        Answer::Aaaa("2001:db8::60".parse().unwrap()),
    );
    Arc::new(z)
}

// ---------------------------------------------------------------------------
// Mock servers
// ---------------------------------------------------------------------------

async fn spawn_udp_dns(zone: Arc<Zone>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if let Some(resp) = build_response(&zone, &buf[..n]) {
                let _ = socket.send_to(&resp, from).await;
            }
        }
    });
    addr
}

async fn spawn_tcp_dns(zone: Arc<Zone>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let zone = zone.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = usize::from(u16::from_be_bytes(len_buf));
                let mut query = vec![0u8; len];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                if let Some(resp) = build_response(&zone, &query) {
                    let mut framed = Vec::with_capacity(2 + resp.len());
                    framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&resp);
                    let _ = stream.write_all(&framed).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });
    addr
}

fn tls_server_config(names: Vec<String>) -> Arc<rustls::ServerConfig> {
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
    Arc::new(config)
}

async fn spawn_dot_dns(zone: Arc<Zone>, names: Vec<String>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config(names));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let zone = zone.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut len_buf = [0u8; 2];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = usize::from(u16::from_be_bytes(len_buf));
                let mut query = vec![0u8; len];
                if tls.read_exact(&mut query).await.is_err() {
                    return;
                }
                if let Some(resp) = build_response(&zone, &query) {
                    let mut framed = Vec::with_capacity(2 + resp.len());
                    framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&resp);
                    let _ = tls.write_all(&framed).await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    addr
}

async fn spawn_doh_server(zone: Arc<Zone>, tls_names: Option<Vec<String>>) -> (SocketAddr, bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let https = tls_names.is_some();
    let acceptor = tls_names.map(|names| tokio_rustls::TlsAcceptor::from(tls_server_config(names)));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let zone = zone.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Some(acceptor) = acceptor {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    handle_doh(tls, zone).await;
                } else {
                    handle_doh(stream, zone).await;
                }
            });
        }
    });
    (addr, https)
}

async fn handle_doh<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, zone: Arc<Zone>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut content_length = 0usize;
    for line in head.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let response = build_response(&zone, &body).unwrap_or_default();
    let status = if response.is_empty() {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&response).await;
    let _ = stream.flush().await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn system_resolver_and_literals() {
    let resolver = Resolver::system();
    let info = resolver.resolve("localhost").await;
    assert!(info.err.is_none(), "{:?}", info.err);
    assert!(
        info.ipv4 == Some(Ipv4Addr::LOCALHOST) || info.ipv6 == Some(Ipv6Addr::LOCALHOST),
        "{info:?}"
    );
    let info = resolver.resolve("192.0.2.7").await;
    assert_eq!(info.ipv4, Some("192.0.2.7".parse().unwrap()));
    let info = resolver.resolve("::ffff:192.0.2.7").await;
    assert_eq!(info.ipv4, Some("192.0.2.7".parse().unwrap()));
    let info = resolver.resolve("2001:db8::7").await;
    assert_eq!(info.ipv6, Some("2001:db8::7".parse().unwrap()));
    // A name that cannot resolve reports an error.
    let info = resolver.resolve("does-not-exist.invalid").await;
    assert!(info.is_empty());
    assert!(info.err.is_some());
}

#[tokio::test]
async fn udp_resolver_records_cnames_and_errors() {
    let zone = test_zone();
    let addr = spawn_udp_dns(zone.clone()).await;
    let resolver = Resolver::udp(&addr.to_string(), Some(Duration::from_millis(400))).unwrap();

    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::10".parse().unwrap()));
    assert!(info.err.is_none());

    // CNAME + A in the same answer packet.
    let info = resolver.resolve("inline.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.30".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::30".parse().unwrap()));

    // CNAME chain across queries.
    let info = resolver.resolve("cname.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.20".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::20".parse().unwrap()));
    assert!(info.err.is_none());

    // CNAME loop is detected.
    let info = resolver.resolve("loop.test").await;
    assert!(info.ipv4.is_none());
    assert!(
        info.err
            .as_deref()
            .is_some_and(|e| e.contains("CNAME chain too long")),
        "{:?}",
        info.err
    );

    // NXDOMAIN yields no addresses and no error.
    let info = resolver.resolve("missing.test").await;
    assert!(info.is_empty());
    assert!(info.err.is_none(), "{:?}", info.err);

    // IP literals do not query the server.
    let before = zone.hits.load(Ordering::SeqCst);
    let info = resolver.resolve("192.0.2.99").await;
    assert_eq!(info.ipv4, Some("192.0.2.99".parse().unwrap()));
    assert_eq!(zone.hits.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn udp_resolver_timeout_retry_and_bad_id() {
    let zone = test_zone();
    let addr = spawn_udp_dns(zone.clone()).await;
    let resolver = Resolver::udp(&addr.to_string(), Some(Duration::from_millis(250))).unwrap();

    // Retry: first A query dropped, second answered.
    let info = resolver.resolve("retry.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.40".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::40".parse().unwrap()));
    assert!(info.err.is_none(), "{:?}", info.err);

    // Timeout: neither family answers.
    let start = Instant::now();
    let info = resolver.resolve("slow.test").await;
    assert!(info.is_empty());
    assert!(
        info.err.as_deref().is_some_and(|e| e.contains("timed out")),
        "{:?}",
        info.err
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );

    // Mismatched response ID is ignored -> timeout.
    let info = resolver.resolve("badid.test").await;
    assert!(info.ipv4.is_none());
    assert!(
        info.err.as_deref().is_some_and(|e| e.contains("timed out")),
        "{:?}",
        info.err
    );

    // One family succeeds while the other times out: the error is still
    // reported alongside the resolved address (upstream behaviour).
    let info = resolver.resolve("half.test").await;
    assert_eq!(info.ipv6, Some("2001:db8::60".parse().unwrap()));
    assert!(info.ipv4.is_none());
    assert!(info.err.is_some());
}

#[tokio::test]
async fn tcp_resolver_records_and_errors() {
    let zone = test_zone();
    let addr = spawn_tcp_dns(zone.clone()).await;
    let resolver = Resolver::tcp(&addr.to_string(), Some(Duration::from_millis(500))).unwrap();
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::10".parse().unwrap()));
    assert!(info.err.is_none());
    let info = resolver.resolve("cname.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.20".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::20".parse().unwrap()));
    let info = resolver.resolve("missing.test").await;
    assert!(info.is_empty());
    assert!(info.err.is_none());
    // Retry over TCP: the first connection is closed without a response, the
    // second attempt succeeds.
    let info = resolver.resolve("retry.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.40".parse().unwrap()));
}

#[tokio::test]
async fn dot_resolver_with_sni_and_insecure() {
    let zone = test_zone();
    let addr = spawn_dot_dns(zone.clone(), vec!["dot.test".into()]).await;
    let resolver = Resolver::tls(
        &addr.to_string(),
        Some(Duration::from_millis(800)),
        "dot.test",
        true,
    )
    .unwrap();
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::10".parse().unwrap()));
    assert!(info.err.is_none(), "{:?}", info.err);
    let info = resolver.resolve("cname.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.20".parse().unwrap()));

    // Without insecure, the self-signed certificate is rejected.
    let strict = Resolver::tls(
        &addr.to_string(),
        Some(Duration::from_millis(800)),
        "dot.test",
        false,
    )
    .unwrap();
    let info = strict.resolve("example.test").await;
    assert!(info.is_empty());
    assert!(info.err.is_some());
}

#[tokio::test]
async fn doh_resolver_http_and_https() {
    let zone = test_zone();
    // Plain HTTP mock (allowed for local/private DoH endpoints).
    let (addr, https) = spawn_doh_server(zone.clone(), None).await;
    assert!(!https);
    let resolver = Resolver::https(
        &format!("http://{addr}/dns-query"),
        Some(Duration::from_millis(800)),
        "",
        false,
    )
    .unwrap();
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::10".parse().unwrap()));
    assert!(info.err.is_none(), "{:?}", info.err);
    let info = resolver.resolve("cname.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.20".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::20".parse().unwrap()));

    // HTTPS mock with SNI override and insecure verification.
    let (addr, https) = spawn_doh_server(zone.clone(), Some(vec!["doh.test".into()])).await;
    assert!(https);
    let resolver = Resolver::https(
        &format!("https://{addr}/dns-query"),
        Some(Duration::from_millis(800)),
        "doh.test",
        true,
    )
    .unwrap();
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(info.ipv6, Some("2001:db8::10".parse().unwrap()));
    assert!(info.err.is_none(), "{:?}", info.err);

    // Without insecure, the self-signed certificate is rejected.
    let strict = Resolver::https(
        &format!("https://{addr}/dns-query"),
        Some(Duration::from_millis(800)),
        "doh.test",
        false,
    )
    .unwrap();
    let info = strict.resolve("example.test").await;
    assert!(info.is_empty());
    assert!(info.err.is_some());
}

#[tokio::test]
async fn resolver_from_config() {
    let zone = test_zone();
    let udp_addr = spawn_udp_dns(zone.clone()).await;
    let cfg = ResolverConfig {
        kind: "udp".into(),
        udp: ResolverUdp {
            addr: udp_addr.to_string(),
            timeout: Some("500ms".into()),
        },
        ..Default::default()
    };
    let resolver = Resolver::from_config(&cfg).unwrap();
    assert_eq!(resolver.kind_name(), "udp");
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));

    let tcp_addr = spawn_tcp_dns(zone.clone()).await;
    let cfg = ResolverConfig {
        kind: "tcp".into(),
        tcp: ResolverTcp {
            addr: tcp_addr.to_string(),
            timeout: None,
        },
        ..Default::default()
    };
    let resolver = Resolver::from_config(&cfg).unwrap();
    assert_eq!(resolver.kind_name(), "tcp");
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));

    let dot_addr = spawn_dot_dns(zone.clone(), vec!["dot.test".into()]).await;
    let cfg = ResolverConfig {
        kind: "tls".into(),
        tls: ResolverTls {
            addr: dot_addr.to_string(),
            timeout: Some("800ms".into()),
            sni: "dot.test".into(),
            insecure: true,
        },
        ..Default::default()
    };
    let resolver = Resolver::from_config(&cfg).unwrap();
    assert_eq!(resolver.kind_name(), "tls");
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));

    let (doh_addr, _) = spawn_doh_server(zone.clone(), None).await;
    let cfg = ResolverConfig {
        kind: "https".into(),
        https: ResolverHttps {
            addr: format!("http://{doh_addr}/dns-query"),
            timeout: Some("800ms".into()),
            sni: String::new(),
            insecure: false,
        },
        ..Default::default()
    };
    let resolver = Resolver::from_config(&cfg).unwrap();
    assert_eq!(resolver.kind_name(), "https");
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));

    // Empty type defaults to the system resolver.
    let resolver = Resolver::from_config(&ResolverConfig::default()).unwrap();
    assert_eq!(resolver.kind_name(), "system");
    assert_eq!(
        resolver.resolve("127.0.0.1").await.ipv4,
        Some(Ipv4Addr::LOCALHOST)
    );

    // Errors mention the config field.
    let cfg = ResolverConfig {
        kind: "udp".into(),
        ..Default::default()
    };
    let err = format!("{:#}", Resolver::from_config(&cfg).unwrap_err());
    assert!(err.contains("resolver.udp.addr"), "{err}");
    let cfg = ResolverConfig {
        kind: "bogus".into(),
        ..Default::default()
    };
    let err = format!("{:#}", Resolver::from_config(&cfg).unwrap_err());
    assert!(err.contains("unsupported resolver type"), "{err}");
}

#[tokio::test]
#[ignore = "requires network access"]
async fn public_doh_and_dot_smoke() {
    // Public DoH endpoints (HTTP/2 negotiated via ALPN).
    for url in [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    ] {
        let resolver = Resolver::https(url, Some(Duration::from_secs(8)), "", false).unwrap();
        let info = resolver.resolve("example.com").await;
        assert!(!info.is_empty(), "{url} failed: {:?}", info.err);
    }
    // Public DoT endpoint.
    let resolver = Resolver::tls(
        "1.0.0.1:853",
        Some(Duration::from_secs(8)),
        "cloudflare-dns.com",
        false,
    )
    .unwrap();
    let info = resolver.resolve("example.com").await;
    assert!(!info.is_empty(), "DoT failed: {:?}", info.err);
}

#[tokio::test]
async fn resolver_server_address_hostnames() {
    // DNS server configured as a hostname (localhost) rather than an IP.
    let zone = test_zone();
    let addr = spawn_udp_dns(zone).await;
    let resolver = Resolver::udp(&format!("localhost:{}", addr.port()), None).unwrap();
    let info = resolver.resolve("example.test").await;
    assert_eq!(info.ipv4, Some("192.0.2.10".parse().unwrap()));
    // Default ports are appended when missing.
    let r = Resolver::tcp("127.0.0.1", None).unwrap();
    assert_eq!(r.kind_name(), "tcp");
    let r = Resolver::tls("dns.example", None, "", false).unwrap();
    assert_eq!(r.kind_name(), "tls");
    let r = Resolver::https("dns.example", None, "", false).unwrap();
    assert_eq!(r.kind_name(), "https");
}
