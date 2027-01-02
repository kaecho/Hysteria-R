//! Integration tests for protocol sniffing (TLS SNI, HTTP Host, QUIC SNI).
//!
//! Fixtures under `tests/fixtures/sniff/` are the packet captures from upstream
//! Hysteria v2.14.2 `extras/sniff/testdata` (Chrome, Firefox, curl, quiche,
//! ngtcp2, aioquic).

use std::time::{Duration, Instant};

use hysteria_r::sniff::{PortUnion, Sniffer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HTTP_CHROME: &[u8] = include_bytes!("fixtures/sniff/http-chrome153.txt");
const TLS_CHROME: &[u8] = include_bytes!("fixtures/sniff/tls-chrome153.bin");
const TLS_FIREFOX: &[u8] = include_bytes!("fixtures/sniff/tls-firefox153esr.bin");
const TLS_CURL: &[u8] = include_bytes!("fixtures/sniff/tls-curl8.18-openssl3.5.bin");
const QUIC_CHROME: [&[u8]; 3] = [
    include_bytes!("fixtures/sniff/quic-chrome153-0.bin"),
    include_bytes!("fixtures/sniff/quic-chrome153-1.bin"),
    include_bytes!("fixtures/sniff/quic-chrome153-2.bin"),
];
const QUIC_FIREFOX: [&[u8]; 2] = [
    include_bytes!("fixtures/sniff/quic-firefox153esr-0.bin"),
    include_bytes!("fixtures/sniff/quic-firefox153esr-1.bin"),
];
const QUIC_CURL: [&[u8]; 2] = [
    include_bytes!("fixtures/sniff/quic-curl8.14-openssl3.5-0.bin"),
    include_bytes!("fixtures/sniff/quic-curl8.14-openssl3.5-1.bin"),
];
const QUIC_QUICHE: [&[u8]; 3] = [
    include_bytes!("fixtures/sniff/quic-quiche-0.bin"),
    include_bytes!("fixtures/sniff/quic-quiche-1.bin"),
    include_bytes!("fixtures/sniff/quic-quiche-2.bin"),
];
const QUIC_NGTCP2: &[u8] = include_bytes!("fixtures/sniff/quic-ngtcp2-1.11-0.bin");
const QUIC_AIOQUIC: &[u8] = include_bytes!("fixtures/sniff/quic-aioquic1.2-0.bin");

fn packets(files: &[&[u8]]) -> Vec<Vec<u8>> {
    files.iter().map(|f| f.to_vec()).collect()
}

// ---------------------------------------------------------------------------
// check() / PortUnion
// ---------------------------------------------------------------------------

#[test]
fn check_rules() {
    let sniffer = Sniffer {
        timeout: Duration::from_secs(1),
        rewrite_domain: false,
        tcp_ports: None,
        udp_ports: None,
    };
    assert!(sniffer.check(false, "1.1.1.1:80"));
    assert!(!sniffer.check(false, "example.com:443"));
    assert!(!sniffer.check(false, "@SpeedTest:0"));
    assert!(!sniffer.check(false, "invalid"));
    let sniffer = Sniffer {
        rewrite_domain: true,
        tcp_ports: Some(PortUnion::parse("80").unwrap()),
        udp_ports: Some(PortUnion::parse("443").unwrap()),
        ..sniffer
    };
    assert!(sniffer.check(false, "example.com:80"));
    assert!(!sniffer.check(false, "example.com:443"));
    assert!(sniffer.check(true, "example.com:443"));
    assert!(!sniffer.check(true, "example.com:80"));
    assert!(sniffer.check(false, "[2001:db8::1]:80"));
    assert!(sniffer.check(true, "[2001:db8::1]:443"));
}

#[test]
fn port_union_parsing() {
    let u = PortUnion::parse("80,443,1000-2000").unwrap();
    assert!(u.contains(80) && u.contains(443) && u.contains(1500));
    assert!(!u.contains(81) && !u.contains(2001));
    let u = PortUnion::parse("2000-1000,443").unwrap();
    assert!(u.contains(1000) && u.contains(2000) && u.contains(443));
    assert!(PortUnion::parse("all").unwrap().contains(65535));
    assert!(PortUnion::parse("*").unwrap().contains(0));
    for bad in ["", "80,", "80-90-100", "70000", "abc", "1,,2"] {
        assert!(PortUnion::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn from_config_validation() {
    let cfg = hysteria_r::config::Sniff {
        enable: true,
        timeout: Some("2s".into()),
        rewrite_domain: true,
        tcp_ports: "80,443".into(),
        udp_ports: "443".into(),
    };
    let sniffer = Sniffer::from_config(&cfg).unwrap();
    assert_eq!(sniffer.timeout, Duration::from_secs(2));
    assert!(sniffer.rewrite_domain);
    let cfg = hysteria_r::config::Sniff {
        enable: true,
        tcp_ports: "bad".into(),
        ..Default::default()
    };
    let err = format!("{:#}", Sniffer::from_config(&cfg).unwrap_err());
    assert!(err.contains("sniff.tcpPorts"), "{err}");
    let cfg = hysteria_r::config::Sniff {
        enable: true,
        timeout: Some("99h".into()),
        ..Default::default()
    };
    let err = format!("{:#}", Sniffer::from_config(&cfg).unwrap_err());
    assert!(err.contains("sniff.timeout"), "{err}");
}

// ---------------------------------------------------------------------------
// TCP sniffing
// ---------------------------------------------------------------------------

fn fragment_tls_records(record: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in record[5..].chunks(n) {
        out.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            (chunk.len() >> 8) as u8,
            chunk.len() as u8,
        ]);
        out.extend_from_slice(chunk);
    }
    out
}

/// Run the sniffer on a stream that stays open after writing `data`.
async fn sniff_stream(
    data: &[u8],
    chunk: usize,
    timeout: Duration,
    initial_addr: &str,
) -> (Vec<u8>, Vec<u8>, String, Duration) {
    let (mut client, mut server) = tokio::io::duplex(256 * 1024);
    let owned = data.to_vec();
    let writer = tokio::spawn(async move {
        if chunk == 0 {
            let _ = client.write_all(&owned).await;
        } else {
            for part in owned.chunks(chunk) {
                if client.write_all(part).await.is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        }
        // Keep the stream open: the sniffer must stop on its own or time out.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let sniffer = Sniffer {
        timeout,
        ..Default::default()
    };
    let mut req_addr = initial_addr.to_owned();
    let start = Instant::now();
    let putback = sniffer.sniff_tcp(&mut server, &mut req_addr).await;
    let elapsed = start.elapsed();
    let mut rest = Vec::new();
    if putback.len() < data.len() {
        let mut remaining = vec![0u8; data.len() - putback.len()];
        server.read_exact(&mut remaining).await.unwrap();
        rest = remaining;
    }
    writer.abort();
    (putback, rest, req_addr, elapsed)
}

#[tokio::test]
async fn tcp_sniff_cases() {
    let cases: Vec<(&str, Vec<u8>, usize, &str, &str)> = vec![
        (
            "HTTP",
            b"POST /hello HTTP/1.1\r\nHost: example.com\r\nContent-Length: 27\r\n\r\nparam1=value1&param2=value2".to_vec(),
            0,
            "111.111.111.111:80",
            "example.com:80",
        ),
        (
            "HTTP host with port",
            b"GET / HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\n\r\n".to_vec(),
            0,
            "222.222.222.222:10086",
            "example.com:10086",
        ),
        (
            "HTTP absolute URI",
            b"GET http://absolute.example.com/x HTTP/1.1\r\n\r\n".to_vec(),
            0,
            "1.2.3.4:80",
            "absolute.example.com:80",
        ),
        (
            "HTTP byte by byte",
            b"GET / HTTP/1.1\r\nHost: slow.example.com\r\n\r\n".to_vec(),
            1,
            "1.2.3.4:80",
            "slow.example.com:80",
        ),
        (
            "HTTP Chrome",
            HTTP_CHROME.to_vec(),
            0,
            "1.2.3.4:80",
            "chrome.sniff.test:80",
        ),
        (
            "HTTP IPv6 host",
            b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n".to_vec(),
            0,
            "1.2.3.4:80",
            "1.2.3.4:80",
        ),
        ("TLS Chrome", TLS_CHROME.to_vec(), 0, "1.2.3.4:443", "chrome.sniff.test:443"),
        (
            "TLS Firefox",
            TLS_FIREFOX.to_vec(),
            0,
            "1.2.3.4:443",
            "firefox.sniff.test:443",
        ),
        ("TLS curl", TLS_CURL.to_vec(), 0, "1.2.3.4:443", "curl.sniff.test:443"),
        (
            "TLS byte by byte",
            TLS_CHROME.to_vec(),
            1,
            "1.2.3.4:443",
            "chrome.sniff.test:443",
        ),
        (
            "TLS fragmented across records",
            fragment_tls_records(TLS_CHROME, 100),
            333,
            "1.2.3.4:443",
            "chrome.sniff.test:443",
        ),
        (
            "TLS ClientHello followed by other records",
            {
                let mut d = TLS_CHROME.to_vec();
                d.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                d
            },
            0,
            "1.2.3.4:443",
            "chrome.sniff.test:443",
        ),
        (
            "TLS ClientHello interrupted by another record",
            {
                let mut d = fragment_tls_records(TLS_CHROME, 100)[..105].to_vec();
                d.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                d
            },
            0,
            "1.2.3.4:443",
            "1.2.3.4:443",
        ),
        (
            "Unrecognized text",
            b"Wait It's All Ohio? Always Has Been.".to_vec(),
            0,
            "123.123.123.123:123",
            "123.123.123.123:123",
        ),
        (
            "Unrecognized SSH",
            b"SSH-2.0-OpenSSH_9.6\r\n".to_vec(),
            0,
            "123.123.123.123:22",
            "123.123.123.123:22",
        ),
        (
            "Unrecognized binary",
            b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a".to_vec(),
            0,
            "45.45.45.45:45",
            "45.45.45.45:45",
        ),
    ];
    for (name, data, chunk, req_addr, want_addr) in cases {
        let (putback, rest, got_addr, _) =
            sniff_stream(&data, chunk, Duration::from_secs(3), req_addr).await;
        assert_eq!(got_addr, want_addr, "{name}");
        let mut combined = putback;
        combined.extend_from_slice(&rest);
        assert_eq!(combined, data, "{name}: bytes were lost or reordered");
    }
}

#[tokio::test]
async fn tcp_sniff_timeout_and_max_bytes() {
    // Partial HTTP header, stream kept open: returns buffered bytes after the
    // timeout without rewriting.
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
    let (putback, _, addr, elapsed) =
        sniff_stream(data, 0, Duration::from_millis(500), "66.66.66.66:80").await;
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    assert_eq!(putback, data);
    assert_eq!(addr, "66.66.66.66:80");

    // Oversized HTTP header: sniffing stops at 64 KiB and forwards everything.
    let mut big = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
    big.extend(std::iter::repeat_n(b'a', 2 * 64 * 1024));
    big.extend_from_slice(b"\r\nHost: example.com\r\n\r\n");
    let (putback, rest, addr, _) =
        sniff_stream(&big, 0, Duration::from_secs(3), "66.66.66.66:80").await;
    assert_eq!(putback.len(), 64 * 1024);
    assert_eq!(putback, big[..64 * 1024]);
    assert_eq!(rest, big[64 * 1024..]);
    assert_eq!(addr, "66.66.66.66:80");
}

#[test]
fn tcp_sniff_bytes_helper() {
    let sniffer = Sniffer::default();
    let mut addr = "1.2.3.4:443".to_owned();
    assert_eq!(
        sniffer.sniff_tcp_bytes(TLS_CHROME, &mut addr).as_deref(),
        Some("chrome.sniff.test")
    );
    assert_eq!(addr, "chrome.sniff.test:443");
    let mut addr = "1.2.3.4:80".to_owned();
    assert_eq!(
        sniffer
            .sniff_tcp_bytes(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", &mut addr)
            .as_deref(),
        Some("example.com")
    );
    assert_eq!(addr, "example.com:80");
    // Incomplete input -> no rewrite.
    let mut addr = "1.2.3.4:80".to_owned();
    assert!(
        sniffer
            .sniff_tcp_bytes(b"GET / HTTP/1.1\r\n", &mut addr)
            .is_none()
    );
    assert_eq!(addr, "1.2.3.4:80");
}

// ---------------------------------------------------------------------------
// UDP / QUIC sniffing
// ---------------------------------------------------------------------------

fn assert_sniff_udp(packets: &[Vec<u8>], want: &str, n: usize) {
    let sniffer = Sniffer::default();
    for i in 1..=n {
        let held = packets[..i].to_vec();
        let mut req_addr = "1.2.3.4:443".to_owned();
        let done = sniffer.sniff_udp(&held, &mut req_addr);
        if i < n {
            assert!(!done, "done after {i} packets");
            assert_eq!(req_addr, "1.2.3.4:443");
            continue;
        }
        assert!(done, "not done after {i} packets");
        assert_eq!(req_addr, want);
        assert_eq!(held, packets[..i], "packets were modified");
    }
}

#[test]
fn udp_quic_sniff_cases() {
    let chrome = packets(&QUIC_CHROME);
    let firefox = packets(&QUIC_FIREFOX);
    let curl = packets(&QUIC_CURL);
    let quiche = packets(&QUIC_QUICHE);
    let ngtcp2 = packets(&[QUIC_NGTCP2]);
    let aioquic = packets(&[QUIC_AIOQUIC]);

    assert_sniff_udp(&chrome, "chrome.sniff.test:443", 2);
    assert_sniff_udp(
        &[chrome[1].clone(), chrome[0].clone()],
        "chrome.sniff.test:443",
        2,
    );
    assert_sniff_udp(
        &[chrome[1].clone(), chrome[2].clone()],
        "chrome.sniff.test:443",
        2,
    );
    assert_sniff_udp(&firefox, "firefox.sniff.test:443", 2);
    assert_sniff_udp(
        &[firefox[1].clone(), firefox[0].clone()],
        "firefox.sniff.test:443",
        2,
    );
    assert_sniff_udp(&curl, "curl.sniff.test:443", 2);
    assert_sniff_udp(&quiche, "quiche.sniff.test:443", 3);
    assert_sniff_udp(&ngtcp2, "ngtcp2.sniff.test:443", 1);
    assert_sniff_udp(&aioquic, "aioquic.sniff.test:443", 1);

    // Not QUIC at all.
    assert_sniff_udp(&[b"oh my sweet summer child".to_vec()], "1.2.3.4:443", 1);
    // Unsupported QUIC version.
    let mut unsupported = vec![0xc0, 0xff, 0x00, 0x00, 0x1d];
    unsupported.extend_from_slice(&chrome[0][5..]);
    assert_sniff_udp(&[unsupported], "1.2.3.4:443", 1);
    // Other connections' packets are ignored while collecting Chrome's.
    let mixed = vec![
        chrome[0].clone(),
        firefox[1].clone(),
        curl[1].clone(),
        chrome[1].clone(),
    ];
    assert_sniff_udp(&mixed, "chrome.sniff.test:443", 4);
    // Gives up after 8 packets.
    let repeat: Vec<Vec<u8>> = (0..8).map(|_| chrome[0].clone()).collect();
    assert_sniff_udp(&repeat, "1.2.3.4:443", 8);
}

#[test]
fn udp_sniff_rewrites_only_domains() {
    let sniffer = Sniffer::default();
    let mut req_addr = "1.2.3.4:443".to_owned();
    assert!(sniffer.sniff_udp(&packets(&QUIC_CHROME)[..2], &mut req_addr));
    assert_eq!(req_addr, "chrome.sniff.test:443");

    // HTTP-like (non-QUIC) datagram: done immediately, no rewrite.
    let mut req_addr = "1.2.3.4:443".to_owned();
    assert!(sniffer.sniff_udp(&[b"hello".to_vec()], &mut req_addr));
    assert_eq!(req_addr, "1.2.3.4:443");
}
