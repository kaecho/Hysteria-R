//! ChromeParrot QUIC handshake fingerprint tests.
//!
//! Rust-only tests run unconditionally:
//!
//! * the Chrome client emits Chrome's Initial wire shape (1250-byte datagrams,
//!   8-byte DCID, zero-length SCID), and `quic.disableChromeParrot: true` falls
//!   back to plain Quinn (1200-byte Initial, non-zero SCID);
//! * Rust Chrome client <-> Rust server round trips, including ECH + Chrome;
//! * the captured official and Rust fingerprints in `tools/fixtures/` satisfy
//!   the structural ChromeParrot checks and agree with each other.
//!
//! Interop tests against the official Hysteria v2.14.1 binary are `#[ignore]`d
//! and skipped unless `HYSTERIA_OFFICIAL` points at it:
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official \
//!     cargo test --test chrome_parrot -- --ignored --nocapture
//! ```
//!
//! To regenerate the fingerprint fixtures and run the full structural diff:
//!
//! ```text
//! tools/capture_initial.py ... --out tools/fixtures/official_chrome_parrot.json
//! tools/compare_fingerprint.py \
//!     --official tools/fixtures/official_chrome_parrot.json \
//!     --candidate tools/fixtures/rust_chrome_parrot.json
//! ```

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{Auth, ClientConfig, ClientTls, Quic, ServerConfig, ServerEch, ServerTls},
    ech::{self, EchKeyOptions},
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    process::{Child, Command},
    time::{Instant, sleep, timeout},
};

const PASSWORD: &str = "chrome-parrot-test-secret";
const INNER_NAME: &str = "inner.example.com";
const PUBLIC_NAME: &str = "public.example.com";
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/fixtures");

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

struct Echo {
    tcp: SocketAddr,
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
    Ok(Echo { tcp: tcp_addr })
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

fn write_rust_ech_key(
    dir: &Path,
    filename: &str,
    max_name_length: u8,
) -> Result<(PathBuf, String)> {
    let generated = ech::generate(&EchKeyOptions {
        public_name: PUBLIC_NAME.to_string(),
        config_id: Some(42),
        max_name_length,
        aeads: vec!["aes-128-gcm".to_string()],
    })?;
    let path = dir.join(filename);
    ech::write_key_file(&path, &generated.key_pem, true)?;
    Ok((path, ech::config_list_base64(&generated.config_list)))
}

fn client_config(
    addr: SocketAddr,
    cert: &Path,
    sni: &str,
    ech: String,
    disable_chrome_parrot: bool,
) -> ClientConfig {
    ClientConfig {
        server: addr.to_string(),
        auth: PASSWORD.into(),
        tls: ClientTls {
            sni: sni.into(),
            ca: Some(cert.to_path_buf()),
            ech,
            ..Default::default()
        },
        quic: Quic {
            disable_chrome_parrot,
            ..Default::default()
        },
        ..Default::default()
    }
}

struct RunningServer {
    handle: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_rust_server(
    cert: &Path,
    key: &Path,
    ech_key: Option<&Path>,
) -> Result<(SocketAddr, RunningServer)> {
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
        ..Default::default()
    })
    .await?;
    let addr = server.local_addr()?;
    let handle = tokio::spawn(server.run());
    Ok((addr, RunningServer { handle }))
}

async fn tcp_roundtrip(client: &Client, echo: SocketAddr, size: usize) -> Result<()> {
    let stream = client.tcp(&echo.to_string()).await?;
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut received = vec![0u8; payload.len()];
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = tokio::spawn({
        let payload = payload.clone();
        async move {
            write_half.write_all(&payload).await?;
            anyhow::Ok(())
        }
    });
    read_half.read_exact(&mut received).await?;
    writer.await??;
    ensure!(received == payload, "TCP echo payload mismatch");
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw Initial capture helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct InitialHeader {
    version: u32,
    dcid_len: usize,
    scid_len: usize,
    token_len: usize,
    size: usize,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > buf.len() {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for b in &buf[*pos + 1..*pos + len] {
        val = (val << 8) | u64::from(*b);
    }
    *pos += len;
    Some(val)
}

fn parse_initial(datagram: &[u8]) -> Option<InitialHeader> {
    if datagram.len() < 7 {
        return None;
    }
    let first = datagram[0];
    // Long header, fixed bit, Initial packet type (0b00 in bits 4-5).
    if first & 0xc0 != 0xc0 || first & 0x30 != 0x00 {
        return None;
    }
    let version = u32::from_be_bytes(datagram[1..5].try_into().ok()?);
    let mut pos = 5;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos += 1 + dcid_len;
    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1 + scid_len;
    let token_len = read_varint(datagram, &mut pos)? as usize;
    pos += token_len;
    let _length = read_varint(datagram, &mut pos)?;
    Some(InitialHeader {
        version,
        dcid_len,
        scid_len,
        token_len,
        size: datagram.len(),
    })
}

/// Dial a UDP listener that never answers and capture the first datagrams the
/// client sends, exercising the real `Client` -> transport wiring.
async fn capture_first_flight(disable_chrome_parrot: bool) -> Result<Vec<Vec<u8>>> {
    let listener = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut cfg = client_config(
        addr,
        Path::new("unused"),
        "localhost",
        String::new(),
        disable_chrome_parrot,
    );
    cfg.tls.insecure = true;
    cfg.tls.ca = None;
    cfg.lazy = true;
    let client = Client::new(cfg).await?;
    let task = tokio::spawn(async move {
        let _ = client.tcp("127.0.0.1:9").await;
    });

    let mut datagrams = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(900);
    let mut buf = [0u8; 65535];
    loop {
        let now = Instant::now();
        if now >= deadline || datagrams.len() >= 2 {
            break;
        }
        match timeout(deadline - now, listener.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => datagrams.push(buf[..n].to_vec()),
            _ => break,
        }
    }
    task.abort();
    let _ = task.await;
    Ok(datagrams)
}

// ---------------------------------------------------------------------------
// Rust-only tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn chrome_parrot_client_initial_wire_shape() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        // Default: Chrome handshake parroting on.
        let chrome = capture_first_flight(false).await?;
        ensure!(
            chrome.len() >= 2,
            "expected two Initial datagrams, got {}",
            chrome.len()
        );
        for (idx, datagram) in chrome.iter().take(2).enumerate() {
            let header = parse_initial(datagram)
                .with_context(|| format!("datagram {idx} is not a QUIC v1 Initial"))?;
            ensure!(
                header.version == 1,
                "datagram {idx} version {}",
                header.version
            );
            ensure!(
                header.size == 1250,
                "datagram {idx} size {}, expected 1250",
                header.size
            );
            ensure!(
                header.dcid_len == 8,
                "datagram {idx} DCID len {}, expected 8",
                header.dcid_len
            );
            ensure!(
                header.scid_len == 0,
                "datagram {idx} SCID len {}, expected 0",
                header.scid_len
            );
            ensure!(header.token_len == 0, "datagram {idx} carried a token");
        }

        // Explicitly disabled: plain Quinn (1200-byte Initial, 8-byte SCID, 20-byte DCID).
        let plain = capture_first_flight(true).await?;
        let first = parse_initial(plain.first().context("no plain Initial captured")?)
            .context("plain datagram is not a QUIC v1 Initial")?;
        ensure!(
            first.size == 1200,
            "disabled ChromeParrot Initial size {}, expected Quinn's 1200",
            first.size
        );
        ensure!(
            first.scid_len == 8,
            "disabled ChromeParrot SCID len {}, expected 8",
            first.scid_len
        );
        ensure!(
            first.dcid_len == 20,
            "disabled ChromeParrot DCID len {}, expected 20",
            first.dcid_len
        );
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn chrome_parrot_roundtrip_rust_server() -> Result<()> {
    timeout(Duration::from_secs(30), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &["localhost"])?;
        let (addr, _server) = start_rust_server(&cert, &key, None).await?;

        for disable in [false, true] {
            let client = Client::new(client_config(
                addr,
                &cert,
                "localhost",
                String::new(),
                disable,
            ))
            .await?;
            tcp_roundtrip(&client, echo.tcp, 256 * 1024)
                .await
                .with_context(|| format!("disableChromeParrot={disable}"))?;
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn chrome_parrot_ech_roundtrip_rust_server() -> Result<()> {
    timeout(Duration::from_secs(30), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        // max_name_length 0 mirrors the default of `hysteria ech`, which
        // exercises Chrome's no-name-padding ECH inner hello.
        let (ech_key, list) = write_rust_ech_key(dir.path(), "ech.pem", 0)?;
        let (addr, _server) = start_rust_server(&cert, &key, Some(&ech_key)).await?;
        let client = Client::new(client_config(addr, &cert, INNER_NAME, list, false)).await?;
        tcp_roundtrip(&client, echo.tcp, 128 * 1024).await?;
        anyhow::Ok(())
    })
    .await?
}

// ---------------------------------------------------------------------------
// Fixture structural checks (official vs Rust captures)
// ---------------------------------------------------------------------------

fn load_fixture(name: &str) -> Result<Value> {
    let path = Path::new(FIXTURES).join(name);
    let text = fs::read_to_string(&path)
        .with_context(|| format!("reading capture fixture {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn ext(ch: &Value, typ: u64) -> Option<&Value> {
    ch.get("extensions")?
        .as_array()?
        .iter()
        .find(|e| e.get("type").and_then(Value::as_u64) == Some(typ))
}

fn initial_packets(capture: &Value) -> Vec<&Value> {
    capture
        .get("packets")
        .and_then(Value::as_array)
        .map(|packets| {
            packets
                .iter()
                .filter(|p| p.get("kind").and_then(Value::as_str) == Some("initial"))
                .collect()
        })
        .unwrap_or_default()
}

fn check_initial_flight(capture: &Value, label: &str) -> Result<()> {
    let initial = initial_packets(capture);
    ensure!(
        initial.len() >= 2,
        "{label}: expected at least two Initial datagrams, got {}",
        initial.len()
    );
    ensure!(
        capture.get("crypto_contiguous").and_then(Value::as_bool) == Some(true),
        "{label}: CRYPTO stream was not contiguous"
    );
    for (idx, pkt) in initial.iter().take(2).enumerate() {
        let num = |key: &str| pkt.get(key).and_then(Value::as_u64);
        ensure!(
            num("size") == Some(1250),
            "{label}: datagram {idx} size {:?}",
            num("size")
        );
        ensure!(
            num("dcid_len") == Some(8),
            "{label}: datagram {idx} DCID len {:?}",
            num("dcid_len")
        );
        ensure!(
            num("scid_len") == Some(0),
            "{label}: datagram {idx} SCID len {:?}",
            num("scid_len")
        );
        ensure!(
            num("pn") == Some(idx as u64 + 1),
            "{label}: datagram {idx} PN {:?}",
            num("pn")
        );
        ensure!(
            num("header_len") == Some(if idx == 0 { 19 } else { 20 }),
            "{label}: datagram {idx} header len {:?}",
            num("header_len")
        );
        let frames = pkt
            .get("frames")
            .and_then(Value::as_array)
            .context("frames missing")?;
        let mut pings = 0u64;
        let mut crypto_frames = 0u64;
        let mut pad_runs = 0u64;
        for frame in frames {
            match frame.get("type").and_then(Value::as_str) {
                Some("PING") => pings += 1,
                Some("CRYPTO") => crypto_frames += 1,
                Some("PADDING") => pad_runs += 1,
                other => bail!("{label}: unexpected frame type {other:?}"),
            }
        }
        ensure!(
            (2..=10).contains(&pings),
            "{label}: datagram {idx} has {pings} PING frames"
        );
        ensure!(
            crypto_frames >= 2,
            "{label}: datagram {idx} has {crypto_frames} CRYPTO frames"
        );
        ensure!(pad_runs >= 1, "{label}: datagram {idx} has no padding runs");
    }
    // First packet carries the head and tail; second carries the middle.
    let crypto_ranges = |pkt: &Value| -> Vec<(u64, u64)> {
        let mut ranges: Vec<_> = pkt
            .get("frames")
            .and_then(Value::as_array)
            .map(|frames| {
                frames
                    .iter()
                    .filter(|f| f.get("type").and_then(Value::as_str) == Some("CRYPTO"))
                    .filter_map(|f| {
                        Some((
                            f.get("offset")?.as_u64()?,
                            f.get("offset")?.as_u64()? + f.get("len")?.as_u64()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        ranges.sort_unstable();
        ranges
    };
    let first = crypto_ranges(initial[0]);
    let second = crypto_ranges(initial[1]);
    let ch_len = capture
        .get("crypto_stream_len")
        .and_then(Value::as_u64)
        .context("crypto_stream_len missing")?;
    ensure!(
        first.first().map(|r| r.0) == Some(0) && first.iter().any(|r| r.1 == ch_len),
        "{label}: first datagram does not carry head and tail: {first:?}"
    );
    let first_data: u64 = first.iter().map(|(a, b)| b - a).sum();
    let second_data: u64 = second.iter().map(|(a, b)| b - a).sum();
    ensure!(
        first_data + second_data == ch_len,
        "{label}: two datagrams cover {first_data}+{second_data} of {ch_len} bytes"
    );
    Ok(())
}

fn check_client_hello(capture: &Value, label: &str, ech: bool) -> Result<()> {
    let ch = capture
        .get("client_hello")
        .context("client_hello missing")?;
    ensure!(
        ch.get("session_id_len").and_then(Value::as_u64) == Some(0),
        "{label}: session_id not empty"
    );
    ensure!(
        ch.get("legacy_version").and_then(Value::as_str) == Some("0303"),
        "{label}: unexpected legacy version"
    );
    let suites: Vec<u64> = ch
        .get("cipher_suites")
        .and_then(Value::as_array)
        .context("cipher_suites missing")?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    ensure!(
        suites == [0x1301, 0x1302, 0x1303],
        "{label}: cipher suites {suites:04x?}"
    );

    let mut expected_exts: Vec<u64> = vec![
        0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd, 0xca34,
        0xfe0d,
    ];
    expected_exts.sort_unstable();
    let mut types: Vec<u64> = ch
        .get("extension_order")
        .and_then(Value::as_array)
        .context("extension_order missing")?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    let count = types.len();
    types.sort_unstable();
    ensure!(
        types == expected_exts,
        "{label}: extension set {types:04x?} (count {count})"
    );

    let groups: Vec<u64> = ext(ch, 0x000a)
        .and_then(|e| e.get("groups"))
        .and_then(Value::as_array)
        .context("groups missing")?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    ensure!(
        groups == [0x11ec, 0x001d, 0x0017, 0x0018],
        "{label}: groups {groups:04x?}"
    );

    let sigalgs: Vec<u64> = ext(ch, 0x000d)
        .and_then(|e| e.get("schemes"))
        .and_then(Value::as_array)
        .context("sigalgs missing")?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    ensure!(
        sigalgs
            == [
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
            ],
        "{label}: signature algorithms {sigalgs:04x?}"
    );

    let shares: Vec<(u64, u64)> = ext(ch, 0x0033)
        .and_then(|e| e.get("shares"))
        .and_then(Value::as_array)
        .context("key shares missing")?
        .iter()
        .filter_map(|s| Some((s.get("group")?.as_u64()?, s.get("len")?.as_u64()?)))
        .collect();
    ensure!(
        shares == [(0x11ec, 1216), (0x001d, 32)],
        "{label}: key shares {shares:?}"
    );

    let alpn: Vec<&str> = ext(ch, 0x0010)
        .and_then(|e| e.get("protocols"))
        .and_then(Value::as_array)
        .context("ALPN missing")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    ensure!(alpn == ["h3"], "{label}: ALPN {alpn:?}");
    let alps: Vec<&str> = ext(ch, 0x44cd)
        .and_then(|e| e.get("protocols"))
        .and_then(Value::as_array)
        .context("ALPS missing")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    ensure!(alps == ["h3"], "{label}: ALPS {alps:?}");
    ensure!(
        ext(ch, 0x001b)
            .and_then(|e| e.get("data_hex"))
            .and_then(Value::as_str)
            == Some("020002"),
        "{label}: compress_certificate is not brotli"
    );
    ensure!(
        ext(ch, 0x002b)
            .and_then(|e| e.get("versions"))
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
            == Some(vec![0x0304]),
        "{label}: supported_versions is not TLS 1.3"
    );
    ensure!(
        ext(ch, 0x002d)
            .and_then(|e| e.get("modes"))
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
            == Some(vec![1]),
        "{label}: psk_key_exchange_modes is not DHE"
    );
    ensure!(
        ext(ch, 0xca34)
            .and_then(|e| e.get("len"))
            .and_then(Value::as_u64)
            == Some(186),
        "{label}: trust_anchors length is not 186"
    );
    let anchors: Vec<&str> = ext(ch, 0xca34)
        .and_then(|e| e.get("anchors"))
        .and_then(Value::as_array)
        .context("trust anchors missing")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    ensure!(anchors.len() == 28, "{label}: expected 28 trust anchors");
    ensure!(
        anchors.windows(2).all(|w| w[0] < w[1]),
        "{label}: trust anchors are not sorted"
    );

    let ech_ext = ext(ch, 0xfe0d).context("ECH extension missing")?;
    let ech_info = ech_ext.get("ech").context("ECH body missing")?;
    let field = |k: &str| ech_info.get(k).and_then(Value::as_u64);
    ensure!(field("ch_type") == Some(0), "{label}: ECH type");
    ensure!(field("kdf") == Some(1), "{label}: ECH KDF");
    ensure!(field("aead") == Some(1), "{label}: ECH AEAD");
    ensure!(field("enc_len") == Some(32), "{label}: ECH enc len");
    let payload_len = field("payload_len").unwrap_or(0);
    ensure!(
        [144, 176, 208, 240].contains(&payload_len),
        "{label}: ECH payload len {payload_len}"
    );
    // Real ECH and GREASE ECH have the same outer shape; `ech` only affects
    // whether the extension was encrypted with a configured key.
    let _ = ech;
    Ok(())
}

fn check_transport_params(capture: &Value, label: &str) -> Result<()> {
    let ch = capture
        .get("client_hello")
        .context("client_hello missing")?;
    let tp = ext(ch, 0x0039)
        .and_then(|e| e.get("transport_params"))
        .context("transport parameters missing")?;
    let params = tp
        .get("params")
        .and_then(Value::as_array)
        .context("transport params list missing")?;
    ensure!(
        params.len() == 13,
        "{label}: expected 13 transport parameters, got {}",
        params.len()
    );
    let mut grease = 0;
    for p in params {
        let id = p.get("id").and_then(Value::as_u64).unwrap_or(0);
        let name = p.get("name").and_then(Value::as_str).unwrap_or("");
        if name == "GREASE" {
            grease += 1;
            ensure!(id % 31 == 27, "{label}: GREASE id {id} is not 31*N+27");
            ensure!(
                id >= 1 << 30,
                "{label}: GREASE id {id:#x} is not a full 8-byte varint"
            );
            let len = p.get("len").and_then(Value::as_u64).unwrap_or(99);
            ensure!(len <= 15, "{label}: GREASE value len {len}");
            continue;
        }
        let expected = match id {
            0x01 => Some(30_000),
            0x03 => Some(1472),
            0x04 => Some(15_728_640),
            0x05..=0x07 => Some(6_291_456),
            0x08 => Some(100),
            0x09 => Some(103),
            0x20 => Some(65_536),
            _ => None,
        };
        if let Some(expected) = expected {
            ensure!(
                p.get("value").and_then(Value::as_u64) == Some(expected),
                "{label}: transport parameter {name} = {:?}, expected {expected}",
                p.get("value")
            );
        }
        match id {
            0x0a | 0x0b | 0x0c | 0x0e | 0x2ab2 | 0xff04de1b => {
                bail!("{label}: parameter {id:#x} should be omitted in Chrome mode")
            }
            0x0f => ensure!(
                p.get("value_hex").and_then(Value::as_str) == Some(""),
                "{label}: initial_source_connection_id is not empty"
            ),
            0x3128 => ensure!(
                p.get("value_ascii").and_then(Value::as_str) == Some("ORIG"),
                "{label}: google_connection_options is not ORIG"
            ),
            0x11 => {
                ensure!(
                    p.get("chosen").and_then(Value::as_u64) == Some(1),
                    "{label}: version_information chosen version"
                );
                let avail: Vec<u64> = p
                    .get("available")
                    .and_then(Value::as_array)
                    .context("version_information available missing")?
                    .iter()
                    .filter_map(Value::as_u64)
                    .collect();
                ensure!(
                    avail.len() == 2 && avail.contains(&1),
                    "{label}: version_information available {avail:?}"
                );
                let grease_version = avail.iter().copied().find(|v| *v != 1).unwrap_or(0);
                let bytes = (grease_version as u32).to_be_bytes();
                ensure!(
                    bytes.iter().all(|b| (*b & 0x0f) == 0x0a),
                    "{label}: version_information GREASE {grease_version:#x} is not 0x?a?a?a?a"
                );
            }
            _ => {}
        }
    }
    ensure!(
        grease == 1,
        "{label}: expected one GREASE parameter, got {grease}"
    );
    Ok(())
}

fn compare_fixture_pair(official_name: &str, rust_name: &str, ech: bool) -> Result<()> {
    let official = load_fixture(official_name)?;
    let rust = load_fixture(rust_name)?;
    let label = format!("{official_name} vs {rust_name}");
    check_initial_flight(&official, &format!("official {official_name}"))?;
    check_initial_flight(&rust, &format!("rust {rust_name}"))?;
    check_client_hello(&official, &format!("official {official_name}"), ech)?;
    check_client_hello(&rust, &format!("rust {rust_name}"), ech)?;
    check_transport_params(&official, &format!("official {official_name}"))?;
    check_transport_params(&rust, &format!("rust {rust_name}"))?;

    // Structural equality between the two captures, ignoring random values.
    let o_ch = official
        .get("client_hello")
        .context("official client_hello")?;
    let r_ch = rust.get("client_hello").context("rust client_hello")?;
    for typ in [
        0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x44cd, 0xca34,
    ] {
        let oe =
            ext(o_ch, typ).with_context(|| format!("{label}: official missing ext {typ:#x}"))?;
        let re = ext(r_ch, typ).with_context(|| format!("{label}: rust missing ext {typ:#x}"))?;
        if typ == 0x0000 {
            // SNI differs between the official capture (public name) and the
            // Rust capture only if ECH configs differ; both fixtures use the
            // same config.
            ensure!(
                oe.get("server_name") == re.get("server_name"),
                "{label}: SNI differs: {oe:?} vs {re:?}"
            );
        } else if typ == 0x0033 {
            let shares = |e: &Value| -> Vec<(u64, u64)> {
                e.get("shares")
                    .and_then(Value::as_array)
                    .map(|s| {
                        s.iter()
                            .filter_map(|x| {
                                Some((x.get("group")?.as_u64()?, x.get("len")?.as_u64()?))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            ensure!(shares(oe) == shares(re), "{label}: key shares differ");
        } else if typ == 0x000a {
            ensure!(
                oe.get("groups") == re.get("groups"),
                "{label}: groups differ"
            );
        } else if typ == 0x000d {
            ensure!(
                oe.get("schemes") == re.get("schemes"),
                "{label}: sigalgs differ"
            );
        } else if typ == 0x0010 || typ == 0x44cd {
            ensure!(
                oe.get("protocols") == re.get("protocols"),
                "{label}: protocols differ for {typ:#x}"
            );
        } else if typ == 0xca34 {
            ensure!(
                oe.get("anchors") == re.get("anchors"),
                "{label}: trust anchors differ"
            );
        } else if typ == 0xfe0d || typ == 0x0039 {
            // ECH payload length depends on the (random) transport parameter
            // GREASE length; TP length itself varies for the same reason.
        } else {
            ensure!(
                oe.get("len") == re.get("len"),
                "{label}: extension {typ:#x} length differs"
            );
        }
    }

    let o_tp = ext(o_ch, 0x0039)
        .and_then(|e| e.get("transport_params"))
        .and_then(|t| t.get("params"))
        .and_then(Value::as_array)
        .context("official TP")?;
    let r_tp = ext(r_ch, 0x0039)
        .and_then(|e| e.get("transport_params"))
        .and_then(|t| t.get("params"))
        .and_then(Value::as_array)
        .context("rust TP")?;
    let mut o_map = std::collections::BTreeMap::new();
    let mut r_map = std::collections::BTreeMap::new();
    for p in o_tp {
        if p.get("name").and_then(Value::as_str) != Some("GREASE") {
            o_map.insert(p["id"].as_u64().unwrap_or(0), p.clone());
        }
    }
    for p in r_tp {
        if p.get("name").and_then(Value::as_str) != Some("GREASE") {
            r_map.insert(p["id"].as_u64().unwrap_or(0), p.clone());
        }
    }
    ensure!(
        o_map.keys().eq(r_map.keys()),
        "{label}: transport parameter id sets differ"
    );
    for (id, op) in &o_map {
        let rp = &r_map[id];
        if matches!(
            id,
            0x01 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x20
        ) {
            ensure!(
                op.get("value") == rp.get("value"),
                "{label}: TP {id:#x} differs"
            );
        } else if *id == 0x3128 {
            ensure!(
                op.get("value_ascii") == rp.get("value_ascii"),
                "{label}: TP google_connection_options differs"
            );
        } else if *id == 0x0f {
            ensure!(
                op.get("value_hex") == rp.get("value_hex"),
                "{label}: TP initial_source_cid differs"
            );
        } else if *id == 0x11 {
            ensure!(
                op.get("chosen") == rp.get("chosen"),
                "{label}: TP version_information chosen differs"
            );
        }
    }

    // Datagram-level shape.
    let o_initial = initial_packets(&official);
    let r_initial = initial_packets(&rust);
    for i in 0..2 {
        for key in ["size", "dcid_len", "scid_len", "pn", "header_len"] {
            ensure!(
                o_initial[i].get(key) == r_initial[i].get(key),
                "{label}: datagram {i} {key} differs: {:?} vs {:?}",
                o_initial[i].get(key),
                r_initial[i].get(key)
            );
        }
    }
    Ok(())
}

#[test]
fn chrome_parrot_fixtures_match_official_structure() -> Result<()> {
    compare_fixture_pair(
        "official_chrome_parrot.json",
        "rust_chrome_parrot.json",
        false,
    )?;
    compare_fixture_pair(
        "official_chrome_parrot_ech.json",
        "rust_chrome_parrot_ech.json",
        true,
    )?;
    Ok(())
}

#[test]
fn chrome_parrot_disabled_fixture_is_plain_quinn() -> Result<()> {
    // `quic.disableChromeParrot: true` must fall back to ordinary Quinn/rustls:
    // 1200-byte Initial datagrams with non-zero CIDs and none of Chrome's
    // fingerprint-only extensions.
    let capture = load_fixture("rust_disable_chrome_parrot.json")?;
    let initial = initial_packets(&capture);
    ensure!(initial.len() >= 2, "expected two Initial datagrams");
    ensure!(
        initial[0].get("size").and_then(Value::as_u64) == Some(1200),
        "disabled Initial size {:?}",
        initial[0].get("size")
    );
    ensure!(
        initial[0].get("dcid_len").and_then(Value::as_u64) == Some(20),
        "disabled DCID len {:?}",
        initial[0].get("dcid_len")
    );
    ensure!(
        initial[0].get("scid_len").and_then(Value::as_u64) == Some(8),
        "disabled SCID len {:?}",
        initial[0].get("scid_len")
    );
    let ch = capture
        .get("client_hello")
        .context("client_hello missing")?;
    ensure!(
        ext(ch, 0x44cd).is_none(),
        "ALPS should be absent when ChromeParrot is disabled"
    );
    ensure!(
        ext(ch, 0xca34).is_none(),
        "trust_anchors should be absent when ChromeParrot is disabled"
    );
    ensure!(
        ext(ch, 0xfe0d).is_none(),
        "ECH extension should be absent when ChromeParrot is disabled"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Official binary interop (ignored unless HYSTERIA_OFFICIAL is set)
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

fn yaml_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str().context("non-UTF-8 path")
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
        let _ = self.0.try_wait();
    }
}

fn reserve_udp_port() -> Result<u16> {
    Ok(std::net::UdpSocket::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

async fn run_capture(
    program: &Path,
    args: &[String],
    wait: Duration,
) -> Result<std::process::Output> {
    let mut command = Command::new(program);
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

async fn spawn_official_server(
    official: &Path,
    config: &Path,
    log_path: &Path,
    ready_needle: &str,
) -> Result<ChildGuard> {
    let log = fs::File::create(log_path)?;
    let stderr = log.try_clone()?;
    let child = Command::new(official)
        .args(["server", "-c", path_str(config)?, "--disable-update-check"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .spawn()
        .context("spawn official server")?;
    let mut guard = ChildGuard(child);
    wait_for_log(&mut guard, log_path, ready_needle, Duration::from_secs(15)).await?;
    Ok(guard)
}

async fn official_ping(official: &Path, config: &Path, target: SocketAddr) -> Result<()> {
    let out = run_capture(
        official,
        &[
            "ping".into(),
            "-c".into(),
            path_str(config)?.into(),
            target.to_string(),
            "--disable-update-check".into(),
        ],
        Duration::from_secs(20),
    )
    .await?;
    ensure!(
        out.status.success(),
        "official ping failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn official_chrome_client_rust_server() -> Result<()> {
    let name = "official_chrome_client_rust_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(45), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &["localhost"])?;
        let (addr, _server) = start_rust_server(&cert, &key, None).await?;

        for disable in [false, true] {
            let config = dir.path().join(format!("official-client-{disable}.yaml"));
            fs::write(
                &config,
                format!(
                    "server: {addr}\nauth: {}\ntls:\n  sni: localhost\n  insecure: true\nquic:\n  disableChromeParrot: {disable}\n",
                    yaml_quote(PASSWORD)
                ),
            )?;
            official_ping(&official, &config, echo.tcp)
                .await
                .with_context(|| format!("official client -> Rust server (disableChromeParrot={disable})"))?;
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn rust_chrome_client_official_server() -> Result<()> {
    let name = "rust_chrome_client_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(45), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &["localhost"])?;
        let port = reserve_udp_port()?;
        let config = dir.path().join("official-server.yaml");
        fs::write(
            &config,
            format!(
                "listen: 127.0.0.1:{port}\nauth:\n  type: password\n  password: {}\ntls:\n  cert: {}\n  key: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(path_str(&cert)?),
                yaml_quote(path_str(&key)?),
            ),
        )?;
        let log_path = dir.path().join("official-server.log");
        let _server = spawn_official_server(&official, &config, &log_path, "server up and running").await?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;

        for disable in [false, true] {
            let client =
                Client::new(client_config(addr, &cert, "localhost", String::new(), disable))
                    .await
                    .with_context(|| format!("Rust client -> official server (disableChromeParrot={disable})"))?;
            tcp_roundtrip(&client, echo.tcp, 64 * 1024).await?;
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn ech_chrome_parrot_rust_client_official_server() -> Result<()> {
    let name = "ech_chrome_parrot_rust_client_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(45), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let ech_key = dir.path().join("official-ech.pem");
        let out = run_capture(
            &official,
            &[
                "ech".into(),
                "--public-name".into(),
                PUBLIC_NAME.into(),
                "--output".into(),
                path_str(&ech_key)?.into(),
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
        let loaded = ech::load_keys(&ech_key)?;
        let list = ech::config_list_base64(&loaded.config_list);
        let port = reserve_udp_port()?;
        let config = dir.path().join("official-server-ech.yaml");
        fs::write(
            &config,
            format!(
                "listen: 127.0.0.1:{port}\nauth:\n  type: password\n  password: {}\ntls:\n  cert: {}\n  key: {}\nech:\n  keyPath: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(path_str(&cert)?),
                yaml_quote(path_str(&key)?),
                yaml_quote(path_str(&ech_key)?),
            ),
        )?;
        let log_path = dir.path().join("official-server-ech.log");
        let _server = spawn_official_server(&official, &config, &log_path, "server up and running").await?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;

        let client = Client::new(client_config(addr, &cert, INNER_NAME, list, false)).await?;
        tcp_roundtrip(&client, echo.tcp, 64 * 1024).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn ech_chrome_parrot_official_client_rust_server() -> Result<()> {
    let name = "ech_chrome_parrot_official_client_rust_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(45), async {
        let echo = start_echo().await?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert(dir.path(), &[INNER_NAME, PUBLIC_NAME])?;
        let (ech_key, list) = write_rust_ech_key(dir.path(), "ech.pem", 0)?;
        let (addr, _server) = start_rust_server(&cert, &key, Some(&ech_key)).await?;
        let config = dir.path().join("official-client-ech.yaml");
        fs::write(
            &config,
            format!(
                "server: {addr}\nauth: {}\ntls:\n  sni: {}\n  ca: {}\n  ech: {}\n",
                yaml_quote(PASSWORD),
                yaml_quote(INNER_NAME),
                yaml_quote(path_str(&cert)?),
                yaml_quote(&list),
            ),
        )?;
        official_ping(&official, &config, echo.tcp).await?;
        anyhow::Ok(())
    })
    .await?
}
