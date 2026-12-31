//! Optional, repeatable QUIC loss/delay experiment. Nothing changes system routing.
//!
//! Defaults reproduce the published 20/100/250 ms x 0/1/5% matrix with 1 MB per
//! direction at 8 Mbps. Tune the experiment with environment variables:
//! `NET_RTTS=250`, `NET_LOSSES=5`, `NET_LEN=4000000`, `NET_REPEATS=3`,
//! `NET_BW=1000000` (bytes/s per direction), `NET_BBR_PROFILE=conservative`
//! (profile configured on both ends; fixed-rate behaviour is unchanged) and
//! `NET_VERBOSE=1` (phase timings).
//!
//! `adaptive_bbr_profiles_over_lossy_links` runs the same relay in adaptive
//! mode (no fixed bandwidth) for each BBR profile, exercising the custom
//! profile-aware BBR controller; tune it with `NET_PROFILES`
//! (`standard,conservative,aggressive`, or `reno`), `NET_RTTS`, `NET_LOSSES`,
//! `NET_LEN`, `NET_REPEATS` and `NET_VERBOSE`.
//!
//! Besides throughput, each row reports the bytes/packets and drops observed in
//! the relay during the transfer, plus the server-reported upload duration
//! (matching the official `speedtest` upload figure). Short transfers at high
//! RTT are dominated by tail-loss recovery and small control-packet loss, which
//! the wire counters make visible.
use anyhow::{Context, Result, ensure};
use hysteria_r::{
    Client, Server,
    bbr::{Factory, Profile},
    config::{
        Auth, Bandwidth, ClientConfig, ClientTls, Congestion, CongestionConfig, ServerConfig,
        ServerTls,
    },
};
use std::{
    collections::VecDeque,
    fs,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::{Instant, sleep_until, timeout},
};

const CHUNK: usize = 64 * 1024;

#[derive(Default)]
struct RelayStats {
    down_packets: AtomicU64,
    down_bytes: AtomicU64,
    down_dropped: AtomicU64,
    down_dropped_bytes: AtomicU64,
    up_packets: AtomicU64,
    up_bytes: AtomicU64,
    up_dropped: AtomicU64,
    up_dropped_bytes: AtomicU64,
    queue_max: AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    down_packets: u64,
    down_bytes: u64,
    down_dropped: u64,
    down_dropped_bytes: u64,
    up_packets: u64,
    up_bytes: u64,
    up_dropped: u64,
    up_dropped_bytes: u64,
}

impl RelayStats {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            down_packets: self.down_packets.load(Ordering::Relaxed),
            down_bytes: self.down_bytes.load(Ordering::Relaxed),
            down_dropped: self.down_dropped.load(Ordering::Relaxed),
            down_dropped_bytes: self.down_dropped_bytes.load(Ordering::Relaxed),
            up_packets: self.up_packets.load(Ordering::Relaxed),
            up_bytes: self.up_bytes.load(Ordering::Relaxed),
            up_dropped: self.up_dropped.load(Ordering::Relaxed),
            up_dropped_bytes: self.up_dropped_bytes.load(Ordering::Relaxed),
        }
    }
}

impl std::ops::Sub for Snapshot {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self {
            down_packets: self.down_packets - rhs.down_packets,
            down_bytes: self.down_bytes - rhs.down_bytes,
            down_dropped: self.down_dropped - rhs.down_dropped,
            down_dropped_bytes: self.down_dropped_bytes - rhs.down_dropped_bytes,
            up_packets: self.up_packets - rhs.up_packets,
            up_bytes: self.up_bytes - rhs.up_bytes,
            up_dropped: self.up_dropped - rhs.up_dropped,
            up_dropped_bytes: self.up_dropped_bytes - rhs.up_dropped_bytes,
        }
    }
}

async fn relay(
    socket: UdpSocket,
    remote: SocketAddr,
    rtt: u64,
    loss: u8,
    stats: Arc<RelayStats>,
) -> Result<()> {
    let mut client = None;
    let mut queue = VecDeque::<(Instant, Vec<u8>, SocketAddr)>::new();
    let delay = Duration::from_micros(rtt * 500);
    let mut packet = [0; 65536];
    let mut rng = fastrand::Rng::with_seed(20261231);
    loop {
        let due = queue
            .front()
            .map(|x| x.0)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
        tokio::select! {
            biased;
            _=sleep_until(due),if !queue.is_empty()=>{
                let (_,data,to)=queue.pop_front().unwrap();
                socket.send_to(&data,to).await?;
            }
            msg=socket.recv_from(&mut packet)=>{
                let (n,from)=msg?;
                let (to, down) = if from==remote {
                    let Some(addr)=client else {continue;};
                    (addr, true)
                }else{
                    client.get_or_insert(from);
                    if client!=Some(from){continue;}
                    (remote, false)
                };
                let bytes = n as u64;
                if down {
                    stats.down_packets.fetch_add(1, Ordering::Relaxed);
                    stats.down_bytes.fetch_add(bytes, Ordering::Relaxed);
                } else {
                    stats.up_packets.fetch_add(1, Ordering::Relaxed);
                    stats.up_bytes.fetch_add(bytes, Ordering::Relaxed);
                }
                if rng.u8(0..100)>=loss{
                    // Adaptive runs can exceed 4096 in-flight packets at high
                    // RTT/throughput; keep a generous cap for both modes.
                    ensure!(queue.len()<16384,"emulator queue full");
                    let max = queue.len() as u64 + 1;
                    stats.queue_max.fetch_max(max, Ordering::Relaxed);
                    queue.push_back((Instant::now()+delay,packet[..n].to_vec(),to));
                } else if down {
                    stats.down_dropped.fetch_add(1, Ordering::Relaxed);
                    stats.down_dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
                } else {
                    stats.up_dropped.fetch_add(1, Ordering::Relaxed);
                    stats.up_dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Upload `len` bytes through the speed-test protocol and return both the
/// client-observed duration (matches `Client::speed_test`) and the duration
/// reported by the server (matches the official `speedtest` upload figure).
async fn upload_timed(client: &Client, len: u32) -> Result<(Duration, Duration)> {
    timeout(Duration::from_secs(120), async {
        let t0 = Instant::now();
        let mut tunnel = client.tcp("@SpeedTest:0").await?;
        let t1 = Instant::now();
        tunnel.write_u8(2).await?;
        tunnel.write_u32(len).await?;
        let t2 = Instant::now();
        ensure!(tunnel.read_u8().await? == 0, "speed test rejected");
        let n = tunnel.read_u16().await?;
        tunnel.read_exact(&mut vec![0; n as usize]).await?;
        let t3 = Instant::now();
        let now = Instant::now();
        let mut data = vec![0; CHUNK];
        fastrand::fill(&mut data);
        let mut left = len as usize;
        while left > 0 {
            let n = left.min(CHUNK);
            tunnel.write_all(&data[..n]).await?;
            left -= n;
        }
        let t4 = Instant::now();
        let server_ms = tunnel.read_u32().await?;
        ensure!(tunnel.read_u32().await? == len, "incomplete upload");
        let t5 = Instant::now();
        if std::env::var_os("NET_VERBOSE").is_some() {
            eprintln!(
                "[upload] open={:.3}s kind_len={:.3}s ack={:.3}s write={:.3}s summary={:.3}s",
                (t1 - t0).as_secs_f64(),
                (t2 - t1).as_secs_f64(),
                (t3 - t2).as_secs_f64(),
                (t4 - t3).as_secs_f64(),
                (t5 - t4).as_secs_f64(),
            );
        }
        // Match Client::speed_test: client-observed time includes the summary RTT.
        let client_elapsed = now.elapsed();
        Ok((client_elapsed, Duration::from_millis(u64::from(server_ms))))
    })
    .await?
}

fn env_list(name: &str, default: &[u64]) -> Vec<u64> {
    match std::env::var(name) {
        Ok(text) => text
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .collect(),
        Err(_) => default.to_vec(),
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(default)
}

#[tokio::test]
#[ignore = "loopback network experiment, ~1 minute"]
async fn fixed_rate_over_lossy_links() -> Result<()> {
    let rtts = env_list("NET_RTTS", &[20, 100, 250]);
    let losses = env_list("NET_LOSSES", &[0, 1, 5]);
    let len = env_u64("NET_LEN", 1_000_000) as u32;
    let repeats = env_u64("NET_REPEATS", 1).max(1);
    let bw = env_u64("NET_BW", 1_000_000);
    ensure!(len > 0, "NET_LEN must be positive");
    ensure!(bw >= 65536, "NET_BW must be at least 65536 bytes/s");

    let bbr_profile = std::env::var("NET_BBR_PROFILE").unwrap_or_else(|_| "standard".into());
    Profile::parse(&bbr_profile)?;
    let dir = tempfile::tempdir()?;
    let creds = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("test.crt");
    let key = dir.path().join("test.key");
    fs::write(&cert, creds.cert.pem())?;
    fs::write(&key, creds.signing_key.serialize_pem())?;
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:0".into(),
        speed_test: true,
        auth: Auth {
            kind: "password".into(),
            password: "experiment".into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key,
            ..Default::default()
        },
        congestion: CongestionConfig {
            kind: Congestion::Bbr,
            bbr_profile: bbr_profile.clone(),
        },
        ..Default::default()
    })
    .await?;
    let remote = server.local_addr()?;
    let task = tokio::spawn(server.run());
    println!(
        "len={len} bw={bw}B/s repeats={repeats} bbr_profile={bbr_profile}; added_rtt_ms loss_pct download_mbps upload_mbps upload_server_mbps wire_down_KiB wire_up_KiB pkt_down pkt_up drop_down drop_up repeat"
    );
    for &rtt in &rtts {
        for &loss in &losses {
            for repeat in 0..repeats {
                let stats = Arc::new(RelayStats::default());
                let socket = UdpSocket::bind("127.0.0.1:0").await?;
                let addr = socket.local_addr()?;
                let path = tokio::spawn(relay(socket, remote, rtt, loss as u8, stats.clone()));
                timeout(Duration::from_secs(120), async {
                    let trial_start = Instant::now();
                    let client = Client::new(ClientConfig {
                        server: addr.to_string(),
                        auth: "experiment".into(),
                        tls: ClientTls {
                            sni: "localhost".into(),
                            ca: Some(cert.clone()),
                            ..Default::default()
                        },
                        bandwidth: Bandwidth {
                            up: bw,
                            down: bw,
                            ..Default::default()
                        },
                        congestion: CongestionConfig {
                            kind: Congestion::Bbr,
                            bbr_profile: bbr_profile.clone(),
                        },
                        ..Default::default()
                    })
                    .await?;
                    let connected = trial_start.elapsed();
                    // Exclude handshake/authentication traffic from the wire counters.
                    let base = stats.snapshot();
                    let down = client.speed_test(false, len).await?;
                    let after_download = stats.snapshot() - base;
                    let download_at = trial_start.elapsed();
                    let (up, up_server) = upload_timed(&client, len).await?;
                    let upload_at = trial_start.elapsed();
                    let after_upload = stats.snapshot() - base - after_download;
                    if std::env::var_os("NET_VERBOSE").is_some() {
                        eprintln!(
                            "[timing] rtt={rtt} loss={loss} repeat={repeat} connect={:.3}s download={:.3}s (at {:.3}s) upload={:.3}s server={:.3}s (at {:.3}s) queue_max={}",
                            connected.as_secs_f64(),
                            down.as_secs_f64(),
                            download_at.as_secs_f64(),
                            up.as_secs_f64(),
                            up_server.as_secs_f64(),
                            upload_at.as_secs_f64(),
                            stats.queue_max.load(Ordering::Relaxed),
                        );
                    }
                    let download_mbps = 8. * f64::from(len) / down.as_secs_f64() / 1e6;
                    let upload_mbps = 8. * f64::from(len) / up.as_secs_f64() / 1e6;
                    let upload_server_mbps = 8. * f64::from(len) / up_server.as_secs_f64() / 1e6;
                    println!(
                        "{rtt} {loss} {download_mbps:.2} {upload_mbps:.2} {upload_server_mbps:.2} {:.0} {:.0} {} {} {} {} {repeat}",
                        after_download.down_bytes as f64 / 1024.,
                        after_upload.up_bytes as f64 / 1024.,
                        after_download.down_packets,
                        after_upload.up_packets,
                        after_download.down_dropped,
                        after_upload.up_dropped,
                    );
                    anyhow::Ok(())
                })
                .await
                .context("link trial timed out")??;
                path.abort();
            }
        }
    }
    task.abort();
    Ok(())
}

#[test]
fn bbr_profiles_select_distinct_controllers() -> Result<()> {
    use quinn::congestion::ControllerFactory as _;
    let now = std::time::Instant::now();
    let mut rates = Vec::new();
    for (text, profile, expected) in [
        ("standard", Profile::Standard, "standard"),
        ("conservative", Profile::Conservative, "conservative"),
        ("aggressive", Profile::Aggressive, "aggressive"),
    ] {
        assert_eq!(Profile::parse(text)?, profile);
        assert_eq!(profile.as_str(), expected);
        let controller = Arc::new(Factory::with_seed(profile, 1)).build(now, 1200);
        let metrics = controller.metrics();
        assert_eq!(metrics.congestion_window, 32 * 1200);
        rates.push(metrics.pacing_rate.context("missing pacing rate")?);
    }
    assert!(rates[1] < rates[0] && rates[0] < rates[2], "{rates:?}");
    assert_eq!(
        Profile::parse("turbo").unwrap_err().to_string(),
        "unsupported BBR profile \"turbo\""
    );
    Ok(())
}

#[test]
fn congestion_config_accepts_bbr_profile() -> Result<()> {
    let cfg: ClientConfig = serde_yaml_ng::from_str(
        "server: 127.0.0.1:443\nauth: x\ncongestion:\n  type: bbr\n  bbrProfile: aggressive\n",
    )?;
    assert!(matches!(cfg.congestion.kind, Congestion::Bbr));
    assert_eq!(cfg.congestion.bbr_profile, "aggressive");
    let cfg: ServerConfig = serde_yaml_ng::from_str(
        "listen: 127.0.0.1:0\nauth:\n  type: password\n  password: x\ncongestion:\n  type: reno\n  bbrProfile: ignored\n",
    )?;
    assert!(matches!(cfg.congestion.kind, Congestion::Reno));
    assert_eq!(cfg.congestion.bbr_profile, "ignored");
    Ok(())
}

fn parse_congestion_token(text: &str) -> Result<(Congestion, String)> {
    if text.eq_ignore_ascii_case("reno") {
        return Ok((Congestion::Reno, String::new()));
    }
    let profile = Profile::parse(text)?;
    Ok((Congestion::Bbr, profile.as_str().to_owned()))
}

#[tokio::test]
async fn bbr_profiles_validate_and_transfer_adaptively() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let creds = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("test.crt");
    let key = dir.path().join("test.key");
    fs::write(&cert, creds.cert.pem())?;
    fs::write(&key, creds.signing_key.serialize_pem())?;

    let server_config = |kind, profile: &str| ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: "experiment".into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key: key.clone(),
            ..Default::default()
        },
        congestion: CongestionConfig {
            kind,
            bbr_profile: profile.into(),
        },
        ..Default::default()
    };
    let client_config = |kind, profile: &str| ClientConfig {
        server: "127.0.0.1:443".into(),
        auth: "x".into(),
        lazy: true,
        congestion: CongestionConfig {
            kind,
            bbr_profile: profile.into(),
        },
        ..Default::default()
    };

    // Unknown BBR profiles are rejected on both sides with upstream's message.
    let error = Server::validate(&server_config(Congestion::Bbr, "turbo"))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("unsupported BBR profile \"turbo\""),
        "{error}"
    );
    let error = match Client::new(client_config(Congestion::Bbr, "turbo")).await {
        Ok(_) => panic!("invalid BBR profile was accepted by the client"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("unsupported BBR profile \"turbo\""),
        "{error}"
    );
    // Reno ignores the BBR profile, matching upstream normalization.
    Server::validate(&server_config(Congestion::Reno, "turbo"))?;
    Client::new(client_config(Congestion::Reno, "turbo")).await?;

    // Every profile (and Reno) completes an adaptive speed test in both
    // directions, exercising client and server controller factories.
    // Large enough that the millisecond-resolution server-side timing is nonzero
    // even on loopback.
    let len = 4_000_000u32;
    for (kind, profile) in [
        (Congestion::Bbr, "standard"),
        (Congestion::Bbr, "conservative"),
        (Congestion::Bbr, "aggressive"),
        (Congestion::Reno, ""),
    ] {
        let server = Server::bind(ServerConfig {
            speed_test: true,
            ..server_config(kind, profile)
        })
        .await?;
        let remote = server.local_addr()?;
        let task = tokio::spawn(server.run());
        let client = Client::new(ClientConfig {
            server: remote.to_string(),
            auth: "experiment".into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(cert.clone()),
                ..Default::default()
            },
            ..client_config(kind, profile)
        })
        .await?;
        timeout(Duration::from_secs(30), async {
            let down = client.speed_test(false, len).await?;
            let (up, up_server) = upload_timed(&client, len).await?;
            ensure!(
                down > Duration::ZERO && up > Duration::ZERO && up_server > Duration::ZERO,
                "zero transfer duration"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("adaptive transfer timed out")??;
        task.abort();
    }
    Ok(())
}

#[tokio::test]
#[ignore = "loopback adaptive BBR profile experiment, ~20 seconds"]
async fn adaptive_bbr_profiles_over_lossy_links() -> Result<()> {
    let profiles = match std::env::var("NET_PROFILES") {
        Ok(text) => text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        Err(_) => vec![
            "standard".into(),
            "conservative".into(),
            "aggressive".into(),
        ],
    };
    ensure!(!profiles.is_empty(), "NET_PROFILES is empty");
    let rtts = env_list("NET_RTTS", &[20, 100]);
    let losses = env_list("NET_LOSSES", &[0, 1]);
    let len = env_u64("NET_LEN", 1_000_000) as u32;
    let repeats = env_u64("NET_REPEATS", 1).max(1);
    ensure!(len > 0, "NET_LEN must be positive");

    let dir = tempfile::tempdir()?;
    let creds = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("test.crt");
    let key = dir.path().join("test.key");
    fs::write(&cert, creds.cert.pem())?;
    fs::write(&key, creds.signing_key.serialize_pem())?;
    println!(
        "len={len} repeats={repeats}; profile added_rtt_ms loss_pct download_mbps upload_mbps upload_server_mbps wire_down_KiB wire_up_KiB pkt_down pkt_up drop_down drop_up repeat"
    );
    for name in &profiles {
        let (kind, bbr_profile) = parse_congestion_token(name)?;
        let server = Server::bind(ServerConfig {
            listen: "127.0.0.1:0".into(),
            speed_test: true,
            auth: Auth {
                kind: "password".into(),
                password: "experiment".into(),
                ..Default::default()
            },
            tls: ServerTls {
                cert: cert.clone(),
                key: key.clone(),
                ..Default::default()
            },
            congestion: CongestionConfig {
                kind,
                bbr_profile: bbr_profile.clone(),
            },
            ..Default::default()
        })
        .await?;
        let remote = server.local_addr()?;
        let task = tokio::spawn(server.run());
        for &rtt in &rtts {
            for &loss in &losses {
                for repeat in 0..repeats {
                    let stats = Arc::new(RelayStats::default());
                    let socket = UdpSocket::bind("127.0.0.1:0").await?;
                    let addr = socket.local_addr()?;
                    let path = tokio::spawn(relay(socket, remote, rtt, loss as u8, stats.clone()));
                    timeout(Duration::from_secs(120), async {
                        let trial_start = Instant::now();
                        let client = Client::new(ClientConfig {
                            server: addr.to_string(),
                            auth: "experiment".into(),
                            tls: ClientTls {
                                sni: "localhost".into(),
                                ca: Some(cert.clone()),
                                ..Default::default()
                            },
                            congestion: CongestionConfig {
                                kind,
                                bbr_profile: bbr_profile.clone(),
                            },
                            ..Default::default()
                        })
                        .await?;
                        let connected = trial_start.elapsed();
                        let base = stats.snapshot();
                        let down = client.speed_test(false, len).await?;
                        let after_download = stats.snapshot() - base;
                        let download_at = trial_start.elapsed();
                        let (up, up_server) = upload_timed(&client, len).await?;
                        let upload_at = trial_start.elapsed();
                        let after_upload = stats.snapshot() - base - after_download;
                        if std::env::var_os("NET_VERBOSE").is_some() {
                            eprintln!(
                                "[adaptive] profile={name} rtt={rtt} loss={loss} repeat={repeat} connect={:.3}s download={:.3}s (at {:.3}s) upload={:.3}s server={:.3}s (at {:.3}s) queue_max={}",
                                connected.as_secs_f64(),
                                down.as_secs_f64(),
                                download_at.as_secs_f64(),
                                up.as_secs_f64(),
                                up_server.as_secs_f64(),
                                upload_at.as_secs_f64(),
                                stats.queue_max.load(Ordering::Relaxed),
                            );
                        }
                        let download_mbps = 8. * f64::from(len) / down.as_secs_f64() / 1e6;
                        let upload_mbps = 8. * f64::from(len) / up.as_secs_f64() / 1e6;
                        let upload_server_mbps = 8. * f64::from(len) / up_server.as_secs_f64() / 1e6;
                        println!(
                            "{name} {rtt} {loss} {download_mbps:.2} {upload_mbps:.2} {upload_server_mbps:.2} {:.0} {:.0} {} {} {} {} {repeat}",
                            after_download.down_bytes as f64 / 1024.,
                            after_upload.up_bytes as f64 / 1024.,
                            after_download.down_packets,
                            after_upload.up_packets,
                            after_download.down_dropped,
                            after_upload.up_dropped,
                        );
                        anyhow::Ok(())
                    })
                    .await
                    .context("adaptive link trial timed out")??;
                    path.abort();
                }
            }
        }
        task.abort();
    }
    Ok(())
}
