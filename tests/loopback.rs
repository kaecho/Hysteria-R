//! Two independently started Rust processes. No external services or fixtures.
use std::{fs, net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::timeout,
};

const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");
const SECRET: &str = "local-test-only";

struct Lab {
    dir: tempfile::TempDir,
    target: SocketAddr,
    server: SocketAddr,
    _server: Child,
}

/// Parse a log line in either the console or JSON format, returning the
/// message and the structured fields.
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

async fn start(cmd: Command, role: &str) -> Result<(Child, SocketAddr)> {
    start_expect(cmd, role, 1).await
}

/// Spawn a child and wait until it reports readiness. For servers this is
/// `server up and running`; for clients it waits for `listeners` listener
/// records (`SOCKS5 server listening`, `TCP forwarding listening`, ...).
async fn start_expect(
    mut cmd: Command,
    role: &str,
    listeners: usize,
) -> Result<(Child, SocketAddr)> {
    let mut child = cmd.kill_on_drop(true).stderr(Stdio::piped()).spawn()?;
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut found = Vec::new();
    let listen = loop {
        let line = lines.next_line().await?.context("child did not start")?;
        eprintln!("[{role}] {line}");
        let (msg, fields) = parse_log_line(&line);
        if role == "server" && msg == "server up and running" {
            break fields["listen"]
                .as_str()
                .context("no listen address")?
                .parse()?;
        }
        if role == "client" && msg.ends_with(" listening") {
            let addr = fields["addr"]
                .as_str()
                .context("listener without addr")?
                .parse::<SocketAddr>()?;
            found.push(addr);
            if found.len() >= listeners {
                break found[0];
            }
        }
    };
    let role = role.to_owned();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("[{role}] {line}");
        }
    });
    Ok((child, listen))
}

impl Lab {
    async fn new(target: SocketAddr, udp: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let credentials = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        fs::write(dir.path().join("cert.pem"), credentials.cert.pem())?;
        fs::write(
            dir.path().join("key.pem"),
            credentials.signing_key.serialize_pem(),
        )?;
        let mut cmd = Command::new(BIN);
        cmd.current_dir(dir.path())
            .env("HYSTERIA_AUTH", SECRET)
            .args([
                "server",
                "--listen",
                "127.0.0.1:0",
                "--cert",
                "cert.pem",
                "--key",
                "key.pem",
                "--target",
            ])
            .arg(target.to_string());
        if udp {
            cmd.arg("--udp");
        }
        let (child, server) = start(cmd, "server").await?;
        Ok(Self {
            dir,
            target,
            server,
            _server: child,
        })
    }

    fn client(&self, name: &str, target: SocketAddr) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(self.dir.path())
            .env("HYSTERIA_AUTH", SECRET)
            .args([
                "client",
                "--listen",
                "127.0.0.1:0",
                "--sni",
                name,
                "--ca",
                "cert.pem",
                "--server",
            ])
            .arg(self.server.to_string())
            .arg("--target")
            .arg(target.to_string())
            .kill_on_drop(true);
        cmd
    }
}

async fn tcp_round_trip(listener: &TcpListener, local: SocketAddr, marker: u8) -> Result<()> {
    let mut input = TcpStream::connect(local).await?;
    let (mut output, _) = listener.accept().await?;
    let payload = vec![marker; 65536];
    input.write_all(&payload).await?;
    input.shutdown().await?;
    let mut received = Vec::new();
    output.read_to_end(&mut received).await?;
    ensure!(received == payload, "corrupted TCP data");
    output.write_all(b"reply after FIN").await?;
    output.shutdown().await?;
    received.clear();
    input.read_to_end(&mut received).await?;
    ensure!(received == b"reply after FIN", "half-close lost the reply");
    Ok(())
}

#[tokio::test]
async fn tcp_and_fragmented_udp_share_a_quic_connection() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let udp = UdpSocket::bind(tcp.local_addr()?).await?;
        let lab = Lab::new(tcp.local_addr()?, true).await?;
        let mut client = lab.client("localhost", lab.target);
        client.arg("--udp");
        let (_client, local) = start_expect(client, "client", 2).await?;
        for marker in [1, 2] {
            tcp_round_trip(&tcp, local, marker).await?;
        }

        let mut peers = Vec::new();
        for size in [32, 3000] {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            socket.send_to(&data, local).await?;
            let mut buf = [0; 4096];
            let (len, remote) = udp.recv_from(&mut buf).await?;
            ensure!(buf[..len] == data);
            peers.push((socket, remote, data));
        }
        ensure!(peers[0].1 != peers[1].1, "UDP sessions share a source port");
        for (socket, remote, data) in peers.into_iter().rev() {
            udp.send_to(&data, remote).await?;
            let mut buf = [0; 4096];
            let (len, source) = socket.recv_from(&mut buf).await?;
            ensure!(source == local && buf[..len] == data);
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn rejected_credentials_name_and_udp_capability() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let lab = Lab::new(tcp.local_addr()?, false).await?;
        let bad = lab
            .client("localhost", lab.target)
            .env("HYSTERIA_AUTH", "wrong-secret")
            .output()
            .await?;
        ensure!(!bad.status.success());
        let message = String::from_utf8(bad.stderr)?;
        ensure!(
            message.contains("HTTP 404") && !message.contains("wrong-secret"),
            "{message}"
        );
        let bad = lab.client("wrong.invalid", lab.target).output().await?;
        ensure!(!bad.status.success());
        let message = String::from_utf8(bad.stderr)?;
        ensure!(message.to_lowercase().contains("cert"), "{message}");
        let bad = lab
            .client("localhost", lab.target)
            .arg("--udp")
            .output()
            .await?;
        ensure!(
            !bad.status.success()
                && String::from_utf8(bad.stderr)?.contains("UDP requested but unavailable")
        );

        // A rejected login must not poison the next valid connection. Give the
        // server a moment to finish tearing down the rejected connections, and
        // retry once on transient reset errors observed on loaded runners.
        let mut last_error = None;
        let mut ready = None;
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let mut valid = lab.client("localhost", lab.target);
            valid.args(["--congestion", "reno"]);
            match start_expect(valid, "client", 1).await {
                Ok(value) => {
                    ready = Some(value);
                    break;
                }
                Err(error) => {
                    let text = format!("{error:#}");
                    if !text.contains("reset") && !text.contains("closed") {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        let (_client, local) = ready.ok_or_else(|| last_error.unwrap())?;
        tcp_round_trip(&tcp, local, 3).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn server_rejects_disallowed_destination() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let allowed = TcpListener::bind("127.0.0.1:0").await?;
        let denied = TcpListener::bind("127.0.0.1:0").await?;
        let lab = Lab::new(allowed.local_addr()?, false).await?;
        let (_client, local) =
            start_expect(lab.client("localhost", denied.local_addr()?), "client", 1).await?;
        let mut socket = TcpStream::connect(local).await?;
        let mut byte = [0];
        tokio::select! {
            _ = denied.accept() => anyhow::bail!("connected to disallowed destination"),
            n = socket.read(&mut byte) => ensure!(n? == 0),
        }
        ensure!(
            timeout(Duration::from_millis(100), denied.accept())
                .await
                .is_err()
        );
        anyhow::Ok(())
    })
    .await?
}

fn fixture() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let c = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    fs::write(dir.path().join("cert.pem"), c.cert.pem())?;
    fs::write(dir.path().join("key.pem"), c.signing_key.serialize_pem())?;
    Ok(dir)
}

fn configured(dir: &tempfile::TempDir, role: &str) -> Command {
    let mut c = Command::new(BIN);
    c.current_dir(dir.path())
        .env_remove("HYSTERIA_AUTH")
        .args([role, "-c", &format!("{role}.yaml")])
        .kill_on_drop(true);
    c
}

#[tokio::test]
async fn profiles_multiple_users_dns_and_reconnect() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = fixture()?;
        let server_addr = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
        let target = TcpListener::bind("127.0.0.1:0").await?;
        fs::write(
            dir.path().join("server.yaml"),
            format!(
                "listen: {server_addr}
tls: {{cert: cert.pem, key: key.pem}}
auth:
  type: userpass
  userpass:
    ALICE: p:a
acl:
  inline:
    - direct(localhost, tcp/{})
    - reject(all)
",
                target.local_addr()?.port()
            ),
        )?;
        fs::write(
            dir.path().join("client.yaml"),
            format!(
                "server: hy2://alice:p%3Aa@{server_addr}/?sni=localhost
tls: {{ca: cert.pem}}
tcpForwarding:
  - listen: 127.0.0.1:0
    remote: localhost:{}
",
                target.local_addr()?.port()
            ),
        )?;
        let (mut server, _) = start(configured(&dir, "server"), "server").await?;
        let (_client, local) = start(configured(&dir, "client"), "client").await?;
        tcp_round_trip(&target, local, 3).await?;
        server.kill().await?;
        let (_server, _) = start(configured(&dir, "server"), "server").await?;
        // A server restart invalidates the old QUIC connection. A fresh local
        // connection retries the handshake without rebinding the listener.
        let mut probe = TcpStream::connect(local).await?;
        probe.write_all(b"probe").await?;
        let mut buf = [0; 8];
        tokio::select! {
            p=target.accept()=> { drop(p?); }
            _=probe.read(&mut buf)=>{}
        }
        tcp_round_trip(&target, local, 4).await?;
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn reject_unsupported_server_settings_without_exposing_password() -> Result<()> {
    let dir = fixture()?;
    fs::write(
        dir.path().join("server.yaml"),
        "tls: {cert: cert.pem, key: key.pem}\nauth: {type: password, password: topsecret}\nacl: {typo: topsecret}\n",
    )?;
    let output = timeout(Duration::from_secs(3), configured(&dir, "server").output()).await??;
    let err = String::from_utf8(output.stderr)?;
    ensure!(
        !output.status.success() && err.contains("typo") && !err.contains("topsecret"),
        "{err}"
    );
    Ok(())
}

#[tokio::test]
async fn server_and_client_with_multiple_udp_mappings() -> Result<()> {
    timeout(Duration::from_secs(10),async {
        let dir=fixture()?;
        let a=UdpSocket::bind("127.0.0.1:0").await?;
        let b=UdpSocket::bind("127.0.0.1:0").await?;
        let addr_a=UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
        let addr_b=UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
        fs::write(dir.path().join("server.yaml"),"listen: 127.0.0.1:0\ntls: {cert: cert.pem, key: key.pem}\nauth: {type: password, password: secret}\n")?;
        let (_srv,addr)=start(configured(&dir,"server"),"server").await?;
        fs::write(dir.path().join("client.yaml"),format!("server: {addr}
auth: secret
tls: {{ca: cert.pem, sni: localhost}}
udpForwarding:
  - {{listen: '{addr_a}', remote: '{}', timeout: 5s}}
  - {{listen: '{addr_b}', remote: '{}'}}
",a.local_addr()?,b.local_addr()?))?;
        let (_cli,_) = start_expect(configured(&dir,"client"),"client",2).await?;
        let peer=UdpSocket::bind("127.0.0.1:0").await?;
        peer.send_to(&[45;3000],addr_a).await?;
        peer.send_to(b"xyz",addr_b).await?;
        let mut buf=[0;4096];
        let (n,from)=a.recv_from(&mut buf).await?;
        ensure!(n==3000 && buf[..n]==[45;3000]);
        let (m,from_b)=b.recv_from(&mut buf).await?;
        ensure!(&buf[..m]==b"xyz");
        b.send_to(b"B",from_b).await?;
        let (n,remote)=peer.recv_from(&mut buf).await?;
        ensure!(&buf[..n]==b"B" && remote==addr_b);
        a.send_to(b"A",from).await?;
        let (n,remote)=peer.recv_from(&mut buf).await?;
        ensure!(&buf[..n]==b"A" && remote==addr_a);
        anyhow::Ok(())
    }).await?
}

#[tokio::test]
async fn traffic_api_and_speedtest() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = fixture()?;
        let api = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        fs::write(
            dir.path().join("server.yaml"),
            format!(
                "listen: 127.0.0.1:0
tls: {{cert: cert.pem, key: key.pem}}
auth: {{type: password, password: secret}}
speedTest: true
trafficStats: {{listen: '{api}', secret: stats-token}}
"
            ),
        )?;
        let (_srv, addr) = start(configured(&dir, "server"), "server").await?;
        fs::write(
            dir.path().join("client.yaml"),
            format!(
                "server: {addr}
auth: secret
tls: {{ca: cert.pem, sni: localhost}}
fastOpen: true
tcpForwarding:
  - {{listen: '127.0.0.1:0', remote: '{}'}}
",
                tcp.local_addr()?
            ),
        )?;
        let (_cli, local) = start(configured(&dir, "client"), "client").await?;
        tcp_round_trip(&tcp, local, 4).await?;
        let http = reqwest::Client::builder().no_proxy().build()?;
        let get = |path: &str| {
            http.get(format!("http://{api}/{path}"))
                .header("Authorization", "stats-token")
        };
        ensure!(
            http.get(format!("http://{api}/traffic"))
                .send()
                .await?
                .status()
                == 401
        );
        let online: serde_json::Value = get("online").send().await?.json().await?;
        ensure!(online["user"] == 1);
        let data: serde_json::Value = get("traffic?clear=1").send().await?.json().await?;
        ensure!(
            data["user"]["tx"] == 65536 && data["user"]["rx"] == 15,
            "{data}"
        );
        let speed = Command::new(BIN)
            .current_dir(dir.path())
            .args(["speedtest", "-c", "client.yaml", "--bytes", "16384"])
            .kill_on_drop(true)
            .output()
            .await?;
        ensure!(
            speed.status.success(),
            "{}",
            String::from_utf8_lossy(&speed.stderr)
        );
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn salamander_and_certificate_pin() -> Result<()> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use sha2::{Digest, Sha256};
    timeout(Duration::from_secs(12),async{
        let dir=fixture()?;
        let cert=CertificateDer::from_pem_file(dir.path().join("cert.pem"))?;
        let pin=format!("{:x}",Sha256::digest(cert.as_ref()));
        let tcp=TcpListener::bind("127.0.0.1:0").await?;
        fs::write(dir.path().join("server.yaml"),"listen: 127.0.0.1:0
tls: {cert: cert.pem, key: key.pem}
auth: {type: password, password: secret}
obfs: {type: salamander, salamander: {password: salt-pass}}
")?;
        let (_srv,srv)=start(configured(&dir,"server"),"server").await?;
        let settings=|fingerprint:&str|format!("server: 'hy2://secret@{srv}/?obfs=salamander&obfs-password=salt-pass&sni=localhost&pinSHA256={fingerprint}'
tls: {{ca: cert.pem}}
tcpForwarding:
  - {{listen: '127.0.0.1:0', remote: '{}'}}
",tcp.local_addr().unwrap());
        fs::write(dir.path().join("client.yaml"),settings(&"00".repeat(32)))?;
        let bad=configured(&dir,"client").output().await?;
        ensure!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains("pin mismatch"));
        fs::write(dir.path().join("client.yaml"),settings(&pin))?;
        let (_cli,local)=start(configured(&dir,"client"),"client").await?;
        tcp_round_trip(&tcp,local,6).await?;
        anyhow::Ok(())
    }).await?
}

#[tokio::test]
async fn negotiated_limits_apply_in_both_directions() -> Result<()> {
    timeout(Duration::from_secs(12), async {
        let dir = fixture()?;
        fs::write(
            dir.path().join("server.yaml"),
            "listen: 127.0.0.1:0
tls: {cert: cert.pem, key: key.pem}
auth: {type: password, password: secret}
speedTest: true
bandwidth: {up: 1 mbps, down: 125000}
",
        )?;
        let (_srv, addr) = start(configured(&dir, "server"), "server").await?;
        fs::write(
            dir.path().join("client.yaml"),
            format!(
                "server: {addr}
auth: secret
tls: {{ca: cert.pem, sni: localhost}}
bandwidth: {{up: 8 Mbps, down: 8 Mbps, disableLossCompensation: true}}
"
            ),
        )?;
        let speed = Command::new(BIN)
            .current_dir(dir.path())
            .args(["speedtest", "-c", "client.yaml", "--data-size", "131072"])
            .kill_on_drop(true)
            .output()
            .await?;
        ensure!(
            speed.status.success(),
            "{}",
            String::from_utf8_lossy(&speed.stderr)
        );
        let text = String::from_utf8(speed.stdout)?;
        ensure!(text.lines().count() == 2);
        for line in text.lines() {
            let rate: f64 = line.split_whitespace().nth(1).unwrap().parse()?;
            ensure!(rate > 0.65 && rate < 1.4, "unexpected rate {line}");
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn traffic_stats_always_requires_management_credentials() -> Result<()> {
    let dir = fixture()?;
    fs::write(
        dir.path().join("server.yaml"),
        "listen: 127.0.0.1:0
tls: {cert: cert.pem, key: key.pem}
auth: {type: password, password: user}
trafficStats: {listen: '127.0.0.1:0'}
",
    )?;
    let res = Command::new(BIN)
        .current_dir(dir.path())
        .args(["check", "--server", "-c", "server.yaml"])
        .output()
        .await?;
    ensure!(!res.status.success() && String::from_utf8_lossy(&res.stderr).contains("secret"));
    Ok(())
}

#[tokio::test]
async fn udp_download_keeps_the_association_alive() -> Result<()> {
    timeout(Duration::from_secs(6), async {
        let dir = fixture()?;
        let remote = UdpSocket::bind("127.0.0.1:0").await?;
        fs::write(
            dir.path().join("server.yaml"),
            "listen: 127.0.0.1:0
tls: {cert: cert.pem, key: key.pem}
auth: {type: password, password: user}
udpIdleTimeout: 2s
",
        )?;
        let (_server, addr) = start(configured(&dir, "server"), "server").await?;
        let client = hysteria_r::Client::new(hysteria_r::config::ClientConfig {
            server: addr.to_string(),
            auth: "user".into(),
            tls: hysteria_r::config::ClientTls {
                sni: "localhost".into(),
                ca: Some(dir.path().join("cert.pem")),
                ..Default::default()
            },
            ..Default::default()
        })
        .await?;
        let mut association = client.udp().await?;
        association
            .send(&remote.local_addr()?.to_string(), b"start")
            .await?;
        let (_, peer) = remote.recv_from(&mut [0; 10]).await?;
        for i in 1..=3 {
            tokio::time::sleep(Duration::from_millis(775)).await;
            remote.send_to(&[i], peer).await?;
            let (_, data) = timeout(Duration::from_secs(1), association.recv()).await??;
            ensure!(data[..] == [i]);
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn cancelled_tunnels_release_silent_targets() -> Result<()> {
    timeout(Duration::from_secs(6), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let lab = Lab::new(tcp.local_addr()?, false).await?;
        let client = rust_client(&lab).await?;
        let mut targets = Vec::new();
        for _ in 0..140 {
            let tunnel = client.tcp(&lab.target.to_string()).await?;
            targets.push(tcp.accept().await?.0);
            drop(tunnel);
        }
        anyhow::Ok(())
    })
    .await?
}

async fn rust_client(lab: &Lab) -> Result<hysteria_r::Client> {
    hysteria_r::Client::new(hysteria_r::config::ClientConfig {
        server: lab.server.to_string(),
        auth: SECRET.into(),
        tls: hysteria_r::config::ClientTls {
            sni: "localhost".into(),
            ca: Some(lab.dir.path().join("cert.pem")),
            ..Default::default()
        },
        ..Default::default()
    })
    .await
}

#[tokio::test]
async fn dropping_reader_does_not_truncate_upload() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let lab = Lab::new(tcp.local_addr()?, false).await?;
        let client = rust_client(&lab).await?;
        let mut stream = client.tcp(&lab.target.to_string()).await?;
        let (mut remote, _) = tcp.accept().await?;
        let data = vec![42; 5 * 1024 * 1024];
        stream.write_all(&data).await?;
        stream.shutdown().await?;
        drop(stream);
        // Let STOP_SENDING arrive while the origin has not started reading.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut buf = Vec::new();
        remote.read_to_end(&mut buf).await?;
        ensure!(buf == data, "upload truncated to {} bytes", buf.len());
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn timeout_on_a_queued_stream_does_not_stop_existing_tunnels() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let lab = Lab::new(tcp.local_addr()?, false).await?;
        let client = rust_client(&lab).await?;
        let mut pairs = Vec::new();
        for _ in 0..128 {
            let stream = client.tcp(&lab.target.to_string()).await?;
            pairs.push((stream, tcp.accept().await?.0));
        }
        let extra = client.tcp(&lab.target.to_string()).await;
        ensure!(matches!(extra,Err(e) if e.to_string().contains("timeout")));
        let (mut stream, mut remote) = pairs.pop().unwrap();
        stream.write_all(b"live").await?;
        let mut buf = [0; 4];
        remote.read_exact(&mut buf).await?;
        ensure!(&buf == b"live");
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn mutual_tls_requires_an_accepted_client_certificate() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let dir = fixture()?;
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        fs::write(dir.path().join("client.crt"), identity.cert.pem())?;
        fs::write(
            dir.path().join("client.key"),
            identity.signing_key.serialize_pem(),
        )?;
        fs::write(
            dir.path().join("server.yaml"),
            "listen: 127.0.0.1:0
tls: {cert: cert.pem, key: key.pem, clientCA: client.crt}
auth: {type: password, password: user}
",
        )?;
        let (_srv, srv) = start(configured(&dir, "server"), "server").await?;
        let mut cfg = hysteria_r::config::ClientConfig {
            server: srv.to_string(),
            auth: "user".into(),
            tls: hysteria_r::config::ClientTls {
                sni: "localhost".into(),
                ca: Some(dir.path().join("cert.pem")),
                ..Default::default()
            },
            ..Default::default()
        };
        ensure!(hysteria_r::Client::new(cfg.clone()).await.is_err());
        cfg.tls.client_certificate = Some(dir.path().join("client.crt"));
        cfg.tls.client_key = Some(dir.path().join("client.key"));
        let _client = hysteria_r::Client::new(cfg).await?;
        anyhow::Ok(())
    })
    .await?
}
