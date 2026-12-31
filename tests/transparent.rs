//! End-to-end tests for the Linux transparent proxy listeners.
//!
//! Each test re-executes itself in a fresh user + network namespace
//! (`unshare -Urn`), creates a veth pair and a second netns for the client
//! side, and configures iptables rules only inside that private namespace.
//! Nothing on the host is touched. When unprivileged user namespaces or the
//! required netfilter targets are unavailable, the tests skip themselves.
#![cfg(target_os = "linux")]

use std::{
    fs,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use hysteria_r::{
    Client, Server,
    config::{
        Acl, Auth, ClientConfig, ClientTls, ServerConfig, ServerTls, TcpRedirect, TcpTProxy,
        UdpTProxy,
    },
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

const CHILD_ENV: &str = "HYSTERIA_TRANSPARENT_NETNS_CHILD";
const HELPER_MODE: &str = "HYSTERIA_TRANSPARENT_HELPER_MODE";
const HELPER_TARGET: &str = "HYSTERIA_TRANSPARENT_HELPER_TARGET";
const HELPER_PAYLOAD: &str = "HYSTERIA_TRANSPARENT_HELPER_PAYLOAD";

const SECRET: &str = "transparent-test";
const TARGET_PORT: u16 = 18080;
const TARGET: &str = "198.51.100.10:18080";
const TARGET_IP: &str = "198.51.100.10";

type ClientTask = JoinHandle<Result<()>>;

// ---------------------------------------------------------------------------
// Client helper: runs inside the client network namespace.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "helper executed inside the client network namespace"]
fn netns_client_helper() {
    let mode = std::env::var(HELPER_MODE).expect("helper mode");
    let target: SocketAddr = std::env::var(HELPER_TARGET)
        .expect("helper target")
        .parse()
        .expect("valid helper target");
    let payload = std::env::var(HELPER_PAYLOAD)
        .expect("helper payload")
        .into_bytes();
    match mode.as_str() {
        "tcp" => {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match StdTcpStream::connect_timeout(&target, Duration::from_millis(500)) {
                    Ok(stream) => break stream,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => panic!("connect {target}: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set read timeout");
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .expect("set write timeout");
            stream.write_all(&payload).expect("write payload");
            stream.shutdown(Shutdown::Write).expect("half close");
            let mut received = Vec::new();
            stream.read_to_end(&mut received).expect("read echo");
            assert_eq!(received, payload, "TCP echo mismatch");
        }
        "udp" => {
            let bind = if target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = StdUdpSocket::bind(bind).expect("bind udp client");
            socket.connect(target).expect("connect udp client");
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("set udp read timeout");
            let mut buf = [0u8; 65536];
            for index in 0..2 {
                let message = format!("{}-{index}", String::from_utf8_lossy(&payload));
                let mut expected = b"echo:".to_vec();
                expected.extend_from_slice(message.as_bytes());
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut sent_at = Instant::now() - Duration::from_secs(1);
                loop {
                    if sent_at.elapsed() >= Duration::from_millis(500) {
                        socket.send(message.as_bytes()).expect("send udp");
                        sent_at = Instant::now();
                    }
                    match socket.recv(&mut buf) {
                        Ok(n) if &buf[..n] == expected.as_slice() => break,
                        // A retry may have produced a duplicate echo for an
                        // earlier datagram; keep waiting for the right one.
                        Ok(_) => continue,
                        Err(_) if Instant::now() < deadline => continue,
                        Err(e) => panic!("recv udp: {e}"),
                    }
                }
            }
        }
        other => panic!("unknown helper mode: {other}"),
    }
}

// ---------------------------------------------------------------------------
// Netns and command helpers (run in the test process, inside the outer netns).
// ---------------------------------------------------------------------------

fn in_child_netns() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
}

fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {program} {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_nsenter(pid: &str, args: &[&str]) -> Result<String> {
    let output = Command::new("nsenter")
        .args(["-t", pid, "-n", "--"])
        .args(args)
        .output()
        .context("running nsenter")?;
    if !output.status.success() {
        bail!(
            "nsenter {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn link_mac(link: &str) -> Result<String> {
    let output = run_command("ip", &["-o", "link", "show", link])?;
    let (_, rest) = output
        .split_once("link/ether ")
        .context("link/ether missing from ip output")?;
    Ok(rest
        .split_whitespace()
        .next()
        .context("empty link address")?
        .to_owned())
}

fn move_to_netns(link: &str, pid: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let output = Command::new("ip")
            .args(["link", "set", link, "netns", pid])
            .output()
            .context("moving link to netns")?;
        if output.status.success() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "moving {link} to netns {pid} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Private network namespace pair: `veth0` lives here, `veth1` is moved into
/// a child netns that acts as the external client. Dropping the guard removes
/// iptables rules, routing state, the veth pair and the child process.
struct Netns {
    child: Option<Child>,
    veth: bool,
    cleanup: Vec<Vec<String>>,
}

impl Netns {
    fn setup(ipv6: bool) -> Result<Self> {
        let mut guard = Self {
            child: None,
            veth: false,
            cleanup: Vec::new(),
        };
        let child = Command::new("unshare")
            .args(["-n", "sleep", "300"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("starting client network namespace")?;
        let pid = child.id().to_string();
        guard.child = Some(child);

        run_command("ip", &["link", "set", "lo", "up"])?;
        run_command(
            "ip",
            &[
                "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
            ],
        )?;
        guard.veth = true;
        run_command("ip", &["addr", "add", "10.0.0.2/24", "dev", "veth0"])?;
        if ipv6 {
            run_command(
                "ip",
                &["-6", "addr", "add", "fd00::2/64", "dev", "veth0", "nodad"],
            )?;
        }
        run_command("ip", &["link", "set", "veth0", "up"])?;
        move_to_netns("veth1", &pid)?;
        let mac = link_mac("veth0")?;
        let mut script = format!(
            "ip link set lo up && ip link set veth1 up \
             && ip addr add 10.0.0.1/24 dev veth1 \
             && ip route add 198.51.100.0/24 dev veth1 \
             && ip neigh add 198.51.100.10 lladdr {mac} nud permanent dev veth1"
        );
        if ipv6 {
            script.push_str(&format!(
                " && ip -6 addr add fd00::1/64 dev veth1 nodad \
                 && ip -6 route add 2001:db8::/64 dev veth1 \
                 && ip -6 neigh add 2001:db8::10 lladdr {mac} nud permanent dev veth1"
            ));
        }
        run_nsenter(&pid, &["sh", "-c", &script])?;
        Ok(guard)
    }

    fn pid(&self) -> Result<String> {
        Ok(self
            .child
            .as_ref()
            .context("client network namespace")?
            .id()
            .to_string())
    }

    fn add_policy_routing(&mut self) -> Result<()> {
        run_command("ip", &["rule", "add", "fwmark", "1", "lookup", "100"])?;
        self.cleanup.push(vec![
            "ip".into(),
            "rule".into(),
            "del".into(),
            "fwmark".into(),
            "1".into(),
            "lookup".into(),
            "100".into(),
        ]);
        run_command(
            "ip",
            &[
                "route",
                "add",
                "local",
                "0.0.0.0/0",
                "dev",
                "lo",
                "table",
                "100",
            ],
        )?;
        self.cleanup.push(vec![
            "ip".into(),
            "route".into(),
            "del".into(),
            "local".into(),
            "0.0.0.0/0".into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
            "100".into(),
        ]);
        Ok(())
    }

    fn add_policy_routing_v6(&mut self) -> Result<()> {
        run_command("ip", &["-6", "rule", "add", "fwmark", "1", "lookup", "100"])?;
        self.cleanup.push(vec![
            "ip".into(),
            "-6".into(),
            "rule".into(),
            "del".into(),
            "fwmark".into(),
            "1".into(),
            "lookup".into(),
            "100".into(),
        ]);
        run_command(
            "ip",
            &[
                "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "100",
            ],
        )?;
        self.cleanup.push(vec![
            "ip".into(),
            "-6".into(),
            "route".into(),
            "del".into(),
            "local".into(),
            "::/0".into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
            "100".into(),
        ]);
        Ok(())
    }

    fn add_iptables_rule(&mut self, program: &str, table: &str, args: &[&str]) -> Result<()> {
        let mut add: Vec<String> =
            vec!["-t".into(), table.into(), "-A".into(), "PREROUTING".into()];
        add.extend(args.iter().map(|arg| (*arg).to_owned()));
        let add_refs: Vec<&str> = add.iter().map(String::as_str).collect();
        run_command(program, &add_refs)?;
        let mut delete = add;
        delete[2] = "-D".into();
        delete.insert(0, program.to_owned());
        self.cleanup.push(delete);
        Ok(())
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        for command in self.cleanup.drain(..) {
            if let Some((program, args)) = command.split_first() {
                let _ = Command::new(program)
                    .args(args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        if self.veth {
            let _ = Command::new("ip")
                .args(["link", "del", "veth0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn tools_available() -> bool {
    ["unshare", "nsenter", "ip", "iptables"]
        .iter()
        .all(|program| {
            Command::new(program)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
        })
}

fn can_run_netns_tests() -> bool {
    // Probe the same primitives the tests need: user+network namespace,
    // veth creation, and the TPROXY/REDIRECT netfilter targets.
    let script = "ip link set lo up \
        && ip link add v0 type veth peer name v1 \
        && ip link del v0 \
        && iptables -t mangle -A PREROUTING -p tcp -j TPROXY --on-port 1 \
        && iptables -t mangle -F PREROUTING \
        && iptables -t nat -A PREROUTING -p tcp -j REDIRECT --to-ports 1 \
        && iptables -t nat -F PREROUTING";
    Command::new("unshare")
        .args(["-Urn", "--", "sh", "-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn netns_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| tools_available() && can_run_netns_tests())
}

fn can_run_netns_tests_v6() -> bool {
    let script = "ip link set lo up \
        && ip link add v0 type veth peer name v1 \
        && ip -6 addr add fd00::2/64 dev v0 nodad \
        && ip link del v0 \
        && ip6tables -t mangle -A PREROUTING -p tcp -j TPROXY --on-port 1 \
        && ip6tables -t mangle -F PREROUTING \
        && ip6tables -t nat -A PREROUTING -p tcp -j REDIRECT --to-ports 1 \
        && ip6tables -t nat -F PREROUTING";
    Command::new("unshare")
        .args(["-Urn", "--", "sh", "-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn netns_available_v6() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        netns_available()
            && Command::new("ip6tables")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
            && can_run_netns_tests_v6()
    })
}

/// Run the current test in a fresh user + network namespace.
fn run_in_netns(test_name: &str, available: fn() -> bool) -> Result<()> {
    if !available() {
        eprintln!(
            "skipping {test_name}: unprivileged user/network namespaces or netfilter targets unavailable"
        );
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let output = Command::new("unshare")
        .args(["-Urn", "--"])
        .arg(&exe)
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .output()
        .context("running test inside user/network namespace")?;
    if output.status.success() {
        return Ok(());
    }
    bail!(
        "netns test {test_name} failed ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// In-process lab: target echo servers, Hysteria server and client.
// ---------------------------------------------------------------------------

async fn start_echo_servers(tcp: bool, udp: bool) -> Result<()> {
    if tcp {
        let listener = TcpListener::bind(("127.0.0.1", TARGET_PORT)).await?;
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    let _ = writer.shutdown().await;
                });
            }
        });
    }
    if udp {
        let socket = UdpSocket::bind(("127.0.0.1", TARGET_PORT)).await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            loop {
                let (n, from) = match socket.recv_from(&mut buf).await {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = socket.send_to(&reply, from).await;
            }
        });
    }
    Ok(())
}

async fn start_server(dir: &Path) -> Result<(SocketAddr, PathBuf)> {
    let credentials = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    fs::write(&cert, credentials.cert.pem())?;
    fs::write(&key, credentials.signing_key.serialize_pem())?;
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:0".into(),
        auth: Auth {
            kind: "password".into(),
            password: SECRET.into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key,
            ..Default::default()
        },
        // The client sees the original destination (198.51.100.10:18080);
        // the server rewrites it to the local echo server on the same port.
        acl: Acl {
            inline: vec![
                "direct(*, tcp/*, 127.0.0.1)".into(),
                "direct(*, udp/*, 127.0.0.1)".into(),
            ],
            ..Default::default()
        },
        ..Default::default()
    })
    .await?;
    let addr = server.local_addr()?;
    tokio::spawn(async move {
        if let Err(e) = server.run().await {
            eprintln!("test server ended: {e}");
        }
    });
    Ok((addr, cert))
}

async fn start_client(
    server: SocketAddr,
    ca: PathBuf,
    configure: impl FnOnce(&mut ClientConfig),
) -> Result<ClientTask> {
    let mut cfg = ClientConfig {
        server: server.to_string(),
        auth: SECRET.into(),
        tls: ClientTls {
            sni: "localhost".into(),
            ca: Some(ca),
            ..Default::default()
        },
        ..Default::default()
    };
    configure(&mut cfg);
    let client = Client::new(cfg).await?;
    Ok(tokio::spawn(async move { client.run().await }))
}

fn is_listening(port: u16, tcp: bool) -> bool {
    let paths: [&str; 2] = if tcp {
        ["/proc/net/tcp", "/proc/net/tcp6"]
    } else {
        ["/proc/net/udp", "/proc/net/udp6"]
    };
    let needle = format!(":{port:04X}");
    let want_state = if tcp { "0A" } else { "07" };
    paths.iter().any(|path| {
        let Ok(contents) = fs::read_to_string(path) else {
            return false;
        };
        contents.lines().skip(1).any(|line| {
            let mut fields = line.split_whitespace();
            let _slot = fields.next();
            let Some(local) = fields.next() else {
                return false;
            };
            let _remote = fields.next();
            let Some(state) = fields.next() else {
                return false;
            };
            local.ends_with(&needle) && state == want_state
        })
    })
}

async fn wait_ready(handle: ClientTask, port: u16, tcp: bool) -> Result<ClientTask> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if is_listening(port, tcp) {
            return Ok(handle);
        }
        if handle.is_finished() {
            return Err(match handle.await {
                Ok(Err(e)) => e.context("client run failed"),
                Ok(Ok(())) => anyhow!("client run exited before binding {port}"),
                Err(e) => anyhow!("client task failed: {e}"),
            });
        }
        if Instant::now() >= deadline {
            bail!(
                "{port}/{} was not bound by the client",
                if tcp { "tcp" } else { "udp" }
            );
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn run_client_helper(netns: &Netns, mode: &str, target: SocketAddr, payload: &str) -> Result<()> {
    let pid = netns.pid()?;
    let exe = std::env::current_exe()?;
    let output = Command::new("nsenter")
        .args(["-t", &pid, "-n", "--"])
        .arg(&exe)
        .args(["--ignored", "--exact", "netns_client_helper", "--nocapture"])
        .env(HELPER_MODE, mode)
        .env(HELPER_TARGET, target.to_string())
        .env(HELPER_PAYLOAD, payload)
        .output()
        .context("running client helper")?;
    if !output.status.success() {
        bail!(
            "client helper failed ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Test cases.
// ---------------------------------------------------------------------------

async fn tcp_tproxy_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    netns.add_policy_routing()?;
    let port = TARGET_PORT.to_string();
    netns.add_iptables_rule(
        "iptables",
        "mangle",
        &[
            "-i",
            "veth0",
            "-p",
            "tcp",
            "--dport",
            &port,
            "-j",
            "TPROXY",
            "--on-port",
            "15001",
            "--tproxy-mark",
            "1",
        ],
    )?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: ":15001".into(),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    let payload = "tcp-tproxy-payload-".repeat(256);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    handle.abort();
    Ok(())
}

async fn udp_tproxy_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    start_echo_servers(false, true).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    netns.add_policy_routing()?;
    let port = TARGET_PORT.to_string();
    netns.add_iptables_rule(
        "iptables",
        "mangle",
        &[
            "-i",
            "veth0",
            "-p",
            "udp",
            "--dport",
            &port,
            "-j",
            "TPROXY",
            "--on-port",
            "15003",
            "--tproxy-mark",
            "1",
        ],
    )?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15003, false).await?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "udp-tproxy")?;
    handle.abort();
    Ok(())
}

async fn tcp_redirect_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    let port = TARGET_PORT.to_string();
    netns.add_iptables_rule(
        "iptables",
        "nat",
        &[
            "-i",
            "veth0",
            "-p",
            "tcp",
            "-d",
            TARGET_IP,
            "--dport",
            &port,
            "-j",
            "REDIRECT",
            "--to-ports",
            "15002",
        ],
    )?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_redirect = Some(TcpRedirect {
            listen: ":15002".into(),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15002, true).await?;
    let payload = "tcp-redirect-payload-".repeat(256);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    handle.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// IPv6 cases.
// ---------------------------------------------------------------------------

const TARGET_V6: &str = "[2001:db8::10]:18080";
const TARGET_IP_V6: &str = "2001:db8::10";

async fn tcp_tproxy_ipv6_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    netns.add_policy_routing()?;
    netns.add_policy_routing_v6()?;
    let port = TARGET_PORT.to_string();
    for program in ["iptables", "ip6tables"] {
        netns.add_iptables_rule(
            program,
            "mangle",
            &[
                "-i",
                "veth0",
                "-p",
                "tcp",
                "--dport",
                &port,
                "-j",
                "TPROXY",
                "--on-port",
                "15001",
                "--tproxy-mark",
                "1",
            ],
        )?;
    }
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: "[::]:15001".into(),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    let payload = "tcp-tproxy-ipv6-payload-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET_V6.parse()?, &payload)?;
    // The same dual-stack listener must also accept IPv4-mapped traffic.
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    handle.abort();
    Ok(())
}

async fn udp_tproxy_ipv6_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    start_echo_servers(false, true).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    netns.add_policy_routing_v6()?;
    let port = TARGET_PORT.to_string();
    netns.add_iptables_rule(
        "ip6tables",
        "mangle",
        &[
            "-i",
            "veth0",
            "-p",
            "udp",
            "--dport",
            &port,
            "-j",
            "TPROXY",
            "--on-port",
            "15003",
            "--tproxy-mark",
            "1",
        ],
    )?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: "[::]:15003".into(),
            timeout: Some("10s".into()),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15003, false).await?;
    run_client_helper(&netns, "udp", TARGET_V6.parse()?, "udp-tproxy-v6")?;
    handle.abort();
    Ok(())
}

async fn tcp_redirect_ipv6_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert) = start_server(dir.path()).await?;
    let port = TARGET_PORT.to_string();
    for (program, target) in [("iptables", TARGET_IP), ("ip6tables", TARGET_IP_V6)] {
        netns.add_iptables_rule(
            program,
            "nat",
            &[
                "-i",
                "veth0",
                "-p",
                "tcp",
                "-d",
                target,
                "--dport",
                &port,
                "-j",
                "REDIRECT",
                "--to-ports",
                "15002",
            ],
        )?;
    }
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_redirect = Some(TcpRedirect {
            listen: "[::]:15002".into(),
        });
    })
    .await?;
    let handle = wait_ready(handle, 15002, true).await?;
    let payload = "tcp-redirect-ipv6-payload-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET_V6.parse()?, &payload)?;
    // The same dual-stack listener must also handle IPv4-mapped connections.
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    handle.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// Test entry points.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tproxy_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_tproxy_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), tcp_tproxy_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tproxy_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("udp_tproxy_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), udp_tproxy_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_redirect_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_redirect_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), tcp_redirect_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tproxy_ipv6_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_tproxy_ipv6_end_to_end", netns_available_v6);
    }
    timeout(Duration::from_secs(30), tcp_tproxy_ipv6_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tproxy_ipv6_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("udp_tproxy_ipv6_end_to_end", netns_available_v6);
    }
    timeout(Duration::from_secs(30), udp_tproxy_ipv6_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_redirect_ipv6_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_redirect_ipv6_end_to_end", netns_available_v6);
    }
    timeout(Duration::from_secs(30), tcp_redirect_ipv6_case()).await??;
    Ok(())
}
