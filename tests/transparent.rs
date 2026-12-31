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
        Acl, Auth, ClientConfig, ClientTls, Gecko, Obfs, ServerConfig, ServerEch, ServerTls,
        TcpRedirect, TcpTProxy, UdpTProxy,
    },
    ech::{self, EchKeyOptions},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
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
             && ip neigh add 198.51.100.10 lladdr {mac} nud permanent dev veth1 \
             && ip neigh add 10.0.0.2 lladdr {mac} nud permanent dev veth1"
        );
        if ipv6 {
            script.push_str(&format!(
                " && ip -6 addr add fd00::1/64 dev veth1 nodad \
                 && ip -6 route add 2001:db8::/64 dev veth1 \
                 && ip -6 neigh add 2001:db8::10 lladdr {mac} nud permanent dev veth1 \
                 && ip -6 neigh add fd00::2 lladdr {mac} nud permanent dev veth1"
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

    /// Add a route for the synthetic target networks through `veth0` so
    /// locally generated probes have a route before auto-firewall interception.
    fn add_target_route(&mut self, ipv6: bool) -> Result<()> {
        run_command("ip", &["route", "add", "198.51.100.0/24", "dev", "veth0"])?;
        self.cleanup.push(vec![
            "ip".into(),
            "route".into(),
            "del".into(),
            "198.51.100.0/24".into(),
            "dev".into(),
            "veth0".into(),
        ]);
        if ipv6 {
            run_command(
                "ip",
                &["-6", "route", "add", "2001:db8::/64", "dev", "veth0"],
            )?;
            self.cleanup.push(vec![
                "ip".into(),
                "-6".into(),
                "route".into(),
                "del".into(),
                "2001:db8::/64".into(),
                "dev".into(),
                "veth0".into(),
            ]);
        }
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

/// Run the current test in a fresh user + network namespace, optionally with
/// extra environment variables (for example `HYSTERIA_FIREWALL_BACKEND`).
fn run_in_netns_env(test_name: &str, available: fn() -> bool, envs: &[(&str, &str)]) -> Result<()> {
    if !available() {
        eprintln!(
            "skipping {test_name}: unprivileged user/network namespaces or netfilter targets unavailable"
        );
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let mut command = Command::new("unshare");
    command
        .args(["-Urn", "--"])
        .arg(&exe)
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1");
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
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

/// Run the current test in a fresh user + network namespace.
fn run_in_netns(test_name: &str, available: fn() -> bool) -> Result<()> {
    run_in_netns_env(test_name, available, &[])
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

type ServerTask = JoinHandle<()>;

async fn start_server(dir: &Path) -> Result<(SocketAddr, PathBuf, ServerTask)> {
    start_server_with(dir, |_| {}).await
}

async fn start_server_with(
    dir: &Path,
    configure: impl FnOnce(&mut ServerConfig),
) -> Result<(SocketAddr, PathBuf, ServerTask)> {
    let credentials = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "inner.example.com".into(),
        "public.example.com".into(),
    ])?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    fs::write(&cert, credentials.cert.pem())?;
    fs::write(&key, credentials.signing_key.serialize_pem())?;
    let mut cfg = ServerConfig {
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
    };
    configure(&mut cfg);
    let server = Server::bind(cfg).await?;
    let addr = server.local_addr()?;
    let task = tokio::spawn(async move {
        if let Err(e) = server.run().await {
            eprintln!("test server ended: {e}");
        }
    });
    // Give the server task a chance to enter its accept loop before the client
    // performs its first QUIC handshake; without this, loaded machines can race
    // the listener startup and observe a reset.
    tokio::time::sleep(Duration::from_millis(100)).await;
    Ok((addr, cert, task))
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
            auto_firewall: false,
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
// Auto-firewall probes and cleanup checks.
// ---------------------------------------------------------------------------

async fn local_tcp_probe(target: SocketAddr, payload: &str) -> Result<()> {
    let mut stream = timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(target),
    )
    .await
    .context("local TCP connect timed out")??;
    stream.write_all(payload.as_bytes()).await?;
    stream.shutdown().await?;
    let mut received = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut received))
        .await
        .context("local TCP read timed out")??;
    assert_eq!(received, payload.as_bytes(), "local TCP echo mismatch");
    Ok(())
}

async fn local_udp_probe(target: SocketAddr, payload: &str) -> Result<()> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    let expected = format!("echo:{payload}");
    let mut buf = [0u8; 65536];
    for _ in 0..5 {
        socket.send(payload.as_bytes()).await?;
        match timeout(Duration::from_secs(2), socket.recv(&mut buf)).await {
            Ok(Ok(n)) if &buf[..n] == expected.as_bytes() => return Ok(()),
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
    bail!("local UDP probe to {target} did not receive the expected echo");
}

fn firewall_snapshot() -> String {
    let mut snapshot = String::new();
    for (program, args) in [
        ("nft", vec!["list", "ruleset"]),
        ("iptables-save", vec![]),
        ("ip6tables-save", vec![]),
    ] {
        let Ok(output) = Command::new(program).args(&args).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        snapshot.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    snapshot
}

fn firewall_residue() -> Vec<String> {
    let mut residue = Vec::new();
    for (program, args) in [
        ("nft", vec!["list", "ruleset"]),
        ("iptables-save", vec![]),
        ("ip6tables-save", vec![]),
    ] {
        let Ok(output) = Command::new(program).args(&args).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if line.to_ascii_lowercase().contains("hysteria") {
                residue.push(format!("{program}: {line}"));
            }
        }
    }
    for args in [vec!["rule", "show"], vec!["-6", "rule", "show"]] {
        if let Ok(output) = run_command("ip", &args) {
            for line in output.lines() {
                if line.contains("fwmark 0x1") {
                    residue.push(format!("ip rule: {line}"));
                }
            }
        }
    }
    residue
}

async fn wait_firewall_clean() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let residue = firewall_residue();
        if residue.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("firewall state left behind after shutdown: {residue:#?}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn redirect_rules_installed() -> bool {
    let snapshot = firewall_snapshot();
    (snapshot.contains("20001-20002") || snapshot.contains("20001:20002"))
        && snapshot.to_ascii_lowercase().contains("hysteria")
}

async fn wait_redirect_rules() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !redirect_rules_installed() {
        if Instant::now() >= deadline {
            bail!("server port-range redirect rules were not installed");
        }
        sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

fn auto_rule_marker(snapshot: &str, port: u16) -> bool {
    let port = port.to_string();
    snapshot.contains(&format!("tproxy to :{port}"))
        || snapshot.contains(&format!("--on-port {port}"))
        || snapshot.contains(&format!("redirect to :{port}"))
        || snapshot.contains(&format!("--to-ports {port}"))
}

/// Listener sockets are bound before auto-firewall rules are installed, so
/// wait until the rules for every expected port are visible before sending
/// traffic through them.
async fn wait_auto_firewall(ports: &[u16]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = firewall_snapshot().to_ascii_lowercase();
        if snapshot.contains("hysteria")
            && ports.iter().all(|port| auto_rule_marker(&snapshot, *port))
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("auto-firewall rules were not installed for ports {ports:?}:\n{snapshot}");
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn gecko_obfs() -> Obfs {
    Obfs {
        kind: "gecko".into(),
        salamander: None,
        gecko: Some(Gecko {
            password: "transparent-gecko-pass".into(),
            min_packet_size: None,
            max_packet_size: None,
        }),
    }
}

// ---------------------------------------------------------------------------
// UDP TProxy dual-stack and auto-firewall cases.
// ---------------------------------------------------------------------------

async fn udp_tproxy_dual_stack_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    start_echo_servers(false, true).await?;
    let (server_addr, cert, _server) = start_server(dir.path()).await?;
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
    }
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: "[::]:15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: false,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15003, false).await?;
    // One `[::]:15003` listener serves both address families.
    run_client_helper(&netns, "udp", TARGET.parse()?, "udp-dual-v4")?;
    run_client_helper(&netns, "udp", TARGET_V6.parse()?, "udp-dual-v6")?;
    handle.abort();
    Ok(())
}

async fn tcp_tproxy_auto_firewall_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    netns.add_target_route(false)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert, server_task) = start_server(dir.path()).await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    wait_auto_firewall(&[15001]).await?;
    let payload = "tcp-auto-firewall-".repeat(256);
    // Forwarded traffic from the external client namespace.
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    // Locally originated traffic (OUTPUT -> mark -> table 100 -> PREROUTING).
    local_tcp_probe(TARGET.parse()?, &payload).await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn tcp_tproxy_auto_firewall_dual_stack_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    netns.add_target_route(true)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert, server_task) = start_server(dir.path()).await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: "[::]:15001".into(),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    wait_auto_firewall(&[15001]).await?;
    let payload = "tcp-auto-dual-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    run_client_helper(&netns, "tcp", TARGET_V6.parse()?, &payload)?;
    local_tcp_probe(TARGET.parse()?, &payload).await?;
    local_tcp_probe(TARGET_V6.parse()?, &payload).await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn udp_tproxy_auto_firewall_dual_stack_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    netns.add_target_route(true)?;
    start_echo_servers(false, true).await?;
    let (server_addr, cert, server_task) = start_server(dir.path()).await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: "[::]:15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15003, false).await?;
    wait_auto_firewall(&[15003]).await?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "udp-auto-v4")?;
    run_client_helper(&netns, "udp", TARGET_V6.parse()?, "udp-auto-v6")?;
    local_udp_probe(TARGET.parse()?, "udp-auto-local-v4").await?;
    local_udp_probe(TARGET_V6.parse()?, "udp-auto-local-v6").await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn tcp_redirect_auto_firewall_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    netns.add_target_route(false)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert, server_task) = start_server(dir.path()).await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_redirect = Some(TcpRedirect {
            listen: ":15002".into(),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15002, true).await?;
    wait_auto_firewall(&[15002]).await?;
    let payload = "tcp-redirect-auto-".repeat(256);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    local_tcp_probe(TARGET.parse()?, &payload).await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn tcp_redirect_auto_firewall_dual_stack_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(true)?;
    netns.add_target_route(true)?;
    start_echo_servers(true, false).await?;
    let (server_addr, cert, server_task) = start_server(dir.path()).await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.tcp_redirect = Some(TcpRedirect {
            listen: "[::]:15002".into(),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15002, true).await?;
    wait_auto_firewall(&[15002]).await?;
    let payload = "tcp-redirect-auto-dual-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &payload)?;
    run_client_helper(&netns, "tcp", TARGET_V6.parse()?, &payload)?;
    local_tcp_probe(TARGET.parse()?, &payload).await?;
    local_tcp_probe(TARGET_V6.parse()?, &payload).await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Combo cases: transparent + Gecko / ECH / port hopping.
// ---------------------------------------------------------------------------

async fn transparent_gecko_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    netns.add_target_route(false)?;
    start_echo_servers(true, true).await?;
    let (server_addr, cert, server_task) = start_server_with(dir.path(), |cfg| {
        cfg.obfs = Some(gecko_obfs());
    })
    .await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.obfs = Some(gecko_obfs());
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        });
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    let handle = wait_ready(handle, 15003, false).await?;
    wait_auto_firewall(&[15001, 15003]).await?;
    let tcp_payload = "transparent-gecko-tcp-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &tcp_payload)?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "transparent-gecko-udp")?;
    local_tcp_probe(TARGET.parse()?, &tcp_payload).await?;
    local_udp_probe(TARGET.parse()?, "transparent-gecko-local").await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn transparent_ech_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    netns.add_target_route(false)?;
    start_echo_servers(true, true).await?;
    let generated = ech::generate(&EchKeyOptions {
        public_name: "public.example.com".into(),
        config_id: Some(42),
        ..Default::default()
    })?;
    let key_path = dir.path().join("ech.pem");
    fs::write(&key_path, &generated.key_pem)?;
    let (server_addr, cert, server_task) = start_server_with(dir.path(), |cfg| {
        cfg.ech = Some(ServerEch {
            key_path: key_path.clone(),
        });
    })
    .await?;
    let key_arg = key_path.to_string_lossy().into_owned();
    let handle = start_client(server_addr, cert, move |cfg| {
        cfg.tls.sni = "inner.example.com".into();
        cfg.tls.ech = key_arg;
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        });
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    let handle = wait_ready(handle, 15003, false).await?;
    wait_auto_firewall(&[15001, 15003]).await?;
    let tcp_payload = "transparent-ech-tcp-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &tcp_payload)?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "transparent-ech-udp")?;
    local_tcp_probe(TARGET.parse()?, &tcp_payload).await?;
    local_udp_probe(TARGET.parse()?, "transparent-ech-local").await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

async fn transparent_port_hopping_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut netns = Netns::setup(false)?;
    netns.add_target_route(false)?;
    start_echo_servers(true, true).await?;
    let (server_addr, cert, server_task) = start_server_with(dir.path(), |cfg| {
        cfg.listen = "127.0.0.1:20000-20002".into();
    })
    .await?;
    assert_eq!(server_addr.port(), 20000, "server must bind the first port");
    wait_redirect_rules().await?;
    let handle = start_client(server_addr, cert, |cfg| {
        cfg.server = "127.0.0.1:20000-20002".into();
        cfg.transport.udp.hop_interval = Some("5s".into());
        cfg.tcp_tproxy = Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        });
        cfg.udp_tproxy = Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        });
    })
    .await?;
    let handle = wait_ready(handle, 15001, true).await?;
    let handle = wait_ready(handle, 15003, false).await?;
    wait_auto_firewall(&[15001, 15003]).await?;
    let tcp_payload = "transparent-hop-tcp-".repeat(128);
    run_client_helper(&netns, "tcp", TARGET.parse()?, &tcp_payload)?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "transparent-hop-before")?;
    // The client hops every 5s; traffic must survive the switch to a
    // redirected (non-listening) port.
    sleep(Duration::from_millis(6500)).await;
    assert!(
        redirect_rules_installed(),
        "port-range redirect rules disappeared while the server was running"
    );
    run_client_helper(&netns, "tcp", TARGET.parse()?, &tcp_payload)?;
    run_client_helper(&netns, "udp", TARGET.parse()?, "transparent-hop-after")?;
    local_tcp_probe(TARGET.parse()?, &tcp_payload).await?;
    handle.abort();
    let _ = handle.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tproxy_dual_stack_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("udp_tproxy_dual_stack_end_to_end", netns_available_v6);
    }
    timeout(Duration::from_secs(30), udp_tproxy_dual_stack_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tproxy_auto_firewall_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_tproxy_auto_firewall_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), tcp_tproxy_auto_firewall_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tproxy_auto_firewall_iptables_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns_env(
            "tcp_tproxy_auto_firewall_iptables_end_to_end",
            netns_available,
            &[("HYSTERIA_FIREWALL_BACKEND", "iptables")],
        );
    }
    timeout(Duration::from_secs(30), tcp_tproxy_auto_firewall_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tproxy_auto_firewall_dual_stack_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns(
            "tcp_tproxy_auto_firewall_dual_stack_end_to_end",
            netns_available_v6,
        );
    }
    timeout(
        Duration::from_secs(30),
        tcp_tproxy_auto_firewall_dual_stack_case(),
    )
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tproxy_auto_firewall_dual_stack_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns(
            "udp_tproxy_auto_firewall_dual_stack_end_to_end",
            netns_available_v6,
        );
    }
    timeout(
        Duration::from_secs(30),
        udp_tproxy_auto_firewall_dual_stack_case(),
    )
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_redirect_auto_firewall_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tcp_redirect_auto_firewall_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), tcp_redirect_auto_firewall_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_redirect_auto_firewall_dual_stack_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns(
            "tcp_redirect_auto_firewall_dual_stack_end_to_end",
            netns_available_v6,
        );
    }
    timeout(
        Duration::from_secs(30),
        tcp_redirect_auto_firewall_dual_stack_case(),
    )
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_gecko_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("transparent_gecko_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), transparent_gecko_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_ech_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("transparent_ech_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(30), transparent_ech_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_port_hopping_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("transparent_port_hopping_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(45), transparent_port_hopping_case()).await??;
    Ok(())
}
