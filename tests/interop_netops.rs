//! Networking/ops tests for port-range redirects, transparent auto-firewall and
//! cross-implementation port-hopping combinations.
//!
//! Every case re-executes itself inside a fresh user + network namespace
//! (`unshare -Urn`) so nothing on the host is touched. When unprivileged user
//! namespaces or the required netfilter tools are unavailable the tests skip
//! themselves. The `#[ignore]`d cases additionally need
//! `HYSTERIA_OFFICIAL=/path/to/hysteria` (v2.14.2); without it they print a
//! `SKIP` line and pass.
//!
//! Matrix:
//! - `firewall_redirect_matrix`: `firewall::setup_udp_redirect` with both
//!   nftables and iptables, wildcard / IPv4-specific / IPv6-specific binds,
//!   locally generated and forwarded probes, remote destinations left alone,
//!   and cleanup of every generated rule.
//! - `server_port_range_rust_hop_{nftables,iptables}`: Rust server
//!   `listen: 127.0.0.1:20000-20002` auto-redirect + Rust client port hopping
//!   (TCP + UDP before and after the hop, rules removed on shutdown).
//! - `official_server_port_range_rust_client_hop`: official server port range
//!   (its own auto firewall) + Rust client hop.
//! - `rust_server_port_range_official_client_hop`: Rust server port range +
//!   official client hop.
//! - `transparent_official_ech_server`: official ECH server + Rust client with
//!   `tls.ech` and transparent auto-firewall (TCP + UDP, forwarded + local).
//! - `transparent_official_gecko_port_range_hop`: official Gecko server with a
//!   port range + Rust client with Gecko, port hopping and transparent
//!   auto-firewall (TCP + UDP before and after the hop).

#![cfg(target_os = "linux")]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{
        Auth, ClientConfig, ClientTls, Forward, Gecko, Obfs, ServerConfig, ServerTls, TcpTProxy,
        UdpTProxy,
    },
    firewall::{self, PortUnion},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

const CHILD_ENV: &str = "HYSTERIA_NETOPS_NETNS_CHILD";
const ECHO_MODE: &str = "HYSTERIA_NETOPS_ECHO_MODE";
const ECHO_PORT: &str = "HYSTERIA_NETOPS_ECHO_PORT";
const ECHO_LABEL: &str = "HYSTERIA_NETOPS_ECHO_LABEL";
const PROBE_MODE: &str = "HYSTERIA_NETOPS_PROBE_MODE";
const PROBE_TARGET: &str = "HYSTERIA_NETOPS_PROBE_TARGET";
const PROBE_PAYLOAD: &str = "HYSTERIA_NETOPS_PROBE_PAYLOAD";

const AUTH_PASSWORD: &str = "netops-test-secret";
const GECKO_PASSWORD: &str = "netops-gecko-pass";
const ECH_INNER_NAME: &str = "inner.example.com";
const ECH_PUBLIC_NAME: &str = "public.example.com";
const HOP_RANGE: &str = "20000-20002";
const HOP_INTERVAL: &str = "5s";

// ---------------------------------------------------------------------------
// Helpers executed inside the client network namespace.
// ---------------------------------------------------------------------------

/// Echo helper for the client network namespace: binds wildcard IPv4 and IPv6
/// UDP sockets on `ECHO_PORT` and replies `"<label>:<payload>"`.
#[test]
#[ignore = "helper executed inside the client network namespace"]
fn netns_echo_helper() {
    if std::env::var_os(ECHO_MODE).is_none() {
        return;
    }
    let port: u16 = std::env::var(ECHO_PORT)
        .expect("echo port")
        .parse()
        .expect("valid echo port");
    let label = std::env::var(ECHO_LABEL).expect("echo label");
    let mut sockets = Vec::new();
    for family in [socket2::Domain::IPV4, socket2::Domain::IPV6] {
        let socket =
            socket2::Socket::new(family, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .expect("create echo socket");
        if family == socket2::Domain::IPV6 {
            socket.set_only_v6(true).expect("set v6only");
        }
        let addr: SocketAddr = if family == socket2::Domain::IPV4 {
            SocketAddr::from(([0, 0, 0, 0], port))
        } else {
            SocketAddr::from(([0u16; 8], port))
        };
        socket.bind(&addr.into()).expect("bind echo socket");
        sockets.push(std::net::UdpSocket::from(socket));
    }
    println!("ready");
    let _ = std::io::stdout().flush();
    std::thread::scope(|scope| {
        for socket in sockets {
            let label = label.clone();
            scope.spawn(move || {
                let mut buf = [0u8; 65536];
                loop {
                    let Ok((n, from)) = socket.recv_from(&mut buf) else {
                        continue;
                    };
                    let mut reply = format!("{label}:").into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = socket.send_to(&reply, from);
                }
            });
        }
    });
}

/// UDP probe helper for the client network namespace: sends one datagram to
/// `PROBE_TARGET` and prints the reply payload (unconnected, so replies from
/// any source address are accepted).
#[test]
#[ignore = "helper executed inside the client network namespace"]
fn netns_udp_probe_helper() {
    if std::env::var_os(PROBE_MODE).is_none() {
        return;
    }
    let target: SocketAddr = std::env::var(PROBE_TARGET)
        .expect("probe target")
        .parse()
        .expect("valid probe target");
    let payload = std::env::var(PROBE_PAYLOAD).expect("probe payload");
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = StdUdpSocket::bind(bind).expect("bind probe socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        socket
            .send_to(payload.as_bytes(), target)
            .expect("send probe");
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                println!("REPLY:{}", String::from_utf8_lossy(&buf[..n]));
                return;
            }
            Err(_) if Instant::now() < deadline => continue,
            Err(e) => panic!("UDP probe to {target} failed: {e}"),
        }
    }
}

/// TCP/UDP probe helper executed inside the client network namespace for the
/// transparent proxy cases (same behaviour as `tests/transparent.rs`).
#[test]
#[ignore = "helper executed inside the client network namespace"]
fn netns_client_helper() {
    let Ok(mode) = std::env::var(PROBE_MODE) else {
        return;
    };
    let target: SocketAddr = std::env::var(PROBE_TARGET)
        .expect("helper target")
        .parse()
        .expect("valid helper target");
    let payload = std::env::var(PROBE_PAYLOAD)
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
            // Read exactly the echoed length instead of half-closing first:
            // upstream Hysteria's TCP relay closes both directions when one
            // side ends, so a client half-close can truncate the reply.
            let mut received = vec![0u8; payload.len()];
            stream.read_exact(&mut received).expect("read echo");
            assert_eq!(received, payload, "TCP echo mismatch");
        }
        "udp" => {
            let bind = if target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = StdUdpSocket::bind(bind).expect("bind udp client");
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
                        socket
                            .send_to(message.as_bytes(), target)
                            .expect("send udp");
                        sent_at = Instant::now();
                    }
                    // Accept replies from any source: the official server
                    // reports the ACL-hijacked target address (127.0.0.1),
                    // while Rust reports the original target.
                    match socket.recv_from(&mut buf) {
                        Ok((n, _)) if &buf[..n] == expected.as_slice() => break,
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
// Netns harness (test process runs in the server namespace).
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

/// Fresh network namespace guard: `veth0` lives here (server side), `veth1` is
/// moved into a child netns that acts as the external client. Dropping the
/// guard removes the veth pair and kills the child process.
struct Netns {
    child: Option<Child>,
    veth: bool,
}

impl Netns {
    /// Set up the veth pair. With `firewall_routes`, also configure the
    /// synthetic addresses/routes used by the firewall redirect matrix:
    /// server-side `192.0.2.1`/`fd00:1::1` on `lo` and `198.51.100.2`/`fd00:2::2`
    /// on the client side.
    fn setup(ipv6: bool, firewall_routes: bool) -> Result<Self> {
        let mut guard = Self {
            child: None,
            veth: false,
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
        if firewall_routes {
            // Server side: synthetic local addresses + routes to the client
            // network (remote echo targets), with static neighbors pointing at
            // the client veth so probes never depend on ARP.
            let peer_mac = run_nsenter(&pid, &["ip", "-o", "link", "show", "veth1"])
                .ok()
                .and_then(|out| {
                    out.split_once("link/ether ")
                        .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_owned))
                });
            run_command("ip", &["addr", "add", "192.0.2.1/32", "dev", "lo"])?;
            run_command("ip", &["route", "add", "198.51.100.0/24", "dev", "veth0"])?;
            if ipv6 {
                run_command(
                    "ip",
                    &["-6", "addr", "add", "fd00:1::1/128", "dev", "lo", "nodad"],
                )?;
                run_command("ip", &["-6", "route", "add", "fd00:2::/64", "dev", "veth0"])?;
            }
            if let Some(mac) = peer_mac.as_deref() {
                run_command(
                    "ip",
                    &[
                        "neigh",
                        "add",
                        "198.51.100.2",
                        "lladdr",
                        mac,
                        "nud",
                        "permanent",
                        "dev",
                        "veth0",
                    ],
                )?;
                if ipv6 {
                    run_command(
                        "ip",
                        &[
                            "-6",
                            "neigh",
                            "add",
                            "fd00:2::2",
                            "lladdr",
                            mac,
                            "nud",
                            "permanent",
                            "dev",
                            "veth0",
                        ],
                    )?;
                }
            }
            script.push_str(&format!(
                " && ip addr add 198.51.100.2/32 dev lo \
                 && ip route add 192.0.2.0/24 dev veth1 \
                 && ip neigh add 192.0.2.1 lladdr {mac} nud permanent dev veth1"
            ));
            if ipv6 {
                script.push_str(&format!(
                    " && ip -6 addr add fd00:2::2/128 dev lo nodad \
                     && ip -6 route add fd00:1::/64 dev veth1 \
                     && ip -6 neigh add fd00:1::1 lladdr {mac} nud permanent dev veth1"
                ));
            }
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

    /// Spawn the UDP echo helper inside the client netns and wait until ready.
    fn spawn_client_echo(&self, port: u16, label: &str) -> Result<Child> {
        let pid = self.pid()?;
        let exe = std::env::current_exe()?;
        let mut child = Command::new("nsenter")
            .args(["-t", &pid, "-n", "--"])
            .arg(&exe)
            .args(["--ignored", "--exact", "netns_echo_helper", "--nocapture"])
            .env(ECHO_MODE, "1")
            .env(ECHO_PORT, port.to_string())
            .env(ECHO_LABEL, label)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning client-netns UDP echo")?;
        let mut stdout = child.stdout.take().context("echo stdout")?;
        let mut line = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut byte = [0u8; 1];
            match stdout.read(&mut byte) {
                Ok(1) => {
                    if byte[0] == b'\n' {
                        // libtest may print "test netns_echo_helper ... " before
                        // the helper's "ready" on the same line under --nocapture.
                        if line.trim_end().ends_with("ready") {
                            return Ok(child);
                        }
                        line.clear();
                    } else {
                        line.push(byte[0] as char);
                    }
                }
                _ if Instant::now() >= deadline => {
                    let _ = child.kill();
                    bail!("client-netns UDP echo helper did not become ready");
                }
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    /// Run a UDP probe inside the client netns and return the reply payload.
    fn probe_from_client(&self, target: SocketAddr, payload: &str) -> Result<String> {
        let pid = self.pid()?;
        let exe = std::env::current_exe()?;
        let output = Command::new("nsenter")
            .args(["-t", &pid, "-n", "--"])
            .arg(&exe)
            .args([
                "--ignored",
                "--exact",
                "netns_udp_probe_helper",
                "--nocapture",
            ])
            .env(PROBE_MODE, "1")
            .env(PROBE_TARGET, target.to_string())
            .env(PROBE_PAYLOAD, payload)
            .output()
            .context("running client-netns UDP probe")?;
        if !output.status.success() {
            bail!(
                "client-netns UDP probe to {target} failed ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let reply = stdout
            .lines()
            .find_map(|line| line.strip_prefix("REPLY:"))
            .context("client-netns UDP probe produced no REPLY line")?;
        Ok(reply.trim().to_string())
    }
}

fn run_helper(netns: &Netns, mode: &str, target: SocketAddr, payload: &str) -> Result<()> {
    let pid = netns.pid()?;
    let exe = std::env::current_exe()?;
    let output = Command::new("nsenter")
        .args(["-t", &pid, "-n", "--"])
        .arg(&exe)
        .args(["--ignored", "--exact", "netns_client_helper", "--nocapture"])
        .env(PROBE_MODE, mode)
        .env(PROBE_TARGET, target.to_string())
        .env(PROBE_PAYLOAD, payload)
        .output()
        .context("running client-netns helper")?;
    if !output.status.success() {
        bail!(
            "client helper ({mode}) to {target} failed ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

fn run_helper_tcp(netns: &Netns, target: SocketAddr, payload: &str) -> Result<()> {
    run_helper(netns, "tcp", target, payload)
}

fn run_helper_udp(netns: &Netns, target: SocketAddr, payload: &str) -> Result<()> {
    run_helper(netns, "udp", target, payload)
}

async fn local_tcp_probe(target: SocketAddr, payload: &str) -> Result<()> {
    let mut stream = timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(target),
    )
    .await
    .context("local TCP connect timed out")??;
    stream.write_all(payload.as_bytes()).await?;
    let mut received = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut received))
        .await
        .context("local TCP read timed out")??;
    ensure!(
        received == payload.as_bytes(),
        "local TCP echo mismatch for {target}"
    );
    let _ = stream.shutdown().await;
    Ok(())
}

async fn local_udp_probe(target: SocketAddr, payload: &str) -> Result<()> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    let expected = format!("echo:{payload}");
    let mut buf = [0u8; 65536];
    for _ in 0..5 {
        socket.send_to(payload.as_bytes(), target).await?;
        match timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if &buf[..n] == expected.as_bytes() => return Ok(()),
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
    bail!("local UDP probe to {target} did not receive the expected echo");
}

impl Drop for Netns {
    fn drop(&mut self) {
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
    ["unshare", "nsenter", "ip", "iptables", "ip6tables"]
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
    let script = "ip link set lo up \
        && ip link add v0 type veth peer name v1 \
        && ip link del v0 \
        && iptables -t mangle -A PREROUTING -p tcp -j TPROXY --on-port 1 \
        && iptables -t mangle -F PREROUTING \
        && iptables -t nat -A PREROUTING -p tcp -j REDIRECT --to-ports 1 \
        && iptables -t nat -F PREROUTING \
        && ip6tables -t nat -A PREROUTING -p tcp -j REDIRECT --to-ports 1 \
        && ip6tables -t nat -F PREROUTING";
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

fn ensure_fresh_netns() -> Result<()> {
    let state = run_command("ip", &["-o", "link", "show", "lo"])?;
    ensure!(
        !state.contains("state UP"),
        "refusing to modify a non-isolated network namespace (lo is already up)"
    );
    run_command("ip", &["link", "set", "lo", "up"])?;
    Ok(())
}

fn run_in_netns_env(test_name: &str, envs: &[(&str, &str)]) -> Result<()> {
    if !netns_available() {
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

fn run_ignored_in_netns(test_name: &str, official: &Path, envs: &[(&str, &str)]) -> Result<()> {
    if !netns_available() {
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
        .args(["--ignored", "--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .env("HYSTERIA_OFFICIAL", official);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
        .output()
        .context("running ignored test inside user/network namespace")?;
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
// Firewall state helpers.
// ---------------------------------------------------------------------------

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

fn firewall_clean() -> bool {
    !firewall_snapshot()
        .to_ascii_lowercase()
        .contains("hysteria")
}

async fn wait_firewall_clean() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !firewall_clean() {
        if Instant::now() >= deadline {
            let snapshot = firewall_snapshot();
            let residue: Vec<&str> = snapshot
                .lines()
                .filter(|line| line.to_ascii_lowercase().contains("hysteria"))
                .collect();
            bail!("firewall rules left behind after shutdown: {residue:#?}");
        }
        sleep(Duration::from_millis(50)).await;
    }
    Ok(())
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
            bail!("port-range redirect rules were not installed");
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

// ---------------------------------------------------------------------------
// UDP echo/probe helpers for the server namespace.
// ---------------------------------------------------------------------------

struct UdpEcho {
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        // Threads exit when their sockets are closed; the process ends after the
        // test, so detach them.
        for handle in self.handles.drain(..) {
            drop(handle);
        }
    }
}

fn spawn_udp_echo(port: u16, label: &'static str) -> Result<UdpEcho> {
    let mut handles = Vec::new();
    for family in [socket2::Domain::IPV4, socket2::Domain::IPV6] {
        let socket =
            socket2::Socket::new(family, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        if family == socket2::Domain::IPV6 {
            socket.set_only_v6(true)?;
        }
        let addr: SocketAddr = if family == socket2::Domain::IPV4 {
            SocketAddr::from(([0, 0, 0, 0], port))
        } else {
            SocketAddr::from(([0u16; 8], port))
        };
        socket.bind(&addr.into())?;
        let socket: StdUdpSocket = socket.into();
        handles.push(std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let mut reply = format!("{label}:").into_bytes();
                reply.extend_from_slice(&buf[..n]);
                let _ = socket.send_to(&reply, from);
            }
        }));
    }
    Ok(UdpEcho { handles })
}

fn udp_probe(target: SocketAddr, payload: &str) -> Result<String> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = StdUdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_millis(600)))?;
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        socket.send_to(payload.as_bytes(), target)?;
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => return Ok(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(_) if Instant::now() < deadline => continue,
            Err(e) => bail!("UDP probe to {target} failed: {e}"),
        }
    }
}

fn udp_probe_expect(target: SocketAddr, payload: &str, expected: &str) -> Result<()> {
    let reply = udp_probe(target, payload)?;
    ensure!(
        reply == expected,
        "UDP probe to {target}: expected {expected:?}, got {reply:?}"
    );
    Ok(())
}

fn udp_probe_absent(target: SocketAddr, payload: &str) -> Result<()> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = StdUdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_millis(350)))?;
    let mut buf = [0u8; 2048];
    socket.send_to(payload.as_bytes(), target)?;
    match socket.recv_from(&mut buf) {
        Ok((n, from)) => {
            let reply = String::from_utf8_lossy(&buf[..n]).into_owned();
            if reply.starts_with("server:") || reply.starts_with("remote:") {
                bail!("unexpected reply {reply:?} from {from} for {target}");
            }
            Ok(())
        }
        Err(_) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Firewall redirect matrix (nftables + iptables).
// ---------------------------------------------------------------------------

fn firewall_redirect_matrix_case() -> Result<()> {
    ensure_fresh_netns()?;
    let netns = Netns::setup(true, true)?;
    let _server_echo = spawn_udp_echo(41000, "server")?;
    let mut client_echo = netns.spawn_client_echo(41001, "remote")?;

    let result = (|| -> Result<()> {
        for backend in ["nftables", "iptables"] {
            // SAFETY: the child process runs a single test and the echo threads
            // do not read the environment.
            unsafe { std::env::set_var("HYSTERIA_FIREWALL_BACKEND", backend) };
            for bind in ["", "192.0.2.1", "fd00:1::1"] {
                let addr: SocketAddr = if bind.is_empty() {
                    "0.0.0.0:41000".parse()?
                } else if bind.contains(':') {
                    format!("[{bind}]:41000").parse()?
                } else {
                    format!("{bind}:41000").parse()?
                };
                let ports = PortUnion::parse("41000-41002")?;
                let cleanup = firewall::setup_udp_redirect(addr, &ports)?
                    .with_context(|| format!("{backend}/{bind}: redirect guard"))?;

                let probe = |target: &str, payload: &str| -> Result<()> {
                    let target: SocketAddr = target.parse()?;
                    // Remote destinations must never be redirected, from local
                    // OUTPUT or from forwarded PREROUTING.
                    if target.port() == 41001
                        && (target.ip().to_string() == "198.51.100.2"
                            || target.ip().to_string() == "fd00:2::2")
                    {
                        udp_probe_expect(target, payload, &format!("remote:{payload}"))?;
                        return Ok(());
                    }
                    udp_probe_expect(target, payload, &format!("server:{payload}"))?;
                    if !target.ip().is_loopback() {
                        let reply = netns.probe_from_client(target, payload)?;
                        ensure!(
                            reply == format!("server:{payload}"),
                            "forwarded probe to {target}: expected server echo, got {reply:?}"
                        );
                    }
                    Ok(())
                };

                let v4 = bind.is_empty() || bind == "192.0.2.1";
                let v6 = bind.is_empty() || bind == "fd00:1::1";
                if v4 {
                    for port in 41000..=41002 {
                        probe(&format!("192.0.2.1:{port}"), "probe")?;
                    }
                    if bind.is_empty() {
                        probe("127.0.0.1:41001", "probe")?;
                    }
                    probe("198.51.100.2:41001", "probe")?;
                }
                if v6 {
                    for port in 41000..=41002 {
                        probe(&format!("[fd00:1::1]:{port}"), "probe")?;
                    }
                    if bind.is_empty() {
                        probe("[::1]:41001", "probe")?;
                    }
                    probe("[fd00:2::2]:41001", "probe")?;
                }
                if !v4 {
                    // IPv4-specific binds must not capture IPv6 traffic.
                    udp_probe_absent("192.0.2.1:41001".parse()?, "probe")?;
                }
                if !v6 {
                    // IPv6-specific binds must not capture IPv4 traffic.
                    udp_probe_absent("[fd00:1::1]:41001".parse()?, "probe")?;
                }

                cleanup.close();
                ensure!(
                    firewall_clean(),
                    "{backend}/{bind}: cleanup left rules behind:\n{}",
                    firewall_snapshot()
                );
            }
        }
        Ok(())
    })();

    let _ = client_echo.kill();
    let _ = client_echo.wait();
    result
}

#[test]
fn firewall_redirect_matrix() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns_env("firewall_redirect_matrix", &[]);
    }
    firewall_redirect_matrix_case()
}

// ---------------------------------------------------------------------------
// Rust server port range + Rust client hop (both backends).
// ---------------------------------------------------------------------------

async fn start_echo_tcp_udp(port: u16) -> Result<()> {
    // Wildcard IPv4 so tests can target either 127.0.0.1 or a synthetic
    // non-private address assigned to loopback in the server namespace.
    let tcp = TcpListener::bind(("0.0.0.0", port)).await?;
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match tcp.accept().await {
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
    let udp = UdpSocket::bind(("0.0.0.0", port)).await?;
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (n, from) = match udp.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp.send_to(&reply, from).await;
        }
    });
    Ok(())
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

async fn tcp_echo(port: u16, data: &[u8]) -> Result<()> {
    let mut stream = timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .context("TCP echo connect timed out")??;
    stream.write_all(data).await?;
    let mut received = vec![0u8; data.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut received))
        .await
        .context("TCP echo read timed out")??;
    let _ = stream.shutdown().await;
    if received != data {
        let pos = received.iter().zip(data).position(|(a, b)| a != b);
        bail!(
            "TCP echo payload mismatch: sent {} bytes, received {} bytes, first difference at {:?} (received head {:?})",
            data.len(),
            received.len(),
            pos,
            &received[..received.len().min(16)]
        );
    }
    Ok(())
}

async fn udp_echo(port: u16, data: &[u8]) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(("127.0.0.1", port)).await?;
    let mut expected = b"echo:".to_vec();
    expected.extend_from_slice(data);
    let mut buf = [0u8; 65536];
    for _ in 0..5 {
        socket.send(data).await?;
        match timeout(Duration::from_secs(2), socket.recv(&mut buf)).await {
            Ok(Ok(n)) if &buf[..n] == expected.as_slice() => return Ok(()),
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
    bail!("UDP echo on port {port} did not return the expected payload");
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

async fn wait_listening(port: u16, tcp: bool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_listening(port, tcp) {
        if Instant::now() >= deadline {
            bail!(
                "port {port}/{} was not bound",
                if tcp { "tcp" } else { "udp" }
            );
        }
        sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

async fn server_port_range_rust_hop_case() -> Result<()> {
    ensure_fresh_netns()?;
    start_echo_tcp_udp(18180).await?;
    let dir = tempfile::tempdir()?;
    let credentials = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    fs::write(&cert, credentials.cert.pem())?;
    fs::write(&key, credentials.signing_key.serialize_pem())?;
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:20000-20002".into(),
        auth: Auth {
            kind: "password".into(),
            password: AUTH_PASSWORD.into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key,
            ..Default::default()
        },
        ..Default::default()
    })
    .await?;
    ensure!(
        server.local_addr()?.port() == 20000,
        "server did not bind the first port of the range"
    );
    let server_task = tokio::spawn(async move {
        if let Err(e) = server.run().await {
            eprintln!("port-range server ended: {e}");
        }
    });
    wait_redirect_rules().await?;

    let client = Client::new(ClientConfig {
        server: format!("127.0.0.1:{HOP_RANGE}"),
        auth: AUTH_PASSWORD.into(),
        tls: ClientTls {
            sni: "localhost".into(),
            ca: Some(cert),
            ..Default::default()
        },
        transport: hysteria_r::config::Transport {
            kind: "udp".into(),
            udp: hysteria_r::config::TransportUdp {
                hop_interval: Some(HOP_INTERVAL.into()),
                ..Default::default()
            },
        },
        tcp_forwarding: vec![Forward {
            listen: "127.0.0.1:21001".into(),
            remote: "127.0.0.1:18180".into(),
            timeout: None,
        }],
        udp_forwarding: vec![Forward {
            listen: "127.0.0.1:21002".into(),
            remote: "127.0.0.1:18180".into(),
            timeout: Some("60s".into()),
        }],
        ..Default::default()
    })
    .await?;
    let client_task = tokio::spawn(async move {
        if let Err(e) = client.run().await {
            eprintln!("port-range client ended: {e}");
        }
    });
    wait_listening(21001, true).await?;
    wait_listening(21002, false).await?;

    let data = payload(32 * 1024, 0x21);
    tcp_echo(21001, &data).await.context("TCP before hop")?;
    udp_echo(21002, b"before-hop")
        .await
        .context("UDP before hop")?;
    // Wait for at least one hop (5s interval), then require traffic to survive.
    sleep(Duration::from_millis(6500)).await;
    ensure!(
        redirect_rules_installed(),
        "redirect rules disappeared while the server was running:\n{}",
        firewall_snapshot()
    );
    tcp_echo(21001, &data).await.context("TCP after hop")?;
    udp_echo(21002, b"after-hop")
        .await
        .context("UDP after hop")?;

    client_task.abort();
    let _ = client_task.await;
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_port_range_rust_hop_nftables() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns_env(
            "server_port_range_rust_hop_nftables",
            &[("HYSTERIA_FIREWALL_BACKEND", "nftables")],
        );
    }
    timeout(Duration::from_secs(45), server_port_range_rust_hop_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_port_range_rust_hop_iptables() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns_env(
            "server_port_range_rust_hop_iptables",
            &[("HYSTERIA_FIREWALL_BACKEND", "iptables")],
        );
    }
    timeout(Duration::from_secs(45), server_port_range_rust_hop_case()).await??;
    Ok(())
}

// ---------------------------------------------------------------------------
// Official binary interop (ignored unless HYSTERIA_OFFICIAL is set).
// ---------------------------------------------------------------------------

fn official_bin(test: &str) -> Result<Option<PathBuf>> {
    let Some(raw) = std::env::var_os("HYSTERIA_OFFICIAL") else {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is not set; point it at a local official Hysteria v2.14.2 binary to run interop tests"
        );
        return Ok(None);
    };
    if raw.is_empty() {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is empty; point it at a local official Hysteria v2.14.2 binary to run interop tests"
        );
        return Ok(None);
    }
    let path = PathBuf::from(raw);
    let metadata = fs::metadata(&path).with_context(|| {
        format!(
            "HYSTERIA_OFFICIAL={} is not a readable file",
            path.display()
        )
    })?;
    ensure!(
        metadata.is_file(),
        "HYSTERIA_OFFICIAL={} is not a regular file",
        path.display()
    );
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "HYSTERIA_OFFICIAL={} is not executable",
            path.display()
        );
    }
    Ok(Some(path))
}

struct Proc {
    child: Option<Child>,
    log: PathBuf,
}

impl Proc {
    fn spawn(mut command: Command, log: &Path) -> Result<Self> {
        let file = fs::File::create(log).with_context(|| format!("creating {}", log.display()))?;
        command
            .stdout(Stdio::from(file.try_clone()?))
            .stderr(Stdio::from(file))
            .stdin(Stdio::null());
        let child = command
            .spawn()
            .with_context(|| format!("spawning process logging to {}", log.display()))?;
        Ok(Self {
            child: Some(child),
            log: log.to_path_buf(),
        })
    }

    fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    async fn wait_log(&mut self, needles: &[&str], limit: Duration) -> Result<String> {
        let deadline = Instant::now() + limit;
        loop {
            let text = self.log_text();
            if needles.iter().all(|needle| text.contains(needle)) {
                return Ok(text);
            }
            let exited = match self.child.as_mut() {
                Some(child) => child.try_wait()?.is_some(),
                None => true,
            };
            if exited {
                bail!(
                    "process exited before log contained {needles:?}:\n{}",
                    self.log_text()
                );
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for {needles:?} in process log:\n{}",
                    self.log_text()
                );
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop_term(&mut self) -> Result<()> {
        let Some(pid) = self.pid() else {
            return Ok(());
        };
        // SAFETY: kill(2) on our own child process.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let exited = match self.child.as_mut() {
                Some(child) => child.try_wait()?.is_some(),
                None => true,
            };
            if exited {
                self.child = None;
                return Ok(());
            }
            if Instant::now() >= deadline {
                self.stop_kill();
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn stop_kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.stop_kill();
    }
}

fn write_cert(dir: &Path, hosts: &[&str]) -> Result<(PathBuf, PathBuf)> {
    let credentials = rcgen::generate_simple_self_signed(
        hosts
            .iter()
            .map(|host| (*host).to_string())
            .collect::<Vec<_>>(),
    )?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    fs::write(&cert, credentials.cert.pem())?;
    fs::write(&key, credentials.signing_key.serialize_pem())?;
    Ok((cert, key))
}

fn gecko_yaml() -> String {
    format!(
        "obfs:\n  type: gecko\n  gecko:\n    password: {}\n    minPacketSize: 512\n    maxPacketSize: 1200\n",
        yaml_quote(GECKO_PASSWORD)
    )
}

fn official_server_yaml(
    listen: &str,
    cert: &Path,
    key: &Path,
    obfs: Option<&str>,
    ech_key: Option<&Path>,
    hijack: bool,
) -> String {
    let mut yaml = String::new();
    yaml.push_str(&format!("listen: {listen}\n"));
    yaml.push_str("tls:\n");
    yaml.push_str(&format!(
        "  cert: {}\n",
        yaml_quote(&cert.to_string_lossy())
    ));
    yaml.push_str(&format!("  key: {}\n", yaml_quote(&key.to_string_lossy())));
    yaml.push_str("auth:\n  type: password\n");
    yaml.push_str(&format!("  password: {}\n", yaml_quote(AUTH_PASSWORD)));
    if let Some(obfs) = obfs {
        yaml.push_str(obfs);
    }
    if let Some(ech_key) = ech_key {
        yaml.push_str("ech:\n");
        yaml.push_str(&format!(
            "  keyPath: {}\n",
            yaml_quote(&ech_key.to_string_lossy())
        ));
    }
    if hijack {
        yaml.push_str("acl:\n  inline:\n");
        yaml.push_str("    - \"direct(*, tcp/*, 127.0.0.1)\"\n");
        yaml.push_str("    - \"direct(*, udp/*, 127.0.0.1)\"\n");
    }
    yaml
}

#[allow(clippy::too_many_arguments)]
fn official_client_yaml(
    server: &str,
    cert: &Path,
    sni: &str,
    obfs: Option<&str>,
    hop: bool,
    tcp_forward: u16,
    udp_forward: u16,
    echo_port: u16,
) -> String {
    let mut yaml = String::new();
    yaml.push_str(&format!("server: {server}\n"));
    yaml.push_str(&format!("auth: {}\n", yaml_quote(AUTH_PASSWORD)));
    yaml.push_str("tls:\n");
    yaml.push_str(&format!("  sni: {}\n", yaml_quote(sni)));
    yaml.push_str(&format!("  ca: {}\n", yaml_quote(&cert.to_string_lossy())));
    if let Some(obfs) = obfs {
        yaml.push_str(obfs);
    }
    if hop {
        yaml.push_str(&format!(
            "transport:\n  type: udp\n  udp:\n    hopInterval: {HOP_INTERVAL}\n"
        ));
    }
    yaml.push_str("tcpForwarding:\n");
    yaml.push_str(&format!(
        "  - listen: 127.0.0.1:{tcp_forward}\n    remote: 127.0.0.1:{echo_port}\n"
    ));
    yaml.push_str("udpForwarding:\n");
    yaml.push_str(&format!(
        "  - listen: 127.0.0.1:{udp_forward}\n    remote: 127.0.0.1:{echo_port}\n    timeout: 60s\n"
    ));
    yaml
}

#[allow(clippy::too_many_arguments)]
async fn rust_client_forwarding(
    server: String,
    cert: PathBuf,
    sni: &str,
    obfs: Option<Obfs>,
    hop_interval: Option<&str>,
    tcp_forward: u16,
    udp_forward: u16,
    echo_port: u16,
) -> Result<JoinHandle<()>> {
    let client = Client::new(ClientConfig {
        server,
        auth: AUTH_PASSWORD.into(),
        tls: ClientTls {
            sni: sni.into(),
            ca: Some(cert),
            ..Default::default()
        },
        obfs,
        transport: hysteria_r::config::Transport {
            kind: "udp".into(),
            udp: hysteria_r::config::TransportUdp {
                hop_interval: hop_interval.map(str::to_owned),
                ..Default::default()
            },
        },
        tcp_forwarding: vec![Forward {
            listen: format!("127.0.0.1:{tcp_forward}"),
            remote: format!("127.0.0.1:{echo_port}"),
            timeout: None,
        }],
        udp_forwarding: vec![Forward {
            listen: format!("127.0.0.1:{udp_forward}"),
            remote: format!("127.0.0.1:{echo_port}"),
            timeout: Some("60s".into()),
        }],
        ..Default::default()
    })
    .await?;
    let task = tokio::spawn(async move {
        if let Err(e) = client.run().await {
            eprintln!("rust client ended: {e}");
        }
    });
    wait_listening(tcp_forward, true).await?;
    wait_listening(udp_forward, false).await?;
    Ok(task)
}

/// Generate an ECH key file with the official binary and return its path.
fn generate_official_ech_key(official: &Path, dir: &Path) -> Result<PathBuf> {
    let key_path = dir.join("ech.pem");
    let key_arg = key_path.to_string_lossy().into_owned();
    let output = Command::new(official)
        .args([
            "ech",
            "--public-name",
            ECH_PUBLIC_NAME,
            "--output",
            &key_arg,
            "--overwrite",
            "--disable-update-check",
        ])
        .output()
        .context("running official `ech`")?;
    ensure!(
        output.status.success(),
        "official `ech` failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        key_path.is_file(),
        "official `ech` did not create {}",
        key_path.display()
    );
    Ok(key_path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with nftables/iptables"]
async fn official_server_port_range_rust_client_hop() -> Result<()> {
    let name = "official_server_port_range_rust_client_hop";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if !in_child_netns() {
        return run_ignored_in_netns(name, &official, &[]);
    }
    ensure_fresh_netns()?;
    timeout(
        Duration::from_secs(60),
        official_server_port_range_rust_client_hop_case(&official),
    )
    .await??;
    Ok(())
}

async fn official_server_port_range_rust_client_hop_case(official: &Path) -> Result<()> {
    start_echo_tcp_udp(18180).await?;
    let dir = tempfile::tempdir()?;
    let (cert, key) = write_cert(dir.path(), &["localhost"])?;
    let server_config = dir.path().join("server.yaml");
    fs::write(
        &server_config,
        official_server_yaml("127.0.0.1:20000-20002", &cert, &key, None, None, false),
    )?;
    let log = dir.path().join("server.log");
    let config_arg = server_config.to_string_lossy().into_owned();
    let mut server = Proc::spawn(
        {
            let mut command = Command::new(official);
            command.args(["server", "-c", &config_arg, "--disable-update-check"]);
            command
        },
        &log,
    )?;
    server
        .wait_log(&["server up and running"], Duration::from_secs(12))
        .await
        .context("official port-range server did not start")?;
    wait_redirect_rules().await?;

    let client_task = rust_client_forwarding(
        format!("127.0.0.1:{HOP_RANGE}"),
        cert,
        "localhost",
        None,
        Some(HOP_INTERVAL),
        21001,
        21002,
        18180,
    )
    .await?;
    let data = payload(32 * 1024, 0x31);
    tcp_echo(21001, &data).await.context("TCP before hop")?;
    udp_echo(21002, b"before-hop")
        .await
        .context("UDP before hop")?;
    sleep(Duration::from_millis(6500)).await;
    ensure!(
        redirect_rules_installed(),
        "official server redirect rules disappeared while running:\n{}",
        firewall_snapshot()
    );
    tcp_echo(21001, &data).await.context("TCP after hop")?;
    udp_echo(21002, b"after-hop")
        .await
        .context("UDP after hop")?;

    client_task.abort();
    let _ = client_task.await;
    server.stop_term().await?;
    wait_firewall_clean().await?;
    eprintln!(
        "PASS official_server_port_range_rust_client_hop: official port-range server + Rust client hop"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with nftables/iptables"]
async fn rust_server_port_range_official_client_hop() -> Result<()> {
    let name = "rust_server_port_range_official_client_hop";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if !in_child_netns() {
        return run_ignored_in_netns(name, &official, &[]);
    }
    ensure_fresh_netns()?;
    timeout(
        Duration::from_secs(60),
        rust_server_port_range_official_client_hop_case(&official),
    )
    .await??;
    Ok(())
}

async fn rust_server_port_range_official_client_hop_case(official: &Path) -> Result<()> {
    start_echo_tcp_udp(18180).await?;
    let dir = tempfile::tempdir()?;
    let (cert, key) = write_cert(dir.path(), &["localhost"])?;
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:20000-20002".into(),
        auth: Auth {
            kind: "password".into(),
            password: AUTH_PASSWORD.into(),
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.clone(),
            key,
            ..Default::default()
        },
        ..Default::default()
    })
    .await?;
    let server_task = tokio::spawn(async move {
        if let Err(e) = server.run().await {
            eprintln!("rust port-range server ended: {e}");
        }
    });
    wait_redirect_rules().await?;

    let client_config = dir.path().join("client.yaml");
    fs::write(
        &client_config,
        official_client_yaml(
            &format!("127.0.0.1:{HOP_RANGE}"),
            &cert,
            "localhost",
            None,
            true,
            21001,
            21002,
            18180,
        ),
    )?;
    let log = dir.path().join("client.log");
    let client_arg = client_config.to_string_lossy().into_owned();
    let mut client = Proc::spawn(
        {
            let mut command = Command::new(official);
            command
                .args(["client", "-c", &client_arg, "--disable-update-check"])
                .env("HYSTERIA_UDPHOP_DEBUG", "1");
            command
        },
        &log,
    )?;
    let client_log = client
        .wait_log(
            &[
                "connected to server",
                "TCP forwarding listening",
                "UDP forwarding listening",
            ],
            Duration::from_secs(15),
        )
        .await
        .context("official client did not start")?;
    ensure!(
        client_log.contains("\"udpEnabled\": true"),
        "official client did not negotiate UDP:\n{}",
        client_log
    );
    let hop_log = client
        .wait_log(&["Hop after"], Duration::from_secs(25))
        .await
        .context("official client did not hop")?;
    let data = payload(32 * 1024, 0x32);
    tcp_echo(21001, &data).await.context("TCP after hop")?;
    udp_echo(21002, b"after-hop")
        .await
        .context("UDP after hop")?;
    ensure!(
        redirect_rules_installed(),
        "Rust server redirect rules disappeared while running:\n{}",
        firewall_snapshot()
    );

    client.stop_kill();
    server_task.abort();
    let _ = server_task.await;
    wait_firewall_clean().await?;
    eprintln!(
        "PASS rust_server_port_range_official_client_hop: Rust port-range server + official client hop ({})",
        hop_log
            .lines()
            .find(|line| line.contains("Hop after"))
            .unwrap_or("hop observed")
            .trim()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with nftables/iptables"]
async fn transparent_official_ech_server() -> Result<()> {
    let name = "transparent_official_ech_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if !in_child_netns() {
        return run_ignored_in_netns(name, &official, &[]);
    }
    ensure_fresh_netns()?;
    timeout(
        Duration::from_secs(60),
        transparent_official_ech_server_case(&official),
    )
    .await??;
    Ok(())
}

async fn transparent_official_ech_server_case(official: &Path) -> Result<()> {
    let netns = Netns::setup(false, false)?;
    run_command("ip", &["addr", "add", "198.51.100.10/32", "dev", "lo"])?;
    run_command("ip", &["route", "add", "198.51.100.0/24", "dev", "veth0"])?;
    start_echo_tcp_udp(18080).await?;
    let dir = tempfile::tempdir()?;
    let (cert, key) = write_cert(dir.path(), &[ECH_INNER_NAME, ECH_PUBLIC_NAME, "localhost"])?;
    let ech_key = generate_official_ech_key(official, dir.path())?;
    let server_config = dir.path().join("server.yaml");
    fs::write(
        &server_config,
        official_server_yaml("127.0.0.1:18443", &cert, &key, None, Some(&ech_key), false),
    )?;
    let log = dir.path().join("server.log");
    let config_arg = server_config.to_string_lossy().into_owned();
    let mut server = Proc::spawn(
        {
            let mut command = Command::new(official);
            command.args(["server", "-c", &config_arg, "--disable-update-check"]);
            command
        },
        &log,
    )?;
    let server_log = server
        .wait_log(&["server up and running"], Duration::from_secs(12))
        .await
        .context("official ECH server did not start")?;
    ensure!(
        server_log.contains("ECH enabled"),
        "official ECH server did not report ECH enabled:\n{server_log}"
    );

    let key_arg = ech_key.to_string_lossy().into_owned();
    // The official server logs "server up and running" before starting its
    // `Serve()` accept loop (see upstream app/cmd/server.go), so a client that
    // connects immediately can occasionally observe a transient handshake/auth
    // reset. Retry the initial connection a few times before failing.
    let client_config = ClientConfig {
        server: "127.0.0.1:18443".into(),
        auth: AUTH_PASSWORD.into(),
        tls: ClientTls {
            sni: ECH_INNER_NAME.into(),
            ca: Some(cert),
            ech: key_arg,
            ..Default::default()
        },
        tcp_tproxy: Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        }),
        udp_tproxy: Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        }),
        ..Default::default()
    };
    let mut client = None;
    let mut last_error = None;
    for attempt in 0..5 {
        match Client::new(client_config.clone()).await {
            Ok(created) => {
                client = Some(created);
                break;
            }
            Err(err) => {
                eprintln!(
                    "transparent_official_ech_server: Client::new attempt {} failed transiently: {err:#}",
                    attempt + 1
                );
                last_error = Some(err);
                if attempt < 4 {
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }
    let client = client.with_context(|| {
        format!(
            "creating client against official ECH server failed after 5 attempts: {}",
            last_error
                .map(|err| format!("{err:#}"))
                .unwrap_or_else(|| "unknown error".to_string())
        )
    })?;
    let client_task = tokio::spawn(async move {
        if let Err(e) = client.run().await {
            eprintln!("transparent ECH client ended: {e}");
        }
    });
    wait_listening(15001, true).await?;
    wait_listening(15003, false).await?;
    wait_auto_firewall(&[15001, 15003]).await?;

    let tcp_payload = "transparent-official-ech-tcp-".repeat(128);
    run_helper_tcp(&netns, "198.51.100.10:18080".parse()?, &tcp_payload)?;
    run_helper_udp(
        &netns,
        "198.51.100.10:18080".parse()?,
        "transparent-official-ech-udp",
    )?;
    local_tcp_probe("198.51.100.10:18080".parse()?, &tcp_payload).await?;
    local_udp_probe("198.51.100.10:18080".parse()?, "local-ech-udp").await?;

    client_task.abort();
    let _ = client_task.await;
    server.stop_term().await?;
    wait_firewall_clean().await?;
    eprintln!(
        "PASS transparent_official_ech_server: official ECH server + Rust transparent auto-firewall"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with nftables/iptables"]
async fn transparent_official_gecko_port_range_hop() -> Result<()> {
    let name = "transparent_official_gecko_port_range_hop";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if !in_child_netns() {
        return run_ignored_in_netns(name, &official, &[]);
    }
    ensure_fresh_netns()?;
    timeout(
        Duration::from_secs(60),
        transparent_official_gecko_port_range_hop_case(&official),
    )
    .await??;
    Ok(())
}

async fn transparent_official_gecko_port_range_hop_case(official: &Path) -> Result<()> {
    let netns = Netns::setup(false, false)?;
    run_command("ip", &["addr", "add", "198.51.100.10/32", "dev", "lo"])?;
    run_command("ip", &["route", "add", "198.51.100.0/24", "dev", "veth0"])?;
    start_echo_tcp_udp(18080).await?;
    let dir = tempfile::tempdir()?;
    let (cert, key) = write_cert(dir.path(), &["localhost"])?;
    let server_config = dir.path().join("server.yaml");
    fs::write(
        &server_config,
        official_server_yaml(
            "127.0.0.1:20000-20002",
            &cert,
            &key,
            Some(&gecko_yaml()),
            None,
            false,
        ),
    )?;
    let log = dir.path().join("server.log");
    let config_arg = server_config.to_string_lossy().into_owned();
    let mut server = Proc::spawn(
        {
            let mut command = Command::new(official);
            command.args(["server", "-c", &config_arg, "--disable-update-check"]);
            command
        },
        &log,
    )?;
    server
        .wait_log(&["server up and running"], Duration::from_secs(12))
        .await
        .context("official Gecko port-range server did not start")?;
    wait_redirect_rules().await?;

    let obfs = Obfs {
        kind: "gecko".into(),
        salamander: None,
        gecko: Some(Gecko {
            password: GECKO_PASSWORD.into(),
            min_packet_size: Some(512),
            max_packet_size: Some(1200),
        }),
    };
    let client = Client::new(ClientConfig {
        server: format!("127.0.0.1:{HOP_RANGE}"),
        auth: AUTH_PASSWORD.into(),
        tls: ClientTls {
            sni: "localhost".into(),
            ca: Some(cert),
            ..Default::default()
        },
        obfs: Some(obfs),
        transport: hysteria_r::config::Transport {
            kind: "udp".into(),
            udp: hysteria_r::config::TransportUdp {
                hop_interval: Some(HOP_INTERVAL.into()),
                ..Default::default()
            },
        },
        tcp_tproxy: Some(TcpTProxy {
            listen: ":15001".into(),
            auto_firewall: true,
        }),
        udp_tproxy: Some(UdpTProxy {
            listen: ":15003".into(),
            timeout: Some("10s".into()),
            auto_firewall: true,
        }),
        ..Default::default()
    })
    .await?;
    let client_task = tokio::spawn(async move {
        if let Err(e) = client.run().await {
            eprintln!("transparent Gecko client ended: {e}");
        }
    });
    wait_listening(15001, true).await?;
    wait_listening(15003, false).await?;
    wait_auto_firewall(&[15001, 15003]).await?;

    let tcp_payload = "transparent-official-gecko-tcp-".repeat(128);
    let target: SocketAddr = "198.51.100.10:18080".parse()?;
    run_helper_tcp(&netns, target, &tcp_payload)?;
    run_helper_udp(&netns, target, "before-hop")?;
    sleep(Duration::from_millis(6500)).await;
    ensure!(
        redirect_rules_installed(),
        "official server redirect rules disappeared while running:\n{}",
        firewall_snapshot()
    );
    run_helper_tcp(&netns, target, &tcp_payload)?;
    run_helper_udp(&netns, target, "after-hop")?;
    local_tcp_probe(target, &tcp_payload).await?;
    local_udp_probe(target, "local-after-hop").await?;

    client_task.abort();
    let _ = client_task.await;
    server.stop_term().await?;
    wait_firewall_clean().await?;
    eprintln!(
        "PASS transparent_official_gecko_port_range_hop: official Gecko + port-range server + Rust transparent hop"
    );
    Ok(())
}
