//! End-to-end tests for the Linux TUN client mode.
//!
//! Each test re-executes itself in a fresh user + network namespace
//! (`unshare -Urn`). The test process runs the Hysteria client and the TUN
//! server; a nested network namespace created with `unshare -n` and connected
//! by a veth pair hosts the Hysteria server and the target echo servers. The
//! TUN auto-route therefore never captures the server's own traffic, and the
//! test exercises the same path as a real remote server.
//!
//! When unprivileged user/network namespaces, `/dev/net/tun`, veth pairs or
//! the `ip`/`nsenter` commands are unavailable, the tests skip themselves with
//! a message instead of failing.
#![cfg(target_os = "linux")]

use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, OnceLock, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use hysteria_r::{
    Client, Server,
    config::{Auth, ClientConfig, ClientTls, ServerConfig, ServerTls, Tun, TunAddress, TunRoute},
    tun::{TunEventLogger, TunServer, validate_config},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinHandle as TokioJoinHandle,
    time::{sleep, timeout},
};

const CHILD_ENV: &str = "HYSTERIA_TUN_NETNS_CHILD";
const HELPER_CERT: &str = "HYSTERIA_TUN_HELPER_CERT";
const HELPER_KEY: &str = "HYSTERIA_TUN_HELPER_KEY";
const HELPER_SECRET: &str = "HYSTERIA_TUN_HELPER_SECRET";
const HELPER_LISTEN: &str = "HYSTERIA_TUN_HELPER_LISTEN";

const SECRET: &str = "tun-test";
const TUN_NAME: &str = "hytun0";
const TARGET_PORT: u16 = 18080;
const HTTP_PORT: u16 = 18081;
const TARGET_V4: &str = "198.51.100.10";
const TARGET_V4_ALT: &str = "198.51.100.12";
const TARGET_V6: &str = "2001:db8::10";
const TARGET_V6_ALT: &str = "2001:db8::12";

const SERVER_V4: &str = "10.0.0.1";
const CLIENT_V4: &str = "10.0.0.2";

type ServerTask = TokioJoinHandle<Result<()>>;

// ---------------------------------------------------------------------------
// Helper: Hysteria server + target echo servers inside the nested netns.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "helper executed inside the server network namespace"]
async fn tun_server_helper() -> Result<()> {
    let cert = std::env::var(HELPER_CERT).context("missing helper cert")?;
    let key = std::env::var(HELPER_KEY).context("missing helper key")?;
    let secret = std::env::var(HELPER_SECRET).context("missing helper secret")?;
    let listen = std::env::var(HELPER_LISTEN).context("missing helper listen address")?;

    start_echo_servers().await?;
    let server = Server::bind(ServerConfig {
        listen,
        auth: Auth {
            kind: "password".into(),
            password: secret,
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.into(),
            key: key.into(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await?;
    let addr = server.local_addr()?;
    println!("server ready {addr}");
    std::io::stdout()
        .flush()
        .context("flushing helper stdout")?;
    server.run().await
}

async fn start_echo_servers() -> Result<()> {
    let tcp_v4 = TcpListener::bind(("0.0.0.0", TARGET_PORT)).await?;
    spawn_tcp_echo(tcp_v4);
    // Bind IPv6 listeners to the exact target addresses so they can coexist
    // with the IPv4 listener on the same port.
    for target in [TARGET_V6, TARGET_V6_ALT] {
        let listener = TcpListener::bind(socket_addr(target, TARGET_PORT)).await?;
        spawn_tcp_echo(listener);
    }

    // UDP echo servers are bound to the exact target addresses so responses
    // carry the target address as their source.
    for target in [TARGET_V4, TARGET_V4_ALT, TARGET_V6, TARGET_V6_ALT] {
        let socket = UdpSocket::bind(socket_addr(target, TARGET_PORT)).await?;
        spawn_udp_echo(socket);
    }

    // A tiny HTTP server for an application-level request through the TUN.
    for target in [TARGET_V4, TARGET_V6] {
        let listener = TcpListener::bind(socket_addr(target, HTTP_PORT)).await?;
        spawn_http(listener);
    }
    Ok(())
}

fn spawn_http(listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(len) => {
                            request.extend_from_slice(&buf[..len]);
                            if request.windows(4).any(|window| window == b"\r\n\r\n")
                                || request.len() > 8192
                            {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let body = b"hello-from-tun";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
}

fn spawn_tcp_echo(listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                // Wait for the client's half-close (FIN), then echo everything
                // back and close. This verifies that TUN TCP relays propagate
                // half-closes in both directions.
                let mut data = Vec::new();
                if stream.read_to_end(&mut data).await.is_err() {
                    return;
                }
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&data);
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
}

fn spawn_udp_echo(socket: UdpSocket) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..len]);
            let _ = socket.send_to(&reply, from).await;
        }
    });
}

// ---------------------------------------------------------------------------
// Netns and command helpers.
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

fn socket_addr(ip: &str, port: u16) -> SocketAddr {
    let text = if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    text.parse().expect("valid socket address")
}

fn tools_available() -> bool {
    ["unshare", "nsenter", "ip", "sh"].iter().all(|program| {
        Command::new(program)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    })
}

fn can_run_tun_netns_tests() -> bool {
    if !Path::new("/dev/net/tun").exists() {
        return false;
    }
    let script = "ip link set lo up \
        && unshare -n true \
        && ip link add v0 type veth peer name v1 \
        && ip link del v0 \
        && ip tuntap add dev tunprobe mode tun \
        && ip link set dev tunprobe mtu 1500 up \
        && ip link del tunprobe \
        && ip rule add priority 9001 lookup 2022 \
        && ip rule del priority 9001";
    Command::new("unshare")
        .args(["-Urn", "--", "sh", "-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn netns_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| tools_available() && can_run_tun_netns_tests())
}

fn ping_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        Command::new("ping")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    })
}

/// Run the current test in a fresh user + network namespace.
fn run_in_netns(test_name: &str, available: fn() -> bool) -> Result<()> {
    if !available() {
        eprintln!(
            "skipping {test_name}: unprivileged user/network namespaces, /dev/net/tun, veth or policy routing unavailable"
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
// Lab: nested server netns, veth pair, helper process, certs.
// ---------------------------------------------------------------------------

struct Netns {
    child: Child,
    veth: bool,
}

impl Netns {
    fn start() -> Result<Self> {
        let child = Command::new("unshare")
            .args(["-n", "sleep", "300"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("starting server network namespace")?;
        Ok(Self { child, veth: false })
    }

    fn pid(&self) -> String {
        self.child.id().to_string()
    }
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
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Lab {
    netns: Netns,
    helper: Child,
    _reader: JoinHandle<()>,
    server_addr: SocketAddr,
}

impl Lab {
    /// Set up the veth pair, nested netns, target addresses and server helper.
    fn start(dir: &Path) -> Result<Self> {
        run_command("ip", &["link", "set", "lo", "up"])?;

        let credentials = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        std::fs::write(&cert, credentials.cert.pem())?;
        std::fs::write(&key, credentials.signing_key.serialize_pem())?;

        let mut netns = Netns::start()?;
        let pid = netns.pid();

        run_command(
            "ip",
            &[
                "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
            ],
        )?;
        netns.veth = true;
        run_command(
            "ip",
            &["addr", "add", &format!("{CLIENT_V4}/24"), "dev", "veth0"],
        )?;
        run_command("ip", &["link", "set", "veth0", "up"])?;
        move_to_netns("veth1", &pid)?;

        let script = format!(
            "ip link set lo up \
             && ip link set veth1 up \
             && ip addr add {SERVER_V4}/24 dev veth1 \
             && ip addr add {TARGET_V4}/32 dev lo \
             && ip addr add {TARGET_V4_ALT}/32 dev lo \
             && ip -6 addr add {TARGET_V6}/128 dev lo nodad \
             && ip -6 addr add {TARGET_V6_ALT}/128 dev lo nodad"
        );
        run_nsenter(&pid, &["sh", "-c", &script])?;

        let exe = std::env::current_exe()?;
        let mut helper = Command::new("nsenter")
            .args(["-t", &pid, "-n", "--"])
            .arg(&exe)
            .args(["--ignored", "--exact", "tun_server_helper", "--nocapture"])
            .env(HELPER_CERT, &cert)
            .env(HELPER_KEY, &key)
            .env(HELPER_SECRET, SECRET)
            .env(HELPER_LISTEN, format!("{SERVER_V4}:0"))
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("starting server helper")?;

        let stdout = helper.stdout.take().context("helper stdout pipe missing")?;
        let (tx, rx) = mpsc::channel::<String>();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut seen = Vec::new();
        let server_addr = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(line) => {
                    if let Some(addr) = line.strip_prefix("server ready ") {
                        break addr
                            .trim()
                            .parse::<SocketAddr>()
                            .with_context(|| format!("invalid server ready address: {line:?}"))?;
                    }
                    seen.push(line);
                }
                Err(error) => {
                    let _ = helper.kill();
                    let _ = helper.wait();
                    bail!("server helper did not become ready ({error}); output: {seen:?}");
                }
            }
        };

        Ok(Self {
            netns,
            helper,
            _reader: reader,
            server_addr,
        })
    }

    async fn client(&self, cert: &Path) -> Result<Client> {
        let cfg = ClientConfig {
            server: self.server_addr.to_string(),
            auth: SECRET.into(),
            tls: ClientTls {
                sni: "localhost".into(),
                ca: Some(cert.to_path_buf()),
                ..Default::default()
            },
            ..Default::default()
        };
        Client::new(cfg).await
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.helper.kill();
        let _ = self.helper.wait();
        // `netns` drops afterwards and removes the veth pair and netns process.
        let _ = &self.netns;
    }
}

// ---------------------------------------------------------------------------
// TUN lifecycle helpers and probes.
// ---------------------------------------------------------------------------

fn tun_config(name: &str, mtu: u32, timeout: &str, route: TunRoute) -> Tun {
    Tun {
        name: name.into(),
        mtu: Some(mtu),
        timeout: Some(timeout.into()),
        address: TunAddress::default(),
        route: Some(route),
    }
}

#[derive(Default)]
struct RecordingLogger {
    events: Mutex<Vec<String>>,
}

impl RecordingLogger {
    fn push(&self, event: String) {
        self.events.lock().unwrap().push(event);
    }

    fn snapshot(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    fn count(&self, predicate: impl Fn(&str) -> bool) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| predicate(event))
            .count()
    }
}

impl TunEventLogger for RecordingLogger {
    fn tcp_request(&self, addr: &str, req_addr: &str) {
        self.push(format!("tcp_request {addr} -> {req_addr}"));
    }

    fn tcp_error(&self, addr: &str, req_addr: &str, error: Option<&anyhow::Error>) {
        match error {
            Some(error) => self.push(format!("tcp_error {addr} -> {req_addr}: {error:#}")),
            None => self.push(format!("tcp_closed {addr} -> {req_addr}")),
        }
    }

    fn udp_request(&self, addr: &str) {
        self.push(format!("udp_request {addr}"));
    }

    fn udp_error(&self, addr: &str, error: Option<&anyhow::Error>) {
        match error {
            Some(error) => self.push(format!("udp_error {addr}: {error:#}")),
            None => self.push(format!("udp_closed {addr}")),
        }
    }
}

async fn wait_for_event(
    logger: &RecordingLogger,
    predicate: impl Fn(&str) -> bool,
    wait: Duration,
) -> Result<String> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(event) = logger.snapshot().into_iter().find(|event| predicate(event)) {
            return Ok(event);
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for event; recorded events: {:?}",
                logger.snapshot()
            );
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn start_tun(
    client: Client,
    tun: &Tun,
    logger: Arc<RecordingLogger>,
) -> Result<(Option<ServerTask>, oneshot::Sender<()>)> {
    let server = TunServer::new(client, tun)?.with_logger(logger);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        server
            .run_with_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });
    let mut handle = Some(handle);
    wait_tun_ready(&mut handle, TUN_NAME).await?;
    Ok((handle, shutdown_tx))
}

async fn wait_tun_ready(handle: &mut Option<ServerTask>, if_name: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if handle.as_ref().is_some_and(TokioJoinHandle::is_finished) {
            let result = handle.take().expect("handle present").await;
            bail!("TUN server exited before becoming ready: {result:?}");
        }
        let link = run_command("ip", &["link", "show", "dev", if_name]).unwrap_or_default();
        let rules = run_command("ip", &["-4", "rule", "show"]).unwrap_or_default();
        let routes =
            run_command("ip", &["-4", "route", "show", "table", "2022"]).unwrap_or_default();
        if link.contains("UP") && rules.contains("9001:") && !routes.trim().is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("TUN did not become ready\nlink: {link}\nrules: {rules}\nroutes: {routes}");
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn stop_tun(handle: Option<ServerTask>, shutdown: oneshot::Sender<()>) -> Result<()> {
    let _ = shutdown.send(());
    let handle = handle.context("TUN task missing")?;
    match timeout(Duration::from_secs(10), handle).await {
        Ok(result) => result??,
        Err(_) => bail!("TUN shutdown timed out"),
    }
    Ok(())
}

async fn wait_cleanup(if_name: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rules4 = run_command("ip", &["-4", "rule", "show"]).unwrap_or_default();
        let rules6 = run_command("ip", &["-6", "rule", "show"]).unwrap_or_default();
        let routes4 =
            run_command("ip", &["-4", "route", "show", "table", "2022"]).unwrap_or_default();
        let routes6 =
            run_command("ip", &["-6", "route", "show", "table", "2022"]).unwrap_or_default();
        let link_gone = run_command("ip", &["link", "show", "dev", if_name]).is_err();
        let rules_gone = !rules4.contains("9000:")
            && !rules4.contains("9001:")
            && !rules6.contains("9000:")
            && !rules6.contains("9001:");
        let routes_gone = routes4.trim().is_empty() && routes6.trim().is_empty();
        if link_gone && rules_gone && routes_gone {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "TUN cleanup incomplete: link_gone={link_gone} rules_gone={rules_gone} routes_gone={routes_gone}\nrules4: {rules4}\nrules6: {rules6}\nroutes4: {routes4}\nroutes6: {routes6}"
            );
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn route_get(target: &str, ipv6: bool) -> Result<String> {
    let flag = if ipv6 { "-6" } else { "-4" };
    run_command("ip", &[flag, "route", "get", target])
}

fn ping(target: &str, ipv6: bool) -> Result<()> {
    let mut command = Command::new("ping");
    if ipv6 {
        command.arg("-6");
    }
    command.args(["-c", "1", "-W", "2", target]);
    let output = command.output().context("running ping")?;
    ensure!(
        output.status.success(),
        "ping {target} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn ping_fails(target: &str, ipv6: bool) -> Result<()> {
    let mut command = Command::new("ping");
    if ipv6 {
        command.arg("-6");
    }
    command.args(["-c", "1", "-W", "1", target]);
    let output = command.output().context("running ping")?;
    ensure!(
        !output.status.success(),
        "ping {target} unexpectedly succeeded"
    );
    Ok(())
}

async fn tcp_echo(target: SocketAddr, payload: &[u8]) -> Result<SocketAddr> {
    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(target))
        .await
        .context("TCP connect timed out")??;
    ensure!(stream.peer_addr()? == target, "peer address mismatch");
    let local = stream.local_addr()?;
    stream.write_all(payload).await?;
    // Half-close the write direction; the echo server replies only after FIN.
    stream.shutdown().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut reply))
        .await
        .context("TCP echo read timed out")??;
    let mut expected = b"echo:".to_vec();
    expected.extend_from_slice(payload);
    ensure!(
        reply == expected,
        "TCP echo mismatch: got {} bytes, expected {} bytes",
        reply.len(),
        expected.len()
    );
    Ok(local)
}

async fn http_get(target: SocketAddr) -> Result<String> {
    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(target))
        .await
        .context("HTTP connect timed out")??;
    let local = stream.local_addr()?;
    ensure!(
        local.ip().to_string() == "100.100.100.101",
        "unexpected HTTP source address {local}"
    );
    stream
        .write_all(b"GET /tun-test HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .context("HTTP response timed out")??;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

async fn wait_link_ready(handle: &mut Option<ServerTask>, if_name: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if handle.as_ref().is_some_and(TokioJoinHandle::is_finished) {
            let result = handle.take().expect("handle present").await;
            bail!("TUN server exited before becoming ready: {result:?}");
        }
        let link = run_command("ip", &["link", "show", "dev", if_name]).unwrap_or_default();
        if link.contains("UP") {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("TUN interface {if_name} did not come up: {link}");
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn udp_multi_echo(
    targets: &[SocketAddr],
    payloads: &[&[u8]],
) -> Result<(UdpSocket, SocketAddr)> {
    ensure!(
        !targets.is_empty() && targets.len() == payloads.len(),
        "invalid UDP probe"
    );
    let bind = if targets[0].is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    let local = socket.local_addr()?;
    for (target, payload) in targets.iter().zip(payloads) {
        socket.send_to(payload, target).await?;
    }
    let mut remaining: Vec<(SocketAddr, Vec<u8>)> = targets
        .iter()
        .zip(payloads)
        .map(|(target, payload)| {
            let mut expected = b"echo:".to_vec();
            expected.extend_from_slice(payload);
            (*target, expected)
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = vec![0u8; 65536];
    while !remaining.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("timed out waiting for UDP echoes; remaining: {remaining:?}");
        }
        let (len, from) = timeout(left, socket.recv_from(&mut buf))
            .await
            .context("UDP echo timeout")??;
        let Some(index) = remaining
            .iter()
            .position(|(target, expected)| *target == from && expected.as_slice() == &buf[..len])
        else {
            bail!(
                "unexpected UDP reply from {from}: {:?}",
                String::from_utf8_lossy(&buf[..len])
            );
        };
        remaining.remove(index);
    }
    Ok((socket, local))
}

// ---------------------------------------------------------------------------
// Test cases.
// ---------------------------------------------------------------------------

async fn tcp_udp_icmp_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lab = Lab::start(dir.path())?;
    let client = lab
        .client(&dir.path().join("cert.pem"))
        .await
        .context("creating Hysteria client")?;

    let route = TunRoute {
        ipv4: vec!["198.51.100.0/24".into()],
        ipv6: vec!["2001:db8::/64".into()],
        ..Default::default()
    };
    let tun = tun_config(TUN_NAME, 1400, "1s", route);
    let logger = Arc::new(RecordingLogger::default());
    let (handle, shutdown) = start_tun(client, &tun, logger.clone()).await?;

    // Interface, MTU, rules and routes were configured as requested.
    let link = run_command("ip", &["link", "show", "dev", TUN_NAME])?;
    ensure!(link.contains("mtu 1400"), "unexpected MTU: {link}");
    ensure!(link.contains("UP"), "TUN interface is not up: {link}");
    let rules4 = run_command("ip", &["-4", "rule", "show"])?;
    let rules6 = run_command("ip", &["-6", "rule", "show"])?;
    ensure!(
        rules4.contains("9000:") && rules4.contains("9001:"),
        "missing IPv4 rules: {rules4}"
    );
    ensure!(
        rules6.contains("9000:") && rules6.contains("9001:"),
        "missing IPv6 rules: {rules6}"
    );
    let routes4 = run_command("ip", &["-4", "route", "show", "table", "2022"])?;
    let routes6 = run_command("ip", &["-6", "route", "show", "table", "2022"])?;
    ensure!(
        routes4.contains("198.51.100.0/24"),
        "missing IPv4 route: {routes4}"
    );
    ensure!(
        routes6.contains("2001:db8::/64"),
        "missing IPv6 route: {routes6}"
    );

    // --- IPv4 TCP: large payload, segmentation at MTU 1400 and half-close.
    let target_v4 = socket_addr(TARGET_V4, TARGET_PORT);
    let payload: Vec<u8> = (0..(128 * 1024 + 37))
        .map(|index| (index % 251) as u8)
        .collect();
    let local = tcp_echo(target_v4, &payload).await?;
    ensure!(
        local.ip().to_string() == "100.100.100.101",
        "unexpected TUN source address {local}"
    );
    let request = wait_for_event(
        &logger,
        |event| event.starts_with("tcp_request ") && event.contains("198.51.100.10:18080"),
        Duration::from_secs(3),
    )
    .await?;
    ensure!(
        request.contains("100.100.100.101:"),
        "unexpected request event: {request}"
    );
    wait_for_event(
        &logger,
        |event| event.starts_with("tcp_closed ") && event.contains("198.51.100.10:18080"),
        Duration::from_secs(3),
    )
    .await?;

    // --- HTTP request through the TUN (application-level TCP path).
    let http_target = socket_addr(TARGET_V4, HTTP_PORT);
    let response = http_get(http_target).await?;
    ensure!(
        response.starts_with("HTTP/1.1 200 OK"),
        "unexpected HTTP response: {response:?}"
    );
    ensure!(
        response.contains("hello-from-tun"),
        "HTTP body missing: {response:?}"
    );
    wait_for_event(
        &logger,
        |event| event.starts_with("tcp_request ") && event.contains("198.51.100.10:18081"),
        Duration::from_secs(3),
    )
    .await?;

    // --- IPv4 UDP: two targets from the same TUN source address, including a
    // payload close to the MTU.
    let large_udp = vec![b'u'; 1200];
    let udp_targets = [
        socket_addr(TARGET_V4, TARGET_PORT),
        socket_addr(TARGET_V4_ALT, TARGET_PORT),
    ];
    let (udp_socket, udp_local) = udp_multi_echo(&udp_targets, &[b"alpha", &large_udp]).await?;
    let udp_source = format!("100.100.100.101:{}", udp_local.port());
    let udp_request = wait_for_event(
        &logger,
        |event| event.starts_with("udp_request ") && event.contains(&udp_source),
        Duration::from_secs(3),
    )
    .await?;
    ensure!(
        udp_request.ends_with(&udp_source),
        "unexpected UDP event: {udp_request}"
    );

    // The UDP session is closed after the 1s idle timeout; a new datagram from
    // the same source opens a fresh session.
    wait_for_event(
        &logger,
        |event| event.starts_with("udp_closed ") && event.contains(&udp_source),
        Duration::from_secs(5),
    )
    .await?;
    // Reuse the same local socket (same TUN source address) so the new
    // datagram opens a second session for that source.
    udp_socket.send_to(b"again", udp_targets[0]).await?;
    let mut udp_buf = [0u8; 64];
    let (len, from) = timeout(Duration::from_secs(5), udp_socket.recv_from(&mut udp_buf))
        .await
        .context("UDP echo after idle timed out")??;
    ensure!(
        from == udp_targets[0] && &udp_buf[..len] == b"echo:again",
        "unexpected UDP reply after idle from {from}"
    );
    let requests =
        logger.count(|event| event.starts_with("udp_request ") && event.contains(&udp_source));
    ensure!(
        requests >= 2,
        "expected a new UDP session after idle, got {requests}"
    );

    // --- TCP idle timeout: an established connection with no traffic is
    // closed after the 1s timeout.
    let mut idle_stream = timeout(Duration::from_secs(5), TcpStream::connect(target_v4))
        .await
        .context("idle TCP connect timed out")??;
    let idle_source = idle_stream.local_addr()?.to_string();
    idle_stream.write_all(b"hold").await?;
    wait_for_event(
        &logger,
        |event| event.starts_with("tcp_closed ") && event.contains(&idle_source),
        Duration::from_secs(5),
    )
    .await?;
    let mut buf = [0u8; 16];
    match timeout(Duration::from_secs(3), idle_stream.read(&mut buf)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(len)) => bail!("unexpected data after idle close: {:?}", &buf[..len]),
        Ok(Err(_)) => {}
        Err(_) => bail!("idle TCP connection was not closed"),
    }

    // --- IPv6 TCP and UDP through the TUN.
    let target_v6 = socket_addr(TARGET_V6, TARGET_PORT);
    let v6_payload = b"ipv6-through-tun".repeat(2048);
    let v6_local = tcp_echo(target_v6, &v6_payload).await?;
    ensure!(
        v6_local.ip().to_string() == "2001::ffff:ffff:ffff:fff1",
        "unexpected IPv6 TUN source address {v6_local}"
    );
    let v6_targets = [
        socket_addr(TARGET_V6, TARGET_PORT),
        socket_addr(TARGET_V6_ALT, TARGET_PORT),
    ];
    let _ = udp_multi_echo(&v6_targets, &[b"v6-alpha", &large_udp]).await?;

    // --- ICMP echo replies (v4 and v6) when ping is available.
    if ping_available() {
        ping(TARGET_V4, false)?;
        ping(TARGET_V6, true)?;
    } else {
        eprintln!("ping not available; skipping ICMP E2E assertions");
    }

    // --- Graceful shutdown removes rules, routes and the interface.
    stop_tun(handle, shutdown).await?;
    wait_cleanup(TUN_NAME).await?;
    Ok(())
}

async fn route_exclude_and_cleanup_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lab = Lab::start(dir.path())?;
    let client = lab
        .client(&dir.path().join("cert.pem"))
        .await
        .context("creating Hysteria client")?;

    // Empty route lists mean full default routes; excludes carve out the
    // server, loopback, multicast and the excluded target addresses.
    let route = TunRoute {
        ipv4: vec![],
        ipv6: vec![],
        ipv4_exclude: vec![
            "10.0.0.0/24".into(),
            "127.0.0.0/8".into(),
            "224.0.0.0/4".into(),
            "255.255.255.255/32".into(),
            "198.51.100.10/32".into(),
            "198.51.100.11/32".into(),
        ],
        ipv6_exclude: vec![
            "::1/128".into(),
            "fe80::/10".into(),
            "ff00::/8".into(),
            "2001:db8::10/128".into(),
        ],
    };
    // Simulate an unclean previous shutdown: the TUN device is gone, but our
    // policy rules were left behind. Starting the server must recognise and
    // remove this stale state instead of failing with a conflict.
    run_command("ip", &["tuntap", "add", "dev", TUN_NAME, "mode", "tun"])?;
    run_command("ip", &["link", "set", TUN_NAME, "up"])?;
    run_command(
        "ip",
        &[
            "-4",
            "route",
            "add",
            "198.51.100.0/24",
            "dev",
            TUN_NAME,
            "table",
            "2022",
        ],
    )?;
    run_command(
        "ip",
        &[
            "-4", "rule", "add", "priority", "9000", "iif", TUN_NAME, "lookup", "main",
        ],
    )?;
    run_command(
        "ip",
        &["-4", "rule", "add", "priority", "9001", "lookup", "2022"],
    )?;
    run_command(
        "ip",
        &[
            "-6", "rule", "add", "priority", "9000", "iif", TUN_NAME, "lookup", "main",
        ],
    )?;
    run_command(
        "ip",
        &["-6", "rule", "add", "priority", "9001", "lookup", "2022"],
    )?;
    run_command("ip", &["link", "del", TUN_NAME])?;

    let tun = tun_config(TUN_NAME, 1500, "5s", route);
    let logger = Arc::new(RecordingLogger::default());
    let (handle, shutdown) = start_tun(client, &tun, logger.clone()).await?;

    // The routing table points included targets at the TUN while excluded
    // destinations fall through to the main table.
    let included_v4 = route_get(TARGET_V4_ALT, false)?;
    ensure!(
        included_v4.contains(TUN_NAME),
        "included v4 target not routed to TUN: {included_v4}"
    );
    ensure!(
        route_get(TARGET_V4, false).is_err(),
        "excluded v4 target has a route"
    );
    let server_route = route_get(SERVER_V4, false)?;
    ensure!(
        server_route.contains("veth0"),
        "server route should stay on veth0: {server_route}"
    );
    let loopback_route = route_get("127.0.0.1", false)?;
    ensure!(
        loopback_route.contains("dev lo"),
        "loopback route changed: {loopback_route}"
    );
    let included_v6 = route_get(TARGET_V6_ALT, true)?;
    ensure!(
        included_v6.contains(TUN_NAME),
        "included v6 target not routed to TUN: {included_v6}"
    );
    ensure!(
        route_get(TARGET_V6, true).is_err(),
        "excluded v6 target has a route"
    );

    // Excluded target: connection fails without ever reaching the TUN.
    let excluded_v4 = socket_addr(TARGET_V4, TARGET_PORT);
    if let Ok(Ok(_)) = timeout(Duration::from_secs(3), TcpStream::connect(excluded_v4)).await {
        bail!("excluded target {excluded_v4} unexpectedly connected");
    }
    ensure!(
        logger.count(|event| event.contains("198.51.100.10")) == 0,
        "excluded target reached the TUN: {:?}",
        logger.snapshot()
    );

    // Included targets work through the TUN.
    tcp_echo(socket_addr(TARGET_V4_ALT, TARGET_PORT), b"included-v4").await?;
    let _ = udp_multi_echo(
        &[socket_addr(TARGET_V4_ALT, TARGET_PORT)],
        &[b"included-udp"],
    )
    .await?;
    tcp_echo(socket_addr(TARGET_V6_ALT, TARGET_PORT), b"included-v6").await?;
    ensure!(
        logger.count(
            |event| event.starts_with("tcp_request ") && event.contains("198.51.100.12:18080")
        ) >= 1,
        "included target was not forwarded: {:?}",
        logger.snapshot()
    );

    if ping_available() {
        ping(TARGET_V4_ALT, false)?;
        ping_fails(TARGET_V4, false)?;
        ping(TARGET_V6_ALT, true)?;
        ping_fails(TARGET_V6, true)?;
    }

    // Aborting the TUN task (without graceful shutdown) must still clean up
    // the rules, routes and interface.
    let handle = handle.context("TUN task missing")?;
    handle.abort();
    let _ = handle.await;
    let _ = shutdown.send(());
    wait_cleanup(TUN_NAME).await?;
    Ok(())
}

async fn manual_route_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lab = Lab::start(dir.path())?;
    let client = lab
        .client(&dir.path().join("cert.pem"))
        .await
        .context("creating Hysteria client")?;

    // Without `tun.route`, the interface is created and brought up but no
    // policy rules or table routes are installed; the user routes manually.
    let tun = Tun {
        name: TUN_NAME.into(),
        mtu: Some(1500),
        timeout: Some("5s".into()),
        address: TunAddress::default(),
        route: None,
    };
    // Stale rules from a previous auto-route run must be cleaned even when
    // auto-route is disabled for this run.
    run_command("ip", &["tuntap", "add", "dev", TUN_NAME, "mode", "tun"])?;
    run_command("ip", &["link", "set", TUN_NAME, "up"])?;
    run_command(
        "ip",
        &[
            "-4", "rule", "add", "priority", "9000", "iif", TUN_NAME, "lookup", "main",
        ],
    )?;
    run_command(
        "ip",
        &["-4", "rule", "add", "priority", "9001", "lookup", "2022"],
    )?;
    run_command("ip", &["link", "del", TUN_NAME])?;

    let logger = Arc::new(RecordingLogger::default());
    let server = TunServer::new(client, &tun)?.with_logger(logger);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut handle = Some(tokio::spawn(async move {
        server
            .run_with_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    }));
    wait_link_ready(&mut handle, TUN_NAME).await?;

    let rules4 = run_command("ip", &["-4", "rule", "show"])?;
    ensure!(
        !rules4.contains("9000:") && !rules4.contains("9001:"),
        "unexpected policy rules without tun.route: {rules4}"
    );
    let routes4 = run_command("ip", &["-4", "route", "show", "table", "2022"]).unwrap_or_default();
    ensure!(
        routes4.trim().is_empty(),
        "unexpected table 2022 routes without tun.route: {routes4}"
    );

    run_command(
        "ip",
        &["-4", "route", "add", "198.51.100.0/24", "dev", TUN_NAME],
    )?;
    let local = tcp_echo(socket_addr(TARGET_V4, TARGET_PORT), b"manual-route").await?;
    ensure!(
        local.ip().to_string() == "100.100.100.101",
        "unexpected TUN source address {local}"
    );
    let _ = run_command(
        "ip",
        &["-4", "route", "del", "198.51.100.0/24", "dev", TUN_NAME],
    );

    stop_tun(handle, shutdown_tx).await?;
    wait_cleanup(TUN_NAME).await?;
    Ok(())
}

async fn client_run_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lab = Lab::start(dir.path())?;
    let route = TunRoute {
        ipv4: vec!["198.51.100.0/24".into()],
        ipv6: vec!["2001:db8::/64".into()],
        ..Default::default()
    };
    let cfg = ClientConfig {
        server: lab.server_addr.to_string(),
        auth: SECRET.into(),
        tls: ClientTls {
            sni: "localhost".into(),
            ca: Some(dir.path().join("cert.pem")),
            ..Default::default()
        },
        tun: Some(tun_config(TUN_NAME, 1500, "5s", route)),
        ..Default::default()
    };
    let client = Client::new(cfg).await.context("creating Hysteria client")?;
    let mut handle = Some(tokio::spawn(async move { client.run().await }));
    wait_tun_ready(&mut handle, TUN_NAME).await?;

    // TUN is the only configured listener; Client::run must still consider it
    // a listener and forward traffic through it.
    tcp_echo(socket_addr(TARGET_V4, TARGET_PORT), b"client-run").await?;
    let _ = udp_multi_echo(
        &[socket_addr(TARGET_V4_ALT, TARGET_PORT)],
        &[b"client-run-udp"],
    )
    .await?;

    // Dropping/aborting Client::run must clean up the TUN routes.
    let handle = handle.take().context("client run handle missing")?;
    handle.abort();
    let _ = handle.await;
    wait_cleanup(TUN_NAME).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test entry points.
// ---------------------------------------------------------------------------

#[test]
fn tun_config_validation() -> Result<()> {
    let mut cfg = Tun::default();
    ensure!(
        validate_config(&cfg).is_err(),
        "empty name must be rejected"
    );
    cfg.name = "utun8".into();
    ensure!(
        validate_config(&cfg).is_ok(),
        "valid config must be accepted"
    );
    cfg.address.ipv4 = "not-an-address".into();
    ensure!(
        validate_config(&cfg).is_err(),
        "bad address must be rejected"
    );
    cfg.address.ipv4 = String::new();
    cfg.mtu = Some(70_000);
    ensure!(validate_config(&cfg).is_err(), "bad MTU must be rejected");
    cfg.mtu = Some(1400);
    cfg.route = Some(TunRoute {
        ipv4: vec!["not-a-prefix".into()],
        ..Default::default()
    });
    ensure!(validate_config(&cfg).is_err(), "bad route must be rejected");
    Ok(())
}

#[tokio::test]
async fn tun_config_validated_by_client_new() -> Result<()> {
    let cfg = ClientConfig {
        server: "127.0.0.1:1".into(),
        auth: "test".into(),
        tun: Some(Tun::default()),
        ..Default::default()
    };
    let error = Client::new(cfg)
        .await
        .err()
        .context("Client::new should reject an empty tun.name")?
        .to_string();
    ensure!(
        error.contains("tun.name"),
        "unexpected validation error: {error}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_tcp_udp_icmp_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tun_tcp_udp_icmp_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(90), tcp_udp_icmp_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_route_exclude_and_cleanup() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tun_route_exclude_and_cleanup", netns_available);
    }
    timeout(Duration::from_secs(90), route_exclude_and_cleanup_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_manual_route_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tun_manual_route_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(90), manual_route_case()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_client_run_end_to_end() -> Result<()> {
    if !in_child_netns() {
        return run_in_netns("tun_client_run_end_to_end", netns_available);
    }
    timeout(Duration::from_secs(90), client_run_case()).await??;
    Ok(())
}
