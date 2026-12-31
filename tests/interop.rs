//! Optional cross-implementation interop tests against the official Hysteria v2.14.1 binary.
//!
//! These tests are `#[ignore]`d because they need an external Go binary. Point
//! `HYSTERIA_OFFICIAL` at a locally built official `hysteria` v2.14.1 executable:
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official \
//!     cargo test --release --locked --test interop -- --ignored --nocapture
//! ```
//!
//! When `HYSTERIA_OFFICIAL` is unset or empty every test prints a `SKIP` line and
//! returns successfully, so an explicit `--ignored` run on a machine without the
//! official binary is harmless. Setting it to a missing or non-executable file is
//! an error.
//!
//! Matrix:
//! - default QUIC: Rust server <-> official client and official server <-> Rust
//!   client, each with TCP echo, UDP echo (small and fragmented) and speedtest.
//! - Salamander regression: both directions, TCP + UDP + speedtest.
//! - Gecko: both directions, TCP + UDP (small and fragmented).
//! - Port hopping: both directions inside `unshare -Urn` with the exact
//!   `iptables -t nat OUTPUT -p udp --dport 20000:20002 -j REDIRECT --to-ports
//!   <port>` rule (preceded by targetless per-port accounting rules); traffic
//!   must keep working after the client switches destination ports.
//! - ECH: Rust client -> official ECH server, including automatic retry with
//!   the server's retry configs after a mismatched config, and both inline
//!   base64 and PEM file inputs. Server-side ECH termination and fail-closed
//!   rejection tests live in `tests/ech.rs` / `tests/interop_ech.rs`.
//!
//! Port-hopping isolation: the outer test only invokes `unshare -Urn`. `ip link
//! set lo up` and the iptables rules are created by the re-executed inner test
//! inside the fresh network namespace, which is destroyed when that process
//! exits. The inner test refuses to run if loopback is already up, so a stray
//! `HYSTERIA_INTEROP_NETNS=1` on the host cannot modify the host network.
//!
//! Every case creates its own temporary certificate, ephemeral ports, forwarding
//! listeners and log files under a temporary directory, and kills its child
//! processes on drop (including panic paths).

use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, sleep, timeout},
};

const AUTH_PASSWORD: &str = "interop-test-secret";
const SALAMANDER_PASSWORD: &str = "salamander-interop-pass";
const GECKO_PASSWORD: &str = "gecko-interop-pass";
const ECH_INNER_NAME: &str = "inner.example.com";
const ECH_PUBLIC_NAME: &str = "public.example.com";
/// Destination ports the client is configured to hop over.
const HOP_PORTS: [u16; 3] = [20000, 20001, 20002];
/// Port range written in the client profile.
const HOP_RANGE: &str = "20000-20002";
/// Minimum interval accepted by both implementations is 5s.
const HOP_INTERVAL: &str = "5s";
const HOP_WAIT: Duration = Duration::from_secs(30);
const SPEEDTEST_BYTES: &str = "262144";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Impl {
    Rust,
    Official,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObfsKind {
    None,
    Salamander,
    Gecko,
}

#[derive(Clone, Copy, Debug)]
struct InteropSpec {
    name: &'static str,
    server: Impl,
    client: Impl,
    obfs: ObfsKind,
    /// Rust client -> official ECH server (including negative ECH probes).
    ech: bool,
    /// Port hopping inside a `unshare -Urn` network namespace.
    hop: bool,
    /// Run a speedtest through the client profile after TCP/UDP echo.
    speedtest: bool,
}

// ---------------------------------------------------------------------------
// Test entry points
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn default_quic_rust_server_official_client() -> Result<()> {
    let name = "default_quic_rust_server_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Rust,
            client: Impl::Official,
            obfs: ObfsKind::None,
            ech: false,
            hop: false,
            speedtest: true,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn default_quic_official_server_rust_client() -> Result<()> {
    let name = "default_quic_official_server_rust_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Official,
            client: Impl::Rust,
            obfs: ObfsKind::None,
            ech: false,
            hop: false,
            speedtest: true,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn salamander_rust_server_official_client() -> Result<()> {
    let name = "salamander_rust_server_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Rust,
            client: Impl::Official,
            obfs: ObfsKind::Salamander,
            ech: false,
            hop: false,
            speedtest: true,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn salamander_official_server_rust_client() -> Result<()> {
    let name = "salamander_official_server_rust_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Official,
            client: Impl::Rust,
            obfs: ObfsKind::Salamander,
            ech: false,
            hop: false,
            speedtest: true,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn gecko_rust_server_official_client() -> Result<()> {
    let name = "gecko_rust_server_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Rust,
            client: Impl::Official,
            obfs: ObfsKind::Gecko,
            ech: false,
            hop: false,
            speedtest: false,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn gecko_official_server_rust_client() -> Result<()> {
    let name = "gecko_official_server_rust_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Official,
            client: Impl::Rust,
            obfs: ObfsKind::Gecko,
            ech: false,
            hop: false,
            speedtest: false,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.1 binary"]
async fn ech_rust_client_official_server() -> Result<()> {
    let name = "ech_rust_client_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    run_interop(
        &official,
        InteropSpec {
            name,
            server: Impl::Official,
            client: Impl::Rust,
            obfs: ObfsKind::None,
            ech: true,
            hop: false,
            speedtest: true,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with iptables"]
async fn port_hopping_rust_client_official_server() -> Result<()> {
    let name = "port_hopping_rust_client_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if in_netns() {
        return run_interop(
            &official,
            InteropSpec {
                name,
                server: Impl::Official,
                client: Impl::Rust,
                obfs: ObfsKind::None,
                ech: false,
                hop: true,
                speedtest: false,
            },
        )
        .await;
    }
    reexec_in_netns(name, &official).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with iptables"]
async fn port_hopping_official_client_rust_server() -> Result<()> {
    let name = "port_hopping_official_client_rust_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if in_netns() {
        return run_interop(
            &official,
            InteropSpec {
                name,
                server: Impl::Rust,
                client: Impl::Official,
                obfs: ObfsKind::None,
                ech: false,
                hop: true,
                speedtest: false,
            },
        )
        .await;
    }
    reexec_in_netns(name, &official).await
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

async fn run_interop(official: &Path, spec: InteropSpec) -> Result<()> {
    ensure!(
        spec.server != spec.client,
        "interop case {} must pair different implementations",
        spec.name
    );
    ensure!(
        !spec.ech || (spec.server == Impl::Official && spec.client == Impl::Rust),
        "ECH coverage is Rust client -> official ECH server only"
    );
    let workspace = Workspace::new()?;
    if let Err(error) = run_interop_inner(official, spec, &workspace).await {
        let server_log = fs::read_to_string(workspace.log("server")).unwrap_or_default();
        let client_log = fs::read_to_string(workspace.log("client")).unwrap_or_default();
        return Err(error.context(format!(
            "interop case `{}` failed\n--- server log ---\n{}\n--- client log ---\n{}",
            spec.name,
            tail(&server_log, 5000),
            tail(&client_log, 5000),
        )));
    }
    Ok(())
}

async fn run_interop_inner(
    official: &Path,
    spec: InteropSpec,
    workspace: &Workspace,
) -> Result<()> {
    if spec.hop {
        ensure!(
            in_netns(),
            "port hopping cases must run inside the `unshare -Urn` network namespace"
        );
        let ip = find_tool(&["ip"]).context("`ip` not found for netns setup")?;
        ensure_isolated_netns(&ip)?;
    }

    let echo = start_echo_servers().await?;
    let ports = reserve_ports(3)?;
    let server_port = ports[0];
    ensure!(
        !HOP_PORTS.contains(&server_port),
        "ephemeral server port {server_port} collides with hop range"
    );
    let server_addr = SocketAddr::from(([127, 0, 0, 1], server_port));
    let tcp_forward = SocketAddr::from(([127, 0, 0, 1], ports[1]));
    let udp_forward = SocketAddr::from(([127, 0, 0, 1], ports[2]));

    let cert_hosts = if spec.ech {
        format!("{ECH_INNER_NAME},{ECH_PUBLIC_NAME}")
    } else {
        "localhost".to_string()
    };
    let (cert, key) = generate_cert(official, workspace, &cert_hosts).await?;

    let (ech_key, ech_list) = if spec.ech {
        let (key_path, list) = generate_ech_key(official, workspace, "ech.pem", Some("42")).await?;
        (Some(key_path), Some(list))
    } else {
        (None, None)
    };

    let server_yaml = server_yaml(&ServerSpec {
        listen: server_addr,
        cert: &cert,
        key: &key,
        obfs: spec.obfs,
        ech_key: ech_key.as_deref(),
    })?;
    let server_config = workspace.write("server.yaml", &server_yaml)?;
    let mut server = spawn_server(
        spec.server,
        official,
        &server_config,
        &workspace.log("server"),
    )?;
    let server_ready: &[&str] = match spec.server {
        Impl::Rust => &["server ready"],
        Impl::Official => &["server up and running"],
    };
    let server_log = server
        .wait_log(server_ready, Duration::from_secs(12))
        .await?;

    if let Some(expected_list) = ech_list.as_deref() {
        ensure!(
            server_log.contains("ECH enabled"),
            "official ECH server did not report ECH enabled:\n{}",
            tail(&server_log, 3000)
        );
        ensure!(
            server_log.contains(expected_list),
            "official ECH server loaded a different ECH config list than `ech` generated:\n{}",
            tail(&server_log, 3000)
        );

        // A mismatched ECH config is rejected by the server, which returns
        // retry configs. The Rust client retries once with those configs and
        // must then connect; if ECH were not enforced, the initial offer would
        // have been accepted instead. Fail-closed rejection (server without
        // ECH keys) is covered by tests/ech.rs.
        let (_, wrong_list) = generate_ech_key(official, workspace, "wrong-ech.pem", None).await?;
        ensure!(
            wrong_list != expected_list,
            "generated wrong ECH list matches the good list"
        );
        let wrong_config = workspace.write(
            "client-wrong-ech.yaml",
            &ping_yaml(server_addr, &cert, ECH_INNER_NAME, &wrong_list)?,
        )?;
        let out = run_rust_ping(&wrong_config).await?;
        ensure!(
            out.status.success(),
            "Rust client with a mismatched ECH config did not recover via server retry configs:\n{}",
            describe_output(&out)
        );
        ensure!(
            String::from_utf8_lossy(&out.stdout).contains("RTT"),
            "Rust client ECH retry printed no RTT:\n{}",
            describe_output(&out)
        );

        // Positive probes: inline base64 (official recommended form) and the
        // official `ech.pem` file containing an `ECH CONFIGS` PEM block.
        let inline_config = workspace.write(
            "client-ping-ech.yaml",
            &ping_yaml(server_addr, &cert, ECH_INNER_NAME, expected_list)?,
        )?;
        let out = run_rust_ping(&inline_config).await?;
        ensure!(
            out.status.success(),
            "Rust client ECH ping with inline base64 failed:\n{}",
            describe_output(&out)
        );
        ensure!(
            String::from_utf8_lossy(&out.stdout).contains("RTT"),
            "Rust client ECH ping with inline base64 printed no RTT:\n{}",
            describe_output(&out)
        );

        let pem_path = ech_key.as_ref().expect("ECH key path is set");
        let file_config = workspace.write(
            "client-ping-ech-file.yaml",
            &ping_yaml(server_addr, &cert, ECH_INNER_NAME, path_str(pem_path)?)?,
        )?;
        let out = run_rust_ping(&file_config).await?;
        ensure!(
            out.status.success(),
            "Rust client ECH ping with official PEM file failed:\n{}",
            describe_output(&out)
        );
        ensure!(
            String::from_utf8_lossy(&out.stdout).contains("RTT"),
            "Rust client ECH ping with official PEM file printed no RTT:\n{}",
            describe_output(&out)
        );
    }

    let mut hop_rules = if spec.hop {
        let iptables = find_tool(&["iptables", "iptables-nft", "iptables-legacy"])
            .context("`iptables` not found in netns")?;
        Some(HopRules::install(iptables, server_port)?)
    } else {
        None
    };

    let client_yaml = client_yaml(&ClientSpec {
        server: if spec.hop {
            format!("127.0.0.1:{HOP_RANGE}")
        } else {
            server_addr.to_string()
        },
        ca: &cert,
        sni: if spec.ech {
            ECH_INNER_NAME
        } else {
            "localhost"
        },
        ech: ech_list.clone(),
        obfs: spec.obfs,
        hop: spec.hop,
        tcp_forward,
        udp_forward,
        echo_tcp: echo.tcp,
        echo_udp: echo.udp,
    })?;
    let client_config = workspace.write("client.yaml", &client_yaml)?;
    let mut client = spawn_client(
        spec.client,
        official,
        &client_config,
        &workspace.log("client"),
        spec.hop,
    )?;

    match spec.client {
        Impl::Rust => {
            let tcp_ready = format!("client ready {tcp_forward}");
            let udp_ready = format!("client ready {udp_forward}");
            client
                .wait_log(
                    &[tcp_ready.as_str(), udp_ready.as_str()],
                    Duration::from_secs(15),
                )
                .await?;
        }
        Impl::Official => {
            let log = client
                .wait_log(
                    &[
                        "connected to server",
                        "TCP forwarding listening",
                        "UDP forwarding listening",
                    ],
                    Duration::from_secs(15),
                )
                .await?;
            ensure!(
                log.contains("\"udpEnabled\": true"),
                "official client did not negotiate UDP with the Rust server (known ChromeParrot/datagram interaction):\n{}",
                tail(&log, 3000)
            );
        }
    }
    ensure!(
        client.is_running(),
        "client exited before traffic started:\n{}",
        tail(&client.log_text(), 4000)
    );

    if let Some(rules) = hop_rules.as_ref() {
        let (before, elapsed) = wait_for_hop(rules, tcp_forward.port(), udp_forward.port()).await?;
        tcp_roundtrip(tcp_forward.port(), 64 * 1024, 0x33)
            .await
            .context("post-hop TCP echo through the client forward failed")?;
        udp_roundtrip(udp_forward.port(), 3000, 0x44)
            .await
            .context("post-hop fragmented UDP echo through the client forward failed")?;
        ensure!(
            client.is_running(),
            "client exited after port hopping:\n{}",
            tail(&client.log_text(), 4000)
        );
        ensure!(
            server.is_running(),
            "server exited after port hopping:\n{}",
            tail(&server.log_text(), 4000)
        );
        if spec.client == Impl::Official {
            let log = client.log_text();
            ensure!(
                log.contains("Hop after"),
                "official client log has no `[UDPHop] Hop after` evidence:\n{}",
                tail(&log, 3000)
            );
        }
        let after = rules.counters()?;
        let hit: Vec<u16> = after
            .iter()
            .filter(|(_, packets)| **packets > 0)
            .map(|(port, _)| *port)
            .collect();
        eprintln!(
            "PASS {}: TCP+UDP before/after hop ok; port switch observed after {elapsed:?}; \
             iptables counters before={before:?} after={after:?}; destination ports hit={hit:?}",
            spec.name
        );
    } else {
        tcp_roundtrip(tcp_forward.port(), 128 * 1024, 0x11)
            .await
            .context("TCP echo through the client forward failed")?;
        udp_roundtrip(udp_forward.port(), 32, 0x22)
            .await
            .context("small UDP echo through the client forward failed")?;
        udp_roundtrip(udp_forward.port(), 3000, 0x23)
            .await
            .context("fragmented UDP echo through the client forward failed")?;
        let mut note = String::from("TCP(128KiB)+UDP(32B,3000B) ok");
        if spec.speedtest {
            let summary = run_speedtest(official, spec.client, &client_config).await?;
            note.push_str(&format!("; {summary}"));
        }
        eprintln!("PASS {}: {note}", spec.name);
    }

    client.stop();
    server.stop();
    if let Some(mut rules) = hop_rules.take() {
        rules.clear();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Process and network helpers
// ---------------------------------------------------------------------------

fn official_bin(test: &str) -> Result<Option<PathBuf>> {
    let Some(raw) = std::env::var_os("HYSTERIA_OFFICIAL") else {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is not set; point it at a local official Hysteria v2.14.1 binary to run interop tests"
        );
        return Ok(None);
    };
    if raw.is_empty() {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is empty; point it at a local official Hysteria v2.14.1 binary to run interop tests"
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
    #[cfg(unix)]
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

fn rust_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hysteria-r"))
}

fn in_netns() -> bool {
    std::env::var_os("HYSTERIA_INTEROP_NETNS").is_some()
}

fn find_tool(names: &[&str]) -> Option<PathBuf> {
    for name in names {
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        for dir in [
            "/usr/bin",
            "/usr/sbin",
            "/bin",
            "/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
        ] {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

struct Workspace {
    dir: TempDir,
}

impl Workspace {
    fn new() -> Result<Self> {
        Ok(Self {
            dir: tempfile::tempdir().context("creating interop temp dir")?,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> Result<PathBuf> {
        let path = self.path(name);
        fs::write(&path, content).with_context(|| format!("writing {}", path.display()))?;
        Ok(path)
    }

    fn log(&self, name: &str) -> PathBuf {
        self.path(&format!("{name}.log"))
    }
}

struct Proc {
    name: String,
    log: PathBuf,
    child: Child,
}

impl Proc {
    fn spawn(
        name: &str,
        log: &Path,
        program: &Path,
        args: &[String],
        envs: &[(&str, &str)],
    ) -> Result<Self> {
        let file = fs::File::create(log)
            .with_context(|| format!("creating {name} log {}", log.display()))?;
        let stderr = file
            .try_clone()
            .with_context(|| format!("cloning {name} log handle"))?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(stderr));
        for (key, value) in envs {
            command.env(key, value);
        }
        let child = command
            .spawn()
            .with_context(|| format!("spawning {name}: {}", program.display()))?;
        Ok(Self {
            name: name.to_string(),
            log: log.to_path_buf(),
            child,
        })
    }

    fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn wait_log(&mut self, needles: &[&str], wait: Duration) -> Result<String> {
        let deadline = Instant::now() + wait;
        loop {
            let text = self.log_text();
            if needles.iter().all(|needle| text.contains(needle)) {
                return Ok(text);
            }
            if let Some(status) = self.child.try_wait().context("polling child process")? {
                bail!(
                    "{} exited early with {status} while waiting for {needles:?}; log:\n{}",
                    self.name,
                    tail(&text, 6000)
                );
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out after {wait:?} waiting for {needles:?} in {} log:\n{}",
                    self.name,
                    tail(&text, 6000)
                );
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn run_capture(program: &Path, args: &[String], wait: Duration) -> Result<Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    match timeout(wait, command.output()).await {
        Ok(output) => {
            output.with_context(|| format!("running {} {}", program.display(), args.join(" ")))
        }
        Err(_) => bail!(
            "command timed out after {wait:?}: {} {}",
            program.display(),
            args.join(" ")
        ),
    }
}

fn describe_output(out: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        tail(&String::from_utf8_lossy(&out.stdout), 4000),
        tail(&String::from_utf8_lossy(&out.stderr), 4000)
    )
}

fn tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else {
        let skip = count - max_chars;
        format!("...{}", text.chars().skip(skip).collect::<String>())
    }
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str().context("path is not valid UTF-8")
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

fn obfs_yaml(kind: ObfsKind) -> Option<String> {
    match kind {
        ObfsKind::None => None,
        ObfsKind::Salamander => Some(format!(
            "obfs:\n  type: salamander\n  salamander:\n    password: {}\n",
            yaml_quote(SALAMANDER_PASSWORD)
        )),
        ObfsKind::Gecko => Some(format!(
            "obfs:\n  type: gecko\n  gecko:\n    password: {}\n    minPacketSize: 512\n    maxPacketSize: 1200\n",
            yaml_quote(GECKO_PASSWORD)
        )),
    }
}

struct ServerSpec<'a> {
    listen: SocketAddr,
    cert: &'a Path,
    key: &'a Path,
    obfs: ObfsKind,
    ech_key: Option<&'a Path>,
}

fn server_yaml(spec: &ServerSpec<'_>) -> Result<String> {
    let mut yaml = String::new();
    yaml.push_str(&format!("listen: {}\n", spec.listen));
    yaml.push_str("tls:\n");
    yaml.push_str(&format!("  cert: {}\n", yaml_quote(path_str(spec.cert)?)));
    yaml.push_str(&format!("  key: {}\n", yaml_quote(path_str(spec.key)?)));
    yaml.push_str("auth:\n  type: password\n");
    yaml.push_str(&format!("  password: {}\n", yaml_quote(AUTH_PASSWORD)));
    yaml.push_str("speedTest: true\nudpIdleTimeout: 60s\n");
    if let Some(ech_key) = spec.ech_key {
        yaml.push_str("ech:\n");
        yaml.push_str(&format!("  keyPath: {}\n", yaml_quote(path_str(ech_key)?)));
    }
    if let Some(obfs) = obfs_yaml(spec.obfs) {
        yaml.push_str(&obfs);
    }
    Ok(yaml)
}

struct ClientSpec<'a> {
    server: String,
    ca: &'a Path,
    sni: &'a str,
    ech: Option<String>,
    obfs: ObfsKind,
    hop: bool,
    tcp_forward: SocketAddr,
    udp_forward: SocketAddr,
    echo_tcp: SocketAddr,
    echo_udp: SocketAddr,
}

fn client_yaml(spec: &ClientSpec<'_>) -> Result<String> {
    let mut yaml = String::new();
    yaml.push_str(&format!("server: {}\n", spec.server));
    yaml.push_str(&format!("auth: {}\n", yaml_quote(AUTH_PASSWORD)));
    yaml.push_str("tls:\n");
    yaml.push_str(&format!("  sni: {}\n", yaml_quote(spec.sni)));
    yaml.push_str(&format!("  ca: {}\n", yaml_quote(path_str(spec.ca)?)));
    if let Some(ech) = &spec.ech {
        yaml.push_str(&format!("  ech: {}\n", yaml_quote(ech)));
    }
    if let Some(obfs) = obfs_yaml(spec.obfs) {
        yaml.push_str(&obfs);
    }
    if spec.hop {
        yaml.push_str(&format!(
            "transport:\n  type: udp\n  udp:\n    hopInterval: {HOP_INTERVAL}\n"
        ));
    }
    yaml.push_str("tcpForwarding:\n");
    yaml.push_str(&format!(
        "  - listen: {}\n    remote: {}\n",
        spec.tcp_forward, spec.echo_tcp
    ));
    yaml.push_str("udpForwarding:\n");
    yaml.push_str(&format!(
        "  - listen: {}\n    remote: {}\n    timeout: 60s\n",
        spec.udp_forward, spec.echo_udp
    ));
    Ok(yaml)
}

fn ping_yaml(server: SocketAddr, ca: &Path, sni: &str, ech: &str) -> Result<String> {
    Ok(format!(
        "server: {server}\nauth: {}\ntls:\n  sni: {}\n  ca: {}\n  ech: {}\n",
        yaml_quote(AUTH_PASSWORD),
        yaml_quote(sni),
        yaml_quote(path_str(ca)?),
        yaml_quote(ech)
    ))
}

async fn generate_cert(
    official: &Path,
    workspace: &Workspace,
    hosts: &str,
) -> Result<(PathBuf, PathBuf)> {
    let cert = workspace.path("server.crt");
    let key = workspace.path("server.key");
    let args = vec![
        "cert".to_string(),
        "--host".into(),
        hosts.into(),
        "--cert".into(),
        path_str(&cert)?.into(),
        "--key".into(),
        path_str(&key)?.into(),
        "--overwrite".into(),
        "--disable-update-check".into(),
    ];
    let out = run_capture(official, &args, Duration::from_secs(15)).await?;
    ensure!(
        out.status.success(),
        "official `cert` failed:\n{}",
        describe_output(&out)
    );
    ensure!(
        cert.is_file() && key.is_file(),
        "official `cert` did not create {} and {}",
        cert.display(),
        key.display()
    );
    Ok((cert, key))
}

async fn generate_ech_key(
    official: &Path,
    workspace: &Workspace,
    filename: &str,
    config_id: Option<&str>,
) -> Result<(PathBuf, String)> {
    let key_path = workspace.path(filename);
    let mut args = vec![
        "ech".to_string(),
        "--public-name".into(),
        ECH_PUBLIC_NAME.into(),
        "--output".into(),
        path_str(&key_path)?.into(),
        "--overwrite".into(),
        "--disable-update-check".into(),
    ];
    if let Some(id) = config_id {
        args.push("--config-id".into());
        args.push(id.into());
    }
    let out = run_capture(official, &args, Duration::from_secs(15)).await?;
    ensure!(
        out.status.success(),
        "official `ech` failed:\n{}",
        describe_output(&out)
    );
    ensure!(
        key_path.is_file(),
        "official `ech` did not create {}",
        key_path.display()
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let list = stdout
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("ech:")
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_string)
        .with_context(|| {
            format!(
                "official `ech` output did not contain `ech: <base64>`:\n{}",
                describe_output(&out)
            )
        })?;
    Ok((key_path, list))
}

fn spawn_server(imp: Impl, official: &Path, config: &Path, log: &Path) -> Result<Proc> {
    let config = path_str(config)?.to_string();
    match imp {
        Impl::Rust => {
            let rust = rust_bin();
            Proc::spawn(
                "rust-server",
                log,
                &rust,
                &["server".into(), "-c".into(), config],
                &[],
            )
        }
        Impl::Official => Proc::spawn(
            "official-server",
            log,
            official,
            &[
                "server".into(),
                "-c".into(),
                config,
                "--disable-update-check".into(),
            ],
            &[],
        ),
    }
}

fn spawn_client(imp: Impl, official: &Path, config: &Path, log: &Path, hop: bool) -> Result<Proc> {
    let config = path_str(config)?.to_string();
    match imp {
        Impl::Rust => {
            let rust = rust_bin();
            Proc::spawn(
                "rust-client",
                log,
                &rust,
                &["client".into(), "-c".into(), config],
                &[],
            )
        }
        Impl::Official => {
            let envs: &[(&str, &str)] = if hop {
                &[("HYSTERIA_UDPHOP_DEBUG", "1")]
            } else {
                &[]
            };
            Proc::spawn(
                "official-client",
                log,
                official,
                &[
                    "client".into(),
                    "-c".into(),
                    config,
                    "--disable-update-check".into(),
                ],
                envs,
            )
        }
    }
}

async fn run_rust_ping(config: &Path) -> Result<Output> {
    let rust = rust_bin();
    run_capture(
        &rust,
        &["ping".into(), "-c".into(), path_str(config)?.into()],
        Duration::from_secs(20),
    )
    .await
    .context("running hysteria-r ping")
}

async fn run_speedtest(official: &Path, client: Impl, config: &Path) -> Result<String> {
    let rust = rust_bin();
    let mut args = vec![
        "speedtest".to_string(),
        "-c".into(),
        path_str(config)?.into(),
        "--data-size".into(),
        SPEEDTEST_BYTES.into(),
    ];
    let program: &Path = match client {
        Impl::Rust => &rust,
        Impl::Official => {
            args.push("--disable-update-check".into());
            official
        }
    };
    let out = run_capture(program, &args, Duration::from_secs(60))
        .await
        .context("running speedtest")?;
    ensure!(
        out.status.success(),
        "speedtest failed:\n{}",
        describe_output(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}\n{stderr}");
    match client {
        Impl::Official => {
            ensure!(
                combined.contains("download complete") && combined.contains("upload complete"),
                "official speedtest output is missing download/upload completion markers:\n{}",
                describe_output(&out)
            );
            Ok("official speedtest: download+upload complete".to_string())
        }
        Impl::Rust => {
            let rates: Vec<&str> = stdout
                .lines()
                .filter(|line| line.starts_with("download ") || line.starts_with("upload "))
                .collect();
            ensure!(
                rates.len() == 2,
                "rust speedtest output is missing download/upload lines:\n{}",
                describe_output(&out)
            );
            Ok(format!("rust speedtest: {}", rates.join(", ")))
        }
    }
}

// ---------------------------------------------------------------------------
// Echo servers and traffic probes
// ---------------------------------------------------------------------------

struct Echo {
    tcp: SocketAddr,
    udp: SocketAddr,
}

async fn start_echo_servers() -> Result<Echo> {
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding TCP echo listener")?;
    let tcp_addr = tcp.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = tcp.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("binding UDP echo listener")?;
    let udp_addr = udp.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                break;
            };
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });

    Ok(Echo {
        tcp: tcp_addr,
        udp: udp_addr,
    })
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = u32::from(seed)
        .wrapping_mul(0x9E37_79B9)
        .wrapping_add(0x1234_5678);
    for byte in &mut out {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    out
}

async fn tcp_roundtrip(port: u16, len: usize, seed: u8) -> Result<()> {
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = timeout(Duration::from_secs(8), TcpStream::connect(target))
        .await
        .context("TCP connect timed out")?
        .context("TCP connect failed")?;
    let data = payload(len, seed);
    timeout(Duration::from_secs(8), stream.write_all(&data))
        .await
        .context("TCP write timed out")?
        .context("TCP write failed")?;
    let mut received = vec![0u8; data.len()];
    timeout(Duration::from_secs(8), stream.read_exact(&mut received))
        .await
        .context("TCP read timed out")?
        .context("TCP read failed")?;
    ensure!(
        received == data,
        "TCP echo payload mismatch on port {port} ({len} bytes)"
    );
    let _ = stream.shutdown().await;
    Ok(())
}

async fn udp_roundtrip(port: u16, len: usize, seed: u8) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("binding UDP probe socket")?;
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let data = payload(len, seed);
    socket
        .send_to(&data, target)
        .await
        .context("UDP send failed")?;
    let mut buf = vec![0u8; 65536];
    let (n, _) = timeout(Duration::from_secs(8), socket.recv_from(&mut buf))
        .await
        .context("UDP echo timed out")?
        .context("UDP receive failed")?;
    ensure!(
        n == data.len() && buf[..n] == data[..],
        "UDP echo payload mismatch on port {port} (sent {} bytes, received {n})",
        data.len()
    );
    Ok(())
}

fn reserve_ports(count: usize) -> Result<Vec<u16>> {
    let listeners = (0..count)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()
        .context("reserving ephemeral ports")?;
    let mut ports = Vec::with_capacity(count);
    for listener in &listeners {
        ports.push(listener.local_addr()?.port());
    }
    let mut unique = ports.clone();
    unique.sort_unstable();
    unique.dedup();
    ensure!(
        unique.len() == count,
        "reserved duplicate ephemeral ports: {ports:?}"
    );
    Ok(ports)
}

// ---------------------------------------------------------------------------
// Port hopping inside a network namespace
// ---------------------------------------------------------------------------

async fn reexec_in_netns(test_name: &str, official: &Path) -> Result<()> {
    let unshare = find_tool(&["unshare"])
        .context("`unshare` not found; port hopping tests require Linux user+network namespaces")?;
    let ip = find_tool(&["ip"]).context("`ip` not found; port hopping tests require iproute2")?;
    let iptables = find_tool(&["iptables", "iptables-nft", "iptables-legacy"])
        .context("`iptables` not found; port hopping tests require iptables")?;

    // Preflight in throwaway namespaces; the host network is never touched.
    let preflight_ip = vec![
        "-Urn".to_string(),
        "--".into(),
        path_str(&ip)?.into(),
        "link".into(),
        "set".into(),
        "lo".into(),
        "up".into(),
    ];
    let out = run_capture(&unshare, &preflight_ip, Duration::from_secs(10)).await?;
    ensure!(
        out.status.success(),
        "port hopping tests require `unshare -Urn` (Linux user+network namespaces); \
         preflight `unshare -Urn -- ip link set lo up` failed:\n{}\n\
         The test refuses to install iptables rules in the host network namespace.",
        describe_output(&out)
    );
    let preflight_iptables = vec![
        "-Urn".to_string(),
        "--".into(),
        path_str(&iptables)?.into(),
        "-t".into(),
        "nat".into(),
        "-L".into(),
        "OUTPUT".into(),
        "-n".into(),
    ];
    let out = run_capture(&unshare, &preflight_iptables, Duration::from_secs(10)).await?;
    ensure!(
        out.status.success(),
        "port hopping tests require iptables NAT inside a user+network namespace; \
         preflight `unshare -Urn -- iptables -t nat -L OUTPUT -n` failed:\n{}\n\
         The test refuses to install iptables rules in the host network namespace.",
        describe_output(&out)
    );

    let exe = std::env::current_exe().context("locating the interop test binary")?;
    let official = official
        .canonicalize()
        .unwrap_or_else(|_| official.to_path_buf());
    let args = vec![
        "-Urn".to_string(),
        "--".into(),
        path_str(&exe)?.into(),
        "--exact".into(),
        test_name.into(),
        "--ignored".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
    ];
    let mut command = tokio::process::Command::new(&unshare);
    command
        .args(&args)
        .env("HYSTERIA_INTEROP_NETNS", "1")
        .env("HYSTERIA_OFFICIAL", &official)
        .kill_on_drop(true);
    let output = timeout(Duration::from_secs(120), command.output())
        .await
        .map_err(|_| {
            anyhow!("port hopping test `{test_name}` timed out after 120s inside netns")
        })??;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}{stderr}");
    ensure!(
        output.status.success(),
        "isolated netns test `{test_name}` failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        tail(&stdout, 6000),
        tail(&stderr, 6000)
    );
    ensure!(
        stdout.contains("1 passed") || stderr.contains("1 passed"),
        "isolated netns test `{test_name}` did not report one passing test:\nstdout:\n{}\nstderr:\n{}",
        tail(&stdout, 3000),
        tail(&stderr, 3000)
    );
    Ok(())
}

fn ensure_isolated_netns(ip: &Path) -> Result<()> {
    let before = Command::new(ip)
        .args(["-o", "link", "show", "lo"])
        .output()
        .context("inspecting loopback before netns setup")?;
    ensure!(
        before.status.success(),
        "`ip -o link show lo` failed: {}",
        String::from_utf8_lossy(&before.stderr)
    );
    let text = String::from_utf8_lossy(&before.stdout);
    ensure!(
        !text.contains("UP"),
        "HYSTERIA_INTEROP_NETNS is set but loopback is already up ({text}); \
         refusing to touch the host network namespace. Run the test without setting \
         HYSTERIA_INTEROP_NETNS so it re-executes inside `unshare -Urn`."
    );
    let out = Command::new(ip)
        .args(["link", "set", "lo", "up"])
        .output()
        .context("enabling loopback in the netns")?;
    ensure!(
        out.status.success(),
        "`ip link set lo up` failed inside the netns: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// NAT rules for the hop range inside the current (fresh) network namespace.
///
/// Three targetless accounting rules (one per port) come first and simply count
/// matching packets; the last rule is the range redirect requested by the task:
/// `iptables -t nat -A OUTPUT -p udp --dport 20000:20002 -j REDIRECT --to-ports
/// <port>`. Per-port counters let the test prove the client really switched
/// destination ports after a hop instead of only reusing one port.
struct HopRules {
    iptables: PathBuf,
    installed: bool,
}

impl HopRules {
    fn install(iptables: PathBuf, target_port: u16) -> Result<Self> {
        let mut rules = Self {
            iptables,
            installed: false,
        };
        for port in HOP_PORTS {
            let out = Command::new(&rules.iptables)
                .args([
                    "-t",
                    "nat",
                    "-A",
                    "OUTPUT",
                    "-p",
                    "udp",
                    "--dport",
                    &port.to_string(),
                ])
                .output()
                .with_context(|| format!("running iptables accounting rule for udp/{port}"))?;
            ensure!(
                out.status.success(),
                "iptables accounting rule for udp/{port} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            rules.installed = true;
        }
        let range = format!("{}:{}", HOP_PORTS[0], HOP_PORTS[HOP_PORTS.len() - 1]);
        let out = Command::new(&rules.iptables)
            .args([
                "-t",
                "nat",
                "-A",
                "OUTPUT",
                "-p",
                "udp",
                "--dport",
                &range,
                "-j",
                "REDIRECT",
                "--to-ports",
                &target_port.to_string(),
            ])
            .output()
            .with_context(|| format!("running iptables REDIRECT for udp/{range}"))?;
        ensure!(
            out.status.success(),
            "iptables REDIRECT for udp/{range} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        rules.installed = true;
        Ok(rules)
    }

    fn counters(&self) -> Result<HashMap<u16, u64>> {
        let out = Command::new(&self.iptables)
            .args([
                "-t",
                "nat",
                "-L",
                "OUTPUT",
                "-v",
                "-n",
                "-x",
                "--line-numbers",
            ])
            .output()
            .context("reading iptables NAT counters")?;
        ensure!(
            out.status.success(),
            "iptables -t nat -L OUTPUT failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let mut counters = HashMap::new();
        for line in text.lines() {
            let Some(index) = line.find("dpt:") else {
                continue;
            };
            let digits: String = line[index + 4..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            let Ok(port) = digits.parse::<u16>() else {
                continue;
            };
            // With --line-numbers and -x the columns are: num pkts bytes target ...
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3
                && parts[0].parse::<u64>().is_ok()
                && let Ok(packets) = parts[1].parse::<u64>()
            {
                counters.insert(port, packets);
            }
        }
        for port in HOP_PORTS {
            ensure!(
                counters.contains_key(&port),
                "iptables rule for udp/{port} missing; output:\n{text}"
            );
        }
        Ok(counters)
    }

    fn clear(&mut self) {
        if self.installed {
            let _ = Command::new(&self.iptables)
                .args(["-t", "nat", "-F", "OUTPUT"])
                .output();
            self.installed = false;
        }
    }
}

impl Drop for HopRules {
    fn drop(&mut self) {
        self.clear();
    }
}

async fn wait_for_hop(
    rules: &HopRules,
    tcp_port: u16,
    udp_port: u16,
) -> Result<(HashMap<u16, u64>, Duration)> {
    let start = Instant::now();
    let deadline = start + HOP_WAIT;
    let mut last_error: Option<String> = None;
    loop {
        // Keep traffic flowing so the first packet after a hop is sent promptly.
        if let Err(error) =
            timeout(Duration::from_secs(4), tcp_roundtrip(tcp_port, 4096, 0x51)).await
        {
            last_error = Some(format!("tcp probe: {error:#}"));
        }
        if let Err(error) = timeout(Duration::from_secs(4), udp_roundtrip(udp_port, 64, 0x52)).await
        {
            last_error = Some(format!("udp probe: {error:#}"));
        }
        let counters = rules.counters()?;
        let active = counters.values().filter(|packets| **packets > 0).count();
        if active >= 2 {
            return Ok((counters, start.elapsed()));
        }
        if Instant::now() >= deadline {
            bail!(
                "no destination-port switch observed within {HOP_WAIT:?} (hop range {HOP_RANGE}); \
                 iptables counters: {counters:?}; last probe error: {}",
                last_error.unwrap_or_else(|| "none".to_string())
            );
        }
        sleep(Duration::from_millis(500)).await;
    }
}
