//! Mimic integration: disguise Hysteria's UDP flow as a TCP connection.
//!
//! Mimic (https://github.com/hack3ric/mimic) is an external eBPF program that
//! rewrites packets in the kernel. This module derives the filter from the
//! address Hysteria already knows, starts the `mimic` child process, waits for
//! it to attach, and stops it when the Hysteria process exits. Installing the
//! Mimic binary and loading its optional kernel module remain the operator's
//! responsibility.
//!
//! On non-Linux platforms enabling Mimic is a configuration error, matching
//! upstream Hysteria.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

use crate::config::Mimic;

const RUNTIME_DIR: &str = "/run/mimic";
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const READY_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// A running Mimic child process. Dropping it stops Mimic.
pub struct Instance {
    state: Arc<Mutex<State>>,
    stopped: Arc<AtomicBool>,
    watcher: Option<tokio::task::JoinHandle<()>>,
    filters: Vec<String>,
    interface: String,
}

struct State {
    child: Option<Child>,
    exit: Option<std::process::ExitStatus>,
}

impl Instance {
    pub fn filters(&self) -> &[String] {
        &self.filters
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Stop Mimic and wait briefly for it to detach its BPF programs.
    pub async fn close(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        let child = {
            let mut state = self.state.lock().unwrap();
            state.child.take()
        };
        if let Some(mut child) = child {
            #[cfg(target_os = "linux")]
            if let Some(pid) = child.id() {
                // Mimic handles SIGINT to detach its BPF programs cleanly.
                // SAFETY: kill(2) with a live child PID is safe.
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGINT);
                }
            }
            if tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .is_err()
            {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }
        if let Some(watcher) = self.watcher.take() {
            watcher.abort();
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Ok(mut state) = self.state.lock()
            && let Some(child) = state.child.as_mut()
        {
            let _ = child.start_kill();
        }
    }
}

/// Validate Mimic options without touching the network or spawning anything.
pub fn validate(cfg: &Mimic) -> Result<()> {
    ensure!(
        matches!(cfg.xdp_mode.as_str(), "" | "native" | "skb"),
        "mimic.xdpMode must be native or skb"
    );
    #[cfg(not(target_os = "linux"))]
    if cfg.enabled {
        bail!("mimic is only supported on Linux");
    }
    Ok(())
}

/// Resolve the interface, build the filter list and start Mimic.
///
/// `addrs` contains the peer addresses for a client (every resolved server
/// address) or the local listen address for a server. Returns `None` when
/// Mimic is disabled.
pub async fn start(cfg: &Mimic, role: Role, addrs: &[SocketAddr]) -> Result<Option<Instance>> {
    validate(cfg)?;
    if !cfg.enabled {
        return Ok(None);
    }
    ensure!(!addrs.is_empty(), "mimic needs at least one address");
    let bin = resolve_binary(&cfg.path)?;
    let iface = resolve_interface(&cfg.interface, role, addrs[0])?;
    let filters = filters_for(role, addrs);

    // A running instance already attached to the interface can be reused when
    // its filters cover ours (upstream behaviour).
    if let Some(pid) = running_on(&iface) {
        let covered = filters_cover(&bin, &iface, &filters).await?;
        if !covered {
            bail!(
                "mimic is already running on {iface} (pid {pid}) but does not cover the required filters ({})",
                filter_addrs(&filters).join(", ")
            );
        }
        crate::log_info!(
            "using the mimic already running on this interface",
            "interface" => &iface,
            "pid" => pid
        );
        return Ok(Some(Instance {
            state: Arc::new(Mutex::new(State {
                child: None,
                exit: None,
            })),
            stopped: Arc::new(AtomicBool::new(true)),
            watcher: None,
            filters,
            interface: iface,
        }));
    }

    let args = run_args(&iface, &filters, cfg);
    let mut child = Command::new(&bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start mimic ({})", bin.display()))?;
    let pid = child.id().unwrap_or(0);

    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let line = strip_ansi(&line);
                if !line.trim().is_empty() {
                    crate::log_info!("mimic", "output" => line.trim());
                }
            }
        });
    }

    let state = Arc::new(Mutex::new(State {
        child: Some(child),
        exit: None,
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let watcher = {
        let state = state.clone();
        let stopped = stopped.clone();
        tokio::spawn(async move {
            loop {
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                let exited = {
                    let mut guard = state.lock().unwrap();
                    match guard.child.as_mut() {
                        Some(child) => match child.try_wait() {
                            Ok(Some(status)) => {
                                guard.exit = Some(status);
                                guard.child = None;
                                Some(status)
                            }
                            Ok(None) => None,
                            Err(e) => {
                                crate::log_warn!("mimic wait failed", "error" => e);
                                None
                            }
                        },
                        None => None,
                    }
                };
                if let Some(status) = exited {
                    if !stopped.load(Ordering::SeqCst) {
                        crate::log_error!(
                            "mimic stopped",
                            "error" => format!("mimic exited unexpectedly: {status}")
                        );
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
    };

    if let Err(e) = wait_ready(&iface, pid, &state, &stopped).await {
        let _ = Instance {
            state,
            stopped,
            watcher: Some(watcher),
            filters: filters.clone(),
            interface: iface,
        }
        .close()
        .await;
        return Err(e);
    }

    crate::log_info!(
        "mimic started",
        "interface" => &iface,
        "filters" => &filters
    );
    Ok(Some(Instance {
        state,
        stopped,
        watcher: Some(watcher),
        filters,
        interface: iface,
    }))
}

fn resolve_binary(path: &str) -> Result<PathBuf> {
    if !path.is_empty() {
        let path = PathBuf::from(path);
        ensure!(path.is_file(), "mimic not found at {}", path.display());
        return Ok(path);
    }
    which("mimic").context(
        "mimic not found in PATH; install it from https://github.com/hack3ric/mimic or set mimic.path",
    )
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join(name);
            candidate.is_file().then_some(candidate)
        })
    })
}

/// Build Mimic's whitelist entries: the client matches the peer, the server
/// matches itself. A wildcard listener needs one filter per address family.
pub fn filters_for(role: Role, addrs: &[SocketAddr]) -> Vec<String> {
    if role == Role::Client {
        let mut filters = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let f = format!("remote={}:{}", filter_host(addr.ip()), addr.port());
            if !filters.contains(&f) {
                filters.push(f);
            }
        }
        return filters;
    }
    let addr = addrs[0];
    if addr.ip().is_unspecified() {
        let mut filters = vec![format!("local=0.0.0.0:{},handshake=0:3", addr.port())];
        if addr.is_ipv6() {
            filters.push(format!("local=[::]:{},handshake=0:3", addr.port()));
        } else if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            // Upstream emits both families for an unspecified server listener.
            filters.push(format!("local=[::]:{},handshake=0:3", addr.port()));
        }
        return filters;
    }
    vec![format!(
        "local={}:{},handshake=0:3",
        filter_host(addr.ip()),
        addr.port()
    )]
}

fn filter_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => "0.0.0.0".into(),
        IpAddr::V6(ip) if ip.is_unspecified() => "[::]".into(),
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

pub fn run_args(iface: &str, filters: &[String], cfg: &Mimic) -> Vec<String> {
    let mut args = vec!["run".to_string(), iface.to_string()];
    for filter in filters {
        args.push("-f".into());
        args.push(filter.clone());
    }
    if !cfg.xdp_mode.is_empty() {
        args.push("--xdp-mode".into());
        args.push(cfg.xdp_mode.clone());
    }
    args.extend(cfg.extra_args.iter().cloned());
    args
}

/// Strip everything a `mimic show` filter line may carry beyond `origin=ip:port`.
pub fn filter_addr(filter: &str) -> String {
    let addr = filter.split(',').next().unwrap_or(filter);
    addr.split_whitespace().next().unwrap_or(addr).to_string()
}

fn filter_addrs(filters: &[String]) -> Vec<String> {
    filters.iter().map(|f| filter_addr(f)).collect()
}

async fn filters_cover(bin: &PathBuf, iface: &str, filters: &[String]) -> Result<bool> {
    let output = Command::new(bin)
        .args(["show", iface])
        .output()
        .await
        .with_context(|| format!("running {} show {iface}", bin.display()))?;
    ensure!(
        output.status.success(),
        "mimic show {iface} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let text = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    let covered: Vec<String> = text
        .lines()
        .filter_map(|line| {
            line.split_once("Filter:")
                .map(|(_, v)| filter_addr(v.trim()))
        })
        .collect();
    Ok(filter_addrs(filters)
        .iter()
        .all(|want| covered.iter().any(|got| got == want)))
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn runtime_dir() -> PathBuf {
    std::env::var_os("HYSTERIA_MIMIC_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(RUNTIME_DIR))
}

#[cfg(target_os = "linux")]
fn interface_index(iface: &str) -> Option<u32> {
    let name = std::ffi::CString::new(iface).ok()?;
    // SAFETY: `name` is a valid NUL-terminated C string; if_nametoindex does not
    // retain the pointer.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(target_os = "linux"))]
fn interface_index(_iface: &str) -> Option<u32> {
    None
}

fn lock_files(iface: &str) -> Vec<PathBuf> {
    let Some(index) = interface_index(iface) else {
        return Vec::new();
    };
    let dir = runtime_dir();
    let suffix = format!("_{index}.lock");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().ends_with(&suffix) {
                out.push(entry.path());
            }
        }
    }
    out
}

fn lock_pid(path: &std::path::Path) -> Option<u32> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == "pid").then(|| v.trim().parse().ok()).flatten()
    })
}

fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn running_on(iface: &str) -> Option<u32> {
    lock_files(iface).into_iter().find_map(|lock| {
        let pid = lock_pid(&lock)?;
        process_alive(pid).then_some(pid)
    })
}

async fn wait_ready(
    iface: &str,
    pid: u32,
    state: &Arc<Mutex<State>>,
    stopped: &Arc<AtomicBool>,
) -> Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if stopped.load(Ordering::SeqCst) {
            bail!("mimic was stopped during startup");
        }
        {
            let guard = state.lock().unwrap();
            if let Some(status) = guard.exit {
                bail!("mimic exited during startup: {status}");
            }
        }
        if lock_files(iface)
            .iter()
            .any(|lock| lock_pid(lock) == Some(pid))
        {
            return Ok(());
        }
        tokio::time::sleep(READY_POLL).await;
    }
    bail!("mimic did not become ready within {READY_TIMEOUT:?}")
}

/// Find the interface carrying traffic to `addr`, or the default-route
/// interface for wildcard server addresses.
#[cfg(target_os = "linux")]
fn resolve_interface(configured: &str, role: Role, addr: SocketAddr) -> Result<String> {
    if !configured.is_empty() {
        ensure!(
            interface_index(configured).is_some(),
            "interface {configured:?} not found"
        );
        return Ok(configured.to_string());
    }
    let probe = if role == Role::Server || addr.ip().is_unspecified() {
        SocketAddr::from(([1, 1, 1, 1], 53))
    } else {
        addr
    };
    let bind = if probe.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = std::net::UdpSocket::bind(bind).context("failed to open UDP probe socket")?;
    socket
        .connect(probe)
        .context("failed to determine route for mimic")?;
    let local = socket.local_addr()?.ip();
    let ifaces = interface_addrs().context("failed to enumerate interfaces")?;
    for (name, addrs) in ifaces {
        if addrs.contains(&local) {
            return Ok(name);
        }
    }
    bail!("no interface holds address {local}; set mimic.interface explicitly")
}

#[cfg(not(target_os = "linux"))]
fn resolve_interface(configured: &str, _role: Role, _addr: SocketAddr) -> Result<String> {
    if !configured.is_empty() {
        return Ok(configured.to_string());
    }
    bail!("mimic is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn interface_addrs() -> Result<Vec<(String, Vec<IpAddr>)>> {
    use std::ffi::CStr;
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates the list; freeifaddrs releases it below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(std::io::Error::last_os_error()).context("getifaddrs");
    }
    let mut out: Vec<(String, Vec<IpAddr>)> = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` points to a valid ifaddrs entry until freeifaddrs.
        let entry = unsafe { &*cur };
        if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
            // SAFETY: ifa_name is a NUL-terminated string owned by the list.
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: ifa_addr is a valid sockaddr for the entry.
            let family = unsafe { (*entry.ifa_addr).sa_family as i32 };
            let ip = match family {
                libc::AF_INET => {
                    // SAFETY: family says this is sockaddr_in.
                    let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                    Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))))
                }
                libc::AF_INET6 => {
                    // SAFETY: family says this is sockaddr_in6.
                    let sin6 = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                }
                _ => None,
            };
            if let Some(ip) = ip {
                if let Some((_, addrs)) = out.iter_mut().find(|(n, _)| *n == name) {
                    addrs.push(ip);
                } else {
                    out.push((name, vec![ip]));
                }
            }
        }
        cur = entry.ifa_next;
    }
    // SAFETY: list came from getifaddrs.
    unsafe { libc::freeifaddrs(list) };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filters_match_upstream_shapes() {
        assert_eq!(
            filters_for(Role::Server, &[addr("192.0.2.1:58000")]),
            vec!["local=192.0.2.1:58000,handshake=0:3"]
        );
        assert_eq!(
            filters_for(Role::Server, &[addr("[2001:db8::1]:58000")]),
            vec!["local=[2001:db8::1]:58000,handshake=0:3"]
        );
        assert_eq!(
            filters_for(Role::Server, &[addr("0.0.0.0:58000")]),
            vec![
                "local=0.0.0.0:58000,handshake=0:3",
                "local=[::]:58000,handshake=0:3"
            ]
        );
        assert_eq!(
            filters_for(Role::Server, &[addr("[::]:58000")]),
            vec![
                "local=0.0.0.0:58000,handshake=0:3",
                "local=[::]:58000,handshake=0:3"
            ]
        );
        assert_eq!(
            filters_for(
                Role::Client,
                &[addr("192.0.2.1:58000"), addr("192.0.2.1:58000")]
            ),
            vec!["remote=192.0.2.1:58000"]
        );
        assert_eq!(
            filters_for(
                Role::Client,
                &[addr("192.0.2.1:58000"), addr("[2001:db8::1]:58000")]
            ),
            vec!["remote=192.0.2.1:58000", "remote=[2001:db8::1]:58000"]
        );
    }

    #[test]
    fn run_args_preserve_order() {
        let cfg = Mimic {
            xdp_mode: "skb".into(),
            extra_args: vec!["--keepalive".into(), "10".into()],
            ..Default::default()
        };
        let filters = filters_for(Role::Server, &[addr("0.0.0.0:58000")]);
        assert_eq!(
            run_args("eth0", &filters, &cfg),
            vec![
                "run",
                "eth0",
                "-f",
                "local=0.0.0.0:58000,handshake=0:3",
                "-f",
                "local=[::]:58000,handshake=0:3",
                "--xdp-mode",
                "skb",
                "--keepalive",
                "10"
            ]
        );
    }

    #[test]
    fn filter_addr_strips_annotations() {
        assert_eq!(
            filter_addr("local=0.0.0.0:58000,handshake=0:3"),
            "local=0.0.0.0:58000"
        );
        assert_eq!(
            filter_addr("remote=192.0.2.1:58000 (resolved from example.com)"),
            "remote=192.0.2.1:58000"
        );
    }

    #[test]
    fn validates_xdp_mode_and_platform() {
        assert!(validate(&Mimic::default()).is_ok());
        assert!(
            validate(&Mimic {
                xdp_mode: "bad".into(),
                ..Default::default()
            })
            .is_err()
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            validate(&Mimic {
                enabled: true,
                ..Default::default()
            })
            .is_err()
        );
    }
}
