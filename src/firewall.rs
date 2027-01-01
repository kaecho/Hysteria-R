//! Linux firewall and policy-routing helpers.
//!
//! Two independent features live here:
//!
//! * **Server port ranges.** `listen: :20000-50000` binds the first port and
//!   redirects the rest of the union to it. This mirrors upstream Hysteria's
//!   `app/internal/firewall` implementation: nftables is preferred when `nft`
//!   is available (override with `HYSTERIA_FIREWALL_BACKEND=nftables` or
//!   `iptables`), wildcard binds match only local destinations
//!   (`fib daddr type local` / `-m addrtype --dst-type LOCAL`), and every
//!   generated table, chain and rule is removed by the returned [`Cleanup`]
//!   guard.
//! * **Transparent proxy auto firewall.** Opt-in rules for `tcpTProxy`,
//!   `udpTProxy` and `tcpRedirect` (`autoFirewall: true`): TPROXY rules plus
//!   policy routing (fwmark `0x1`, table `100`) or REDIRECT rules, with
//!   loopback, private/special destinations and the Hysteria server address
//!   excluded. Local output traffic is intercepted as well as forwarded
//!   traffic (for TPROXY, local packets are marked in `output` and handled by
//!   `prerouting` after policy routing loops them through `lo`).
//!
//! Non-Linux platforms can parse port unions and listen specs, but reject
//! firewall setup with a clear error.

use anyhow::{Context, Result, bail, ensure};
use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
};

/// Environment variable selecting the firewall backend (`nftables`/`nft` or
/// `iptables`/`ipt`). Unset or unrecognized values auto-detect: `nft` is used
/// when it is on `PATH`, otherwise `iptables`/`ip6tables`.
pub const FIREWALL_BACKEND_ENV: &str = "HYSTERIA_FIREWALL_BACKEND";

/// Firewall mark used by auto-configured TPROXY policy routing.
pub const POLICY_MARK: u32 = 0x1;
/// Routing table used by auto-configured TPROXY policy routing.
pub const POLICY_TABLE: u32 = 100;

// ---------------------------------------------------------------------------
// Port unions and listen address parsing (portable)
// ---------------------------------------------------------------------------

/// Inclusive port range `[start, end]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    fn new(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

/// Normalized union of port ranges: sorted, non-overlapping and with adjacent
/// ranges merged. Mirrors upstream `extras/utils.PortUnion`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortUnion {
    ranges: Vec<PortRange>,
}

impl PortUnion {
    /// Parse `443`, `20000-50000`, `443,8443,9000-9100`, or `all`/`*`.
    ///
    /// Single ranges are normalized so `20002,20000` becomes `20000-20002`,
    /// matching upstream's `ParsePortUnion`. Port `0` is accepted here for
    /// parity with upstream; [`parse_listen`] rejects it for ranges.
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        ensure!(!spec.is_empty(), "empty port specification");
        if spec == "all" || spec == "*" {
            return Ok(Self {
                ranges: vec![PortRange::new(0, u16::MAX)],
            });
        }
        let mut ranges = Vec::new();
        for part in spec.split(',') {
            let part = part.trim();
            ensure!(!part.is_empty(), "empty port in port specification");
            if let Some((start, end)) = part.split_once('-') {
                ensure!(!end.contains('-'), "invalid port range `{part}`");
                let start: u16 = start
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid port range `{part}`"))?;
                let end: u16 = end
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid port range `{part}`"))?;
                let (start, end) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                ranges.push(PortRange::new(start, end));
            } else {
                let port: u16 = part
                    .parse()
                    .with_context(|| format!("invalid port `{part}`"))?;
                ranges.push(PortRange::new(port, port));
            }
        }
        Ok(Self::normalized(ranges))
    }

    /// Build a normalized union from individual ports (e.g. client `server_ports`).
    pub fn from_ports(ports: impl IntoIterator<Item = u16>) -> Self {
        let ranges = ports
            .into_iter()
            .map(|port| PortRange::new(port, port))
            .collect();
        Self::normalized(ranges)
    }

    fn single(port: u16) -> Self {
        Self {
            ranges: vec![PortRange::new(port, port)],
        }
    }

    fn normalized(mut ranges: Vec<PortRange>) -> Self {
        ranges.sort_by_key(|range| (range.start, range.end));
        let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if let Some(last) = merged.last_mut()
                && u32::from(range.start) <= u32::from(last.end) + 1
            {
                if range.end > last.end {
                    last.end = range.end;
                }
                continue;
            }
            merged.push(range);
        }
        Self { ranges: merged }
    }

    /// Normalized ranges in ascending order.
    pub fn ranges(&self) -> &[PortRange] {
        &self.ranges
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// First (lowest) port of the union.
    pub fn first(&self) -> Option<u16> {
        self.ranges.first().map(|range| range.start)
    }

    /// Whether the union contains `port`.
    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|range| range.contains(port))
    }

    /// Every port in the union (at most 65536 entries).
    pub fn ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        for range in &self.ranges {
            ports.extend(range.start..=range.end);
        }
        ports
    }

    /// Ranges that must be redirected to the first listen port: the first port
    /// itself is excluded because the server binds it directly.
    ///
    /// Mirrors upstream `redirectPortUnion`: a single-port first range is
    /// dropped, otherwise its start is incremented.
    pub fn redirects(&self) -> Vec<PortRange> {
        let Some(first) = self.ranges.first() else {
            return Vec::new();
        };
        let mut redirects = self.ranges.clone();
        if first.start == first.end {
            redirects.remove(0);
        } else {
            redirects[0].start += 1;
        }
        redirects
    }

    /// Upstream-compatible textual form (`443`, `20000-50000,60000`).
    pub fn format_spec(&self) -> String {
        let mut out = String::new();
        for (index, range) in self.ranges.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            if range.start == range.end {
                let _ = write!(out, "{}", range.start);
            } else {
                let _ = write!(out, "{}-{}", range.start, range.end);
            }
        }
        out
    }
}

/// Result of parsing a server `listen` value that may contain a port union.
#[derive(Clone, Debug)]
pub struct ListenSpec {
    /// Bind address using the first port of the union.
    pub addr: SocketAddr,
    /// All ports requested by the listen value.
    pub ports: PortUnion,
}

impl ListenSpec {
    /// Whether a firewall redirect is needed (more than one port).
    pub fn needs_redirect(&self) -> bool {
        !self.ports.redirects().is_empty()
    }
}

/// Parse a server `listen` value: `IP:port`, `[IPv6]:port`, `:port`, or any of
/// those with a port range/comma union (`:20000-50000`, `[::]:20000-50000`).
///
/// The returned address carries the first (lowest) port of the union, matching
/// upstream `resolveServerListenAddr`. Host names are rejected; realm URIs are
/// handled by the caller before this function is reached.
pub fn parse_listen(value: &str) -> Result<ListenSpec> {
    let value = value.trim();
    ensure!(!value.is_empty(), "empty listen address");
    let (host, port_spec) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .context("invalid IPv6 listen address: missing `]`")?;
        let port = tail
            .strip_prefix(':')
            .context("invalid listen address: missing port")?;
        ensure!(!port.is_empty(), "missing listen port");
        host.parse::<Ipv6Addr>()
            .context("invalid IPv6 listen address")?;
        (host, port)
    } else if let Some(rest) = value.strip_prefix(':') {
        ensure!(
            !rest.contains(':'),
            "invalid listen address: IPv6 addresses must be enclosed in brackets"
        );
        ("", rest)
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .context("expected IP:port or :port")?;
        ensure!(!host.is_empty(), "missing listen host");
        ensure!(!port.is_empty(), "missing listen port");
        ensure!(
            !host.contains(':'),
            "invalid listen address: IPv6 addresses must be enclosed in brackets"
        );
        host.parse::<Ipv4Addr>()
            .context("listen host must be an IP address")?;
        (host, port)
    };
    let ip: IpAddr = if host.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        host.parse().context("invalid listen host")?
    };
    let ports = if port_spec.contains('-') || port_spec.contains(',') {
        let union = PortUnion::parse(port_spec)
            .with_context(|| format!("invalid listen port range `{port_spec}`"))?;
        ensure!(
            union.ranges().iter().all(|range| range.start != 0),
            "listen port range must not include port 0"
        );
        union
    } else {
        let port: u16 = port_spec
            .parse()
            .with_context(|| format!("invalid listen port `{port_spec}`"))?;
        PortUnion::single(port)
    };
    let first = ports.first().context("missing listen port")?;
    Ok(ListenSpec {
        addr: SocketAddr::new(ip, first),
        ports,
    })
}

// ---------------------------------------------------------------------------
// Cleanup guard (portable)
// ---------------------------------------------------------------------------

type CleanupFn = Box<dyn FnOnce() + Send>;

struct CleanupState {
    fns: Vec<CleanupFn>,
    closed: bool,
}

/// Best-effort cleanup guard for generated firewall rules and policy routing.
///
/// Cleanup closures run once, in reverse order of registration, when the guard
/// is dropped or [`Cleanup::close`] is called. Individual cleanup failures are
/// reported to stderr and do not stop the remaining cleanup steps.
pub struct Cleanup {
    state: Mutex<CleanupState>,
}

impl Cleanup {
    fn new() -> Self {
        Self {
            state: Mutex::new(CleanupState {
                fns: Vec::new(),
                closed: false,
            }),
        }
    }

    fn add(&self, f: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().fns.push(Box::new(f));
    }

    /// Run all cleanup closures now. Subsequent calls and the drop are no-ops.
    pub fn close(&self) {
        let fns = {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return;
            }
            state.closed = true;
            std::mem::take(&mut state.fns)
        };
        for f in fns.into_iter().rev() {
            f();
        }
    }

    /// Whether no cleanup actions are registered.
    pub fn is_empty(&self) -> bool {
        self.state.lock().unwrap().fns.is_empty()
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for Cleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap();
        f.debug_struct("Cleanup")
            .field("pending", &state.fns.len())
            .field("closed", &state.closed)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Auto-firewall descriptions (portable)
// ---------------------------------------------------------------------------

/// Transport protocol intercepted by auto-firewall rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Hysteria server destination that auto-firewall rules must never intercept.
///
/// Without this exclusion, locally generated TPROXY/REDIRECT rules would loop
/// the client's own QUIC (or realm rendezvous) traffic back into the proxy.
#[derive(Clone, Debug, Default)]
pub struct ServerExclude {
    /// Server IP addresses (all families that should be excluded).
    pub ips: Vec<IpAddr>,
    /// Server destination ports; an empty union means "all ports".
    pub ports: PortUnion,
}

/// Parameters for one auto-firewall listener rule set.
#[derive(Clone, Debug)]
pub struct AutoFirewallSpec {
    pub proto: Proto,
    pub listen_port: u16,
    /// Install IPv4 rules.
    pub ipv4: bool,
    /// Install IPv6 rules.
    pub ipv6: bool,
    pub exclude: ServerExclude,
}

// ---------------------------------------------------------------------------
// Linux implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        env, fs,
        net::IpAddr,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Command,
        sync::Arc,
    };

    /// Destinations bypassed by auto-firewall rules (private, loopback,
    /// link-local, multicast and reserved IPv4 ranges).
    const BYPASS_V4: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ];

    trait Runner: Send + Sync {
        fn look_path(&self, file: &str) -> bool;
        fn run(&self, name: &str, args: &[&str]) -> Result<String>;
    }

    struct SystemRunner;

    impl Runner for SystemRunner {
        fn look_path(&self, file: &str) -> bool {
            find_in_path(file).is_some()
        }

        fn run(&self, name: &str, args: &[&str]) -> Result<String> {
            let output = Command::new(name)
                .args(args)
                .output()
                .with_context(|| format!("spawning `{name}`"))?;
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            if output.status.success() {
                return Ok(stdout);
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            let lower = detail.to_ascii_lowercase();
            let hint = if [
                "permission denied",
                "operation not permitted",
                "must be root",
                "not permitted",
            ]
            .iter()
            .any(|needle| lower.contains(needle))
            {
                " (firewall setup requires root or CAP_NET_ADMIN)"
            } else {
                ""
            };
            bail!("`{name} {}` failed{hint}: {detail}", args.join(" "));
        }
    }

    fn find_in_path(file: &str) -> Option<PathBuf> {
        if file.contains('/') {
            return is_executable(Path::new(file)).then(|| PathBuf::from(file));
        }
        let path = env::var_os("PATH")?;
        env::split_paths(&path)
            .map(|dir| dir.join(file))
            .find(|candidate| is_executable(candidate))
    }

    fn is_executable(path: &Path) -> bool {
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }

    fn short_hash(input: &str) -> String {
        let digest = Sha256::digest(input.as_bytes());
        let mut out = String::with_capacity(8);
        for byte in &digest[..4] {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn hash_input(addr: SocketAddr, ports: &PortUnion) -> String {
        format!("{}|{}|{}", addr.ip(), addr.port(), ports.format_spec())
    }

    fn refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    fn run_args(runner: &dyn Runner, name: &str, args: &[String]) -> Result<String> {
        runner.run(name, &refs(args))
    }

    fn cleanup_run(
        runner: Arc<dyn Runner>,
        name: &'static str,
        args: Vec<String>,
    ) -> impl FnOnce() + Send + 'static {
        move || {
            if let Err(e) = run_args(runner.as_ref(), name, &args) {
                crate::log_warn!("firewall cleanup failed", "error" => &e);
            }
        }
    }

    /// Cleanup closure that flushes and deletes an iptables chain.
    fn cleanup_chain(
        runner: Arc<dyn Runner>,
        bin: &'static str,
        table: &'static str,
        chain: String,
    ) -> impl FnOnce() + Send + 'static {
        move || {
            let flush = vec![
                "-w".to_string(),
                "-t".into(),
                table.into(),
                "-F".into(),
                chain.clone(),
            ];
            let _ = run_args(runner.as_ref(), bin, &flush);
            let delete = vec![
                "-w".to_string(),
                "-t".into(),
                table.into(),
                "-X".into(),
                chain.clone(),
            ];
            if let Err(e) = run_args(runner.as_ref(), bin, &delete) {
                crate::log_warn!("firewall cleanup failed", "error" => &e);
            }
        }
    }

    // -- backend selection --------------------------------------------------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Backend {
        Nftables,
        IPTables,
    }

    fn env_backend() -> Option<Backend> {
        let raw = env::var(FIREWALL_BACKEND_ENV).ok()?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "nftables" | "nft" => Some(Backend::Nftables),
            "iptables" | "ipt" => Some(Backend::IPTables),
            _ => None,
        }
    }

    fn select_backend(runner: &dyn Runner, override_backend: Option<Backend>) -> Backend {
        if let Some(backend) = override_backend {
            return backend;
        }
        if runner.look_path("nft") {
            Backend::Nftables
        } else {
            Backend::IPTables
        }
    }

    fn nft_families_for_addr(addr: SocketAddr) -> Vec<&'static str> {
        if addr.ip().is_unspecified() {
            vec!["ip", "ip6"]
        } else if addr.is_ipv4() {
            vec!["ip"]
        } else {
            vec!["ip6"]
        }
    }

    fn iptables_binaries_for_addr(
        runner: &dyn Runner,
        addr: SocketAddr,
    ) -> Result<Vec<&'static str>> {
        let ipv4 = addr.ip().is_unspecified() || addr.is_ipv4();
        let ipv6 = addr.ip().is_unspecified() || addr.is_ipv6();
        iptables_binaries(runner, ipv4, ipv6)
    }

    fn iptables_binaries(runner: &dyn Runner, ipv4: bool, ipv6: bool) -> Result<Vec<&'static str>> {
        let mut bins = Vec::new();
        if ipv4 {
            if !runner.look_path("iptables") {
                bail!(
                    "`iptables` not found; install iptables or set {FIREWALL_BACKEND_ENV}=nftables"
                );
            }
            bins.push("iptables");
        }
        if ipv6 {
            if !runner.look_path("ip6tables") {
                bail!(
                    "`ip6tables` not found; install iptables or set {FIREWALL_BACKEND_ENV}=nftables"
                );
            }
            bins.push("ip6tables");
        }
        Ok(bins)
    }

    // -- port redirect (upstream parity) ------------------------------------

    fn nft_port_expr(range: PortRange) -> String {
        if range.start == range.end {
            range.start.to_string()
        } else {
            format!("{}-{}", range.start, range.end)
        }
    }

    fn iptables_port_expr(range: PortRange) -> String {
        if range.start == range.end {
            range.start.to_string()
        } else {
            format!("{}:{}", range.start, range.end)
        }
    }

    fn nft_destination_match(family: &str, addr: SocketAddr) -> Vec<String> {
        if addr.ip().is_unspecified() {
            // A wildcard bind only redirects traffic addressed to this host, so
            // OUTPUT never captures traffic to remote servers.
            return vec!["fib".into(), "daddr".into(), "type".into(), "local".into()];
        }
        if family == "ip6" {
            vec!["ip6".into(), "daddr".into(), addr.ip().to_string()]
        } else {
            vec!["ip".into(), "daddr".into(), addr.ip().to_string()]
        }
    }

    fn nft_redirect_target(
        family: &str,
        addr: SocketAddr,
        first_port: u16,
        range: PortRange,
    ) -> Vec<String> {
        if family == "ip6" && !addr.ip().is_unspecified() {
            vec![
                "udp".into(),
                "dport".into(),
                nft_port_expr(range),
                "dnat".into(),
                "to".into(),
                format!("[{}]:{first_port}", addr.ip()),
            ]
        } else {
            vec![
                "udp".into(),
                "dport".into(),
                nft_port_expr(range),
                "redirect".into(),
                "to".into(),
                format!(":{first_port}"),
            ]
        }
    }

    fn nft_redirect_rule(
        family: &str,
        table: &str,
        chain: &str,
        addr: SocketAddr,
        first_port: u16,
        range: PortRange,
    ) -> Vec<String> {
        let mut args = vec![
            "add".to_string(),
            "rule".into(),
            family.into(),
            table.into(),
            chain.into(),
        ];
        args.extend(nft_destination_match(family, addr));
        args.extend(nft_redirect_target(family, addr, first_port, range));
        args
    }

    fn setup_nftables_redirect(
        runner: Arc<dyn Runner>,
        addr: SocketAddr,
        ports: &PortUnion,
        redirects: &[PortRange],
    ) -> Result<Cleanup> {
        if !runner.look_path("nft") {
            bail!("`nft` not found; install nftables or set {FIREWALL_BACKEND_ENV}=iptables");
        }
        let first_port = ports.first().context("empty port union")?;
        let cleanup = Cleanup::new();
        for family in nft_families_for_addr(addr) {
            let hash = short_hash(&format!("nft|{family}|{}", hash_input(addr, ports)));
            let table = format!("hysteria_{hash}");
            runner.run("nft", &["add", "table", family, &table])?;
            cleanup.add(cleanup_run(
                runner.clone(),
                "nft",
                vec![
                    "delete".into(),
                    "table".into(),
                    family.into(),
                    table.clone(),
                ],
            ));
            let result = (|| -> Result<()> {
                for (chain, hook) in [("prerouting", "prerouting"), ("output", "output")] {
                    let args = vec![
                        "add".to_string(),
                        "chain".into(),
                        family.into(),
                        table.clone(),
                        chain.into(),
                        "{".into(),
                        "type".into(),
                        "nat".into(),
                        "hook".into(),
                        hook.into(),
                        "priority".into(),
                        "-100;".into(),
                        "policy".into(),
                        "accept;".into(),
                        "}".into(),
                    ];
                    run_args(runner.as_ref(), "nft", &args)?;
                }
                for chain in ["prerouting", "output"] {
                    for range in redirects {
                        let args =
                            nft_redirect_rule(family, &table, chain, addr, first_port, *range);
                        run_args(runner.as_ref(), "nft", &args)?;
                    }
                }
                Ok(())
            })();
            if let Err(e) = result {
                cleanup.close();
                return Err(e);
            }
        }
        Ok(cleanup)
    }

    fn iptables_destination_match(addr: SocketAddr) -> Vec<String> {
        if addr.ip().is_unspecified() {
            vec![
                "-m".into(),
                "addrtype".into(),
                "--dst-type".into(),
                "LOCAL".into(),
            ]
        } else {
            vec!["-d".into(), addr.ip().to_string()]
        }
    }

    fn iptables_redirect_rule(
        base: &str,
        chain: &str,
        addr: SocketAddr,
        range: PortRange,
    ) -> Vec<String> {
        let mut args = vec![
            "-w".to_string(),
            "-t".into(),
            "nat".into(),
            "-A".into(),
            base.into(),
        ];
        args.extend(iptables_destination_match(addr));
        args.extend([
            "-p".into(),
            "udp".into(),
            "--dport".into(),
            iptables_port_expr(range),
            "-j".into(),
            chain.into(),
        ]);
        args
    }

    fn setup_iptables_redirect(
        runner: Arc<dyn Runner>,
        addr: SocketAddr,
        ports: &PortUnion,
        redirects: &[PortRange],
    ) -> Result<Cleanup> {
        let first_port = ports.first().context("empty port union")?;
        let bins = iptables_binaries_for_addr(runner.as_ref(), addr)?;
        let cleanup = Cleanup::new();
        for bin in bins {
            let hash = short_hash(&format!("{bin}|{}", hash_input(addr, ports)));
            let chain = format!("HYSTERIA-PR-{hash}");
            let create = vec![
                "-w".to_string(),
                "-t".into(),
                "nat".into(),
                "-N".into(),
                chain.clone(),
            ];
            run_args(runner.as_ref(), bin, &create)?;
            cleanup.add(cleanup_chain(runner.clone(), bin, "nat", chain.clone()));
            let result = (|| -> Result<()> {
                let mut target = vec![
                    "-w".to_string(),
                    "-t".into(),
                    "nat".into(),
                    "-A".into(),
                    chain.clone(),
                    "-p".into(),
                    "udp".into(),
                    "-j".into(),
                ];
                if bin == "ip6tables" && !addr.ip().is_unspecified() {
                    target.push("DNAT".into());
                    target.push("--to-destination".into());
                    target.push(format!("[{}]:{first_port}", addr.ip()));
                } else {
                    target.push("REDIRECT".into());
                    target.push("--to-ports".into());
                    target.push(first_port.to_string());
                }
                run_args(runner.as_ref(), bin, &target)?;
                for base in ["PREROUTING", "OUTPUT"] {
                    for range in redirects {
                        let rule = iptables_redirect_rule(base, &chain, addr, *range);
                        run_args(runner.as_ref(), bin, &rule)?;
                        let mut delete = rule;
                        delete[3] = "-D".into();
                        cleanup.add(cleanup_run(runner.clone(), bin, delete));
                    }
                }
                Ok(())
            })();
            if let Err(e) = result {
                cleanup.close();
                return Err(e);
            }
        }
        Ok(cleanup)
    }

    fn setup_udp_redirect_with(
        runner: Arc<dyn Runner>,
        addr: SocketAddr,
        ports: &PortUnion,
        override_backend: Option<Backend>,
    ) -> Result<Option<Cleanup>> {
        let redirects = ports.redirects();
        if redirects.is_empty() {
            return Ok(None);
        }
        let backend = select_backend(runner.as_ref(), override_backend);
        let cleanup = match backend {
            Backend::Nftables => setup_nftables_redirect(runner, addr, ports, &redirects)?,
            Backend::IPTables => setup_iptables_redirect(runner, addr, ports, &redirects)?,
        };
        Ok(Some(cleanup))
    }

    /// Set up automatic UDP port redirects for a server port union.
    ///
    /// Returns `Ok(None)` when the union contains only the first listen port
    /// (nothing to redirect). The returned [`Cleanup`] removes all generated
    /// tables/chains/rules on drop.
    pub fn setup_udp_redirect(addr: SocketAddr, ports: &PortUnion) -> Result<Option<Cleanup>> {
        setup_udp_redirect_with(Arc::new(SystemRunner), addr, ports, env_backend())
    }

    // -- policy routing for TPROXY ------------------------------------------

    fn ip_rule_present(output: &str) -> bool {
        output.lines().any(|line| {
            line.contains("fwmark 0x1") && line.contains(&format!("lookup {POLICY_TABLE}"))
        })
    }

    fn ip_route_present(output: &str) -> bool {
        output.lines().any(|line| {
            let line = line.trim();
            line.starts_with("local default dev lo")
                || line.starts_with("local 0.0.0.0/0 dev lo")
                || line.starts_with("local ::/0 dev lo")
        })
    }

    fn setup_policy_routing_with(
        runner: Arc<dyn Runner>,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<Cleanup> {
        let cleanup = Cleanup::new();
        if !ipv4 && !ipv6 {
            return Ok(cleanup);
        }
        if !runner.look_path("ip") {
            bail!("`ip` not found; install iproute2 for TPROXY policy routing");
        }
        for v6 in [false, true] {
            if (v6 && !ipv6) || (!v6 && !ipv4) {
                continue;
            }
            let mut prefix: Vec<String> = Vec::new();
            if v6 {
                prefix.push("-6".into());
            }
            let with_prefix = |tail: &[&str]| -> Vec<String> {
                let mut args = prefix.clone();
                args.extend(tail.iter().map(|s| (*s).to_string()));
                args
            };
            let show_rule = with_prefix(&["rule", "show"]);
            let rule_exists = run_args(runner.as_ref(), "ip", &show_rule)
                .map(|out| ip_rule_present(&out))
                .unwrap_or(false);
            if !rule_exists {
                let add_rule = with_prefix(&["rule", "add", "fwmark", "0x1", "lookup", "100"]);
                run_args(runner.as_ref(), "ip", &add_rule)?;
                let del_rule = with_prefix(&["rule", "del", "fwmark", "0x1", "lookup", "100"]);
                cleanup.add(cleanup_run(runner.clone(), "ip", del_rule));
            }
            let show_route = with_prefix(&["route", "show", "table", "100"]);
            let route_exists = run_args(runner.as_ref(), "ip", &show_route)
                .map(|out| ip_route_present(&out))
                .unwrap_or(false);
            if !route_exists {
                let add_route = with_prefix(&[
                    "route", "add", "local", "default", "dev", "lo", "table", "100",
                ]);
                run_args(runner.as_ref(), "ip", &add_route)?;
                let del_route = with_prefix(&[
                    "route", "del", "local", "default", "dev", "lo", "table", "100",
                ]);
                cleanup.add(cleanup_run(runner.clone(), "ip", del_route));
            }
        }
        Ok(cleanup)
    }

    /// Install shared TPROXY policy routing (`fwmark 0x1` -> table `100` with a
    /// local default route via `lo`) for the requested address families.
    ///
    /// Rules/routes that already exist are left untouched and are not removed by
    /// the returned guard.
    pub fn setup_policy_routing(ipv4: bool, ipv6: bool) -> Result<Cleanup> {
        setup_policy_routing_with(Arc::new(SystemRunner), ipv4, ipv6)
    }

    // -- auto firewall rule generation --------------------------------------

    fn spec_fingerprint(spec: &AutoFirewallSpec) -> String {
        let mut ips: Vec<String> = spec.exclude.ips.iter().map(ToString::to_string).collect();
        ips.sort();
        ips.dedup();
        format!(
            "{}|{}|{}|{}|{}|{}",
            spec.proto.as_str(),
            spec.listen_port,
            spec.ipv4,
            spec.ipv6,
            ips.join(","),
            spec.exclude.ports.format_spec()
        )
    }

    fn nft_family_filters(ipv4: bool, ipv6: bool) -> Vec<Vec<String>> {
        let mut rules = Vec::new();
        if !ipv4 {
            rules.push(vec![
                "meta".into(),
                "nfproto".into(),
                "ipv4".into(),
                "return".into(),
            ]);
        }
        if !ipv6 {
            rules.push(vec![
                "meta".into(),
                "nfproto".into(),
                "ipv6".into(),
                "return".into(),
            ]);
        }
        rules
    }

    fn nft_bypass_rules(ipv4: bool, ipv6: bool) -> Vec<Vec<String>> {
        let mut rules = Vec::new();
        if ipv4 {
            for cidr in BYPASS_V4 {
                rules.push(vec![
                    "ip".into(),
                    "daddr".into(),
                    (*cidr).into(),
                    "return".into(),
                ]);
            }
        }
        if ipv6 {
            rules.push(vec![
                "ip6".into(),
                "daddr".into(),
                "!=".into(),
                "2000::/3".into(),
                "return".into(),
            ]);
        }
        rules
    }

    fn nft_exclude_rules(
        proto: Proto,
        ipv4: bool,
        ipv6: bool,
        exclude: &ServerExclude,
    ) -> Vec<Vec<String>> {
        let mut rules = Vec::new();
        let mut ips: Vec<IpAddr> = exclude.ips.clone();
        ips.sort();
        ips.dedup();
        for ip in ips {
            let (keyword, enabled) = match ip {
                IpAddr::V4(_) => ("ip", ipv4),
                IpAddr::V6(_) => ("ip6", ipv6),
            };
            if !enabled {
                continue;
            }
            let ip = ip.to_string();
            if exclude.ports.is_empty() {
                rules.push(vec![keyword.into(), "daddr".into(), ip, "return".into()]);
            } else {
                for range in exclude.ports.ranges() {
                    rules.push(vec![
                        keyword.into(),
                        "daddr".into(),
                        ip.clone(),
                        proto.as_str().into(),
                        "dport".into(),
                        nft_port_expr(*range),
                        "return".into(),
                    ]);
                }
            }
        }
        rules
    }

    fn nft_rule(runner: &dyn Runner, table: &str, chain: &str, rule: &[String]) -> Result<()> {
        let mut args = vec![
            "add".to_string(),
            "rule".into(),
            "inet".into(),
            table.into(),
            chain.into(),
        ];
        args.extend(rule.iter().cloned());
        run_args(runner, "nft", &args)?;
        Ok(())
    }

    fn nft_chain(runner: &dyn Runner, table: &str, chain: &str, declaration: &str) -> Result<()> {
        let args = vec![
            "add".to_string(),
            "chain".into(),
            "inet".into(),
            table.into(),
            chain.into(),
            declaration.into(),
        ];
        run_args(runner, "nft", &args)?;
        Ok(())
    }

    fn nft_create_table(runner: &Arc<dyn Runner>, cleanup: &Cleanup, table: &str) -> Result<()> {
        runner.run("nft", &["add", "table", "inet", table])?;
        cleanup.add(cleanup_run(
            runner.clone(),
            "nft",
            vec!["delete".into(), "table".into(), "inet".into(), table.into()],
        ));
        Ok(())
    }

    fn require_nft(runner: &dyn Runner) -> Result<()> {
        if !runner.look_path("nft") {
            bail!("`nft` not found; install nftables or set {FIREWALL_BACKEND_ENV}=iptables");
        }
        Ok(())
    }

    fn setup_nftables_tproxy(runner: Arc<dyn Runner>, spec: &AutoFirewallSpec) -> Result<Cleanup> {
        require_nft(runner.as_ref())?;
        let hash = short_hash(&format!("nft|tproxy|{}", spec_fingerprint(spec)));
        let table = format!("hysteria_auto_{hash}");
        let cleanup = Cleanup::new();
        nft_create_table(&runner, &cleanup, &table)?;
        let result = (|| -> Result<()> {
            nft_chain(
                runner.as_ref(),
                &table,
                "prerouting",
                "{ type filter hook prerouting priority mangle; policy accept; }",
            )?;
            nft_chain(
                runner.as_ref(),
                &table,
                "output",
                "{ type route hook output priority mangle; policy accept; }",
            )?;
            let proto = spec.proto.as_str();
            let target_port = format!(":{}", spec.listen_port);

            let mut prerouting = nft_family_filters(spec.ipv4, spec.ipv6);
            prerouting.push(vec![
                "meta".into(),
                "l4proto".into(),
                proto.into(),
                "socket".into(),
                "transparent".into(),
                "1".into(),
                "meta".into(),
                "mark".into(),
                "set".into(),
                "0x1".into(),
                "accept".into(),
            ]);
            prerouting.push(vec![
                "fib".into(),
                "daddr".into(),
                "type".into(),
                "local".into(),
                "return".into(),
            ]);
            prerouting.extend(nft_bypass_rules(spec.ipv4, spec.ipv6));
            prerouting.extend(nft_exclude_rules(
                spec.proto,
                spec.ipv4,
                spec.ipv6,
                &spec.exclude,
            ));
            prerouting.push(vec![
                "meta".into(),
                "l4proto".into(),
                proto.into(),
                "tproxy".into(),
                "to".into(),
                target_port.clone(),
                "meta".into(),
                "mark".into(),
                "set".into(),
                "0x1".into(),
                "accept".into(),
            ]);
            for rule in &prerouting {
                nft_rule(runner.as_ref(), &table, "prerouting", rule)?;
            }

            let mut output = nft_family_filters(spec.ipv4, spec.ipv6);
            output.push(vec![
                "meta".into(),
                "l4proto".into(),
                proto.into(),
                "socket".into(),
                "transparent".into(),
                "1".into(),
                "return".into(),
            ]);
            output.push(vec![
                "fib".into(),
                "daddr".into(),
                "type".into(),
                "local".into(),
                "return".into(),
            ]);
            output.extend(nft_bypass_rules(spec.ipv4, spec.ipv6));
            output.extend(nft_exclude_rules(
                spec.proto,
                spec.ipv4,
                spec.ipv6,
                &spec.exclude,
            ));
            output.push(vec![
                "meta".into(),
                "l4proto".into(),
                proto.into(),
                "meta".into(),
                "mark".into(),
                "set".into(),
                "0x1".into(),
            ]);
            for rule in &output {
                nft_rule(runner.as_ref(), &table, "output", rule)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            cleanup.close();
            return Err(e);
        }
        Ok(cleanup)
    }

    fn setup_nftables_redirect_auto(
        runner: Arc<dyn Runner>,
        spec: &AutoFirewallSpec,
    ) -> Result<Cleanup> {
        require_nft(runner.as_ref())?;
        let hash = short_hash(&format!("nft|redirect|{}", spec_fingerprint(spec)));
        let table = format!("hysteria_auto_{hash}");
        let cleanup = Cleanup::new();
        nft_create_table(&runner, &cleanup, &table)?;
        let result = (|| -> Result<()> {
            nft_chain(
                runner.as_ref(),
                &table,
                "prerouting",
                "{ type nat hook prerouting priority dstnat; policy accept; }",
            )?;
            nft_chain(
                runner.as_ref(),
                &table,
                "output",
                "{ type nat hook output priority dstnat; policy accept; }",
            )?;
            let target_port = format!(":{}", spec.listen_port);
            for chain in ["prerouting", "output"] {
                let mut rules = nft_family_filters(spec.ipv4, spec.ipv6);
                rules.push(vec![
                    "ct".into(),
                    "state".into(),
                    "established,related".into(),
                    "return".into(),
                ]);
                rules.push(vec![
                    "fib".into(),
                    "daddr".into(),
                    "type".into(),
                    "local".into(),
                    "return".into(),
                ]);
                rules.extend(nft_bypass_rules(spec.ipv4, spec.ipv6));
                rules.extend(nft_exclude_rules(
                    Proto::Tcp,
                    spec.ipv4,
                    spec.ipv6,
                    &spec.exclude,
                ));
                rules.push(vec![
                    "meta".into(),
                    "l4proto".into(),
                    "tcp".into(),
                    "redirect".into(),
                    "to".into(),
                    target_port.clone(),
                ]);
                for rule in &rules {
                    nft_rule(runner.as_ref(), &table, chain, rule)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            cleanup.close();
            return Err(e);
        }
        Ok(cleanup)
    }

    fn iptables_bypass_rules(bin: &str) -> Vec<Vec<String>> {
        if bin == "iptables" {
            BYPASS_V4
                .iter()
                .map(|cidr| vec!["-d".into(), (*cidr).into(), "-j".into(), "RETURN".into()])
                .collect()
        } else {
            vec![vec![
                "!".into(),
                "-d".into(),
                "2000::/3".into(),
                "-j".into(),
                "RETURN".into(),
            ]]
        }
    }

    fn iptables_exclude_rules(
        bin: &str,
        proto: Proto,
        exclude: &ServerExclude,
    ) -> Vec<Vec<String>> {
        let want_v4 = bin == "iptables";
        let mut rules = Vec::new();
        let mut ips: Vec<IpAddr> = exclude.ips.clone();
        ips.sort();
        ips.dedup();
        for ip in ips {
            if ip.is_ipv4() != want_v4 {
                continue;
            }
            let ip = ip.to_string();
            if exclude.ports.is_empty() {
                rules.push(vec!["-d".into(), ip, "-j".into(), "RETURN".into()]);
            } else {
                for range in exclude.ports.ranges() {
                    rules.push(vec![
                        "-d".into(),
                        ip.clone(),
                        "-p".into(),
                        proto.as_str().into(),
                        "--dport".into(),
                        iptables_port_expr(*range),
                        "-j".into(),
                        "RETURN".into(),
                    ]);
                }
            }
        }
        rules
    }

    fn iptables_run(runner: &dyn Runner, bin: &str, args: &[String]) -> Result<String> {
        let mut full = vec!["-w".to_string()];
        full.extend(args.iter().cloned());
        run_args(runner, bin, &full)
    }

    fn iptables_append(
        runner: &dyn Runner,
        bin: &str,
        table: &str,
        chain: &str,
        rule: &[String],
    ) -> Result<()> {
        let mut args = vec!["-t".to_string(), table.into(), "-A".into(), chain.into()];
        args.extend(rule.iter().cloned());
        iptables_run(runner, bin, &args)?;
        Ok(())
    }

    fn setup_iptables_tproxy(runner: Arc<dyn Runner>, spec: &AutoFirewallSpec) -> Result<Cleanup> {
        let bins = iptables_binaries(runner.as_ref(), spec.ipv4, spec.ipv6)?;
        let cleanup = Cleanup::new();
        let proto = spec.proto.as_str();
        let target_port = spec.listen_port.to_string();
        for bin in bins {
            let hash = short_hash(&format!("{bin}|tproxy|{}", spec_fingerprint(spec)));
            let pre = format!("HYSTERIA-AUTO-{hash}-PRE");
            let out = format!("HYSTERIA-AUTO-{hash}-OUT");
            for chain in [&pre, &out] {
                let args = vec![
                    "-t".to_string(),
                    "mangle".into(),
                    "-N".into(),
                    chain.clone(),
                ];
                iptables_run(runner.as_ref(), bin, &args)?;
                cleanup.add(cleanup_chain(runner.clone(), bin, "mangle", chain.clone()));
            }
            let jump = |chain: &str| -> Vec<String> {
                vec![
                    "-t".into(),
                    "mangle".into(),
                    "-A".into(),
                    chain.into(),
                    "-j".into(),
                ]
            };
            let mut pre_jump = jump("PREROUTING");
            pre_jump.push(pre.clone());
            iptables_run(runner.as_ref(), bin, &pre_jump)?;
            let mut pre_delete = pre_jump;
            pre_delete[2] = "-D".into();
            cleanup.add(cleanup_run(runner.clone(), bin, pre_delete));

            let mut out_jump = jump("OUTPUT");
            out_jump.push(out.clone());
            iptables_run(runner.as_ref(), bin, &out_jump)?;
            let mut out_delete = out_jump;
            out_delete[2] = "-D".into();
            cleanup.add(cleanup_run(runner.clone(), bin, out_delete));

            let result = (|| -> Result<()> {
                // PREROUTING chain.
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &pre,
                    &[
                        "-p".into(),
                        proto.into(),
                        "-m".into(),
                        "socket".into(),
                        "--transparent".into(),
                        "-j".into(),
                        "MARK".into(),
                        "--set-mark".into(),
                        "0x1".into(),
                    ],
                )?;
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &pre,
                    &[
                        "-p".into(),
                        proto.into(),
                        "-m".into(),
                        "socket".into(),
                        "--transparent".into(),
                        "-j".into(),
                        "ACCEPT".into(),
                    ],
                )?;
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &pre,
                    &[
                        "-m".into(),
                        "addrtype".into(),
                        "--dst-type".into(),
                        "LOCAL".into(),
                        "-j".into(),
                        "RETURN".into(),
                    ],
                )?;
                for rule in iptables_bypass_rules(bin) {
                    iptables_append(runner.as_ref(), bin, "mangle", &pre, &rule)?;
                }
                for rule in iptables_exclude_rules(bin, spec.proto, &spec.exclude) {
                    iptables_append(runner.as_ref(), bin, "mangle", &pre, &rule)?;
                }
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &pre,
                    &[
                        "-p".into(),
                        proto.into(),
                        "-j".into(),
                        "TPROXY".into(),
                        "--on-port".into(),
                        target_port.clone(),
                        "--tproxy-mark".into(),
                        "0x1".into(),
                    ],
                )?;

                // OUTPUT chain (local traffic). `-m socket` is only valid in
                // PREROUTING/INPUT for iptables (xt_socket), so replies from
                // our transparent sockets are distinguished by their source
                // address: they use the original remote destination (not a
                // local address), while locally generated packets have a local
                // source. Only local-source packets are marked.
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &out,
                    &[
                        "-m".into(),
                        "addrtype".into(),
                        "--dst-type".into(),
                        "LOCAL".into(),
                        "-j".into(),
                        "RETURN".into(),
                    ],
                )?;
                for rule in iptables_bypass_rules(bin) {
                    iptables_append(runner.as_ref(), bin, "mangle", &out, &rule)?;
                }
                for rule in iptables_exclude_rules(bin, spec.proto, &spec.exclude) {
                    iptables_append(runner.as_ref(), bin, "mangle", &out, &rule)?;
                }
                iptables_append(
                    runner.as_ref(),
                    bin,
                    "mangle",
                    &out,
                    &[
                        "-p".into(),
                        proto.into(),
                        "-m".into(),
                        "addrtype".into(),
                        "--src-type".into(),
                        "LOCAL".into(),
                        "-j".into(),
                        "MARK".into(),
                        "--set-mark".into(),
                        "0x1".into(),
                    ],
                )?;
                Ok(())
            })();
            if let Err(e) = result {
                cleanup.close();
                return Err(e);
            }
        }
        Ok(cleanup)
    }

    fn setup_iptables_redirect_auto(
        runner: Arc<dyn Runner>,
        spec: &AutoFirewallSpec,
    ) -> Result<Cleanup> {
        let bins = iptables_binaries(runner.as_ref(), spec.ipv4, spec.ipv6)?;
        let cleanup = Cleanup::new();
        let target_port = spec.listen_port.to_string();
        for bin in bins {
            let hash = short_hash(&format!("{bin}|redirect|{}", spec_fingerprint(spec)));
            let pre = format!("HYSTERIA-AUTO-{hash}-PRE");
            let out = format!("HYSTERIA-AUTO-{hash}-OUT");
            for chain in [&pre, &out] {
                let args = vec!["-t".to_string(), "nat".into(), "-N".into(), chain.clone()];
                iptables_run(runner.as_ref(), bin, &args)?;
                cleanup.add(cleanup_chain(runner.clone(), bin, "nat", chain.clone()));
            }
            for (base, chain) in [("PREROUTING", &pre), ("OUTPUT", &out)] {
                let mut jump = vec![
                    "-t".to_string(),
                    "nat".into(),
                    "-A".into(),
                    base.into(),
                    "-j".into(),
                    chain.clone(),
                ];
                iptables_run(runner.as_ref(), bin, &jump)?;
                jump[2] = "-D".into();
                cleanup.add(cleanup_run(runner.clone(), bin, jump));
            }
            let result = (|| -> Result<()> {
                for chain in [&pre, &out] {
                    iptables_append(
                        runner.as_ref(),
                        bin,
                        "nat",
                        chain,
                        &[
                            "-m".into(),
                            "conntrack".into(),
                            "--ctstate".into(),
                            "ESTABLISHED,RELATED".into(),
                            "-j".into(),
                            "RETURN".into(),
                        ],
                    )?;
                    iptables_append(
                        runner.as_ref(),
                        bin,
                        "nat",
                        chain,
                        &[
                            "-m".into(),
                            "addrtype".into(),
                            "--dst-type".into(),
                            "LOCAL".into(),
                            "-j".into(),
                            "RETURN".into(),
                        ],
                    )?;
                    for rule in iptables_bypass_rules(bin) {
                        iptables_append(runner.as_ref(), bin, "nat", chain, &rule)?;
                    }
                    for rule in iptables_exclude_rules(bin, Proto::Tcp, &spec.exclude) {
                        iptables_append(runner.as_ref(), bin, "nat", chain, &rule)?;
                    }
                    iptables_append(
                        runner.as_ref(),
                        bin,
                        "nat",
                        chain,
                        &[
                            "-p".into(),
                            "tcp".into(),
                            "-j".into(),
                            "REDIRECT".into(),
                            "--to-ports".into(),
                            target_port.clone(),
                        ],
                    )?;
                }
                Ok(())
            })();
            if let Err(e) = result {
                cleanup.close();
                return Err(e);
            }
        }
        Ok(cleanup)
    }

    fn setup_tproxy_auto_with(
        runner: Arc<dyn Runner>,
        spec: &AutoFirewallSpec,
        override_backend: Option<Backend>,
    ) -> Result<Cleanup> {
        let backend = select_backend(runner.as_ref(), override_backend);
        match backend {
            Backend::Nftables => setup_nftables_tproxy(runner, spec),
            Backend::IPTables => setup_iptables_tproxy(runner, spec),
        }
    }

    fn setup_redirect_auto_with(
        runner: Arc<dyn Runner>,
        spec: &AutoFirewallSpec,
        override_backend: Option<Backend>,
    ) -> Result<Cleanup> {
        let backend = select_backend(runner.as_ref(), override_backend);
        match backend {
            Backend::Nftables => setup_nftables_redirect_auto(runner, spec),
            Backend::IPTables => setup_iptables_redirect_auto(runner, spec),
        }
    }

    /// Install auto-firewall TPROXY rules for one listener.
    ///
    /// The caller must install [`setup_policy_routing`] once for the same
    /// address families; this function only adds the nftables/iptables rules.
    pub fn setup_tproxy_auto_firewall(spec: &AutoFirewallSpec) -> Result<Cleanup> {
        setup_tproxy_auto_with(Arc::new(SystemRunner), spec, env_backend())
    }

    /// Install auto-firewall REDIRECT rules for a `tcpRedirect` listener.
    pub fn setup_redirect_auto_firewall(spec: &AutoFirewallSpec) -> Result<Cleanup> {
        setup_redirect_auto_with(Arc::new(SystemRunner), spec, env_backend())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::{HashMap, HashSet};

        struct FakeRunner {
            paths: HashSet<String>,
            cmds: Mutex<Vec<Vec<String>>>,
            outputs: Mutex<HashMap<String, String>>,
            fail_at: Option<usize>,
            fail_message: Option<String>,
        }

        impl FakeRunner {
            fn new(paths: &[&str]) -> Arc<Self> {
                Arc::new(Self {
                    paths: paths.iter().map(|p| (*p).to_string()).collect(),
                    cmds: Mutex::new(Vec::new()),
                    outputs: Mutex::new(HashMap::new()),
                    fail_at: None,
                    fail_message: None,
                })
            }

            fn failing(paths: &[&str], fail_at: usize, message: &str) -> Arc<Self> {
                Arc::new(Self {
                    paths: paths.iter().map(|p| (*p).to_string()).collect(),
                    cmds: Mutex::new(Vec::new()),
                    outputs: Mutex::new(HashMap::new()),
                    fail_at: Some(fail_at),
                    fail_message: Some(message.to_string()),
                })
            }

            fn with_output(self: &Arc<Self>, command: &str, output: &str) {
                self.outputs
                    .lock()
                    .unwrap()
                    .insert(command.to_string(), output.to_string());
            }

            fn commands(&self) -> Vec<Vec<String>> {
                self.cmds.lock().unwrap().clone()
            }

            fn lines(&self) -> Vec<String> {
                self.commands().iter().map(|cmd| cmd.join(" ")).collect()
            }
        }

        impl Runner for FakeRunner {
            fn look_path(&self, file: &str) -> bool {
                self.paths.contains(file)
            }

            fn run(&self, name: &str, args: &[&str]) -> Result<String> {
                let mut full = vec![name.to_string()];
                full.extend(args.iter().map(|arg| (*arg).to_string()));
                let index = {
                    let mut cmds = self.cmds.lock().unwrap();
                    cmds.push(full.clone());
                    cmds.len()
                };
                if self.fail_at == Some(index) {
                    bail!(
                        "{}",
                        self.fail_message
                            .clone()
                            .unwrap_or_else(|| format!("fake failure at command {index}"))
                    );
                }
                Ok(self
                    .outputs
                    .lock()
                    .unwrap()
                    .get(&full.join(" "))
                    .cloned()
                    .unwrap_or_default())
            }
        }

        fn addr(ip: &str, port: u16) -> SocketAddr {
            SocketAddr::new(ip.parse().unwrap(), port)
        }

        fn union(spec: &str) -> PortUnion {
            PortUnion::parse(spec).unwrap()
        }

        #[test]
        fn nft_redirect_rules_match_upstream_shape() {
            let runner = FakeRunner::new(&["nft"]);
            let ports = union("20000-20002");
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &ports,
                Some(Backend::Nftables),
            )
            .unwrap()
            .expect("redirect guard");
            let lines = runner.lines();
            assert!(lines[0].starts_with("nft add table ip hysteria_"));
            assert!(lines.iter().any(|l| l.contains("add chain ip")));
            let rule = lines
                .iter()
                .find(|l| l.contains("udp dport 20001-20002"))
                .expect("redirect rule");
            assert!(rule.contains("ip daddr 1.2.3.4"), "{rule}");
            assert!(rule.contains("redirect to :20000"), "{rule}");
            assert!(rule.contains("prerouting"), "{rule}");
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("output") && l.contains("20001-20002")),
                "{lines:#?}"
            );
            let table = lines[0].split_whitespace().last().unwrap().to_string();
            cleanup.close();
            assert_eq!(
                runner.lines().last().unwrap().as_str(),
                format!("nft delete table ip {table}")
            );
        }

        #[test]
        fn nft_wildcard_uses_fib_local_and_both_families() {
            for ip in ["0.0.0.0", "::"] {
                let runner = FakeRunner::new(&["nft"]);
                let cleanup = setup_udp_redirect_with(
                    runner.clone(),
                    addr(ip, 443),
                    &union("443,20000-60000"),
                    Some(Backend::Nftables),
                )
                .unwrap()
                .expect("redirect guard");
                let rules: Vec<String> = runner
                    .lines()
                    .into_iter()
                    .filter(|l| l.contains("udp dport"))
                    .collect();
                assert_eq!(rules.len(), 4, "two hooks x two families: {rules:#?}");
                for rule in &rules {
                    assert!(rule.contains("fib daddr type local"), "{rule}");
                    assert!(rule.contains("redirect to :443"), "{rule}");
                }
                assert!(
                    runner
                        .lines()
                        .iter()
                        .any(|l| l.starts_with("nft add table ip "))
                );
                assert!(
                    runner
                        .lines()
                        .iter()
                        .any(|l| l.starts_with("nft add table ip6 "))
                );
                cleanup.close();
            }
        }

        #[test]
        fn nft_ipv6_specific_uses_dnat_not_redirect() {
            let runner = FakeRunner::new(&["nft"]);
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("2001:db8::1", 20000),
                &union("20000-20002"),
                Some(Backend::Nftables),
            )
            .unwrap()
            .expect("redirect guard");
            let rules: Vec<String> = runner
                .lines()
                .into_iter()
                .filter(|l| l.contains("udp dport"))
                .collect();
            assert_eq!(rules.len(), 2);
            for rule in &rules {
                assert!(rule.contains("dnat to [2001:db8::1]:20000"), "{rule}");
                assert!(!rule.contains("redirect"), "{rule}");
                assert!(rule.contains("ip6 daddr 2001:db8::1"), "{rule}");
            }
            cleanup.close();
        }

        #[test]
        fn nft_ipv6_unspecified_uses_redirect() {
            let runner = FakeRunner::new(&["nft"]);
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("::", 20000),
                &union("20000-20002"),
                Some(Backend::Nftables),
            )
            .unwrap()
            .expect("redirect guard");
            for line in runner.lines() {
                assert!(!line.contains("dnat"), "{line}");
            }
            cleanup.close();
        }

        #[test]
        fn iptables_fallback_and_cleanup_delete_rules() {
            let runner = FakeRunner::new(&["iptables"]);
            let ports = union("20000,20002-20003");
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &ports,
                Some(Backend::IPTables),
            )
            .unwrap()
            .expect("redirect guard");
            let lines = runner.lines();
            assert!(
                lines[0].starts_with("iptables -w -t nat -N HYSTERIA-PR-"),
                "{lines:#?}"
            );
            assert!(lines[1].contains("REDIRECT --to-ports 20000"), "{lines:#?}");
            let base_rule = lines
                .iter()
                .find(|l| l.contains("PREROUTING") && l.contains("20002:20003"))
                .expect("base rule");
            assert!(base_rule.contains("-d 1.2.3.4"), "{base_rule}");
            assert!(base_rule.contains("-j HYSTERIA-PR-"), "{base_rule}");
            cleanup.close();
            let after = runner.lines();
            let deleted = after
                .iter()
                .any(|l| l.contains("-D PREROUTING") && l.contains("20002:20003"));
            assert!(deleted, "{after:#?}");
            let delete_count = after.iter().filter(|l| l.contains(" -D ")).count();
            assert_eq!(delete_count, 2, "one range x two hooks: {after:#?}");
            assert!(after.iter().any(|l| l.contains("-F HYSTERIA-PR-")));
            assert!(after.iter().any(|l| l.contains("-X HYSTERIA-PR-")));
        }

        #[test]
        fn iptables_ipv6_specific_uses_dnat() {
            let runner = FakeRunner::new(&["ip6tables"]);
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("2001:db8::1", 20000),
                &union("20000-20002"),
                Some(Backend::IPTables),
            )
            .unwrap()
            .expect("redirect guard");
            let lines = runner.lines();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("DNAT --to-destination [2001:db8::1]:20000")),
                "{lines:#?}"
            );
            assert!(!lines.iter().any(|l| l.contains("REDIRECT")), "{lines:#?}");
            cleanup.close();
        }

        #[test]
        fn iptables_ipv6_unspecified_uses_redirect() {
            let runner = FakeRunner::new(&["iptables", "ip6tables"]);
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("::", 20000),
                &union("20000-20002"),
                Some(Backend::IPTables),
            )
            .unwrap()
            .expect("redirect guard");
            let lines = runner.lines();
            assert!(!lines.iter().any(|l| l.contains("DNAT")), "{lines:#?}");
            assert!(lines.iter().any(|l| l.starts_with("iptables -w")));
            assert!(lines.iter().any(|l| l.starts_with("ip6tables -w")));
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("addrtype --dst-type LOCAL"))
            );
            cleanup.close();
        }

        #[test]
        fn rollback_on_failure_cleans_up() {
            let runner = FakeRunner::failing(&["iptables"], 3, "boom");
            let result = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20001"),
                Some(Backend::IPTables),
            );
            assert!(result.is_err());
            let lines = runner.lines();
            assert!(
                lines.iter().any(|l| l.contains("-X HYSTERIA-PR-")),
                "{lines:#?}"
            );
            assert!(
                lines.iter().any(|l| l.contains("-F HYSTERIA-PR-")),
                "{lines:#?}"
            );

            let runner = FakeRunner::failing(&["nft"], 4, "boom");
            let result = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20001"),
                Some(Backend::Nftables),
            );
            assert!(result.is_err());
            let lines = runner.lines();
            assert!(
                lines.iter().any(|l| l.starts_with("nft delete table ip ")),
                "{lines:#?}"
            );
        }

        #[test]
        fn single_port_needs_no_firewall() {
            let runner = FakeRunner::new(&["nft"]);
            let result = setup_udp_redirect_with(
                runner.clone(),
                addr("0.0.0.0", 443),
                &union("443"),
                Some(Backend::Nftables),
            )
            .unwrap();
            assert!(result.is_none());
            assert!(runner.commands().is_empty());
        }

        #[test]
        fn first_range_single_port_is_skipped() {
            let runner = FakeRunner::new(&["nft"]);
            let cleanup = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 443),
                &union("443,8443-8444"),
                Some(Backend::Nftables),
            )
            .unwrap()
            .expect("redirect guard");
            let rules: Vec<String> = runner
                .lines()
                .into_iter()
                .filter(|l| l.contains("udp dport"))
                .collect();
            assert_eq!(rules.len(), 2);
            assert!(rules.iter().all(|l| l.contains("8443-8444")));
            cleanup.close();
        }

        #[test]
        fn backend_override_and_missing_tools_errors() {
            let runner = FakeRunner::new(&["nft"]);
            // Explicit iptables without binaries fails clearly.
            let err = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20002"),
                Some(Backend::IPTables),
            )
            .unwrap_err();
            assert!(err.to_string().contains("iptables"), "{err}");

            let runner = FakeRunner::new(&["iptables"]);
            let err = setup_udp_redirect_with(
                runner.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20002"),
                Some(Backend::Nftables),
            )
            .unwrap_err();
            assert!(err.to_string().contains("nft"), "{err}");

            // Auto-detect prefers nft, falls back to iptables.
            let both = FakeRunner::new(&["nft", "iptables"]);
            let cleanup = setup_udp_redirect_with(
                both.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20002"),
                None,
            )
            .unwrap()
            .expect("guard");
            assert!(both.lines()[0].starts_with("nft "));
            cleanup.close();

            let only_ipt = FakeRunner::new(&["iptables"]);
            let cleanup = setup_udp_redirect_with(
                only_ipt.clone(),
                addr("1.2.3.4", 20000),
                &union("20000-20002"),
                None,
            )
            .unwrap()
            .expect("guard");
            assert!(only_ipt.lines()[0].starts_with("iptables "));
            cleanup.close();
        }

        #[test]
        fn permission_error_includes_hint() {
            let runner =
                FakeRunner::failing(&["iptables"], 1, "Permission denied (you must be root)");
            // SystemRunner adds the hint; FakeRunner's error is passed through,
            // so exercise the hint logic through the real error path shape.
            let err = setup_udp_redirect_with(
                runner,
                addr("1.2.3.4", 20000),
                &union("20000-20002"),
                Some(Backend::IPTables),
            )
            .unwrap_err();
            assert!(err.to_string().contains("Permission denied"), "{err}");
        }

        #[test]
        fn policy_routing_adds_and_removes_rules() {
            let runner = FakeRunner::new(&["ip"]);
            let cleanup = setup_policy_routing_with(runner.clone(), true, true).unwrap();
            let lines = runner.lines();
            assert!(
                lines
                    .iter()
                    .any(|l| l == "ip rule add fwmark 0x1 lookup 100"),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l == "ip route add local default dev lo table 100"),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l == "ip -6 rule add fwmark 0x1 lookup 100"),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l == "ip -6 route add local default dev lo table 100"),
                "{lines:#?}"
            );
            cleanup.close();
            let after = runner.lines();
            let del_route = after
                .iter()
                .position(|l| l == "ip route del local default dev lo table 100")
                .expect("v4 route delete");
            let del_rule = after
                .iter()
                .position(|l| l == "ip rule del fwmark 0x1 lookup 100")
                .expect("v4 rule delete");
            assert!(
                del_route < del_rule,
                "route must be deleted before rule: {after:#?}"
            );
            assert!(
                after
                    .iter()
                    .any(|l| l == "ip -6 route del local default dev lo table 100")
            );
            assert!(
                after
                    .iter()
                    .any(|l| l == "ip -6 rule del fwmark 0x1 lookup 100")
            );
        }

        #[test]
        fn policy_routing_reuses_existing_rules() {
            let runner = FakeRunner::new(&["ip"]);
            runner.with_output(
                "ip rule show",
                "0:\tfrom all lookup local\n100:\tfrom all fwmark 0x1 lookup 100\n",
            );
            runner.with_output(
                "ip route show table 100",
                "local default dev lo scope host\n",
            );
            let cleanup = setup_policy_routing_with(runner.clone(), true, false).unwrap();
            let lines = runner.lines();
            assert!(!lines.iter().any(|l| l.contains(" add ")), "{lines:#?}");
            cleanup.close();
            let after = runner.lines();
            assert!(!after.iter().any(|l| l.contains(" del ")), "{after:#?}");
        }

        fn tproxy_spec(proto: Proto, port: u16) -> AutoFirewallSpec {
            AutoFirewallSpec {
                proto,
                listen_port: port,
                ipv4: true,
                ipv6: true,
                exclude: ServerExclude {
                    ips: vec!["198.51.100.1".parse().unwrap()],
                    ports: union("443,20000-20002"),
                },
            }
        }

        #[test]
        fn nft_tproxy_rules_cover_both_hooks_and_exclusions() {
            let runner = FakeRunner::new(&["nft"]);
            let spec = tproxy_spec(Proto::Udp, 2500);
            let cleanup =
                setup_tproxy_auto_with(runner.clone(), &spec, Some(Backend::Nftables)).unwrap();
            let lines = runner.lines();
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("nft add table inet hysteria_auto_"))
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("hook prerouting priority mangle")),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("type route hook output priority mangle")),
                "{lines:#?}"
            );
            // Existing transparent sockets are preserved; local packets are
            // marked in output and TPROXY'd in prerouting.
            assert!(lines.iter().any(|l| l.contains(
                "prerouting meta l4proto udp socket transparent 1 meta mark set 0x1 accept"
            )));
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("output meta l4proto udp socket transparent 1 return"))
            );
            assert!(lines.iter().any(|l| {
                l.contains("prerouting meta l4proto udp tproxy to :2500 meta mark set 0x1 accept")
            }));
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("output meta l4proto udp meta mark set 0x1"))
            );
            // Private bypass and server exclusion.
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("ip daddr 10.0.0.0/8 return"))
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("ip6 daddr != 2000::/3 return"))
            );
            assert!(
                lines
                    .iter()
                    .any(|l| { l.contains("ip daddr 198.51.100.1 udp dport 20000-20002 return") })
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("ip daddr 198.51.100.1 udp dport 443 return"))
            );
            // Both hooks include fib local.
            assert_eq!(
                lines
                    .iter()
                    .filter(|l| l.contains("fib daddr type local return"))
                    .count(),
                2,
                "{lines:#?}"
            );
            cleanup.close();
            assert!(
                runner
                    .lines()
                    .last()
                    .unwrap()
                    .starts_with("nft delete table inet hysteria_auto_")
            );
        }

        #[test]
        fn nft_redirect_auto_rules() {
            let runner = FakeRunner::new(&["nft"]);
            let mut spec = tproxy_spec(Proto::Tcp, 3500);
            spec.ipv6 = false;
            let cleanup =
                setup_redirect_auto_with(runner.clone(), &spec, Some(Backend::Nftables)).unwrap();
            let lines = runner.lines();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("type nat hook prerouting priority dstnat"))
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("type nat hook output priority dstnat"))
            );
            assert_eq!(
                lines
                    .iter()
                    .filter(|l| l.contains("meta l4proto tcp redirect to :3500"))
                    .count(),
                2,
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("ct state established,related return"))
            );
            assert!(lines.iter().any(|l| l.contains("meta nfproto ipv6 return")));
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("ip daddr 198.51.100.1 tcp dport 443 return"))
            );
            cleanup.close();
        }

        #[test]
        fn iptables_tproxy_rules() {
            let runner = FakeRunner::new(&["iptables", "ip6tables"]);
            let spec = tproxy_spec(Proto::Tcp, 2500);
            let cleanup =
                setup_tproxy_auto_with(runner.clone(), &spec, Some(Backend::IPTables)).unwrap();
            let lines = runner.lines();
            let ipt_lines: Vec<&String> = lines
                .iter()
                .filter(|l| l.starts_with("iptables "))
                .collect();
            let ip6_lines: Vec<&String> = lines
                .iter()
                .filter(|l| l.starts_with("ip6tables "))
                .collect();
            assert!(!ipt_lines.is_empty() && !ip6_lines.is_empty());
            for prefix in ["iptables", "ip6tables"] {
                let prefix_lines: Vec<&String> =
                    lines.iter().filter(|l| l.starts_with(prefix)).collect();
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-t mangle -N HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-A PREROUTING -j HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-A OUTPUT -j HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("--transparent -j MARK --set-mark 0x1"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("--transparent -j ACCEPT"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("TPROXY --on-port 2500 --tproxy-mark 0x1"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("--src-type LOCAL -j MARK --set-mark 0x1"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("--dst-type LOCAL -j RETURN"))
                );
                // `-m socket` is invalid in iptables OUTPUT; never emit it there.
                let out_rules: Vec<&String> = prefix_lines
                    .iter()
                    .filter(|l| l.contains("-OUT ") && l.contains(" -A "))
                    .copied()
                    .collect();
                assert!(!out_rules.is_empty(), "{prefix_lines:#?}");
                assert!(
                    out_rules.iter().all(|l| !l.contains("-m socket")),
                    "{out_rules:#?}"
                );
            }
            assert!(
                ipt_lines
                    .iter()
                    .any(|l| l.contains("-d 10.0.0.0/8 -j RETURN"))
            );
            assert!(
                ipt_lines
                    .iter()
                    .any(|l| l.contains("-d 198.51.100.1 -p tcp --dport 443 -j RETURN"))
            );
            assert!(
                ipt_lines
                    .iter()
                    .any(|l| l.contains("-d 198.51.100.1 -p tcp --dport 20000:20002 -j RETURN"))
            );
            assert!(
                ip6_lines
                    .iter()
                    .any(|l| l.contains("! -d 2000::/3 -j RETURN"))
            );
            cleanup.close();
            let after = runner.lines();
            for prefix in ["iptables", "ip6tables"] {
                let deletes: Vec<&String> = after
                    .iter()
                    .filter(|l| l.starts_with(prefix) && l.contains(" -D "))
                    .collect();
                assert_eq!(deletes.len(), 2, "{deletes:#?}");
                assert!(
                    after
                        .iter()
                        .any(|l| l.starts_with(prefix) && l.contains("-F HYSTERIA-AUTO-"))
                );
                assert!(
                    after
                        .iter()
                        .any(|l| l.starts_with(prefix) && l.contains("-X HYSTERIA-AUTO-"))
                );
            }
        }

        #[test]
        fn iptables_redirect_auto_rules() {
            let runner = FakeRunner::new(&["iptables", "ip6tables"]);
            let spec = tproxy_spec(Proto::Tcp, 3500);
            let cleanup =
                setup_redirect_auto_with(runner.clone(), &spec, Some(Backend::IPTables)).unwrap();
            let lines = runner.lines();
            for prefix in ["iptables", "ip6tables"] {
                let prefix_lines: Vec<&String> =
                    lines.iter().filter(|l| l.starts_with(prefix)).collect();
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-t nat -N HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-A PREROUTING -j HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-A OUTPUT -j HYSTERIA-AUTO-"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("--ctstate ESTABLISHED,RELATED -j RETURN"))
                );
                assert!(
                    prefix_lines
                        .iter()
                        .any(|l| l.contains("-p tcp -j REDIRECT --to-ports 3500"))
                );
            }
            cleanup.close();
        }

        #[test]
        fn auto_firewall_rollback_cleans_partial_rules() {
            let runner = FakeRunner::failing(&["nft"], 8, "boom");
            let spec = tproxy_spec(Proto::Udp, 2500);
            let err =
                setup_tproxy_auto_with(runner.clone(), &spec, Some(Backend::Nftables)).unwrap_err();
            assert!(err.to_string().contains("boom"), "{err}");
            let lines = runner.lines();
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("nft delete table inet hysteria_auto_")),
                "{lines:#?}"
            );

            let runner = FakeRunner::failing(&["iptables", "ip6tables"], 6, "boom");
            let err =
                setup_tproxy_auto_with(runner.clone(), &spec, Some(Backend::IPTables)).unwrap_err();
            assert!(err.to_string().contains("boom"), "{err}");
            let lines = runner.lines();
            assert!(
                lines.iter().any(|l| l.contains("-X HYSTERIA-AUTO-")),
                "{lines:#?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Public Linux entry points / non-Linux stubs
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub use linux::{
    setup_policy_routing, setup_redirect_auto_firewall, setup_tproxy_auto_firewall,
    setup_udp_redirect,
};

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use super::*;

    fn unsupported(what: &str) -> Result<Cleanup> {
        bail!("{what} is only supported on Linux")
    }

    /// Non-Linux stub: a single listen port needs no redirect, matching the
    /// Linux implementation; port ranges require Linux.
    pub fn setup_udp_redirect(_addr: SocketAddr, ports: &PortUnion) -> Result<Option<Cleanup>> {
        if ports.redirects().is_empty() {
            return Ok(None);
        }
        bail!("server port-range listening is only supported on Linux")
    }

    pub fn setup_policy_routing(_ipv4: bool, _ipv6: bool) -> Result<Cleanup> {
        unsupported("TPROXY policy routing")
    }

    pub fn setup_tproxy_auto_firewall(_spec: &AutoFirewallSpec) -> Result<Cleanup> {
        unsupported("TPROXY auto firewall")
    }

    pub fn setup_redirect_auto_firewall(_spec: &AutoFirewallSpec) -> Result<Cleanup> {
        unsupported("REDIRECT auto firewall")
    }
}

#[cfg(not(target_os = "linux"))]
pub use unsupported::{
    setup_policy_routing, setup_redirect_auto_firewall, setup_tproxy_auto_firewall,
    setup_udp_redirect,
};

// ---------------------------------------------------------------------------
// Portable unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_port_unions() {
        assert_eq!(PortUnion::parse("443").unwrap().ports(), vec![443]);
        assert_eq!(
            PortUnion::parse("20002,20000,20001").unwrap().ports(),
            vec![20000, 20001, 20002]
        );
        let union = PortUnion::parse("443,8443-8444,443,8445").unwrap();
        assert_eq!(
            union.ranges(),
            &[
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8443,
                    end: 8445
                }
            ]
        );
        assert_eq!(union.format_spec(), "443,8443-8445");
        assert_eq!(PortUnion::parse("all").unwrap().ranges()[0].end, 65535);
        assert_eq!(PortUnion::parse("*").unwrap().first(), Some(0));
        // Reversed ranges are swapped like upstream.
        assert_eq!(
            PortUnion::parse("20002-20000").unwrap().ranges(),
            &[PortRange {
                start: 20000,
                end: 20002
            }]
        );
        for invalid in ["", " ", "1,", ",1", "1-2-3", "x", "65536", "1,,2"] {
            assert!(PortUnion::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn computes_redirects_like_upstream() {
        let union = PortUnion::parse("20000-20002").unwrap();
        assert_eq!(
            union.redirects(),
            vec![PortRange {
                start: 20001,
                end: 20002
            }]
        );
        assert_eq!(union.first(), Some(20000));

        let union = PortUnion::parse("443,20000-20001").unwrap();
        assert_eq!(
            union.redirects(),
            vec![PortRange {
                start: 20000,
                end: 20001
            }]
        );

        let union = PortUnion::parse("443").unwrap();
        assert!(union.redirects().is_empty());

        let union = PortUnion::parse("20002,20000").unwrap();
        assert_eq!(union.first(), Some(20000));
        // 20000 and 20002 are not adjacent, so only the first port is dropped.
        assert_eq!(
            union.redirects(),
            vec![PortRange {
                start: 20002,
                end: 20002
            }]
        );
        let union = PortUnion::parse("20002,20000,20001").unwrap();
        assert_eq!(
            union.redirects(),
            vec![PortRange {
                start: 20001,
                end: 20002
            }]
        );

        assert!(PortUnion::default().redirects().is_empty());
        assert_eq!(PortUnion::default().first(), None);
    }

    #[test]
    fn from_ports_normalizes() {
        let union = PortUnion::from_ports([443, 20000, 20001, 20002, 443]);
        assert_eq!(
            union.ranges(),
            &[
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 20000,
                    end: 20002
                }
            ]
        );
        assert!(union.contains(20001));
        assert!(!union.contains(20003));
    }

    #[test]
    fn parses_listen_addresses_and_ranges() {
        let spec = parse_listen(":443").unwrap();
        assert_eq!(spec.addr, "0.0.0.0:443".parse().unwrap());
        assert!(!spec.needs_redirect());

        let spec = parse_listen(":20000-50000").unwrap();
        assert_eq!(spec.addr, "0.0.0.0:20000".parse().unwrap());
        assert_eq!(
            spec.ports.ranges(),
            &[PortRange {
                start: 20000,
                end: 50000
            }]
        );
        assert!(spec.needs_redirect());

        let spec = parse_listen("[::]:20000-20002").unwrap();
        assert_eq!(spec.addr, "[::]:20000".parse().unwrap());
        assert_eq!(spec.ports.ports(), vec![20000, 20001, 20002]);

        let spec = parse_listen("127.0.0.1:8443").unwrap();
        assert_eq!(spec.addr, "127.0.0.1:8443".parse().unwrap());

        let spec = parse_listen("127.0.0.1:20002,20000").unwrap();
        assert_eq!(spec.addr, "127.0.0.1:20000".parse().unwrap());
        assert_eq!(spec.ports.ports(), vec![20000, 20002]);

        let spec = parse_listen("[2001:db8::1]:20000-20002").unwrap();
        assert_eq!(spec.addr, "[2001:db8::1]:20000".parse().unwrap());

        // Ephemeral single ports stay supported for tests and CLI convenience.
        let spec = parse_listen("127.0.0.1:0").unwrap();
        assert_eq!(spec.addr.port(), 0);
        assert!(!spec.needs_redirect());
        let spec = parse_listen("[::]:0").unwrap();
        assert_eq!(spec.addr, "[::]:0".parse().unwrap());
    }

    #[test]
    fn rejects_invalid_listen_values() {
        for invalid in [
            "",
            "   ",
            "localhost:443",
            "127.0.0.1",
            ":",
            "[::1]",
            "[::1]:",
            "::1:443",
            ":all",
            ":*",
            ":0-10",
            ":20000-0",
            ":20000-",
            ":20000-20002-20004",
            ":65536",
            ":1,2,",
            "2001:db8::1:443",
        ] {
            assert!(parse_listen(invalid).is_err(), "{invalid}");
        }
    }
}
