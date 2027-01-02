use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use hysteria_r::{
    Client, Server,
    config::{
        self, Auth, ClientConfig, ClientTls, Congestion, CongestionConfig, Forward, ServerConfig,
        ServerTls,
    },
};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::HashSet,
    env,
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(version, about = "Independent Hysteria 2 client and server")]
struct Cli {
    /// YAML or JSON profile. Defaults to config.yaml.
    #[arg(short = 'c', long, global = true)]
    config: Option<PathBuf>,
    /// Log level: debug, info, warn or error.
    #[arg(
        short = 'l',
        long,
        global = true,
        env = "HYSTERIA_LOG_LEVEL",
        default_value = "info"
    )]
    log_level: String,
    /// Log format: console or json.
    #[arg(
        short = 'f',
        long,
        global = true,
        env = "HYSTERIA_LOG_FORMAT",
        default_value = "console"
    )]
    log_format: String,
    /// Disable the background update check.
    #[arg(long, global = true)]
    disable_update_check: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a client profile, or a single forward using HYSTERIA_AUTH.
    Client(ClientArgs),
    /// Run a server profile, or allow one --target using HYSTERIA_AUTH.
    Server(ServerArgs),
    /// Validate a client profile, or a server profile with --server.
    Check {
        #[arg(long)]
        server: bool,
    },
    /// Generate share URI.
    #[command(long_about = "Generate a hysteria2:// URI from a client config for sharing")]
    Share {
        /// Do not print the URI itself (useful with --qr).
        #[arg(long)]
        notext: bool,
        /// Show the URI as a terminal QR code.
        #[arg(long)]
        qr: bool,
    },
    /// Report QUIC round trip time, or TCP connect time to an address through the proxy.
    #[command(
        long_about = "Without an address, report the QUIC round trip time after authentication. With an address, perform a TCP ping to that destination through the proxy server and report the connection time."
    )]
    Ping {
        /// Optional destination host:port for a TCP ping through the proxy.
        address: Option<String>,
    },
    /// Test an enabled server with a fixed number of bytes or duration per direction.
    #[command(
        long_about = "Perform a speed test through the proxy server. The server must have speed test support enabled. By default each direction runs for --duration; passing a nonzero --data-size switches to size-based mode."
    )]
    Speedtest {
        /// Data size in bytes (switches to size-based mode when nonzero).
        #[arg(long = "data-size", alias = "bytes")]
        data_size: Option<u32>,
        /// Duration for each direction in time-based mode.
        #[arg(long, default_value = "10s")]
        duration: String,
        /// Skip the download test.
        #[arg(long)]
        skip_download: bool,
        /// Skip the upload test.
        #[arg(long)]
        skip_upload: bool,
        /// Use bytes per second instead of bits per second.
        #[arg(long)]
        use_bytes: bool,
    },
    /// Generate a self-signed TLS certificate.
    #[command(
        long_about = "Generate a self-signed TLS certificate and print sample TLS config with pinSHA256."
    )]
    Cert {
        /// Comma-separated DNS names or IP addresses for certificate SANs.
        #[arg(long = "host", alias = "name", default_value_t = default_cert_host())]
        host: String,
        #[arg(long, default_value = "server.crt")]
        cert: String,
        #[arg(long, default_value = "server.key")]
        key: String,
        /// Certificate validity duration (e.g. 365d, 720h).
        #[arg(long, default_value = "365d")]
        valid_for: String,
        /// Overwrite existing certificate and key files.
        #[arg(long)]
        overwrite: bool,
    },
    /// Generate ECH keys and client configuration.
    #[command(
        long_about = "Generate an X25519/HKDF-SHA256 ECH key pair and print sample server and client configuration. The public name is the plaintext outer SNI visible on the network; it must be supplied explicitly."
    )]
    Ech {
        /// Plaintext outer SNI visible on the network (required).
        #[arg(long)]
        public_name: String,
        /// ECH config ID 0-255, or -1 to choose a random ID.
        #[arg(long, default_value_t = -1, allow_hyphen_values = true)]
        config_id: i32,
        /// Inner server name length padding hint, 0-255 (0 means unknown).
        #[arg(long, default_value_t = 0)]
        max_name_length: u8,
        /// Comma-separated HPKE AEADs: aes-128-gcm, aes-256-gcm, chacha20-poly1305 (default: aes-128-gcm).
        #[arg(long, value_delimiter = ',', action = clap::ArgAction::Append)]
        aead: Vec<String>,
        /// Output ECH key file (private, mode 0600).
        #[arg(short = 'o', long, default_value = "ech.pem")]
        output: String,
        /// Overwrite an existing ECH key file.
        #[arg(long)]
        overwrite: bool,
    },
    /// ACL utilities.
    Acl {
        #[command(subcommand)]
        command: AclCommand,
    },
    /// Check for updates.
    CheckUpdate,
    /// Show version.
    Version,
}

#[derive(Subcommand)]
enum AclCommand {
    /// Translate legacy ACL rules into acl.rules config.
    #[command(
        long_about = "Translate rules in the legacy ACL syntax (acl.file / acl.inline) into the equivalent expr-based acl.rules config, which is what the server runs internally. Reads from standard input if no file (or \"-\") is given.\n\nOnly the syntax is checked: outbound names and GeoIP/GeoSite names are validated when the server loads the rules."
    )]
    Translate {
        /// File to read, or `-`/omitted for stdin.
        file: Option<PathBuf>,
    },
    /// Show how the server's ACL handles a request.
    #[command(
        long_about = "Load the server config (-c) and show which ACL rule and outbound a request would use, without connecting anywhere.\n\nThe host is resolved with the configured resolver, like the server does, unless --ipv4/--ipv6 or --no-resolve is given. Sniffing is not simulated: the host is used as given."
    )]
    Test {
        /// Destination host:port.
        target: String,
        /// Protocol: tcp or udp.
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// Authentication ID of the client (auth.id).
        #[arg(long, default_value = "")]
        auth: String,
        /// Client address, IP or IP:port (client.ip, client.port).
        #[arg(long)]
        client: Option<String>,
        /// Use this as the resolved IPv4 address instead of resolving.
        #[arg(long)]
        ipv4: Option<String>,
        /// Use this as the resolved IPv6 address instead of resolving.
        #[arg(long)]
        ipv6: Option<String>,
        /// Don't resolve the host (no IP addresses).
        #[arg(long)]
        no_resolve: bool,
    },
}

#[derive(Args, Default)]
struct ClientArgs {
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Show the share URI as a QR code when starting the client (deprecated; use `share --qr`).
    #[arg(long)]
    qr: bool,
    #[command(flatten)]
    mode: Mode,
}
#[derive(Args)]
struct ServerArgs {
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[command(flatten)]
    mode: Mode,
}
#[derive(Args, Default)]
struct Mode {
    #[arg(long)]
    listen: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, value_enum)]
    congestion: Option<Congestion>,
    #[arg(long)]
    udp: bool,
}

impl Mode {
    fn specified(&self) -> bool {
        self.listen.is_some() || self.target.is_some() || self.congestion.is_some() || self.udp
    }
}

/// Default certificate SAN when `--host` is omitted: the OS hostname, falling
/// back to `localhost`.
fn default_cert_host() -> String {
    let candidate = env::var("HOSTNAME")
        .ok()
        .or_else(|| env::var("COMPUTERNAME").ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok());
    candidate
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

/// Resolve a profile path the way upstream Hysteria does when `-c` is omitted:
/// current directory, `$HOME/.hysteria/`, then `/etc/hysteria/`.
fn profile(path: Option<&Path>) -> PathBuf {
    if let Some(path) = path {
        return path.to_path_buf();
    }
    let mut candidates = vec![PathBuf::from("config.yaml"), PathBuf::from("config.yml")];
    if let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
    {
        let base = PathBuf::from(home).join(".hysteria");
        candidates.push(base.join("config.yaml"));
        candidates.push(base.join("config.yml"));
    }
    candidates.push(PathBuf::from("/etc/hysteria/config.yaml"));
    candidates.push(PathBuf::from("/etc/hysteria/config.yml"));
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from("config.yaml"))
}

fn client_config(path: Option<&Path>, args: ClientArgs) -> Result<ClientConfig> {
    let ClientArgs {
        server,
        sni,
        ca,
        qr: _,
        mode,
    } = args;
    if server.is_none() && sni.is_none() && ca.is_none() && !mode.specified() {
        return config::load(&profile(path));
    }
    ensure!(path.is_none(), "use either -c or explicit forwarding flags");
    let f = Forward {
        listen: mode.listen.unwrap_or_else(|| "127.0.0.1:1080".into()),
        remote: mode.target.context("missing --target")?,
        timeout: None,
    };
    Ok(ClientConfig {
        auth: env::var("HYSTERIA_AUTH").unwrap_or_default(),
        server: server.context("missing --server")?,
        tls: ClientTls {
            sni: sni.unwrap_or_default(),
            ca,
            ..Default::default()
        },
        congestion: CongestionConfig {
            kind: mode.congestion.unwrap_or_default(),
            ..Default::default()
        },
        tcp_forwarding: vec![f.clone()],
        udp_forwarding: if mode.udp { vec![f] } else { vec![] },
        require_udp: mode.udp,
        ..Default::default()
    })
}

fn server_config(path: Option<&Path>, args: ServerArgs) -> Result<ServerConfig> {
    let ServerArgs { cert, key, mode } = args;
    if cert.is_none() && key.is_none() && !mode.specified() {
        return config::load(&profile(path));
    }
    ensure!(path.is_none(), "use either -c or explicit forwarding flags");
    let target: SocketAddr = mode.target.context("missing --target")?.parse()?;
    Ok(ServerConfig {
        listen: mode.listen.unwrap_or_else(|| "127.0.0.1:8443".into()),
        auth: Auth {
            kind: "password".into(),
            password: env::var("HYSTERIA_AUTH").context("set HYSTERIA_AUTH")?,
            ..Default::default()
        },
        tls: ServerTls {
            cert: cert.context("missing --cert")?,
            key: key.context("missing --key")?,
            ..Default::default()
        },
        congestion: CongestionConfig {
            kind: mode.congestion.unwrap_or_default(),
            ..Default::default()
        },
        target: Some(target),
        disable_udp: !mode.udp,
        ..Default::default()
    })
}

fn print_qr(text: &str) -> Result<()> {
    let code = qrcode::QrCode::new(text.as_bytes()).context("encoding QR code")?;
    let image = code.render::<qrcode::render::unicode::Dense1x2>().build();
    println!("{image}");
    Ok(())
}

struct CertHosts {
    dns: Vec<String>,
    ips: Vec<IpAddr>,
}

impl CertHosts {
    fn first_host(&self) -> String {
        if let Some(name) = self.dns.first() {
            return name.clone();
        }
        self.ips
            .first()
            .map(ToString::to_string)
            .unwrap_or_default()
    }
}

fn parse_cert_hosts(host_list: &str) -> Result<CertHosts> {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    for raw in host_list.split(',') {
        let host = raw.trim();
        ensure!(!host.is_empty(), "host list contains an empty entry");
        if !seen.insert(host.to_owned()) {
            continue;
        }
        let ip_host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = ip_host.parse::<IpAddr>() {
            ips.push(ip);
            continue;
        }
        ensure!(
            !host.contains(':'),
            "host {host:?} is not a valid IP address; omit ports from DNS names"
        );
        dns.push(host.to_owned());
    }
    ensure!(
        !dns.is_empty() || !ips.is_empty(),
        "host list contains an empty entry"
    );
    Ok(CertHosts { dns, ips })
}

fn write_cert_file(path: &Path, data: &[u8], mode: u32, overwrite: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    if !overwrite {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn generate(
    host_list: &str,
    cert: &Path,
    key: &Path,
    valid_for: &str,
    overwrite: bool,
) -> Result<()> {
    ensure!(!cert.as_os_str().is_empty(), "cert path is empty");
    ensure!(!key.as_os_str().is_empty(), "key path is empty");
    ensure!(cert != key, "cert and key paths must be different");
    let valid = humantime::parse_duration(valid_for).context("invalid --valid-for")?;
    ensure!(!valid.is_zero(), "--valid-for must be positive");
    let hosts = parse_cert_hosts(host_list)?;
    if !overwrite {
        for path in [cert, key] {
            ensure!(
                !path.try_exists()?,
                "{} already exists; use --overwrite to replace it",
                path.display()
            );
        }
    }
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, hosts.first_host());
    for dns in &hosts.dns {
        params
            .subject_alt_names
            .push(rcgen::SanType::DnsName(dns.as_str().try_into()?));
    }
    for ip in &hosts.ips {
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(*ip));
    }
    params.not_before = now - time::Duration::minutes(1);
    params.not_after = now + time::Duration::seconds(i64::try_from(valid.as_secs())?);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let certificate = params.self_signed(&signing_key)?;
    write_cert_file(cert, certificate.pem().as_bytes(), 0o644, overwrite)?;
    write_cert_file(
        key,
        signing_key.serialize_pem().as_bytes(),
        0o600,
        overwrite,
    )?;
    let pin = format!("{:x}", Sha256::digest(certificate.der().as_ref()));
    println!("Generated self-signed certificate:");
    println!("  Certificate: {}", cert.display());
    println!("  Private key: {}", key.display());
    println!("  pinSHA256: {pin}");
    println!();
    println!("Sample TLS config:");
    println!();
    println!("# server.yaml");
    println!("tls:");
    println!("  cert: {}", cert.display());
    println!("  key: {}", key.display());
    println!("  sniGuard: disable");
    println!();
    println!("# client.yaml");
    println!("tls:");
    println!("  insecure: true");
    println!("  pinSHA256: {pin}");
    println!();
    println!(
        "WARNING: insecure: true is only MITM-resistant when paired with the shown pinSHA256."
    );
    Ok(())
}

fn version_cmp(a: &str, b: &str) -> Ordering {
    fn parts(value: &str) -> Vec<u64> {
        value
            .trim()
            .trim_start_matches('v')
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        match a
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&b.get(i).copied().unwrap_or(0))
        {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

const DEFAULT_UPDATE_API_URL: &str =
    "https://api.github.com/repos/kaecho/Hysteria-R/releases/latest";

fn env_nonempty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn update_api_url() -> String {
    env_nonempty("HYSTERIA_R_UPDATE_URL").unwrap_or_else(|| DEFAULT_UPDATE_API_URL.to_owned())
}

const RELEASES_URL: &str = "https://github.com/kaecho/Hysteria-R/releases/latest";

fn log_update_check_start(verbose: bool) {
    let version = env!("CARGO_PKG_VERSION");
    let platform = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    if verbose {
        hysteria_r::log_info!(
            "checking for updates",
            "version" => version,
            "platform" => platform,
            "arch" => arch,
            "channel" => "release"
        );
    } else {
        hysteria_r::log_debug!(
            "checking for updates",
            "version" => version,
            "platform" => platform,
            "arch" => arch,
            "channel" => "release"
        );
    }
}

async fn check_update(verbose: bool) -> Result<()> {
    log_update_check_start(verbose);
    let url = update_api_url();
    let client = reqwest::Client::builder()
        .user_agent(format!("hysteria-r/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("checking GitHub releases at {url}"))?;
    if !resp.status().is_success() {
        bail!("GitHub API returned HTTP {}", resp.status());
    }
    let release: serde_json::Value = resp.json().await?;
    let latest = release["tag_name"].as_str().unwrap_or("").trim();
    let current = env!("CARGO_PKG_VERSION");
    let has_update = !latest.is_empty() && version_cmp(latest, current) == Ordering::Greater;
    if has_update {
        hysteria_r::log_info!(
            "update available",
            "version" => latest,
            "url" => RELEASES_URL,
            "urgent" => false
        );
        println!("update available: {latest} (current {current}) {RELEASES_URL}");
    } else if verbose {
        hysteria_r::log_info!("no update available");
        println!("no update available (current {current})");
    } else {
        hysteria_r::log_debug!("no update available");
    }
    Ok(())
}

fn spawn_update_check() {
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        loop {
            if let Err(e) = check_update(false).await {
                hysteria_r::log_debug!("failed to check for updates", "error" => &e);
            }
            tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}

fn validate_logging(level: &str, format: &str) -> Result<()> {
    hysteria_r::log::init(level, format)
}

/// True when `--long` or `-s` appears on the command line (before `--`).
fn flag_present(args: &[String], long: &str, short: char) -> bool {
    let long_eq = format!("{long}=");
    let mut options_done = false;
    for arg in args {
        if options_done {
            break;
        }
        if arg == "--" {
            options_done = true;
        } else if arg == long || arg.starts_with(&long_eq) {
            return true;
        } else if let Some(rest) = arg.strip_prefix('-')
            && !rest.starts_with('-')
            && rest.starts_with(short)
        {
            return true;
        }
    }
    false
}

/// `HYSTERIA_LOG_LEVEL` / `HYSTERIA_LOG_FORMAT` defaults are handled by clap.
/// The per-subsystem debug environment variables keep working without an
/// explicit `--log-level` by raising the default level to debug.
fn resolve_logging(cli: &mut Cli, args: &[String]) {
    let level_explicit =
        flag_present(args, "--log-level", 'l') || env_nonempty("HYSTERIA_LOG_LEVEL").is_some();
    if !level_explicit
        && cli.log_level.eq_ignore_ascii_case("info")
        && [
            "HYSTERIA_BRUTAL_DEBUG",
            "HYSTERIA_BBR_DEBUG",
            "HYSTERIA_REALM_DEBUG",
            "HYSTERIA_TUN_DEBUG",
        ]
        .iter()
        .any(|key| env_nonempty(key).is_some())
    {
        cli.log_level = "debug".to_owned();
    }
}

async fn execute(cli: Cli, shutdown: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    let Cli {
        config: path,
        log_level,
        log_format,
        disable_update_check,
        command,
    } = cli;
    validate_logging(&log_level, &log_format)?;
    let path = path.as_deref();
    let disable_update = disable_update_check
        || env::var("HYSTERIA_DISABLE_UPDATE_CHECK")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
    match command.unwrap_or_else(|| Command::Client(ClientArgs::default())) {
        Command::Client(args) => {
            hysteria_r::log_info!("client mode");
            let qr = args.qr;
            let cfg = client_config(path, args).context("failed to load client config")?;
            ensure!(
                cfg.socks5.is_some()
                    || cfg.http.is_some()
                    || !cfg.tcp_forwarding.is_empty()
                    || !cfg.udp_forwarding.is_empty()
                    || cfg.tcp_tproxy.is_some()
                    || cfg.udp_tproxy.is_some()
                    || cfg.tcp_redirect.is_some()
                    || cfg.tun.is_some(),
                "no listeners configured"
            );
            if qr {
                hysteria_r::log_warn!(
                    "--qr flag is deprecated and will be removed in future release, please use `share` subcommand to generate share URI and QR code"
                );
                let uri = cfg.share_uri()?;
                hysteria_r::log_info!("use this URI to share your server", "uri" => &uri);
                print_qr(&uri)?;
            }
            if !disable_update {
                spawn_update_check();
            }
            let client = Client::new(cfg)
                .await
                .context("failed to initialize client")?;
            tokio::select! {
                result = client.run() => result.context("failed to run client")?,
                _ = wait_for_shutdown(shutdown) => {}
            }
        }
        Command::Server(args) => {
            hysteria_r::log_info!("server mode");
            if !disable_update {
                spawn_update_check();
            }
            let cfg = server_config(path, args).context("failed to load server config")?;
            let server = Server::bind(cfg)
                .await
                .context("failed to initialize server")?;
            server
                .run_with_shutdown(wait_for_shutdown(shutdown))
                .await
                .context("failed to serve")?;
        }
        Command::Cert {
            host,
            cert,
            key,
            valid_for,
            overwrite,
        } => {
            hysteria_r::log_info!("certificate generation mode");
            generate(
                &host,
                Path::new(&cert),
                Path::new(&key),
                &valid_for,
                overwrite,
            )
            .context("failed to generate certificate")?;
        }
        Command::Check { server } => {
            if server {
                Server::validate(
                    &config::load(&profile(path)).context("failed to load server config")?,
                )?;
            } else {
                let mut cfg: ClientConfig =
                    config::load(&profile(path)).context("failed to load client config")?;
                cfg.lazy = true;
                Client::new(cfg)
                    .await
                    .context("failed to initialize client")?;
            }
            println!("configuration valid");
        }
        Command::Ping { address } => {
            let ping = async {
                hysteria_r::log_info!("ping mode");
                let cfg = config::load(&profile(path)).context("failed to load client config")?;
                let client = Client::new(cfg)
                    .await
                    .context("failed to initialize client")?;
                if let Some(address) = address {
                    hysteria_r::log_info!("connecting", "addr" => &address);
                    let started = Instant::now();
                    let _tunnel = client.tcp(&address).await.context("failed to connect")?;
                    let elapsed = started.elapsed();
                    hysteria_r::log_info!(
                        "connected",
                        "time" => format!("{:.3?}", elapsed)
                    );
                    println!("TCP connect {:.2} ms", elapsed.as_secs_f64() * 1000.);
                } else {
                    let rtt = client.rtt().await.context("failed to connect")?;
                    println!("RTT {:.2} ms", rtt.as_secs_f64() * 1000.);
                }
                anyhow::Ok(())
            };
            tokio::select! {
                result = ping => result?,
                _ = wait_for_shutdown(shutdown) => {}
            }
        }
        Command::Share { notext, qr } => {
            let uri = config::load::<ClientConfig>(&profile(path))
                .context("failed to load client config")?
                .share_uri()?;
            if !notext {
                println!("{uri}");
            }
            if qr {
                print_qr(&uri)?;
            }
        }
        Command::Speedtest {
            data_size,
            duration,
            skip_download,
            skip_upload,
            use_bytes,
        } => {
            let speedtest = async {
                hysteria_r::log_info!("speed test mode");
                ensure!(!(skip_upload && skip_download), "both directions disabled");
                let duration =
                    humantime::parse_duration(&duration).context("invalid --duration")?;
                ensure!(!duration.is_zero(), "--duration must be positive");
                let size_based = data_size.unwrap_or(0) > 0;
                let bytes = data_size.unwrap_or(0);
                let cfg = config::load(&profile(path)).context("failed to load client config")?;
                let client = Client::new(cfg)
                    .await
                    .context("failed to initialize client")?;
                for (name, upload, skip) in [
                    ("download", false, skip_download),
                    ("upload", true, skip_upload),
                ] {
                    if skip {
                        continue;
                    }
                    hysteria_r::log_info!("performing {name} test");
                    let (transferred, elapsed) = if size_based {
                        let elapsed = client
                            .speed_test(upload, bytes)
                            .await
                            .with_context(|| format!("{name} test failed"))?;
                        (u64::from(bytes), elapsed)
                    } else {
                        client
                            .speed_test_duration(upload, duration)
                            .await
                            .with_context(|| format!("{name} test failed"))?
                    };
                    let speed = format_speed(transferred, elapsed, use_bytes);
                    hysteria_r::log_info!(
                        format!("{name} complete"),
                        "bytes" => transferred,
                        "speed" => &speed
                    );
                    let rate = transferred as f64 / elapsed.as_secs_f64().max(1e-9) / 1e6;
                    if use_bytes {
                        println!("{name} {rate:.2} MB/s");
                    } else {
                        println!("{name} {:.2} Mbps", rate * 8.);
                    }
                    hysteria_r::log_info!("{name} test complete");
                }
                hysteria_r::log_info!("speed test complete");
                anyhow::Ok(())
            };
            tokio::select! {
                result = speedtest => result?,
                _ = wait_for_shutdown(shutdown) => {}
            }
        }
        Command::Ech {
            public_name,
            config_id,
            max_name_length,
            aead,
            output,
            overwrite,
        } => {
            ensure!(
                (-1..=255).contains(&config_id),
                "config-id must be between 0 and 255, or -1 for a random ID"
            );
            ensure!(!output.is_empty(), "output path is empty");
            let output = PathBuf::from(output);
            let aeads = if aead.is_empty() {
                vec![hysteria_r::ech::DEFAULT_AEAD.to_owned()]
            } else {
                hysteria_r::ech::parse_aead_list(&aead.join(","))?
            };
            let options = hysteria_r::ech::EchKeyOptions {
                public_name,
                config_id: (config_id >= 0).then_some(config_id as u8),
                max_name_length,
                aeads,
            };
            let generated = hysteria_r::ech::generate(&options)?;
            hysteria_r::ech::write_key_file(&output, &generated.key_pem, overwrite)
                .map_err(|error| anyhow::anyhow!("write ECH keys: {error:#}"))?;
            let config = hysteria_r::ech::config_list_base64(&generated.config_list);
            println!("Generated ECH key file: {}", output.display());
            println!("Keep this file private; share only the client config below.");
            println!();
            println!("# server.yaml");
            println!("ech:");
            println!("  keyPath: {:?}", output.display().to_string());
            println!();
            println!("# client.yaml (keep your existing TLS certificate verification settings)");
            println!("tls:");
            println!("  ech: {config}");
        }
        Command::Acl { command } => match command {
            AclCommand::Translate { file } => {
                let text = match file.as_deref() {
                    None => {
                        let mut buf = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                        buf
                    }
                    Some(p) if p.as_os_str() == "-" => {
                        let mut buf = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                        buf
                    }
                    Some(path) => std::fs::read_to_string(path)
                        .with_context(|| format!("reading {}", path.display()))?,
                };
                print!("{}", hysteria_r::policy::translate_legacy_acl(&text)?);
            }
            AclCommand::Test {
                target,
                proto,
                auth,
                client,
                ipv4,
                ipv6,
                no_resolve,
            } => {
                let cfg: ServerConfig = config::load(&profile(path))?;
                let opts = hysteria_r::outbound::AclTestOptions {
                    proto,
                    auth_id: auth,
                    client,
                    ipv4,
                    ipv6,
                    no_resolve,
                };
                let report = hysteria_r::outbound::Engine::acl_test(&cfg, &target, &opts).await?;
                print!("{}", report.render());
            }
        },
        Command::CheckUpdate => {
            tokio::select! {
                result = check_update(true) => result.context("failed to check for updates")?,
                _ = wait_for_shutdown(shutdown) => {}
            }
        }
        Command::Version => println!("hysteria-r {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}

fn format_speed(bytes: u64, duration: Duration, use_bytes: bool) -> String {
    let speed = bytes as f64 / duration.as_secs_f64().max(1e-9);
    let (value, unit) = if use_bytes {
        if speed >= 1e9 {
            (speed / 1e9, "GB/s")
        } else if speed >= 1e6 {
            (speed / 1e6, "MB/s")
        } else if speed >= 1e3 {
            (speed / 1e3, "KB/s")
        } else {
            (speed, "B/s")
        }
    } else {
        let bits = speed * 8.;
        if bits >= 1e9 {
            (bits / 1e9, "Gbps")
        } else if bits >= 1e6 {
            (bits / 1e6, "Mbps")
        } else if bits >= 1e3 {
            (bits / 1e3, "Kbps")
        } else {
            (bits, "bps")
        }
    };
    format!("{value:.2} {unit}")
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut cli = Cli::parse();
    resolve_logging(&mut cli, &args);
    // Listen for signals once and broadcast to whichever long-running command
    // is active. The server uses it to notify connected clients before exiting;
    // other commands stop promptly or drop their resources as before.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        hysteria_r::log_info!("received signal, shutting down gracefully");
        let _ = shutdown_tx.send(true);
    });
    let result = execute(cli, shutdown_rx).await;
    if let Err(err) = result {
        let mut chain = err.chain();
        let top = chain.next().map(ToString::to_string).unwrap_or_default();
        let causes: Vec<String> = chain.map(ToString::to_string).collect();
        if causes.is_empty() {
            hysteria_r::log_fatal!("{}", top);
        } else {
            hysteria_r::log_fatal!(top, "error" => causes.join(": "));
        }
        std::process::exit(1);
    }
}

/// Resolve once the process received Ctrl-C or, on Unix, SIGTERM.
async fn wait_for_shutdown(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Wait for Ctrl-C or, on Unix, SIGTERM so the server can notify clients and
/// TUN routes and firewall rules are cleaned up by the normal drop paths.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
