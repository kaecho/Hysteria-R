use anyhow::{Context, Result, ensure};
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
    env,
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(version, about = "Independent Hysteria 2 client and server")]
struct Cli {
    /// YAML or JSON profile. Defaults to config.yaml.
    #[arg(short = 'c', long, global = true)]
    config: Option<PathBuf>,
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
    /// Print a share URI containing credentials.
    Share,
    /// Report QUIC round trip time after authentication.
    Ping,
    /// Test an enabled server with a fixed number of bytes per direction.
    Speedtest {
        #[arg(long = "data-size", alias = "bytes", default_value_t = 10485760)]
        bytes: u32,
        #[arg(long)]
        skip_download: bool,
        #[arg(long)]
        skip_upload: bool,
        #[arg(long)]
        use_bytes: bool,
    },
    /// Create a self-signed certificate and key without replacing existing files.
    Cert {
        #[arg(
            long = "host",
            alias = "name",
            default_value = "localhost",
            value_delimiter = ','
        )]
        name: Vec<String>,
        #[arg(long, default_value = "server.crt")]
        cert: PathBuf,
        #[arg(long, default_value = "server.key")]
        key: PathBuf,
    },
    Version,
}

#[derive(Args, Default)]
struct ClientArgs {
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    ca: Option<PathBuf>,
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

fn profile(path: Option<&Path>) -> &Path {
    path.unwrap_or_else(|| Path::new("config.yaml"))
}
fn client_config(path: Option<&Path>, args: ClientArgs) -> Result<ClientConfig> {
    let ClientArgs {
        server,
        sni,
        ca,
        mode,
    } = args;
    if server.is_none() && sni.is_none() && ca.is_none() && !mode.specified() {
        return config::load(profile(path));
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
        return config::load(profile(path));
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
        },
        target: Some(target),
        disable_udp: !mode.udp,
        ..Default::default()
    })
}

fn generate(name: Vec<String>, cert: &Path, key: &Path) -> Result<()> {
    let pair = rcgen::generate_simple_self_signed(name)?;
    ensure!(
        cert != key && !cert.try_exists()? && !key.try_exists()?,
        "certificate or key already exists"
    );
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut private = options.open(key)?;
    private.write_all(pair.signing_key.serialize_pem().as_bytes())?;
    let mut public = options.open(cert)?;
    public.write_all(pair.cert.pem().as_bytes())?;
    println!("pinSHA256: {:x}", Sha256::digest(pair.cert.der().as_ref()));
    Ok(())
}

async fn execute(cli: Cli) -> Result<()> {
    let path = cli.config.as_deref();
    match cli
        .command
        .unwrap_or_else(|| Command::Client(ClientArgs::default()))
    {
        Command::Client(args) => {
            let cfg = client_config(path, args)?;
            ensure!(
                cfg.socks5.is_some()
                    || cfg.http.is_some()
                    || !cfg.tcp_forwarding.is_empty()
                    || !cfg.udp_forwarding.is_empty()
                    || cfg.tcp_tproxy.is_some()
                    || cfg.udp_tproxy.is_some()
                    || cfg.tcp_redirect.is_some(),
                "no listeners configured"
            );
            Client::new(cfg).await?.run().await?;
        }
        Command::Server(args) => {
            let server = Server::bind(server_config(path, args)?).await?;
            eprintln!("server ready {}", server.local_addr()?);
            server.run().await?;
        }
        Command::Cert { name, cert, key } => generate(name, &cert, &key)?,
        Command::Check { server } => {
            if server {
                Server::validate(&config::load(profile(path))?)?;
            } else {
                let mut cfg: ClientConfig = config::load(profile(path))?;
                cfg.lazy = true;
                Client::new(cfg).await?;
            }
            println!("configuration valid");
        }
        Command::Ping => {
            let client = Client::new(config::load(profile(path))?).await?;
            println!("RTT {:.2} ms", client.rtt().await?.as_secs_f64() * 1000.);
        }
        Command::Share => println!(
            "{}",
            config::load::<ClientConfig>(profile(path))?.share_uri()?
        ),
        Command::Speedtest {
            bytes,
            skip_download,
            skip_upload,
            use_bytes,
        } => {
            ensure!(!(skip_upload && skip_download), "both directions disabled");
            let client = Client::new(config::load(profile(path))?).await?;
            for (name, upload, skip) in [
                ("download", false, skip_download),
                ("upload", true, skip_upload),
            ] {
                if !skip {
                    let elapsed = client.speed_test(upload, bytes).await?;
                    let rate = f64::from(bytes) / elapsed.as_secs_f64() / 1e6;
                    if use_bytes {
                        println!("{name} {rate:.2} MB/s");
                    } else {
                        println!("{name} {:.2} Mbps", rate * 8.);
                    }
                }
            }
        }
        Command::Version => println!("hysteria-r {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tokio::select! {
        result=execute(Cli::parse())=>result,
        _=tokio::signal::ctrl_c()=>Ok(()),
    }
}
