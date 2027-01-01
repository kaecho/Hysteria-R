//! TUN mode for the Hysteria-R client.
//!
//! A TUN interface is created, configured with virtual IPv4/IPv6 addresses and
//! (optionally) policy routes, and attached to a user-space TCP/UDP stack built
//! on `netstack-smoltcp`. TCP connections accepted from the TUN device are
//! relayed through [`Client::tcp`]; UDP datagrams are multiplexed per TUN
//! source address over [`Client::udp`] associations; ICMP echo requests are
//! answered locally. This mirrors upstream Hysteria v2.14.1's TUN mode.
//!
//! # Usage
//!
//! ```no_run
//! # async fn example(client: hysteria_r::Client, tun: hysteria_r::config::Tun) -> anyhow::Result<()> {
//! let server = hysteria_r::tun::TunServer::new(client, &tun)?;
//! server.run().await?;
//! # Ok(())
//! # }
//! ```
//!
//! The typical integration in `Client::run` spawns [`TunServer::run`] alongside
//! the other listeners. Dropping the run future removes the routes and closes
//! the TUN device.
//!
//! # Platform support
//!
//! * Linux: full support. Interface configuration and automatic routing use
//!   `ip` (iproute2); see [`route`] for the policy-routing design. Stale policy
//!   rules left by an unclean previous shutdown are detected and removed on
//!   startup.
//! * macOS: device creation, addresses (`ifconfig`) and routes (`route`) are
//!   implemented, but not exercised by this repository's Linux test suite.
//!   The `tun` crate requires `tun.name` to look like `utunN` on macOS.
//! * Windows: compiles; wintun device creation and IPv4 address/MTU setup are
//!   delegated to the `tun` crate. IPv6 and automatic routing are unsupported
//!   and report clear errors; routes must be configured manually.
//!
//! # Limits
//!
//! * Up to 256 concurrent TCP flows and 128 concurrent UDP sessions per TUN
//!   server (the latter matches the client's UDP association limit).
//! * UDP datagrams larger than Hysteria's datagram packet limit (4096 bytes
//!   including headers) are dropped; keep the TUN MTU at or below ~4000 if
//!   full-size UDP datagrams must pass.
//! * Fragmented IP packets are not reassembled by the user-space stack. Keep
//!   UDP datagrams within the TUN MTU (for example 1472 bytes over IPv4 or
//!   1452 bytes over IPv6 at MTU 1500) so the kernel does not fragment them.
//! * `tun.route` requires the Linux policy-routing table 2022 and rule
//!   priorities 9000-9010; genuine conflicts are reported before anything is
//!   changed. With a full default route, the Hysteria server address must be
//!   excluded (or the client's QUIC socket bound to a physical interface) to
//!   avoid a routing loop, as with upstream Hysteria.
//! * Request and normal-close events are logged at debug level when
//!   `HYSTERIA_TUN_DEBUG` is set; errors are always logged to stderr.

mod config;
mod device;
mod icmp;
mod logger;
mod route;
mod stack;

use std::{future::Future, sync::Arc};

use anyhow::{Context, Result};

use crate::{Client, config::Tun};

pub use config::{DefaultRouteMode, RouteConfig, RouteRanges, TunConfig};
pub use logger::{StderrEventLogger, TunEventLogger};

/// Validate a `tun` configuration section without creating any device or
/// route. Intended for `hysteria-r check` and configuration normalization.
pub fn validate_config(config: &Tun) -> Result<()> {
    TunConfig::from_config(config).map(|_| ())
}

/// A TUN-mode server that captures TCP/UDP/ICMP traffic from a TUN interface
/// and forwards it through a Hysteria [`Client`].
pub struct TunServer {
    client: Client,
    config: TunConfig,
    logger: Arc<dyn TunEventLogger>,
}

impl TunServer {
    /// Validate `config` and prepare a TUN server.
    ///
    /// No interface, address or route is created until [`TunServer::run`] is
    /// polled.
    pub fn new(client: Client, config: &Tun) -> Result<Self> {
        Ok(Self {
            client,
            config: TunConfig::from_config(config)?,
            logger: Arc::new(StderrEventLogger),
        })
    }

    /// Use a custom event logger instead of the default stderr logger.
    pub fn with_logger(mut self, logger: Arc<dyn TunEventLogger>) -> Self {
        self.logger = logger;
        self
    }

    /// The validated configuration used by this server.
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    /// Create the TUN device and routes, then forward traffic until a critical
    /// task fails or the returned future is dropped.
    ///
    /// Dropping the future (for example when the client is aborted on Ctrl-C)
    /// removes the routes and closes the TUN device.
    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown(std::future::pending()).await
    }

    /// Like [`TunServer::run`], but also shuts down cleanly when `shutdown`
    /// resolves.
    pub async fn run_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let server = async move { run_inner(self.client, self.config, self.logger).await };
        tokio::pin!(server);
        tokio::pin!(shutdown);
        tokio::select! {
            result = &mut server => result,
            _ = &mut shutdown => Ok(()),
        }
    }
}

async fn run_inner(
    client: Client,
    config: TunConfig,
    logger: Arc<dyn TunEventLogger>,
) -> Result<()> {
    let ipv6 = device::ipv6_supported();
    if !ipv6 {
        crate::log_warn!(
            "IPv6 is not supported or enabled on this system, TUN device is created without IPv6 support"
        );
    }

    let device = device::create(&config)?;
    let if_name = device::interface_name(&device)?;
    route::configure_addresses(&if_name, &config, ipv6)?;
    let (tun_writer, tun_reader) = device
        .split()
        .context("failed to split TUN device into reader and writer")?;

    let mut tasks = stack::spawn(client, &config, tun_writer, tun_reader, logger)?;
    // `_guard` removes the policy rules and routes when dropped, including on
    // error returns and when this future is cancelled.
    let _guard = route::activate(&if_name, &config, ipv6)?;

    crate::log_info!("TUN listening", "interface" => &if_name);

    match tasks.join_next().await {
        Some(Ok(Ok(()))) => Ok(()),
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) if error.is_cancelled() => Ok(()),
        Some(Err(error)) => Err(anyhow::anyhow!("TUN task failed: {error}")),
        None => Ok(()),
    }
}
