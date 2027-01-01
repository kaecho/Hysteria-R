//! Client-side realm connection setup: bind UDP socket, optional port mapping,
//! STUN discovery, rendezvous connect and hole punching.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use quinn::AsyncUdpSocket;

use crate::config::ClientConfig;

use super::{
    addr::Addr,
    client::{Client, ConnectRequest},
    engine::{PunchConfig, punch},
    log_duration,
    portmap::{PortMapConfig, PortMapGuard, PortMapper, merge_mapped_addr},
    punch::new_punch_metadata,
    settings::{addr_strings, client_settings, parse_addr_ports},
    socket::BoundSocket,
    stun,
};

/// A punched client socket ready to be wrapped with obfs and handed to Quinn.
pub struct PreparedClient {
    /// Raw socket (dual-stack mapped if needed), before obfs wrapping.
    pub socket: Arc<dyn AsyncUdpSocket>,
    /// Peer address discovered by hole punching.
    pub peer_addr: SocketAddr,
    /// Keeps an optional gateway port mapping renewed for the session lifetime.
    pub guard: Option<PortMapGuard>,
}

/// Run the full client-side realm handshake and return the punched socket.
pub async fn prepare_client(cfg: &ClientConfig, addr: &Addr) -> Result<PreparedClient> {
    let settings = client_settings(&cfg.realm, addr)?;
    crate::log_debug!(
        "realm client mode detected",
        "realm" => &addr.realm_id,
        "realmServer" => &addr.host_port,
        "scheme" => &addr.rendezvous_scheme
    );

    let bound = BoundSocket::bind(settings.family, addr.local_port, &cfg.quic.sockopts)
        .with_context(|| {
            format!(
                "realm: failed to open UDP socket (lport={}, family={:?})",
                addr.local_port, settings.family
            )
        })?;
    crate::log_debug!(
        "realm client UDP socket opened",
        "realm" => &addr.realm_id,
        "local" => bound.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );

    let mut mapper = None;
    let mut guard = None;
    if let Some(map_cfg) = settings.port_mapping {
        let local_port = bound
            .local_port()
            .context("realm: local UDP port unavailable for port mapping")?;
        crate::log_debug!(
            "realm port mapping started",
            "realm" => &addr.realm_id,
            "port" => local_port
        );
        let started = std::time::Instant::now();
        match PortMapper::new(
            local_port,
            PortMapConfig {
                timeout: map_cfg.timeout,
                lifetime: map_cfg.lifetime,
            },
        )
        .await
        {
            Ok(m) => {
                let m = Arc::new(m);
                guard = Some(PortMapGuard::spawn(m.clone(), addr.realm_id.clone()));
                crate::log_debug!(
                    "realm port mapping added",
                    "realm" => &addr.realm_id,
                    "gateway" => m.gateway_type(),
                    "port" => local_port,
                    "external" => m.external_addr().map(|a| a.to_string()).unwrap_or_default(),
                    "duration" => log_duration(started.elapsed())
                );
                mapper = Some(m);
            }
            Err(err) => {
                crate::log_warn!(
                    "realm port mapping failed; continuing without it",
                    "realm" => &addr.realm_id,
                    "error" => format!("{err}")
                );
            }
        }
    }

    let stun_servers = settings.stun_servers.clone();
    crate::log_debug!(
        "realm client STUN discovery started",
        "realm" => &addr.realm_id,
        "stunServers" => &stun_servers
    );
    let stun_start = std::time::Instant::now();
    let discovered = stun::discover(&bound, settings.stun_config())
        .await
        .context("realm.stun discovery failed")?;
    crate::log_debug!(
        "realm client STUN discovery completed",
        "realm" => &addr.realm_id,
        "addresses" => addr_strings(&discovered),
        "duration" => log_duration(stun_start.elapsed())
    );
    let local_addrs =
        merge_mapped_addr(&discovered, mapper.as_ref().and_then(|m| m.external_addr()));

    let meta = new_punch_metadata().context("realm: failed to generate punch metadata")?;
    let rclient = Client::from_addr(addr, settings.insecure).context("realm rendezvous client")?;
    let attempt = meta.short_attempt();
    crate::log_debug!(
        "realm client connect request started",
        "realm" => &addr.realm_id,
        "attempt" => &attempt,
        "addresses" => addr_strings(&local_addrs)
    );
    let connect_start = std::time::Instant::now();
    let connect_resp = rclient
        .connect(
            &addr.realm_id,
            ConnectRequest {
                addresses: addr_strings(&local_addrs),
                punch_metadata: meta,
            },
        )
        .await
        .context("realm.connect request failed")?;
    crate::log_debug!(
        "realm client connect response received",
        "realm" => &addr.realm_id,
        "attempt" => &attempt,
        "serverAddresses" => &connect_resp.addresses,
        "duration" => log_duration(connect_start.elapsed())
    );
    let peer_addrs = parse_addr_ports(&connect_resp.addresses)
        .map_err(anyhow::Error::msg)
        .context("realm.connect returned invalid addresses")?;
    crate::log_debug!(
        "realm client punch started",
        "realm" => &addr.realm_id,
        "attempt" => &attempt,
        "candidates" => &connect_resp.addresses
    );
    let punch_start = std::time::Instant::now();
    let result = punch(
        &bound,
        &local_addrs,
        &peer_addrs,
        &connect_resp.punch_metadata,
        PunchConfig {
            timeout: settings.punch_timeout,
            interval: Duration::ZERO,
            family: settings.family,
        },
    )
    .await
    .context("realm.punch failed")?;

    let peer_addr = result.peer_addr;
    crate::log_debug!(
        "realm client punch completed",
        "realm" => &addr.realm_id,
        "attempt" => &attempt,
        "peer" => peer_addr,
        "packet" => result.packet.packet_type.name(),
        "duration" => log_duration(punch_start.elapsed())
    );
    crate::log_debug!(
        "realm client handing socket to QUIC",
        "realm" => &addr.realm_id,
        "peer" => peer_addr
    );
    let socket = bound
        .into_quinn()
        .context("realm: failed to hand punched socket to QUIC")?;
    Ok(PreparedClient {
        socket,
        peer_addr,
        guard,
    })
}
