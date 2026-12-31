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
    portmap::{PortMapConfig, PortMapGuard, PortMapper, merge_mapped_addr},
    punch::new_punch_metadata,
    realm_debug,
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

    let bound = BoundSocket::bind(settings.family, addr.local_port, &cfg.quic.sockopts)
        .with_context(|| {
            format!(
                "realm: failed to open UDP socket (lport={}, family={:?})",
                addr.local_port, settings.family
            )
        })?;
    realm_debug!(
        "client socket bound local={:?} kind={:?}",
        bound.local_addr(),
        bound.kind()
    );

    let mut mapper = None;
    let mut guard = None;
    if let Some(map_cfg) = settings.port_mapping {
        let local_port = bound
            .local_port()
            .context("realm: local UDP port unavailable for port mapping")?;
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
                guard = Some(PortMapGuard::spawn(m.clone()));
                mapper = Some(m);
            }
            Err(err) => {
                crate::log_warn!("realm port mapping failed; continuing without it: {err}");
            }
        }
    }

    let discovered = stun::discover(&bound, settings.stun_config())
        .await
        .context("realm.stun discovery failed")?;
    let local_addrs =
        merge_mapped_addr(&discovered, mapper.as_ref().and_then(|m| m.external_addr()));

    let meta = new_punch_metadata().context("realm: failed to generate punch metadata")?;
    let rclient = Client::from_addr(addr, settings.insecure).context("realm rendezvous client")?;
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
    let peer_addrs = parse_addr_ports(&connect_resp.addresses)
        .map_err(anyhow::Error::msg)
        .context("realm.connect returned invalid addresses")?;
    realm_debug!("client connect peer_addrs={:?}", peer_addrs);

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
    realm_debug!(
        "client punch done peer={peer_addr} packet={:?}",
        result.packet.packet_type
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
