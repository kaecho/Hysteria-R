//! Optional gateway UDP port mapping for realms.
//!
//! Tries NAT-PMP (RFC 6886), then PCP (RFC 6887), then UPnP IGD. All failures
//! are reported to the caller, which is expected to treat port mapping as
//! best-effort and continue with STUN-discovered addresses only.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use regex::Regex;
use tokio::{net::UdpSocket, time::Instant};
use url::Url;

use super::error::PortMapError;

pub const DEFAULT_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PORT_MAP_LIFETIME: Duration = Duration::from_secs(10 * 60);

const NATPMP_PORT: u16 = 5351;
const PCP_PORT: u16 = 5351;
const SSDP_ADDR: &str = "239.255.255.250:1900";
const PORT_MAP_DESCRIPTION: &str = "hysteria-realm";

/// Port mapping configuration. Zero timeout/lifetime select the defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct PortMapConfig {
    pub timeout: Duration,
    pub lifetime: Duration,
}

impl PortMapConfig {
    fn effective(&self) -> Result<(Duration, Duration), PortMapError> {
        let timeout = if self.timeout.is_zero() {
            DEFAULT_PORT_MAP_TIMEOUT
        } else {
            self.timeout
        };
        let lifetime = if self.lifetime.is_zero() {
            DEFAULT_PORT_MAP_LIFETIME
        } else {
            self.lifetime
        };
        Ok((timeout, lifetime))
    }
}

/// A maintained UDP port mapping on the local gateway.
pub struct PortMapper {
    backend: Backend,
    internal_port: u16,
    external_port: Mutex<u16>,
    external_ip: Mutex<Option<IpAddr>>,
    lifetime: Duration,
    timeout: Duration,
}

impl fmt::Debug for PortMapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortMapper")
            .field("gateway", &self.gateway_type())
            .field("internal_port", &self.internal_port)
            .field("external_addr", &self.external_addr())
            .finish_non_exhaustive()
    }
}

impl PortMapper {
    /// Discover the local gateway and create a UDP mapping for `internal_port`.
    pub async fn new(internal_port: u16, config: PortMapConfig) -> Result<Self, PortMapError> {
        let (timeout, lifetime) = config.effective()?;
        if internal_port == 0 {
            return Err(PortMapError::InvalidConfig(format!(
                "invalid internal port {internal_port}"
            )));
        }
        let mut errors = Vec::new();
        if let Some(gateway_ip) = default_gateway_ipv4() {
            let natpmp_addr = SocketAddr::new(IpAddr::V4(gateway_ip), NATPMP_PORT);
            match NatPmp::new(
                natpmp_addr,
                internal_port,
                lifetime,
                timeout.min(Duration::from_secs(2)),
            )
            .await
            {
                Ok((backend, external)) => {
                    return Ok(Self::from_backend(
                        Backend::NatPmp(backend),
                        internal_port,
                        external,
                        lifetime,
                        timeout,
                    ));
                }
                Err(err) => errors.push(format!("NAT-PMP: {err}")),
            }
            let pcp_addr = SocketAddr::new(IpAddr::V4(gateway_ip), PCP_PORT);
            match Pcp::new(
                pcp_addr,
                internal_port,
                lifetime,
                timeout.min(Duration::from_secs(2)),
            )
            .await
            {
                Ok((backend, external)) => {
                    return Ok(Self::from_backend(
                        Backend::Pcp(backend),
                        internal_port,
                        external,
                        lifetime,
                        timeout,
                    ));
                }
                Err(err) => errors.push(format!("PCP: {err}")),
            }
        } else {
            errors.push("NAT-PMP/PCP: no IPv4 default gateway found".into());
        }
        match Upnp::discover(internal_port, lifetime, timeout).await {
            Ok((backend, external)) => Ok(Self::from_backend(
                Backend::Upnp(backend),
                internal_port,
                external,
                lifetime,
                timeout,
            )),
            Err(err) => {
                errors.push(format!("UPnP: {err}"));
                Err(PortMapError::Discovery(errors.join("; ")))
            }
        }
    }

    /// Create a NAT-PMP mapper for an explicit gateway address (also used by
    /// tests and custom gateway setups).
    pub async fn with_natpmp_gateway(
        gateway: SocketAddr,
        internal_port: u16,
        config: PortMapConfig,
    ) -> Result<Self, PortMapError> {
        let (timeout, lifetime) = config.effective()?;
        if internal_port == 0 {
            return Err(PortMapError::InvalidConfig(format!(
                "invalid internal port {internal_port}"
            )));
        }
        let (backend, external) = NatPmp::new(gateway, internal_port, lifetime, timeout).await?;
        Ok(Self::from_backend(
            Backend::NatPmp(backend),
            internal_port,
            external,
            lifetime,
            timeout,
        ))
    }

    /// Create a PCP mapper for an explicit gateway address.
    pub async fn with_pcp_gateway(
        gateway: SocketAddr,
        internal_port: u16,
        config: PortMapConfig,
    ) -> Result<Self, PortMapError> {
        let (timeout, lifetime) = config.effective()?;
        if internal_port == 0 {
            return Err(PortMapError::InvalidConfig(format!(
                "invalid internal port {internal_port}"
            )));
        }
        let (backend, external) = Pcp::new(gateway, internal_port, lifetime, timeout).await?;
        Ok(Self::from_backend(
            Backend::Pcp(backend),
            internal_port,
            external,
            lifetime,
            timeout,
        ))
    }

    /// Create a UPnP mapper from an explicit device description URL.
    pub async fn with_upnp_location(
        location: &str,
        internal_port: u16,
        config: PortMapConfig,
    ) -> Result<Self, PortMapError> {
        let (timeout, lifetime) = config.effective()?;
        if internal_port == 0 {
            return Err(PortMapError::InvalidConfig(format!(
                "invalid internal port {internal_port}"
            )));
        }
        let (backend, external) =
            Upnp::from_location(location, internal_port, lifetime, timeout).await?;
        Ok(Self::from_backend(
            Backend::Upnp(backend),
            internal_port,
            external,
            lifetime,
            timeout,
        ))
    }

    fn from_backend(
        backend: Backend,
        internal_port: u16,
        external: (u16, IpAddr),
        lifetime: Duration,
        timeout: Duration,
    ) -> Self {
        Self {
            backend,
            internal_port,
            external_port: Mutex::new(external.0),
            external_ip: Mutex::new(Some(external.1)),
            lifetime,
            timeout,
        }
    }

    /// Refresh the mapping. Returns true when the external address changed.
    pub async fn renew(&self) -> Result<bool, PortMapError> {
        let previous = self.external_addr();
        let (port, ip) = self
            .backend
            .renew(self.internal_port, self.lifetime, self.timeout)
            .await?;
        let external = SocketAddr::new(ip, port);
        if let Ok(mut guard) = self.external_port.lock() {
            *guard = port;
        }
        if let Ok(mut guard) = self.external_ip.lock() {
            *guard = Some(ip);
        }
        Ok(previous != Some(external))
    }

    /// External address advertised by the gateway, if known.
    pub fn external_addr(&self) -> Option<SocketAddr> {
        let ip = self.external_ip.lock().ok().and_then(|g| *g)?;
        let port = self.external_port.lock().ok().map(|g| *g).unwrap_or(0);
        (port != 0).then(|| SocketAddr::new(ip, port))
    }

    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Protocol used to talk to the gateway: `NAT-PMP`, `PCP`, or `UPnP`.
    pub fn gateway_type(&self) -> &'static str {
        self.backend.kind()
    }

    /// Remove the mapping from the gateway. Best-effort.
    pub async fn close(&self) -> Result<(), PortMapError> {
        let external_port = self.external_port.lock().map(|g| *g).unwrap_or(0);
        self.backend
            .close(self.internal_port, external_port, self.timeout)
            .await
    }
}

/// Merge an optional mapped external address into a sorted address list.
pub fn merge_mapped_addr(addrs: &[SocketAddr], addr: Option<SocketAddr>) -> Vec<SocketAddr> {
    let Some(addr) = addr else {
        return addrs.to_vec();
    };
    let mut out = addrs.to_vec();
    if out.contains(&addr) {
        return out;
    }
    out.push(addr);
    out.sort_by_key(|a| a.to_string());
    out
}

/// Keeps a [`PortMapper`] renewed in the background and removes the mapping
/// when dropped or closed.
pub struct PortMapGuard {
    cancel: Option<tokio::sync::watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl fmt::Debug for PortMapGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortMapGuard").finish_non_exhaustive()
    }
}

impl PortMapGuard {
    /// Start the renewal loop (renewing every half lifetime).
    pub fn spawn(mapper: Arc<PortMapper>, realm_id: String) -> Self {
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            let half = mapper.lifetime() / 2;
            let interval = if half.is_zero() {
                Duration::from_secs(60)
            } else {
                half
            };
            let mut failing = false;
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = tokio::time::sleep(interval) => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        match mapper.renew().await {
                            Ok(changed) => {
                                let external = mapper
                                    .external_addr()
                                    .map(|a| a.to_string())
                                    .unwrap_or_default();
                                if failing {
                                    crate::log_info!(
                                        "realm port mapping recovered",
                                        "realm" => &realm_id,
                                        "external" => &external
                                    );
                                    failing = false;
                                }
                                crate::log_debug!(
                                    "realm port mapping renewed",
                                    "realm" => &realm_id,
                                    "external" => &external,
                                    "changed" => changed
                                );
                            }
                            Err(err) => {
                                if !failing {
                                    crate::log_warn!(
                                        "realm port mapping renewal failed",
                                        "realm" => &realm_id,
                                        "error" => format!("{err}")
                                    );
                                    failing = true;
                                }
                            }
                        }
                    }
                }
            }
            match mapper.close().await {
                Ok(()) => crate::log_debug!("realm port mapping removed", "realm" => &realm_id),
                Err(err) => crate::log_debug!(
                    "realm port mapping removal failed",
                    "realm" => &realm_id,
                    "error" => format!("{err}")
                ),
            }
        });
        Self {
            cancel: Some(cancel_tx),
            task: Some(task),
        }
    }

    /// Stop renewing and remove the mapping, waiting briefly for cleanup.
    pub async fn close(mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for PortMapGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(true);
        }
    }
}

// ---------------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------------

enum Backend {
    NatPmp(NatPmp),
    Pcp(Pcp),
    Upnp(Upnp),
}

impl Backend {
    fn kind(&self) -> &'static str {
        match self {
            Self::NatPmp(_) => "NAT-PMP",
            Self::Pcp(_) => "PCP",
            Self::Upnp(_) => "UPnP",
        }
    }

    async fn renew(
        &self,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(u16, IpAddr), PortMapError> {
        match self {
            Self::NatPmp(gw) => gw.renew(internal_port, lifetime, timeout).await,
            Self::Pcp(gw) => gw.renew(internal_port, lifetime, timeout).await,
            Self::Upnp(gw) => gw.renew(internal_port, lifetime).await,
        }
    }

    async fn close(
        &self,
        internal_port: u16,
        external_port: u16,
        timeout: Duration,
    ) -> Result<(), PortMapError> {
        match self {
            Self::NatPmp(gw) => gw.delete(internal_port, timeout).await,
            Self::Pcp(gw) => gw.delete(internal_port, timeout).await,
            Self::Upnp(gw) => gw.delete(external_port).await,
        }
    }
}

async fn udp_exchange(
    gateway: SocketAddr,
    request: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, PortMapError> {
    let bind = if gateway.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|e| PortMapError::Mapping(format!("bind UDP socket: {e}")))?;
    socket
        .connect(gateway)
        .await
        .map_err(|e| PortMapError::Mapping(format!("connect gateway: {e}")))?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 128];
    let mut last_err = String::new();
    for attempt in 0..3 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let per_try = remaining.min(Duration::from_millis(1000));
        match tokio::time::timeout(per_try, socket.send(request)).await {
            Err(_) => {
                last_err = "send timed out".into();
                continue;
            }
            Ok(Err(e)) => {
                last_err = format!("send failed: {e}");
                if attempt < 2 {
                    continue;
                }
                break;
            }
            Ok(Ok(_)) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err = "no response".into();
            break;
        }
        match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
            Err(_) => {
                last_err = "no response".into();
                continue;
            }
            Ok(Err(e)) => {
                last_err = format!("recv failed: {e}");
                if attempt < 2 {
                    continue;
                }
                break;
            }
            Ok(Ok(n)) => return Ok(buf[..n].to_vec()),
        }
    }
    Err(PortMapError::Mapping(format!(
        "gateway {gateway} did not respond ({last_err})"
    )))
}

// --- NAT-PMP (RFC 6886) ---

struct NatPmp {
    gateway: SocketAddr,
}

impl NatPmp {
    async fn new(
        gateway: SocketAddr,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(Self, (u16, IpAddr)), PortMapError> {
        let gw = Self { gateway };
        let external = gw.renew(internal_port, lifetime, timeout).await?;
        Ok((gw, external))
    }

    async fn renew(
        &self,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(u16, IpAddr), PortMapError> {
        // Request mapping (suggesting the internal port as external port).
        let request = build_natpmp_mapping_request(internal_port, internal_port, lifetime);
        let response = udp_exchange(self.gateway, &request, timeout).await?;
        let (external_port, _lease) = parse_natpmp_mapping_response(&response)?;
        let request = build_natpmp_external_request();
        let response = udp_exchange(self.gateway, &request, timeout).await?;
        let ip = parse_natpmp_external_response(&response)?;
        Ok((external_port, IpAddr::V4(ip)))
    }

    async fn delete(&self, internal_port: u16, timeout: Duration) -> Result<(), PortMapError> {
        let request = build_natpmp_mapping_request(internal_port, 0, Duration::ZERO);
        let response = udp_exchange(self.gateway, &request, timeout).await?;
        let _ = parse_natpmp_mapping_response_allow_zero(&response)?;
        Ok(())
    }
}

fn build_natpmp_external_request() -> Vec<u8> {
    vec![0, 0]
}

fn build_natpmp_mapping_request(
    internal_port: u16,
    suggested_external_port: u16,
    lifetime: Duration,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.push(0); // version
    out.push(1); // opcode: UDP mapping
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&internal_port.to_be_bytes());
    out.extend_from_slice(&suggested_external_port.to_be_bytes());
    out.extend_from_slice(&(lifetime.as_secs().min(u64::from(u32::MAX)) as u32).to_be_bytes());
    out
}

fn natpmp_result_error(opcode: u8, result: u16) -> PortMapError {
    let reason = match result {
        1 => "unsupported version",
        2 => "not authorized",
        3 => "network failure",
        4 => "out of resources",
        5 => "unsupported opcode",
        _ => "unknown error",
    };
    PortMapError::Mapping(format!(
        "NAT-PMP opcode {opcode} failed with result code {result} ({reason})"
    ))
}

fn parse_natpmp_external_response(packet: &[u8]) -> Result<Ipv4Addr, PortMapError> {
    if packet.len() < 12 {
        return Err(PortMapError::Mapping(
            "short NAT-PMP external response".into(),
        ));
    }
    if packet[0] != 0 || packet[1] != 128 {
        return Err(PortMapError::Mapping(
            "unexpected NAT-PMP external response".into(),
        ));
    }
    let result = u16::from_be_bytes([packet[2], packet[3]]);
    if result != 0 {
        return Err(natpmp_result_error(0, result));
    }
    Ok(Ipv4Addr::new(packet[8], packet[9], packet[10], packet[11]))
}

fn parse_natpmp_mapping_response(packet: &[u8]) -> Result<(u16, Duration), PortMapError> {
    let (internal_port, external_port, lifetime) =
        parse_natpmp_mapping_response_allow_zero(packet)?;
    if internal_port == 0 || external_port == 0 {
        return Err(PortMapError::Mapping("NAT-PMP returned zero port".into()));
    }
    Ok((external_port, lifetime))
}

fn parse_natpmp_mapping_response_allow_zero(
    packet: &[u8],
) -> Result<(u16, u16, Duration), PortMapError> {
    if packet.len() < 16 {
        return Err(PortMapError::Mapping(
            "short NAT-PMP mapping response".into(),
        ));
    }
    if packet[0] != 0 || packet[1] != 129 {
        return Err(PortMapError::Mapping(
            "unexpected NAT-PMP mapping response".into(),
        ));
    }
    let result = u16::from_be_bytes([packet[2], packet[3]]);
    if result != 0 {
        return Err(natpmp_result_error(1, result));
    }
    let internal_port = u16::from_be_bytes([packet[8], packet[9]]);
    let external_port = u16::from_be_bytes([packet[10], packet[11]]);
    let lifetime = u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
    Ok((
        internal_port,
        external_port,
        Duration::from_secs(u64::from(lifetime)),
    ))
}

// --- PCP (RFC 6887) ---

struct Pcp {
    gateway: SocketAddr,
    nonce: [u8; 12],
}

impl Pcp {
    async fn new(
        gateway: SocketAddr,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(Self, (u16, IpAddr)), PortMapError> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|_| PortMapError::Mapping("random nonce unavailable".into()))?;
        let gw = Self { gateway, nonce };
        let external = gw.renew(internal_port, lifetime, timeout).await?;
        Ok((gw, external))
    }

    async fn renew(
        &self,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(u16, IpAddr), PortMapError> {
        let local_ip = local_ip_toward(self.gateway)?;
        let request = build_pcp_map_request(
            local_ip,
            internal_port,
            internal_port,
            lifetime,
            &self.nonce,
        );
        let response = udp_exchange(self.gateway, &request, timeout).await?;
        let (external_port, external_ip) =
            parse_pcp_map_response(&response, internal_port, &self.nonce)?;
        Ok((external_port, external_ip))
    }

    async fn delete(&self, internal_port: u16, timeout: Duration) -> Result<(), PortMapError> {
        let local_ip = local_ip_toward(self.gateway)?;
        let request =
            build_pcp_map_request(local_ip, internal_port, 0, Duration::ZERO, &self.nonce);
        let response = udp_exchange(self.gateway, &request, timeout).await?;
        let _ = parse_pcp_map_response_inner(&response, internal_port, &self.nonce, false)?;
        Ok(())
    }
}

fn ipv6_from_ip(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

fn ip_from_ipv6(ip: Ipv6Addr) -> IpAddr {
    match ip.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip),
    }
}

fn build_pcp_map_request(
    client_ip: IpAddr,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime: Duration,
    nonce: &[u8; 12],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    out.push(2); // version
    out.push(1); // opcode: MAP
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(lifetime.as_secs().min(u64::from(u32::MAX)) as u32).to_be_bytes());
    out.extend_from_slice(&ipv6_from_ip(client_ip).octets());
    out.extend_from_slice(nonce);
    out.push(17); // UDP
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&internal_port.to_be_bytes());
    out.extend_from_slice(&suggested_external_port.to_be_bytes());
    out.extend_from_slice(&ipv6_from_ip(client_ip).octets());
    out
}

fn parse_pcp_map_response(
    packet: &[u8],
    expected_internal_port: u16,
    expected_nonce: &[u8; 12],
) -> Result<(u16, IpAddr), PortMapError> {
    parse_pcp_map_response_inner(packet, expected_internal_port, expected_nonce, true)
}

fn parse_pcp_map_response_inner(
    packet: &[u8],
    expected_internal_port: u16,
    expected_nonce: &[u8; 12],
    require_external_port: bool,
) -> Result<(u16, IpAddr), PortMapError> {
    if packet.len() < 60 {
        return Err(PortMapError::Mapping("short PCP MAP response".into()));
    }
    if packet[0] != 2 || packet[1] != 0x81 {
        return Err(PortMapError::Mapping("unexpected PCP MAP response".into()));
    }
    let result = packet[3];
    if result != 0 {
        let reason = match result {
            1 => "unsupported version",
            2 => "not authorized",
            3 => "malformed request",
            4 => "unsupported opcode",
            5 => "unsupported option",
            6 => "malformed option",
            7 => "network failure",
            8 => "no resources",
            9 => "unsupported protocol",
            10 => "user quota exceeded",
            11 => "cannot provide external port",
            12 => "address mismatch",
            13 => "excessive remote peers",
            _ => "unknown error",
        };
        return Err(PortMapError::Mapping(format!(
            "PCP MAP failed with result code {result} ({reason})"
        )));
    }
    if packet[36] != 17 {
        return Err(PortMapError::Mapping(
            "PCP response protocol mismatch".into(),
        ));
    }
    let internal_port = u16::from_be_bytes([packet[40], packet[41]]);
    let external_port = u16::from_be_bytes([packet[42], packet[43]]);
    if internal_port != expected_internal_port {
        return Err(PortMapError::Mapping(
            "PCP response internal port mismatch".into(),
        ));
    }
    if packet[24..36] != expected_nonce[..] {
        return Err(PortMapError::Mapping("PCP response nonce mismatch".into()));
    }
    if require_external_port && external_port == 0 {
        return Err(PortMapError::Mapping(
            "PCP returned zero external port".into(),
        ));
    }
    let mut ip_bytes = [0u8; 16];
    ip_bytes.copy_from_slice(&packet[44..60]);
    let external_ip = ip_from_ipv6(Ipv6Addr::from(ip_bytes));
    Ok((external_port, external_ip))
}

// --- UPnP IGD ---

struct Upnp {
    service_type: String,
    control_url: Url,
    local_ip: IpAddr,
    external_port: u16,
    client: reqwest::Client,
    timeout: Duration,
}

impl Upnp {
    async fn discover(
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(Self, (u16, IpAddr)), PortMapError> {
        let location = discover_ssdp_location(timeout.min(Duration::from_secs(3))).await?;
        Self::from_location(&location, internal_port, lifetime, timeout).await
    }

    async fn from_location(
        location: &str,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(Self, (u16, IpAddr)), PortMapError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(timeout)
            .build()
            .map_err(|e| PortMapError::Discovery(format!("build HTTP client: {e}")))?;
        let location_url = Url::parse(location)
            .map_err(|e| PortMapError::Discovery(format!("invalid LOCATION URL: {e}")))?;
        let description = client
            .get(location_url.clone())
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| PortMapError::Discovery(format!("fetch device description: {e}")))?
            .text()
            .await
            .map_err(|e| PortMapError::Discovery(format!("read device description: {e}")))?;
        let (service_type, control_url) = parse_upnp_description(&description, &location_url)?;
        let local_ip = local_ip_toward_socket(&location_url)?;
        let gw = Self {
            service_type,
            control_url,
            local_ip,
            external_port: internal_port,
            client,
            timeout,
        };
        let ip = gw.external_ip().await?;
        gw.add_mapping(internal_port, lifetime).await?;
        Ok((gw, (internal_port, ip)))
    }

    async fn renew(
        &self,
        internal_port: u16,
        lifetime: Duration,
    ) -> Result<(u16, IpAddr), PortMapError> {
        self.add_mapping(internal_port, lifetime).await?;
        let ip = self.external_ip().await?;
        Ok((self.external_port, ip))
    }

    async fn add_mapping(
        &self,
        internal_port: u16,
        lifetime: Duration,
    ) -> Result<(), PortMapError> {
        let external_port = self.external_port.to_string();
        let internal_port_str = internal_port.to_string();
        let local_ip = self.local_ip.to_string();
        let lease = lifetime.as_secs().min(u64::from(u32::MAX)).to_string();
        let args = [
            ("NewRemoteHost", ""),
            ("NewExternalPort", external_port.as_str()),
            ("NewProtocol", "UDP"),
            ("NewInternalPort", internal_port_str.as_str()),
            ("NewInternalClient", local_ip.as_str()),
            ("NewEnabled", "1"),
            ("NewPortMappingDescription", PORT_MAP_DESCRIPTION),
            ("NewLeaseDuration", lease.as_str()),
        ];
        self.soap_call("AddPortMapping", &args).await?;
        Ok(())
    }

    async fn delete(&self, external_port: u16) -> Result<(), PortMapError> {
        let external_port = external_port.to_string();
        let args = [
            ("NewRemoteHost", ""),
            ("NewExternalPort", external_port.as_str()),
            ("NewProtocol", "UDP"),
        ];
        match self.soap_call("DeletePortMapping", &args).await {
            Ok(_) => Ok(()),
            // 714 = NoSuchEntryInArray: already gone.
            Err(PortMapError::Mapping(msg)) if msg.contains("error 714") => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn external_ip(&self) -> Result<IpAddr, PortMapError> {
        let body = self.soap_call("GetExternalIPAddress", &[]).await?;
        let re = Regex::new(r"(?s)<NewExternalIPAddress>\s*([^<]*?)\s*</NewExternalIPAddress>")
            .expect("valid regex");
        let raw = re
            .captures(&body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
            .ok_or_else(|| {
                PortMapError::Mapping("UPnP response missing NewExternalIPAddress".into())
            })?;
        let ip: IpAddr = raw
            .parse()
            .map_err(|_| PortMapError::Mapping(format!("invalid UPnP external IP {raw:?}")))?;
        if ip.is_unspecified() || ip.is_loopback() {
            return Err(PortMapError::Mapping(format!(
                "gateway returned unusable external address: {ip}"
            )));
        }
        Ok(ip)
    }

    async fn soap_call(&self, action: &str, args: &[(&str, &str)]) -> Result<String, PortMapError> {
        let mut arg_xml = String::new();
        for (name, value) in args {
            arg_xml.push_str(&format!("<{name}>{}</{name}>", xml_escape(value)));
        }
        let envelope = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ",
                "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
                "<s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body>",
                "</s:Envelope>"
            ),
            action = action,
            service = self.service_type,
            args = arg_xml
        );
        let soap_action = format!("\"{}#{action}\"", self.service_type);
        let response = self
            .client
            .post(self.control_url.clone())
            .header("Content-Type", "text/xml; charset=\"utf-8\"")
            .header("SOAPAction", soap_action)
            .timeout(self.timeout)
            .body(envelope)
            .send()
            .await
            .map_err(|e| PortMapError::Mapping(format!("UPnP {action} request failed: {e}")))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| PortMapError::Mapping(format!("UPnP {action} response failed: {e}")))?;
        if !status.is_success() {
            let code = Regex::new(r"<errorCode>\s*(\d+)\s*</errorCode>")
                .ok()
                .and_then(|re| re.captures(&body))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let desc = Regex::new(r"<errorDescription>\s*([^<]*?)\s*</errorDescription>")
                .ok()
                .and_then(|re| re.captures(&body))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            return Err(PortMapError::Mapping(match (code, desc) {
                (Some(code), Some(desc)) => format!("UPnP {action} error {code}: {desc}"),
                (Some(code), None) => format!("UPnP {action} error {code}"),
                _ => format!("UPnP {action} failed with HTTP {status}"),
            }));
        }
        if body.contains("<errorCode>") {
            let code = Regex::new(r"<errorCode>\s*(\d+)\s*</errorCode>")
                .ok()
                .and_then(|re| re.captures(&body))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| "?".into());
            return Err(PortMapError::Mapping(format!("UPnP {action} error {code}")));
        }
        Ok(body)
    }
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn parse_ssdp_response(response: &str) -> Option<String> {
    let mut location = None;
    for line in response.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("HTTP/") {
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("location")
        {
            location = Some(value.trim().to_string());
        }
    }
    location
}

async fn discover_ssdp_location(timeout: Duration) -> Result<String, PortMapError> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| PortMapError::Discovery(format!("bind SSDP socket: {e}")))?;
    let target: SocketAddr = SSDP_ADDR.parse().expect("valid SSDP address");
    let searches = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    ];
    for st in searches {
        let message = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = socket.send_to(message.as_bytes(), target).await;
    }
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(PortMapError::Discovery(
                "no UPnP IGD device responded to SSDP".into(),
            ));
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Err(_) => {
                return Err(PortMapError::Discovery(
                    "no UPnP IGD device responded to SSDP".into(),
                ));
            }
            Ok(Err(e)) => {
                return Err(PortMapError::Discovery(format!("SSDP receive failed: {e}")));
            }
            Ok(Ok((n, _))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                if let Some(location) = parse_ssdp_response(&text) {
                    return Ok(location);
                }
            }
        }
    }
}

fn parse_upnp_description(xml: &str, location: &Url) -> Result<(String, Url), PortMapError> {
    let service_re = Regex::new(r"(?s)<service>(.*?)</service>").expect("valid regex");
    let type_re =
        Regex::new(r"(?s)<serviceType>\s*([^<]+?)\s*</serviceType>").expect("valid regex");
    let control_re =
        Regex::new(r"(?s)<controlURL>\s*([^<]+?)\s*</controlURL>").expect("valid regex");
    let base_re = Regex::new(r"(?s)<URLBase>\s*([^<]+?)\s*</URLBase>").expect("valid regex");
    let base_url = base_re
        .captures(xml)
        .and_then(|c| c.get(1))
        .and_then(|m| Url::parse(m.as_str().trim()).ok())
        .unwrap_or_else(|| location.clone());

    let mut fallback = None;
    for block in service_re.captures_iter(xml) {
        let block = &block[1];
        let Some(service_type) = type_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
        else {
            continue;
        };
        let Some(control) = control_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
        else {
            continue;
        };
        let Ok(control_url) = base_url.join(&control) else {
            continue;
        };
        if service_type.contains("WANIPConnection") {
            return Ok((service_type, control_url));
        }
        if service_type.contains("WANPPPConnection") && fallback.is_none() {
            fallback = Some((service_type, control_url));
        }
    }
    fallback.ok_or_else(|| {
        PortMapError::Discovery(
            "UPnP device description has no WANIPConnection/WANPPPConnection service".into(),
        )
    })
}

// ---------------------------------------------------------------------------
// Local network helpers
// ---------------------------------------------------------------------------

fn local_ip_toward(remote: SocketAddr) -> Result<IpAddr, PortMapError> {
    let bind = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = std::net::UdpSocket::bind(bind)
        .map_err(|e| PortMapError::Mapping(format!("bind local UDP socket: {e}")))?;
    socket
        .connect(remote)
        .map_err(|e| PortMapError::Mapping(format!("connect local UDP socket: {e}")))?;
    socket
        .local_addr()
        .map(|a| a.ip())
        .map_err(|e| PortMapError::Mapping(format!("local address unavailable: {e}")))
}

fn local_ip_toward_socket(url: &Url) -> Result<IpAddr, PortMapError> {
    let host = url
        .host_str()
        .ok_or_else(|| PortMapError::Discovery("LOCATION URL has no host".into()))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
        .map_err(|e| PortMapError::Discovery(format!("resolve LOCATION host: {e}")))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| PortMapError::Discovery("LOCATION host resolved to nothing".into()))?;
    local_ip_toward(addr)
}

/// Discover the IPv4 default gateway from the kernel routing table.
///
/// Linux only; returns `None` on other platforms or when no default route
/// exists (UPnP discovery does not need a gateway IP).
pub fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_proc_net_route(&content)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn parse_proc_net_route(content: &str) -> Option<Ipv4Addr> {
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let destination = fields[1];
        let gateway = fields[2];
        let flags = fields[3];
        let mask = fields[7];
        if destination != "00000000" || mask != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(flags, 16).ok()?;
        if flags & 0x2 == 0 {
            continue;
        }
        if gateway.len() != 8 {
            continue;
        }
        let mut octets = [0u8; 4];
        for (i, octet) in octets.iter_mut().enumerate() {
            *octet = u8::from_str_radix(&gateway[i * 2..i * 2 + 2], 16).ok()?;
        }
        let ip = Ipv4Addr::new(octets[3], octets[2], octets[1], octets[0]);
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn config_defaults_and_validation() {
        let cfg = PortMapConfig::default();
        let (timeout, lifetime) = cfg.effective().unwrap();
        assert_eq!(timeout, DEFAULT_PORT_MAP_TIMEOUT);
        assert_eq!(lifetime, DEFAULT_PORT_MAP_LIFETIME);
    }

    #[test]
    fn natpmp_wire_format() {
        let req = build_natpmp_mapping_request(4433, 4433, Duration::from_secs(600));
        assert_eq!(
            req,
            vec![0, 1, 0, 0, 0x11, 0x51, 0x11, 0x51, 0, 0, 0x02, 0x58]
        );
        let mut resp = vec![
            0u8, 129, 0, 0, 0, 0, 0, 1, 0x11, 0x51, 0x11, 0x52, 0, 0, 0x02, 0x58,
        ];
        let (port, lease) = parse_natpmp_mapping_response(&resp).unwrap();
        assert_eq!(port, 4434);
        assert_eq!(lease, Duration::from_secs(600));
        resp[3] = 4;
        assert!(parse_natpmp_mapping_response(&resp).is_err());

        let mut ext = vec![0u8, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 7];
        assert_eq!(
            parse_natpmp_external_response(&ext).unwrap(),
            Ipv4Addr::new(203, 0, 113, 7)
        );
        ext[3] = 3;
        assert!(parse_natpmp_external_response(&ext).is_err());
    }

    #[test]
    fn pcp_wire_format_and_parsing() {
        let nonce = [7u8; 12];
        let client_ip: IpAddr = "192.168.1.20".parse().unwrap();
        let req = build_pcp_map_request(client_ip, 4433, 4433, Duration::from_secs(600), &nonce);
        assert_eq!(req.len(), 60);
        assert_eq!(req[0], 2);
        assert_eq!(req[1], 1);
        assert_eq!(&req[4..8], &600u32.to_be_bytes());
        assert_eq!(&req[8..24], &ipv6_from_ip(client_ip).octets());
        assert_eq!(&req[24..36], &nonce);
        assert_eq!(req[36], 17);
        assert_eq!(&req[40..42], &4433u16.to_be_bytes());

        let mut resp = vec![0u8; 60];
        resp[0] = 2;
        resp[1] = 0x81;
        resp[3] = 0;
        resp[4..8].copy_from_slice(&600u32.to_be_bytes());
        resp[24..36].copy_from_slice(&nonce);
        resp[36] = 17;
        resp[40..42].copy_from_slice(&4433u16.to_be_bytes());
        resp[42..44].copy_from_slice(&4433u16.to_be_bytes());
        let ext_ip: IpAddr = "203.0.113.9".parse().unwrap();
        resp[44..60].copy_from_slice(&ipv6_from_ip(ext_ip).octets());
        let (port, ip) = parse_pcp_map_response(&resp, 4433, &nonce).unwrap();
        assert_eq!(port, 4433);
        assert_eq!(ip, ext_ip);

        resp[3] = 8;
        assert!(parse_pcp_map_response(&resp, 4433, &nonce).is_err());
        resp[3] = 0;
        let wrong_nonce = [8u8; 12];
        assert!(parse_pcp_map_response(&resp, 4433, &wrong_nonce).is_err());
        assert!(parse_pcp_map_response(&resp, 4434, &nonce).is_err());
    }

    #[tokio::test]
    async fn natpmp_mock_gateway_lifecycle() {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let mut requests = Vec::new();
            loop {
                let Ok((n, from)) = gateway.recv_from(&mut buf).await else {
                    return requests;
                };
                let req = &buf[..n];
                requests.push(req.to_vec());
                match req.get(1) {
                    Some(0) => {
                        let resp = [0u8, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 5];
                        let _ = gateway.send_to(&resp, from).await;
                    }
                    Some(1) => {
                        let internal = u16::from_be_bytes([req[4], req[5]]);
                        let lifetime = u32::from_be_bytes([req[8], req[9], req[10], req[11]]);
                        let mut resp = vec![0u8, 129, 0, 0, 0, 0, 0, 1];
                        resp.extend_from_slice(&internal.to_be_bytes());
                        resp.extend_from_slice(&(internal + 1).to_be_bytes());
                        resp.extend_from_slice(&lifetime.to_be_bytes());
                        let _ = gateway.send_to(&resp, from).await;
                        if lifetime == 0 {
                            return requests;
                        }
                    }
                    _ => {}
                }
            }
        });

        let mapper = PortMapper::with_natpmp_gateway(
            gateway_addr,
            4433,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(120),
            },
        )
        .await
        .unwrap();
        assert_eq!(mapper.gateway_type(), "NAT-PMP");
        assert_eq!(mapper.internal_port(), 4433);
        assert_eq!(mapper.lifetime(), Duration::from_secs(120));
        assert_eq!(
            mapper.external_addr().unwrap(),
            "203.0.113.5:4434".parse().unwrap()
        );
        assert!(!mapper.renew().await.unwrap());
        mapper.close().await.unwrap();
        let requests = server.await.unwrap();
        // initial mapping + external ip + renew mapping + external ip + delete mapping
        assert_eq!(requests.len(), 5);
        let delete = &requests[4];
        assert_eq!(delete[1], 1);
        assert_eq!(&delete[8..12], &[0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn pcp_mock_gateway_lifecycle() {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let mut lifetimes = Vec::new();
            loop {
                let Ok((n, from)) = gateway.recv_from(&mut buf).await else {
                    return lifetimes;
                };
                let req = &buf[..n];
                let lifetime = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                lifetimes.push(lifetime);
                let mut resp = vec![0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[4..8].copy_from_slice(&lifetime.to_be_bytes());
                resp[24..36].copy_from_slice(&req[24..36]);
                resp[36] = 17;
                resp[40..42].copy_from_slice(&req[40..42]);
                resp[42..44].copy_from_slice(&req[40..42]);
                let ext_ip: IpAddr = "203.0.113.8".parse().unwrap();
                resp[44..60].copy_from_slice(&ipv6_from_ip(ext_ip).octets());
                let _ = gateway.send_to(&resp, from).await;
                if lifetime == 0 {
                    return lifetimes;
                }
            }
        });
        let mapper = PortMapper::with_pcp_gateway(
            gateway_addr,
            5000,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(60),
            },
        )
        .await
        .unwrap();
        assert_eq!(mapper.gateway_type(), "PCP");
        assert_eq!(
            mapper.external_addr().unwrap(),
            "203.0.113.8:5000".parse().unwrap()
        );
        assert!(!mapper.renew().await.unwrap());
        mapper.close().await.unwrap();
        let lifetimes = server.await.unwrap();
        assert_eq!(lifetimes, vec![60, 60, 0]);
    }

    #[test]
    fn parses_ssdp_response() {
        let text = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:1900/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_response(text).as_deref(),
            Some("http://192.168.1.1:1900/rootDesc.xml")
        );
        assert!(parse_ssdp_response("HTTP/1.1 200 OK\r\n\r\n").is_none());
    }

    const DEVICE_XML: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <controlURL>/ctl/L3F</controlURL>
      </service>
    </serviceList>
    <deviceList>
      <device>
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
          </service>
        </serviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

    #[test]
    fn parses_upnp_description_and_picks_wanipconnection() {
        let location = Url::parse("http://192.168.1.1:1900/rootDesc.xml").unwrap();
        let (service, control) = parse_upnp_description(DEVICE_XML, &location).unwrap();
        assert_eq!(service, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(control.as_str(), "http://192.168.1.1:1900/ctl/IPConn");

        let ppp = DEVICE_XML.replace("WANIPConnection", "WANPPPConnection");
        let (service, _) = parse_upnp_description(&ppp, &location).unwrap();
        assert_eq!(service, "urn:schemas-upnp-org:service:WANPPPConnection:1");

        assert!(parse_upnp_description("<root></root>", &location).is_err());
    }

    #[tokio::test]
    async fn upnp_mock_gateway_lifecycle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or("");
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let mut content_length = 0usize;
                    let mut soap_action = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                            if k.eq_ignore_ascii_case("soapaction") {
                                soap_action = v.trim().trim_matches('"').to_string();
                            }
                        }
                    }
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_length {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    let body_text = String::from_utf8_lossy(&body).to_string();
                    let (status, content_type, response_body) = if path == "/rootDesc.xml" {
                        (
                            "200 OK",
                            "text/xml",
                            DEVICE_XML.replace("192.168.1.1", &addr.ip().to_string()),
                        )
                    } else if path == "/ctl/IPConn" {
                        let action = soap_action.split('#').nth(1).unwrap_or("").to_string();
                        seen.lock().unwrap().push(format!("{action}:{body_text}"));
                        match action.as_str() {
                            "GetExternalIPAddress" => (
                                "200 OK",
                                "text/xml",
                                "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewExternalIPAddress>203.0.113.6</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>".to_string(),
                            ),
                            "AddPortMapping" => (
                                "200 OK",
                                "text/xml",
                                "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:AddPortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/></s:Body></s:Envelope>".to_string(),
                            ),
                            "DeletePortMapping" => (
                                "200 OK",
                                "text/xml",
                                "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:DeletePortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/></s:Body></s:Envelope>".to_string(),
                            ),
                            _ => (
                                "500 Internal Server Error",
                                "text/xml",
                                "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>401</errorCode><errorDescription>Invalid Action</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>".to_string(),
                            ),
                        }
                    } else {
                        ("404 Not Found", "text/plain", String::new())
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                        response_body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let location = format!("http://{addr}/rootDesc.xml");
        let mapper = PortMapper::with_upnp_location(
            &location,
            4433,
            PortMapConfig {
                timeout: Duration::from_secs(2),
                lifetime: Duration::from_secs(120),
            },
        )
        .await
        .unwrap();
        assert_eq!(mapper.gateway_type(), "UPnP");
        assert_eq!(
            mapper.external_addr().unwrap(),
            "203.0.113.6:4433".parse().unwrap()
        );
        assert!(!mapper.renew().await.unwrap());
        mapper.close().await.unwrap();
        let calls = seen.lock().unwrap().clone();
        let actions: Vec<&str> = calls.iter().map(|c| c.split(':').next().unwrap()).collect();
        assert_eq!(
            actions,
            vec![
                "GetExternalIPAddress",
                "AddPortMapping",
                "AddPortMapping",
                "GetExternalIPAddress",
                "DeletePortMapping"
            ]
        );
        assert!(calls[1].contains("<NewExternalPort>4433</NewExternalPort>"));
        assert!(calls[1].contains("<NewProtocol>UDP</NewProtocol>"));
        assert!(calls[1].contains("<NewInternalPort>4433</NewInternalPort>"));
        assert!(calls[1].contains("<NewLeaseDuration>120</NewLeaseDuration>"));
        server.abort();
    }

    #[test]
    fn parses_proc_net_route() {
        let content = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(content),
            Some(Ipv4Addr::new(192, 168, 0, 1))
        );
        assert_eq!(parse_proc_net_route("Iface\tDestination\n"), None);
    }

    #[test]
    fn merges_mapped_address_sorted() {
        let addrs: Vec<SocketAddr> = vec![
            "198.51.100.20:4433".parse().unwrap(),
            "203.0.113.10:4433".parse().unwrap(),
        ];
        let mapped: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        let merged = merge_mapped_addr(&addrs, Some(mapped));
        assert_eq!(
            merged,
            vec![
                "198.51.100.20:4433".parse().unwrap(),
                "203.0.113.10:4433".parse().unwrap(),
                "203.0.113.9:5555".parse().unwrap(),
            ]
        );
        assert_eq!(merge_mapped_addr(&addrs, Some(addrs[0])), addrs);
        assert_eq!(merge_mapped_addr(&addrs, None), addrs);
    }
}
