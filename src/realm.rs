//! Hysteria Realms (UDP hole punching) support.
//!
//! A realm address such as `realm://token@host:port/realmID?lport=4433&stun=...`
//! lets a client and server rendezvous through a small HTTP service, discover
//! their external UDP addresses with STUN, punch a hole through their NATs and
//! then hand the punched socket to QUIC.
//!
//! This module implements:
//! - URI parsing (`realm://` for HTTPS, `realm+http://` for plain HTTP).
//! - Rendezvous HTTP client and SSE event stream.
//! - STUN binding discovery over UDP (XOR-MAPPED-ADDRESS / MAPPED-ADDRESS).
//! - The `HYRLMv1` punch packet format with salted SHA-256 obfuscation.
//! - The punch demultiplexer, client punch state machine, server puncher,
//!   heartbeat and re-registration loops.
//! - Optional NAT-PMP/PCP/UPnP IGD gateway port mapping (best-effort).
//! - Client and server integration entry points used by `Client` and `Server`.
//!
//! Limitations: realm connections use a single punched peer address, so UDP
//! port hopping (`transport.udp.hopInterval` / server port ranges) is not
//! supported together with realms. UPnP/NAT-PMP/PCP require a suitable local
//! gateway and are skipped when discovery fails.

mod addr;
mod client;
mod conn;
mod engine;
mod error;
mod portmap;
mod punch;
mod server;
mod session;
mod settings;
mod socket;
mod stun;

pub use addr::{Addr, AddrError};
pub use client::{
    Client, ClientConfig, ConnectRequest, ConnectResponse, EventStream, HeartbeatRequest,
    HeartbeatResponse, PunchEvent, RegisterResponse,
};
pub use conn::{PunchPacketConn, PunchPacketEvent, StunPacketEvent};
pub use engine::{PunchConfig, PunchResult, ServerPuncher, candidate_punch_addrs};
pub use error::{ClientError, ErrorResponse, PortMapError, PunchError, StatusError, StunError};
pub use portmap::{PortMapConfig, PortMapGuard, PortMapper, merge_mapped_addr};
pub use punch::{
    PunchMetadata, PunchPacket, PunchPacketType, decode_punch_packet, encode_punch_packet,
    new_punch_metadata, wire_len_bounds,
};
pub use server::{PreparedServer, RealmServerRuntime, prepare_server};
pub use session::{PreparedClient, prepare_client};
pub use settings::{
    DEFAULT_STUN_SERVERS, PortMapSettings, RealmSettings, client_settings, parse_client_addr,
    parse_server_addr, server_settings, validate_client, validate_server,
};
pub use socket::{AddrFamily, unmap_addr, unmap_ip};
pub use stun::{
    StunBindingResponse, StunConfig, build_binding_request, build_binding_response,
    build_binding_response_both, build_binding_response_with_mapped, discover_with_demux,
    is_stun_message, parse_binding_response, split_stun_server,
};

macro_rules! realm_debug {
    ($($arg:tt)*) => {
        $crate::log_debug!("[realm] {}", format_args!($($arg)*))
    };
}
pub(crate) use realm_debug;

/// True when `err` is a rendezvous status error indicating an invalid or
/// expired session (HTTP 401/404).
pub fn is_session_invalid(err: &ClientError) -> bool {
    err.is_session_invalid()
}

/// True when `err` is a rendezvous status error that makes re-registration
/// pointless (HTTP 400).
pub fn is_register_fatal(err: &ClientError) -> bool {
    err.is_register_fatal()
}
