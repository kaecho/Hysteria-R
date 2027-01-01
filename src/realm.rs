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

/// Low-level realm tracing (`demux`, socket mapping). Only emitted when
/// `HYSTERIA_REALM_DEBUG` is set; official-equivalent realm lifecycle events
/// use regular `log_debug!` calls instead.
macro_rules! realm_debug {
    ($($arg:tt)*) => {
        if $crate::realm::low_level_debug_enabled() {
            $crate::log_debug!("[realm] {}", format_args!($($arg)*))
        }
    };
}
pub(crate) use realm_debug;

pub(crate) fn low_level_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("HYSTERIA_REALM_DEBUG")
            .is_some_and(|value| !value.is_empty() && value != "0")
    })
}

/// Format a duration like Go's `time.Duration.String()` after rounding to
/// milliseconds, matching upstream realm log fields (`duration`, `backoff`).
pub(crate) fn log_duration(duration: std::time::Duration) -> String {
    let millis = duration.as_millis();
    if millis < 1000 {
        return format!("{millis}ms");
    }
    let total_secs = millis / 1000;
    let frac = millis % 1000;
    let (hours, minutes, seconds) = (total_secs / 3600, (total_secs % 3600) / 60, total_secs % 60);
    let mut out = String::new();
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if hours > 0 || minutes > 0 {
        out.push_str(&format!("{minutes}m"));
    }
    if frac == 0 {
        out.push_str(&format!("{seconds}s"));
    } else {
        let frac = format!("{frac:03}");
        out.push_str(&format!("{seconds}.{}s", frac.trim_end_matches('0')));
    }
    out
}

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
