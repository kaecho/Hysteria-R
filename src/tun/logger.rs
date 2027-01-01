//! Event logging for TUN forwarded flows.
//!
//! The trait mirrors upstream Hysteria's `tun.EventLogger` callbacks
//! (`TCPRequest`, `TCPError`, `UDPRequest`, `UDPError`). A `None` error means
//! the flow closed normally (EOF or idle timeout). The default logger emits
//! the same messages and fields as upstream, at debug for requests/normal
//! closes and warn for errors.

/// Receives TUN flow lifecycle events.
pub trait TunEventLogger: Send + Sync + 'static {
    /// A TCP connection was accepted from the TUN device.
    fn tcp_request(&self, addr: &str, req_addr: &str);
    /// A TCP connection ended; `error` is `None` for a normal close.
    fn tcp_error(&self, addr: &str, req_addr: &str, error: Option<&anyhow::Error>);
    /// A UDP session was created for a TUN source address.
    fn udp_request(&self, addr: &str);
    /// A UDP session ended; `error` is `None` for a normal close.
    fn udp_error(&self, addr: &str, error: Option<&anyhow::Error>);
}

/// Default logger emitting upstream-compatible TUN flow events to stderr.
/// Request and normal-close records are debug-level; errors are warn-level.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrEventLogger;

impl TunEventLogger for StderrEventLogger {
    fn tcp_request(&self, addr: &str, req_addr: &str) {
        crate::log_debug!("TUN TCP request", "addr" => addr, "reqAddr" => req_addr);
    }

    fn tcp_error(&self, addr: &str, req_addr: &str, error: Option<&anyhow::Error>) {
        match error {
            Some(error) => crate::log_warn!(
                "TUN TCP error",
                "addr" => addr,
                "reqAddr" => req_addr,
                "error" => error
            ),
            None => crate::log_debug!("TUN TCP closed", "addr" => addr, "reqAddr" => req_addr),
        }
    }

    fn udp_request(&self, addr: &str) {
        crate::log_debug!("TUN UDP request", "addr" => addr);
    }

    fn udp_error(&self, addr: &str, error: Option<&anyhow::Error>) {
        match error {
            Some(error) => crate::log_warn!("TUN UDP error", "addr" => addr, "error" => error),
            None => crate::log_debug!("TUN UDP closed", "addr" => addr),
        }
    }
}
