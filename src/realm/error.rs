//! Error types for the realm subsystem.

use std::{fmt, io};

/// Error returned by the rendezvous HTTP client.
#[derive(Debug)]
pub enum ClientError {
    /// Invalid client configuration (missing base URL, token, ...).
    InvalidConfig(String),
    /// Invalid realm id or address passed to a request.
    InvalidAddr(String),
    /// Rendezvous server answered with an unexpected status code.
    Status(StatusError),
    /// Network/transport error while talking to the rendezvous server.
    Transport(reqwest::Error),
    /// The rendezvous request did not complete before its timeout.
    Timeout,
    /// Malformed JSON or SSE payload.
    Protocol(String),
    /// I/O error.
    Io(io::Error),
}

impl ClientError {
    pub fn status(&self) -> Option<&StatusError> {
        match self {
            Self::Status(err) => Some(err),
            _ => None,
        }
    }

    /// True when the server reports that the session/token is no longer valid
    /// (HTTP 401 or 404), matching upstream `isRealmSessionInvalid`.
    pub fn is_session_invalid(&self) -> bool {
        self.status()
            .is_some_and(|s| s.status_code == 401 || s.status_code == 404)
    }

    /// True when re-registering is fatal (HTTP 400), matching upstream
    /// `isRealmRegisterFatal`.
    pub fn is_register_fatal(&self) -> bool {
        self.status().is_some_and(|s| s.status_code == 400)
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid realm client config: {msg}"),
            Self::InvalidAddr(msg) => write!(f, "invalid realm address: {msg}"),
            Self::Status(err) => write!(f, "{err}"),
            Self::Transport(err) => write!(f, "realm rendezvous request failed: {err}"),
            Self::Timeout => f.write_str("realm rendezvous request timed out"),
            Self::Protocol(msg) => write!(f, "invalid realm rendezvous response: {msg}"),
            Self::Io(err) => write!(f, "realm rendezvous I/O error: {err}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Status(err) => Some(err),
            Self::Transport(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<reqwest::Error> for ClientError {
    fn from(err: reqwest::Error) -> Self {
        Self::Transport(err)
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(err: serde_json::Error) -> Self {
        Self::Protocol(err.to_string())
    }
}

/// Error body returned by the rendezvous server.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct ErrorResponse {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub message: String,
}

/// Non-success HTTP status returned by the rendezvous server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusError {
    pub status_code: u16,
    pub response: ErrorResponse,
}

impl StatusError {
    pub fn new(status_code: u16, response: ErrorResponse) -> Self {
        Self {
            status_code,
            response,
        }
    }

    /// Error code from the JSON error body (e.g. `realm_taken`).
    pub fn code(&self) -> &str {
        &self.response.error
    }

    /// Human-readable message from the JSON error body.
    pub fn message(&self) -> &str {
        &self.response.message
    }
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.response.error.is_empty() || !self.response.message.is_empty() {
            write!(
                f,
                "realm server returned {}: {}: {}",
                self.status_code, self.response.error, self.response.message
            )
        } else {
            write!(f, "realm server returned {}", self.status_code)
        }
    }
}

impl std::error::Error for StatusError {}

/// Error returned by STUN discovery.
#[derive(Debug)]
pub enum StunError {
    /// Invalid STUN configuration or no usable server addresses.
    InvalidConfig(String),
    /// A packet did not parse as a STUN binding response.
    InvalidPacket(String),
    /// The STUN request(s) were sent but no response arrived before the
    /// context deadline.
    Timeout,
    /// No responses were received and the context was not cancelled.
    NoResponses,
    /// Underlying socket error.
    Io(io::Error),
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid STUN config: {msg}"),
            Self::InvalidPacket(msg) => write!(f, "invalid STUN packet: {msg}"),
            Self::Timeout => f.write_str("STUN discovery timed out"),
            Self::NoResponses => f.write_str("no STUN responses received"),
            Self::Io(err) => write!(f, "STUN discovery I/O error: {err}"),
        }
    }
}

impl std::error::Error for StunError {}

impl From<io::Error> for StunError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Error returned by the hole punching state machine.
#[derive(Debug)]
pub enum PunchError {
    /// Invalid punch configuration.
    InvalidConfig(String),
    /// Invalid punch packet or metadata.
    InvalidPacket(String),
    /// Punch attempt id is missing, duplicated, or otherwise invalid.
    InvalidAttempt(String),
    /// No valid punch packet arrived before the timeout.
    Timeout,
    /// Underlying socket error.
    Io(io::Error),
}

impl PunchError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout)
    }
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid punch config: {msg}"),
            Self::InvalidPacket(msg) => write!(f, "invalid punch packet: {msg}"),
            Self::InvalidAttempt(msg) => write!(f, "invalid punch attempt: {msg}"),
            Self::Timeout => f.write_str("punch timed out"),
            Self::Io(err) => write!(f, "punch I/O error: {err}"),
        }
    }
}

impl std::error::Error for PunchError {}

impl From<io::Error> for PunchError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Error returned by gateway port mapping.
#[derive(Debug)]
pub enum PortMapError {
    InvalidConfig(String),
    Discovery(String),
    Mapping(String),
}

impl fmt::Display for PortMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid port mapping config: {msg}"),
            Self::Discovery(msg) => write!(f, "gateway discovery failed: {msg}"),
            Self::Mapping(msg) => write!(f, "port mapping failed: {msg}"),
        }
    }
}

impl std::error::Error for PortMapError {}
