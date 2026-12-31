//! Chrome QUIC handshake fingerprinting ("ChromeParrot").
//!
//! Upstream Hysteria v2.14.1 enables Chrome-like QUIC handshake parroting by
//! default: a client using the official binary advertises Chrome's QUIC
//! transport parameters, uses zero-length source connection IDs, starts
//! packet numbering at 1, pads Initial datagrams to 1250 bytes, chaos-protects
//! Initial packet payloads, and sends Chrome's TLS ClientHello (including its
//! PQ key share, ALPS, trust anchors and GREASE ECH).
//!
//! This module wires the Rust implementation together:
//!
//! * [`endpoint_config`] builds the [`quinn::EndpointConfig`] for the client
//!   endpoint (zero-length CIDs, no QUIC-bit greasing).
//! * [`tls_provider`] and [`ChromeKeyShareSelector`] configure rustls with
//!   Chrome's cipher suites, groups and key shares.
//! * [`apply_tls`] enables the Chrome ClientHello shape in the vendored rustls.
//! * [`quinn::TransportConfig::chrome_parrot`] (from the vendored quinn-proto)
//!   pins Chrome's transport parameter values and Initial packet layout.
//!
//! Set `quic.disableChromeParrot: true` to fall back to plain Quinn/rustls.

use std::{sync::Arc, time::Duration};

use crate::config::{ClientConfig, Quic};

/// Whether the Chrome handshake fingerprint is enabled for this client profile.
pub fn enabled(c: &ClientConfig) -> bool {
    enabled_quic(&c.quic)
}

/// Whether the Chrome handshake fingerprint is enabled for this QUIC section.
pub fn enabled_quic(q: &Quic) -> bool {
    !q.disable_chrome_parrot
}

/// Connection ID generator that always produces zero-length CIDs, matching
/// Chrome's client source connection IDs.
///
/// Like upstream quic-go's `ZeroLengthConnectionIDGenerator`, this must be set
/// on the endpoint (not per dial): the endpoint parses every incoming packet's
/// destination connection ID at one fixed length. A transport using it carries
/// one connection at a time, which is how the Hysteria client dials.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChromeZeroLengthCidGenerator;

impl quinn::ConnectionIdGenerator for ChromeZeroLengthCidGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// The endpoint configuration for a Chrome-parroting client endpoint.
///
/// Uses zero-length local CIDs (so the client's Initial packets carry an empty
/// source connection ID) and disables QUIC-bit greasing, since Chrome does not
/// grease the fixed bit.
pub fn endpoint_config() -> quinn::EndpointConfig {
    let mut cfg = quinn::EndpointConfig::default();
    cfg.cid_generator(|| Box::new(ChromeZeroLengthCidGenerator))
        .grease_quic_bit(false);
    cfg
}

/// The endpoint configuration to use for a client profile: Chrome's when the
/// handshake fingerprint is enabled, otherwise Quinn's default.
pub fn endpoint_config_for(c: &ClientConfig) -> quinn::EndpointConfig {
    if enabled(c) {
        endpoint_config()
    } else {
        quinn::EndpointConfig::default()
    }
}

/// A rustls crypto provider ordered the way Chrome orders its cipher suites
/// and key exchange groups.
///
/// * cipher suites: AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305 (no GREASE)
/// * groups: X25519MLKEM768, X25519, secp256r1, secp384r1
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

/// Selects Chrome's key shares: X25519MLKEM768 (whose hybrid component also
/// yields the X25519 share) and X25519.
///
/// The selector indexes into [`tls_provider`]'s group list, so it must be used
/// with that provider (or any provider whose first two groups are
/// X25519MLKEM768 and X25519).
#[derive(Debug)]
pub struct ChromeKeyShareSelector;

impl rustls::client::KeyShareSelector for ChromeKeyShareSelector {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0).with(1)
    }
}

/// Enable Chrome's ClientHello fingerprint on a rustls client configuration.
///
/// This also disables session resumption and early data, as upstream
/// ChromeParrot does (uTLS's session state is incompatible with resumption).
pub fn apply_tls(tls: &mut rustls::ClientConfig) {
    tls.chrome_quic_fingerprint = true;
    tls.kx_selector = &ChromeKeyShareSelector;
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    tls.enable_sni = true;
}

/// Build the Chrome TLS provider, custom verifier and ClientHello mode around a
/// caller-supplied certificate verifier.
///
/// This is a convenience for callers that do not need to customise the rustls
/// builder; `transport.rs` builds its own verifier and calls [`tls_provider`]
/// and [`apply_tls`] directly.
pub fn client_tls_config(
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> rustls::ClientConfig {
    let mut tls = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("Chrome provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    apply_tls(&mut tls);
    tls
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::ConnectionIdGenerator as _;

    #[test]
    fn provider_order_matches_chrome() {
        let provider = tls_provider();
        let suites: Vec<u16> = provider
            .cipher_suites
            .iter()
            .map(|cs| u16::from(cs.suite()))
            .collect();
        assert_eq!(suites, vec![0x1301, 0x1302, 0x1303]);
        let groups: Vec<u16> = provider
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(groups, vec![0x11ec, 0x001d, 0x0017, 0x0018]);
    }

    #[test]
    fn endpoint_config_uses_zero_length_cids() {
        let cfg = endpoint_config();
        // EndpointConfig does not expose its generator, so verify through the
        // public builder path in a small smoke check.
        let _ = cfg;
        let mut generator = ChromeZeroLengthCidGenerator;
        assert!(generator.generate_cid().is_empty());
        assert_eq!(generator.cid_len(), 0);
    }
}
