//! Server-side Encrypted Client Hello (ECH) support.
//!
//! This module implements the server half of RFC 9849: decrypting the
//! `ClientHelloInner` carried in a `ClientHelloOuter`'s `encrypted_client_hello`
//! extension, reconstructing the inner ClientHello (including
//! `outer_extensions` decompression and padding removal), and computing the
//! acceptance confirmations placed in `ServerHello.random` and
//! `HelloRetryRequest`'s `encrypted_client_hello` extension.
//!
//! The retry configs sent in `EncryptedExtensions` on rejection are built from
//! the configured [`EchKey`]s in [`ServerConfig::ech_keys`].

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::crypto::hash;
use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkeSuite};
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigContents, EchConfigPayload, EncryptedClientHello,
    EncryptedClientHelloOuter, HandshakeMessagePayload, HandshakePayload, HpkeKeyConfig,
    HpkeSymmetricCipherSuite,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::server::hs::ServerContext;
use crate::server::ServerConfig;
use crate::tls13::key_schedule::{
    server_ech_accept_confirmation_secret, server_ech_hrr_confirmation_secret,
};
use crate::{ProtocolVersion, Tls13CipherSuite};

/// A server-side Encrypted Client Hello key.
///
/// The wire format matches the entries in an `ECH KEYS` PEM block produced by
/// `hysteria ech` or `sing-box generate ech-keypair`: a complete `ECHConfig`
/// (version, length and contents) paired with the raw private key for the
/// config's KEM (32 bytes for X25519).
#[derive(Clone, Debug)]
pub struct EchKey {
    /// Complete `ECHConfig` wire encoding, as embedded in `ECH KEYS`.
    pub config: Vec<u8>,
    /// Raw private key bytes matching the config's KEM (32 bytes for X25519).
    pub private_key: Vec<u8>,
    /// Whether this config is advertised in `retry_configs` when ECH is
    /// rejected.
    pub send_as_retry: bool,
}

/// ECH state retained on a server connection.
#[derive(Default, Debug)]
pub(crate) struct ServerEchState {
    /// State retained from an accepted first `ClientHello` for use if the
    /// server sends a `HelloRetryRequest` and receives a second `ClientHello`.
    pub(crate) hrr: Option<HrrEchState>,
    /// The first `ClientHello` was a backend-style direct inner hello
    /// (`encrypted_client_hello` extension of type `inner`).
    pub(crate) direct_inner: bool,
    /// Whether ECH was accepted for this connection.
    pub(crate) accepted: bool,
}

/// ECH state needed to process a second `ClientHello` after a
/// `HelloRetryRequest`.
#[derive(Debug)]
pub(crate) struct HrrEchState {
    /// HPKE recipient context. RFC 9849 section 6.1.4 reuses the HPKE context
    /// from the first `ClientHello` for the second one, so its sequence number
    /// must be preserved across the retry.
    pub(crate) opener: Box<dyn HpkeOpener>,
    pub(crate) config_id: u8,
    pub(crate) cipher_suite: HpkeSymmetricCipherSuite,
    pub(crate) inner_random: [u8; 32],
}

/// Resolve ECH for a received `ClientHello`.
///
/// Returns `Ok(Some(inner_message))` when ECH was accepted and the handshake
/// must continue with the reconstructed inner `ClientHello`; `Ok(None)` when
/// the original message should be used (no ECH, backend direct inner hello, or
/// ECH rejected).
pub(crate) fn resolve_client_hello<'m>(
    m: &'m Message<'m>,
    config: &ServerConfig,
    done_retry: bool,
    cx: &mut ServerContext<'_>,
) -> Result<Option<Box<Message<'static>>>, Error> {
    let Some(client_hello) = client_hello_of(m) else {
        return Ok(None);
    };

    if done_retry {
        if let Some(hrr) = cx.data.ech.hrr.take() {
            let Some(ech_ext) = client_hello.encrypted_client_hello.as_ref() else {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::MissingExtension,
                    PeerMisbehaved::MissingEncryptedClientHelloOnRetry,
                ));
            };
            let EncryptedClientHello::Outer(outer) = ech_ext else {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::DecodeError,
                    PeerMisbehaved::EncryptedClientHelloMismatchOnRetry,
                ));
            };
            let inner = accept_second_hello(m, outer, hrr, cx)?;
            return Ok(Some(Box::new(inner)));
        }

        if cx.data.ech.direct_inner {
            let Some(ech_ext) = client_hello.encrypted_client_hello.as_ref() else {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::MissingExtension,
                    PeerMisbehaved::MissingEncryptedClientHelloOnRetry,
                ));
            };
            if matches!(ech_ext, EncryptedClientHello::Outer(_)) {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::DecodeError,
                    PeerMisbehaved::EncryptedClientHelloMismatchOnRetry,
                ));
            }
            return Ok(None);
        }

        // The first ClientHello did not accept ECH. Clients repeat their outer
        // ECH extension in the second ClientHello, but it cannot be decrypted
        // with the first ClientHello's AAD; ignore it and continue with the
        // outer hello (matching RFC 9849 section 6.1.6 and Go's crypto/tls).
        return Ok(None);
    }

    let Some(ech_ext) = client_hello.encrypted_client_hello.as_ref() else {
        return Ok(None);
    };
    let EncryptedClientHello::Outer(outer) = ech_ext else {
        // A backend server may receive a ClientHelloInner directly. Treat it as
        // accepted without decryption.
        cx.data.ech.direct_inner = true;
        cx.data.ech.accepted = true;
        return Ok(None);
    };

    if config.ech_keys.is_empty() {
        return Ok(None);
    }

    let Some(encoded) = handshake_encoded(m) else {
        return Ok(None);
    };
    let outer_info = parse_outer(encoded)
        .map_err(|e| cx.common.send_fatal_alert(AlertDescription::DecodeError, e))?;
    let payload = outer.payload.0.as_slice();

    for key in &config.ech_keys {
        let Ok(contents) = parse_key_config(&key.config) else {
            continue;
        };
        let Some(hpke) = find_hpke(
            config.ech_hpke_suites,
            &contents.key_config,
            outer.cipher_suite,
        ) else {
            continue;
        };
        let info = hpke_info(&key.config);
        let secret = HpkePrivateKey::from(key.private_key.clone());
        let enc = EncapsulatedSecret(outer.enc.0.clone());
        let Ok(mut opener) = hpke.setup_opener(&enc, &info, &secret) else {
            continue;
        };
        let Ok(plaintext) = opener.open(&outer_info.aad, payload) else {
            continue;
        };
        let (inner_msg, inner_random) = decode_inner_client_hello(&outer_info, &plaintext)
            .map_err(|e| {
                cx.common
                    .send_fatal_alert(AlertDescription::IllegalParameter, e)
            })?;
        cx.data.ech.accepted = true;
        cx.data.ech.hrr = Some(HrrEchState {
            opener,
            config_id: outer.config_id,
            cipher_suite: outer.cipher_suite,
            inner_random,
        });
        return Ok(Some(Box::new(inner_msg)));
    }

    // No configured key could decrypt the payload. Fall back to the outer
    // ClientHello; retry configs are advertised in EncryptedExtensions.
    Ok(None)
}

/// Build the `retry_configs` list for an ECH rejection.
///
/// Returns `None` when no key has `send_as_retry` set (or no key config is
/// well-formed), in which case no `encrypted_client_hello` extension is sent
/// in `EncryptedExtensions`.
pub(crate) fn retry_configs(keys: &[EchKey]) -> Option<Vec<EchConfigPayload>> {
    let mut configs = Vec::new();
    for key in keys {
        if !key.send_as_retry {
            continue;
        }
        let mut r = Reader::init(&key.config);
        let Ok(config) = EchConfigPayload::read(&mut r) else {
            continue;
        };
        if r.any_left() {
            continue;
        }
        configs.push(config);
    }
    (!configs.is_empty()).then_some(configs)
}

/// Whether `hello` carries an ECH inner extension (meaning ECH was accepted).
pub(crate) fn accepted_inner_random(hello: &ClientHelloPayload) -> Option<&[u8; 32]> {
    match hello.encrypted_client_hello {
        Some(EncryptedClientHello::Inner) => Some(&hello.random.0),
        _ => None,
    }
}

/// Whether `hello` carries an ECH outer offer that was not accepted.
pub(crate) fn is_rejected_offer(hello: &ClientHelloPayload) -> bool {
    matches!(
        hello.encrypted_client_hello,
        Some(EncryptedClientHello::Outer(_))
    )
}

/// Compute the `ServerHello.random` acceptance confirmation.
pub(crate) fn server_hello_confirmation(
    suite: &'static Tls13CipherSuite,
    inner_random: &[u8; 32],
    transcript_hash: hash::Output,
) -> [u8; 8] {
    server_ech_accept_confirmation_secret(suite.hkdf_provider, inner_random, transcript_hash)
}

/// Compute the `HelloRetryRequest` acceptance confirmation.
pub(crate) fn hrr_confirmation(
    suite: &'static Tls13CipherSuite,
    inner_random: &[u8; 32],
    transcript_hash: hash::Output,
) -> [u8; 8] {
    server_ech_hrr_confirmation_secret(suite.hkdf_provider, inner_random, transcript_hash)
}

fn client_hello_of<'a>(m: &'a Message<'_>) -> Option<&'a ClientHelloPayload> {
    match &m.payload {
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(ch)),
            ..
        } => Some(ch),
        _ => None,
    }
}

fn handshake_encoded<'a>(m: &'a Message<'_>) -> Option<&'a [u8]> {
    match &m.payload {
        MessagePayload::Handshake { encoded, .. } => Some(encoded.bytes()),
        _ => None,
    }
}

fn parse_key_config(bytes: &[u8]) -> Result<EchConfigContents, Error> {
    let mut r = Reader::init(bytes);
    let config = EchConfigPayload::read(&mut r)?;
    r.expect_empty("ECHConfig")?;
    match config {
        EchConfigPayload::V18(contents) => Ok(contents),
        EchConfigPayload::Unknown { .. } => {
            Err(Error::General("unsupported ECH config version".into()))
        }
    }
}

fn find_hpke(
    suites: &[&'static dyn Hpke],
    key_config: &HpkeKeyConfig,
    sym: HpkeSymmetricCipherSuite,
) -> Option<&'static dyn Hpke> {
    let wanted = HpkeSuite {
        kem: key_config.kem_id,
        sym,
    };
    suites.iter().copied().find(|hpke| hpke.suite() == wanted)
}

fn hpke_info(config: &[u8]) -> Vec<u8> {
    let mut info = Vec::with_capacity(8 + config.len());
    info.extend_from_slice(b"tls ech\0");
    info.extend_from_slice(config);
    info
}

fn invalid_outer() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidEncryptedClientHelloOuterExtensions)
}

fn invalid_inner() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidEncryptedClientHelloInner)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *data.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
    let bytes = take(data, pos, 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn put_extension(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Raw structure of a received `ClientHelloOuter`.
struct OuterInfo<'a> {
    /// Extensions in wire order, as `(type, body)`.
    exts: Vec<(u16, &'a [u8])>,
    session_id: &'a [u8],
    /// `ClientHelloOuterAAD`: the ClientHello body with the ECH payload zeroed.
    aad: Vec<u8>,
}

fn parse_outer(encoded: &[u8]) -> Result<OuterInfo<'_>, Error> {
    if encoded.len() < 4 || encoded[0] != 1 {
        return Err(invalid_outer());
    }
    let body_len = u32::from_be_bytes([0, encoded[1], encoded[2], encoded[3]]) as usize;
    if body_len != encoded.len() - 4 {
        return Err(invalid_outer());
    }
    let body = &encoded[4..];
    let mut pos = 0;
    take(body, &mut pos, 2 + 32).ok_or_else(invalid_outer)?;
    let sid_len = read_u8(body, &mut pos).ok_or_else(invalid_outer)? as usize;
    let session_id = take(body, &mut pos, sid_len).ok_or_else(invalid_outer)?;
    let cs_len = read_u16(body, &mut pos).ok_or_else(invalid_outer)? as usize;
    take(body, &mut pos, cs_len).ok_or_else(invalid_outer)?;
    let comp_len = read_u8(body, &mut pos).ok_or_else(invalid_outer)? as usize;
    take(body, &mut pos, comp_len).ok_or_else(invalid_outer)?;
    let ext_len = read_u16(body, &mut pos).ok_or_else(invalid_outer)? as usize;
    let ext_end = pos.checked_add(ext_len).ok_or_else(invalid_outer)?;
    if ext_end != body.len() {
        return Err(invalid_outer());
    }

    let mut exts = Vec::new();
    let mut payload_span = None;
    while pos < ext_end {
        let typ = read_u16(body, &mut pos).ok_or_else(invalid_outer)?;
        let len = read_u16(body, &mut pos).ok_or_else(invalid_outer)? as usize;
        let data_start = pos;
        let data = take(body, &mut pos, len).ok_or_else(invalid_outer)?;
        if typ == u16::from(ExtensionType::EncryptedClientHello) {
            if payload_span.is_some() {
                return Err(invalid_outer());
            }
            let mut p = 0;
            if read_u8(data, &mut p).ok_or_else(invalid_outer)? != 0 {
                return Err(invalid_outer());
            }
            take(data, &mut p, 4 + 1).ok_or_else(invalid_outer)?;
            let enc_len = read_u16(data, &mut p).ok_or_else(invalid_outer)? as usize;
            take(data, &mut p, enc_len).ok_or_else(invalid_outer)?;
            let payload_len = read_u16(data, &mut p).ok_or_else(invalid_outer)? as usize;
            let payload_start_in_data = p;
            take(data, &mut p, payload_len).ok_or_else(invalid_outer)?;
            if p != data.len() {
                return Err(invalid_outer());
            }
            payload_span = Some((data_start + payload_start_in_data, payload_len));
        }
        exts.push((typ, data));
    }

    let (payload_start, payload_len) = payload_span.ok_or_else(invalid_outer)?;
    let mut aad = body.to_vec();
    aad[payload_start..payload_start + payload_len].fill(0);
    Ok(OuterInfo {
        exts,
        session_id,
        aad,
    })
}

fn decode_inner_client_hello(
    outer: &OuterInfo<'_>,
    encoded_inner: &[u8],
) -> Result<(Message<'static>, [u8; 32]), Error> {
    let mut pos = 0;
    let version_random = take(encoded_inner, &mut pos, 2 + 32).ok_or_else(invalid_inner)?;
    if read_u8(encoded_inner, &mut pos).ok_or_else(invalid_inner)? != 0 {
        return Err(invalid_inner());
    }
    let cs_prefix = pos;
    let cs_len = read_u16(encoded_inner, &mut pos).ok_or_else(invalid_inner)? as usize;
    take(encoded_inner, &mut pos, cs_len).ok_or_else(invalid_inner)?;
    let cipher_suites = &encoded_inner[cs_prefix..pos];
    let comp_prefix = pos;
    let comp_len = read_u8(encoded_inner, &mut pos).ok_or_else(invalid_inner)? as usize;
    take(encoded_inner, &mut pos, comp_len).ok_or_else(invalid_inner)?;
    let compression_methods = &encoded_inner[comp_prefix..pos];
    let ext_len = read_u16(encoded_inner, &mut pos).ok_or_else(invalid_inner)? as usize;
    let inner_exts = take(encoded_inner, &mut pos, ext_len).ok_or_else(invalid_inner)?;
    if encoded_inner[pos..].iter().any(|&b| b != 0) {
        return Err(invalid_inner());
    }

    let mut recon_exts = Vec::with_capacity(inner_exts.len());
    let mut inner_pos = 0;
    let mut marker_seen = false;
    while inner_pos < inner_exts.len() {
        let typ = read_u16(inner_exts, &mut inner_pos).ok_or_else(invalid_inner)?;
        let len = read_u16(inner_exts, &mut inner_pos).ok_or_else(invalid_inner)? as usize;
        let data = take(inner_exts, &mut inner_pos, len).ok_or_else(invalid_inner)?;
        if typ == u16::from(ExtensionType::EncryptedClientHelloOuterExtensions) {
            if marker_seen {
                return Err(invalid_inner());
            }
            marker_seen = true;
            let mut p = 0;
            let list_len = read_u8(data, &mut p).ok_or_else(invalid_inner)? as usize;
            if list_len == 0 || list_len % 2 != 0 || p + list_len != data.len() {
                return Err(invalid_inner());
            }
            let mut outer_idx = 0;
            let mut remaining = list_len;
            while remaining > 0 {
                let ext_type = read_u16(data, &mut p).ok_or_else(invalid_inner)?;
                remaining -= 2;
                if ext_type == u16::from(ExtensionType::EncryptedClientHello)
                    || ext_type == u16::from(ExtensionType::EncryptedClientHelloOuterExtensions)
                {
                    return Err(invalid_inner());
                }
                let found = outer.exts[outer_idx..]
                    .iter()
                    .position(|(t, _)| *t == ext_type)
                    .ok_or_else(invalid_inner)?;
                let (t, d) = outer.exts[outer_idx + found];
                put_extension(&mut recon_exts, t, d);
                outer_idx += found + 1;
            }
        } else {
            put_extension(&mut recon_exts, typ, data);
        }
    }

    // Reconstruct the ClientHelloInner body: EncodedClientHelloInner carries an
    // empty session ID and compressed extensions, while the transcript (and the
    // ClientHelloInner itself) uses the outer session ID and expanded
    // extensions, in place.
    let mut body = Vec::with_capacity(
        version_random.len()
            + 1
            + outer.session_id.len()
            + cipher_suites.len()
            + compression_methods.len()
            + 2
            + recon_exts.len(),
    );
    body.extend_from_slice(version_random);
    body.push(outer.session_id.len() as u8);
    body.extend_from_slice(outer.session_id);
    body.extend_from_slice(cipher_suites);
    body.extend_from_slice(compression_methods);
    body.extend_from_slice(&(recon_exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&recon_exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(1);
    let len = body.len() as u32;
    msg.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    msg.extend_from_slice(&body);

    let inner = {
        let mut reader = Reader::init(&msg);
        let parsed = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_2)
            .map_err(|_| invalid_inner())?;
        reader
            .expect_empty("ClientHelloInner")
            .map_err(|_| invalid_inner())?;
        match parsed.0 {
            HandshakePayload::ClientHello(hello) => hello,
            _ => return Err(invalid_inner()),
        }
    };
    if !matches!(
        inner.encrypted_client_hello,
        Some(EncryptedClientHello::Inner)
    ) {
        return Err(invalid_inner());
    }
    validate_inner_versions(&recon_exts)?;
    let random = inner.random.0;

    let message = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(inner)),
            encoded: Payload::Owned(msg),
        },
    };
    Ok((message, random))
}

/// Check that the inner ClientHello offers TLS 1.3 and no non-GREASE version
/// below TLS 1.3 (RFC 9849 section 6.1.3, matching Go's crypto/tls).
fn validate_inner_versions(exts: &[u8]) -> Result<(), Error> {
    let mut pos = 0;
    let mut supported_versions = None;
    while pos < exts.len() {
        let typ = read_u16(exts, &mut pos).ok_or_else(invalid_inner)?;
        let len = read_u16(exts, &mut pos).ok_or_else(invalid_inner)? as usize;
        let data = take(exts, &mut pos, len).ok_or_else(invalid_inner)?;
        if typ == 0x002b {
            if supported_versions.is_some() {
                return Err(invalid_inner());
            }
            supported_versions = Some(data);
        }
    }
    let data = supported_versions.ok_or_else(invalid_inner)?;
    let mut p = 0;
    let list_len = read_u8(data, &mut p).ok_or_else(invalid_inner)? as usize;
    if list_len == 0 || list_len % 2 != 0 || p + list_len != data.len() {
        return Err(invalid_inner());
    }
    let mut has_tls13 = false;
    while p < data.len() {
        let version = read_u16(data, &mut p).ok_or_else(invalid_inner)?;
        // Skip GREASE values (0x?A0A where both bytes are equal).
        if version & 0x0f0f == 0x0a0a && (version >> 8) == (version & 0xff) {
            continue;
        }
        if version == 0x0304 {
            has_tls13 = true;
        } else if version < 0x0304 {
            return Err(invalid_inner());
        }
    }
    if has_tls13 {
        Ok(())
    } else {
        Err(invalid_inner())
    }
}

fn accept_second_hello(
    m: &Message<'_>,
    outer: &EncryptedClientHelloOuter,
    hrr: HrrEchState,
    cx: &mut ServerContext<'_>,
) -> Result<Message<'static>, Error> {
    if outer.config_id != hrr.config_id
        || outer.cipher_suite != hrr.cipher_suite
        || !outer.enc.0.is_empty()
    {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::EncryptedClientHelloMismatchOnRetry,
        ));
    }
    let encoded = handshake_encoded(m).ok_or_else(|| {
        cx.common.send_fatal_alert(
            AlertDescription::DecodeError,
            PeerMisbehaved::InvalidEncryptedClientHelloInner,
        )
    })?;
    let outer_info = parse_outer(encoded)
        .map_err(|e| cx.common.send_fatal_alert(AlertDescription::DecodeError, e))?;
    let mut opener = hrr.opener;
    let plaintext = opener
        .open(&outer_info.aad, outer.payload.0.as_slice())
        .map_err(|_| {
            cx.common.send_fatal_alert(
                AlertDescription::DecryptError,
                PeerMisbehaved::InvalidEncryptedClientHelloInner,
            )
        })?;
    let (inner_msg, inner_random) =
        decode_inner_client_hello(&outer_info, &plaintext).map_err(|e| {
            cx.common
                .send_fatal_alert(AlertDescription::IllegalParameter, e)
        })?;
    if inner_random != hrr.inner_random {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::EncryptedClientHelloInnerMismatch,
        ));
    }
    Ok(inner_msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
    use alloc::vec;

    fn sample_config(config_id: u8, public_name: &str) -> (Vec<u8>, Vec<u8>) {
        let hpke = &crate::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (pk, sk) = hpke.generate_key_pair().unwrap();
        let mut contents = vec![config_id];
        contents.extend_from_slice(&u16::from(HpkeKem::DHKEM_X25519_HKDF_SHA256).to_be_bytes());
        contents.extend_from_slice(&(pk.0.len() as u16).to_be_bytes());
        contents.extend_from_slice(&pk.0);
        let suites = [(
            u16::from(HpkeKdf::HKDF_SHA256),
            u16::from(HpkeAead::AES_128_GCM),
        )];
        contents.extend_from_slice(&((suites.len() * 4) as u16).to_be_bytes());
        for (kdf, aead) in suites {
            contents.extend_from_slice(&kdf.to_be_bytes());
            contents.extend_from_slice(&aead.to_be_bytes());
        }
        contents.push(0);
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes());

        let mut config = Vec::new();
        config.extend_from_slice(&0xfe0du16.to_be_bytes());
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        (config, sk.secret_bytes().to_vec())
    }

    #[test]
    fn parses_key_configs() {
        let (config, key) = sample_config(7, "public.example.com");
        let contents = parse_key_config(&config).unwrap();
        assert_eq!(contents.key_config.config_id, 7);
        assert_eq!(
            contents.key_config.kem_id,
            HpkeKem::DHKEM_X25519_HKDF_SHA256
        );
        assert_eq!(contents.key_config.public_key.0.len(), 32);
        assert_eq!(key.len(), 32);
        let keys = [EchKey {
            config: config.clone(),
            private_key: key,
            send_as_retry: true,
        }];
        let retry = retry_configs(&keys).unwrap();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].get_encoding(), config);
    }
}
