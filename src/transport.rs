use std::{net::SocketAddr, path::Path, sync::Arc};

use crate::config::{ClientConfig, Quic, ServerConfig, seconds};
use anyhow::{Result, ensure};
use quinn::{
    Endpoint, TransportConfig,
    congestion::{ControllerFactory, NewRenoConfig},
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use sha2::{Digest, Sha256};

#[derive(Default, Clone, Copy, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    /// Quinn's experimental BBR implementation.
    #[default]
    Bbr,
    /// NewReno.
    Reno,
}

fn transport(
    q: &Quic,
    cc: Congestion,
    bbr_profile: &str,
    client: bool,
    compensate: bool,
    chrome: bool,
) -> Result<Arc<TransportConfig>> {
    let adaptive: Arc<dyn ControllerFactory + Send + Sync> = match cc {
        Congestion::Bbr => Arc::new(crate::bbr::Factory::new(crate::bbr::Profile::parse(
            bbr_profile,
        )?)),
        Congestion::Reno => Arc::new(NewRenoConfig::default()),
    };
    let mut cfg = TransportConfig::default();
    cfg.congestion_controller_factory(Arc::new(crate::bandwidth::Factory {
        compensate,
        adaptive,
    }));
    let idle = seconds(q.max_idle_timeout.as_deref(), 30, 4, 120)?;
    cfg.max_idle_timeout(Some(idle.try_into()?));
    if client {
        let keep = seconds(q.keep_alive_period.as_deref(), 10, 2, 60)?;
        cfg.keep_alive_interval(Some(keep.min(idle / 2)));
    }
    if q.disable_path_mtu_discovery {
        cfg.mtu_discovery_config(None);
    }
    let streams = q.max_incoming_streams.unwrap_or(1024);
    ensure!(
        (8..=1_000_000).contains(&streams),
        "invalid maxIncomingStreams"
    );
    cfg.max_concurrent_bidi_streams(streams.into());
    let stream = q
        .max_stream_receive_window
        .or(q.init_stream_receive_window)
        .unwrap_or(8 << 20);
    let conn = q
        .max_conn_receive_window
        .or(q.init_conn_receive_window)
        .unwrap_or(20 << 20);
    ensure!(
        stream >= 16384
            && conn >= 16384
            && q.init_stream_receive_window
                .is_none_or(|i| i >= 16384 && i <= stream)
            && q.init_conn_receive_window
                .is_none_or(|i| i >= 16384 && i <= conn),
        "invalid receive window"
    );
    cfg.stream_receive_window(stream.try_into()?)
        .receive_window(conn.try_into()?);
    if chrome {
        // ChromeParrot advertises Chrome's fixed initial receive windows in the
        // transport parameters but keeps the configured maxima as effective
        // windows, matching quic-go's max(config, initial) auto-tuning ceiling.
        cfg.chrome_parrot();
    }
    Ok(Arc::new(cfg))
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(
        !chain.is_empty(),
        "no PEM certificates found in {}",
        path.display()
    );
    Ok(chain)
}

fn roots(ca: Option<&Path>) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca {
        for cert in certificates(path)? {
            roots.add(cert)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(Arc::new(roots))
}

#[derive(Debug)]
struct Verifier {
    web: Arc<WebPkiServerVerifier>,
    pin: Option<[u8; 32]>,
    insecure: bool,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.insecure {
            self.web.verify_server_cert(cert, chain, name, ocsp, now)?;
        }
        if let Some(pin) = self.pin
            && Sha256::digest(cert.as_ref())[..] != pin
        {
            return Err(rustls::Error::General("certificate pin mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.web.supported_verify_schemes()
    }
}

pub fn client_config(c: &ClientConfig) -> Result<quinn::ClientConfig> {
    client_config_inner(c, None)
}

/// Build a QUIC client configuration using an explicit ECHConfigList, ignoring
/// `tls.ech`. Used to retry once after a server advertises fresh retry configs.
pub fn client_config_with_ech(
    c: &ClientConfig,
    ech_config_list: &[u8],
) -> Result<quinn::ClientConfig> {
    client_config_inner(c, Some(ech_config_list))
}

fn client_config_inner(
    c: &ClientConfig,
    ech_override: Option<&[u8]>,
) -> Result<quinn::ClientConfig> {
    let opt = &c.tls;
    let pin = opt.pin_sha256.replace([':', '-', ' '], "");
    let pin = if pin.is_empty() {
        ensure!(opt.pin_sha256.is_empty(), "empty certificate pin");
        None
    } else {
        ensure!(pin.len() == 64 && pin.is_ascii(), "invalid pinSHA256");
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&pin[2 * i..2 * i + 2], 16)?;
        }
        Some(bytes)
    };
    let chrome = crate::chrome::enabled(c);
    let provider = if chrome {
        crate::chrome::tls_provider()
    } else {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    };
    let web =
        WebPkiServerVerifier::builder_with_provider(roots(opt.ca.as_deref())?, provider.clone())
            .build()?;
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let ech_list = match ech_override {
        Some(list) => Some(list.to_vec()),
        None if opt.ech.is_empty() => None,
        None => Some(crate::config::parse_ech(&opt.ech)?),
    };
    // Note: ECH is configured independently of `tls.insecure`; the latter only
    // relaxes certificate verification, never ECH enforcement.
    let builder = if let Some(list) = ech_list {
        let ech = rustls::client::EchConfig::new(
            list.as_slice().into(),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )?;
        builder.with_ech(rustls::client::EchMode::Enable(ech))?
    } else {
        builder.with_protocol_versions(&[&rustls::version::TLS13])?
    };
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier {
            web,
            pin,
            insecure: opt.insecure,
        }));
    let mut tls = if let (Some(cert), Some(key)) = (&opt.client_certificate, &opt.client_key) {
        builder.with_client_auth_cert(certificates(cert)?, PrivateKeyDer::from_pem_file(key)?)?
    } else {
        builder.with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if chrome {
        crate::chrome::apply_tls(&mut tls);
    }
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cfg.transport_config(transport(
        &c.quic,
        c.congestion.kind,
        &c.congestion.bbr_profile,
        true,
        !c.bandwidth.disable_loss_compensation,
        chrome,
    )?);
    Ok(cfg)
}

pub use crate::ech::ech_retry_configs;

pub fn server_config(c: &ServerConfig) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = if let Some(ca) = &c.tls.client_ca {
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots(Some(ca))?, provider)
                .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder.with_single_cert(
        certificates(&c.tls.cert)?,
        PrivateKeyDer::from_pem_file(&c.tls.key)?,
    )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    apply_server_ech(c, &mut tls)?;
    finish_server_config(c, tls)
}

/// Build a QUIC server configuration whose certificate chain is supplied by a
/// dynamic resolver (used by ACME). mTLS and ECH settings still come from `c`.
pub fn server_config_with_resolver(
    c: &ServerConfig,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = if let Some(ca) = &c.tls.client_ca {
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots(Some(ca))?, provider)
                .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder.with_cert_resolver(resolver);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    apply_server_ech(c, &mut tls)?;
    finish_server_config(c, tls)
}

/// Load server-side ECH keys from `ech.keyPath`, if configured, and enable
/// ECH termination for TLS 1.3 handshakes. ACME/resolver-backed servers get
/// the same treatment via [`server_config_with_resolver`].
fn apply_server_ech(c: &ServerConfig, tls: &mut rustls::ServerConfig) -> Result<()> {
    let Some(ech) = &c.ech else {
        return Ok(());
    };
    ensure!(!ech.key_path.as_os_str().is_empty(), "empty ECH key path");
    let loaded = crate::ech::load_keys(&ech.key_path)?;
    tls.ech_keys = loaded.keys;
    tls.ech_hpke_suites = rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
    Ok(())
}

/// Return the public ECHConfigList derived from `ech.keyPath`, if ECH is
/// configured. Useful for startup logging and `check --server`.
pub fn ech_config_list(c: &ServerConfig) -> Result<Option<Vec<u8>>> {
    let Some(ech) = &c.ech else {
        return Ok(None);
    };
    ensure!(!ech.key_path.as_os_str().is_empty(), "empty ECH key path");
    Ok(Some(crate::ech::load_keys(&ech.key_path)?.config_list))
}

fn finish_server_config(
    c: &ServerConfig,
    tls: rustls::ServerConfig,
) -> Result<quinn::ServerConfig> {
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport(
        &c.quic,
        c.congestion.kind,
        &c.congestion.bbr_profile,
        false,
        !c.bandwidth.disable_loss_compensation,
        false,
    )?);
    Ok(cfg)
}

pub fn client_endpoint(
    server: SocketAddr,
    cfg: quinn::ClientConfig,
    config: &ClientConfig,
) -> Result<Endpoint> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let hop = config
        .hop_min
        .zip(config.hop_max)
        .filter(|_| config.server_ports.len() > 1)
        .map(|(min, max)| {
            crate::hop::HopConfig::new(config.server_ports.clone(), Some(min), Some(max))
        });
    let mut endpoint = crate::obfs::client_endpoint_with_config_and_sockopts(
        bind.parse()?,
        server,
        &config.obfs,
        hop,
        crate::chrome::endpoint_config_for(config),
        &config.quic.sockopts,
    )?;
    endpoint.set_default_client_config(cfg);
    Ok(endpoint)
}
