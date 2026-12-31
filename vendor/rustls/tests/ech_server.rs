//! End-to-end tests for server-side ECH termination.
//!
//! Run with:
//!   cargo test --manifest-path vendor/rustls/Cargo.toml --test ech_server \
//!     --features aws_lc_rs,std,logging,tls12

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, ClientConnection, EchConfig, EchMode, EchStatus};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
use rustls::crypto::hpke::Hpke;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, EchKey, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::CertifiedKey;
use rustls::{version, DigitallySignedStruct, Error, PeerIncompatible, SignatureScheme};

fn provider_with_groups(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    provider
}

fn test_cert(provider: &CryptoProvider) -> CertifiedKey {
    let issued = generate_simple_self_signed(vec![
        "inner.example.com".to_string(),
        "public.example.com".to_string(),
    ])
    .unwrap();
    let cert = CertificateDer::from(issued.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    CertifiedKey::from_der(vec![cert], key, provider).unwrap()
}

fn make_ech_key(public_name: &str) -> (EchKey, Vec<u8>) {
    let hpke = &rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
    let (pk, sk) = hpke.generate_key_pair().unwrap();

    let mut contents = Vec::new();
    contents.push(7u8); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&(pk.0.len() as u16).to_be_bytes());
    contents.extend_from_slice(&pk.0);
    contents.extend_from_slice(&4u16.to_be_bytes()); // one cipher suite
    contents.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&1u16.to_be_bytes()); // AES-128-GCM
    contents.push(0); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // no extensions

    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);

    let mut list = Vec::new();
    list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    list.extend_from_slice(&config);

    (
        EchKey {
            config,
            private_key: sk.secret_bytes().to_vec(),
            send_as_retry: true,
        },
        list,
    )
}

#[derive(Debug)]
struct AcceptAny {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[derive(Debug)]
struct RecordingResolver {
    certkey: Arc<CertifiedKey>,
    allowed: Vec<String>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        self.seen.lock().unwrap().push(name.clone());
        self.allowed.contains(&name).then(|| self.certkey.clone())
    }
}

fn server_config(
    provider: CryptoProvider,
    keys: Vec<EchKey>,
    allowed: &[&str],
) -> (Arc<ServerConfig>, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let certkey = Arc::new(test_cert(&provider));
    let resolver = Arc::new(RecordingResolver {
        certkey,
        allowed: allowed.iter().map(|s| s.to_string()).collect(),
        seen: seen.clone(),
    });
    let mut tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.ech_keys = keys;
    tls.ech_hpke_suites = ALL_SUPPORTED_SUITES;
    (Arc::new(tls), seen)
}

fn client_config(provider: CryptoProvider, config_list: &[u8]) -> ClientConfig {
    let ech = EchConfig::new(config_list.into(), ALL_SUPPORTED_SUITES).unwrap();
    let algs = provider.signature_verification_algorithms;
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_ech(EchMode::Enable(ech))
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny { algs }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_sni = true;
    tls
}

struct HandshakeOutcome {
    client: Result<ClientConnection, Error>,
    server: Result<ServerConnection, Error>,
}

fn io_to_rustls(err: io::Error) -> Error {
    match err.into_inner() {
        Some(inner) => match inner.downcast::<Error>() {
            Ok(err) => *err,
            Err(other) => Error::General(format!("io: {other}")),
        },
        None => Error::General("io error without inner error".to_string()),
    }
}

fn tcp_handshake(client_tls: ClientConfig, server_tls: Arc<ServerConfig>) -> HandshakeOutcome {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_thread = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut conn = ServerConnection::new(server_tls).unwrap();
        let res = conn.complete_io(&mut sock).map_err(io_to_rustls);
        match res {
            Ok(_) => Ok(conn),
            Err(e) => Err(e),
        }
    });

    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let server_name = ServerName::try_from("inner.example.com").unwrap();
    let mut conn = ClientConnection::new(Arc::new(client_tls), server_name).unwrap();
    let client = conn
        .complete_io(&mut sock)
        .map(|_| conn)
        .map_err(io_to_rustls);
    let server = server_thread.join().unwrap();
    HandshakeOutcome { client, server }
}

fn echo_server_name() -> &'static str {
    "inner.example.com"
}

#[test]
fn tcp_ech_accepted() {
    let provider = provider_with_groups(vec![X25519, SECP256R1]);
    let (key, list) = make_ech_key("public.example.com");
    let (server_tls, seen) = server_config(provider.clone(), vec![key], &[echo_server_name()]);
    let client_tls = client_config(provider, &list);
    let out = tcp_handshake(client_tls, server_tls);
    let client = out.client.expect("client handshake");
    let server = out.server.expect("server handshake");
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert!(server.ech_accepted());
    assert_eq!(server.server_name(), Some(echo_server_name()));
    assert_eq!(client.alpn_protocol(), Some(b"h3".as_slice()));
    assert_eq!(server.alpn_protocol(), Some(b"h3".as_slice()));
    assert_eq!(*seen.lock().unwrap(), vec![echo_server_name().to_string()]);
}

#[test]
fn tcp_ech_rejected_advertises_retry_configs() {
    let provider = provider_with_groups(vec![X25519, SECP256R1]);
    let (server_key, server_list) = make_ech_key("public.example.com");
    let (_, wrong_list) = make_ech_key("public.example.com");
    let (server_tls, seen) = server_config(
        provider.clone(),
        vec![server_key],
        &[echo_server_name(), "public.example.com"],
    );
    let client_tls = client_config(provider, &wrong_list);
    let out = tcp_handshake(client_tls, server_tls);
    let err = out.client.expect_err("client must reject ECH");
    // Error Display must expose the retry configs for clients that only see a
    // string (e.g. through quinn).
    let display = err.to_string();
    match err {
        Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(Some(
            retry,
        ))) => {
            let list = encode_retry_list(&retry);
            assert_eq!(list, server_list);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(display.contains("server rejected ECH"), "{display}");
    assert!(display.contains("retry configs: "), "{display}");
    assert!(seen
        .lock()
        .unwrap()
        .contains(&"public.example.com".to_string()));
}

#[test]
fn tcp_ech_rejected_without_server_keys() {
    let provider = provider_with_groups(vec![X25519, SECP256R1]);
    let (_, list) = make_ech_key("public.example.com");
    let (server_tls, seen) = server_config(
        provider.clone(),
        Vec::new(),
        &[echo_server_name(), "public.example.com"],
    );
    let client_tls = client_config(provider, &list);
    let out = tcp_handshake(client_tls, server_tls);
    match out.client.expect_err("client must reject ECH") {
        Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(None)) => {}
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["public.example.com".to_string()]
    );
}

#[test]
fn tcp_ech_hrr_accepted() {
    // Client sends a key share for X25519; server prefers SECP256R1, forcing
    // a HelloRetryRequest that accepts ECH.
    let client_provider = provider_with_groups(vec![X25519, SECP256R1]);
    let server_provider = provider_with_groups(vec![SECP256R1, X25519]);
    let (key, list) = make_ech_key("public.example.com");
    let (server_tls, seen) = server_config(server_provider, vec![key], &[echo_server_name()]);
    let client_tls = client_config(client_provider, &list);
    let out = tcp_handshake(client_tls, server_tls);
    let client = out.client.expect("client handshake");
    let server = out.server.expect("server handshake");
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert!(server.ech_accepted());
    assert_eq!(server.server_name(), Some(echo_server_name()));
    assert_eq!(*seen.lock().unwrap(), vec![echo_server_name().to_string()]);
}

#[test]
fn tcp_ech_hrr_rejected() {
    // ECH is rejected before HRR: the rejecting HRR carries no ECH extension,
    // the second ClientHello repeats the stale outer ECH extension, and the
    // server completes the outer handshake with retry configs in EE.
    let client_provider = provider_with_groups(vec![X25519, SECP256R1]);
    let server_provider = provider_with_groups(vec![SECP256R1, X25519]);
    let (server_key, server_list) = make_ech_key("public.example.com");
    let (_, wrong_list) = make_ech_key("public.example.com");
    let (server_tls, seen) = server_config(
        server_provider,
        vec![server_key],
        &[echo_server_name(), "public.example.com"],
    );
    let client_tls = client_config(client_provider, &wrong_list);
    let out = tcp_handshake(client_tls, server_tls);
    match out.client.expect_err("client must reject ECH") {
        Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(Some(
            retry,
        ))) => {
            let list = encode_retry_list(&retry);
            assert_eq!(list, server_list);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(seen
        .lock()
        .unwrap()
        .contains(&"public.example.com".to_string()));
}

#[test]
fn tcp_ech_retry_with_advertised_config_succeeds() {
    let provider = provider_with_groups(vec![X25519, SECP256R1]);
    let (server_key, server_list) = make_ech_key("public.example.com");
    let (_, wrong_list) = make_ech_key("public.example.com");
    let (server_tls, _) = server_config(
        provider.clone(),
        vec![server_key.clone()],
        &[echo_server_name(), "public.example.com"],
    );
    let out = tcp_handshake(client_config(provider.clone(), &wrong_list), server_tls);
    let retry_list = match out.client.expect_err("first attempt rejected") {
        Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(Some(
            retry,
        ))) => encode_retry_list(&retry),
        other => panic!("unexpected error: {other:?}"),
    };
    assert_eq!(retry_list, server_list);

    let (server_tls, seen) =
        server_config(provider.clone(), vec![server_key], &[echo_server_name()]);
    let out = tcp_handshake(client_config(provider, &retry_list), server_tls);
    let client = out.client.expect("retry handshake");
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!(*seen.lock().unwrap(), vec![echo_server_name().to_string()]);
}

fn encode_retry_list(configs: &[rustls::internal::msgs::handshake::EchConfigPayload]) -> Vec<u8> {
    use rustls::internal::msgs::codec::Codec;
    let mut encoded = Vec::new();
    for config in configs {
        encoded.extend_from_slice(&config.get_encoding());
    }
    let mut list = Vec::new();
    list.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
    list.extend_from_slice(&encoded);
    list
}
