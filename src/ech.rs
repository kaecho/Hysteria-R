//! Encrypted Client Hello (ECH) key loading, validation and generation.
//!
//! The file format is compatible with `hysteria ech` and
//! `sing-box generate ech-keypair`:
//!
//! * `-----BEGIN ECH KEYS-----` holds the private key material. It is a
//!   concatenation of entries, each `u16 len | X25519 private key` followed by
//!   `u16 len | ECHConfig` (the complete wire encoding of one ECHConfig).
//! * `-----BEGIN ECH CONFIGS-----` holds the public ECHConfigList
//!   (`u16 total len` followed by the concatenated ECHConfigs).
//!
//! The server loads the private `ECH KEYS` block; clients receive the public
//! config list (inline base64 or a file) via `tls.ech`.

use std::{
    fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use rustls::crypto::aws_lc_rs::hpke::{ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128};
use rustls::crypto::hpke::Hpke;

pub const PEM_ECH_KEYS: &str = "ECH KEYS";
pub const PEM_ECH_CONFIGS: &str = "ECH CONFIGS";

/// Default HPKE AEAD used by `hysteria ech` when none is specified.
pub const DEFAULT_AEAD: &str = "aes-128-gcm";

/// Options for generating one ECH key/config pair.
#[derive(Clone, Debug)]
pub struct EchKeyOptions {
    /// Plaintext outer SNI (`public_name`) visible on the network.
    pub public_name: String,
    /// Config ID 0-255; `None` selects a random ID.
    pub config_id: Option<u8>,
    /// Inner server name length padding hint (0 means unknown).
    pub max_name_length: u8,
    /// HPKE AEADs in preference order: `aes-128-gcm`, `aes-256-gcm`,
    /// `chacha20-poly1305`. Empty means [`DEFAULT_AEAD`].
    pub aeads: Vec<String>,
}

impl Default for EchKeyOptions {
    fn default() -> Self {
        Self {
            public_name: String::new(),
            config_id: None,
            max_name_length: 0,
            aeads: vec![DEFAULT_AEAD.to_string()],
        }
    }
}

/// Result of generating ECH key material.
#[derive(Clone, Debug)]
pub struct GeneratedEchKeys {
    /// PEM file containing `ECH KEYS` (private) and `ECH CONFIGS` (public).
    pub key_pem: Vec<u8>,
    /// Raw ECHConfigList (the public value clients put in `tls.ech`).
    pub config_list: Vec<u8>,
}

/// Loaded server-side ECH keys plus the derived public ECHConfigList.
#[derive(Clone, Debug)]
pub struct LoadedEchKeys {
    /// Keys suitable for [`rustls::ServerConfig::ech_keys`].
    pub keys: Vec<rustls::server::EchKey>,
    /// Public ECHConfigList derived from the keys, byte-identical to the
    /// `ECH CONFIGS` block.
    pub config_list: Vec<u8>,
}

/// Load and validate an `ECH KEYS` file for server use.
///
/// All returned keys have `send_as_retry` set, matching upstream Hysteria: when
/// ECH is rejected the server advertises every configured key as a retry
/// config.
pub fn load_keys(path: &Path) -> Result<LoadedEchKeys> {
    let data = fs::read(path).with_context(|| format!("read ECH key file {}", path.display()))?;
    let text = String::from_utf8(data)
        .with_context(|| format!("ECH key file {} is not UTF-8", path.display()))?;
    parse_keys_pem(&text).with_context(|| format!("invalid ECH key file {}", path.display()))
}

/// Validate an `ECH KEYS` file without retaining it (used by `check --server`).
pub fn validate(path: &Path) -> Result<()> {
    load_keys(path).map(|_| ())
}

/// Parse an `ECH KEYS` PEM document.
pub fn parse_keys_pem(text: &str) -> Result<LoadedEchKeys> {
    let blob = find_pem_block(text, PEM_ECH_KEYS).ok_or_else(|| {
        anyhow!(
            "no \"{PEM_ECH_KEYS}\" PEM block found (generate one with `hysteria ech --public-name <name>`)"
        )
    })?;
    let mut keys = Vec::new();
    let mut rest: &[u8] = &blob;
    while !rest.is_empty() {
        let (private_key, next) = read_u16_prefixed(rest)
            .context("malformed ECH KEYS entry: truncated private key length")?;
        let (config, next) = read_u16_prefixed(next)
            .context("malformed ECH KEYS entry: truncated ECHConfig length")?;
        ensure!(
            !private_key.is_empty(),
            "malformed ECH KEYS entry: empty private key"
        );
        validate_config(config, private_key)
            .with_context(|| format!("invalid ECH key entry {}", keys.len() + 1))?;
        keys.push(rustls::server::EchKey {
            config: config.to_vec(),
            private_key: private_key.to_vec(),
            send_as_retry: true,
        });
        rest = next;
    }
    ensure!(!keys.is_empty(), "ECH KEYS block contains no key entries");
    let config_list = config_list_from_keys(&keys);
    Ok(LoadedEchKeys { keys, config_list })
}

/// Generate an X25519/HKDF-SHA256 ECH key and public ECHConfigList.
pub fn generate(options: &EchKeyOptions) -> Result<GeneratedEchKeys> {
    validate_public_name(&options.public_name)?;
    let aead_ids = resolve_aeads(&options.aeads)?;

    let (public_key, private_key) = DH_KEM_X25519_HKDF_SHA256_AES_128
        .generate_key_pair()
        .map_err(|e| anyhow!("generate X25519 key pair: {e}"))?;
    ensure!(
        private_key.secret_bytes().len() == 32 && public_key.0.len() == 32,
        "unexpected X25519 key size"
    );

    let config_id = match options.config_id {
        Some(id) => id,
        None => {
            let mut b = [0u8; 1];
            getrandom::fill(&mut b).map_err(|e| anyhow!("random config ID: {e}"))?;
            b[0]
        }
    };

    let mut contents = Vec::with_capacity(64 + options.public_name.len());
    contents.push(config_id);
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&(public_key.0.len() as u16).to_be_bytes());
    contents.extend_from_slice(&public_key.0);
    contents.extend_from_slice(&((aead_ids.len() * 4) as u16).to_be_bytes());
    for aead in &aead_ids {
        contents.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(options.max_name_length);
    ensure!(
        options.public_name.len() <= 255,
        "public-name too long for ECHConfig"
    );
    contents.push(options.public_name.len() as u8);
    contents.extend_from_slice(options.public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // no extensions

    let mut config = Vec::with_capacity(4 + contents.len());
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);

    let mut config_list = Vec::with_capacity(2 + config.len());
    config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&config);

    // ECH KEYS entry: u16 len(private) | private | u16 len(config) | config.
    let mut key_blob = Vec::with_capacity(2 + 32 + 2 + config.len());
    let private = private_key.secret_bytes();
    key_blob.extend_from_slice(&(private.len() as u16).to_be_bytes());
    key_blob.extend_from_slice(private);
    key_blob.extend_from_slice(&(config.len() as u16).to_be_bytes());
    key_blob.extend_from_slice(&config);

    let mut key_pem = encode_pem(PEM_ECH_KEYS, &key_blob);
    key_pem.extend_from_slice(&encode_pem(PEM_ECH_CONFIGS, &config_list));

    Ok(GeneratedEchKeys {
        key_pem,
        config_list,
    })
}

/// Extract the retry configs from a quinn connection error that wrapped an ECH
/// rejection.
///
/// rustls reports the rejection through quinn's `TransportError.reason` string
/// as `server rejected ECH (retry configs: <hex ECHConfigList>)`. Returns the
/// raw ECHConfigList when present and non-empty.
pub fn ech_retry_configs(err: &anyhow::Error) -> Option<Vec<u8>> {
    ech_retry_configs_from_str(&format!("{err:#}"))
}

/// String form of [`ech_retry_configs`], useful for tests and non-anyhow errors.
pub fn ech_retry_configs_from_str(text: &str) -> Option<Vec<u8>> {
    let marker = "server rejected ECH";
    let pos = text.find(marker)?;
    let rest = &text[pos + marker.len()..];
    let label = "retry configs: ";
    let start = rest.find(label)? + label.len();
    let tail = &rest[start..];
    let end = tail
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(tail.len());
    let hex = &tail[..end];
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let bytes = decode_hex(hex)?;
    if bytes.len() <= 2 || !valid_ech_config_list(&bytes) {
        return None;
    }
    Some(bytes)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn valid_ech_config_list(list: &[u8]) -> bool {
    if list.len() < 4 {
        return false;
    }
    let total = usize::from(u16::from_be_bytes([list[0], list[1]]));
    if total != list.len() - 2 {
        return false;
    }
    let mut body = &list[2..];
    if body.is_empty() {
        return false;
    }
    while !body.is_empty() {
        if body.len() < 4 {
            return false;
        }
        let len = usize::from(u16::from_be_bytes([body[2], body[3]]));
        if body.len() < 4 + len {
            return false;
        }
        body = &body[4 + len..];
    }
    true
}

/// Encode loaded keys back into the two-block PEM format (`ECH KEYS` and
/// `ECH CONFIGS`). Useful for key rotation tooling and tests.
pub fn encode_keys_pem(keys: &[rustls::server::EchKey]) -> Vec<u8> {
    let mut key_blob = Vec::new();
    for key in keys {
        key_blob.extend_from_slice(&(key.private_key.len() as u16).to_be_bytes());
        key_blob.extend_from_slice(&key.private_key);
        key_blob.extend_from_slice(&(key.config.len() as u16).to_be_bytes());
        key_blob.extend_from_slice(&key.config);
    }
    let mut pem = encode_pem(PEM_ECH_KEYS, &key_blob);
    pem.extend_from_slice(&encode_pem(PEM_ECH_CONFIGS, &config_list_from_keys(keys)));
    pem
}

/// Base64 (standard alphabet, padded) encode an ECHConfigList for client
/// `tls.ech` configuration, matching upstream `hysteria ech` output.
pub fn config_list_base64(config_list: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(config_list)
}

/// Generate key material and write it to `output`, refusing to replace an
/// existing file unless `overwrite` is set. Returns the generated material so
/// the caller can print the client config list.
pub fn generate_key_file(
    options: &EchKeyOptions,
    output: &Path,
    overwrite: bool,
) -> Result<GeneratedEchKeys> {
    let generated = generate(options)?;
    write_key_file(output, &generated.key_pem, overwrite).with_context(|| "write ECH keys")?;
    Ok(generated)
}

/// Build the ECHConfigList (u16 total length + configs) from loaded keys.
pub fn config_list_from_keys(keys: &[rustls::server::EchKey]) -> Vec<u8> {
    let mut body = Vec::new();
    for key in keys {
        body.extend_from_slice(&key.config);
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Write a generated ECH key file with mode 0600.
///
/// Without `overwrite`, an existing file is never modified. With `overwrite`,
/// the new contents are written to a temporary file in the same directory and
/// atomically renamed into place so the private key file keeps mode 0600.
pub fn write_key_file(path: &Path, pem: &[u8], overwrite: bool) -> Result<()> {
    ensure!(!path.as_os_str().is_empty(), "output path is empty");
    if !overwrite {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(mut file) => {
                file.write_all(pem)
                    .with_context(|| format!("write {}", path.display()))?;
                file.sync_all().ok();
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                bail!(
                    "{} already exists; use --overwrite to replace it",
                    path.display()
                );
            }
            Err(e) => {
                return Err(e).with_context(|| format!("open {}", path.display()));
            }
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("invalid output path {}", path.display()))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = parent.join(tmp_name);

    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("create temporary file {}", tmp.display()))?;
        file.write_all(pem)?;
        file.sync_all().ok();
        drop(file);
        fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Validate a DNS `public_name` for an ECHConfig.
///
/// Mirrors upstream Hysteria / Go `net.ParseIP` + DNS label checks: a dotted
/// ASCII DNS name, no scheme/port/trailing dot/wildcard/underscore, labels
/// 1-63 bytes, total length <= 253, and no entirely numeric final label.
pub fn validate_public_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 253,
        "public-name must be a DNS name of at most 253 bytes"
    );
    ensure!(
        name.parse::<IpAddr>().is_err(),
        "public-name must be a DNS name, not an IP address"
    );
    ensure!(
        name.contains('.') && !name.ends_with('.'),
        "public-name must be a DNS name such as public.example.com, without a scheme, port, or trailing dot"
    );
    let labels: Vec<&str> = name.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();
    ensure!(
        !last.chars().all(|c| c.is_ascii_digit()),
        "public-name must not have an entirely numeric final DNS label"
    );
    for label in labels {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid DNS label in public-name {name:?}"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "invalid DNS label in public-name {name:?}"
        );
        ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "public-name must contain only DNS labels (use ASCII or punycode for internationalized names)"
        );
    }
    Ok(())
}

fn resolve_aeads(aeads: &[String]) -> Result<Vec<u16>> {
    ensure!(!aeads.is_empty(), "at least one AEAD is required");
    let mut ids = Vec::with_capacity(aeads.len());
    for name in aeads {
        let id = match name.as_str() {
            "aes-128-gcm" => 1,
            "aes-256-gcm" => 2,
            "chacha20-poly1305" => 3,
            other => bail!(
                "unsupported AEAD {other:?} (use aes-128-gcm, aes-256-gcm, or chacha20-poly1305)"
            ),
        };
        ensure!(!ids.contains(&id), "duplicate AEAD {name:?}");
        ids.push(id);
    }
    Ok(ids)
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = Vec::with_capacity(b64.len() + label.len() * 2 + 40);
    out.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
    for chunk in b64.as_bytes().chunks(64) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    out
}

fn find_pem_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut rest = text;
    loop {
        let start = rest.find(&begin)?;
        let after = &rest[start + begin.len()..];
        let finish = after.find(&end)?;
        let body: String = after[..finish]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body) {
            return Some(bytes);
        }
        rest = &after[finish + end.len()..];
    }
}

fn read_u16_prefixed(data: &[u8]) -> Result<(&[u8], &[u8])> {
    ensure!(data.len() >= 2, "truncated length prefix");
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    ensure!(
        data.len() >= 2 + len,
        "length prefix exceeds available data"
    );
    Ok((&data[2..2 + len], &data[2 + len..]))
}

fn validate_config(config: &[u8], private_key: &[u8]) -> Result<()> {
    let parsed = parse_config(config)?;
    let _ = (parsed.config_id, parsed.max_name_length, parsed.public_name);
    ensure!(
        parsed.kem == 0x0020,
        "unsupported ECH KEM 0x{:04x} (only DHKEM(X25519, HKDF-SHA256) is supported)",
        parsed.kem
    );
    ensure!(
        parsed.public_key.len() == 32,
        "invalid X25519 public key length {} in ECHConfig (expected 32)",
        parsed.public_key.len()
    );
    ensure!(
        private_key.len() == 32,
        "invalid X25519 private key length {} (expected 32)",
        private_key.len()
    );
    ensure!(
        parsed
            .suites
            .iter()
            .any(|&(kdf, aead)| suite_supported(parsed.kem, kdf, aead)),
        "ECHConfig has no HPKE cipher suite supported by this build"
    );
    Ok(())
}

struct ParsedConfig<'a> {
    config_id: u8,
    kem: u16,
    public_key: &'a [u8],
    suites: Vec<(u16, u16)>,
    max_name_length: u8,
    public_name: &'a str,
}

fn parse_config(config: &[u8]) -> Result<ParsedConfig<'_>> {
    let mut pos = 0usize;
    let version = read_u16_at(config, &mut pos).context("truncated ECHConfig version")?;
    ensure!(
        version == 0xfe0d,
        "unsupported ECHConfig version 0x{version:04x}"
    );
    let len = read_u16_at(config, &mut pos).context("truncated ECHConfig length")? as usize;
    ensure!(
        config.len() == 4 + len,
        "ECHConfig length field ({len}) does not match available data ({})",
        config.len().saturating_sub(4)
    );
    let contents = &config[4..];
    let mut p = 0usize;
    let config_id = take_at(contents, &mut p, 1).context("truncated config_id")?[0];
    let kem = read_u16_at(contents, &mut p).context("truncated kem_id")?;
    let public_key = read_vec_at(contents, &mut p).context("truncated public_key")?;
    let suites_raw = read_vec_at(contents, &mut p).context("truncated cipher_suites")?;
    ensure!(
        !suites_raw.is_empty() && suites_raw.len() % 4 == 0,
        "malformed cipher_suites list"
    );
    let suites = suites_raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| {
            (
                u16::from_be_bytes([c[0], c[1]]),
                u16::from_be_bytes([c[2], c[3]]),
            )
        })
        .collect::<Vec<_>>();
    let max_name_length = take_at(contents, &mut p, 1).context("truncated maximum_name_length")?[0];
    let public_name_raw = read_vec_u8_at(contents, &mut p).context("truncated public_name")?;
    let public_name =
        std::str::from_utf8(public_name_raw).context("ECHConfig public_name is not valid UTF-8")?;
    let extensions = read_vec_at(contents, &mut p).context("truncated extensions")?;
    let mut e = 0usize;
    while e < extensions.len() {
        let _typ = read_u16_at(extensions, &mut e).context("truncated extension type")?;
        let ext_len =
            read_u16_at(extensions, &mut e).context("truncated extension length")? as usize;
        take_at(extensions, &mut e, ext_len).context("truncated extension body")?;
    }
    ensure!(p == contents.len(), "trailing data in ECHConfig contents");
    validate_public_name(public_name).context("invalid ECHConfig public_name")?;
    Ok(ParsedConfig {
        config_id,
        kem,
        public_key,
        suites,
        max_name_length,
        public_name,
    })
}

fn suite_supported(kem: u16, kdf: u16, aead: u16) -> bool {
    ALL_SUPPORTED_SUITES.iter().any(|hpke| {
        let suite = hpke.suite();
        u16::from(suite.kem) == kem
            && u16::from(suite.sym.kdf_id) == kdf
            && u16::from(suite.sym.aead_id) == aead
    })
}

fn take_at<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).context("offset overflow")?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| anyhow!("truncated ECHConfig"))?;
    *pos = end;
    Ok(slice)
}

fn read_u16_at(data: &[u8], pos: &mut usize) -> Result<u16> {
    let bytes = take_at(data, pos, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_vec_at<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_u16_at(data, pos)? as usize;
    take_at(data, pos, len)
}

fn read_vec_u8_at<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = take_at(data, pos, 1)?[0] as usize;
    take_at(data, pos, len)
}

/// Parse a comma-separated `--aead` value as accepted by the CLI.
pub fn parse_aead_list(value: &str) -> Result<Vec<String>> {
    let value = value.trim();
    ensure!(!value.is_empty(), "at least one AEAD is required");
    let list: Vec<String> = value.split(',').map(|s| s.trim().to_string()).collect();
    ensure!(
        list.iter().all(|s| !s.is_empty()),
        "empty AEAD name in list"
    );
    Ok(list)
}

/// Path helper used by the CLI for the default output name.
pub fn default_key_path() -> PathBuf {
    PathBuf::from("ech.pem")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_load_roundtrip() {
        let generated = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            config_id: Some(255),
            max_name_length: 255,
            aeads: vec!["chacha20-poly1305".into(), "aes-128-gcm".into()],
        })
        .unwrap();
        let text = String::from_utf8(generated.key_pem.clone()).unwrap();
        assert!(text.contains("-----BEGIN ECH KEYS-----"));
        assert!(text.contains("-----BEGIN ECH CONFIGS-----"));
        let loaded = parse_keys_pem(&text).unwrap();
        assert_eq!(loaded.keys.len(), 1);
        assert!(loaded.keys[0].send_as_retry);
        assert_eq!(loaded.config_list, generated.config_list);
        // Wire fields: version, length, config_id, kem, public key, suites.
        let config = &loaded.keys[0].config;
        assert_eq!(&config[..2], &0xfe0du16.to_be_bytes());
        assert_eq!(
            usize::from(u16::from_be_bytes([config[2], config[3]])),
            config.len() - 4
        );
        assert_eq!(config[4], 255);
        assert_eq!(&config[5..7], &0x0020u16.to_be_bytes());
        let parsed = parse_config(config).unwrap();
        assert_eq!(parsed.public_name, "public.example.com");
        assert_eq!(parsed.max_name_length, 255);
        assert_eq!(parsed.suites, vec![(1, 3), (1, 1)]);
    }

    #[test]
    fn fresh_keys_differ() {
        let a = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        let b = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        assert_ne!(a.key_pem, b.key_pem);
        assert_ne!(a.config_list, b.config_list);
    }

    #[test]
    fn rejects_invalid_public_names() {
        for name in [
            "",
            "localhost",
            "127.0.0.1",
            "127.1",
            "example.123",
            "::1",
            "https://example.com",
            "example.com:443",
            "*.example.com",
            "example.com.",
            "a..com",
            "-a.com",
            "a-.com",
            "a_b.com",
            " example.com",
            "幽默老钟.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}com", "a.".repeat(127)),
        ] {
            assert!(validate_public_name(name).is_err(), "{name:?}");
        }
        assert!(validate_public_name("xn--fsqu00a.example").is_ok());
    }

    #[test]
    fn rejects_invalid_options() {
        for aeads in [
            vec![],
            vec!["unknown".to_string()],
            vec!["aes-128-gcm".into(), "aes-128-gcm".into()],
        ] {
            assert!(
                generate(&EchKeyOptions {
                    public_name: "public.example.com".into(),
                    aeads,
                    ..Default::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn default_options_use_aes128() {
        let options = EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        };
        let generated = generate(&options).unwrap();
        let loaded = parse_keys_pem(&String::from_utf8(generated.key_pem).unwrap()).unwrap();
        let parsed = parse_config(&loaded.keys[0].config).unwrap();
        assert_eq!(parsed.suites, vec![(1, 1)]);
    }

    #[test]
    fn load_errors_are_clear() {
        assert!(parse_keys_pem("not pem").is_err());
        let bad = "-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----\n";
        assert!(parse_keys_pem(bad).is_err());
    }

    #[test]
    fn pem_block_tolerates_crlf_and_wrapping() {
        let generated = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        let text = String::from_utf8(generated.key_pem)
            .unwrap()
            .replace('\n', "\r\n");
        let loaded = parse_keys_pem(&text).unwrap();
        assert_eq!(loaded.config_list, generated.config_list);
    }

    #[test]
    fn write_key_file_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ech key.pem");
        let generated = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        write_key_file(&path, &generated.key_pem, false).unwrap();
        let first = fs::read(&path).unwrap();
        assert!(write_key_file(&path, &generated.key_pem, false).is_err());
        assert_eq!(fs::read(&path).unwrap(), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        write_key_file(&path, &generated.key_pem, true).unwrap();
        let loaded = load_keys(&path).unwrap();
        assert_eq!(loaded.config_list, generated.config_list);
        assert!(
            write_key_file(
                &dir.path().join("missing/ech.pem"),
                &generated.key_pem,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn encode_keys_pem_roundtrip_and_rotation() {
        let a = parse_keys_pem(
            &String::from_utf8(
                generate(&EchKeyOptions {
                    public_name: "public.example.com".into(),
                    config_id: Some(1),
                    ..Default::default()
                })
                .unwrap()
                .key_pem,
            )
            .unwrap(),
        )
        .unwrap();
        let b = parse_keys_pem(
            &String::from_utf8(
                generate(&EchKeyOptions {
                    public_name: "public.example.com".into(),
                    config_id: Some(2),
                    ..Default::default()
                })
                .unwrap()
                .key_pem,
            )
            .unwrap(),
        )
        .unwrap();
        let mut keys = a.keys.clone();
        keys.extend(b.keys.clone());
        let pem = String::from_utf8(encode_keys_pem(&keys)).unwrap();
        let loaded = parse_keys_pem(&pem).unwrap();
        assert_eq!(loaded.keys.len(), 2);
        assert_eq!(loaded.keys[0].config, a.keys[0].config);
        assert_eq!(loaded.keys[1].config, b.keys[0].config);
        let mut expected = a.config_list[2..].to_vec();
        expected.extend_from_slice(&b.config_list[2..]);
        let mut expected_list = Vec::new();
        expected_list.extend_from_slice(&(expected.len() as u16).to_be_bytes());
        expected_list.extend_from_slice(&expected);
        assert_eq!(loaded.config_list, expected_list);
    }

    #[test]
    fn parses_retry_configs_from_error_string() {
        let generated = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        let hex: String = generated
            .config_list
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = format!(
            "the cryptographic handshake failed: error 121: server rejected ECH (retry configs: {hex})"
        );
        assert_eq!(
            ech_retry_configs_from_str(&text).as_deref(),
            Some(generated.config_list.as_slice())
        );
        assert!(ech_retry_configs_from_str("server rejected ECH").is_none());
        assert!(ech_retry_configs_from_str("server rejected ECH (retry configs: 0000)").is_none());
        assert!(ech_retry_configs_from_str("unrelated").is_none());
        let err = anyhow::anyhow!("aborted by peer: {}", text);
        assert_eq!(
            ech_retry_configs(&err).as_deref(),
            Some(generated.config_list.as_slice())
        );
    }

    #[test]
    fn generated_keys_are_usable_by_rustls_client() {
        let generated = generate(&EchKeyOptions {
            public_name: "public.example.com".into(),
            ..Default::default()
        })
        .unwrap();
        let ech = rustls::client::EchConfig::new(
            generated.config_list.as_slice().into(),
            ALL_SUPPORTED_SUITES,
        )
        .unwrap();
        let _ = ech;
    }
}
