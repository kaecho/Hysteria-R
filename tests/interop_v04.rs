//! v0.4 official Hysteria v2.14.2 interoperability coverage.
//!
//! Complements `tests/interop.rs`, `tests/interop_ech.rs`, `tests/interop_netops.rs`,
//! `tests/chrome_parrot.rs`, `tests/ech.rs`, and `tests/realm.rs` with the
//! remaining v0.4 surfaces:
//!
//! - `tls.sniGuard`: strict allow/reject and the upstream-compatible default
//!   (`dns-san`) with the official client, plus an official strict server with
//!   the Rust client.
//! - static certificate hot reload (including a transient invalid key write)
//!   observed by the official client.
//! - masquerade reverse proxy + `listenHTTP`/`listenHTTPS` (`Alt-Svc`,
//!   `X-Forwarded-*`, `forceHTTPS`) alongside an official Hysteria client.
//! - ChromeParrot disabled and default paths with TCP+UDP forwarding in both
//!   directions. The upstream client omits `max_datagram_frame_size` when
//!   ChromeParrot is disabled, so this also exercises the server-side
//!   assume-peer-datagram-support behaviour (`AssumePeerMaxDatagramFrameSize`).
//! - ACME (Pebble HTTP-01) + server ECH termination with the official ECH
//!   client and the Rust client.
//! - TUN mode with an official server in a nested network namespace, including
//!   graceful SIGTERM cleanup of the TUN interface/rules/routes.
//!
//! Every test is `#[ignore]`d and skipped unless `HYSTERIA_OFFICIAL` points at
//! a local official Hysteria v2.14.2 binary:
//!
//! ```text
//! HYSTERIA_OFFICIAL=/tmp/hysteria-official \
//!     cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
//! ```
//!
//! The TUN test additionally needs Linux user+network namespaces, `/dev/net/tun`,
//! `veth` and policy routing; the ACME+ECH test skips itself when Pebble is not
//! available (see `tests/acme.rs`). All tests create temporary certificates,
//! ephemeral ports and log files under a temporary directory and kill every
//! child process on drop.

use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, sleep, timeout},
};

const AUTH: &str = "interop-v04-secret";
const SNI_GOOD: &str = "good.example";
const SNI_BAD: &str = "bad.example";
const RELOAD_SNI: &str = "reload.example";
const ECH_INNER: &str = "inner.example.test";
const ECH_PUBLIC: &str = "public.example.test";

// ---------------------------------------------------------------------------
// Test entry points
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn sni_guard_official_client() -> Result<()> {
    let name = "sni_guard_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert_pair(dir.path(), "server", &[SNI_GOOD])?;
        let echo = start_echo().await?;

        // Explicit strict: matching SNI succeeds, mismatched SNI is rejected by
        // the server even though the client skips certificate verification.
        let (addr, mut server) = start_rust_server(
            dir.path(),
            &server_yaml(
                "127.0.0.1:0",
                &cert,
                &key,
                "  sniGuard: strict\n",
                "",
            )?,
            "sni-strict",
        )
        .await?;
        let good = dir.path().join("strict-good.yaml");
        fs::write(
            &good,
            ping_config_yaml(&addr.to_string(), SNI_GOOD, Some(&cert), false, None)?,
        )?;
        let out = run_official_ping(&official, &good, echo.tcp).await?;
        ensure!(
            out.status.success(),
            "official client with matching SNI was rejected under strict guard:\n{}",
            describe_output(&out)
        );
        let bad = dir.path().join("strict-bad.yaml");
        fs::write(
            &bad,
            ping_config_yaml(&addr.to_string(), SNI_BAD, None, true, None)?,
        )?;
        let out = run_official_ping(&official, &bad, echo.tcp).await?;
        ensure!(
            !out.status.success(),
            "official client with mismatched SNI unexpectedly succeeded under strict guard:\n{}",
            describe_output(&out)
        );
        ensure!(
            server
                .wait_log(&["sni guard rejected connection"], Duration::from_secs(5))
                .await?
                .contains("does not cover"),
            "Rust server log did not report the strict SNI guard rejection"
        );
        server.stop();

        // Default (unset): upstream treats it as dns-san and rejects the
        // mismatched SNI as well.
        let (addr, mut server) = start_rust_server(
            dir.path(),
            &server_yaml("127.0.0.1:0", &cert, &key, "", "")?,
            "sni-default",
        )
        .await?;
        let good = dir.path().join("default-good.yaml");
        fs::write(
            &good,
            ping_config_yaml(&addr.to_string(), SNI_GOOD, Some(&cert), false, None)?,
        )?;
        let out = run_official_ping(&official, &good, echo.tcp).await?;
        ensure!(
            out.status.success(),
            "official client with matching SNI failed under default guard:\n{}",
            describe_output(&out)
        );
        let bad = dir.path().join("default-bad.yaml");
        fs::write(
            &bad,
            ping_config_yaml(&addr.to_string(), SNI_BAD, None, true, None)?,
        )?;
        let out = run_official_ping(&official, &bad, echo.tcp).await?;
        ensure!(
            !out.status.success(),
            "official client with mismatched SNI unexpectedly succeeded under the default (dns-san) guard:\n{}",
            describe_output(&out)
        );
        ensure!(
            server
                .wait_log(&["sni guard rejected connection"], Duration::from_secs(5))
                .await?
                .contains("does not cover"),
            "Rust server log did not report the default SNI guard rejection"
        );
        server.stop();

        // Explicit disable: the same mismatched SNI now connects (control).
        let (addr, mut server) = start_rust_server(
            dir.path(),
            &server_yaml(
                "127.0.0.1:0",
                &cert,
                &key,
                "  sniGuard: disable\n",
                "",
            )?,
            "sni-disable",
        )
        .await?;
        let bad = dir.path().join("disable-bad.yaml");
        fs::write(
            &bad,
            ping_config_yaml(&addr.to_string(), SNI_BAD, None, true, None)?,
        )?;
        let out = run_official_ping(&official, &bad, echo.tcp).await?;
        ensure!(
            out.status.success(),
            "official client with mismatched SNI failed even with sniGuard disabled:\n{}",
            describe_output(&out)
        );
        server.stop();
        eprintln!(
            "PASS {name}: official client strict/default/disable SNI guard behaviour matches upstream"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn sni_guard_official_server_rust_client() -> Result<()> {
    let name = "sni_guard_official_server_rust_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert_pair(dir.path(), "server", &[SNI_GOOD])?;

        for (label, guard_line, expect_bad_ok) in [
            ("strict", "  sniGuard: strict\n", false),
            ("default", "", false),
            ("disable", "  sniGuard: disable\n", true),
        ] {
            let port = reserve_udp_port()?;
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            let mut yaml = format!(
                "listen: 127.0.0.1:{port}\ntls:\n  cert: {}\n  key: {}\n{guard_line}auth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n",
                yaml_quote(path_str(&cert)?),
                yaml_quote(path_str(&key)?),
                yaml_quote(AUTH),
            );
            if guard_line.is_empty() {
                yaml = yaml.replace("\n\nauth:", "\nauth:");
            }
            let cfg = dir.path().join(format!("official-{label}.yaml"));
            fs::write(&cfg, yaml)?;
            let mut server = spawn_official_server(&official, &cfg, &dir.path().join(format!("official-{label}.log")))?;
            server
                .wait_log(&["server up and running"], Duration::from_secs(15))
                .await?;

            let good = dir.path().join(format!("rust-{label}-good.yaml"));
            fs::write(
                &good,
                ping_config_yaml(&addr.to_string(), SNI_GOOD, Some(&cert), false, None)?,
            )?;
            let out = run_rust_ping(&good).await?;
            ensure!(
                out.status.success(),
                "Rust client with matching SNI failed against official server ({label}):\n{}",
                describe_output(&out)
            );
            let bad = dir.path().join(format!("rust-{label}-bad.yaml"));
            fs::write(
                &bad,
                ping_config_yaml(&addr.to_string(), SNI_BAD, None, true, None)?,
            )?;
            let out = run_rust_ping(&bad).await?;
            if expect_bad_ok {
                ensure!(
                    out.status.success(),
                    "Rust client with mismatched SNI failed against official server with guard disabled:\n{}",
                    describe_output(&out)
                );
            } else {
                ensure!(
                    !out.status.success(),
                    "Rust client with mismatched SNI unexpectedly succeeded against official server ({label}):\n{}",
                    describe_output(&out)
                );
            }
            server.stop();
        }
        eprintln!(
            "PASS {name}: official server strict/default/disable SNI guard rejects/accepts Rust client as upstream"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn static_cert_hot_reload_official_client() -> Result<()> {
    let name = "static_cert_hot_reload_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir()?;
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        let pair_a = rcgen::generate_simple_self_signed(vec![RELOAD_SNI.to_string()])?;
        fs::write(&cert_path, pair_a.cert.pem())?;
        fs::write(&key_path, pair_a.signing_key.serialize_pem())?;
        // Keep an immutable copy of the initial certificate: `cert_path` is
        // overwritten during the rotation below.
        let cert_a = dir.path().join("a.crt");
        fs::write(&cert_a, pair_a.cert.pem())?;
        let echo = start_echo().await?;

        let (addr, mut server) = start_rust_server(
            dir.path(),
            &server_yaml(
                "127.0.0.1:0",
                &cert_path,
                &key_path,
                "  sniGuard: strict\n",
                "",
            )?,
            "reload",
        )
        .await?;

        let ping_with_ca = |ca: PathBuf, tag: &'static str| {
            let dir = dir.path().to_path_buf();
            let official = official.clone();
            let echo = echo.tcp;
            async move {
                let cfg = dir.join(format!("client-{tag}.yaml"));
                fs::write(
                    &cfg,
                    ping_config_yaml(&addr.to_string(), RELOAD_SNI, Some(&ca), false, None)?,
                )?;
                run_official_ping(&official, &cfg, echo).await
            }
        };

        let out = ping_with_ca(cert_a.clone(), "a-initial").await?;
        ensure!(
            out.status.success(),
            "official client failed against the initial certificate:\n{}",
            describe_output(&out)
        );

        // Rotate to a fresh self-signed certificate with the same SAN.
        let pair_b = rcgen::generate_simple_self_signed(vec![RELOAD_SNI.to_string()])?;
        let cert_b = dir.path().join("b.crt");
        let key_b = dir.path().join("b.key");
        fs::write(&cert_b, pair_b.cert.pem())?;
        fs::write(&key_b, pair_b.signing_key.serialize_pem())?;
        sleep(Duration::from_millis(30)).await;
        fs::write(&cert_path, fs::read(&cert_b)?)?;
        fs::write(&key_path, fs::read(&key_b)?)?;

        // The loader may observe the cert before the key; retry until it has
        // reloaded both files.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut reloaded = false;
        let mut last = String::new();
        while Instant::now() < deadline {
            let out = ping_with_ca(cert_b.clone(), "b-after").await?;
            if out.status.success() {
                reloaded = true;
                break;
            }
            last = describe_output(&out);
            sleep(Duration::from_millis(150)).await;
        }
        ensure!(
            reloaded,
            "official client did not observe the rotated certificate within 10s; last attempt:\n{last}"
        );

        // The old certificate must no longer be served.
        let out = ping_with_ca(cert_a.clone(), "a-after").await?;
        ensure!(
            !out.status.success(),
            "official client still trusted the old certificate after hot reload:\n{}",
            describe_output(&out)
        );

        // A transient invalid key must not break the running server: the loader
        // keeps the previous (rotated) certificate.
        sleep(Duration::from_millis(30)).await;
        fs::write(&key_path, b"not a private key\n")?;
        sleep(Duration::from_millis(250)).await;
        let out = ping_with_ca(cert_b.clone(), "b-badkey").await?;
        ensure!(
            out.status.success(),
            "server stopped serving the previous certificate after an invalid key write:\n{}",
            describe_output(&out)
        );
        let log = server
            .wait_log(&["certificate reload failed"], Duration::from_secs(5))
            .await?;
        ensure!(
            log.contains("keeping previous certificate"),
            "server log did not report keeping the previous certificate:\n{}",
            tail(&log, 3000)
        );

        // Restoring a valid key recovers reloading.
        sleep(Duration::from_millis(30)).await;
        fs::write(&key_path, fs::read(&key_b)?)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut recovered = false;
        while Instant::now() < deadline {
            let out = ping_with_ca(cert_b.clone(), "b-restored").await?;
            if out.status.success() {
                recovered = true;
                break;
            }
            sleep(Duration::from_millis(150)).await;
        }
        ensure!(recovered, "server did not recover after restoring the key");
        server.stop();
        eprintln!(
            "PASS {name}: official client observed certificate rotation, old-cert rejection and invalid-key resilience"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn masquerade_proxy_and_http_listeners_official_client() -> Result<()> {
    let name = "masquerade_proxy_and_http_listeners_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert_pair(dir.path(), "server", &["localhost"])?;
        let echo = start_echo().await?;
        let (upstream_addr, seen) = start_upstream_http().await?;

        let http_port = reserve_tcp_port()?;
        let https_port = reserve_tcp_port()?;
        let yaml = format!(
            "listen: 127.0.0.1:0\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\nmasquerade:\n  type: proxy\n  proxy:\n    url: {}\n    rewriteHost: true\n    xForwarded: true\n  listenHTTP: 127.0.0.1:{http_port}\n  listenHTTPS: 127.0.0.1:{https_port}\n",
            yaml_quote(path_str(&cert)?),
            yaml_quote(path_str(&key)?),
            yaml_quote(AUTH),
            yaml_quote(&format!("http://{upstream_addr}")),
        );
        let (addr, mut server) =
            start_rust_server(dir.path(), &yaml, "masq-proxy").await?;

        // Hysteria QUIC and the masquerade listeners must coexist: official
        // client ping works while the HTTP(S) listeners serve the proxy.
        let client_cfg = dir.path().join("official-client.yaml");
        fs::write(
            &client_cfg,
            ping_config_yaml(&addr.to_string(), "localhost", Some(&cert), false, None)?,
        )?;
        let out = run_official_ping(&official, &client_cfg, echo.tcp).await?;
        ensure!(
            out.status.success(),
            "official client failed against Rust server with masquerade listeners:\n{}",
            describe_output(&out)
        );

        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;

        // Plain HTTP listener: reverse proxy with Host rewrite and forwarded headers.
        let resp = http
            .get(format!("http://127.0.0.1:{http_port}/hello?x=1"))
            .header("host", "front.example")
            .send()
            .await
            .context("GET through masquerade listenHTTP")?;
        ensure!(
            resp.status() == 200,
            "masquerade HTTP listener returned {}",
            resp.status()
        );
        ensure!(
            resp.headers()
                .get("alt-svc")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == format!(r#"h3=":{}"; ma=2592000"#, addr.port())),
            "masquerade HTTP listener did not advertise Alt-Svc for QUIC port {}: {:?}",
            addr.port(),
            resp.headers().get("alt-svc")
        );
        let body = resp.text().await?;
        ensure!(
            body == "hello from upstream",
            "unexpected masquerade proxy body: {body:?}"
        );

        // HTTPS listener: SNI localhost (matches the cert under the default
        // dns-san guard), Host header forwarded to the upstream.
        let resp = http
            .get(format!("https://localhost:{https_port}/secure"))
            .header("host", "front.example")
            .send()
            .await
            .context("GET through masquerade listenHTTPS")?;
        ensure!(
            resp.status() == 200,
            "masquerade HTTPS listener returned {}",
            resp.status()
        );
        ensure!(
            resp.headers()
                .get("alt-svc")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == format!(r#"h3=":{}"; ma=2592000"#, addr.port())),
            "masquerade HTTPS listener did not advertise Alt-Svc: {:?}",
            resp.headers().get("alt-svc")
        );
        ensure!(
            resp.text().await? == "hello from upstream",
            "unexpected masquerade HTTPS proxy body"
        );

        let requests = seen.lock().unwrap().clone();
        let lower: Vec<String> = requests.iter().map(|r| r.to_lowercase()).collect();
        let upstream_host = format!("host: {upstream_addr}");
        ensure!(
            lower
                .iter()
                .any(|r| r.contains("get /hello?x=1") && r.contains(&upstream_host)),
            "upstream did not observe the rewritten Host for the HTTP request: {requests:?}"
        );
        ensure!(
            lower
                .iter()
                .any(|r| r.contains("x-forwarded-proto: http")
                    && r.contains("x-forwarded-host: front.example")),
            "upstream did not observe X-Forwarded-* for the HTTP request: {requests:?}"
        );
        ensure!(
            lower.iter().any(|r| r.contains("get /secure")
                && r.contains("x-forwarded-proto: https")
                && r.contains(&upstream_host)),
            "upstream did not observe the HTTPS reverse proxy request: {requests:?}"
        );
        server.stop();

        // forceHTTPS + static string fallback on a second server.
        let http2_port = reserve_tcp_port()?;
        let https2_port = reserve_tcp_port()?;
        let yaml = format!(
            "listen: 127.0.0.1:0\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nmasquerade:\n  type: string\n  string:\n    content: \"redirect target\"\n    headers:\n      content-type: text/plain\n    statusCode: 200\n  listenHTTP: 127.0.0.1:{http2_port}\n  listenHTTPS: 127.0.0.1:{https2_port}\n  forceHTTPS: true\n",
            yaml_quote(path_str(&cert)?),
            yaml_quote(path_str(&key)?),
            yaml_quote(AUTH),
        );
        let (_addr2, mut server2) = start_rust_server(dir.path(), &yaml, "masq-force").await?;
        let resp = http
            .get(format!("http://127.0.0.1:{http2_port}/path?q=1"))
            .header("host", "front.example")
            .send()
            .await
            .context("GET through forceHTTPS listener")?;
        ensure!(
            resp.status() == 301,
            "forceHTTPS did not redirect (status {})",
            resp.status()
        );
        ensure!(
            resp.headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == format!("https://front.example:{https2_port}/path?q=1")),
            "unexpected forceHTTPS Location: {:?}",
            resp.headers().get("location")
        );
        let resp = http
            .get(format!("https://localhost:{https2_port}/path?q=1"))
            .send()
            .await
            .context("GET through forceHTTPS HTTPS listener")?;
        ensure!(
            resp.status() == 200 && resp.text().await? == "redirect target",
            "unexpected static fallback response through listenHTTPS"
        );
        server2.stop();
        eprintln!(
            "PASS {name}: official client + masquerade proxy/HTTP/HTTPS listeners (Alt-Svc, X-Forwarded, forceHTTPS)"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary"]
async fn chrome_parrot_modes_tcp_udp_forwarding() -> Result<()> {
    let name = "chrome_parrot_modes_tcp_udp_forwarding";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir()?;
        let (cert, key) = write_cert_pair(dir.path(), "server", &["localhost"])?;
        let echo = start_echo().await?;

        // Direction 1: official client -> Rust server.
        let (rust_addr, mut rust_server) = start_rust_server(
            dir.path(),
            &format!(
                "listen: 127.0.0.1:0\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n",
                yaml_quote(path_str(&cert)?),
                yaml_quote(path_str(&key)?),
                yaml_quote(AUTH),
            ),
            "chrome-rust-server",
        )
        .await?;
        for disable in [false, true] {
            let tcp_port = reserve_tcp_port()?;
            let udp_port = reserve_udp_port()?;
            let cfg = dir.path().join(format!("official-client-{disable}.yaml"));
            fs::write(
                &cfg,
                forwarding_client_yaml(
                    &rust_addr.to_string(),
                    &cert,
                    "localhost",
                    disable,
                    tcp_port,
                    udp_port,
                    echo.tcp.port(),
                    echo.udp.port(),
                )?,
            )?;
            let mut client = spawn_official_client(
                &official,
                &cfg,
                &dir.path().join(format!("official-client-{disable}.log")),
            )?;
            let log = client
                .wait_log(
                    &[
                        "connected to server",
                        "TCP forwarding listening",
                        "UDP forwarding listening",
                    ],
                    Duration::from_secs(20),
                )
                .await?;
            ensure!(
                log.contains("\"udpEnabled\": true"),
                "official client did not negotiate UDP with the Rust server (disableChromeParrot={disable}):\n{}",
                tail(&log, 3000)
            );
            tcp_roundtrip(tcp_port, 64 * 1024, 0x61)
                .await
                .with_context(|| format!("official->Rust TCP (disableChromeParrot={disable})"))?;
            udp_roundtrip(udp_port, 32, 0x62)
                .await
                .with_context(|| format!("official->Rust small UDP (disableChromeParrot={disable})"))?;
            udp_roundtrip(udp_port, 3000, 0x63)
                .await
                .with_context(|| format!("official->Rust fragmented UDP (disableChromeParrot={disable})"))?;
            client.stop();
        }
        rust_server.stop();

        // Direction 2: Rust client -> official server. The Rust client always
        // advertises datagram support, and the official server assumes peer
        // datagram support, so both modes must carry TCP and UDP.
        let server_port = reserve_udp_port()?;
        let official_addr: SocketAddr = format!("127.0.0.1:{server_port}").parse()?;
        let cfg = dir.path().join("official-server.yaml");
        fs::write(
            &cfg,
            format!(
                "listen: 127.0.0.1:{server_port}\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n",
                yaml_quote(path_str(&cert)?),
                yaml_quote(path_str(&key)?),
                yaml_quote(AUTH),
            ),
        )?;
        let mut official_server =
            spawn_official_server(&official, &cfg, &dir.path().join("official-server.log"))?;
        official_server
            .wait_log(&["server up and running"], Duration::from_secs(15))
            .await?;
        for disable in [false, true] {
            let tcp_port = reserve_tcp_port()?;
            let udp_port = reserve_udp_port()?;
            let cfg = dir.path().join(format!("rust-client-{disable}.yaml"));
            fs::write(
                &cfg,
                forwarding_client_yaml(
                    &official_addr.to_string(),
                    &cert,
                    "localhost",
                    disable,
                    tcp_port,
                    udp_port,
                    echo.tcp.port(),
                    echo.udp.port(),
                )?,
            )?;
            let mut client =
                spawn_rust_client(&cfg, &dir.path().join(format!("rust-client-{disable}.log")))?;
            client
                .wait_log(
                    &[
                        "connected to server",
                        "TCP forwarding listening",
                        "UDP forwarding listening",
                    ],
                    Duration::from_secs(20),
                )
                .await?;
            tcp_roundtrip(tcp_port, 64 * 1024, 0x71)
                .await
                .with_context(|| format!("Rust->official TCP (disableChromeParrot={disable})"))?;
            udp_roundtrip(udp_port, 32, 0x72)
                .await
                .with_context(|| format!("Rust->official small UDP (disableChromeParrot={disable})"))?;
            udp_roundtrip(udp_port, 3000, 0x73)
                .await
                .with_context(|| format!("Rust->official fragmented UDP (disableChromeParrot={disable})"))?;
            client.stop();
        }
        official_server.stop();
        eprintln!(
            "PASS {name}: ChromeParrot disabled/default TCP+UDP forwarding verified in both directions"
        );
        Ok(())
    })
    .await?
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn official_bin(test: &str) -> Result<Option<PathBuf>> {
    let Some(raw) = std::env::var_os("HYSTERIA_OFFICIAL") else {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is not set; point it at a local official Hysteria v2.14.2 binary to run interop tests"
        );
        return Ok(None);
    };
    if raw.is_empty() {
        eprintln!(
            "SKIP {test}: HYSTERIA_OFFICIAL is empty; point it at a local official Hysteria v2.14.2 binary to run interop tests"
        );
        return Ok(None);
    }
    let path = PathBuf::from(raw);
    let metadata = fs::metadata(&path).with_context(|| {
        format!(
            "HYSTERIA_OFFICIAL={} is not a readable file",
            path.display()
        )
    })?;
    ensure!(
        metadata.is_file(),
        "HYSTERIA_OFFICIAL={} is not a regular file",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "HYSTERIA_OFFICIAL={} is not executable",
            path.display()
        );
    }
    Ok(Some(path))
}

fn rust_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hysteria-r"))
}

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str().context("path is not valid UTF-8")
}

fn tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else {
        let skip = count - max_chars;
        format!("...{}", text.chars().skip(skip).collect::<String>())
    }
}

fn describe_output(out: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        tail(&String::from_utf8_lossy(&out.stdout), 3000),
        tail(&String::from_utf8_lossy(&out.stderr), 3000)
    )
}

fn write_cert_pair(dir: &Path, prefix: &str, hosts: &[&str]) -> Result<(PathBuf, PathBuf)> {
    let pair = rcgen::generate_simple_self_signed(
        hosts.iter().map(|h| (*h).to_string()).collect::<Vec<_>>(),
    )?;
    let cert = dir.join(format!("{prefix}.crt"));
    let key = dir.join(format!("{prefix}.key"));
    fs::write(&cert, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    Ok((cert, key))
}

/// Server YAML with `tls.cert`/`tls.key` and optional extra TLS lines and
/// top-level sections. `tls_extra` must already be indented by two spaces.
fn server_yaml(
    listen: &str,
    cert: &Path,
    key: &Path,
    tls_extra: &str,
    extra: &str,
) -> Result<String> {
    Ok(format!(
        "listen: {listen}\ntls:\n  cert: {}\n  key: {}\n{tls_extra}auth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n{extra}",
        yaml_quote(path_str(cert)?),
        yaml_quote(path_str(key)?),
        yaml_quote(AUTH),
    ))
}

fn ping_config_yaml(
    server: &str,
    sni: &str,
    ca: Option<&Path>,
    insecure: bool,
    ech: Option<&str>,
) -> Result<String> {
    let mut yaml = format!(
        "server: {server}\nauth: {}\ntls:\n  sni: {}\n",
        yaml_quote(AUTH),
        yaml_quote(sni)
    );
    if let Some(ca) = ca {
        yaml.push_str(&format!("  ca: {}\n", yaml_quote(path_str(ca)?)));
    }
    if insecure {
        yaml.push_str("  insecure: true\n");
    }
    if let Some(ech) = ech {
        yaml.push_str(&format!("  ech: {}\n", yaml_quote(ech)));
    }
    Ok(yaml)
}

#[allow(clippy::too_many_arguments)]
fn forwarding_client_yaml(
    server: &str,
    cert: &Path,
    sni: &str,
    disable_chrome_parrot: bool,
    tcp_port: u16,
    udp_port: u16,
    echo_tcp_port: u16,
    echo_udp_port: u16,
) -> Result<String> {
    Ok(format!(
        "server: {server}\nauth: {}\ntls:\n  sni: {}\n  ca: {}\nquic:\n  disableChromeParrot: {disable_chrome_parrot}\ntcpForwarding:\n  - listen: 127.0.0.1:{tcp_port}\n    remote: 127.0.0.1:{echo_tcp_port}\nudpForwarding:\n  - listen: 127.0.0.1:{udp_port}\n    remote: 127.0.0.1:{echo_udp_port}\n    timeout: 60s\n",
        yaml_quote(AUTH),
        yaml_quote(sni),
        yaml_quote(path_str(cert)?),
    ))
}

fn reserve_tcp_port() -> Result<u16> {
    let listener = StdTcpListener::bind("127.0.0.1:0").context("reserving TCP port")?;
    Ok(listener.local_addr()?.port())
}

fn reserve_udp_port() -> Result<u16> {
    let socket = StdUdpSocket::bind("127.0.0.1:0").context("reserving UDP port")?;
    Ok(socket.local_addr()?.port())
}

// ---------------------------------------------------------------------------
// Process management
// ---------------------------------------------------------------------------

struct Proc {
    name: String,
    log: PathBuf,
    child: Option<Child>,
}

impl Proc {
    fn spawn(
        name: &str,
        log: &Path,
        program: &Path,
        args: &[String],
        envs: &[(&str, &str)],
    ) -> Result<Self> {
        let file = fs::File::create(log)
            .with_context(|| format!("creating {name} log {}", log.display()))?;
        let stderr = file
            .try_clone()
            .with_context(|| format!("cloning {name} log handle"))?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(stderr));
        for (key, value) in envs {
            command.env(key, value);
        }
        let child = command
            .spawn()
            .with_context(|| format!("spawning {name}: {}", program.display()))?;
        Ok(Self {
            name: name.to_string(),
            log: log.to_path_buf(),
            child: Some(child),
        })
    }

    fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    async fn wait_log(&mut self, needles: &[&str], wait: Duration) -> Result<String> {
        let deadline = Instant::now() + wait;
        loop {
            let text = self.log_text();
            if needles.iter().all(|needle| text.contains(needle)) {
                return Ok(text);
            }
            let exited = match self.child.as_mut() {
                Some(child) => child.try_wait().context("polling child process")?.is_some(),
                None => true,
            };
            if exited {
                bail!(
                    "{} exited before its log contained {needles:?}:\n{}",
                    self.name,
                    tail(&text, 6000)
                );
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out after {wait:?} waiting for {needles:?} in {} log:\n{}",
                    self.name,
                    tail(&text, 6000)
                );
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Ask the process to exit gracefully (SIGTERM on Unix) so drop-based
    /// cleanup such as TUN route removal runs.
    async fn terminate(&mut self, wait: Duration) -> Result<()> {
        let Some(pid) = self.pid() else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(unix))]
        {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
            }
        }
        let deadline = Instant::now() + wait;
        loop {
            let exited = match self.child.as_mut() {
                Some(child) => child.try_wait().context("polling child process")?.is_some(),
                None => true,
            };
            if exited {
                self.child = None;
                return Ok(());
            }
            if Instant::now() >= deadline {
                self.stop();
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawn the Rust server binary and wait for `server up and running` with its
/// bound `listen` address.
async fn start_rust_server(dir: &Path, yaml: &str, tag: &str) -> Result<(SocketAddr, Proc)> {
    let cfg = dir.join(format!("rust-server-{tag}.yaml"));
    fs::write(&cfg, yaml)?;
    let log = dir.join(format!("rust-server-{tag}.log"));
    let rust = rust_bin();
    let mut proc = Proc::spawn(
        "rust-server",
        &log,
        &rust,
        &[
            "--disable-update-check".into(),
            "server".into(),
            "-c".into(),
            path_str(&cfg)?.into(),
        ],
        &[],
    )?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = proc.log_text();
        if let Some(addr) = text.lines().find_map(|line| {
            // Match the exact lifecycle message: "masquerade HTTP server up
            // and running" also contains the substring.
            let mut parts = line.splitn(4, '\t');
            let _time = parts.next()?;
            let _level = parts.next()?;
            if parts.next()? != "server up and running" {
                return None;
            }
            let fields = parts.next()?;
            let value: serde_json::Value = serde_json::from_str(fields).ok()?;
            value.get("listen")?.as_str()?.parse::<SocketAddr>().ok()
        }) {
            return Ok((addr, proc));
        }
        let exited = match proc.child.as_mut() {
            Some(child) => child.try_wait().context("polling rust server")?.is_some(),
            None => true,
        };
        if exited {
            bail!(
                "Rust server exited before becoming ready:\n{}",
                tail(&text, 6000)
            );
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for Rust server up and running:\n{}",
                tail(&text, 6000)
            );
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn spawn_official_server(official: &Path, config: &Path, log: &Path) -> Result<Proc> {
    Proc::spawn(
        "official-server",
        log,
        official,
        &[
            "server".into(),
            "-c".into(),
            path_str(config)?.into(),
            "--disable-update-check".into(),
        ],
        &[],
    )
}

fn spawn_official_client(official: &Path, config: &Path, log: &Path) -> Result<Proc> {
    Proc::spawn(
        "official-client",
        log,
        official,
        &[
            "client".into(),
            "-c".into(),
            path_str(config)?.into(),
            "--disable-update-check".into(),
        ],
        &[],
    )
}

fn spawn_rust_client(config: &Path, log: &Path) -> Result<Proc> {
    let rust = rust_bin();
    Proc::spawn(
        "rust-client",
        log,
        &rust,
        &[
            "--disable-update-check".into(),
            "client".into(),
            "-c".into(),
            path_str(config)?.into(),
        ],
        &[],
    )
}

async fn run_capture(program: &Path, args: &[String], wait: Duration) -> Result<Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    match timeout(wait, command.output()).await {
        Ok(output) => {
            output.with_context(|| format!("running {} {}", program.display(), args.join(" ")))
        }
        Err(_) => bail!(
            "command timed out after {wait:?}: {} {}",
            program.display(),
            args.join(" ")
        ),
    }
}

async fn run_official_ping(official: &Path, config: &Path, target: SocketAddr) -> Result<Output> {
    run_capture(
        official,
        &[
            "ping".into(),
            "-c".into(),
            path_str(config)?.into(),
            target.to_string(),
            "--disable-update-check".into(),
        ],
        Duration::from_secs(20),
    )
    .await
    .context("running official ping")
}

async fn run_rust_ping(config: &Path) -> Result<Output> {
    let rust = rust_bin();
    run_capture(
        &rust,
        &["ping".into(), "-c".into(), path_str(config)?.into()],
        Duration::from_secs(20),
    )
    .await
    .context("running hysteria-r ping")
}

// ---------------------------------------------------------------------------
// Echo servers and traffic probes
// ---------------------------------------------------------------------------

struct Echo {
    tcp: SocketAddr,
    udp: SocketAddr,
}

async fn start_echo() -> Result<Echo> {
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding TCP echo listener")?;
    let tcp_addr = tcp.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = tcp.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("binding UDP echo listener")?;
    let udp_addr = udp.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                break;
            };
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    Ok(Echo {
        tcp: tcp_addr,
        udp: udp_addr,
    })
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = u32::from(seed)
        .wrapping_mul(0x9E37_79B9)
        .wrapping_add(0x1234_5678);
    for byte in &mut out {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    out
}

async fn tcp_roundtrip(port: u16, len: usize, seed: u8) -> Result<()> {
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = timeout(Duration::from_secs(8), TcpStream::connect(target))
        .await
        .context("TCP connect timed out")?
        .context("TCP connect failed")?;
    let data = payload(len, seed);
    timeout(Duration::from_secs(8), stream.write_all(&data))
        .await
        .context("TCP write timed out")?
        .context("TCP write failed")?;
    let mut received = vec![0u8; data.len()];
    timeout(Duration::from_secs(8), stream.read_exact(&mut received))
        .await
        .context("TCP read timed out")?
        .context("TCP read failed")?;
    ensure!(
        received == data,
        "TCP echo payload mismatch on port {port} ({len} bytes)"
    );
    let _ = stream.shutdown().await;
    Ok(())
}

async fn udp_roundtrip(port: u16, len: usize, seed: u8) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("binding UDP probe socket")?;
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let data = payload(len, seed);
    socket
        .send_to(&data, target)
        .await
        .context("UDP send failed")?;
    let mut buf = vec![0u8; 65536];
    let (n, _) = timeout(Duration::from_secs(8), socket.recv_from(&mut buf))
        .await
        .context("UDP echo timed out")?
        .context("UDP receive failed")?;
    ensure!(
        n == data.len() && buf[..n] == data[..],
        "UDP echo payload mismatch on port {port} (sent {} bytes, received {n})",
        data.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal upstream HTTP server used by the masquerade reverse-proxy test.
// ---------------------------------------------------------------------------

async fn start_upstream_http() -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 || buf.len() > 64 * 1024 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                seen.lock().unwrap().push(text.clone());
                let body = "hello from upstream";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok((addr, seen))
}

// ---------------------------------------------------------------------------
// ACME (Pebble) + server ECH termination, observed by the official ECH client.
// ---------------------------------------------------------------------------

fn free_ports() -> [u16; 4] {
    let listeners: Vec<StdTcpListener> = (0..4)
        .map(|_| StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port"))
        .collect();
    let mut ports = [0u16; 4];
    for (index, listener) in listeners.iter().enumerate() {
        ports[index] = listener.local_addr().expect("local addr").port();
    }
    ports
}

fn pebble_available() -> Option<(PathBuf, PathBuf)> {
    let bin = match std::env::var_os("PEBBLE_BIN") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from("/tmp/gobin/pebble"),
    };
    if !bin.is_file() {
        return None;
    }
    let test_dir = match std::env::var_os("PEBBLE_TEST_DIR") {
        Some(path) => PathBuf::from(path),
        None => find_pebble_test_dir()?,
    };
    test_dir.is_dir().then_some((bin, test_dir))
}

fn find_pebble_test_dir() -> Option<PathBuf> {
    let gopath = Command::new("go")
        .args(["env", "GOPATH"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|path| PathBuf::from(path.trim()))
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join("go")))?;
    let module_root = gopath.join("pkg/mod/github.com/letsencrypt/pebble");
    let mut found = None;
    for entry in fs::read_dir(module_root).ok()?.flatten() {
        if entry.file_name().to_string_lossy().starts_with("v2@") {
            let test = entry.path().join("test");
            if test.is_dir() {
                found = Some(test);
            }
        }
    }
    found
}

struct Pebble {
    child: Child,
    dir: tempfile::TempDir,
    listen_port: u16,
    mgmt_port: u16,
    http_port: u16,
    minica: PathBuf,
    root_cert: PathBuf,
    log: PathBuf,
}

impl Pebble {
    async fn start(bin: &Path, test_dir: &Path) -> Result<Self> {
        let mut last = None;
        for _ in 0..3 {
            match Self::try_start(bin, test_dir).await {
                Ok(pebble) => return Ok(pebble),
                Err(error) => {
                    last = Some(error);
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("pebble failed to start")))
    }

    async fn try_start(bin: &Path, test_dir: &Path) -> Result<Self> {
        let test_dir = fs::canonicalize(test_dir)?;
        let dir = tempfile::tempdir()?;
        let [listen_port, mgmt_port, http_port, tls_port] = free_ports();
        let config = serde_json::json!({
            "pebble": {
                "listenAddress": format!("127.0.0.1:{listen_port}"),
                "managementListenAddress": format!("127.0.0.1:{mgmt_port}"),
                "certificate": test_dir.join("certs/localhost/cert.pem"),
                "privateKey": test_dir.join("certs/localhost/key.pem"),
                "httpPort": http_port,
                "tlsPort": tls_port,
                "ocspResponderURL": "",
                "externalAccountBindingRequired": false,
                "domainBlocklist": [],
                "retryAfter": { "authz": 1, "order": 1 },
                "keyAlgorithm": "ecdsa"
            }
        });
        let config_path = dir.path().join("pebble.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        let log = dir.path().join("pebble.log");
        let log_file = fs::File::create(&log)?;
        let log_err = log_file.try_clone()?;
        let child = Command::new(bin)
            .arg("-config")
            .arg(&config_path)
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .env("PEBBLE_VA_ALWAYS_VALID", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .with_context(|| format!("starting pebble at {}", bin.display()))?;
        let mut pebble = Self {
            child,
            dir,
            listen_port,
            mgmt_port,
            http_port,
            minica: test_dir.join("certs/pebble.minica.pem"),
            root_cert: PathBuf::new(),
            log,
        };
        pebble.root_cert = pebble.dir.path().join("root.pem");
        pebble.wait_ready().await?;
        pebble.fetch_root().await?;
        Ok(pebble)
    }

    fn directory_url(&self) -> String {
        format!("https://127.0.0.1:{}/dir", self.listen_port)
    }

    fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn wait_ready(&mut self) -> Result<()> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(2))
            .build()?;
        let url = self.directory_url();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut last_error;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                bail!("pebble exited early with {status}:\n{}", self.log_text());
            }
            match client
                .get(&url)
                .header("User-Agent", "hysteria-r-acme-test")
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => {
                    let status = response.status();
                    let body = response.text().await.unwrap_or_default();
                    last_error = format!("HTTP {status}: {body}");
                }
                Err(error) => last_error = error.to_string(),
            }
            if Instant::now() >= deadline {
                bail!(
                    "pebble did not become ready at {url} ({last_error}):\n{}",
                    self.log_text()
                );
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn fetch_root(&self) -> Result<()> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(5))
            .build()?;
        let url = format!("https://127.0.0.1:{}/roots/0", self.mgmt_port);
        let response = client
            .get(&url)
            .header("User-Agent", "hysteria-r-acme-test")
            .send()
            .await
            .with_context(|| format!("fetching {url}"))?;
        ensure!(
            response.status().is_success(),
            "pebble root endpoint returned {}",
            response.status()
        );
        let pem = response.text().await?;
        ensure!(
            pem.contains("BEGIN CERTIFICATE"),
            "pebble root endpoint did not return a PEM certificate"
        );
        fs::write(&self.root_cert, pem)?;
        Ok(())
    }
}

impl Drop for Pebble {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA_OFFICIAL pointing at the official Hysteria v2.14.2 binary and Pebble"]
async fn acme_ech_official_client() -> Result<()> {
    let name = "acme_ech_official_client";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    let Some((pebble_bin, pebble_test_dir)) = pebble_available() else {
        eprintln!(
            "SKIP {name}: Pebble binary/test assets not found (set PEBBLE_BIN/PEBBLE_TEST_DIR or install /tmp/gobin/pebble)"
        );
        return Ok(());
    };
    ensure!(
        pebble_test_dir.join("certs/pebble.minica.pem").is_file(),
        "Pebble test assets lack certs/pebble.minica.pem: {}",
        pebble_test_dir.display()
    );
    timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir()?;
        let pebble = Pebble::start(&pebble_bin, &pebble_test_dir).await?;
        let echo = start_echo().await?;

        // Generate ECH keys with the Rust implementation (official `ech` key
        // compatibility is covered by tests/ech.rs).
        let generated = hysteria_r::ech::generate(&hysteria_r::ech::EchKeyOptions {
            public_name: ECH_PUBLIC.to_string(),
            config_id: Some(7),
            max_name_length: 64,
            aeads: vec!["aes-128-gcm".to_string()],
        })?;
        let key_path = dir.path().join("ech.pem");
        hysteria_r::ech::write_key_file(&key_path, &generated.key_pem, true)?;
        let ech_list = hysteria_r::ech::config_list_base64(&generated.config_list);

        let cache = dir.path().join("acme-cache");
        let yaml = format!(
            "listen: 127.0.0.1:0\nauth:\n  type: password\n  password: {}\nacme:\n  domains:\n    - {}\n    - {}\n  email: admin@example.test\n  ca: {}\n  dir: {}\n  type: http\n  listenHost: 127.0.0.1\n  http:\n    altPort: {}\n  caFile: {}\nech:\n  keyPath: {}\n",
            yaml_quote(AUTH),
            yaml_quote(ECH_INNER),
            yaml_quote(ECH_PUBLIC),
            yaml_quote(&pebble.directory_url()),
            yaml_quote(path_str(&cache)?),
            pebble.http_port,
            yaml_quote(path_str(&pebble.minica)?),
            yaml_quote(path_str(&key_path)?),
        );
        let (addr, mut server) = start_rust_server(dir.path(), &yaml, "acme-ech").await?;
        let log = server
            .wait_log(&["ECH enabled", &ech_list], Duration::from_secs(5))
            .await?;
        ensure!(
            log.contains("ECH enabled"),
            "Rust ACME+ECH server did not report ECH enabled:\n{}",
            tail(&log, 3000)
        );
        let pebble_log = pebble.log_text();
        ensure!(
            pebble_log.contains("Issued certificate"),
            "Pebble did not issue the ACME certificate:\n{}",
            tail(&pebble_log, 3000)
        );

        // The ACME certificate only covers ECH_INNER/ECH_PUBLIC and is signed
        // by Pebble's root CA; the official client uses ECH and verifies the
        // certificate against that root. Success proves ACME issuance,
        // certificate deployment and ECH termination all work together.
        let client_cfg = dir.path().join("official-client.yaml");
        fs::write(
            &client_cfg,
            ping_config_yaml(
                &addr.to_string(),
                ECH_INNER,
                Some(&pebble.root_cert),
                false,
                Some(&ech_list),
            )?,
        )?;
        let out = run_official_ping(&official, &client_cfg, echo.tcp).await?;
        ensure!(
            out.status.success(),
            "official ECH client failed against the ACME+ECH Rust server:\n{}",
            describe_output(&out)
        );

        // Rust client with the same profile also succeeds.
        let rust_cfg = dir.path().join("rust-client.yaml");
        fs::write(
            &rust_cfg,
            ping_config_yaml(
                &addr.to_string(),
                ECH_INNER,
                Some(&pebble.root_cert),
                false,
                Some(&ech_list),
            )?,
        )?;
        let out = run_rust_ping(&rust_cfg).await?;
        ensure!(
            out.status.success(),
            "Rust ECH client failed against the ACME+ECH Rust server:\n{}",
            describe_output(&out)
        );

        server.stop();
        drop(pebble);
        eprintln!(
            "PASS {name}: Pebble ACME cert + server ECH termination accepted by official ECH client and Rust client"
        );
        Ok(())
    })
    .await?
}

// ---------------------------------------------------------------------------
// TUN client with an official server in a nested network namespace.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const TUN_NAME: &str = "hytun0";
#[cfg(target_os = "linux")]
const TUN_SERVER_V4: &str = "10.0.0.1";
#[cfg(target_os = "linux")]
const TUN_CLIENT_V4: &str = "10.0.0.2";
#[cfg(target_os = "linux")]
const TUN_TARGET_V4: &str = "198.51.100.10";
#[cfg(target_os = "linux")]
const TUN_TARGET_PORT: u16 = 18080;
#[cfg(target_os = "linux")]
const TUN_SERVER_PORT: u16 = 24443;
#[cfg(target_os = "linux")]
const TUN_HELPER_ENV: &str = "HYSTERIA_V04_TUN_HELPER";
#[cfg(target_os = "linux")]
const TUN_NETNS_ENV: &str = "HYSTERIA_V04_TUN_NETNS";

/// Internal helper executed inside the server network namespace: starts TCP
/// and UDP echo listeners on the target address and waits to be killed.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "helper executed inside the server network namespace"]
fn v04_tun_echo_helper() -> Result<()> {
    if std::env::var_os(TUN_HELPER_ENV).is_none() {
        eprintln!("SKIP v04_tun_echo_helper: internal helper, set {TUN_HELPER_ENV}=1");
        return Ok(());
    }
    use std::io::{Read, Write};
    let tcp = StdTcpListener::bind((TUN_TARGET_V4, TUN_TARGET_PORT))
        .context("binding TCP echo helper on target address")?;
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let udp = StdUdpSocket::bind((TUN_TARGET_V4, TUN_TARGET_PORT))
        .context("binding UDP echo helper on target address")?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok((n, peer)) = udp.recv_from(&mut buf) {
            let _ = udp.send_to(&buf[..n], peer);
        }
    });
    println!("echo ready");
    let _ = std::io::stdout().flush();
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires HYSTERIA_OFFICIAL and Linux user+network namespaces (`unshare -Urn`) with /dev/net/tun"]
async fn tun_official_server() -> Result<()> {
    let name = "tun_official_server";
    let Some(official) = official_bin(name)? else {
        return Ok(());
    };
    if std::env::var_os(TUN_NETNS_ENV).is_none() {
        if !tun_netns_available() {
            eprintln!(
                "SKIP {name}: unprivileged user/network namespaces, /dev/net/tun, veth or policy routing unavailable"
            );
            return Ok(());
        }
        let exe = std::env::current_exe().context("locating the interop_v04 test binary")?;
        let output = Command::new("unshare")
            .args(["-Urn", "--"])
            .arg(&exe)
            .args([
                "--exact",
                name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(TUN_NETNS_ENV, "1")
            .env("HYSTERIA_OFFICIAL", &official)
            .output()
            .context("re-executing the TUN interop test inside unshare -Urn")?;
        print!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            output.status.success(),
            "TUN interop test `{name}` failed inside the network namespace ({})",
            output.status
        );
        return Ok(());
    }
    timeout(Duration::from_secs(120), tun_official_case(&official)).await??;
    Ok(())
}

#[cfg(target_os = "linux")]
fn tun_netns_available() -> bool {
    use std::sync::OnceLock;
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if !Path::new("/dev/net/tun").exists() {
            return false;
        }
        let tools = ["unshare", "nsenter", "ip", "sh"].iter().all(|program| {
            Command::new(program)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
        });
        if !tools {
            return false;
        }
        let script = "ip link set lo up \
            && unshare -n true \
            && ip link add v0 type veth peer name v1 \
            && ip link del v0 \
            && ip tuntap add dev tunprobe mode tun \
            && ip link set dev tunprobe mtu 1500 up \
            && ip link del tunprobe \
            && ip rule add priority 9001 lookup 2022 \
            && ip rule del priority 9001";
        Command::new("unshare")
            .args(["-Urn", "--", "sh", "-c", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

#[cfg(target_os = "linux")]
fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {program} {}", args.join(" ")))?;
    ensure!(
        output.status.success(),
        "`{program} {}` failed ({}): {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn run_nsenter(pid: &str, args: &[&str]) -> Result<String> {
    let mut full = vec!["-t", pid, "-n", "--"];
    full.extend_from_slice(args);
    run_command("nsenter", &full)
}

#[cfg(target_os = "linux")]
struct ServerNetns {
    child: Child,
    pid: String,
    veth: bool,
}

#[cfg(target_os = "linux")]
impl ServerNetns {
    fn start() -> Result<Self> {
        let child = Command::new("unshare")
            .args(["-n", "sleep", "300"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("starting server network namespace")?;
        let pid = child.id().to_string();
        Ok(Self {
            child,
            pid,
            veth: false,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for ServerNetns {
    fn drop(&mut self) {
        if self.veth {
            let _ = Command::new("ip")
                .args(["link", "del", "veth0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
async fn wait_tun_ready() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let link = run_command("ip", &["link", "show", "dev", TUN_NAME]).unwrap_or_default();
        let rules = run_command("ip", &["-4", "rule", "show"]).unwrap_or_default();
        let routes =
            run_command("ip", &["-4", "route", "show", "table", "2022"]).unwrap_or_default();
        if link.contains("UP") && rules.contains("9001:") && !routes.trim().is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("TUN did not become ready\nlink: {link}\nrules: {rules}\nroutes: {routes}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(target_os = "linux")]
async fn wait_tun_cleanup() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rules4 = run_command("ip", &["-4", "rule", "show"]).unwrap_or_default();
        let rules6 = run_command("ip", &["-6", "rule", "show"]).unwrap_or_default();
        let routes4 =
            run_command("ip", &["-4", "route", "show", "table", "2022"]).unwrap_or_default();
        let routes6 =
            run_command("ip", &["-6", "route", "show", "table", "2022"]).unwrap_or_default();
        let link_gone = run_command("ip", &["link", "show", "dev", TUN_NAME]).is_err();
        let rules_gone = !rules4.contains("9000:")
            && !rules4.contains("9001:")
            && !rules6.contains("9000:")
            && !rules6.contains("9001:");
        let routes_gone = routes4.trim().is_empty() && routes6.trim().is_empty();
        if link_gone && rules_gone && routes_gone {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "TUN cleanup incomplete: link_gone={link_gone} rules_gone={rules_gone} routes_gone={routes_gone}\nrules4: {rules4}\nrules6: {rules6}\nroutes4: {routes4}\nroutes6: {routes6}"
            );
        }
        sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(target_os = "linux")]
async fn tun_tcp_echo(target: SocketAddr, payload: &[u8]) -> Result<SocketAddr> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(target))
        .await
        .context("TCP connect through TUN timed out")?
        .context("TCP connect through TUN failed")?;
    let local = stream.local_addr()?;
    timeout(Duration::from_secs(10), stream.write_all(payload))
        .await
        .context("TCP write through TUN timed out")?
        .context("TCP write through TUN failed")?;
    let mut received = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut received))
        .await
        .context("TCP read through TUN timed out")?
        .context("TCP read through TUN failed")?;
    ensure!(
        received == payload,
        "TCP echo payload mismatch through TUN ({} bytes)",
        payload.len()
    );
    Ok(local)
}

#[cfg(target_os = "linux")]
async fn tun_official_case(official: &Path) -> Result<()> {
    run_command("ip", &["link", "set", "lo", "up"])?;
    let dir = tempfile::tempdir()?;
    let (cert, key) = write_cert_pair(dir.path(), "server", &["localhost"])?;

    // Server netns with veth0/veth1 (10.0.0.2 <-> 10.0.0.1) and the echo target
    // addresses on loopback so the official server can dial them.
    let mut netns = ServerNetns::start()?;
    let pid = netns.pid.clone();
    run_command(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
        ],
    )?;
    netns.veth = true;
    run_command(
        "ip",
        &[
            "addr",
            "add",
            &format!("{TUN_CLIENT_V4}/24"),
            "dev",
            "veth0",
        ],
    )?;
    run_command("ip", &["link", "set", "veth0", "up"])?;
    run_command("ip", &["link", "set", "veth1", "netns", &pid])?;
    let script = format!(
        "ip link set lo up && ip link set veth1 up && ip addr add {TUN_SERVER_V4}/24 dev veth1 && ip addr add {TUN_TARGET_V4}/32 dev lo"
    );
    run_nsenter(&pid, &["sh", "-c", &script])?;

    // Echo helper inside the server netns.
    let exe = std::env::current_exe()?;
    let helper_log = dir.path().join("echo-helper.log");
    let mut helper = Proc::spawn(
        "tun-echo-helper",
        &helper_log,
        Path::new("nsenter"),
        &[
            "-t".into(),
            pid.clone(),
            "-n".into(),
            "--".into(),
            path_str(&exe)?.into(),
            "--ignored".into(),
            "--exact".into(),
            "v04_tun_echo_helper".into(),
            "--nocapture".into(),
        ],
        &[(TUN_HELPER_ENV, "1")],
    )?;
    helper
        .wait_log(&["echo ready"], Duration::from_secs(10))
        .await
        .context("echo helper did not start inside the server netns")?;

    // Official Hysteria server inside the server netns.
    let server_cfg = dir.path().join("official-server.yaml");
    fs::write(
        &server_cfg,
        format!(
            "listen: {TUN_SERVER_V4}:{TUN_SERVER_PORT}\ntls:\n  cert: {}\n  key: {}\nauth:\n  type: password\n  password: {}\nspeedTest: true\nudpIdleTimeout: 60s\n",
            yaml_quote(path_str(&cert)?),
            yaml_quote(path_str(&key)?),
            yaml_quote(AUTH),
        ),
    )?;
    let server_log = dir.path().join("official-server.log");
    let mut server = Proc::spawn(
        "tun-official-server",
        &server_log,
        Path::new("nsenter"),
        &[
            "-t".into(),
            pid.clone(),
            "-n".into(),
            "--".into(),
            path_str(official)?.into(),
            "server".into(),
            "-c".into(),
            path_str(&server_cfg)?.into(),
            "--disable-update-check".into(),
        ],
        &[],
    )?;
    server
        .wait_log(&["server up and running"], Duration::from_secs(15))
        .await
        .context("official server did not start inside the server netns")?;

    // Rust TUN client in the outer netns; the route only covers the target
    // subnet so the server (10.0.0.1) is reached over veth0, not through TUN.
    let client_cfg = dir.path().join("client.yaml");
    fs::write(
        &client_cfg,
        format!(
            "server: {TUN_SERVER_V4}:{TUN_SERVER_PORT}\nauth: {}\ntls:\n  sni: localhost\n  ca: {}\ntun:\n  name: {TUN_NAME}\n  mtu: 1400\n  timeout: 5s\n  route:\n    ipv4:\n      - 198.51.100.0/24\n",
            yaml_quote(AUTH),
            yaml_quote(path_str(&cert)?),
        ),
    )?;
    let client_log = dir.path().join("rust-client.log");
    let mut client = spawn_rust_client(&client_cfg, &client_log)?;
    client
        .wait_log(
            &["TUN listening", "\"interface\": \"hytun0\""],
            Duration::from_secs(20),
        )
        .await
        .context("Rust TUN client did not become ready")?;
    wait_tun_ready().await?;

    // TCP through TUN -> Rust client -> official server -> echo helper.
    let payload: Vec<u8> = (0..(64 * 1024 + 17))
        .map(|index| (index % 251) as u8)
        .collect();
    let target: SocketAddr = format!("{TUN_TARGET_V4}:{TUN_TARGET_PORT}").parse()?;
    let local = tun_tcp_echo(target, &payload).await?;
    ensure!(
        local.ip().to_string() == "100.100.100.101",
        "unexpected TUN source address {local}"
    );

    // UDP through TUN.
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    udp.send_to(b"tun-official-udp", target).await?;
    let mut buf = [0u8; 64];
    let (n, from) = timeout(Duration::from_secs(8), udp.recv_from(&mut buf))
        .await
        .context("UDP through TUN timed out")?
        .context("UDP receive through TUN failed")?;
    ensure!(
        from == target && &buf[..n] == b"tun-official-udp",
        "unexpected UDP reply through TUN from {from}"
    );

    ensure!(
        client.is_running(),
        "Rust TUN client exited before cleanup:\n{}",
        tail(&client.log_text(), 3000)
    );
    ensure!(
        server.is_running(),
        "official server exited before cleanup:\n{}",
        tail(&server.log_text(), 3000)
    );

    // SIGTERM must run the graceful cleanup path (interface, rules, routes).
    client.terminate(Duration::from_secs(10)).await?;
    wait_tun_cleanup().await?;

    server.stop();
    helper.stop();
    drop(netns);
    eprintln!(
        "PASS tun_official_server: TUN TCP+UDP through official server; TUN cleanup verified after SIGTERM"
    );
    Ok(())
}
