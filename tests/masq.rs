//! Masquerade HTTP/HTTPS listeners and reverse proxy integration tests.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use hysteria_r::{
    certloader::LocalCertLoader,
    config::{Masquerade, MasqueradeProxy, ServerTls},
    masq::{self, Masq},
};
use tokio::net::TcpListener;

async fn upstream() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        seen.lock().unwrap().push(format!(
                            "{} {} host={} xfp={:?}",
                            req.method(),
                            req.uri(),
                            req.headers()
                                .get("host")
                                .and_then(|h| h.to_str().ok())
                                .unwrap_or(""),
                            req.headers()
                                .get("x-forwarded-proto")
                                .and_then(|h| h.to_str().ok())
                        ));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            b"hello from upstream",
                        ))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn self_signed() -> (tempfile::TempDir, ServerTls) {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into(), "front.example".into()])
        .unwrap();
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    let tls = ServerTls {
        cert,
        key,
        ..Default::default()
    };
    (dir, tls)
}

#[tokio::test]
async fn proxy_and_http_https_listeners() -> anyhow::Result<()> {
    let (upstream_addr, seen) = upstream().await;
    let site = Arc::new(Masq::new(Some(&Masquerade {
        kind: "proxy".into(),
        proxy: Some(MasqueradeProxy {
            url: format!("http://{upstream_addr}"),
            rewrite_host: false,
            x_forwarded: true,
            insecure: false,
        }),
        ..Default::default()
    }))?);

    let http = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http.local_addr()?;
    let https = TcpListener::bind("127.0.0.1:0").await?;
    let https_addr = https.local_addr()?;
    let (dir, tls) = self_signed();
    let loader = Arc::new(LocalCertLoader::new(&tls)?);
    let acceptor = masq::tls_acceptor(loader)?;
    let h = tokio::spawn(masq::serve_http(
        http,
        site.clone(),
        8443,
        https_addr.port(),
        false,
    ));
    let s = tokio::spawn(masq::serve_https(https, site.clone(), acceptor, 8443));

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // Use a DNS name so the TLS ClientHello carries an SNI that the
        // default `sniGuard: dns-san` can match against the certificate SANs.
        .resolve("front.example", https_addr)
        .build()?;

    let resp = client
        .get(format!("http://{http_addr}/a?x=1"))
        .header("host", "front.example")
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["alt-svc"], r#"h3=":8443"; ma=2592000"#);
    assert_eq!(resp.text().await?, "hello from upstream");

    let resp = client
        .get("https://front.example/secure")
        .header("host", "front.example")
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["alt-svc"], r#"h3=":8443"; ma=2592000"#);
    assert_eq!(resp.text().await?, "hello from upstream");

    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|s| s.contains("GET /a?x=1") && s.contains("xfp=Some(\"http\")")),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|s| s.contains("GET /secure") && s.contains("xfp=Some(\"https\")")),
            "{seen:?}"
        );
    }

    // forceHTTPS redirects to the HTTPS listener and keeps the path/query.
    let http2 = TcpListener::bind("127.0.0.1:0").await?;
    let http2_addr = http2.local_addr()?;
    let h2 = tokio::spawn(masq::serve_http(
        http2,
        site.clone(),
        8443,
        https_addr.port(),
        true,
    ));
    let resp = client
        .get(format!("http://{http2_addr}/path?q=1"))
        .header("host", "front.example")
        .send()
        .await?;
    assert_eq!(resp.status(), 301);
    assert_eq!(
        resp.headers()["location"],
        format!("https://front.example:{}/path?q=1", https_addr.port())
    );

    h.abort();
    h2.abort();
    s.abort();
    drop(dir);
    Ok(())
}
