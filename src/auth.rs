use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use http::{HeaderValue, Request, Response};
use http_body_util::BodyExt;
use quinn::Connection;
use subtle::ConstantTimeEq;

use crate::{
    bandwidth::{Bandwidth, Pacer, bounded},
    masq::{Body as MasqBody, Context as MasqContext},
    wire::padding,
};

const AUTH: &str = "hysteria-auth";
const RX: &str = "hysteria-cc-rx";
const UDP: &str = "hysteria-udp";
const PAD: &str = "hysteria-padding";
const OK: u16 = 233;

type ClientDriver = h3::client::Connection<h3_quinn::Connection, Bytes>;
type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

pub async fn login(
    conn: &Connection,
    mut secret: HeaderValue,
    udp: bool,
    bw: Bandwidth,
) -> Result<(ClientDriver, Sender, bool, Pacer, u64)> {
    let (driver, mut sender) = h3::client::builder()
        .max_field_section_size(16384)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    secret.set_sensitive(true);
    let request = Request::post("https://hysteria/auth")
        .header(AUTH, secret)
        .header(RX, bw.down)
        .header(PAD, padding(256..2048))
        .body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    let response = stream.recv_response().await?;
    if response.status().as_u16() != OK {
        conn.close(0x101u32.into(), b"");
        bail!(
            "authentication failed (HTTP {})",
            response.status().as_u16()
        );
    }
    let headers = response.headers();
    let enabled =
        headers.get(UDP).is_some_and(|h| h == "true") && conn.max_datagram_size().is_some();
    ensure!(!udp || enabled, "UDP requested but unavailable");
    let rate = match headers.get(RX).map(|h| h.to_str()).transpose()? {
        Some("auto") => 0,
        Some(limit) => bounded(bw.up, limit.parse().context("invalid server rate")?),
        None => bw.up,
    };
    Ok((driver, sender, enabled, Pacer::activate(conn, rate)?, rate))
}

use crate::config::Auth;
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

pub enum Authenticator {
    Password(String),
    Users(BTreeMap<String, String>),
    Command(PathBuf),
    Http(reqwest::Client, url::Url),
}

impl Authenticator {
    pub fn new(cfg: &Auth) -> Result<Self> {
        match cfg.kind.as_str() {
            "password" if !cfg.password.trim().is_empty() => {
                Ok(Self::Password(cfg.password.clone()))
            }
            "userpass" if !cfg.userpass.is_empty() => {
                let mut users = BTreeMap::new();
                for (name, pass) in &cfg.userpass {
                    ensure!(
                        !name.is_empty() && !name.contains(':') && !pass.is_empty(),
                        "invalid userpass entry"
                    );
                    ensure!(
                        users.insert(name.to_lowercase(), pass.clone()).is_none(),
                        "duplicate username"
                    );
                }
                Ok(Self::Users(users))
            }
            "command" => Ok(Self::Command(
                cfg.command.clone().context("missing auth.command")?,
            )),
            "http" => {
                let http = cfg.http.as_ref().context("missing auth.http")?;
                let url = url::Url::parse(&http.url)?;
                ensure!(
                    matches!(url.scheme(), "http" | "https"),
                    "auth.http expects an HTTP(S) URL"
                );
                let mut builder = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(8))
                    .no_proxy();
                if http.insecure {
                    builder = builder.danger_accept_invalid_certs(true);
                }
                let client = builder.build()?;
                Ok(Self::Http(client, url))
            }
            _ => bail!("unknown authentication method or missing credentials"),
        }
    }

    async fn check(&self, remote: SocketAddr, auth: &str, tx: u64) -> Option<String> {
        if auth.is_empty() {
            return None;
        }
        match self {
            Self::Password(pass) => {
                bool::from(pass.as_bytes().ct_eq(auth.as_bytes())).then(|| "user".into())
            }
            Self::Users(users) => {
                let (name, pw) = auth.split_once(':')?;
                let id = name.to_lowercase();
                bool::from(users.get(&id)?.as_bytes().ct_eq(pw.as_bytes())).then_some(id)
            }
            Self::Command(cmd) => {
                let mut child = Command::new(cmd)
                    .arg(remote.to_string())
                    .arg(auth)
                    .arg(tx.to_string())
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .stdout(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .ok()?;
                let mut id = String::new();
                child
                    .stdout
                    .take()?
                    .take(1025)
                    .read_to_string(&mut id)
                    .await
                    .ok()?;
                if id.len() > 1024 || !child.wait().await.ok()?.success() {
                    return None;
                }
                Some(id.trim().to_owned())
            }
            Self::Http(client, url) => {
                let mut resp = client
                    .post(url.clone())
                    .json(&serde_json::json!({"addr":remote.to_string(),"auth":auth,"tx":tx}))
                    .send()
                    .await
                    .ok()?;
                if resp.status() != 200 {
                    return None;
                }
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await.ok()? {
                    if body.len() + chunk.len() > 65536 {
                        return None;
                    }
                    body.extend_from_slice(&chunk);
                }
                #[derive(serde::Deserialize)]
                struct Decision {
                    ok: bool,
                    id: String,
                }
                let decision = serde_json::from_slice::<Decision>(&body).ok()?;
                (decision.ok && decision.id.len() <= 1024).then_some(decision.id)
            }
        }
    }
}

pub use crate::masq::Site;

use crate::mux::Driver;

pub async fn accept(
    driver: &mut Driver,
    conn: &Connection,
    auth: &Authenticator,
    site: &Site,
    udp: bool,
    bw: Bandwidth,
    ignore: bool,
) -> Result<(String, Pacer, u64)> {
    loop {
        let resolver = driver
            .accept()
            .await?
            .context("closed before authentication")?;
        let (request, mut stream) = resolver.resolve_request().await?;
        let mut identity = None;
        if request.method() == http::Method::POST
            && request
                .uri()
                .authority()
                .is_some_and(|host| host == "hysteria")
            && request.uri().path() == "/auth"
            && let Some(secret) = request
                .headers()
                .get(AUTH)
                .and_then(|h| std::str::from_utf8(h.as_bytes()).ok())
        {
            let rate = request
                .headers()
                .get(RX)
                .and_then(|h| h.to_str().ok()?.parse().ok())
                .unwrap_or(0);
            identity = auth
                .check(conn.remote_address(), secret, rate)
                .await
                .map(|id| (id, rate));
        }
        if let Some((id, requested)) = identity {
            let rate = if ignore || requested < 65536 {
                0
            } else {
                bounded(requested, bw.up)
            };
            let pacer = Pacer::activate(conn, rate)?;
            let response = Response::builder()
                .status(OK)
                .header(UDP, if udp { "true" } else { "false" })
                .header(
                    RX,
                    if ignore {
                        "auto".to_string()
                    } else {
                        bw.down.to_string()
                    },
                )
                .header(PAD, padding(256..2048))
                .body(())?;
            stream.send_response(response).await?;
            stream.finish().await?;
            // Drain the (normally empty) request body to EOF. Dropping a
            // Quinn receive stream before its FIN is read sends STOP_SENDING(0)
            // to the client, which can race with the client's own FIN and
            // surface as "Remote reset: 0x0" on loaded machines.
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let mut total = 0usize;
                while let Ok(Some(mut chunk)) = stream.recv_data().await {
                    let n = chunk.remaining();
                    total = total.saturating_add(n);
                    chunk.advance(n);
                    if total > 64 * 1024 {
                        break;
                    }
                }
            })
            .await;
            return Ok((id, pacer, rate));
        }
        fallback(site, request, stream, Some(conn.remote_address())).await?;
    }
}

async fn fallback(
    site: &Site,
    request: Request<()>,
    mut stream: h3::server::RequestStream<crate::mux::HttpStream, Bytes>,
    remote: Option<std::net::SocketAddr>,
) -> Result<()> {
    const MAX_BODY: usize = 8 * 1024 * 1024;
    let method = request.method().clone();
    crate::log_debug!(
        "masquerade request",
        "addr" => remote.map(|addr| addr.to_string()).unwrap_or_default(),
        "method" => method.as_str(),
        "host" => request
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or(""),
        "url" => request.uri().to_string(),
        "quic" => true
    );
    let mut body = Vec::new();
    if method != http::Method::CONNECT {
        loop {
            match tokio::time::timeout(Duration::from_secs(10), stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    let remaining = chunk.remaining();
                    if body.len() + remaining > MAX_BODY {
                        bail!("request body too large");
                    }
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        body.extend_from_slice(bytes);
                        let n = bytes.len();
                        chunk.advance(n);
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => bail!("request body timeout"),
            }
        }
    }
    let ctx = MasqContext {
        client_ip: remote.map(|addr| addr.ip()),
        scheme: "https",
        host: request
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned),
    };
    let response = match site.respond(&request, Bytes::from(body), &ctx).await {
        Ok(r) => r,
        Err(e) => {
            crate::log_warn!("masquerade HTTP error", "error" => &e);
            Response::builder().status(404).body(MasqBody::empty())?
        }
    };
    let (head, mut body) = response.into_parts();
    stream.send_response(Response::from_parts(head, ())).await?;
    if method != http::Method::HEAD {
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            if let Ok(data) = frame.into_data()
                && !data.is_empty()
            {
                stream.send_data(data).await?;
            }
        }
    }
    stream.finish().await?;

    Ok(())
}

pub async fn serve(driver: &mut Driver, site: &std::sync::Arc<Site>) -> Result<()> {
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(job)=jobs.join_next()=>job?,
            next=driver.accept(),if jobs.len()<32=>{
                let Some(resolver)=next? else{return Ok(())};
                let site=site.clone();
                jobs.spawn(async move{
                    let _=tokio::time::timeout(Duration::from_secs(15),async{
                        let (request,stream)=resolver.resolve_request().await?;
                        fallback(&site,request,stream,None).await
                    }).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FileRoot, HttpAuth, Masquerade};
    use std::fs;

    #[tokio::test]
    async fn static_site_is_confined_to_root() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("www");
        fs::create_dir(&root)?;
        fs::write(root.join("index.html"), "home")?;
        fs::write(tmp.path().join("secret"), "private")?;
        let site = Site::new(Some(&Masquerade {
            kind: "file".into(),
            file: Some(FileRoot { dir: root }),
            ..Default::default()
        }))?;
        let get = |path: &str| Request::get(path).body(()).unwrap();
        let ctx = MasqContext::default();
        let resp = site.respond(&get("/"), Bytes::new(), &ctx).await?;
        assert_eq!(resp.into_body().collect().await?.to_bytes(), "home");
        assert!(
            site.respond(&get("/%2e%2e/secret"), Bytes::new(), &ctx)
                .await
                .is_err()
        );
        assert!(
            site.respond(&get("/..%2Fsecret"), Bytes::new(), &ctx)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn http_auth_posts_identity_and_bandwidth() -> Result<()> {
        use http_body_util::{BodyExt, Full};
        use hyper::{body::Incoming, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let auth = Authenticator::new(&Auth {
            kind: "http".into(),
            http: Some(HttpAuth {
                url: format!("http://{}/auth", http.local_addr()?),
                ..Default::default()
            }),
            ..Default::default()
        })?;
        let server = tokio::spawn(async move {
            let (sock, _) = http.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async move {
                assert_eq!(request.uri().path(), "/auth");
                assert_eq!(request.method(), http::Method::POST);
                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    payload,
                    serde_json::json!({"addr":"127.0.0.1:123","auth":"test-secret","tx":125000})
                );
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                    br#"{"ok":true,"id":"external"}"#,
                ))))
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(sock), service)
                .await
                .unwrap();
        });
        assert_eq!(
            auth.check("127.0.0.1:123".parse()?, "test-secret", 125000)
                .await
                .as_deref(),
            Some("external")
        );
        server.await?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_auth_preserves_arguments_and_checks_exit_status() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let script = dir.path().join("verify");
        fs::write(
            &script,
            r#"#!/bin/sh
[ "$1" = "127.0.0.1:123" ] && [ "$2" = "test with spaces" ] && [ "$3" = 123456 ] || exit 1
echo cli
"#,
        )?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
        let auth = Authenticator::Command(script);
        let addr = "127.0.0.1:123".parse()?;
        assert_eq!(
            auth.check(addr, "test with spaces", 123456)
                .await
                .as_deref(),
            Some("cli")
        );
        assert!(auth.check(addr, "bad", 123456).await.is_none());
        Ok(())
    }
}
