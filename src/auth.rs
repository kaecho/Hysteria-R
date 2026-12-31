use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::{HeaderValue, Request, Response};
use quinn::Connection;
use subtle::ConstantTimeEq;

use crate::{
    bandwidth::{Bandwidth, Pacer, bounded},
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
) -> Result<(ClientDriver, Sender, bool, Pacer)> {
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
    Ok((driver, sender, enabled, Pacer::activate(conn, rate)?))
}

use crate::config::{Auth, Masquerade};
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
                let url = url::Url::parse(&cfg.http.as_ref().context("missing auth.http")?.url)?;
                ensure!(
                    matches!(url.scheme(), "http" | "https"),
                    "auth.http expects an HTTP(S) URL"
                );
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(8))
                    .no_proxy()
                    .build()?;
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

pub enum Site {
    Static(Response<Bytes>),
    Files(PathBuf),
}
impl Site {
    pub fn new(cfg: Option<&Masquerade>) -> Result<Self> {
        let Some(c) = cfg else {
            return Ok(Self::Static(
                Response::builder().status(404).body(Bytes::new())?,
            ));
        };
        match c.kind.as_str() {
            "file" => {
                let dir = c
                    .file
                    .as_ref()
                    .context("missing masquerade.file.dir")?
                    .dir
                    .canonicalize()?;
                ensure!(dir.is_dir(), "invalid masquerade directory");
                Ok(Self::Files(dir))
            }
            "string" => {
                let page = c.string.as_ref().context("missing masquerade.string")?;
                let status = page.status_code.unwrap_or(200);
                ensure!(
                    (200..=599).contains(&status) && status != OK,
                    "invalid fallback status"
                );
                let mut response = Response::builder().status(status);
                for (name, value) in &page.headers {
                    ensure!(
                        !matches!(
                            name.to_ascii_lowercase().as_str(),
                            "transfer-encoding" | "connection" | "content-length"
                        ),
                        "invalid fallback header"
                    );
                    response = response.header(name, value);
                }
                Ok(Self::Static(
                    response.body(Bytes::copy_from_slice(page.content.as_bytes()))?,
                ))
            }
            _ => bail!("unsupported masquerade type"),
        }
    }

    async fn respond(&self, req: &Request<()>) -> Result<Response<Bytes>> {
        if req.method() == http::Method::CONNECT {
            return Ok(Response::builder().status(405).body(Bytes::new())?);
        }
        match self {
            Self::Static(r) => Ok(r.clone()),
            Self::Files(root) => {
                let decoded =
                    percent_encoding::percent_decode_str(req.uri().path()).decode_utf8()?;
                let mut path = root.join(decoded.trim_start_matches('/'));
                if decoded.ends_with('/') {
                    path.push("index.html");
                }
                let resolved = tokio::fs::canonicalize(path).await?;
                ensure!(resolved.starts_with(root), "file outside root");
                let metadata = tokio::fs::metadata(&resolved).await?;
                ensure!(
                    metadata.is_file() && metadata.len() <= 8 * 1024 * 1024,
                    "file unavailable"
                );
                let mime = match resolved.extension().and_then(|s| s.to_str()) {
                    Some("html" | "htm") => "text/html; charset=utf-8",
                    Some("css") => "text/css",
                    Some("js") => "text/javascript",
                    Some("txt") => "text/plain",
                    Some("jpg" | "jpeg") => "image/jpeg",
                    Some("png") => "image/png",
                    _ => "application/octet-stream",
                };
                Ok(Response::builder()
                    .header("content-type", mime)
                    .body(Bytes::from(tokio::fs::read(resolved).await?))?)
            }
        }
    }
}

use crate::mux::Driver;

pub async fn accept(
    driver: &mut Driver,
    conn: &Connection,
    auth: &Authenticator,
    site: &Site,
    udp: bool,
    bw: Bandwidth,
    ignore: bool,
) -> Result<(String, Pacer)> {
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
            return Ok((id, pacer));
        }
        fallback(site, request, stream).await?;
    }
}

async fn fallback(
    site: &Site,
    request: Request<()>,
    mut stream: h3::server::RequestStream<crate::mux::HttpStream, Bytes>,
) -> Result<()> {
    let response = match site.respond(&request).await {
        Ok(r) => r,
        Err(_) => Response::builder().status(404).body(Bytes::new())?,
    };
    let (head, body) = response.into_parts();
    stream.send_response(Response::from_parts(head, ())).await?;
    if !body.is_empty() && request.method() != http::Method::HEAD {
        stream.send_data(body).await?;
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
                        fallback(&site,request,stream).await
                    }).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FileRoot, HttpAuth};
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
            string: None,
            file: Some(FileRoot { dir: root }),
        }))?;
        let get = |path: &str| Request::get(path).body(()).unwrap();
        assert_eq!(site.respond(&get("/")).await?.into_body(), "home");
        assert!(site.respond(&get("/%2e%2e/secret")).await.is_err());
        assert!(site.respond(&get("/..%2Fsecret")).await.is_err());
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
