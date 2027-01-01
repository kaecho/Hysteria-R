//! Masquerade responses and reverse proxy for the HTTP/3 fallback site, plus
//! optional plain HTTP/HTTPS listeners (`masquerade.listenHTTP/listenHTTPS`).
//!
//! Upstream Hysteria supports three fallback kinds (`file`, `string`, `proxy`)
//! and can run a normal TCP web server next to QUIC, advertising the QUIC port
//! through `Alt-Svc`. This module implements the same behaviour on hyper.

use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::server::ResolvesServerCert;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::TlsAcceptor;
use url::Url;

use crate::config::{Masquerade, MasqueradeProxy, format_addr, listen_addr};

const MAX_FALLBACK_FILE: u64 = 8 * 1024 * 1024;
const MAX_PROXY_BODY: usize = 8 * 1024 * 1024;
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
];

/// Response body used by the fallback site. Supports static bytes and
/// streaming proxy responses.
pub enum Body {
    Full(Option<Bytes>),
    Empty,
    Stream(Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>),
}

impl Body {
    pub fn empty() -> Self {
        Self::Empty
    }

    pub fn bytes(bytes: impl Into<Bytes>) -> Self {
        Self::Full(Some(bytes.into()))
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Full(data) => Poll::Ready(data.take().map(|d| Ok(Frame::data(d)))),
            Self::Stream(stream) => stream
                .as_mut()
                .poll_next(cx)
                .map(|item| item.map(|r| r.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(None) => true,
            Self::Full(Some(d)) => d.is_empty(),
            Self::Stream(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Full(Some(d)) => SizeHint::with_exact(d.len() as u64),
            _ => SizeHint::default(),
        }
    }
}

/// Request context used for `X-Forwarded-*` headers.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub client_ip: Option<IpAddr>,
    pub scheme: &'static str,
    pub host: Option<String>,
}

/// Fallback site: 404, static string, directory, or reverse proxy.
#[derive(Debug)]
pub enum Masq {
    NotFound,
    Static(Response<Bytes>),
    Files(PathBuf),
    Proxy(Proxy),
}

#[derive(Debug)]
pub struct Proxy {
    client: reqwest::Client,
    target: Url,
    unix: Option<PathBuf>,
    rewrite_host: bool,
    x_forwarded: bool,
}

impl Masq {
    pub fn new(cfg: Option<&Masquerade>) -> Result<Self> {
        let Some(c) = cfg else {
            return Ok(Self::NotFound);
        };
        validate(c)?;
        match c.kind.trim().to_ascii_lowercase().as_str() {
            "" | "404" => Ok(Self::NotFound),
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
                    (200..=599).contains(&status) && status != 233,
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
            "proxy" => {
                let proxy = c.proxy.as_ref().context("missing masquerade.proxy")?;
                Ok(Self::Proxy(Proxy::new(proxy)?))
            }
            other => bail!("unsupported masquerade type {other:?}"),
        }
    }

    /// Respond to a fallback request. `body` is the buffered request body (up to
    /// [`MAX_PROXY_BODY`]); callers enforce the limit.
    pub async fn respond(
        &self,
        req: &Request<()>,
        body: Bytes,
        ctx: &Context,
    ) -> Result<Response<Body>> {
        if req.method() == Method::CONNECT {
            return Ok(Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())?);
        }
        match self {
            Self::NotFound => Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())?),
            Self::Static(r) => {
                let (head, body) = r.clone().into_parts();
                Ok(Response::from_parts(head, Body::bytes(body)))
            }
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
                    metadata.is_file() && metadata.len() <= MAX_FALLBACK_FILE,
                    "file unavailable"
                );
                let mime = match resolved.extension().and_then(|s| s.to_str()) {
                    Some("html" | "htm") => "text/html; charset=utf-8",
                    Some("css") => "text/css",
                    Some("js") => "text/javascript",
                    Some("txt") => "text/plain",
                    Some("jpg" | "jpeg") => "image/jpeg",
                    Some("png") => "image/png",
                    Some("svg") => "image/svg+xml",
                    _ => "application/octet-stream",
                };
                Ok(Response::builder()
                    .header("content-type", mime)
                    .body(Body::bytes(Bytes::from(tokio::fs::read(resolved).await?)))?)
            }
            Self::Proxy(proxy) => proxy.respond(req, body, ctx).await,
        }
    }
}

impl Proxy {
    fn new(cfg: &MasqueradeProxy) -> Result<Self> {
        ensure!(!cfg.url.trim().is_empty(), "masquerade.proxy.url is empty");
        let (target, unix) = parse_target(&cfg.url)?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(30));
        if cfg.insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let client = builder.build().context("building reverse proxy client")?;
        Ok(Self {
            client,
            target,
            unix,
            rewrite_host: cfg.rewrite_host,
            x_forwarded: cfg.x_forwarded,
        })
    }

    async fn respond(
        &self,
        req: &Request<()>,
        body: Bytes,
        ctx: &Context,
    ) -> Result<Response<Body>> {
        let mut url = self.target.clone();
        let incoming_path = req.uri().path();
        let base = url.path().trim_end_matches('/');
        let path = if incoming_path.is_empty() || incoming_path == "/" {
            format!("{base}/")
        } else {
            format!("{base}{incoming_path}")
        };
        let path = if path.is_empty() {
            "/".to_string()
        } else {
            path
        };
        url.set_path(&path);
        if let Some(query) = req.uri().query() {
            match url.query() {
                Some(existing) if !existing.is_empty() => {
                    url.set_query(Some(&format!("{existing}&{query}")));
                }
                _ => url.set_query(Some(query)),
            }
        }

        let mut headers = req.headers().clone();
        strip_hop_by_hop(&mut headers);
        let original_host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.to_string()));
        if self.x_forwarded {
            set_x_forwarded(&mut headers, req, ctx, &url);
        }
        if self.rewrite_host {
            if let Some(host) = url.host_str() {
                let host = match url.port() {
                    Some(port) => format_addr(host, port),
                    None => host.to_string(),
                };
                headers.insert(http::header::HOST, HeaderValue::from_str(&host)?);
            }
        } else if let Some(host) = &original_host {
            headers.insert(http::header::HOST, HeaderValue::from_str(host)?);
        }

        if let Some(path) = &self.unix {
            return self.respond_unix(path, req, body, headers).await;
        }

        let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())?;
        let mut builder = self.client.request(method, url).headers(headers);
        if !body.is_empty() {
            builder = builder.body(body.to_vec());
        }
        let resp = match builder.send().await {
            Ok(resp) => resp,
            Err(e) => {
                crate::log_warn!("HTTP reverse proxy error", "error" => format!("{e}"));
                return Ok(Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Body::empty())?);
            }
        };
        let mut out_headers = resp.headers().clone();
        strip_hop_by_hop(&mut out_headers);
        let status = resp.status();
        let stream = resp.bytes_stream().map(|r| r.map_err(io::Error::other));
        let mut response = Response::builder()
            .status(status)
            .body(Body::Stream(Box::pin(stream)))?;
        *response.headers_mut() = out_headers;
        Ok(response)
    }

    #[cfg(unix)]
    async fn respond_unix(
        &self,
        path: &Path,
        req: &Request<()>,
        body: Bytes,
        headers: HeaderMap,
    ) -> Result<Response<Body>> {
        let stream = match UnixStream::connect(path).await {
            Ok(stream) => stream,
            Err(e) => {
                crate::log_warn!("HTTP reverse proxy error", "error" => format!("{e}"));
                return Ok(Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Body::empty())?);
            }
        };
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let uri = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let mut builder = Request::builder().method(req.method().clone()).uri(uri);
        {
            let h = builder.headers_mut().expect("headers map");
            *h = headers;
        }
        let out = builder.body(Full::new(body))?;
        let resp = match sender.send_request(out).await {
            Ok(resp) => resp,
            Err(e) => {
                crate::log_warn!("HTTP reverse proxy error", "error" => format!("{e}"));
                return Ok(Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Body::empty())?);
            }
        };
        let status = resp.status();
        let mut out_headers = resp.headers().clone();
        strip_hop_by_hop(&mut out_headers);
        let stream = resp
            .into_body()
            .into_data_stream()
            .map(|r| r.map_err(io::Error::other));
        let mut response = Response::builder()
            .status(status)
            .body(Body::Stream(Box::pin(stream)))?;
        *response.headers_mut() = out_headers;
        Ok(response)
    }
}

#[cfg(not(unix))]
impl Proxy {
    async fn respond_unix(
        &self,
        _path: &Path,
        _req: &Request<()>,
        _body: Bytes,
        _headers: HeaderMap,
    ) -> Result<Response<Body>> {
        Ok(Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())?)
    }
}

fn parse_target(raw: &str) -> Result<(Url, Option<PathBuf>)> {
    let raw = raw.trim();
    #[cfg(not(unix))]
    if raw.starts_with('/') {
        bail!("unix socket proxies are only supported on Unix platforms");
    }
    if raw.starts_with('/') {
        return unix_target(PathBuf::from(raw));
    }
    let url = Url::parse(raw).with_context(|| format!("invalid masquerade.proxy.url {raw:?}"))?;
    match url.scheme() {
        "http" | "https" => {
            ensure!(url.host_str().is_some(), "masquerade.proxy.url has no host");
            Ok((url, None))
        }
        "unix" => {
            #[cfg(not(unix))]
            bail!("unix socket proxies are only supported on Unix platforms");
            ensure!(
                url.host_str().is_none() || url.host_str() == Some(""),
                "invalid unix socket URL: host must be empty"
            );
            ensure!(
                url.username().is_empty() && url.password().is_none(),
                "invalid unix socket URL: userinfo is not supported"
            );
            ensure!(
                url.query().is_none() && url.fragment().is_none(),
                "invalid unix socket URL: query and fragment are not supported"
            );
            let path = url.path();
            ensure!(!path.is_empty(), "empty unix socket path");
            ensure!(
                path.starts_with('/'),
                "invalid unix socket URL: path must be absolute"
            );
            unix_target(PathBuf::from(path))
        }
        other => bail!("unsupported proxy scheme {other:?}"),
    }
}

fn unix_target(path: PathBuf) -> Result<(Url, Option<PathBuf>)> {
    ensure!(
        path.as_os_str().len() > 1 && path.is_absolute(),
        "invalid unix socket path"
    );
    Ok((
        Url::parse("http://localhost").expect("static URL"),
        Some(path),
    ))
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    // Connection header may list additional hop-by-hop header names.
    if let Some(conn) = headers.get(http::header::CONNECTION).cloned()
        && let Ok(text) = conn.to_str()
    {
        for token in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                headers.remove(name);
            }
        }
    }
    headers.remove(http::header::CONNECTION);
}

fn set_x_forwarded(headers: &mut HeaderMap, req: &Request<()>, ctx: &Context, url: &Url) {
    if let Some(ip) = ctx.client_ip {
        let value = match headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
        {
            Some(existing) => format!("{existing}, {ip}"),
            None => ip.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert("x-forwarded-for", value);
        }
    }
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| ctx.host.clone())
        .or_else(|| req.uri().authority().map(|a| a.to_string()));
    if let Some(host) = host
        && let Ok(value) = HeaderValue::from_str(&host)
    {
        headers.insert("x-forwarded-host", value);
    }
    let proto = if ctx.scheme.is_empty() {
        "https"
    } else {
        ctx.scheme
    };
    if let Ok(value) = HeaderValue::from_str(proto) {
        headers.insert("x-forwarded-proto", value);
    }
    let _ = url;
}

/// Validate the masquerade section without binding sockets or loading files.
pub fn validate(cfg: &Masquerade) -> Result<()> {
    if !cfg.listen_http.is_empty() && cfg.listen_https.is_empty() {
        bail!("masquerade.listenHTTP requires masquerade.listenHTTPS");
    }
    if !cfg.listen_http.is_empty() {
        listen_addr(&cfg.listen_http).context("masquerade.listenHTTP")?;
    }
    if !cfg.listen_https.is_empty() {
        listen_addr(&cfg.listen_https).context("masquerade.listenHTTPS")?;
    }
    match cfg.kind.trim().to_ascii_lowercase().as_str() {
        "" | "404" => Ok(()),
        "file" => {
            let dir = cfg
                .file
                .as_ref()
                .context("missing masquerade.file.dir")?
                .dir
                .clone();
            ensure!(dir.is_dir(), "invalid masquerade directory");
            Ok(())
        }
        "string" => {
            let page = cfg.string.as_ref().context("missing masquerade.string")?;
            let status = page.status_code.unwrap_or(200);
            ensure!(
                (200..=599).contains(&status) && status != 233,
                "invalid fallback status"
            );
            for name in page.headers.keys() {
                ensure!(
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "transfer-encoding" | "connection" | "content-length"
                    ),
                    "invalid fallback header"
                );
            }
            Ok(())
        }
        "proxy" => {
            let proxy = cfg.proxy.as_ref().context("missing masquerade.proxy")?;
            Proxy::new(proxy).map(|_| ())
        }
        other => bail!("unsupported masquerade type {other:?}"),
    }
}

/// Build a TLS acceptor for the HTTPS masquerade listener from a certificate
/// resolver (static hot-reload loader or ACME).
pub fn tls_acceptor(resolver: Arc<dyn ResolvesServerCert>) -> Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn with_alt_svc(mut resp: Response<Body>, quic_port: u16) -> Response<Body> {
    if let Ok(value) = HeaderValue::from_str(&format!(r#"h3=":{quic_port}"; ma=2592000"#)) {
        resp.headers_mut().insert("alt-svc", value);
    }
    resp
}

fn error_response(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("static response")
}

async fn handle_http_request(
    site: Arc<Masq>,
    req: Request<Incoming>,
    peer: SocketAddr,
    quic_port: u16,
    https_port: u16,
    force_https: bool,
    scheme: &'static str,
) -> Result<Response<Body>, Infallible> {
    crate::log_debug!(
        "masquerade request",
        "addr" => peer,
        "method" => req.method().as_str(),
        "host" => req
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .unwrap_or(""),
        "url" => req.uri().to_string(),
        "quic" => false
    );
    let (parts, body) = req.into_parts();
    if force_https {
        let host = parts
            .headers
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| parts.uri.authority().map(|a| a.as_str()))
            .unwrap_or("");
        let host = host.split(':').next().unwrap_or(host);
        let target = if https_port == 443 {
            format!(
                "https://{host}{}",
                parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/")
            )
        } else {
            format!(
                "https://{host}:{https_port}{}",
                parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/")
            )
        };
        let resp = Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header(http::header::LOCATION, target)
            .body(Body::empty())
            .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR));
        return Ok(with_alt_svc(resp, quic_port));
    }
    let body = match Limited::new(body, MAX_PROXY_BODY).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Ok(with_alt_svc(
                error_response(StatusCode::BAD_REQUEST),
                quic_port,
            ));
        }
    };
    let request = Request::from_parts(parts, ());
    let ctx = Context {
        client_ip: Some(peer.ip()),
        scheme,
        host: request
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned),
    };
    let resp = match site.respond(&request, body, &ctx).await {
        Ok(resp) => resp,
        Err(e) => {
            crate::log_warn!("masquerade HTTP error", "error" => &e);
            error_response(StatusCode::BAD_GATEWAY)
        }
    };
    Ok(with_alt_svc(resp, quic_port))
}

/// Serve the masquerade handler on a plain HTTP listener. Redirects to HTTPS
/// when `force_https` is set. Returns only on listener failure.
pub async fn serve_http(
    listener: TcpListener,
    site: Arc<Masq>,
    quic_port: u16,
    https_port: u16,
    force_https: bool,
) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) if is_transient(&e) => continue,
            Err(e) => return Err(e).context("masquerade HTTP listener"),
        };
        let site = site.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let site = site.clone();
                async move {
                    handle_http_request(site, req, peer, quic_port, https_port, force_https, "http")
                        .await
                }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await
            {
                let _ = e;
            }
        });
    }
}

/// Serve the masquerade handler on an HTTPS listener.
pub async fn serve_https(
    listener: TcpListener,
    site: Arc<Masq>,
    acceptor: TlsAcceptor,
    quic_port: u16,
) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) if is_transient(&e) => continue,
            Err(e) => return Err(e).context("masquerade HTTPS listener"),
        };
        let site = site.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(stream).await else {
                return;
            };
            let io = TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let site = site.clone();
                async move { handle_http_request(site, req, peer, quic_port, 443, false, "https").await }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await
            {
                let _ = e;
            }
        });
    }
}

fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// Re-export for callers that used `auth::Site`.
pub type Site = Masq;

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn body_bytes(resp: Response<Body>) -> Bytes {
        resp.into_body().collect().await.unwrap().to_bytes()
    }

    #[test]
    fn validates_types_and_listeners() {
        assert!(
            validate(&Masquerade {
                kind: "404".into(),
                ..Default::default()
            })
            .is_ok()
        );
        assert!(
            validate(&Masquerade {
                kind: "string".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate(&Masquerade {
                kind: "proxy".into(),
                proxy: Some(MasqueradeProxy {
                    url: "ftp://example.com".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate(&Masquerade {
                kind: "404".into(),
                listen_http: "127.0.0.1:8080".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate(&Masquerade {
                kind: "proxy".into(),
                proxy: Some(MasqueradeProxy {
                    url: "http://127.0.0.1:9000".into(),
                    ..Default::default()
                }),
                listen_http: "127.0.0.1:8080".into(),
                listen_https: "127.0.0.1:8443".into(),
                ..Default::default()
            })
            .is_ok()
        );
    }

    #[tokio::test]
    async fn static_and_file_responses() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("www");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("index.html"), "home")?;
        std::fs::write(dir.path().join("secret"), "private")?;
        let site = Masq::new(Some(&Masquerade {
            kind: "file".into(),
            file: Some(crate::config::FileRoot { dir: root }),
            ..Default::default()
        }))?;
        let get = |path: &str| Request::get(path).body(()).unwrap();
        let resp = site
            .respond(&get("/"), Bytes::new(), &Context::default())
            .await?;
        assert_eq!(body_bytes(resp).await, "home");
        assert!(
            site.respond(&get("/%2e%2e/secret"), Bytes::new(), &Context::default())
                .await
                .is_err()
        );
        assert!(
            site.respond(&get("/..%2Fsecret"), Bytes::new(), &Context::default())
                .await
                .is_err()
        );
        let page = Masq::new(Some(&Masquerade {
            kind: "string".into(),
            string: Some(crate::config::StaticPage {
                content: "hello".into(),
                headers: [("x-test".to_string(), "1".to_string())].into(),
                status_code: Some(200),
            }),
            ..Default::default()
        }))?;
        let resp = page
            .respond(&get("/"), Bytes::new(), &Context::default())
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-test"], "1");
        assert_eq!(body_bytes(resp).await, "hello");
        Ok(())
    }

    #[tokio::test]
    async fn reverse_proxy_forwards_and_streams() -> Result<()> {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits2 = hits.clone();
        let upstream = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let hits = hits2.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(req.uri().path(), "/a/b");
                            assert_eq!(req.uri().query(), Some("x=1"));
                            assert_eq!(req.headers()["x-forwarded-proto"], "https");
                            assert_eq!(req.headers()["host"], "front.example");
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                b"proxied",
                            ))))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let site = Masq::new(Some(&Masquerade {
            kind: "proxy".into(),
            proxy: Some(MasqueradeProxy {
                url: format!("http://{addr}"),
                rewrite_host: false,
                x_forwarded: true,
                insecure: false,
            }),
            ..Default::default()
        }))?;
        let mut req = Request::get("/a/b?x=1").body(()).unwrap();
        req.headers_mut().insert(
            http::header::HOST,
            HeaderValue::from_static("front.example"),
        );
        let ctx = Context {
            client_ip: Some("203.0.113.7".parse()?),
            scheme: "https",
            host: None,
        };
        let resp = site.respond(&req, Bytes::new(), &ctx).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await, "proxied");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        upstream.abort();
        Ok(())
    }
}
