use std::{
    convert::Infallible,
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header,
};
use http_body_util::{BodyExt, Either, Empty};
use hyper::{
    body::{Body, Incoming},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{io, net::TcpStream, sync::mpsc, task::JoinSet};

use super::{Client, HANDSHAKE, Proxy, domain, needs_auth, valid};
use crate::Tunnel;

const MAX_BUFFER: usize = 32 * 1024;
const RESPONSE_IDLE: Duration = Duration::from_secs(60);
const H2_STREAMS: u32 = 256;
type Reply = Response<Either<Empty<Bytes>, Incoming>>;

enum Forwarded {
    Response(Reply),
    Upgrade {
        response: Response<Incoming>,
        origin: OnUpgrade,
    },
}

enum Pending {
    Connect {
        upgrade: OnUpgrade,
        remote: Tunnel,
        h2: bool,
        addr: SocketAddr,
        req_addr: String,
    },
    Upgrade {
        client: OnUpgrade,
        origin: OnUpgrade,
        h2: bool,
        addr: SocketAddr,
        req_url: String,
    },
}

impl Pending {
    fn is_h2(&self) -> bool {
        match self {
            Pending::Connect { h2, .. } | Pending::Upgrade { h2, .. } => *h2,
        }
    }
}

/// Serve one accepted local proxy connection. HTTP/1.1 and HTTP/2 (h2c prior
/// knowledge) share the plain TCP listener; the auto builder detects the
/// protocol from the first bytes without affecting the SOCKS5 peek in
/// [`super::serve`].
pub(super) async fn handle(socket: TcpStream, client: &Client, cfg: &Proxy) -> Result<()> {
    let peer = socket.peer_addr()?;
    let (tx, mut rx) = mpsc::channel(64);
    // The auto builder requires a `'static` service future, so own shared state.
    let client = client.clone();
    let cfg = std::sync::Arc::new(cfg.clone());
    let tx = tx.clone();
    let service = service_fn(move |req| {
        let client = client.clone();
        let cfg = cfg.clone();
        let tx = tx.clone();
        async move { dispatch(req, &client, &cfg, &tx, peer).await }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE)
        .max_headers(100)
        .max_buf_size(MAX_BUFFER);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_BUFFER as u32)
        .max_concurrent_streams(H2_STREAMS)
        .enable_connect_protocol();
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(socket), service);
    tokio::pin!(conn);
    // HTTP/2 keeps the connection alive for other streams after a CONNECT
    // response, so h2 tunnels are bridged concurrently with the connection
    // future. HTTP/1.1 hands the whole connection over on upgrade, so its
    // single pending tunnel is bridged after the connection future finishes.
    let mut bridges = JoinSet::new();
    let mut h1_pending = None;
    let result = loop {
        tokio::select! {
            result = conn.as_mut() => break result,
            Some(pending) = rx.recv() => {
                if pending.is_h2() {
                    bridges.spawn(bridge(pending));
                } else {
                    h1_pending = Some(pending);
                }
            }
            Some(done) = bridges.join_next(), if !bridges.is_empty() => {
                let _ = done;
            }
        }
    };
    while let Ok(pending) = rx.try_recv() {
        if pending.is_h2() {
            bridges.spawn(bridge(pending));
        } else if h1_pending.is_none() {
            h1_pending = Some(pending);
        }
    }
    if result.is_ok()
        && let Some(pending) = h1_pending
    {
        bridge(pending).await?;
    }
    while bridges.join_next().await.is_some() {}
    result.map_err(|error| anyhow::anyhow!("proxy connection error: {error}"))
}

async fn dispatch(
    mut req: Request<Incoming>,
    client: &Client,
    cfg: &Proxy,
    tx: &mpsc::Sender<Pending>,
    addr: SocketAddr,
) -> Result<Reply, Infallible> {
    if !authenticated(req.headers(), cfg) {
        let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        response
            .headers_mut()
            .insert(header::PROXY_AUTHENTICATE, challenge(cfg));
        return Ok(response);
    }
    if req.method() == Method::CONNECT && req.extensions().get::<hyper::ext::Protocol>().is_some() {
        return Ok(extended_connect(req, client, tx, addr).await);
    }
    let h2 = req.version() == Version::HTTP_2;
    let req_url = req.uri().to_string();
    let Ok(prepared) = prepare(&mut req) else {
        return Ok(empty(StatusCode::BAD_REQUEST));
    };
    if req.method() == Method::CONNECT {
        let req_addr = prepared.target.clone();
        crate::log_debug!("HTTP CONNECT request", "addr" => addr, "reqAddr" => &req_addr);
        let remote = match client.tcp(&req_addr).await {
            Ok(remote) => remote,
            Err(error) => {
                crate::log_warn!(
                    "HTTP CONNECT error",
                    "addr" => addr,
                    "reqAddr" => &req_addr,
                    "error" => &error
                );
                return Ok(empty(StatusCode::BAD_GATEWAY));
            }
        };
        // Return the tunnel to the connection owner: HTTP/1.1 keeps the
        // listener task alive for the tunnel lifetime, while HTTP/2 bridges
        // streams concurrently with the multiplexed connection.
        let pending = Pending::Connect {
            upgrade: hyper::upgrade::on(req),
            remote,
            h2,
            addr,
            req_addr: req_addr.clone(),
        };
        if tx.send(pending).await.is_err() {
            crate::log_warn!(
                "HTTP CONNECT error",
                "addr" => addr,
                "reqAddr" => &req_addr,
                "error" => "proxy connection closed"
            );
            return Ok(empty(StatusCode::BAD_GATEWAY));
        }
        return Ok(empty(StatusCode::OK));
    }
    crate::log_debug!("HTTP request", "addr" => addr, "reqURL" => &req_url);
    let remote = match client.tcp(&prepared.target).await {
        Ok(remote) => remote,
        Err(error) => {
            crate::log_warn!(
                "HTTP error",
                "addr" => addr,
                "reqURL" => &req_url,
                "error" => &error
            );
            return Ok(empty(StatusCode::BAD_GATEWAY));
        }
    };
    // For an HTTP/1.1 upgrade request, hyper registered an OnUpgrade pending
    // while parsing the headers. Grab it before the request is consumed.
    let client_upgrade = prepared.upgrade.then(|| hyper::upgrade::on(&mut req));
    match forward(req, remote, prepared.upgrade).await {
        Ok(Forwarded::Response(response)) => {
            crate::log_debug!("HTTP closed", "addr" => addr, "reqURL" => &req_url);
            Ok(response)
        }
        Ok(Forwarded::Upgrade { response, origin }) => {
            let Some(client) = client_upgrade else {
                crate::log_warn!(
                    "HTTP error",
                    "addr" => addr,
                    "reqURL" => &req_url,
                    "error" => "missing client upgrade"
                );
                return Ok(empty(StatusCode::BAD_GATEWAY));
            };
            let Ok(reply) = switching_protocols(&response) else {
                crate::log_warn!(
                    "HTTP error",
                    "addr" => addr,
                    "reqURL" => &req_url,
                    "error" => "invalid switching protocols response"
                );
                return Ok(empty(StatusCode::BAD_GATEWAY));
            };
            let pending = Pending::Upgrade {
                client,
                origin,
                h2,
                addr,
                req_url: req_url.clone(),
            };
            if tx.send(pending).await.is_err() {
                crate::log_warn!(
                    "HTTP error",
                    "addr" => addr,
                    "reqURL" => &req_url,
                    "error" => "proxy connection closed"
                );
                return Ok(empty(StatusCode::BAD_GATEWAY));
            }
            Ok(reply)
        }
        Err(error) => {
            crate::log_warn!(
                "HTTP error",
                "addr" => addr,
                "reqURL" => &req_url,
                "error" => &error
            );
            Ok(empty(StatusCode::BAD_GATEWAY))
        }
    }
}

/// Relay an HTTP/2 extended CONNECT (RFC 8441) as an HTTP/1.1 Upgrade to the
/// origin. Only `websocket` over plain `http` can be mapped; the h2 client
/// receives a 200 response (not a 101) and the two upgraded streams are
/// bridged as raw bytes.
async fn extended_connect(
    mut req: Request<Incoming>,
    client: &Client,
    tx: &mpsc::Sender<Pending>,
    addr: SocketAddr,
) -> Reply {
    let protocol = req
        .extensions()
        .get::<hyper::ext::Protocol>()
        .map(|protocol| protocol.as_str().to_owned())
        .unwrap_or_default();
    if !protocol.eq_ignore_ascii_case("websocket") {
        return empty(StatusCode::NOT_IMPLEMENTED);
    }
    let Ok((target, outbound)) = extended_upgrade(&req) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    crate::log_debug!("HTTP CONNECT request", "addr" => addr, "reqAddr" => &target);
    let remote = match client.tcp(&target).await {
        Ok(remote) => remote,
        Err(error) => {
            crate::log_warn!(
                "HTTP CONNECT error",
                "addr" => addr,
                "reqAddr" => &target,
                "error" => &error
            );
            return empty(StatusCode::BAD_GATEWAY);
        }
    };
    let client_upgrade = hyper::upgrade::on(&mut req);
    match forward(outbound, remote, true).await {
        Ok(Forwarded::Upgrade { response, origin }) => {
            let Ok(reply) = extended_accept(&response) else {
                crate::log_warn!(
                    "HTTP CONNECT error",
                    "addr" => addr,
                    "reqAddr" => &target,
                    "error" => "invalid extended CONNECT response"
                );
                return empty(StatusCode::BAD_GATEWAY);
            };
            let pending = Pending::Upgrade {
                client: client_upgrade,
                origin,
                h2: true,
                addr,
                req_url: format!("ws://{target}"),
            };
            if tx.send(pending).await.is_err() {
                crate::log_warn!(
                    "HTTP CONNECT error",
                    "addr" => addr,
                    "reqAddr" => &target,
                    "error" => "proxy connection closed"
                );
                return empty(StatusCode::BAD_GATEWAY);
            }
            reply
        }
        // A 2xx response other than 101 would look like a successful CONNECT
        // to the h2 client even though the origin never switched protocols.
        Ok(Forwarded::Response(response)) if response.status().is_success() => {
            crate::log_warn!(
                "HTTP CONNECT error",
                "addr" => addr,
                "reqAddr" => &target,
                "error" => "origin did not switch protocols"
            );
            empty(StatusCode::BAD_GATEWAY)
        }
        Ok(Forwarded::Response(response)) => response,
        Err(error) => {
            crate::log_warn!(
                "HTTP CONNECT error",
                "addr" => addr,
                "reqAddr" => &target,
                "error" => &error
            );
            empty(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Validate an extended CONNECT target and build the equivalent HTTP/1.1
/// WebSocket upgrade request for the origin.
fn extended_upgrade<B>(req: &Request<B>) -> Result<(String, Request<Empty<Bytes>>)> {
    let uri = req.uri();
    ensure!(
        uri.scheme_str() == Some("http"),
        "extended CONNECT requires the http scheme"
    );
    let authority = uri.authority().context("missing authority")?;
    let host = authority.host();
    let v6 = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|s| s.parse::<Ipv6Addr>().is_ok());
    ensure!(
        !authority.as_str().contains('@') && (domain(host) || v6),
        "invalid host"
    );
    let port = match authority.port_u16() {
        Some(port) if port != 0 => port,
        None if authority.as_str() == host => 80,
        _ => anyhow::bail!("invalid port"),
    };
    let path = uri.path_and_query().context("missing path")?.clone();
    ensure!(
        !req.headers().contains_key(header::TRANSFER_ENCODING)
            && req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_none_or(|value| value == "0"),
        "unexpected extended CONNECT body"
    );
    let mut outbound = Request::builder()
        .method(Method::GET)
        .uri(path)
        .version(Version::HTTP_11)
        .body(Empty::new())?;
    let headers = outbound.headers_mut();
    for (name, value) in req.headers() {
        if hop_by_hop(name) || name == header::HOST || name == header::PROXY_AUTHORIZATION {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    headers.insert(header::HOST, HeaderValue::from_str(authority.as_str())?);
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    Ok((format!("{host}:{port}"), outbound))
}

/// Convert the origin's 101 response to the 200 response expected by an
/// extended CONNECT client, keeping negotiated WebSocket headers.
fn extended_accept<B>(response: &Response<B>) -> Result<Reply> {
    ensure!(
        has_connection_token(response.headers(), "upgrade"),
        "101 response without Connection: upgrade"
    );
    let websocket = response
        .headers()
        .get_all(header::UPGRADE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|list| list.split(','))
        .any(|protocol| protocol.trim().eq_ignore_ascii_case("websocket"));
    ensure!(websocket, "101 response without Upgrade: websocket");
    let nominated = connection_tokens(response.headers())?;
    let mut reply = Response::new(Either::Left(Empty::new()));
    *reply.status_mut() = StatusCode::OK;
    for (name, value) in response.headers() {
        if hop_by_hop(name) || nominated.contains(name) || name == "sec-websocket-accept" {
            continue;
        }
        reply.headers_mut().append(name.clone(), value.clone());
    }
    Ok(reply)
}

/// Bridge the two sides of a CONNECT tunnel or a 101 Switching Protocols
/// upgrade until either side closes.
async fn bridge(pending: Pending) -> Result<()> {
    match pending {
        Pending::Connect {
            upgrade,
            mut remote,
            addr,
            req_addr,
            ..
        } => {
            let result = async {
                // Hyper's upgraded stream includes bytes read beyond the headers.
                let mut client = TokioIo::new(upgrade.await?);
                io::copy_bidirectional(&mut client, &mut remote).await?;
                Ok::<(), anyhow::Error>(())
            }
            .await;
            match &result {
                Ok(()) => {
                    crate::log_debug!("HTTP CONNECT closed", "addr" => addr, "reqAddr" => &req_addr)
                }
                Err(error) => crate::log_warn!(
                    "HTTP CONNECT error",
                    "addr" => addr,
                    "reqAddr" => &req_addr,
                    "error" => error
                ),
            }
            result
        }
        Pending::Upgrade {
            client,
            origin,
            addr,
            req_url,
            ..
        } => {
            let result = async {
                let mut client = TokioIo::new(client.await?);
                let mut origin = TokioIo::new(origin.await?);
                io::copy_bidirectional(&mut client, &mut origin).await?;
                Ok::<(), anyhow::Error>(())
            }
            .await;
            match &result {
                Ok(()) => crate::log_debug!("HTTP closed", "addr" => addr, "reqURL" => &req_url),
                Err(error) => crate::log_warn!(
                    "HTTP error",
                    "addr" => addr,
                    "reqURL" => &req_url,
                    "error" => error
                ),
            }
            result
        }
    }
}

fn empty(status: StatusCode) -> Reply {
    let mut response = Response::new(Either::Left(Empty::new()));
    *response.status_mut() = status;
    if !status.is_success() {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

async fn forward<B>(mut req: Request<B>, remote: Tunnel, upgrade: bool) -> Result<Forwarded>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // One origin connection per request. Hyper decodes the incoming body and
    // frames it again on the other connection without buffering entire uploads.
    // map_frame does not propagate the length hint. Restore the parsed length
    // even when the incoming Connection field named Content-Length.
    if let Some(length) = req.body().size_hint().exact().filter(|n| *n != 0) {
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, length.into());
    }
    let (progress, mut upload) = mpsc::channel(1);
    let req = req.map(|body| {
        body.map_frame(move |mut frame| {
            let _ = progress.try_send(());
            if let Some(trailers) = frame.trailers_mut() {
                trailers.clear();
            }
            frame
        })
    });
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_header_size(MAX_BUFFER)
        .max_buf_size(MAX_BUFFER)
        .handshake(TokioIo::new(remote))
        .await?;
    if upgrade {
        // A 101 response hands the origin connection to the upgrade future.
        tokio::spawn(conn.with_upgrades());
    } else {
        tokio::spawn(conn);
    }
    // Long uploads can keep making progress. Once the last chunk is sent,
    // the origin has one idle interval to complete the response headers.
    let response = sender.send_request(req);
    tokio::pin!(response);
    let mut response = loop {
        tokio::select! {
            result = &mut response => break result?,
            Some(()) = upload.recv() => {},
            _ = tokio::time::sleep(RESPONSE_IDLE) => {
                return Ok(Forwarded::Response(empty(StatusCode::GATEWAY_TIMEOUT)));
            }
        }
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        ensure!(upgrade, "unexpected upgrade");
        let origin = hyper::upgrade::on(&mut response);
        return Ok(Forwarded::Upgrade { response, origin });
    }
    clean(response.headers_mut())?;
    Ok(Forwarded::Response(response.map(Either::Right)))
}

/// Validate an origin 101 response and rebuild it for the local client,
/// preserving end-to-end headers and the negotiated protocol.
fn switching_protocols<B>(response: &Response<B>) -> Result<Reply> {
    ensure!(
        has_connection_token(response.headers(), "upgrade"),
        "101 response without Connection: upgrade"
    );
    let upgrades: Vec<HeaderValue> = response
        .headers()
        .get_all(header::UPGRADE)
        .iter()
        .filter(|value| !value.is_empty())
        .cloned()
        .collect();
    ensure!(!upgrades.is_empty(), "101 response without Upgrade");
    let nominated = connection_tokens(response.headers())?;
    let mut reply = Response::new(Either::Left(Empty::new()));
    *reply.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *reply.version_mut() = Version::HTTP_11;
    for (name, value) in response.headers() {
        if hop_by_hop(name) || nominated.contains(name) {
            continue;
        }
        reply.headers_mut().append(name.clone(), value.clone());
    }
    let headers = reply.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    for value in upgrades {
        headers.append(header::UPGRADE, value);
    }
    headers.remove(header::CONTENT_LENGTH);
    Ok(reply)
}

fn authenticated(headers: &HeaderMap, cfg: &Proxy) -> bool {
    if !needs_auth(cfg) {
        return true;
    }
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let Some((kind, token)) = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split_once(' '))
    else {
        return false;
    };
    if values.next().is_some() || !kind.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(data) = STANDARD.decode(token.trim()) else {
        return false;
    };
    let Some(index) = data.iter().position(|&b| b == b':') else {
        return false;
    };
    valid(cfg, &data[..index], &data[index + 1..])
}

fn challenge(cfg: &Proxy) -> HeaderValue {
    let realm = if cfg.realm.is_empty() {
        "Hysteria"
    } else {
        &cfg.realm
    };
    let quoted = realm.replace('\\', "\\\\").replace('"', "\\\"");
    HeaderValue::from_str(&format!("Basic realm=\"{quoted}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("Basic realm=\"Hysteria\""))
}

struct Prepared {
    target: String,
    upgrade: bool,
}

fn prepare<T>(req: &mut Request<T>) -> Result<Prepared> {
    let uri = req.uri();
    let connect = req.method() == Method::CONNECT;
    let upgrade = !connect && wants_upgrade(req);
    if connect {
        ensure!(
            uri.scheme().is_none() && uri.path_and_query().is_none(),
            "invalid CONNECT target"
        );
        ensure!(
            !req.headers().contains_key(header::TRANSFER_ENCODING)
                && req
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .is_none_or(|value| value == "0"),
            "unexpected CONNECT body"
        );
    } else {
        ensure!(
            uri.scheme_str() == Some("http"),
            "expected absolute HTTP URI"
        );
        if upgrade {
            // Upgraded streams are relayed as raw bytes, so an unread request
            // body would be indistinguishable from the new protocol.
            ensure!(
                !req.headers().contains_key(header::TRANSFER_ENCODING)
                    && req
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .is_none_or(|value| value == "0"),
                "unexpected upgrade body"
            );
        }
    }
    let authority = uri.authority().context("missing authority")?;
    let host = authority.host();
    let v6 = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|s| s.parse::<Ipv6Addr>().is_ok());
    ensure!(
        !authority.as_str().contains('@') && (domain(host) || v6),
        "invalid host"
    );
    let port = match authority.port_u16() {
        Some(port) if port != 0 => port,
        None if !connect && authority.as_str() == host => 80,
        _ => anyhow::bail!("invalid port"),
    };
    let target = format!("{host}:{port}");
    if !connect {
        let host = HeaderValue::from_str(authority.as_str())?;
        *req.uri_mut() = Uri::from(uri.path_and_query().context("missing path")?.clone());
        *req.version_mut() = Version::HTTP_11;
        let upgrades: Vec<HeaderValue> = if upgrade {
            req.headers()
                .get_all(header::UPGRADE)
                .iter()
                .filter(|value| !value.is_empty())
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let headers = req.headers_mut();
        let chunked = clean(headers)?;
        headers.insert(header::HOST, host);
        if upgrade {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            for value in upgrades {
                headers.append(header::UPGRADE, value);
            }
        } else {
            headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
            if chunked {
                headers.insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                );
            }
        }
    }
    Ok(Prepared { target, upgrade })
}

/// True when an HTTP/1.1 request asks to switch protocols. `h2c` is
/// deliberately excluded: this listener supports HTTP/2 via prior knowledge,
/// not the HTTP/1.1 Upgrade mechanism, and forwarding `HTTP2-Settings` would
/// upgrade the origin leg instead of the client leg.
fn wants_upgrade<T>(req: &Request<T>) -> bool {
    req.version() == Version::HTTP_11
        && has_connection_token(req.headers(), "upgrade")
        && req
            .headers()
            .get_all(header::UPGRADE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|list| list.split(','))
            .map(str::trim)
            .any(|protocol| !protocol.is_empty() && !protocol.eq_ignore_ascii_case("h2c"))
}

fn has_connection_token(headers: &HeaderMap, token: &str) -> bool {
    ["connection", "proxy-connection"].into_iter().any(|key| {
        headers.get_all(key).iter().any(|value| {
            value.to_str().is_ok_and(|list| {
                list.split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case(token))
            })
        })
    })
}

fn connection_tokens(headers: &HeaderMap) -> Result<Vec<HeaderName>> {
    let mut names = Vec::new();
    for key in ["connection", "proxy-connection"] {
        for value in headers.get_all(key) {
            for name in value
                .to_str()?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                names.push(HeaderName::from_bytes(name.as_bytes())?);
            }
        }
    }
    Ok(names)
}

fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authentication-info"
            | "proxy-authenticate"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

fn clean(headers: &mut HeaderMap) -> Result<bool> {
    let mut encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    let chunked = if let Some(coding) = encodings.next() {
        ensure!(
            coding.as_bytes().eq_ignore_ascii_case(b"chunked") && encodings.next().is_none(),
            "unsupported transfer coding"
        );
        headers.remove(header::CONTENT_LENGTH);
        true
    } else {
        false
    };
    // Both fields may name each other, so collect all tokens before removal.
    let names = connection_tokens(headers)?;
    for name in names {
        headers.remove(name);
    }
    for key in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authentication-info",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(key);
    }
    Ok(chunked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_basic_auth_on_each_request_and_escapes_realm() {
        let cfg = Proxy {
            username: "u".into(),
            password: "p".into(),
            realm: r#"x"y\z"#.into(),
            ..Default::default()
        };
        let mut headers = HeaderMap::new();
        assert!(!authenticated(&headers, &cfg));
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dTp4"),
        );
        assert!(!authenticated(&headers, &cfg));
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("basic dTpw"),
        );
        assert!(authenticated(&headers, &cfg));
        headers.append(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dTpw"),
        );
        assert!(!authenticated(&headers, &cfg));
        assert_eq!(challenge(&cfg), r#"Basic realm="x\"y\\z""#);
    }

    #[test]
    fn absolute_uri_controls_target_and_only_end_to_end_headers_survive() {
        let mut req = Request::post("http://[::1]:8080/api?p=yes")
            .header(header::HOST, "untrusted")
            .header(header::PROXY_AUTHORIZATION, "Basic secret")
            .header("Proxy-Authentication-Info", "nextnonce=secret")
            .header(header::AUTHORIZATION, "Bearer origin")
            .header(header::CONNECTION, "keep-alive, Foo, Proxy-Connection")
            .header("Foo", "ignored")
            .header("Proxy-Connection", "bar")
            .header("Bar", "ignored")
            .header(header::TRANSFER_ENCODING, "Chunked")
            .header(header::TRAILER, "Proxy-Authorization")
            .body(())
            .unwrap();
        let prepared = prepare(&mut req).unwrap();
        assert_eq!(prepared.target, "[::1]:8080");
        assert!(!prepared.upgrade);
        assert_eq!(req.uri(), "/api?p=yes");
        assert_eq!(req.headers()[header::HOST], "[::1]:8080");
        assert_eq!(req.headers()[header::AUTHORIZATION], "Bearer origin");
        assert_eq!(req.headers()[header::TRANSFER_ENCODING], "chunked");
        for name in [
            "proxy-authorization",
            "proxy-authentication-info",
            "proxy-connection",
            "foo",
            "bar",
            "trailer",
        ] {
            assert!(!req.headers().contains_key(name));
        }
    }

    #[test]
    fn upgrade_requests_keep_upgrade_headers_and_reject_bodies() {
        let mut req = Request::get("http://example.com:8080/ws?x=1")
            .header(header::HOST, "untrusted")
            .header(header::CONNECTION, "keep-alive, Upgrade, Foo")
            .header(header::UPGRADE, "websocket")
            .header("Foo", "ignored")
            .header("Sec-WebSocket-Key", "abc")
            .header(header::PROXY_AUTHORIZATION, "Basic secret")
            .body(())
            .unwrap();
        let prepared = prepare(&mut req).unwrap();
        assert!(prepared.upgrade);
        assert_eq!(prepared.target, "example.com:8080");
        assert_eq!(req.headers()[header::CONNECTION], "upgrade");
        assert_eq!(req.headers()[header::UPGRADE], "websocket");
        assert_eq!(req.headers()[header::HOST], "example.com:8080");
        assert_eq!(req.headers()["sec-websocket-key"], "abc");
        assert!(!req.headers().contains_key("foo"));
        assert!(!req.headers().contains_key(header::PROXY_AUTHORIZATION));

        for body in [
            Request::post("http://example.com/")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::CONTENT_LENGTH, "1")
                .body(())
                .unwrap(),
            Request::post("http://example.com/")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::TRANSFER_ENCODING, "chunked")
                .body(())
                .unwrap(),
        ] {
            let mut body = body;
            assert!(prepare(&mut body).is_err());
        }
    }

    #[test]
    fn only_http11_connection_upgrade_requests_switch_protocols() {
        let upgrade = |version: Version, connection: &str, protocol: &str| {
            let mut req = Request::get("http://example.com/")
                .version(version)
                .header(header::CONNECTION, connection)
                .header(header::UPGRADE, protocol)
                .body(())
                .unwrap();
            prepare(&mut req).unwrap().upgrade
        };
        assert!(upgrade(Version::HTTP_11, "Upgrade", "websocket"));
        assert!(upgrade(
            Version::HTTP_11,
            "keep-alive, upgrade",
            "websocket"
        ));
        assert!(upgrade(Version::HTTP_11, "Upgrade", "websocket, h2c"));
        assert!(!upgrade(Version::HTTP_11, "keep-alive", "websocket"));
        assert!(!upgrade(Version::HTTP_10, "Upgrade", "websocket"));
        assert!(!upgrade(Version::HTTP_11, "Upgrade", "h2c"));
    }

    #[test]
    fn switching_protocols_preserves_end_to_end_headers() {
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade, Foo")
            .header(header::UPGRADE, "websocket")
            .header("Foo", "secret")
            .header("Sec-WebSocket-Accept", "xyz")
            .header(header::CONTENT_LENGTH, "0")
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(())
            .unwrap();
        let reply = switching_protocols(&response).unwrap();
        assert_eq!(reply.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(reply.headers()[header::CONNECTION], "upgrade");
        assert_eq!(reply.headers()[header::UPGRADE], "websocket");
        assert_eq!(reply.headers()["sec-websocket-accept"], "xyz");
        assert!(!reply.headers().contains_key("foo"));
        assert!(!reply.headers().contains_key(header::CONTENT_LENGTH));
        assert!(!reply.headers().contains_key(header::TRANSFER_ENCODING));

        let missing = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .body(())
            .unwrap();
        assert!(switching_protocols(&missing).is_err());
        let unconfirmed = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .body(())
            .unwrap();
        assert!(switching_protocols(&unconfirmed).is_err());
    }

    #[test]
    fn extended_connect_maps_websocket_to_http11_upgrade() {
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri("http://example.com:8080/chat?room=1")
            .header(header::PROXY_AUTHORIZATION, "Basic secret")
            .header("Sec-WebSocket-Key", "abc")
            .header("Sec-WebSocket-Protocol", "chat")
            .body(())
            .unwrap();
        let (target, outbound) = extended_upgrade(&req).unwrap();
        assert_eq!(target, "example.com:8080");
        assert_eq!(outbound.method(), Method::GET);
        assert_eq!(outbound.uri(), "/chat?room=1");
        assert_eq!(outbound.version(), Version::HTTP_11);
        assert_eq!(outbound.headers()[header::HOST], "example.com:8080");
        assert_eq!(outbound.headers()[header::CONNECTION], "upgrade");
        assert_eq!(outbound.headers()[header::UPGRADE], "websocket");
        assert_eq!(outbound.headers()["sec-websocket-key"], "abc");
        assert_eq!(outbound.headers()["sec-websocket-protocol"], "chat");
        assert!(!outbound.headers().contains_key(header::PROXY_AUTHORIZATION));

        req.extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        let mut tls = Request::builder()
            .method(Method::CONNECT)
            .uri("https://example.com/chat")
            .body(())
            .unwrap();
        assert!(extended_upgrade(&tls).is_err());
        tls = Request::builder()
            .method(Method::CONNECT)
            .uri("http://example.com/chat")
            .header(header::CONTENT_LENGTH, "1")
            .body(())
            .unwrap();
        assert!(extended_upgrade(&tls).is_err());
    }

    #[test]
    fn extended_accept_returns_200_without_websocket_accept() {
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("Sec-WebSocket-Accept", "xyz")
            .header("Sec-WebSocket-Protocol", "chat")
            .body(())
            .unwrap();
        let reply = extended_accept(&response).unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["sec-websocket-protocol"], "chat");
        assert!(!reply.headers().contains_key("sec-websocket-accept"));
        assert!(!reply.headers().contains_key(header::UPGRADE));

        let wrong = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "h2c")
            .body(())
            .unwrap();
        assert!(extended_accept(&wrong).is_err());
    }

    #[test]
    fn validates_authorities_and_body_framing() {
        let mut req = Request::get("http://example.com").body(()).unwrap();
        let prepared = prepare(&mut req).unwrap();
        assert_eq!(prepared.target, "example.com:80");
        assert_eq!(req.uri(), "/");
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        assert_eq!(prepare(&mut req).unwrap().target, "example.com:443");
        for uri in [
            "http://a@b/",
            "http://example.com:65536/",
            "https://example.com/",
        ] {
            let mut req = Request::get(uri).body(()).unwrap();
            assert!(prepare(&mut req).is_err());
        }
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(header::CONTENT_LENGTH, "5")
            .body(())
            .unwrap();
        assert!(prepare(&mut req).is_err());
        let mut req = Request::post("http://example.com/")
            .header(header::TRANSFER_ENCODING, "gzip, chunked")
            .body(())
            .unwrap();
        assert!(prepare(&mut req).is_err());
    }
}
