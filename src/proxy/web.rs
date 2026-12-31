use std::{convert::Infallible, net::Ipv6Addr, time::Duration};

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
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{io, net::TcpStream, sync::mpsc};

use super::{Client, HANDSHAKE, Proxy, domain, needs_auth, valid};

const MAX_BUFFER: usize = 32 * 1024;
const RESPONSE_IDLE: Duration = Duration::from_secs(60);
type Reply = Response<Either<Empty<Bytes>, Incoming>>;

pub(super) async fn handle(socket: TcpStream, client: &Client, cfg: &Proxy) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(1);
    let service = service_fn(|mut req: Request<Incoming>| async {
        if !authenticated(req.headers(), cfg) {
            let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response
                .headers_mut()
                .insert(header::PROXY_AUTHENTICATE, challenge(cfg));
            return Ok::<_, Infallible>(response);
        }
        let Ok(target) = prepare(&mut req) else {
            return Ok(empty(StatusCode::BAD_REQUEST));
        };
        let Ok(remote) = client.tcp(&target).await else {
            return Ok(empty(StatusCode::BAD_GATEWAY));
        };
        if req.method() == Method::CONNECT {
            // Return the tunnel to the connection owner so it counts against the
            // listener's connection limit for the full lifetime of the upgrade.
            if tx.try_send((hyper::upgrade::on(req), remote)).is_err() {
                return Ok(empty(StatusCode::BAD_GATEWAY));
            }
            return Ok(empty(StatusCode::OK));
        }
        Ok(forward(req, remote)
            .await
            .unwrap_or_else(|_| empty(StatusCode::BAD_GATEWAY)))
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE)
        .max_header_size(MAX_BUFFER)
        .max_buf_size(MAX_BUFFER)
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades()
        .await?;
    if let Ok((upgrade, mut remote)) = rx.try_recv() {
        // Hyper's upgraded stream includes bytes read beyond the CONNECT headers.
        io::copy_bidirectional(&mut TokioIo::new(upgrade.await?), &mut remote).await?;
    }
    Ok(())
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

async fn forward(
    mut req: Request<Incoming>,
    remote: impl io::AsyncRead + io::AsyncWrite + Send + Unpin + 'static,
) -> Result<Reply> {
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
    tokio::spawn(conn);
    // Long uploads can keep making progress. Once the last chunk is sent,
    // the origin has one idle interval to complete the response headers.
    let response = sender.send_request(req);
    tokio::pin!(response);
    let mut response = loop {
        tokio::select! {
            result = &mut response => break result?,
            Some(()) = upload.recv() => {},
            _ = tokio::time::sleep(RESPONSE_IDLE) => return Ok(empty(StatusCode::GATEWAY_TIMEOUT)),
        }
    };
    ensure!(
        response.status() != StatusCode::SWITCHING_PROTOCOLS,
        "unexpected upgrade"
    );
    clean(response.headers_mut())?;
    Ok(response.map(Either::Right))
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

fn prepare<T>(req: &mut Request<T>) -> Result<String> {
    let uri = req.uri();
    let connect = req.method() == Method::CONNECT;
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
        let headers = req.headers_mut();
        let chunked = clean(headers)?;
        headers.insert(header::HOST, host);
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        if chunked {
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
    }
    Ok(target)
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
        assert_eq!(prepare(&mut req).unwrap(), "[::1]:8080");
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
    fn validates_authorities_and_body_framing() {
        let mut req = Request::get("http://example.com").body(()).unwrap();
        assert_eq!(prepare(&mut req).unwrap(), "example.com:80");
        assert_eq!(req.uri(), "/");
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        assert_eq!(prepare(&mut req).unwrap(), "example.com:443");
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
