//! HTTP client for the Hysteria Realms rendezvous API.
//!
//! Endpoints (all under `/v1/{realmID}`):
//! - `POST   /v1/{realm}`                       register (Bearer realm token)
//! - `DELETE /v1/{realm}`                       deregister (Bearer session id)
//! - `POST   /v1/{realm}/heartbeat`             heartbeat (Bearer session id)
//! - `POST   /v1/{realm}/connect`               connect (Bearer realm token)
//! - `POST   /v1/{realm}/connects/{nonce}`      connect response (Bearer session id)
//! - `GET    /v1/{realm}/events`                SSE punch events (Bearer session id)

use std::{fmt, time::Duration};

use reqwest::{
    Method, Response,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use super::{
    addr::Addr,
    error::{ClientError, ErrorResponse, StatusError},
    punch::PunchMetadata,
};

const MAX_ERROR_BODY_SIZE: usize = 64 * 1024;
const MAX_EVENT_LINE_SIZE: usize = 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Configuration for [`Client`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Rendezvous base URL, e.g. `https://example.com:443`.
    pub base_url: String,
    /// Realm token used for register/connect requests.
    pub token: String,
    /// Skip TLS certificate verification for `https` rendezvous servers.
    pub insecure: bool,
    /// Timeout for non-streaming requests. Zero selects 30 seconds.
    pub request_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            token: String::new(),
            insecure: false,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Rendezvous HTTP client.
#[derive(Clone)]
pub struct Client {
    base_url: Url,
    token: String,
    http: reqwest::Client,
    request_timeout: Duration,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url.as_str())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResponse {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub ttl: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    #[serde(default)]
    pub ttl: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectResponse {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchEvent {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AddressRequest {
    addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectResponseRequest {
    addresses: Vec<String>,
}

impl Client {
    /// Build a client from explicit configuration.
    pub fn new(config: ClientConfig) -> Result<Self, ClientError> {
        let mut base_url = Url::parse(&config.base_url)
            .map_err(|e| ClientError::InvalidConfig(format!("invalid base URL: {e}")))?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(ClientError::InvalidConfig(
                "base URL scheme must be http or https".into(),
            ));
        }
        if base_url.host_str().is_none_or(|h| h.is_empty()) {
            return Err(ClientError::InvalidConfig(
                "base URL host is required".into(),
            ));
        }
        if config.token.is_empty() {
            return Err(ClientError::InvalidConfig("token is required".into()));
        }
        base_url.set_query(None);
        base_url.set_fragment(None);
        let request_timeout = if config.request_timeout.is_zero() {
            DEFAULT_REQUEST_TIMEOUT
        } else {
            config.request_timeout
        };
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .danger_accept_invalid_certs(config.insecure)
            .build()
            .map_err(|e| ClientError::InvalidConfig(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            base_url,
            token: config.token,
            http,
            request_timeout,
        })
    }

    /// Build a client for a parsed realm address.
    pub fn from_addr(addr: &Addr, insecure: bool) -> Result<Self, ClientError> {
        Self::new(ClientConfig {
            base_url: addr.base_url(),
            token: addr.token.clone(),
            insecure,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Register a server session for `realm_id` with the given external
    /// addresses.
    pub async fn register(
        &self,
        realm_id: &str,
        addresses: &[String],
    ) -> Result<RegisterResponse, ClientError> {
        let body = serde_json::to_vec(&AddressRequest {
            addresses: addresses.to_vec(),
        })?;
        let resp = self
            .send_json(Method::POST, realm_id, "", &self.token, Some(body))
            .await?;
        let resp = expect_status(resp, 200).await?;
        read_json(resp).await
    }

    /// Deregister the session identified by `session_id`.
    pub async fn deregister(&self, realm_id: &str, session_id: &str) -> Result<(), ClientError> {
        let resp = self
            .send_json(Method::DELETE, realm_id, "", session_id, None)
            .await?;
        let _ = expect_status(resp, 204).await?;
        Ok(())
    }

    /// Send a heartbeat for the session, optionally publishing updated
    /// addresses.
    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        req: HeartbeatRequest,
    ) -> Result<HeartbeatResponse, ClientError> {
        let body = serde_json::to_vec(&req)?;
        let resp = self
            .send_json(Method::POST, realm_id, "heartbeat", session_id, Some(body))
            .await?;
        let resp = expect_status(resp, 200).await?;
        read_json(resp).await
    }

    /// Ask the rendezvous server to connect to the registered server session.
    pub async fn connect(
        &self,
        realm_id: &str,
        req: ConnectRequest,
    ) -> Result<ConnectResponse, ClientError> {
        let body = serde_json::to_vec(&req)?;
        let resp = self
            .send_json(Method::POST, realm_id, "connect", &self.token, Some(body))
            .await?;
        let resp = expect_status(resp, 200).await?;
        read_json(resp).await
    }

    /// Post the server's fresh addresses for a pending connect attempt.
    pub async fn connect_response(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: &[String],
    ) -> Result<(), ClientError> {
        let sub_path = format!("connects/{}", escape_path_segment(nonce));
        let body = serde_json::to_vec(&ConnectResponseRequest {
            addresses: addresses.to_vec(),
        })?;
        let resp = self
            .send_json(Method::POST, realm_id, &sub_path, session_id, Some(body))
            .await?;
        let _ = expect_status(resp, 204).await?;
        Ok(())
    }

    /// Open the server's SSE event stream.
    pub async fn events(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> Result<EventStream, ClientError> {
        let url = self.request_url(realm_id, "events")?;
        let mut req = self.http.request(Method::GET, url);
        if !session_id.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {session_id}"));
        }
        let resp = req.send().await.map_err(map_reqwest_error)?;
        let resp = expect_status(resp, 200).await?;
        Ok(EventStream::new(resp))
    }

    fn request_url(&self, realm_id: &str, sub_path: &str) -> Result<Url, ClientError> {
        if realm_id.is_empty() || realm_id.contains('/') {
            return Err(ClientError::InvalidAddr(
                "realm id must be a single path segment".into(),
            ));
        }
        let mut origin = self.base_url.clone();
        origin.set_path("");
        origin.set_query(None);
        origin.set_fragment(None);
        let origin = origin.as_str().trim_end_matches('/').to_string();

        let mut parts: Vec<String> = Vec::new();
        let base_path = self.base_url.path().trim_matches('/');
        if !base_path.is_empty() {
            parts.push(base_path.to_string());
        }
        parts.push("v1".to_string());
        parts.push(escape_path_segment(realm_id));
        let sub = sub_path.trim_matches('/');
        if !sub.is_empty() {
            parts.push(sub.to_string());
        }
        let url = format!("{origin}/{}", parts.join("/"));
        Url::parse(&url).map_err(|e| ClientError::InvalidConfig(format!("invalid URL: {e}")))
    }

    async fn send_json(
        &self,
        method: Method,
        realm_id: &str,
        sub_path: &str,
        token: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Response, ClientError> {
        let url = self.request_url(realm_id, sub_path)?;
        let mut req = self.http.request(method, url).timeout(self.request_timeout);
        if !token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(body) = body {
            req = req.header(CONTENT_TYPE, "application/json").body(body);
        }
        req.send().await.map_err(map_reqwest_error)
    }
}

fn map_reqwest_error(err: reqwest::Error) -> ClientError {
    if err.is_timeout() {
        ClientError::Timeout
    } else {
        ClientError::Transport(err)
    }
}

async fn expect_status(resp: Response, expected: u16) -> Result<Response, ClientError> {
    if resp.status().as_u16() == expected {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let body = read_limited(resp, MAX_ERROR_BODY_SIZE).await?;
    let response: ErrorResponse = serde_json::from_slice(&body).unwrap_or_default();
    Err(ClientError::Status(StatusError::new(status, response)))
}

async fn read_limited(mut resp: Response, limit: usize) -> Result<Vec<u8>, ClientError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_error)? {
        let remaining = limit.saturating_sub(body.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        body.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }
    Ok(body)
}

async fn read_json<T: DeserializeOwned>(resp: Response) -> Result<T, ClientError> {
    let body = read_limited(resp, MAX_EVENT_LINE_SIZE).await?;
    serde_json::from_slice(&body).map_err(|e| ClientError::Protocol(e.to_string()))
}

/// Server-sent event stream carrying `punch` events.
pub struct EventStream {
    resp: Response,
    buf: Vec<u8>,
    eof: bool,
}

impl fmt::Debug for EventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventStream")
            .field("buffered", &self.buf.len())
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl EventStream {
    fn new(resp: Response) -> Self {
        Self {
            resp,
            buf: Vec::new(),
            eof: false,
        }
    }

    /// Close the stream. Dropping the stream also closes it.
    pub fn close(self) {}

    /// Read the next `punch` event. Returns `Ok(None)` at end of stream.
    ///
    /// Comment lines and events with other names are ignored; malformed punch
    /// payloads are reported as protocol errors.
    pub async fn next(&mut self) -> Result<Option<PunchEvent>, ClientError> {
        let mut event_name = String::new();
        let mut data = String::new();
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes = self.buf[..pos].to_vec();
                self.buf.drain(..=pos);
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                let line = std::str::from_utf8(&line_bytes)
                    .map_err(|_| ClientError::Protocol("invalid UTF-8 in event stream".into()))?;
                if line.is_empty() {
                    if event_name.is_empty() && data.is_empty() {
                        continue;
                    }
                    if event_name != "punch" {
                        event_name.clear();
                        data.clear();
                        continue;
                    }
                    let event: PunchEvent = serde_json::from_str(&data)
                        .map_err(|e| ClientError::Protocol(e.to_string()))?;
                    return Ok(Some(event));
                }
                if line.starts_with(':') {
                    continue;
                }
                if let Some((field, value)) = line.split_once(':') {
                    let value = value.strip_prefix(' ').unwrap_or(value);
                    match field {
                        "event" => event_name = value.to_string(),
                        "data" => {
                            if !data.is_empty() {
                                data.push('\n');
                            }
                            data.push_str(value);
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if self.eof {
                return Ok(None);
            }
            if self.buf.len() > MAX_EVENT_LINE_SIZE {
                return Err(ClientError::Protocol(
                    "event stream line exceeds size limit".into(),
                ));
            }
            match self.resp.chunk().await.map_err(map_reqwest_error)? {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => {
                    self.eof = true;
                    if !self.buf.is_empty() {
                        self.buf.push(b'\n');
                    }
                }
            }
        }
    }
}

/// Escape a path segment the same way Go's `url.PathEscape` does.
pub(crate) fn escape_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b'=' | b':' | b'@'
            );
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        auth: Option<String>,
        body: Vec<u8>,
    }

    async fn read_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
        Some(RecordedRequest {
            method,
            path,
            auth: headers.get("authorization").cloned(),
            body,
        })
    }

    async fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            409 => "Conflict",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.shutdown().await;
    }

    async fn spawn_server<F>(handler: F) -> (SocketAddr, Arc<Mutex<Vec<RecordedRequest>>>)
    where
        F: Fn(&RecordedRequest) -> (u16, String, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded2 = recorded.clone();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let recorded = recorded2.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Some(req) = read_request(&mut stream).await {
                        recorded.lock().unwrap().push(req.clone());
                        let (status, content_type, body) = handler(&req);
                        write_response(&mut stream, status, &content_type, &body).await;
                    }
                });
            }
        });
        (addr, recorded)
    }

    fn test_meta() -> PunchMetadata {
        PunchMetadata {
            nonce: "00112233445566778899aabbccddeeff".into(),
            obfs: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        }
    }

    #[tokio::test]
    async fn client_methods_paths_and_auth() {
        let meta = test_meta();
        let meta_for_handler = meta.clone();
        let (addr, recorded) =
            spawn_server(move |req| match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/v1/realm") => (
                    200,
                    "application/json".into(),
                    br#"{"session_id":"session-token","ttl":60}"#.to_vec(),
                ),
                ("POST", "/v1/realm/connect") => {
                    let req: ConnectRequest = serde_json::from_slice(&req.body).unwrap();
                    assert_eq!(req.addresses, vec!["198.51.100.20:4433"]);
                    assert_eq!(req.punch_metadata, meta_for_handler);
                    let resp = ConnectResponse {
                        addresses: vec!["203.0.113.10:4433".into()],
                        punch_metadata: req.punch_metadata,
                    };
                    (
                        200,
                        "application/json".into(),
                        serde_json::to_vec(&resp).unwrap(),
                    )
                }
                ("POST", "/v1/realm/heartbeat") => {
                    (200, "application/json".into(), br#"{"ttl":60}"#.to_vec())
                }
                ("DELETE", "/v1/realm") => (204, "text/plain".into(), Vec::new()),
                ("POST", "/v1/realm/connects/00112233445566778899aabbccddeeff") => {
                    (204, "text/plain".into(), Vec::new())
                }
                other => panic!("unexpected request: {other:?}"),
            })
            .await;

        let client = Client::new(ClientConfig {
            base_url: format!("http://{addr}"),
            token: "realm-token".into(),
            ..Default::default()
        })
        .unwrap();

        let reg = client
            .register("realm", &["203.0.113.10:4433".into()])
            .await
            .unwrap();
        assert_eq!(reg.session_id, "session-token");
        assert_eq!(reg.ttl, 60);

        let connect = client
            .connect(
                "realm",
                ConnectRequest {
                    addresses: vec!["198.51.100.20:4433".into()],
                    punch_metadata: meta.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(connect.addresses, vec!["203.0.113.10:4433"]);
        assert_eq!(connect.punch_metadata, meta);

        let hb = client
            .heartbeat(
                "realm",
                "session-token",
                HeartbeatRequest {
                    addresses: vec!["203.0.113.11:4433".into()],
                },
            )
            .await
            .unwrap();
        assert_eq!(hb.ttl, 60);

        client
            .connect_response(
                "realm",
                "session-token",
                &meta.nonce,
                &["198.51.100.5:9999".into()],
            )
            .await
            .unwrap();

        client.deregister("realm", "session-token").await.unwrap();

        let recorded = recorded.lock().unwrap().clone();
        let seen: Vec<(String, String, Option<String>)> = recorded
            .iter()
            .map(|r| (r.method.clone(), r.path.clone(), r.auth.clone()))
            .collect();
        assert_eq!(
            seen,
            vec![
                (
                    "POST".into(),
                    "/v1/realm".into(),
                    Some("Bearer realm-token".into())
                ),
                (
                    "POST".into(),
                    "/v1/realm/connect".into(),
                    Some("Bearer realm-token".into())
                ),
                (
                    "POST".into(),
                    "/v1/realm/heartbeat".into(),
                    Some("Bearer session-token".into())
                ),
                (
                    "POST".into(),
                    "/v1/realm/connects/00112233445566778899aabbccddeeff".into(),
                    Some("Bearer session-token".into())
                ),
                (
                    "DELETE".into(),
                    "/v1/realm".into(),
                    Some("Bearer session-token".into())
                ),
            ]
        );
        // Heartbeat body contains addresses; empty heartbeat omits them.
        let hb_req: HeartbeatRequest = serde_json::from_slice(&recorded[2].body).unwrap();
        assert_eq!(hb_req.addresses, vec!["203.0.113.11:4433"]);
        let empty = serde_json::to_string(&HeartbeatRequest::default()).unwrap();
        assert_eq!(empty, "{}");
    }

    #[tokio::test]
    async fn status_errors_are_decoded() {
        let (addr, _) = spawn_server(|req| match req.path.as_str() {
            "/v1/realm" => (
                409,
                "application/json".into(),
                br#"{"error":"realm_taken","message":"realm already registered"}"#.to_vec(),
            ),
            "/v1/realm/connects/abc" => (
                404,
                "application/json".into(),
                br#"{"error":"attempt_not_found","message":"no pending attempt for nonce"}"#
                    .to_vec(),
            ),
            "/v1/realm/heartbeat" => (
                400,
                "application/json".into(),
                br#"{"error":"bad_request","message":"bad"}"#.to_vec(),
            ),
            _ => (500, "text/plain".into(), b"boom".to_vec()),
        })
        .await;
        let client = Client::new(ClientConfig {
            base_url: format!("http://{addr}"),
            token: "realm-token".into(),
            ..Default::default()
        })
        .unwrap();

        let err = client.register("realm", &[]).await.unwrap_err();
        let status = err.status().unwrap();
        assert_eq!(status.status_code, 409);
        assert_eq!(status.code(), "realm_taken");
        assert_eq!(status.message(), "realm already registered");
        assert!(!err.is_session_invalid());
        assert!(!err.is_register_fatal());

        let err = client
            .connect_response("realm", "session-token", "abc", &[])
            .await
            .unwrap_err();
        assert_eq!(err.status().unwrap().status_code, 404);
        assert!(err.is_session_invalid());

        let err = client
            .heartbeat("realm", "session-token", HeartbeatRequest::default())
            .await
            .unwrap_err();
        assert!(err.is_register_fatal());

        let err = client.events("realm", "session-token").await.unwrap_err();
        assert_eq!(err.status().unwrap().status_code, 500);
        assert!(err.status().unwrap().code().is_empty());
    }

    #[tokio::test]
    async fn events_stream_parses_punch_events() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_request(&mut stream).await.unwrap();
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/v1/realm/events");
            assert_eq!(req.auth.as_deref(), Some("Bearer session-token"));
            let body = concat!(
                ": comment\n\n",
                "event: ignored\ndata: {}\n\n",
                "event: punch\ndata: {\"addresses\":[\"198.51.100.20:4433\"],\"nonce\":\"00112233445566778899aabbccddeeff\",\"obfs\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}\n\n",
                "event: punch\ndata: {\"addresses\":[\"198.51.100.21:4433\"],\"nonce\":\"11112233445566778899aabbccddeeff\",\"obfs\":\"11112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}\n\n",
            );
            let head =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let client = Client::new(ClientConfig {
            base_url: format!("http://{addr}"),
            token: "realm-token".into(),
            ..Default::default()
        })
        .unwrap();
        let mut events = client.events("realm", "session-token").await.unwrap();
        let ev = events.next().await.unwrap().unwrap();
        assert_eq!(ev.addresses, vec!["198.51.100.20:4433"]);
        assert_eq!(ev.punch_metadata, test_meta());
        let ev = events.next().await.unwrap().unwrap();
        assert_eq!(ev.addresses, vec!["198.51.100.21:4433"]);
        assert!(events.next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn events_stream_reports_malformed_punch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            let head =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            stream
                .write_all(b"event: punch\ndata: {not json}\n\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let client = Client::new(ClientConfig {
            base_url: format!("http://{addr}"),
            token: "realm-token".into(),
            ..Default::default()
        })
        .unwrap();
        let mut events = client.events("realm", "session-token").await.unwrap();
        assert!(matches!(events.next().await, Err(ClientError::Protocol(_))));
    }

    #[test]
    fn validates_config() {
        let base = ClientConfig {
            base_url: "http://example.com".into(),
            token: "token".into(),
            ..Default::default()
        };
        assert!(Client::new(base.clone()).is_ok());
        assert!(
            Client::new(ClientConfig {
                base_url: "ftp://example.com".into(),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            Client::new(ClientConfig {
                base_url: "http://".into(),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            Client::new(ClientConfig {
                token: String::new(),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            Client::new(ClientConfig {
                base_url: "not a url".into(),
                ..base
            })
            .is_err()
        );
    }

    #[test]
    fn escapes_realm_path_segment_like_go() {
        assert_eq!(escape_path_segment("realm"), "realm");
        assert_eq!(escape_path_segment("realm id"), "realm%20id");
        assert_eq!(escape_path_segment("a/b"), "a%2Fb");
        assert_eq!(escape_path_segment("a:b@c"), "a:b@c");
        assert_eq!(escape_path_segment("x,y;z"), "x%2Cy%3Bz");
    }

    #[test]
    fn request_url_joins_base_path_and_escapes() {
        let client = Client::new(ClientConfig {
            base_url: "http://example.com:8080/prefix/".into(),
            token: "token".into(),
            ..Default::default()
        })
        .unwrap();
        let url = client.request_url("realm id", "").unwrap();
        assert_eq!(url.as_str(), "http://example.com:8080/prefix/v1/realm%20id");
        let url = client.request_url("realm", "connects/abc%20def").unwrap();
        assert_eq!(
            url.as_str(),
            "http://example.com:8080/prefix/v1/realm/connects/abc%20def"
        );
        assert!(matches!(
            client.request_url("a/b", ""),
            Err(ClientError::InvalidAddr(_))
        ));
    }

    #[test]
    fn from_addr_uses_rendezvous_base_url() {
        let addr = crate::realm::addr::parse("realm+http://token@example.com/realm").unwrap();
        let client = Client::from_addr(&addr, false).unwrap();
        assert_eq!(client.base_url.as_str(), "http://example.com/");
        assert_eq!(client.token, "token");
    }
}
