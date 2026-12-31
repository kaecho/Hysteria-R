use anyhow::Result;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use quinn::Connection;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

#[derive(Clone, Default)]
pub struct Stats(Arc<Mutex<State>>);
#[derive(Default)]
struct State {
    online: BTreeMap<String, BTreeMap<usize, Connection>>,
    traffic: BTreeMap<String, BytesTransferred>,
}
#[derive(Default, Serialize)]
struct BytesTransferred {
    tx: u64,
    rx: u64,
}

pub struct Traffic {
    account: String,
    id: usize,
    stats: Option<Stats>,
}
impl Traffic {
    pub fn new(stats: Option<Stats>, account: String, conn: &Connection) -> Self {
        let id = conn.stable_id();
        if let Some(s) = &stats {
            s.0.lock()
                .unwrap()
                .online
                .entry(account.clone())
                .or_default()
                .insert(id, conn.clone());
        }
        Self { stats, id, account }
    }
    pub fn add(&self, tx: u64, rx: u64) {
        if let Some(s) = &self.stats {
            let mut state = s.0.lock().unwrap();
            let count = state.traffic.entry(self.account.clone()).or_default();
            count.tx = count.tx.saturating_add(tx);
            count.rx = count.rx.saturating_add(rx);
        }
    }
}
impl Drop for Traffic {
    fn drop(&mut self) {
        if let Some(s) = &self.stats {
            let mut state = s.0.lock().unwrap();
            if let Some(sessions) = state.online.get_mut(&self.account) {
                sessions.remove(&self.id);
                if sessions.is_empty() {
                    state.online.remove(&self.account);
                }
            }
        }
    }
}

fn reply(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(body.into()))
        .unwrap()
}
impl Stats {
    async fn request(
        &self,
        r: Request<Incoming>,
        secret: &str,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        if !r
            .headers()
            .get("authorization")
            .is_some_and(|h| bool::from(h.as_bytes().ct_eq(secret.as_bytes())))
        {
            return Ok(reply(401, "{}"));
        }
        Ok(match (r.method().as_str(), r.uri().path()) {
            ("GET", "/online") => {
                let state = self.0.lock().unwrap();
                let online: BTreeMap<_, _> =
                    state.online.iter().map(|(k, v)| (k, v.len())).collect();
                reply(200, serde_json::to_vec(&online).unwrap())
            }
            ("GET", "/traffic") => {
                let clear =
                    url::form_urlencoded::parse(r.uri().query().unwrap_or_default().as_bytes())
                        .any(|(k, v)| k == "clear" && matches!(v.as_ref(), "1" | "true"));
                let mut state = self.0.lock().unwrap();
                let data = serde_json::to_vec(&state.traffic).unwrap();
                if clear {
                    state.traffic.clear();
                }
                reply(200, data)
            }
            ("POST", "/kick") => {
                let Ok(body) = Limited::new(r.into_body(), 65536).collect().await else {
                    return Ok(reply(413, "{}"));
                };
                let Ok(ids) = serde_json::from_slice::<Vec<String>>(&body.to_bytes()) else {
                    return Ok(reply(400, "{}"));
                };
                let state = self.0.lock().unwrap();
                for user in ids {
                    if let Some(sessions) = state.online.get(&user) {
                        for c in sessions.values() {
                            c.close(0x107u32.into(), b"");
                        }
                    }
                }
                reply(200, "{}")
            }
            ("GET", "/") => reply(200, r#"{"service":"hysteria-r"}"#),
            _ => reply(404, "{}"),
        })
    }

    pub async fn run(&self, listener: TcpListener, secret: &str) -> Result<()> {
        let secret: Arc<str> = secret.into();
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(done)=tasks.join_next()=>done?,
                result=crate::tcp::accept(&listener),if tasks.len()<64=>{
                    let (stream,_)=result?;
                    let state=self.clone();
                    let secret=secret.clone();
                    tasks.spawn(async move{
                        let handler=service_fn(|r|state.request(r,&secret));
                        let _=timeout(Duration::from_secs(30),http1::Builder::new().serve_connection(TokioIo::new(stream),handler)).await;
                    });
                }
            }
        }
    }
}
