//! HTTP and SOCKS5 listeners backed by the client's Hysteria tunnels.
use std::{sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

use crate::{Client, config::Proxy};

mod socks;
mod web;

const HANDSHAKE: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 256;

/// Run SOCKS5, HTTP (HTTP/1.1 or HTTP/2 h2c), or both on an already bound
/// listener. When both are enabled the first byte selects SOCKS5 (`0x05`)
/// versus HTTP; HTTP/1.1 and HTTP/2 prior knowledge are detected by hyper's
/// auto builder. Each protocol uses its own credentials. The listener
/// determines the local address.
pub async fn serve(
    listener: TcpListener,
    client: Client,
    socks: Option<Proxy>,
    http: Option<Proxy>,
) -> Result<()> {
    ensure!(socks.is_some() || http.is_some(), "no proxy enabled");
    if let Some(p) = &socks {
        p.validate(true)?;
    }
    if let Some(p) = &http {
        p.validate(false)?;
    }
    let configs = Arc::new((socks, http));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(done) = tasks.join_next() => done?,
            accepted = crate::tcp::accept(&listener), if tasks.len() < MAX_CONNECTIONS => {
                let (socket, _) = accepted?;
                let client = client.clone();
                let configs = configs.clone();
                tasks.spawn(async move {
                    let (socks, http) = &*configs;
                    let mut first = [5];
                    if socks.is_some() && http.is_some() {
                        let Ok(Ok(1)) = timeout(HANDSHAKE, socket.peek(&mut first)).await else {
                            return;
                        };
                    }
                    if let Some(socks) = socks && first == [5] {
                        let _ = socks::handle(socket, &client, socks).await;
                    } else if let Some(http) = http {
                        let _ = web::handle(socket, &client, http).await;
                    }
                });
            }
        }
    }
}

fn needs_auth(cfg: &Proxy) -> bool {
    !cfg.username.is_empty() || !cfg.password.is_empty()
}

fn valid(cfg: &Proxy, username: &[u8], password: &[u8]) -> bool {
    bool::from(username.ct_eq(cfg.username.as_bytes()) & password.ct_eq(cfg.password.as_bytes()))
}

fn domain(name: &str) -> bool {
    (1..=254).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
