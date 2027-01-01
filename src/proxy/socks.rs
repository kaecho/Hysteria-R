use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail, ensure};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

use super::{Client, HANDSHAKE, Proxy, domain, needs_auth, valid};

pub(super) async fn handle(mut socket: TcpStream, client: &Client, cfg: &Proxy) -> Result<()> {
    let peer = socket.peer_addr()?;
    let (command, (host, port)) = timeout(HANDSHAKE, async {
        auth(&mut socket, cfg).await?;
        let mut head = [0; 3];
        socket.read_exact(&mut head).await?;
        ensure!(head[0] == 5 && head[2] == 0, "invalid SOCKS5 request");
        let Ok(addr) = address(&mut socket).await else {
            reject(&mut socket, 8).await?;
            bail!("unsupported SOCKS5 address");
        };
        anyhow::Ok((head[1], addr))
    })
    .await??;

    // Hysteria's protocol only carries outbound TCP streams and UDP
    // associations. BIND (command 2) has no equivalent and, like upstream
    // Hysteria v2.14.1, is answered with "command not supported" (7); we never
    // pretend to accept an inbound listener.
    match command {
        1 if port != 0 => {
            let target = format!("{host}:{port}");
            crate::log_debug!("SOCKS5 TCP request", "addr" => peer, "reqAddr" => &target);
            let mut tunnel = match client.tcp(&target).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    crate::log_warn!(
                        "SOCKS5 TCP error",
                        "addr" => peer,
                        "reqAddr" => &target,
                        "error" => &error
                    );
                    return reject(&mut socket, 5).await;
                }
            };
            let result = async {
                // The remote TCP socket's local address isn't available via Hysteria.
                socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                io::copy_bidirectional(&mut socket, &mut tunnel).await?;
                anyhow::Ok(())
            }
            .await;
            match &result {
                Ok(()) => {
                    crate::log_debug!("SOCKS5 TCP closed", "addr" => peer, "reqAddr" => &target)
                }
                Err(error) => crate::log_warn!(
                    "SOCKS5 TCP error",
                    "addr" => peer,
                    "reqAddr" => &target,
                    "error" => error
                ),
            }
            result
        }
        1 => reject(&mut socket, 1).await,
        3 if !cfg.disable_udp => {
            crate::log_debug!("SOCKS5 UDP request", "addr" => peer);
            let result = associate(socket, client, &host, port).await;
            match &result {
                Ok(()) => crate::log_debug!("SOCKS5 UDP closed", "addr" => peer),
                Err(error) => {
                    crate::log_warn!("SOCKS5 UDP error", "addr" => peer, "error" => error)
                }
            }
            result
        }
        _ => reject(&mut socket, 7).await,
    }
}

async fn reject(socket: &mut TcpStream, code: u8) -> Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

async fn auth(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), cfg: &Proxy) -> Result<()> {
    ensure!(stream.read_u8().await? == 5, "expected SOCKS5");
    let methods = field(stream).await?;
    let method = if needs_auth(cfg) { 2 } else { 0 };
    if !methods.contains(&method) {
        stream.write_all(&[5, 255]).await?;
        bail!("no matching SOCKS5 authentication method");
    }
    stream.write_all(&[5, method]).await?;
    if method == 2 {
        let version = stream.read_u8().await?;
        let username = field(stream).await?;
        let password = field(stream).await?;
        let accepted = version == 1 && valid(cfg, &username, &password);
        stream.write_all(&[1, u8::from(!accepted)]).await?;
        ensure!(accepted, "invalid SOCKS5 credentials");
    }
    Ok(())
}

async fn field(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut data = vec![0; usize::from(input.read_u8().await?)];
    input.read_exact(&mut data).await?;
    Ok(data)
}

async fn address(mut input: impl AsyncRead + Unpin) -> Result<(String, u16)> {
    let host = match input.read_u8().await? {
        1 => Ipv4Addr::from(input.read_u32().await?).to_string(),
        3 => {
            let name = String::from_utf8(field(&mut input).await?)?;
            ensure!(domain(&name), "invalid domain");
            name
        }
        4 => format!("[{}]", Ipv6Addr::from(input.read_u128().await?)),
        _ => bail!("invalid address type"),
    };
    Ok((host, input.read_u16().await?))
}

fn encode(target: &str, out: &mut Vec<u8>) -> Result<()> {
    let port = if let Ok(addr) = target.parse::<SocketAddr>() {
        match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
        }
        addr.port()
    } else {
        let Some((name, port)) = target.rsplit_once(':') else {
            bail!("missing port")
        };
        ensure!(domain(name), "invalid domain");
        out.extend_from_slice(&[3, name.len() as u8]);
        out.extend_from_slice(name.as_bytes());
        port.parse()?
    };
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

async fn associate(mut control: TcpStream, client: &Client, host: &str, port: u16) -> Result<()> {
    let mut expected = control.peer_addr()?;
    expected.set_ip(expected.ip().to_canonical());
    expected.set_port(port);
    // The UDP sender must always share the control connection's IP, even
    // when the client gives a domain. Never resolve that name locally.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !ip.is_unspecified()
        && ip.to_canonical() != expected.ip()
    {
        return reject(&mut control, 2).await;
    }
    let Ok(mut session) = client.udp().await else {
        return reject(&mut control, 1).await;
    };
    let mut bind = control.local_addr()?;
    bind.set_ip(bind.ip().to_canonical());
    bind.set_port(0);
    let Ok(socket) = UdpSocket::bind(bind).await else {
        return reject(&mut control, 1).await;
    };
    let mut reply = vec![5, 0, 0];
    encode(&socket.local_addr()?.to_string(), &mut reply)?;
    control.write_all(&reply).await?;

    let mut buf = vec![0; 65536];
    loop {
        tokio::select! {
            _ = control.read_u8() => return Ok(()),
            datagram = socket.recv_from(&mut buf) => {
                let (size, peer) = datagram?;
                // A rejected datagram (e.g. over the tunnel's MTU) must neither
                // pin the source port nor tear down an existing association.
                if let Some((target, payload)) = unpack(expected, peer, &buf[..size]).await
                    && session.send(&target, payload).await.is_ok()
                {
                    expected = peer;
                }
            }
            datagram = session.recv() => {
                let (source, payload) = datagram?;
                if expected.port() == 0 { continue; }
                reply.clear();
                reply.extend_from_slice(&[0; 3]);
                if encode(&source, &mut reply).is_ok() {
                    reply.extend_from_slice(&payload);
                    socket.send_to(&reply, expected).await?;
                }
            }
        }
    }
}

async fn unpack(expected: SocketAddr, peer: SocketAddr, packet: &[u8]) -> Option<(String, &[u8])> {
    if expected.ip() != peer.ip() || (expected.port() != 0 && expected.port() != peer.port()) {
        return None;
    }
    // RFC 1928 requires RSV to be zero. Fragmented datagrams (FRAG != 0) are
    // dropped without reassembly, matching upstream Hysteria v2.14.1, which
    // explicitly ignores any datagram with `Frag != 0`.
    let mut data = packet.strip_prefix(&[0, 0, 0])?;
    let (host, port) = address(&mut data).await.ok()?;
    if port == 0 || data.is_empty() {
        return None;
    }
    Some((format!("{host}:{port}"), data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn handshake_uses_configured_method_and_leaves_request_bytes() {
        let cfg = Proxy {
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        for (config, input, output, accepted) in [
            (&Proxy::default(), &[5, 1, 0, 99][..], &[5, 0][..], true),
            (&cfg, &[5, 1, 0], &[5, 255], false),
            (
                &cfg,
                &[5, 2, 0, 2, 1, 1, b'u', 1, b'p', 99],
                &[5, 2, 1, 0],
                true,
            ),
            (&cfg, &[5, 1, 2, 1, 1, b'u', 1, b'x'], &[5, 2, 1, 1], false),
        ] {
            let (mut server, mut client) = duplex(32);
            client.write_all(input).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(auth(&mut server, config).await.is_ok(), accepted);
            if accepted {
                assert_eq!(server.read_u8().await.unwrap(), 99);
            }
            drop(server);
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, output);
        }
    }

    #[tokio::test]
    async fn addresses_round_trip_and_reject_ambiguous_domains() {
        for target in ["127.0.0.1:1234", "[2001:db8::1]:443", "example.net:53"] {
            let mut bytes = Vec::new();
            encode(target, &mut bytes).unwrap();
            let (host, port) = address(&bytes[..]).await.unwrap();
            assert_eq!(format!("{host}:{port}"), target);
        }
        for packet in [
            &[3, 0, 0, 80][..],
            &[3, 3, b'a', b':', b'b', 0, 80],
            &[4, 0, 0],
            &[2, 0, 80],
        ] {
            assert!(address(packet).await.is_err());
        }
    }

    #[tokio::test]
    async fn udp_checks_ip_port_and_rejects_fragments_or_empty_packets() {
        let expected = "127.0.0.1:0".parse().unwrap();
        let peer = "127.0.0.1:9001".parse().unwrap();
        let packet = &[0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 42];
        assert!(
            unpack(expected, "127.0.0.2:9000".parse().unwrap(), packet)
                .await
                .is_none()
        );
        assert!(
            unpack(expected, peer, &[0, 0, 1, 1, 127, 0, 0, 1, 0, 53, 42])
                .await
                .is_none()
        );
        assert!(unpack(expected, peer, &packet[..7]).await.is_none());
        assert!(unpack(expected, peer, &packet[..10]).await.is_none());
        let (target, data) = unpack(expected, peer, packet).await.unwrap();
        assert_eq!((target.as_str(), data), ("127.0.0.1:53", &[42][..]));
        assert!(
            unpack(peer, "127.0.0.1:9002".parse().unwrap(), packet)
                .await
                .is_none()
        );
    }
}
