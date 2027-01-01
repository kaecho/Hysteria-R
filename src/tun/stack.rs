//! User-space TCP/UDP stack and flow forwarding for TUN mode.
//!
//! `netstack-smoltcp` turns IP packets read from the TUN device into TCP
//! streams and UDP datagrams while preserving arbitrary destination addresses
//! and ports. Accepted TCP streams are relayed to [`Client::tcp`] and UDP
//! datagrams are multiplexed per TUN source address over [`Client::udp`]
//! sessions. See [`crate::tun`] for the public API and lifecycle.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use netstack_smoltcp::{
    AnyIpPktFrame, Stack, StackBuilder, TcpListener, TcpStream,
    udp::{ReadHalf as UdpReadHalf, UdpMsg, WriteHalf as UdpWriteHalf},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::sleep,
};

use crate::{
    Client,
    tun::{config::TunConfig, icmp, logger::TunEventLogger},
};

/// Queue of packets waiting to be written to the TUN device.
const TUN_WRITE_QUEUE: usize = 1024;
/// Queue of UDP responses waiting to be injected into the user-space stack.
const UDP_WRITE_QUEUE: usize = 1024;
/// Per-session queue of outgoing UDP datagrams.
const UDP_FLOW_QUEUE: usize = 16;
/// Buffer size for each direction of a TCP relay.
const COPY_BUF_SIZE: usize = 32 * 1024;
/// Maximum concurrently relayed TCP flows. Each flow consumes two smoltcp
/// socket buffers, so this bounds per-process memory use.
const MAX_TCP_FLOWS: usize = 256;
/// Maximum concurrently active UDP sessions. This matches the client's
/// per-connection UDP association limit (`udp::MAX_SESSIONS = 128`), so a
/// single TUN client cannot exceed what the protocol layer can register.
const MAX_UDP_FLOWS: usize = 128;
/// Upper bound on a single UDP payload. Hysteria's datagram framing caps a
/// packet at 4096 bytes including its target address and headers, so larger
/// datagrams cannot be represented on the wire and are dropped.
const MAX_UDP_PAYLOAD: usize = 4096;

/// Build the netstack and spawn all packet/flow tasks.
///
/// Returns a [`JoinSet`] of critical tasks. The first task to finish (or fail)
/// terminates the TUN server; dropping the set aborts the remaining tasks and
/// every per-flow task owned by them.
pub(crate) fn spawn(
    client: Client,
    config: &TunConfig,
    tun_writer_io: tun::DeviceWriter,
    tun_reader_io: tun::DeviceReader,
    logger: Arc<dyn TunEventLogger>,
) -> Result<JoinSet<Result<()>>> {
    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        // smoltcp is built without `auto-icmp-echo-reply`, so echo requests
        // are answered by `tun::icmp` on the TUN read path. Enabling ICMP here
        // keeps the interface consistent if smoltcp gains that feature later.
        .enable_icmp(true)
        .mtu(config.mtu as usize)
        .build()
        .context("failed to create user-space network stack")?;
    let runner = runner.context("network stack TCP runner unavailable")?;
    let udp_socket = udp_socket.context("network stack UDP socket unavailable")?;
    let tcp_listener = tcp_listener.context("network stack TCP listener unavailable")?;

    let (stack_sink, stack_stream) = stack.split::<AnyIpPktFrame>();
    let (udp_read, udp_write) = udp_socket.split();

    let (tun_tx, tun_rx) = mpsc::channel::<Vec<u8>>(TUN_WRITE_QUEUE);
    let (udp_tx, udp_rx) = mpsc::channel::<UdpMsg>(UDP_WRITE_QUEUE);

    let mut tasks: JoinSet<Result<()>> = JoinSet::new();

    tasks.spawn(async move { tun_writer(tun_writer_io, tun_rx).await });
    tasks.spawn(async move { runner.await.context("network stack runner failed") });
    {
        let tun_tx = tun_tx.clone();
        let mtu = config.mtu as usize;
        tasks.spawn(async move { tun_reader(tun_reader_io, tun_tx, stack_sink, mtu).await });
    }
    {
        let tun_tx = tun_tx.clone();
        tasks.spawn(async move { stack_writer(tun_tx, stack_stream).await });
    }
    tasks.spawn(async move { udp_writer(udp_write, udp_rx).await });
    {
        let client = client.clone();
        let logger = logger.clone();
        let timeout = config.timeout;
        tasks.spawn(async move { tcp_accept(tcp_listener, client, logger, timeout).await });
    }
    {
        let client = client.clone();
        let logger = logger.clone();
        let timeout = config.timeout;
        tasks.spawn(async move { udp_dispatch(udp_read, udp_tx, client, logger, timeout).await });
    }
    // Only the spawned tasks hold senders from here on.
    drop(tun_tx);
    Ok(tasks)
}

async fn tun_writer(mut writer: tun::DeviceWriter, mut rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
    while let Some(packet) = rx.recv().await {
        writer
            .write_all(&packet)
            .await
            .context("failed to write packet to TUN device")?;
    }
    bail!("TUN writer channel closed")
}

async fn tun_reader(
    mut reader: tun::DeviceReader,
    tun_tx: mpsc::Sender<Vec<u8>>,
    mut stack_sink: SplitSink<Stack, AnyIpPktFrame>,
    mtu: usize,
) -> Result<()> {
    let mut buf = vec![0u8; mtu + 64];
    loop {
        let len = reader
            .read(&mut buf)
            .await
            .context("failed to read from TUN device")?;
        if len == 0 {
            continue;
        }
        let packet = &buf[..len];
        if let Some(reply) = icmp::echo_reply(packet) {
            tun_tx
                .send(reply)
                .await
                .map_err(|_| anyhow!("TUN writer closed"))?;
            continue;
        }
        match stack_sink.send(packet.to_vec()).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                // A malformed packet must not tear down the whole tunnel.
                continue;
            }
            Err(error) => return Err(error).context("network stack input channel closed"),
        }
    }
}

async fn stack_writer(
    tun_tx: mpsc::Sender<Vec<u8>>,
    mut stack_stream: SplitStream<Stack>,
) -> Result<()> {
    while let Some(frame) = stack_stream.next().await {
        let frame = frame.context("network stack output failed")?;
        if frame.is_empty() {
            continue;
        }
        tun_tx
            .send(frame)
            .await
            .map_err(|_| anyhow!("TUN writer closed"))?;
    }
    bail!("network stack output closed")
}

async fn udp_writer(mut udp_write: UdpWriteHalf, mut udp_rx: mpsc::Receiver<UdpMsg>) -> Result<()> {
    while let Some(message) = udp_rx.recv().await {
        udp_write
            .send(message)
            .await
            .context("network stack UDP output failed")?;
    }
    bail!("UDP writer channel closed")
}

async fn tcp_accept(
    mut listener: TcpListener,
    client: Client,
    logger: Arc<dyn TunEventLogger>,
    idle: Duration,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_TCP_FLOWS));
    let mut flows: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(done) = flows.join_next() => {
                if let Err(error) = done
                    && !error.is_cancelled()
                {
                    crate::log_warn!("TUN TCP task failed", "error" => error.to_string());
                }
            }
            item = listener.next() => {
                let Some((stream, source, destination)) = item else {
                    bail!("network stack TCP listener closed");
                };
                let addr = source.to_string();
                let req_addr = destination.to_string();
                logger.tcp_request(&addr, &req_addr);
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        let error = anyhow!("TCP flow limit ({MAX_TCP_FLOWS}) reached");
                        logger.tcp_error(&addr, &req_addr, Some(&error));
                        drop(stream);
                        continue;
                    }
                };
                let client = client.clone();
                let logger = logger.clone();
                let _ = flows.spawn(async move {
                    let _permit = permit;
                    let result = forward_tcp(client, stream, destination, idle).await;
                    logger.tcp_error(&addr, &req_addr, result.as_ref().err());
                });
            }
        }
    }
}

async fn forward_tcp(
    client: Client,
    stream: TcpStream,
    target: SocketAddr,
    idle: Duration,
) -> Result<()> {
    let target_text = target.to_string();
    let tunnel = client
        .tcp(&target_text)
        .await
        .with_context(|| format!("failed to open tunnel to {target_text}"))?;
    relay_io(stream, tunnel, idle).await
}

/// Relay bytes between two bidirectional streams, propagating half-closes and
/// closing the flow after `idle` without activity in either direction.
async fn relay_io<A, B>(a: A, b: B, idle: Duration) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let start = Instant::now();
    let activity = Arc::new(AtomicU64::new(0));
    let mut upload = Box::pin(pump(&mut a_read, &mut b_write, &activity, start));
    let mut download = Box::pin(pump(&mut b_read, &mut a_write, &activity, start));
    let mut upload_done = false;
    let mut download_done = false;
    loop {
        if upload_done && download_done {
            return Ok(());
        }
        let idle_deadline = {
            let last = Duration::from_millis(activity.load(Ordering::Relaxed));
            let idle_for = start.elapsed().saturating_sub(last);
            tokio::time::Instant::now() + idle.saturating_sub(idle_for)
        };
        tokio::select! {
            result = &mut upload, if !upload_done => {
                upload_done = true;
                result.context("TCP upload failed")?;
            }
            result = &mut download, if !download_done => {
                download_done = true;
                result.context("TCP download failed")?;
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                let last = Duration::from_millis(activity.load(Ordering::Relaxed));
                if start.elapsed().saturating_sub(last) >= idle {
                    return Ok(());
                }
            }
        }
    }
}

async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: &AtomicU64,
    start: Instant,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    loop {
        let read = reader.read(&mut buf).await?;
        if read == 0 {
            // Propagate the half-close instead of tearing down the other direction.
            writer.shutdown().await?;
            return Ok(());
        }
        writer.write_all(&buf[..read]).await?;
        activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

type UdpFlowSender = mpsc::Sender<(Vec<u8>, SocketAddr)>;

async fn udp_dispatch(
    mut reader: UdpReadHalf,
    stack_tx: mpsc::Sender<UdpMsg>,
    client: Client,
    logger: Arc<dyn TunEventLogger>,
    idle: Duration,
) -> Result<()> {
    let mut flows: HashMap<SocketAddr, UdpFlowSender> = HashMap::new();
    let mut tasks: JoinSet<(SocketAddr, Option<anyhow::Error>)> = JoinSet::new();
    loop {
        tokio::select! {
            Some(done) = tasks.join_next() => {
                match done {
                    Ok((source, error)) => {
                        flows.remove(&source);
                        let addr = source.to_string();
                        if let Some(error) = &error {
                            crate::log_warn!("TUN UDP error", "addr" => &addr, "error" => error);
                        }
                        logger.udp_error(&addr, error.as_ref());
                    }
                    Err(error) => {
                        if !error.is_cancelled() {
                            crate::log_warn!("TUN UDP task failed", "error" => error.to_string());
                        }
                    }
                }
            }
            item = reader.next() => {
                let Some((payload, source, destination)) = item else {
                    bail!("network stack UDP listener closed");
                };
                if payload.is_empty() {
                    continue;
                }
                flows.retain(|_, tx| !tx.is_closed());
                if let Some(tx) = flows.get(&source) {
                    // Datagram sockets are lossy by design; drop on backpressure.
                    let _ = tx.try_send((payload, destination));
                    continue;
                }
                if flows.len() >= MAX_UDP_FLOWS {
                    crate::log_warn!(
                        "TUN UDP flow limit reached; dropping datagram",
                        "limit" => MAX_UDP_FLOWS,
                        "addr" => source
                    );
                    continue;
                }
                let (tx, rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(UDP_FLOW_QUEUE);
                let _ = tx.try_send((payload, destination));
                flows.insert(source, tx);
                let addr = source.to_string();
                logger.udp_request(&addr);
                let client = client.clone();
                let stack_tx = stack_tx.clone();
                let _ = tasks.spawn(async move {
                    let error = udp_flow(client, source, rx, stack_tx, idle).await.err();
                    (source, error)
                });
            }
        }
    }
}

/// Forward all datagrams from one TUN source address through one UDP
/// association. The association supports multiple destinations, and response
/// source addresses are preserved when writing packets back to the TUN client.
async fn udp_flow(
    client: Client,
    source: SocketAddr,
    mut rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    stack_tx: mpsc::Sender<UdpMsg>,
    idle: Duration,
) -> Result<()> {
    let mut session = client.udp().await.context("failed to open UDP session")?;
    loop {
        let idle_sleep = sleep(idle);
        tokio::pin!(idle_sleep);
        tokio::select! {
            message = rx.recv() => {
                let Some((data, destination)) = message else {
                    return Ok(());
                };
                if data.is_empty() {
                    continue;
                }
                if data.len() > MAX_UDP_PAYLOAD {
                    crate::log_warn!(
                        "TUN UDP: dropping oversized datagram",
                        "bytes" => data.len(),
                        "addr" => source
                    );
                    continue;
                }
                session
                    .send(&destination.to_string(), &data)
                    .await
                    .context("failed to send UDP datagram")?;
            }
            response = session.recv() => {
                let (from, data) = response.context("failed to receive UDP datagram")?;
                let Ok(from_addr) = from.parse::<SocketAddr>() else {
                    // A packet written to the TUN needs an IP source address.
                    continue;
                };
                if from_addr.is_ipv4() != source.is_ipv4() {
                    continue;
                }
                stack_tx
                    .send((data.to_vec(), from_addr, source))
                    .await
                    .map_err(|_| anyhow!("network stack UDP writer closed"))?;
            }
            _ = &mut idle_sleep => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn relay_propagates_half_close_and_both_directions() {
        let (mut a_client, a_relay) = duplex(256);
        let (b_relay, mut b_client) = duplex(256);
        let relay =
            tokio::spawn(async move { relay_io(a_relay, b_relay, Duration::from_secs(5)).await });

        a_client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // A half-closes its write side; the FIN must reach B without closing
        // B's write side.
        a_client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        b_client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());

        // B can still send after receiving A's EOF.
        b_client.write_all(b"pong").await.unwrap();
        b_client.shutdown().await.unwrap();
        let mut got = Vec::new();
        a_client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"pong");

        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn relay_moves_data_larger_than_copy_buffer() {
        let (mut a_client, a_relay) = duplex(4096);
        let (b_relay, mut b_client) = duplex(4096);
        let relay =
            tokio::spawn(async move { relay_io(a_relay, b_relay, Duration::from_secs(10)).await });

        let payload: Vec<u8> = (0..(COPY_BUF_SIZE * 2 + 123))
            .map(|index| (index % 251) as u8)
            .collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            a_client.write_all(&payload).await.unwrap();
            a_client.shutdown().await.unwrap();
            let mut echo = Vec::new();
            a_client.read_to_end(&mut echo).await.unwrap();
            echo
        });
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = b_client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, expected);
        b_client.write_all(&received).await.unwrap();
        b_client.shutdown().await.unwrap();
        let echoed = writer.await.unwrap();
        assert_eq!(echoed, expected);
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn relay_closes_idle_connections() {
        let (_a_client, a_relay) = duplex(64);
        let (b_relay, _b_client) = duplex(64);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            relay_io(a_relay, b_relay, Duration::from_millis(100)),
        )
        .await
        .expect("relay should close after idle timeout")
        .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(90));
    }

    #[tokio::test]
    async fn relay_keeps_active_connection_past_idle_timeout() {
        let (mut a_client, a_relay) = duplex(64);
        let (b_relay, mut b_client) = duplex(64);
        let relay =
            tokio::spawn(
                async move { relay_io(a_relay, b_relay, Duration::from_millis(150)).await },
            );
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            a_client.write_all(b"x").await.unwrap();
            let mut byte = [0u8; 1];
            b_client.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"x");
        }
        a_client.shutdown().await.unwrap();
        b_client.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay should finish after both sides close")
            .unwrap()
            .unwrap();
    }
}
