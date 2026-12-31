//! Client-side UDP port hopping for Hysteria 2.
//!
//! Each hop binds a fresh ephemeral UDP socket and switches the destination to a
//! random port from the configured port union. The previous socket stays alive
//! until the next hop so in-flight replies are not lost. Every received datagram
//! is presented to Quinn with the original logical server address, which lets
//! Quinn treat the hop as a path migration without seeing an unknown remote.
use std::{
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{net::UdpSocket, sync::watch, time::sleep};

type WaitFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
type SocketFactory = Arc<dyn Fn(SocketAddr) -> io::Result<Arc<UdpSocket>> + Send + Sync>;

const DEFAULT_MIN_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_MAX_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct HopConfig {
    pub ports: Vec<u16>,
    pub min_interval: Duration,
    pub max_interval: Duration,
}

impl HopConfig {
    pub fn new(
        ports: Vec<u16>,
        min_interval: Option<Duration>,
        max_interval: Option<Duration>,
    ) -> Self {
        let min = min_interval.unwrap_or(DEFAULT_MIN_INTERVAL);
        let max = max_interval.unwrap_or(DEFAULT_MAX_INTERVAL);
        Self {
            ports,
            min_interval: min,
            max_interval: max.max(min),
        }
    }

    fn next_interval(&self) -> Duration {
        let min = self.min_interval.as_nanos();
        let max = self.max_interval.as_nanos();
        if max <= min {
            return self.min_interval;
        }
        let span = u64::try_from(max - min).unwrap_or(u64::MAX);
        let extra = if span == u64::MAX {
            fastrand::u64(..)
        } else {
            fastrand::u64(0..=span)
        };
        Duration::from_nanos(u64::try_from(min).unwrap_or(u64::MAX).saturating_add(extra))
    }
}

struct Inner {
    current: Arc<UdpSocket>,
    previous: Option<Arc<UdpSocket>>,
    target_port: u16,
    logical_remote: SocketAddr,
    generation: u64,
    closed: bool,
}

pub struct HopSocket {
    inner: Mutex<Inner>,
    bind: SocketAddr,
    config: HopConfig,
    generation_tx: watch::Sender<u64>,
    recv_waker: Mutex<Option<Waker>>,
    factory: SocketFactory,
}

impl fmt::Debug for HopSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopSocket")
            .field("bind", &self.bind)
            .field("ports", &self.config.ports.len())
            .finish_non_exhaustive()
    }
}

impl HopSocket {
    /// Create a hopping socket. The first configured port is used for the initial
    /// packets; subsequent hops pick a random port from the union.
    ///
    /// The client endpoint uses [`HopSocket::new_with_factory`] so `sockopts`
    /// apply to every hop; this convenience constructor is kept for callers
    /// that do not need custom socket options.
    #[allow(dead_code)]
    pub fn new(
        bind: SocketAddr,
        logical_remote: SocketAddr,
        config: HopConfig,
    ) -> io::Result<Arc<Self>> {
        Self::new_with_factory(bind, logical_remote, config, bind_udp)
    }

    /// Like [`HopSocket::new`], but every socket (the initial one and each hop)
    /// is created by `factory`.
    ///
    /// This lets callers apply socket options (for example `sockopts`) to
    /// hopping sockets exactly as they do to the non-hopping endpoint. The
    /// factory must return a non-blocking Tokio UDP socket bound to `bind`.
    pub fn new_with_factory<F>(
        bind: SocketAddr,
        logical_remote: SocketAddr,
        config: HopConfig,
        factory: F,
    ) -> io::Result<Arc<Self>>
    where
        F: Fn(SocketAddr) -> io::Result<Arc<UdpSocket>> + Send + Sync + 'static,
    {
        if config.ports.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no port hopping ports",
            ));
        }
        let initial = factory(bind)?;
        let target_port = config.ports[0];
        let (generation_tx, _) = watch::channel(0u64);
        let socket = Arc::new(Self {
            inner: Mutex::new(Inner {
                current: initial,
                previous: None,
                target_port,
                logical_remote,
                generation: 0,
                closed: false,
            }),
            bind,
            config,
            generation_tx,
            recv_waker: Mutex::new(None),
            factory: Arc::new(factory),
        });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&socket);
            handle.spawn(async move {
                loop {
                    let Some(state) = weak.upgrade() else {
                        return;
                    };
                    let interval = state.config.next_interval();
                    drop(state);
                    sleep(interval).await;
                    let Some(state) = weak.upgrade() else {
                        return;
                    };
                    if !state.hop().await {
                        return;
                    }
                }
            });
        }
        Ok(socket)
    }

    fn current_socket(&self) -> Option<(Arc<UdpSocket>, u64)> {
        let inner = self.inner.lock().unwrap();
        (!inner.closed).then(|| (inner.current.clone(), inner.generation))
    }

    async fn hop(&self) -> bool {
        let bind = self.bind;
        let Ok(new_socket) = (self.factory)(bind) else {
            return true;
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return false;
        }
        let ports = &self.config.ports;
        let mut next = inner.target_port;
        if ports.len() > 1 {
            for _ in 0..8 {
                let candidate = ports[fastrand::usize(..ports.len())];
                if candidate != inner.target_port {
                    next = candidate;
                    break;
                }
            }
            if next == inner.target_port {
                next = ports
                    .iter()
                    .copied()
                    .find(|&p| p != inner.target_port)
                    .unwrap_or(next);
            }
        }
        // Keep exactly one previous socket. Dropping it closes its descriptor;
        // any poller still holding a clone will observe the error and retry.
        inner.previous = Some(std::mem::replace(&mut inner.current, new_socket));
        inner.target_port = next;
        inner.generation = inner.generation.wrapping_add(1);
        let generation = inner.generation;
        drop(inner);
        let _ = self.generation_tx.send(generation);
        // A new socket needs a fresh recv poll. The previous poll registered
        // its waker on the old socket, which may never become readable again.
        if let Some(waker) = self.recv_waker.lock().unwrap().take() {
            waker.wake();
        }
        true
    }
}

#[allow(dead_code)]
fn bind_udp(bind: SocketAddr) -> io::Result<Arc<UdpSocket>> {
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    Ok(Arc::new(UdpSocket::from_std(socket)?))
}

fn poll_socket(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    logical_remote: SocketAddr,
) -> Poll<io::Result<usize>> {
    let buf: &mut [u8] = &mut bufs[0];
    let mut read = tokio::io::ReadBuf::new(buf);
    let _addr = ready!(socket.poll_recv_from(cx, &mut read))?;
    let n = read.filled().len();
    meta[0] = RecvMeta {
        addr: logical_remote,
        len: n,
        stride: n,
        ecn: None,
        dst_ip: None,
    };
    Poll::Ready(Ok(1))
}

impl AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(HopPoller {
            state: self,
            wait: Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let inner = self.inner.lock().unwrap();
        if inner.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "hopping socket closed",
            ));
        }
        let socket = inner.current.clone();
        let target = SocketAddr::new(inner.logical_remote.ip(), inner.target_port);
        let destination = if target.is_ipv4() == transmit.destination.is_ipv4() {
            target
        } else {
            transmit.destination
        };
        drop(inner);
        let n = socket.try_send_to(transmit.contents, destination)?;
        if n != transmit.contents.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        *self.recv_waker.lock().unwrap() = Some(cx.waker().clone());
        let (current, previous, logical) = {
            let inner = self.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "hopping socket closed",
                )));
            }
            (
                inner.current.clone(),
                inner.previous.clone(),
                inner.logical_remote,
            )
        };
        match poll_socket(&current, cx, bufs, meta, logical) {
            Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        if let Some(previous) = previous {
            match poll_socket(&previous, cx, bufs, meta, logical) {
                Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
                // The previous socket may have been closed by a newer hop; its
                // pending error must not tear down the active path.
                Poll::Ready(Err(_)) => {
                    let mut inner = self.inner.lock().unwrap();
                    if inner
                        .previous
                        .as_ref()
                        .is_some_and(|p| Arc::ptr_eq(p, &previous))
                    {
                        inner.previous = None;
                    }
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.lock().unwrap().current.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

struct HopPoller {
    state: Arc<HopSocket>,
    wait: Mutex<Option<WaitFuture>>,
}

impl fmt::Debug for HopPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for HopPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wait = self.wait.lock().unwrap();
        if wait.is_none() {
            let state = self.state.clone();
            let mut generation_rx = state.generation_tx.subscribe();
            *wait = Some(Box::pin(async move {
                loop {
                    let Some((socket, generation)) = state.current_socket() else {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "hopping socket closed",
                        ));
                    };
                    enum Step {
                        Writable(io::Result<()>),
                        Changed(bool),
                    }
                    let step = {
                        let changed = generation_rx.changed();
                        tokio::pin!(changed);
                        tokio::select! {
                            result = socket.writable() => Step::Writable(result),
                            changed = &mut changed => Step::Changed(changed.is_ok()),
                        }
                    };
                    match step {
                        Step::Writable(result) => {
                            if state.current_socket().is_some_and(|(_, g)| g == generation) {
                                return result;
                            }
                        }
                        Step::Changed(true) => {
                            let _ = generation_rx.borrow_and_update();
                        }
                        Step::Changed(false) => {
                            return Err(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "hopping socket closed",
                            ));
                        }
                    }
                }
            }));
        }
        let result = ready!(wait.as_mut().unwrap().as_mut().poll(cx));
        *wait = None;
        Poll::Ready(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_is_within_bounds() {
        let config = HopConfig::new(
            vec![1000, 1001],
            Some(Duration::from_secs(5)),
            Some(Duration::from_secs(9)),
        );
        for _ in 0..1000 {
            let interval = config.next_interval();
            assert!(interval >= Duration::from_secs(5));
            assert!(interval <= Duration::from_secs(9));
        }
    }

    #[tokio::test]
    async fn custom_factory_is_used_for_initial_socket_and_hops() -> io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_factory = calls.clone();
        let front_a = UdpSocket::bind("127.0.0.1:0").await?;
        let front_b = UdpSocket::bind("127.0.0.1:0").await?;
        let port_a = front_a.local_addr()?.port();
        let port_b = front_b.local_addr()?.port();
        let state = HopSocket::new_with_factory(
            "127.0.0.1:0".parse().unwrap(),
            SocketAddr::new("127.0.0.1".parse().unwrap(), port_a),
            HopConfig::new(
                vec![port_a, port_b],
                Some(Duration::from_secs(5)),
                Some(Duration::from_secs(5)),
            ),
            move |bind| {
                calls_for_factory.fetch_add(1, Ordering::SeqCst);
                bind_udp(bind)
            },
        )?;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(state.hop().await);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn hops_source_and_destination_ports() -> io::Result<()> {
        // Bind two front sockets, like a firewall redirecting a port range to
        // the real server port.
        let front_a = UdpSocket::bind("127.0.0.1:0").await?;
        let front_b = UdpSocket::bind("127.0.0.1:0").await?;
        let port_a = front_a.local_addr()?.port();
        let port_b = front_b.local_addr()?.port();
        let state = HopSocket::new(
            "127.0.0.1:0".parse().unwrap(),
            SocketAddr::new("127.0.0.1".parse().unwrap(), port_a),
            HopConfig::new(
                vec![port_a, port_b],
                Some(Duration::from_secs(5)),
                Some(Duration::from_secs(5)),
            ),
        )?;
        let logical = SocketAddr::new("127.0.0.1".parse().unwrap(), port_a);
        let transmit = Transmit {
            destination: logical,
            ecn: None,
            contents: b"hello",
            segment_size: None,
            src_ip: None,
        };
        async fn send(state: &HopSocket, tx: &Transmit<'_>) -> io::Result<()> {
            loop {
                match state.try_send(tx) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Some((socket, _)) = state.current_socket() {
                            socket.writable().await?;
                        } else {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        // The initial destination is the first port.
        send(&state, &transmit).await?;
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), front_a.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "front_a did not receive"))??;
        assert_eq!(&buf[..n], b"hello");
        // The public API does not expose hop(); exercise it directly.
        assert!(state.hop().await);
        send(&state, &transmit).await?;
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), front_b.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "front_b did not receive"))??;
        assert_eq!(&buf[..n], b"hello");
        Ok(())
    }
}
