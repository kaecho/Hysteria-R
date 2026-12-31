//! Salamander and Gecko packet obfuscation. QUIC/TLS provides authentication
//! and confidentiality; these layers only reshape UDP datagrams.
use crate::{
    config::{Gecko as GeckoConfig, Obfs},
    hop::{HopConfig, HopSocket},
};
use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

const SALT: usize = 8;
type State = Blake2b<U32>;

const GECKO_HEADER: usize = 5;
const GECKO_FLAG: u8 = 0x80;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
const GECKO_QUEUE_LIMIT: usize = 1024;

fn raw_socket(bind: SocketAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let runtime = TokioRuntime;
    let raw = std::net::UdpSocket::bind(bind)?;
    raw.set_nonblocking(true)?;
    runtime.wrap_udp_socket(raw)
}

/// Server-side endpoint with an explicit QUIC [`quinn::EndpointConfig`].
pub fn endpoint_with_config(
    bind: SocketAddr,
    server: Option<quinn::ServerConfig>,
    options: &Option<Obfs>,
    endpoint_config: quinn::EndpointConfig,
) -> io::Result<Endpoint> {
    let socket = wrap_obfs(raw_socket(bind)?, options)?;
    Endpoint::new_with_abstract_socket(endpoint_config, server, socket, Arc::new(TokioRuntime))
}

/// Client-side endpoint, optionally hopping over a server port range.
#[allow(dead_code)]
pub fn client_endpoint(
    bind: SocketAddr,
    server: SocketAddr,
    options: &Option<Obfs>,
    hop: Option<HopConfig>,
) -> io::Result<Endpoint> {
    client_endpoint_with_config_and_sockopts(
        bind,
        server,
        options,
        hop,
        Default::default(),
        &crate::config::Sockopts::default(),
    )
}

/// Client-side endpoint with an explicit QUIC endpoint configuration and
/// socket options. The same options are applied to every socket created by
/// port hopping.
pub fn client_endpoint_with_config_and_sockopts(
    bind: SocketAddr,
    server: SocketAddr,
    options: &Option<Obfs>,
    hop: Option<HopConfig>,
    endpoint_config: quinn::EndpointConfig,
    sockopts: &crate::config::Sockopts,
) -> io::Result<Endpoint> {
    let base: Arc<dyn AsyncUdpSocket> = if let Some(hop) = hop {
        let opts = sockopts.clone();
        let factory = move |addr: SocketAddr| -> io::Result<Arc<tokio::net::UdpSocket>> {
            let raw = crate::sockopts::bind_udp(addr, &opts)?;
            Ok(Arc::new(tokio::net::UdpSocket::from_std(raw)?))
        };
        HopSocket::new_with_factory(bind, server, hop, factory)?
    } else {
        let raw = crate::sockopts::bind_udp(bind, sockopts)?;
        TokioRuntime.wrap_udp_socket(raw)?
    };
    let socket = wrap_obfs(base, options)?;
    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, Arc::new(TokioRuntime))
}

pub(crate) fn wrap_obfs(
    socket: Arc<dyn AsyncUdpSocket>,
    options: &Option<Obfs>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let Some(obfs) = options else {
        return Ok(socket);
    };
    obfs.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    match obfs.kind.as_str() {
        "plain" => Ok(socket),
        "salamander" => {
            let password = obfs.password().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing obfs password")
            })?;
            Ok(Arc::new(Salamander::new(socket, password.as_bytes())))
        }
        "gecko" => {
            let gecko = obfs
                .gecko
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing obfs.gecko"))?;
            let inner = Arc::new(Salamander::new(socket, gecko.password.as_bytes()));
            Ok(Arc::new(Gecko::new(inner, gecko)?))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported obfs type {other}"),
        )),
    }
}

struct Salamander {
    socket: Arc<dyn AsyncUdpSocket>,
    base: State,
}

impl Salamander {
    fn new(socket: Arc<dyn AsyncUdpSocket>, password: &[u8]) -> Self {
        Self {
            socket,
            base: State::new().chain_update(password),
        }
    }
}

impl fmt::Debug for Salamander {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Salamander").finish_non_exhaustive()
    }
}

fn transform(base: &State, frame: &mut [u8]) {
    let (salt, data) = frame.split_at_mut(SALT);
    let mask = base.clone().chain_update(salt).finalize();
    for (byte, k) in data.iter_mut().zip(mask.iter().cycle()) {
        *byte ^= k;
    }
}

// GRO can return several datagrams per buffer. Remove each independent salt
// and update the stride before giving the compacted buffer to Quinn.
fn unpack(base: &State, buf: &mut [u8], meta: &mut RecvMeta) {
    if meta.stride <= SALT {
        meta.len = 0;
        return;
    }
    let mut written = 0;
    for start in (0..meta.len).step_by(meta.stride) {
        let end = (start + meta.stride).min(meta.len);
        if end - start <= SALT {
            break;
        }
        transform(base, &mut buf[start..end]);
        buf.copy_within(start + SALT..end, written);
        written += end - start - SALT;
    }
    meta.len = written;
    meta.stride -= SALT;
}

impl AsyncUdpSocket for Salamander {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.contents.is_empty() {
            return Ok(());
        }
        // max_transmit_segments is 1, so each call represents a single datagram.
        let mut data = Vec::with_capacity(tx.contents.len() + SALT);
        let mut salt = [0; SALT];
        getrandom::fill(&mut salt).map_err(|_| io::Error::other("random salt unavailable"))?;
        data.extend_from_slice(&salt);
        data.extend_from_slice(tx.contents);
        transform(&self.base, &mut data);
        self.socket.try_send(&Transmit {
            contents: &data,
            segment_size: None,
            ..*tx
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.socket.poll_recv(cx, bufs, meta))?;
        for (buf, m) in bufs.iter_mut().zip(meta).take(n) {
            unpack(&self.base, buf, m);
        }
        Poll::Ready(Ok(n))
    }
}

#[derive(Debug)]
struct Partial {
    started: Instant,
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    size: usize,
}

#[derive(Default)]
struct Reassembly {
    pending: HashMap<(SocketAddr, u8), Partial>,
    per_source: HashMap<SocketAddr, usize>,
    queue: VecDeque<(Vec<u8>, SocketAddr)>,
}

struct Gecko {
    inner: Arc<dyn AsyncUdpSocket>,
    min_packet: usize,
    max_packet: usize,
    msg_id: AtomicU32,
    state: Mutex<Reassembly>,
}

impl Gecko {
    fn new(inner: Arc<dyn AsyncUdpSocket>, cfg: &GeckoConfig) -> io::Result<Self> {
        let min_packet = usize::from(cfg.min_packet_size.unwrap_or(512));
        let max_packet = usize::from(cfg.max_packet_size.unwrap_or(1200));
        if min_packet == 0 || min_packet > max_packet || max_packet > 2048 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Gecko packet size range",
            ));
        }
        Ok(Self {
            inner,
            min_packet,
            max_packet,
            msg_id: AtomicU32::new(1),
            state: Mutex::new(Reassembly::default()),
        })
    }

    fn random_pad_len(&self, chunk_len: usize) -> u16 {
        let base = SALT + GECKO_HEADER + chunk_len;
        let low = self.min_packet.max(base);
        if low > self.max_packet {
            return 0;
        }
        let choices = self.max_packet - low + 1;
        u16::try_from(low - base + fastrand::usize(..choices)).unwrap_or(0)
    }

    fn fragment(&self, data: &[u8], tx: &Transmit<'_>) -> io::Result<()> {
        let chunks = fastrand::usize(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).min(data.len().max(2));
        let chunk_size = data.len() / chunks;
        let msg_id = self.msg_id.fetch_add(1, Ordering::Relaxed) as u8;
        for index in 0..chunks {
            let start = index * chunk_size;
            let end = if index + 1 == chunks {
                data.len()
            } else {
                start + chunk_size
            };
            let chunk = &data[start..end];
            let pad = self.random_pad_len(chunk.len());
            let mut frame = vec![0u8; GECKO_HEADER + usize::from(pad) + chunk.len()];
            frame[0] = GECKO_FLAG;
            frame[1] = msg_id;
            frame[2] = ((index as u8) << 4) | (chunks as u8 & 0x0f);
            frame[3..5].copy_from_slice(&pad.to_be_bytes());
            if pad > 0 {
                fastrand::fill(&mut frame[GECKO_HEADER..GECKO_HEADER + usize::from(pad)]);
            }
            frame[GECKO_HEADER + usize::from(pad)..].copy_from_slice(chunk);
            self.inner.try_send(&Transmit {
                destination: tx.destination,
                ecn: tx.ecn,
                contents: &frame,
                segment_size: None,
                src_ip: tx.src_ip,
            })?;
        }
        Ok(())
    }

    fn decode(&self, segment: &[u8], source: SocketAddr) {
        if segment.is_empty() {
            return;
        }
        if segment[0] & GECKO_FLAG == 0 {
            self.enqueue(segment.to_vec(), source);
            return;
        }
        if segment.len() < GECKO_HEADER {
            return;
        }
        let msg_id = segment[1];
        let chunk_index = usize::from(segment[2] >> 4);
        let total = usize::from(segment[2] & 0x0f);
        let pad = usize::from(u16::from_be_bytes([segment[3], segment[4]]));
        if !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&total)
            || chunk_index >= total
            || GECKO_HEADER + pad > segment.len()
        {
            return;
        }
        let payload = &segment[GECKO_HEADER + pad..];
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state
            .pending
            .retain(|_, p| now.duration_since(p.started) < GECKO_TTL);
        let key = (source, msg_id);
        if !state.pending.contains_key(&key) {
            if state.pending.len() >= GECKO_MAX_REASSEMBLY {
                let oldest = state
                    .pending
                    .iter()
                    .min_by_key(|(_, p)| p.started)
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    state.pending.remove(&oldest);
                    if let Some(count) = state.per_source.get_mut(&oldest.0) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            state.per_source.remove(&oldest.0);
                        }
                    }
                }
            }
            let count = state.per_source.entry(source).or_default();
            if *count >= GECKO_MAX_PER_SOURCE {
                return;
            }
            *count += 1;
            state.pending.insert(
                key,
                Partial {
                    started: now,
                    chunks: vec![None; total],
                    received: 0,
                    size: 0,
                },
            );
        }
        let mut complete = false;
        let mut drop_key = false;
        if let Some(partial) = state.pending.get_mut(&key) {
            if partial.chunks.len() != total || partial.chunks[chunk_index].is_some() {
                return;
            }
            partial.size = partial.size.saturating_add(payload.len());
            if partial.size > 4096 {
                drop_key = true;
            } else {
                partial.chunks[chunk_index] = Some(payload.to_vec());
                partial.received += 1;
                complete = partial.received == total;
            }
        }
        if drop_key {
            state.pending.remove(&key);
            if let Some(count) = state.per_source.get_mut(&source) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_source.remove(&source);
                }
            }
            return;
        }
        if !complete {
            return;
        }
        let Some(partial) = state.pending.remove(&key) else {
            return;
        };
        if let Some(count) = state.per_source.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_source.remove(&source);
            }
        }
        let mut data = Vec::with_capacity(partial.size);
        for chunk in partial.chunks {
            let Some(chunk) = chunk else {
                return;
            };
            data.extend_from_slice(&chunk);
        }
        state.queue.push_back((data, source));
        while state.queue.len() > GECKO_QUEUE_LIMIT {
            state.queue.pop_front();
        }
    }

    fn enqueue(&self, data: Vec<u8>, source: SocketAddr) {
        let mut state = self.state.lock().unwrap();
        state.queue.push_back((data, source));
        while state.queue.len() > GECKO_QUEUE_LIMIT {
            state.queue.pop_front();
        }
    }

    fn drain(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut state = self.state.lock().unwrap();
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            let Some((data, source)) = state.queue.pop_front() else {
                break;
            };
            let buf: &mut [u8] = &mut bufs[count];
            if data.len() > buf.len() {
                continue;
            }
            buf[..data.len()].copy_from_slice(&data);
            meta[count] = RecvMeta {
                addr: source,
                len: data.len(),
                stride: data.len(),
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        count
    }
}

impl fmt::Debug for Gecko {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gecko")
            .field("min_packet", &self.min_packet)
            .field("max_packet", &self.max_packet)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Gecko {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.contents.is_empty() {
            return Ok(());
        }
        if tx.contents.len() < 2 || tx.contents[0] & GECKO_FLAG == 0 {
            return self.inner.try_send(tx);
        }
        self.fragment(tx.contents, tx)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let ready = self.drain(bufs, meta);
        if ready > 0 {
            return Poll::Ready(Ok(ready));
        }
        loop {
            let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
            if n == 0 {
                continue;
            }
            for (buf, m) in bufs.iter().zip(meta.iter()).take(n) {
                if m.stride == 0 || m.len == 0 {
                    continue;
                }
                let source = m.addr;
                let mut start = 0;
                while start < m.len {
                    let end = (start + m.stride).min(m.len);
                    self.decode(&buf[start..end], source);
                    start += m.stride;
                }
            }
            let ready = self.drain(bufs, meta);
            if ready > 0 {
                return Poll::Ready(Ok(ready));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_salts_in_a_gro_batch() {
        let state = State::new().chain_update(b"pass");
        let mut input = b"12345678dataabcdefghmore01234567hi".to_vec();
        for chunk in input.chunks_mut(12) {
            transform(&state, chunk);
        }
        let mut meta = RecvMeta {
            len: input.len(),
            stride: 12,
            ..Default::default()
        };
        unpack(&state, &mut input, &mut meta);
        assert_eq!(&input[..meta.len], b"datamorehi");
        assert_eq!(meta.stride, 4);
        meta.stride = 0;
        unpack(&state, &mut input, &mut meta);
        assert_eq!(meta.len, 0);
    }

    #[test]
    fn gecko_reassembles_out_of_order_chunks_and_passes_short_headers() {
        let source: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let gecko = Gecko::new(
            Arc::new(DummySocket),
            &GeckoConfig {
                password: "test-password".into(),
                min_packet_size: Some(64),
                max_packet_size: Some(512),
            },
        )
        .unwrap();
        // A short-header QUIC packet passes through unchanged.
        gecko.decode(&[0x40, 1, 2, 3], source);
        assert_eq!(gecko.drain(&mut [], &mut []), 0);
        let mut state = gecko.state.lock().unwrap();
        let (packet, _) = state.queue.pop_front().unwrap();
        assert_eq!(packet, vec![0x40, 1, 2, 3]);
        drop(state);

        // Two fragments delivered in reverse order reassemble.
        gecko.decode(&[0x80, 7, 0x12, 0, 0, b'c', b'd'], source);
        assert_eq!(gecko.drain(&mut [], &mut []), 0);
        gecko.decode(&[0x80, 7, 0x02, 0, 0, b'a', b'b'], source);
        let mut buf = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        assert_eq!(gecko.drain(&mut bufs, &mut meta), 1);
        assert_eq!(&buf[..meta[0].len], b"abcd");
        assert_eq!(meta[0].addr, source);
    }

    #[test]
    fn gecko_rejects_malformed_and_bounds_reassembly() {
        let source: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let gecko = Gecko::new(
            Arc::new(DummySocket),
            &GeckoConfig {
                password: "test-password".into(),
                min_packet_size: None,
                max_packet_size: None,
            },
        )
        .unwrap();
        for frame in [
            &[0x80][..],
            &[0x80, 1, 0x10, 0, 0][..],  // total=0
            &[0x80, 1, 0x12, 0, 99][..], // padding beyond frame
            &[0x80, 1, 0x22, 0, 0][..],  // index >= total
            &[0x80, 1, 0x92, 0, 0][..],  // total > max
        ] {
            gecko.decode(frame, source);
        }
        assert!(gecko.state.lock().unwrap().pending.is_empty());
        for msg in 0..=GECKO_MAX_PER_SOURCE {
            gecko.decode(&[0x80, msg as u8, 0x12, 0, 0], source);
        }
        assert_eq!(
            gecko.state.lock().unwrap().pending.len(),
            GECKO_MAX_PER_SOURCE
        );
    }

    #[derive(Debug)]
    struct DummySocket;
    impl AsyncUdpSocket for DummySocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }
        fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }
}
