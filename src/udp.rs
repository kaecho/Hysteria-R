use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use quinn::Connection;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::sleep};

use crate::{
    Client,
    client::Session,
    config::host_port,
    datagram::{self, Decoder, MAX_PACKET},
    outbound::{AddrEx, RequestInfo, UdpOutbound},
    server::Peer,
};
const MAX_SESSIONS: usize = 128;
type Message = (String, Bytes);
type Senders = HashMap<u32, mpsc::Sender<Message>>;

fn send(conn: &Connection, id: u32, packet: u16, target: &str, data: &[u8]) -> Result<()> {
    let mtu = conn.max_datagram_size().context("UDP unavailable")?;
    let frames =
        datagram::encode(id, packet, target, data, mtu).context("UDP packet too large or empty")?;
    for frame in frames {
        conn.send_datagram(frame)?;
    }
    Ok(())
}

/// One decoder per QUIC connection, independent of the number of proxy listeners.
pub(crate) struct Router {
    senders: Arc<Mutex<Senders>>,
    next: AtomicU32,
}

impl Router {
    pub fn start(conn: &Connection, drivers: &mut JoinSet<()>) -> Self {
        let router = Self {
            senders: Arc::default(),
            next: AtomicU32::new(1),
        };
        let map = router.senders.clone();
        let c = conn.clone();
        drivers.spawn(async move {
            let mut decoder = Decoder::default();
            while let Ok(frame) = c.read_datagram().await {
                if let Some((id, addr, data)) = decoder.push(frame)
                    && let Some(sender) = map.lock().unwrap().get(&id)
                {
                    let _ = sender.try_send((addr, data));
                }
            }
            map.lock().unwrap().clear();
        });
        router
    }

    pub fn register(&self, s: Arc<Session>) -> Result<UdpSession> {
        let mut peers = self.senders.lock().unwrap();
        ensure!(peers.len() < MAX_SESSIONS, "UDP session limit reached");
        let id = loop {
            let next = self.next.fetch_add(1, Ordering::Relaxed);
            if !peers.contains_key(&next) {
                break next;
            }
        };
        let (tx, rx) = mpsc::channel(64);
        peers.insert(id, tx);
        Ok(UdpSession {
            session: s,
            id,
            rx,
            packet: AtomicU16::new(1),
        })
    }
}

/// A UDP association supports multiple remote addresses. Drop releases its routing entry.
pub struct UdpSession {
    session: Arc<Session>,
    id: u32,
    rx: mpsc::Receiver<Message>,
    packet: AtomicU16,
}
impl UdpSession {
    pub async fn send(&self, target: &str, data: &[u8]) -> Result<()> {
        host_port(target, None)?;
        ensure!(
            !data.is_empty() && data.len() <= MAX_PACKET,
            "invalid UDP payload"
        );
        self.session.pacer.wait(data.len()).await;
        send(
            &self.session.conn,
            self.id,
            self.packet.fetch_add(1, Ordering::Relaxed),
            target,
            data,
        )
    }
    pub async fn recv(&mut self) -> Result<(String, Bytes)> {
        tokio::select! {
            item=self.rx.recv()=>item.context("UDP association closed"),
            _=self.session.conn.closed()=>bail!("UDP connection closed"),
        }
    }
}
impl Drop for UdpSession {
    fn drop(&mut self) {
        if let Some(udp) = &self.session.udp {
            udp.senders.lock().unwrap().remove(&self.id);
        }
    }
}

pub async fn forward(
    client: Client,
    socket: UdpSocket,
    remote: String,
    idle: Duration,
) -> Result<()> {
    let socket = Arc::new(socket);
    let remote: Arc<str> = remote.into();
    let mut tasks = JoinSet::new();
    let mut peers: HashMap<SocketAddr, mpsc::Sender<Bytes>> = HashMap::new();
    let mut buf = [0; MAX_PACKET + 1];
    loop {
        tokio::select! {
            Some(done)=tasks.join_next()=>{
                done?;
                peers.retain(|_,tx|!tx.is_closed());
            }
            msg=socket.recv_from(&mut buf)=>{
                let (n,addr)=msg?;
                if n==0 || n>MAX_PACKET{continue;}
                if peers.get(&addr).is_none_or(|tx|tx.is_closed()){
                    if peers.len()>=MAX_SESSIONS {continue;}
                    let (tx,rx)=mpsc::channel(16);
                    peers.insert(addr,tx);
                    crate::log_debug!("UDP forwarding connect", "addr" => addr);
                    let client=client.clone();
                    let socket=socket.clone();
                    let remote=remote.clone();
                    tasks.spawn(async move{
                        match local(client,&socket,addr,&remote,idle,rx).await{
                            Ok(())=>crate::log_debug!("UDP forwarding closed", "addr" => addr),
                            Err(e)=>crate::log_warn!("UDP forwarding error", "addr" => addr, "error" => e),
                        }
                    });
                }
                let _=peers[&addr].try_send(Bytes::copy_from_slice(&buf[..n]));
            }
        }
    }
}

async fn local(
    client: Client,
    socket: &UdpSocket,
    addr: SocketAddr,
    target: &str,
    idle: Duration,
    mut rx: mpsc::Receiver<Bytes>,
) -> Result<()> {
    let mut udp = client.udp().await?;
    let fixed = target.parse::<SocketAddr>().ok();
    loop {
        tokio::select! {
            Some(data)=rx.recv()=>udp.send(target,&data).await?,
            result=udp.recv()=>{
                let (from,data)=result?;
                if fixed.is_none() || fixed==from.parse().ok(){socket.send_to(&data,addr).await?;}
            }
            _=sleep(idle)=>return Ok(())
        }
    }
}

pub async fn serve(conn: &Connection, peer: &Peer, idle: Duration) -> Result<()> {
    let mut decoder = Decoder::default();
    let mut sessions = Senders::new();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(done)=tasks.join_next()=>{
                done?;
                sessions.retain(|_,tx|!tx.is_closed());
            }
            frame=conn.read_datagram()=>{
                let Some((id,target,data))=decoder.push(frame?) else { continue };
                if sessions.get(&id).is_none_or(|tx|tx.is_closed()){
                    if sessions.len()>=MAX_SESSIONS{continue;}
                    let (tx,rx)=mpsc::channel(16);
                    sessions.insert(id,tx);
                    crate::log_debug!(
                        "UDP request",
                        "addr" => peer.client_addr,
                        "id" => peer.auth_id.as_ref(),
                        "sessionID" => id,
                        "reqAddr" => &target
                    );
                    let peer=peer.clone();
                    let conn=conn.clone();
                    tasks.spawn(async move {
                        match relay(&conn,&peer,id,idle,rx).await{
                            Ok(())=>crate::log_debug!(
                                "UDP closed",
                                "addr" => peer.client_addr,
                                "id" => peer.auth_id.as_ref(),
                                "sessionID" => id
                            ),
                            Err(e)=>crate::log_warn!(
                                "UDP error",
                                "addr" => peer.client_addr,
                                "id" => peer.auth_id.as_ref(),
                                "sessionID" => id,
                                "error" => e
                            ),
                        }
                    });
                }
                let _=sessions[&id].try_send((target,data));
            }
        }
    }
}

enum Event {
    Input(Option<Message>),
    Recv(Result<(Vec<u8>, AddrEx)>),
}

/// State of one UDP session: sniffing of the first packets, resolver + ACL,
/// outbound selection and response address mapping.
struct Relay<'a> {
    conn: &'a Connection,
    peer: &'a Peer,
    id: u32,
    idle: Duration,
    info: Arc<RequestInfo>,
    outbound: Option<UdpOutbound>,
    /// Prepared request used for every packet when sniffing rewrote the
    /// destination (all packets of the session go to the sniffed target).
    override_req: Option<AddrEx>,
    /// Address reported back to the client for responses when the destination
    /// was rewritten (sniffing), so the client keeps its original session.
    reply_override: Option<String>,
    sniff_started: bool,
    sniff_done: bool,
    sniff_target: Option<String>,
    held: Vec<Message>,
    cache: Option<(String, AddrEx)>,
    allowed_addrs: HashSet<SocketAddr>,
    filter_responses: bool,
    reverse: HashMap<SocketAddr, String>,
    packet: u16,
    expires: tokio::time::Instant,
}

impl<'a> Relay<'a> {
    fn new(conn: &'a Connection, peer: &'a Peer, id: u32, idle: Duration) -> Self {
        Self {
            conn,
            peer,
            id,
            idle,
            info: RequestInfo::new(peer.auth_id.clone(), Some(peer.client_addr)),
            outbound: None,
            override_req: None,
            reply_override: None,
            sniff_started: false,
            sniff_done: false,
            sniff_target: None,
            held: Vec::new(),
            cache: None,
            allowed_addrs: HashSet::new(),
            filter_responses: false,
            reverse: HashMap::new(),
            packet: 0,
            expires: tokio::time::Instant::now() + idle,
        }
    }

    fn touch(&mut self) {
        self.expires = tokio::time::Instant::now() + self.idle;
    }

    /// Remember the addresses a request may receive responses from, and map
    /// hijacked destinations back to the client's original target.
    fn register(&mut self, original_target: &str, req: &AddrEx, direct: bool) {
        let ipv4 = req.resolve.as_ref().and_then(|r| r.ipv4);
        let ipv6 = req.resolve.as_ref().and_then(|r| r.ipv6);
        let hijacked = original_host(original_target) != req.host;
        let mut addrs = Vec::new();
        if let Some(v4) = ipv4 {
            addrs.push(SocketAddr::new(IpAddr::V4(v4), req.port));
        }
        if let Some(v6) = ipv6 {
            addrs.push(SocketAddr::new(IpAddr::V6(v6), req.port));
        }
        if direct {
            for addr in addrs {
                self.allowed_addrs.insert(addr);
                if hijacked {
                    self.reverse.insert(addr, original_target.to_owned());
                }
            }
            if !self.allowed_addrs.is_empty() {
                self.filter_responses = true;
            }
        } else if hijacked {
            for addr in addrs {
                self.reverse.insert(addr, original_target.to_owned());
            }
        }
    }

    async fn send_prepared(
        &mut self,
        original_target: &str,
        req: &AddrEx,
        data: &[u8],
    ) -> Result<()> {
        let direct = self
            .outbound
            .as_ref()
            .is_some_and(|outbound| outbound.kind() == "direct");
        self.register(original_target, req, direct);
        self.peer.pacer.wait(data.len()).await;
        let outbound = self.outbound.as_mut().context("no UDP outbound")?;
        outbound.send(req, data).await?;
        self.peer.traffic.add(data.len() as u64, 0);
        self.touch();
        Ok(())
    }

    /// Resolve + match ACL for the first packet and create the UDP session.
    async fn open_first(&mut self, target: &str, reply_override: Option<String>) -> Result<AddrEx> {
        let mut req = AddrEx::parse(target, self.info.clone())?;
        let outbound = self.peer.engine.open_udp(&mut req).await?;
        self.outbound = Some(outbound);
        if let Some(original) = reply_override {
            self.reply_override = Some(original);
            self.override_req = Some(req.clone());
        } else {
            self.cache = Some((target.to_owned(), req.clone()));
        }
        Ok(req)
    }

    async fn start_first(&mut self, target: &str, data: &[u8]) -> Result<()> {
        let req = self.open_first(target, None).await?;
        self.send_prepared(target, &req, data).await
    }

    async fn finish_sniff(&mut self, rewritten: Option<String>) -> Result<()> {
        let original = self.sniff_target.clone().context("sniff target missing")?;
        let (reply_override, effective) = match rewritten {
            Some(target) if target != original => (Some(original.clone()), target),
            _ => (None, original.clone()),
        };
        let first_req = self.open_first(&effective, reply_override).await?;
        let held = std::mem::take(&mut self.held);
        let mut first = true;
        for (target, data) in held {
            if let Some(req) = self.override_req.clone() {
                let result = self.send_prepared(&target, &req, &data).await;
                if first {
                    result?;
                }
            } else if first || target == original {
                let result = self.send_prepared(&target, &first_req, &data).await;
                if first {
                    result?;
                }
            } else {
                let mut req = match AddrEx::parse(&target, self.info.clone()) {
                    Ok(req) => req,
                    Err(_) => continue,
                };
                if self.peer.engine.check_udp(&mut req).await.is_err() {
                    continue;
                }
                let _ = self.send_prepared(&target, &req, &data).await;
            }
            first = false;
        }
        Ok(())
    }

    async fn handle_input(&mut self, target: String, data: Bytes) -> Result<()> {
        self.touch();
        if self.outbound.is_some() {
            // Additional packet in an existing session.
            if let Some(req) = self.override_req.clone() {
                let original = self
                    .reply_override
                    .clone()
                    .unwrap_or_else(|| target.clone());
                let _ = self.send_prepared(&original, &req, &data).await;
                return Ok(());
            }
            if let Some((name, req)) = &self.cache
                && name == &target
            {
                let req = req.clone();
                let _ = self.send_prepared(&target, &req, &data).await;
                return Ok(());
            }
            let mut req = match AddrEx::parse(&target, self.info.clone()) {
                Ok(req) => req,
                Err(_) => return Ok(()),
            };
            if self.peer.engine.check_udp(&mut req).await.is_err() {
                return Ok(());
            }
            self.cache = Some((target.clone(), req.clone()));
            let _ = self.send_prepared(&target, &req, &data).await;
            return Ok(());
        }
        if !self.sniff_started {
            self.sniff_started = true;
            let should_sniff = self
                .peer
                .engine
                .sniffer()
                .is_some_and(|sniffer| sniffer.check(true, &target));
            if !should_sniff {
                self.sniff_done = true;
            }
        }
        if self.sniff_done {
            return self.start_first(&target, &data).await;
        }
        if self.sniff_target.is_none() {
            self.sniff_target = Some(target.clone());
        }
        self.held.push((target, data));
        let base = self.sniff_target.clone().unwrap();
        let mut req_addr = base.clone();
        let packets: Vec<Vec<u8>> = self.held.iter().map(|(_, data)| data.to_vec()).collect();
        let Some(sniffer) = self.peer.engine.sniffer() else {
            self.sniff_done = true;
            return self.finish_sniff(None).await;
        };
        if sniffer.sniff_udp(&packets, &mut req_addr) {
            self.sniff_done = true;
            let rewritten = (req_addr != base).then_some(req_addr);
            self.finish_sniff(rewritten).await?;
        }
        Ok(())
    }

    async fn handle_recv(&mut self, data: Vec<u8>, from: AddrEx) -> Result<()> {
        if data.is_empty() || data.len() > MAX_PACKET {
            return Ok(());
        }
        let from_addr = from.address();
        let mut reported = from_addr.clone();
        if let Some(override_addr) = &self.reply_override {
            reported = override_addr.clone();
        } else if let Ok(socket_addr) = from_addr.parse::<SocketAddr>() {
            if let Some(original) = self.reverse.get(&socket_addr) {
                reported = original.clone();
            } else if self.filter_responses && !self.allowed_addrs.contains(&socket_addr) {
                // Unsolicited datagram from an address we never sent to.
                return Ok(());
            }
        }
        self.packet = self.packet.wrapping_add(1);
        self.peer.pacer.wait(data.len()).await;
        if send(self.conn, self.id, self.packet, &reported, &data).is_ok() {
            self.peer.traffic.add(0, data.len() as u64);
            self.touch();
        }
        Ok(())
    }
}

/// Extract the host part of a `host:port` / `[v6]:port` destination string.
fn original_host(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix('[')
        && let Some((host, _)) = rest.split_once("]:")
    {
        return host;
    }
    target
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(target)
}

async fn relay(
    conn: &Connection,
    peer: &Peer,
    id: u32,
    idle: Duration,
    mut rx: mpsc::Receiver<Message>,
) -> Result<()> {
    let mut relay = Relay::new(conn, peer, id, idle);
    loop {
        if tokio::time::Instant::now() >= relay.expires {
            return Ok(());
        }
        let expires = relay.expires;
        let event = {
            let outbound = &mut relay.outbound;
            tokio::select! {
                item = rx.recv() => Event::Input(item),
                result = async {
                    match outbound.as_mut() {
                        Some(outbound) => outbound.recv().await,
                        None => std::future::pending().await,
                    }
                } => Event::Recv(result),
                _ = tokio::time::sleep_until(expires) => return Ok(()),
            }
        };
        match event {
            Event::Input(Some((target, data))) => relay.handle_input(target, data).await?,
            Event::Input(None) => return Ok(()),
            Event::Recv(Ok((data, from))) => relay.handle_recv(data, from).await?,
            Event::Recv(Err(_)) => return Ok(()),
        }
    }
}
