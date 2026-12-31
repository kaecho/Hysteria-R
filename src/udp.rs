use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use quinn::Connection;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{
    Client,
    client::Session,
    config::host_port,
    datagram::{self, Decoder, MAX_PACKET},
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
                    let client=client.clone();
                    let socket=socket.clone();
                    let remote=remote.clone();
                    tasks.spawn(async move{
                        if let Err(e)=local(client,&socket,addr,&remote,idle,rx).await{eprintln!("UDP forward: {e}");}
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
                    let peer=peer.clone();
                    let conn=conn.clone();
                    tasks.spawn(async move {
                        if let Err(e)=relay(&conn,&peer,id,idle,rx).await{eprintln!("UDP relay: {e}");}
                    });
                }
                let _=sessions[&id].try_send((target,data));
            }
        }
    }
}

async fn receive(
    socket: &Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn relay(
    conn: &Connection,
    peer: &Peer,
    id: u32,
    idle: Duration,
    mut rx: mpsc::Receiver<Message>,
) -> Result<()> {
    let mut v4 = None;
    let mut v6 = None;
    let mut allowed: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut packet = 0u16;
    let mut buf4 = [0; MAX_PACKET + 1];
    let mut buf6 = [0; MAX_PACKET + 1];
    let mut cache: Option<(String, SocketAddr, Instant)> = None;
    let mut expires = tokio::time::Instant::now() + idle;
    loop {
        if tokio::time::Instant::now() >= expires {
            return Ok(());
        }
        let (data, from) = tokio::select! {
            item=rx.recv()=>{
                let Some((target,data))=item else{return Ok(())};
                let addr=match cache.as_ref(){
                    Some((name,addr,ts)) if target==*name && ts.elapsed()<idle=>*addr,
                    _=>{
                        let Ok(Ok(addresses))=timeout(Duration::from_secs(5),peer.policy.resolve(&target,"udp")).await else{continue;};
                        let addr=addresses[0];
                        cache=Some((target,addr,Instant::now()));
                        addr
                    }
                };
                if allowed.len()>=128 && !allowed.contains_key(&addr) {
                    allowed.retain(|_,ts|ts.elapsed()<idle);
                    if allowed.len()>=128{continue;}
                }
                let (slot,bind)=if addr.is_ipv4(){(&mut v4,"0.0.0.0:0")}else{(&mut v6,"[::]:0")};
                if slot.is_none(){*slot=Some(UdpSocket::bind(bind).await?);}
                slot.as_ref().unwrap().send_to(&data,addr).await?;
                allowed.insert(addr,Instant::now());
                expires=tokio::time::Instant::now()+idle;
                peer.traffic.add(data.len() as u64,0);
                continue;
            }
            result=receive(&v4,&mut buf4)=>{let (n,a)=result?;(&buf4[..n],a)}
            result=receive(&v6,&mut buf6)=>{let (n,a)=result?;(&buf6[..n],a)}
            _=tokio::time::sleep_until(expires)=>return Ok(()),
        };
        if let Some(ts) = allowed.get_mut(&from)
            && ts.elapsed() < idle
            && !data.is_empty()
            && data.len() <= MAX_PACKET
        {
            packet = packet.wrapping_add(1);
            peer.pacer.wait(data.len()).await;
            if send(conn, id, packet, &from.to_string(), data).is_ok() {
                *ts = Instant::now();
                expires = tokio::time::Instant::now() + idle;
                peer.traffic.add(0, data.len() as u64);
            }
        }
    }
}
