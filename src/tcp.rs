use std::{sync::Arc, time::Duration};

use anyhow::Result;
use quinn::{Connection, RecvStream, SendStream};
use tokio::{
    io::{self, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

use crate::{Client, server::Peer, stats::Traffic, wire};
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STREAMS: usize = 128;

pub(crate) async fn accept(
    listener: &TcpListener,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    loop {
        match listener.accept().await {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) if matches!(e.raw_os_error(), Some(23 | 24)) => {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
            result => return result,
        }
    }
}

pub async fn forward(client: Client, listener: TcpListener, remote: String) -> Result<()> {
    let mut tasks = JoinSet::new();
    let remote: Arc<str> = remote.into();
    loop {
        tokio::select! {
            Some(done)=tasks.join_next()=>done?,
            incoming=accept(&listener),if tasks.len()<MAX_STREAMS=>{
                let (mut local,_)=incoming?;
                let client=client.clone();
                let target=remote.clone();
                tasks.spawn(async move{
                    match client.tcp(&target).await{
                        Ok(mut stream)=>{let _=io::copy_bidirectional(&mut local,&mut stream).await;}
                        Err(e)=>eprintln!("TCP forward: {e}"),
                    }
                });
            }
        }
    }
}

pub async fn serve(
    conn: &Connection,
    peer: &Peer,
    http: tokio::sync::mpsc::Sender<crate::mux::HttpStream>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(done)=tasks.join_next()=>done?,
            stream=conn.accept_bi(),if tasks.len()<MAX_STREAMS=>{
                let (send,recv)=stream?;
                let peer=peer.clone();
                let http=http.clone();
                tasks.spawn(async move{
                    if let Err(e)=route(send,recv,&peer,http).await{eprintln!("TCP relay: {e}");}
                });
            }
        }
    }
}

async fn route(
    mut send: SendStream,
    mut recv: RecvStream,
    peer: &Peer,
    http: tokio::sync::mpsc::Sender<crate::mux::HttpStream>,
) -> Result<()> {
    use quinn_proto::coding::Codec;
    use tokio::io::AsyncReadExt;
    let kind = timeout(OPEN_TIMEOUT, wire::read_int(&mut recv)).await??;
    let mut head = Vec::new();
    kind.encode(&mut head);
    if kind != wire::TCP_REQUEST {
        http.send(crate::mux::HttpStream::new(send, recv, head.into()))
            .await
            .map_err(|_| anyhow::anyhow!("HTTP driver closed"))?;
        return Ok(());
    }
    let dest = timeout(
        OPEN_TIMEOUT,
        wire::read_request(&mut head.as_slice().chain(&mut recv)),
    )
    .await??;
    if peer.speed && dest == "@SpeedTest:0" {
        send.write_all(&wire::response(None)?).await?;
        return timeout(
            Duration::from_secs(120),
            crate::speed::serve(io::join(recv, peer.pacer.writer(send))),
        )
        .await?;
    }
    let dial = async {
        let addrs = peer.policy.resolve(&dest, "tcp").await?;
        anyhow::Ok(TcpStream::connect(addrs.as_slice()).await?)
    };
    let Ok(Ok(socket)) = timeout(OPEN_TIMEOUT, dial).await else {
        send.write_all(&wire::response(Some("destination denied or unreachable"))?)
            .await?;
        send.finish()?;
        return Ok(());
    };
    send.write_all(&wire::response(None)?).await?;
    let (read, write) = socket.into_split();
    let stopped = send.stopped();
    let downstream = async {
        tokio::select! {
            result = pump(read, peer.pacer.writer(send), &peer.traffic, false) => result,
            // STOP_SENDING cancels only the response. Upload bytes can still
            // be in flight after the peer closes its write half.
            _ = stopped => Ok(()),
        }
    };
    tokio::try_join!(pump(recv, write, &peer.traffic, true), downstream)?;
    Ok(())
}

async fn pump(
    mut src: impl io::AsyncRead + Unpin,
    mut dst: impl io::AsyncWrite + Unpin,
    traffic: &Traffic,
    up: bool,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0; 16384];
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            return dst.shutdown().await;
        }
        dst.write_all(&buf[..n]).await?;
        if up {
            traffic.add(n as u64, 0);
        } else {
            traffic.add(0, n as u64);
        }
    }
}
