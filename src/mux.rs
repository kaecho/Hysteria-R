//! HTTP/3 owns control streams for the lifetime of the connection. One task accepts
//! bidirectional streams and passes only HTTP requests to this h3 transport adapter.
use bytes::{Buf, Bytes};
use h3::{
    error::Code,
    quic::{
        self, ConnectionErrorIncoming as ConnError, StreamErrorIncoming as StreamError, StreamId,
        WriteBuf,
    },
};
use quinn::{RecvStream, SendStream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

pub struct HttpSide<T> {
    control: T,
    incoming: Option<mpsc::Receiver<HttpStream>>,
}

pub type Driver = h3::server::Connection<HttpSide<h3_quinn::Connection>, Bytes>;

pub async fn channel(
    conn: &quinn::Connection,
) -> anyhow::Result<(Driver, mpsc::Sender<HttpStream>)> {
    let (tx, rx) = mpsc::channel(32);
    let io = HttpSide {
        control: h3_quinn::Connection::new(conn.clone()),
        incoming: Some(rx),
    };
    let driver = h3::server::builder()
        .max_field_section_size(16384)
        .build(io)
        .await?;
    Ok((driver, tx))
}

impl<T> quic::OpenStreams<Bytes> for HttpSide<T>
where
    T: quic::OpenStreams<Bytes>,
{
    type BidiStream = HttpStream;
    type SendStream = T::SendStream;
    fn poll_open_bidi(&mut self, _: &mut Context<'_>) -> Poll<Result<HttpStream, StreamError>> {
        // RFC 9114 section 6.1 disallows server-initiated bidirectional streams.
        Poll::Ready(Err(StreamError::Unknown(Box::new(io::Error::from(
            io::ErrorKind::Unsupported,
        )))))
    }
    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamError>> {
        self.control.poll_open_send(cx)
    }
    fn close(&mut self, code: Code, reason: &[u8]) {
        self.control.close(code, reason);
    }
}

impl quic::Connection<Bytes> for HttpSide<h3_quinn::Connection> {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = HttpSide<h3_quinn::OpenStreams>;

    fn opener(&self) -> Self::OpenStreams {
        HttpSide {
            control: quic::Connection::<Bytes>::opener(&self.control),
            incoming: None,
        }
    }
    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnError>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.control, cx)
    }
    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<HttpStream, ConnError>> {
        self.incoming
            .as_mut()
            .expect("server receiver")
            .poll_recv(cx)
            .map(|s| s.ok_or(ConnError::ApplicationClose { error_code: 0x100 }))
    }
}

pub struct HttpStream {
    send: SendStream,
    recv: RecvStream,
    prefix: Bytes,
    pending: Option<WriteBuf<Bytes>>,
}
impl HttpStream {
    pub fn new(send: SendStream, recv: RecvStream, prefix: Bytes) -> Self {
        Self {
            send,
            recv,
            prefix,
            pending: None,
        }
    }
}

fn stream_error(e: io::Error) -> StreamError {
    StreamError::Unknown(Box::new(e))
}

impl quic::RecvStream for HttpStream {
    type Buf = Bytes;
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))));
        }
        let mut buf = [0; 4096];
        let mut data = ReadBuf::new(&mut buf);
        ready!(AsyncRead::poll_read(
            Pin::new(&mut self.recv),
            cx,
            &mut data
        ))
        .map_err(stream_error)?;
        Poll::Ready(Ok(
            (!data.filled().is_empty()).then(|| Bytes::copy_from_slice(data.filled()))
        ))
    }
    fn recv_id(&self) -> StreamId {
        u64::from(self.recv.id())
            .try_into()
            .expect("QUIC stream id")
    }
    fn stop_sending(&mut self, code: u64) {
        if let Ok(code) = code.try_into() {
            let _ = self.recv.stop(code);
        }
    }
}

impl quic::Is0rtt for HttpStream {
    fn is_0rtt(&self) -> bool {
        self.recv.is_0rtt()
    }
}

impl quic::SendStream<Bytes> for HttpStream {
    fn send_id(&self) -> StreamId {
        u64::from(self.send.id())
            .try_into()
            .expect("QUIC stream id")
    }
    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamError> {
        if self.pending.is_some() {
            return Err(stream_error(io::ErrorKind::WouldBlock.into()));
        }
        self.pending = Some(data.into());
        Ok(())
    }
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        if let Some(buf) = self.pending.as_mut() {
            while buf.has_remaining() {
                let n = ready!(AsyncWrite::poll_write(
                    Pin::new(&mut self.send),
                    cx,
                    buf.chunk()
                ))
                .map_err(stream_error)?;
                if n == 0 {
                    return Poll::Ready(Err(stream_error(io::ErrorKind::WriteZero.into())));
                }
                buf.advance(n);
            }
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        ready!(self.poll_ready(cx))?;
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(stream_error)
    }
    fn reset(&mut self, code: u64) {
        if let Ok(code) = code.try_into() {
            let _ = self.send.reset(code);
        }
    }
}
