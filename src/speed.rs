use anyhow::{Result, ensure};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

const CHUNK: usize = 64 * 1024;

async fn transfer(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    len: u32,
    send: bool,
) -> Result<()> {
    let mut data = vec![0; CHUNK];
    if send {
        fastrand::fill(&mut data);
    }
    let mut left = len as usize;
    while left > 0 {
        let n = left.min(CHUNK);
        if send {
            stream.write_all(&data[..n]).await?;
        } else {
            stream.read_exact(&mut data[..n]).await?;
        }
        left -= n;
    }
    Ok(())
}

pub(crate) async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
    let kind = stream.read_u8().await?;
    ensure!(matches!(kind, 1 | 2), "invalid speedtest mode");
    let len = stream.read_u32().await?;
    stream.write_all(&[0, 0, 0]).await?;
    let now = Instant::now();
    transfer(&mut stream, len, kind == 1).await?;
    if kind == 2 {
        stream.write_u32(now.elapsed().as_millis() as u32).await?;
        stream.write_u32(len).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

impl crate::Client {
    /// Measure elapsed time for one transfer to a speed-test-enabled server.
    pub async fn speed_test(&self, upload: bool, len: u32) -> Result<Duration> {
        ensure!(len > 0, "speed test length is zero");
        timeout(Duration::from_secs(120), async {
            let mut tunnel = self.tcp("@SpeedTest:0").await?;
            tunnel.write_u8(if upload { 2 } else { 1 }).await?;
            tunnel.write_u32(len).await?;
            ensure!(tunnel.read_u8().await? == 0, "speed test rejected");
            let n = tunnel.read_u16().await?;
            tunnel.read_exact(&mut vec![0; n as usize]).await?;
            let now = Instant::now();
            transfer(&mut tunnel, len, upload).await?;
            if upload {
                let _remote_duration = tunnel.read_u32().await?;
                ensure!(tunnel.read_u32().await? == len, "incomplete upload");
            }
            Ok(now.elapsed())
        })
        .await?
    }

    /// Run a time-based speed test for `duration`, matching upstream's
    /// `--duration` mode. The server is asked for `u32::MAX` bytes and the
    /// transfer stops at the deadline; returns `(bytes, elapsed)`.
    pub async fn speed_test_duration(
        &self,
        upload: bool,
        duration: Duration,
    ) -> Result<(u64, Duration)> {
        ensure!(!duration.is_zero(), "speed test duration is zero");
        timeout(duration + Duration::from_secs(60), async {
            let mut tunnel = self.tcp("@SpeedTest:0").await?;
            tunnel.write_u8(if upload { 2 } else { 1 }).await?;
            tunnel.write_u32(u32::MAX).await?;
            ensure!(tunnel.read_u8().await? == 0, "speed test rejected");
            let n = tunnel.read_u16().await?;
            tunnel.read_exact(&mut vec![0; n as usize]).await?;
            let started = Instant::now();
            let deadline = started + duration;
            let mut total = 0u64;
            let mut buf = vec![0u8; CHUNK];
            if upload {
                fastrand::fill(&mut buf);
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match timeout(remaining, tunnel.write(&buf)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => total += n as u64,
                        Ok(Err(error)) => return Err(error.into()),
                        Err(_) => break,
                    }
                }
            } else {
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match timeout(remaining, tunnel.read(&mut buf)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => total += n as u64,
                        Ok(Err(error)) => return Err(error.into()),
                        Err(_) => break,
                    }
                }
            }
            Ok((total, started.elapsed()))
        })
        .await?
    }
}
