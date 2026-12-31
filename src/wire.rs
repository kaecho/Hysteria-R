//! Hysteria 2 stream frames. All sizes are checked before allocation.
use std::ops::Range;

use anyhow::{Result, ensure};
use quinn_proto::{VarInt, coding::Codec};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TCP_REQUEST: VarInt = VarInt::from_u32(0x401);
pub const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;

pub fn padding(lengths: Range<usize>) -> String {
    (0..fastrand::usize(lengths))
        .map(|_| fastrand::alphanumeric())
        .collect()
}

pub fn put_field(out: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    VarInt::try_from(field.len())?.encode(out);
    out.extend_from_slice(field);
    Ok(())
}

pub async fn read_int(input: &mut (impl AsyncRead + Unpin)) -> Result<VarInt> {
    let mut buf = [0; 8];
    buf[0] = input.read_u8().await?;
    let width = 1 << (buf[0] >> 6);
    input.read_exact(&mut buf[1..width]).await?;
    Ok(VarInt::decode(&mut &buf[..width])?)
}

async fn field(input: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let len = read_int(input).await?.into_inner();
    ensure!(len <= limit as u64, "field exceeds {limit} bytes");
    let mut bytes = vec![0; len as usize];
    input.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub fn request(address: &str) -> Result<Vec<u8>> {
    ensure!(
        (1..=MAX_ADDRESS).contains(&address.len()),
        "invalid address length"
    );
    let mut out = Vec::new();
    TCP_REQUEST.encode(&mut out);
    put_field(&mut out, address.as_bytes())?;
    put_field(&mut out, padding(64..512).as_bytes())?;
    Ok(out)
}

pub async fn read_request(input: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    ensure!(
        read_int(input).await? == TCP_REQUEST,
        "unexpected stream type"
    );
    let address = field(input, MAX_ADDRESS).await?;
    ensure!(!address.is_empty(), "missing destination");
    field(input, MAX_PADDING).await?;
    Ok(String::from_utf8(address)?)
}

pub fn response(error: Option<&str>) -> Result<Vec<u8>> {
    let msg = error.unwrap_or_default();
    ensure!(msg.len() <= MAX_MESSAGE, "message too long");
    let mut out = vec![u8::from(error.is_some())];
    put_field(&mut out, msg.as_bytes())?;
    put_field(&mut out, padding(128..1024).as_bytes())?;
    Ok(out)
}

pub async fn read_response(input: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    let status = input.read_u8().await?;
    let message = field(input, MAX_MESSAGE).await?;
    field(input, MAX_PADDING).await?;
    ensure!(
        status == 0,
        "destination rejected: {:?}",
        String::from_utf8_lossy(&message)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_handwritten_frame_without_consuming_payload() {
        let mut input = &b"\x44\x01\x03a:1\x02xydata"[..];
        assert_eq!(read_request(&mut input).await.unwrap(), "a:1");
        assert_eq!(input, b"data");
        let mut reply = &b"\x00\x00\x00data"[..];
        read_response(&mut reply).await.unwrap();
        assert_eq!(reply, b"data");
    }

    #[tokio::test]
    async fn accepts_all_varint_widths() {
        for mut data in [
            &b"\x03"[..],
            b"\x40\x03",
            b"\x80\0\0\x03",
            b"\xc0\0\0\0\0\0\0\x03",
        ] {
            assert_eq!(read_int(&mut data).await.unwrap().into_inner(), 3);
            assert!(data.is_empty());
        }
    }

    #[tokio::test]
    async fn rejects_bad_lengths_and_truncation() {
        for mut input in [
            &b"\x44\x01\x00\x00"[..],
            b"\x44\x01\x48\x01",
            b"\x44\x01\x03a:1\x50\x01",
            b"\x44\x01\x03ab",
            b"\x44",
            b"\x00",
        ] {
            assert!(read_request(&mut input).await.is_err());
        }
        let mut excessive = &b"\0\xff\xff\xff\xff\xff\xff\xff\xff"[..];
        assert!(
            read_response(&mut excessive)
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds")
        );
    }

    #[tokio::test]
    async fn round_trip_including_errors() {
        let addr = "[::1]:443";
        let bytes = request(addr).unwrap();
        assert_eq!(&bytes[..2], &[0x44, 1]);
        assert_eq!(read_request(&mut &bytes[..]).await.unwrap(), addr);
        let ok = response(None).unwrap();
        read_response(&mut &ok[..]).await.unwrap();
        let denied = response(Some("denied")).unwrap();
        assert!(read_response(&mut &denied[..]).await.is_err());
    }
}
