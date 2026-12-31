//! Minimal ICMPv4/ICMPv6 echo responder for packets read from the TUN device.
//!
//! `netstack-smoltcp` builds `smoltcp` without the `auto-icmp-echo-reply`
//! feature, so the user-space stack cannot answer pings by itself. Upstream
//! Hysteria's system stack answers echo requests directly; we do the same on
//! the TUN read path so `ping` through the tunnel works without another
//! dependency.

use std::net::{Ipv4Addr, Ipv6Addr};

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const ICMP_HEADER_LEN: usize = 8;

const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;
const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

/// Build an echo reply for an IPv4/IPv6 ICMP echo request, or return `None`
/// for any packet that is not a well-formed, unicast echo request.
pub(crate) fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    match packet.first()? >> 4 {
        4 => reply_v4(packet),
        6 => reply_v6(packet),
        _ => None,
    }
}

fn reply_v4(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < IPV4_HEADER_LEN {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_HEADER_LEN || packet.len() < ihl + ICMP_HEADER_LEN {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl + ICMP_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    if packet[9] != PROTO_ICMP {
        return None;
    }
    // Do not attempt to reassemble fragments; reply only to whole datagrams.
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    let src = &packet[12..16];
    let dst = &packet[16..20];
    if !valid_v4_source(src) {
        return None;
    }
    let icmp = &packet[ihl..total_len];
    if icmp[0] != ICMPV4_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }
    // A valid packet with its checksum field included sums to zero.
    if checksum(icmp) != 0 {
        return None;
    }

    let mut reply_icmp = icmp.to_vec();
    reply_icmp[0] = ICMPV4_ECHO_REPLY;
    reply_icmp[2..4].copy_from_slice(&[0, 0]);
    let icmp_checksum = checksum(&reply_icmp);
    reply_icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());

    let total_len = IPV4_HEADER_LEN + reply_icmp.len();
    let total_len_u16 = u16::try_from(total_len).ok()?;
    let mut out = vec![0u8; total_len];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    out[8] = 64;
    out[9] = PROTO_ICMP;
    out[12..16].copy_from_slice(dst);
    out[16..20].copy_from_slice(src);
    let header_checksum = checksum(&out[..IPV4_HEADER_LEN]);
    out[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    out[IPV4_HEADER_LEN..].copy_from_slice(&reply_icmp);
    Some(out)
}

fn reply_v6(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < IPV6_HEADER_LEN {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN + payload_len;
    if payload_len < ICMP_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    // Extension headers are not handled; only directly encapsulated ICMPv6.
    if packet[6] != PROTO_ICMPV6 {
        return None;
    }
    let src: [u8; 16] = packet[8..24].try_into().ok()?;
    let dst: [u8; 16] = packet[24..40].try_into().ok()?;
    let src_addr = Ipv6Addr::from(src);
    if src_addr.is_unspecified() || src_addr.is_multicast() {
        return None;
    }
    let icmp = &packet[IPV6_HEADER_LEN..total_len];
    if icmp[0] != ICMPV6_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }
    if checksum(&icmpv6_pseudo(&src, &dst, icmp)) != 0 {
        return None;
    }

    let mut reply_icmp = icmp.to_vec();
    reply_icmp[0] = ICMPV6_ECHO_REPLY;
    reply_icmp[2..4].copy_from_slice(&[0, 0]);
    // Reply source is the request destination and vice versa.
    let icmp_checksum = checksum(&icmpv6_pseudo(&dst, &src, &reply_icmp));
    reply_icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());

    let payload_len = u16::try_from(reply_icmp.len()).ok()?;
    let mut out = vec![0u8; IPV6_HEADER_LEN + reply_icmp.len()];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&payload_len.to_be_bytes());
    out[6] = PROTO_ICMPV6;
    out[7] = 64;
    out[8..24].copy_from_slice(&dst);
    out[24..40].copy_from_slice(&src);
    out[IPV6_HEADER_LEN..].copy_from_slice(&reply_icmp);
    Some(out)
}

fn valid_v4_source(src: &[u8]) -> bool {
    let ip = Ipv4Addr::new(src[0], src[1], src[2], src[3]);
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
}

fn icmpv6_pseudo(src: &[u8; 16], dst: &[u8; 16], icmp: &[u8]) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(40 + icmp.len());
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_ICMPV6]);
    pseudo.extend_from_slice(icmp);
    pseudo
}

/// Internet checksum (RFC 1071), returned in network byte order as a host
/// `u16`. For a packet whose checksum field is already populated, the result
/// is zero when the checksum is valid.
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&byte) = remainder.first() {
        sum += u32::from(byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_request(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8], ident: u16, seq: u16) -> Vec<u8> {
        let icmp_len = ICMP_HEADER_LEN + payload.len();
        let mut icmp = vec![0u8; icmp_len];
        icmp[0] = ICMPV4_ECHO_REQUEST;
        icmp[4..6].copy_from_slice(&ident.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
        let csum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());

        let total = IPV4_HEADER_LEN + icmp.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTO_ICMP;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let hsum = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&hsum.to_be_bytes());
        packet[IPV4_HEADER_LEN..].copy_from_slice(&icmp);
        packet
    }

    fn v6_request(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8], ident: u16, seq: u16) -> Vec<u8> {
        let icmp_len = ICMP_HEADER_LEN + payload.len();
        let mut icmp = vec![0u8; icmp_len];
        icmp[0] = ICMPV6_ECHO_REQUEST;
        icmp[4..6].copy_from_slice(&ident.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
        let src_bytes = src.octets();
        let dst_bytes = dst.octets();
        let csum = checksum(&icmpv6_pseudo(&src_bytes, &dst_bytes, &icmp));
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());

        let mut packet = vec![0u8; IPV6_HEADER_LEN + icmp.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
        packet[6] = PROTO_ICMPV6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src_bytes);
        packet[24..40].copy_from_slice(&dst_bytes);
        packet[IPV6_HEADER_LEN..].copy_from_slice(&icmp);
        packet
    }

    #[test]
    fn replies_to_ipv4_echo_request() {
        let src = Ipv4Addr::new(100, 100, 100, 101);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        let request = v4_request(src, dst, b"hello-ping", 0x1234, 7);
        let reply = echo_reply(&request).expect("reply");
        assert_eq!(reply[0] >> 4, 4);
        assert_eq!(reply[0] & 0x0f, 5);
        assert_eq!(reply[9], PROTO_ICMP);
        assert_eq!(
            u16::from_be_bytes([reply[2], reply[3]]) as usize,
            reply.len()
        );
        assert_eq!(&reply[12..16], &dst.octets());
        assert_eq!(&reply[16..20], &src.octets());
        assert_eq!(checksum(&reply[..IPV4_HEADER_LEN]), 0);
        let icmp = &reply[IPV4_HEADER_LEN..];
        assert_eq!(icmp[0], ICMPV4_ECHO_REPLY);
        assert_eq!(icmp[1], 0);
        assert_eq!(checksum(icmp), 0);
        assert_eq!(&icmp[4..6], &0x1234u16.to_be_bytes());
        assert_eq!(&icmp[6..8], &7u16.to_be_bytes());
        assert_eq!(&icmp[8..], b"hello-ping");
    }

    #[test]
    fn replies_to_ipv6_echo_request() {
        let src: Ipv6Addr = "2001::ffff:ffff:ffff:fff1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let request = v6_request(src, dst, b"hello-v6-ping", 0xabcd, 3);
        let reply = echo_reply(&request).expect("reply");
        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(reply[6], PROTO_ICMPV6);
        assert_eq!(
            u16::from_be_bytes([reply[4], reply[5]]) as usize,
            reply.len() - IPV6_HEADER_LEN
        );
        assert_eq!(&reply[8..24], &dst.octets());
        assert_eq!(&reply[24..40], &src.octets());
        let icmp = &reply[IPV6_HEADER_LEN..];
        assert_eq!(icmp[0], ICMPV6_ECHO_REPLY);
        assert_eq!(icmp[1], 0);
        let src_bytes: [u8; 16] = reply[8..24].try_into().unwrap();
        let dst_bytes: [u8; 16] = reply[24..40].try_into().unwrap();
        assert_eq!(checksum(&icmpv6_pseudo(&src_bytes, &dst_bytes, icmp)), 0);
        assert_eq!(&icmp[4..6], &0xabcdu16.to_be_bytes());
        assert_eq!(&icmp[6..8], &3u16.to_be_bytes());
        assert_eq!(&icmp[8..], b"hello-v6-ping");
    }

    #[test]
    fn handles_ipv4_options_and_odd_payload_lengths() {
        let src = Ipv4Addr::new(100, 100, 100, 101);
        let dst = Ipv4Addr::new(203, 0, 113, 9);
        let base = v4_request(src, dst, b"odd", 1, 1);
        // Rebuild with a 24-byte IPv4 header (4 bytes of NOP options).
        let mut request = vec![0u8; 24 + (base.len() - IPV4_HEADER_LEN)];
        let request_len = request.len() as u16;
        request[0] = 0x46;
        request[2..4].copy_from_slice(&request_len.to_be_bytes());
        request[8] = 64;
        request[9] = PROTO_ICMP;
        request[12..16].copy_from_slice(&src.octets());
        request[16..20].copy_from_slice(&dst.octets());
        let hsum = checksum(&request[..24]);
        request[10..12].copy_from_slice(&hsum.to_be_bytes());
        request[24..].copy_from_slice(&base[IPV4_HEADER_LEN..]);
        let reply = echo_reply(&request).expect("reply");
        assert_eq!(reply[0] & 0x0f, 5);
        assert_eq!(checksum(&reply[..IPV4_HEADER_LEN]), 0);
        assert_eq!(checksum(&reply[IPV4_HEADER_LEN..]), 0);
        assert_eq!(&reply[IPV4_HEADER_LEN + 8..], b"odd");
    }

    #[test]
    fn ignores_invalid_or_irrelevant_packets() {
        let src = Ipv4Addr::new(100, 100, 100, 101);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        let request = v4_request(src, dst, b"payload", 1, 1);

        // Corrupt ICMP checksum.
        let mut bad = request.clone();
        bad[IPV4_HEADER_LEN + 2] ^= 0xff;
        assert!(echo_reply(&bad).is_none());

        // Not an echo request.
        let mut not_echo = request.clone();
        not_echo[IPV4_HEADER_LEN] = ICMPV4_ECHO_REPLY;
        not_echo[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4].copy_from_slice(&[0, 0]);
        let csum = checksum(&not_echo[IPV4_HEADER_LEN..]);
        not_echo[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4].copy_from_slice(&csum.to_be_bytes());
        assert!(echo_reply(&not_echo).is_none());

        // Fragmented.
        let mut fragmented = request.clone();
        fragmented[6] = 0x20;
        assert!(echo_reply(&fragmented).is_none());

        // Truncated and wrong protocol.
        assert!(echo_reply(&request[..IPV4_HEADER_LEN + 4]).is_none());
        let mut wrong_proto = request.clone();
        wrong_proto[9] = 6;
        assert!(echo_reply(&wrong_proto).is_none());

        // Non-unicast source.
        let multicast_src = v4_request(Ipv4Addr::new(224, 0, 0, 1), dst, b"x", 1, 1);
        assert!(echo_reply(&multicast_src).is_none());
        let unspecified_src = v4_request(Ipv4Addr::UNSPECIFIED, dst, b"x", 1, 1);
        assert!(echo_reply(&unspecified_src).is_none());

        // IPv6 variants.
        let src6: Ipv6Addr = "2001::1".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let request6 = v6_request(src6, dst6, b"payload", 1, 1);
        let mut bad6 = request6.clone();
        bad6[IPV6_HEADER_LEN + 2] ^= 0xff;
        assert!(echo_reply(&bad6).is_none());
        assert!(echo_reply(&request6[..IPV6_HEADER_LEN + 4]).is_none());
        let mut ext6 = request6.clone();
        ext6[6] = 0; // hop-by-hop extension header
        assert!(echo_reply(&ext6).is_none());
        let multicast6 = v6_request("ff02::1".parse().unwrap(), dst6, b"x", 1, 1);
        assert!(echo_reply(&multicast6).is_none());

        // Unsupported IP version / empty input.
        assert!(echo_reply(&[]).is_none());
        assert!(echo_reply(&[0x50; 40]).is_none());
    }

    #[test]
    fn checksum_handles_odd_lengths() {
        // RFC 1071 example: 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 -> 0x220d.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        assert_eq!(checksum(&[0x00, 0x01, 0xf2]), 0x0dfe);
    }
}
