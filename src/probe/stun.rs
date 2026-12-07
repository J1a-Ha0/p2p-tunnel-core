//! Concurrent racing STUN client and differential NAT profiler.
//!
//! Design:
//! - Multi-server racing: candidate STUN servers are queried concurrently and
//!   the first response wins, cutting cold-start discovery to roughly one RTT
//!   instead of serial per-server rounds.
//! - Classification: public mappings that differ across servers (ip or port)
//!   imply destination-dependent mapping (symmetric); identical ones imply cone.
//! - Session tokens are plain 96-bit random transaction ids per RFC 5389.

pub mod codec;

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use crate::nat::NatKind;
use crate::transport::bind_udp;
use rand::RngCore;
use tokio::net::UdpSocket;

// ---------------------------------------------------------------------------
// Concurrent racing STUN & differential NAT profiling
// ---------------------------------------------------------------------------

/// Classify the local NAT by comparing the mapping seen by several STUN
/// servers **at distinct IPs**.
///
/// Distinctness is the whole test. Destination-dependent mapping can only show
/// up as a disagreement between two different destinations, so two hostnames
/// that resolve to the same address (`stun.l.google.com` and
/// `stun1.l.google.com` are one host) prove nothing, and a single reachable
/// server cannot disagree with itself. Without the dedupe below the answer was
/// `Cone` for every host on a network where only one server replies.
///
/// Fewer than two distinct answers therefore means *undetermined*, reported as
/// `Unknown` — the punch engine deliberately does not branch on this, so an
/// undetermined result costs accuracy in the UI, never connectivity.
pub async fn classify_nat(stun_servers: Vec<String>) -> io::Result<(NatKind, Vec<Ipv4Addr>, u16)> {
    if stun_servers.is_empty() {
        return Ok((NatKind::Unknown, Vec::new(), 0));
    }

    // Resolve first and keep one server per distinct IPv4 address.
    let mut targets: Vec<SocketAddr> = Vec::new();
    for s in stun_servers.iter() {
        if targets.len() >= 3 {
            break;
        }
        let Ok(addrs) = tokio::net::lookup_host(s.as_str()).await else {
            continue;
        };
        for a in addrs.filter(|a| a.is_ipv4()) {
            if !targets.iter().any(|t| t.ip() == a.ip()) {
                targets.push(a);
                break;
            }
        }
    }
    if targets.len() < 2 {
        log::debug!(
            "NAT classification needs 2 distinct STUN IPs, resolved {}; reporting undetermined",
            targets.len()
        );
        return Ok((NatKind::Unknown, Vec::new(), 0));
    }

    let sock = bind_udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?;
    let udp = UdpSocket::from_std(sock.into())?;

    // Sequential, not raced. Every query must leave from the SAME socket for the
    // comparison to mean anything, and concurrent `recv_from` on one socket lets
    // each task consume another's reply and discard it on the tid check — lost
    // mappings that read as "undetermined". Three queries cost ~1 s, once, at join.
    let mut mappings: Vec<SocketAddr> = Vec::new();
    for target in targets {
        if let Ok(addr) = query_resolved_server(&udp, target).await {
            mappings.push(addr);
        }
    }

    // [Phase 0 instrumentation] Log the per-destination mapped-port sequence and
    // its successive deltas. A small, consistent delta means a predictable
    // (sequential) allocator we can aim a tight window at -- the signal a real
    // traversal protocol would exchange to skip a blind full-space scan. A large
    // or flipping delta means the mapping is churning and the advertised port
    // will be stale by the time a peer aims at it. src_socket is recorded so a
    // mapping measured on the wrong interface or before the route settled is
    // visible in the log.
    {
        let seq: Vec<u16> = mappings
            .iter()
            .filter_map(|m| match m {
                SocketAddr::V4(v4) => Some(v4.port()),
                _ => None,
            })
            .collect();
        let deltas: Vec<i32> = seq
            .windows(2)
            .map(|w| i32::from(w[1]) - i32::from(w[0]))
            .collect();
        let spread = seq.iter().map(|p| i32::from(*p)).max().unwrap_or(0)
            - seq.iter().map(|p| i32::from(*p)).min().unwrap_or(0);
        log::info!(
            "NAT probe: src_socket={:?} targets={} mapped_ports={:?} deltas={:?} spread={}",
            udp.local_addr().ok(),
            mappings.len(),
            seq,
            deltas,
            spread,
        );
    }

    // One answer cannot disagree with itself: undetermined, not Cone-proven.
    if mappings.len() < 2 {
        return Ok((
            NatKind::Unknown,
            mappings
                .iter()
                .filter_map(|m| match m {
                    SocketAddr::V4(v4) => Some(*v4.ip()),
                    _ => None,
                })
                .collect(),
            0,
        ));
    }

    let mut ips = HashSet::new();
    let mut ports = HashSet::new();
    let mut min_port = u16::MAX;
    let mut max_port = 0u16;

    for m in &mappings {
        if let SocketAddr::V4(v4) = m {
            ips.insert(*v4.ip());
            ports.insert(v4.port());
            min_port = min_port.min(v4.port());
            max_port = max_port.max(v4.port());
        }
    }

    let kind = if ports.len() > 1 || ips.len() > 1 {
        NatKind::Symmetric
    } else {
        NatKind::Cone
    };

    let spread = max_port.saturating_sub(min_port);

    Ok((kind, ips.into_iter().collect(), spread))
}

async fn query_resolved_server(udp: &UdpSocket, target: SocketAddr) -> io::Result<SocketAddr> {
    let mut tid = [0u8; 12];
    rand::rng().fill_bytes(&mut tid);
    let req = codec::encode_binding_request(tid, false, false);

    for _ in 0..2 {
        udp.send_to(&req, target).await?;
        let mut buf = [0u8; 1024];
        let timeout = Duration::from_millis(1500);

        if let Ok(Ok((n, _src))) = tokio::time::timeout(timeout, udp.recv_from(&mut buf)).await {
            if let Some(resp) = codec::parse_stun_response(&buf[..n]) {
                if resp.tid == tid {
                    if let Some(mapped) = resp.mapped_addr {
                        return Ok(mapped);
                    }
                }
            }
        }
    }

    Err(io::Error::other("stun query timed out"))
}

// ---------------------------------------------------------------------------
// Inline Session Probing on Data Socket
// ---------------------------------------------------------------------------

// 4-byte session prefix ("VL\0\1") in the first 4 bytes of the 12-byte TID
const INLINE_MAGIC: [u8; 4] = [0x56, 0x4C, 0x00, 0x01];

pub fn build_probe_packet() -> Vec<u8> {
    let mut tid = [0u8; 12];
    tid[0..4].copy_from_slice(&INLINE_MAGIC);
    rand::rng().fill_bytes(&mut tid[4..12]);
    codec::encode_binding_request(tid, false, false)
}

pub fn is_binding_response(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[0] == 0x01 && buf[1] == 0x01
}

pub fn parse_probe_addr(buf: &[u8]) -> Option<SocketAddr> {
    let resp = codec::parse_stun_response(buf)?;
    if resp.tid[0..4] != INLINE_MAGIC {
        return None;
    }
    resp.mapped_addr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inline_stun_codec() {
        let req = build_probe_packet();
        assert!(is_binding_response(&[0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));

        let mut resp_pkt = vec![
            0x01, 0x01, // Binding Response
            0x00, 0x0C, // Length: 12 bytes
            0x21, 0x12, 0xA4, 0x42, // Magic cookie
        ];
        // Echo TID from req[8..20]
        resp_pkt.extend_from_slice(&req[8..20]);
        // XOR-MAPPED-ADDRESS: Port 12345, IP 1.2.3.4
        resp_pkt.extend_from_slice(&[0x00, 0x20, 0x00, 0x08]);
        let xport = 12345u16 ^ 0x2112;
        resp_pkt.push(0x00);
        resp_pkt.push(0x01);
        resp_pkt.extend_from_slice(&xport.to_be_bytes());
        let raw_ip = [1u8 ^ 0x21, 2u8 ^ 0x12, 3u8 ^ 0xA4, 4u8 ^ 0x42];
        resp_pkt.extend_from_slice(&raw_ip);

        let mapped = parse_probe_addr(&resp_pkt);
        assert_eq!(mapped, Some("1.2.3.4:12345".parse().unwrap()));
    }
}
