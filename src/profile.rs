//! Own-profile discovery: STUN NAT probing plus wire <-> p2p conversions.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::{NatKind, NatProfile};
use crate::net_profile;
use crate::probe::{local_addrs, stun};
use crate::transport::pool::UdpPool;

/// Resolve a "host:port" authority to its IPv4 socket addresses.
///
/// STUN probes run on the IPv4 data socket, so IPv6 results must be excluded;
/// sending from an IPv4 socket to an IPv6 address fails silently and would
/// leave our public port undiscovered.
async fn resolve_v4(authority: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(if addr.is_ipv4() { vec![addr] } else { vec![] });
    }
    let addrs = tokio::net::lookup_host(authority).await?;
    Ok(addrs.filter(|a| a.is_ipv4()).collect())
}

/// Discover our public address and NAT type. Also sends an inline STUN probe on
/// the main data socket to learn the public port peers should target.
///
/// `lan_exclude` lists subnets to keep out of the advertised LAN endpoints
/// (pass the caller's own virtual-interface range when one exists).
pub async fn discover(
    servers: Vec<String>,
    udp: &Arc<UdpPool>,
    enable_ipv6: bool,
    lan_exclude: &[(Ipv4Addr, u8)],
) -> NatProfile {
    let (kind, mut public_ips, _spread) = stun::classify_nat(servers.clone())
        .await
        .unwrap_or((NatKind::Unknown, vec![], 0));

    // Discover the public UDP port of main_v4[0] by probing STUN on the actual
    // data socket. Robust against IPv6-only resolution and single-server
    // failures: prefer IPv4, try every server/address, until we get a port.
    // Without this the peer receives an empty target list and cannot be punched.
    let mut public_ports: Vec<u16> = Vec::new();
    'probe: for server in servers.iter() {
        let addrs = match resolve_v4(server).await {
            Ok(a) => a,
            Err(e) => {
                log::debug!("resolve_v4 {server} failed: {e:?}");
                continue;
            }
        };
        for stun_addr in addrs {
            let req = stun::build_probe_packet();
            // The inline probe must only accept the reply to THIS request:
            // matching type alone let a stale/foreign binding response be
            // adopted as our mapping.
            let mut want_tid = [0u8; 12];
            want_tid.copy_from_slice(&req[8..20]);
            let mut rx = udp.take_inbound();
            let _ = udp.send_primary(&req, stun_addr);
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Ok((data, _rk))) => {
                        if stun::is_binding_response(&data)
                            && data.len() >= 20
                            && data[8..20] == want_tid[..]
                        {
                            if let Some(SocketAddr::V4(v4)) = stun::parse_probe_addr(&data) {
                                public_ports.push(v4.port());
                                let ip = *v4.ip();
                                if !public_ips.contains(&ip) {
                                    public_ips.push(ip);
                                }
                                udp.restore_inbound(rx);
                                break 'probe;
                            }
                        }
                    }
                    _ => break,
                }
            }
            udp.restore_inbound(rx);
        }
    }
    if public_ports.is_empty() {
        log::warn!(
            "inline STUN probe failed to discover a public UDP port; \
             peers will not be able to punch to us until it succeeds"
        );
    }

    let local_ports = udp.local_v4_ports();

    // Same-LAN direct connect: advertise our physical private IPv4s so a peer on
    // the same network can reach us without hole punching (the server relays
    // these in the profile and the punch engine fans probes out to them). Empty
    // when the host has no private NIC, which simply leaves the LAN path disabled.
    let local_ipv4s = local_addrs::physical_lan_ipv4s(lan_exclude);
    if !local_ipv4s.is_empty() {
        log::info!("LAN addresses for same-network direct connect: {local_ipv4s:?}");
    }

    // IPv6 direct-connect discovery (best-effort). When enabled and the host has
    // a globally-routable IPv6 plus a bound v6 socket, advertise [v6]:port so
    // peers can reach us directly (no hole punching). Otherwise stay IPv4-only.
    let mut ipv6 = None;
    let mut ipv6_port = 0u16;
    if enable_ipv6 {
        match local_addrs::local_ipv6().await {
            Ok(addr) => match udp.local_v6_port() {
                Some(port) => {
                    log::info!("IPv6 direct available: [{}]:{}", addr, port);
                    ipv6 = Some(addr);
                    ipv6_port = port;
                }
                None => log::info!("IPv6 source {addr} found but no v6 socket bound; IPv4 only"),
            },
            Err(e) => log::info!("no routable IPv6 ({e}); using IPv4 only"),
        }
    }

    log::info!(
        "NAT discovery: kind={:?}, public_ips={:?}, public_ports={:?}, local_ports={:?}, local_ipv4s={:?}, ipv6={:?}",
        kind,
        public_ips,
        public_ports,
        local_ports,
        local_ipv4s,
        ipv6
    );

    NatProfile::from_discovery(
        kind,
        &public_ips,
        &public_ports,
        &local_ipv4s,
        &local_ports,
        ipv6,
        ipv6_port,
    )
}

/// Encode a profile into its wire form (`PeerNet`).
pub fn nat_to_proto(p: &NatProfile) -> net_profile::PeerNet {
    net_profile::PeerNet {
        kind: match p.kind {
            NatKind::Symmetric => net_profile::NatKind::Symmetric,
            NatKind::Cone => net_profile::NatKind::Cone,
            NatKind::Unknown => net_profile::NatKind::Unknown,
        } as i32,
        public: endpoints_to_proto(p.public_endpoints()),
        lan: endpoints_to_proto(p.lan_endpoints()),
        ipv6: match p.ipv6_endpoint() {
            Some(SocketAddr::V6(v6)) => v6.ip().octets().to_vec(),
            _ => Vec::new(),
        },
        ipv6_port: match p.ipv6_endpoint() {
            Some(SocketAddr::V6(v6)) => v6.port() as u32,
            _ => 0,
        },
    }
}

/// Decode a wire `PeerNet` back into a profile.
pub fn proto_to_nat(p: &net_profile::PeerNet) -> NatProfile {
    let kind = match p.kind() {
        net_profile::NatKind::Symmetric => NatKind::Symmetric,
        net_profile::NatKind::Cone => NatKind::Cone,
        net_profile::NatKind::Unknown => NatKind::Unknown,
    };
    let ipv6 = if p.ipv6.len() == 16 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&p.ipv6);
        Some(Ipv6Addr::from(octets))
    } else {
        None
    };
    NatProfile::from_endpoints(
        kind,
        proto_to_endpoints(&p.public),
        proto_to_endpoints(&p.lan),
        ipv6,
        p.ipv6_port as u16,
    )
}

fn endpoints_to_proto(list: &[SocketAddr]) -> Vec<net_profile::Endpoint> {
    list.iter()
        .filter_map(|a| match a {
            SocketAddr::V4(v4) => Some(net_profile::Endpoint {
                ip: u32::from(*v4.ip()),
                port: v4.port() as u32,
            }),
            // Public/LAN classes are IPv4-only; an IPv6 endpoint travels in the
            // dedicated ipv6/ipv6_port fields.
            SocketAddr::V6(_) => None,
        })
        .collect()
}

fn proto_to_endpoints(list: &[net_profile::Endpoint]) -> Vec<SocketAddr> {
    list.iter()
        .map(|e| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(e.ip), e.port as u16)))
        .collect()
}
