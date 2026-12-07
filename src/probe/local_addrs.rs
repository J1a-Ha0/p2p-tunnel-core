//! Host source-address discovery (global IPv6 + private LAN IPv4).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::net::UdpSocket;

/// The best global-unicast IPv6 source address for this host.
///
/// Prefers the address the OS picks for real outbound traffic (egress probe);
/// falls back to enumerating interface addresses.
pub async fn local_ipv6() -> io::Result<Ipv6Addr> {
    if let Ok(probed) = probe_ipv6_egress().await {
        if is_routable_ipv6(probed) {
            return Ok(probed);
        }
    }
    enumerate_global_ipv6()
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::other("no routable IPv6 source address"))
}

async fn probe_ipv6_egress() -> io::Result<Ipv6Addr> {
    let socket = UdpSocket::bind("[::]:0").await?;
    socket.connect("[2001:4860:4860::8888]:80").await?;
    match socket.local_addr()?.ip() {
        std::net::IpAddr::V6(ip) => Ok(ip),
        std::net::IpAddr::V4(_) => Err(io::Error::other("no IPv6 source address")),
    }
}

fn is_routable_ipv6(ip: Ipv6Addr) -> bool {
    // Exclude loopback (::1), link-local (fe80::/10), multicast (ff00::/8), unspecified (::)
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    if is_link_local {
        return false;
    }
    // Accept standard global unicast (2000::/3) OR router-NAT64/ULA prefixes (fc00::/7, fd00::/8)
    // that have valid default outbound internet routes (very common on modern home routers).
    true
}

fn enumerate_global_ipv6() -> Vec<Ipv6Addr> {
    use getifaddrs::InterfaceFlags;
    let mut out = Vec::new();
    if let Ok(addrs) = getifaddrs::getifaddrs() {
        for iface in addrs {
            if iface.flags.contains(InterfaceFlags::POINTTOPOINT) {
                continue;
            }
            if let Some(std::net::IpAddr::V6(ip)) = iface.address.ip_addr() {
                if is_routable_ipv6(ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Private IPv4 addresses of the host's physical interfaces.
/// Excludes virtual hypervisors (VMware: 192.168.56.x / 192.168.237.x, WSL: 172.x.x.x, etc.)
///
/// `exclude` lists caller-declared subnets that must never be advertised as
/// LAN endpoints — typically the caller's own virtual-interface range, which peers
/// already reach through the tunnel and must not punch at.
pub fn physical_lan_ipv4s(exclude: &[(Ipv4Addr, u8)]) -> Vec<Ipv4Addr> {
    use getifaddrs::InterfaceFlags;
    let mut out = Vec::new();
    if let Ok(addrs) = getifaddrs::getifaddrs() {
        for iface in addrs {
            if iface.flags.contains(InterfaceFlags::POINTTOPOINT) || iface.flags.contains(InterfaceFlags::LOOPBACK) {
                continue;
            }
            // Check interface name to filter common virtual bridges
            let name_lower = iface.name.to_lowercase();
            if name_lower.contains("vmnet")
                || name_lower.contains("vbox")
                || name_lower.contains("virtual")
                || name_lower.contains("wsl")
                || name_lower.contains("docker")
                || name_lower.contains("hyper-v")
                || name_lower.contains("vethernet")
            {
                continue;
            }

            if let Some(std::net::IpAddr::V4(ip)) = iface.address.ip_addr() {
                // Skip caller-declared subnets (e.g. the caller's own virtual
                // adapter): advertising one would send peers punching at our
                // own virtual interface.
                if exclude
                    .iter()
                    .any(|&(base, prefix)| in_subnet(ip, base, prefix))
                {
                    continue;
                }
                let octets = ip.octets();
                // Filter common VirtualBox / VMware host-only default ranges: 192.168.56.0/24
                if octets[0] == 192 && octets[1] == 168 && (octets[2] == 56 || octets[2] == 237) {
                    continue;
                }
                if ip.is_private() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Whether `ip` falls inside `base/prefix`.
fn in_subnet(ip: Ipv4Addr, base: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix.min(32));
    (u32::from(ip) & mask) == (u32::from(base) & mask)
}
