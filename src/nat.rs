//! NAT classification and the per-peer network profile that drives hole punching.
//!
//! Design note: a profile stores each reachable endpoint as a ready-to-send
//! `SocketAddr`, grouped by reachability class, rather than as parallel ip/port
//! arrays that must be zipped back together on every use. The three classes map
//! directly onto the three punch strategies:
//!
//! - [`NatProfile::public`]: NAT-mapped public endpoints; reaching them needs a
//!   hole punch (cone: one endpoint suffices; symmetric: the port must be
//!   predicted or scanned).
//! - [`NatProfile::lan`]: private endpoints on a shared physical network; the
//!   reverse path is always open, so these are directly reachable with no punch.
//! - [`NatProfile::ipv6`]: a global-unicast IPv6 endpoint; usually routable
//!   end-to-end, so also reachable with no punch.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// RFC 3489 NAT classification, reduced to the cases that change strategy.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum NatKind {
    /// Endpoint-independent mapping: a single public port serves every peer.
    #[default]
    Cone,
    /// Destination-dependent mapping: each peer observes a different public port,
    /// so the port must be predicted (or scanned) to punch through.
    Symmetric,
    /// Not enough evidence to classify (fewer than two distinct STUN answers).
    /// The punch engine does not branch on the label, so this only keeps the
    /// UI from presenting a guess as a proven mapping behaviour.
    Unknown,
}

/// A discovered network profile: our own (advertised in the roster) or a peer's.
#[derive(Clone, Debug, Default)]
pub struct NatProfile {
    pub kind: NatKind,
    /// NAT-mapped public UDP endpoints (need hole punching).
    pub public: Vec<SocketAddr>,
    /// Private LAN UDP endpoints (directly reachable on a shared network).
    pub lan: Vec<SocketAddr>,
    /// Global-unicast IPv6 endpoint, already validated as routable; `None` when
    /// the host has no usable IPv6 or no bound v6 socket.
    pub ipv6: Option<SocketAddr>,
}

impl NatProfile {
    /// Assemble a profile from raw discovery output.
    ///
    /// `public_ips`/`public_ports` come from STUN and are paired here: a single
    /// public ip is paired with every discovered port (the common cone case,
    /// where one ip may expose several sockets), while multiple public ips (the
    /// symmetric case, where STUN saw a different mapping per server) are each
    /// paired with the first port. LAN addresses are the cross product of the
    /// private ips and local ports, minus non-unicast addresses. The IPv6
    /// endpoint is kept only when it is a routable global-unicast address.
    pub fn from_discovery(
        kind: NatKind,
        public_ips: &[Ipv4Addr],
        public_ports: &[u16],
        lan_ips: &[Ipv4Addr],
        lan_ports: &[u16],
        ipv6: Option<Ipv6Addr>,
        ipv6_port: u16,
    ) -> Self {
        let public = pair_public(public_ips, public_ports);
        let lan = pair_lan(lan_ips, lan_ports);
        Self {
            kind,
            public,
            lan,
            ipv6: routable_ipv6(ipv6, ipv6_port),
        }
    }

    /// Assemble a profile from already-paired endpoints (e.g. decoded from the
    /// wire), applying the same IPv6 routability filter as `from_discovery`.
    pub fn from_endpoints(
        kind: NatKind,
        public: Vec<SocketAddr>,
        lan: Vec<SocketAddr>,
        ipv6: Option<Ipv6Addr>,
        ipv6_port: u16,
    ) -> Self {
        Self {
            kind,
            public,
            lan,
            ipv6: routable_ipv6(ipv6, ipv6_port),
        }
    }

    /// Public endpoints (NAT-mapped); empty for a host with no public mapping.
    #[inline]
    pub fn public_endpoints(&self) -> &[SocketAddr] {
        &self.public
    }

    /// Private LAN endpoints; empty when the host has no private NIC.
    #[inline]
    pub fn lan_endpoints(&self) -> &[SocketAddr] {
        &self.lan
    }

    /// Our/peer's directly-routable IPv6 endpoint, if any.
    #[inline]
    pub fn ipv6_endpoint(&self) -> Option<SocketAddr> {
        self.ipv6
    }

    /// Distinct public IPv4 addresses (targets for a symmetric port scan).
    pub fn public_ips(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = Vec::new();
        for addr in &self.public {
            if let SocketAddr::V4(v4) = addr {
                let ip = *v4.ip();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Distinct public UDP ports (seeds for neighbor-port prediction).
    pub fn public_ports(&self) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        for addr in &self.public {
            let p = addr.port();
            if p != 0 && !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// The best single address to identify/reach this peer, in preference order:
    /// a public mapping, then a LAN address, then the IPv6 endpoint. Used as the
    /// punch bookkeeping key and to decide whether a peer is reachable at all.
    pub fn primary(&self) -> Option<SocketAddr> {
        if let Some(a) = self.public.first() {
            return Some(*a);
        }
        if let Some(a) = self.lan.first() {
            return Some(*a);
        }
        // Fall back to IPv6 so pure-IPv6 peers stay reachable (and are not
        // short-circuited to "no punch needed").
        self.ipv6
    }
}

/// Pair public ips with ports per the heuristic described on `from_discovery`.
fn pair_public(ips: &[Ipv4Addr], ports: &[u16]) -> Vec<SocketAddr> {
    if ips.is_empty() || ports.is_empty() {
        return Vec::new();
    }
    if ips.len() == 1 {
        let ip = ips[0];
        return ports
            .iter()
            .filter(|&&p| p != 0)
            .map(|&p| SocketAddr::V4(SocketAddrV4::new(ip, p)))
            .collect();
    }
    let port = ports[0];
    ips.iter()
        .map(|&ip| SocketAddr::V4(SocketAddrV4::new(ip, port)))
        .collect()
}

/// Functional assembly of LAN link-local addresses, filtering out non-routable IPs.
fn pair_lan(ips: &[Ipv4Addr], ports: &[u16]) -> Vec<SocketAddr> {
    if ports.is_empty() {
        return Vec::new();
    }
    ips.iter()
        .filter(|ip| ip.is_private())
        .flat_map(|&ip| {
            ports.iter()
                .filter(|&&p| p > 0)
                .map(move |&p| SocketAddr::V4(SocketAddrV4::new(ip, p)))
        })
        .collect()
}

/// Keep only a routable global-unicast IPv6 endpoint (2000::/3). Loopback,
/// link-local (fe80::/10), unique-local (fc00::/7), multicast and unspecified
/// addresses are rejected so callers cleanly fall back to IPv4.
fn routable_ipv6(ip: Option<Ipv6Addr>, port: u16) -> Option<SocketAddr> {
    let ip = ip?;
    if port == 0 {
        return None;
    }
    let seg0 = ip.segments()[0];
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7 (including fd00::/8)
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || is_link_local
        || is_unique_local
    {
        return None;
    }
    Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
    }

    #[test]
    fn single_public_ip_pairs_with_all_ports() {
        let p = NatProfile::from_discovery(
            NatKind::Cone,
            &[Ipv4Addr::from([1, 2, 3, 4])],
            &[5000, 5001],
            &[],
            &[],
            None,
            0,
        );
        assert_eq!(p.public_endpoints(), &[v4([1, 2, 3, 4], 5000), v4([1, 2, 3, 4], 5001)]);
        assert_eq!(p.public_ports(), vec![5000, 5001]);
        assert_eq!(p.public_ips(), vec![Ipv4Addr::from([1, 2, 3, 4])]);
    }

    #[test]
    fn multiple_public_ips_pair_with_first_port() {
        let p = NatProfile::from_discovery(
            NatKind::Symmetric,
            &[Ipv4Addr::from([1, 1, 1, 1]), Ipv4Addr::from([2, 2, 2, 2])],
            &[7000, 7001],
            &[],
            &[],
            None,
            0,
        );
        assert_eq!(p.public_endpoints(), &[v4([1, 1, 1, 1], 7000), v4([2, 2, 2, 2], 7000)]);
    }

    #[test]
    fn lan_skips_non_unicast_and_needs_ports() {
        let p = NatProfile::from_discovery(
            NatKind::Cone,
            &[],
            &[],
            &[Ipv4Addr::from([192, 168, 1, 5]), Ipv4Addr::UNSPECIFIED],
            &[4000],
            None,
            0,
        );
        assert_eq!(p.lan_endpoints(), &[v4([192, 168, 1, 5], 4000)]);
    }

    #[test]
    fn primary_prefers_public_then_lan_then_ipv6() {
        let pubp = NatProfile::from_discovery(
            NatKind::Cone,
            &[Ipv4Addr::from([8, 8, 8, 8])],
            &[1000],
            &[],
            &[],
            None,
            0,
        );
        assert_eq!(pubp.primary(), Some(v4([8, 8, 8, 8], 1000)));

        let lanp = NatProfile::from_discovery(
            NatKind::Cone,
            &[],
            &[],
            &[Ipv4Addr::from([10, 0, 0, 2])],
            &[2000],
            None,
            0,
        );
        assert_eq!(lanp.primary(), Some(v4([10, 0, 0, 2], 2000)));

        assert_eq!(NatProfile::default().primary(), None);
    }

    #[test]
    fn rejects_non_global_ipv6() {
        let link_local = NatProfile::from_discovery(
            NatKind::Cone,
            &[],
            &[],
            &[],
            &[],
            Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            3000,
        );
        assert!(link_local.ipv6_endpoint().is_none());

        let global = NatProfile::from_discovery(
            NatKind::Cone,
            &[],
            &[],
            &[],
            &[],
            Some(Ipv6Addr::new(0x2400, 0, 0, 0, 0, 0, 0, 1)),
            3000,
        );
        assert!(global.ipv6_endpoint().is_some());
    }
}
