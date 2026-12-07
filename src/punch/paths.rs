use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Cap on candidate routes kept per peer. Inbound data normally arrives from a
/// single working address, so this only guards against transient punch sockets
/// accumulating over a long session.
const MAX_ROUTES_PER_PEER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketSlot {
    /// IPv4 main/sub socket pool (index into main_v4 then sub_v4).
    Udp(usize),
    /// IPv6 main socket pool (index into main_v6).
    UdpV6(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendPath {
    slot: SocketSlot,
    addr: SocketAddr,
}

impl SendPath {
    pub fn new(slot: SocketSlot, addr: SocketAddr) -> Self { Self { slot, addr } }
    pub fn slot(&self) -> SocketSlot { self.slot }
    pub fn addr(&self) -> SocketAddr { self.addr }
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub dest_ip: Ipv4Addr,
    pub path: SendPath,
    pub is_direct: bool,
    /// Last time any packet arrived on this path (candidate liveness).
    pub last_active: Instant,
    /// Last time a freshly challenged Probe/Ack round-trip confirmed this
    /// path. Inbound traffic alone never sets it, so a forged or replayed
    /// datagram cannot keep a route alive.
    pub last_validated: Option<Instant>,
}

impl RouteEntry {
    /// Whether a challenged round-trip confirmed this path within `max_age`.
    pub fn validated_within(&self, max_age: Duration) -> bool {
        self.last_validated
            .is_some_and(|t| t.elapsed() < max_age)
    }
}

#[derive(Clone)]
pub struct RouteTable {
    routes: Arc<DashMap<Ipv4Addr, Vec<RouteEntry>>>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self { routes: Arc::new(DashMap::new()) }
    }

    /// Record a path proven in BOTH directions (we got an Ack to our Probe).
    pub fn insert_direct(&self, dest_ip: Ipv4Addr, path: SendPath) {
        self.upsert(dest_ip, path, true);
    }

    /// Record a path we have only *received* on. An inbound packet proves the
    /// peer reaches us, not that we reach it: a symmetric/port-restricted NAT
    /// drops our replies, and trusting it badges P2P while our sends vanish.
    /// Refreshes liveness of a confirmed path; never confirms one.
    pub fn insert_seen(&self, dest_ip: Ipv4Addr, path: SendPath) {
        self.upsert(dest_ip, path, false);
    }

    fn upsert(&self, dest_ip: Ipv4Addr, path: SendPath, confirm: bool) {
        let mut entries = self.routes.entry(dest_ip).or_default();
        let now = Instant::now();
        // Refresh an existing path in place and promote it to the front, so the
        // freshest route is always at index 0. Deduping by path is what stops
        // the list growing on every packet.
        if let Some(pos) = entries.iter().position(|e| e.path == path) {
            let mut e = entries.remove(pos);
            e.last_active = now;
            e.is_direct |= confirm;
            if confirm {
                e.last_validated = Some(now);
            }
            entries.insert(0, e);
        } else {
            entries.insert(0, RouteEntry {
                dest_ip,
                path,
                is_direct: confirm,
                last_active: now,
                last_validated: confirm.then_some(now),
            });
            // Evict an unconfirmed entry first: the confirmed route is what
            // the data plane is actually using, and inbound churn (punch
            // probes from many sockets) must never push it out of the table.
            if entries.len() > MAX_ROUTES_PER_PEER {
                if let Some(pos) = entries.iter().rposition(|e| !e.is_direct) {
                    entries.remove(pos);
                } else {
                    entries.truncate(MAX_ROUTES_PER_PEER);
                }
            }
        }
    }

    /// The freshest *confirmed* route to `dest_ip`, if any.
    pub fn lookup_ip(&self, dest_ip: &Ipv4Addr) -> Option<RouteEntry> {
        self.routes
            .get(dest_ip)
            .and_then(|v| v.iter().find(|e| e.is_direct).cloned())
    }

    /// Whether `dest_ip` has at least one confirmed direct path; callers
    /// re-punch exactly when this is false.
    pub fn has_direct_route(&self, dest_ip: &Ipv4Addr) -> bool {
        self.routes
            .get(dest_ip)
            .map(|entries| entries.iter().any(|e| e.is_direct))
            .unwrap_or(false)
    }

    /// The freshest path we have *received* on that is not a confirmed route
    /// yet. Used to re-home a link whose confirmed 5-tuple went silent while
    /// the peer keeps sending from a new one (CGNAT port rotation): adopt the
    /// freshest inbound path as the send target, then let the next Probe/Ack
    /// round validate it.
    pub fn newest_unconfirmed(&self, dest_ip: &Ipv4Addr, max_age: Duration) -> Option<SendPath> {
        self.routes.get(dest_ip).and_then(|v| {
            v.iter()
                .find(|e| !e.is_direct && e.last_active.elapsed() < max_age)
                .map(|e| e.path)
        })
    }

    /// Socket slots referenced by a confirmed route that is still recent
    /// enough to be used for sending. The stall-mint rotation must not replace
    /// the socket under one of these: the route's `SendPath` only carries
    /// `(slot, peer_addr)`, so reusing the slot hands the path a brand-new
    /// local socket with a different NAT mapping and silently black-holes a
    /// link that was working.
    pub fn slots_in_use(&self, max_age: Duration) -> HashSet<usize> {
        let mut out = HashSet::new();
        for entries in self.routes.iter() {
            for e in entries.value().iter() {
                if e.is_direct && e.validated_within(max_age) {
                    if let SocketSlot::Udp(i) = e.path.slot() {
                        out.insert(i);
                    }
                }
            }
        }
        out
    }

    pub fn touch(&self, dest_ip: &Ipv4Addr) {
        if let Some(mut entries) = self.routes.get_mut(dest_ip) {
            if let Some(first) = entries.first_mut() {
                first.last_active = Instant::now();
            }
        }
    }

    pub fn remove_peer(&self, dest_ip: &Ipv4Addr) {
        self.routes.remove(dest_ip);
    }

    pub fn retain_peers(&self, active_ips: &HashSet<Ipv4Addr>) {
        self.routes.retain(|ip, _| active_ips.contains(ip));
    }

    /// Drop paths that have seen no inbound for `timeout`; returns how many
    /// were evicted so callers can log silent expiries (a P2P route vanishing
    /// without any other log is otherwise invisible in field reports).
    pub fn remove_expired(&self, timeout: std::time::Duration) -> usize {
        let now = Instant::now();
        let mut removed = 0;
        self.routes.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| now.duration_since(e.last_active) < timeout);
            removed += before - entries.len();
            !entries.is_empty()
        });
        removed
    }
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_alone_never_confirms_a_route() {
        let t = RouteTable::new();
        let ip = Ipv4Addr::new(10, 99, 0, 2);
        let a = SendPath::new(SocketSlot::Udp(0), "1.2.3.4:5000".parse().unwrap());
        let b = SendPath::new(SocketSlot::Udp(0), "1.2.3.4:6000".parse().unwrap());
        t.insert_seen(ip, a);
        assert!(!t.has_direct_route(&ip) && t.lookup_ip(&ip).is_none());
        t.insert_direct(ip, a);
        t.insert_seen(ip, a);
        assert!(t.lookup_ip(&ip).unwrap().is_direct, "refresh keeps confirmation");
        t.insert_seen(ip, b); // unconfirmed newcomer must not hijack the route
        assert_eq!(t.lookup_ip(&ip).unwrap().path, a);
    }

    #[test]
    fn confirmed_route_survives_inbound_churn() {
        let t = RouteTable::new();
        let ip = Ipv4Addr::new(10, 99, 0, 2);
        let confirmed = SendPath::new(SocketSlot::Udp(0), "1.2.3.4:5000".parse().unwrap());
        t.insert_direct(ip, confirmed);
        // Six different punch sources arrive; the cap is four entries. The
        // confirmed route must not be the one evicted.
        for port in 6001..6007u16 {
            let p = SendPath::new(
                SocketSlot::Udp(1),
                format!("1.2.3.4:{port}").parse().unwrap(),
            );
            t.insert_seen(ip, p);
        }
        assert!(t.has_direct_route(&ip));
        assert_eq!(t.lookup_ip(&ip).unwrap().path, confirmed);
    }

    #[test]
    fn slots_in_use_reports_confirmed_route_slots() {
        let t = RouteTable::new();
        let ip = Ipv4Addr::new(10, 99, 0, 3);
        let confirmed = SendPath::new(SocketSlot::Udp(2), "5.6.7.8:7000".parse().unwrap());
        t.insert_seen(ip, SendPath::new(SocketSlot::Udp(4), "5.6.7.8:7001".parse().unwrap()));
        t.insert_direct(ip, confirmed);
        let used = t.slots_in_use(Duration::from_secs(60));
        assert!(used.contains(&2));
        assert!(!used.contains(&4), "only confirmed routes are protected");
    }
}
