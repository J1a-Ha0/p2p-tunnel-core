//! Punching engine and direct-path registry.
//!
//! Callers interact with [`PunchCoordinator`] and [`PunchJob`]; successful
//! paths are recorded in and looked up from [`paths::RouteTable`].

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::nat::NatProfile;
use crate::transport::pool::UdpPool;

pub mod delta;
pub mod paths;

use delta::DeltaPuncher;

/// Stable key for one peer's learned punch model. Callers key by the
/// peer's stable identity (a logical peer id) so a churning advertised endpoint
/// (NAT rebinding, rejoin) cannot wipe the learned model mid-session; callers
/// without a stable identity fall back to endpoint keying.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PunchKey(u64);

impl PunchKey {
    /// Key by the peer's stable identity (a logical peer id).
    pub fn of_id(id: u32) -> Self {
        Self((1u64 << 63) | u64::from(id))
    }

    /// Raw key bits, for deriving deterministic per-peer schedules (the punch
    /// engine staggers campaign phases by this).
    pub(crate) fn bits(&self) -> u64 {
        self.0
    }

    /// Key by a peer endpoint, for callers with no stable identity available.
    pub fn of_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => {
                Self(u64::from(u32::from(*v4.ip())) << 16 | u64::from(v4.port()))
            }
            SocketAddr::V6(v6) => {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in v6.ip().octets() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                Self((1u64 << 62) | (h & 0x3fff_ffff_ffff_ffff))
            }
        }
    }
}

/// Per-peer information a punch round needs: the peer's discovered network
/// profile (public/LAN/IPv6 endpoints and NAT classification).
#[derive(Clone)]
pub struct PunchJob {
    pub peer_nat_info: NatProfile,
    /// Stable model key; `None` = key by the advertised primary endpoint
    /// (legacy behaviour).
    pub key: Option<PunchKey>,
}

impl PunchJob {
    pub fn new(nat_info: NatProfile) -> Self {
        Self {
            peer_nat_info: nat_info,
            key: None,
        }
    }

    /// Pin the learned-model key to the peer's stable identity so endpoint
    /// churn cannot reset its punch history.
    pub fn with_key(mut self, key: PunchKey) -> Self {
        self.key = Some(key);
        self
    }
}

/// Punching engine handle. Cheap to clone and share across tasks.
#[derive(Clone)]
pub struct PunchCoordinator {
    delta: DeltaPuncher,
}

impl PunchCoordinator {
    /// Create the puncher backed by the self-developed delta engine.
    pub fn new(udp: Arc<UdpPool>) -> Self {
        Self {
            delta: DeltaPuncher::new(udp),
        }
    }

    /// Engine identifier for logging.
    pub fn engine(&self) -> &'static str {
        "delta"
    }

    /// Whether a punch round should fire now for this peer.
    pub fn is_punch_due(&self, info: &PunchJob) -> bool {
        self.delta.is_punch_due(info)
    }

    /// Run one punch round toward the peer described by `info`.
    pub async fn punch(&self, buf: &[u8], info: PunchJob) -> io::Result<()> {
        self.delta.punch(buf, info).await
    }

    /// Feedback-learning hook: call when an inbound packet confirms a direct path
    /// to `peer` arriving from `confirmed`.
    pub fn note_reachable(&self, peer: SocketAddr, confirmed: SocketAddr) {
        self.delta.note_reachable(peer, confirmed);
    }

    /// Keyed form of [`Self::note_reachable`] for callers that pin the model
    /// to a stable peer identity (see [`PunchKey`]).
    pub fn note_reachable_keyed(&self, key: PunchKey, peer: SocketAddr, confirmed: SocketAddr) {
        self.delta.note_reachable_keyed(key, peer, confirmed);
    }

    /// Reset peer state on reconnection, by endpoint.
    pub fn reset_peer(&self, peer: SocketAddr) {
        self.delta.reset_peer(peer);
    }

    /// Reset peer state by stable identity. Callers that key their models with
    /// [`PunchKey::of_id`] must use this: [`Self::reset_peer`] can only match a
    /// model keyed by endpoint, so for them it is a silent no-op.
    pub fn reset_key(&self, key: PunchKey) {
        self.delta.reset_key(key);
    }
}
