//! The multi-socket UDP pool used for hole punching and direct data transport.
//!
//! Symmetric-NAT traversal physically requires *several* source sockets: each
//! socket gets its own public mapping, and a peer's pinhole is keyed to one exact
//! source, so punching fans a probe out across many sockets to raise the chance
//! one matches. The pool therefore keeps three tiers:
//!
//! - `primary_v4`: the main IPv4 sockets (socket 0 honours a requested bind port,
//!   the rest are ephemeral). Used for cone bursts, LAN and data transport.
//! - `primary_v6`: a single best-effort IPv6 socket for the end-to-end v6 path.
//! - `fanout_v4`: lazily allocated ephemeral sockets, one per fan-out slot, used
//!   only for the symmetric birthday attack.
//!
//! Every socket spawns a reader task that pushes `(Bytes, SendPath)` into a shared
//! inbound channel drained by the tunnel dispatcher. `SendPath` records which
//! socket an inbound packet arrived on so the reply leaves through that same
//! socket -- essential for symmetric NAT.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use tachyonix::{Receiver, Sender};
use tokio::net::UdpSocket;

use crate::punch::paths::{SocketSlot, SendPath};
use crate::transport::{bind_udp, any_v4, any_v6};

/// How widely the pool fans a probe out across source sockets.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum Fanout {
    /// Only the primary sockets are in play (cheap; enough for cone/LAN/IPv6).
    #[default]
    Narrow,
    /// The fan-out socket tier has been allocated (needed for symmetric NAT).
    Wide,
}

impl Fanout {
    pub fn is_narrow(&self) -> bool {
        self == &Fanout::Narrow
    }
}

/// Number of fan-out sockets allocated for the symmetric birthday attack.
/// Kept bounded (8 instead of 64) to avoid flooding consumer router NAT session tables.
const FANOUT_SOCKETS: usize = 8;

/// Extra sockets [`UdpPool::open_held`] may add on top of the fan-out tier.
/// Each stall mint binds one of these to manufacture a fresh public mapping;
/// the cap bounds both NAT session growth and the reader-task count on a
/// multi-hour campaign.
const MINT_SOCKET_CAP: usize = 8;

/// The pool of UDP sockets used for hole punching and data transport.
pub struct UdpPool {
    primary_v4: Vec<Arc<UdpSocket>>,
    primary_v6: Vec<Arc<UdpSocket>>,
    fanout_v4: RwLock<Vec<Arc<UdpSocket>>>,
    fanout: RwLock<Fanout>,
    /// Round-robin cursor over the mint sockets once
    /// [`MINT_SOCKET_CAP`] is reached; the pointed-at socket is the next to
    /// be retired and replaced (see [`UdpPool::open_held`]).
    mint_cursor: AtomicUsize,
    inbound_rx: Mutex<Option<Receiver<(Bytes, SendPath)>>>,
    inbound_tx: Sender<(Bytes, SendPath)>,
}

impl UdpPool {
    pub fn new(primary_v4_count: usize, bind_port: u16) -> io::Result<Arc<Self>> {
        let (inbound_tx, inbound_rx) = tachyonix::channel(4096);

        let v4_addr = if bind_port > 0 {
            SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::UNSPECIFIED,
                bind_port,
            ))
        } else {
            any_v4()
        };

        let primary_v4_count = primary_v4_count.max(1);
        let mut primary_v4 = Vec::with_capacity(primary_v4_count);
        for i in 0..primary_v4_count {
            // First socket honors the requested bind port; extras use ephemeral ports.
            let addr = if i == 0 { v4_addr } else { any_v4() };
            let sock = bind_udp(addr)?;
            let udp = UdpSocket::from_std(sock.into())?;
            primary_v4.push(Arc::new(udp));
        }

        let mut primary_v6 = Vec::new();
        if let Ok(sock) = bind_udp(any_v6()) {
            if let Ok(udp) = UdpSocket::from_std(sock.into()) {
                primary_v6.push(Arc::new(udp));
            }
        }

        let pool = Arc::new(Self {
            primary_v4,
            primary_v6,
            fanout_v4: RwLock::new(Vec::new()),
            fanout: RwLock::new(Fanout::Narrow),
            mint_cursor: AtomicUsize::new(FANOUT_SOCKETS),
            inbound_rx: Mutex::new(Some(inbound_rx)),
            inbound_tx,
        });

        // Spawn read tasks for the primary v4 sockets.
        for (i, sock) in pool.primary_v4.iter().enumerate() {
            spawn_reader(sock.clone(), pool.inbound_tx.clone(), SocketSlot::Udp(i));
        }

        // Spawn a read task for the best-effort IPv6 socket.
        for (i, sock) in pool.primary_v6.iter().enumerate() {
            spawn_reader(sock.clone(), pool.inbound_tx.clone(), SocketSlot::UdpV6(i));
        }

        Ok(pool)
    }

    pub fn fanout(&self) -> Fanout {
        *self.fanout.read()
    }

    /// Widen to the fan-out tier: lazily allocate the socket pool used for the
    /// symmetric birthday attack. Idempotent; never narrows back.
    pub fn widen(&self) -> io::Result<()> {
        if self.fanout.read().is_narrow() {
            let mut subs = self.fanout_v4.write();
            if subs.is_empty() {
                for _ in 0..FANOUT_SOCKETS {
                    let sock = bind_udp(any_v4())?;
                    let udp = UdpSocket::from_std(sock.into())?;
                    subs.push(Arc::new(udp));
                }
                let base = self.primary_v4.len();
                for (j, sock) in subs.iter().enumerate() {
                    spawn_reader(sock.clone(), self.inbound_tx.clone(), SocketSlot::Udp(base + j));
                }
            }
            *self.fanout.write() = Fanout::Wide;
        }
        Ok(())
    }

    /// Bind one more ephemeral socket, integrate it into the fan-out tier
    /// (inbound reader + `send_fanout` keepalive) and return its slot index.
    ///
    /// `protected` lists slots referenced by *live confirmed routes*: the
    /// rotation below must never replace the socket under one of them. A
    /// `SendPath` only carries `(slot, peer_addr)`, so reusing the slot would
    /// hand that route a brand-new local socket with a different NAT mapping
    /// and silently black-hole a link that was carrying traffic. When every
    /// mint slot is protected the mint is skipped for this cycle rather than
    /// breaking a working path.
    ///
    /// This is the stall self-rescue primitive: a campaign that has produced
    /// zero inbound for a while needs a brand-new public mapping to advertise,
    /// and only a NEW socket gets one once the NAT has pinned every existing
    /// mapping (10-17 logs: the primary socket stayed on 55205 for 16 minutes
    /// while the peer proved unreachable; every freshly minted port was hit in
    /// one round).
    ///
    /// Once [`MINT_SOCKET_CAP`] mint sockets exist, the pool ROTATES an
    /// unprotected mint socket: the old one is retired in place (same slot
    /// index, new socket, fresh reader) and pinged so its reader exits. The
    /// 12:08 stall showed why stopping at the cap is fatal: the advertised
    /// mappings age past the NAT's fresh-mapping grace window and the peer
    /// can no longer land on ANY of them.
    pub fn open_held(&self, protected: &std::collections::HashSet<usize>) -> io::Result<usize> {
        self.widen()?;
        let mut subs = self.fanout_v4.write();
        let base = self.primary_v4.len();
        if subs.len() < FANOUT_SOCKETS + MINT_SOCKET_CAP {
            let sock = bind_udp(any_v4())?;
            let udp = Arc::new(UdpSocket::from_std(sock.into())?);
            let slot = base + subs.len();
            spawn_reader(udp.clone(), self.inbound_tx.clone(), SocketSlot::Udp(slot));
            subs.push(udp);
            return Ok(slot);
        }
        // At cap: scan the whole rotation range for a slot no live route uses.
        // Advance by ONE: the scan index is taken mod MINT_SOCKET_CAP, so any
        // multiple of the cap would leave the start position unchanged and the
        // same slot would be retired every cycle.
        let start = self.mint_cursor.fetch_add(1, Ordering::Relaxed);
        let mut chosen = None;
        for k in 0..MINT_SOCKET_CAP {
            let idx = FANOUT_SOCKETS + (start.wrapping_add(k)) % MINT_SOCKET_CAP;
            let slot = base + idx;
            if !protected.contains(&slot) {
                chosen = Some((idx, slot));
                break;
            }
        }
        let Some((idx, _)) = chosen else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "all stall-mint sockets carry live routes; skipping this mint",
            ));
        };
        let old = subs[idx].clone();
        let old_port = old.local_addr().ok().map(|a| a.port());
        let sock = bind_udp(any_v4())?;
        let udp = Arc::new(UdpSocket::from_std(sock.into())?);
        let slot = base + idx;
        spawn_reader(udp.clone(), self.inbound_tx.clone(), SocketSlot::Udp(slot));
        subs[idx] = udp;
        // Release our strong reference, then wake the retired reader: it
        // re-upgrades per iteration, finds no strong owner left, and exits —
        // closing the old socket for good instead of parking on it forever.
        drop(old);
        drop(subs);
        if let Some(port) = old_port {
            let ping = SocketAddr::from(([127, 0, 0, 1], port));
            if let Some(primary) = self.primary_v4.first() {
                let _ = primary.try_send_to(&[0u8; 4], ping);
            }
        }
        Ok(slot)
    }

    /// Non-blocking send from the first primary v4 socket.
    pub fn send_primary(&self, buf: &[u8], dest: SocketAddr) -> io::Result<()> {
        if let Some(sock) = self.primary_v4.first() {
            match sock.try_send_to(buf, dest) {
                Ok(_) => Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        }
    }

    /// Number of primary IPv4 sockets every fan-out send leaves from.
    /// `send_v4_all` sends one datagram per (socket, address) pair, so a
    /// pacer must budget `addrs * primary_v4_count()` packets, not `addrs`.
    pub fn primary_v4_count(&self) -> usize {
        self.primary_v4.len().max(1)
    }

    /// Send `buf` to every address from every primary v4 socket.
    pub fn send_v4_all(&self, buf: &[u8], addrs: &[SocketAddr]) {
        for sock in self.primary_v4.iter() {
            for addr in addrs {
                let _ = sock.try_send_to(buf, *addr);
            }
        }
    }

    /// Send from the specific socket identified by `index` (primary or fan-out).
    pub fn send_on(&self, index: SocketSlot, buf: &[u8], dest: SocketAddr) -> io::Result<()> {
        let sock = match index {
            SocketSlot::Udp(i) => {
                if i < self.primary_v4.len() {
                    self.primary_v4.get(i).cloned()
                } else {
                    self.fanout_v4.read().get(i - self.primary_v4.len()).cloned()
                }
            }
            SocketSlot::UdpV6(i) => self.primary_v6.get(i).cloned(),
        };
        match sock {
            Some(sock) => match sock.try_send_to(buf, dest) {
                Ok(_) => Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                Err(e) => Err(e),
            },
            // Never silently fall back to another socket: sending a route's
            // payload from a different local socket uses a different NAT
            // mapping, so the peer drops it and the link looks alive while
            // everything vanishes. The caller must lose this route instead.
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "udp socket slot no longer exists",
            )),
        }
    }

    /// Non-blocking send to a single IPv6 destination from primary_v6[0].
    pub fn send_v6(&self, buf: &[u8], dest: SocketAddr) -> io::Result<()> {
        match self.primary_v6.first() {
            Some(sock) => match sock.try_send_to(buf, dest) {
                Ok(_) => Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                Err(e) => Err(e),
            },
            None => Ok(()),
        }
    }

    /// Whether an IPv6 socket was successfully bound at startup.
    pub fn has_v6(&self) -> bool {
        !self.primary_v6.is_empty()
    }

    /// Local port of primary_v6[0], advertised to peers as our IPv6 endpoint.
    pub fn local_v6_port(&self) -> Option<u16> {
        self.primary_v6
            .first()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
    }

    /// How many sockets a [`Self::send_fanout`] call currently sends from — the
    /// packet cost the punch pacer has to budget for.
    pub fn held_socket_count(&self) -> usize {
        self.primary_v4.len() + self.fanout_v4.read().len()
    }

    /// Send the same buffer from every fan-out socket, and also from primary sockets.
    pub fn send_fanout(&self, buf: &[u8], dest: SocketAddr) {
        for sock in self.primary_v4.iter() {
            let _ = sock.try_send_to(buf, dest);
        }
        let subs = self.fanout_v4.read();
        for sock in subs.iter() {
            let _ = sock.try_send_to(buf, dest);
        }
    }

    /// Local ports of the primary v4 sockets, advertised as our LAN endpoints.
    pub fn local_v4_ports(&self) -> Vec<u16> {
        self.primary_v4
            .iter()
            .filter_map(|s| s.local_addr().ok().map(|a| a.port()))
            .collect()
    }

    /// A `SendPath` for reaching `dest` via the primary socket (index 0).
    pub fn path_for(&self, dest: SocketAddr) -> SendPath {
        SendPath::new(SocketSlot::Udp(0), dest)
    }

    /// Take ownership of the inbound receiver. Panics if already taken.
    pub fn take_inbound(&self) -> Receiver<(Bytes, SendPath)> {
        self.inbound_rx
            .lock()
            .take()
            .expect("inbound receiver already taken")
    }

    /// Return the inbound receiver (used after a temporary setup-phase drain).
    pub fn restore_inbound(&self, rx: Receiver<(Bytes, SendPath)>) {
        *self.inbound_rx.lock() = Some(rx);
    }
}

/// Datagrams dropped because the shared inbound channel was full. A climbing
/// count means the dispatcher stalled (its App sink awaits a bounded channel);
/// the loss itself is UDP-natural and the senders recover. Read it alongside
/// [`crate::tunnel::socket::inbound_stats`] when a transfer looks lossy.
///
/// Kept private and named distinctly from the QUIC-side counter of the same
/// purpose ([`crate::tunnel::socket`]'s `INBOUND_DROPPED`) so the two are never
/// confused when reading a log: this one counts pool-level queue overflows,
/// that one counts QUIC datagrams the abstract socket refused.
static INBOUND_QUEUE_DROPS: AtomicU64 = AtomicU64::new(0);

/// Cumulative inbound datagrams dropped on a full pool channel.
pub fn inbound_dropped() -> u64 {
    INBOUND_QUEUE_DROPS.load(Ordering::Relaxed)
}

/// Spawn a task that reads from `sock` and forwards datagrams into `sender`.
///
/// The task holds only a [`std::sync::Weak`] to the socket and re-upgrades it
/// every iteration: when the pool retires a socket (mint rotation), the last
/// strong reference goes away, the next upgrade fails, and the task exits —
/// no parked-reader leak. The pool pings a retired socket once (a datagram to
/// its own address) so a reader parked in `recv_from` wakes up, notices the
/// upgrade failure, and cleans up instead of waiting forever.
///
/// A FULL channel drops the datagram and keeps reading: exiting here used to
/// kill inbound on the socket permanently the first time the dispatcher
/// stalled, which no re-punch could undo. Only a closed channel (session
/// teardown) ends the task.
fn spawn_reader(sock: Arc<UdpSocket>, sender: Sender<(Bytes, SendPath)>, index: SocketSlot) {
    let weak = Arc::downgrade(&sock);
    drop(sock);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Some(sock) = weak.upgrade() else { break };
            // Bound the wait so a retired socket whose owner was dropped does
            // not park here forever: the next iteration re-upgrades (fails)
            // and exits, closing the socket. An idle live socket simply wakes
            // every 500 ms, which is negligible next to its packet rate.
            let recv = tokio::time::timeout(
                Duration::from_millis(500),
                sock.recv_from(&mut buf),
            )
            .await;
            match recv {
                Err(_) => {
                    // Idle tick: fall through to the upgrade check above.
                }
                Ok(Ok((len, addr))) => {
                    let path = SendPath::new(index, addr);
                    let data = Bytes::copy_from_slice(&buf[..len]);
                    match sender.try_send((data, path)) {
                        Ok(()) => {}
                        Err(tachyonix::TrySendError::Full(_)) => {
                            INBOUND_QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(tachyonix::TrySendError::Closed(_)) => break,
                    }
                }
                Ok(Err(e)) => {
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::ConnectionReset
                        || e.kind() == io::ErrorKind::Interrupted
                    {
                        continue;
                    }
                    log::debug!("udp reader error: {:?}", e);
                    break;
                }
            }
            drop(sock);
        }
    });
}
