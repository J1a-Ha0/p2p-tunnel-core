//! KCP weak-network transport over the punched UDP path.
//!
//! The third data-plane channel (after raw UDP and the QUIC tunnel): once a
//! peer explicitly enables it on both ends, payloads for direct routes are
//! carried over a KCP connection — aggressive fast-retransmit ARQ that trades
//! some bandwidth for lower latency on lossy / high-jitter paths, where QUIC's
//! BBR still recovers loss but with a gentler pacing envelope.
//!
//! Zero-handshake by construction — everything both ends need is derivable
//! statically, so no extra round trip is spent before data can flow:
//! * **conv** — [`pair_conv`] of the two virtual IPs (symmetric, FNV-1a based
//!   so it is stable across builds; `DefaultHasher` is explicitly not).
//! * **key** — HKDF-SHA256 of the room secret (the password both ends of a
//!   room already hold) with the pair conv as info.
//! * **capability** — proven by traffic itself: both ends send an encrypted
//!   hello until they receive anything valid from the peer, and only then may
//!   outbound payloads switch onto the KCP channel. A peer that does not
//!   support KCP (older build, switch off) never answers, so payloads keep
//!   flowing over QUIC/raw and nothing black-holes.
//!
//! Wire format (one `Frame(Kind::Kcp)` per datagram):
//!
//! ```text
//! payload = nonce(12) || ChaCha20-Poly1305(TAG(1) || body)
//!   TAG_SEG   0x01: body = one full KCP segment (24-byte header + payload)
//!   TAG_HELLO 0x02: body = empty; capability probe, also sealed so only a
//!                   peer holding the room secret can prove support
//! ```
//!
//! The whole segment is sealed (including the KCP header), so nothing is
//! readable on the wire and no AAD juggling is needed. Sizing: frame(20) +
//! nonce(12) + tag(1) + segment(<= KCP_MTU) + AEAD tag(16) <= 1464, the
//! PPPoE-safe UDP budget — the same path-MTU assumption the raw
//! `Frame(Relay)` data path already makes.
//!
//! Backpressure contract (spike-verified): this crate's `Kcp::send` does not
//! reject on a full queue, so the high-water mark is `wait_snd()` (unacked
//! segments). Past [`SND_HIGH_WATER`] — or before the peer is confirmed —
//! [`KcpTunnel::send_payload`] returns `false` and the caller takes the QUIC /
//! raw-UDP / relay fallback, exactly like the QUIC tunnel's contract.

use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dashmap::mapref::one::Ref as DashRef;
use dashmap::DashMap;
use kcp::Kcp;
use parking_lot::Mutex;
use rand::Rng;
use tokio::sync::mpsc;

use crate::frame::{Frame, Kind};
use crate::punch::paths::RouteTable;
use crate::transport::pool::UdpPool;

/// First plaintext byte of a sealed KCP segment.
const TAG_SEG: u8 = 0x01;
/// First plaintext byte of a capability hello (empty body).
const TAG_HELLO: u8 = 0x02;
/// AEAD nonce length (ChaCha20-Poly1305).
const NONCE_LEN: usize = 12;
/// AEAD authentication tag length.
const AEAD_TAG: usize = 16;
/// KCP segment budget: frame(20) + nonce(12) + tag(1) + mtu + AEAD tag(16)
/// must fit the 1464-byte PPPoE-safe UDP budget (1500 - 20 IP - 8 UDP - 8 PPPoE).
const KCP_MTU: usize = 1390;
/// Send/receive window in segments (~176 KiB in flight at 1376 B payload).
const KCP_WND: u16 = 128;
/// Unacked-segment high-water mark: past this, `send_payload` reports failure
/// so the caller falls back to QUIC/raw instead of piling more onto a stalled
/// KCP queue (a dark path otherwise grows memory without bound).
const SND_HIGH_WATER: usize = 512;
/// Largest accepted payload per `send_payload` call (bounds the recv buffer).
const MAX_MSG: usize = 60_000;
/// Driver tick: applies KCP's update clock and drains inbound segments.
const TICK: Duration = Duration::from_millis(10);
/// Hello cadence while unconfirmed, and the relaxed cadence after 10 s of no
/// answer (peer likely lacks KCP support; keep probing cheaply).
const HELLO_INTERVAL: Duration = Duration::from_millis(300);
const HELLO_INTERVAL_SLOW: Duration = Duration::from_millis(2000);
const HELLO_SLOW_AFTER: Duration = Duration::from_secs(10);
/// Recv buffer per drain pass; `MAX_MSG` bounds any single KCP message.
const RECV_BUF: usize = 64 * 1024;
/// HKDF salt: domain-separates the KCP key schedule from any other use of the
/// room secret.
const KDF_SALT: &[u8] = b"p2p-tunnel-core/kcp/psk/v1";

/// Sealed payloads dropped because the inbound channel was full (KCP's ARQ
/// recovers them; climbing numbers during a transfer mean the driver stalled).
static INBOUND_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Sealed payloads that failed AEAD: wrong room secret or a non-KCP peer
/// probing randomly. Never fatal — the frame is just dropped.
static INBOUND_DECRYPT_FAILED: AtomicU64 = AtomicU64::new(0);

/// Cumulative `(dropped, decrypt_failed)` counters for diagnostics.
pub fn inbound_stats() -> (u64, u64) {
    (
        INBOUND_DROPPED.load(Ordering::Relaxed),
        INBOUND_DECRYPT_FAILED.load(Ordering::Relaxed),
    )
}

/// KCP transport options, read once when the session starts (the settings UI
/// documents that transport changes take effect on restart).
#[derive(Clone, Debug)]
pub struct KcpOptions {
    /// `false` disables the channel outright: no hellos, no segments, no
    /// inbound processing; every send falls back to QUIC / raw UDP / relay.
    pub enabled: bool,
    /// Room secret both ends hold (the join password). Same room => same
    /// secret => the per-pair key is derivable without any handshake. An
    /// empty password still derives a key, but offers no secrecy — the
    /// channel then matches the plaintext raw-UDP path, never weaker.
    pub psk: Vec<u8>,
}

/// Deterministic conversation id for one peer pair: symmetric in `a`/`b` and
/// stable across builds (standard FNV-1a, spelled out on purpose —
/// `DefaultHasher` is explicitly not stable across Rust releases, and a conv
/// mismatch between two builds would silently break the channel).
pub fn pair_conv(a: u32, b: u32) -> u32 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&lo.to_be_bytes());
    buf[4..].copy_from_slice(&hi.to_be_bytes());
    fnv1a32(&buf)
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Per-pair AEAD key: HKDF-SHA256(room secret, salt = domain tag, info = conv).
fn pair_key(psk: &[u8], conv: u32) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(KDF_SALT), psk);
    let mut okm = [0u8; 32];
    hk.expand(&conv.to_le_bytes(), &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

/// Seal `tag || body` with a random nonce (each segment self-contained; KCP's
/// sn dedup absorbs any ciphertext replay at the protocol layer).
fn seal(cipher: &ChaCha20Poly1305, tag: u8, body: &[u8]) -> Bytes {
    let mut plain = Vec::with_capacity(1 + body.len());
    plain.push(tag);
    plain.extend_from_slice(body);
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
        .expect("ChaCha20-Poly1305 encrypt cannot fail on valid sizes");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Bytes::from(out)
}

/// Open a sealed payload: `None` on any structural or AEAD failure.
fn open(cipher: &ChaCha20Poly1305, wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() < NONCE_LEN + AEAD_TAG {
        return None;
    }
    cipher
        .decrypt(Nonce::from_slice(&wire[..NONCE_LEN]), &wire[NONCE_LEN..])
        .ok()
}

/// Seal one tagged message and send it as `Frame(Kind::Kcp)` over the direct
/// route to `peer_ip`. A missing/expired route drops it — KCP retransmits.
fn seal_and_send(
    udp: &UdpPool,
    route_table: &RouteTable,
    my_ip_u32: u32,
    peer_ip: u32,
    cipher: &ChaCha20Poly1305,
    tag: u8,
    body: &[u8],
) -> bool {
    let peer = Ipv4Addr::from(peer_ip);
    let Some(route) = route_table.lookup_ip(&peer) else {
        return false;
    };
    if !route.is_direct {
        return false;
    }
    let wire = seal(cipher, tag, body);
    let pkt = Frame::build(Kind::Kcp, my_ip_u32, peer_ip, &wire);
    udp.send_on(route.path.slot(), pkt.buffer(), route.path.addr())
        .is_ok()
}

/// Output bridge handed to `Kcp`: every segment the state machine produces is
/// sealed and pushed straight onto the punched path (the same shape as the
/// QUIC tunnel's `P2pQuicSocket::try_send`, minus the virtual-socket dance).
struct ChanOut {
    udp: Arc<UdpPool>,
    route_table: RouteTable,
    my_ip_u32: u32,
    peer_ip: u32,
    cipher: Arc<ChaCha20Poly1305>,
}

impl io::Write for ChanOut {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Lossy by contract: a missing route or a full socket drops the
        // segment and KCP's ARQ recovers it.
        seal_and_send(
            &self.udp,
            &self.route_table,
            self.my_ip_u32,
            self.peer_ip,
            &self.cipher,
            TAG_SEG,
            buf,
        );
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One peer's KCP session.
struct PeerSession {
    peer_ip: u32,
    kcp: Mutex<Kcp<ChanOut>>,
    cipher: Arc<ChaCha20Poly1305>,
    /// Set once any valid sealed payload has arrived from the peer: proves it
    /// runs KCP with the same room secret, so outbound may switch over.
    confirmed: AtomicBool,
    last_hello: Mutex<Instant>,
    created: Instant,
}

/// The KCP mesh: one session per peer, driven by a single tick task.
pub struct KcpTunnel {
    udp: Arc<UdpPool>,
    route_table: RouteTable,
    my_ip_u32: u32,
    sink_tx: mpsc::Sender<Bytes>,
    opts: KcpOptions,
    peers: DashMap<u32, PeerSession>,
    feed_rx: Mutex<Option<mpsc::Receiver<(Bytes, Ipv4Addr)>>>,
    rt: tokio::runtime::Handle,
}

/// Clonable handle used by the client's UDP dispatcher to feed inbound
/// `Frame(Kind::Kcp)` payloads (already stripped of the frame header).
#[derive(Clone)]
pub struct KcpInboundFeed {
    sender: mpsc::Sender<(Bytes, Ipv4Addr)>,
    enabled: bool,
}

impl KcpInboundFeed {
    /// Push one sealed payload attributed to `src` virtual IP. Lossy by
    /// design (full channel => drop; ARQ recovers).
    pub fn push(&self, data: Bytes, src: Ipv4Addr) {
        if !self.enabled {
            return;
        }
        if self.sender.try_send((data, src)).is_err() {
            INBOUND_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl KcpTunnel {
    /// Build the mesh and return it with the feed handle the client's
    /// `udp_inbound` uses to inject inbound `Frame(Kind::Kcp)` payloads.
    /// `sink_tx` receives every complete reassembled payload.
    pub fn new(
        udp: Arc<UdpPool>,
        route_table: RouteTable,
        my_ip_u32: u32,
        sink_tx: mpsc::Sender<Bytes>,
        opts: KcpOptions,
    ) -> Result<(Arc<Self>, KcpInboundFeed)> {
        let rt = tokio::runtime::Handle::try_current().context("no async runtime found")?;
        let (tx, rx) = mpsc::channel(4096);
        let tunnel = Arc::new(Self {
            udp,
            route_table,
            my_ip_u32,
            sink_tx,
            opts,
            peers: DashMap::new(),
            feed_rx: Mutex::new(Some(rx)),
            rt,
        });
        let feed = KcpInboundFeed {
            sender: tx,
            enabled: tunnel.opts.enabled,
        };
        Ok((tunnel, feed))
    }

    /// Start the driver task (tick + inbound dispatch). No-op when disabled.
    pub fn spawn(self: &Arc<Self>) {
        if !self.opts.enabled {
            log::info!("KCP weak-network transport disabled by settings");
            return;
        }
        self.rt.spawn(self.clone().driver());
    }

    /// Whether the peer has proven KCP support (used for status reporting).
    pub fn has_link(&self, peer_ip_u32: u32) -> bool {
        self.peers
            .get(&peer_ip_u32)
            .map(|s| s.confirmed.load(Ordering::Acquire))
            .unwrap_or(false)
    }

    /// Drop sessions for peers that are no longer in the room.
    pub fn retain_peers(&self, active: &HashSet<u32>) {
        self.peers.retain(|ip, _| active.contains(ip));
    }

    /// Drop one peer's session (its sequence numbers belong to a dead instance).
    pub fn forget(&self, peer_ip_u32: u32) {
        self.peers.remove(&peer_ip_u32);
    }

    /// Pre-create the session so hellos start now instead of waiting for the
    /// first outbound payload (the punch success path calls this next to
    /// `QuicTunnel::connect_now`).
    pub fn connect_now(&self, peer_ip_u32: u32) {
        if self.opts.enabled {
            let _ = self.session_for(peer_ip_u32);
        }
    }

    /// Try to send one payload to `peer_ip_u32` over the KCP channel.
    ///
    /// Returns `true` once the payload was handed to KCP. Returns `false`
    /// when disabled, before the peer is confirmed (a hello round trip is
    /// pending), or past the backlog high-water mark — in all cases the
    /// caller falls back to QUIC / raw UDP / relay so traffic keeps flowing.
    pub fn send_payload(&self, peer_ip_u32: u32, payload: &[u8]) -> bool {
        if !self.opts.enabled || payload.is_empty() || payload.len() > MAX_MSG {
            return false;
        }
        let Some(session) = self.session_for(peer_ip_u32) else {
            return false;
        };
        if !session.confirmed.load(Ordering::Acquire) {
            return false;
        }
        let mut kcp = session.kcp.lock();
        // Spike finding: `send` never rejects on a full queue, so the backlog
        // gauge is `wait_snd` (unacked segments). Past the high-water mark,
        // report failure so the caller takes QUIC/raw instead of stacking
        // more onto a stalled KCP queue.
        if kcp.wait_snd() > SND_HIGH_WATER {
            return false;
        }
        matches!(kcp.send(payload), Ok(n) if n == payload.len())
    }

    /// Get or lazily create the session for `peer_ip_u32`.
    fn session_for(&self, peer_ip: u32) -> Option<DashRef<'_, u32, PeerSession>> {
        if self.peers.contains_key(&peer_ip) {
            return self.peers.get(&peer_ip);
        }
        let session = self.make_session(peer_ip);
        // `or_insert` keeps any concurrently created session; ours may be
        // dropped, which is fine (both are equivalent).
        self.peers.entry(peer_ip).or_insert(session);
        self.peers.get(&peer_ip)
    }

    fn make_session(&self, peer_ip: u32) -> PeerSession {
        let conv = pair_conv(self.my_ip_u32, peer_ip);
        let key = pair_key(&self.opts.psk, conv);
        let cipher = Arc::new(ChaCha20Poly1305::new(Key::from_slice(&key)));
        let mut kcp = Kcp::new(
            conv,
            ChanOut {
                udp: self.udp.clone(),
                route_table: self.route_table.clone(),
                my_ip_u32: self.my_ip_u32,
                peer_ip,
                cipher: cipher.clone(),
            },
        );
        // Fast profile (the KCP "aggressive" preset): 20 ms internal clock,
        // fast-resend on 2 dup-acks, congestion control off. This is the
        // bandwidth-for-latency trade the weak-network mode opts into.
        kcp.set_nodelay(true, 20, 2, true);
        kcp.set_wndsize(KCP_WND, KCP_WND);
        kcp.set_mtu(KCP_MTU).expect("KCP_MTU is above the KCP overhead");
        let now = Instant::now();
        PeerSession {
            peer_ip,
            kcp: Mutex::new(kcp),
            cipher,
            confirmed: AtomicBool::new(false),
            last_hello: Mutex::new(now - HELLO_INTERVAL),
            created: now,
        }
    }

    /// The driver: one task owns the tick and the inbound feed.
    async fn driver(self: Arc<Self>) {
        let mut rx = self
            .feed_rx
            .lock()
            .take()
            .expect("kcp inbound feed can only be taken once");
        let mut tick = tokio::time::interval(TICK);
        let mut rbuf = vec![0u8; RECV_BUF];
        let started = Instant::now();
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    self.on_tick(started, &mut rbuf).await;
                }
                item = rx.recv() => {
                    let Some((pkt, src)) = item else { break };
                    self.on_inbound(pkt, src);
                }
            }
        }
    }

    /// One tick: drive every session, drain reassembled payloads, and keep
    /// hellos flowing to unconfirmed peers.
    async fn on_tick(&self, started: Instant, rbuf: &mut [u8]) {
        let now_ms = started.elapsed().as_millis() as u32;
        let mut delivered: Vec<Bytes> = Vec::new();
        for entry in self.peers.iter() {
            let session = entry.value();
            {
                let mut kcp = session.kcp.lock();
                let _ = kcp.update(now_ms);
                // `RecvQueueEmpty` and `ExpectingFragment` both mean "no
                // complete message right now" — wait for the next tick.
                while let Ok(n) = kcp.recv(rbuf) {
                    delivered.push(Bytes::copy_from_slice(&rbuf[..n]));
                }
            }
            if session.confirmed.load(Ordering::Acquire) {
                continue;
            }
            let now = Instant::now();
            let interval = if now.duration_since(session.created) > HELLO_SLOW_AFTER {
                HELLO_INTERVAL_SLOW
            } else {
                HELLO_INTERVAL
            };
            let mut last = session.last_hello.lock();
            if now.duration_since(*last) < interval {
                continue;
            }
            *last = now;
            drop(last);
            seal_and_send(
                &self.udp,
                &self.route_table,
                self.my_ip_u32,
                session.peer_ip,
                &session.cipher,
                TAG_HELLO,
                &[],
            );
        }
        // Deliver outside every map/lock guard; a full sink blocks here,
        // which backpressures the KCP windows — the intended zero-loss path.
        for pkt in delivered {
            let len = pkt.len();
            if self.sink_tx.send(pkt).await.is_err() {
                log::debug!("KCP sink closed; dropping {} bytes", len);
            }
        }
    }

    /// Inbound sealed payload: confirm the peer (any valid ciphertext proves a
    /// shared room secret plus KCP support) and feed segments to the state
    /// machine. Runs on the driver task only.
    fn on_inbound(&self, pkt: Bytes, src: Ipv4Addr) {
        let src_u32 = u32::from(src);
        // Authenticate BEFORE allocating a session: the pair cipher is fully
        // derivable from the room secret, so a forged source IP must not be
        // able to grow the session table. Only a payload that decrypts under
        // the room key may claim a slot.
        let conv = pair_conv(self.my_ip_u32, src_u32);
        let key = pair_key(&self.opts.psk, conv);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let Some(plain) = open(&cipher, &pkt) else {
            INBOUND_DECRYPT_FAILED.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(session) = self.session_for(src_u32) else {
            return;
        };
        let Some((&tag, body)) = plain.split_first() else {
            return;
        };
        if !session.confirmed.swap(true, Ordering::AcqRel) {
            log::info!(
                "KCP weak-network channel established with {}",
                Ipv4Addr::from(src_u32)
            );
        }
        if tag == TAG_SEG {
            // Invalid/duplicate segments are KCP's own concern.
            let _ = session.kcp.lock().input(body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FNV-1a is pinned by its published test vectors: as long as these hold,
    /// two builds (possibly different Rust releases) derive the same conv.
    #[test]
    fn fnv1a32_matches_standard_vectors() {
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn pair_conv_is_symmetric_and_pair_specific() {
        let (a, b, c) = (0x0A63_0002u32, 0x0A63_0011u32, 0x0A63_0021u32);
        assert_eq!(pair_conv(a, b), pair_conv(b, a), "conv must be symmetric");
        assert_ne!(pair_conv(a, b), pair_conv(a, c), "conv must differ per pair");
        assert_ne!(pair_conv(a, b), pair_conv(b, c));
    }

    #[test]
    fn pair_key_is_deterministic_and_pair_scoped() {
        let k1 = pair_key(b"room-password", 42);
        assert_eq!(k1, pair_key(b"room-password", 42), "same inputs, same key");
        assert_ne!(k1, pair_key(b"room-password", 43), "conv must scope the key");
        assert_ne!(k1, pair_key(b"other-password", 42), "secret must scope the key");
        assert_ne!(k1, pair_key(b"", 42), "empty secret still derives a key");
    }

    #[test]
    fn sealed_roundtrip_and_wrong_key_rejection() {
        let c1 = ChaCha20Poly1305::new(Key::from_slice(&pair_key(b"pw", 7)));
        let c2 = ChaCha20Poly1305::new(Key::from_slice(&pair_key(b"pw", 8)));
        let wire = seal(&c1, TAG_SEG, b"one kcp segment");
        assert_eq!(open(&c1, &wire).expect("must open"), {
            let mut v = vec![TAG_SEG];
            v.extend_from_slice(b"one kcp segment");
            v
        });
        assert!(open(&c2, &wire).is_none(), "wrong pair key must fail AEAD");
        assert!(open(&c1, &[]).is_none(), "short payload must fail");
        // Flip one ciphertext byte: AEAD must reject it.
        let mut tampered = wire.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open(&c1, &tampered).is_none(), "tampered payload must fail");
    }

    /// The whole point of the sizing constants: one maximal segment plus the
    /// frame and AEAD overhead must fit the PPPoE-safe path budget.
    #[test]
    fn max_segment_wire_fits_path_budget() {
        let wire = 20 + NONCE_LEN + 1 + KCP_MTU + AEAD_TAG;
        assert!(
            wire <= 1464,
            "wire {wire} exceeds the PPPoE-safe UDP budget (1464)"
        );
    }
}
