//! Peer-to-peer QUIC enhanced tunnel layered over the punched UDP path.
//!
//! Once hole punching yields a *direct* route to a peer, payloads for that
//! peer are carried over a reliable, BBR-congestion-controlled, TLS-encrypted
//! QUIC stream instead of raw UDP. This is the "QUIC is more stable" win: loss
//! on the P2P path is recovered by QUIC's retransmission and paced by BBR, and
//! the payload is encrypted end to end. Raw UDP direct and server relay remain
//! as automatic fallbacks while QUIC is (re)establishing.
//!
//! The tunnel does not interpret payloads: callers may send inner IP
//! packets or application frames; each `send_payload` call delivers one
//! payload, and file transfers use their own streams.
//!
//! Wire formats (one length-delimited message per `send_payload`):
//! * plain payload — exactly the pre-options wire format; what a
//!   compression-disabled sender (or an older peer) puts on the wire.
//! * `0x01 | u16 original_len | zstd(...)` — the optional compressed frame.
//!   Safe to introduce because neither inner IP packets (first byte 0x4x/0x60)
//!   nor datagram frames (first byte 0x56, the "VL" magic) ever start with it;
//!   decoders always accept plain payloads, so only the *sender* opts in.
//!
//! [`TunnelOptions`] carries the user-facing switches: enable/disable, zstd
//! compression, parallel outbound streams, TLS cipher preference and the
//! weak-network transport profile.
//!
//! Layering:
//!
//! ```text
//! payload bytes
//!   -> QuicTunnel::send_payload (length-framed onto a QUIC uni stream)
//!   -> quinn -> P2pQuicSocket::try_send (Frame(Tunnel))
//!   -> UdpPool::send_on (the punched socket) -> peer
//! peer -> udp_inbound -> QuicInboundFeed -> P2pQuicSocket::poll_recv
//!   -> quinn -> accept_uni -> FramedRead -> sink
//! ```
//!
//! Each side initiates its own connection and writes its outbound payloads on
//! one or more parallel uni streams, so there is no "who connects first" race;
//! the accept side simply reads whatever streams the peer opens.

mod socket;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig, TransportConfig,
    VarInt, default_runtime,
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};

use crate::punch::paths::RouteTable;
use crate::tls::{NoVerifier, RoomVerifier};
use crate::transport::pool::UdpPool;

pub use socket::{inbound_stats, P2pQuicSocket, QUIC_VIRTUAL_PORT, QuicInboundFeed};

/// A QUIC link that has received nothing for this long is treated as dead. The
/// endpoint sends keep-alives every 1 s (500 ms in weak-network mode) and every
/// keep-alive is answered, so five silent seconds mean the punched path broke
/// (typically a CGNAT remap) while quinn's 30 s idle timeout would keep the
/// connection "open" and swallow payloads for far longer.
const LINK_STALE: Duration = Duration::from_secs(5);

/// Length-delimited framing for payloads over a QUIC stream. Frame length is
/// bounded well above any MTU so a corrupt prefix can't trigger a huge alloc.
fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(64 * 1024)
        .new_codec()
}

/// First byte of a compressed tunnel frame. `0x01` can never collide with a
/// plain payload: inner IP packets start with 0x4x (IPv4) / 0x60 (IPv6) and
/// datagram frames start with the ASCII "VL" magic (0x56).
const TAG_ZSTD: u8 = 0x01;
/// Payloads below this size never attempt compression: the win can't cover
/// the zstd frame overhead, and the CPU is pure loss.
const COMPRESS_MIN: usize = 256;

/// TLS 1.3 cipher-suite preference for the P2P mesh. Every variant keeps the
/// full suite list (only the order changes), so two peers with different
/// preferences still negotiate a common suite instead of failing the
/// handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherPref {
    /// Ring's stock order (AES-GCM first).
    Auto,
    /// AES-256-GCM / AES-128-GCM to the front (AES-NI hardware paths).
    AesGcm,
    /// ChaCha20-Poly1305 to the front (CPUs without AES-NI).
    ChaCha20,
}

/// Weak-network policy.
///
/// `Auto` picks the weak profile per connection: a peer whose *previous* link
/// measured high RTT or loss is reconnected with the weak transport config.
/// The choice has to happen at connect time because a QUIC connection's
/// transport parameters are fixed once established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WeakMode {
    Off,
    On,
    #[default]
    Auto,
}

/// User-settings-driven tunnel options, read once when the session starts
/// (the settings UI states that transport changes need a restart).
#[derive(Clone, Debug)]
pub struct TunnelOptions {
    /// `false` disables the QUIC channel outright: no outbound connects, no
    /// inbound accepts; every send falls back to raw UDP / server relay.
    pub enabled: bool,
    /// zstd-compress outbound payloads that are worth it. Inbound always
    /// accepts plain and compressed frames, so only the sender opts in.
    pub compression: bool,
    /// Outbound uni streams per peer (>= 1), round-robined. More streams lift
    /// the per-stream flow-control ceiling on high-BDP paths (each stream
    /// carries its own window); 1 keeps the legacy single-stream behavior.
    pub parallel_streams: usize,
    /// TLS cipher-suite preference.
    pub cipher_pref: CipherPref,
    /// Weak-network policy: see [`WeakMode`]. 500 ms keep-alives, 10 s idle
    /// timeout and halved flow-control windows when the weak profile is used.
    pub weak_mode: WeakMode,
    /// Room-shared secret (server password / invite room id). Non-empty pins
    /// the mesh TLS certificate to the room; empty keeps the legacy
    /// accept-any verifier for interop with unauthenticated peers.
    pub room_secret: Vec<u8>,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            compression: false,
            parallel_streams: 3,
            cipher_pref: CipherPref::Auto,
            weak_mode: WeakMode::Off,
            room_secret: Vec::new(),
        }
    }
}

/// One peer's outbound link: N parallel uni-stream writers, round-robined by
/// [`QuicTunnel::send_payload`] so a flow-control-stalled stream can't hold
/// up the rest. A separate, never-round-robined `input` stream carries
/// latency- and order-sensitive messages (keyboard) over strict FIFO.
struct PeerLink {
    conn: quinn::Connection,
    senders: Vec<mpsc::Sender<Bytes>>,
    /// Dedicated ordered lane for input messages. One writer, one stream, so
    /// two keystrokes handed to it can never arrive swapped - which the
    /// round-robin data streams cannot promise.
    input: mpsc::Sender<Bytes>,
    rr: AtomicUsize,
}

/// Outcome of [`QuicTunnel::send_input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputSend {
    /// Handed to the peer's ordered input stream.
    Sent,
    /// A healthy link exists but its input lane is momentarily full. The
    /// caller must *not* re-route the message over another path: that would
    /// deliver it out of order relative to everything already queued (e.g. a
    /// key-up overtaking its key-down). The lane only fills when the peer
    /// stops consuming altogether, so re-routing would not have delivered it
    /// either.
    Backpressured,
    /// No usable link; the caller falls back to its normal route ladder
    /// (raw UDP / server relay), where ordering is best-effort anyway.
    NoLink,
}

/// Manages the peer-to-peer QUIC mesh: one endpoint over the abstract socket, a
/// table of outbound peer links, and an accept loop for inbound streams.
pub struct QuicTunnel {
    endpoint: Endpoint,
    sink_tx: mpsc::Sender<Bytes>,
    /// Ready outbound links: peer virtual IP -> parallel stream writers.
    peers: DashMap<u32, PeerLink>,
    /// Live connections per peer (outbound after connect, inbound after accept),
    /// kept so callers can open their own streams (e.g. bulk file transfers).
    conns: DashMap<u32, quinn::Connection>,
    /// The connection the *peer* opened to us, kept separately from `conns`.
    ///
    /// Both ends connect on their own, so a pair has two connections and
    /// `conns` holds whichever registered last. Streams do not care - either
    /// side reads what the other opened - but *datagrams* are read from the
    /// connection this side holds, and the peer writes them into the connection
    /// *it* opened. Reading our own outbound therefore yields nothing: a black
    /// picture and silent audio while chat and cursor shapes keep arriving.
    /// `media_connection` resolves it with a rule both ends compute identically.
    accepted: DashMap<u32, quinn::Connection>,
    /// The connection *we* opened to the peer, kept apart from `conns` for the
    /// same reason: `conns` is overwritten by whichever side registered last, so
    /// "our outbound" cannot be recovered from it once the peer also connects.
    outbound: DashMap<u32, quinn::Connection>,
    /// Last time a QUIC datagram arrived from each peer virtual IP (shared with
    /// the inbound feed). Health truth for `has_link` / `send_payload`.
    last_inbound: Arc<DashMap<u32, Instant>>,
    /// Guards against duplicate concurrent connect attempts per peer.
    connecting: DashMap<u32, ()>,
    /// Optional notification: every freshly established connection (either
    /// direction) is pushed here with its peer virtual IP, so callers can run
    /// their own `accept_bi` loops for bulk streams (e.g. file transfers).
    bi_notify: parking_lot::Mutex<Option<mpsc::Sender<(u32, quinn::Connection)>>>,
    /// Tokio runtime handle captured at construction. `send_payload` /
    /// `connect_now` are also called from plain OS threads (e.g. a socket reader
    /// and punch workers); a bare `tokio::spawn` there panics with "there is no
    /// reactor running", while `Handle::spawn` works from any thread.
    rt: tokio::runtime::Handle,
    /// Transport options this tunnel was built with (see [`TunnelOptions`]).
    opts: TunnelOptions,
    /// This side's virtual IP, used to break the two-connections tie for media
    /// (see [`QuicTunnel::media_connection`]).
    my_ip: u32,
    /// Client configs for outbound connects: normal and weak profile.
    client_normal: ClientConfig,
    client_weak: ClientConfig,
    /// Peers whose last measured link was bad (auto mode reconnects them with
    /// the weak profile). Value = when they were marked.
    bad_peers: DashMap<u32, Instant>,
    /// Last time link quality was sampled per peer (5 s throttle).
    quality_at: DashMap<u32, Instant>,
}

impl QuicTunnel {
    /// Build the tunnel and return it together with the feed handle that the
    /// client's `udp_inbound` uses to inject received `Frame(Tunnel)` payloads.
    ///
    /// `sink_tx` receives every complete inbound payload (one channel item per
    /// framed unit written by the peer).
    pub fn new(
        udp: Arc<UdpPool>,
        route_table: RouteTable,
        my_ip_u32: u32,
        sink_tx: mpsc::Sender<Bytes>,
        opts: TunnelOptions,
    ) -> Result<(Arc<Self>, QuicInboundFeed)> {
        let last_inbound: Arc<DashMap<u32, Instant>> = Arc::new(DashMap::new());
        let (socket, feed) = P2pQuicSocket::new(
            udp,
            route_table,
            my_ip_u32,
            8192,
            last_inbound.clone(),
        );
        let (server_config, client_config, client_weak) = tls_configs(&opts)?;
        // Capture the ambient runtime now (construction always happens inside
        // one); later calls may arrive from non-runtime threads.
        let rt = tokio::runtime::Handle::try_current().context("no async runtime found")?;

        let mut endpoint_config = EndpointConfig::default();
        // 1280 = the IPv6-mandated QUIC datagram floor: safely below every real
        // path MTU, so our packets can never be the cause of an IP fragment.
        endpoint_config
            .max_udp_payload_size(1280)
            .context("set max_udp_payload_size")?;
        let runtime = default_runtime().ok_or_else(|| anyhow::anyhow!("no async runtime found"))?;
        // Disabled tunnel: no server config -> every inbound handshake is
        // refused, and `send_payload`/`spawn` stay inert (see below).
        let server_config = if opts.enabled { Some(server_config) } else { None };
        let mut endpoint =
            Endpoint::new_with_abstract_socket(endpoint_config, server_config, socket, runtime)
                .context("create p2p quic endpoint")?;
        endpoint.set_default_client_config(client_config.clone());

        let tunnel = Arc::new(Self {
            endpoint,
            sink_tx,
            peers: DashMap::new(),
            conns: DashMap::new(),
            accepted: DashMap::new(),
            outbound: DashMap::new(),
            last_inbound,
            connecting: DashMap::new(),
            bi_notify: parking_lot::Mutex::new(None),
            rt,
            opts,
            my_ip: my_ip_u32,
            client_normal: client_config,
            client_weak,
            bad_peers: DashMap::new(),
            quality_at: DashMap::new(),
        });
        Ok((tunnel, feed))
    }

    /// The connection the *peer* writes its media datagrams on.
    ///
    /// Both ends open their own connection, so a pair owns two; the media path
    /// (video and audio datagrams) must send and read on the *same* one. The
    /// accepting side has to read from the connection the other side opened,
    /// because nobody writes into its own, and both ends decide with the same
    /// rule: the peer with the smaller virtual IP owns the shared connection and
    /// uses its own outbound, the other side uses the connection it accepted.
    ///
    /// Streams are unaffected (they are bidirectional and served on both), so
    /// this only picks the connection for datagram traffic.
    pub fn media_connection(&self, peer_ip_u32: u32) -> Option<quinn::Connection> {
        let own = || self.conns.get(&peer_ip_u32).map(|c| c.clone());
        if self.my_ip < peer_ip_u32 {
            self.outbound
                .get(&peer_ip_u32)
                .map(|c| c.clone())
                .or_else(own)
        } else {
            self.accepted
                .get(&peer_ip_u32)
                .map(|c| c.clone())
                .or_else(own)
        }
    }

    /// The connection [`QuicTunnel::media_connection`] does *not* pick, for bulk
    /// streams (file transfers).
    ///
    /// A pair owns two connections on the same UDP socket. Pinning bulk data to
    /// the other one gives it its own congestion controller, loss detection and
    /// RTT samples, so neither traffic class reads the other's losses as its
    /// own congestion. This mirrors the GameViewer behaviour measured on the
    /// wire: file data shares the media 5-tuple but runs on an independent
    /// transport connection, and the picture is unaffected at 45-66 Mbps.
    ///
    /// Both ends compute the media pick with the same virtual-IP rule, so both
    /// also agree on which connection is "the other one". Falls back to the
    /// media connection and then `conns` while the opposite one is missing or
    /// already closed (one-way reachability, peer restart).
    pub fn bulk_connection(&self, peer_ip_u32: u32) -> Option<quinn::Connection> {
        if !self.peers.contains_key(&peer_ip_u32) {
            return None;
        }
        let alive = |m: &DashMap<u32, quinn::Connection>| {
            m.get(&peer_ip_u32)
                .map(|c| c.clone())
                .filter(|c| c.close_reason().is_none())
        };
        let (opposite, media) = if self.my_ip < peer_ip_u32 {
            (&self.accepted, &self.outbound)
        } else {
            (&self.outbound, &self.accepted)
        };
        alive(opposite)
            .or_else(|| alive(media))
            .or_else(|| alive(&self.conns))
    }

    /// Which side of the media pair this connection is: `outbound`, `accepted` or
    /// the mixed `conns` fallback. For logs only - the media path is the part that
    /// fails silently, so the report has to say where its connection came from.
    pub fn media_side(&self, peer_ip_u32: u32) -> &'static str {
        if self.my_ip < peer_ip_u32 {
            if self.outbound.contains_key(&peer_ip_u32) {
                "outbound"
            } else {
                "conns"
            }
        } else if self.accepted.contains_key(&peer_ip_u32) {
            "accepted"
        } else {
            "conns"
        }
    }

    /// Which side of the media pair [`QuicTunnel::bulk_connection`] picks - the
    /// opposite of [`QuicTunnel::media_side`]. For logs only: file transfers
    /// leaving no trace of their connection made a transport change impossible
    /// to verify from a session log.
    pub fn bulk_side(&self, peer_ip_u32: u32) -> &'static str {
        if self.my_ip < peer_ip_u32 {
            if self.accepted.contains_key(&peer_ip_u32) {
                "accepted"
            } else {
                "conns"
            }
        } else if self.outbound.contains_key(&peer_ip_u32) {
            "outbound"
        } else {
            "conns"
        }
    }

    /// Attach a receiver for newly established connections. Non-blocking
    /// notification: if the channel is full the event is dropped (the caller
    /// can still open outbound streams via [`QuicTunnel::connection`]).
    pub fn attach_bi_notify(&self, tx: mpsc::Sender<(u32, quinn::Connection)>) {
        *self.bi_notify.lock() = Some(tx);
    }

    fn notify_bi(&self, peer_ip_u32: u32, conn: &quinn::Connection) {
        if let Some(tx) = self.bi_notify.lock().as_ref() {
            let _ = tx.try_send((peer_ip_u32, conn.clone()));
        }
    }

    /// Start accepting inbound peer connections/streams. No-op when the
    /// tunnel is disabled — outbound connects are suppressed in
    /// `send_payload`, so there is nothing to accept from.
    pub fn spawn(self: &Arc<Self>) {
        if !self.opts.enabled {
            log::info!("QUIC enhanced tunnel disabled by settings");
            return;
        }
        self.rt.spawn(self.clone().accept_loop());
    }

    /// Whether a *healthy* outbound QUIC link to `peer_ip_u32` is currently
    /// established: the link table holds an entry and datagrams have arrived
    /// from the peer recently. A connection whose punched path died but that
    /// quinn has not reaped yet must not be reported as live — it would badge
    /// P2P while swallowing every payload.
    pub fn has_link(&self, peer_ip_u32: u32) -> bool {
        self.peers
            .get(&peer_ip_u32)
            .is_some_and(|link| link.conn.close_reason().is_none())
            && self.link_fresh(peer_ip_u32)
    }

    /// Whether the link to `peer_ip_u32` has seen inbound traffic recently.
    fn link_fresh(&self, peer_ip_u32: u32) -> bool {
        if self.opts.weak_mode == WeakMode::Auto {
            if let Some(conn) = self.conns.get(&peer_ip_u32).map(|c| c.clone()) {
                self.sample_quality(peer_ip_u32, &conn);
            }
        }
        self.last_inbound
            .get(&peer_ip_u32)
            .map(|t| t.elapsed() < LINK_STALE)
            .unwrap_or(false)
    }

    /// Auto mode: remember peers whose link measures bad, so the next connect
    /// for them uses the weak profile. Throttled; a healthy sample clears it.
    fn sample_quality(&self, peer: u32, conn: &quinn::Connection) {
        let now = Instant::now();
        if let Some(t) = self.quality_at.get(&peer) {
            if now.saturating_duration_since(*t) < Duration::from_secs(5) {
                return;
            }
        }
        self.quality_at.insert(peer, now);
        let st = conn.stats();
        let sent = st.path.sent_packets.max(1);
        let loss = st.path.lost_packets as f64 / sent as f64;
        let rtt = conn.rtt();
        let bad = rtt > Duration::from_millis(150) || loss > 0.03;
        if bad {
            if self.bad_peers.insert(peer, now).is_none() {
                log::info!(
                    "[quic] auto weak: peer {} marked (rtt={}ms loss={:.1}%)",
                    Ipv4Addr::from(peer),
                    rtt.as_millis(),
                    loss * 100.0
                );
            }
        } else if rtt < Duration::from_millis(120)
            && loss < 0.01
            && self.bad_peers.remove(&peer).is_some()
        {
            log::info!(
                "[quic] auto weak: peer {} healthy again",
                Ipv4Addr::from(peer)
            );
        }
    }

    /// Retain only active peers in the QUIC tunnel.
    pub fn retain_peers(&self, active: &std::collections::HashSet<u32>) {
        self.peers.retain(|ip, _| active.contains(ip));
        self.conns.retain(|ip, _| active.contains(ip));
        self.accepted.retain(|ip, _| active.contains(ip));
        self.outbound.retain(|ip, _| active.contains(ip));
        self.connecting.retain(|ip, _| active.contains(ip));
        self.last_inbound.retain(|ip, _| active.contains(ip));
    }

    /// Drop every link to one peer and close its connection. Used when the
    /// peer rejoins as a fresh instance: the old link would otherwise keep
    /// `send_payload` returning `true` into a dead connection until idle timeout.
    pub fn forget(&self, peer_ip_u32: u32) {
        self.peers.remove(&peer_ip_u32);
        self.connecting.remove(&peer_ip_u32);
        self.last_inbound.remove(&peer_ip_u32);
        self.accepted.remove(&peer_ip_u32);
        self.outbound.remove(&peer_ip_u32);
        if let Some((_, conn)) = self.conns.remove(&peer_ip_u32) {
            conn.close(0u32.into(), b"peer rejoined");
        }
    }

    /// Explicitly trigger an active connect attempt to `peer_ip_u32`.
    pub fn connect_now(self: &Arc<Self>, peer_ip_u32: u32) {
        self.ensure_connecting(peer_ip_u32);
    }

    /// The established QUIC connection to `peer_ip_u32`, when one exists.
    /// Callers that need ordered/flow-controlled delivery beyond the uni-stream
    /// payload path (e.g. per-file bulk streams in the caller) open
    /// their own streams on this connection. Only returned while an
    /// established uni-stream payload link exists for that peer (the peer map
    /// is the liveness truth; a bare conn entry may be stale after a break).
    pub fn connection(&self, peer_ip_u32: u32) -> Option<quinn::Connection> {
        if !self.peers.contains_key(&peer_ip_u32) {
            return None;
        }
        self.conns.get(&peer_ip_u32).map(|e| e.clone())
    }

    /// Try to send one payload to `peer_ip_u32` over the QUIC tunnel.
    ///
    /// Returns `true` if the payload was handed to QUIC. Returns `false` when
    /// the tunnel is disabled, no tunnel is ready yet (a connect is kicked
    /// off), or every stream is backpressured — in all cases the caller
    /// should fall back to raw UDP / relay so traffic keeps flowing while
    /// QUIC (re)establishes.
    pub fn send_payload(self: &Arc<Self>, peer_ip_u32: u32, payload: &[u8]) -> bool {
        if !self.opts.enabled {
            return false;
        }
        if let Some(link) = self.peers.get(&peer_ip_u32) {
            if link.conn.close_reason().is_some() || !self.link_fresh(peer_ip_u32) {
                // The punched path died, or quinn already closed the
                // connection while the link entry lingered. Report failure so
                // the caller falls back to raw UDP. `ensure_connecting` only
                // releases the link once quinn has actually closed it — a
                // merely quiet link waits for the re-punch instead of being
                // torn down mid-outage.
                drop(link);
                self.ensure_connecting(peer_ip_u32);
                return false;
            }
            if payload.is_empty() {
                return true;
            }
            let outgoing = encode_outbound(payload, self.opts.compression);
            // Round-robin across the parallel streams, falling through to the
            // next one when the current stream is backpressured. All streams
            // full => report failure so the caller takes the raw-UDP path
            // (same contract as the single-stream version); all streams
            // closed => the link is dead, drop it so the next call reconnects.
            let n = link.senders.len().max(1);
            let start = link.rr.fetch_add(1, Ordering::Relaxed) % n;
            let mut closed = 0usize;
            for i in 0..n {
                match link.senders[(start + i) % n].try_send(outgoing.clone()) {
                    Ok(_) => return true,
                    Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Closed(_)) => closed += 1,
                }
            }
            if closed == n {
                // Release the dashmap guard before mutating the map.
                drop(link);
                self.peers.remove(&peer_ip_u32);
            } else {
                return false; // backpressure only; keep the link
            }
        }
        self.ensure_connecting(peer_ip_u32);
        false
    }

    /// Send one input message over the peer's dedicated ordered QUIC lane.
    ///
    /// Deliberately separate from [`QuicTunnel::send_payload`]: input must
    /// keep FIFO order end to end, so it never goes through the round-robin
    /// data streams and never silently falls back to another path while a
    /// link exists. Non-blocking - the caller is the keyboard sender thread.
    pub fn send_input(self: &Arc<Self>, peer_ip_u32: u32, payload: &[u8]) -> InputSend {
        if !self.opts.enabled {
            return InputSend::NoLink;
        }
        let Some(link) = self.peers.get(&peer_ip_u32) else {
            self.ensure_connecting(peer_ip_u32);
            return InputSend::NoLink;
        };
        if link.conn.close_reason().is_some() || !self.link_fresh(peer_ip_u32) {
            drop(link);
            self.ensure_connecting(peer_ip_u32);
            return InputSend::NoLink;
        }
        if payload.is_empty() {
            return InputSend::Sent;
        }
        let outgoing = encode_outbound(payload, self.opts.compression);
        match link.input.try_send(outgoing) {
            Ok(_) => InputSend::Sent,
            Err(TrySendError::Full(_)) => InputSend::Backpressured,
            Err(TrySendError::Closed(_)) => {
                // The lane's writer died (stream/connection error). Drop the
                // link so the next payload attempt rebuilds it; until then the
                // caller's route ladder (raw UDP / relay) takes the input.
                drop(link);
                self.peers.remove(&peer_ip_u32);
                self.ensure_connecting(peer_ip_u32);
                InputSend::NoLink
            }
        }
    }

    /// 为退出通知等少量关键消息等待交付；调用方负责设置总超时。
    /// 必须使用本机发起的连接：当前 uni 接收器只运行在对端 accept 的连接上，
    /// 不能使用可能被入站连接覆盖的 `conns`，否则有传输 ACK 却无人消费消息。
    pub async fn send_payload_flushed(&self, peer_ip_u32: u32, payload: &[u8]) -> Result<()> {
        let conn = self.peers.get(&peer_ip_u32)
            .map(|link| link.conn.clone())
            .context("no outbound QUIC link for exit notification")?;
        let outgoing = encode_outbound(payload, self.opts.compression);
        write_payload_flushed(&conn, outgoing).await
    }

    /// Kick off a connection attempt for `peer_ip_u32` unless one is in flight.
    ///
    /// A live link wins. Callers sit on the punch path, so `connect_now` fires on
    /// every `Probe`/`Ack` — and `connect` clears `connecting` 500 ms after each
    /// success, which left the next probe free to spawn a *second* connect that
    /// replaced the healthy connection. The 10-18 logs show the cost: 115
    /// "tunnel established" lines across 34 punches, one every ~15 s through a
    /// perfectly working path, each paying a full handshake and dropping
    /// whatever was in flight. Forcing a fresh connection is `forget`'s job: it
    /// drops the link first, so this guard lets its retry through.
    fn ensure_connecting(self: &Arc<Self>, peer_ip_u32: u32) {
        use dashmap::mapref::entry::Entry;
        if let Some(link) = self.peers.get(&peer_ip_u32) {
            let closed = link.conn.close_reason().is_some();
            drop(link);
            if !closed {
                // Quiet is not dead. `link_fresh` only says no inbound for 5 s,
                // which is exactly what a path outage looks like while the
                // re-punch is in flight, and quinn's idle timer is the real
                // authority on a dead connection. Closing here killed the live
                // media connection ~5 s into every outage (11-09 logs:
                // ConnectionLost(LocallyClosed); the viewer's datagram reader
                // "stopped: closed"), before a re-punch could restore the path.
                // `P2pQuicSocket::try_send` resolves the route per datagram, so
                // a surviving connection resumes as soon as the punch re-homes
                // the peer.
                return;
            }
            // Closed by quinn or the peer: release it first, otherwise the guard
            // below sees a "live" peer and the dead connection is never replaced.
            self.forget(peer_ip_u32);
        }
        if let Entry::Vacant(slot) = self.connecting.entry(peer_ip_u32) {
            slot.insert(());
            // `Handle::spawn`, not `tokio::spawn`: this is reachable from plain
            // threads (socket reader, punch workers) with no ambient runtime.
            self.rt.spawn(self.clone().connect(peer_ip_u32));
        }
    }

    async fn connect(self: Arc<Self>, peer_ip_u32: u32) {
        let peer_ip = Ipv4Addr::from(peer_ip_u32);
        let streams = self.opts.parallel_streams.max(1);
        let result = async {
            let weak = match self.opts.weak_mode {
                WeakMode::On => true,
                WeakMode::Off => false,
                // A peer whose previous link measured bad reconnects weak; the
                // sampled flag is cleared again once the link looks healthy.
                WeakMode::Auto => self.bad_peers.contains_key(&peer_ip_u32),
            };
            let cfg = if weak {
                self.client_weak.clone()
            } else {
                self.client_normal.clone()
            };
            let conn = self
                .endpoint
                .connect_with(
                    cfg,
                    SocketAddr::new(peer_ip.into(), QUIC_VIRTUAL_PORT),
                    "peer",
                )?
                .await
                .context("quic connect")?;
            let mut senders = Vec::with_capacity(streams);
            for _ in 0..streams {
                let send = conn.open_uni().await.context("open uni stream")?;
                let (tx, rx) = mpsc::channel::<Bytes>(256);
                tokio::spawn(Self::writer(conn.clone(), send, rx));
                senders.push(tx);
            }
            // Dedicated ordered input lane: opened and prioritized before the
            // handshake result is published so `send_input` never sees a link
            // without one. Priority beats the bulk app streams; the lane is
            // one writer feeding one stream, so FIFO is end-to-end.
            let send = conn.open_uni().await.context("open input stream")?;
            send.set_priority(100).context("prioritize input stream")?;
            let (input_tx, input_rx) = mpsc::channel::<Bytes>(256);
            tokio::spawn(Self::writer(conn.clone(), send, input_rx));
            Ok::<_, anyhow::Error>((conn, senders, input_tx))
        }
        .await;

        match result {
            Ok((conn, senders, input)) => {
                self.conns.insert(peer_ip_u32, conn.clone());
                // Recorded separately: `conns` gets overwritten by an accepted
                // connection from the same peer, and the media path has to know
                // which one *we* write to (see `media_connection`).
                self.outbound.insert(peer_ip_u32, conn.clone());
                // Baseline for the staleness check: the handshake itself has
                // already produced inbound datagrams, but make it explicit so
                // a freshly built link is never judged dead before its first
                // keep-alive round trip completes.
                self.last_inbound.insert(peer_ip_u32, Instant::now());
                self.peers.insert(
                    peer_ip_u32,
                    PeerLink {
                        conn: conn.clone(),
                        senders,
                        input,
                        rr: AtomicUsize::new(0),
                    },
                );
                self.notify_bi(peer_ip_u32, &conn);
                log::info!(
                    "QUIC enhanced tunnel established with {} ({} data stream(s), input lane)",
                    peer_ip,
                    streams
                );
            }
            Err(e) => {
                log::debug!("QUIC connect to {} failed: {:?}", peer_ip, e);
                self.peers.remove(&peer_ip_u32);
                self.conns.remove(&peer_ip_u32);
                self.outbound.remove(&peer_ip_u32);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.connecting.remove(&peer_ip_u32);
    }

    /// Owns the outbound uni stream; writes length-framed payloads until the
    /// channel closes or the stream errors. Holding `conn`/`send` keeps the
    /// QUIC connection alive for the lifetime of the tunnel link.
    async fn writer(conn: quinn::Connection, send: SendStream, mut rx: mpsc::Receiver<Bytes>) {
        let mut framed = FramedWrite::new(send, codec());
        while let Some(pkt) = rx.recv().await {
            if framed.send(pkt).await.is_err() {
                break;
            }
        }
        // Disambiguate the sink item: newer tokio-util also implements
        // `Encoder<&[u8]>` for LengthDelimitedCodec, so a bare `close()`
        // leaves the item type uninferable (E0283 on a fresh lock file).
        let _ = futures::SinkExt::<Bytes>::close(&mut framed).await;
        drop(conn);
    }

    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let tunnel = self.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        // Remember inbound connections too, so bulk streams can
                        // be opened in either direction. The key is the peer's
                        // virtual IP as seen by quinn's abstract socket.
                        if let SocketAddr::V4(v4) = conn.remote_address() {
                            let peer_ip_u32 = u32::from(*v4.ip());
                            // Kept apart from `conns`: media datagrams are read from
                            // the connection the peer opened (see `media_connection`).
                            tunnel.accepted.insert(peer_ip_u32, conn.clone());
                            tunnel.conns.insert(peer_ip_u32, conn.clone());
                            tunnel.notify_bi(peer_ip_u32, &conn);
                        }
                        Self::serve_conn(conn, tunnel.sink_tx.clone()).await;
                    }
                    Err(e) => log::debug!("quic accept failed: {:?}", e),
                }
            });
        }
    }

    /// Read every uni stream the peer opens and pump payloads into the sink.
    async fn serve_conn(conn: quinn::Connection, sink_tx: mpsc::Sender<Bytes>) {
        // Stop serving when the connection closes (idle timeout, peer gone,
        // or path broke); a fresh connect re-establishes on demand.
        while let Ok(stream) = conn.accept_uni().await {
            let tx = sink_tx.clone();
            tokio::spawn(Self::serve_stream(stream, tx));
        }
    }

    async fn serve_stream(stream: RecvStream, sink_tx: mpsc::Sender<Bytes>) {
        let mut framed = FramedRead::new(stream, codec());
        while let Some(item) = framed.next().await {
            match item {
                Ok(pkt) => {
                    // Corrupt compressed frames are dropped (UDP semantics);
                    // anything untagged passes through verbatim.
                    let Some(pkt) = decode_inbound(pkt.freeze()) else {
                        log::debug!("dropping corrupt compressed tunnel frame");
                        continue;
                    };
                    if sink_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

mod wire;
use wire::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn flushed_payload_reaches_existing_uni_receiver() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (server_cfg, client_cfg, _) = tls_configs(&TunnelOptions::default()).unwrap();
            let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(client_cfg);
            let connect = client.connect(server.local_addr().unwrap(), "peer").unwrap();
            let (outbound, inbound) = tokio::join!(connect, async {
                server.accept().await.unwrap().await.unwrap()
            });
            let outbound = outbound.unwrap();
            let (sink, mut packets) = mpsc::channel(4);
            let receiver = tokio::spawn(QuicTunnel::serve_conn(inbound, sink));
            for compressed in [false, true] {
                let body = b"VL exit notification ".repeat(32);
                write_payload_flushed(&outbound, encode_outbound(&body, compressed)).await.unwrap();
                assert_eq!(packets.recv().await.unwrap().as_ref(), body.as_slice());
            }
            outbound.close(0u32.into(), b"test complete");
            assert!(write_payload_flushed(&outbound, Bytes::from_static(b"late")).await.is_err());
            server.close(0u32.into(), b"test complete");
            client.close(0u32.into(), b"test complete");
            receiver.await.unwrap();
        }).await.expect("退出通知交付测试超时");
    }

    /// The input lane must deliver FIFO even while data streams are busy: a
    /// reordered key-up/key-down pair is exactly what this lane exists to
    /// prevent. Mirrors `connect`'s wiring (one prioritized writer) against the
    /// same `serve_conn` receiver the peer runs.
    #[tokio::test]
    async fn ordered_input_lane_delivers_fifo_under_data_traffic() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (server_cfg, client_cfg, _) = tls_configs(&TunnelOptions::default()).unwrap();
            let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(client_cfg);
            let connect = client.connect(server.local_addr().unwrap(), "peer").unwrap();
            let (outbound, inbound) = tokio::join!(connect, async {
                server.accept().await.unwrap().await.unwrap()
            });
            let outbound = outbound.unwrap();
            let (sink, mut packets) = mpsc::channel(1024);
            let receiver = tokio::spawn(QuicTunnel::serve_conn(inbound, sink));

            let input_stream = outbound.open_uni().await.unwrap();
            input_stream.set_priority(100).unwrap();
            let (input_tx, input_rx) = mpsc::channel::<Bytes>(256);
            tokio::spawn(QuicTunnel::writer(outbound.clone(), input_stream, input_rx));

            let mut data_txs = Vec::new();
            for _ in 0..3 {
                let send = outbound.open_uni().await.unwrap();
                let (tx, rx) = mpsc::channel::<Bytes>(256);
                tokio::spawn(QuicTunnel::writer(outbound.clone(), send, rx));
                data_txs.push(tx);
            }

            const KEYS: u32 = 100;
            for i in 0..KEYS {
                for tx in &data_txs {
                    let _ = tx.try_send(Bytes::from(format!("data payload {i}")));
                }
                input_tx
                    .send(Bytes::from(i.to_be_bytes().to_vec()))
                    .await
                    .unwrap();
            }

            let mut seen = Vec::new();
            while (seen.len() as u32) < KEYS {
                let pkt = packets.recv().await.unwrap();
                if pkt.len() == 4 {
                    seen.push(u32::from_be_bytes(pkt.as_ref().try_into().unwrap()));
                }
            }
            assert_eq!(seen, (0..KEYS).collect::<Vec<_>>(), "input lane reordered");

            outbound.close(0u32.into(), b"test complete");
            server.close(0u32.into(), b"test complete");
            client.close(0u32.into(), b"test complete");
            receiver.await.unwrap();
        })
        .await
        .expect("有序输入流测试超时");
    }

    /// Room mode is mutual TLS: a member completes the handshake, an outsider
    /// (different room secret) is rejected in BOTH directions — its client
    /// cert fails our server's pin, and its server cert fails our client's pin.
    #[tokio::test]
    async fn room_tls_mutual_auth_accepts_member_rejects_outsider() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let opts = TunnelOptions {
                room_secret: b"room-secret".to_vec(),
                ..TunnelOptions::default()
            };
            let (server_cfg, client_cfg, _) = tls_configs(&opts).unwrap();
            let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(client_cfg);
            let connect = client.connect(server.local_addr().unwrap(), "peer").unwrap();
            let (outbound, inbound) = tokio::join!(connect, async {
                server.accept().await.unwrap().await.unwrap()
            });
            outbound.expect("member handshake must succeed");
            inbound.close(0u32.into(), b"ok");

            let evil = TunnelOptions {
                room_secret: b"other-room".to_vec(),
                ..TunnelOptions::default()
            };
            let (evil_server_cfg, evil_client_cfg, _) = tls_configs(&evil).unwrap();

            // Outsider as client against the room server: the server must
            // reject its client certificate.
            let mut evil_client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            evil_client.set_default_client_config(evil_client_cfg);
            let evil_connect = evil_client
                .connect(server.local_addr().unwrap(), "peer")
                .unwrap();
            let (client_res, server_res) = tokio::join!(evil_connect, async {
                server.accept().await.unwrap().await
            });
            assert!(client_res.is_err(), "outsider completed a handshake as client");
            assert!(server_res.is_err(), "server accepted an outsider client cert");

            // Outsider as server: the member client must reject its server
            // certificate (and the outsider rejects the member's client cert).
            let evil_server =
                Endpoint::server(evil_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let mut member_client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            member_client.set_default_client_config(tls_configs(&opts).unwrap().1);
            let member_connect = member_client
                .connect(evil_server.local_addr().unwrap(), "peer")
                .unwrap();
            let (client_res, server_res) = tokio::join!(member_connect, async {
                evil_server.accept().await.unwrap().await
            });
            assert!(client_res.is_err(), "member accepted an outsider server cert");
            assert!(server_res.is_err(), "outsider server accepted a foreign client cert");

            server.close(0u32.into(), b"done");
            client.close(0u32.into(), b"done");
            evil_client.close(0u32.into(), b"done");
            evil_server.close(0u32.into(), b"done");
            member_client.close(0u32.into(), b"done");
        })
        .await
        .expect("房间双向 TLS 测试超时");
    }

    /// True random bytes: zstd can't shrink them, so the encoder must fall
    /// back to the plain (untagged) format.
    fn incompressible(len: usize) -> Vec<u8> {
        use rand::Rng;
        let mut v = vec![0u8; len];
        rand::rng().fill(v.as_mut_slice());
        v
    }

    #[test]
    fn compressible_payloads_roundtrip_tagged() {
        let payload = b"net-door overlay frame ".repeat(64); // ~1.5 KiB, very compressible
        let framed = encode_outbound(&payload, true);
        assert_eq!(framed[0], TAG_ZSTD, "compressible payload must be tagged");
        let decoded = decode_inbound(framed).expect("must decode");
        assert_eq!(decoded.as_ref(), payload.as_slice());
    }

    #[test]
    fn incompressible_payloads_stay_plain() {
        let payload = incompressible(1024);
        let framed = encode_outbound(&payload, true);
        assert_ne!(framed[0], TAG_ZSTD);
        assert_eq!(framed.as_ref(), payload.as_slice());
        let decoded = decode_inbound(framed).expect("plain passes through");
        assert_eq!(decoded.as_ref(), payload.as_slice());
    }

    #[test]
    fn compression_off_is_verbatim() {
        let payload = b"datagram frame payload ".repeat(64);
        let framed = encode_outbound(&payload, false);
        assert_eq!(framed.as_ref(), payload.as_slice());
    }

    #[test]
    fn legacy_and_ip_payloads_pass_through() {
        // An IPv4 packet (0x45..) and a datagram frame (0x56 'V') decode to
        // themselves — the decoder never mistakes them for tagged frames.
        let ip = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0];
        let vl = vec![0x56u8, 0x4C, 2, 1, 0, 0, 0, 0];
        assert_eq!(
            decode_inbound(Bytes::from(ip.clone())).unwrap().as_ref(),
            ip.as_slice()
        );
        assert_eq!(
            decode_inbound(Bytes::from(vl.clone())).unwrap().as_ref(),
            vl.as_slice()
        );
    }

    #[test]
    fn corrupt_compressed_frame_is_dropped() {
        let bad = Bytes::from(vec![TAG_ZSTD, 0, 8, 0xde, 0xad]); // truncated body
        assert!(decode_inbound(bad).is_none());
        let short = Bytes::from(vec![TAG_ZSTD, 0]); // shorter than the frame header
        assert!(decode_inbound(short).is_none());
    }

    #[test]
    fn cipher_pref_keeps_full_suite_list_and_reorders() {
        use rustls::crypto::ring::cipher_suite as cs;
        for pref in [CipherPref::Auto, CipherPref::AesGcm, CipherPref::ChaCha20] {
            let p = cipher_provider(pref);
            assert_eq!(
                p.cipher_suites.len(),
                3,
                "all suites stay for negotiation ({pref:?})"
            );
        }
        assert_eq!(
            cipher_provider(CipherPref::Auto).cipher_suites[0],
            cs::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            cipher_provider(CipherPref::ChaCha20).cipher_suites[0],
            cs::TLS13_CHACHA20_POLY1305_SHA256
        );
    }
}

