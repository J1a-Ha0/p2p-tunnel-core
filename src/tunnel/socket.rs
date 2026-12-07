//! A virtual UDP socket that carries QUIC packets over the punched P2P path.
//!
//! quinn talks to [`P2pQuicSocket`] as if it were a real UDP socket. In reality:
//! - `try_send` wraps each QUIC packet in a `Frame(Tunnel)` and hands it to
//!   the [`UdpPool`], using the *direct* route to the peer's virtual IP
//!   (the same socket/addr the hole punch succeeded on, via `send_on`).
//! - `poll_recv` yields QUIC packets that the client's `udp_inbound` extracted
//!   from inbound `Frame(Tunnel)` frames and pushed through [`QuicInboundFeed`].
//!
//! The QUIC mesh is keyed by peer virtual IP on a fixed virtual port, so
//! `meta.addr` is set to `src_virtual_ip:QUIC_VIRTUAL_PORT`.

use std::fmt::{Debug, Formatter};
use std::io;
use std::io::IoSliceMut;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc::{Receiver, Sender};

use crate::frame::{Frame, Kind};
use crate::punch::paths::RouteTable;
use crate::transport::pool::UdpPool;

/// Virtual port every peer QUIC endpoint listens on.
pub const QUIC_VIRTUAL_PORT: u16 = 10000;

/// Cumulative counters for the QUIC inbound path, used to diagnose
/// *self-inflicted* packet loss. `dropped` climbing during a transfer means the
/// bounded feed channel overflowed (quinn's 50us-per-wakeup recv budget couldn't
/// drain it fast enough) — exactly the loss that turns into stream gaps and the
/// fatal "too many gaps in stream buffer" connection abort. Read a snapshot with
/// [`inbound_stats`] before/after a transfer and look at the `dropped` delta.
pub static INBOUND_PUSHED: AtomicU64 = AtomicU64::new(0);
pub static INBOUND_DROPPED: AtomicU64 = AtomicU64::new(0);
pub static INBOUND_DRAINED: AtomicU64 = AtomicU64::new(0);

/// Snapshot `(pushed, dropped, drained)` of inbound QUIC datagrams.
pub fn inbound_stats() -> (u64, u64, u64) {
    (
        INBOUND_PUSHED.load(Ordering::Relaxed),
        INBOUND_DROPPED.load(Ordering::Relaxed),
        INBOUND_DRAINED.load(Ordering::Relaxed),
    )
}

/// Clonable handle used by the client's UDP dispatcher to feed inbound QUIC
/// packets (already stripped of their `Frame` header) into the socket.
#[derive(Clone)]
pub struct QuicInboundFeed {
    sender: Sender<(Bytes, Ipv4Addr)>,
    /// Last time any QUIC datagram arrived from each peer virtual IP. The
    /// tunnel uses it to tell a live connection from one whose path died but
    /// that quinn has not reaped yet (idle timeout is 30 s), so payload
    /// routing can fall back to raw UDP instead of vanishing into the void.
    last_inbound: Arc<DashMap<u32, Instant>>,
}

impl QuicInboundFeed {
    /// Push one inbound QUIC packet attributed to `src` virtual IP.
    ///
    /// Lossy by design: if the channel is full the packet is dropped and QUIC's
    /// own retransmission recovers it, matching the best-effort UDP path below.
    pub fn push(&self, data: Bytes, src: Ipv4Addr) {
        // Liveness counts even when the feed is full: the datagram did arrive.
        self.last_inbound.insert(u32::from(src), Instant::now());
        INBOUND_PUSHED.fetch_add(1, Ordering::Relaxed);
        if self.sender.try_send((data, src)).is_err() {
            INBOUND_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Receiver half polled by quinn's endpoint driver.
struct InboundReceiver {
    receiver: Arc<Mutex<Receiver<(Bytes, Ipv4Addr)>>>,
}

impl InboundReceiver {
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Drain as many queued packets as quinn gave room for in one call. Its
        // endpoint recv loop yields after a 50us budget, so a one-packet-per-call
        // drain can't keep up at bulk-transfer packet rates: the bounded inbound
        // channel overflows and `push` drops, which quinn then sees as stream
        // gaps (and, past 1024 of them, a fatal "too many gaps" abort). Filling
        // the whole batch keeps the channel drained and loss-free.
        let mut guard = self.receiver.lock();
        let mut filled = 0;
        for (buf, m) in bufs.iter_mut().zip(meta.iter_mut()) {
            match guard.poll_recv(cx) {
                Poll::Ready(Some((data, ip))) => {
                    if buf.len() < data.len() {
                        // Undersized slot (shouldn't happen: quinn sizes the batch
                        // to max_udp_payload). Skip it rather than corrupt a read.
                        continue;
                    }
                    buf[..data.len()].copy_from_slice(&data);
                    m.len = data.len();
                    m.stride = data.len();
                    m.addr = SocketAddr::V4(SocketAddrV4::new(ip, QUIC_VIRTUAL_PORT));
                    m.dst_ip = None;
                    m.ecn = None;
                    filled += 1;
                }
                Poll::Ready(None) => {
                    if filled > 0 {
                        INBOUND_DRAINED.fetch_add(filled as u64, Ordering::Relaxed);
                        return Poll::Ready(Ok(filled));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "inbound channel closed",
                    )));
                }
                Poll::Pending => break,
            }
        }
        if filled > 0 {
            INBOUND_DRAINED.fetch_add(filled as u64, Ordering::Relaxed);
            Poll::Ready(Ok(filled))
        } else {
            Poll::Pending
        }
    }
}

/// The abstract socket handed to `quinn::Endpoint::new_with_abstract_socket`.
pub struct P2pQuicSocket {
    udp: Arc<UdpPool>,
    route_table: RouteTable,
    my_ip_u32: u32,
    inbound: InboundReceiver,
}

impl Debug for P2pQuicSocket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pQuicSocket").finish()
    }
}

impl P2pQuicSocket {
    /// Build the socket plus the feed handle used to inject inbound packets.
    pub fn new(
        udp: Arc<UdpPool>,
        route_table: RouteTable,
        my_ip_u32: u32,
        buffer: usize,
        last_inbound: Arc<DashMap<u32, Instant>>,
    ) -> (Arc<Self>, QuicInboundFeed) {
        let (sender, receiver) = tokio::sync::mpsc::channel(buffer);
        let sock = Arc::new(Self {
            udp,
            route_table,
            my_ip_u32,
            inbound: InboundReceiver {
                receiver: Arc::new(Mutex::new(receiver)),
            },
        });
        (sock, QuicInboundFeed { sender, last_inbound })
    }
}

impl AsyncUdpSocket for P2pQuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        // Sends are non-blocking datagram writes that never need to wait, so the
        // poller always reports writable.
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let IpAddr::V4(dest_ip) = transmit.destination.ip() else {
            return Ok(());
        };
        // QUIC is only engaged once a direct route exists (see QuicTunnel). If
        // the route is missing/expired we drop silently: QUIC retransmits, and
        // the connection idles out or is evicted if the path stays broken.
        if let Some(route) = self.route_table.lookup_ip(&dest_ip) {
            if route.is_direct {
                let pkt = Frame::build(
                    Kind::Tunnel,
                    self.my_ip_u32,
                    u32::from(dest_ip),
                    transmit.contents,
                );
                let _ = self.udp.send_on(
                    route.path.slot(),
                    pkt.buffer(),
                    route.path.addr(),
                );
                // No touch(): outbound QUIC sends (keepalives, reconnect attempts)
                // must not count as liveness, or a dead path stays "alive" forever
                // and is never re-punched. Inbound packets refresh the route.
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inbound.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(127, 0, 0, 1),
            QUIC_VIRTUAL_PORT,
        )))
    }
}

/// A [`UdpPoller`] that is permanently writable.
struct AlwaysWritable;

impl Debug for AlwaysWritable {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlwaysWritable").finish()
    }
}

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
