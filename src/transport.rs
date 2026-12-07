//! Socket plumbing for the data plane: UDP bind helpers, the
//! multi-socket send/receive pool, and the [`Dataplane`] bundle.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use crate::punch::PunchCoordinator;

#[cfg(windows)]
mod windows;
pub mod pool;

use pool::UdpPool;

/// Build a non-blocking UDP socket bound to `addr`.
///
/// IPv6 sockets are created v6-only (`set_only_v6`) so the v4/v6 endpoints held
/// by the socket pool stay disjoint. On Windows the ICMP-port-unreachable →
/// WSAECONNRESET coupling is cleared right after binding: punch probes connect
/// to many peers, and one closed port must not leave a sticky error on the
/// socket. That step is best-effort — probing still works without it.
pub fn bind_udp(addr: SocketAddr) -> io::Result<Socket> {
    let is_v4 = addr.is_ipv4();
    let socket = Socket::new(
        if is_v4 { Domain::IPV4 } else { Domain::IPV6 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if !is_v4 {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    // Bulk QUIC traffic moves >100k small datagrams/s each way. Windows' default
    // UDP buffers are tiny by comparison; when they overflow the kernel drops
    // silently and QUIC reads that as congestion and collapses its rate. Ask
    // for 8 MiB per direction on every pool socket (best-effort: some stacks
    // cap the request, which is still far better than the default).
    const UDP_BUF: i32 = 8 * 1024 * 1024;
    let _ = socket.set_recv_buffer_size(UDP_BUF as usize);
    let _ = socket.set_send_buffer_size(UDP_BUF as usize);
    #[cfg(windows)]
    if let Err(err) = windows::disable_icmp_conn_reset(&socket) {
        log::debug!("SIO_UDP_CONNRESET not disabled (best-effort): {err}");
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub fn any_v4() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
}

pub fn any_v6() -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
}

/// The data plane: the bound UDP socket pool plus the hole-punch coordinator
/// that operates on it. Constructed once at startup and shared everywhere.
pub struct Dataplane {
    pub pool: Arc<UdpPool>,
    pub puncher: PunchCoordinator,
}

impl Dataplane {
    pub fn new(primary_v4_count: usize, bind_port: u16) -> io::Result<Self> {
        let pool = UdpPool::new(primary_v4_count, bind_port)?;
        let puncher = PunchCoordinator::new(pool.clone());
        Ok(Self { pool, puncher })
    }
}
