//! p2p-tunnel-core — NAT traversal and UDP hole-punching engine.
//!
//! Five subsystems, each named after what it is responsible for:
//! - [`probe`] — environment discovery: STUN NAT classification, host source
//!   addresses, and zero-config LAN peer discovery.
//! - [`punch`] — establishing direct paths: the prediction-based punching
//!   engine and the per-peer direct-path table.
//! - [`transport`] — moving bytes: UDP socket binding and the multi-socket
//!   send/receive pool, bundled together as [`transport::Dataplane`].
//! - [`tunnel`] — the peer-to-peer QUIC mesh layered over punched UDP paths.
//! - [`kcp`] — the KCP weak-network channel: aggressive ARQ for lossy paths,
//!   zero-handshake (pair-derived conv + HKDF key from the room secret).
//! - [`nat`] — the pure NAT data model ([`nat::NatProfile`], [`nat::NatKind`])
//!   shared by all of the above.
//!
//! `nat` is the sixth module, but a data model rather than a subsystem; the
//! list above is ordered by the pipeline (discover -> punch -> transport ->
//! tunnel/kcp). [`profile`] and [`tls`] are supporting glue: own-profile
//! discovery with wire conversions, and the shared accept-any rustls verifier.
//! [`frame`] is the datagram format and [`net_profile`] its protobuf
//! peer-profile wire type; both are self-contained, so this crate carries no
//! dependency on any signaling-server or application crate.

pub mod auth;
pub mod frame;
pub mod kcp;
pub mod nat;
pub mod net_profile;
pub mod profile;
pub mod probe;
pub mod punch;
pub mod tls;
pub mod transport;
pub mod tunnel;

pub use frame::{BROADCAST_ID, FLAG_AUTH, HEADER_LEN, MAGIC, VERSION, Frame, Kind};

pub use kcp::{KcpInboundFeed, KcpOptions, KcpTunnel};
pub use nat::{NatKind, NatProfile};
pub use punch::paths::{RouteEntry, RouteTable, SendPath, SocketSlot};
pub use punch::{PunchCoordinator, PunchJob};
pub use tls::NoVerifier;
pub use transport::pool::{Fanout, UdpPool};
pub use transport::{any_v4, any_v6, bind_udp, Dataplane};
pub use tunnel::{InputSend, QuicInboundFeed, QuicTunnel, QUIC_VIRTUAL_PORT};
