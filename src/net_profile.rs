//! Protobuf wire form of a peer's discovered network profile.
//!
//! Hand-written mirror of `proto/net_profile.proto`, using `prost` derives
//! directly so the crate builds without `protoc`. The field numbers and types
//! must stay in sync with that file, which ships next to this module as the
//! canonical cross-language definition.

/// RFC 3489 NAT classification, reduced to the cases that change strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum NatKind {
    /// Endpoint-independent mapping: a single public port serves every peer.
    Cone = 0,
    /// Destination-dependent mapping: each peer observes a different public
    /// port, so the port must be predicted (or scanned) to punch through.
    Symmetric = 1,
    /// Not enough evidence to classify (fewer than two distinct STUN answers).
    Unknown = 2,
}

/// A single reachable UDP endpoint. IPv4 is carried as raw u32 octets.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Endpoint {
    #[prost(fixed32, tag = "1")]
    pub ip: u32,
    #[prost(uint32, tag = "2")]
    pub port: u32,
}

/// A peer's discovered network profile, exchanged in the roster and punch
/// signals. Endpoints are grouped by reachability class so the receiver can
/// pick a strategy without re-deriving it.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PeerNet {
    #[prost(enumeration = "NatKind", tag = "1")]
    pub kind: i32,
    /// NAT-mapped public endpoints (need punching).
    #[prost(message, repeated, tag = "2")]
    pub public: Vec<Endpoint>,
    /// Private LAN endpoints (direct on a shared network).
    #[prost(message, repeated, tag = "3")]
    pub lan: Vec<Endpoint>,
    /// 16-byte global-unicast IPv6, empty if none.
    #[prost(bytes = "vec", tag = "4")]
    pub ipv6: Vec<u8>,
    /// Port peers should target for IPv6-direct.
    #[prost(uint32, tag = "5")]
    pub ipv6_port: u32,
}
