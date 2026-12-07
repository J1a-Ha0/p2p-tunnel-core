//! Environment probing: what the host and its network look like.
//!
//! - [`stun`] — STUN-based public mapping discovery and NAT classification.
//! - [`local_addrs`] — the host's own source addresses (global IPv6, private LAN IPv4).

pub mod local_addrs;
pub mod stun;
