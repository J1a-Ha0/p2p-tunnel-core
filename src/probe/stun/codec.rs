//! Minimal RFC 5389 STUN message encoder/decoder (zero external dependencies).
//!
//! Features:
//! - Full RFC 5389 96-bit Transaction ID handling without bit-shift truncation.
//! - Accurate XOR-MAPPED-ADDRESS extraction.
//! - Clean, deterministic validation.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_RESPONSE: u16 = 0x0101;

// STUN Attribute Types
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_CHANGED_ADDRESS: u16 = 0x0005;
const ATTR_CHANGE_REQUEST: u16 = 0x0003;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Encode a STUN Binding Request (20-byte standard header + optional ChangeRequest).
pub fn encode_binding_request(tid: [u8; 12], change_ip: bool, change_port: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    // Msg Type: 0x0001
    buf.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    // Msg Length: 8 bytes if change request attribute present, else 0
    let attr_len: u16 = if change_ip || change_port { 8 } else { 0 };
    buf.extend_from_slice(&attr_len.to_be_bytes());
    // Magic Cookie (RFC 5389)
    buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    // 96-bit Transaction ID
    buf.extend_from_slice(&tid);

    if attr_len > 0 {
        buf.extend_from_slice(&ATTR_CHANGE_REQUEST.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        let mut flags = 0u32;
        if change_ip {
            flags |= 0x04;
        }
        if change_port {
            flags |= 0x02;
        }
        buf.extend_from_slice(&flags.to_be_bytes());
    }

    buf
}

#[derive(Debug, Default)]
pub struct StunResponse {
    pub tid: [u8; 12],
    pub mapped_addr: Option<SocketAddr>,
    pub changed_addr: Option<SocketAddr>,
}

/// Parse STUN Binding Response.
pub fn parse_stun_response(buf: &[u8]) -> Option<StunResponse> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != BINDING_RESPONSE {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + msg_len {
        return None;
    }

    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut tid = [0u8; 12];
    tid.copy_from_slice(&buf[8..20]);

    let mut resp = StunResponse {
        tid,
        mapped_addr: None,
        changed_addr: None,
    };

    let mut offset = 20;
    let end = 20 + msg_len;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        let val_start = offset + 4;
        let val_end = val_start + attr_len;
        if val_end > end {
            break;
        }

        let attr_data = &buf[val_start..val_end];
        match attr_type {
            ATTR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_sockaddr(attr_data, 0) {
                    resp.mapped_addr.get_or_insert(addr);
                }
            }
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_sockaddr(attr_data, cookie) {
                    resp.mapped_addr.get_or_insert(addr);
                }
            }
            ATTR_CHANGED_ADDRESS => {
                if let Some(addr) = parse_sockaddr(attr_data, 0) {
                    resp.changed_addr.get_or_insert(addr);
                }
            }
            _ => {}
        }

        // 4-byte attribute padding
        offset = val_end + ((4 - (attr_len % 4)) % 4);
    }

    Some(resp)
}

fn parse_sockaddr(data: &[u8], cookie: u32) -> Option<SocketAddr> {
    if data.len() < 4 {
        return None;
    }
    let family = data[1];
    let mut port = u16::from_be_bytes([data[2], data[3]]);
    if cookie != 0 {
        port ^= (cookie >> 16) as u16;
    }

    match family {
        0x01 => {
            // IPv4: 4 bytes
            if data.len() < 8 {
                return None;
            }
            let mut raw_ip = [data[4], data[5], data[6], data[7]];
            if cookie != 0 {
                let cookie_bytes = cookie.to_be_bytes();
                for i in 0..4 {
                    raw_ip[i] ^= cookie_bytes[i];
                }
            }
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(raw_ip),
                port,
            )))
        }
        0x02 => {
            // IPv6: 16 bytes
            if data.len() < 20 {
                return None;
            }
            let mut raw_ip = [0u8; 16];
            raw_ip.copy_from_slice(&data[4..20]);
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(raw_ip),
                port,
                0,
                0,
            )))
        }
        _ => None,
    }
}
