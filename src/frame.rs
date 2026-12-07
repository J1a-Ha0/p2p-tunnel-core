//! Self-designed 20-byte datagram frame with a CRC-32/IEEE checksum.
//!
//! Wire layout (all multi-byte fields are big-endian):
//!
//! ```text
//!   [0..2]    magic    u16 = 0x564C ("VL")
//!   [2]       version  u8  = 2
//!   [3]       kind     u8  (see [`Kind`])
//!   [4..8]    src      u32 (sender virtual IPv4, as raw octets)
//!   [8..12]   dst      u32 (destination virtual IPv4; BROADCAST_ID = everyone)
//!   [12..14]  len      u16 (payload byte count)
//!   [14..16]  flags    u16 (bit 0..7: reserved, bit 8..15: telemetry / in-band ping)
//!   [16..20]  crc32    u32 (CRC-32/IEEE over header prefix + payload)
//! ```
//!
//! The checksum is the IEEE 802.3 polynomial (`crc32fast`), not CRC-32C.
//!
//! Fixed 20-byte ultra-compact header.

use bytes::{BufMut, Bytes, BytesMut};
use crc32fast::Hasher;
use std::io;

/// Frame magic, ASCII "VL" (0x56 0x4C).
///
/// Field offsets below are all relative to this fixed header.
pub const MAGIC: u16 = 0x564C;
/// Current frame version (v2 with CRC32 & telemetry flags).
pub const VERSION: u8 = 2;
/// Fixed header size in bytes.
pub const HEADER_LEN: usize = 20;
/// Destination id meaning "every peer".
pub const BROADCAST_ID: u32 = 0xFFFF_FFFF;

/// Frame flag bit 0: the payload of an `App`/`Relay` frame is prefixed with
/// an 8-byte room-key MAC over the header and the real payload. Only set when
/// the room has a shared secret; legacy rooms keep unsigned frames.
pub const FLAG_AUTH: u16 = 0x0001;

/// Purpose of a frame.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Application payload (an inner IP packet), delivered direct or via a relay.
    Relay = 1,
    /// Hole-punch probe.
    Probe = 2,
    /// Hole-punch acknowledgement.
    Ack = 3,
    /// QUIC datagram carried over an established P2P path.
    Tunnel = 4,
    /// Application-layer message (chat / file control JSON), opaque to the
    /// server which routes it by dst just like relayed data.
    App = 5,
    /// KCP weak-network transport: one AEAD-sealed KCP segment (or capability
    /// hello) carried over the punched path. Unknown to older peers, which
    /// pass the frame over via the catch-all arm.
    Kcp = 6,
}

impl Kind {
    /// Decode a kind byte, rejecting unknown values.
    pub fn from_u8(v: u8) -> io::Result<Kind> {
        match v {
            1 => Ok(Kind::Relay),
            2 => Ok(Kind::Probe),
            3 => Ok(Kind::Ack),
            4 => Ok(Kind::Tunnel),
            5 => Ok(Kind::App),
            6 => Ok(Kind::Kcp),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown frame kind: {other}"),
            )),
        }
    }
}

impl From<Kind> for u8 {
    fn from(k: Kind) -> u8 {
        k as u8
    }
}

/// Compute the CRC-32/IEEE digest over the header prefix `[0..16]` and the
/// payload. The trailing 4-byte checksum itself is excluded.
fn frame_crc32(buf: &[u8], payload_len: usize) -> u32 {
    let mut hasher = Hasher::new();
    // Hash header prefix [0..16] (excluding the 4-byte CRC at the end)
    hasher.update(&buf[..HEADER_LEN - 4]);
    // Hash payload
    hasher.update(&buf[HEADER_LEN..HEADER_LEN + payload_len]);
    hasher.finalize()
}

/// A datagram frame over buffer `B`.
pub struct Frame<B> {
    buffer: B,
}

impl<B: AsRef<[u8]>> Frame<B> {
    /// Validate and wrap an inbound buffer.
    pub fn new(buffer: B) -> io::Result<Frame<B>> {
        let buf = buffer.as_ref();
        if buf.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame shorter than header",
            ));
        }
        if u16::from_be_bytes([buf[0], buf[1]]) != MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame magic"));
        }
        if buf[2] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported frame version",
            ));
        }
        let len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
        if buf.len() < HEADER_LEN + len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated frame payload",
            ));
        }
        let want = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if want != frame_crc32(buf, len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame checksum mismatch",
            ));
        }
        Ok(Frame { buffer })
    }

    /// The whole frame (header + payload) as bytes.
    #[inline]
    pub fn buffer(&self) -> &[u8] {
        self.buffer.as_ref()
    }

    /// Consume the frame, returning the underlying buffer.
    #[inline]
    pub fn into_buffer(self) -> B {
        self.buffer
    }

    /// Frame purpose.
    #[inline]
    pub fn kind(&self) -> io::Result<Kind> {
        Kind::from_u8(self.buffer.as_ref()[3])
    }

    /// Sender virtual IPv4 (raw octets).
    #[inline]
    pub fn src(&self) -> u32 {
        let b = self.buffer.as_ref();
        u32::from_be_bytes([b[4], b[5], b[6], b[7]])
    }

    /// Destination virtual IPv4 (raw octets); `BROADCAST_ID` for broadcast.
    #[inline]
    pub fn dst(&self) -> u32 {
        let b = self.buffer.as_ref();
        u32::from_be_bytes([b[8], b[9], b[10], b[11]])
    }

    /// Declared payload length in bytes.
    #[inline]
    pub fn payload_len(&self) -> usize {
        let b = self.buffer.as_ref();
        u16::from_be_bytes([b[12], b[13]]) as usize
    }

    /// In-band telemetry / flags.
    #[inline]
    pub fn flags(&self) -> u16 {
        let b = self.buffer.as_ref();
        u16::from_be_bytes([b[14], b[15]])
    }

    /// The payload slice (inner IP packet / QUIC datagram / empty for probes).
    #[inline]
    pub fn payload(&self) -> &[u8] {
        let b = self.buffer.as_ref();
        &b[HEADER_LEN..HEADER_LEN + self.payload_len()]
    }
}

impl Frame<Bytes> {
    /// Build an outbound frame with hardware CRC32.
    pub fn build(kind: Kind, src: u32, dst: u32, payload: &[u8]) -> Frame<Bytes> {
        Self::build_with_flags(kind, src, dst, 0, payload)
    }

    /// Build an outbound frame with flags/telemetry.
    pub fn build_with_flags(
        kind: Kind,
        src: u32,
        dst: u32,
        flags: u16,
        payload: &[u8],
    ) -> Frame<Bytes> {
        let len = payload.len();
        debug_assert!(len <= u16::MAX as usize, "frame payload exceeds u16 length");
        let mut buf = BytesMut::with_capacity(HEADER_LEN + len);
        buf.put_u16(MAGIC);
        buf.put_u8(VERSION);
        buf.put_u8(kind.into());
        buf.put_u32(src);
        buf.put_u32(dst);
        buf.put_u16(len as u16);
        buf.put_u16(flags);
        buf.put_u32(0); // crc32 placeholder
        buf.put_slice(payload);
        let crc = frame_crc32(&buf, len);
        buf[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&crc.to_be_bytes());
        Frame {
            buffer: buf.freeze(),
        }
    }
}

impl Clone for Frame<Bytes> {
    fn clone(&self) -> Self {
        Frame {
            buffer: self.buffer.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_fields_and_checksum() {
        let payload = b"hello datagram";
        let f = Frame::build(Kind::Relay, 0x0A63_0002, 0x0A63_0003, payload);
        assert_eq!(f.buffer().len(), HEADER_LEN + payload.len());
        let parsed = Frame::new(f.into_buffer()).expect("valid frame");
        assert_eq!(parsed.kind().unwrap(), Kind::Relay);
        assert_eq!(parsed.src(), 0x0A63_0002);
        assert_eq!(parsed.dst(), 0x0A63_0003);
        assert_eq!(parsed.payload(), payload);
    }

    #[test]
    fn empty_payload_roundtrip() {
        let f = Frame::build(Kind::Probe, 1, 2, &[]);
        let p = Frame::new(f.into_buffer()).expect("valid probe");
        assert_eq!(p.kind().unwrap(), Kind::Probe);
        assert!(p.payload().is_empty());
    }

    #[test]
    fn rejects_corrupted_payload() {
        let f = Frame::build(Kind::Relay, 1, 2, b"abcdef");
        let mut raw = f.into_buffer().to_vec();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF; // flip a payload byte -> crc must fail
        assert!(Frame::new(Bytes::from(raw)).is_err());
    }

    #[test]
    fn rejects_bad_magic_and_short_frames() {
        assert!(Frame::new(Bytes::from(vec![0u8; HEADER_LEN - 1])).is_err());
        let mut raw = Frame::build(Kind::Ack, 1, 2, &[]).into_buffer().to_vec();
        raw[0] = 0x00; // corrupt magic
        assert!(Frame::new(Bytes::from(raw)).is_err());
    }

    #[test]
    fn unknown_kind_rejected() {
        assert!(Kind::from_u8(99).is_err());
    }
}
