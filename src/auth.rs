//! Shared-key authentication for datagram frames.
//!
//! Three things are bound to a key derived from the room secret:
//!
//! * **Probe / Ack** — a Probe carries a fresh 8-byte random challenge plus a
//!   truncated HMAC over the header and the challenge; the Ack echoes the
//!   challenge with its own MAC. Only an Ack matching one of OUR outstanding
//!   challenges may confirm a direct path, so a captured Ack cannot be
//!   replayed onto a different path or a later session.
//! * **App / Relay payloads** — the payload is prefixed with an 8-byte MAC
//!   over the frame header and the real payload, and `FLAG_AUTH` is set. A
//!   frame without a valid tag never reaches application code.
//! * **QUIC identity / KCP keys** — derived elsewhere from the same secret.
//!
//! Wire format (Probe/Ack): `nonce(8) || HMAC-SHA256(header || nonce)[..8]`.
//! Data frames: `HMAC-SHA256(header || payload)[..8] || payload`, header flags
//! carrying [`FLAG_AUTH`].
//!
//! Empty secret => [`control_policy`] returns `None` and both ends keep the
//! legacy unsigned frames (no shared secret exists to authenticate with).

use bytes::Bytes;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::frame::{Frame, Kind, FLAG_AUTH, HEADER_LEN};

/// Truncated HMAC length carried as the Probe/Ack payload.
pub const MAC_LEN: usize = 8;
/// Random challenge length in a Probe and the Ack that answers it.
pub const NONCE_LEN: usize = 8;

/// Compare two byte strings without short-circuiting.
///
/// Comparison stops after the first differing byte in the obvious `==`, which
/// leaks the length of the matching prefix through timing; these are MACs, so
/// every byte must be inspected unconditionally.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Derive a 32-byte subkey from the room secret for a specific purpose.
/// Domain-separated by `tag` so the control-frame key, the QUIC certificate
/// seed and any future use never reuse the same bytes.
pub fn room_key(secret: &[u8], tag: &[u8]) -> [u8; 32] {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(b"p2p-auth-v1"), secret);
    let mut out = [0u8; 32];
    hk.expand(tag, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Key for signing/verifying Probe, Ack and data frames.
pub fn control_key(secret: &[u8]) -> [u8; 32] {
    room_key(secret, b"control-frame-mac")
}

/// Authentication policy for a room: `None` when no secret was configured
/// (legacy unsigned mode), `Some(key)` when every control/data frame must be
/// authenticated.
pub fn control_policy(secret: &[u8]) -> Option<[u8; 32]> {
    if secret.is_empty() {
        None
    } else {
        Some(control_key(secret))
    }
}

fn random_nonce() -> [u8; NONCE_LEN] {
    use rand::RngCore;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

fn header_body_mac(key: &[u8; 32], header_prefix: &[u8], body: &[u8]) -> [u8; MAC_LEN] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(header_prefix);
    mac.update(body);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&full[..MAC_LEN]);
    tag
}

// ---------------------------------------------------------------------------
// Probe / Ack with a fresh challenge
// ---------------------------------------------------------------------------

/// Build a Probe carrying a fresh random challenge under `key`.
/// Returns the frame and the challenge the caller must remember.
pub fn probe_frame(src: u32, dst: u32, key: &[u8; 32]) -> (Frame<Bytes>, [u8; NONCE_LEN]) {
    let nonce = random_nonce();
    let mut body = [0u8; NONCE_LEN + MAC_LEN];
    body[..NONCE_LEN].copy_from_slice(&nonce);
    // Placeholder so the header (including the payload length the MAC covers)
    // comes from Frame itself.
    let placeholder = Frame::build(Kind::Probe, src, dst, &body);
    let tag = header_body_mac(key, &placeholder.buffer()[..HEADER_LEN - 4], &nonce);
    body[NONCE_LEN..].copy_from_slice(&tag);
    (Frame::build(Kind::Probe, src, dst, &body), nonce)
}

/// Build the Ack that answers `nonce`.
pub fn ack_frame(src: u32, dst: u32, nonce: &[u8; NONCE_LEN], key: &[u8; 32]) -> Frame<Bytes> {
    let mut body = [0u8; NONCE_LEN + MAC_LEN];
    body[..NONCE_LEN].copy_from_slice(nonce);
    let placeholder = Frame::build(Kind::Ack, src, dst, &body);
    let tag = header_body_mac(key, &placeholder.buffer()[..HEADER_LEN - 4], nonce);
    body[NONCE_LEN..].copy_from_slice(&tag);
    Frame::build(Kind::Ack, src, dst, &body)
}

/// Verify a Probe/Ack and return its challenge when the MAC is valid.
fn verify_challenge(frame: &Frame<Bytes>, expected: Kind, key: &[u8; 32]) -> Option<[u8; NONCE_LEN]> {
    if frame.kind().ok()? != expected {
        return None;
    }
    let payload = frame.payload();
    if payload.len() != NONCE_LEN + MAC_LEN {
        return None;
    }
    let (nonce, tag) = payload.split_at(NONCE_LEN);
    let want = header_body_mac(key, &frame.buffer()[..HEADER_LEN - 4], nonce);
    if ct_eq(&want, tag) {
        let mut out = [0u8; NONCE_LEN];
        out.copy_from_slice(nonce);
        Some(out)
    } else {
        None
    }
}

/// True when `frame` is a Probe carrying a valid MAC; returns its challenge.
pub fn verify_probe(frame: &Frame<Bytes>, key: &[u8; 32]) -> Option<[u8; NONCE_LEN]> {
    verify_challenge(frame, Kind::Probe, key)
}

/// True when `frame` is an Ack carrying a valid MAC; returns its challenge.
pub fn verify_ack(frame: &Frame<Bytes>, key: &[u8; 32]) -> Option<[u8; NONCE_LEN]> {
    verify_challenge(frame, Kind::Ack, key)
}

/// Legacy unsigned Probe (no room secret).
pub fn plain_probe(src: u32, dst: u32) -> Frame<Bytes> {
    Frame::build(Kind::Probe, src, dst, &[])
}

/// Legacy unsigned Ack (no room secret).
pub fn plain_ack(src: u32, dst: u32) -> Frame<Bytes> {
    Frame::build(Kind::Ack, src, dst, &[])
}

// ---------------------------------------------------------------------------
// Authenticated data frames (App / Relay)
// ---------------------------------------------------------------------------

/// Build an `App`/`Relay` frame whose payload is MAC-prefixed.
pub fn sign_data(kind: Kind, src: u32, dst: u32, payload: &[u8], key: &[u8; 32]) -> Frame<Bytes> {
    debug_assert!(matches!(kind, Kind::App | Kind::Relay));
    let mut body = vec![0u8; MAC_LEN + payload.len()];
    body[MAC_LEN..].copy_from_slice(payload);
    // Placeholder header first: the MAC covers the header (kind, src, dst,
    // total length, flags) plus the real payload.
    let placeholder = Frame::build_with_flags(kind, src, dst, FLAG_AUTH, &body);
    let tag = header_body_mac(key, &placeholder.buffer()[..HEADER_LEN - 4], payload);
    body[..MAC_LEN].copy_from_slice(&tag);
    Frame::build_with_flags(kind, src, dst, FLAG_AUTH, &body)
}

/// Validate an `App`/`Relay` frame and return its real payload.
/// `None` means the frame must be dropped (missing/invalid tag).
pub fn open_data<'a>(frame: &'a Frame<Bytes>, key: &[u8; 32]) -> Option<&'a [u8]> {
    if !matches!(frame.kind(), Ok(Kind::App) | Ok(Kind::Relay)) {
        return None;
    }
    if frame.flags() & FLAG_AUTH == 0 {
        return None;
    }
    let payload = frame.payload();
    if payload.len() < MAC_LEN {
        return None;
    }
    let (tag, data) = payload.split_at(MAC_LEN);
    let want = header_body_mac(key, &frame.buffer()[..HEADER_LEN - 4], data);
    if ct_eq(&want, tag) {
        Some(data)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: u32 = 0x0A63_0002;
    const DST: u32 = 0x0A63_0003;

    #[test]
    fn probe_ack_challenge_roundtrip() {
        let key = control_key(b"room-secret");
        let (probe, nonce) = probe_frame(SRC, DST, &key);
        let parsed = Frame::new(probe.into_buffer()).expect("valid probe");
        assert_eq!(verify_probe(&parsed, &key), Some(nonce));
        assert!(verify_ack(&parsed, &key).is_none());

        let ack = ack_frame(SRC, DST, &nonce, &key);
        let parsed_ack = Frame::new(ack.into_buffer()).expect("valid ack");
        assert_eq!(verify_ack(&parsed_ack, &key), Some(nonce));
        assert!(verify_probe(&parsed_ack, &key).is_none());
    }

    #[test]
    fn forged_challenge_or_header_rejected() {
        let key = control_key(b"room-secret");
        let (probe, _nonce) = probe_frame(SRC, DST, &key);
        let body = probe.payload().to_vec();
        // Same MAC, different src: header MAC must fail.
        let forged = Frame::build(Kind::Probe, SRC + 1, DST, &body);
        assert!(verify_probe(&forged, &key).is_none());
        // Same MAC, flipped challenge byte.
        let mut altered = body.clone();
        altered[0] ^= 0xFF;
        assert!(verify_probe(&Frame::build(Kind::Probe, SRC, DST, &altered), &key).is_none());
    }

    #[test]
    fn wrong_key_rejected() {
        let (probe, _) = probe_frame(SRC, DST, &control_key(b"room-a"));
        let parsed = Frame::new(probe.into_buffer()).unwrap();
        assert!(verify_probe(&parsed, &control_key(b"room-b")).is_none());
    }

    #[test]
    fn legacy_frames_rejected_under_key() {
        let key = control_key(b"room-secret");
        let legacy = Frame::build(Kind::Ack, SRC, DST, &[]);
        assert!(verify_ack(&legacy, &key).is_none());
    }

    #[test]
    fn data_frame_roundtrip_and_tamper() {
        let key = control_key(b"room-secret");
        let payload = b"chat message";
        let f = sign_data(Kind::App, SRC, DST, payload, &key);
        assert_eq!(f.flags() & FLAG_AUTH, FLAG_AUTH);
        let parsed = Frame::new(f.into_buffer()).unwrap();
        assert_eq!(open_data(&parsed, &key), Some(payload.as_slice()));

        let other = control_key(b"other");
        assert!(open_data(&parsed, &other).is_none());

        // Tampering with the payload breaks the tag. Rebuild the frame so the
        // CRC stays valid and only the MAC can reject it.
        let mut body = parsed.payload().to_vec();
        let last = body.len() - 1;
        body[last] ^= 0xFF;
        let tampered = Frame::build_with_flags(Kind::App, SRC, DST, FLAG_AUTH, &body);
        assert!(open_data(&tampered, &key).is_none());
    }

    #[test]
    fn unsigned_data_frame_rejected_under_key() {
        let key = control_key(b"room-secret");
        let legacy = Frame::build(Kind::Relay, SRC, DST, b"ip packet");
        assert!(open_data(&legacy, &key).is_none());
    }

    #[test]
    fn non_data_kind_rejected_as_data() {
        let key = control_key(b"room-secret");
        let f = Frame::build(Kind::Tunnel, SRC, DST, &[0u8; 24]);
        assert!(open_data(&f, &key).is_none());
    }

    #[test]
    fn empty_secret_means_legacy_policy() {
        assert!(control_policy(b"").is_none());
        assert!(control_policy(b"secret").is_some());
    }

    #[test]
    fn room_key_is_deterministic_and_domain_separated() {
        assert_eq!(room_key(b"s", b"tag"), room_key(b"s", b"tag"));
        assert_ne!(room_key(b"s", b"tag-a"), room_key(b"s", b"tag-b"));
        assert_ne!(room_key(b"s", b"tag"), room_key(b"t", b"tag"));
    }
}
